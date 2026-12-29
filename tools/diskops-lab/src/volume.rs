//! Volume enumeration (`FindFirstVolumeW` + `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`),
//! Lock/Flush/Dismount RAII guard, NTFS shrink/extend/bitmap/move-file IOCTLs,
//! drive-letter management, deterministic fixture generation/verification, and `chkdsk /scan`.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::mem::size_of;
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::trace;
use crate::win32::{
    flush_handle, hex_encode, ioctl_no_data, to_wide_null, wide_null_to_string, CreateFileW,
    DeleteVolumeMountPointW, DeviceIoControl, DiskExtent, FindFirstVolumeW, FindNextVolumeW,
    FindVolumeClose, GetLogicalDrives, GetVolumePathNamesForVolumeNameW, MoveFileData,
    NtfsVolumeDataBuffer, OwnedHandle, SetVolumeMountPointW, ShrinkVolumeInformation, Win32Error,
    DWORD, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION, FALSE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FSCTL_DISMOUNT_VOLUME, FSCTL_EXTEND_VOLUME,
    FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_RETRIEVAL_POINTERS, FSCTL_GET_VOLUME_BITMAP,
    FSCTL_LOCK_VOLUME, FSCTL_MOVE_FILE, FSCTL_SHRINK_VOLUME, FSCTL_UNLOCK_VOLUME, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    OPEN_EXISTING, SYNCHRONIZE,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// Volume GUID path WITH trailing backslash, e.g. `\\?\Volume{...}\`
    pub volume_guid_path: String,
    /// Volume device path WITHOUT trailing backslash, e.g. `\\?\Volume{...}` (for `CreateFileW` / `chkdsk`)
    pub device_path: String,
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
    pub mount_points: Vec<String>,
}

impl VolumeInfo {
    /// Best root path for filesystem file I/O (prefers `\\?\Volume{GUID}\` which works with or without drive letter).
    pub fn fs_root(&self) -> &str {
        &self.volume_guid_path
    }

    /// Best target argument for `chkdsk <target> /scan`.
    pub fn chkdsk_target(&self) -> String {
        if let Some(mp) = self.first_drive_letter() {
            format!("{mp}:")
        } else {
            self.device_path.clone()
        }
    }

    pub fn first_drive_letter(&self) -> Option<char> {
        for mp in &self.mount_points {
            let bytes = mp.as_bytes();
            if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
                return Some((bytes[0] as char).to_ascii_uppercase());
            }
        }
        None
    }
}

pub fn enumerate_all_volumes() -> Result<Vec<VolumeInfo>, Win32Error> {
    let mut buf = [0u16; 260];
    let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as DWORD) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(Win32Error::last("FindFirstVolumeW"));
    }

    let mut volumes = Vec::new();
    loop {
        let vol_guid_path = wide_null_to_string(&buf);
        let device_path = vol_guid_path.trim_end_matches('\\').to_string();
        if let Ok(extents) = query_volume_disk_extents(&device_path) {
            if let Some(ext) = extents.first() {
                let mount_points = get_volume_mount_points(&vol_guid_path).unwrap_or_default();
                volumes.push(VolumeInfo {
                    volume_guid_path: vol_guid_path.clone(),
                    device_path,
                    disk_number: ext.disk_number,
                    starting_offset: ext.starting_offset.max(0) as u64,
                    extent_length: ext.extent_length.max(0) as u64,
                    mount_points,
                });
            }
        }

        buf.fill(0);
        let ok = unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as DWORD) };
        if ok == FALSE {
            let err = Win32Error::last("FindNextVolumeW");
            unsafe {
                FindVolumeClose(h);
            }
            if err.code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(err);
        }
    }
    Ok(volumes)
}

pub fn query_volume_disk_extents(device_path: &str) -> Result<Vec<DiskExtent>, Win32Error> {
    let wide = to_wide_null(device_path);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // Metadata query only — does NOT require write access or break locks
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    let owned = OwnedHandle::from_raw(h)?;
    // Support up to 16 extents (8 + 16 * 24 = 392 bytes)
    let mut out = vec![0u8; 512];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            owned.raw(),
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            out.as_mut_ptr() as *mut c_void,
            out.len() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE || (returned as usize) < 8 {
        return Err(Win32Error::last("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS"));
    }
    let count = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
    let mut res = Vec::with_capacity(count);
    for i in 0..count {
        let off = 8 + i * size_of::<DiskExtent>();
        if off + size_of::<DiskExtent>() > returned as usize {
            break;
        }
        let ext: DiskExtent =
            unsafe { std::ptr::read_unaligned(out.as_ptr().add(off) as *const DiskExtent) };
        res.push(ext);
    }
    Ok(res)
}

pub fn list_volumes_on_disk(disk_number: u32) -> Result<Vec<VolumeInfo>, Win32Error> {
    let mut all = enumerate_all_volumes()?;
    all.retain(|v| v.disk_number == disk_number);
    all.sort_by_key(|v| v.starting_offset);
    Ok(all)
}

pub fn find_volume_by_disk_and_offset(
    disk_number: u32,
    starting_offset: u64,
) -> Result<Option<VolumeInfo>, Win32Error> {
    let vols = list_volumes_on_disk(disk_number)?;
    Ok(vols
        .into_iter()
        .find(|v| v.starting_offset == starting_offset))
}

pub fn wait_for_volume(
    disk_number: u32,
    starting_offset: u64,
    timeout: Duration,
) -> Result<VolumeInfo, Win32Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(v)) = find_volume_by_disk_and_offset(disk_number, starting_offset) {
            return Ok(v);
        }
        if Instant::now() >= deadline {
            return Err(Win32Error::custom(
                "wait_for_volume",
                format!(
                    "timed out waiting for volume at disk={disk_number} offset={starting_offset}"
                ),
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

pub fn get_volume_mount_points(volume_guid_path: &str) -> Result<Vec<String>, Win32Error> {
    let wide_vol = to_wide_null(volume_guid_path);
    let mut buf = vec![0u16; 1024];
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            wide_vol.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as DWORD,
            &mut ret_len,
        )
    };
    if ok == FALSE {
        return Err(Win32Error::last("GetVolumePathNamesForVolumeNameW"));
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    let limit = (ret_len as usize).min(buf.len());
    while i < limit && buf[i] != 0 {
        let start = i;
        while i < limit && buf[i] != 0 {
            i += 1;
        }
        let s = wide_null_to_string(&buf[start..i]);
        if !s.is_empty() {
            out.push(s);
        }
        i += 1;
    }
    Ok(out)
}

pub fn pick_free_drive_letter() -> Option<char> {
    let mask = unsafe { GetLogicalDrives() };
    for idx in (6..26).rev() {
        // Z down to G
        if (mask & (1u32 << idx)) == 0 {
            return Some((b'A' + idx as u8) as char);
        }
    }
    None
}

pub fn assign_drive_letter(letter: char, volume_guid_path: &str) -> Result<(), Win32Error> {
    let mount = format!("{}:\\", letter.to_ascii_uppercase());
    let wide_mount = to_wide_null(&mount);
    let wide_vol = to_wide_null(volume_guid_path);
    let ok = unsafe { SetVolumeMountPointW(wide_mount.as_ptr(), wide_vol.as_ptr()) };
    if ok == FALSE {
        Err(Win32Error::last(format!("SetVolumeMountPointW({mount})")))
    } else {
        Ok(())
    }
}

pub fn remove_mount_point(mount_point: &str) -> Result<(), Win32Error> {
    let wide_mount = to_wide_null(mount_point);
    let ok = unsafe { DeleteVolumeMountPointW(wide_mount.as_ptr()) };
    if ok == FALSE {
        Err(Win32Error::last(format!(
            "DeleteVolumeMountPointW({mount_point})"
        )))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Volume Handle + RAII Lock / Flush / Dismount Guard
// ---------------------------------------------------------------------------

pub fn open_volume_rw(device_path: &str) -> Result<OwnedHandle, Win32Error> {
    let wide = to_wide_null(device_path);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    OwnedHandle::from_raw(h)
}

pub struct LockedDismountedVolume {
    handle: OwnedHandle,
    unlocked: bool,
}

impl LockedDismountedVolume {
    /// Execute `FSCTL_LOCK_VOLUME` -> `FlushFileBuffers` -> `FSCTL_DISMOUNT_VOLUME`
    /// and keep the handle OPEN until dropped.
    pub fn lock_and_dismount(device_path: &str) -> Result<Self, Win32Error> {
        let handle = open_volume_rw(device_path)?;
        let mut last_err = None;
        let mut locked = false;
        trace::log(&format!("PRE_FSCTL_LOCK_VOLUME vol={device_path}"));
        for attempt in 0..15 {
            match ioctl_no_data(handle.raw(), FSCTL_LOCK_VOLUME, "FSCTL_LOCK_VOLUME") {
                Ok(()) => {
                    locked = true;
                    break;
                }
                Err(e)
                    if matches!(
                        e.code,
                        ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
                    ) && attempt < 14 =>
                {
                    last_err = Some(e);
                    thread::sleep(Duration::from_millis(200));
                }
                Err(e) => {
                    trace::log(&format!(
                        "POST_FSCTL_LOCK_VOLUME_ERR vol={device_path} err={}({})",
                        e.name, e.code
                    ));
                    return Err(e);
                }
            }
        }
        if !locked {
            return Err(last_err.unwrap_or_else(|| Win32Error::custom("FSCTL_LOCK_VOLUME", "failed")));
        }

        trace::log(&format!("PRE_FLUSH_VOLUME vol={device_path}"));
        flush_handle(handle.raw())?;
        trace::log(&format!("PRE_FSCTL_DISMOUNT_VOLUME vol={device_path}"));
        ioctl_no_data(handle.raw(), FSCTL_DISMOUNT_VOLUME, "FSCTL_DISMOUNT_VOLUME")?;
        trace::log(&format!("POST_FSCTL_DISMOUNT_VOLUME_OK vol={device_path}"));

        Ok(Self {
            handle,
            unlocked: false,
        })
    }

    pub fn release(mut self) {
        if !self.unlocked {
            trace::log("PRE_FSCTL_UNLOCK_VOLUME");
            let _ = ioctl_no_data(self.handle.raw(), FSCTL_UNLOCK_VOLUME, "FSCTL_UNLOCK_VOLUME");
            self.unlocked = true;
        }
    }
}

impl Drop for LockedDismountedVolume {
    fn drop(&mut self) {
        if !self.unlocked {
            trace::log("PRE_FSCTL_UNLOCK_VOLUME_DROP");
            let _ = ioctl_no_data(self.handle.raw(), FSCTL_UNLOCK_VOLUME, "FSCTL_UNLOCK_VOLUME");
            self.unlocked = true;
        }
    }
}

// ---------------------------------------------------------------------------
// NTFS Volume Data, Shrink, Extend, Bitmap, Retrieval Pointers, Move File
// ---------------------------------------------------------------------------

pub fn get_ntfs_volume_data(handle: HANDLE) -> Result<NtfsVolumeDataBuffer, Win32Error> {
    let mut data = NtfsVolumeDataBuffer::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_NTFS_VOLUME_DATA,
            null(),
            0,
            (&mut data as *mut NtfsVolumeDataBuffer) as *mut c_void,
            size_of::<NtfsVolumeDataBuffer>() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        Err(Win32Error::last("FSCTL_GET_NTFS_VOLUME_DATA"))
    } else {
        Ok(data)
    }
}

pub fn fsctl_shrink_volume(
    handle: HANDLE,
    request_type: u32,
    new_number_of_sectors: i64,
) -> Result<(), Win32Error> {
    let info = ShrinkVolumeInformation {
        shrink_request_type: request_type,
        _pad: 0,
        flags: 0,
        new_number_of_sectors,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SHRINK_VOLUME,
            (&info as *const ShrinkVolumeInformation) as *const c_void,
            size_of::<ShrinkVolumeInformation>() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        Err(Win32Error::last(format!(
            "FSCTL_SHRINK_VOLUME(type={request_type}, sectors={new_number_of_sectors})"
        )))
    } else {
        Ok(())
    }
}

pub fn fsctl_extend_volume(handle: HANDLE, new_number_of_sectors: i64) -> Result<(), Win32Error> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_EXTEND_VOLUME,
            (&new_number_of_sectors as *const i64) as *const c_void,
            size_of::<i64>() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        Err(Win32Error::last(format!(
            "FSCTL_EXTEND_VOLUME(sectors={new_number_of_sectors})"
        )))
    } else {
        Ok(())
    }
}

pub struct VolumeBitmap {
    pub starting_lcn: i64,
    pub total_clusters: i64,
    pub bits: Vec<u8>,
}

impl VolumeBitmap {
    pub fn is_allocated(&self, lcn: i64) -> bool {
        if lcn < self.starting_lcn || lcn >= self.starting_lcn + self.total_clusters {
            return false;
        }
        let rel = (lcn - self.starting_lcn) as usize;
        let byte_idx = rel / 8;
        let bit_idx = rel % 8;
        byte_idx < self.bits.len() && (self.bits[byte_idx] & (1u8 << bit_idx)) != 0
    }

    pub fn highest_allocated_cluster(&self) -> Option<i64> {
        (self.starting_lcn..self.starting_lcn + self.total_clusters)
            .rev()
            .find(|&lcn| self.is_allocated(lcn))
    }

    pub fn count_allocated_at_or_above(&self, cutoff_lcn: i64) -> i64 {
        let start = cutoff_lcn.max(self.starting_lcn);
        let end = self.starting_lcn + self.total_clusters;
        let mut count = 0i64;
        for lcn in start..end {
            if self.is_allocated(lcn) {
                count += 1;
            }
        }
        count
    }

    /// Return contiguous free cluster runs `(start_lcn, length)` strictly below `cutoff_lcn`.
    pub fn find_free_runs_below(&self, cutoff_lcn: i64) -> Vec<(i64, i64)> {
        let end = cutoff_lcn.min(self.starting_lcn + self.total_clusters);
        let mut runs = Vec::new();
        let mut run_start: Option<i64> = None;
        for lcn in self.starting_lcn..end {
            if !self.is_allocated(lcn) {
                if run_start.is_none() {
                    run_start = Some(lcn);
                }
            } else if let Some(s) = run_start.take() {
                runs.push((s, lcn - s));
            }
        }
        if let Some(s) = run_start {
            runs.push((s, end - s));
        }
        runs
    }
}

pub fn get_volume_bitmap(handle: HANDLE) -> Result<VolumeBitmap, Win32Error> {
    let start_lcn = 0i64;
    // Probe header first to get exact cluster count
    let mut probe = [0u8; 32];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_VOLUME_BITMAP,
            (&start_lcn as *const i64) as *const c_void,
            size_of::<i64>() as DWORD,
            probe.as_mut_ptr() as *mut c_void,
            probe.len() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        let err = Win32Error::last("FSCTL_GET_VOLUME_BITMAP(probe)");
        if err.code != ERROR_MORE_DATA {
            return Err(err);
        }
    }
    let bitmap_size = i64::from_le_bytes(probe[8..16].try_into().unwrap());
    let bit_bytes = (bitmap_size.max(0) as usize).div_ceil(8);
    let mut out = vec![0u8; 16 + bit_bytes + 64];
    let ok2 = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_VOLUME_BITMAP,
            (&start_lcn as *const i64) as *const c_void,
            size_of::<i64>() as DWORD,
            out.as_mut_ptr() as *mut c_void,
            out.len() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok2 == FALSE {
        return Err(Win32Error::last("FSCTL_GET_VOLUME_BITMAP(full)"));
    }
    let actual_start = i64::from_le_bytes(out[0..8].try_into().unwrap());
    let actual_size = i64::from_le_bytes(out[8..16].try_into().unwrap());
    let actual_bytes = (actual_size.max(0) as usize).div_ceil(8);
    let bits = out[16..(16 + actual_bytes).min(out.len())].to_vec();
    Ok(VolumeBitmap {
        starting_lcn: actual_start,
        total_clusters: actual_size,
        bits,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct FileExtent {
    pub vcn: i64,
    pub lcn: i64,
    pub cluster_count: i64,
}

pub fn get_file_retrieval_pointers(file_handle: HANDLE) -> Result<Vec<FileExtent>, Win32Error> {
    let mut vcn = 0i64;
    let mut extents = Vec::new();
    let mut out = vec![0u8; 64 * 1024];

    loop {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                file_handle,
                FSCTL_GET_RETRIEVAL_POINTERS,
                (&vcn as *const i64) as *const c_void,
                size_of::<i64>() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                out.len() as DWORD,
                &mut returned,
                null_mut(),
            )
        };
        let err = if ok == FALSE {
            let e = Win32Error::last("FSCTL_GET_RETRIEVAL_POINTERS");
            if e.code == ERROR_HANDLE_EOF {
                break; // Resident file in MFT or no more extents
            }
            if e.code != ERROR_MORE_DATA {
                return Err(e);
            }
            Some(e)
        } else {
            None
        };

        if (returned as usize) < 16 {
            break;
        }
        let count = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
        let mut cur_vcn = i64::from_le_bytes(out[8..16].try_into().unwrap());
        for i in 0..count {
            let off = 16 + i * 16;
            if off + 16 > returned as usize {
                break;
            }
            let next_vcn = i64::from_le_bytes(out[off..off + 8].try_into().unwrap());
            let lcn = i64::from_le_bytes(out[off + 8..off + 16].try_into().unwrap());
            let cluster_count = next_vcn - cur_vcn;
            if lcn != -1 && cluster_count > 0 {
                extents.push(FileExtent {
                    vcn: cur_vcn,
                    lcn,
                    cluster_count,
                });
            }
            cur_vcn = next_vcn;
        }
        vcn = cur_vcn;
        if err.is_none() {
            break;
        }
    }
    Ok(extents)
}

pub fn move_file_clusters(
    vol_handle: HANDLE,
    file_handle: HANDLE,
    starting_vcn: i64,
    starting_lcn: i64,
    cluster_count: u32,
) -> Result<(), Win32Error> {
    let data = MoveFileData {
        file_handle,
        starting_vcn,
        starting_lcn,
        cluster_count,
        _pad: 0,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            vol_handle,
            FSCTL_MOVE_FILE,
            (&data as *const MoveFileData) as *const c_void,
            size_of::<MoveFileData>() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        Err(Win32Error::last(format!(
            "FSCTL_MOVE_FILE(vcn={starting_vcn}, lcn={starting_lcn}, clusters={cluster_count})"
        )))
    } else {
        Ok(())
    }
}

/// Move all extents of `file_path` that overlap or lie at/above `cutoff_lcn` into free runs `< cutoff_lcn`.
pub fn relocate_file_below_lcn(
    vol_handle: HANDLE,
    file_path: &Path,
    cutoff_lcn: i64,
    free_runs: &mut Vec<(i64, i64)>,
) -> Result<usize, Win32Error> {
    let wide = to_wide_null(&file_path.to_string_lossy());
    let fh = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    let owned = OwnedHandle::from_raw(fh)?;
    let extents = get_file_retrieval_pointers(owned.raw())?;

    let mut moved_clusters = 0usize;
    for ext in extents {
        if ext.lcn + ext.cluster_count <= cutoff_lcn {
            continue;
        }
        let mut remaining = ext.cluster_count;
        let mut cur_vcn = ext.vcn;
        while remaining > 0 {
            let Some(run_idx) = free_runs.iter().position(|(_, len)| *len > 0) else {
                return Err(Win32Error::custom(
                    "relocate_file_below_lcn",
                    "exhausted free cluster runs below cutoff_lcn",
                ));
            };
            let (dest_lcn, avail) = free_runs[run_idx];
            let take = remaining.min(avail).min(i64::from(u32::MAX));
            move_file_clusters(vol_handle, owned.raw(), cur_vcn, dest_lcn, take as u32)?;
            free_runs[run_idx].0 += take;
            free_runs[run_idx].1 -= take;
            if free_runs[run_idx].1 == 0 {
                free_runs.remove(run_idx);
            }
            cur_vcn += take;
            remaining -= take;
            moved_clusters += take as usize;
        }
    }
    Ok(moved_clusters)
}

// ---------------------------------------------------------------------------
// PowerShell Format-Volume, Resize-Partition & chkdsk /scan Wrappers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CmdResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_pwsh(script: &str) -> Result<CmdResult, Win32Error> {
    let output = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| Win32Error::custom("spawn(pwsh)", e.to_string()))?;
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

pub fn format_partition_ntfs(
    disk_number: u32,
    partition_number: u32,
    label: &str,
) -> Result<(), Win32Error> {
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         $p = Get-Partition -DiskNumber {disk_number} -PartitionNumber {partition_number} -ErrorAction Stop; \
         $p | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{label}' -Force -Confirm:$false | Out-Null"
    );
    let mut last_err = String::new();
    for attempt in 0..8 {
        let res = run_pwsh(&script)?;
        if res.exit_code == 0 {
            return Ok(());
        }
        last_err = format!("exit={} stderr={} stdout={}", res.exit_code, res.stderr, res.stdout);
        if attempt < 7 {
            thread::sleep(Duration::from_millis(500));
        }
    }
    Err(Win32Error::custom(
        format!("Format-Volume(disk={disk_number}, part={partition_number})"),
        last_err,
    ))
}

pub fn resize_partition_powershell(
    disk_number: u32,
    partition_number: u32,
    new_size_bytes: u64,
) -> Result<CmdResult, Win32Error> {
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         Resize-Partition -DiskNumber {disk_number} -PartitionNumber {partition_number} -Size {new_size_bytes} -ErrorAction Stop"
    );
    run_pwsh(&script)
}

pub fn run_chkdsk_scan(target: &str) -> Result<CmdResult, Win32Error> {
    let output = Command::new("chkdsk.exe")
        .args([target, "/scan"])
        .output()
        .map_err(|e| Win32Error::custom("spawn(chkdsk.exe)", e.to_string()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

// ---------------------------------------------------------------------------
// Deterministic Fixture Writer & SHA-256 Verifier
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileHashEntry {
    pub rel_path: String,
    pub size_bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashVerifyResult {
    pub total_files: usize,
    pub matched_files: usize,
    pub mismatches: Vec<String>,
}

impl HashVerifyResult {
    pub fn all_matched(&self) -> bool {
        self.total_files > 0 && self.matched_files == self.total_files && self.mismatches.is_empty()
    }
}

/// Write deterministic pseudo-random files under `<volume_root>reposlim_fixture\` and return their SHA-256 table.
pub fn write_deterministic_fixture(
    volume_root: &str,
    seed: u64,
    file_count: usize,
    file_size_bytes: usize,
) -> Result<Vec<FileHashEntry>, Win32Error> {
    let base = Path::new(volume_root).join("reposlim_fixture");
    fs::create_dir_all(&base)
        .map_err(|e| Win32Error::custom("create_dir_all(fixture)", e.to_string()))?;

    let mut entries = Vec::with_capacity(file_count);
    let mut chunk = vec![0u8; 64 * 1024];

    for idx in 0..file_count {
        let sub = format!("dir_{:02}", idx % 4);
        let sub_dir = base.join(&sub);
        fs::create_dir_all(&sub_dir)
            .map_err(|e| Win32Error::custom("create_dir_all(fixture_sub)", e.to_string()))?;

        let rel_path = format!("reposlim_fixture\\{sub}\\file_{idx:03}.bin");
        let full_path = Path::new(volume_root).join(&rel_path);
        let mut f = File::create(&full_path)
            .map_err(|e| Win32Error::custom(format!("create({})", full_path.display()), e.to_string()))?;

        let mut hasher = Sha256::new();
        let mut state = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add((idx as u64 + 1).wrapping_mul(1_442_695_040_888_963_407));
        let mut written = 0usize;
        while written < file_size_bytes {
            let n = (file_size_bytes - written).min(chunk.len());
            for word in chunk[..n].as_chunks_mut::<8>().0 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                word.copy_from_slice(&state.to_le_bytes());
            }
            let rem = n % 8;
            if rem > 0 {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                chunk[n - rem..n].copy_from_slice(&state.to_le_bytes()[..rem]);
            }
            f.write_all(&chunk[..n])
                .map_err(|e| Win32Error::custom("write(fixture)", e.to_string()))?;
            hasher.update(&chunk[..n]);
            written += n;
        }
        f.sync_all()
            .map_err(|e| Win32Error::custom("sync_all(fixture)", e.to_string()))?;

        entries.push(FileHashEntry {
            rel_path,
            size_bytes: file_size_bytes,
            sha256: hex_encode(&hasher.finalize()),
        });
    }
    Ok(entries)
}

pub fn verify_fixture_hashes(
    volume_root: &str,
    expected: &[FileHashEntry],
) -> Result<HashVerifyResult, Win32Error> {
    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];

    for item in expected {
        let full_path = Path::new(volume_root).join(&item.rel_path);
        match File::open(&full_path) {
            Ok(mut f) => {
                let mut hasher = Sha256::new();
                let mut total = 0usize;
                let mut io_err = None;
                loop {
                    match f.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            total += n;
                        }
                        Err(e) => {
                            io_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = io_err {
                    mismatches.push(format!("{}: read error: {e}", item.rel_path));
                } else {
                    let actual = hex_encode(&hasher.finalize());
                    if total == item.size_bytes && actual == item.sha256 {
                        matched += 1;
                    } else {
                        mismatches.push(format!(
                            "{}: expected size={} hash={}, got size={} hash={}",
                            item.rel_path, item.size_bytes, item.sha256, total, actual
                        ));
                    }
                }
            }
            Err(e) => {
                mismatches.push(format!("{}: open error: {e}", item.rel_path));
            }
        }
    }

    Ok(HashVerifyResult {
        total_files: expected.len(),
        matched_files: matched,
        mismatches,
    })
}
