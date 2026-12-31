use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED,
    ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeAta, BusTypeAtapi, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme, BusTypeRAID,
    BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUsb, BusTypeVirtual,
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW,
    GetVolumePathNameW, GetVolumePathNamesForVolumeNameW, ReadFile, SetFilePointerEx,
    FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme, StorageAccessAlignmentProperty,
    StorageAdapterProtocolSpecificProperty, StorageDeviceProperty,
    StorageDeviceProtocolSpecificProperty, DISK_EXTENT, DISK_GEOMETRY_EX,
    DRIVE_LAYOUT_INFORMATION_EX, FSCTL_IS_VOLUME_DIRTY, GET_DISK_ATTRIBUTES,
    GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
    IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
    READ_ATTRIBUTES, READ_ATTRIBUTE_BUFFER_SIZE, SENDCMDINPARAMS, SENDCMDOUTPARAMS, SMART_CMD,
    SMART_CYL_HI, SMART_CYL_LOW, SMART_RCV_DRIVE_DATA, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY,
    STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::parser::{
    evaluate_disk_health, parse_ata_smart_attributes, parse_nvme_health_log, DiskHealthStatus,
    DiskProtocol, ParsedSmartPayload, ATA_SMART_DATA_LEN, NVME_HEALTH_LOG_LEN,
};
use super::partition::{
    build_readonly_chkdsk_command, classify_bitlocker_status, classify_gpt_partition_type,
    classify_layout_error, classify_mbr_partition_type, detect_hybrid_mbr,
    evaluate_partition_alignment, extract_root_drive_letter, format_guid_rfc4122,
    format_letterless_volume_display, is_gpt_ldm_type, is_mbr_extended_container, is_mbr_ldm_type,
    parse_dirty_bit_flags, parse_gpt_usable_end_bytes, parse_gpt_usable_start_bytes,
    parse_multi_sz_wide, parse_raw_drive_layout_ex_bytes, resolve_alignment_unit,
    sanitize_sector_size, try_build_verified_hardware_fingerprint, DirtyBitStatus,
    DirtyQueryFailure, DiskAttributesInfo, DiskHardwareFingerprint, DiskPartitionEntry,
    DiskPartitionLayout, MountedVolumeInfo, ParsedRawDriveLayout, PartitionLayoutStatus,
    PartitionTableStyle, DISK_ATTR_OFFLINE, DISK_ATTR_READ_ONLY,
};
use super::surface_scan::AlignedBuffer;
use super::{current_unix_ms, DiskSmartEntry, DiskSmartReport};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const MAX_PHYSICAL_DRIVE_PROBE: u32 = 16;
const MAX_PHYSICAL_DRIVE_INDEX: u32 = 64;
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;
const MAX_VOLUME_DISK_EXTENTS: usize = 64;
const MAX_MOUNT_PATH_CHARS: usize = 32_768;
const MAX_VOLUME_ENUM_COUNT: usize = 512;
const MAX_DRIVE_LAYOUT_PARTITIONS: usize = 256;
/// Official `winioctl.h` constant: `CTL_CODE(IOCTL_VOLUME_BASE ('V'=0x56), 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: OwnedHandle exclusively owns a valid Win32 handle opened by CreateFileW.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedVolumeFindHandle(HANDLE);

impl Drop for OwnedVolumeFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: OwnedVolumeFindHandle exclusively owns a FindFirstVolumeW search handle.
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DeviceDescriptorInfo {
    model: String,
    serial_number: Option<String>,
    firmware_version: Option<String>,
    bus_type: String,
    protocol: DiskProtocol,
    is_storage_spaces: bool,
    is_virtual_disk: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VolumeDiskExtentEntry {
    pub(crate) disk_number: u32,
    pub(crate) starting_offset: u64,
    pub(crate) extent_length: u64,
}

#[repr(C)]
struct NvmeLogQueryBuffer {
    property_id: i32,
    query_type: i32,
    protocol_specific: STORAGE_PROTOCOL_SPECIFIC_DATA,
    data: [u8; NVME_HEALTH_LOG_LEN],
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_device(path: &str, desired_access: u32) -> Result<OwnedHandle, u32> {
    let wide = to_wide_null(path);
    // SAFETY: wide is NUL-terminated; CreateFileW returns INVALID_HANDLE_VALUE on error.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        // SAFETY: immediate call after CreateFileW failure on same thread.
        Err(unsafe { GetLastError() })
    } else {
        Ok(OwnedHandle(handle))
    }
}

struct LogicalDriveMaps {
    drive_map: BTreeMap<u32, Vec<String>>,
    capacity_map: BTreeMap<u32, u64>,
    partition_volume_map: BTreeMap<(u32, u32), MountedVolumeInfo>,
    offset_volume_map: BTreeMap<(u32, u64), MountedVolumeInfo>,
    disk_volumes_map: BTreeMap<u32, Vec<MountedVolumeInfo>>,
    /// Free bytes keyed by `(disk_number, starting_offset)` for read-only diagnostics (e.g. mbr2gpt ESP).
    offset_free_bytes_map: BTreeMap<(u32, u64), u64>,
    /// Last `GetVolumeInformationW` error keyed by `(disk_number, starting_offset)` for BitLocker locked fallback.
    offset_volume_err_map: BTreeMap<(u32, u64), u32>,
}

fn wide_buf_to_opt_string(buf: &[u16]) -> Option<String> {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn query_volume_info_with_err(root_path: &str) -> (Option<String>, Option<String>, Option<u32>) {
    let wide_root = to_wide_null(root_path);
    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];
    // SAFETY: wide_root is NUL-terminated; output buffers match their provided lengths.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            label_buf.as_mut_ptr(),
            label_buf.len() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        // SAFETY: immediate call after GetVolumeInformationW failure on same thread.
        let err = unsafe { GetLastError() };
        return (None, None, Some(err));
    }
    (
        wide_buf_to_opt_string(&label_buf),
        wide_buf_to_opt_string(&fs_buf),
        None,
    )
}

fn query_volume_dirty_bit_by_device_path(device_path: &str) -> (DirtyBitStatus, Option<String>) {
    let handle = match open_device(device_path, GENERIC_READ) {
        Ok(h) => h,
        Err(ERROR_ACCESS_DENIED) => return parse_dirty_bit_flags(Err(DirtyQueryFailure::AccessDenied)),
        Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
            return parse_dirty_bit_flags(Err(DirtyQueryFailure::Unsupported))
        }
        Err(code) => return parse_dirty_bit_flags(Err(DirtyQueryFailure::IoError(code))),
    };

    let mut flags = 0u32;
    let mut bytes_returned = 0u32;
    // SAFETY: output buffer matches u32 size required by FSCTL_IS_VOLUME_DIRTY.
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_IS_VOLUME_DIRTY,
            ptr::null(),
            0,
            (&mut flags as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: immediate call after DeviceIoControl failure on same thread.
        let code = unsafe { GetLastError() };
        let failure = match code {
            ERROR_ACCESS_DENIED => DirtyQueryFailure::AccessDenied,
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => DirtyQueryFailure::Unsupported,
            other => DirtyQueryFailure::IoError(other),
        };
        return parse_dirty_bit_flags(Err(failure));
    }
    if (bytes_returned as usize) < size_of::<u32>() {
        return parse_dirty_bit_flags(Err(DirtyQueryFailure::ShortRead));
    }
    parse_dirty_bit_flags(Ok(flags))
}

/// Queries all mount paths (drive letters + folder mount points) for a `\\?\Volume{GUID}\` name
/// via `GetVolumePathNamesForVolumeNameW` with a hard `MAX_MOUNT_PATH_CHARS` bound.
fn query_volume_mount_points(volume_guid_root: &str) -> Vec<String> {
    let wide_vol = to_wide_null(volume_guid_root);
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut returned_chars = 0u32;
        // SAFETY: wide_vol is NUL-terminated; buf holds `cap` writable UTF-16 units.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                wide_vol.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut returned_chars,
            )
        };
        if ok != 0 {
            let valid = (returned_chars as usize).min(buf.len());
            return parse_multi_sz_wide(&buf[..valid]);
        }
        // SAFETY: immediate call after GetVolumePathNamesForVolumeNameW failure on same thread.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA {
            let needed = (returned_chars as usize).max(cap.saturating_mul(2));
            if needed <= MAX_MOUNT_PATH_CHARS && needed > cap {
                cap = needed;
                continue;
            }
        }
        return Vec::new();
    }
}

/// Queries physical disk extents backing an open volume handle via
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` with dynamic growth capped at `MAX_VOLUME_DISK_EXTENTS`.
pub(crate) fn query_volume_disk_extents(handle: HANDLE) -> Result<Vec<VolumeDiskExtentEntry>, u32> {
    let header_size = offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let extent_size = size_of::<DISK_EXTENT>();
    let mut capacity_extents = 4usize;

    loop {
        let alloc_len = header_size.saturating_add(capacity_extents.saturating_mul(extent_size));
        let mut out_buf = vec![0u8; alloc_len];
        let mut bytes_returned = 0u32;
        // SAFETY: out_buf has `alloc_len` writable bytes matching the byte count passed.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                ptr::null(),
                0,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_buf.len() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            let valid_len = (bytes_returned as usize).min(out_buf.len());
            if valid_len < header_size {
                return Ok(Vec::new());
            }
            // SAFETY: valid_len >= header_size >= 4.
            let num_extents = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<u32>()) } as usize;
            let max_fit = valid_len.saturating_sub(header_size) / extent_size;
            if num_extents > max_fit {
                return Err(ERROR_INSUFFICIENT_BUFFER);
            }
            let count = num_extents;
            let mut extents = Vec::with_capacity(count);
            for i in 0..count {
                let off = header_size.saturating_add(i.saturating_mul(extent_size));
                if off.saturating_add(extent_size) > valid_len {
                    break;
                }
                // SAFETY: bounds checked above.
                let ext = unsafe {
                    ptr::read_unaligned(out_buf.as_ptr().add(off).cast::<DISK_EXTENT>())
                };
                extents.push(VolumeDiskExtentEntry {
                    disk_number: ext.DiskNumber,
                    starting_offset: u64::try_from(ext.StartingOffset).unwrap_or(0),
                    extent_length: u64::try_from(ext.ExtentLength).unwrap_or(0),
                });
            }
            return Ok(extents);
        }

        // SAFETY: immediate call after DeviceIoControl failure on same thread.
        let err = unsafe { GetLastError() };
        if (err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER)
            && capacity_extents < MAX_VOLUME_DISK_EXTENTS
        {
            capacity_extents = (capacity_extents.saturating_mul(2)).min(MAX_VOLUME_DISK_EXTENTS);
            continue;
        }
        return Err(err);
    }
}

fn query_storage_device_number(handle: HANDLE) -> Option<STORAGE_DEVICE_NUMBER> {
    let mut dev_num = STORAGE_DEVICE_NUMBER {
        DeviceType: 0,
        DeviceNumber: 0,
        PartitionNumber: 0,
    };
    let mut bytes_returned = 0u32;
    // SAFETY: output pointer and byte size match STORAGE_DEVICE_NUMBER.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            ptr::null(),
            0,
            (&mut dev_num as *mut STORAGE_DEVICE_NUMBER).cast::<c_void>(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok != 0 {
        Some(dev_num)
    } else {
        None
    }
}

fn query_volume_space(root_path: &str) -> (u64, u64) {
    let wide_root = to_wide_null(root_path);
    let mut free_avail = 0u64;
    let mut total_bytes = 0u64;
    // SAFETY: wide_root is NUL-terminated; output pointers are valid writable u64s.
    let space_ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_root.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            ptr::null_mut(),
        )
    };
    if space_ok != 0 {
        (total_bytes, free_avail)
    } else {
        (0, 0)
    }
}

/// Resolves the physical disk numbers backing an arbitrary Windows path (supports drive letters,
/// folder-mounted volumes, and multi-extent spanned volumes) using `desired_access = 0` so it
/// succeeds without administrator elevation.
pub(crate) fn resolve_physical_disks_for_mount_path(path: &Path) -> Vec<u32> {
    // Walk up ancestors so non-existent leaf targets (e.g. a migration destination inside a
    // folder-mounted volume `C:\mnt\disk2\NewApp`) still resolve to the true mounted volume.
    let probe_path = path
        .ancestors()
        .take(64)
        .find(|p| p.exists())
        .unwrap_or(path);
    let wide_path: Vec<u16> = probe_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut mount_buf = [0u16; 1024];
    // SAFETY: wide_path is NUL-terminated; mount_buf has 1024 writable UTF-16 code units.
    let got_mount = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            mount_buf.as_mut_ptr(),
            mount_buf.len() as u32,
        )
    };
    let mount_root = if got_mount != 0 {
        mount_buf[mount_buf.len() - 1] = 0;
        wide_buf_to_opt_string(&mount_buf)
    } else {
        None
    };

    let mut device_candidates: Vec<String> = Vec::new();
    if let Some(mut mp) = mount_root {
        if !mp.ends_with('\\') {
            mp.push('\\');
        }
        let wide_mp = to_wide_null(&mp);
        let mut guid_buf = [0u16; 128];
        // SAFETY: wide_mp is NUL-terminated with trailing backslash.
        let got_guid = unsafe {
            GetVolumeNameForVolumeMountPointW(
                wide_mp.as_ptr(),
                guid_buf.as_mut_ptr(),
                guid_buf.len() as u32,
            )
        };
        if got_guid != 0 {
            guid_buf[guid_buf.len() - 1] = 0;
            if let Some(guid) = wide_buf_to_opt_string(&guid_buf) {
                let dev = guid.trim_end_matches('\\').to_string();
                if !dev.is_empty() {
                    device_candidates.push(dev);
                }
            }
        }
        if let Some(letter) = extract_root_drive_letter(&mp) {
            device_candidates.push(format!(r"\\.\{letter}"));
        }
    } else if let Some(letter) = crate::disk_gate::extract_drive_letter_key(&path.to_string_lossy())
    {
        device_candidates.push(format!(r"\\.\{letter}"));
    }

    let mut disks = BTreeSet::new();
    for dev in device_candidates {
        let Ok(handle) = open_device(&dev, 0) else {
            continue;
        };
        if let Ok(extents) = query_volume_disk_extents(handle.0) {
            for ext in extents {
                disks.insert(ext.disk_number);
            }
            if !disks.is_empty() {
                break;
            }
        }
        if let Some(dev_num) = query_storage_device_number(handle.0) {
            disks.insert(dev_num.DeviceNumber);
            break;
        }
    }
    disks.into_iter().collect()
}

/// Enumerates all mounted AND unmounted/folder-mounted volumes via `FindFirstVolumeW` /
/// `FindNextVolumeW` + `GetVolumePathNamesForVolumeNameW` + `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`,
/// with a fallback to `GetLogicalDrives` if volume enumeration fails.
fn map_logical_drives_to_physical() -> LogicalDriveMaps {
    let mut drive_sets: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut capacity_map: BTreeMap<u32, u64> = BTreeMap::new();
    let mut partition_volume_map: BTreeMap<(u32, u32), MountedVolumeInfo> = BTreeMap::new();
    let mut offset_volume_map: BTreeMap<(u32, u64), MountedVolumeInfo> = BTreeMap::new();
    let mut disk_volumes_map: BTreeMap<u32, Vec<MountedVolumeInfo>> = BTreeMap::new();
    let mut offset_free_bytes_map: BTreeMap<(u32, u64), u64> = BTreeMap::new();
    let mut offset_volume_err_map: BTreeMap<(u32, u64), u32> = BTreeMap::new();

    let mut vol_name_buf = [0u16; 260];
    // SAFETY: vol_name_buf has 260 writable UTF-16 code units.
    let find_raw = unsafe { FindFirstVolumeW(vol_name_buf.as_mut_ptr(), vol_name_buf.len() as u32) };
    if !find_raw.is_null() && find_raw != INVALID_HANDLE_VALUE {
        let find_handle = OwnedVolumeFindHandle(find_raw);
        let mut enumerated = 0usize;

        loop {
            if enumerated >= MAX_VOLUME_ENUM_COUNT {
                break;
            }
            enumerated += 1;

            vol_name_buf[vol_name_buf.len() - 1] = 0;
            if let Some(vol_guid_root) = wide_buf_to_opt_string(&vol_name_buf) {
                let wide_vol_root = to_wide_null(&vol_guid_root);
                // SAFETY: wide_vol_root is NUL-terminated.
                let drive_type = unsafe { GetDriveTypeW(wide_vol_root.as_ptr()) };
                if drive_type == DRIVE_FIXED || drive_type == DRIVE_REMOVABLE {
                    let dev_path = vol_guid_root.trim_end_matches('\\').to_string();
                    if let Ok(handle) = open_device(&dev_path, 0) {
                        let extents = query_volume_disk_extents(handle.0).unwrap_or_default();
                        let dev_num_opt = query_storage_device_number(handle.0);

                        if !extents.is_empty() || dev_num_opt.is_some() {
                            let mount_points = query_volume_mount_points(&vol_guid_root);
                            let mut root_letters: Vec<String> = mount_points
                                .iter()
                                .filter_map(|mp| extract_root_drive_letter(mp))
                                .collect();
                            root_letters.sort();
                            root_letters.dedup();

                            let primary_letter = root_letters.first().cloned();
                            let has_drive_letter = primary_letter.is_some();
                            let display_letter = primary_letter
                                .clone()
                                .or_else(|| mount_points.first().cloned())
                                .unwrap_or_else(|| format_letterless_volume_display(&vol_guid_root));

                            let (volume_label, filesystem, vol_err) =
                                query_volume_info_with_err(&vol_guid_root);
                            let (dirty_bit, dirty_note) =
                                query_volume_dirty_bit_by_device_path(&dev_path);
                            let chkdsk_command = if dirty_bit == DirtyBitStatus::Dirty {
                                primary_letter
                                    .as_deref()
                                    .and_then(build_readonly_chkdsk_command)
                            } else {
                                None
                            };

                            let extent_count = if extents.is_empty() {
                                1u32
                            } else {
                                u32::try_from(extents.len()).unwrap_or(u32::MAX)
                            };
                            let is_spanned = extent_count > 1;
                            let initial_bitlocker = classify_bitlocker_status(
                                None,
                                filesystem.as_deref(),
                                vol_err,
                                false,
                            );

                            let vol_info = MountedVolumeInfo {
                                drive_letter: display_letter,
                                volume_label,
                                filesystem,
                                dirty_bit,
                                dirty_note,
                                chkdsk_command,
                                volume_guid: Some(vol_guid_root.clone()),
                                mount_points,
                                has_drive_letter,
                                is_spanned,
                                extent_count,
                                bitlocker_status: initial_bitlocker,
                            };

                            let (total_bytes, free_bytes) = query_volume_space(&vol_guid_root);

                            if !extents.is_empty() {
                                let mut seen_disks_for_vol = BTreeSet::new();
                                for ext in &extents {
                                    offset_volume_map
                                        .insert((ext.disk_number, ext.starting_offset), vol_info.clone());
                                    if free_bytes > 0 {
                                        offset_free_bytes_map
                                            .insert((ext.disk_number, ext.starting_offset), free_bytes);
                                    }
                                    if let Some(code) = vol_err {
                                        offset_volume_err_map
                                            .insert((ext.disk_number, ext.starting_offset), code);
                                    }
                                    if seen_disks_for_vol.insert(ext.disk_number) {
                                        for letter in &root_letters {
                                            drive_sets
                                                .entry(ext.disk_number)
                                                .or_default()
                                                .insert(letter.clone());
                                        }
                                        disk_volumes_map
                                            .entry(ext.disk_number)
                                            .or_default()
                                            .push(vol_info.clone());
                                        let contrib = if is_spanned {
                                            ext.extent_length
                                        } else if total_bytes > 0 {
                                            total_bytes
                                        } else {
                                            ext.extent_length
                                        };
                                        if contrib > 0 {
                                            capacity_map
                                                .entry(ext.disk_number)
                                                .and_modify(|sum| *sum = sum.saturating_add(contrib))
                                                .or_insert(contrib);
                                        }
                                    }
                                }
                                if let Some(dev_num) = dev_num_opt {
                                    if dev_num.PartitionNumber > 0 {
                                        partition_volume_map.insert(
                                            (dev_num.DeviceNumber, dev_num.PartitionNumber),
                                            vol_info.clone(),
                                        );
                                    }
                                }
                            } else if let Some(dev_num) = dev_num_opt {
                                for letter in &root_letters {
                                    drive_sets
                                        .entry(dev_num.DeviceNumber)
                                        .or_default()
                                        .insert(letter.clone());
                                }
                                if dev_num.PartitionNumber > 0 {
                                    partition_volume_map.insert(
                                        (dev_num.DeviceNumber, dev_num.PartitionNumber),
                                        vol_info.clone(),
                                    );
                                }
                                disk_volumes_map
                                    .entry(dev_num.DeviceNumber)
                                    .or_default()
                                    .push(vol_info);
                                if total_bytes > 0 {
                                    capacity_map
                                        .entry(dev_num.DeviceNumber)
                                        .and_modify(|sum| *sum = sum.saturating_add(total_bytes))
                                        .or_insert(total_bytes);
                                }
                            }
                        }
                    }
                }
            }

            vol_name_buf.fill(0);
            // SAFETY: find_handle.0 is an active FindFirstVolumeW search handle.
            let next_ok = unsafe {
                FindNextVolumeW(
                    find_handle.0,
                    vol_name_buf.as_mut_ptr(),
                    vol_name_buf.len() as u32,
                )
            };
            if next_ok == 0 {
                // SAFETY: immediate call after FindNextVolumeW returns 0.
                let err = unsafe { GetLastError() };
                if err == ERROR_NO_MORE_FILES {
                    break;
                }
                break;
            }
        }
    } else {
        // Fallback: legacy GetLogicalDrives scan if FindFirstVolumeW is unavailable.
        // SAFETY: GetLogicalDrives takes no parameters and returns a 26-bit drive mask.
        let mask = unsafe { GetLogicalDrives() };
        for idx in 0..26u8 {
            if mask & (1u32 << idx) == 0 {
                continue;
            }
            let letter = (b'A' + idx) as char;
            let root_path = format!("{letter}:\\");
            let wide_root = to_wide_null(&root_path);
            // SAFETY: wide_root is NUL-terminated.
            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
                continue;
            }
            let volume_path = format!(r"\\.\{letter}:");
            let Ok(handle) = open_device(&volume_path, 0) else {
                continue;
            };
            let Some(dev_num) = query_storage_device_number(handle.0) else {
                continue;
            };
            let drive_letter = format!("{letter}:");
            drive_sets
                .entry(dev_num.DeviceNumber)
                .or_default()
                .insert(drive_letter.clone());

            let (volume_label, filesystem, vol_err) = query_volume_info_with_err(&root_path);
            let (dirty_bit, dirty_note) = query_volume_dirty_bit_by_device_path(&volume_path);
            let chkdsk_command = if dirty_bit == DirtyBitStatus::Dirty {
                build_readonly_chkdsk_command(&drive_letter)
            } else {
                None
            };
            let bitlocker_status =
                classify_bitlocker_status(None, filesystem.as_deref(), vol_err, false);
            let vol_info = MountedVolumeInfo {
                drive_letter,
                volume_label,
                filesystem,
                dirty_bit,
                dirty_note,
                chkdsk_command,
                volume_guid: None,
                mount_points: vec![root_path.clone()],
                has_drive_letter: true,
                is_spanned: false,
                extent_count: 1,
                bitlocker_status,
            };
            if dev_num.PartitionNumber > 0 {
                partition_volume_map.insert(
                    (dev_num.DeviceNumber, dev_num.PartitionNumber),
                    vol_info.clone(),
                );
            }
            disk_volumes_map
                .entry(dev_num.DeviceNumber)
                .or_default()
                .push(vol_info);

            let (total_bytes, _) = query_volume_space(&root_path);
            if total_bytes > 0 {
                capacity_map
                    .entry(dev_num.DeviceNumber)
                    .and_modify(|sum| *sum = sum.saturating_add(total_bytes))
                    .or_insert(total_bytes);
            }
        }
    }

    let drive_map = drive_sets
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    LogicalDriveMaps {
        drive_map,
        capacity_map,
        partition_volume_map,
        offset_volume_map,
        disk_volumes_map,
        offset_free_bytes_map,
        offset_volume_err_map,
    }
}

/// Returns all drive letters (e.g. `["C:", "D:"]`) residing on `physical_index`.
pub(crate) fn query_drive_letters_for_physical_disk(physical_index: u32) -> Vec<String> {
    let maps = map_logical_drives_to_physical();
    maps.drive_map
        .get(&physical_index)
        .cloned()
        .unwrap_or_default()
}

/// Queries read-only physical disk attributes (`DISK_ATTRIBUTE_READ_ONLY`, `DISK_ATTRIBUTE_OFFLINE`)
/// via `IOCTL_DISK_GET_DISK_ATTRIBUTES`.
pub(crate) fn query_disk_attributes(
    handle: HANDLE,
    is_storage_spaces: bool,
    is_virtual_disk: bool,
) -> DiskAttributesInfo {
    let mut attrs = GET_DISK_ATTRIBUTES {
        Version: size_of::<GET_DISK_ATTRIBUTES>() as u32,
        Reserved1: 0,
        Attributes: 0,
    };
    let mut bytes_returned = 0u32;
    // SAFETY: attrs is valid writable memory matching GET_DISK_ATTRIBUTES size.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
            ptr::null(),
            0,
            (&mut attrs as *mut GET_DISK_ATTRIBUTES).cast::<c_void>(),
            size_of::<GET_DISK_ATTRIBUTES>() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (bytes_returned as usize) < size_of::<GET_DISK_ATTRIBUTES>() {
        return DiskAttributesInfo {
            is_read_only: false,
            is_offline: false,
            is_storage_spaces,
            is_virtual_disk,
            raw_attributes: None,
        };
    }
    DiskAttributesInfo {
        is_read_only: (attrs.Attributes & DISK_ATTR_READ_ONLY) != 0,
        is_offline: (attrs.Attributes & DISK_ATTR_OFFLINE) != 0,
        is_storage_spaces,
        is_virtual_disk,
        raw_attributes: Some(attrs.Attributes),
    }
}

/// Reads a single sector (`sector_size` in `{512, 1024, 2048, 4096}`) at a sector-aligned byte
/// `offset` from a strictly `GENERIC_READ` physical drive handle.
fn read_physical_sector_aligned(
    handle: HANDLE,
    offset: u64,
    sector_size: u32,
) -> Result<Vec<u8>, u32> {
    let Some(sz) = sanitize_sector_size(sector_size).filter(|&s| s <= 4096) else {
        return Err(ERROR_INVALID_FUNCTION);
    };
    let sz_u64 = u64::from(sz);
    if !offset.is_multiple_of(sz_u64) {
        return Err(ERROR_INVALID_FUNCTION);
    }
    let Ok(offset_i64) = i64::try_from(offset) else {
        return Err(ERROR_INVALID_FUNCTION);
    };
    let mut new_pos = 0i64;
    // SAFETY: SetFilePointerEx operates on valid handle; new_pos is valid writable i64.
    let seek_ok = unsafe { SetFilePointerEx(handle, offset_i64, &mut new_pos, FILE_BEGIN) };
    if seek_ok == 0 {
        // SAFETY: immediate call after SetFilePointerEx failure.
        return Err(unsafe { GetLastError() });
    }
    let mut buf = AlignedBuffer::new(sz as usize, sz as usize).map_err(|_| ERROR_INVALID_FUNCTION)?;
    let mut bytes_read = 0u32;
    // SAFETY: AlignedBuffer is sector-aligned writable memory matching the length passed to ReadFile.
    let read_ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_slice().as_mut_ptr(),
            buf.len() as u32,
            &mut bytes_read,
            ptr::null_mut(),
        )
    };
    if read_ok == 0 {
        // SAFETY: immediate call after ReadFile failure.
        return Err(unsafe { GetLastError() });
    }
    if (bytes_read as usize) < 512 {
        return Err(0);
    }
    Ok(buf.as_slice()[..bytes_read as usize].to_vec())
}

/// Returns raw unfiltered `DRIVE_LAYOUT_INFORMATION_EX` bytes directly from
/// `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` (used for 5-tuple hardware fingerprint & full layout audit).
pub(crate) fn query_raw_drive_layout_ex(handle: HANDLE) -> Result<Vec<u8>, u32> {
    let header_size = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let entry_size = size_of::<PARTITION_INFORMATION_EX>();
    let mut capacity_entries = 16usize;

    loop {
        let alloc_len = header_size.saturating_add(capacity_entries.saturating_mul(entry_size));
        let mut out_buf = vec![0u8; alloc_len];
        let mut bytes_returned = 0u32;
        // SAFETY: out_buf has alloc_len writable bytes.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                ptr::null(),
                0,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_buf.len() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            let valid_len = (bytes_returned as usize).min(out_buf.len());
            if valid_len < header_size {
                return Err(0);
            }
            out_buf.truncate(valid_len);
            return Ok(out_buf);
        }
        // SAFETY: immediate call after DeviceIoControl failure on same thread.
        let err = unsafe { GetLastError() };
        if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA)
            && capacity_entries < MAX_DRIVE_LAYOUT_PARTITIONS
        {
            capacity_entries =
                (capacity_entries.saturating_mul(2)).min(MAX_DRIVE_LAYOUT_PARTITIONS);
            continue;
        }
        return Err(err);
    }
}

pub(crate) fn query_access_alignment(handle: HANDLE) -> (Option<u32>, Option<u32>) {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageAccessAlignmentProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = [0u8; 256];
    let mut bytes_returned = 0u32;
    // SAFETY: input/output buffers match provided sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (bytes_returned as usize) < size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
        return (None, None);
    }
    // SAFETY: bounds checked above.
    let desc = unsafe {
        ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
    };
    (
        sanitize_sector_size(desc.BytesPerLogicalSector),
        sanitize_sector_size(desc.BytesPerPhysicalSector),
    )
}

#[allow(clippy::too_many_arguments)]
fn query_drive_layout_ex(
    layout_handle: HANDLE,
    read_handle: Option<HANDLE>,
    read_access_denied: bool,
    physical_index: u32,
    serial_number: Option<String>,
    exact_disk_length_bytes: Option<u64>,
    logical_sector_size: Option<u32>,
    physical_sector_size: Option<u32>,
    disk_attributes: DiskAttributesInfo,
    maps: &LogicalDriveMaps,
    disk_volumes: &[MountedVolumeInfo],
) -> Result<(DiskPartitionLayout, ParsedRawDriveLayout), u32> {
    let raw_bytes = query_raw_drive_layout_ex(layout_handle)?;
    let parsed = parse_raw_drive_layout_ex_bytes(&raw_bytes).ok_or(0u32)?;
    let hardware_fingerprint =
        try_build_verified_hardware_fingerprint(serial_number, exact_disk_length_bytes, &parsed);

    let effective_sector = logical_sector_size.unwrap_or(512);
    let lba1 = read_handle.and_then(|rh| {
        read_physical_sector_aligned(rh, u64::from(effective_sector), effective_sector).ok()
    });
    let is_hybrid_mbr = if let Some(rh) = read_handle {
        match read_physical_sector_aligned(rh, 0, effective_sector) {
            Ok(lba0) => detect_hybrid_mbr(&lba0, lba1.as_deref()),
            Err(_) => false,
        }
    } else {
        false
    };
    let usable_start_bytes = if parsed.table_style == PartitionTableStyle::Gpt {
        let from_lba1 = match (lba1.as_deref(), logical_sector_size, exact_disk_length_bytes) {
            (Some(hdr), Some(sec), Some(disk_len)) => {
                parse_gpt_usable_start_bytes(hdr, sec, disk_len)
            }
            _ => None,
        };
        from_lba1.or_else(|| {
            parsed.gpt_usable_start_bytes.and_then(|start| {
                exact_disk_length_bytes.map_or(Some(start), |dl| (start <= dl).then_some(start))
            })
        })
    } else {
        None
    };
    let usable_end_bytes = if parsed.table_style == PartitionTableStyle::Gpt {
        let from_lba1 = match (lba1.as_deref(), logical_sector_size, exact_disk_length_bytes) {
            (Some(hdr), Some(sec), Some(disk_len)) => {
                parse_gpt_usable_end_bytes(hdr, sec, disk_len)
            }
            _ => None,
        };
        from_lba1.or_else(|| {
            parsed.gpt_usable_end_bytes.and_then(|end| {
                exact_disk_length_bytes.map_or(Some(end), |dl| (end <= dl).then_some(end))
            })
        })
    } else {
        None
    };

    let mut volumes_updated = disk_volumes.to_vec();
    let mut partitions = Vec::new();
    let mut is_ldm_dynamic = parsed.has_ldm_partition;

    for raw_entry in &parsed.entries {
        if raw_entry.partition_length == 0 {
            continue;
        }
        let mut entry_is_ldm = false;
        let type_label = match raw_entry.partition_style {
            PartitionTableStyle::Gpt => {
                let Some((d1, d2, d3, d4)) = raw_entry.gpt_type_guid else {
                    continue;
                };
                if d1 == 0 && d2 == 0 && d3 == 0 && d4 == [0; 8] {
                    continue;
                }
                entry_is_ldm = is_gpt_ldm_type(d1, d2, d3, d4);
                classify_gpt_partition_type(d1, d2, d3, d4).to_string()
            }
            PartitionTableStyle::Mbr => {
                let Some(pty) = raw_entry.mbr_type else {
                    continue;
                };
                if pty == 0 || (is_mbr_extended_container(pty) && raw_entry.partition_number == 0) {
                    continue;
                }
                entry_is_ldm = is_mbr_ldm_type(pty);
                classify_mbr_partition_type(pty)
            }
            _ => "未识别分区".to_string(),
        };
        if entry_is_ldm {
            is_ldm_dynamic = true;
        }

        let (alignment_status, alignment_unit_bytes) =
            evaluate_partition_alignment(raw_entry.starting_offset, physical_sector_size);

        let mounted = maps
            .offset_volume_map
            .get(&(physical_index, raw_entry.starting_offset))
            .or_else(|| {
                if raw_entry.partition_number > 0 {
                    maps.partition_volume_map
                        .get(&(physical_index, raw_entry.partition_number))
                } else {
                    None
                }
            });

        let vol_err = maps
            .offset_volume_err_map
            .get(&(physical_index, raw_entry.starting_offset))
            .copied();

        let raw_boot_sector = read_handle.and_then(|rh| {
            read_physical_sector_aligned(rh, raw_entry.starting_offset, effective_sector).ok()
        });
        let bitlocker_status = classify_bitlocker_status(
            raw_boot_sector.as_deref(),
            mounted.and_then(|v| v.filesystem.as_deref()),
            vol_err,
            read_access_denied,
        );

        if let Some(m) = mounted {
            for v in &mut volumes_updated {
                let matched_guid = m.volume_guid.is_some() && v.volume_guid == m.volume_guid;
                let matched_letter =
                    m.has_drive_letter && v.has_drive_letter && v.drive_letter == m.drive_letter;
                if matched_guid || matched_letter {
                    v.bitlocker_status = bitlocker_status;
                }
            }
        }

        let (
            drive_letter,
            volume_label,
            filesystem,
            dirty_bit,
            dirty_note,
            chkdsk_command,
            volume_guid,
            mount_points,
            is_spanned,
        ) = match mounted {
            Some(vol) => (
                if vol.has_drive_letter {
                    Some(vol.drive_letter.clone())
                } else {
                    None
                },
                vol.volume_label.clone(),
                vol.filesystem.clone(),
                vol.dirty_bit,
                vol.dirty_note.clone(),
                vol.chkdsk_command.clone(),
                vol.volume_guid.clone(),
                vol.mount_points.clone(),
                vol.is_spanned,
            ),
            None => (
                None,
                None,
                None,
                DirtyBitStatus::Unknown,
                None,
                None,
                None,
                Vec::new(),
                false,
            ),
        };

        partitions.push(DiskPartitionEntry {
            partition_number: raw_entry.partition_number,
            starting_offset: raw_entry.starting_offset,
            size_bytes: raw_entry.partition_length,
            type_label,
            drive_letter,
            volume_label,
            filesystem,
            alignment_status,
            alignment_unit_bytes,
            dirty_bit,
            dirty_note,
            chkdsk_command,
            volume_guid,
            mount_points,
            is_spanned,
            bitlocker_status,
            is_ldm_dynamic: entry_is_ldm,
            mbr_type: raw_entry.mbr_type,
            mbr_boot_indicator: raw_entry.mbr_boot_indicator,
            gpt_type_guid: raw_entry
                .gpt_type_guid
                .map(|(d1, d2, d3, d4)| format_guid_rfc4122(d1, d2, d3, d4)),
            gpt_attributes: raw_entry.gpt_attributes,
        });
    }

    let has_spanned_volume = volumes_updated.iter().any(|v| v.is_spanned)
        || partitions.iter().any(|p| p.is_spanned);

    let status_note = hardware_fingerprint.is_none().then(|| {
        "无法通过精确 Win32 IOCTL 获取磁盘总字节数（或长度小于分区末尾），已暂停生成 5 元组硬件指纹；请以管理员身份运行后重新体检。".to_string()
    });

    let layout = DiskPartitionLayout {
        status: PartitionLayoutStatus::Available,
        table_style: parsed.table_style,
        logical_sector_size,
        physical_sector_size,
        alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
        status_note,
        partitions,
        volumes: volumes_updated,
        is_hybrid_mbr,
        is_ldm_dynamic,
        has_spanned_volume,
        disk_attributes,
        hardware_fingerprint,
        usable_start_bytes,
        usable_end_bytes,
    };

    Ok((layout, parsed))
}

fn read_ascii_at(buf: &[u8], offset: u32) -> Option<String> {
    let start = offset as usize;
    if start == 0 || start >= buf.len() {
        return None;
    }
    let slice = &buf[start..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

#[allow(non_upper_case_globals)]
fn map_bus_type(bus: i32) -> (&'static str, DiskProtocol, bool) {
    match bus {
        BusTypeNvme => ("NVMe", DiskProtocol::Nvme, false),
        BusTypeSata => ("SATA", DiskProtocol::Sata, false),
        BusTypeAta | BusTypeAtapi => ("ATA", DiskProtocol::Sata, false),
        BusTypeUsb => ("USB", DiskProtocol::Usb, false),
        BusTypeSpaces => ("Storage Spaces", DiskProtocol::Virtual, true),
        BusTypeVirtual | BusTypeFileBackedVirtual => ("Virtual", DiskProtocol::Virtual, false),
        BusTypeRAID => ("RAID", DiskProtocol::Unknown, false),
        BusTypeScsi => ("SCSI", DiskProtocol::Unknown, false),
        BusTypeSas => ("SAS", DiskProtocol::Unknown, false),
        BusTypeSd | BusTypeMmc => ("SD/MMC", DiskProtocol::Virtual, false),
        _ => ("Unknown", DiskProtocol::Unknown, false),
    }
}

fn combine_model(vendor: Option<String>, product: Option<String>) -> String {
    match (vendor, product) {
        (Some(v), Some(p)) => {
            if p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) {
                p
            } else {
                format!("{v} {p}")
            }
        }
        (None, Some(p)) => p,
        (Some(v), None) => v,
        (None, None) => "未知物理硬盘".to_string(),
    }
}

fn query_device_descriptor(handle: HANDLE) -> Result<DeviceDescriptorInfo, u32> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = vec![0u8; 4096];
    let mut bytes_returned = 0u32;

    // SAFETY: input/output buffers are valid and sizes match actual allocations.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: immediate call after DeviceIoControl failure.
        return Err(unsafe { GetLastError() });
    }

    let valid_len = (bytes_returned as usize).min(out_buf.len());
    if valid_len < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return Err(0);
    }

    // SAFETY: valid_len >= size_of::<STORAGE_DEVICE_DESCRIPTOR>().
    let desc = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    let valid = &out_buf[..valid_len];

    let vendor = read_ascii_at(valid, desc.VendorIdOffset);
    let product = read_ascii_at(valid, desc.ProductIdOffset);
    let firmware_version = read_ascii_at(valid, desc.ProductRevisionOffset);
    let serial_number = read_ascii_at(valid, desc.SerialNumberOffset);
    let (bus_label, protocol, is_storage_spaces) = map_bus_type(desc.BusType);
    let is_virtual_disk = desc.BusType == BusTypeVirtual || desc.BusType == BusTypeFileBackedVirtual;

    Ok(DeviceDescriptorInfo {
        model: combine_model(vendor, product),
        serial_number,
        firmware_version,
        bus_type: bus_label.to_string(),
        protocol,
        is_storage_spaces,
        is_virtual_disk,
    })
}

pub(crate) fn query_disk_capacity(handle: HANDLE) -> Result<u64, u32> {
    let mut length_info = GET_LENGTH_INFORMATION { Length: 0 };
    let mut bytes_returned = 0u32;
    // SAFETY: output pointer and byte size match GET_LENGTH_INFORMATION.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            ptr::null(),
            0,
            (&mut length_info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: immediate call after DeviceIoControl failure.
        return Err(unsafe { GetLastError() });
    }
    Ok(u64::try_from(length_info.Length).unwrap_or(0))
}

pub(crate) fn query_drive_geometry_fallback(handle: HANDLE) -> Option<(u64, Option<u32>)> {
    // Use a byte buffer sized generously for variable-length trailing Data in DISK_GEOMETRY_EX.
    let mut out_buf = [0u8; 256];
    let mut bytes_returned = 0u32;
    // SAFETY: out_buf is valid writable memory matching the length passed to DeviceIoControl.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            ptr::null(),
            0,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (bytes_returned as usize) < size_of::<DISK_GEOMETRY_EX>() {
        return None;
    }
    // SAFETY: bytes_returned >= size_of::<DISK_GEOMETRY_EX>() and out_buf holds at least 256 bytes.
    let geom = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<DISK_GEOMETRY_EX>()) };
    let disk_size = u64::try_from(geom.DiskSize).unwrap_or(0);
    let sector_size = sanitize_sector_size(geom.Geometry.BytesPerSector);
    Some((disk_size, sector_size))
}

/// Resolves authoritative exact disk byte length and fallback logical sector size using
/// Win32 IOCTLs ONLY (never mounted-volume sum or CHS product):
/// 1. `IOCTL_DISK_GET_LENGTH_INFO` on `read_handle` (when available),
/// 2. `IOCTL_DISK_GET_LENGTH_INFO` on `meta_handle`,
/// 3. `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX.DiskSize` (`FILE_ANY_ACCESS`, exact u64).
pub(crate) fn query_exact_disk_length_and_sector(
    read_handle: Option<HANDLE>,
    meta_handle: HANDLE,
) -> (Option<u64>, Option<u32>) {
    let layout_handle = read_handle.unwrap_or(meta_handle);
    let length_from_read = read_handle
        .and_then(|h| query_disk_capacity(h).ok())
        .filter(|&c| c > 0);
    let length_from_meta = if length_from_read.is_none() {
        query_disk_capacity(meta_handle).ok().filter(|&c| c > 0)
    } else {
        None
    };
    let geom_fallback = if length_from_read.is_none() && length_from_meta.is_none() {
        query_drive_geometry_fallback(layout_handle)
    } else {
        None
    };
    let exact_len = length_from_read
        .or(length_from_meta)
        .or_else(|| geom_fallback.map(|(sz, _)| sz).filter(|&c| c > 0));
    let fallback_sector = geom_fallback.and_then(|(_, s)| s);
    (exact_len, fallback_sector)
}

fn query_nvme_health_log(handle: HANDLE) -> Result<[u8; NVME_HEALTH_LOG_LEN], u32> {
    let attempts = [
        (StorageAdapterProtocolSpecificProperty, 0xFFFF_FFFFu32),
        (StorageAdapterProtocolSpecificProperty, 0u32),
        (StorageDeviceProtocolSpecificProperty, 0xFFFF_FFFFu32),
        (StorageDeviceProtocolSpecificProperty, 0u32),
    ];

    let mut last_err = 0u32;
    for (property_id, namespace_id) in attempts {
        let query = NvmeLogQueryBuffer {
            property_id,
            query_type: PropertyStandardQuery,
            protocol_specific: STORAGE_PROTOCOL_SPECIFIC_DATA {
                ProtocolType: ProtocolTypeNvme,
                DataType: NVMeDataTypeLogPage as u32,
                ProtocolDataRequestValue: NVME_LOG_PAGE_HEALTH_INFO,
                ProtocolDataRequestSubValue: namespace_id,
                ProtocolDataOffset: size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>() as u32,
                ProtocolDataLength: NVME_HEALTH_LOG_LEN as u32,
                FixedProtocolReturnData: 0,
                ProtocolDataRequestSubValue2: 0,
                ProtocolDataRequestSubValue3: 0,
                ProtocolDataRequestSubValue4: 0,
            },
            data: [0u8; NVME_HEALTH_LOG_LEN],
        };

        let mut out_buf = vec![0u8; 4096];
        let mut bytes_returned = 0u32;

        // SAFETY: query and out_buf are valid aligned buffers with exact byte sizes.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const NvmeLogQueryBuffer).cast::<c_void>(),
                size_of::<NvmeLogQueryBuffer>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_buf.len() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after DeviceIoControl failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return Err(ERROR_ACCESS_DENIED);
            }
            last_err = err;
            continue;
        }

        let valid_len = (bytes_returned as usize).min(out_buf.len());
        if valid_len < size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() {
            continue;
        }

        // SAFETY: valid_len >= size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>().
        let desc = unsafe {
            ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>())
        };
        let rel_offset = desc.ProtocolSpecificData.ProtocolDataOffset as usize;
        let data_len = desc.ProtocolSpecificData.ProtocolDataLength as usize;
        let Some(data_offset) =
            offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData).checked_add(rel_offset)
        else {
            continue;
        };
        let Some(data_end) = data_offset.checked_add(NVME_HEALTH_LOG_LEN) else {
            continue;
        };
        if data_len < NVME_HEALTH_LOG_LEN || data_end > valid_len {
            continue;
        }

        let mut page = [0u8; NVME_HEALTH_LOG_LEN];
        page.copy_from_slice(&out_buf[data_offset..data_end]);
        return Ok(page);
    }

    Err(last_err)
}

fn query_ata_smart_attributes(
    handle: HANDLE,
    drive_index: u8,
) -> Result<[u8; ATA_SMART_DATA_LEN], u32> {
    let mut in_params: SENDCMDINPARAMS = unsafe { std::mem::zeroed() };
    in_params.cBufferSize = READ_ATTRIBUTE_BUFFER_SIZE;
    in_params.irDriveRegs.bFeaturesReg = READ_ATTRIBUTES as u8;
    in_params.irDriveRegs.bSectorCountReg = 1;
    in_params.irDriveRegs.bSectorNumberReg = 1;
    in_params.irDriveRegs.bCylLowReg = SMART_CYL_LOW as u8;
    in_params.irDriveRegs.bCylHighReg = SMART_CYL_HI as u8;
    in_params.irDriveRegs.bDriveHeadReg = 0xA0 | ((drive_index & 1) << 4);
    in_params.irDriveRegs.bCommandReg = SMART_CMD as u8;
    in_params.bDriveNumber = drive_index;

    let in_size = size_of::<SENDCMDINPARAMS>().saturating_sub(1);
    let header_len = size_of::<SENDCMDOUTPARAMS>().saturating_sub(1);
    let out_len = header_len + ATA_SMART_DATA_LEN;
    let mut out_buf = vec![0u8; out_len];
    let mut bytes_returned = 0u32;

    // SAFETY: Strictly read-only SMART READ_ATTRIBUTES (0xD0) command; buffers are sized exactly.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            SMART_RCV_DRIVE_DATA,
            (&in_params as *const SENDCMDINPARAMS).cast::<c_void>(),
            in_size as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: immediate call after DeviceIoControl failure.
        return Err(unsafe { GetLastError() });
    }

    let valid_len = (bytes_returned as usize).min(out_buf.len());
    if valid_len < out_len {
        return Err(0);
    }

    // SAFETY: valid_len >= size_of::<SENDCMDOUTPARAMS>() because ATA_SMART_DATA_LEN >= 1.
    let out_header = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<SENDCMDOUTPARAMS>()) };
    if out_header.DriverStatus.bDriverError != 0 {
        return Err(u32::from(out_header.DriverStatus.bDriverError));
    }

    let mut page = [0u8; ATA_SMART_DATA_LEN];
    page.copy_from_slice(&out_buf[header_len..header_len + ATA_SMART_DATA_LEN]);
    Ok(page)
}

fn try_probe_nvme(handle: HANDLE) -> (Option<ParsedSmartPayload>, bool) {
    match query_nvme_health_log(handle) {
        Ok(raw) => match parse_nvme_health_log(&raw) {
            Ok(data) => (Some(ParsedSmartPayload::Nvme(data)), false),
            Err(_) => (None, false),
        },
        Err(ERROR_ACCESS_DENIED) => (None, true),
        Err(_) => (None, false),
    }
}

fn try_probe_ata(device_path: &str, physical_index: u32) -> (Option<ParsedSmartPayload>, bool) {
    // Win32 I/O manager requires GENERIC_READ | GENERIC_WRITE handle bits for SMART_RCV_DRIVE_DATA,
    // though the command issued is strictly read-only READ_ATTRIBUTES (0xD0).
    let rw_handle = match open_device(device_path, GENERIC_READ | GENERIC_WRITE) {
        Ok(h) => h,
        Err(ERROR_ACCESS_DENIED) => return (None, true),
        Err(_) => return (None, false),
    };
    let drive_idx = u8::try_from(physical_index).unwrap_or(0);
    match query_ata_smart_attributes(rw_handle.0, drive_idx) {
        Ok(raw) => match parse_ata_smart_attributes(&raw) {
            Ok(data) => (Some(ParsedSmartPayload::Ata(data)), false),
            Err(_) => (None, false),
        },
        Err(ERROR_ACCESS_DENIED) => (None, true),
        Err(_) => (None, false),
    }
}

fn resolve_nvme_probe_payload(
    res: Option<ParsedSmartPayload>,
    probe_denied: bool,
    read_access_denied: bool,
) -> ParsedSmartPayload {
    if let Some(p) = res {
        return p;
    }
    let requires_elevation = probe_denied || read_access_denied;
    ParsedSmartPayload::Unavailable {
        requires_elevation,
        reason: Some(if requires_elevation {
            "读取 NVMe S.M.A.R.T. 健康日志需管理员权限".to_string()
        } else {
            "该 NVMe 设备未返回有效的健康日志页".to_string()
        }),
    }
}

fn resolve_unknown_probe_fallback(
    nvme_denied: bool,
    ata_denied: bool,
    read_access_denied: bool,
) -> ParsedSmartPayload {
    if nvme_denied || ata_denied || read_access_denied {
        ParsedSmartPayload::Unavailable {
            requires_elevation: true,
            reason: Some(
                "需以管理员身份运行 RepoSlim 探测该存储控制器的 S.M.A.R.T. 数据".to_string(),
            ),
        }
    } else {
        ParsedSmartPayload::Unavailable {
            requires_elevation: false,
            reason: Some("该总线/控制器不支持或未透传原生 S.M.A.R.T. 数据".to_string()),
        }
    }
}

fn build_entry(
    physical_index: u32,
    device_path: String,
    descriptor: DeviceDescriptorInfo,
    capacity_bytes: u64,
    drive_letters: Vec<String>,
    payload: ParsedSmartPayload,
    partition_layout: DiskPartitionLayout,
) -> DiskSmartEntry {
    let eval = evaluate_disk_health(&payload);
    let (nvme_data, ata_data) = match payload {
        ParsedSmartPayload::Nvme(n) => (Some(n), None),
        ParsedSmartPayload::Ata(a) => (None, Some(a)),
        ParsedSmartPayload::Unavailable { .. } => (None, None),
    };
    DiskSmartEntry {
        id: format!("physical-drive-{physical_index}"),
        device_path,
        physical_index,
        model: descriptor.model,
        serial_number: descriptor.serial_number,
        firmware_version: descriptor.firmware_version,
        bus_type: descriptor.bus_type,
        protocol: descriptor.protocol,
        capacity_bytes,
        drive_letters,
        status: eval.status,
        health_percent: eval.health_percent,
        temperature_celsius: eval.temperature_celsius,
        power_on_hours: eval.power_on_hours,
        power_cycles: eval.power_cycles,
        total_bytes_read: eval.total_bytes_read,
        total_bytes_written: eval.total_bytes_written,
        media_errors: eval.media_errors,
        unsafe_shutdowns: eval.unsafe_shutdowns,
        bad_sectors: eval.bad_sectors,
        warnings: eval.warnings,
        status_note: eval.status_note,
        nvme_data,
        ata_data,
        partition_layout,
    }
}

pub fn scan_physical_disks_smart() -> DiskSmartReport {
    let maps = map_logical_drives_to_physical();

    let mut candidates = BTreeSet::new();
    for idx in 0..MAX_PHYSICAL_DRIVE_PROBE {
        candidates.insert(idx);
    }
    for &idx in maps.drive_map.keys() {
        if idx <= MAX_PHYSICAL_DRIVE_INDEX {
            candidates.insert(idx);
        }
    }
    for &idx in maps.disk_volumes_map.keys() {
        if idx <= MAX_PHYSICAL_DRIVE_INDEX {
            candidates.insert(idx);
        }
    }

    let mut disks = Vec::new();
    for idx in candidates {
        let device_path = format!(r"\\.\PhysicalDrive{idx}");
        let drive_letters = maps.drive_map.get(&idx).cloned().unwrap_or_default();
        let fallback_capacity = maps.capacity_map.get(&idx).copied().unwrap_or(0);
        let disk_volumes = maps.disk_volumes_map.get(&idx).cloned().unwrap_or_default();

        let meta_handle = match open_device(&device_path, 0) {
            Ok(h) => h,
            Err(ERROR_FILE_NOT_FOUND) | Err(ERROR_PATH_NOT_FOUND) => continue,
            Err(ERROR_ACCESS_DENIED) => {
                disks.push(build_entry(
                    idx,
                    device_path,
                    DeviceDescriptorInfo {
                        model: format!("物理硬盘 {idx}"),
                        serial_number: None,
                        firmware_version: None,
                        bus_type: "Unknown".to_string(),
                        protocol: DiskProtocol::Unknown,
                        is_storage_spaces: false,
                        is_virtual_disk: false,
                    },
                    fallback_capacity,
                    drive_letters,
                    ParsedSmartPayload::Unavailable {
                        requires_elevation: true,
                        reason: Some("当前非管理员权限，无法打开该物理硬盘读取基础信息与 S.M.A.R.T. 数据".to_string()),
                    },
                    DiskPartitionLayout::requires_elevation(None, None, disk_volumes),
                ));
                continue;
            }
            Err(_) => continue,
        };

        let descriptor = query_device_descriptor(meta_handle.0).unwrap_or(DeviceDescriptorInfo {
            model: format!("物理硬盘 {idx}"),
            serial_number: None,
            firmware_version: None,
            bus_type: "Unknown".to_string(),
            protocol: DiskProtocol::Unknown,
            is_storage_spaces: false,
            is_virtual_disk: false,
        });

        let (read_handle, read_access_denied) = match open_device(&device_path, GENERIC_READ) {
            Ok(h) => (Some(h), false),
            Err(ERROR_ACCESS_DENIED) => (None, true),
            Err(_) => (None, false),
        };
        let layout_handle = read_handle.as_ref().map_or(meta_handle.0, |h| h.0);
        let (exact_disk_length_bytes, geom_sector) =
            query_exact_disk_length_and_sector(read_handle.as_ref().map(|h| h.0), meta_handle.0);
        let capacity_bytes = exact_disk_length_bytes.unwrap_or(fallback_capacity);

        let (mut logical_sector_size, physical_sector_size) = query_access_alignment(meta_handle.0);
        if logical_sector_size.is_none() {
            logical_sector_size =
                geom_sector.or_else(|| query_drive_geometry_fallback(layout_handle).and_then(|(_, s)| s));
        }
        let disk_attributes = query_disk_attributes(
            layout_handle,
            descriptor.is_storage_spaces,
            descriptor.is_virtual_disk,
        );
        let partition_layout = match query_drive_layout_ex(
            layout_handle,
            read_handle.as_ref().map(|h| h.0),
            read_access_denied,
            idx,
            descriptor.serial_number.clone(),
            exact_disk_length_bytes,
            logical_sector_size,
            physical_sector_size,
            disk_attributes.clone(),
            &maps,
            &disk_volumes,
        ) {
            Ok((layout, _raw_parsed)) => layout,
            Err(err) => {
                let effective_err = if read_access_denied && err != ERROR_ACCESS_DENIED {
                    ERROR_ACCESS_DENIED
                } else {
                    err
                };
                let mut fallback = classify_layout_error(
                    effective_err,
                    logical_sector_size,
                    physical_sector_size,
                    disk_volumes,
                );
                fallback.disk_attributes = disk_attributes;
                fallback
            }
        };

        let mut resolved_protocol = descriptor.protocol;
        let payload = match descriptor.protocol {
            DiskProtocol::Nvme => {
                let probe_handle = read_handle.as_ref().map_or(meta_handle.0, |h| h.0);
                let (res, denied) = try_probe_nvme(probe_handle);
                resolve_nvme_probe_payload(res, denied, read_access_denied)
            }
            DiskProtocol::Sata => {
                let (res, denied) = try_probe_ata(&device_path, idx);
                if let Some(p) = res {
                    p
                } else {
                    ParsedSmartPayload::Unavailable {
                        requires_elevation: denied,
                        reason: Some(if denied {
                            "读取 SATA/ATA S.M.A.R.T. 属性表需管理员权限".to_string()
                        } else {
                            "该 SATA/ATA 设备未返回有效的 S.M.A.R.T. 属性表".to_string()
                        }),
                    }
                }
            }
            DiskProtocol::Usb => ParsedSmartPayload::Unavailable {
                requires_elevation: false,
                reason: Some("USB 外置设备/桥接芯片通常不支持透传原生 S.M.A.R.T. 数据".to_string()),
            },
            DiskProtocol::Virtual => ParsedSmartPayload::Unavailable {
                requires_elevation: false,
                reason: Some("虚拟磁盘或存储空间不支持原生 S.M.A.R.T. 体检".to_string()),
            },
            DiskProtocol::Unknown => {
                let probe_handle = read_handle.as_ref().map_or(meta_handle.0, |h| h.0);
                let (nvme_res, nvme_denied) = try_probe_nvme(probe_handle);
                if let Some(p) = nvme_res {
                    resolved_protocol = DiskProtocol::Nvme;
                    p
                } else {
                    let (ata_res, ata_denied) = try_probe_ata(&device_path, idx);
                    if let Some(p) = ata_res {
                        resolved_protocol = DiskProtocol::Sata;
                        p
                    } else {
                        resolve_unknown_probe_fallback(nvme_denied, ata_denied, read_access_denied)
                    }
                }
            }
        };

        disks.push(build_entry(
            idx,
            device_path,
            DeviceDescriptorInfo {
                protocol: resolved_protocol,
                ..descriptor
            },
            capacity_bytes,
            drive_letters,
            payload,
            partition_layout,
        ));
    }

    let requires_elevation_hint = disks
        .iter()
        .any(|d| d.status == DiskHealthStatus::RequiresElevation);

    DiskSmartReport {
        supported: true,
        disks,
        requires_elevation_hint,
        scanned_at_ms: current_unix_ms(),
    }
}

/// Read-only physical disk snapshot collected for `mbr2gpt` compliance inspection.
pub(crate) struct PhysicalDiskAuditSnapshot {
    pub(crate) physical_index: u32,
    pub(crate) disk_model: String,
    pub(crate) disk_length_bytes: u64,
    pub(crate) logical_sector_size: Option<u32>,
    pub(crate) physical_sector_size: Option<u32>,
    pub(crate) layout: DiskPartitionLayout,
    pub(crate) raw_layout: Option<ParsedRawDriveLayout>,
    pub(crate) partition_free_bytes: BTreeMap<u64, u64>,
    pub(crate) requires_elevation: bool,
    pub(crate) hardware_fingerprint: Option<DiskHardwareFingerprint>,
}

/// Strictly read-only collector for `audit_mbr2gpt_compliance`.
pub(crate) fn collect_physical_disk_audit_snapshot(
    physical_index: u32,
) -> Result<PhysicalDiskAuditSnapshot, String> {
    if physical_index > MAX_PHYSICAL_DRIVE_INDEX {
        return Err(format!("物理硬盘索引超出允许范围: {physical_index}"));
    }
    let maps = map_logical_drives_to_physical();
    let device_path = format!(r"\\.\PhysicalDrive{physical_index}");
    let fallback_capacity = maps.capacity_map.get(&physical_index).copied().unwrap_or(0);
    let disk_volumes = maps
        .disk_volumes_map
        .get(&physical_index)
        .cloned()
        .unwrap_or_default();

    let meta_handle = match open_device(&device_path, 0) {
        Ok(h) => h,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
            return Err(format!("未找到物理硬盘 PhysicalDrive{physical_index}"));
        }
        Err(ERROR_ACCESS_DENIED) => {
            return Ok(PhysicalDiskAuditSnapshot {
                physical_index,
                disk_model: format!("物理硬盘 {physical_index}"),
                disk_length_bytes: fallback_capacity,
                logical_sector_size: None,
                physical_sector_size: None,
                layout: DiskPartitionLayout::requires_elevation(None, None, disk_volumes),
                raw_layout: None,
                partition_free_bytes: BTreeMap::new(),
                requires_elevation: true,
                hardware_fingerprint: None,
            });
        }
        Err(code) => {
            return Err(format!(
                "无法打开物理硬盘 PhysicalDrive{physical_index}（Win32 错误码 {code}）"
            ));
        }
    };

    let descriptor = query_device_descriptor(meta_handle.0).unwrap_or(DeviceDescriptorInfo {
        model: format!("物理硬盘 {physical_index}"),
        serial_number: None,
        firmware_version: None,
        bus_type: "Unknown".to_string(),
        protocol: DiskProtocol::Unknown,
        is_storage_spaces: false,
        is_virtual_disk: false,
    });

    let (read_handle, read_access_denied) = match open_device(&device_path, GENERIC_READ) {
        Ok(h) => (Some(h), false),
        Err(ERROR_ACCESS_DENIED) => (None, true),
        Err(_) => (None, false),
    };
    let layout_handle = read_handle.as_ref().map_or(meta_handle.0, |h| h.0);

    let (mut logical_sector_size, physical_sector_size) = query_access_alignment(meta_handle.0);
    let (exact_disk_length_bytes, geom_sector) =
        query_exact_disk_length_and_sector(read_handle.as_ref().map(|h| h.0), meta_handle.0);
    if logical_sector_size.is_none() {
        logical_sector_size =
            geom_sector.or_else(|| query_drive_geometry_fallback(layout_handle).and_then(|(_, s)| s));
    }
    let capacity_bytes = exact_disk_length_bytes.unwrap_or(fallback_capacity);

    let disk_attributes = query_disk_attributes(
        layout_handle,
        descriptor.is_storage_spaces,
        descriptor.is_virtual_disk,
    );
    let partition_free_bytes: BTreeMap<u64, u64> = maps
        .offset_free_bytes_map
        .iter()
        .filter_map(|(&(d, off), &free)| (d == physical_index).then_some((off, free)))
        .collect();

    match query_drive_layout_ex(
        layout_handle,
        read_handle.as_ref().map(|h| h.0),
        read_access_denied,
        physical_index,
        descriptor.serial_number.clone(),
        exact_disk_length_bytes,
        logical_sector_size,
        physical_sector_size,
        disk_attributes.clone(),
        &maps,
        &disk_volumes,
    ) {
        Ok((layout, raw_layout)) => {
            let fp = layout.hardware_fingerprint.clone();
            Ok(PhysicalDiskAuditSnapshot {
                physical_index,
                disk_model: descriptor.model,
                disk_length_bytes: capacity_bytes,
                logical_sector_size,
                physical_sector_size,
                layout,
                raw_layout: Some(raw_layout),
                partition_free_bytes,
                requires_elevation: false,
                hardware_fingerprint: fp,
            })
        }
        Err(err) => {
            let effective_err = if read_access_denied && err != ERROR_ACCESS_DENIED {
                ERROR_ACCESS_DENIED
            } else {
                err
            };
            let mut fallback = classify_layout_error(
                effective_err,
                logical_sector_size,
                physical_sector_size,
                disk_volumes,
            );
            fallback.disk_attributes = disk_attributes;
            Ok(PhysicalDiskAuditSnapshot {
                physical_index,
                disk_model: descriptor.model,
                disk_length_bytes: capacity_bytes,
                logical_sector_size,
                physical_sector_size,
                layout: fallback,
                raw_layout: None,
                partition_free_bytes,
                requires_elevation: effective_err == ERROR_ACCESS_DENIED,
                hardware_fingerprint: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_struct_layouts_match_windows_abi_assumptions() {
        // DRIVE_LAYOUT_INFORMATION_EX / PARTITION_INFORMATION_EX invariants used by
        // pure-Rust `parse_raw_drive_layout_ex_bytes`.
        assert_eq!(offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionStyle), 0);
        assert_eq!(offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionCount), 4);
        assert_eq!(offset_of!(DRIVE_LAYOUT_INFORMATION_EX, Anonymous), 8);
        assert_eq!(offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry), 48);
        assert_eq!(size_of::<PARTITION_INFORMATION_EX>(), 144);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionStyle), 0);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, StartingOffset), 8);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionLength), 16);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionNumber), 24);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, Anonymous), 32);

        // VOLUME_DISK_EXTENTS & DISK_EXTENT alignment invariants.
        assert_eq!(offset_of!(VOLUME_DISK_EXTENTS, NumberOfDiskExtents), 0);
        assert_eq!(offset_of!(VOLUME_DISK_EXTENTS, Extents), 8);
        assert_eq!(size_of::<DISK_EXTENT>(), 24);
        assert_eq!(offset_of!(DISK_EXTENT, DiskNumber), 0);
        assert_eq!(offset_of!(DISK_EXTENT, StartingOffset), 8);
        assert_eq!(offset_of!(DISK_EXTENT, ExtentLength), 16);

        // GET_DISK_ATTRIBUTES invariants.
        assert_eq!(size_of::<GET_DISK_ATTRIBUTES>(), 16);
        assert_eq!(offset_of!(GET_DISK_ATTRIBUTES, Version), 0);
        assert_eq!(offset_of!(GET_DISK_ATTRIBUTES, Attributes), 8);

        // Exact disk length IOCTL ABI invariants.
        assert_eq!(size_of::<GET_LENGTH_INFORMATION>(), 8);
        assert_eq!(offset_of!(DISK_GEOMETRY_EX, DiskSize), 24);
    }

    #[test]
    fn nvme_probe_preserves_read_access_denied_as_requires_elevation() {
        // When GENERIC_READ failed with ERROR_ACCESS_DENIED and fallback access=0 probe
        // returned a non-5 error, status must still be RequiresElevation rather than Unsupported.
        let denied_payload = resolve_nvme_probe_payload(None, false, true);
        let eval = evaluate_disk_health(&denied_payload);
        assert_eq!(eval.status, DiskHealthStatus::RequiresElevation);

        let unsupported_payload = resolve_nvme_probe_payload(None, false, false);
        assert_eq!(
            evaluate_disk_health(&unsupported_payload).status,
            DiskHealthStatus::Unsupported
        );

        // If the access=0 probe still yielded a valid NVMe health log, preserve it.
        let mut raw = [0u8; NVME_HEALTH_LOG_LEN];
        raw[1..3].copy_from_slice(&310u16.to_le_bytes());
        raw[3] = 100;
        raw[4] = 10;
        raw[5] = 2;
        let parsed = parse_nvme_health_log(&raw).expect("valid synthetic NVMe log");
        let ok_payload = resolve_nvme_probe_payload(Some(ParsedSmartPayload::Nvme(parsed)), false, true);
        assert_eq!(evaluate_disk_health(&ok_payload).status, DiskHealthStatus::Healthy);
    }

    #[test]
    fn unknown_protocol_fallback_preserves_read_access_denied_as_requires_elevation() {
        let denied = resolve_unknown_probe_fallback(false, false, true);
        assert_eq!(
            evaluate_disk_health(&denied).status,
            DiskHealthStatus::RequiresElevation
        );

        let unsupported = resolve_unknown_probe_fallback(false, false, false);
        assert_eq!(
            evaluate_disk_health(&unsupported).status,
            DiskHealthStatus::Unsupported
        );
    }
}
