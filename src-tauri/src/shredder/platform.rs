//! OS abstraction for handle-based file verification (no TOCTOU), exclusive opening,
//! volume identity/free-space queries, SSD vs HDD seek-penalty probing, and worker guards.
//!
//! Both `#[cfg(windows)]` and `#[cfg(not(windows))]` expose identical signatures so engine
//! code stays platform-agnostic with zero unused warnings on either OS.

use super::{DiskMediaKind, ShredFileBlockReason};

/// Normalized file attributes obtained without following symlinks/reparse points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformFileInfo {
    pub size_bytes: u64,
    pub link_count: u32,
    pub is_dir: bool,
    pub is_reparse_or_symlink: bool,
    pub is_regular_file: bool,
    pub is_cloud_placeholder: bool,
    pub is_sparse: bool,
    pub is_system: bool,
    pub is_read_only: bool,
    pub is_compressed_or_encrypted: bool,
}

impl PlatformFileInfo {
    /// Checks fatal file-level safety rules (reparse, dir, non-regular, hardlink, cloud, sparse, system).
    pub fn check_blocking_reason(&self) -> Option<(ShredFileBlockReason, String)> {
        if self.is_reparse_or_symlink {
            return Some((
                ShredFileBlockReason::ReparseOrSymlink,
                "目标是符号链接或重解析点，禁止粉碎".to_string(),
            ));
        }
        if self.is_dir {
            return Some((
                ShredFileBlockReason::NotRegularFile,
                "目标是目录，文件粉碎仅支持普通文件".to_string(),
            ));
        }
        if !self.is_regular_file {
            return Some((
                ShredFileBlockReason::NotRegularFile,
                "目标不是普通文件".to_string(),
            ));
        }
        if self.link_count > 1 {
            return Some((
                ShredFileBlockReason::HardlinkDetected,
                format!(
                    "检测到 {} 个硬链接（常见于 WinSxS / pnpm / Git 对象），就地覆写会毁坏其他路径下的正常文件，已拒绝",
                    self.link_count
                ),
            ));
        }
        if self.is_cloud_placeholder {
            return Some((
                ShredFileBlockReason::CloudPlaceholder,
                "检测到云端占位文件（如 OneDrive 按需文件），禁止打开覆写以免触发拉取或同步损坏".to_string(),
            ));
        }
        if self.is_sparse {
            return Some((
                ShredFileBlockReason::SparseFile,
                "检测到稀疏文件，按逻辑大小覆写可能导致磁盘空间骤增，已拒绝".to_string(),
            ));
        }
        if self.is_system {
            return Some((
                ShredFileBlockReason::SystemAttribute,
                "检测到系统属性文件（FILE_ATTRIBUTE_SYSTEM），已拒绝".to_string(),
            ));
        }
        None
    }
}

/// Platform-independent identifier for a mounted filesystem volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeIdentity {
    pub id: u64,
}

/// Raw eligible/ineligible volume snapshot before applying reserve policy math.
#[derive(Debug, Clone)]
pub struct RawVolumeCandidate {
    pub volume_root: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_system_drive: bool,
    pub media_kind: DiskMediaKind,
    pub eligible: bool,
    pub ineligible_reason: Option<String>,
    pub warnings: Vec<String>,
    pub supports_root_write: bool,
}

/// Error returned by non-following attribute inspection.
#[derive(Debug, Clone)]
pub enum PlatformInspectError {
    NotFound(String),
    Other(String),
}

pub use imp::{
    candidate_wipe_parent_dirs, detect_volume_media_kind, extract_drive_letter_display,
    inspect_file_handle_attrs, list_wipe_candidate_volumes, open_file_for_shred_exclusive,
    query_path_volume_identity, query_volume_free_space, restore_readonly_attr,
    WipeRuntimeGuards,
};

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeNvme, CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW,
        GetFileInformationByHandle, GetLogicalDrives, GetVolumeInformationW, GetVolumePathNameW,
        SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED,
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED,
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
    };

    use super::{
        DiskMediaKind, PlatformFileInfo, PlatformInspectError, RawVolumeCandidate, VolumeIdentity,
    };
    use crate::rules::strip_verbatim_prefix_str;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;
    const FILE_READ_ONLY_VOLUME_FLAG: u32 = 0x0008_0000;
    /// `STORAGE_PROPERTY_ID::StorageDeviceSeekPenaltyProperty` = 7.
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: i32 = 7;

    #[repr(C)]
    struct DeviceSeekPenaltyDescriptor {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an open Win32 handle exclusively owned by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII guard preventing system sleep and lowering worker priority during free-space wiping.
    pub struct WipeRuntimeGuards {
        sleep_active: bool,
        priority_lowered: bool,
    }

    impl WipeRuntimeGuards {
        pub fn acquire() -> Self {
            // SAFETY: thread-local power request API taking bit flags only.
            let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            // SAFETY: GetCurrentThread returns a valid pseudo-handle for this thread.
            let prio_ok =
                unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
            Self {
                sleep_active: prev != 0,
                priority_lowered: prio_ok != 0,
            }
        }
    }

    impl Drop for WipeRuntimeGuards {
        fn drop(&mut self) {
            if self.priority_lowered {
                // SAFETY: restores calling thread priority to normal.
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
                }
            }
            if self.sleep_active {
                // SAFETY: clears thread execution state sleep-inhibit flag.
                unsafe {
                    SetThreadExecutionState(ES_CONTINUOUS);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path_to_wide_null(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn info_from_by_handle(info: &BY_HANDLE_FILE_INFORMATION) -> PlatformFileInfo {
        let attrs = info.dwFileAttributes;
        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_device = (attrs & FILE_ATTRIBUTE_DEVICE) != 0;
        let is_cloud = (attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0;
        let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        PlatformFileInfo {
            size_bytes,
            link_count: info.nNumberOfLinks,
            is_dir,
            is_reparse_or_symlink: is_reparse,
            is_regular_file: !is_dir && !is_reparse && !is_device,
            is_cloud_placeholder: is_cloud,
            is_sparse: (attrs & FILE_ATTRIBUTE_SPARSE_FILE) != 0,
            is_system: (attrs & FILE_ATTRIBUTE_SYSTEM) != 0,
            is_read_only: (attrs & FILE_ATTRIBUTE_READONLY) != 0,
            is_compressed_or_encrypted: (attrs
                & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_ENCRYPTED))
                != 0,
        }
    }

    fn query_handle_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, u32> {
        // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain-old-data struct safely zero-initialized.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is open and valid; `info` points to aligned writable memory.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            // SAFETY: immediate call after Win32 failure on the same thread.
            Err(unsafe { GetLastError() })
        } else {
            Ok(info)
        }
    }

    pub fn inspect_file_handle_attrs(fs_path: &Path) -> Result<PlatformFileInfo, PlatformInspectError> {
        let wide = path_to_wide_null(fs_path);
        // SAFETY: `wide` is NUL-terminated; desiredAccess=0 reads attributes without triggering
        // write/data recall; FILE_FLAG_OPEN_REPARSE_POINT prevents following symlinks/junctions.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            // SAFETY: immediate call after CreateFileW failure on same thread.
            let code = unsafe { GetLastError() };
            return if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                Err(PlatformInspectError::NotFound(format!("文件不存在（Win32 {code}）")))
            } else {
                Err(PlatformInspectError::Other(format!(
                    "无法读取文件句柄属性（Win32 {code}）"
                )))
            };
        }
        let guard = OwnedHandle(raw);
        let info = query_handle_info(guard.0)
            .map_err(|code| PlatformInspectError::Other(format!("查询文件句柄信息失败（Win32 {code}）")))?;
        Ok(info_from_by_handle(&info))
    }

    fn set_raw_attrs(fs_path: &Path, attrs: u32) -> bool {
        let wide = path_to_wide_null(fs_path);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        unsafe { SetFileAttributesW(wide.as_ptr(), attrs) != 0 }
    }

    /// Restores the READONLY bit on `fs_path` when write-open or post-open verification fails.
    pub fn restore_readonly_attr(fs_path: &Path) {
        let wide = path_to_wide_null(fs_path);
        let raw = unsafe {
            // SAFETY: `wide` is NUL-terminated; zero access queries attributes only.
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return;
        }
        let guard = OwnedHandle(raw);
        if let Ok(info) = query_handle_info(guard.0) {
            if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                == 0
            {
                let next = info.dwFileAttributes | FILE_ATTRIBUTE_READONLY;
                drop(guard);
                let _ = set_raw_attrs(fs_path, next);
            }
        }
    }

    /// Opens `fs_path` exclusively (`share_mode(0)`) without following reparse points,
    /// then re-verifies attributes and `nNumberOfLinks == 1` directly on the opened write handle.
    pub fn open_file_for_shred_exclusive(
        fs_path: &Path,
        clear_readonly: bool,
    ) -> Result<(File, PlatformFileInfo, bool), String> {
        let wide = path_to_wide_null(fs_path);
        let pre_raw = unsafe {
            // SAFETY: `wide` is NUL-terminated; zero access inspects attributes without following links.
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if pre_raw.is_null() || pre_raw == INVALID_HANDLE_VALUE {
            let code = unsafe {
                // SAFETY: immediate call after CreateFileW failure on same thread.
                GetLastError()
            };
            return Err(format!("打开文件预检失败（Win32 {code}）"));
        }
        let pre_guard = OwnedHandle(pre_raw);
        let pre_by_handle = query_handle_info(pre_guard.0)
            .map_err(|code| format!("查询文件句柄信息失败（Win32 {code}）"))?;
        let pre_info = info_from_by_handle(&pre_by_handle);
        if let Some((_, msg)) = pre_info.check_blocking_reason() {
            return Err(msg);
        }
        drop(pre_guard);

        let mut cleared_readonly = false;
        if pre_info.is_read_only {
            if !clear_readonly {
                return Err("文件为只读属性".to_string());
            }
            let next_attrs = pre_by_handle.dwFileAttributes & !FILE_ATTRIBUTE_READONLY;
            if set_raw_attrs(fs_path, next_attrs) {
                cleared_readonly = true;
            }
        }

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(fs_path)
        {
            Ok(f) => f,
            Err(err) => {
                if cleared_readonly {
                    restore_readonly_attr(fs_path);
                }
                return Err(format!("独占打开文件失败（可能被其他程序占用）：{err}"));
            }
        };

        // Re-verify directly on the open write handle to close any TOCTOU window.
        let handle_info = match query_handle_info(file.as_raw_handle() as HANDLE) {
            Ok(i) => info_from_by_handle(&i),
            Err(code) => {
                drop(file);
                if cleared_readonly {
                    restore_readonly_attr(fs_path);
                }
                return Err(format!("写入句柄二次校验失败（Win32 {code}）"));
            }
        };
        if let Some((_, msg)) = handle_info.check_blocking_reason() {
            drop(file);
            if cleared_readonly {
                restore_readonly_attr(fs_path);
            }
            return Err(msg);
        }

        Ok((file, handle_info, cleared_readonly))
    }

    pub fn query_volume_free_space(path: &Path) -> Result<(u64, u64), String> {
        let wide = path_to_wide_null(path);
        let mut free_avail = 0u64;
        let mut total = 0u64;
        // SAFETY: `wide` is NUL-terminated; output pointers are valid writable u64s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after GetDiskFreeSpaceExW failure.
            let code = unsafe { GetLastError() };
            Err(format!("查询卷剩余空间失败（Win32 {code}）"))
        } else {
            Ok((total, free_avail))
        }
    }

    fn query_volume_mount_root(path: &Path) -> Option<String> {
        let wide = path_to_wide_null(path);
        let mut buf = [0u16; 264];
        // SAFETY: `wide` is NUL-terminated; `buf` holds `buf.len()` UTF-16 code units.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let text = String::from_utf16_lossy(&buf[..end]);
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn query_volume_info_raw(root: &str) -> (Option<String>, Option<String>, u32, u32) {
        let wide = to_wide_null(root);
        let mut label = [0u16; 261];
        let mut fs_name = [0u16; 64];
        let mut serial = 0u32;
        let mut flags = 0u32;
        // SAFETY: `wide` is NUL-terminated; output buffers match their provided lengths.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial,
                ptr::null_mut(),
                &mut flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == 0 {
            return (None, None, 0, 0);
        }
        let lbl_end = label.iter().position(|&c| c == 0).unwrap_or(label.len());
        let fs_end = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
        let lbl_str = String::from_utf16_lossy(&label[..lbl_end]).trim().to_string();
        let fs_str = String::from_utf16_lossy(&fs_name[..fs_end]).trim().to_string();
        (
            if lbl_str.is_empty() { None } else { Some(lbl_str) },
            if fs_str.is_empty() { None } else { Some(fs_str) },
            serial,
            flags,
        )
    }

    pub fn query_path_volume_identity(path: &Path) -> Option<VolumeIdentity> {
        let mount = query_volume_mount_root(path)?;
        let (_, _, serial, _) = query_volume_info_raw(&mount);
        if serial == 0 {
            None
        } else {
            Some(VolumeIdentity {
                id: u64::from(serial),
            })
        }
    }

    pub fn extract_drive_letter_display(path: &Path) -> Option<String> {
        let stripped = strip_verbatim_prefix_str(&path.to_string_lossy());
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    }

    /// Probes SSD vs HDD without requiring admin privileges by opening `\\.\X:` with
    /// `desired_access = 0` and querying `StorageDeviceProperty` + `StorageDeviceSeekPenaltyProperty`.
    pub fn detect_volume_media_kind(volume_root: &str) -> DiskMediaKind {
        let stripped = strip_verbatim_prefix_str(volume_root.trim());
        let bytes = stripped.as_bytes();
        if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            return DiskMediaKind::Unknown;
        }
        let letter = (bytes[0] as char).to_ascii_uppercase();
        let dev_path = format!(r"\\.\{letter}:");
        let wide = to_wide_null(&dev_path);
        // SAFETY: `wide` is NUL-terminated; zero access allows metadata IOCTLs without elevation.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return DiskMediaKind::Unknown;
        }
        let guard = OwnedHandle(raw);

        // 1. Check bus type (NVMe) via StorageDeviceProperty.
        let mut is_nvme = false;
        let desc_query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut desc_buf = [0u8; 1024];
        let mut ret = 0u32;
        // SAFETY: input/output buffer sizes match allocated storage.
        let desc_ok = unsafe {
            DeviceIoControl(
                guard.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&desc_query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                desc_buf.as_mut_ptr().cast::<c_void>(),
                desc_buf.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if desc_ok != 0 && (ret as usize) >= size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            // SAFETY: bounds checked above.
            let desc = unsafe {
                ptr::read_unaligned(desc_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>())
            };
            if desc.BusType == BusTypeNvme {
                is_nvme = true;
            }
        }

        // 2. Check seek penalty (distinguishes SATA SSD from SATA HDD).
        let sp_query = STORAGE_PROPERTY_QUERY {
            PropertyId: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut sp_desc = DeviceSeekPenaltyDescriptor {
            version: 0,
            size: 0,
            incurs_seek_penalty: 0,
        };
        let mut sp_ret = 0u32;
        // SAFETY: input/output buffer sizes match structs.
        let sp_ok = unsafe {
            DeviceIoControl(
                guard.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&sp_query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                (&mut sp_desc as *mut DeviceSeekPenaltyDescriptor).cast::<c_void>(),
                size_of::<DeviceSeekPenaltyDescriptor>() as u32,
                &mut sp_ret,
                ptr::null_mut(),
            )
        };
        if sp_ok != 0 && (sp_ret as usize) >= size_of::<DeviceSeekPenaltyDescriptor>() {
            if sp_desc.incurs_seek_penalty == 0 {
                return if is_nvme {
                    DiskMediaKind::SsdNvme
                } else {
                    DiskMediaKind::SsdSata
                };
            }
            return DiskMediaKind::Hdd;
        }

        if is_nvme {
            DiskMediaKind::SsdNvme
        } else {
            DiskMediaKind::Unknown
        }
    }

    fn system_drive_letter_upper() -> Option<u8> {
        std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.trim().bytes().next())
            .filter(|b| b.is_ascii_alphabetic())
            .map(|b| b.to_ascii_uppercase())
    }

    /// Returns candidate parent directories for wipe temp dir, strictly verified to share the
    /// exact volume identity (`dwVolumeSerialNumber`) of `volume_root`.
    pub fn candidate_wipe_parent_dirs(volume_root: &str, app_data_dir: Option<&Path>) -> Vec<PathBuf> {
        let root_path = PathBuf::from(volume_root);
        let Some(target_vol) = query_path_volume_identity(&root_path) else {
            return vec![root_path];
        };

        let mut candidates: Vec<PathBuf> = vec![root_path];
        if let Some(ad) = app_data_dir {
            candidates.push(ad.join("wipe_scratch"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join("Temp"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            candidates.push(PathBuf::from(profile));
        }

        let mut verified = Vec::new();
        for cand in candidates {
            // For non-existent leaf like `app_data/wipe_scratch`, inspect its nearest existing ancestor.
            let probe = if cand.exists() {
                cand.clone()
            } else if let Some(parent) = cand.parent().filter(|p| p.exists()) {
                parent.to_path_buf()
            } else {
                continue;
            };
            if query_path_volume_identity(&probe) == Some(target_vol) && !verified.contains(&cand) {
                verified.push(cand);
            }
        }
        verified
    }

    pub fn list_wipe_candidate_volumes(_app_data_dir: Option<&Path>) -> Vec<RawVolumeCandidate> {
        let sys_letter = system_drive_letter_upper();
        // SAFETY: GetLogicalDrives takes no parameters and returns a 26-bit mask.
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();

        for bit in 0..26u8 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter_u8 = b'A' + bit;
            let letter = letter_u8 as char;
            let root = format!("{letter}:\\");
            let wide_root = to_wide_null(&root);
            // SAFETY: `wide_root` is NUL-terminated.
            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };

            let (eligible_type, type_reason) = match drive_type {
                DRIVE_FIXED => (true, None),
                DRIVE_REMOTE => (false, Some("网络映射驱动器不支持空闲空间擦除".to_string())),
                DRIVE_REMOVABLE => (false, Some("可移动介质已默认拦截，防止误擦除或中途拔出".to_string())),
                DRIVE_CDROM => (false, Some("只读光驱不支持擦除".to_string())),
                DRIVE_RAMDISK => (false, Some("内存虚拟盘不支持空闲空间擦除".to_string())),
                _ => continue,
            };

            let (label, filesystem, _serial, vol_flags) = query_volume_info_raw(&root);
            let is_read_only = (vol_flags & FILE_READ_ONLY_VOLUME_FLAG) != 0;
            let (total_bytes, free_bytes) =
                query_volume_free_space(Path::new(&root)).unwrap_or((0, 0));
            let is_system_drive = sys_letter == Some(letter_u8);
            let media_kind = if eligible_type {
                detect_volume_media_kind(&root)
            } else {
                DiskMediaKind::Unknown
            };

            let mut eligible = eligible_type;
            let mut ineligible_reason = type_reason;
            if eligible && is_read_only {
                eligible = false;
                ineligible_reason = Some("目标卷为只读文件系统".to_string());
            }
            if eligible && total_bytes == 0 {
                eligible = false;
                ineligible_reason = Some("无法读取该卷容量信息".to_string());
            }

            let mut warnings = Vec::new();
            if is_system_drive {
                warnings.push("系统盘已自动提高安全保留余量（5%，范围 5–32 GiB）".to_string());
            }
            if let Some(ref fs_name) = filesystem {
                if fs_name.eq_ignore_ascii_case("FAT32") {
                    warnings.push("FAT32 单文件上限为 4 GiB，已自动采用 1 GiB 分片写入".to_string());
                } else if fs_name.eq_ignore_ascii_case("ReFS") {
                    warnings.push("ReFS 采用写时复制（CoW），覆写可能分配新块而不覆盖旧物理块".to_string());
                }
            }

            // Strictly read-only estimate: avoid writing probe dirs during preflight/leftover scans.
            let supports_root_write = eligible
                && (!is_system_drive
                    || crate::migrator::elevated::is_current_process_elevated());
            if eligible && !supports_root_write {
                warnings.push("当前权限不可直接写盘符根目录，擦除时将自动回退至同卷可写用户目录".to_string());
            }

            out.push(RawVolumeCandidate {
                volume_root: root,
                label,
                filesystem,
                total_bytes,
                free_bytes,
                is_system_drive,
                media_kind,
                eligible,
                ineligible_reason,
                warnings,
                supports_root_write,
            });
        }
        out
    }
}

#[cfg(not(windows))]
mod imp {
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};

    use super::{
        DiskMediaKind, PlatformFileInfo, PlatformInspectError, RawVolumeCandidate, VolumeIdentity,
    };

    /// No-op RAII guard on Unix/macOS so engine code stays platform-agnostic.
    pub struct WipeRuntimeGuards;

    impl WipeRuntimeGuards {
        pub fn acquire() -> Self {
            Self
        }
    }

    fn info_from_unix_meta(meta: &fs::Metadata) -> PlatformFileInfo {
        let is_symlink = meta.file_type().is_symlink();
        let is_dir = meta.is_dir();
        let is_file = meta.is_file() && !is_symlink;
        let is_read_only = (meta.permissions().mode() & 0o200) == 0;
        let link_count = u32::try_from(meta.nlink()).unwrap_or(u32::MAX);
        PlatformFileInfo {
            size_bytes: meta.len(),
            link_count,
            is_dir,
            is_reparse_or_symlink: is_symlink,
            is_regular_file: is_file,
            is_cloud_placeholder: false,
            // Do not use fragile st_blocks==0 heuristics on APFS/tmpfs.
            is_sparse: false,
            is_system: false,
            is_read_only,
            is_compressed_or_encrypted: false,
        }
    }

    pub fn inspect_file_handle_attrs(fs_path: &Path) -> Result<PlatformFileInfo, PlatformInspectError> {
        match fs::symlink_metadata(fs_path) {
            Ok(meta) => Ok(info_from_unix_meta(&meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(PlatformInspectError::NotFound(format!("文件不存在：{err}")))
            }
            Err(err) => Err(PlatformInspectError::Other(format!("读取文件属性失败：{err}"))),
        }
    }

    pub fn restore_readonly_attr(fs_path: &Path) {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(fs_path)
        else {
            return;
        };
        if let Ok(meta) = file.metadata() {
            if meta.is_file() && !meta.file_type().is_symlink() {
                #[allow(clippy::unnecessary_cast)]
                let mode = (meta.permissions().mode() & !0o222) as libc::mode_t;
                // SAFETY: `file.as_raw_fd()` is an open regular non-symlink descriptor owned by `file`.
                unsafe {
                    libc::fchmod(file.as_raw_fd(), mode);
                }
            }
        }
    }

    /// Opens `fs_path` with `O_NOFOLLOW` and re-verifies `fstat` (`is_file`, `nlink == 1`)
    /// directly on the opened file descriptor.
    pub fn open_file_for_shred_exclusive(
        fs_path: &Path,
        clear_readonly: bool,
    ) -> Result<(File, PlatformFileInfo, bool), String> {
        let pre_meta = fs::symlink_metadata(fs_path)
            .map_err(|err| format!("读取文件预检属性失败：{err}"))?;
        let pre_info = info_from_unix_meta(&pre_meta);
        if let Some((_, msg)) = pre_info.check_blocking_reason() {
            return Err(msg);
        }

        let mut cleared_readonly = false;
        if pre_info.is_read_only {
            if !clear_readonly {
                return Err("文件为只读权限".to_string());
            }
            let ro_file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(fs_path)
                .map_err(|err| format!("以 O_NOFOLLOW 打开只读文件失败：{err}"))?;
            let ro_meta = ro_file
                .metadata()
                .map_err(|err| format!("fstat 校验只读文件失败：{err}"))?;
            let ro_info = info_from_unix_meta(&ro_meta);
            if let Some((_, msg)) = ro_info.check_blocking_reason() {
                return Err(msg);
            }
            #[allow(clippy::unnecessary_cast)]
            let writable_mode = (ro_meta.permissions().mode() | 0o200) as libc::mode_t;
            // SAFETY: `ro_file.as_raw_fd()` is a verified open regular non-symlink descriptor.
            let rc = unsafe { libc::fchmod(ro_file.as_raw_fd(), writable_mode) };
            if rc != 0 {
                return Err(format!(
                    "临时解除只读权限失败（fchmod）：{}",
                    std::io::Error::last_os_error()
                ));
            }
            cleared_readonly = true;
            drop(ro_file);
        }

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(fs_path)
        {
            Ok(f) => f,
            Err(err) => {
                if cleared_readonly {
                    restore_readonly_attr(fs_path);
                }
                return Err(format!("以 O_NOFOLLOW 打开文件失败：{err}"));
            }
        };

        // Close TOCTOU & symlink window; re-check fstat on the open descriptor.
        let fd_meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => {
                drop(file);
                if cleared_readonly {
                    restore_readonly_attr(fs_path);
                }
                return Err(format!("fstat 校验文件句柄失败：{err}"));
            }
        };
        let fd_info = info_from_unix_meta(&fd_meta);
        if let Some((_, msg)) = fd_info.check_blocking_reason() {
            drop(file);
            if cleared_readonly {
                restore_readonly_attr(fs_path);
            }
            return Err(msg);
        }

        Ok((file, fd_info, cleared_readonly))
    }

    pub fn query_volume_free_space(path: &Path) -> Result<(u64, u64), String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "路径包含无效 NUL 字节".to_string())?;
        // SAFETY: `libc::statvfs` is a C struct safely zero-initialized before syscall.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated; `st` points to valid writable storage.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            return Err(format!(
                "statvfs 查询卷剩余空间失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        let unit = if st.f_frsize > 0 {
            st.f_frsize
        } else {
            st.f_bsize
        } as u64;
        #[allow(clippy::unnecessary_cast)]
        let total = (st.f_blocks as u64).saturating_mul(unit);
        #[allow(clippy::unnecessary_cast)]
        let free = (st.f_bavail as u64).saturating_mul(unit);
        Ok((total, free))
    }

    pub fn query_path_volume_identity(path: &Path) -> Option<VolumeIdentity> {
        let meta = fs::symlink_metadata(path).ok()?;
        Some(VolumeIdentity { id: meta.dev() })
    }

    pub fn extract_drive_letter_display(path: &Path) -> Option<String> {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix("/Volumes/") {
            if let Some(name) = rest.split('/').next().filter(|s| !s.is_empty()) {
                return Some(name.to_string());
            }
        }
        if raw.starts_with('/') {
            Some("/".to_string())
        } else {
            None
        }
    }

    pub fn detect_volume_media_kind(_volume_root: &str) -> DiskMediaKind {
        // Honest fallback: avoid fabricating NVMe/SSD vs HDD without verified platform IOKit calls.
        DiskMediaKind::Unknown
    }

    pub fn candidate_wipe_parent_dirs(volume_root: &str, app_data_dir: Option<&Path>) -> Vec<PathBuf> {
        let root_path = PathBuf::from(volume_root);
        let Some(target_vol) = query_path_volume_identity(&root_path) else {
            return vec![root_path];
        };
        let mut candidates = vec![root_path];
        if let Some(ad) = app_data_dir {
            candidates.push(ad.join("wipe_scratch"));
        }
        candidates.push(std::env::temp_dir());

        let mut verified = Vec::new();
        for cand in candidates {
            let probe = if cand.exists() {
                cand.clone()
            } else if let Some(parent) = cand.parent().filter(|p| p.exists()) {
                parent.to_path_buf()
            } else {
                continue;
            };
            if query_path_volume_identity(&probe) == Some(target_vol) && !verified.contains(&cand) {
                verified.push(cand);
            }
        }
        verified
    }

    pub fn list_wipe_candidate_volumes(_app_data_dir: Option<&Path>) -> Vec<RawVolumeCandidate> {
        let mut roots: Vec<PathBuf> = vec![PathBuf::from("/")];
        if cfg!(target_os = "macos") {
            if let Ok(rd) = fs::read_dir("/Volumes") {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && !entry.file_type().is_ok_and(|t| t.is_symlink()) {
                        roots.push(p);
                    }
                }
            }
        }

        let mut out = Vec::new();
        for root in roots {
            let root_str = root.to_string_lossy().into_owned();
            let (total_bytes, free_bytes) = query_volume_free_space(&root).unwrap_or((0, 0));
            let is_system_drive = root_str == "/";
            let label = if is_system_drive {
                Some("系统卷".to_string())
            } else {
                root.file_name().map(|n| n.to_string_lossy().into_owned())
            };
            let mut warnings = vec![
                "Unix/macOS 端暂不识别底层 SSD/APFS 物理介质，按保守策略提示：若目标为 SSD/APFS，覆写无法保证清除全部旧闪存页"
                    .to_string(),
            ];
            if is_system_drive {
                warnings.push("系统卷已自动提高安全保留余量（5%，范围 5–32 GiB）".to_string());
                warnings.push("系统根卷通常不可直接写入，擦除时将自动回退至同卷可写目录".to_string());
            }
            let eligible = total_bytes > 0;
            let ineligible_reason = if eligible {
                None
            } else {
                Some("无法读取该卷容量信息".to_string())
            };
            out.push(RawVolumeCandidate {
                volume_root: root_str,
                label,
                filesystem: None,
                total_bytes,
                free_bytes,
                is_system_drive,
                media_kind: DiskMediaKind::Unknown,
                eligible,
                ineligible_reason,
                warnings,
                supports_root_write: false,
            });
        }
        out
    }
}
