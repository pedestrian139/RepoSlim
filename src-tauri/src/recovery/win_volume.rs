//! Windows read-only logical volume driver (`\\.\X:`) with short-lived RAII handles,
//! overlapped `CancelIoEx` + IRP-drain safety, live `FSCTL_GET_VOLUME_BITMAP` queries,
//! non-elevated volume enumeration (fixed + removable), and Volume GUID identity matching.
//!
//! Strictly read-only: zero `GENERIC_WRITE`, zero `FlushFileBuffers`, zero `FSCTL_LOCK_VOLUME`,
//! zero `FSCTL_DISMOUNT_VOLUME`. Handles are opened only for the duration of an active call and
//! closed immediately via `OwnedHandle` so removable USB drives can always be safely ejected.

use serde::{Deserialize, Serialize};

use crate::disk_smart::partition::DirtyBitStatus;
use crate::shredder::DiskMediaKind;

/// Metadata for a single logical volume returned to the UI without requiring elevation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryVolumeInfo {
    pub drive_letter: String,
    pub volume_root: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub media_kind: DiskMediaKind,
    pub is_removable: bool,
    pub is_system_drive: bool,
    pub dirty_bit: DirtyBitStatus,
    pub dirty_note: Option<String>,
    pub supported: bool,
    #[serde(default)]
    pub deep_scan_supported: bool,
    pub unsupported_reason: Option<String>,
    pub volume_guid: Option<String>,
}

/// Response payload for `list_recovery_volumes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryVolumeListResponse {
    pub volumes: Vec<RecoveryVolumeInfo>,
    pub is_elevated: bool,
    pub platform_supported: bool,
    #[serde(default)]
    pub worker_connected: bool,
}

/// Canonical identity snapshot used for accurate same-volume detection (handles mounted folders
/// and junctions via `\\?\Volume{GUID}\` with serial/drive-letter fallbacks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeIdentityInfo {
    pub volume_guid: Option<String>,
    pub volume_serial: Option<u32>,
    pub drive_letter: Option<String>,
    pub filesystem: Option<String>,
    pub free_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
}

/// Normalizes drive input (`"C"`, `"C:"`, `"C:\\"`, `"\\\\.\\C:"`) to an uppercase ASCII letter.
pub fn normalize_drive_letter_input(raw: &str) -> Result<char, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\.\")
        .or_else(|| trimmed.strip_prefix(r"\\?\"))
        .or_else(|| trimmed.strip_prefix("//./"))
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return Err("无效的盘符格式，请选择本地逻辑盘（如 C: 或 D:）".to_string());
    }
    let tail = &stripped[1..];
    if !tail.is_empty() && tail != ":" && tail != r":\" && tail != ":/" {
        return Err("无效的盘符格式，请选择本地逻辑盘（如 C: 或 D:）".to_string());
    }
    Ok((bytes[0] as char).to_ascii_uppercase())
}

/// Returns `true` when `src` and `dst` refer to the same underlying filesystem volume.
/// Prefers canonical Volume GUID, then non-zero volume serial number, then drive letter.
pub fn is_same_volume_identity(src: &VolumeIdentityInfo, dst: &VolumeIdentityInfo) -> bool {
    if let (Some(sg), Some(dg)) = (src.volume_guid.as_deref(), dst.volume_guid.as_deref()) {
        let sg_t = sg.trim();
        let dg_t = dg.trim();
        if !sg_t.is_empty() && !dg_t.is_empty() {
            return sg_t.eq_ignore_ascii_case(dg_t);
        }
    }
    if let (Some(ss), Some(ds)) = (src.volume_serial, dst.volume_serial) {
        if ss != 0 && ds != 0 {
            return ss == ds;
        }
    }
    if let (Some(sd), Some(dd)) = (src.drive_letter.as_deref(), dst.drive_letter.as_deref()) {
        let sd_t = sd.trim();
        let dd_t = dd.trim();
        if !sd_t.is_empty() && !dd_t.is_empty() {
            return sd_t.eq_ignore_ascii_case(dd_t);
        }
    }
    false
}

/// Parses a raw Windows `VOLUME_BITMAP_BUFFER` byte slice:
/// - `0..8`: `StartingLcn` (`i64`, must be `>= 0`)
/// - `8..16`: `BitmapSize` (`i64`, total remaining **clusters/bits** from `StartingLcn`, must be `>= 0`)
/// - `16..`: packed bitmap bytes (1 bit per cluster, LSB first)
///
/// Returns `Some((starting_lcn, bitmap_bits, bitmap_bytes))` with strict bounds checks.
pub fn parse_volume_bitmap_buffer(buf: &[u8]) -> Option<(u64, u64, &[u8])> {
    if buf.len() < 16 {
        return None;
    }
    let mut start_arr = [0u8; 8];
    start_arr.copy_from_slice(&buf[0..8]);
    let mut size_arr = [0u8; 8];
    size_arr.copy_from_slice(&buf[8..16]);

    let starting_lcn_i64 = i64::from_le_bytes(start_arr);
    let bitmap_bits_i64 = i64::from_le_bytes(size_arr);
    if starting_lcn_i64 < 0 || bitmap_bits_i64 < 0 {
        return None;
    }
    let starting_lcn = starting_lcn_i64 as u64;
    let bitmap_bits = bitmap_bits_i64 as u64;
    Some((starting_lcn, bitmap_bits, &buf[16..]))
}

pub use imp::{
    inspect_path_volume_identity, list_recovery_volumes_impl, with_open_volume_for_io,
    with_open_volume_for_scan,
};

#[cfg(windows)]
pub(crate) use imp::{SleepInhibitGuard, ThreadPriorityGuard, WinVolumeReader};

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION,
        ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
        GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, ReadFile,
        FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageAccessAlignmentProperty, DISK_GEOMETRY_EX,
        FSCTL_GET_VOLUME_BITMAP, FSCTL_IS_VOLUME_DIRTY, GET_LENGTH_INFORMATION,
        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentThread, ResetEvent, SetThreadPriority, WaitForSingleObject,
        THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
    };

    use super::{
        parse_volume_bitmap_buffer, RecoveryVolumeInfo, RecoveryVolumeListResponse,
        VolumeIdentityInfo,
    };
    use crate::disk_smart::partition::{
        parse_dirty_bit_flags, sanitize_sector_size, DirtyBitStatus, DirtyQueryFailure,
    };
    use crate::disk_smart::surface_scan::{
        adjust_poll_step_ms, classify_win32_read_error, describe_win32_read_error,
        resolve_scan_geometry, AlignedBuffer, ReadErrorKind, ScanGeometry, BLOCK_TIMEOUT_MS,
        POLL_INTERVAL_MS,
    };
    use crate::disk_smart::win_ioctl::{to_wide_null, OwnedHandle};
    use crate::migrator::elevated::is_current_process_elevated;
    use crate::recovery::ntfs::scanner::{VolumeBitmapView, MAX_BITMAP_BYTES};
    use crate::recovery::reader::{ReadFault, VolumeReader};
    use crate::shredder::platform::detect_volume_media_kind;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const BITMAP_IOCTL_CHUNK_BYTES: usize = 4 * 1024 * 1024;
    const READER_BUF_BYTES: usize = 4 * 1024 * 1024;

    #[repr(C)]
    struct StartingLcnInput {
        starting_lcn: i64,
    }

    pub(crate) struct SleepInhibitGuard(bool);

    impl SleepInhibitGuard {
        pub(crate) fn acquire() -> Self {
            // SAFETY: thread-local power flag API taking no pointers.
            let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            Self(prev != 0)
        }
    }

    impl Drop for SleepInhibitGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: clears thread-local sleep-inhibit request.
                unsafe {
                    SetThreadExecutionState(ES_CONTINUOUS);
                }
            }
        }
    }

    pub(crate) struct ThreadPriorityGuard(bool);

    impl ThreadPriorityGuard {
        pub(crate) fn lower() -> Self {
            // SAFETY: GetCurrentThread returns a valid pseudo-handle.
            let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
            Self(ok != 0)
        }
    }

    impl Drop for ThreadPriorityGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: restores calling thread priority to normal.
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
                }
            }
        }
    }

    struct OwnedEvent(HANDLE);

    impl OwnedEvent {
        fn new_manual_reset() -> Result<Self, u32> {
            // SAFETY: valid CreateEventW parameters returning null on error.
            let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if h.is_null() {
                // SAFETY: immediate call after Win32 failure on same thread.
                Err(unsafe { GetLastError() })
            } else {
                Ok(Self(h))
            }
        }
    }

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: exclusively owns this event handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn path_to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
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

    fn ensure_trailing_backslash(mut s: String) -> String {
        if !s.is_empty() && !s.ends_with('\\') {
            s.push('\\');
        }
        s
    }

    fn system_drive_letter_upper() -> Option<u8> {
        std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.trim().bytes().next())
            .filter(|b| b.is_ascii_alphabetic())
            .map(|b| b.to_ascii_uppercase())
    }

    fn query_volume_info_raw(root: &str) -> (Option<String>, Option<String>, u32) {
        let root_bs = ensure_trailing_backslash(root.to_string());
        let wide = to_wide_null(&root_bs);
        let mut label = [0u16; 261];
        let mut fs_name = [0u16; 64];
        let mut serial = 0u32;
        // SAFETY: wide is NUL-terminated; output buffers match lengths passed.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == 0 {
            return (None, None, 0);
        }
        (
            wide_buf_to_opt_string(&label),
            wide_buf_to_opt_string(&fs_name),
            serial,
        )
    }

    fn query_volume_free_and_total(root: &str) -> (u64, u64) {
        let root_bs = ensure_trailing_backslash(root.to_string());
        let wide = to_wide_null(&root_bs);
        let mut free_avail = 0u64;
        let mut total = 0u64;
        // SAFETY: wide is NUL-terminated; output pointers are valid writable u64s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            (0, 0)
        } else {
            (total, free_avail)
        }
    }

    fn query_volume_guid_for_mount_point(mount_point: &str) -> Option<String> {
        let mp_bs = ensure_trailing_backslash(mount_point.to_string());
        let wide_mp = to_wide_null(&mp_bs);
        let mut guid_buf = [0u16; 128];
        // SAFETY: wide_mp is NUL-terminated with trailing backslash as required by
        // GetVolumeNameForVolumeMountPointW; guid_buf holds 128 UTF-16 code units.
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                wide_mp.as_ptr(),
                guid_buf.as_mut_ptr(),
                guid_buf.len() as u32,
            )
        };
        if ok == 0 {
            return None;
        }
        // Guarantee NUL termination even if API fills full buffer.
        guid_buf[guid_buf.len() - 1] = 0;
        wide_buf_to_opt_string(&guid_buf)
    }

    fn query_volume_mount_root(path: &Path) -> Option<String> {
        let wide = path_to_wide_null(path);
        let mut buf = [0u16; 1024];
        // SAFETY: wide is NUL-terminated; buf holds 1024 UTF-16 code units.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return None;
        }
        buf[buf.len() - 1] = 0;
        wide_buf_to_opt_string(&buf).map(ensure_trailing_backslash)
    }

    fn query_volume_dirty_bit_non_throwing(letter: char) -> (DirtyBitStatus, Option<String>) {
        let volume_path = format!(r"\\.\{letter}:");
        let wide = to_wide_null(&volume_path);
        // SAFETY: strictly GENERIC_READ; non-elevated callers receive ERROR_ACCESS_DENIED cleanly.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            // SAFETY: immediate call after CreateFileW failure on same thread.
            let code = unsafe { GetLastError() };
            return match code {
                ERROR_ACCESS_DENIED => {
                    parse_dirty_bit_flags(Err(DirtyQueryFailure::AccessDenied))
                }
                ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => {
                    parse_dirty_bit_flags(Err(DirtyQueryFailure::Unsupported))
                }
                other => parse_dirty_bit_flags(Err(DirtyQueryFailure::IoError(other))),
            };
        }
        let guard = OwnedHandle(raw);
        let mut flags = 0u32;
        let mut ret = 0u32;
        // SAFETY: non-overlapped handle; output buffer matches u32 required by FSCTL_IS_VOLUME_DIRTY.
        let ok = unsafe {
            DeviceIoControl(
                guard.0,
                FSCTL_IS_VOLUME_DIRTY,
                ptr::null(),
                0,
                (&mut flags as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after DeviceIoControl failure.
            let code = unsafe { GetLastError() };
            let fail = match code {
                ERROR_ACCESS_DENIED => DirtyQueryFailure::AccessDenied,
                ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => DirtyQueryFailure::Unsupported,
                other => DirtyQueryFailure::IoError(other),
            };
            return parse_dirty_bit_flags(Err(fail));
        }
        if (ret as usize) < size_of::<u32>() {
            return parse_dirty_bit_flags(Err(DirtyQueryFailure::ShortRead));
        }
        parse_dirty_bit_flags(Ok(flags))
    }

    /// Runs `DeviceIoControl` safely on a `FILE_FLAG_OVERLAPPED` handle with a manual-reset event
    /// and blocking `GetOverlappedResult(..., 1)` when `ERROR_IO_PENDING` is returned.
    fn device_io_control_overlapped(
        handle: HANDLE,
        event: HANDLE,
        ioctl_code: u32,
        in_ptr: *const c_void,
        in_len: u32,
        out_ptr: *mut c_void,
        out_len: u32,
    ) -> Result<u32, u32> {
        // SAFETY: event is a valid manual-reset event exclusively owned by the caller.
        unsafe {
            ResetEvent(event);
        }
        // SAFETY: OVERLAPPED is POD and safely zero-initialized.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let mut returned = 0u32;
        // SAFETY: caller guarantees buffers stay alive until this function returns after either
        // immediate completion or blocking GetOverlappedResult drain.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                ioctl_code,
                in_ptr,
                in_len,
                out_ptr,
                out_len,
                &mut returned,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(returned);
        }
        // SAFETY: immediate call after DeviceIoControl failure.
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(err);
        }
        let mut transferred = 0u32;
        // SAFETY: bWait = 1 guarantees kernel finishes touching buffers and `ov` before returning.
        let wait_ok = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 1) };
        if wait_ok != 0 {
            Ok(transferred)
        } else {
            // SAFETY: immediate call after GetOverlappedResult failure.
            Err(unsafe { GetLastError() })
        }
    }

    fn query_access_alignment_overlapped(handle: HANDLE, event: HANDLE) -> (Option<u32>, Option<u32>) {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageAccessAlignmentProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut out_buf = [0u8; 256];
        let Ok(returned) = device_io_control_overlapped(
            handle,
            event,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
        ) else {
            return (None, None);
        };
        if (returned as usize) < size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
            return (None, None);
        }
        // SAFETY: bounds checked above against size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>().
        let desc = unsafe {
            ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
        };
        (
            sanitize_sector_size(desc.BytesPerLogicalSector),
            sanitize_sector_size(desc.BytesPerPhysicalSector),
        )
    }

    fn query_volume_capacity_overlapped(handle: HANDLE, event: HANDLE) -> (u64, Option<u32>) {
        let mut len_info = GET_LENGTH_INFORMATION { Length: 0 };
        let size_from_len = device_io_control_overlapped(
            handle,
            event,
            IOCTL_DISK_GET_LENGTH_INFO,
            ptr::null(),
            0,
            (&mut len_info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
        )
        .ok()
        .and_then(|_| u64::try_from(len_info.Length).ok())
        .unwrap_or(0);

        let mut geom_buf = [0u8; 256];
        let geom_opt = device_io_control_overlapped(
            handle,
            event,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            ptr::null(),
            0,
            geom_buf.as_mut_ptr().cast::<c_void>(),
            geom_buf.len() as u32,
        )
        .ok()
        .filter(|&ret| (ret as usize) >= size_of::<DISK_GEOMETRY_EX>())
        .map(|_| {
            // SAFETY: bounds checked above against size_of::<DISK_GEOMETRY_EX>().
            let geom = unsafe { ptr::read_unaligned(geom_buf.as_ptr().cast::<DISK_GEOMETRY_EX>()) };
            (
                u64::try_from(geom.DiskSize).unwrap_or(0),
                sanitize_sector_size(geom.Geometry.BytesPerSector),
            )
        });

        let final_size = if size_from_len > 0 {
            size_from_len
        } else {
            geom_opt.map(|(sz, _)| sz).unwrap_or(0)
        };
        (final_size, geom_opt.and_then(|(_, sec)| sec))
    }

    pub(crate) struct WinVolumeOpenError {
        pub(crate) access_denied: bool,
        pub(crate) message: String,
    }

    pub(crate) struct WinVolumeReader {
        handle: OwnedHandle,
        event: OwnedEvent,
        geometry: ScanGeometry,
        buffer: AlignedBuffer,
        cancel_flag: Arc<AtomicBool>,
    }

    impl WinVolumeReader {
        pub(crate) fn buffer_align_bytes(&self) -> u32 {
            self.geometry.buffer_align_bytes.min(u32::MAX as usize) as u32
        }

        pub(crate) fn open_checked(
            letter: char,
            cancel_flag: Arc<AtomicBool>,
        ) -> Result<Self, WinVolumeOpenError> {
            let upper = letter.to_ascii_uppercase();
            let path = format!(r"\\.\{upper}:");
            let wide = to_wide_null(&path);
            // Strictly read-only: GENERIC_READ only, zero write/lock/flush flags.
            // SAFETY: wide is NUL-terminated; CreateFileW returns INVALID_HANDLE_VALUE on error.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                // SAFETY: immediate call after CreateFileW failure on same thread.
                let code = unsafe { GetLastError() };
                if code == ERROR_ACCESS_DENIED {
                    return Err(WinVolumeOpenError {
                        access_denied: true,
                        message: format!(
                            "只读打开卷 {upper}: 需要管理员权限。请在 UAC 提示中允许只读提权助手运行，或以管理员身份启动 RepoSlim。"
                        ),
                    });
                }
                return Err(WinVolumeOpenError {
                    access_denied: false,
                    message: format!(
                        "无法以只读方式打开卷 {upper}:：{}",
                        describe_win32_read_error(code)
                    ),
                });
            }
            let handle = OwnedHandle(raw);
            let event = OwnedEvent::new_manual_reset().map_err(|code| WinVolumeOpenError {
                access_denied: false,
                message: format!("创建异步只读 I/O 事件失败（错误码 {code}）"),
            })?;

            let (mut logical_sector, physical_sector) =
                query_access_alignment_overlapped(handle.0, event.0);
            let (mut vol_size, fb_sector) = query_volume_capacity_overlapped(handle.0, event.0);
            if logical_sector.is_none() {
                logical_sector = fb_sector;
            }
            if vol_size == 0 {
                let root = format!(r"{upper}:\");
                let (total, _) = query_volume_free_and_total(&root);
                vol_size = total;
            }

            let geometry = resolve_scan_geometry(vol_size, logical_sector, physical_sector)
                .map_err(|message| WinVolumeOpenError {
                    access_denied: false,
                    message,
                })?;
            let buf_len = usize::try_from((READER_BUF_BYTES as u64).min(geometry.scannable_bytes))
                .map_err(|_| WinVolumeOpenError {
                    access_denied: false,
                    message: "只读缓冲区尺寸溢出".to_string(),
                })?;
            let buffer = AlignedBuffer::new(buf_len, geometry.buffer_align_bytes).map_err(
                |message| WinVolumeOpenError {
                    access_denied: false,
                    message,
                },
            )?;

            Ok(Self {
                handle,
                event,
                geometry,
                buffer,
                cancel_flag,
            })
        }

        fn open(letter: char, cancel_flag: Arc<AtomicBool>) -> Result<Self, String> {
            Self::open_checked(letter, cancel_flag).map_err(|err| err.message)
        }

        /// Queries live cluster allocation bitmap via `FSCTL_GET_VOLUME_BITMAP` in bounded
        /// chunks. Gracefully returns `None` on permission failure, unsupported FS, or oversize
        /// volumes so the scanner falls back to MFT #6 `$Bitmap`.
        pub(crate) fn query_live_volume_bitmap(&mut self) -> Option<VolumeBitmapView> {
            let mut ioctl_buf = vec![0u8; 16 + BITMAP_IOCTL_CHUNK_BYTES];
            let mut assembled: Vec<u8> = Vec::new();
            let mut starting_lcn: u64 = 0;
            let mut total_clusters: Option<u64> = None;

            loop {
                if self.cancel_flag.load(Ordering::SeqCst) {
                    return None;
                }
                let start_i64 = i64::try_from(starting_lcn).ok()?;
                let input = StartingLcnInput {
                    starting_lcn: start_i64,
                };
                let res = device_io_control_overlapped(
                    self.handle.0,
                    self.event.0,
                    FSCTL_GET_VOLUME_BITMAP,
                    (&input as *const StartingLcnInput).cast::<c_void>(),
                    size_of::<StartingLcnInput>() as u32,
                    ioctl_buf.as_mut_ptr().cast::<c_void>(),
                    ioctl_buf.len() as u32,
                );

                let (returned_u32, has_more) = match res {
                    Ok(n) => (n, false),
                    Err(ERROR_MORE_DATA) => {
                        // On ERROR_MORE_DATA the full buffer was populated with valid bitmap bytes.
                        (ioctl_buf.len() as u32, true)
                    }
                    Err(_) => return None,
                };

                let returned = (returned_u32 as usize).min(ioctl_buf.len());
                let (actual_start, remaining_bits, chunk_bytes) =
                    parse_volume_bitmap_buffer(&ioctl_buf[..returned])?;

                if total_clusters.is_none() {
                    let tc = actual_start.checked_add(remaining_bits)?;
                    let needed_bytes = usize::try_from(tc.div_ceil(8)).ok()?;
                    if needed_bytes > MAX_BITMAP_BYTES {
                        return None;
                    }
                    total_clusters = Some(tc);
                    assembled.reserve(needed_bytes);
                }

                // Pad zero gap if kernel aligned StartingLcn down or returned beyond current cursor.
                let expected_byte_off = usize::try_from(actual_start / 8).ok()?;
                if expected_byte_off > assembled.len() {
                    if expected_byte_off > MAX_BITMAP_BYTES {
                        return None;
                    }
                    assembled.resize(expected_byte_off, 0);
                }

                let copy_len = if has_more {
                    chunk_bytes.len()
                } else {
                    let rem_bytes = usize::try_from(remaining_bits.div_ceil(8)).ok()?;
                    chunk_bytes.len().min(rem_bytes)
                };
                if copy_len == 0 {
                    break;
                }
                if assembled.len().checked_add(copy_len)? > MAX_BITMAP_BYTES {
                    return None;
                }

                if expected_byte_off < assembled.len() {
                    let skip = (assembled.len() - expected_byte_off).min(copy_len);
                    assembled.extend_from_slice(&chunk_bytes[skip..copy_len]);
                } else {
                    assembled.extend_from_slice(&chunk_bytes[..copy_len]);
                }

                if !has_more {
                    break;
                }
                let advance_clusters = u64::try_from(copy_len).ok()?.checked_mul(8)?;
                if advance_clusters == 0 {
                    return None;
                }
                starting_lcn = actual_start.checked_add(advance_clusters)?;
                if let Some(tc) = total_clusters {
                    if starting_lcn >= tc {
                        break;
                    }
                }
            }

            let tc = total_clusters?;
            let final_bytes = usize::try_from(tc.div_ceil(8)).ok()?;
            if final_bytes > MAX_BITMAP_BYTES {
                return None;
            }
            if assembled.len() < final_bytes {
                assembled.resize(final_bytes, 0);
            } else {
                assembled.truncate(final_bytes);
            }
            VolumeBitmapView::from_bytes(assembled, tc)
        }
    }

    impl VolumeReader for WinVolumeReader {
        fn volume_size(&self) -> u64 {
            self.geometry.scannable_bytes
        }

        fn sector_size(&self) -> u32 {
            self.geometry.io_unit_bytes
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
            let sector = u64::from(self.geometry.io_unit_bytes);
            let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.geometry.scannable_bytes,
            })?;
            if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
                return Err(ReadFault::InvalidAlignment {
                    offset,
                    len: buf.len(),
                    sector_size: self.geometry.io_unit_bytes,
                });
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.geometry.scannable_bytes,
            })?;
            if end > self.geometry.scannable_bytes {
                return Err(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.geometry.scannable_bytes,
                });
            }

            let mut total_copied = 0usize;
            while total_copied < buf.len() {
                if self.cancel_flag.load(Ordering::SeqCst) {
                    return Err(ReadFault::Cancelled);
                }
                let remaining = buf.len() - total_copied;
                let max_aligned =
                    self.buffer.len() - (self.buffer.len() % self.geometry.io_unit_bytes as usize);
                let step = remaining.min(max_aligned);
                let step_u32 = u32::try_from(step).map_err(|_| ReadFault::InvalidAlignment {
                    offset,
                    len: step,
                    sector_size: self.geometry.io_unit_bytes,
                })?;
                let cur_offset = offset + total_copied as u64;

                // SAFETY: self.event.0 is an owned valid manual-reset event.
                unsafe {
                    ResetEvent(self.event.0);
                }
                // SAFETY: OVERLAPPED is POD and safely zero-initialized.
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.Anonymous.Anonymous.Offset = cur_offset as u32;
                ov.Anonymous.Anonymous.OffsetHigh = (cur_offset >> 32) as u32;
                ov.hEvent = self.event.0;

                let staging = self.buffer.as_mut_slice();
                let mut sync_read = 0u32;
                // SAFETY: handle is opened exclusively on this thread with OVERLAPPED | NO_BUFFERING;
                // staging is aligned to buffer_align_bytes and lives until synchronous completion or
                // blocking GetOverlappedResult drain after CancelIoEx.
                let ok = unsafe {
                    ReadFile(
                        self.handle.0,
                        staging.as_mut_ptr(),
                        step_u32,
                        &mut sync_read,
                        &mut ov,
                    )
                };

                let transferred = if ok != 0 {
                    sync_read as usize
                } else {
                    // SAFETY: immediate call after ReadFile returned 0.
                    let err = unsafe { GetLastError() };
                    if err == ERROR_HANDLE_EOF {
                        break;
                    }
                    if err != ERROR_IO_PENDING {
                        return Err(map_win32_err(cur_offset, step, err));
                    }

                    let mut active_ms = 0u64;
                    loop {
                        let tick_start = Instant::now();
                        // SAFETY: event handle is valid and exclusively owned.
                        let wait = unsafe { WaitForSingleObject(self.event.0, POLL_INTERVAL_MS) };
                        let tick_ms = u64::try_from(tick_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let (counted, _) = adjust_poll_step_ms(tick_ms, POLL_INTERVAL_MS);
                        active_ms = active_ms.saturating_add(counted);

                        if wait == WAIT_OBJECT_0 {
                            let mut done = 0u32;
                            // SAFETY: event signaled; handle and ov are alive on this frame.
                            let res_ok =
                                unsafe { GetOverlappedResult(self.handle.0, &ov, &mut done, 0) };
                            if res_ok != 0 {
                                break done as usize;
                            }
                            // SAFETY: immediate call after GetOverlappedResult failure.
                            let io_err = unsafe { GetLastError() };
                            if io_err == ERROR_HANDLE_EOF {
                                return Ok(total_copied);
                            }
                            return Err(map_win32_err(cur_offset, step, io_err));
                        }

                        let cancelled = self.cancel_flag.load(Ordering::SeqCst);
                        let timed_out = active_ms >= u64::from(BLOCK_TIMEOUT_MS);
                        let wait_failed = wait != WAIT_TIMEOUT;
                        if cancelled || timed_out || wait_failed {
                            // Mandatory cancel + blocking IRP drain to prevent kernel UAF on drop.
                            // SAFETY: handle and ov are valid and owned on this thread.
                            unsafe {
                                CancelIoEx(self.handle.0, &ov);
                            }
                            let mut drained = 0u32;
                            // SAFETY: bWait = 1 guarantees kernel releases `ov` and `staging`.
                            let drain_ok =
                                unsafe { GetOverlappedResult(self.handle.0, &ov, &mut drained, 1) };
                            if cancelled {
                                return Err(ReadFault::Cancelled);
                            }
                            if timed_out {
                                return Err(ReadFault::MediaError {
                                    offset: cur_offset,
                                    len: step,
                                    message: format!(
                                        "单块只读响应超时（>{} 秒），已跳过该块",
                                        BLOCK_TIMEOUT_MS / 1000
                                    ),
                                });
                            }
                            if drain_ok != 0 {
                                break drained as usize;
                            }
                            // SAFETY: immediate call after GetOverlappedResult failure.
                            let drain_err = unsafe { GetLastError() };
                            return Err(map_win32_err(cur_offset, step, drain_err));
                        }
                    }
                };

                if transferred == 0 {
                    break;
                }
                let copy_n = transferred.min(remaining);
                buf[total_copied..total_copied + copy_n]
                    .copy_from_slice(&self.buffer.as_slice()[..copy_n]);
                total_copied += copy_n;
                if transferred < step {
                    break;
                }
            }

            Ok(total_copied)
        }
    }

    fn map_win32_err(offset: u64, len: usize, code: u32) -> ReadFault {
        match classify_win32_read_error(code) {
            ReadErrorKind::Disconnect => ReadFault::Disconnected {
                message: describe_win32_read_error(code),
            },
            ReadErrorKind::InvalidParameter => ReadFault::InvalidAlignment {
                offset,
                len,
                sector_size: 0,
            },
            _ => ReadFault::MediaError {
                offset,
                len,
                message: describe_win32_read_error(code),
            },
        }
    }

    pub fn list_recovery_volumes_impl(worker_connected: bool) -> RecoveryVolumeListResponse {
        let sys_letter = system_drive_letter_upper();
        let is_elevated = is_current_process_elevated();
        // SAFETY: GetLogicalDrives takes no parameters and returns a 26-bit drive mask.
        let mask = unsafe { GetLogicalDrives() };
        let mut volumes = Vec::new();

        for bit in 0..26u8 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter_u8 = b'A' + bit;
            let letter = letter_u8 as char;
            let root = format!(r"{letter}:\");
            let wide_root = to_wide_null(&root);
            // SAFETY: wide_root is NUL-terminated.
            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
                continue;
            }

            let is_removable = drive_type == DRIVE_REMOVABLE;
            let is_system_drive = sys_letter == Some(letter_u8);
            let (label, filesystem, _serial) = query_volume_info_raw(&root);
            let (total_bytes, free_bytes) = query_volume_free_and_total(&root);
            let media_kind = detect_volume_media_kind(&root);
            let (dirty_bit, dirty_note) = query_volume_dirty_bit_non_throwing(letter);
            let volume_guid = query_volume_guid_for_mount_point(&root);

            let (supported, unsupported_reason) = match filesystem.as_deref() {
                Some(fs)
                    if fs.eq_ignore_ascii_case("NTFS")
                        || fs.eq_ignore_ascii_case("EXFAT")
                        || fs.eq_ignore_ascii_case("FAT32") =>
                {
                    (true, None)
                }
                Some(fs) => (
                    false,
                    Some(format!(
                        "当前支持 NTFS、exFAT 与 FAT32 纯只读恢复引擎，暂不支持 {fs}"
                    )),
                ),
                None => (
                    false,
                    Some("无法识别文件系统类型（可能为 RAW 或未解锁 BitLocker）".to_string()),
                ),
            };

            let deep_scan_supported =
                supported || (filesystem.is_none() && total_bytes > 0);

            volumes.push(RecoveryVolumeInfo {
                drive_letter: format!("{letter}:"),
                volume_root: root,
                label,
                filesystem,
                total_bytes,
                free_bytes,
                media_kind,
                is_removable,
                is_system_drive,
                dirty_bit,
                dirty_note,
                supported,
                deep_scan_supported,
                unsupported_reason,
                volume_guid,
            });
        }

        RecoveryVolumeListResponse {
            volumes,
            is_elevated,
            platform_supported: true,
            worker_connected,
        }
    }

    pub fn inspect_path_volume_identity(path: &Path) -> VolumeIdentityInfo {
        // Walk up to nearest existing ancestor so mounted-folder junctions resolve accurately.
        let mut probe = path.to_path_buf();
        while !probe.exists() {
            if let Some(parent) = probe.parent() {
                if parent == probe {
                    break;
                }
                probe = parent.to_path_buf();
            } else {
                break;
            }
        }

        let mount_root = query_volume_mount_root(&probe).unwrap_or_else(|| {
            let s = path.to_string_lossy();
            let b = s.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                format!(r"{}:\", (b[0] as char).to_ascii_uppercase())
            } else {
                String::new()
            }
        });

        if mount_root.is_empty() {
            return VolumeIdentityInfo::default();
        }

        let volume_guid = query_volume_guid_for_mount_point(&mount_root);
        let (_, filesystem, serial) = query_volume_info_raw(&mount_root);
        let (total_bytes, free_bytes) = query_volume_free_and_total(&mount_root);
        let drive_letter = {
            let b = mount_root.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
            } else {
                None
            }
        };

        VolumeIdentityInfo {
            volume_guid,
            volume_serial: if serial != 0 { Some(serial) } else { None },
            drive_letter,
            filesystem,
            free_bytes: if total_bytes > 0 { Some(free_bytes) } else { None },
            total_bytes: if total_bytes > 0 { Some(total_bytes) } else { None },
        }
    }

    pub fn with_open_volume_for_scan<T, F>(
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
        query_live_bitmap: bool,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
    {
        let _sleep_guard = SleepInhibitGuard::acquire();
        let _prio_guard = ThreadPriorityGuard::lower();
        let mut reader = WinVolumeReader::open(drive_letter, cancel_flag)?;
        let live_bitmap = if query_live_bitmap {
            reader.query_live_volume_bitmap()
        } else {
            None
        };
        f(&mut reader, live_bitmap)
    }

    pub fn with_open_volume_for_io<T, F>(
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
    {
        let mut reader = WinVolumeReader::open(drive_letter, cancel_flag)?;
        f(&mut reader)
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    use super::{RecoveryVolumeListResponse, VolumeIdentityInfo};
    use crate::recovery::ntfs::scanner::VolumeBitmapView;
    use crate::recovery::reader::VolumeReader;

    pub fn list_recovery_volumes_impl(_worker_connected: bool) -> RecoveryVolumeListResponse {
        RecoveryVolumeListResponse {
            volumes: Vec::new(),
            is_elevated: false,
            platform_supported: false,
            worker_connected: false,
        }
    }

    #[cfg(unix)]
    pub fn inspect_path_volume_identity(path: &Path) -> VolumeIdentityInfo {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let mut probe = path.to_path_buf();
        while !probe.exists() {
            if let Some(parent) = probe.parent() {
                if parent == probe || parent.as_os_str().is_empty() {
                    break;
                }
                probe = parent.to_path_buf();
            } else {
                break;
            }
        }
        if probe.as_os_str().is_empty() {
            probe = Path::new("/").to_path_buf();
        }
        let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
            return VolumeIdentityInfo::default();
        };
        // SAFETY: `libc::statvfs` is a C struct safely zero-initialized before syscall.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated; `st` points to valid writable storage.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            return VolumeIdentityInfo::default();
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
        VolumeIdentityInfo {
            free_bytes: if total > 0 { Some(free) } else { None },
            total_bytes: if total > 0 { Some(total) } else { None },
            ..VolumeIdentityInfo::default()
        }
    }

    #[cfg(not(unix))]
    pub fn inspect_path_volume_identity(_path: &Path) -> VolumeIdentityInfo {
        VolumeIdentityInfo::default()
    }

    pub fn with_open_volume_for_scan<T, F>(
        _drive_letter: char,
        _cancel_flag: Arc<AtomicBool>,
        _query_live_bitmap: bool,
        _f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
    {
        Err("当前平台暂不支持原生只读 NTFS / exFAT / FAT32 逻辑卷扫描".to_string())
    }

    pub fn with_open_volume_for_io<T, F>(
        _drive_letter: char,
        _cancel_flag: Arc<AtomicBool>,
        _f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
    {
        Err("当前平台暂不支持原生只读 NTFS / exFAT / FAT32 逻辑卷读取".to_string())
    }
}
