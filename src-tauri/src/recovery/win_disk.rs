//! Read-only physical drive reader (`\\.\PhysicalDriveN`) and raw layout parser.
//!
//! Safety invariants:
//! - Opens physical drives strictly with `GENERIC_READ` and shared read/write access.
//! - Uses `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` with bounded per-block timeout,
//!   cooperative `AtomicBool` cancellation, and mandatory `CancelIoEx` + blocking
//!   `GetOverlappedResult` IRP drain before returning on any non-signaled path.
//! - Contains zero write-to-disk or volume-locking operations.
//! - Delegates hardware serial normalization and layout SHA-256 directly to `diskops_proto`.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use diskops_proto::PartitionStyle;

use crate::recovery::part_search::backup_gpt::{
    GPT_LDM_DATA_GUID, GPT_LDM_METADATA_GUID, GPT_STORAGE_SPACES_GUID,
};
use crate::recovery::part_search::types::ByteRange;
use crate::recovery::reader::VolumeReader;
use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;
use diskops_proto::DiskFingerprint;

const DRIVE_LAYOUT_HEADER_SIZE: usize = 48;
const DRIVE_LAYOUT_ENTRY_SIZE: usize = 144;

/// Pure cross-platform summary extracted from unfiltered `DRIVE_LAYOUT_INFORMATION_EX` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPhysicalDriveLayout {
    pub partition_style: PartitionStyle,
    pub disk_id: Option<String>,
    pub live_partitions: Vec<ByteRange>,
    pub mbr_extended_containers: Vec<ByteRange>,
    pub is_ldm_dynamic: bool,
    pub is_storage_spaces_gpt: bool,
    pub has_active_boot: bool,
    pub gpt_first_usable_lba: Option<u64>,
    pub gpt_last_usable_lba: Option<u64>,
}

/// Parses unfiltered Windows `DRIVE_LAYOUT_INFORMATION_EX` bytes matching
/// `diskops-helper/src/win_backend.rs` field offsets and GUID formatting 1:1.
pub fn parse_drive_layout_for_physical_disk(
    raw: &[u8],
    logical_sector_size: u32,
) -> Result<ParsedPhysicalDriveLayout, String> {
    if raw.len() < DRIVE_LAYOUT_HEADER_SIZE {
        return Err("原始分区布局缓冲不足 48 字节".to_string());
    }
    let style_raw = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let part_count = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let partition_style = match style_raw {
        0 => PartitionStyle::Mbr,
        1 => PartitionStyle::Gpt,
        2 => PartitionStyle::Raw,
        _ => PartitionStyle::Unknown,
    };

    let disk_id = match partition_style {
        PartitionStyle::Mbr => {
            let sig = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            Some(format!("0x{sig:08X}"))
        }
        PartitionStyle::Gpt => {
            let d1 = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let d2 = u16::from_le_bytes([raw[12], raw[13]]);
            let d3 = u16::from_le_bytes([raw[14], raw[15]]);
            let d4 = &raw[16..24];
            Some(format!(
                "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
            ))
        }
        PartitionStyle::Raw | PartitionStyle::Unknown => None,
    };

    let (gpt_first_usable_lba, gpt_last_usable_lba) =
        if partition_style == PartitionStyle::Gpt && logical_sector_size > 0 {
            let start_usable = i64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]);
            let usable_len = i64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]);
            let sector = u64::from(logical_sector_size);
            if start_usable > 0 && usable_len >= i64::from(logical_sector_size) {
                let start_u64 = start_usable as u64;
                let len_u64 = usable_len as u64;
                let first = start_u64 / sector;
                let last = start_u64
                    .checked_add(len_u64)
                    .map(|end| end / sector)
                    .and_then(|end_lba| end_lba.checked_sub(1));
                (Some(first), last.filter(|&l| l >= first))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

    let (entry_chunks, _) = raw[DRIVE_LAYOUT_HEADER_SIZE..].as_chunks::<DRIVE_LAYOUT_ENTRY_SIZE>();
    if part_count > entry_chunks.len() {
        return Err(format!(
            "原始分区布局缓冲区截断：内核返回 {part_count} 个分区项但缓冲区仅容纳 {} 个",
            entry_chunks.len()
        ));
    }

    let mut live_partitions = Vec::new();
    let mut mbr_extended_containers = Vec::new();
    let mut is_ldm_dynamic = false;
    let mut is_storage_spaces_gpt = false;
    let mut has_active_boot = false;

    for (i, slice) in entry_chunks.iter().take(part_count).enumerate() {
        let entry_style = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let start_off = i64::from_le_bytes([
            slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14], slice[15],
        ]);
        let part_len = i64::from_le_bytes([
            slice[16], slice[17], slice[18], slice[19], slice[20], slice[21], slice[22], slice[23],
        ]);
        if part_len <= 0 || start_off <= 0 {
            continue;
        }
        let start_u64 = start_off as u64;
        let len_u64 = part_len as u64;
        let Some(end_u64) = start_u64.checked_add(len_u64) else {
            continue;
        };

        match entry_style {
            0 => {
                let pty = slice[32];
                let boot_ind = slice[33] != 0;
                if pty == 0x42 {
                    is_ldm_dynamic = true;
                }
                if boot_ind {
                    has_active_boot = true;
                }
                if pty == 0 {
                    continue;
                }
                let is_ext_type = matches!(pty, 0x05 | 0x0F | 0x85);
                if i < 4 && is_ext_type {
                    mbr_extended_containers.push(ByteRange::new(start_u64, end_u64));
                } else if !is_ext_type {
                    live_partitions.push(ByteRange::new(start_u64, end_u64));
                }
            }
            1 => {
                let mut type_guid = [0u8; 16];
                type_guid.copy_from_slice(&slice[32..48]);
                if type_guid == GPT_LDM_METADATA_GUID || type_guid == GPT_LDM_DATA_GUID {
                    is_ldm_dynamic = true;
                }
                if type_guid == GPT_STORAGE_SPACES_GUID {
                    is_storage_spaces_gpt = true;
                }
                live_partitions.push(ByteRange::new(start_u64, end_u64));
            }
            _ => {}
        }
    }

    Ok(ParsedPhysicalDriveLayout {
        partition_style,
        disk_id,
        live_partitions,
        mbr_extended_containers,
        is_ldm_dynamic,
        is_storage_spaces_gpt,
        has_active_boot,
        gpt_first_usable_lba,
        gpt_last_usable_lba,
    })
}

/// Opens a physical disk strictly read-only, validates optional `expected_fingerprint`,
/// runs `f`, and drops the handle immediately on return, error, or panic.
pub fn with_open_physical_disk<T, F>(
    disk_number: u32,
    expected_fingerprint: Option<&DiskFingerprint>,
    cancel_flag: Arc<AtomicBool>,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
{
    imp::with_open_physical_disk(disk_number, expected_fingerprint, cancel_flag, f)
}

#[cfg(windows)]
pub(crate) use imp::WinPhysicalDiskReader;

#[cfg(windows)]
mod imp {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::mem::{offset_of, size_of};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use diskops_proto::{normalize_disk_serial, sanitize_sector_size, DiskFingerprint};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF,
        ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_MORE_DATA, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeFileBackedVirtual, BusTypeSpaces, BusTypeVirtual, CreateFileW,
        GetVolumeNameForVolumeMountPointW, ReadFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_NO_BUFFERING,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageAccessAlignmentProperty, StorageDeviceProperty, DISK_EXTENT,
        DISK_GEOMETRY_EX, DRIVE_LAYOUT_INFORMATION_EX, GET_DISK_ATTRIBUTES, GET_LENGTH_INFORMATION,
        IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
        IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY,
        PARTITION_INFORMATION_EX, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, STORAGE_DEVICE_DESCRIPTOR,
        STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
    };
    use windows_sys::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

    use super::parse_drive_layout_for_physical_disk;
    use crate::disk_smart::surface_scan::{
        adjust_poll_step_ms, classify_win32_read_error, describe_win32_read_error,
        resolve_scan_geometry, AlignedBuffer, ReadErrorKind, ScanGeometry, BLOCK_TIMEOUT_MS,
        POLL_INTERVAL_MS,
    };
    use crate::disk_smart::win_ioctl::{to_wide_null, OwnedHandle};
    use crate::recovery::reader::{ReadFault, VolumeReader};
    use crate::recovery::win_volume::SleepInhibitGuard;
    use crate::recovery::worker_protocol::{
        verify_physical_disk_fingerprint, PhysicalDiskOpenMeta,
    };

    const DISK_ATTR_OFFLINE_BIT: u64 = 0x0000_0000_0000_0001;
    const DISK_ATTR_READ_ONLY_BIT: u64 = 0x0000_0000_0000_0002;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    const MAX_DRIVE_LAYOUT_PARTITIONS: usize = 256;
    const MAX_VOLUME_DISK_EXTENTS: usize = 64;
    const READER_BUF_BYTES: usize = 4 * 1024 * 1024;

    struct OwnedEvent(HANDLE);

    impl OwnedEvent {
        fn new_manual_reset() -> Result<Self, u32> {
            // SAFETY: unnamed manual-reset event, initially non-signaled.
            let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if h.is_null() {
                // SAFETY: immediate call after CreateEventW failure.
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
        // SAFETY: caller buffers live until immediate completion or blocking drain below.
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
        // SAFETY: bWait = 1 guarantees kernel releases `ov` and caller buffers before returning.
        let wait_ok = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 1) };
        if wait_ok != 0 {
            Ok(transferred)
        } else {
            // SAFETY: immediate call after GetOverlappedResult failure.
            Err(unsafe { GetLastError() })
        }
    }

    fn query_disk_length_overlapped(handle: HANDLE, event: HANDLE) -> Result<u64, String> {
        let mut info = GET_LENGTH_INFORMATION { Length: 0 };
        device_io_control_overlapped(
            handle,
            event,
            IOCTL_DISK_GET_LENGTH_INFO,
            ptr::null(),
            0,
            (&mut info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
        )
        .map_err(|code| format!("IOCTL_DISK_GET_LENGTH_INFO 失败（Win32 错误码 {code}）"))?;
        u64::try_from(info.Length).map_err(|_| "磁盘长度返回负数".to_string())
    }

    fn query_sector_sizes_overlapped(handle: HANDLE, event: HANDLE) -> Result<(u32, u32), String> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageAccessAlignmentProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 256];
        if let Ok(returned) = device_io_control_overlapped(
            handle,
            event,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
        ) {
            if (returned as usize) >= size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
                // SAFETY: returned bytes cover STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR.
                let desc = unsafe {
                    ptr::read_unaligned(buf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
                };
                if let Some(logical) = sanitize_sector_size(desc.BytesPerLogicalSector) {
                    let physical =
                        sanitize_sector_size(desc.BytesPerPhysicalSector).unwrap_or(logical);
                    return Ok((logical, physical));
                }
            }
        }

        let mut geom_buf = [0u8; 256];
        if let Ok(returned) = device_io_control_overlapped(
            handle,
            event,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            ptr::null(),
            0,
            geom_buf.as_mut_ptr().cast::<c_void>(),
            geom_buf.len() as u32,
        ) {
            if (returned as usize) >= size_of::<DISK_GEOMETRY_EX>() {
                // SAFETY: returned bytes cover DISK_GEOMETRY_EX.
                let geom =
                    unsafe { ptr::read_unaligned(geom_buf.as_ptr().cast::<DISK_GEOMETRY_EX>()) };
                if let Some(logical) = sanitize_sector_size(geom.Geometry.BytesPerSector) {
                    return Ok((logical, logical));
                }
            }
        }

        Err("无法读取目标磁盘的合法扇区大小（512..=4096 且为 2 的幂），已中止只读打开".to_string())
    }

    fn read_ascii_at(buf: &[u8], offset: u32) -> Option<String> {
        let off = offset as usize;
        if off == 0 || off >= buf.len() {
            return None;
        }
        let slice = &buf[off..];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        normalize_disk_serial(Some(String::from_utf8_lossy(&slice[..end]).as_ref()))
    }

    fn query_storage_device_info_overlapped(
        handle: HANDLE,
        event: HANDLE,
    ) -> (Option<String>, bool, bool) {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = vec![0u8; 4096];
        let Ok(returned) = device_io_control_overlapped(
            handle,
            event,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
        ) else {
            return (None, false, false);
        };
        if (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            return (None, false, false);
        }
        let valid = &buf[..(returned as usize).min(buf.len())];
        // SAFETY: valid length covers STORAGE_DEVICE_DESCRIPTOR.
        let desc =
            unsafe { ptr::read_unaligned(valid.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
        let serial = read_ascii_at(valid, desc.SerialNumberOffset);
        let is_storage_spaces = desc.BusType == BusTypeSpaces;
        let is_virtual = desc.BusType == BusTypeVirtual || desc.BusType == BusTypeFileBackedVirtual;
        (serial, is_virtual, is_storage_spaces)
    }

    fn query_disk_attributes_readonly_overlapped(handle: HANDLE, event: HANDLE) -> (bool, bool) {
        let mut attrs = GET_DISK_ATTRIBUTES {
            Version: size_of::<GET_DISK_ATTRIBUTES>() as u32,
            Reserved1: 0,
            Attributes: 0,
        };
        let Ok(returned) = device_io_control_overlapped(
            handle,
            event,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
            ptr::null(),
            0,
            (&mut attrs as *mut GET_DISK_ATTRIBUTES).cast::<c_void>(),
            size_of::<GET_DISK_ATTRIBUTES>() as u32,
        ) else {
            return (false, false);
        };
        if (returned as usize) < size_of::<GET_DISK_ATTRIBUTES>() {
            return (false, false);
        }
        (
            (attrs.Attributes & DISK_ATTR_READ_ONLY_BIT) != 0,
            (attrs.Attributes & DISK_ATTR_OFFLINE_BIT) != 0,
        )
    }

    fn query_raw_drive_layout_overlapped(handle: HANDLE, event: HANDLE) -> Result<Vec<u8>, String> {
        let header_size = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
        let entry_size = size_of::<PARTITION_INFORMATION_EX>();
        let mut cap = 16usize;

        loop {
            let mut buf = vec![0u8; header_size + cap * entry_size];
            match device_io_control_overlapped(
                handle,
                event,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                ptr::null(),
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
            ) {
                Ok(returned) => {
                    let valid = (returned as usize).min(buf.len());
                    if valid < header_size {
                        return Err("IOCTL_DISK_GET_DRIVE_LAYOUT_EX 返回数据不足".to_string());
                    }
                    buf.truncate(valid);
                    return Ok(buf);
                }
                Err(err)
                    if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA)
                        && cap < MAX_DRIVE_LAYOUT_PARTITIONS =>
                {
                    cap = (cap * 2).min(MAX_DRIVE_LAYOUT_PARTITIONS);
                }
                Err(err) => {
                    return Err(format!(
                        "IOCTL_DISK_GET_DRIVE_LAYOUT_EX 失败（Win32 错误码 {err}）"
                    ));
                }
            }
        }
    }

    fn wide_buf_to_opt_string(buf: &[u16]) -> Option<String> {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn system_drive_root_upper() -> String {
        let mut buf = [0u16; 260];
        // SAFETY: buf holds 260 writable u16 code units.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len >= 2 {
            let s = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
            let bytes = s.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
            }
        }
        "C:\\".to_string()
    }

    fn query_volume_disk_extents_sync(handle: HANDLE) -> Result<Vec<u32>, u32> {
        let header_size = offset_of!(VOLUME_DISK_EXTENTS, Extents);
        let extent_size = size_of::<DISK_EXTENT>();
        let mut cap = 4usize;

        loop {
            let mut buf = vec![0u8; header_size + cap * extent_size];
            let mut returned = 0u32;
            // SAFETY: handle is synchronous; buf matches provided length.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    ptr::null(),
                    0,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                let valid = (returned as usize).min(buf.len());
                if valid < header_size {
                    return Ok(Vec::new());
                }
                // SAFETY: valid >= header_size >= size_of::<u32>().
                let num = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let max_fit = (valid - header_size) / extent_size;
                if num > max_fit {
                    return Err(ERROR_INSUFFICIENT_BUFFER);
                }
                let mut out = Vec::with_capacity(num);
                for i in 0..num {
                    let off = header_size + i * extent_size;
                    // SAFETY: bounds checked by max_fit.
                    let ext =
                        unsafe { ptr::read_unaligned(buf.as_ptr().add(off).cast::<DISK_EXTENT>()) };
                    out.push(ext.DiskNumber);
                }
                return Ok(out);
            }
            // SAFETY: immediate call after DeviceIoControl failure.
            let err = unsafe { GetLastError() };
            if (err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER)
                && cap < MAX_VOLUME_DISK_EXTENTS
            {
                cap = (cap * 2).min(MAX_VOLUME_DISK_EXTENTS);
                continue;
            }
            return Err(err);
        }
    }

    fn resolve_physical_disks_for_mount_root(mount_root: &str) -> Vec<u32> {
        let mut normalized = mount_root.to_string();
        if !normalized.ends_with('\\') {
            normalized.push('\\');
        }
        let wide_mp = to_wide_null(&normalized);
        let mut guid_buf = [0u16; 128];
        // SAFETY: wide_mp is NUL-terminated; guid_buf holds 128 u16 code units.
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                wide_mp.as_ptr(),
                guid_buf.as_mut_ptr(),
                guid_buf.len() as u32,
            )
        };
        let mut candidates = Vec::new();
        if ok != 0 {
            if let Some(g) = wide_buf_to_opt_string(&guid_buf) {
                let dev = g.trim_end_matches('\\').to_string();
                if !dev.is_empty() {
                    candidates.push(dev);
                }
            }
        }
        let bytes = normalized.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let ch = (bytes[0] as char).to_ascii_uppercase();
            candidates.push(format!(r"\\.\{ch}:"));
        }

        let mut disks = BTreeSet::new();
        for dev in candidates {
            let wide_dev = to_wide_null(&dev);
            // Metadata-only zero desired access (no read/write data stream opened).
            // SAFETY: wide_dev is NUL-terminated.
            let raw = unsafe {
                CreateFileW(
                    wide_dev.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                continue;
            }
            let h = OwnedHandle(raw);
            if let Ok(nums) = query_volume_disk_extents_sync(h.0) {
                for n in nums {
                    disks.insert(n);
                }
            }
        }
        disks.into_iter().collect()
    }

    fn is_system_physical_disk(disk_number: u32, has_active_boot: bool) -> bool {
        if has_active_boot {
            return true;
        }
        let sys_root = system_drive_root_upper();
        let mut sys_disks = BTreeSet::new();
        for d in resolve_physical_disks_for_mount_root(&sys_root) {
            sys_disks.insert(d);
        }
        for d in resolve_physical_disks_for_mount_root("C:\\") {
            sys_disks.insert(d);
        }
        sys_disks.contains(&disk_number)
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

    pub(crate) struct WinPhysicalDiskOpenError {
        pub(crate) access_denied: bool,
        pub(crate) message: String,
    }

    pub(crate) struct WinPhysicalDiskReader {
        disk_number: u32,
        handle: OwnedHandle,
        event: OwnedEvent,
        geometry: ScanGeometry,
        exact_disk_length_bytes: u64,
        buffer: AlignedBuffer,
        cancel_flag: Arc<AtomicBool>,
    }

    impl WinPhysicalDiskReader {
        pub(crate) fn open_checked(
            disk_number: u32,
            cancel_flag: Arc<AtomicBool>,
        ) -> Result<Self, WinPhysicalDiskOpenError> {
            let path = format!(r"\\.\PhysicalDrive{disk_number}");
            let wide = to_wide_null(&path);
            // Strictly read-only handle on physical disk.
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
                    return Err(WinPhysicalDiskOpenError {
                        access_denied: true,
                        message: format!(
                            "只读打开物理磁盘 PhysicalDrive{disk_number} 需要管理员权限。请在 UAC 提示中允许只读提权助手运行，或以管理员身份启动 RepoSlim。"
                        ),
                    });
                }
                return Err(WinPhysicalDiskOpenError {
                    access_denied: false,
                    message: format!(
                        "无法以只读方式打开物理磁盘 PhysicalDrive{disk_number}：{}",
                        describe_win32_read_error(code)
                    ),
                });
            }

            let handle = OwnedHandle(raw);
            let event = OwnedEvent::new_manual_reset().map_err(|code| WinPhysicalDiskOpenError {
                access_denied: false,
                message: format!("创建异步只读 I/O 事件失败（错误码 {code}）"),
            })?;

            let exact_disk_length_bytes =
                query_disk_length_overlapped(handle.0, event.0).map_err(|message| {
                    WinPhysicalDiskOpenError {
                        access_denied: false,
                        message,
                    }
                })?;
            let (logical_sector, physical_sector) =
                query_sector_sizes_overlapped(handle.0, event.0).map_err(|message| {
                    WinPhysicalDiskOpenError {
                        access_denied: false,
                        message,
                    }
                })?;

            let geometry = resolve_scan_geometry(
                exact_disk_length_bytes,
                Some(logical_sector),
                Some(physical_sector),
            )
            .map_err(|message| WinPhysicalDiskOpenError {
                access_denied: false,
                message,
            })?;

            let buf_len = usize::try_from((READER_BUF_BYTES as u64).min(geometry.scannable_bytes))
                .map_err(|_| WinPhysicalDiskOpenError {
                    access_denied: false,
                    message: "只读缓冲区尺寸溢出".to_string(),
                })?;
            let buffer = AlignedBuffer::new(buf_len, geometry.buffer_align_bytes).map_err(
                |message| WinPhysicalDiskOpenError {
                    access_denied: false,
                    message,
                },
            )?;

            Ok(Self {
                disk_number,
                handle,
                event,
                geometry,
                exact_disk_length_bytes,
                buffer,
                cancel_flag,
            })
        }

        pub(crate) fn query_physical_disk_metadata(&self) -> Result<PhysicalDiskOpenMeta, String> {
            let (serial_number, is_virtual_disk, bus_storage_spaces) =
                query_storage_device_info_overlapped(self.handle.0, self.event.0);
            let (is_read_only, is_offline) =
                query_disk_attributes_readonly_overlapped(self.handle.0, self.event.0);
            let raw_layout = query_raw_drive_layout_overlapped(self.handle.0, self.event.0)?;
            let parsed = parse_drive_layout_for_physical_disk(
                &raw_layout,
                self.geometry.logical_sector_size,
            )?;

            let fingerprint = DiskFingerprint::from_raw_layout(
                serial_number.as_deref(),
                self.exact_disk_length_bytes,
                parsed.partition_style,
                parsed.disk_id,
                &raw_layout,
            );
            let is_system_disk = is_system_physical_disk(self.disk_number, parsed.has_active_boot);

            Ok(PhysicalDiskOpenMeta {
                disk_size_bytes: self.exact_disk_length_bytes,
                logical_sector_size: self.geometry.logical_sector_size,
                physical_sector_size: self.geometry.physical_sector_size,
                buffer_align_bytes: self.geometry.buffer_align_bytes.min(u32::MAX as usize) as u32,
                fingerprint,
                is_read_only,
                is_offline,
                is_virtual_disk,
                is_ldm_dynamic: parsed.is_ldm_dynamic,
                is_storage_spaces: bus_storage_spaces || parsed.is_storage_spaces_gpt,
                is_system_disk,
                live_partitions: parsed.live_partitions,
                mbr_extended_containers: parsed.mbr_extended_containers,
                gpt_first_usable_lba: parsed.gpt_first_usable_lba,
                gpt_last_usable_lba: parsed.gpt_last_usable_lba,
            })
        }
    }

    impl VolumeReader for WinPhysicalDiskReader {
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
                // SAFETY: handle opened with OVERLAPPED | NO_BUFFERING; staging stays aligned
                // and alive until immediate completion or blocking GetOverlappedResult drain.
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
                        let tick_ms =
                            u64::try_from(tick_start.elapsed().as_millis()).unwrap_or(u64::MAX);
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
                            // Mandatory cancel + blocking IRP drain before dropping stack `ov`.
                            // SAFETY: handle and ov are valid on this thread.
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

    pub fn with_open_physical_disk<T, F>(
        disk_number: u32,
        expected_fingerprint: Option<&DiskFingerprint>,
        cancel_flag: Arc<AtomicBool>,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
    {
        let _sleep_guard = SleepInhibitGuard::acquire();
        let mut reader = WinPhysicalDiskReader::open_checked(disk_number, cancel_flag)
            .map_err(|err| err.message)?;
        let meta = reader.query_physical_disk_metadata()?;
        if let Some(expected) = expected_fingerprint {
            verify_physical_disk_fingerprint(expected, &meta.fingerprint)
                .map_err(|err| err.to_string())?;
        }
        f(&mut reader, &meta)
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    use diskops_proto::DiskFingerprint;

    use crate::recovery::reader::VolumeReader;
    use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;

    pub fn with_open_physical_disk<T, F>(
        _disk_number: u32,
        _expected_fingerprint: Option<&DiskFingerprint>,
        _cancel_flag: Arc<AtomicBool>,
        _f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
    {
        Err("当前平台暂不支持原生只读物理磁盘访问".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn put_i64(buf: &mut [u8], off: usize, val: i64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    #[test]
    fn parse_mbr_layout_extracts_extended_container_logical_ldm_and_boot() {
        let mut raw = vec![0u8; 48 + 6 * 144];
        put_u32(&mut raw, 0, 0); // MBR
        put_u32(&mut raw, 4, 6);
        put_u32(&mut raw, 8, 0xDEAD_BEEF);

        // Slot 0: Primary NTFS, active boot.
        let e0 = &mut raw[48..48 + 144];
        put_u32(e0, 0, 0);
        put_i64(e0, 8, 1_048_576);
        put_i64(e0, 16, 10_485_760);
        e0[32] = 0x07;
        e0[33] = 0x80;

        // Slot 1: Extended container 0x0F.
        let e1 = &mut raw[48 + 144..48 + 2 * 144];
        put_u32(e1, 0, 0);
        put_i64(e1, 8, 16_777_216);
        put_i64(e1, 16, 67_108_864);
        e1[32] = 0x0F;

        // Slot 2: Empty slot.
        let e2 = &mut raw[48 + 2 * 144..48 + 3 * 144];
        put_u32(e2, 0, 0);
        put_i64(e2, 8, 0);
        put_i64(e2, 16, 0);

        // Slot 3: LDM partition 0x42.
        let e3 = &mut raw[48 + 3 * 144..48 + 4 * 144];
        put_u32(e3, 0, 0);
        put_i64(e3, 8, 100_000_000);
        put_i64(e3, 16, 4_096_000);
        e3[32] = 0x42;

        // Slot 4: EBR link (0x05) inside extended chain — must be excluded from both lists.
        let e4 = &mut raw[48 + 4 * 144..48 + 5 * 144];
        put_u32(e4, 0, 0);
        put_i64(e4, 8, 16_777_216);
        put_i64(e4, 16, 32_768);
        e4[32] = 0x05;

        // Slot 5: Logical partition.
        let e5 = &mut raw[48 + 5 * 144..48 + 6 * 144];
        put_u32(e5, 0, 0);
        put_i64(e5, 8, 17_825_792);
        put_i64(e5, 16, 8_388_608);
        e5[32] = 0x07;

        let parsed = parse_drive_layout_for_physical_disk(&raw, 512).expect("parse mbr");
        assert_eq!(parsed.partition_style, PartitionStyle::Mbr);
        assert_eq!(parsed.disk_id.as_deref(), Some("0xDEADBEEF"));
        assert!(parsed.is_ldm_dynamic);
        assert!(!parsed.is_storage_spaces_gpt);
        assert!(parsed.has_active_boot);
        assert_eq!(
            parsed.mbr_extended_containers,
            vec![ByteRange::new(16_777_216, 16_777_216 + 67_108_864)]
        );
        assert_eq!(
            parsed.live_partitions,
            vec![
                ByteRange::new(1_048_576, 1_048_576 + 10_485_760),
                ByteRange::new(100_000_000, 100_000_000 + 4_096_000),
                ByteRange::new(17_825_792, 17_825_792 + 8_388_608),
            ]
        );
        assert_eq!(parsed.gpt_first_usable_lba, None);
        assert_eq!(parsed.gpt_last_usable_lba, None);

        let fp = DiskFingerprint::from_raw_layout(
            Some("  SN-MBR-1  "),
            256_000_000,
            parsed.partition_style,
            parsed.disk_id,
            &raw,
        );
        assert_eq!(fp.serial_number.as_deref(), Some("SN-MBR-1"));
        assert_eq!(
            fp.raw_layout_sha256,
            diskops_proto::compute_raw_layout_sha256(&raw)
        );
    }

    #[test]
    fn parse_gpt_layout_extracts_guid_usable_lbas_ldm_and_storage_spaces() {
        let mut raw = vec![0u8; 48 + 2 * 144];
        put_u32(&mut raw, 0, 1); // GPT
        put_u32(&mut raw, 4, 2);
        // DiskId GUID: 12345678-9abc-def0-1122-334455667788
        put_u32(&mut raw, 8, 0x1234_5678);
        put_u16(&mut raw, 12, 0x9ABC);
        put_u16(&mut raw, 14, 0xDEF0);
        raw[16..24].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        // StartingUsableOffset = LBA 34 * 512, UsableLength = 1000 sectors * 512.
        put_i64(&mut raw, 24, 34 * 512);
        put_i64(&mut raw, 32, 1000 * 512);

        // Entry 0: LDM metadata GUID.
        let e0 = &mut raw[48..48 + 144];
        put_u32(e0, 0, 1);
        put_i64(e0, 8, 34 * 512);
        put_i64(e0, 16, 2048 * 512);
        e0[32..48].copy_from_slice(&GPT_LDM_METADATA_GUID);

        // Entry 1: Storage Spaces GUID.
        let e1 = &mut raw[48 + 144..48 + 2 * 144];
        put_u32(e1, 0, 1);
        put_i64(e1, 8, 4096 * 512);
        put_i64(e1, 16, 8192 * 512);
        e1[32..48].copy_from_slice(&GPT_STORAGE_SPACES_GUID);

        let parsed = parse_drive_layout_for_physical_disk(&raw, 512).expect("parse gpt");
        assert_eq!(parsed.partition_style, PartitionStyle::Gpt);
        assert_eq!(
            parsed.disk_id.as_deref(),
            Some("12345678-9abc-def0-1122-334455667788")
        );
        assert!(parsed.is_ldm_dynamic);
        assert!(parsed.is_storage_spaces_gpt);
        assert!(parsed.mbr_extended_containers.is_empty());
        assert_eq!(parsed.gpt_first_usable_lba, Some(34));
        assert_eq!(parsed.gpt_last_usable_lba, Some(1033));
        assert_eq!(parsed.live_partitions.len(), 2);
    }

    #[test]
    fn parse_drive_layout_rejects_short_or_truncated_buffers() {
        assert!(parse_drive_layout_for_physical_disk(&[0u8; 47], 512).is_err());
        let mut trunc = vec![0u8; 48];
        put_u32(&mut trunc, 0, 0);
        put_u32(&mut trunc, 4, 1); // claims 1 entry, buffer holds 0
        assert!(parse_drive_layout_for_physical_disk(&trunc, 512).is_err());
    }
}
