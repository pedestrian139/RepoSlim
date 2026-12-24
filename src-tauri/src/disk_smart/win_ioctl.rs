use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED,
    ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeAta, BusTypeAtapi, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme, BusTypeRAID,
    BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUsb, BusTypeVirtual,
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme, StorageAccessAlignmentProperty,
    StorageAdapterProtocolSpecificProperty, StorageDeviceProperty,
    StorageDeviceProtocolSpecificProperty, DISK_GEOMETRY_EX, DRIVE_LAYOUT_INFORMATION_EX,
    FSCTL_IS_VOLUME_DIRTY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
    READ_ATTRIBUTES, READ_ATTRIBUTE_BUFFER_SIZE, SENDCMDINPARAMS, SENDCMDOUTPARAMS, SMART_CMD,
    SMART_CYL_HI, SMART_CYL_LOW, SMART_RCV_DRIVE_DATA, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY,
    STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::parser::{
    evaluate_disk_health, parse_ata_smart_attributes, parse_nvme_health_log, DiskHealthStatus,
    DiskProtocol, ParsedSmartPayload, ATA_SMART_DATA_LEN, NVME_HEALTH_LOG_LEN,
};
use super::partition::{
    build_readonly_chkdsk_command, classify_gpt_partition_type, classify_layout_error,
    classify_mbr_partition_type, evaluate_partition_alignment, is_mbr_extended_container,
    map_partition_style, parse_dirty_bit_flags, resolve_alignment_unit, sanitize_sector_size,
    DirtyBitStatus, DirtyQueryFailure, DiskPartitionEntry, DiskPartitionLayout, MountedVolumeInfo,
    PartitionLayoutStatus, PartitionTableStyle,
};
use super::{current_unix_ms, DiskSmartEntry, DiskSmartReport};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const MAX_PHYSICAL_DRIVE_PROBE: u32 = 16;
const MAX_PHYSICAL_DRIVE_INDEX: u32 = 64;
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;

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

struct DeviceDescriptorInfo {
    model: String,
    serial_number: Option<String>,
    firmware_version: Option<String>,
    bus_type: String,
    protocol: DiskProtocol,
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
    disk_volumes_map: BTreeMap<u32, Vec<MountedVolumeInfo>>,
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

fn query_volume_info(root_path: &str) -> (Option<String>, Option<String>) {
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
        return (None, None);
    }
    (
        wide_buf_to_opt_string(&label_buf),
        wide_buf_to_opt_string(&fs_buf),
    )
}

fn query_volume_dirty_bit(letter: char) -> (DirtyBitStatus, Option<String>) {
    let volume_path = format!(r"\\.\{letter}:");
    let handle = match open_device(&volume_path, GENERIC_READ) {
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

fn map_logical_drives_to_physical() -> LogicalDriveMaps {
    let mut drive_map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut capacity_map: BTreeMap<u32, u64> = BTreeMap::new();
    let mut partition_volume_map: BTreeMap<(u32, u32), MountedVolumeInfo> = BTreeMap::new();
    let mut disk_volumes_map: BTreeMap<u32, Vec<MountedVolumeInfo>> = BTreeMap::new();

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

        let mut dev_num = STORAGE_DEVICE_NUMBER {
            DeviceType: 0,
            DeviceNumber: 0,
            PartitionNumber: 0,
        };
        let mut bytes_returned = 0u32;
        // SAFETY: output pointer and byte size match STORAGE_DEVICE_NUMBER.
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                ptr::null(),
                0,
                (&mut dev_num as *mut STORAGE_DEVICE_NUMBER).cast::<c_void>(),
                size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            continue;
        }

        let drive_letter = format!("{letter}:");
        drive_map
            .entry(dev_num.DeviceNumber)
            .or_default()
            .push(drive_letter.clone());

        let (volume_label, filesystem) = query_volume_info(&root_path);
        let (dirty_bit, dirty_note) = query_volume_dirty_bit(letter);
        let chkdsk_command = if dirty_bit == DirtyBitStatus::Dirty {
            build_readonly_chkdsk_command(&drive_letter)
        } else {
            None
        };
        let vol_info = MountedVolumeInfo {
            drive_letter,
            volume_label,
            filesystem,
            dirty_bit,
            dirty_note,
            chkdsk_command,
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

        let mut total_bytes = 0u64;
        // SAFETY: wide_root is NUL-terminated; total_bytes is valid writable memory.
        let space_ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_root.as_ptr(),
                ptr::null_mut(),
                &mut total_bytes,
                ptr::null_mut(),
            )
        };
        if space_ok != 0 && total_bytes > 0 {
            capacity_map
                .entry(dev_num.DeviceNumber)
                .and_modify(|sum| *sum = sum.saturating_add(total_bytes))
                .or_insert(total_bytes);
        }
    }

    LogicalDriveMaps {
        drive_map,
        capacity_map,
        partition_volume_map,
        disk_volumes_map,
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

fn query_drive_layout_ex(
    handle: HANDLE,
    physical_index: u32,
    logical_sector_size: Option<u32>,
    physical_sector_size: Option<u32>,
    partition_volume_map: &BTreeMap<(u32, u32), MountedVolumeInfo>,
    disk_volumes: &[MountedVolumeInfo],
) -> Result<DiskPartitionLayout, u32> {
    let header_size = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let entry_size = size_of::<PARTITION_INFORMATION_EX>();
    let mut capacity_entries = 16usize;
    let mut out_buf: Vec<u8>;
    let valid_len: usize;

    loop {
        let alloc_len = size_of::<DRIVE_LAYOUT_INFORMATION_EX>()
            .saturating_add(capacity_entries.saturating_mul(entry_size));
        out_buf = vec![0u8; alloc_len];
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
            valid_len = (bytes_returned as usize).min(out_buf.len());
            break;
        }
        // SAFETY: immediate call after DeviceIoControl failure on same thread.
        let err = unsafe { GetLastError() };
        if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA) && capacity_entries < 256 {
            capacity_entries = (capacity_entries * 2).min(256);
            continue;
        }
        return Err(err);
    }

    if valid_len < header_size {
        return Err(0);
    }
    // SAFETY: valid_len >= header_size.
    let style_raw = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<u32>()) };
    let partition_count =
        unsafe { ptr::read_unaligned(out_buf.as_ptr().add(4).cast::<u32>()) } as usize;
    let table_style = map_partition_style(style_raw);

    let max_fit = valid_len.saturating_sub(header_size) / entry_size;
    let count = partition_count.min(max_fit);
    let mut partitions = Vec::new();

    for i in 0..count {
        let entry_offset = header_size.saturating_add(i.saturating_mul(entry_size));
        if entry_offset.saturating_add(entry_size) > valid_len {
            break;
        }
        // SAFETY: bounds checked above.
        let entry = unsafe {
            ptr::read_unaligned(
                out_buf
                    .as_ptr()
                    .add(entry_offset)
                    .cast::<PARTITION_INFORMATION_EX>(),
            )
        };
        if entry.PartitionLength <= 0 {
            continue;
        }
        let size_bytes = u64::try_from(entry.PartitionLength).unwrap_or(0);
        let starting_offset = u64::try_from(entry.StartingOffset).unwrap_or(0);
        let entry_style = map_partition_style(entry.PartitionStyle as u32);

        let type_label = match entry_style {
            PartitionTableStyle::Gpt => {
                // SAFETY: entry_style == Gpt guarantees Anonymous.Gpt is active.
                let guid = unsafe { entry.Anonymous.Gpt.PartitionType };
                if guid.data1 == 0 && guid.data2 == 0 && guid.data3 == 0 && guid.data4 == [0; 8] {
                    continue;
                }
                classify_gpt_partition_type(guid.data1, guid.data2, guid.data3, guid.data4)
                    .to_string()
            }
            PartitionTableStyle::Mbr => {
                // SAFETY: entry_style == Mbr guarantees Anonymous.Mbr is active.
                let pty = unsafe { entry.Anonymous.Mbr.PartitionType };
                if pty == 0 || (is_mbr_extended_container(pty) && entry.PartitionNumber == 0) {
                    continue;
                }
                classify_mbr_partition_type(pty)
            }
            _ => "未识别分区".to_string(),
        };

        let (alignment_status, alignment_unit_bytes) =
            evaluate_partition_alignment(starting_offset, physical_sector_size);

        let mounted = if entry.PartitionNumber > 0 {
            partition_volume_map.get(&(physical_index, entry.PartitionNumber))
        } else {
            None
        };

        let (drive_letter, volume_label, filesystem, dirty_bit, dirty_note, chkdsk_command) =
            match mounted {
                Some(vol) => (
                    Some(vol.drive_letter.clone()),
                    vol.volume_label.clone(),
                    vol.filesystem.clone(),
                    vol.dirty_bit,
                    vol.dirty_note.clone(),
                    vol.chkdsk_command.clone(),
                ),
                None => (None, None, None, DirtyBitStatus::Unknown, None, None),
            };

        partitions.push(DiskPartitionEntry {
            partition_number: entry.PartitionNumber,
            starting_offset,
            size_bytes,
            type_label,
            drive_letter,
            volume_label,
            filesystem,
            alignment_status,
            alignment_unit_bytes,
            dirty_bit,
            dirty_note,
            chkdsk_command,
        });
    }

    Ok(DiskPartitionLayout {
        status: PartitionLayoutStatus::Available,
        table_style,
        logical_sector_size,
        physical_sector_size,
        alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
        status_note: None,
        partitions,
        volumes: disk_volumes.to_vec(),
    })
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
fn map_bus_type(bus: i32) -> (&'static str, DiskProtocol) {
    match bus {
        BusTypeNvme => ("NVMe", DiskProtocol::Nvme),
        BusTypeSata => ("SATA", DiskProtocol::Sata),
        BusTypeAta | BusTypeAtapi => ("ATA", DiskProtocol::Sata),
        BusTypeUsb => ("USB", DiskProtocol::Usb),
        BusTypeVirtual | BusTypeFileBackedVirtual | BusTypeSpaces => {
            ("Virtual", DiskProtocol::Virtual)
        }
        BusTypeRAID => ("RAID", DiskProtocol::Unknown),
        BusTypeScsi => ("SCSI", DiskProtocol::Unknown),
        BusTypeSas => ("SAS", DiskProtocol::Unknown),
        BusTypeSd | BusTypeMmc => ("SD/MMC", DiskProtocol::Virtual),
        _ => ("Unknown", DiskProtocol::Unknown),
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
    let (bus_label, protocol) = map_bus_type(desc.BusType);

    Ok(DeviceDescriptorInfo {
        model: combine_model(vendor, product),
        serial_number,
        firmware_version,
        bus_type: bus_label.to_string(),
        protocol,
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
    let drive_map = maps.drive_map;
    let capacity_map = maps.capacity_map;
    let partition_volume_map = maps.partition_volume_map;
    let disk_volumes_map = maps.disk_volumes_map;

    let mut candidates = BTreeSet::new();
    for idx in 0..MAX_PHYSICAL_DRIVE_PROBE {
        candidates.insert(idx);
    }
    for &idx in drive_map.keys() {
        if idx <= MAX_PHYSICAL_DRIVE_INDEX {
            candidates.insert(idx);
        }
    }

    let mut disks = Vec::new();
    for idx in candidates {
        let device_path = format!(r"\\.\PhysicalDrive{idx}");
        let drive_letters = drive_map.get(&idx).cloned().unwrap_or_default();
        let fallback_capacity = capacity_map.get(&idx).copied().unwrap_or(0);
        let disk_volumes = disk_volumes_map.get(&idx).cloned().unwrap_or_default();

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
        });

        let (read_handle, read_access_denied) = match open_device(&device_path, GENERIC_READ) {
            Ok(h) => (Some(h), false),
            Err(ERROR_ACCESS_DENIED) => (None, true),
            Err(_) => (None, false),
        };
        let capacity_bytes = read_handle
            .as_ref()
            .and_then(|h| query_disk_capacity(h.0).ok())
            .filter(|&c| c > 0)
            .unwrap_or(fallback_capacity);

        let (logical_sector_size, physical_sector_size) = query_access_alignment(meta_handle.0);
        let layout_handle = read_handle.as_ref().map_or(meta_handle.0, |h| h.0);
        let partition_layout = match query_drive_layout_ex(
            layout_handle,
            idx,
            logical_sector_size,
            physical_sector_size,
            &partition_volume_map,
            &disk_volumes,
        ) {
            Ok(layout) => layout,
            Err(err) => {
                let effective_err = if read_access_denied && err != ERROR_ACCESS_DENIED {
                    ERROR_ACCESS_DENIED
                } else {
                    err
                };
                classify_layout_error(
                    effective_err,
                    logical_sector_size,
                    physical_sector_size,
                    disk_volumes,
                )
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

#[cfg(test)]
mod tests {
    use super::*;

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
