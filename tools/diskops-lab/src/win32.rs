//! Pure `extern "system"` Win32 / VirtDisk / NTDLL FFI bindings, IOCTL constants,
//! 4096-byte aligned buffer allocator (required for `FILE_FLAG_NO_BUFFERING`), and
//! structured Win32 error reporting.

#![allow(
    non_camel_case_types,
    non_snake_case,
    dead_code,
    clippy::upper_case_acronyms
)]

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Basic Win32 primitive types
// ---------------------------------------------------------------------------

pub type HANDLE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type BOOL = i32;
pub type BOOLEAN = u8;
pub type DWORD = u32;
pub type ULONG = u32;
pub type USHORT = u16;
pub type WCHAR = u16;
pub type NTSTATUS = i32;

pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

// ---------------------------------------------------------------------------
// Access, Share, Creation & Flags
// ---------------------------------------------------------------------------

pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const FILE_READ_ATTRIBUTES: DWORD = 0x0000_0080;
pub const SYNCHRONIZE: DWORD = 0x0010_0000;

pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
pub const FILE_SHARE_DELETE: DWORD = 0x0000_0004;

pub const CREATE_ALWAYS: DWORD = 2;
pub const OPEN_EXISTING: DWORD = 3;
pub const OPEN_ALWAYS: DWORD = 4;

pub const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;
pub const FILE_FLAG_WRITE_THROUGH: DWORD = 0x8000_0000;
pub const FILE_FLAG_NO_BUFFERING: DWORD = 0x2000_0000;
pub const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;

pub const FILE_BEGIN: DWORD = 0;
pub const FILE_END: DWORD = 2;

pub const FORMAT_MESSAGE_FROM_SYSTEM: DWORD = 0x0000_1000;
pub const FORMAT_MESSAGE_IGNORE_INSERTS: DWORD = 0x0000_0200;

pub const WAIT_OBJECT_0: DWORD = 0;
pub const INFINITE: DWORD = 0xFFFF_FFFF;

// Common Win32 Error Codes
pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_FILE_NOT_FOUND: DWORD = 2;
pub const ERROR_PATH_NOT_FOUND: DWORD = 3;
pub const ERROR_ACCESS_DENIED: DWORD = 5;
pub const ERROR_NOT_READY: DWORD = 21;
pub const ERROR_SHARING_VIOLATION: DWORD = 32;
pub const ERROR_LOCK_VIOLATION: DWORD = 33;
pub const ERROR_HANDLE_EOF: DWORD = 38;
pub const ERROR_NOT_SUPPORTED: DWORD = 50;
pub const ERROR_INVALID_PARAMETER: DWORD = 87;
pub const ERROR_DISK_FULL: DWORD = 112;
pub const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
pub const ERROR_MORE_DATA: DWORD = 234;
pub const ERROR_NO_MORE_FILES: DWORD = 18;

// ---------------------------------------------------------------------------
// IOCTL & FSCTL Control Codes (verified against Windows SDK winioctl.h)
// ---------------------------------------------------------------------------

pub const IOCTL_STORAGE_QUERY_PROPERTY: DWORD = 0x002D_1400;
pub const IOCTL_STORAGE_GET_DEVICE_NUMBER: DWORD = 0x002D_1080;

pub const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: DWORD = 0x0007_0050;
pub const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: DWORD = 0x0007_C054;
pub const IOCTL_DISK_CREATE_DISK: DWORD = 0x0007_C058;
pub const IOCTL_DISK_GET_LENGTH_INFO: DWORD = 0x0007_405C;
pub const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: DWORD = 0x0007_00A0;
pub const IOCTL_DISK_GROW_PARTITION: DWORD = 0x0007_C0D0;
pub const IOCTL_DISK_GET_DISK_ATTRIBUTES: DWORD = 0x0007_00F0;
pub const IOCTL_DISK_SET_DISK_ATTRIBUTES: DWORD = 0x0007_C0F4;
pub const IOCTL_DISK_UPDATE_PROPERTIES: DWORD = 0x0007_0140;

pub const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: DWORD = 0x0056_0000;

pub const FSCTL_LOCK_VOLUME: DWORD = 0x0009_0018;
pub const FSCTL_UNLOCK_VOLUME: DWORD = 0x0009_001C;
pub const FSCTL_DISMOUNT_VOLUME: DWORD = 0x0009_0020;
pub const FSCTL_GET_NTFS_VOLUME_DATA: DWORD = 0x0009_0064;
pub const FSCTL_GET_VOLUME_BITMAP: DWORD = 0x0009_006F;
pub const FSCTL_GET_RETRIEVAL_POINTERS: DWORD = 0x0009_0073;
pub const FSCTL_MOVE_FILE: DWORD = 0x0009_0074;
pub const FSCTL_ALLOW_EXTENDED_DASD_IO: DWORD = 0x0009_0083;
pub const FSCTL_EXTEND_VOLUME: DWORD = 0x0009_00F0;
pub const FSCTL_SHRINK_VOLUME: DWORD = 0x0009_01B0;

// Storage bus type & disk attributes
pub const BUS_TYPE_FILE_BACKED_VIRTUAL: u32 = 0x0F;
pub const DISK_ATTRIBUTE_OFFLINE: u64 = 0x0000_0000_0000_0001;
pub const DISK_ATTRIBUTE_READ_ONLY: u64 = 0x0000_0000_0000_0002;

// Partition styles
pub const PARTITION_STYLE_MBR: u32 = 0;
pub const PARTITION_STYLE_GPT: u32 = 1;
pub const PARTITION_STYLE_RAW: u32 = 2;

// Shrink volume request types
pub const SHRINK_PREPARE: u32 = 1;
pub const SHRINK_COMMIT: u32 = 2;
pub const SHRINK_ABORT: u32 = 3;

// GPT Partition Type GUIDs & Attributes
pub const PARTITION_BASIC_DATA_GUID: Guid = Guid {
    data1: 0xEBD0_A0A2,
    data2: 0xB9E5,
    data3: 0x4433,
    data4: [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
};

/// Microsoft Recovery Environment (WinRE) partition type GUID
pub const PARTITION_WINRE_GUID: Guid = Guid {
    data1: 0xDE94_BBA4,
    data2: 0x06D1,
    data3: 0x4D40,
    data4: [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC],
};

pub const GPT_ATTRIBUTE_PLATFORM_REQUIRED: u64 = 0x0000_0000_0000_0001;
pub const GPT_BASIC_DATA_ATTRIBUTE_NO_DRIVE_LETTER: u64 = 0x8000_0000_0000_0000;

/// Microsoft Virtual Storage Vendor GUID: {EC984AEC-A0F9-47e9-901F-71415A66345B}
pub const VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT: Guid = Guid {
    data1: 0xEC98_4AEC,
    data2: 0xA0F9,
    data3: 0x47E9,
    data4: [0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B],
};

pub const VIRTUAL_STORAGE_TYPE_DEVICE_VHDX: ULONG = 3;

// ---------------------------------------------------------------------------
// Win32 ABI Structs (verified x64 layouts)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const ZERO: Self = Self {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };

    /// Generate a unique RFC 4122 v4 GUID without extra crate dependencies.
    pub fn new_v4() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        let mut h = Sha256::new();
        h.update(nanos.to_le_bytes());
        h.update(seq.to_le_bytes());
        h.update(pid.to_le_bytes());
        let digest = h.finalize();

        let mut b = [0u8; 16];
        b.copy_from_slice(&digest[..16]);
        // Version 4 & RFC 4122 variant
        b[7] = (b[7] & 0x0F) | 0x40;
        b[8] = (b[8] & 0x3F) | 0x80;

        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.data1.to_le_bytes());
        out[4..6].copy_from_slice(&self.data2.to_le_bytes());
        out[6..8].copy_from_slice(&self.data3.to_le_bytes());
        out[8..16].copy_from_slice(&self.data4);
        out
    }

    pub fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StoragePropertyQuery {
    pub property_id: u32,
    pub query_type: u32,
    pub additional_parameters: [u8; 1],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StorageDeviceDescriptorHeader {
    pub version: u32,
    pub size: u32,
    pub device_type: u8,
    pub device_type_modifier: u8,
    pub removable_media: BOOLEAN,
    pub command_queueing: BOOLEAN,
    pub vendor_id_offset: u32,
    pub product_id_offset: u32,
    pub product_revision_offset: u32,
    pub serial_number_offset: u32,
    pub bus_type: u32,
    pub raw_properties_length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GetLengthInformation {
    pub length: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StorageDeviceNumber {
    pub device_type: u32,
    pub device_number: u32,
    pub partition_number: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskGrowPartition {
    pub partition_number: u32,
    pub _pad: u32,
    pub bytes_to_grow: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SetDiskAttributes {
    pub version: u32,
    pub persist: BOOLEAN,
    pub reserved1: [u8; 3],
    pub attributes: u64,
    pub attributes_mask: u64,
    pub reserved2: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GetDiskAttributes {
    pub version: u32,
    pub reserved1: u32,
    pub attributes: u64,
}

impl SetDiskAttributes {
    pub fn new(attributes: u64, attributes_mask: u64, persist: bool) -> Self {
        Self {
            version: size_of::<Self>() as u32,
            persist: u8::from(persist),
            reserved1: [0; 3],
            attributes,
            attributes_mask,
            reserved2: [0; 4],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CreateDiskGpt {
    pub partition_style: u32,
    pub disk_id: Guid,
    pub max_partition_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CreateDiskMbr {
    pub partition_style: u32,
    pub signature: u32,
    pub _pad: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskExtent {
    pub disk_number: u32,
    pub _pad: u32,
    pub starting_offset: i64,
    pub extent_length: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ShrinkVolumeInformation {
    pub shrink_request_type: u32,
    pub _pad: u32,
    pub flags: u64,
    pub new_number_of_sectors: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct NtfsVolumeDataBuffer {
    pub volume_serial_number: i64,
    pub number_sectors: i64,
    pub total_clusters: i64,
    pub free_clusters: i64,
    pub total_reserved: i64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record_segment: u32,
    pub clusters_per_file_record_segment: u32,
    pub mft_valid_data_length: i64,
    pub mft_start_lcn: i64,
    pub mft2_start_lcn: i64,
    pub mft_zone_start: i64,
    pub mft_zone_end: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MoveFileData {
    pub file_handle: HANDLE,
    pub starting_vcn: i64,
    pub starting_lcn: i64,
    pub cluster_count: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OsVersionInfoExW {
    pub dw_os_version_info_size: u32,
    pub dw_major_version: u32,
    pub dw_minor_version: u32,
    pub dw_build_number: u32,
    pub dw_platform_id: u32,
    pub sz_csd_version: [u16; 128],
    pub w_service_pack_major: u16,
    pub w_service_pack_minor: u16,
    pub w_suite_mask: u16,
    pub w_product_type: u8,
    pub w_reserved: u8,
}

impl Default for OsVersionInfoExW {
    fn default() -> Self {
        Self {
            dw_os_version_info_size: size_of::<Self>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0; 128],
            w_service_pack_major: 0,
            w_service_pack_minor: 0,
            w_suite_mask: 0,
            w_product_type: 0,
            w_reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StartupInfoW {
    pub cb: DWORD,
    pub lp_reserved: *mut WCHAR,
    pub lp_desktop: *mut WCHAR,
    pub lp_title: *mut WCHAR,
    pub dw_x: DWORD,
    pub dw_y: DWORD,
    pub dw_x_size: DWORD,
    pub dw_y_size: DWORD,
    pub dw_x_count_chars: DWORD,
    pub dw_y_count_chars: DWORD,
    pub dw_fill_attribute: DWORD,
    pub dw_flags: DWORD,
    pub w_show_window: USHORT,
    pub cb_reserved2: USHORT,
    pub lp_reserved2: *mut u8,
    pub h_std_input: HANDLE,
    pub h_std_output: HANDLE,
    pub h_std_error: HANDLE,
}

impl Default for StartupInfoW {
    fn default() -> Self {
        Self {
            cb: size_of::<Self>() as DWORD,
            lp_reserved: null_mut(),
            lp_desktop: null_mut(),
            lp_title: null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: 0,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: null_mut(),
            h_std_input: null_mut(),
            h_std_output: null_mut(),
            h_std_error: null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessInformation {
    pub h_process: HANDLE,
    pub h_thread: HANDLE,
    pub dw_process_id: DWORD,
    pub dw_thread_id: DWORD,
}

impl Default for ProcessInformation {
    fn default() -> Self {
        Self {
            h_process: null_mut(),
            h_thread: null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Kernel32 FFI
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    pub fn GetLastError() -> DWORD;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn CreateFileW(
        lpFileName: *const WCHAR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    pub fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *const c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn ReadFile(
        hFile: HANDLE,
        lpBuffer: *mut c_void,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn WriteFile(
        hFile: HANDLE,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn SetFilePointerEx(
        hFile: HANDLE,
        liDistanceToMove: i64,
        lpNewFilePointer: *mut i64,
        dwMoveMethod: DWORD,
    ) -> BOOL;
    pub fn FlushFileBuffers(hFile: HANDLE) -> BOOL;
    pub fn FormatMessageW(
        dwFlags: DWORD,
        lpSource: *const c_void,
        dwMessageId: DWORD,
        dwLanguageId: DWORD,
        lpBuffer: *mut WCHAR,
        nSize: DWORD,
        Arguments: *const c_void,
    ) -> DWORD;
    pub fn LoadLibraryW(lpLibFileName: *const WCHAR) -> HMODULE;
    pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const c_void;

    pub fn FindFirstVolumeW(lpszVolumeName: *mut WCHAR, cchBufferLength: DWORD) -> HANDLE;
    pub fn FindNextVolumeW(
        hFindVolume: HANDLE,
        lpszVolumeName: *mut WCHAR,
        cchBufferLength: DWORD,
    ) -> BOOL;
    pub fn FindVolumeClose(hFindVolume: HANDLE) -> BOOL;
    pub fn GetVolumePathNamesForVolumeNameW(
        lpszVolumeName: *const WCHAR,
        lpszVolumePathNames: *mut WCHAR,
        cchBufferLength: DWORD,
        lpcchReturnLength: *mut DWORD,
    ) -> BOOL;
    pub fn SetVolumeMountPointW(
        lpszVolumeMountPoint: *const WCHAR,
        lpszVolumeName: *const WCHAR,
    ) -> BOOL;
    pub fn DeleteVolumeMountPointW(lpszVolumeMountPoint: *const WCHAR) -> BOOL;
    pub fn GetLogicalDrives() -> DWORD;

    pub fn CreateProcessW(
        lpApplicationName: *const WCHAR,
        lpCommandLine: *mut WCHAR,
        lpProcessAttributes: *const c_void,
        lpThreadAttributes: *const c_void,
        bInheritHandles: BOOL,
        dwCreationFlags: DWORD,
        lpEnvironment: *const c_void,
        lpCurrentDirectory: *const WCHAR,
        lpStartupInfo: *const StartupInfoW,
        lpProcessInformation: *mut ProcessInformation,
    ) -> BOOL;
    pub fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) -> BOOL;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
}

// ---------------------------------------------------------------------------
// RAII Handle wrapper
// ---------------------------------------------------------------------------

pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn from_raw(h: HANDLE) -> Result<Self, Win32Error> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(Win32Error::last("OpenHandle"))
        } else {
            Ok(Self(h))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// Structured Win32 Error
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Win32Error {
    pub op: String,
    pub code: u32,
    pub name: String,
    pub message: String,
}

impl Win32Error {
    pub fn from_code(op: impl Into<String>, code: u32) -> Self {
        Self {
            op: op.into(),
            code,
            name: win32_error_name(code).to_string(),
            message: format_win32_message(code),
        }
    }

    pub fn last(op: impl Into<String>) -> Self {
        let code = unsafe { GetLastError() };
        Self::from_code(op, code)
    }

    pub fn custom(op: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            op: op.into(),
            code: 0,
            name: "CUSTOM".to_string(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} failed: {} ({} / 0x{:08X}) - {}",
            self.op, self.name, self.code, self.code, self.message
        )
    }
}

impl std::error::Error for Win32Error {}

pub fn win32_error_name(code: u32) -> &'static str {
    match code {
        0 => "ERROR_SUCCESS",
        1 => "ERROR_INVALID_FUNCTION",
        2 => "ERROR_FILE_NOT_FOUND",
        3 => "ERROR_PATH_NOT_FOUND",
        5 => "ERROR_ACCESS_DENIED",
        6 => "ERROR_INVALID_HANDLE",
        18 => "ERROR_NO_MORE_FILES",
        19 => "ERROR_WRITE_PROTECT",
        21 => "ERROR_NOT_READY",
        32 => "ERROR_SHARING_VIOLATION",
        33 => "ERROR_LOCK_VIOLATION",
        38 => "ERROR_HANDLE_EOF",
        50 => "ERROR_NOT_SUPPORTED",
        80 => "ERROR_FILE_EXISTS",
        87 => "ERROR_INVALID_PARAMETER",
        112 => "ERROR_DISK_FULL",
        122 => "ERROR_INSUFFICIENT_BUFFER",
        145 => "ERROR_DIR_NOT_EMPTY",
        183 => "ERROR_ALREADY_EXISTS",
        234 => "ERROR_MORE_DATA",
        1117 => "ERROR_IO_DEVICE",
        1167 => "ERROR_DEVICE_NOT_CONNECTED",
        1168 => "ERROR_NOT_FOUND",
        1314 => "ERROR_PRIVILEGE_NOT_HELD",
        _ => "WIN32_ERROR",
    }
}

pub fn format_win32_message(code: u32) -> String {
    let mut buf = [0u16; 512];
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as DWORD,
            null(),
        )
    };
    if len == 0 {
        return format!("Win32 error {code}");
    }
    let s = std::ffi::OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .trim()
        .replace(['\r', '\n'], " ");
    s
}

// ---------------------------------------------------------------------------
// Wide string helpers
// ---------------------------------------------------------------------------

pub fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn path_to_wide_null(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn wide_null_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    std::ffi::OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------------------
// 4096-byte Aligned Buffer for FILE_FLAG_NO_BUFFERING
// ---------------------------------------------------------------------------

pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
    layout: Layout,
}

impl AlignedBuf {
    pub const ALIGN: usize = 4096;

    pub fn new(len: usize) -> Self {
        assert!(len > 0, "AlignedBuf length must be > 0");
        assert!(
            len.is_multiple_of(512),
            "AlignedBuf length ({len}) must be a multiple of 512"
        );
        let layout = Layout::from_size_align(len, Self::ALIGN).expect("valid aligned layout");
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Self { ptr, len, layout }
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr, self.layout);
        }
    }
}

// ---------------------------------------------------------------------------
// Low-level aligned disk I/O helpers
// ---------------------------------------------------------------------------

pub fn seek_and_read_exact(
    handle: HANDLE,
    offset: u64,
    buf: &mut AlignedBuf,
    read_len: usize,
) -> Result<(), Win32Error> {
    assert!(read_len <= buf.len(), "read_len exceeds AlignedBuf");
    let mut new_pos = 0i64;
    let ok = unsafe { SetFilePointerEx(handle, offset as i64, &mut new_pos, FILE_BEGIN) };
    if ok == FALSE {
        return Err(Win32Error::last("SetFilePointerEx(read)"));
    }
    let mut done = 0usize;
    let slice = buf.as_mut_slice();
    while done < read_len {
        let mut n = 0u32;
        let to_read = (read_len - done) as DWORD;
        let ok = unsafe {
            ReadFile(
                handle,
                slice.as_mut_ptr().add(done) as *mut c_void,
                to_read,
                &mut n,
                null_mut(),
            )
        };
        if ok == FALSE {
            return Err(Win32Error::last("ReadFile"));
        }
        if n == 0 {
            return Err(Win32Error::custom(
                "ReadFile",
                format!("unexpected EOF at offset {}", offset + done as u64),
            ));
        }
        done += n as usize;
    }
    Ok(())
}

pub fn seek_and_write_exact(
    handle: HANDLE,
    offset: u64,
    buf: &AlignedBuf,
    write_len: usize,
) -> Result<(), Win32Error> {
    assert!(write_len <= buf.len(), "write_len exceeds AlignedBuf");
    crate::trace::log(&format!(
        "PRE_RAW_WRITE offset={offset} len={write_len}"
    ));
    let mut new_pos = 0i64;
    let ok = unsafe { SetFilePointerEx(handle, offset as i64, &mut new_pos, FILE_BEGIN) };
    if ok == FALSE {
        return Err(Win32Error::last("SetFilePointerEx(write)"));
    }
    let mut done = 0usize;
    let slice = buf.as_slice();
    while done < write_len {
        let mut n = 0u32;
        let to_write = (write_len - done) as DWORD;
        let ok = unsafe {
            WriteFile(
                handle,
                slice.as_ptr().add(done) as *const c_void,
                to_write,
                &mut n,
                null_mut(),
            )
        };
        if ok == FALSE {
            let err = Win32Error::last("WriteFile");
            crate::trace::log(&format!(
                "POST_RAW_WRITE_ERR offset={offset} len={write_len} err={}({})",
                err.name, err.code
            ));
            return Err(err);
        }
        if n == 0 {
            return Err(Win32Error::custom("WriteFile", "wrote 0 bytes"));
        }
        done += n as usize;
    }
    Ok(())
}

pub fn flush_handle(handle: HANDLE) -> Result<(), Win32Error> {
    let ok = unsafe { FlushFileBuffers(handle) };
    if ok == FALSE {
        Err(Win32Error::last("FlushFileBuffers"))
    } else {
        Ok(())
    }
}

pub fn ioctl_no_data(handle: HANDLE, code: DWORD, op: &str) -> Result<(), Win32Error> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        Err(Win32Error::last(op))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Windows Build Detection via ntdll!RtlGetVersion
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WindowsVersionInfo {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub ntstatus: i32,
    pub display: String,
}

pub fn get_windows_version() -> WindowsVersionInfo {
    type RtlGetVersionFn = unsafe extern "system" fn(*mut OsVersionInfoExW) -> NTSTATUS;
    let dll_name = to_wide_null("ntdll.dll");
    let hmod = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if hmod.is_null() {
        return WindowsVersionInfo {
            major: 0,
            minor: 0,
            build: 0,
            ntstatus: -1,
            display: "Unknown (failed to load ntdll.dll)".to_string(),
        };
    }
    let sym = unsafe { GetProcAddress(hmod, c"RtlGetVersion".as_ptr().cast()) };
    if sym.is_null() {
        return WindowsVersionInfo {
            major: 0,
            minor: 0,
            build: 0,
            ntstatus: -1,
            display: "Unknown (RtlGetVersion not found)".to_string(),
        };
    }
    let rtl_get_version: RtlGetVersionFn = unsafe { std::mem::transmute(sym) };
    let mut info = OsVersionInfoExW {
        dw_os_version_info_size: size_of::<OsVersionInfoExW>() as u32,
        ..Default::default()
    };
    let status = unsafe { rtl_get_version(&mut info) };
    WindowsVersionInfo {
        major: info.dw_major_version,
        minor: info.dw_minor_version,
        build: info.dw_build_number,
        ntstatus: status,
        display: format!(
            "Windows {}.{}.{} (RtlGetVersion NTSTATUS=0x{:08X})",
            info.dw_major_version, info.dw_minor_version, info.dw_build_number, status as u32
        ),
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    #[test]
    fn win32_struct_sizes_match_x64_abi() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<StorageDeviceDescriptorHeader>(), 36);
        assert_eq!(size_of::<GetLengthInformation>(), 8);
        assert_eq!(size_of::<StorageDeviceNumber>(), 12);
        assert_eq!(size_of::<DiskGrowPartition>(), 16);
        assert_eq!(size_of::<GetDiskAttributes>(), 16);
        assert_eq!(offset_of!(GetDiskAttributes, version), 0);
        assert_eq!(offset_of!(GetDiskAttributes, reserved1), 4);
        assert_eq!(offset_of!(GetDiskAttributes, attributes), 8);
        assert_eq!(size_of::<CreateDiskGpt>(), 24);
        assert_eq!(size_of::<CreateDiskMbr>(), 24);
        assert_eq!(size_of::<DiskExtent>(), 24);
        assert_eq!(size_of::<ShrinkVolumeInformation>(), 24);
        assert_eq!(size_of::<NtfsVolumeDataBuffer>(), 96);
        assert_eq!(size_of::<MoveFileData>(), 32);
    }

    #[test]
    fn set_disk_attributes_layout_matches_winioctl_h() {
        assert_eq!(size_of::<SetDiskAttributes>(), 40);
        assert_eq!(align_of::<SetDiskAttributes>(), 8);
        assert_eq!(offset_of!(SetDiskAttributes, version), 0);
        assert_eq!(offset_of!(SetDiskAttributes, persist), 4);
        assert_eq!(offset_of!(SetDiskAttributes, reserved1), 5);
        assert_eq!(offset_of!(SetDiskAttributes, attributes), 8);
        assert_eq!(offset_of!(SetDiskAttributes, attributes_mask), 16);
        assert_eq!(offset_of!(SetDiskAttributes, reserved2), 24);

        let attr = SetDiskAttributes::new(DISK_ATTRIBUTE_OFFLINE, DISK_ATTRIBUTE_OFFLINE, false);
        assert_eq!(attr.version, 40);
        assert_eq!(attr.persist, 0);
        assert_eq!(attr.reserved1, [0, 0, 0]);
        assert_eq!(attr.attributes, DISK_ATTRIBUTE_OFFLINE);
        assert_eq!(attr.attributes_mask, DISK_ATTRIBUTE_OFFLINE);
        assert_eq!(attr.reserved2, [0, 0, 0, 0]);
    }

    #[test]
    fn aligned_buf_is_4096_aligned() {
        let buf = AlignedBuf::new(4096 * 4);
        assert_eq!(buf.as_slice().as_ptr() as usize % 4096, 0);
        assert_eq!(buf.len(), 16384);
    }
}
