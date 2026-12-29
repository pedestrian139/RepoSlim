//! Five-gate isolated VHDX lifecycle manager, read-only fingerprint inspector,
//! GPT/MBR-EBR builders, volume lock/dismount helpers, and NTFS Junction guard.
//!
//! HARD SAFETY INVARIANTS:
//! - All VHDXs, snapshots, logs, and junctions live strictly under `C:\Temp\reposlim_stage2_verify\`.
//! - `virtdisk.dll` is loaded strictly with `LOAD_LIBRARY_SEARCH_SYSTEM32`; `AttachVirtualDisk`
//!   NEVER passes `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`.
//! - Every raw write/corruption method exists EXCLUSIVELY on `SafeVirtualDiskHandle`, which
//!   cannot be constructed without passing `BusType == 0x0F (BusTypeFileBackedVirtual)` AND
//!   exact `IOCTL_DISK_GET_LENGTH_INFO == expected_size_bytes`.
//! - ZERO calls to `IOCTL_DISK_SET_DISK_ATTRIBUTES` / `DISK_ATTRIBUTE_OFFLINE`.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use diskops_proto::{crc32_ieee, sanitize_sector_size, sha256_hex, DiskFingerprint, PartitionStyle};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA, ERROR_NO_MORE_FILES,
    ERROR_NOT_READY, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeFileBackedVirtual, CreateFileW, DeleteVolumeMountPointW, FindFirstVolumeW,
    FindNextVolumeW, FindVolumeClose, FlushFileBuffers, GetLogicalDrives,
    GetVolumePathNamesForVolumeNameW, ReadFile, RemoveDirectoryW, SetFilePointerEx,
    SetVolumeMountPointW, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageAccessAlignmentProperty, StorageDeviceProperty,
    DRIVE_LAYOUT_INFORMATION_EX, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
    GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO,
    IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY,
    PARTITION_INFORMATION_EX, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use crate::trace;

pub const SANDBOX_ROOT: &str = r"C:\Temp\reposlim_stage2_verify";
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const VIRTUAL_STORAGE_TYPE_DEVICE_VHDX: u32 = 3;
const VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT: [u8; 16] = [
    0xEC, 0x98, 0x4C, 0xEC, 0x16, 0x26, 0xCB, 0x4F, 0x8F, 0x62, 0x4E, 0xD2, 0xD8, 0x0D, 0xEE,
    0xC4,
];
const VIRTUAL_DISK_ACCESS_NONE: u32 = 0;
const CREATE_VIRTUAL_DISK_VERSION_2: u32 = 2;
const CREATE_VIRTUAL_DISK_FLAG_NONE: u32 = 0;
const ATTACH_VIRTUAL_DISK_VERSION_1: u32 = 1;
const ATTACH_VIRTUAL_DISK_FLAG_NONE: u32 = 0; // Deliberately NO PERMANENT_LIFETIME!
const DETACH_VIRTUAL_DISK_FLAG_NONE: u32 = 0;
const MAX_DRIVE_LAYOUT_PARTITIONS: usize = 256;

// ============================================================================
// VirtDisk ABI & Loader
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    bytes: [u8; 16],
}

impl Guid {
    const ZERO: Self = Self { bytes: [0u8; 16] };

    fn new_v4() -> Result<Self, String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| format!("getrandom failed: {e}"))?;
        bytes[7] = (bytes[7] & 0x0F) | 0x40; // version 4 (LE Data3 high nibble)
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // variant 1
        Ok(Self { bytes })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtualStorageType {
    device_id: u32,
    vendor_id: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateVirtualDiskParametersV2 {
    version: u32,
    _pad0: u32,
    unique_id: Guid,
    maximum_size: u64,
    block_size_in_bytes: u32,
    sector_size_in_bytes: u32,
    physical_sector_size_in_bytes: u32,
    _pad1: u32,
    parent_path: *const u16,
    source_path: *const u16,
    open_flags: u32,
    parent_virtual_storage_type: VirtualStorageType,
    source_virtual_storage_type: VirtualStorageType,
    resiliency_guid: Guid,
    _pad2: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AttachVirtualDiskParametersV1 {
    version: u32,
    reserved: u32,
}

type FnCreateVirtualDisk = unsafe extern "system" fn(
    *const VirtualStorageType,
    *const u16,
    u32,
    *const c_void,
    u32,
    u32,
    *const CreateVirtualDiskParametersV2,
    *mut c_void,
    *mut HANDLE,
) -> u32;

type FnAttachVirtualDisk = unsafe extern "system" fn(
    HANDLE,
    *const c_void,
    u32,
    u32,
    *const AttachVirtualDiskParametersV1,
    *mut c_void,
) -> u32;

type FnDetachVirtualDisk = unsafe extern "system" fn(HANDLE, u32, u32) -> u32;
type FnGetVirtualDiskPhysicalPath = unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> u32;

struct VirtDiskApi {
    _module: HMODULE,
    create_virtual_disk: FnCreateVirtualDisk,
    attach_virtual_disk: FnAttachVirtualDisk,
    detach_virtual_disk: FnDetachVirtualDisk,
    get_virtual_disk_physical_path: FnGetVirtualDiskPhysicalPath,
}

// SAFETY: loaded System32 DLL function pointers are process-wide and thread-safe.
unsafe impl Send for VirtDiskApi {}
// SAFETY: loaded System32 DLL function pointers are process-wide and thread-safe.
unsafe impl Sync for VirtDiskApi {}

static VIRTDISK_API: OnceLock<Result<VirtDiskApi, String>> = OnceLock::new();

fn virtdisk_api() -> Result<&'static VirtDiskApi, String> {
    let res = VIRTDISK_API.get_or_init(|| {
        let dll = to_wide_null("virtdisk.dll");
        // SAFETY: LOAD_LIBRARY_SEARCH_SYSTEM32 blocks CWD/PATH DLL hijacking.
        let module =
            unsafe { LoadLibraryExW(dll.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            // SAFETY: immediate call after failure.
            return Err(format!(
                "LoadLibraryExW(virtdisk.dll) failed: Win32 {}",
                unsafe { GetLastError() }
            ));
        }
        // SAFETY: ASCII NUL-terminated export names from System32 virtdisk.dll.
        let p_create = unsafe { GetProcAddress(module, c"CreateVirtualDisk".as_ptr().cast::<u8>()) };
        let p_attach = unsafe { GetProcAddress(module, c"AttachVirtualDisk".as_ptr().cast::<u8>()) };
        let p_detach = unsafe { GetProcAddress(module, c"DetachVirtualDisk".as_ptr().cast::<u8>()) };
        let p_phys =
            unsafe { GetProcAddress(module, c"GetVirtualDiskPhysicalPath".as_ptr().cast::<u8>()) };

        let (Some(fc), Some(fa), Some(fd), Some(fp)) = (p_create, p_attach, p_detach, p_phys)
        else {
            // SAFETY: release module on missing export.
            unsafe {
                FreeLibrary(module);
            }
            return Err("GetProcAddress(virtdisk.dll) missing required export".to_string());
        };
        // SAFETY: function pointers match documented virtdisk.dll x64 stdcall ABI.
        type FarProc = unsafe extern "system" fn() -> isize;
        Ok(VirtDiskApi {
            _module: module,
            create_virtual_disk: unsafe { std::mem::transmute::<FarProc, FnCreateVirtualDisk>(fc) },
            attach_virtual_disk: unsafe { std::mem::transmute::<FarProc, FnAttachVirtualDisk>(fa) },
            detach_virtual_disk: unsafe { std::mem::transmute::<FarProc, FnDetachVirtualDisk>(fd) },
            get_virtual_disk_physical_path: unsafe {
                std::mem::transmute::<FarProc, FnGetVirtualDiskPhysicalPath>(fp)
            },
        })
    });
    res.as_ref().map_err(Clone::clone)
}

// ============================================================================
// Basic Win32 RAII Primitives
// ============================================================================

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn path_to_wide_null(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: exclusively owned valid Win32 kernel handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedFindVolume(HANDLE);

impl Drop for OwnedFindVolume {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: exclusively owned FindFirstVolumeW handle.
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
}

struct AlignedBuf {
    ptr: *mut u8,
    layout: Layout,
}

impl AlignedBuf {
    fn new(len: usize, align: usize) -> Result<Self, String> {
        if len == 0 || !align.is_power_of_two() {
            return Err("invalid AlignedBuf parameters".to_string());
        }
        let layout = Layout::from_size_align(len, align).map_err(|e| e.to_string())?;
        // SAFETY: non-zero size, power-of-two align.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err("OOM allocating AlignedBuf".to_string());
        }
        Ok(Self { ptr, layout })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: initialized for layout.size() bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.layout.size()) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: exclusively owned layout.size() bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: allocated by alloc_zeroed with identical layout.
        unsafe {
            dealloc(self.ptr, self.layout);
        }
    }
}

// ============================================================================
// Gate 1: Sandbox Path Enforcement
// ============================================================================

pub fn assert_in_sandbox(path: &Path) {
    let norm = path.to_string_lossy().replace('/', "\\");
    let lower = norm.to_ascii_lowercase();
    let root_prefix = format!("{}\\", SANDBOX_ROOT.to_ascii_lowercase());
    assert!(
        lower.starts_with(&root_prefix),
        "SAFETY GATE 1 VIOLATION: '{norm}' is outside sandbox '{SANDBOX_ROOT}'"
    );
    assert!(
        !norm.split('\\').any(|seg| seg == ".."),
        "SAFETY GATE 1 VIOLATION: '{norm}' contains '..' traversal"
    );
}

pub fn prepare_run_dir(run_id: &str) -> Result<PathBuf, String> {
    if run_id.is_empty()
        || !run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(format!("invalid run_id: {run_id}"));
    }
    let dir = PathBuf::from(SANDBOX_ROOT).join(run_id);
    assert_in_sandbox(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    Ok(dir)
}

pub fn cleanup_sandbox() -> Result<usize, String> {
    let root = PathBuf::from(SANDBOX_ROOT);
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let entries = fs::read_dir(&root).map_err(|e| format!("read_dir(sandbox): {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        assert_in_sandbox(&p);
        // Never recurse into any leftover NTFS junction/reparse point!
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if is_reparse_point(&meta) {
            remove_reparse_dir_only(&p)?;
        } else if meta.is_dir() {
            cleanup_dir_safe(&p)?;
        } else {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
        }
        removed += 1;
    }
    Ok(removed)
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn remove_reparse_dir_only(path: &Path) -> Result<(), String> {
    assert_in_sandbox(path);
    let w = path_to_wide_null(path);
    // SAFETY: RemoveDirectoryW deletes ONLY the junction/mount-point entry, never target contents.
    let ok = unsafe { RemoveDirectoryW(w.as_ptr()) };
    if ok == 0 {
        // SAFETY: immediate call after failure.
        return Err(format!(
            "RemoveDirectoryW({}) failed: Win32 {}",
            path.display(),
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

fn cleanup_dir_safe(dir: &Path) -> Result<(), String> {
    assert_in_sandbox(dir);
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if is_reparse_point(&meta) {
            // Try removing volume mount point first, then RemoveDirectoryW.
            let mut mp = p.to_string_lossy().into_owned();
            if !mp.ends_with('\\') {
                mp.push('\\');
            }
            let _ = remove_mount_point(&mp);
            let _ = remove_reparse_dir_only(&p);
        } else if meta.is_dir() {
            cleanup_dir_safe(&p)?;
        } else {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
        }
    }
    fs::remove_dir(dir).map_err(|e| e.to_string())
}

// ============================================================================
// Gate 3: Pre-Write Virtual-Disk-Only Hard Assertion
// ============================================================================

#[derive(Clone, Debug)]
pub struct VerifiedVirtualDiskInfo {
    pub disk_number: u32,
    pub logical_sector_size: u32,
}

fn assert_safe_virtual_disk(handle: HANDLE, expected_size_bytes: u64) -> VerifiedVirtualDiskInfo {
    // 1. BusType MUST equal 0x0F (BusTypeFileBackedVirtual)
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = [0u8; 4096];
    let mut returned = 0u32;
    // SAFETY: input/output buffers match declared sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        panic!("SAFETY GATE 3 ABORT: StorageDeviceProperty query failed before write");
    }
    // SAFETY: buffer length verified >= size_of::<STORAGE_DEVICE_DESCRIPTOR>().
    let desc = unsafe { std::ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    if desc.BusType != BusTypeFileBackedVirtual {
        panic!(
            "SAFETY GATE 3 ABORT: REFUSING WRITE TO NON-VIRTUAL DISK! BusType={}, expected BusTypeFileBackedVirtual ({})",
            desc.BusType, BusTypeFileBackedVirtual
        );
    }

    // 2. Exact capacity match
    let mut len_info: GET_LENGTH_INFORMATION = unsafe { std::mem::zeroed() };
    let mut len_ret = 0u32;
    // SAFETY: len_info is POD and sized properly.
    let ok_len = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&mut len_info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut len_ret,
            null_mut(),
        )
    };
    if ok_len == 0 || len_info.Length <= 0 || (len_info.Length as u64) != expected_size_bytes {
        panic!(
            "SAFETY GATE 3 ABORT: disk length mismatch! got {}, expected {}",
            len_info.Length, expected_size_bytes
        );
    }

    // 3. Disk number
    let mut dev_num: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
    let mut dev_ret = 0u32;
    // SAFETY: dev_num is POD and sized properly.
    let ok_num = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&mut dev_num as *mut STORAGE_DEVICE_NUMBER).cast::<c_void>(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut dev_ret,
            null_mut(),
        )
    };
    if ok_num == 0 {
        panic!("SAFETY GATE 3 ABORT: IOCTL_STORAGE_GET_DEVICE_NUMBER failed");
    }

    let logical_sector_size = query_logical_sector_size(handle);
    VerifiedVirtualDiskInfo {
        disk_number: dev_num.DeviceNumber,
        logical_sector_size,
    }
}

fn query_logical_sector_size(handle: HANDLE) -> u32 {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageAccessAlignmentProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = [0u8; 256];
    let mut returned = 0u32;
    // SAFETY: buffers match sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 && (returned as usize) >= size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
        // SAFETY: returned length verified.
        let desc = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
        };
        if let Some(sz) = sanitize_sector_size(desc.BytesPerLogicalSector) {
            return sz;
        }
    }
    512
}

/// Physical disk handle that CANNOT exist without passing Gate 3 (`BusTypeFileBackedVirtual` + exact size).
/// ALL raw-disk write & partition-table corruption helpers exist ONLY as methods on this type.
pub struct SafeVirtualDiskHandle {
    handle: OwnedHandle,
    info: VerifiedVirtualDiskInfo,
    expected_size_bytes: u64,
}

impl SafeVirtualDiskHandle {
    pub fn open_verified(
        physical_path: &str,
        expected_size_bytes: u64,
        no_buffering_write_through: bool,
    ) -> Result<Self, String> {
        let wide = to_wide_null(physical_path);
        let flags = if no_buffering_write_through {
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH
        } else {
            0
        };
        let mut last_err = 0u32;
        for attempt in 0..20u32 {
            // SAFETY: exclusive retry loop for transient PnP arrival only; Gate 3 never retries.
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    flags,
                    null_mut(),
                )
            };
            if let Some(owned) = OwnedHandle::from_raw(h) {
                let info = assert_safe_virtual_disk(owned.raw(), expected_size_bytes);
                return Ok(Self {
                    handle: owned,
                    info,
                    expected_size_bytes,
                });
            }
            // SAFETY: immediate call after failure.
            last_err = unsafe { GetLastError() };
            if matches!(
                last_err,
                ERROR_FILE_NOT_FOUND | ERROR_NOT_READY | ERROR_SHARING_VIOLATION
            ) && attempt < 19
            {
                thread::sleep(Duration::from_millis(150));
                continue;
            }
            break;
        }
        Err(format!(
            "CreateFileW({physical_path}) failed: Win32 {last_err}"
        ))
    }

    pub fn disk_number(&self) -> u32 {
        self.info.disk_number
    }

    pub fn read_aligned_at(&self, byte_offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let sec = self.info.logical_sector_size as usize;
        if !byte_offset.is_multiple_of(sec as u64) || !len.is_multiple_of(sec) || len == 0 {
            return Err("read_aligned_at: unaligned offset or length".to_string());
        }
        if byte_offset.checked_add(len as u64).is_none_or(|e| e > self.expected_size_bytes) {
            return Err("read_aligned_at: out of bounds".to_string());
        }
        let mut abuf = AlignedBuf::new(len, 4096)?;
        let mut new_pos = 0i64;
        // SAFETY: valid verified virtual disk handle.
        if unsafe { SetFilePointerEx(self.handle.raw(), byte_offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            // SAFETY: immediate call after failure.
            return Err(format!("SetFilePointerEx read failed: Win32 {}", unsafe { GetLastError() }));
        }
        let mut done = 0u32;
        // SAFETY: abuf is 4096-aligned and len is sector-multiple.
        if unsafe {
            ReadFile(
                self.handle.raw(),
                abuf.as_mut_slice().as_mut_ptr(),
                len as u32,
                &mut done,
                null_mut(),
            )
        } == 0
            || done as usize != len
        {
            // SAFETY: immediate call after failure.
            return Err(format!("ReadFile failed (done={done}): Win32 {}", unsafe { GetLastError() }));
        }
        Ok(abuf.as_slice().to_vec())
    }

    pub fn write_aligned_at(&self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        let sec = self.info.logical_sector_size as usize;
        if !byte_offset.is_multiple_of(sec as u64) || !data.len().is_multiple_of(sec) || data.is_empty() {
            return Err("write_aligned_at: unaligned offset or length".to_string());
        }
        if byte_offset
            .checked_add(data.len() as u64)
            .is_none_or(|e| e > self.expected_size_bytes)
        {
            return Err("write_aligned_at: out of bounds".to_string());
        }
        let mut abuf = AlignedBuf::new(data.len(), 4096)?;
        abuf.as_mut_slice().copy_from_slice(data);
        let mut new_pos = 0i64;
        // SAFETY: valid verified virtual disk handle.
        if unsafe { SetFilePointerEx(self.handle.raw(), byte_offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            // SAFETY: immediate call after failure.
            return Err(format!("SetFilePointerEx write failed: Win32 {}", unsafe { GetLastError() }));
        }
        let mut written = 0u32;
        // SAFETY: abuf is 4096-aligned and sector-multiple; Gate 3 already verified BusTypeFileBackedVirtual.
        if unsafe {
            WriteFile(
                self.handle.raw(),
                abuf.as_slice().as_ptr(),
                data.len() as u32,
                &mut written,
                null_mut(),
            )
        } == 0
            || written as usize != data.len()
        {
            // SAFETY: immediate call after failure.
            return Err(format!("WriteFile failed (written={written}): Win32 {}", unsafe { GetLastError() }));
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), String> {
        // SAFETY: valid verified virtual disk handle.
        if unsafe { FlushFileBuffers(self.handle.raw()) } == 0 {
            // SAFETY: immediate call after failure.
            return Err(format!("FlushFileBuffers failed: Win32 {}", unsafe { GetLastError() }));
        }
        Ok(())
    }

    pub fn update_properties(&self) -> Result<(), String> {
        let mut returned = 0u32;
        // SAFETY: IOCTL_DISK_UPDATE_PROPERTIES takes no buffers.
        if unsafe {
            DeviceIoControl(
                self.handle.raw(),
                IOCTL_DISK_UPDATE_PROPERTIES,
                null(),
                0,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        } == 0
        {
            // SAFETY: immediate call after failure.
            return Err(format!(
                "IOCTL_DISK_UPDATE_PROPERTIES failed: Win32 {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    /// Writes a synthetic MBR + 1 Primary + 2 Logical EBR chain strictly to this verified VHDX.
    pub fn write_mbr_with_two_logical_ebrs(&self, disk_sig: u32) -> Result<MbrEbrLayout, String> {
        if self.info.logical_sector_size != 512 {
            return Err("MBR+EBR test layout requires 512-byte logical sectors".to_string());
        }
        let layout = build_mbr_two_logical_sectors(self.expected_size_bytes, disk_sig)?;
        trace::log(&format!(
            "PRE_WRITE_MBR_EBR disk={} ebr1_lba={} ebr2_lba={}",
            self.info.disk_number, layout.ebr1_lba, layout.ebr2_lba
        ));
        self.write_aligned_at(layout.ebr2_lba * 512, &layout.ebr2)?;
        self.write_aligned_at(layout.ebr1_lba * 512, &layout.ebr1)?;
        self.write_aligned_at(0, &layout.lba0)?;
        self.flush()?;
        self.update_properties()?;
        Ok(layout)
    }

    /// Corrupts LBA 0 into pseudo-Hybrid MBR (non-`0xEE` MBR slot + `[0x55, 0xAA]`) while
    /// preserving the existing valid `EFI PART` header at LBA 1.
    pub fn corrupt_to_pseudo_hybrid_mbr(&self) -> Result<(), String> {
        let sec = self.info.logical_sector_size as usize;
        let lba1 = self.read_aligned_at(sec as u64, sec)?;
        if !is_valid_gpt_header(&lba1) {
            return Err("refusing pseudo-Hybrid corruption: LBA 1 does not carry valid EFI PART".to_string());
        }
        let lba0 = build_pseudo_hybrid_lba0(sec);
        trace::log(&format!(
            "PRE_CORRUPT_PSEUDO_HYBRID disk={} sec={sec}",
            self.info.disk_number
        ));
        self.write_aligned_at(0, &lba0)?;
        self.flush()?;
        self.update_properties()?;
        Ok(())
    }

    /// Zeroes LBA 0, primary GPT header (LBA 1), and backup GPT header (last LBA) -> `RAW`.
    pub fn corrupt_to_raw_zero_lba0_and_gpt(&self) -> Result<(), String> {
        let sec = self.info.logical_sector_size as usize;
        let sec_u64 = sec as u64;
        let total_sectors = self.expected_size_bytes / sec_u64;
        let zeros = vec![0u8; sec];
        trace::log(&format!(
            "PRE_CORRUPT_RAW_ZERO_GPT disk={} sec={sec} last_lba={}",
            self.info.disk_number,
            total_sectors - 1
        ));
        self.write_aligned_at(0, &zeros)?;
        self.write_aligned_at(sec_u64, &zeros)?;
        self.write_aligned_at((total_sectors - 1) * sec_u64, &zeros)?;
        self.flush()?;
        self.update_properties()?;
        Ok(())
    }

    /// Zeroes LBA 0, EBR1, and EBR2 to simulate total MBR + extended EBR chain corruption.
    pub fn corrupt_mbr_and_ebr_chain(&self, ebr1_lba: u64, ebr2_lba: u64) -> Result<(), String> {
        let zeros = vec![0u8; 512];
        trace::log(&format!(
            "PRE_CORRUPT_MBR_EBR disk={} ebr1_lba={ebr1_lba} ebr2_lba={ebr2_lba}",
            self.info.disk_number
        ));
        self.write_aligned_at(0, &zeros)?;
        self.write_aligned_at(ebr1_lba * 512, &zeros)?;
        self.write_aligned_at(ebr2_lba * 512, &zeros)?;
        self.flush()?;
        self.update_properties()?;
        Ok(())
    }
}

// ============================================================================
// Pure Sector Builders (Unit-Testable Without Admin / VHDX)
// ============================================================================

#[derive(Clone, Debug)]
pub struct MbrEbrLayout {
    pub lba0: [u8; 512],
    pub ebr1: [u8; 512],
    pub ebr2: [u8; 512],
    pub p1_offset: u64,
    #[cfg(test)]
    pub p1_len: u64,
    pub ebr1_lba: u64,
    pub l1_offset: u64,
    #[cfg(test)]
    pub l1_len: u64,
    pub ebr2_lba: u64,
    pub l2_offset: u64,
    #[cfg(test)]
    pub l2_len: u64,
}

/// Builds a 1 MiB-aligned MBR + 1 Primary + 2 Logical EBR chain for a >= 3.5 GiB 512e disk.
pub fn build_mbr_two_logical_sectors(
    disk_size_bytes: u64,
    disk_sig: u32,
) -> Result<MbrEbrLayout, String> {
    let total_sectors = disk_size_bytes / 512;
    const MIB_SECS: u64 = 2048; // 1 MiB
    const GIB_SECS: u64 = 2_097_152; // 1 GiB
    let p1_lba = MIB_SECS;
    let p1_secs = GIB_SECS;
    let ext_base_lba = p1_lba + p1_secs; // 1025 MiB
    let l1_rel = MIB_SECS;
    let l1_secs = GIB_SECS;
    let ebr2_rel = l1_rel + l1_secs; // 1025 MiB after ext_base
    let ebr2_lba = ext_base_lba + ebr2_rel;
    let l2_rel = MIB_SECS;
    let l2_secs = GIB_SECS;
    let min_needed = ebr2_lba + l2_rel + l2_secs + MIB_SECS;
    if total_sectors < min_needed {
        return Err(format!(
            "disk too small for MBR+2-logical layout: {total_sectors} sectors < {min_needed}"
        ));
    }
    let ext_total_secs = total_sectors - ext_base_lba - MIB_SECS;

    let mut lba0 = [0u8; 512];
    lba0[440..444].copy_from_slice(&disk_sig.to_le_bytes());
    // Slot 0: Primary NTFS (0x07)
    lba0[446 + 4] = 0x07;
    lba0[446 + 8..446 + 12].copy_from_slice(&(p1_lba as u32).to_le_bytes());
    lba0[446 + 12..446 + 16].copy_from_slice(&(p1_secs as u32).to_le_bytes());
    // Slot 1: Extended LBA (0x0F)
    lba0[462 + 4] = 0x0F;
    lba0[462 + 8..462 + 12].copy_from_slice(&(ext_base_lba as u32).to_le_bytes());
    lba0[462 + 12..462 + 16].copy_from_slice(&(ext_total_secs as u32).to_le_bytes());
    lba0[510] = 0x55;
    lba0[511] = 0xAA;

    let mut ebr1 = [0u8; 512];
    // Slot 0: Logical 1 relative to EBR1
    ebr1[446 + 4] = 0x07;
    ebr1[446 + 8..446 + 12].copy_from_slice(&(l1_rel as u32).to_le_bytes());
    ebr1[446 + 12..446 + 16].copy_from_slice(&(l1_secs as u32).to_le_bytes());
    // Slot 1: Next EBR pointer relative to ext_base_lba
    ebr1[462 + 4] = 0x05;
    ebr1[462 + 8..462 + 12].copy_from_slice(&(ebr2_rel as u32).to_le_bytes());
    ebr1[462 + 12..462 + 16].copy_from_slice(&((l2_rel + l2_secs) as u32).to_le_bytes());
    ebr1[510] = 0x55;
    ebr1[511] = 0xAA;

    let mut ebr2 = [0u8; 512];
    // Slot 0: Logical 2 relative to EBR2
    ebr2[446 + 4] = 0x07;
    ebr2[446 + 8..446 + 12].copy_from_slice(&(l2_rel as u32).to_le_bytes());
    ebr2[446 + 12..446 + 16].copy_from_slice(&(l2_secs as u32).to_le_bytes());
    ebr2[510] = 0x55;
    ebr2[511] = 0xAA;

    Ok(MbrEbrLayout {
        lba0,
        ebr1,
        ebr2,
        p1_offset: p1_lba * 512,
        #[cfg(test)]
        p1_len: p1_secs * 512,
        ebr1_lba: ext_base_lba,
        l1_offset: (ext_base_lba + l1_rel) * 512,
        #[cfg(test)]
        l1_len: l1_secs * 512,
        ebr2_lba,
        l2_offset: (ebr2_lba + l2_rel) * 512,
        #[cfg(test)]
        l2_len: l2_secs * 512,
    })
}

pub fn build_pseudo_hybrid_lba0(logical_sector_size: usize) -> Vec<u8> {
    let mut lba0 = vec![0u8; logical_sector_size];
    lba0[440..444].copy_from_slice(&0x5A17_C0DEu32.to_le_bytes());
    // Non-0xEE MBR entry + [0x55, 0xAA] creates a pseudo-Hybrid split-brain alongside EFI PART!
    lba0[446 + 4] = 0x07;
    lba0[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    lba0[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
    lba0[510] = 0x55;
    lba0[511] = 0xAA;
    lba0
}

fn is_valid_gpt_header(hdr: &[u8]) -> bool {
    if hdr.len() < 92 || &hdr[0..8] != b"EFI PART" {
        return false;
    }
    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if !(92..=hdr.len()).contains(&header_size) {
        return false;
    }
    let stored = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut buf = hdr[..header_size].to_vec();
    buf[16..20].fill(0);
    crc32_ieee(&buf) == stored
}

// ============================================================================
// Gate 2 & 4: ManagedVhdx RAII Lifecycle
// ============================================================================

#[derive(Clone, Copy, Debug)]
pub struct VhdxSpec {
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
}

pub struct ManagedVhdx {
    vhd_handle: HANDLE,
    vhdx_path: PathBuf,
    physical_path: String,
    disk_number: u32,
    spec: VhdxSpec,
    registered_mount_points: Vec<PathBuf>,
    keep_on_fail: bool,
    failed: bool,
    detached: bool,
}

impl ManagedVhdx {
    pub fn create_and_attach(
        run_dir: &Path,
        name: &str,
        spec: VhdxSpec,
        keep_on_fail: bool,
    ) -> Result<Self, String> {
        if spec.logical_sector_size != 512 && spec.logical_sector_size != 4096 {
            return Err("logical_sector_size must be 512 or 4096".to_string());
        }
        let vhdx_path = run_dir.join(format!("{name}.vhdx"));
        assert_in_sandbox(&vhdx_path);
        if vhdx_path.exists() {
            let _ = fs::remove_file(&vhdx_path);
        }

        let api = virtdisk_api()?;
        let storage_type = VirtualStorageType {
            device_id: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            vendor_id: Guid {
                bytes: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
            },
        };
        let params = CreateVirtualDiskParametersV2 {
            version: CREATE_VIRTUAL_DISK_VERSION_2,
            _pad0: 0,
            unique_id: Guid::new_v4()?,
            maximum_size: spec.size_bytes,
            block_size_in_bytes: 0,
            sector_size_in_bytes: spec.logical_sector_size,
            physical_sector_size_in_bytes: spec.physical_sector_size,
            _pad1: 0,
            parent_path: null(),
            source_path: null(),
            open_flags: 0,
            parent_virtual_storage_type: VirtualStorageType {
                device_id: 0,
                vendor_id: Guid::ZERO,
            },
            source_virtual_storage_type: VirtualStorageType {
                device_id: 0,
                vendor_id: Guid::ZERO,
            },
            resiliency_guid: Guid::ZERO,
            _pad2: 0,
        };

        let wide_path = path_to_wide_null(&vhdx_path);
        let mut vhd_handle: HANDLE = null_mut();
        trace::log(&format!(
            "PRE_CREATE_VHDX path={} size={} lsec={}",
            vhdx_path.display(),
            spec.size_bytes,
            spec.logical_sector_size
        ));
        // SAFETY: wide_path is NUL-terminated; params matches CREATE_VIRTUAL_DISK_VERSION_2 ABI.
        let rc = unsafe {
            (api.create_virtual_disk)(
                &storage_type,
                wide_path.as_ptr(),
                VIRTUAL_DISK_ACCESS_NONE,
                null(),
                CREATE_VIRTUAL_DISK_FLAG_NONE,
                0,
                &params,
                null_mut(),
                &mut vhd_handle,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("CreateVirtualDisk failed: Win32 {rc}"));
        }

        let attach_params = AttachVirtualDiskParametersV1 {
            version: ATTACH_VIRTUAL_DISK_VERSION_1,
            reserved: 0,
        };
        // SAFETY: NO PERMANENT_LIFETIME so OS auto-detaches if process terminates abnormally.
        let rc_attach = unsafe {
            (api.attach_virtual_disk)(
                vhd_handle,
                null(),
                ATTACH_VIRTUAL_DISK_FLAG_NONE,
                0,
                &attach_params,
                null_mut(),
            )
        };
        if rc_attach != ERROR_SUCCESS {
            // SAFETY: close newly created handle on failure.
            unsafe {
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(format!("AttachVirtualDisk failed: Win32 {rc_attach}"));
        }

        let mut phys_buf = [0u16; 260];
        let mut bytes_size = (phys_buf.len() * size_of::<u16>()) as u32;
        // SAFETY: phys_buf is writable and sized in bytes.
        let rc_phys = unsafe {
            (api.get_virtual_disk_physical_path)(vhd_handle, &mut bytes_size, phys_buf.as_mut_ptr())
        };
        if rc_phys != ERROR_SUCCESS {
            // SAFETY: clean up attached VHDX handle.
            unsafe {
                (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(format!("GetVirtualDiskPhysicalPath failed: Win32 {rc_phys}"));
        }
        let physical_path = wide_buf_to_string(&phys_buf);

        let verified = match SafeVirtualDiskHandle::open_verified(&physical_path, spec.size_bytes, false) {
            Ok(v) => v,
            Err(e) => {
                // SAFETY: clean up attached VHDX handle.
                unsafe {
                    (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                    CloseHandle(vhd_handle);
                }
                let _ = fs::remove_file(&vhdx_path);
                return Err(e);
            }
        };
        let disk_number = verified.disk_number();
        drop(verified);

        // Bring online + writable via PowerShell if attached offline (zero raw SET_DISK_ATTRIBUTES IOCTL).
        let _ = run_pwsh(&format!(
            "Set-Disk -Number {disk_number} -IsOffline $false -IsReadOnly $false -ErrorAction SilentlyContinue"
        ));

        trace::log(&format!(
            "VHDX_ATTACHED disk={disk_number} path={} phys={physical_path}",
            vhdx_path.display()
        ));

        Ok(Self {
            vhd_handle,
            vhdx_path,
            physical_path,
            disk_number,
            spec,
            registered_mount_points: Vec::new(),
            keep_on_fail,
            failed: false,
            detached: false,
        })
    }

    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    pub fn mark_failed(&mut self) {
        self.failed = true;
    }

    pub fn register_folder_mount(&mut self, dir: PathBuf) {
        assert_in_sandbox(&dir);
        self.registered_mount_points.push(dir);
    }

    pub fn open_disk(&self, no_buffering_write_through: bool) -> Result<SafeVirtualDiskHandle, String> {
        SafeVirtualDiskHandle::open_verified(
            &self.physical_path,
            self.spec.size_bytes,
            no_buffering_write_through,
        )
    }

    pub fn unmount_registered_folders(&mut self) {
        while let Some(dir) = self.registered_mount_points.pop() {
            let mut mp = dir.to_string_lossy().into_owned();
            if !mp.ends_with('\\') {
                mp.push('\\');
            }
            trace::log(&format!("PRE_DELETE_FOLDER_MOUNT path={mp}"));
            let _ = remove_mount_point(&mp);
            let _ = fs::remove_dir(&dir);
        }
    }

    pub fn detach_now(&mut self) {
        self.unmount_registered_folders();
        if self.detached {
            return;
        }
        trace::log(&format!(
            "PRE_DETACH_VHDX disk={} path={}",
            self.disk_number,
            self.vhdx_path.display()
        ));
        if let Ok(api) = virtdisk_api() {
            if !self.vhd_handle.is_null() && self.vhd_handle != INVALID_HANDLE_VALUE {
                for attempt in 0..8u32 {
                    // SAFETY: valid VHD handle; all owned handles already closed.
                    let rc = unsafe {
                        (api.detach_virtual_disk)(
                            self.vhd_handle,
                            DETACH_VIRTUAL_DISK_FLAG_NONE,
                            0,
                        )
                    };
                    if rc == ERROR_SUCCESS {
                        trace::log(&format!("POST_DETACH_VHDX disk={} ok", self.disk_number));
                        break;
                    }
                    trace::log(&format!(
                        "DETACH_VHDX_RETRY disk={} attempt={attempt} rc={rc}",
                        self.disk_number
                    ));
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
        self.detached = true;
    }
}

impl Drop for ManagedVhdx {
    fn drop(&mut self) {
        self.detach_now();
        if !self.vhd_handle.is_null() && self.vhd_handle != INVALID_HANDLE_VALUE {
            // SAFETY: exclusively owned VHD handle.
            unsafe {
                CloseHandle(self.vhd_handle);
            }
            self.vhd_handle = null_mut();
        }
        if !(self.keep_on_fail && self.failed) {
            for _ in 0..10 {
                if !self.vhdx_path.exists() || fs::remove_file(&self.vhdx_path).is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

// ============================================================================
// NTFS Junction RAII Guard (CASE-6)
// ============================================================================

pub struct JunctionGuard {
    path: PathBuf,
}

impl JunctionGuard {
    pub fn create(junction_path: &Path, target_dir: &str) -> Result<Self, String> {
        assert_in_sandbox(junction_path);
        if junction_path.exists() {
            let _ = remove_reparse_dir_only(junction_path);
        }
        let j_str = junction_path.to_string_lossy();
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J", &j_str, target_dir])
            .output()
            .map_err(|e| format!("spawn(mklink /J): {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "mklink /J failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let meta = fs::symlink_metadata(junction_path)
            .map_err(|e| format!("symlink_metadata(junction): {e}"))?;
        if !is_reparse_point(&meta) {
            return Err("created junction does not carry FILE_ATTRIBUTE_REPARSE_POINT".to_string());
        }
        trace::log(&format!(
            "JUNCTION_CREATED path={} target={target_dir}",
            junction_path.display()
        ));
        Ok(Self {
            path: junction_path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for JunctionGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if is_reparse_point(&meta) {
                trace::log(&format!("PRE_REMOVE_JUNCTION path={}", self.path.display()));
                let _ = remove_reparse_dir_only(&self.path);
            }
        }
    }
}

// ============================================================================
// Strictly Read-Only 5-Tuple Physical Disk Fingerprint Inspector
// ============================================================================

fn read_ascii_at(buf: &[u8], offset: u32) -> Option<String> {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return None;
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Opens `\\.\PhysicalDrive{disk_number}` strictly with `GENERIC_READ` (ZERO write rights!)
/// and computes the exact 5-tuple `DiskFingerprint` matching `diskops-helper` 1:1.
pub fn inspect_disk_fingerprint_readonly(disk_number: u32) -> Result<DiskFingerprint, String> {
    let path = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide = to_wide_null(&path);
    // SAFETY: strictly GENERIC_READ only; zero write access requested.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
        // SAFETY: immediate call after failure.
        format!("CreateFileW({path}, GENERIC_READ) failed: Win32 {}", unsafe {
            GetLastError()
        })
    })?;

    // Length
    let mut len_info: GET_LENGTH_INFORMATION = unsafe { std::mem::zeroed() };
    let mut len_ret = 0u32;
    // SAFETY: POD struct sized properly.
    if unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&mut len_info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut len_ret,
            null_mut(),
        )
    } == 0
        || len_info.Length <= 0
    {
        // SAFETY: immediate call after failure.
        return Err(format!(
            "IOCTL_DISK_GET_LENGTH_INFO failed: Win32 {}",
            unsafe { GetLastError() }
        ));
    }
    let disk_length_bytes = len_info.Length as u64;

    // Serial
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut prop_buf = vec![0u8; 4096];
    let mut prop_ret = 0u32;
    // SAFETY: buffers match sizes.
    let serial_number = if unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            prop_buf.as_mut_ptr().cast::<c_void>(),
            prop_buf.len() as u32,
            &mut prop_ret,
            null_mut(),
        )
    } != 0
        && (prop_ret as usize) >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()
    {
        let valid = &prop_buf[..(prop_ret as usize).min(prop_buf.len())];
        // SAFETY: valid.len() >= size_of::<STORAGE_DEVICE_DESCRIPTOR>().
        let desc =
            unsafe { std::ptr::read_unaligned(valid.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
        read_ascii_at(valid, desc.SerialNumberOffset)
    } else {
        None
    };

    // Unfiltered DRIVE_LAYOUT_INFORMATION_EX bytes (identical to diskops-helper win_backend.rs)
    let header_size = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let entry_size = size_of::<PARTITION_INFORMATION_EX>();
    let mut cap = 16usize;
    let raw_layout = loop {
        let mut buf = vec![0u8; header_size + cap * entry_size];
        let mut returned = 0u32;
        // SAFETY: buf matches provided length.
        let ok = unsafe {
            DeviceIoControl(
                handle.raw(),
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok != 0 {
            let valid = (returned as usize).min(buf.len());
            if valid < header_size {
                return Err("IOCTL_DISK_GET_DRIVE_LAYOUT_EX returned too few bytes".to_string());
            }
            buf.truncate(valid);
            break buf;
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA)
            && cap < MAX_DRIVE_LAYOUT_PARTITIONS
        {
            cap = (cap * 2).min(MAX_DRIVE_LAYOUT_PARTITIONS);
            continue;
        }
        return Err(format!("IOCTL_DISK_GET_DRIVE_LAYOUT_EX failed: Win32 {err}"));
    };

    let raw_layout_sha256 = sha256_hex(&raw_layout);
    let style_raw = u32::from_le_bytes(raw_layout[0..4].try_into().unwrap());
    let partition_style = match style_raw {
        0 => PartitionStyle::Mbr,
        1 => PartitionStyle::Gpt,
        2 => PartitionStyle::Raw,
        _ => PartitionStyle::Unknown,
    };
    let disk_id = match partition_style {
        PartitionStyle::Mbr => {
            let sig = u32::from_le_bytes(raw_layout[8..12].try_into().unwrap());
            Some(format!("0x{sig:08X}"))
        }
        PartitionStyle::Gpt => {
            let d1 = u32::from_le_bytes(raw_layout[8..12].try_into().unwrap());
            let d2 = u16::from_le_bytes(raw_layout[12..14].try_into().unwrap());
            let d3 = u16::from_le_bytes(raw_layout[14..16].try_into().unwrap());
            let d4 = &raw_layout[16..24];
            Some(format!(
                "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
            ))
        }
        _ => None,
    };

    Ok(DiskFingerprint {
        serial_number,
        disk_length_bytes,
        partition_style,
        disk_id,
        raw_layout_sha256,
    })
}

// ============================================================================
// Volume Enumeration, Mounting, Locking, PowerShell Helpers, Fixtures & chkdsk
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub volume_guid_path: String,
    pub device_path: String,
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
    pub mount_points: Vec<String>,
}

impl VolumeInfo {
    pub fn fs_root(&self) -> &str {
        &self.volume_guid_path
    }

    pub fn chkdsk_target(&self) -> String {
        for mp in &self.mount_points {
            let b = mp.as_bytes();
            if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
                return format!("{}:", (b[0] as char).to_ascii_uppercase());
            }
        }
        self.device_path.clone()
    }
}

pub fn list_volumes_on_disk(target_disk_number: u32) -> Result<Vec<VolumeInfo>, String> {
    let mut buf = [0u16; 260];
    // SAFETY: buf holds 260 writable u16s.
    let find_raw = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    let Some(_guard) = (!find_raw.is_null() && find_raw != INVALID_HANDLE_VALUE)
        .then_some(OwnedFindVolume(find_raw))
    else {
        // SAFETY: immediate call after failure.
        return Err(format!("FindFirstVolumeW failed: Win32 {}", unsafe {
            GetLastError()
        }));
    };

    let mut volumes = Vec::new();
    loop {
        let vol_guid_path = wide_buf_to_string(&buf);
        let device_path = vol_guid_path.trim_end_matches('\\').to_string();
        if let Ok(extents) = query_volume_extents(&device_path) {
            for (disk_num, start_off, ext_len) in extents {
                if disk_num == target_disk_number {
                    let mount_points = get_volume_mount_points(&vol_guid_path);
                    volumes.push(VolumeInfo {
                        volume_guid_path: vol_guid_path.clone(),
                        device_path: device_path.clone(),
                        disk_number: disk_num,
                        starting_offset: start_off,
                        extent_length: ext_len,
                        mount_points,
                    });
                    break;
                }
            }
        }
        buf.fill(0);
        // SAFETY: valid FindFirstVolumeW handle.
        if unsafe { FindNextVolumeW(find_raw, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(format!("FindNextVolumeW failed: Win32 {err}"));
        }
    }
    volumes.sort_by_key(|v| v.starting_offset);
    Ok(volumes)
}

fn query_volume_extents(device_path: &str) -> Result<Vec<(u32, u64, u64)>, String> {
    let w = to_wide_null(device_path);
    // SAFETY: metadata-only open (desired_access = 0).
    let raw = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let h = OwnedHandle::from_raw(raw).ok_or_else(|| "open volume metadata failed".to_string())?;
    let mut out = vec![0u8; 512];
    let mut ret = 0u32;
    // SAFETY: out holds 512 writable bytes.
    if unsafe {
        DeviceIoControl(
            h.raw(),
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            out.as_mut_ptr().cast::<c_void>(),
            out.len() as u32,
            &mut ret,
            null_mut(),
        )
    } == 0
        || (ret as usize) < 8
    {
        return Err("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS failed".to_string());
    }
    let count = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
    let mut res = Vec::new();
    for i in 0..count {
        let base = 8 + i * 24;
        if base + 24 > ret as usize {
            break;
        }
        let disk_num = u32::from_le_bytes(out[base..base + 4].try_into().unwrap());
        let start = i64::from_le_bytes(out[base + 8..base + 16].try_into().unwrap());
        let len = i64::from_le_bytes(out[base + 16..base + 24].try_into().unwrap());
        if start >= 0 && len > 0 {
            res.push((disk_num, start as u64, len as u64));
        }
    }
    Ok(res)
}

fn get_volume_mount_points(vol_guid_path: &str) -> Vec<String> {
    let w = to_wide_null(vol_guid_path);
    let mut buf = vec![0u16; 4096];
    let mut ret = 0u32;
    // SAFETY: buf holds 4096 writable u16s.
    if unsafe { GetVolumePathNamesForVolumeNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut ret) } == 0 {
        return Vec::new();
    }
    let limit = (ret as usize).min(buf.len());
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < limit && buf[i] != 0 {
        let start = i;
        while i < limit && buf[i] != 0 {
            i += 1;
        }
        let s = wide_buf_to_string(&buf[start..i]);
        if !s.is_empty() {
            out.push(s);
        }
        i += 1;
    }
    out
}

pub fn wait_for_volume(
    disk_number: u32,
    starting_offset: u64,
    timeout: Duration,
) -> Result<VolumeInfo, String> {
    let start = Instant::now();
    let mut nudged = false;
    loop {
        if let Ok(vols) = list_volumes_on_disk(disk_number) {
            if let Some(v) = vols.into_iter().find(|v| v.starting_offset == starting_offset) {
                return Ok(v);
            }
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timed out waiting for volume disk={disk_number} offset={starting_offset}"
            ));
        }
        if !nudged && start.elapsed() >= Duration::from_secs(4) {
            nudged = true;
            let _ = run_pwsh(&format!(
                "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue"
            ));
        }
        thread::sleep(Duration::from_millis(300));
    }
}

pub fn wait_for_zero_volumes(disk_number: u32, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let count = list_volumes_on_disk(disk_number).map(|v| v.len()).unwrap_or(0);
        if count == 0 {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "expected 0 mounted volumes on disk={disk_number}, still saw {count}"
            ));
        }
        let _ = run_pwsh(&format!(
            "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue"
        ));
        thread::sleep(Duration::from_millis(400));
    }
}

pub fn pick_free_drive_letter() -> Result<char, String> {
    // SAFETY: GetLogicalDrives takes no parameters.
    let mask = unsafe { GetLogicalDrives() };
    for idx in (6..26).rev() {
        if (mask & (1u32 << idx)) == 0 {
            return Ok((b'A' + idx as u8) as char);
        }
    }
    Err("no free drive letter available in G..Z".to_string())
}

pub fn assign_drive_letter(letter: char, volume_guid_path: &str) -> Result<(), String> {
    let mount = format!("{}:\\", letter.to_ascii_uppercase());
    let wm = to_wide_null(&mount);
    let wv = to_wide_null(volume_guid_path);
    // SAFETY: NUL-terminated wide strings.
    if unsafe { SetVolumeMountPointW(wm.as_ptr(), wv.as_ptr()) } == 0 {
        // SAFETY: immediate call after failure.
        return Err(format!("SetVolumeMountPointW({mount}) failed: Win32 {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

pub fn set_folder_mount_point(dir: &Path, volume_guid_path: &str) -> Result<(), String> {
    assert_in_sandbox(dir);
    fs::create_dir_all(dir).map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    let mut mp = dir.to_string_lossy().into_owned();
    if !mp.ends_with('\\') {
        mp.push('\\');
    }
    let wm = to_wide_null(&mp);
    let wv = to_wide_null(volume_guid_path);
    // SAFETY: NUL-terminated wide strings.
    if unsafe { SetVolumeMountPointW(wm.as_ptr(), wv.as_ptr()) } == 0 {
        // SAFETY: immediate call after failure.
        return Err(format!("SetVolumeMountPointW({mp}) failed: Win32 {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

pub fn remove_mount_point(mount_point: &str) -> Result<(), String> {
    let wm = to_wide_null(mount_point);
    // SAFETY: NUL-terminated wide string.
    if unsafe { DeleteVolumeMountPointW(wm.as_ptr()) } == 0 {
        // SAFETY: immediate call after failure.
        return Err(format!(
            "DeleteVolumeMountPointW({mount_point}) failed: Win32 {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

pub struct LockedDismountedVolume {
    handle: OwnedHandle,
}

impl LockedDismountedVolume {
    pub fn lock_and_dismount(device_path: &str) -> Result<Self, String> {
        let w = to_wide_null(device_path);
        // SAFETY: volume handle for online lock/flush/dismount only.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
            // SAFETY: immediate call after failure.
            format!("CreateFileW({device_path}) failed: Win32 {}", unsafe {
                GetLastError()
            })
        })?;

        let mut locked = false;
        let mut last_err = 0u32;
        for attempt in 0..15u32 {
            let mut ret = 0u32;
            // SAFETY: FSCTL_LOCK_VOLUME takes no buffers.
            if unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_LOCK_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut ret,
                    null_mut(),
                )
            } != 0
            {
                locked = true;
                break;
            }
            // SAFETY: immediate call after failure.
            last_err = unsafe { GetLastError() };
            if matches!(
                last_err,
                ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
            ) && attempt < 14
            {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
            break;
        }
        if !locked {
            return Err(format!("FSCTL_LOCK_VOLUME({device_path}) failed: Win32 {last_err}"));
        }

        // SAFETY: valid locked handle.
        let _ = unsafe { FlushFileBuffers(handle.raw()) };
        let mut ret = 0u32;
        // SAFETY: FSCTL_DISMOUNT_VOLUME takes no buffers.
        if unsafe {
            DeviceIoControl(
                handle.raw(),
                FSCTL_DISMOUNT_VOLUME,
                null(),
                0,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            )
        } == 0
        {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            let mut ur = 0u32;
            // SAFETY: release lock on failure.
            unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_UNLOCK_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut ur,
                    null_mut(),
                );
            }
            return Err(format!("FSCTL_DISMOUNT_VOLUME({device_path}) failed: Win32 {err}"));
        }
        Ok(Self { handle })
    }
}

impl Drop for LockedDismountedVolume {
    fn drop(&mut self) {
        let mut ret = 0u32;
        // SAFETY: best-effort unlock before OwnedHandle::drop closes handle.
        unsafe {
            DeviceIoControl(
                self.handle.raw(),
                FSCTL_UNLOCK_VOLUME,
                null(),
                0,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            );
        }
    }
}

pub fn lock_all_volumes(disk_number: u32) -> Result<Vec<LockedDismountedVolume>, String> {
    let vols = list_volumes_on_disk(disk_number)?;
    let mut tokens = Vec::with_capacity(vols.len());
    for v in &vols {
        tokens.push(LockedDismountedVolume::lock_and_dismount(&v.device_path)?);
    }
    Ok(tokens)
}

#[derive(Clone, Debug)]
pub struct CmdResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_pwsh(script: &str) -> Result<CmdResult, String> {
    let output = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| format!("spawn(pwsh): {e}"))?;
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

pub fn format_partition_by_offset_ntfs(
    disk_number: u32,
    offset_bytes: u64,
    label: &str,
) -> Result<(), String> {
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         $p = Get-Partition -DiskNumber {disk_number} -ErrorAction Stop | Where-Object {{ $_.Offset -eq {offset_bytes} }} | Select-Object -First 1; \
         if (-not $p) {{ throw 'partition not found at offset {offset_bytes}' }}; \
         $p | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{label}' -Force -Confirm:$false | Out-Null"
    );
    let mut last_err = String::new();
    for attempt in 0..10u32 {
        let res = run_pwsh(&script)?;
        if res.exit_code == 0 {
            return Ok(());
        }
        last_err = format!("exit={} stderr={} stdout={}", res.exit_code, res.stderr, res.stdout);
        if attempt < 9 {
            thread::sleep(Duration::from_millis(500));
        }
    }
    Err(format!(
        "Format-Volume(disk={disk_number}, off={offset_bytes}) failed: {last_err}"
    ))
}

pub fn run_chkdsk_scan(target: &str) -> Result<CmdResult, String> {
    let output = Command::new("chkdsk.exe")
        .args([target, "/scan"])
        .output()
        .map_err(|e| format!("spawn(chkdsk.exe): {e}"))?;
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

// ============================================================================
// Deterministic Fixtures & SHA-256 Verification
// ============================================================================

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

pub fn write_deterministic_fixture(
    volume_root: &str,
    seed: u64,
    file_count: usize,
    file_size_bytes: usize,
) -> Result<Vec<FileHashEntry>, String> {
    let base = Path::new(volume_root).join("reposlim_stage2_fixture");
    fs::create_dir_all(&base).map_err(|e| format!("create_dir_all({}): {e}", base.display()))?;

    let mut entries = Vec::with_capacity(file_count);
    let mut chunk = vec![0u8; 64 * 1024];
    for idx in 0..file_count {
        let rel_path = format!("reposlim_stage2_fixture\\file_{idx:03}.bin");
        let full = Path::new(volume_root).join(&rel_path);
        let mut f = File::create(&full).map_err(|e| format!("create({}): {e}", full.display()))?;
        let mut state = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add((idx as u64 + 1).wrapping_mul(1_442_695_040_888_963_407));
        let mut written = 0usize;
        let mut all_bytes_hasher = sha2::Sha256::new();
        use sha2::Digest;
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
            f.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
            all_bytes_hasher.update(&chunk[..n]);
            written += n;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        let digest = all_bytes_hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        entries.push(FileHashEntry {
            rel_path,
            size_bytes: file_size_bytes,
            sha256: hex,
        });
    }
    Ok(entries)
}

pub fn verify_fixture_hashes(
    volume_root: &str,
    expected: &[FileHashEntry],
) -> HashVerifyResult {
    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    use sha2::Digest;

    for item in expected {
        let full = Path::new(volume_root).join(&item.rel_path);
        match File::open(&full) {
            Ok(mut f) => {
                let mut hasher = sha2::Sha256::new();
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
                    let digest = hasher.finalize();
                    let mut hex = String::with_capacity(64);
                    for b in digest {
                        use std::fmt::Write as _;
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                    if total == item.size_bytes && hex == item.sha256 {
                        matched += 1;
                    } else {
                        mismatches.push(format!(
                            "{}: expected size={} sha={}, got size={} sha={}",
                            item.rel_path, item.size_bytes, item.sha256, total, hex
                        ));
                    }
                }
            }
            Err(e) => mismatches.push(format!("{}: open error: {e}", item.rel_path)),
        }
    }
    HashVerifyResult {
        total_files: expected.len(),
        matched_files: matched,
        mismatches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtdisk_abi_sizes_match_x64() {
        assert_eq!(size_of::<VirtualStorageType>(), 20);
        assert_eq!(size_of::<CreateVirtualDiskParametersV2>(), 128);
        assert_eq!(size_of::<AttachVirtualDiskParametersV1>(), 8);
    }

    #[test]
    fn sandbox_guard_enforces_root_and_no_traversal() {
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_stage2_verify\run_1\a.vhdx"));
    }

    #[test]
    #[should_panic(expected = "SAFETY GATE 1 VIOLATION")]
    fn sandbox_guard_blocks_escape() {
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_stage2_verify\..\escape.vhdx"));
    }

    #[test]
    fn mbr_two_logical_builder_is_aligned_and_chain_valid() {
        let gib4 = 4u64 * 1024 * 1024 * 1024;
        let layout = build_mbr_two_logical_sectors(gib4, 0x1234_5678).expect("valid layout");
        assert_eq!(&layout.lba0[510..512], &[0x55, 0xAA]);
        assert_eq!(&layout.ebr1[510..512], &[0x55, 0xAA]);
        assert_eq!(&layout.ebr2[510..512], &[0x55, 0xAA]);
        assert_eq!(layout.lba0[446 + 4], 0x07);
        assert_eq!(layout.lba0[462 + 4], 0x0F);
        assert_eq!(layout.p1_offset % (1024 * 1024), 0);
        assert_eq!(layout.l1_offset % (1024 * 1024), 0);
        assert_eq!(layout.l2_offset % (1024 * 1024), 0);
        assert!(layout.p1_offset + layout.p1_len <= layout.ebr1_lba * 512);
        assert!(layout.l1_offset + layout.l1_len <= layout.ebr2_lba * 512);
        assert!(layout.l2_offset + layout.l2_len <= gib4);
    }

    #[test]
    fn pseudo_hybrid_lba0_has_non_ee_entry_and_signature() {
        for &sec in &[512usize, 4096usize] {
            let b = build_pseudo_hybrid_lba0(sec);
            assert_eq!(b.len(), sec);
            assert_eq!(b[446 + 4], 0x07);
            assert_eq!(&b[510..512], &[0x55, 0xAA]);
        }
    }
}
