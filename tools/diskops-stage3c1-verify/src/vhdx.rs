//! Five-gate isolated VHDX lifecycle manager, graceful lock/dismount + cooling detach,
//! read-only disk/sector/volume inspector, verified-VHDX-only raw LBA writer (for CASE-3),
//! deterministic fixture generator, SHA-256 verifier, and filesystem-aware `chkdsk` runner
//! for Stage 3C-1 real-machine verification.
//!
//! HARD SAFETY INVARIANTS:
//! - All VHDXs, snapshots, logs, and fixtures live strictly under `C:\Temp\reposlim_stage3c1_verify\`.
//! - `virtdisk.dll` is loaded strictly with `LOAD_LIBRARY_SEARCH_SYSTEM32`; `AttachVirtualDisk`
//!   NEVER passes `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`.
//! - ZERO calls to `IOCTL_DISK_SET_DISK_ATTRIBUTES` / `DISK_ATTRIBUTE_OFFLINE` / `fveapi`.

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
use sha2::Digest;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, ERROR_NOT_READY, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ,
    GENERIC_WRITE, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeFileBackedVirtual, CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    FlushFileBuffers, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, ReadFile,
    SetFilePointerEx, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageAccessAlignmentProperty, StorageDeviceProperty,
    DRIVE_LAYOUT_INFORMATION_EX, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_DISK_UPDATE_PROPERTIES,
    IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER,
    STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use crate::trace;

pub const SANDBOX_ROOT: &str = r"C:\Temp\reposlim_stage3c1_verify";
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const VIRTUAL_STORAGE_TYPE_DEVICE_VHDX: u32 = 3;
const VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT: [u8; 16] = [
    0xEC, 0x4A, 0x98, 0xEC, 0xF9, 0xA0, 0xE9, 0x47, 0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34,
    0x5B,
];
const VIRTUAL_DISK_ACCESS_NONE: u32 = 0;
const CREATE_VIRTUAL_DISK_VERSION_2: u32 = 2;
const CREATE_VIRTUAL_DISK_FLAG_NONE: u32 = 0;
const ATTACH_VIRTUAL_DISK_VERSION_1: u32 = 1;
const ATTACH_VIRTUAL_DISK_FLAG_NONE: u32 = 0;
const DETACH_VIRTUAL_DISK_FLAG_NONE: u32 = 0;
const MAX_DRIVE_LAYOUT_PARTITIONS: usize = 256;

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
        bytes[7] = (bytes[7] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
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
type FnGetVirtualDiskPhysicalPath =
    unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> u32;

struct VirtDiskApi {
    _module: HMODULE,
    create_virtual_disk: FnCreateVirtualDisk,
    attach_virtual_disk: FnAttachVirtualDisk,
    detach_virtual_disk: FnDetachVirtualDisk,
    get_virtual_disk_physical_path: FnGetVirtualDiskPhysicalPath,
}

// SAFETY: VirtDisk exports are thread-safe process-lifetime function pointers.
unsafe impl Send for VirtDiskApi {}
// SAFETY: VirtDisk exports are thread-safe process-lifetime function pointers.
unsafe impl Sync for VirtDiskApi {}

static VIRTDISK: OnceLock<Result<VirtDiskApi, String>> = OnceLock::new();

fn virtdisk_api() -> Result<&'static VirtDiskApi, String> {
    VIRTDISK
        .get_or_init(|| {
            let name = to_wide_null("virtdisk.dll");
            // SAFETY: strictly System32 search to prevent DLL hijacking.
            let module = unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
            if module.is_null() {
                // SAFETY: immediate call after failure.
                return Err(format!("LoadLibraryExW(virtdisk.dll) failed: Win32 {}", unsafe {
                    GetLastError()
                }));
            }
            let load = |sym: &[u8]| -> Result<*const c_void, String> {
                // SAFETY: sym is NUL-terminated ASCII export name.
                let p = unsafe { GetProcAddress(module, sym.as_ptr()) };
                p.map(|f| f as *const c_void)
                    .ok_or_else(|| format!("missing export {:?}", String::from_utf8_lossy(sym)))
            };
            // SAFETY: signatures match Windows virtdisk.h exactly.
            let api = unsafe {
                VirtDiskApi {
                    _module: module,
                    create_virtual_disk: std::mem::transmute::<*const c_void, FnCreateVirtualDisk>(
                        load(b"CreateVirtualDisk\0")?,
                    ),
                    attach_virtual_disk: std::mem::transmute::<*const c_void, FnAttachVirtualDisk>(
                        load(b"AttachVirtualDisk\0")?,
                    ),
                    detach_virtual_disk: std::mem::transmute::<*const c_void, FnDetachVirtualDisk>(
                        load(b"DetachVirtualDisk\0")?,
                    ),
                    get_virtual_disk_physical_path: std::mem::transmute::<
                        *const c_void,
                        FnGetVirtualDiskPhysicalPath,
                    >(load(b"GetVirtualDiskPhysicalPath\0")?),
                }
            };
            Ok(api)
        })
        .as_ref()
        .map_err(|e| e.clone())
}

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
    String::from_utf16_lossy(&buf[..end])
}

pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        (!raw.is_null() && raw != INVALID_HANDLE_VALUE).then_some(Self(raw))
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: exclusively owned Win32 kernel handle.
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

pub fn assert_in_sandbox(path: &Path) {
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase().replace('/', "\\");
    let root_lower = SANDBOX_ROOT.to_ascii_lowercase();
    assert!(
        lower.starts_with(&root_lower),
        "SAFETY GATE 1 VIOLATION: path outside sandbox: {}",
        path.display()
    );
    assert!(
        !s.split(['\\', '/']).any(|seg| seg == ".."),
        "SAFETY GATE 1 VIOLATION: path traversal segment rejected: {}",
        path.display()
    );
}

pub fn prepare_run_dir(run_id: &str) -> Result<PathBuf, String> {
    let dir = PathBuf::from(SANDBOX_ROOT).join(run_id);
    assert_in_sandbox(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    Ok(dir)
}

pub fn cleanup_sandbox() -> Result<String, String> {
    let root = Path::new(SANDBOX_ROOT);
    assert_in_sandbox(root);
    if !root.exists() {
        return Ok(format!("Sandbox directory does not exist: {SANDBOX_ROOT}"));
    }
    fs::remove_dir_all(root).map_err(|e| format!("remove_dir_all({SANDBOX_ROOT}): {e}"))?;
    Ok(format!("Cleaned sandbox directory: {SANDBOX_ROOT}"))
}

#[derive(Clone, Debug)]
pub struct VhdxSpec {
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
}

fn assert_safe_virtual_disk(handle: HANDLE, expected_size_bytes: u64) -> u32 {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut prop_buf = vec![0u8; 4096];
    let mut prop_ret = 0u32;
    // SAFETY: buffers match sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            prop_buf.as_mut_ptr().cast::<c_void>(),
            prop_buf.len() as u32,
            &mut prop_ret,
            null_mut(),
        )
    };
    assert!(
        ok != 0 && prop_ret as usize >= size_of::<STORAGE_DEVICE_DESCRIPTOR>(),
        "SAFETY GATE 3: StorageDeviceProperty query failed"
    );
    // SAFETY: length validated above.
    let desc =
        unsafe { std::ptr::read_unaligned(prop_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    assert_eq!(
        desc.BusType, BusTypeFileBackedVirtual,
        "SAFETY GATE 3 VIOLATION: target disk BusType={} != BusTypeFileBackedVirtual(0x0F)",
        desc.BusType
    );

    let mut len_info: GET_LENGTH_INFORMATION = unsafe { std::mem::zeroed() };
    let mut len_ret = 0u32;
    // SAFETY: POD struct matches size.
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
    assert!(ok_len != 0 && len_info.Length > 0, "SAFETY GATE 4: length query failed");
    assert_eq!(
        len_info.Length as u64, expected_size_bytes,
        "SAFETY GATE 4 VIOLATION: disk size {} != expected {}",
        len_info.Length, expected_size_bytes
    );

    let mut dev_num: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
    let mut num_ret = 0u32;
    // SAFETY: POD struct matches size.
    let ok_num = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&mut dev_num as *mut STORAGE_DEVICE_NUMBER).cast::<c_void>(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut num_ret,
            null_mut(),
        )
    };
    assert!(ok_num != 0, "SAFETY GATE 5: device number query failed");
    dev_num.DeviceNumber
}

fn verify_physical_disk_is_vhdx(physical_path: &str, expected_size_bytes: u64) -> Result<u32, String> {
    let wide = to_wide_null(physical_path);
    let mut last_err = 0u32;
    for attempt in 0..20u32 {
        // SAFETY: open for BusType + capacity assertion.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if let Some(h) = OwnedHandle::from_raw(raw) {
            return Ok(assert_safe_virtual_disk(h.raw(), expected_size_bytes));
        }
        // SAFETY: immediate call after failure.
        last_err = unsafe { GetLastError() };
        if matches!(last_err, ERROR_FILE_NOT_FOUND | ERROR_NOT_READY | ERROR_SHARING_VIOLATION)
            && attempt < 19
        {
            thread::sleep(Duration::from_millis(120));
            continue;
        }
        break;
    }
    Err(format!("open verified VHDX {physical_path} failed: Win32 {last_err}"))
}

/// Gracefully locks, flushes, and dismounts all mounted volumes belonging to `disk_number`
/// before calling `DetachVirtualDisk` (prevents Win11 `win32kbase` detach race).
fn graceful_lock_dismount_disk_volumes(disk_number: u32) {
    let Ok(vols) = list_volumes_on_disk(disk_number) else {
        return;
    };
    let mut held_handles = Vec::new();
    for v in vols {
        let w = to_wide_null(&v.device_path);
        // SAFETY: open volume on verified sandbox VHDX only.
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
        if let Some(h) = OwnedHandle::from_raw(raw) {
            let mut ret = 0u32;
            // SAFETY: best-effort lock -> flush -> dismount.
            unsafe {
                DeviceIoControl(
                    h.raw(),
                    FSCTL_LOCK_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut ret,
                    null_mut(),
                );
                FlushFileBuffers(h.raw());
                DeviceIoControl(
                    h.raw(),
                    FSCTL_DISMOUNT_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut ret,
                    null_mut(),
                );
            }
            held_handles.push(h);
        }
    }
    drop(held_handles);
    thread::sleep(Duration::from_millis(500));
}

pub struct ManagedVhdx {
    vhd_handle: HANDLE,
    vhdx_path: PathBuf,
    disk_number: u32,
    size_bytes: u64,
    keep_on_fail: bool,
    failed: bool,
    detached: bool,
}

impl ManagedVhdx {
    pub fn create_and_attach(
        run_dir: &Path,
        label: &str,
        spec: VhdxSpec,
        keep_on_fail: bool,
    ) -> Result<Self, String> {
        let vhdx_path = run_dir.join(format!("{label}.vhdx"));
        assert_in_sandbox(&vhdx_path);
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
        // SAFETY: wide_path is NUL-terminated; params matches V2 ABI.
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
        // SAFETY: NO PERMANENT_LIFETIME so OS auto-detaches on unexpected crash.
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
            // SAFETY: close handle on attach error.
            unsafe {
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(format!("AttachVirtualDisk failed: Win32 {rc_attach}"));
        }
        let mut phys_buf = [0u16; 260];
        let mut bytes_size = (phys_buf.len() * size_of::<u16>()) as u32;
        // SAFETY: phys_buf writable and sized in bytes.
        let rc_phys = unsafe {
            (api.get_virtual_disk_physical_path)(vhd_handle, &mut bytes_size, phys_buf.as_mut_ptr())
        };
        if rc_phys != ERROR_SUCCESS {
            // SAFETY: detach + close on failure.
            unsafe {
                (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(format!("GetVirtualDiskPhysicalPath failed: Win32 {rc_phys}"));
        }
        let physical_path = wide_buf_to_string(&phys_buf);
        let disk_number = match verify_physical_disk_is_vhdx(&physical_path, spec.size_bytes) {
            Ok(n) => n,
            Err(e) => {
                // SAFETY: detach + close on failure.
                unsafe {
                    (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                    CloseHandle(vhd_handle);
                }
                let _ = fs::remove_file(&vhdx_path);
                return Err(e);
            }
        };

        let _ = run_pwsh(&format!(
            "Set-Disk -Number {disk_number} -IsOffline $false -IsReadOnly $false -ErrorAction SilentlyContinue"
        ));
        trace::log(&format!("VHDX_ATTACHED disk={disk_number} path={}", vhdx_path.display()));
        Ok(Self {
            vhd_handle,
            vhdx_path,
            disk_number,
            size_bytes: spec.size_bytes,
            keep_on_fail,
            failed: false,
            detached: false,
        })
    }

    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn mark_failed(&mut self) {
        self.failed = true;
    }

    /// Writes raw aligned sectors strictly to THIS verified BusTypeFileBackedVirtual VHDX
    /// (used only by CASE-3 to construct insufficient head/tail gap MBR layouts).
    pub fn write_raw_sectors_verified(&self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        let path = format!(r"\\.\PhysicalDrive{}", self.disk_number);
        let wide = to_wide_null(&path);
        // SAFETY: immediately re-verified BusTypeFileBackedVirtual + exact capacity below.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        let handle = OwnedHandle::from_raw(raw)
            .ok_or_else(|| format!("CreateFileW({path}, RW) failed"))?;
        let verified_num = assert_safe_virtual_disk(handle.raw(), self.size_bytes);
        assert_eq!(verified_num, self.disk_number);

        let mut new_pos = 0i64;
        // SAFETY: valid handle on verified VHDX.
        if unsafe { SetFilePointerEx(handle.raw(), byte_offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err("SetFilePointerEx failed".to_string());
        }
        let mut done = 0u32;
        // SAFETY: data buffer matches length.
        if unsafe {
            WriteFile(
                handle.raw(),
                data.as_ptr(),
                data.len() as u32,
                &mut done,
                null_mut(),
            )
        } == 0
            || done as usize != data.len()
        {
            return Err("WriteFile failed or short write".to_string());
        }
        // SAFETY: flush & refresh partition manager properties.
        unsafe {
            FlushFileBuffers(handle.raw());
            let mut ret = 0u32;
            DeviceIoControl(
                handle.raw(),
                IOCTL_DISK_UPDATE_PROPERTIES,
                null(),
                0,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            );
        }
        Ok(())
    }

    pub fn detach_now(&mut self) {
        if self.detached {
            return;
        }
        graceful_lock_dismount_disk_volumes(self.disk_number);

        if let Ok(api) = virtdisk_api() {
            if !self.vhd_handle.is_null() && self.vhd_handle != INVALID_HANDLE_VALUE {
                for _ in 0..8u32 {
                    // SAFETY: valid VHD handle; all volume handles closed and cooled.
                    let rc = unsafe {
                        (api.detach_virtual_disk)(self.vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0)
                    };
                    if rc == ERROR_SUCCESS {
                        trace::log(&format!("POST_DETACH_VHDX disk={} ok", self.disk_number));
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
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
            // SAFETY: exclusively owned handle.
            unsafe {
                CloseHandle(self.vhd_handle);
            }
            self.vhd_handle = null_mut();
        }
        if !(self.keep_on_fail && self.failed) {
            for _ in 0..8 {
                if !self.vhdx_path.exists() || fs::remove_file(&self.vhdx_path).is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

// ============================================================================
// Read-Only Disk, Sector, Partition, and Volume Inspection
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InspectedPartition {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub mbr_type: Option<u8>,
    pub mbr_boot_active: bool,
    pub gpt_type_guid: Option<String>,
    pub gpt_attributes: u64,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct InspectedDisk {
    pub fingerprint: DiskFingerprint,
    pub logical_sector_size: u32,
    pub gpt_last_usable_lba: Option<u64>,
    pub partitions: Vec<InspectedPartition>,
}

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

pub fn read_disk_bytes_readonly(disk_number: u32, byte_offset: u64, len: usize) -> Result<Vec<u8>, String> {
    let path = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide = to_wide_null(&path);
    // SAFETY: strictly GENERIC_READ only.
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
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW({path}, GENERIC_READ) failed"))?;
    let mut new_pos = 0i64;
    // SAFETY: valid read-only handle.
    if unsafe { SetFilePointerEx(handle.raw(), byte_offset as i64, &mut new_pos, FILE_BEGIN) } == 0
    {
        return Err("SetFilePointerEx failed".to_string());
    }
    let mut buf = vec![0u8; len];
    let mut done = 0u32;
    // SAFETY: buf matches len.
    if unsafe { ReadFile(handle.raw(), buf.as_mut_ptr(), len as u32, &mut done, null_mut()) } == 0
        || done as usize != len
    {
        return Err("ReadFile failed or short read".to_string());
    }
    Ok(buf)
}

pub fn inspect_disk_readonly(disk_number: u32) -> Result<InspectedDisk, String> {
    let path = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide = to_wide_null(&path);
    // SAFETY: strictly GENERIC_READ only.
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
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW({path}, GENERIC_READ) failed"))?;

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
        return Err("IOCTL_DISK_GET_LENGTH_INFO failed".to_string());
    }
    let disk_length_bytes = len_info.Length as u64;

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
        && prop_ret as usize >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()
    {
        // SAFETY: length validated above.
        let desc = unsafe {
            std::ptr::read_unaligned(prop_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>())
        };
        read_ascii_at(
            &prop_buf[..(prop_ret as usize).min(prop_buf.len())],
            desc.SerialNumberOffset,
        )
    } else {
        None
    };

    let align_q = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageAccessAlignmentProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut abuf = [0u8; 256];
    let mut aret = 0u32;
    // SAFETY: buffers match sizes.
    let logical_sector_size = if unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&align_q as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            abuf.as_mut_ptr().cast::<c_void>(),
            abuf.len() as u32,
            &mut aret,
            null_mut(),
        )
    } != 0
        && aret as usize >= size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>()
    {
        // SAFETY: length validated above.
        let ad = unsafe {
            std::ptr::read_unaligned(abuf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
        };
        sanitize_sector_size(ad.BytesPerLogicalSector).unwrap_or(512)
    } else {
        512
    };

    let hdr_sz = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let ent_sz = size_of::<PARTITION_INFORMATION_EX>();
    let mut cap = 16usize;
    let raw_layout = loop {
        let mut buf = vec![0u8; hdr_sz + cap * ent_sz];
        let mut ret = 0u32;
        // SAFETY: buf matches length.
        let ok = unsafe {
            DeviceIoControl(
                handle.raw(),
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok != 0 {
            buf.truncate((ret as usize).min(buf.len()));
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
    let part_count = u32::from_le_bytes(raw_layout[4..8].try_into().unwrap()) as usize;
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
    let max_fit = (raw_layout.len() - hdr_sz) / ent_sz;
    let mut partitions = Vec::new();
    for i in 0..part_count.min(max_fit) {
        let base = hdr_sz + i * ent_sz;
        let s = &raw_layout[base..base + ent_sz];
        let entry_style = u32::from_le_bytes(s[0..4].try_into().unwrap());
        let start = i64::from_le_bytes(s[8..16].try_into().unwrap());
        let len = i64::from_le_bytes(s[16..24].try_into().unwrap());
        let pnum = u32::from_le_bytes(s[24..28].try_into().unwrap());
        if pnum > 0 && start > 0 && len > 0 {
            let (mbr_type, mbr_boot_active, gpt_type_guid, gpt_attributes) = if entry_style == 0 {
                (Some(s[32]), s[33] != 0, None, 0)
            } else if entry_style == 1 {
                let t1 = u32::from_le_bytes(s[32..36].try_into().unwrap());
                let t2 = u16::from_le_bytes(s[36..38].try_into().unwrap());
                let t3 = u16::from_le_bytes(s[38..40].try_into().unwrap());
                let t4 = &s[40..48];
                let guid = format!(
                    "{t1:08x}-{t2:04x}-{t3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    t4[0], t4[1], t4[2], t4[3], t4[4], t4[5], t4[6], t4[7]
                );
                let attrs = u64::from_le_bytes(s[64..72].try_into().unwrap());
                (None, false, Some(guid), attrs)
            } else {
                (None, false, None, 0)
            };
            partitions.push(InspectedPartition {
                partition_number: pnum,
                starting_offset: start as u64,
                partition_length: len as u64,
                mbr_type,
                mbr_boot_active,
                gpt_type_guid,
                gpt_attributes,
            });
        }
    }

    let mut gpt_last_usable_lba = None;
    if partition_style == PartitionStyle::Gpt {
        let mut lba1 = vec![0u8; logical_sector_size as usize];
        let mut new_pos = 0i64;
        let mut done = 0u32;
        // SAFETY: valid read-only disk handle, sector-aligned offset and length.
        if unsafe {
            SetFilePointerEx(handle.raw(), i64::from(logical_sector_size), &mut new_pos, FILE_BEGIN)
        } != 0
            && unsafe {
                ReadFile(
                    handle.raw(),
                    lba1.as_mut_ptr(),
                    lba1.len() as u32,
                    &mut done,
                    null_mut(),
                )
            } != 0
            && done as usize == lba1.len()
            && &lba1[0..8] == b"EFI PART"
        {
            let hlen = u32::from_le_bytes(lba1[12..16].try_into().unwrap()) as usize;
            if (92..=lba1.len()).contains(&hlen) {
                let stored = u32::from_le_bytes(lba1[16..20].try_into().unwrap());
                let mut tmp = lba1[..hlen].to_vec();
                tmp[16..20].fill(0);
                if crc32_ieee(&tmp) == stored {
                    gpt_last_usable_lba = Some(u64::from_le_bytes(lba1[48..56].try_into().unwrap()));
                }
            }
        }
    }

    Ok(InspectedDisk {
        fingerprint: DiskFingerprint {
            serial_number,
            disk_length_bytes,
            partition_style,
            disk_id,
            raw_layout_sha256,
        },
        logical_sector_size,
        gpt_last_usable_lba,
        partitions,
    })
}

#[derive(Clone, Debug)]
pub struct VolumeInfo {
    pub volume_guid_path: String,
    pub device_path: String,
    pub starting_offset: u64,
    pub mount_points: Vec<String>,
    pub filesystem: Option<String>,
}

impl VolumeInfo {
    pub fn primary_drive_letter(&self) -> Option<String> {
        for mp in &self.mount_points {
            let b = mp.as_bytes();
            if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
                return Some(format!("{}:\\", (b[0] as char).to_ascii_uppercase()));
            }
        }
        None
    }

    pub fn chkdsk_target(&self) -> String {
        if let Some(dl) = self.primary_drive_letter() {
            return format!("{}:", dl.chars().next().unwrap());
        }
        self.device_path.clone()
    }
}

fn query_volume_filesystem(volume_guid_path: &str) -> Option<String> {
    let w = to_wide_null(volume_guid_path);
    let mut fs_buf = [0u16; 64];
    // SAFETY: w is NUL-terminated; fs_buf has 64 writable u16s.
    let ok = unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let s = wide_buf_to_string(&fs_buf);
    (!s.is_empty()).then_some(s)
}

pub fn list_volumes_on_disk(disk_number: u32) -> Result<Vec<VolumeInfo>, String> {
    let mut buf = [0u16; 260];
    // SAFETY: buf holds 260 writable u16s.
    let find = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    let Some(_guard) =
        (!find.is_null() && find != INVALID_HANDLE_VALUE).then_some(OwnedFindVolume(find))
    else {
        return Err("FindFirstVolumeW failed".to_string());
    };
    let mut out = Vec::new();
    loop {
        let vol_guid_path = wide_buf_to_string(&buf);
        let device_path = vol_guid_path.trim_end_matches('\\').to_string();
        let wdev = to_wide_null(&device_path);
        // SAFETY: metadata-only open (desired_access = 0).
        let vh = unsafe {
            CreateFileW(
                wdev.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if let Some(owned) = OwnedHandle::from_raw(vh) {
            let mut ext_buf = [0u8; 512];
            let mut ret = 0u32;
            // SAFETY: ext_buf matches length.
            if unsafe {
                DeviceIoControl(
                    owned.raw(),
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    null(),
                    0,
                    ext_buf.as_mut_ptr().cast::<c_void>(),
                    ext_buf.len() as u32,
                    &mut ret,
                    null_mut(),
                )
            } != 0
                && ret >= 32
            {
                let count = u32::from_le_bytes(ext_buf[0..4].try_into().unwrap()) as usize;
                for i in 0..count {
                    let off = 8 + i * 24;
                    if off + 24 > ret as usize {
                        break;
                    }
                    let dnum = u32::from_le_bytes(ext_buf[off..off + 4].try_into().unwrap());
                    let start = i64::from_le_bytes(ext_buf[off + 8..off + 16].try_into().unwrap());
                    if dnum == disk_number && start >= 0 {
                        let wguid = to_wide_null(&vol_guid_path);
                        let mut mp_buf = vec![0u16; 1024];
                        let mut mp_ret = 0u32;
                        let mut mps = Vec::new();
                        // SAFETY: NUL-terminated wide string and writable buffer.
                        if unsafe {
                            GetVolumePathNamesForVolumeNameW(
                                wguid.as_ptr(),
                                mp_buf.as_mut_ptr(),
                                mp_buf.len() as u32,
                                &mut mp_ret,
                            )
                        } != 0
                        {
                            let mut cur = 0usize;
                            let lim = (mp_ret as usize).min(mp_buf.len());
                            while cur < lim && mp_buf[cur] != 0 {
                                let s = cur;
                                while cur < lim && mp_buf[cur] != 0 {
                                    cur += 1;
                                }
                                let item = String::from_utf16_lossy(&mp_buf[s..cur]);
                                if !item.is_empty() {
                                    mps.push(item);
                                }
                                cur += 1;
                            }
                        }
                        let filesystem = query_volume_filesystem(&vol_guid_path);
                        out.push(VolumeInfo {
                            volume_guid_path: vol_guid_path.clone(),
                            device_path: device_path.clone(),
                            starting_offset: start as u64,
                            mount_points: mps,
                            filesystem,
                        });
                        break;
                    }
                }
            }
        }
        buf.fill(0);
        // SAFETY: find handle is valid.
        if unsafe { FindNextVolumeW(find, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(format!("FindNextVolumeW failed: Win32 {err}"));
        }
    }
    out.sort_by_key(|v| v.starting_offset);
    Ok(out)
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
        if !nudged && start.elapsed() >= Duration::from_millis(1500) {
            nudged = true;
            let _ = run_pwsh(&format!(
                "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue"
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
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

pub fn run_diskpart_script(run_dir: &Path, name: &str, script: &str) -> Result<CmdResult, String> {
    let sp = run_dir.join(format!("{name}.diskpart"));
    assert_in_sandbox(&sp);
    fs::write(&sp, script).map_err(|e| format!("write(diskpart): {e}"))?;
    let output = Command::new("diskpart.exe")
        .args(["/s", &sp.to_string_lossy()])
        .output()
        .map_err(|e| format!("spawn(diskpart.exe): {e}"))?;
    let _ = fs::remove_file(&sp);
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

/// Computes `chkdsk.exe` arguments per filesystem (Stage 3C-1 hard constraint #3:
/// NTFS uses `/scan`; FAT32/FAT16 run read-only WITHOUT `/scan`).
pub fn chkdsk_args_for_fs(target: &str, filesystem: Option<&str>) -> Vec<String> {
    let is_ntfs = filesystem.is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"));
    if is_ntfs {
        vec![target.to_string(), "/scan".to_string()]
    } else {
        vec![target.to_string()]
    }
}

pub fn run_chkdsk_for_fs(target: &str, filesystem: Option<&str>) -> Result<CmdResult, String> {
    let args = chkdsk_args_for_fs(target, filesystem);
    let output = Command::new("chkdsk.exe")
        .args(&args)
        .output()
        .map_err(|e| format!("spawn(chkdsk.exe): {e}"))?;
    Ok(CmdResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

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

pub fn write_deterministic_file(path: &Path, size_bytes: usize, seed: u64) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
    }
    let mut f = File::create(path).map_err(|e| format!("create({}): {e}", path.display()))?;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut state = seed;
    let mut written = 0usize;
    let mut hasher = sha2::Sha256::new();
    while written < size_bytes {
        let n = (size_bytes - written).min(chunk.len());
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
        hasher.update(&chunk[..n]);
        written += n;
    }
    f.sync_all().map_err(|e| e.to_string())?;
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub fn write_deterministic_fixture(
    volume_root: &str,
    folder: &str,
    seed: u64,
    file_count: usize,
    file_size_bytes: usize,
) -> Result<Vec<FileHashEntry>, String> {
    let mut entries = Vec::with_capacity(file_count);
    for idx in 0..file_count {
        let rel_path = format!("{folder}\\file_{idx:03}.bin");
        let full = Path::new(volume_root).join(&rel_path);
        let file_seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add((idx as u64 + 1).wrapping_mul(1_442_695_040_888_963_407));
        let sha256 = write_deterministic_file(&full, file_size_bytes, file_seed)?;
        entries.push(FileHashEntry {
            rel_path,
            size_bytes: file_size_bytes,
            sha256,
        });
    }
    Ok(entries)
}

pub fn verify_fixture_hashes(volume_root: &str, expected: &[FileHashEntry]) -> HashVerifyResult {
    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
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
                        mismatches.push(format!("{}: hash/size mismatch", item.rel_path));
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
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_stage3c1_verify\run_1\a.vhdx"));
    }

    #[test]
    #[should_panic(expected = "SAFETY GATE 1 VIOLATION")]
    fn sandbox_guard_blocks_escape() {
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_stage3c1_verify\..\escape.vhdx"));
    }

    #[test]
    fn chkdsk_args_distinguish_ntfs_and_fat32() {
        assert_eq!(chkdsk_args_for_fs("F:", Some("NTFS")), vec!["F:", "/scan"]);
        assert_eq!(chkdsk_args_for_fs("G:", Some("FAT32")), vec!["G:"]);
        assert_eq!(chkdsk_args_for_fs("H:", Some("FAT")), vec!["H:"]);
        assert_eq!(chkdsk_args_for_fs("I:", None), vec!["I:"]);
    }
}
