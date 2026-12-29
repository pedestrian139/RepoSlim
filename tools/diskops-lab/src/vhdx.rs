//! Four-gate physical-disk isolation and native `virtdisk.dll` VHDX lifecycle manager.
//!
//! Safety Gates:
//! 1. Sandbox directory lock: all VHDX and journals live strictly inside `C:\Temp\reposlim_disklab\<run_id>\`.
//! 2. Native `virtdisk.dll` creation/attachment WITHOUT `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`,
//!    resolving `\\.\PhysicalDriveN` exclusively via `GetVirtualDiskPhysicalPath`.
//! 3. Pre-write hardware bus + size double verification (`assert_safe_virtual_disk`):
//!    - `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` MUST report `BusType == 0x0F` (`BusTypeFileBackedVirtual`).
//!    - `IOCTL_DISK_GET_LENGTH_INFO` MUST match the exact created VHDX capacity.
//!
//!    Any mismatch triggers an immediate `panic!` before any write IOCTL or `WriteFile`.
//! 4. RAII `Drop` detaches and deletes temporary VHDXs by default (with `--keep-on-fail` forensic flag
//!    and a `cleanup` subcommand).

#![allow(non_camel_case_types, non_snake_case)]

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use crate::trace;
use crate::win32::{
    ioctl_no_data, path_to_wide_null, to_wide_null, wide_null_to_string, CloseHandle, CreateFileW,
    DeviceIoControl, GetDiskAttributes, GetLengthInformation, GetProcAddress, Guid, LoadLibraryW,
    OwnedHandle, SetDiskAttributes, StorageDeviceDescriptorHeader, StorageDeviceNumber,
    StoragePropertyQuery, Win32Error, BUS_TYPE_FILE_BACKED_VIRTUAL, DISK_ATTRIBUTE_OFFLINE,
    DISK_ATTRIBUTE_READ_ONLY, DWORD, ERROR_FILE_NOT_FOUND, ERROR_NOT_READY,
    ERROR_SHARING_VIOLATION, ERROR_SUCCESS, FALSE, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_DISK_SET_DISK_ATTRIBUTES,
    IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY,
    OPEN_EXISTING, ULONG, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
    VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT, WCHAR,
};

pub const SANDBOX_ROOT: &str = r"C:\Temp\reposlim_disklab";

// ---------------------------------------------------------------------------
// VirtDisk ABI Structs & Dynamic Loader
// ---------------------------------------------------------------------------

const VIRTUAL_DISK_ACCESS_NONE: DWORD = 0x0000_0000;
const CREATE_VIRTUAL_DISK_VERSION_2: u32 = 2;
const CREATE_VIRTUAL_DISK_FLAG_NONE: DWORD = 0x0000_0000;
const ATTACH_VIRTUAL_DISK_VERSION_1: u32 = 1;
const ATTACH_VIRTUAL_DISK_FLAG_NONE: DWORD = 0x0000_0000; // Deliberately NO PERMANENT_LIFETIME (0x4)!
const DETACH_VIRTUAL_DISK_FLAG_NONE: DWORD = 0x0000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtualStorageType {
    device_id: ULONG,
    vendor_id: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateVirtualDiskParametersV2 {
    version: u32,
    _pad0: u32,
    unique_id: Guid,
    maximum_size: u64,
    block_size_in_bytes: ULONG,
    sector_size_in_bytes: ULONG,
    physical_sector_size_in_bytes: ULONG,
    _pad1: u32,
    parent_path: *const WCHAR,
    source_path: *const WCHAR,
    open_flags: DWORD,
    parent_virtual_storage_type: VirtualStorageType,
    source_virtual_storage_type: VirtualStorageType,
    resiliency_guid: Guid,
    _pad2: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AttachVirtualDiskParametersV1 {
    version: u32,
    reserved: ULONG,
}

type CreateVirtualDiskFn = unsafe extern "system" fn(
    virtual_storage_type: *const VirtualStorageType,
    path: *const WCHAR,
    virtual_disk_access_mask: DWORD,
    security_descriptor: *const c_void,
    flags: DWORD,
    provider_specific_flags: ULONG,
    parameters: *const CreateVirtualDiskParametersV2,
    overlapped: *mut c_void,
    handle: *mut HANDLE,
) -> DWORD;

type AttachVirtualDiskFn = unsafe extern "system" fn(
    virtual_disk_handle: HANDLE,
    security_descriptor: *const c_void,
    flags: DWORD,
    provider_specific_flags: ULONG,
    parameters: *const AttachVirtualDiskParametersV1,
    overlapped: *mut c_void,
) -> DWORD;

type DetachVirtualDiskFn = unsafe extern "system" fn(
    virtual_disk_handle: HANDLE,
    flags: DWORD,
    provider_specific_flags: ULONG,
) -> DWORD;

type GetVirtualDiskPhysicalPathFn = unsafe extern "system" fn(
    virtual_disk_handle: HANDLE,
    disk_path_size_in_bytes: *mut ULONG,
    disk_path: *mut WCHAR,
) -> DWORD;

struct VirtDiskApi {
    create_virtual_disk: CreateVirtualDiskFn,
    attach_virtual_disk: AttachVirtualDiskFn,
    detach_virtual_disk: DetachVirtualDiskFn,
    get_virtual_disk_physical_path: GetVirtualDiskPhysicalPathFn,
}

unsafe impl Send for VirtDiskApi {}
unsafe impl Sync for VirtDiskApi {}

static VIRTDISK_API: OnceLock<Result<VirtDiskApi, Win32Error>> = OnceLock::new();

fn virtdisk_api() -> Result<&'static VirtDiskApi, Win32Error> {
    let res = VIRTDISK_API.get_or_init(|| unsafe {
        let dll = to_wide_null("virtdisk.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod.is_null() {
            return Err(Win32Error::last("LoadLibraryW(virtdisk.dll)"));
        }
        let p_create = GetProcAddress(hmod, c"CreateVirtualDisk".as_ptr().cast());
        let p_attach = GetProcAddress(hmod, c"AttachVirtualDisk".as_ptr().cast());
        let p_detach = GetProcAddress(hmod, c"DetachVirtualDisk".as_ptr().cast());
        let p_phys = GetProcAddress(hmod, c"GetVirtualDiskPhysicalPath".as_ptr().cast());
        if p_create.is_null() || p_attach.is_null() || p_detach.is_null() || p_phys.is_null() {
            return Err(Win32Error::last("GetProcAddress(virtdisk.dll)"));
        }
        Ok(VirtDiskApi {
            create_virtual_disk: std::mem::transmute::<*const c_void, CreateVirtualDiskFn>(
                p_create,
            ),
            attach_virtual_disk: std::mem::transmute::<*const c_void, AttachVirtualDiskFn>(
                p_attach,
            ),
            detach_virtual_disk: std::mem::transmute::<*const c_void, DetachVirtualDiskFn>(
                p_detach,
            ),
            get_virtual_disk_physical_path: std::mem::transmute::<
                *const c_void,
                GetVirtualDiskPhysicalPathFn,
            >(p_phys),
        })
    });
    res.as_ref().map_err(|e| e.clone())
}

// ---------------------------------------------------------------------------
// Gate 1: Sandbox Path Enforcement
// ---------------------------------------------------------------------------

/// Verify that `path` is strictly nested under `C:\Temp\reposlim_disklab\` (no `..` traversal).
pub fn assert_in_sandbox(path: &Path) {
    let norm = path.to_string_lossy().replace('/', "\\");
    let norm_lower = norm.to_ascii_lowercase();
    let root_prefix = format!("{}\\", SANDBOX_ROOT.to_ascii_lowercase());
    assert!(
        norm_lower.starts_with(&root_prefix),
        "SAFETY GATE 1 VIOLATION: path '{norm}' is outside sandbox root '{SANDBOX_ROOT}'"
    );
    assert!(
        !norm.split('\\').any(|seg| seg == ".."),
        "SAFETY GATE 1 VIOLATION: path '{norm}' contains parent-directory traversal"
    );
}

pub fn prepare_run_dir(run_id: &str) -> Result<PathBuf, Win32Error> {
    assert!(
        !run_id.is_empty()
            && run_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        "invalid run_id: {run_id}"
    );
    let dir = PathBuf::from(SANDBOX_ROOT).join(run_id);
    assert_in_sandbox(&dir);
    fs::create_dir_all(&dir)
        .map_err(|e| Win32Error::custom("create_dir_all(run_dir)", e.to_string()))?;
    Ok(dir)
}

pub fn cleanup_sandbox() -> Result<usize, Win32Error> {
    let root = PathBuf::from(SANDBOX_ROOT);
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let entries = fs::read_dir(&root)
        .map_err(|e| Win32Error::custom("read_dir(sandbox)", e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| Win32Error::custom("read_dir entry", e.to_string()))?;
        let p = entry.path();
        assert_in_sandbox(&p);
        if p.is_dir() {
            fs::remove_dir_all(&p)
                .map_err(|e| Win32Error::custom(format!("remove_dir_all({})", p.display()), e.to_string()))?;
        } else {
            fs::remove_file(&p)
                .map_err(|e| Win32Error::custom(format!("remove_file({})", p.display()), e.to_string()))?;
        }
        removed += 1;
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Gate 3: Pre-Write Hardware Bus + Size Double Hard-Assertion
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VerifiedDiskInfo {
    pub disk_number: u32,
}

/// Hard safety gate executed on every physical disk handle BEFORE any write IOCTL or `WriteFile`.
///
/// Panics immediately if:
/// - `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` fails or `BusType != 0x0F` (`BusTypeFileBackedVirtual`), OR
/// - `IOCTL_DISK_GET_LENGTH_INFO` fails or `length != expected_size_bytes`.
pub fn assert_safe_virtual_disk(handle: HANDLE, expected_size_bytes: u64) -> VerifiedDiskInfo {
    // 1. Verify BusType == 0x0F (BusTypeFileBackedVirtual)
    let query = StoragePropertyQuery {
        property_id: 0, // StorageDeviceProperty
        query_type: 0,  // PropertyStandardQuery
        additional_parameters: [0],
    };
    let mut out_buf = [0u8; 1024];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const StoragePropertyQuery) as *const c_void,
            size_of::<StoragePropertyQuery>() as DWORD,
            out_buf.as_mut_ptr() as *mut c_void,
            out_buf.len() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE || (returned as usize) < size_of::<StorageDeviceDescriptorHeader>() {
        let err = Win32Error::last("IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)");
        panic!(
            "SAFETY GATE 3 ABORT: unable to verify StorageDeviceProperty before write: {err}"
        );
    }
    let desc: StorageDeviceDescriptorHeader =
        unsafe { std::ptr::read_unaligned(out_buf.as_ptr() as *const StorageDeviceDescriptorHeader) };
    if desc.bus_type != BUS_TYPE_FILE_BACKED_VIRTUAL {
        panic!(
            "SAFETY GATE 3 ABORT: REFUSING WRITE TO NON-VIRTUAL DISK! BusType=0x{:02X}, expected 0x{:02X} (BusTypeFileBackedVirtual)",
            desc.bus_type, BUS_TYPE_FILE_BACKED_VIRTUAL
        );
    }

    // 2. Verify IOCTL_DISK_GET_LENGTH_INFO strictly equals expected VHDX capacity
    let mut len_info = GetLengthInformation::default();
    let mut len_ret = 0u32;
    let ok_len = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&mut len_info as *mut GetLengthInformation) as *mut c_void,
            size_of::<GetLengthInformation>() as DWORD,
            &mut len_ret,
            null_mut(),
        )
    };
    if ok_len == FALSE {
        let err = Win32Error::last("IOCTL_DISK_GET_LENGTH_INFO");
        panic!("SAFETY GATE 3 ABORT: unable to verify disk capacity before write: {err}");
    }
    if len_info.length <= 0 || (len_info.length as u64) != expected_size_bytes {
        panic!(
            "SAFETY GATE 3 ABORT: disk length mismatch! got {} bytes, expected {} bytes",
            len_info.length, expected_size_bytes
        );
    }

    // 3. Query device number for exact tracking
    let mut dev_num = StorageDeviceNumber::default();
    let mut dev_ret = 0u32;
    let ok_num = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&mut dev_num as *mut StorageDeviceNumber) as *mut c_void,
            size_of::<StorageDeviceNumber>() as DWORD,
            &mut dev_ret,
            null_mut(),
        )
    };
    if ok_num == FALSE {
        let err = Win32Error::last("IOCTL_STORAGE_GET_DEVICE_NUMBER");
        panic!("SAFETY GATE 3 ABORT: unable to query StorageDeviceNumber: {err}");
    }

    VerifiedDiskInfo {
        disk_number: dev_num.device_number,
    }
}

/// Wrapper around `\\.\PhysicalDriveN` that CANNOT be constructed without passing Gate 3.
pub struct SafeVirtualDiskHandle {
    handle: OwnedHandle,
    info: VerifiedDiskInfo,
}

impl SafeVirtualDiskHandle {
    pub fn open_verified(
        physical_path: &str,
        expected_size_bytes: u64,
        no_buffering_write_through: bool,
    ) -> Result<Self, Win32Error> {
        let wide = to_wide_null(physical_path);
        let flags = if no_buffering_write_through {
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH
        } else {
            0
        };

        // Brief retry loop only for transient PnP arrival errors right after AttachVirtualDisk.
        // Gate 3 verification itself NEVER retries and panics immediately on mismatch.
        let mut last_err = None;
        for attempt in 0..20 {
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
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let owned = OwnedHandle(h);
                let info = assert_safe_virtual_disk(owned.raw(), expected_size_bytes);
                return Ok(Self {
                    handle: owned,
                    info,
                });
            }
            let err = Win32Error::last(format!("CreateFileW({physical_path})"));
            if matches!(
                err.code,
                ERROR_FILE_NOT_FOUND | ERROR_NOT_READY | ERROR_SHARING_VIOLATION
            ) && attempt < 19
            {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(150));
                continue;
            }
            return Err(err);
        }
        Err(last_err.unwrap_or_else(|| Win32Error::custom("open_verified", "timeout")))
    }

    pub fn raw(&self) -> HANDLE {
        self.handle.raw()
    }

    pub fn info(&self) -> &VerifiedDiskInfo {
        &self.info
    }

    pub fn get_disk_attributes(&self) -> Result<u64, Win32Error> {
        let mut out = GetDiskAttributes::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.raw(),
                IOCTL_DISK_GET_DISK_ATTRIBUTES,
                null(),
                0,
                (&mut out as *mut GetDiskAttributes) as *mut c_void,
                size_of::<GetDiskAttributes>() as DWORD,
                &mut returned,
                null_mut(),
            )
        };
        if ok == FALSE {
            return Err(Win32Error::last("IOCTL_DISK_GET_DISK_ATTRIBUTES"));
        }
        Ok(out.attributes)
    }

    pub fn set_online_writable(&self) -> Result<(), Win32Error> {
        // Avoid unnecessary IOCTL_DISK_SET_DISK_ATTRIBUTES when disk is already online & writable.
        if let Ok(attrs) = self.get_disk_attributes() {
            if (attrs & (DISK_ATTRIBUTE_OFFLINE | DISK_ATTRIBUTE_READ_ONLY)) == 0 {
                return Ok(());
            }
        }
        trace::log(&format!(
            "PRE_SET_DISK_ATTRIBUTES disk={} mode=ONLINE_RW",
            self.info.disk_number
        ));
        let attr = SetDiskAttributes::new(0, DISK_ATTRIBUTE_OFFLINE | DISK_ATTRIBUTE_READ_ONLY, false);
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.raw(),
                IOCTL_DISK_SET_DISK_ATTRIBUTES,
                (&attr as *const SetDiskAttributes) as *const c_void,
                size_of::<SetDiskAttributes>() as DWORD,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if ok == FALSE {
            let err = Win32Error::last("IOCTL_DISK_SET_DISK_ATTRIBUTES(online+rw)");
            trace::log(&format!(
                "POST_SET_DISK_ATTRIBUTES_ERR disk={} mode=ONLINE_RW err={}({})",
                self.info.disk_number, err.name, err.code
            ));
            return Err(err);
        }
        trace::log(&format!(
            "POST_SET_DISK_ATTRIBUTES_OK disk={} mode=ONLINE_RW",
            self.info.disk_number
        ));
        Ok(())
    }

    pub fn set_offline(&self, offline: bool) -> Result<(), Win32Error> {
        let mode = if offline { "OFFLINE" } else { "ONLINE" };
        trace::log(&format!(
            "PRE_SET_DISK_ATTRIBUTES disk={} mode={mode} persist=false",
            self.info.disk_number
        ));
        let attrs = if offline { DISK_ATTRIBUTE_OFFLINE } else { 0 };
        let attr = SetDiskAttributes::new(attrs, DISK_ATTRIBUTE_OFFLINE, false);
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.raw(),
                IOCTL_DISK_SET_DISK_ATTRIBUTES,
                (&attr as *const SetDiskAttributes) as *const c_void,
                size_of::<SetDiskAttributes>() as DWORD,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if ok == FALSE {
            let err = Win32Error::last(if offline {
                "IOCTL_DISK_SET_DISK_ATTRIBUTES(OFFLINE)"
            } else {
                "IOCTL_DISK_SET_DISK_ATTRIBUTES(ONLINE)"
            });
            trace::log(&format!(
                "POST_SET_DISK_ATTRIBUTES_ERR disk={} mode={mode} err={}({})",
                self.info.disk_number, err.name, err.code
            ));
            return Err(err);
        }
        trace::log(&format!(
            "POST_SET_DISK_ATTRIBUTES_OK disk={} mode={mode}",
            self.info.disk_number
        ));
        Ok(())
    }

    pub fn update_properties(&self) -> Result<(), Win32Error> {
        ioctl_no_data(
            self.raw(),
            IOCTL_DISK_UPDATE_PROPERTIES,
            "IOCTL_DISK_UPDATE_PROPERTIES",
        )
    }
}

// ---------------------------------------------------------------------------
// Gate 2 & 4: ManagedVhdx RAII Lifecycle
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct VhdxSpec {
    pub size_bytes: u64,
    pub logical_sector_size: u32,  // 512 (512e) or 4096 (4Kn)
    pub physical_sector_size: u32, // 4096
}

pub struct ManagedVhdx {
    vhd_handle: HANDLE,
    vhdx_path: PathBuf,
    physical_path: String,
    disk_number: u32,
    spec: VhdxSpec,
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
    ) -> Result<Self, Win32Error> {
        assert!(
            spec.logical_sector_size == 512 || spec.logical_sector_size == 4096,
            "logical_sector_size must be 512 or 4096"
        );
        let vhdx_path = run_dir.join(format!("{name}.vhdx"));
        assert_in_sandbox(&vhdx_path);
        if vhdx_path.exists() {
            let _ = fs::remove_file(&vhdx_path);
        }

        let api = virtdisk_api()?;
        let storage_type = VirtualStorageType {
            device_id: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            vendor_id: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let params = CreateVirtualDiskParametersV2 {
            version: CREATE_VIRTUAL_DISK_VERSION_2,
            _pad0: 0,
            unique_id: Guid::new_v4(),
            maximum_size: spec.size_bytes,
            block_size_in_bytes: 0, // Default VHDX dynamic block size (32 MiB)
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
        let rc = unsafe {
            (api.create_virtual_disk)(
                &storage_type,
                wide_path.as_ptr(),
                VIRTUAL_DISK_ACCESS_NONE, // Required for CREATE_VIRTUAL_DISK_VERSION_2
                null(),
                CREATE_VIRTUAL_DISK_FLAG_NONE,
                0,
                &params,
                null_mut(),
                &mut vhd_handle,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(Win32Error::from_code("CreateVirtualDisk", rc));
        }

        // Attach WITHOUT PERMANENT_LIFETIME so kernel auto-detaches if process crashes.
        let attach_params = AttachVirtualDiskParametersV1 {
            version: ATTACH_VIRTUAL_DISK_VERSION_1,
            reserved: 0,
        };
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
            unsafe {
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(Win32Error::from_code("AttachVirtualDisk", rc_attach));
        }

        // Resolve exact \\.\PhysicalDriveN from handle (NEVER scan/guess disk numbers)
        let mut phys_buf = [0u16; 260];
        let mut bytes_size = (phys_buf.len() * size_of::<u16>()) as ULONG;
        let rc_phys = unsafe {
            (api.get_virtual_disk_physical_path)(
                vhd_handle,
                &mut bytes_size,
                phys_buf.as_mut_ptr(),
            )
        };
        if rc_phys != ERROR_SUCCESS {
            unsafe {
                (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                CloseHandle(vhd_handle);
            }
            let _ = fs::remove_file(&vhdx_path);
            return Err(Win32Error::from_code("GetVirtualDiskPhysicalPath", rc_phys));
        }
        let physical_path = wide_null_to_string(&phys_buf);

        // Immediately verify through Gate 3 and ensure disk is online + writable
        let verified =
            match SafeVirtualDiskHandle::open_verified(&physical_path, spec.size_bytes, false) {
                Ok(v) => v,
                Err(e) => {
                    unsafe {
                        (api.detach_virtual_disk)(vhd_handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                        CloseHandle(vhd_handle);
                    }
                    let _ = fs::remove_file(&vhdx_path);
                    return Err(e);
                }
            };
        let _ = verified.set_online_writable();
        let disk_number = verified.info().disk_number;
        drop(verified);

        Ok(Self {
            vhd_handle,
            vhdx_path,
            physical_path,
            disk_number,
            spec,
            keep_on_fail,
            failed: false,
            detached: false,
        })
    }

    pub fn physical_path(&self) -> &str {
        &self.physical_path
    }

    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    pub fn mark_failed(&mut self) {
        self.failed = true;
    }

    pub fn open_disk(&self, no_buffering_write_through: bool) -> Result<SafeVirtualDiskHandle, Win32Error> {
        SafeVirtualDiskHandle::open_verified(
            &self.physical_path,
            self.spec.size_bytes,
            no_buffering_write_through,
        )
    }

    pub fn detach_now(&mut self) {
        if self.detached {
            return;
        }
        trace::log(&format!(
            "PRE_DETACH_VIRTUAL_DISK disk={} path={}",
            self.disk_number,
            self.vhdx_path.display()
        ));
        if let Ok(api) = virtdisk_api() {
            if !self.vhd_handle.is_null() && self.vhd_handle != INVALID_HANDLE_VALUE {
                let rc = unsafe {
                    (api.detach_virtual_disk)(
                        self.vhd_handle,
                        DETACH_VIRTUAL_DISK_FLAG_NONE,
                        0,
                    )
                };
                trace::log(&format!(
                    "POST_DETACH_VIRTUAL_DISK disk={} rc={rc}",
                    self.disk_number
                ));
            }
        }
        self.detached = true;
    }
}

impl Drop for ManagedVhdx {
    fn drop(&mut self) {
        self.detach_now();
        if !self.vhd_handle.is_null() && self.vhd_handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.vhd_handle);
            }
            self.vhd_handle = null_mut();
        }
        // Brief pause to allow Windows virtdisk driver to release file handle before unlink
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtdisk_param_struct_layout_matches_x64_abi() {
        assert_eq!(size_of::<VirtualStorageType>(), 20);
        assert_eq!(size_of::<CreateVirtualDiskParametersV2>(), 128);
        assert_eq!(size_of::<AttachVirtualDiskParametersV1>(), 8);
    }

    #[test]
    fn sandbox_guard_accepts_valid_path() {
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_disklab\run_01\test.vhdx"));
    }

    #[test]
    #[should_panic(expected = "SAFETY GATE 1 VIOLATION")]
    fn sandbox_guard_rejects_outside_path() {
        assert_in_sandbox(Path::new(r"D:\antigravity\RepoSlim\test.vhdx"));
    }

    #[test]
    #[should_panic(expected = "SAFETY GATE 1 VIOLATION")]
    fn sandbox_guard_rejects_parent_traversal() {
        assert_in_sandbox(Path::new(r"C:\Temp\reposlim_disklab\..\escape.vhdx"));
    }
}
