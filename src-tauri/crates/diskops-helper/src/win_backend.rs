//! Windows-only Win32 implementation for `reposlim-diskops.exe`.
//!
//! Security & crash-safety invariants:
//! - Strictly `#[cfg(windows)]` isolated.
//! - ZERO calls to `IOCTL_DISK_SET_DISK_ATTRIBUTES` / `DISK_ATTRIBUTE_OFFLINE` (Stage 0 proved
//!   Win11 `0x0000000A` BSOD on offline-disk write). Only read-only `IOCTL_DISK_GET_DISK_ATTRIBUTES`
//!   is used to detect read-only / already-offline disks.
//! - Layer 2 BitLocker status queries official WMI `Win32_EncryptableVolume` via type-safe
//!   `windows` crate COM bindings (`RPC_C_AUTHN_LEVEL_PKT_PRIVACY` on both `IWbemServices` and
//!   `IEnumWbemClassObject`), with ZERO undocumented DLL FFI or raw vtable offsets.
//! - Overlapped Named Pipe client enforces 30s handshake/IO timeout, `GetNamedPipeServerProcessId`
//!   match, `CancelIoEx` + blocking `GetOverlappedResult` IRP drain, and strictly One-Shot exit.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_void, OsString};
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, BOOL, DUPLICATE_SAME_ACCESS,
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER,
    ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_NO_MORE_FILES,
    ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, ERROR_SHARING_VIOLATION, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeFileBackedVirtual, BusTypeSpaces, BusTypeVirtual, CreateFileW, DeleteVolumeMountPointW,
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, FlushFileBuffers, GetDriveTypeW,
    GetFileAttributesW, GetLogicalDrives, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
    QueryDosDeviceW, ReadFile, SetFilePointerEx, SetVolumeLabelW, SetVolumeMountPointW, WriteFile,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_FLAG_WRITE_THROUGH,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageAccessAlignmentProperty, StorageDeviceProperty, DISK_EXTENT,
    DISK_GEOMETRY_EX, DRIVE_LAYOUT_INFORMATION_EX, FSCTL_DISMOUNT_VOLUME, FSCTL_EXTEND_VOLUME,
    FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_RETRIEVAL_POINTERS, FSCTL_GET_VOLUME_BITMAP,
    FSCTL_LOCK_VOLUME, FSCTL_LOOKUP_STREAM_FROM_CLUSTER, FSCTL_MOVE_FILE, FSCTL_SHRINK_VOLUME,
    FSCTL_UNLOCK_VOLUME, GET_DISK_ATTRIBUTES, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_DISK_GROW_PARTITION,
    IOCTL_DISK_SET_DRIVE_LAYOUT_EX, IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_QUERY_PROPERTY,
    NTFS_VOLUME_DATA_BUFFER, PARTITION_INFORMATION_EX, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, RPC_E_TOO_LATE};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize,
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHZ_NONE, RPC_C_AUTHN_WINNT};
use windows::Win32::System::Variant::{
    VariantClear, VARIANT, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_INT, VT_NULL, VT_UI1, VT_UI2,
    VT_UI4, VT_UINT,
};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_NO_ERROR,
};
use windows_core::{w, BSTR, PCWSTR};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcess, ReleaseMutex,
    ResetEvent, WaitForSingleObject,
};

use diskops_proto::{
    crc32_ieee, is_valid_cancel_event_name, is_valid_diskops_pipe_name, is_valid_session_nonce,
    normalize_disk_serial, run_helper_streaming_with_cancel, sanitize_sector_size,
    BitLockerVolumeDiag, CancellationToken, DiskFingerprint, DiskOpPlan, DiskOpReceipt,
    HelperBitLockerStatus, PartitionLocator, PartitionStyle, ProgressReporter, RollbackPathContext,
    TargetFileSystem, IPC_HANDSHAKE_TIMEOUT_MS, IPC_HEARTBEAT_INTERVAL_MS, PLAN_VERSION,
};

pub use crate::canonicalize_lock_disk_numbers;

use crate::block_device::{
    bitlocker_probe_label, classify_wmi_volume_record, normalize_volume_device_id,
    BitLockerProbeStatus, BlockDevice, BlockWriteError, ChunkCopyError, LiveDiskInspection,
    LivePartitionInfo, LiveVolumeInfo, LockedVolumesToken, ReusableAlignedBuf,
    RollbackPathResolver, VolumeLocker, WmiEncryptableVolumeRecord,
};
use crate::crud_codec::{
    compute_gpt_hidden_attributes, encode_create_partition_in_drive_layout_ex,
    encode_delete_partition_in_drive_layout_ex, is_protected_partition_entry,
    parse_protected_volume_registry_refs, PlannedNewPartitionSlot, GPT_ESP_GUID_LOWER,
};
use crate::crud_ops::{
    scan_dir_for_incomplete_shift_journal, PartitionCrudBackend, VolumeFormatBackend,
    VolumePropertyBackend, WmiFormatError,
};
use crate::resize_ops::{
    parse_lookup_stream_output, BackendIoError, BitmapWindow, FileClusterExtent,
    NtfsVolumeGeometry, OnlineVolumeHandle, StreamClusterMatch, VolumeResizeBackend,
    MAX_LCN_LOOKUP_BATCH, MAX_LOOKUP_OUTPUT_BYTES,
};
use crate::shift_ops::{
    decode_reagentc_output_bytes, parse_reagentc_info_bytes, PartitionShiftBackend,
    PartitionTableUpdateOutcome, WinReController, WinReQueryStatus,
};
use crate::snapshot_ops::{
    execute_plan_streaming_with_heavy_crud, path_contains_symlink_or_reparse,
};

const DISK_ATTR_OFFLINE_BIT: u64 = 0x0000_0000_0000_0001;
const DISK_ATTR_READ_ONLY_BIT: u64 = 0x0000_0000_0000_0002;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;
const GPT_MSR_GUID_LOWER: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
const MAX_VOLUME_DISK_EXTENTS: usize = 64;
const MAX_DRIVE_LAYOUT_PARTITIONS: usize = 256;
const MAX_MOUNT_PATH_CHARS: usize = 32_768;
const WMI_NEXT_TIMEOUT_MS: i32 = 15_000;

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32) -> BOOL;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> BOOL;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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

fn parse_multi_sz_wide(buf: &[u16]) -> Vec<String> {
    let mut results = Vec::new();
    let mut cursor = 0usize;
    while cursor < buf.len() {
        let Some(rel_nul) = buf[cursor..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_nul == 0 {
            break;
        }
        let item = String::from_utf16_lossy(&buf[cursor..cursor + rel_nul])
            .trim()
            .to_string();
        if !item.is_empty() {
            results.push(item);
        }
        cursor = cursor.saturating_add(rel_nul).saturating_add(1);
    }
    results
}

struct OwnedHandle(HANDLE);

// SAFETY: Exclusively owns a Win32 kernel handle.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Exclusively owned valid kernel handle.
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
            // SAFETY: Exclusively owned FindFirstVolumeW search handle.
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
}

// ============================================================================
// Layer 2 BitLocker Query via Official WMI `Win32_EncryptableVolume`
// ============================================================================

const WMI_BITLOCKER_NAMESPACE: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";
const WMI_BITLOCKER_QUERY: &str =
    "SELECT DeviceID, DriveLetter, PersistentVolumeID, ProtectionStatus, ConversionStatus, EncryptionMethod FROM Win32_EncryptableVolume";

fn fmt_hresult(hr: i32) -> String {
    format!("0x{:08X}", hr as u32)
}

/// RAII COM apartment guard: invokes `CoUninitialize` strictly when `CoInitializeEx` succeeded.
struct ComApartmentGuard {
    should_uninit: bool,
}

impl ComApartmentGuard {
    fn init_mta() -> Result<Self, (i32, String)> {
        // SAFETY: standard COM MTA initialization on current thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(Self { should_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            // Existing apartment on thread (e.g. STA/MTA) is reused; must NOT call CoUninitialize.
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err((
                hr.0,
                format!("CoInitializeEx(COINIT_MULTITHREADED) 失败（HRESULT {}）", fmt_hresult(hr.0)),
            ))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: balanced with successful CoInitializeEx on the same thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// RAII wrapper ensuring `VariantClear` releases any BSTR/COM storage inside `VARIANT`.
#[derive(Default)]
struct VariantGuard(VARIANT);

impl Drop for VariantGuard {
    fn drop(&mut self) {
        // SAFETY: self.0 is always an initialized VARIANT returned by IWbemClassObject::Get or zeroed VT_EMPTY.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

fn extract_variant_u32(v: &VARIANT, field: &str) -> Result<Option<u32>, String> {
    // SAFETY: reading `vt` discriminant and matching active union arm from a valid VARIANT.
    unsafe {
        let inner = &*v.Anonymous.Anonymous;
        let vt = inner.vt;
        if vt == VT_NULL || vt == VT_EMPTY {
            return Ok(None);
        }
        if vt == VT_UI4 {
            return Ok(Some(inner.Anonymous.ulVal));
        }
        if vt == VT_UINT {
            return Ok(Some(inner.Anonymous.uintVal));
        }
        if vt == VT_I4 {
            let val = inner.Anonymous.lVal;
            return u32::try_from(val)
                .map(Some)
                .map_err(|_| format!("{field} 返回负 VT_I4 值: {val}"));
        }
        if vt == VT_INT {
            let val = inner.Anonymous.intVal;
            return u32::try_from(val)
                .map(Some)
                .map_err(|_| format!("{field} 返回负 VT_INT 值: {val}"));
        }
        if vt == VT_UI2 {
            return Ok(Some(u32::from(inner.Anonymous.uiVal)));
        }
        if vt == VT_I2 {
            let val = inner.Anonymous.iVal;
            return u32::try_from(val)
                .map(Some)
                .map_err(|_| format!("{field} 返回负 VT_I2 值: {val}"));
        }
        if vt == VT_UI1 {
            return Ok(Some(u32::from(inner.Anonymous.bVal)));
        }
        Err(format!("{field} 返回非预期 VARIANT 类型 vt={}", vt.0))
    }
}

fn extract_variant_string(v: &VARIANT, field: &str) -> Result<Option<String>, String> {
    // SAFETY: reading `vt` discriminant and `bstrVal` strictly when `vt == VT_BSTR`.
    unsafe {
        let inner = &*v.Anonymous.Anonymous;
        let vt = inner.vt;
        if vt == VT_NULL || vt == VT_EMPTY {
            return Ok(None);
        }
        if vt == VT_BSTR {
            return Ok(Some(inner.Anonymous.bstrVal.to_string()));
        }
        Err(format!("{field} 返回非字符串 VARIANT 类型 vt={}", vt.0))
    }
}

fn read_wmi_u32(
    obj: &IWbemClassObject,
    name: PCWSTR,
    field: &str,
) -> Result<Option<u32>, String> {
    let mut vg = VariantGuard::default();
    // SAFETY: valid IWbemClassObject and writable initialized VARIANT.
    unsafe { obj.Get(name, 0, &mut vg.0, None, None) }
        .map_err(|e| format!("IWbemClassObject::Get({field}) 失败（HRESULT {}）", fmt_hresult(e.code().0)))?;
    extract_variant_u32(&vg.0, field)
}

fn read_wmi_string(
    obj: &IWbemClassObject,
    name: PCWSTR,
    field: &str,
) -> Result<Option<String>, String> {
    let mut vg = VariantGuard::default();
    // SAFETY: valid IWbemClassObject and writable initialized VARIANT.
    unsafe { obj.Get(name, 0, &mut vg.0, None, None) }
        .map_err(|e| format!("IWbemClassObject::Get({field}) 失败（HRESULT {}）", fmt_hresult(e.code().0)))?;
    extract_variant_string(&vg.0, field)
}

struct WmiBitLockerSnapshot {
    wmi_available: bool,
    wmi_connect_hr: Option<String>,
    wmi_query_hr: Option<String>,
    wmi_error: Option<String>,
    wmi_total_volumes: u32,
    by_device_id: HashMap<String, WmiEncryptableVolumeRecord>,
}

impl WmiBitLockerSnapshot {
    fn failed(
        wmi_connect_hr: Option<String>,
        wmi_query_hr: Option<String>,
        wmi_error: String,
    ) -> Self {
        Self {
            wmi_available: false,
            wmi_connect_hr,
            wmi_query_hr,
            wmi_error: Some(wmi_error),
            wmi_total_volumes: 0,
            by_device_id: HashMap::new(),
        }
    }

    fn classify_volume(
        &self,
        vol_guid_path: &str,
        mount_points: &[String],
    ) -> (BitLockerProbeStatus, BitLockerVolumeDiag) {
        let norm_id = normalize_volume_device_id(vol_guid_path);
        if !self.wmi_available {
            return (
                BitLockerProbeStatus::Unknown,
                BitLockerVolumeDiag {
                    device_id: norm_id,
                    drive_letter: None,
                    mount_points: mount_points.to_vec(),
                    wmi_listed: false,
                    protection_status: None,
                    conversion_status: None,
                    encryption_method: None,
                    persistent_volume_id_present: false,
                    detail: self.wmi_error.clone(),
                    classified_status: bitlocker_probe_label(BitLockerProbeStatus::Unknown),
                },
            );
        }

        if let Some(rec) = self.by_device_id.get(&norm_id) {
            let (status, detail) = classify_wmi_volume_record(rec);
            let persistent_present = rec
                .persistent_volume_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            return (
                status,
                BitLockerVolumeDiag {
                    device_id: norm_id,
                    drive_letter: rec.drive_letter.clone(),
                    mount_points: mount_points.to_vec(),
                    wmi_listed: true,
                    protection_status: rec.protection_status,
                    conversion_status: rec.conversion_status,
                    encryption_method: rec.encryption_method,
                    persistent_volume_id_present: persistent_present,
                    detail,
                    classified_status: bitlocker_probe_label(status),
                },
            );
        }

        (
            BitLockerProbeStatus::UnlistedInWmi,
            BitLockerVolumeDiag {
                device_id: norm_id,
                drive_letter: None,
                mount_points: mount_points.to_vec(),
                wmi_listed: false,
                protection_status: None,
                conversion_status: None,
                encryption_method: None,
                persistent_volume_id_present: false,
                detail: Some("未出现在 Win32_EncryptableVolume 列表中，需由 Layer 1 原始首扇区校验确认".to_string()),
                classified_status: bitlocker_probe_label(BitLockerProbeStatus::UnlistedInWmi),
            },
        )
    }
}

struct WmiBitLockerClient;

impl WmiBitLockerClient {
    /// Connects once to `ROOT\CIMV2\Security\MicrosoftVolumeEncryption` with `PktPrivacy`
    /// proxy blankets on both `IWbemServices` and `IEnumWbemClassObject`, caching all instances.
    fn query_all_volumes() -> WmiBitLockerSnapshot {
        let _com = match ComApartmentGuard::init_mta() {
            Ok(g) => g,
            Err((hr, msg)) => {
                return WmiBitLockerSnapshot::failed(Some(fmt_hresult(hr)), None, msg);
            }
        };

        // Best-effort process COM security setup (RPC_E_TOO_LATE is expected if already set).
        // SAFETY: standard CoInitializeSecurity invocation with null auth overrides.
        let sec_res = unsafe {
            CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            )
        };
        if let Err(err) = sec_res {
            if err.code() != RPC_E_TOO_LATE {
                let hr_hex = fmt_hresult(err.code().0);
                return WmiBitLockerSnapshot::failed(
                    Some(hr_hex.clone()),
                    None,
                    format!("CoInitializeSecurity 失败（HRESULT {hr_hex}）"),
                );
            }
        }

        // SAFETY: standard in-proc WbemLocator COM instantiation.
        let locator: IWbemLocator = match unsafe {
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
        } {
            Ok(loc) => loc,
            Err(err) => {
                let hr_hex = fmt_hresult(err.code().0);
                return WmiBitLockerSnapshot::failed(
                    Some(hr_hex.clone()),
                    None,
                    format!("CoCreateInstance(WbemLocator) 失败（HRESULT {hr_hex}）"),
                );
            }
        };

        let ns_bstr = BSTR::from(WMI_BITLOCKER_NAMESPACE);
        let empty = BSTR::new();
        // SAFETY: valid BSTR namespace and locator interface.
        let services = match unsafe {
            locator.ConnectServer(&ns_bstr, &empty, &empty, &empty, 0, &empty, None)
        } {
            Ok(svc) => svc,
            Err(err) => {
                let hr_hex = fmt_hresult(err.code().0);
                return WmiBitLockerSnapshot::failed(
                    Some(hr_hex.clone()),
                    None,
                    format!("WMI ConnectServer({WMI_BITLOCKER_NAMESPACE}) 失败（HRESULT {hr_hex}）"),
                );
            }
        };
        let connect_hr = Some("0x00000000".to_string());

        // Mandatory encrypted RPC proxy blanket on IWbemServices (PktPrivacy).
        // SAFETY: valid IWbemServices COM proxy interface.
        if let Err(err) = unsafe {
            CoSetProxyBlanket(
                &services,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        } {
            let hr_hex = fmt_hresult(err.code().0);
            return WmiBitLockerSnapshot::failed(
                connect_hr,
                None,
                format!("CoSetProxyBlanket(IWbemServices, PKT_PRIVACY) 失败（HRESULT {hr_hex}）"),
            );
        }

        let wql = BSTR::from("WQL");
        let query = BSTR::from(WMI_BITLOCKER_QUERY);
        // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY.
        let enumerator = match unsafe {
            services.ExecQuery(
                &wql,
                &query,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
        } {
            Ok(en) => en,
            Err(err) => {
                let hr_hex = fmt_hresult(err.code().0);
                return WmiBitLockerSnapshot::failed(
                    connect_hr,
                    Some(hr_hex.clone()),
                    format!("WMI ExecQuery(Win32_EncryptableVolume) 失败（HRESULT {hr_hex}）"),
                );
            }
        };

        // Mandatory encrypted RPC proxy blanket on IEnumWbemClassObject as well (COM does NOT
        // inherit IWbemServices proxy settings onto the returned enumerator proxy).
        // SAFETY: valid IEnumWbemClassObject COM proxy interface.
        if let Err(err) = unsafe {
            CoSetProxyBlanket(
                &enumerator,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        } {
            let hr_hex = fmt_hresult(err.code().0);
            return WmiBitLockerSnapshot::failed(
                connect_hr,
                Some(hr_hex.clone()),
                format!(
                    "CoSetProxyBlanket(IEnumWbemClassObject, PKT_PRIVACY) 失败（HRESULT {hr_hex}）"
                ),
            );
        }

        let mut by_device_id = HashMap::new();
        loop {
            let mut objects: [Option<IWbemClassObject>; 1] = [None];
            let mut returned = 0u32;
            // SAFETY: valid secured enumerator; bounded 15s timeout avoids stalling helper.
            let hr = unsafe { enumerator.Next(WMI_NEXT_TIMEOUT_MS, &mut objects, &mut returned) };
            // Fail-Closed on ANY status other than WBEM_S_NO_ERROR or WBEM_S_FALSE
            // (including positive WBEM_S_TIMEDOUT = 0x00040004 where returned == 0!).
            if hr.0 != WBEM_S_NO_ERROR.0 && hr.0 != WBEM_S_FALSE.0 {
                let hr_hex = fmt_hresult(hr.0);
                return WmiBitLockerSnapshot::failed(
                    connect_hr,
                    Some(hr_hex.clone()),
                    format!("IEnumWbemClassObject::Next 返回异常或超时（HRESULT {hr_hex}）"),
                );
            }
            if hr.0 == WBEM_S_FALSE.0 || returned == 0 {
                break;
            }
            let Some(obj) = objects[0].take() else {
                continue;
            };

            let mut parse_errors = Vec::new();
            let device_id_raw = match read_wmi_string(&obj, w!("DeviceID"), "DeviceID") {
                Ok(Some(s)) if !s.trim().is_empty() => s,
                Ok(_) => {
                    return WmiBitLockerSnapshot::failed(
                        connect_hr,
                        Some("0x00000000".to_string()),
                        "Win32_EncryptableVolume 返回了空 DeviceID 记录，Fail-Closed 中止".to_string(),
                    );
                }
                Err(e) => {
                    return WmiBitLockerSnapshot::failed(
                        connect_hr,
                        Some("0x00000000".to_string()),
                        e,
                    );
                }
            };
            let drive_letter = match read_wmi_string(&obj, w!("DriveLetter"), "DriveLetter") {
                Ok(v) => v,
                Err(e) => {
                    parse_errors.push(e);
                    None
                }
            };
            let persistent_volume_id =
                match read_wmi_string(&obj, w!("PersistentVolumeID"), "PersistentVolumeID") {
                    Ok(v) => v,
                    Err(e) => {
                        parse_errors.push(e);
                        None
                    }
                };
            let protection_status =
                match read_wmi_u32(&obj, w!("ProtectionStatus"), "ProtectionStatus") {
                    Ok(v) => v,
                    Err(e) => {
                        parse_errors.push(e);
                        None
                    }
                };
            let conversion_status =
                match read_wmi_u32(&obj, w!("ConversionStatus"), "ConversionStatus") {
                    Ok(v) => v,
                    Err(e) => {
                        parse_errors.push(e);
                        None
                    }
                };
            let encryption_method =
                match read_wmi_u32(&obj, w!("EncryptionMethod"), "EncryptionMethod") {
                    Ok(v) => v,
                    Err(e) => {
                        parse_errors.push(e);
                        None
                    }
                };

            let norm_id = normalize_volume_device_id(&device_id_raw);
            let record = WmiEncryptableVolumeRecord {
                device_id: norm_id.clone(),
                drive_letter,
                protection_status,
                conversion_status,
                encryption_method,
                persistent_volume_id,
                parse_error: (!parse_errors.is_empty()).then(|| parse_errors.join("; ")),
            };
            by_device_id.insert(norm_id, record);
        }

        let total = u32::try_from(by_device_id.len()).unwrap_or(u32::MAX);
        WmiBitLockerSnapshot {
            wmi_available: true,
            wmi_connect_hr: connect_hr,
            wmi_query_hr: Some("0x00000000".to_string()),
            wmi_error: None,
            wmi_total_volumes: total,
            by_device_id,
        }
    }
}

// ============================================================================
// Physical Disk & Volume Helpers (Read-Only Metadata Queries + Online Locks)
// ============================================================================

fn open_device_raw(path: &str, desired_access: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let wide = to_wide_null(path);
    // SAFETY: wide is NUL-terminated; CreateFileW returns INVALID_HANDLE_VALUE on failure.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    OwnedHandle::from_raw(raw).ok_or_else(|| {
        // SAFETY: immediate call after CreateFileW failure.
        unsafe { GetLastError() }
    })
}

fn query_volume_disk_extents(handle: HANDLE) -> Result<Vec<(u32, u64, u64)>, u32> {
    let header_size = offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let extent_size = size_of::<DISK_EXTENT>();
    let mut cap = 4usize;

    loop {
        let mut buf = vec![0u8; header_size + cap * extent_size];
        let mut returned = 0u32;
        // SAFETY: buf matches passed length.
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
            // SAFETY: valid >= header_size >= 4.
            let num = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
            let max_fit = (valid - header_size) / extent_size;
            if num > max_fit {
                return Err(ERROR_INSUFFICIENT_BUFFER);
            }
            let count = num;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let off = header_size + i * extent_size;
                // SAFETY: bounds checked by max_fit.
                let ext =
                    unsafe { ptr::read_unaligned(buf.as_ptr().add(off).cast::<DISK_EXTENT>()) };
                out.push((
                    ext.DiskNumber,
                    u64::try_from(ext.StartingOffset).unwrap_or(0),
                    u64::try_from(ext.ExtentLength).unwrap_or(0),
                ));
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

fn query_volume_mount_points(volume_guid_root: &str) -> Vec<String> {
    let wide_vol = to_wide_null(volume_guid_root);
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut returned = 0u32;
        // SAFETY: buf holds `cap` writable u16 code units.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                wide_vol.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut returned,
            )
        };
        if ok != 0 {
            let valid = (returned as usize).min(buf.len());
            return parse_multi_sz_wide(&buf[..valid]);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA {
            let next = (returned as usize).max(cap * 2);
            if next <= MAX_MOUNT_PATH_CHARS && next > cap {
                cap = next;
                continue;
            }
        }
        return Vec::new();
    }
}

fn system_drive_root_upper() -> String {
    let mut buf = [0u16; 260];
    // SAFETY: buf holds 260 writable u16 units.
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

fn resolve_physical_disks_for_mount_root(mount_root: &str) -> Vec<u32> {
    let mut normalized = mount_root.to_string();
    if !normalized.ends_with('\\') {
        normalized.push('\\');
    }
    let wide_mp = to_wide_null(&normalized);
    let mut guid_buf = [0u16; 128];
    // SAFETY: wide_mp is NUL-terminated; guid_buf holds 128 u16s.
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
        if let Ok(h) = open_device_raw(&dev, 0, FILE_ATTRIBUTE_NORMAL) {
            if let Ok(extents) = query_volume_disk_extents(h.raw()) {
                for (disk_num, _, _) in extents {
                    disks.insert(disk_num);
                }
            }
        }
    }
    disks.into_iter().collect()
}

fn resolve_volume_extents_for_mount_root(mount_root: &str) -> Vec<(u32, u64)> {
    let mut normalized = mount_root.to_string();
    if !normalized.ends_with('\\') {
        normalized.push('\\');
    }
    let wide_mp = to_wide_null(&normalized);
    let mut guid_buf = [0u16; 128];
    // SAFETY: wide_mp is NUL-terminated; guid_buf holds 128 writable u16s.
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

    let mut pairs = BTreeSet::new();
    for dev in candidates {
        if let Ok(h) = open_device_raw(&dev, 0, FILE_ATTRIBUTE_NORMAL) {
            if let Ok(extents) = query_volume_disk_extents(h.raw()) {
                for (disk_num, start_off, _) in extents {
                    pairs.insert((disk_num, start_off));
                }
            }
        }
    }
    pairs.into_iter().collect()
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle opened by RegOpenKeyExW.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn read_hklm_raw_value(subkey: &str, value_name: &str) -> Option<(u32, Vec<u8>)> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: sub_w is NUL-terminated; hkey is closed by OwnedRegKey::drop on success (rc == 0).
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return None;
    }
    let _guard = OwnedRegKey(hkey);

    let mut vtype = 0u32;
    let mut byte_len = 0u32;
    // SAFETY: query required buffer size first; check return status directly (`0 == ERROR_SUCCESS`).
    let rc1 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            ptr::null_mut(),
            &mut vtype,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc1 != 0 || byte_len == 0 || byte_len > 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let mut actual_len = byte_len;
    // SAFETY: buf is writable for `actual_len` bytes.
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            ptr::null_mut(),
            &mut vtype,
            buf.as_mut_ptr(),
            &mut actual_len,
        )
    };
    if rc2 != 0 {
        return None;
    }
    buf.truncate((actual_len as usize).min(buf.len()));
    Some((vtype, buf))
}

fn bytes_to_wide_vec(bytes: &[u8]) -> Vec<u16> {
    let (chunks, _) = bytes.as_chunks::<2>();
    chunks.iter().map(|c| u16::from_le_bytes(*c)).collect()
}

fn read_hklm_multi_sz(subkey: &str, value_name: &str) -> Vec<String> {
    let Some((vtype, bytes)) = read_hklm_raw_value(subkey, value_name) else {
        return Vec::new();
    };
    let wide = bytes_to_wide_vec(&bytes);
    if vtype == REG_MULTI_SZ {
        parse_multi_sz_wide(&wide)
    } else if matches!(vtype, REG_SZ | REG_EXPAND_SZ) {
        wide_buf_to_opt_string(&wide).into_iter().collect()
    } else {
        Vec::new()
    }
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let (vtype, bytes) = read_hklm_raw_value(subkey, value_name)?;
    if !matches!(vtype, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    wide_buf_to_opt_string(&bytes_to_wide_vec(&bytes))
}

fn query_volume_nt_device_name(volume_guid_path: &str) -> Option<String> {
    let dos_name = volume_guid_path
        .trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(volume_guid_path.trim())
        .trim_end_matches('\\');
    if dos_name.is_empty() {
        return None;
    }
    let wide_name = to_wide_null(dos_name);
    let mut buf = [0u16; 512];
    // SAFETY: wide_name is NUL-terminated; buf holds 512 writable u16s.
    let len = unsafe { QueryDosDeviceW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let valid = (len as usize).min(buf.len());
    parse_multi_sz_wide(&buf[..valid]).into_iter().next()
}

fn volume_has_root_file(volume_guid_path: &str, filename: &str) -> bool {
    let root = if volume_guid_path.ends_with('\\') {
        volume_guid_path.to_string()
    } else {
        format!("{volume_guid_path}\\")
    };
    let full = format!("{root}{filename}");
    let wide = to_wide_null(&full);
    // SAFETY: wide is NUL-terminated; check return value against INVALID_FILE_ATTRIBUTES first.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
}

fn collect_protected_system_offsets_for_disk(
    disk_number: u32,
    partitions: &[LivePartitionInfo],
    volumes: &[LiveVolumeInfo],
    sys_root: &str,
) -> (BTreeSet<u64>, bool) {
    let mut offsets = BTreeSet::new();
    let mut hosts_system_role = false;

    for root in [sys_root, "C:\\"] {
        for (d, start_off) in resolve_volume_extents_for_mount_root(root) {
            if d == disk_number {
                offsets.insert(start_off);
                hosts_system_role = true;
            }
        }
    }

    for vol in volumes {
        if vol.is_system_volume {
            offsets.insert(vol.starting_offset);
            hosts_system_role = true;
        }
    }

    for part in partitions {
        if is_protected_partition_entry(part) {
            offsets.insert(part.starting_offset);
        }
        let is_esp = match part.style {
            PartitionStyle::Gpt => part
                .gpt_type_guid
                .as_deref()
                .is_some_and(|g| g.trim().eq_ignore_ascii_case(GPT_ESP_GUID_LOWER)),
            PartitionStyle::Mbr => part.mbr_type == Some(0xEF),
            _ => false,
        };
        if is_esp || part.is_mbr_boot_active {
            hosts_system_role = true;
        }
    }

    // Active WinRE partition from `reagentc /info`.
    let mut winre = WinReCliController;
    if let WinReQueryStatus::Active { disk, partition } = winre.query_winre_status() {
        if disk == disk_number {
            if let Some(p) = partitions.iter().find(|p| p.partition_number == partition) {
                offsets.insert(p.starting_offset);
                hosts_system_role = true;
            }
        }
    }

    // Active pagefile / dedicated dump file volumes from registry (prioritizing ExistingPageFiles).
    const MEM_MGMT_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
    const CRASH_CTRL_KEY: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
    let existing_pagefiles = read_hklm_multi_sz(MEM_MGMT_KEY, "ExistingPageFiles");
    let paging_files = read_hklm_multi_sz(MEM_MGMT_KEY, "PagingFiles");
    let dedicated_dump = read_hklm_string(CRASH_CTRL_KEY, "DedicatedDumpFile");
    let refs = parse_protected_volume_registry_refs(
        &existing_pagefiles,
        &paging_files,
        dedicated_dump.as_deref(),
    );

    for drive_root in &refs.drive_roots {
        for (d, start_off) in resolve_volume_extents_for_mount_root(drive_root) {
            if d == disk_number {
                offsets.insert(start_off);
                hosts_system_role = true;
            }
        }
    }

    if !refs.nt_device_prefixes.is_empty() {
        for vol in volumes {
            if let Some(nt_dev) = query_volume_nt_device_name(&vol.volume_guid_path) {
                let nt_lower = nt_dev.trim_end_matches('\\').to_ascii_lowercase();
                if refs
                    .nt_device_prefixes
                    .iter()
                    .any(|pref| pref.to_ascii_lowercase() == nt_lower)
                {
                    offsets.insert(vol.starting_offset);
                    hosts_system_role = true;
                }
            }
        }
    }

    // Check for `hiberfil.sys` on volumes belonging to this disk.
    for vol in volumes {
        if volume_has_root_file(&vol.volume_guid_path, "hiberfil.sys") {
            offsets.insert(vol.starting_offset);
            hosts_system_role = true;
        }
    }

    (offsets, hosts_system_role)
}

fn query_volume_drive_letters_bitmask() -> Vec<String> {
    // SAFETY: GetLogicalDrives takes no parameters and returns a 26-bit drive mask (0 on failure).
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for (i, ch) in (b'A'..=b'Z').enumerate() {
        if (mask & (1u32 << i)) != 0 {
            out.push(format!("{}:", ch as char));
        }
    }
    out
}

fn query_volume_filesystem(volume_guid_path: &str) -> Option<String> {
    let wide_root = to_wide_null(volume_guid_path);
    let mut fs_name = [0u16; 64];
    // SAFETY: wide_root is NUL-terminated; fs_name holds 64 writable u16s.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        None
    } else {
        wide_buf_to_opt_string(&fs_name)
    }
}

fn is_benign_non_disk_volume_error(code: u32) -> bool {
    matches!(
        code,
        1      // ERROR_INVALID_FUNCTION (non-disk volume)
        | 2    // ERROR_FILE_NOT_FOUND (transient/detached volume)
        | 3    // ERROR_PATH_NOT_FOUND
        | 21   // ERROR_NOT_READY (empty optical/removable drive)
        | 50   // ERROR_NOT_SUPPORTED (non-disk volume)
        | 55   // ERROR_DEV_NOT_EXIST
        | 1112 // ERROR_NO_MEDIA_IN_DRIVE
    )
}

fn is_non_local_disk_drive_type(vol_guid_path: &str) -> bool {
    let wide = to_wide_null(vol_guid_path);
    // SAFETY: wide is NUL-terminated.
    let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
    matches!(dtype, DRIVE_REMOTE | DRIVE_CDROM | DRIVE_RAMDISK)
}

fn enumerate_volumes_on_disk(
    target_disk_number: u32,
    partitions: &[LivePartitionInfo],
    wmi_snap: &WmiBitLockerSnapshot,
) -> Result<Vec<LiveVolumeInfo>, String> {
    let sys_root = system_drive_root_upper();
    let mut buf = [0u16; 260];
    // SAFETY: buf holds 260 writable u16s.
    let find_raw = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    let Some(_find_guard) = (!find_raw.is_null() && find_raw != INVALID_HANDLE_VALUE)
        .then_some(OwnedVolumeFindHandle(find_raw))
    else {
        return Err(format!(
            "FindFirstVolumeW 失败（Win32 错误码 {}）",
            // SAFETY: immediate call after FindFirstVolumeW failure.
            unsafe { GetLastError() }
        ));
    };

    let mut volumes = Vec::new();
    let mut probe_failures = Vec::new();
    loop {
        if let Some(vol_guid_path) = wide_buf_to_opt_string(&buf) {
            if !is_non_local_disk_drive_type(&vol_guid_path) {
                let device_path = vol_guid_path.trim_end_matches('\\').to_string();
                match open_device_raw(&device_path, 0, FILE_ATTRIBUTE_NORMAL) {
                    Ok(h) => match query_volume_disk_extents(h.raw()) {
                        Ok(extents) => {
                            let extent_count = extents.len() as u32;
                            for (disk_num, start_off, ext_len) in extents {
                                if disk_num == target_disk_number {
                                    let mount_points = query_volume_mount_points(&vol_guid_path);
                                    let filesystem = query_volume_filesystem(&vol_guid_path);
                                    let is_system_volume = mount_points.iter().any(|mp| {
                                        let up = mp.trim().to_ascii_uppercase();
                                        up == "C:\\" || up == "C:" || up == sys_root
                                    });
                                    let (bitlocker_probe, bitlocker_diag) =
                                        wmi_snap.classify_volume(&vol_guid_path, &mount_points);
                                    volumes.push(LiveVolumeInfo {
                                        volume_guid_path: vol_guid_path.clone(),
                                        device_path: device_path.clone(),
                                        starting_offset: start_off,
                                        extent_length: ext_len,
                                        extent_count,
                                        filesystem,
                                        mount_points,
                                        is_system_volume,
                                        bitlocker_probe,
                                        bitlocker_diag: Some(bitlocker_diag),
                                    });
                                    break;
                                }
                            }
                        }
                        Err(code) => {
                            if !is_benign_non_disk_volume_error(code) {
                                probe_failures.push(format!(
                                    "查询卷 {vol_guid_path} 盘区失败（Win32 错误码 {code}）"
                                ));
                            }
                        }
                    },
                    Err(code) => {
                        if !is_benign_non_disk_volume_error(code) {
                            probe_failures.push(format!(
                                "打开卷 {vol_guid_path} 失败（Win32 错误码 {code}）"
                            ));
                        }
                    }
                }
            }
        }

        buf.fill(0);
        // SAFETY: find_raw is valid until _find_guard drops.
        let ok = unsafe { FindNextVolumeW(find_raw, buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            // SAFETY: immediate call after FindNextVolumeW failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(format!("FindNextVolumeW 失败（Win32 错误码 {err}）"));
        }
    }
    if !probe_failures.is_empty() {
        let has_unmatched_partition = partitions.iter().any(|p| {
            if p.is_mbr_extended_container || p.is_mbr_ebr_link {
                return false;
            }
            if p.gpt_type_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(GPT_MSR_GUID_LOWER))
            {
                return false;
            }
            !volumes.iter().any(|v| v.starting_offset == p.starting_offset)
        });
        if has_unmatched_partition {
            return Err(format!(
                "目标磁盘 #{target_disk_number} 卷枚举不完整（存在未匹配分区且 {} 个卷查询失败，示例：{}）；拒绝将未枚举卷视为无卷",
                probe_failures.len(),
                probe_failures[0]
            ));
        }
    }
    volumes.sort_by_key(|v| (v.starting_offset, v.device_path.clone()));
    Ok(volumes)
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

fn query_storage_device_info(handle: HANDLE) -> (Option<String>, bool, bool) {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 4096];
    let mut returned = 0u32;
    // SAFETY: input & output buffers match sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return (None, false, false);
    }
    let valid = &buf[..(returned as usize).min(buf.len())];
    // SAFETY: valid.len() >= size_of::<STORAGE_DEVICE_DESCRIPTOR>().
    let desc = unsafe { ptr::read_unaligned(valid.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    let serial = read_ascii_at(valid, desc.SerialNumberOffset);
    let is_storage_spaces = desc.BusType == BusTypeSpaces;
    let is_virtual = desc.BusType == BusTypeVirtual || desc.BusType == BusTypeFileBackedVirtual;
    (serial, is_virtual, is_storage_spaces)
}

fn query_sector_sizes(handle: HANDLE) -> Result<(u32, u32), String> {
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
            ptr::null_mut(),
        )
    };
    if ok != 0 && (returned as usize) >= size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
        // SAFETY: length checked above.
        let desc = unsafe {
            ptr::read_unaligned(buf.as_ptr().cast::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>())
        };
        if let Some(logical) = sanitize_sector_size(desc.BytesPerLogicalSector) {
            let physical = sanitize_sector_size(desc.BytesPerPhysicalSector).unwrap_or(logical);
            return Ok((logical, physical));
        }
    }

    let mut geom_buf = [0u8; 256];
    let mut g_ret = 0u32;
    // SAFETY: geom_buf has 256 writable bytes.
    let g_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            ptr::null(),
            0,
            geom_buf.as_mut_ptr().cast::<c_void>(),
            geom_buf.len() as u32,
            &mut g_ret,
            ptr::null_mut(),
        )
    };
    if g_ok != 0 && (g_ret as usize) >= size_of::<DISK_GEOMETRY_EX>() {
        // SAFETY: length checked above.
        let geom = unsafe { ptr::read_unaligned(geom_buf.as_ptr().cast::<DISK_GEOMETRY_EX>()) };
        if let Some(logical) = sanitize_sector_size(geom.Geometry.BytesPerSector) {
            return Ok((logical, logical));
        }
    }
    Err("无法读取目标磁盘的合法扇区大小（512..=4096 且为 2 的幂），拒绝回退到默认值 512B 并中止执行".to_string())
}

fn query_disk_length(handle: HANDLE) -> Result<u64, String> {
    let mut info = GET_LENGTH_INFORMATION { Length: 0 };
    let mut returned = 0u32;
    // SAFETY: info matches GET_LENGTH_INFORMATION.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            ptr::null(),
            0,
            (&mut info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "IOCTL_DISK_GET_LENGTH_INFO 失败（Win32 错误码 {}）",
            // SAFETY: immediate call after failure.
            unsafe { GetLastError() }
        ));
    }
    u64::try_from(info.Length).map_err(|_| "磁盘长度返回负数".to_string())
}

/// Strictly read-only query of `DISK_ATTRIBUTE_READ_ONLY` and `DISK_ATTRIBUTE_OFFLINE`.
fn query_disk_attributes_readonly(handle: HANDLE) -> (bool, bool) {
    let mut attrs = GET_DISK_ATTRIBUTES {
        Version: size_of::<GET_DISK_ATTRIBUTES>() as u32,
        Reserved1: 0,
        Attributes: 0,
    };
    let mut returned = 0u32;
    // SAFETY: attrs matches GET_DISK_ATTRIBUTES size.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
            ptr::null(),
            0,
            (&mut attrs as *mut GET_DISK_ATTRIBUTES).cast::<c_void>(),
            size_of::<GET_DISK_ATTRIBUTES>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<GET_DISK_ATTRIBUTES>() {
        return (false, false);
    }
    (
        (attrs.Attributes & DISK_ATTR_READ_ONLY_BIT) != 0,
        (attrs.Attributes & DISK_ATTR_OFFLINE_BIT) != 0,
    )
}

fn query_raw_drive_layout(handle: HANDLE) -> Result<Vec<u8>, String> {
    let header_size = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let entry_size = size_of::<PARTITION_INFORMATION_EX>();
    let mut cap = 16usize;

    loop {
        let mut buf = vec![0u8; header_size + cap * entry_size];
        let mut returned = 0u32;
        // SAFETY: buf matches provided length.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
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
                return Err("IOCTL_DISK_GET_DRIVE_LAYOUT_EX 返回数据不足".to_string());
            }
            buf.truncate(valid);
            return Ok(buf);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA)
            && cap < MAX_DRIVE_LAYOUT_PARTITIONS
        {
            cap = (cap * 2).min(MAX_DRIVE_LAYOUT_PARTITIONS);
            continue;
        }
        return Err(format!(
            "IOCTL_DISK_GET_DRIVE_LAYOUT_EX 失败（Win32 错误码 {err}）"
        ));
    }
}

struct ParsedLayoutSummary {
    partition_style: PartitionStyle,
    disk_id: Option<String>,
    partition_offsets: Vec<u64>,
    partitions: Vec<LivePartitionInfo>,
    is_ldm_dynamic: bool,
    has_active_boot: bool,
}

fn parse_layout_summary(raw: &[u8]) -> Result<ParsedLayoutSummary, String> {
    const HEADER_SIZE: usize = 48;
    const ENTRY_SIZE: usize = 144;
    if raw.len() < HEADER_SIZE {
        return Err("原始分区布局缓冲不足 48 字节".to_string());
    }
    let style_raw = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let part_count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    let style = match style_raw {
        0 => PartitionStyle::Mbr,
        1 => PartitionStyle::Gpt,
        2 => PartitionStyle::Raw,
        _ => PartitionStyle::Unknown,
    };
    let disk_id = match style {
        PartitionStyle::Mbr => {
            let sig = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            Some(format!("0x{sig:08X}"))
        }
        PartitionStyle::Gpt => {
            let d1 = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let d2 = u16::from_le_bytes(raw[12..14].try_into().unwrap());
            let d3 = u16::from_le_bytes(raw[14..16].try_into().unwrap());
            let d4 = &raw[16..24];
            Some(format!(
                "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
            ))
        }
        _ => None,
    };

    let max_fit = (raw.len() - HEADER_SIZE) / ENTRY_SIZE;
    if part_count > max_fit {
        return Err(format!(
            "原始分区布局缓冲区截断：内核返回 {part_count} 个分区项但缓冲区仅容纳 {max_fit} 个"
        ));
    }
    let count = part_count;
    let mut offsets = Vec::new();
    let mut partitions = Vec::new();
    let mut is_ldm = false;
    let mut has_active_boot = false;

    for i in 0..count {
        let base = HEADER_SIZE + i * ENTRY_SIZE;
        let slice = &raw[base..base + ENTRY_SIZE];
        let entry_style = u32::from_le_bytes(slice[0..4].try_into().unwrap());
        let start_off = i64::from_le_bytes(slice[8..16].try_into().unwrap());
        let part_len = i64::from_le_bytes(slice[16..24].try_into().unwrap());
        let part_num = u32::from_le_bytes(slice[24..28].try_into().unwrap());
        if part_len <= 0 || start_off <= 0 {
            continue;
        }
        let start_u64 = start_off as u64;
        let len_u64 = part_len as u64;
        match entry_style {
            0 => {
                let pty = slice[32];
                let boot_ind = slice[33] != 0;
                if pty == 0x42 {
                    is_ldm = true;
                }
                if boot_ind {
                    has_active_boot = true;
                }
                let is_ext_type = matches!(pty, 0x05 | 0x0F | 0x85);
                if pty != 0 {
                    partitions.push(LivePartitionInfo {
                        partition_number: part_num,
                        starting_offset: start_u64,
                        partition_length: len_u64,
                        style: PartitionStyle::Mbr,
                        mbr_type: Some(pty),
                        gpt_type_guid: None,
                        is_mbr_logical: i >= 4 && !is_ext_type,
                        is_mbr_extended_container: i < 4 && is_ext_type,
                        is_mbr_ebr_link: i >= 4 && is_ext_type,
                        is_mbr_boot_active: boot_ind,
                        gpt_attributes: 0,
                    });
                }
                if pty != 0 && !is_ext_type {
                    offsets.push(start_u64);
                }
            }
            1 => {
                let t1 = u32::from_le_bytes(slice[32..36].try_into().unwrap());
                let t2 = u16::from_le_bytes(slice[36..38].try_into().unwrap());
                let t3 = u16::from_le_bytes(slice[38..40].try_into().unwrap());
                let t4: [u8; 8] = slice[40..48].try_into().unwrap();
                let gpt_attributes = u64::from_le_bytes(slice[64..72].try_into().unwrap());
                let type_guid = format!(
                    "{t1:08x}-{t2:04x}-{t3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    t4[0], t4[1], t4[2], t4[3], t4[4], t4[5], t4[6], t4[7]
                );
                if matches!(
                    (t1, t2, t3, t4),
                    (
                        0x5808_C8AA,
                        0x7E8F,
                        0x42E0,
                        [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]
                    ) | (
                        0xAF9B_60A0,
                        0x1431,
                        0x4F62,
                        [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD]
                    )
                ) {
                    is_ldm = true;
                }
                partitions.push(LivePartitionInfo {
                    partition_number: part_num,
                    starting_offset: start_u64,
                    partition_length: len_u64,
                    style: PartitionStyle::Gpt,
                    mbr_type: None,
                    gpt_type_guid: Some(type_guid),
                    is_mbr_logical: false,
                    is_mbr_extended_container: false,
                    is_mbr_ebr_link: false,
                    is_mbr_boot_active: false,
                    gpt_attributes,
                });
                offsets.push(start_u64);
            }
            _ => {}
        }
    }

    Ok(ParsedLayoutSummary {
        partition_style: style,
        disk_id,
        partition_offsets: offsets,
        partitions,
        is_ldm_dynamic: is_ldm,
        has_active_boot,
    })
}

// ============================================================================
// WinBlockDevice, WinVolumeLocker, and WinRollbackPathResolver
// ============================================================================

pub struct WinBlockDevice {
    disk_number: u32,
    handle: OwnedHandle,
    disk_length_bytes: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    is_virtual_disk: bool,
    writable: bool,
    io_buf: ReusableAlignedBuf,
}

impl WinBlockDevice {
    pub fn open(disk_number: u32, writable: bool) -> Result<Self, String> {
        let dev_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let (access, flags) = if writable {
            (GENERIC_READ | GENERIC_WRITE, FILE_FLAG_WRITE_THROUGH)
        } else {
            (GENERIC_READ, FILE_ATTRIBUTE_NORMAL)
        };
        let handle = open_device_raw(&dev_path, access, flags)
            .map_err(|code| format!("打开 {dev_path} 失败（Win32 错误码 {code}）"))?;
        let disk_length_bytes = query_disk_length(handle.raw())?;
        let (logical_sector_size, physical_sector_size) = query_sector_sizes(handle.raw())?;
        let (_, is_virtual_disk, _) = query_storage_device_info(handle.raw());

        Ok(Self {
            disk_number,
            handle,
            disk_length_bytes,
            logical_sector_size,
            physical_sector_size,
            is_virtual_disk,
            writable,
            io_buf: ReusableAlignedBuf::new(),
        })
    }

    fn duplicate_handle(&self) -> Result<OwnedHandle, String> {
        let mut dup: HANDLE = ptr::null_mut();
        // SAFETY: source handle is owned and valid; duplicates within current process only.
        let ok = unsafe {
            let cur = GetCurrentProcess();
            DuplicateHandle(cur, self.handle.raw(), cur, &mut dup, 0, 0, DUPLICATE_SAME_ACCESS)
        };
        if ok == 0 {
            return Err(format!(
                "DuplicateHandle(PhysicalDrive{}) 失败（Win32 错误码 {}）",
                self.disk_number,
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        OwnedHandle::from_raw(dup).ok_or_else(|| "DuplicateHandle 返回空句柄".to_string())
    }
}

impl BlockDevice for WinBlockDevice {
    fn disk_number(&self) -> u32 {
        self.disk_number
    }

    fn disk_length_bytes(&self) -> u64 {
        self.disk_length_bytes
    }

    fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn physical_sector_size(&self) -> u32 {
        self.physical_sector_size
    }

    fn is_virtual_disk(&self) -> bool {
        self.is_virtual_disk
    }

    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let sec = u64::from(self.logical_sector_size);
        if !byte_offset.is_multiple_of(sec) || !(buf.len() as u64).is_multiple_of(sec) {
            return Err("物理盘读取未按逻辑扇区对齐".to_string());
        }
        let end = byte_offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| "物理盘读偏移溢出".to_string())?;
        if end > self.disk_length_bytes {
            return Err("物理盘读取越出磁盘容量边界".to_string());
        }
        let off_i64 = i64::try_from(byte_offset).map_err(|_| "读偏移超出 i64 范围".to_string())?;
        let mut new_pos = 0i64;
        // SAFETY: handle is valid; new_pos is writable i64.
        if unsafe { SetFilePointerEx(self.handle.raw(), off_i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(format!(
                "SetFilePointerEx 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let aligned = self.io_buf.acquire(buf.len(), self.logical_sector_size as usize)?;
        let mut bytes_read = 0u32;
        // SAFETY: aligned buffer is sector-aligned and matches buf.len().
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                aligned.as_mut_ptr(),
                buf.len() as u32,
                &mut bytes_read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "ReadFile 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        if (bytes_read as usize) != buf.len() {
            return Err(format!(
                "ReadFile 短读（期望 {}B，实际 {}B）",
                buf.len(),
                bytes_read
            ));
        }
        buf.copy_from_slice(aligned);
        Ok(())
    }

    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        if !self.writable {
            return Err("当前物理盘句柄为只读模式，禁止写入".to_string());
        }
        let sec = u64::from(self.logical_sector_size);
        if !byte_offset.is_multiple_of(sec) || !(data.len() as u64).is_multiple_of(sec) {
            return Err("物理盘写入未按逻辑扇区对齐".to_string());
        }
        let end = byte_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| "物理盘写偏移溢出".to_string())?;
        if end > self.disk_length_bytes {
            return Err("物理盘写入越出磁盘容量边界".to_string());
        }
        let off_i64 = i64::try_from(byte_offset).map_err(|_| "写偏移超出 i64 范围".to_string())?;
        let mut new_pos = 0i64;
        // SAFETY: handle is valid; new_pos is writable i64.
        if unsafe { SetFilePointerEx(self.handle.raw(), off_i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(format!(
                "SetFilePointerEx(写) 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        let aligned = self.io_buf.acquire(data.len(), self.logical_sector_size as usize)?;
        aligned.copy_from_slice(data);
        let mut bytes_written = 0u32;
        // SAFETY: aligned buffer is sector-aligned and matches data.len().
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                aligned.as_ptr(),
                data.len() as u32,
                &mut bytes_written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "WriteFile 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        if (bytes_written as usize) != data.len() {
            return Err(format!(
                "WriteFile 短写（期望 {}B，实际 {}B）",
                data.len(),
                bytes_written
            ));
        }
        Ok(())
    }

    fn write_exact_at_checked(
        &mut self,
        byte_offset: u64,
        data: &[u8],
    ) -> Result<(), BlockWriteError> {
        if !self.writable {
            return Err(BlockWriteError::Other(
                "当前物理盘句柄为只读模式，禁止写入".to_string(),
            ));
        }
        let sec = u64::from(self.logical_sector_size);
        if !byte_offset.is_multiple_of(sec) || !(data.len() as u64).is_multiple_of(sec) {
            return Err(BlockWriteError::Other(
                "物理盘写入未按逻辑扇区对齐".to_string(),
            ));
        }
        let end = byte_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| BlockWriteError::Other("物理盘写偏移溢出".to_string()))?;
        if end > self.disk_length_bytes {
            return Err(BlockWriteError::Other(
                "物理盘写入越出磁盘容量边界".to_string(),
            ));
        }
        let off_i64 = i64::try_from(byte_offset)
            .map_err(|_| BlockWriteError::Other("写偏移超出 i64 范围".to_string()))?;
        let mut new_pos = 0i64;
        // SAFETY: handle is valid; new_pos is writable i64.
        if unsafe { SetFilePointerEx(self.handle.raw(), off_i64, &mut new_pos, FILE_BEGIN) } == 0 {
            // SAFETY: immediate call strictly after failure.
            let code = unsafe { GetLastError() };
            return Err(BlockWriteError::Other(format!(
                "SetFilePointerEx(写) 失败（Win32 错误码 {code}）"
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        let aligned = self
            .io_buf
            .acquire(data.len(), self.logical_sector_size as usize)
            .map_err(BlockWriteError::Other)?;
        aligned.copy_from_slice(data);
        let mut bytes_written = 0u32;
        // SAFETY: aligned buffer is sector-aligned and matches data.len().
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                aligned.as_ptr(),
                data.len() as u32,
                &mut bytes_written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call strictly after WriteFile returned 0 (failure).
            let code = unsafe { GetLastError() };
            let msg = format!("WriteFile 失败（Win32 错误码 {code}）");
            if code == ERROR_ACCESS_DENIED {
                return Err(BlockWriteError::AccessDenied(msg));
            }
            return Err(BlockWriteError::Other(msg));
        }
        if (bytes_written as usize) != data.len() {
            return Err(BlockWriteError::Other(format!(
                "WriteFile 短写（期望 {}B，实际 {}B）",
                data.len(),
                bytes_written
            )));
        }
        Ok(())
    }

    fn copy_chunk_exact(
        &mut self,
        src_offset: u64,
        dst_offset: u64,
        len: usize,
        _scratch: &mut Vec<u8>,
    ) -> Result<(), ChunkCopyError> {
        if len == 0 {
            return Ok(());
        }
        if !self.writable {
            return Err(ChunkCopyError::Write(
                "当前物理盘句柄为只读模式，禁止写入".to_string(),
            ));
        }
        let sec = u64::from(self.logical_sector_size);
        let len_u64 = len as u64;
        if !src_offset.is_multiple_of(sec) || !len_u64.is_multiple_of(sec) {
            return Err(ChunkCopyError::Read("物理盘读取未按逻辑扇区对齐".to_string()));
        }
        if !dst_offset.is_multiple_of(sec) {
            return Err(ChunkCopyError::Write("物理盘写入未按逻辑扇区对齐".to_string()));
        }
        let src_end = src_offset
            .checked_add(len_u64)
            .ok_or_else(|| ChunkCopyError::Read("物理盘读偏移溢出".to_string()))?;
        if src_end > self.disk_length_bytes {
            return Err(ChunkCopyError::Read("物理盘读取越出磁盘容量边界".to_string()));
        }
        let dst_end = dst_offset
            .checked_add(len_u64)
            .ok_or_else(|| ChunkCopyError::Write("物理盘写偏移溢出".to_string()))?;
        if dst_end > self.disk_length_bytes {
            return Err(ChunkCopyError::Write("物理盘写入越出磁盘容量边界".to_string()));
        }
        let src_i64 = i64::try_from(src_offset)
            .map_err(|_| ChunkCopyError::Read("读偏移超出 i64 范围".to_string()))?;
        let dst_i64 = i64::try_from(dst_offset)
            .map_err(|_| ChunkCopyError::Write("写偏移超出 i64 范围".to_string()))?;
        let len_u32 = u32::try_from(len)
            .map_err(|_| ChunkCopyError::Read("单块长度超出 u32 范围".to_string()))?;

        let aligned = self
            .io_buf
            .acquire(len, self.logical_sector_size as usize)
            .map_err(ChunkCopyError::Read)?;

        let mut new_pos = 0i64;
        // SAFETY: handle is valid; new_pos is writable i64.
        if unsafe { SetFilePointerEx(self.handle.raw(), src_i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(ChunkCopyError::Read(format!(
                "SetFilePointerEx 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            )));
        }
        let mut bytes_read = 0u32;
        // SAFETY: aligned buffer is sector-aligned and has `len` writable bytes.
        let read_ok = unsafe {
            ReadFile(
                self.handle.raw(),
                aligned.as_mut_ptr(),
                len_u32,
                &mut bytes_read,
                ptr::null_mut(),
            )
        };
        if read_ok == 0 {
            return Err(ChunkCopyError::Read(format!(
                "ReadFile 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            )));
        }
        if (bytes_read as usize) != len {
            return Err(ChunkCopyError::Read(format!(
                "ReadFile 短读（期望 {len}B，实际 {bytes_read}B）"
            )));
        }

        let mut dst_pos = 0i64;
        // SAFETY: handle is valid; dst_pos is writable i64.
        if unsafe { SetFilePointerEx(self.handle.raw(), dst_i64, &mut dst_pos, FILE_BEGIN) } == 0 {
            return Err(ChunkCopyError::Write(format!(
                "SetFilePointerEx(写) 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            )));
        }
        let mut bytes_written = 0u32;
        // SAFETY: aligned buffer holds the exact `len` bytes just read from source.
        let write_ok = unsafe {
            WriteFile(
                self.handle.raw(),
                aligned.as_ptr(),
                len_u32,
                &mut bytes_written,
                ptr::null_mut(),
            )
        };
        if write_ok == 0 {
            return Err(ChunkCopyError::Write(format!(
                "WriteFile 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            )));
        }
        if (bytes_written as usize) != len {
            return Err(ChunkCopyError::Write(format!(
                "WriteFile 短写（期望 {len}B，实际 {bytes_written}B）"
            )));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        // SAFETY: valid owned disk handle.
        if unsafe { FlushFileBuffers(self.handle.raw()) } == 0 {
            return Err(format!(
                "FlushFileBuffers(hDisk) 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn update_properties(&mut self) -> Result<(), String> {
        let mut returned = 0u32;
        // SAFETY: IOCTL_DISK_UPDATE_PROPERTIES takes no input/output buffers.
        let ok = unsafe {
            DeviceIoControl(
                self.handle.raw(),
                IOCTL_DISK_UPDATE_PROPERTIES,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "IOCTL_DISK_UPDATE_PROPERTIES 失败（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn query_live_layout_brief(
        &mut self,
    ) -> Result<(PartitionStyle, Option<String>, Vec<LivePartitionInfo>), String> {
        let raw_layout = query_raw_drive_layout(self.handle.raw())?;
        let summary = parse_layout_summary(&raw_layout)?;
        Ok((summary.partition_style, summary.disk_id, summary.partitions))
    }

    fn query_live_inspection(&mut self) -> Result<LiveDiskInspection, String> {
        let length = query_disk_length(self.handle.raw())?;
        self.disk_length_bytes = length;
        let (logical_sec, physical_sec) = query_sector_sizes(self.handle.raw())?;
        self.logical_sector_size = logical_sec;
        self.physical_sector_size = physical_sec;

        let (serial_number, is_virtual_disk, is_storage_spaces) =
            query_storage_device_info(self.handle.raw());
        self.is_virtual_disk = is_virtual_disk;
        let (is_read_only, is_offline) = query_disk_attributes_readonly(self.handle.raw());

        let raw_layout = query_raw_drive_layout(self.handle.raw())?;
        let summary = parse_layout_summary(&raw_layout)?;
        let partition_style = summary.partition_style;
        let disk_id = summary.disk_id;
        let partition_offsets = summary.partition_offsets;
        let partitions = summary.partitions;
        let is_ldm_dynamic = summary.is_ldm_dynamic;
        let has_active_boot = summary.has_active_boot;

        let mut gpt_first_usable_lba: Option<u64> = None;
        let mut gpt_last_usable_lba: Option<u64> = None;
        if partition_style == PartitionStyle::Gpt && length >= u64::from(logical_sec).saturating_mul(2) {
            let mut lba1 = vec![0u8; logical_sec as usize];
            if self.read_exact_at(u64::from(logical_sec), &mut lba1).is_ok()
                && lba1.len() >= 92
                && &lba1[0..8] == b"EFI PART"
            {
                let hdr_sz = u32::from_le_bytes(lba1[12..16].try_into().unwrap()) as usize;
                if (92..=lba1.len()).contains(&hdr_sz) {
                    let stored_crc = u32::from_le_bytes(lba1[16..20].try_into().unwrap());
                    let mut crc_buf = lba1[..hdr_sz].to_vec();
                    crc_buf[16..20].fill(0);
                    if crc32_ieee(&crc_buf) == stored_crc {
                        gpt_first_usable_lba =
                            Some(u64::from_le_bytes(lba1[40..48].try_into().unwrap()));
                        gpt_last_usable_lba =
                            Some(u64::from_le_bytes(lba1[48..56].try_into().unwrap()));
                    }
                }
            }
        }

        let wmi_snap = WmiBitLockerClient::query_all_volumes();
        let volumes = enumerate_volumes_on_disk(self.disk_number, &partitions, &wmi_snap)?;

        let sys_root = system_drive_root_upper();
        let mut sys_disks = BTreeSet::new();
        for d in resolve_physical_disks_for_mount_root(&sys_root) {
            sys_disks.insert(d);
        }
        for d in resolve_physical_disks_for_mount_root("C:\\") {
            sys_disks.insert(d);
        }
        let (protected_offsets, hosts_system_role) = collect_protected_system_offsets_for_disk(
            self.disk_number,
            &partitions,
            &volumes,
            &sys_root,
        );
        let is_non_local_disk = volumes
            .iter()
            .any(|v| is_non_local_disk_drive_type(&v.volume_guid_path));
        let is_system_or_boot_disk = sys_disks.contains(&self.disk_number)
            || volumes.iter().any(|v| v.is_system_volume)
            || has_active_boot
            || hosts_system_role;

        Ok(LiveDiskInspection {
            fingerprint: DiskFingerprint::from_raw_layout(
                serial_number.as_deref(),
                length,
                partition_style,
                disk_id,
                &raw_layout,
            ),
            logical_sector_size: logical_sec,
            physical_sector_size: physical_sec,
            is_virtual_disk,
            is_storage_spaces,
            is_read_only,
            is_offline,
            is_ldm_dynamic,
            is_system_or_boot_disk,
            is_non_local_disk,
            protected_system_offsets: protected_offsets.into_iter().collect(),
            wmi_available: wmi_snap.wmi_available,
            wmi_connect_hr: wmi_snap.wmi_connect_hr,
            wmi_query_hr: wmi_snap.wmi_query_hr,
            wmi_error: wmi_snap.wmi_error,
            wmi_total_volumes: wmi_snap.wmi_total_volumes,
            partition_offsets,
            partitions,
            gpt_first_usable_lba,
            gpt_last_usable_lba,
            volumes,
        })
    }
}

struct WinLockedVolume {
    handle: OwnedHandle,
}

impl Drop for WinLockedVolume {
    fn drop(&mut self) {
        let mut returned = 0u32;
        // SAFETY: Best-effort FSCTL_UNLOCK_VOLUME before handle closes in OwnedHandle::drop.
        unsafe {
            DeviceIoControl(
                self.handle.raw(),
                FSCTL_UNLOCK_VOLUME,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            );
        }
    }
}

struct WinLockedVolumesToken {
    _locked: Vec<WinLockedVolume>,
}

impl LockedVolumesToken for WinLockedVolumesToken {}

/// Online volume locker strictly following Stage 0 validated sequence:
/// `FSCTL_LOCK_VOLUME` -> `FlushFileBuffers` -> `FSCTL_DISMOUNT_VOLUME` (held until drop).
/// NEVER touches `DISK_ATTRIBUTE_OFFLINE`.
pub struct WinVolumeLocker;

impl VolumeLocker for WinVolumeLocker {
    fn lock_and_dismount_all(
        &mut self,
        volumes: &[LiveVolumeInfo],
    ) -> Result<Box<dyn LockedVolumesToken>, String> {
        let mut locked = Vec::with_capacity(volumes.len());

        for vol in volumes {
            let handle = open_device_raw(
                &vol.device_path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_ATTRIBUTE_NORMAL,
            )
            .map_err(|code| format!("打开卷 {} 失败（Win32 错误码 {code}）", vol.device_path))?;

            let mut lock_ok = false;
            let mut last_err = 0u32;
            for attempt in 0..15u32 {
                let mut returned = 0u32;
                // SAFETY: FSCTL_LOCK_VOLUME takes no buffers.
                let ok = unsafe {
                    DeviceIoControl(
                        handle.raw(),
                        FSCTL_LOCK_VOLUME,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        &mut returned,
                        ptr::null_mut(),
                    )
                };
                if ok != 0 {
                    lock_ok = true;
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
            if !lock_ok {
                return Err(format!(
                    "FSCTL_LOCK_VOLUME({}) 失败（Win32 错误码 {last_err}）",
                    vol.device_path
                ));
            }

            // SAFETY: valid locked volume handle.
            if unsafe { FlushFileBuffers(handle.raw()) } == 0 {
                // SAFETY: immediate call after failure.
                let err = unsafe { GetLastError() };
                // Ensure this handle is unlocked cleanly on drop before returning error.
                locked.push(WinLockedVolume { handle });
                return Err(format!(
                    "FlushFileBuffers({}) 失败（Win32 错误码 {err}）",
                    vol.device_path
                ));
            }

            let mut dismount_ret = 0u32;
            // SAFETY: FSCTL_DISMOUNT_VOLUME takes no buffers.
            if unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_DISMOUNT_VOLUME,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    &mut dismount_ret,
                    ptr::null_mut(),
                )
            } == 0
            {
                // SAFETY: immediate call after failure.
                let err = unsafe { GetLastError() };
                locked.push(WinLockedVolume { handle });
                return Err(format!(
                    "FSCTL_DISMOUNT_VOLUME({}) 失败（Win32 错误码 {err}）",
                    vol.device_path
                ));
            }

            locked.push(WinLockedVolume { handle });
        }

        Ok(Box::new(WinLockedVolumesToken { _locked: locked }))
    }

    fn probe_lock_unlock(&mut self, volumes: &[LiveVolumeInfo]) -> Result<(), String> {
        for vol in volumes {
            let handle = open_device_raw(
                &vol.device_path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_ATTRIBUTE_NORMAL,
            )
            .map_err(|code| format!("探锁打开卷 {} 失败（Win32 错误码 {code}）", vol.device_path))?;

            let mut lock_ok = false;
            let mut last_err = 0u32;
            for attempt in 0..6u32 {
                let mut returned = 0u32;
                // SAFETY: FSCTL_LOCK_VOLUME takes no buffers.
                let ok = unsafe {
                    DeviceIoControl(
                        handle.raw(),
                        FSCTL_LOCK_VOLUME,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        &mut returned,
                        ptr::null_mut(),
                    )
                };
                if ok != 0 {
                    lock_ok = true;
                    break;
                }
                // SAFETY: immediate call after failure.
                last_err = unsafe { GetLastError() };
                if matches!(
                    last_err,
                    ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
                ) && attempt < 5
                {
                    thread::sleep(Duration::from_millis(150));
                    continue;
                }
                break;
            }
            if !lock_ok {
                return Err(format!(
                    "探锁 FSCTL_LOCK_VOLUME({}) 失败（Win32 错误码 {last_err}）",
                    vol.device_path
                ));
            }
            let mut unlock_ret = 0u32;
            // SAFETY: immediate unlock without dismount; handle closes in OwnedHandle::drop.
            unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_UNLOCK_VOLUME,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    &mut unlock_ret,
                    ptr::null_mut(),
                );
            }
        }
        Ok(())
    }
}

pub struct WinRollbackPathResolver;

impl RollbackPathResolver for WinRollbackPathResolver {
    fn resolve_backup_path(
        &self,
        backup_path: &Path,
        target_disk_number: u32,
        affected_volumes: &[LiveVolumeInfo],
    ) -> Result<RollbackPathContext, String> {
        let raw_str = backup_path.to_string_lossy();
        let is_unc = raw_str.starts_with(r"\\?\UNC\")
            || raw_str.starts_with(r"\\") && !raw_str.starts_with(r"\\?\")
            || raw_str.starts_with("//");
        if is_unc {
            return Ok(RollbackPathContext {
                target_disk_number,
                backup_disk_numbers: Vec::new(),
                backup_path_has_reparse_or_symlink: false,
                backup_is_on_online_system_volume: false,
                backup_volume_affected_by_op: false,
                backup_is_remote_or_unc: true,
            });
        }
        if !backup_path.is_absolute() {
            return Err("备份快照路径必须为绝对路径，已拒绝相对路径".to_string());
        }

        let has_reparse = path_contains_symlink_or_reparse(backup_path)?;
        if has_reparse {
            return Ok(RollbackPathContext {
                target_disk_number,
                backup_disk_numbers: Vec::new(),
                backup_path_has_reparse_or_symlink: true,
                backup_is_on_online_system_volume: false,
                backup_volume_affected_by_op: false,
                backup_is_remote_or_unc: false,
            });
        }
        let probe_path = backup_path
            .ancestors()
            .take(64)
            .find(|p| p.exists())
            .ok_or_else(|| format!("备份路径父目录不存在：{}", backup_path.display()))?;

        let wide_probe: Vec<u16> = probe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut mount_buf = [0u16; 1024];
        // SAFETY: wide_probe is NUL-terminated; mount_buf has 1024 writable u16s.
        let got_mount = unsafe {
            GetVolumePathNameW(
                wide_probe.as_ptr(),
                mount_buf.as_mut_ptr(),
                mount_buf.len() as u32,
            )
        };
        if got_mount == 0 {
            return Err(format!(
                "GetVolumePathNameW 无法解析备份路径卷挂载点（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ));
        }
        let mount_root = wide_buf_to_opt_string(&mount_buf)
            .ok_or_else(|| "备份路径卷挂载点为空".to_string())?;
        let mut mount_root_slash = mount_root.clone();
        if !mount_root_slash.ends_with('\\') {
            mount_root_slash.push('\\');
        }
        let wide_root = to_wide_null(&mount_root_slash);
        // SAFETY: wide_root is NUL-terminated.
        let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        if drive_type == DRIVE_REMOTE {
            return Ok(RollbackPathContext {
                target_disk_number,
                backup_disk_numbers: Vec::new(),
                backup_path_has_reparse_or_symlink: has_reparse,
                backup_is_on_online_system_volume: false,
                backup_volume_affected_by_op: false,
                backup_is_remote_or_unc: true,
            });
        }

        let mut guid_buf = [0u16; 128];
        // SAFETY: wide_root is NUL-terminated with trailing backslash.
        let got_guid = unsafe {
            GetVolumeNameForVolumeMountPointW(
                wide_root.as_ptr(),
                guid_buf.as_mut_ptr(),
                guid_buf.len() as u32,
            )
        };
        let backup_vol_guid = if got_guid != 0 {
            wide_buf_to_opt_string(&guid_buf)
        } else {
            None
        };

        let backup_disk_numbers = resolve_physical_disks_for_mount_root(&mount_root_slash);
        if backup_vol_guid.is_none() && backup_disk_numbers.contains(&target_disk_number) {
            return Err("无法解析同盘备份路径所属卷 GUID，Fail-Closed 拒绝执行以防自存快照".to_string());
        }
        let sys_root = system_drive_root_upper();
        let backup_is_on_online_system_volume =
            mount_root_slash.eq_ignore_ascii_case(&sys_root)
                || mount_root_slash.eq_ignore_ascii_case("C:\\");

        let backup_volume_affected_by_op = affected_volumes.iter().any(|v| {
            backup_vol_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(&v.volume_guid_path))
        });

        Ok(RollbackPathContext {
            target_disk_number,
            backup_disk_numbers,
            backup_path_has_reparse_or_symlink: has_reparse,
            backup_is_on_online_system_volume,
            backup_volume_affected_by_op,
            backup_is_remote_or_unc: false,
        })
    }
}

// ============================================================================
// One-Shot Overlapped Named Pipe Client & CLI Entrypoint
// ============================================================================

fn create_manual_reset_event() -> Result<OwnedHandle, u32> {
    // SAFETY: unnamed manual-reset event, initially non-signaled.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    OwnedHandle::from_raw(raw).ok_or_else(|| {
        // SAFETY: immediate call after failure.
        unsafe { GetLastError() }
    })
}

fn wait_overlapped_timeout(
    pipe: HANDLE,
    io_event: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
) -> Result<u32, u32> {
    // SAFETY: io_event is a valid handle owned by caller.
    let wait = unsafe { WaitForSingleObject(io_event, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        let mut transferred = 0u32;
        // SAFETY: io_event signaled; ov still lives on stack.
        if unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 0) } != 0 {
            return Ok(transferred);
        }
        // SAFETY: immediate call after failure.
        return Err(unsafe { GetLastError() });
    }
    // Mandatory CancelIoEx + blocking GetOverlappedResult drain before returning!
    // SAFETY: pipe and ov are valid on this stack frame.
    unsafe {
        CancelIoEx(pipe, ov);
    }
    let mut drained = 0u32;
    // SAFETY: bWait = 1 ensures kernel releases `ov` and caller buffer before stack unwinds.
    if unsafe { GetOverlappedResult(pipe, ov, &mut drained, 1) } != 0 {
        Ok(drained)
    } else if wait == WAIT_TIMEOUT {
        Err(WAIT_TIMEOUT)
    } else {
        // SAFETY: immediate call after failure.
        Err(unsafe { GetLastError() })
    }
}

struct OverlappedClientPipe {
    pipe: OwnedHandle,
    io_event: OwnedHandle,
    timeout_ms: u32,
}

impl Read for OverlappedClientPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: valid manual-reset event.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: OVERLAPPED is POD.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        let mut done = 0u32;
        // SAFETY: overlapped pipe; buf lives until completion or blocking drain.
        let ok = unsafe {
            ReadFile(
                self.pipe.raw(),
                buf.as_mut_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut done,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(done as usize);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
        ) {
            return Ok(0);
        }
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        match wait_overlapped_timeout(self.pipe.raw(), self.io_event.raw(), &ov, self.timeout_ms) {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
            Err(WAIT_TIMEOUT) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DiskOps IPC 读取超时",
            )),
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

impl Write for OverlappedClientPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: valid manual-reset event.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: OVERLAPPED is POD.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        let mut done = 0u32;
        // SAFETY: overlapped pipe; buf lives until completion or blocking drain.
        let ok = unsafe {
            WriteFile(
                self.pipe.raw(),
                buf.as_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut done,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(done as usize);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        match wait_overlapped_timeout(self.pipe.raw(), self.io_event.raw(), &ov, self.timeout_ms) {
            Ok(n) => Ok(n as usize),
            Err(WAIT_TIMEOUT) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DiskOps IPC 写入超时",
            )),
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn connect_client_pipe(pipe_name: &str, timeout: Duration) -> Result<OwnedHandle, u32> {
    let wide = to_wide_null(pipe_name);
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: wide is NUL-terminated; opens existing server named pipe.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if let Some(h) = OwnedHandle::from_raw(raw) {
            return Ok(h);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if Instant::now() >= deadline {
            return Err(err);
        }
        if err == ERROR_PIPE_BUSY {
            // SAFETY: brief wait for server pipe instance.
            unsafe {
                WaitNamedPipeW(wide.as_ptr(), 200);
            }
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    }
}

struct CliArgs {
    parent_pid: u32,
    pipe_name: String,
    session_nonce: String,
}

fn parse_cli_args(args: &[OsString]) -> Option<CliArgs> {
    if args.len() != 6 {
        return None;
    }
    let mut parent_pid: Option<u32> = None;
    let mut pipe_name: Option<String> = None;
    let mut session_nonce: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].to_string_lossy();
        let val = args[i + 1].to_string_lossy().into_owned();
        match key.as_ref() {
            "--parent-pid" => parent_pid = val.parse::<u32>().ok(),
            "--pipe" => pipe_name = Some(val),
            "--nonce" => session_nonce = Some(val),
            _ => return None,
        }
        i += 2;
    }

    let parent_pid = parent_pid.filter(|&p| p > 0)?;
    let pipe_name = pipe_name?;
    let session_nonce = session_nonce?;
    if !is_valid_diskops_pipe_name(&pipe_name, parent_pid)
        || !is_valid_session_nonce(&session_nonce)
    {
        return None;
    }
    Some(CliArgs {
        parent_pid,
        pipe_name,
        session_nonce,
    })
}

// ============================================================================
// Win32 Online Volume Resize Backend (Stage 3A — Zero DISK_ATTRIBUTE_OFFLINE)
// ============================================================================

const SHRINK_PREPARE: u32 = 1;
const SHRINK_COMMIT: u32 = 2;
const SHRINK_ABORT: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ShrinkVolumeInformation {
    shrink_request_type: u32,
    _pad: u32,
    flags: u64,
    new_number_of_sectors: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MoveFileData {
    file_handle: HANDLE,
    starting_vcn: i64,
    starting_lcn: i64,
    cluster_count: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct StartingVcnInput {
    starting_vcn: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct DiskGrowPartition {
    partition_number: u32,
    _pad: u32,
    bytes_to_grow: i64,
}

struct WinOnlineVolumeHandle {
    handle: OwnedHandle,
    volume_guid_path: String,
}

impl OnlineVolumeHandle for WinOnlineVolumeHandle {
    fn volume_guid_path(&self) -> &str {
        &self.volume_guid_path
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

fn downcast_win_vol(vol: &mut dyn OnlineVolumeHandle) -> Result<&mut WinOnlineVolumeHandle, BackendIoError> {
    vol.as_any_mut()
        .downcast_mut::<WinOnlineVolumeHandle>()
        .ok_or_else(|| BackendIoError::new(None, "内部错误：在线卷句柄类型不匹配"))
}

struct WinVolumeResizeBackend {
    disk_handle: OwnedHandle,
}

impl WinVolumeResizeBackend {
    fn open_file_for_defrag(volume_guid_path: &str, rel_path: &str) -> Result<OwnedHandle, BackendIoError> {
        let cleaned = rel_path.trim_start_matches(['\\', '/']);
        if cleaned.is_empty() || cleaned.split(['\\', '/']).any(|seg| seg == "..") || cleaned.contains('\0') {
            return Err(BackendIoError::new(None, format!("非法尾区文件路径：{rel_path}")));
        }
        let mut full = volume_guid_path.to_string();
        if !full.ends_with('\\') {
            full.push('\\');
        }
        full.push_str(cleaned);
        let wide = to_wide_null(&full);
        // SAFETY: Minimal read-attributes handle with full sharing; never requests GENERIC_WRITE
        // and never follows reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        OwnedHandle::from_raw(raw).ok_or_else(|| {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            BackendIoError::new(Some(code), format!("打开文件句柄失败：{rel_path}"))
        })
    }

    fn send_shrink_ioctl(
        vol_handle: HANDLE,
        req_type: u32,
        new_number_of_sectors: i64,
    ) -> Result<(), BackendIoError> {
        let info = ShrinkVolumeInformation {
            shrink_request_type: req_type,
            _pad: 0,
            flags: 0,
            new_number_of_sectors,
        };
        let mut returned = 0u32;
        // SAFETY: info matches SHRINK_VOLUME_INFORMATION layout (24 bytes).
        let ok = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_SHRINK_VOLUME,
                (&info as *const ShrinkVolumeInformation).cast::<c_void>(),
                size_of::<ShrinkVolumeInformation>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                format!("FSCTL_SHRINK_VOLUME(type={req_type}, sectors={new_number_of_sectors}) 失败"),
            ))
        } else {
            Ok(())
        }
    }
}

impl VolumeResizeBackend for WinVolumeResizeBackend {
    fn open_volume_online(
        &mut self,
        volume: &LiveVolumeInfo,
    ) -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError> {
        let wide = to_wide_null(&volume.device_path);
        // SAFETY: Online shared RW volume handle (NO FSCTL_LOCK_VOLUME, NO dismount).
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            BackendIoError::new(Some(code), format!("联机打开卷 {} 失败", volume.device_path))
        })?;
        Ok(Box::new(WinOnlineVolumeHandle {
            handle,
            volume_guid_path: volume.volume_guid_path.clone(),
        }))
    }

    fn get_ntfs_volume_data(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
    ) -> Result<NtfsVolumeGeometry, BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let mut data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        // SAFETY: data buffer matches NTFS_VOLUME_DATA_BUFFER size (96 bytes).
        let ok = unsafe {
            DeviceIoControl(
                win_vol.handle.raw(),
                FSCTL_GET_NTFS_VOLUME_DATA,
                ptr::null(),
                0,
                (&mut data as *mut NTFS_VOLUME_DATA_BUFFER).cast::<c_void>(),
                size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            return Err(BackendIoError::new(
                Some(code),
                "FSCTL_GET_NTFS_VOLUME_DATA 失败",
            ));
        }
        Ok(NtfsVolumeGeometry {
            number_sectors: u64::try_from(data.NumberSectors).unwrap_or(0),
            total_clusters: u64::try_from(data.TotalClusters).unwrap_or(0),
            free_clusters: u64::try_from(data.FreeClusters).unwrap_or(0),
            bytes_per_sector: data.BytesPerSector,
            bytes_per_cluster: data.BytesPerCluster,
        })
    }

    fn get_volume_bitmap_window(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        start_lcn: u64,
        max_window_bytes: usize,
    ) -> Result<BitmapWindow, BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let start_i64 = i64::try_from(start_lcn)
            .map_err(|_| BackendIoError::new(None, "start_lcn 超出 i64 范围"))?;
        let cap = 16usize
            .checked_add(max_window_bytes)
            .ok_or_else(|| BackendIoError::new(None, "bitmap window 长度溢出"))?;
        let mut out = vec![0u8; cap];
        let mut returned = 0u32;
        // SAFETY: input is 8-byte StartingLcn; output is bounded 16 + max_window_bytes.
        let ok = unsafe {
            DeviceIoControl(
                win_vol.handle.raw(),
                FSCTL_GET_VOLUME_BITMAP,
                (&start_i64 as *const i64).cast::<c_void>(),
                size_of::<i64>() as u32,
                out.as_mut_ptr().cast::<c_void>(),
                out.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            if code != ERROR_MORE_DATA {
                return Err(BackendIoError::new(
                    Some(code),
                    "FSCTL_GET_VOLUME_BITMAP 失败",
                ));
            }
        }
        let valid_len = (returned as usize).min(out.len());
        if valid_len < 16 {
            return Err(BackendIoError::new(None, "FSCTL_GET_VOLUME_BITMAP 返回头不足 16 字节"));
        }
        let actual_start = u64::try_from(i64::from_le_bytes(out[0..8].try_into().unwrap())).unwrap_or(0);
        let remaining_clusters = u64::try_from(i64::from_le_bytes(out[8..16].try_into().unwrap())).unwrap_or(0);
        let bytes = out[16..valid_len].to_vec();
        let max_bits = (bytes.len() as u64).saturating_mul(8);
        let valid_bits = remaining_clusters.min(max_bits);
        Ok(BitmapWindow {
            starting_lcn: actual_start,
            valid_bits,
            bytes,
        })
    }

    fn lookup_streams_from_clusters(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        lcns: &[u64],
    ) -> Result<Vec<StreamClusterMatch>, BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let batch: Vec<i64> = lcns
            .iter()
            .take(MAX_LCN_LOOKUP_BATCH)
            .filter_map(|&l| i64::try_from(l).ok())
            .collect();
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let in_len = 8usize + batch.len() * 8;
        let mut in_buf = vec![0u8; in_len];
        in_buf[0..4].copy_from_slice(&0u32.to_le_bytes());
        in_buf[4..8].copy_from_slice(&(batch.len() as u32).to_le_bytes());
        for (i, &c) in batch.iter().enumerate() {
            let off = 8 + i * 8;
            in_buf[off..off + 8].copy_from_slice(&c.to_le_bytes());
        }

        let mut out_cap = 64 * 1024usize;
        loop {
            let mut out_buf = vec![0u8; out_cap];
            let mut returned = 0u32;
            // SAFETY: input & output buffers match exact lengths.
            let ok = unsafe {
                DeviceIoControl(
                    win_vol.handle.raw(),
                    FSCTL_LOOKUP_STREAM_FROM_CLUSTER,
                    in_buf.as_ptr().cast::<c_void>(),
                    in_buf.len() as u32,
                    out_buf.as_mut_ptr().cast::<c_void>(),
                    out_buf.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                let valid = (returned as usize).min(out_buf.len());
                let (entries, _) = parse_lookup_stream_output(&out_buf[..valid]);
                return Ok(entries);
            }
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            if code == ERROR_MORE_DATA || code == ERROR_INSUFFICIENT_BUFFER {
                let (_, req) = parse_lookup_stream_output(&out_buf);
                let next_cap = (req as usize)
                    .max(out_cap.saturating_mul(2))
                    .min(MAX_LOOKUP_OUTPUT_BYTES);
                if next_cap > out_cap {
                    out_cap = next_cap;
                    continue;
                }
            }
            return Err(BackendIoError::new(
                Some(code),
                "FSCTL_LOOKUP_STREAM_FROM_CLUSTER 失败",
            ));
        }
    }

    fn get_file_extents(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
    ) -> Result<Vec<FileClusterExtent>, BackendIoError> {
        let fh = Self::open_file_for_defrag(vol.volume_guid_path(), rel_path)?;
        let mut cur_start_vcn = StartingVcnInput { starting_vcn: 0 };
        let mut extents = Vec::new();
        let mut out = vec![0u8; 64 * 1024];

        for _ in 0..256 {
            let mut returned = 0u32;
            // SAFETY: input is 8-byte StartingVcnInput; output is 64 KiB buffer.
            let ok = unsafe {
                DeviceIoControl(
                    fh.raw(),
                    FSCTL_GET_RETRIEVAL_POINTERS,
                    (&cur_start_vcn as *const StartingVcnInput).cast::<c_void>(),
                    size_of::<StartingVcnInput>() as u32,
                    out.as_mut_ptr().cast::<c_void>(),
                    out.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            let more = if ok == 0 {
                // SAFETY: immediate call after failure.
                let code = unsafe { GetLastError() };
                if code == ERROR_HANDLE_EOF {
                    break;
                }
                if code != ERROR_MORE_DATA {
                    return Err(BackendIoError::new(
                        Some(code),
                        format!("FSCTL_GET_RETRIEVAL_POINTERS 失败：{rel_path}"),
                    ));
                }
                true
            } else {
                false
            };

            let valid = (returned as usize).min(out.len());
            if valid < 16 {
                break;
            }
            let count = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
            let mut cur_vcn = i64::from_le_bytes(out[8..16].try_into().unwrap());
            for i in 0..count {
                let off = 16 + i * 16;
                if off + 16 > valid {
                    break;
                }
                let next_vcn = i64::from_le_bytes(out[off..off + 8].try_into().unwrap());
                let lcn = i64::from_le_bytes(out[off + 8..off + 16].try_into().unwrap());
                let delta = next_vcn.saturating_sub(cur_vcn);
                if lcn >= 0 && cur_vcn >= 0 && delta > 0 {
                    extents.push(FileClusterExtent {
                        vcn: cur_vcn as u64,
                        lcn: lcn as u64,
                        cluster_count: delta as u64,
                    });
                }
                cur_vcn = next_vcn;
            }
            if !more || cur_vcn <= cur_start_vcn.starting_vcn {
                break;
            }
            cur_start_vcn.starting_vcn = cur_vcn;
        }

        Ok(extents)
    }

    fn move_file_clusters(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
        starting_vcn: u64,
        target_lcn: u64,
        cluster_count: u32,
    ) -> Result<(), BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let fh = Self::open_file_for_defrag(&win_vol.volume_guid_path, rel_path)?;
        let data = MoveFileData {
            file_handle: fh.raw(),
            starting_vcn: i64::try_from(starting_vcn)
                .map_err(|_| BackendIoError::new(None, "starting_vcn 溢出"))?,
            starting_lcn: i64::try_from(target_lcn)
                .map_err(|_| BackendIoError::new(None, "target_lcn 溢出"))?,
            cluster_count,
            _pad: 0,
        };
        let mut returned = 0u32;
        // SAFETY: fh stays alive across synchronous DeviceIoControl; data matches x64 MOVE_FILE_DATA.
        let ok = unsafe {
            DeviceIoControl(
                win_vol.handle.raw(),
                FSCTL_MOVE_FILE,
                (&data as *const MoveFileData).cast::<c_void>(),
                size_of::<MoveFileData>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                format!("FSCTL_MOVE_FILE 失败：{rel_path} (vcn={starting_vcn}, lcn={target_lcn}, n={cluster_count})"),
            ))
        } else {
            Ok(())
        }
    }

    fn shrink_prepare(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let sectors_i64 = i64::try_from(new_number_of_sectors)
            .map_err(|_| BackendIoError::new(None, "new_number_of_sectors 溢出"))?;
        Self::send_shrink_ioctl(win_vol.handle.raw(), SHRINK_PREPARE, sectors_i64)
    }

    fn shrink_commit(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        Self::send_shrink_ioctl(win_vol.handle.raw(), SHRINK_COMMIT, 0)
    }

    fn shrink_abort(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        Self::send_shrink_ioctl(win_vol.handle.raw(), SHRINK_ABORT, 0)
    }

    fn extend_volume(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        let win_vol = downcast_win_vol(vol)?;
        let sectors_i64 = i64::try_from(new_number_of_sectors)
            .map_err(|_| BackendIoError::new(None, "new_number_of_sectors 溢出"))?;
        let mut returned = 0u32;
        // SAFETY: input is 8-byte LONGLONG new sector count.
        let ok = unsafe {
            DeviceIoControl(
                win_vol.handle.raw(),
                FSCTL_EXTEND_VOLUME,
                (&sectors_i64 as *const i64).cast::<c_void>(),
                size_of::<i64>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                format!("FSCTL_EXTEND_VOLUME(sectors={sectors_i64}) 失败"),
            ))
        } else {
            Ok(())
        }
    }

    fn grow_partition(
        &mut self,
        partition_number: u32,
        bytes_to_grow: i64,
    ) -> Result<(), BackendIoError> {
        let param = DiskGrowPartition {
            partition_number,
            _pad: 0,
            bytes_to_grow,
        };
        let mut returned = 0u32;
        // SAFETY: param matches DISK_GROW_PARTITION layout (16 bytes).
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_GROW_PARTITION,
                (&param as *const DiskGrowPartition).cast::<c_void>(),
                size_of::<DiskGrowPartition>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                format!("IOCTL_DISK_GROW_PARTITION(#{partition_number}, {bytes_to_grow}) 失败"),
            ))
        } else {
            Ok(())
        }
    }

    fn set_partition_length_legacy_raw_layout(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_partition_length: u64,
    ) -> Result<(), BackendIoError> {
        const HEADER_SIZE: usize = 48;
        const ENTRY_SIZE: usize = 144;
        let mut raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        if raw.len() < HEADER_SIZE {
            return Err(BackendIoError::new(None, "原始布局缓冲不足 48 字节"));
        }
        let part_count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let max_fit = (raw.len() - HEADER_SIZE) / ENTRY_SIZE;
        let count = part_count.min(max_fit);

        let mut target_slot: Option<usize> = None;
        for i in 0..count {
            let base = HEADER_SIZE + i * ENTRY_SIZE;
            raw[base + 28] = 0; // Clear RewritePartition on ALL slots first.
            let pnum = u32::from_le_bytes(raw[base + 24..base + 28].try_into().unwrap());
            let start = i64::from_le_bytes(raw[base + 8..base + 16].try_into().unwrap());
            let len = i64::from_le_bytes(raw[base + 16..base + 24].try_into().unwrap());
            if pnum == partition_number && len > 0 && start > 0 {
                if start as u64 != expected_starting_offset
                    || len as u64 != expected_partition_length
                {
                    return Err(BackendIoError::new(
                        None,
                        "SET_DRIVE_LAYOUT_EX 前复核检测到目标分区偏移/长度漂移",
                    ));
                }
                target_slot = Some(i);
            }
        }
        let Some(slot) = target_slot else {
            return Err(BackendIoError::new(
                None,
                format!("SET_DRIVE_LAYOUT_EX 未找到目标分区 #{partition_number}"),
            ));
        };
        let new_len_i64 = i64::try_from(new_partition_length)
            .map_err(|_| BackendIoError::new(None, "new_partition_length 溢出"))?;
        let base = HEADER_SIZE + slot * ENTRY_SIZE;
        raw[base + 16..base + 24].copy_from_slice(&new_len_i64.to_le_bytes());
        raw[base + 28] = 1; // RewritePartition = TRUE on target slot ONLY.

        let mut returned = 0u32;
        // SAFETY: raw buffer preserves all untouched slots verbatim with exact layout length.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                raw.as_ptr().cast::<c_void>(),
                raw.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX 失败",
            ))
        } else {
            Ok(())
        }
    }

    fn query_partition_length(&mut self, partition_number: u32) -> Result<u64, BackendIoError> {
        let raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        let summary = parse_layout_summary(&raw).map_err(|m| BackendIoError::new(None, m))?;
        summary
            .partitions
            .into_iter()
            .find(|p| p.partition_number == partition_number)
            .map(|p| p.partition_length)
            .ok_or_else(|| {
                BackendIoError::new(None, format!("未在刷新后布局中找到分区 #{partition_number}"))
            })
    }
}

fn enumerate_disk_volumes_basic(
    target_disk_number: u32,
) -> Result<(Vec<LiveVolumeInfo>, Vec<String>), String> {
    let sys_root = system_drive_root_upper();
    let mut buf = [0u16; 260];
    // SAFETY: buf holds 260 writable u16s.
    let find_raw = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    let Some(_find_guard) = (!find_raw.is_null() && find_raw != INVALID_HANDLE_VALUE)
        .then_some(OwnedVolumeFindHandle(find_raw))
    else {
        return Err(format!(
            "FindFirstVolumeW 失败（Win32 错误码 {}）",
            // SAFETY: immediate call after failure.
            unsafe { GetLastError() }
        ));
    };

    let mut volumes = Vec::new();
    let mut probe_failures = Vec::new();
    loop {
        if let Some(vol_guid_path) = wide_buf_to_opt_string(&buf) {
            if !is_non_local_disk_drive_type(&vol_guid_path) {
                let device_path = vol_guid_path.trim_end_matches('\\').to_string();
                match open_device_raw(&device_path, 0, FILE_ATTRIBUTE_NORMAL) {
                    Ok(h) => match query_volume_disk_extents(h.raw()) {
                        Ok(extents) => {
                            let extent_count = extents.len() as u32;
                            for (disk_num, start_off, ext_len) in extents {
                                if disk_num == target_disk_number {
                                    let mount_points = query_volume_mount_points(&vol_guid_path);
                                    let filesystem = query_volume_filesystem(&vol_guid_path);
                                    let is_system_volume = mount_points.iter().any(|mp| {
                                        let up = mp.trim().to_ascii_uppercase();
                                        up == "C:\\" || up == "C:" || up == sys_root
                                    });
                                    volumes.push(LiveVolumeInfo {
                                        volume_guid_path: vol_guid_path.clone(),
                                        device_path: device_path.clone(),
                                        starting_offset: start_off,
                                        extent_length: ext_len,
                                        extent_count,
                                        filesystem,
                                        mount_points,
                                        is_system_volume,
                                        bitlocker_probe: BitLockerProbeStatus::Unknown,
                                        bitlocker_diag: None,
                                    });
                                    break;
                                }
                            }
                        }
                        Err(code) => {
                            if !is_benign_non_disk_volume_error(code) {
                                probe_failures.push(format!(
                                    "查询卷 {vol_guid_path} 盘区失败（Win32 错误码 {code}）"
                                ));
                            }
                        }
                    },
                    Err(code) => {
                        if !is_benign_non_disk_volume_error(code) {
                            probe_failures.push(format!(
                                "打开卷 {vol_guid_path} 失败（Win32 错误码 {code}）"
                            ));
                        }
                    }
                }
            }
        }
        buf.fill(0);
        // SAFETY: find_raw valid until _find_guard drops.
        if unsafe { FindNextVolumeW(find_raw, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(format!("FindNextVolumeW 失败（Win32 错误码 {err}）"));
        }
    }
    volumes.sort_by_key(|v| (v.starting_offset, v.device_path.clone()));
    Ok((volumes, probe_failures))
}

struct WinPartitionShiftBackend {
    disk_handle: OwnedHandle,
}

impl PartitionShiftBackend for WinPartitionShiftBackend {
    fn update_partition_starting_offset(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_starting_offset: u64,
        new_hidden_sectors: u32,
    ) -> Result<PartitionTableUpdateOutcome, BackendIoError> {
        const HEADER_SIZE: usize = 48;
        const ENTRY_SIZE: usize = 144;
        let mut raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        if raw.len() < HEADER_SIZE {
            return Err(BackendIoError::new(None, "原始布局缓冲不足 48 字节"));
        }
        let part_count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let max_fit = (raw.len() - HEADER_SIZE) / ENTRY_SIZE;
        let count = part_count.min(max_fit);

        let mut target_slot: Option<(usize, u32, bool)> = None;
        for i in 0..count {
            let base = HEADER_SIZE + i * ENTRY_SIZE;
            raw[base + 28] = 0; // Clear RewritePartition on ALL slots first.
            let entry_style = u32::from_le_bytes(raw[base..base + 4].try_into().unwrap());
            let start = i64::from_le_bytes(raw[base + 8..base + 16].try_into().unwrap());
            let len = i64::from_le_bytes(raw[base + 16..base + 24].try_into().unwrap());
            let pnum = u32::from_le_bytes(raw[base + 24..base + 28].try_into().unwrap());
            if pnum == partition_number && len > 0 && start > 0 {
                let start_u64 = start as u64;
                let len_u64 = len as u64;
                if len_u64 != expected_partition_length {
                    return Err(BackendIoError::new(
                        None,
                        format!(
                            "SET_DRIVE_LAYOUT_EX 前复核检测到分区长度漂移（实时 {len_u64} != 预期 {expected_partition_length}）"
                        ),
                    ));
                }
                if start_u64 == new_starting_offset {
                    target_slot = Some((i, entry_style, true));
                } else if start_u64 == expected_starting_offset {
                    target_slot = Some((i, entry_style, false));
                } else {
                    return Err(BackendIoError::new(
                        None,
                        format!(
                            "SET_DRIVE_LAYOUT_EX 前复核检测到起始偏移漂移（实时 0x{start_u64:X}）"
                        ),
                    ));
                }
            }
        }
        let Some((slot, entry_style, already_at_target)) = target_slot else {
            return Err(BackendIoError::new(
                None,
                format!("SET_DRIVE_LAYOUT_EX 未找到目标分区 #{partition_number}"),
            ));
        };
        if already_at_target {
            return Ok(PartitionTableUpdateOutcome::AlreadyAtTarget);
        }

        let new_start_i64 = i64::try_from(new_starting_offset)
            .map_err(|_| BackendIoError::new(None, "new_starting_offset 溢出"))?;
        let base = HEADER_SIZE + slot * ENTRY_SIZE;
        raw[base + 8..base + 16].copy_from_slice(&new_start_i64.to_le_bytes());
        raw[base + 28] = 1; // RewritePartition = TRUE on target slot ONLY.
        // MBR: sync HiddenSectors at PARTITION_INFORMATION_EX offset 32 + 4 = 36.
        // GPT: preserve PartitionType, PartitionId, Attributes, and Name bytes verbatim!
        if entry_style == 0 {
            raw[base + 36..base + 40].copy_from_slice(&new_hidden_sectors.to_le_bytes());
        }

        let mut returned = 0u32;
        // SAFETY: raw buffer preserves every untouched slot verbatim with exact layout length.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                raw.as_ptr().cast::<c_void>(),
                raw.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX(右移更新偏移) 失败",
            ))
        } else {
            Ok(PartitionTableUpdateOutcome::Updated)
        }
    }

    fn find_volume_at_offset(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        let (vols, probe_failures) = enumerate_disk_volumes_basic(disk_number)
            .map_err(|m| BackendIoError::new(None, m))?;
        if let Some(v) = vols.into_iter().find(|v| {
            v.starting_offset == starting_offset && v.extent_length == partition_length
        }) {
            return Ok(Some(v));
        }
        if !probe_failures.is_empty() {
            return Err(BackendIoError::new(
                None,
                format!(
                    "未能定位偏移 0x{starting_offset:X} 的目标卷，且卷枚举存在 {} 个失败（示例：{}）",
                    probe_failures.len(),
                    probe_failures[0]
                ),
            ));
        }
        Ok(None)
    }

    fn restore_mount_point(
        &mut self,
        volume_guid_path: &str,
        mount_point: &str,
        previous_volume_guid_path: Option<&str>,
    ) -> Result<(), BackendIoError> {
        let mut mp = mount_point.trim().to_string();
        if !mp.ends_with('\\') {
            mp.push('\\');
        }
        let mut vguid = volume_guid_path.trim().to_string();
        if !vguid.ends_with('\\') {
            vguid.push('\\');
        }
        let mp_w = to_wide_null(&mp);
        let vg_w = to_wide_null(&vguid);

        // SAFETY: both strings are NUL-terminated UTF-16 paths with trailing backslashes.
        if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) } != 0 {
            return Ok(());
        }
        // SAFETY: immediate call after failure.
        let mut last_err = unsafe { GetLastError() };

        // On MBR/GPT conversion or shift, changing style/StartingOffset generates a new Volume GUID
        // while leaving the old drive letter bound to the stale dead GUID or assigning a conflicting
        // temporary letter to the new GUID. Clean only verified stale/conflicting bindings.
        if let Some(prev_guid) = previous_volume_guid_path {
            let mut cur_buf = [0u16; 128];
            // SAFETY: mp_w is NUL-terminated; cur_buf has 128 writable u16s.
            let got = unsafe {
                GetVolumeNameForVolumeMountPointW(
                    mp_w.as_ptr(),
                    cur_buf.as_mut_ptr(),
                    cur_buf.len() as u32,
                )
            };
            let stale_matches = got != 0
                && wide_buf_to_opt_string(&cur_buf).is_some_and(|cur| {
                    normalize_volume_device_id(&cur) == normalize_volume_device_id(prev_guid)
                });
            if stale_matches {
                // SAFETY: mp_w is NUL-terminated and verified to hold only the stale previous GUID.
                let _ = unsafe { DeleteVolumeMountPointW(mp_w.as_ptr()) };
                // SAFETY: retry SetVolumeMountPointW after removing stale binding.
                if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) } != 0 {
                    return Ok(());
                }
                // SAFETY: immediate call after failure.
                last_err = unsafe { GetLastError() };
            }
        }

        // If target is a drive-letter root and this volume already holds a different auto-assigned
        // drive letter, remove that temporary drive letter and retry.
        let is_drive_letter_root = {
            let b = mp.as_bytes();
            b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        };
        if is_drive_letter_root {
            let existing_mps = query_volume_mount_points(&vguid);
            let mut removed_temp = false;
            for existing in existing_mps {
                let eb = existing.trim().as_bytes();
                let existing_is_drive =
                    eb.len() == 3 && eb[0].is_ascii_alphabetic() && eb[1] == b':' && eb[2] == b'\\';
                if existing_is_drive && !existing.trim().eq_ignore_ascii_case(mp.trim()) {
                    let ex_w = to_wide_null(existing.trim());
                    // SAFETY: ex_w is NUL-terminated drive letter belonging to `vguid`.
                    if unsafe { DeleteVolumeMountPointW(ex_w.as_ptr()) } != 0 {
                        removed_temp = true;
                    }
                }
            }
            if removed_temp {
                // SAFETY: retry SetVolumeMountPointW after clearing temporary auto-assigned letter.
                if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) } != 0 {
                    return Ok(());
                }
                // SAFETY: immediate call after failure.
                let retry_err = unsafe { GetLastError() };
                return Err(BackendIoError::new(
                    Some(retry_err),
                    format!("清理临时盘符后 SetVolumeMountPointW({mp}, {vguid}) 仍失败"),
                ));
            }
        }

        Err(BackendIoError::new(
            Some(last_err),
            format!("SetVolumeMountPointW({mp}, {vguid}) 失败"),
        ))
    }

    fn remove_mount_point_if_bound(
        &mut self,
        expected_volume_guid_path: &str,
        mount_point: &str,
    ) -> Result<(), BackendIoError> {
        let mut mp = mount_point.trim().to_string();
        if !mp.ends_with('\\') {
            mp.push('\\');
        }
        let mp_w = to_wide_null(&mp);
        let mut cur_buf = [0u16; 128];
        // SAFETY: mp_w is NUL-terminated; cur_buf holds 128 writable u16s.
        let got = unsafe {
            GetVolumeNameForVolumeMountPointW(
                mp_w.as_ptr(),
                cur_buf.as_mut_ptr(),
                cur_buf.len() as u32,
            )
        };
        if got == 0 {
            return Ok(());
        }
        let matches = wide_buf_to_opt_string(&cur_buf).is_some_and(|cur| {
            normalize_volume_device_id(&cur)
                == normalize_volume_device_id(expected_volume_guid_path)
        });
        if matches {
            // SAFETY: verified `mp` currently binds strictly to `expected_volume_guid_path`.
            if unsafe { DeleteVolumeMountPointW(mp_w.as_ptr()) } == 0 {
                // SAFETY: immediate call after failure.
                let err = unsafe { GetLastError() };
                return Err(BackendIoError::new(
                    Some(err),
                    format!("DeleteVolumeMountPointW({mp}) 失败"),
                ));
            }
        }
        Ok(())
    }

    fn sleep_ms(&self, ms: u64) {
        thread::sleep(Duration::from_millis(ms));
    }
}

struct WinVolumePropertyBackend {
    disk_handle: OwnedHandle,
}

impl VolumePropertyBackend for WinVolumePropertyBackend {
    fn set_volume_label(
        &mut self,
        volume_guid_path: &str,
        new_label: &str,
    ) -> Result<(), BackendIoError> {
        let root = if volume_guid_path.ends_with('\\') {
            volume_guid_path.to_string()
        } else {
            format!("{volume_guid_path}\\")
        };
        if is_non_local_disk_drive_type(&root) {
            return Err(BackendIoError::new(
                None,
                format!("拒绝修改非本地卷（网络/光驱/RAM 盘）卷标：{root}"),
            ));
        }
        let root_w = to_wide_null(&root);
        let label_w = to_wide_null(new_label);
        // SAFETY: both strings are NUL-terminated UTF-16.
        // Step A0 real-hardware rule: `SetVolumeLabelW` does NOT clear stale `LastError` on
        // success (observed `Ok=true` with `GetLastError() == 234`). ALWAYS check `ok != 0`
        // FIRST and read `GetLastError()` strictly on failure (`ok == 0`).
        let ok = unsafe { SetVolumeLabelW(root_w.as_ptr(), label_w.as_ptr()) };
        if ok != 0 {
            return Ok(());
        }
        // SAFETY: immediate call strictly after SetVolumeLabelW returned 0 (failure).
        let code = unsafe { GetLastError() };
        Err(BackendIoError::new(
            Some(code),
            format!("SetVolumeLabelW({root}) 失败"),
        ))
    }

    fn delete_mount_point(
        &mut self,
        mount_point: &str,
        expected_volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        let mut mp = mount_point.trim().to_string();
        if !mp.ends_with('\\') {
            mp.push('\\');
        }
        let mp_w = to_wide_null(&mp);
        let mut cur_buf = [0u16; 128];
        // SAFETY: mp_w is NUL-terminated; cur_buf holds 128 writable u16s.
        let got = unsafe {
            GetVolumeNameForVolumeMountPointW(
                mp_w.as_ptr(),
                cur_buf.as_mut_ptr(),
                cur_buf.len() as u32,
            )
        };
        if got == 0 {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            return Err(BackendIoError::new(
                Some(err),
                format!("校验挂载点归属 GetVolumeNameForVolumeMountPointW({mp}) 失败"),
            ));
        }
        let matches = wide_buf_to_opt_string(&cur_buf).is_some_and(|cur| {
            normalize_volume_device_id(&cur)
                == normalize_volume_device_id(expected_volume_guid_path)
        });
        if !matches {
            return Err(BackendIoError::new(
                None,
                format!("挂载点 {mp} 当前不属于目标卷 {expected_volume_guid_path}，已拒绝卸载"),
            ));
        }
        // SAFETY: verified `mp` currently binds strictly to `expected_volume_guid_path`.
        let ok = unsafe { DeleteVolumeMountPointW(mp_w.as_ptr()) };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: immediate call strictly after failure.
            let err = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(err),
                format!("DeleteVolumeMountPointW({mp}) 失败"),
            ))
        }
    }

    fn set_mount_point(
        &mut self,
        mount_point: &str,
        volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        let mut mp = mount_point.trim().to_string();
        if !mp.ends_with('\\') {
            mp.push('\\');
        }
        let mut vguid = volume_guid_path.trim().to_string();
        if !vguid.ends_with('\\') {
            vguid.push('\\');
        }
        let mp_w = to_wide_null(&mp);
        let vg_w = to_wide_null(&vguid);
        // SAFETY: both strings are NUL-terminated UTF-16 paths with trailing backslashes.
        let ok = unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: immediate call strictly after failure.
            let err = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(err),
                format!("SetVolumeMountPointW({mp}, {vguid}) 失败"),
            ))
        }
    }

    fn query_admin_occupied_letters(&mut self) -> Result<Vec<String>, BackendIoError> {
        Ok(query_volume_drive_letters_bitmask())
    }

    fn set_gpt_partition_no_drive_letter(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        hidden: bool,
    ) -> Result<u64, BackendIoError> {
        let mut raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        const HEADER_SIZE: usize = 48;
        const ENTRY_SIZE: usize = 144;
        if raw.len() < HEADER_SIZE {
            return Err(BackendIoError::new(None, "DRIVE_LAYOUT_INFORMATION_EX 缓冲区过短"));
        }
        let layout_style = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if layout_style == 0 {
            return Err(BackendIoError::new(
                None,
                "MBR 分区表不支持 GPT NO_DRIVE_LETTER 隐藏属性位切换",
            ));
        }
        if layout_style != 1 {
            return Err(BackendIoError::new(
                None,
                format!("不支持的分区表样式码：{layout_style}"),
            ));
        }
        let part_count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let max_fit = (raw.len() - HEADER_SIZE) / ENTRY_SIZE;
        if part_count > max_fit {
            return Err(BackendIoError::new(
                None,
                "DRIVE_LAYOUT_INFORMATION_EX 分区项数量超出缓冲区上限",
            ));
        }

        // Zero RewritePartition on every slot first so only the target slot is rewritten.
        let mut target_info: Option<(usize, u64)> = None;
        for i in 0..part_count {
            let base = HEADER_SIZE + i * ENTRY_SIZE;
            raw[base + 28] = 0;
            let entry_style = u32::from_le_bytes(raw[base..base + 4].try_into().unwrap());
            let start_off = i64::from_le_bytes(raw[base + 8..base + 16].try_into().unwrap());
            let part_len = i64::from_le_bytes(raw[base + 16..base + 24].try_into().unwrap());
            let part_num = u32::from_le_bytes(raw[base + 24..base + 28].try_into().unwrap());
            if entry_style == 1
                && part_num == partition_number
                && start_off >= 0
                && part_len >= 0
                && (start_off as u64) == expected_starting_offset
                && (part_len as u64) == expected_partition_length
            {
                let t1 = u32::from_le_bytes(raw[base + 32..base + 36].try_into().unwrap());
                let t2 = u16::from_le_bytes(raw[base + 36..base + 38].try_into().unwrap());
                let t3 = u16::from_le_bytes(raw[base + 38..base + 40].try_into().unwrap());
                let t4: [u8; 8] = raw[base + 40..base + 48].try_into().unwrap();
                let attrs = u64::from_le_bytes(raw[base + 64..base + 72].try_into().unwrap());
                let type_guid = format!(
                    "{t1:08x}-{t2:04x}-{t3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    t4[0], t4[1], t4[2], t4[3], t4[4], t4[5], t4[6], t4[7]
                );
                let part_info = LivePartitionInfo {
                    partition_number: part_num,
                    starting_offset: start_off as u64,
                    partition_length: part_len as u64,
                    style: PartitionStyle::Gpt,
                    mbr_type: None,
                    gpt_type_guid: Some(type_guid),
                    is_mbr_logical: false,
                    is_mbr_extended_container: false,
                    is_mbr_ebr_link: false,
                    is_mbr_boot_active: false,
                    gpt_attributes: attrs,
                };
                let new_attrs = compute_gpt_hidden_attributes(&part_info, hidden)
                    .map_err(|e| BackendIoError::new(None, e.to_string()))?;
                target_info = Some((base, new_attrs));
            }
        }

        let Some((base, new_attrs)) = target_info else {
            return Err(BackendIoError::new(
                None,
                format!("SET_DRIVE_LAYOUT_EX 未找到匹配的 GPT 目标分区 #{partition_number}"),
            ));
        };

        raw[base + 64..base + 72].copy_from_slice(&new_attrs.to_le_bytes());
        raw[base + 28] = 1; // RewritePartition = TRUE on target slot ONLY.

        let mut returned = 0u32;
        // SAFETY: raw buffer preserves every untouched slot verbatim with exact layout length.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                raw.as_ptr().cast::<c_void>(),
                raw.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(new_attrs)
        } else {
            // SAFETY: immediate call strictly after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX(切换 GPT 隐藏属性) 失败",
            ))
        }
    }

    fn update_disk_properties_and_wait_volume(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        let mut returned = 0u32;
        // SAFETY: IOCTL_DISK_UPDATE_PROPERTIES takes no input/output buffers.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_UPDATE_PROPERTIES,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call strictly after failure.
            let code = unsafe { GetLastError() };
            return Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_UPDATE_PROPERTIES 失败",
            ));
        }

        const MAX_ATTEMPTS: usize = 24;
        const NUDGE_ATTEMPT: usize = 6;
        for attempt in 0..MAX_ATTEMPTS {
            if let Ok((vols, _)) = enumerate_disk_volumes_basic(disk_number) {
                if let Some(found) = vols.into_iter().find(|v| {
                    v.starting_offset == starting_offset && v.extent_length == partition_length
                }) {
                    return Ok(Some(found));
                }
            }
            if attempt == NUDGE_ATTEMPT {
                let mut r2 = 0u32;
                // SAFETY: best-effort second IOCTL_DISK_UPDATE_PROPERTIES nudge.
                unsafe {
                    let _ = DeviceIoControl(
                        self.disk_handle.raw(),
                        IOCTL_DISK_UPDATE_PROPERTIES,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        &mut r2,
                        ptr::null_mut(),
                    );
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Ok(None)
    }
}

struct WinVolumeFormatBackend;

impl WinVolumeFormatBackend {
    fn storage_wmi_fs_name(fs: TargetFileSystem) -> &'static str {
        match fs {
            TargetFileSystem::Ntfs => "NTFS",
            TargetFileSystem::ExFat => "exFAT",
            TargetFileSystem::Fat32 => "FAT32",
        }
    }

    fn format_com_exe_path() -> Result<String, String> {
        let mut buf = [0u16; 260];
        // SAFETY: buffer size passed in u16 elements; inspect return length FIRST.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || (len as usize) >= buf.len() {
            return Err("无法解析系统 Windows 目录以定位 System32\\format.com".to_string());
        }
        let win_dir = String::from_utf16_lossy(&buf[..len as usize]);
        let win_dir = win_dir.trim_end_matches('\\');
        Ok(format!(r"{win_dir}\System32\format.com"))
    }
}

impl VolumeFormatBackend for WinVolumeFormatBackend {
    fn format_volume_wmi(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        label: &str,
        allocation_unit_size: Option<u32>,
    ) -> Result<(), WmiFormatError> {
        const WMI_STORAGE_NS: &str = r"ROOT\Microsoft\Windows\Storage";
        let _com = ComApartmentGuard::init_mta()
            .map_err(|(_, msg)| WmiFormatError::ServiceUnavailable(msg))?;
        // SAFETY: standard COM security setup; RPC_E_TOO_LATE means already configured.
        if let Err(err) = unsafe {
            CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            )
        } {
            if err.code() != RPC_E_TOO_LATE {
                return Err(WmiFormatError::ServiceUnavailable(format!(
                    "CoInitializeSecurity 失败（HRESULT {}）",
                    fmt_hresult(err.code().0)
                )));
            }
        }

        // SAFETY: standard in-proc WbemLocator COM instantiation.
        let locator: IWbemLocator = unsafe {
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
        }
        .map_err(|e| {
            WmiFormatError::ServiceUnavailable(format!(
                "CoCreateInstance(WbemLocator) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;

        let ns_bstr = BSTR::from(WMI_STORAGE_NS);
        let empty = BSTR::new();
        // SAFETY: valid BSTR namespace and locator interface.
        let services = unsafe {
            locator.ConnectServer(&ns_bstr, &empty, &empty, &empty, 0, &empty, None)
        }
        .map_err(|e| {
            WmiFormatError::ServiceUnavailable(format!(
                "WMI ConnectServer({WMI_STORAGE_NS}) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;

        // SAFETY: enforce PKT_PRIVACY on IWbemServices proxy.
        unsafe {
            CoSetProxyBlanket(
                &services,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        }
        .map_err(|e| {
            WmiFormatError::ServiceUnavailable(format!(
                "CoSetProxyBlanket(Storage IWbemServices) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;

        let target_norm = normalize_volume_device_id(volume_guid_path);
        let wql = BSTR::from("WQL");
        let query = BSTR::from("SELECT __PATH, UniqueId FROM MSFT_Volume");
        let mut matched_path: Option<String> = None;

        for attempt in 0..4usize {
            // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY.
            let enumerator = unsafe {
                services.ExecQuery(
                    &wql,
                    &query,
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                    None,
                )
            }
            .map_err(|e| {
                WmiFormatError::ServiceUnavailable(format!(
                    "WMI ExecQuery(MSFT_Volume) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                ))
            })?;

            // SAFETY: enforce PKT_PRIVACY on enumerator proxy as well.
            unsafe {
                CoSetProxyBlanket(
                    &enumerator,
                    RPC_C_AUTHN_WINNT,
                    RPC_C_AUTHZ_NONE,
                    PCWSTR::null(),
                    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                    RPC_C_IMP_LEVEL_IMPERSONATE,
                    None,
                    EOAC_NONE,
                )
            }
            .map_err(|e| {
                WmiFormatError::ServiceUnavailable(format!(
                    "CoSetProxyBlanket(Storage enumerator) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                ))
            })?;

            loop {
                let mut objs: [Option<IWbemClassObject>; 1] = [None];
                let mut returned = 0u32;
                // SAFETY: valid enumerator and single-element output buffer.
                let hr = unsafe { enumerator.Next(WMI_NEXT_TIMEOUT_MS, &mut objs, &mut returned) };
                if hr.0 == WBEM_S_FALSE.0 || returned == 0 {
                    break;
                }
                if hr.0 != WBEM_S_NO_ERROR.0 {
                    return Err(WmiFormatError::ServiceUnavailable(format!(
                        "IEnumWbemClassObject::Next(MSFT_Volume) 失败（HRESULT {}）",
                        fmt_hresult(hr.0)
                    )));
                }
                let Some(obj) = objs[0].take() else {
                    break;
                };
                if let Ok(Some(uid)) = read_wmi_string(&obj, w!("UniqueId"), "UniqueId") {
                    if normalize_volume_device_id(&uid) == target_norm {
                        if let Ok(Some(path)) = read_wmi_string(&obj, w!("__PATH"), "__PATH") {
                            matched_path = Some(path);
                            break;
                        }
                    }
                }
            }
            if matched_path.is_some() {
                break;
            }
            if attempt < 3 {
                thread::sleep(Duration::from_millis(250));
            }
        }

        let Some(instance_path) = matched_path else {
            return Err(WmiFormatError::ServiceUnavailable(format!(
                "Storage WMI MSFT_Volume 未找到匹配的卷 UniqueId={volume_guid_path}"
            )));
        };

        let class_name = BSTR::from("MSFT_Volume");
        let mut class_obj: Option<IWbemClassObject> = None;
        // SAFETY: valid IWbemServices proxy.
        unsafe {
            services.GetObject(
                &class_name,
                Default::default(),
                None,
                Some(&mut class_obj),
                None,
            )
        }
        .map_err(|e| {
            WmiFormatError::ServiceUnavailable(format!(
                "GetObject(MSFT_Volume) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;
        let Some(class_obj) = class_obj else {
            return Err(WmiFormatError::ServiceUnavailable(
                "GetObject(MSFT_Volume) 返回空对象".to_string(),
            ));
        };

        let mut in_sig: Option<IWbemClassObject> = None;
        // SAFETY: valid MSFT_Volume class object; `ppOutSignature` unused (null).
        unsafe { class_obj.GetMethod(w!("Format"), 0, &mut in_sig, ptr::null_mut()) }.map_err(
            |e| {
                WmiFormatError::ServiceUnavailable(format!(
                    "GetMethod(MSFT_Volume::Format) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                ))
            },
        )?;
        let Some(in_sig) = in_sig else {
            return Err(WmiFormatError::ServiceUnavailable(
                "GetMethod(MSFT_Volume::Format) 未返回输入参数签名".to_string(),
            ));
        };

        // SAFETY: spawns a writable method-input instance.
        let in_params = unsafe { in_sig.SpawnInstance(0) }.map_err(|e| {
            WmiFormatError::ServiceUnavailable(format!(
                "SpawnInstance(Format params) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;

        let v_fs = VARIANT::from(BSTR::from(Self::storage_wmi_fs_name(filesystem)));
        let v_label = VARIANT::from(BSTR::from(label));
        let v_full = VARIANT::from(false);
        let v_force = VARIANT::from(false);
        // SAFETY: valid IWbemClassObject and initialized VARIANTs.
        unsafe {
            in_params.Put(w!("FileSystem"), 0, &v_fs, 0)
                .map_err(|e| WmiFormatError::FormatFailed(format!("Put(FileSystem) 失败: {}", fmt_hresult(e.code().0))))?;
            in_params.Put(w!("FileSystemLabel"), 0, &v_label, 0)
                .map_err(|e| WmiFormatError::FormatFailed(format!("Put(FileSystemLabel) 失败: {}", fmt_hresult(e.code().0))))?;
            if let Some(aus) = allocation_unit_size {
                let v_aus = VARIANT::from(aus);
                in_params.Put(w!("AllocationUnitSize"), 0, &v_aus, 0)
                    .map_err(|e| WmiFormatError::FormatFailed(format!("Put(AllocationUnitSize) 失败: {}", fmt_hresult(e.code().0))))?;
            }
            in_params.Put(w!("Full"), 0, &v_full, 0)
                .map_err(|e| WmiFormatError::FormatFailed(format!("Put(Full) 失败: {}", fmt_hresult(e.code().0))))?;
            in_params.Put(w!("Force"), 0, &v_force, 0)
                .map_err(|e| WmiFormatError::FormatFailed(format!("Put(Force) 失败: {}", fmt_hresult(e.code().0))))?;
        }

        let inst_bstr = BSTR::from(instance_path);
        let method_bstr = BSTR::from("Format");
        let mut out_params: Option<IWbemClassObject> = None;
        // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY.
        unsafe {
            services.ExecMethod(
                &inst_bstr,
                &method_bstr,
                Default::default(),
                None,
                &in_params,
                Some(&mut out_params),
                None,
            )
        }
        .map_err(|e| {
            WmiFormatError::FormatFailed(format!(
                "ExecMethod(MSFT_Volume::Format) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            ))
        })?;

        let Some(out_obj) = out_params else {
            return Err(WmiFormatError::FormatFailed(
                "MSFT_Volume::Format 未返回输出对象".to_string(),
            ));
        };
        let rv = read_wmi_u32(&out_obj, w!("ReturnValue"), "ReturnValue")
            .map_err(WmiFormatError::FormatFailed)?;
        match rv {
            Some(0) => Ok(()),
            other => Err(WmiFormatError::FormatFailed(format!(
                "MSFT_Volume::Format 返回非零状态码 ReturnValue={other:?}"
            ))),
        }
    }

    fn format_volume_cli_empty_label(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        allocation_unit_size: Option<u32>,
    ) -> Result<(), BackendIoError> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let exe = Self::format_com_exe_path().map_err(|m| BackendIoError::new(None, m))?;
        let vol_no_slash = volume_guid_path.trim().trim_end_matches('\\');
        let fs_arg = format!("/FS:{}", Self::storage_wmi_fs_name(filesystem));
        let mut cmd = Command::new(&exe);
        cmd.arg(vol_no_slash)
            .arg(&fs_arg)
            .arg("/Q")
            .arg("/Y")
            .arg("/V:");
        if let Some(aus) = allocation_unit_size {
            cmd.arg(format!("/A:{aus}"));
        }
        // Step A0 invariant: empty label `/V:`, hidden window, null stdin/stdout/stderr,
        // exit code `0` ONLY (zero stdout text parsing).
        let status = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| BackendIoError::new(None, format!("调用 {exe} 失败：{e}")))?;
        if status.code() == Some(0) {
            Ok(())
        } else {
            Err(BackendIoError::new(
                status.code().and_then(|c| u32::try_from(c).ok()),
                format!("format.com /V: 返回非零退出码 {:?}", status.code()),
            ))
        }
    }
}

struct WinPartitionCrudBackend {
    disk_handle: OwnedHandle,
}

impl PartitionCrudBackend for WinPartitionCrudBackend {
    fn create_partition_in_table(
        &mut self,
        planned: &PlannedNewPartitionSlot,
        logical_sector_size: u32,
    ) -> Result<(), BackendIoError> {
        let raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        let updated = encode_create_partition_in_drive_layout_ex(&raw, planned, logical_sector_size)
            .map_err(|e| BackendIoError::new(None, e.to_string()))?;
        let mut returned = 0u32;
        // SAFETY: updated buffer preserves untouched slots verbatim with RewritePartition = 0.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                updated.as_ptr().cast::<c_void>(),
                updated.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: immediate call strictly after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX(新建分区) 失败",
            ))
        }
    }

    fn delete_partition_in_table(
        &mut self,
        target: &PartitionLocator,
    ) -> Result<(), BackendIoError> {
        let raw = query_raw_drive_layout(self.disk_handle.raw())
            .map_err(|m| BackendIoError::new(None, m))?;
        let updated = encode_delete_partition_in_drive_layout_ex(&raw, target)
            .map_err(|e| BackendIoError::new(None, e.to_string()))?;
        let mut returned = 0u32;
        // SAFETY: updated buffer removes/clears ONLY the target slot.
        let ok = unsafe {
            DeviceIoControl(
                self.disk_handle.raw(),
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                updated.as_ptr().cast::<c_void>(),
                updated.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: immediate call strictly after failure.
            let code = unsafe { GetLastError() };
            Err(BackendIoError::new(
                Some(code),
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX(删除分区) 失败",
            ))
        }
    }

    fn query_self_protected_offsets(&mut self, disk_number: u32) -> Result<Vec<u64>, String> {
        let mut paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            paths.push(exe);
        }
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(val) = std::env::var_os(key) {
                paths.push(std::path::PathBuf::from(val));
            }
        }
        let mut offsets = BTreeSet::new();
        for p in paths {
            let Some(existing) = p.ancestors().find(|a| a.exists()) else {
                continue;
            };
            let wide: Vec<u16> = existing
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut mount_buf = [0u16; 1024];
            // SAFETY: wide is NUL-terminated; check return BOOL FIRST.
            let got = unsafe {
                GetVolumePathNameW(wide.as_ptr(), mount_buf.as_mut_ptr(), mount_buf.len() as u32)
            };
            if got == 0 {
                continue;
            }
            if let Some(mut root) = wide_buf_to_opt_string(&mount_buf) {
                if !root.ends_with('\\') {
                    root.push('\\');
                }
                for (d, start_off) in resolve_volume_extents_for_mount_root(&root) {
                    if d == disk_number {
                        offsets.insert(start_off);
                    }
                }
            }
        }
        Ok(offsets.into_iter().collect())
    }

    fn check_incomplete_shift_journal(
        &mut self,
        disk_number: u32,
        fingerprint: &DiskFingerprint,
        backup_dir: Option<&Path>,
    ) -> Result<Option<String>, String> {
        let mut dirs = Vec::new();
        if let Some(d) = backup_dir {
            dirs.push(d.to_path_buf());
        }
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(key) {
                dirs.push(
                    std::path::PathBuf::from(base)
                        .join("com.reposlim.app")
                        .join("diskops-recovery"),
                );
            }
        }
        for dir in dirs {
            if let Some(hit) = scan_dir_for_incomplete_shift_journal(&dir, disk_number, fingerprint)? {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }

    fn wait_for_created_partition_volume(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        const MAX_ATTEMPTS: usize = 24;
        const NUDGE_ATTEMPT: usize = 6;
        for attempt in 0..MAX_ATTEMPTS {
            if let Ok((vols, _)) = enumerate_disk_volumes_basic(disk_number) {
                if let Some(found) = vols.into_iter().find(|v| {
                    v.starting_offset == starting_offset && v.extent_length == partition_length
                }) {
                    return Ok(Some(found));
                }
            }
            if attempt == NUDGE_ATTEMPT {
                let mut r2 = 0u32;
                // SAFETY: best-effort IOCTL_DISK_UPDATE_PROPERTIES nudge.
                unsafe {
                    let _ = DeviceIoControl(
                        self.disk_handle.raw(),
                        IOCTL_DISK_UPDATE_PROPERTIES,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        &mut r2,
                        ptr::null_mut(),
                    );
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Ok(None)
    }
}

struct WinReCliController;

impl WinReCliController {
    fn reagentc_exe_path() -> Result<String, String> {
        let mut buf = [0u16; 260];
        // SAFETY: buffer size passed in u16 elements.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || len as usize >= buf.len() {
            return Err("无法解析系统 Windows 目录以定位 System32\\reagentc.exe".to_string());
        }
        let win_dir = String::from_utf16_lossy(&buf[..len as usize]);
        let win_dir = win_dir.trim_end_matches('\\');
        Ok(format!(r"{win_dir}\System32\reagentc.exe"))
    }

    fn run_reagentc_bytes(arg: &str) -> Result<Vec<u8>, String> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe = Self::reagentc_exe_path()?;
        let output = Command::new(&exe)
            .arg(arg)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("调用 {exe} {arg} 失败：{e}"))?;
        if !output.status.success() {
            let stdout = decode_reagentc_output_bytes(&output.stdout)
                .unwrap_or_else(|_| String::from_utf8_lossy(&output.stdout).into_owned());
            let stderr = decode_reagentc_output_bytes(&output.stderr)
                .unwrap_or_else(|_| String::from_utf8_lossy(&output.stderr).into_owned());
            return Err(format!(
                "{exe} {arg} 返回非零退出码 {:?}：{stdout} {stderr}",
                output.status.code()
            ));
        }
        Ok(output.stdout)
    }
}

impl WinReController for WinReCliController {
    fn query_winre_status(&mut self) -> WinReQueryStatus {
        match Self::run_reagentc_bytes("/info") {
            Ok(bytes) => parse_reagentc_info_bytes(&bytes),
            Err(e) => WinReQueryStatus::Unknown(e),
        }
    }

    fn disable_winre(&mut self) -> Result<(), String> {
        let _ = Self::run_reagentc_bytes("/disable")?;
        Ok(())
    }

    fn enable_winre(&mut self) -> Result<(), String> {
        let _ = Self::run_reagentc_bytes("/enable")?;
        Ok(())
    }
}

/// Machine-wide elevated mutex namespace so helper processes across sessions/desktops mutually
/// exclude concurrent writes to the same physical disk.
const DISK_MUTEX_SDDL: &str = "D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)";
const DISK_MUTEX_WAIT_MS: u32 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskMutexError {
    AlreadyHeld,
    OsError(String),
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// RAII handle guarding a Windows named mutex (`Global\RepoSlim_DiskOps_Disk_<n>`).
/// Released cleanly on drop and automatically abandoned/released by the OS kernel on crash.
pub struct CrossProcessDiskMutex {
    handle: OwnedHandle,
    abandoned: bool,
}

impl CrossProcessDiskMutex {
    pub fn was_abandoned(&self) -> bool {
        self.abandoned
    }

    pub fn acquire_for_disk(disk_number: u32, wait_ms: u32) -> Result<Self, DiskMutexError> {
        let name = format!(r"Global\RepoSlim_DiskOps_Disk_{disk_number}");
        Self::acquire_named(&name, wait_ms)
    }

    pub fn acquire_named(mutex_name: &str, wait_ms: u32) -> Result<Self, DiskMutexError> {
        let sddl_w = to_wide_null(DISK_MUTEX_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: sddl_w is NUL-terminated; sd is released by SecurityDescriptorGuard::drop.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if sd_ok == 0 || sd.is_null() {
            return Err(DiskMutexError::OsError(format!(
                "创建跨进程磁盘互斥体安全描述符失败：{}",
                io::Error::last_os_error()
            )));
        }
        let _sd_guard = SecurityDescriptorGuard(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide_name = to_wide_null(mutex_name);
        // SAFETY: wide_name is NUL-terminated and sa/sd outlive CreateMutexW.
        // bInitialOwner = 0 so acquisition always goes through WaitForSingleObject below.
        let raw = unsafe { CreateMutexW(&sa, 0, wide_name.as_ptr()) };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            // SAFETY: immediate call after failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                // Fail-Closed: never downgrade from Global\ to Local\.
                return Err(DiskMutexError::AlreadyHeld);
            }
            return Err(DiskMutexError::OsError(format!(
                "CreateMutexW({mutex_name}) 失败（Win32 错误码 {err}）"
            )));
        };

        // SAFETY: valid mutex handle owned exclusively by this guard.
        let wait = unsafe { WaitForSingleObject(handle.raw(), wait_ms) };
        match wait {
            WAIT_OBJECT_0 => Ok(Self {
                handle,
                abandoned: false,
            }),
            WAIT_ABANDONED => Ok(Self {
                handle,
                abandoned: true,
            }),
            WAIT_TIMEOUT => Err(DiskMutexError::AlreadyHeld),
            other => Err(DiskMutexError::OsError(format!(
                "WaitForSingleObject({mutex_name}) 异常返回 {other}（Win32 错误码 {}）",
                // SAFETY: immediate call after failure.
                unsafe { GetLastError() }
            ))),
        }
    }
}

impl Drop for CrossProcessDiskMutex {
    fn drop(&mut self) {
        // SAFETY: this thread acquired ownership via WaitForSingleObject returning WAIT_OBJECT_0
        // or WAIT_ABANDONED; OwnedHandle::drop closes the handle immediately afterwards.
        unsafe {
            ReleaseMutex(self.handle.raw());
        }
    }
}

/// Multi-disk cross-process mutex set that strictly acquires disk mutexes in canonical ascending
/// order (`canonicalize_lock_disk_numbers`) and releases them in reverse order on drop or partial
/// failure, mathematically preventing AB-BA deadlocks across dual-disk helper runs.
pub struct CrossProcessDiskMutexSet {
    disks: Vec<u32>,
    guards: Vec<CrossProcessDiskMutex>,
}

impl CrossProcessDiskMutexSet {
    pub fn acquire_for_disks(disks: &[u32]) -> Result<Self, String> {
        Self::acquire_for_disks_with_wait(disks, DISK_MUTEX_WAIT_MS)
    }

    pub fn acquire_for_disks_with_wait(disks: &[u32], wait_ms: u32) -> Result<Self, String> {
        let ordered = canonicalize_lock_disk_numbers(disks);
        let mut set = Self {
            disks: Vec::with_capacity(ordered.len()),
            guards: Vec::with_capacity(ordered.len()),
        };
        for disk in ordered {
            match CrossProcessDiskMutex::acquire_for_disk(disk, wait_ms) {
                Ok(guard) => {
                    set.disks.push(disk);
                    set.guards.push(guard);
                }
                Err(DiskMutexError::AlreadyHeld) => {
                    // `set` drops here and releases any previously acquired mutexes in reverse order.
                    return Err(format!(
                        "DISK_CROSS_PROCESS_BUSY: 物理磁盘 PhysicalDrive{disk} 正被另一个提权写盘助手实例占用，已拒绝并发写入"
                    ));
                }
                Err(DiskMutexError::OsError(msg)) => {
                    return Err(format!("DISK_MUTEX_CREATE_FAILED: {msg}"));
                }
            }
        }
        Ok(set)
    }

    pub fn locked_disks(&self) -> &[u32] {
        &self.disks
    }

    pub fn any_abandoned(&self) -> bool {
        self.guards.iter().any(CrossProcessDiskMutex::was_abandoned)
    }
}

impl Drop for CrossProcessDiskMutexSet {
    fn drop(&mut self) {
        // Release acquired disk mutexes strictly in reverse (LIFO) order.
        while self.guards.pop().is_some() {}
    }
}

struct CancelMonitorHandles {
    cancel_event: Option<OwnedHandle>,
    parent_process: Option<OwnedHandle>,
}

// SAFETY: Win32 Event and Process synchronization handles are safe to poll concurrently via
// `WaitForSingleObject(..., 0)`; `OwnedHandle::drop` closes them once when the last Arc drops.
unsafe impl Sync for CancelMonitorHandles {}

impl CancelMonitorHandles {
    fn is_signaled(&self) -> bool {
        if let Some(ref ev) = self.cancel_event {
            // SAFETY: ev is a valid owned Event handle; timeout 0 is non-blocking.
            if unsafe { WaitForSingleObject(ev.raw(), 0) } == WAIT_OBJECT_0 {
                return true;
            }
        }
        if let Some(ref proc_h) = self.parent_process {
            // SAFETY: proc_h is a valid owned Process handle; timeout 0 is non-blocking.
            if unsafe { WaitForSingleObject(proc_h.raw(), 0) } == WAIT_OBJECT_0 {
                return true;
            }
        }
        false
    }
}

/// Helper-side out-of-band cooperative cancellation monitor combining:
/// 1. Optional Named Event created by the parent app (`OpenEventW(SYNCHRONIZE, ...)`),
/// 2. Parent process synchronization handle (`OpenProcess(SYNCHRONIZE, ..., parent_pid)`).
///
/// Any `OpenEventW` / `OpenProcess` failure (e.g., cross-account UAC session boundary) degrades
/// gracefully without aborting existing operations.
pub struct WinCancelMonitor {
    handles: CancelMonitorHandles,
    attach_warning: Option<String>,
}

impl WinCancelMonitor {
    pub fn attach(cancel_event_name: Option<&str>, parent_pid: u32) -> Self {
        let mut attach_warning = None;
        let cancel_event = if let Some(name) = cancel_event_name {
            if !is_valid_cancel_event_name(name) {
                attach_warning = Some(format!(
                    "忽略格式非法的带外取消事件名（{name}），已优雅退化为仅依赖父进程存活监测"
                ));
                None
            } else {
                let wide = to_wide_null(name);
                // SAFETY: wide is NUL-terminated; requests SYNCHRONIZE-only wait access.
                let raw = unsafe { OpenEventW(SYNCHRONIZE, 0, wide.as_ptr()) };
                match OwnedHandle::from_raw(raw) {
                    Some(h) => Some(h),
                    None => {
                        // SAFETY: immediate call after failure.
                        let err = unsafe { GetLastError() };
                        attach_warning = Some(format!(
                            "无法打开主进程带外取消事件（Win32 错误码 {err}，可能处于跨账户 UAC 隔离边界），已优雅退化为仅依赖父进程存活监测"
                        ));
                        None
                    }
                }
            }
        } else {
            None
        };

        let parent_process = if parent_pid > 0 {
            // SAFETY: requests SYNCHRONIZE-only access to detect parent process termination.
            let raw = unsafe { OpenProcess(SYNCHRONIZE, 0, parent_pid) };
            OwnedHandle::from_raw(raw)
        } else {
            None
        };

        Self {
            handles: CancelMonitorHandles {
                cancel_event,
                parent_process,
            },
            attach_warning,
        }
    }

    pub fn attach_warning(&self) -> Option<&str> {
        self.attach_warning.as_deref()
    }

    pub fn into_cancellation_token(self) -> CancellationToken {
        let handles = self.handles;
        if handles.cancel_event.is_none() && handles.parent_process.is_none() {
            return CancellationToken::none();
        }
        CancellationToken::with_poller(move || handles.is_signaled())
    }
}

fn execute_windows_plan(
    plan: &DiskOpPlan,
    progress: &ProgressReporter,
    _cancel: &CancellationToken,
) -> DiskOpReceipt {
    let need_mutex = plan.operation.requires_cross_process_mutex();
    let writable = plan.operation.opens_physical_disk_writable();
    let disk_mutex = if need_mutex {
        match CrossProcessDiskMutex::acquire_for_disk(plan.target_disk_number, DISK_MUTEX_WAIT_MS) {
            Ok(guard) => Some(guard),
            Err(DiskMutexError::AlreadyHeld) => {
                return DiskOpReceipt {
                    plan_version: PLAN_VERSION,
                    op_id: plan.op_id.clone(),
                    plan_sha256: plan.plan_sha256.clone(),
                    ok: false,
                    stage: "disk_mutex".to_string(),
                    error_code: Some("DISK_CROSS_PROCESS_BUSY".to_string()),
                    message: format!(
                        "物理磁盘 PhysicalDrive{} 正被另一个提权写盘助手实例占用，已拒绝并发写入",
                        plan.target_disk_number
                    ),
                    warnings: Vec::new(),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                    snapshot_sha256: None,
                    snapshot_matches_live_layout: None,
                    restored_segment_count: None,
                    verified_virtual_disk: None,
                    diagnostics: None,
                    resize_result: None,
                    shift_result: None,
                    convert_result: None,
                    crud_result: None,
                    rebuild_result: None,
                clone_result: None,
                };
            }
            Err(DiskMutexError::OsError(msg)) => {
                return DiskOpReceipt {
                    plan_version: PLAN_VERSION,
                    op_id: plan.op_id.clone(),
                    plan_sha256: plan.plan_sha256.clone(),
                    ok: false,
                    stage: "disk_mutex".to_string(),
                    error_code: Some("DISK_MUTEX_CREATE_FAILED".to_string()),
                    message: msg,
                    warnings: Vec::new(),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                    snapshot_sha256: None,
                    snapshot_matches_live_layout: None,
                    restored_segment_count: None,
                    verified_virtual_disk: None,
                    diagnostics: None,
                    resize_result: None,
                    shift_result: None,
                    convert_result: None,
                    crud_result: None,
                    rebuild_result: None,
                clone_result: None,
                };
            }
        }
    } else {
        None
    };
    let mut device = match WinBlockDevice::open(plan.target_disk_number, writable) {
        Ok(d) => d,
        Err(e) => {
            return DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: false,
                stage: "open_disk".to_string(),
                error_code: Some("OPEN_PHYSICAL_DRIVE_FAILED".to_string()),
                message: e,
                warnings: Vec::new(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: None,
                diagnostics: None,
                resize_result: None,
                shift_result: None,
                convert_result: None,
                crud_result: None,
                rebuild_result: None,
                clone_result: None,
            };
        }
    };
    let dup_resize = match device.duplicate_handle() {
        Ok(h) => h,
        Err(e) => {
            return DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: false,
                stage: "open_disk".to_string(),
                error_code: Some("OPEN_PHYSICAL_DRIVE_FAILED".to_string()),
                message: e,
                warnings: Vec::new(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: None,
                diagnostics: None,
                resize_result: None,
                shift_result: None,
                convert_result: None,
                crud_result: None,
                rebuild_result: None,
                clone_result: None,
            };
        }
    };
    let dup_shift = match device.duplicate_handle() {
        Ok(h) => h,
        Err(e) => {
            return DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: false,
                stage: "open_disk".to_string(),
                error_code: Some("OPEN_PHYSICAL_DRIVE_FAILED".to_string()),
                message: e,
                warnings: Vec::new(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: None,
                diagnostics: None,
                resize_result: None,
                shift_result: None,
                convert_result: None,
                crud_result: None,
                rebuild_result: None,
                clone_result: None,
            };
        }
    };
    let dup_prop = match device.duplicate_handle() {
        Ok(h) => h,
        Err(e) => {
            return DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: false,
                stage: "open_disk".to_string(),
                error_code: Some("OPEN_PHYSICAL_DRIVE_FAILED".to_string()),
                message: e,
                warnings: Vec::new(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: None,
                diagnostics: None,
                resize_result: None,
                shift_result: None,
                convert_result: None,
                crud_result: None,
                rebuild_result: None,
                clone_result: None,
            };
        }
    };
    let dup_crud = match device.duplicate_handle() {
        Ok(h) => h,
        Err(e) => {
            return DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: false,
                stage: "open_disk".to_string(),
                error_code: Some("OPEN_PHYSICAL_DRIVE_FAILED".to_string()),
                message: e,
                warnings: Vec::new(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: None,
                diagnostics: None,
                resize_result: None,
                shift_result: None,
                convert_result: None,
                crud_result: None,
                rebuild_result: None,
                clone_result: None,
            };
        }
    };
    let mut resize_backend = WinVolumeResizeBackend {
        disk_handle: dup_resize,
    };
    let mut shift_backend = WinPartitionShiftBackend {
        disk_handle: dup_shift,
    };
    let mut prop_backend = WinVolumePropertyBackend {
        disk_handle: dup_prop,
    };
    let mut format_backend = WinVolumeFormatBackend;
    let mut crud_backend = WinPartitionCrudBackend {
        disk_handle: dup_crud,
    };
    let mut winre_ctrl = WinReCliController;
    let mut locker = WinVolumeLocker;
    let resolver = WinRollbackPathResolver;
    let mut receipt = execute_plan_streaming_with_heavy_crud(
        plan,
        &mut device,
        &mut locker,
        &resolver,
        &mut resize_backend,
        &mut shift_backend,
        &mut winre_ctrl,
        &mut prop_backend,
        &mut format_backend,
        &mut crud_backend,
        progress,
    );
    if disk_mutex
        .as_ref()
        .is_some_and(CrossProcessDiskMutex::was_abandoned)
    {
        receipt.warnings.push(
            "检测到前一个写盘助手进程异常退出遗留了未释放的跨进程磁盘互斥锁（WAIT_ABANDONED），建议核验磁盘分区与文件系统状态"
                .to_string(),
        );
    }
    drop(disk_mutex);
    receipt
}

/// Strictly One-Shot Windows CLI entry for `reposlim-diskops.exe` with streaming progress/heartbeat.
pub fn run_windows_cli(args: &[OsString]) -> i32 {
    let Some(cli) = parse_cli_args(args) else {
        return 2;
    };

    let Ok(pipe_handle) = connect_client_pipe(
        &cli.pipe_name,
        Duration::from_millis(u64::from(IPC_HANDSHAKE_TIMEOUT_MS)),
    ) else {
        return 3;
    };

    // Hard server PID verification prevents local impersonating pipe servers.
    let mut server_pid = 0u32;
    // SAFETY: pipe_handle is connected and valid.
    let got_pid = unsafe { GetNamedPipeServerProcessId(pipe_handle.raw(), &mut server_pid) };
    if got_pid == 0 || server_pid != cli.parent_pid {
        return 4;
    }

    let Ok(io_event) = create_manual_reset_event() else {
        return 5;
    };

    let mut stream = OverlappedClientPipe {
        pipe: pipe_handle,
        io_event,
        timeout_ms: IPC_HANDSHAKE_TIMEOUT_MS,
    };

    let helper_pid = std::process::id();
    let parent_pid = cli.parent_pid;
    let res = run_helper_streaming_with_cancel(
        &mut stream,
        parent_pid,
        helper_pid,
        &cli.session_nonce,
        Duration::from_millis(IPC_HEARTBEAT_INTERVAL_MS),
        move |plan, cancel_event_name, progress| {
            let monitor = WinCancelMonitor::attach(cancel_event_name, parent_pid);
            let attach_warning = monitor.attach_warning().map(str::to_string);
            let cancel = monitor.into_cancellation_token();
            let mut receipt = execute_windows_plan(plan, progress, &cancel);
            if let Some(warn) = attach_warning {
                receipt.warnings.push(warn);
            }
            receipt
        },
    );

    // Explicitly drop pipe stream before exiting (zero persistence).
    drop(stream);
    if res.is_ok() {
        0
    } else {
        6
    }
}

#[cfg(test)]
mod win_abi_tests {
    use super::*;
    use windows_sys::Win32::System::Ioctl::{
        PARTITION_INFORMATION_GPT, PARTITION_INFORMATION_MBR,
    };

    #[test]
    fn win32_resize_abi_sizes_and_offsets_match_x64() {
        assert_eq!(size_of::<ShrinkVolumeInformation>(), 24);
        assert_eq!(offset_of!(ShrinkVolumeInformation, shrink_request_type), 0);
        assert_eq!(offset_of!(ShrinkVolumeInformation, flags), 8);
        assert_eq!(offset_of!(ShrinkVolumeInformation, new_number_of_sectors), 16);

        assert_eq!(size_of::<MoveFileData>(), 32);
        assert_eq!(offset_of!(MoveFileData, file_handle), 0);
        assert_eq!(offset_of!(MoveFileData, starting_vcn), 8);
        assert_eq!(offset_of!(MoveFileData, starting_lcn), 16);
        assert_eq!(offset_of!(MoveFileData, cluster_count), 24);

        assert_eq!(size_of::<StartingVcnInput>(), 8);
        assert_eq!(size_of::<DiskGrowPartition>(), 16);
        assert_eq!(offset_of!(DiskGrowPartition, partition_number), 0);
        assert_eq!(offset_of!(DiskGrowPartition, bytes_to_grow), 8);

        assert_eq!(size_of::<PARTITION_INFORMATION_EX>(), 144);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionStyle), 0);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, StartingOffset), 8);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionLength), 16);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, PartitionNumber), 24);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, RewritePartition), 28);
        assert_eq!(offset_of!(PARTITION_INFORMATION_EX, Anonymous), 32);

        assert_eq!(offset_of!(PARTITION_INFORMATION_MBR, PartitionType), 0);
        assert_eq!(offset_of!(PARTITION_INFORMATION_MBR, BootIndicator), 1);
        assert_eq!(offset_of!(PARTITION_INFORMATION_MBR, RecognizedPartition), 2);
        assert_eq!(offset_of!(PARTITION_INFORMATION_MBR, HiddenSectors), 4);

        assert_eq!(size_of::<PARTITION_INFORMATION_GPT>(), 112);
        assert_eq!(offset_of!(PARTITION_INFORMATION_GPT, PartitionType), 0);
        assert_eq!(offset_of!(PARTITION_INFORMATION_GPT, PartitionId), 16);
        assert_eq!(offset_of!(PARTITION_INFORMATION_GPT, Attributes), 32);
        assert_eq!(offset_of!(PARTITION_INFORMATION_GPT, Name), 40);

        assert_eq!(offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry), 48);
        assert_eq!(size_of::<NTFS_VOLUME_DATA_BUFFER>(), 96);
    }

    #[test]
    fn cli_args_parser_enforces_strict_pipe_prefix_and_nonce() {
        let valid_nonce = "0123456789abcdef0123456789abcdef";
        let valid_pipe = format!(r"\\.\pipe\RepoSlim_DiskOps_4242_{valid_nonce}");
        let args = vec![
            OsString::from("--parent-pid"),
            OsString::from("4242"),
            OsString::from("--pipe"),
            OsString::from(&valid_pipe),
            OsString::from("--nonce"),
            OsString::from(valid_nonce),
        ];
        assert!(parse_cli_args(&args).is_some());

        // Mismatched PID in pipe name must fail.
        let bad_pipe = format!(r"\\.\pipe\RepoSlim_DiskOps_9999_{valid_nonce}");
        let bad_args = vec![
            OsString::from("--parent-pid"),
            OsString::from("4242"),
            OsString::from("--pipe"),
            OsString::from(&bad_pipe),
            OsString::from("--nonce"),
            OsString::from(valid_nonce),
        ];
        assert!(parse_cli_args(&bad_args).is_none());
    }

    #[test]
    fn cross_process_disk_mutex_blocks_concurrent_thread_and_releases_on_drop() {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).expect("rand");
        let rand_hex = u64::from_le_bytes(rand_bytes);
        let name = format!(
            r"Global\RepoSlim_DiskOps_Test_{}_{rand_hex:016x}",
            std::process::id()
        );

        let guard1 = match CrossProcessDiskMutex::acquire_named(&name, 50) {
            Ok(g) => g,
            Err(DiskMutexError::AlreadyHeld) => panic!("fresh unique mutex must not be busy"),
            Err(DiskMutexError::OsError(msg)) => {
                // Non-elevated CI/sandbox accounts may lack SeCreateGlobalPrivilege for `Global\`.
                let local_name = format!(
                    r"Local\RepoSlim_DiskOps_Test_{}_{rand_hex:016x}",
                    std::process::id()
                );
                let g1 = CrossProcessDiskMutex::acquire_named(&local_name, 50)
                    .unwrap_or_else(|e| panic!("Global failed ({msg}) and Local failed ({e:?})"));
                let name_clone = local_name.clone();
                let contended = thread::spawn(move || {
                    CrossProcessDiskMutex::acquire_named(&name_clone, 50).err()
                })
                .join()
                .expect("join thread");
                assert_eq!(contended, Some(DiskMutexError::AlreadyHeld));
                drop(g1);
                let reacquired = thread::spawn(move || {
                    CrossProcessDiskMutex::acquire_named(&local_name, 50).is_ok()
                })
                .join()
                .expect("join thread");
                assert!(reacquired);
                return;
            }
        };

        let name_clone = name.clone();
        let contended = thread::spawn(move || {
            CrossProcessDiskMutex::acquire_named(&name_clone, 50).err()
        })
        .join()
        .expect("join thread");
        assert_eq!(contended, Some(DiskMutexError::AlreadyHeld));

        drop(guard1);

        let reacquired = thread::spawn(move || {
            CrossProcessDiskMutex::acquire_named(&name, 50).is_ok()
        })
        .join()
        .expect("join thread");
        assert!(reacquired);
    }

    #[test]
    fn c0_cross_process_disk_mutex_set_acquires_ascending_and_releases_on_drop() {
        // Uses high synthetic disk numbers (98/99) — creates named kernel mutexes only, never touches any disk.
        let set = CrossProcessDiskMutexSet::acquire_for_disks(&[99, 98, 99])
            .expect("acquire_for_disks(&[99, 98, 99]) must succeed");
        assert_eq!(set.locked_disks(), &[98, 99]);

        // Another thread attempting to lock either 98, 99, or [99, 98] must fail with busy.
        let busy_98 = thread::spawn(|| {
            CrossProcessDiskMutexSet::acquire_for_disks_with_wait(&[98], 50).err()
        })
        .join()
        .expect("join thread");
        assert!(
            busy_98
                .as_deref()
                .is_some_and(|e| e.contains("DISK_CROSS_PROCESS_BUSY")),
            "expected busy error on disk 98, got {busy_98:?}"
        );

        let busy_pair = thread::spawn(|| {
            CrossProcessDiskMutexSet::acquire_for_disks_with_wait(&[99, 98], 50).err()
        })
        .join()
        .expect("join thread");
        assert!(
            busy_pair
                .as_deref()
                .is_some_and(|e| e.contains("DISK_CROSS_PROCESS_BUSY")),
            "expected busy error on [99, 98], got {busy_pair:?}"
        );

        // Drop releases both 99 and 98 (reverse order).
        drop(set);

        // Verify partial-failure rollback: hold only disk 99, then another thread requesting
        // &[99, 98] acquires 98, fails on 99, and MUST release 98 immediately.
        let hold_99 =
            CrossProcessDiskMutex::acquire_for_disk(99, 50).expect("hold disk 99 directly");
        let partial_err = thread::spawn(|| {
            CrossProcessDiskMutexSet::acquire_for_disks_with_wait(&[99, 98], 50).err()
        })
        .join()
        .expect("join thread");
        assert!(
            partial_err
                .as_deref()
                .is_some_and(|e| e.contains("DISK_CROSS_PROCESS_BUSY")),
            "expected partial acquire failure on 99, got {partial_err:?}"
        );

        // Disk 98 MUST NOT be leaked after partial failure.
        let disk98_free = thread::spawn(|| {
            CrossProcessDiskMutexSet::acquire_for_disks_with_wait(&[98], 50).is_ok()
        })
        .join()
        .expect("join thread");
        assert!(disk98_free, "disk 98 must be released on partial acquisition failure");

        drop(hold_99);

        let reacquired = thread::spawn(|| {
            CrossProcessDiskMutexSet::acquire_for_disks(&[99, 98, 99]).map(|s| s.locked_disks().to_vec())
        })
        .join()
        .expect("join thread")
        .expect("reacquire after full release");
        assert_eq!(reacquired, vec![98, 99]);
    }

    #[test]
    fn c0_win_cancel_monitor_signals_monotonically_and_degrades_gracefully() {
        use windows_sys::Win32::System::Threading::SetEvent;

        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).expect("rand");
        let rand_hex = u64::from_le_bytes(rand_bytes);
        let event_name = format!(
            "{}{}_c0_test_{rand_hex:016x}",
            diskops_proto::CANCEL_EVENT_NAME_PREFIX,
            std::process::id()
        );
        let wide = to_wide_null(&event_name);
        // SAFETY: wide is NUL-terminated; creates manual-reset initially non-signaled local event.
        let raw_ev = unsafe { CreateEventW(ptr::null(), 1, 0, wide.as_ptr()) };
        let ev_owner = OwnedHandle::from_raw(raw_ev).expect("create local cancel test event");

        let monitor = WinCancelMonitor::attach(Some(&event_name), std::process::id());
        assert!(monitor.attach_warning().is_none());
        let token = monitor.into_cancellation_token();
        assert!(!token.is_cancelled());

        // Signal event -> token detects WAIT_OBJECT_0 and latches true monotonically.
        // SAFETY: ev_owner is valid.
        assert_ne!(unsafe { SetEvent(ev_owner.raw()) }, 0);
        assert!(token.is_cancelled());

        // Even after resetting the OS event, token stays monotonically cancelled.
        // SAFETY: ev_owner is valid.
        assert_ne!(unsafe { ResetEvent(ev_owner.raw()) }, 0);
        assert!(token.is_cancelled());
        drop(token);
        drop(ev_owner);

        // Missing event degrades gracefully with warning and does not false-cancel while parent is alive.
        let missing_name = format!(
            "{}{}_missing_{rand_hex:016x}",
            diskops_proto::CANCEL_EVENT_NAME_PREFIX,
            std::process::id()
        );
        let degraded = WinCancelMonitor::attach(Some(&missing_name), std::process::id());
        assert!(
            degraded.attach_warning().is_some(),
            "missing cancel event must record a degradation warning"
        );
        let degraded_tok = degraded.into_cancellation_token();
        assert!(!degraded_tok.is_cancelled());
    }
}
