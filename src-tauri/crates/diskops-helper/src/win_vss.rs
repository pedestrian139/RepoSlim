//! Windows WMI `Win32_ShadowCopy` manager and cross-platform orphan VSS cleanup journal.
//!
//! Security & crash-safety invariants:
//! - Every `ShadowID` is strictly validated against `{8-4-4-4-12}` ASCII hex GUID syntax before
//!   persisting or interpolating into any WQL query.
//! - Journal persistence refuses symlinks / NTFS reparse points before temp creation and before
//!   atomic replacement, flushes with `sync_all()`, and replaces with write-through semantics.
//! - All COM / WMI / Win32 API calls are strictly sealed under `#[cfg(windows)]` with return-value
//!   validation first and `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` enforced on all WMI proxies.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::snapshot_ops::path_contains_symlink_or_reparse;

/// Current schema version for `.rslim-vssjournal` orphan cleanup files.
pub const VSS_JOURNAL_VERSION: u32 = 1;
/// File extension for orphan VSS cleanup journals (without leading dot).
pub const VSS_JOURNAL_EXT: &str = "rslim-vssjournal";
/// Hard upper bound on `.rslim-vssjournal` file size (256 KiB).
pub const MAX_VSS_JOURNAL_BYTES: usize = 256 * 1024;

/// Persistent journal recording VSS shadow copy IDs created during an operation so a subsequent
/// startup or recovery pass can clean up orphaned shadow copies if the process crashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VssOrphanJournal {
    pub version: u32,
    pub op_id: String,
    pub created_at_unix_ms: u64,
    pub shadow_ids: Vec<String>,
}

/// Summary of an orphan `.rslim-vssjournal` directory sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VssOrphanSweepReport {
    pub journals_scanned: usize,
    pub journals_removed: usize,
    pub journals_retained: usize,
    pub shadows_deleted: usize,
    pub invalid_shadow_ids_skipped: usize,
    pub errors: Vec<String>,
}

/// Strictly validates a Windows VSS shadow copy GUID in canonical `{8-4-4-4-12}` ASCII hex form.
///
/// Prevents WQL injection and malformed instance paths by rejecting quotes, whitespace, wrong
/// lengths, non-ASCII characters, missing braces, or misplaced hyphens.
pub fn is_valid_vss_shadow_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    if b[9] != b'-' || b[14] != b'-' || b[19] != b'-' || b[24] != b'-' {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate().take(37).skip(1) {
        if matches!(idx, 9 | 14 | 19 | 24) {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Normalizes a volume root input (e.g. `"c"`, `"C:"`, `"c:\\"`, `"\\\\?\\C:\\"`) into canonical
/// `"X:\\"` form required by `Win32_ShadowCopy::Create`.
pub fn normalize_vss_volume_root(volume_root: &str) -> Result<String, String> {
    let trimmed = volume_root.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed);
    let no_slashes = stripped.trim_end_matches(['\\', '/']);
    let letter = match no_slashes.as_bytes() {
        [c] if c.is_ascii_alphabetic() => *c as char,
        [c, b':'] if c.is_ascii_alphabetic() => *c as char,
        _ => {
            return Err(format!(
                "无效的 VSS 卷根路径 '{volume_root}'（需为单盘符根路径，例如 C:\\）"
            ));
        }
    };
    Ok(format!("{}:\\", letter.to_ascii_uppercase()))
}

/// Maps `Win32_ShadowCopy::Create` `ReturnValue` codes to human-readable diagnostics.
pub fn describe_vss_create_return_code(code: u32) -> &'static str {
    match code {
        0 => "成功",
        1 => "访问被拒绝（缺少管理员权限或 VSS 权限不足）",
        2 => "参数无效（Volume 或 Context 参数非法）",
        3 => "未找到指定卷",
        4 => "指定卷不支持卷影复制（需要 NTFS/ReFS 卷）",
        5 => "不支持的卷影复制上下文（ClientAccessible 当前系统或卷不可用）",
        6 => "卷影存储空间不足（ShadowStorage 可用配额不足或磁盘空间已满）",
        7 => "目标卷正在被独占使用",
        8 => "已达到该卷的卷影副本数量上限，请清理旧快照后重试",
        9 => "已有另一个 VSS 卷影复制操作正在进行中",
        10 => "VSS 提供程序否决了本次快照创建",
        11 => "未注册可用的 VSS 卷影复制提供程序",
        12 => "VSS 提供程序执行故障（请检查 Volume Shadow Copy 服务与事件日志）",
        13 => "未知 VSS 错误",
        _ => "未文档化的 Win32_ShadowCopy::Create 返回码",
    }
}

/// Atomically writes a `VssOrphanJournal` file, refusing symlinks and NTFS reparse points.
pub fn write_vss_journal_atomically(path: &Path, record: &VssOrphanJournal) -> Result<(), String> {
    if record.version != VSS_JOURNAL_VERSION {
        return Err(format!(
            "不支持的 VSS 孤儿日志版本 {}（期望 {VSS_JOURNAL_VERSION}）",
            record.version
        ));
    }
    for sid in &record.shadow_ids {
        if !is_valid_vss_shadow_id(sid) {
            return Err(format!("拒绝写入非法 VSS ShadowID：{sid:?}"));
        }
    }
    if path_contains_symlink_or_reparse(path)? {
        return Err("目标 VSS 孤儿日志路径包含符号链接或 NTFS 重解析点，已拒绝写入".to_string());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "VSS 孤儿日志路径缺少父目录".to_string())?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("无法访问 VSS 孤儿日志父目录 '{}'：{e}", parent.display()))?;
    if !parent_meta.is_dir() {
        return Err(format!("VSS 孤儿日志父路径不是目录：{}", parent.display()));
    }
    if let Ok(existing_meta) = fs::symlink_metadata(path) {
        if existing_meta.is_dir() {
            return Err(format!(
                "目标 VSS 孤儿日志路径是目录，已拒绝覆写：{}",
                path.display()
            ));
        }
    }

    let payload = serde_json::to_vec_pretty(record)
        .map_err(|e| format!("序列化 VSS 孤儿日志失败：{e}"))?;
    if payload.len() > MAX_VSS_JOURNAL_BYTES {
        return Err(format!(
            "VSS 孤儿日志序列化体积过大（{}B > {MAX_VSS_JOURNAL_BYTES}B）",
            payload.len()
        ));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "VSS 孤儿日志文件名非法".to_string())?;
    let tmp_path = create_unique_temp_path(parent, file_name)?;

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("创建 VSS 孤儿日志临时文件失败：{e}"))?;
        file.write_all(&payload)
            .map_err(|e| format!("写入 VSS 孤儿日志临时文件失败：{e}"))?;
        file.sync_all()
            .map_err(|e| format!("刷新 VSS 孤儿日志临时文件到磁盘失败：{e}"))?;
        drop(file);

        if path_contains_symlink_or_reparse(path)? {
            return Err("原子替换前检测到 VSS 孤儿日志路径重解析点篡改，已中止".to_string());
        }
        rename_replace_write_through(&tmp_path, path)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Loads and validates a `VssOrphanJournal` from disk, refusing symlinks and NTFS reparse points.
pub fn load_vss_journal(path: &Path) -> Result<VssOrphanJournal, String> {
    if path_contains_symlink_or_reparse(path)? {
        return Err("VSS 孤儿日志路径包含符号链接或 NTFS 重解析点，已拒绝读取".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("无法访问 VSS 孤儿日志 '{}'：{e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("VSS 孤儿日志路径不是普通文件：{}", path.display()));
    }
    if meta.len() > MAX_VSS_JOURNAL_BYTES as u64 {
        return Err(format!(
            "VSS 孤儿日志文件过大（{}B > {MAX_VSS_JOURNAL_BYTES}B）",
            meta.len()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(1); // FILE_SHARE_READ
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("打开 VSS 孤儿日志失败：{e}"))?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_VSS_JOURNAL_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取 VSS 孤儿日志失败：{e}"))?;
    if bytes.len() > MAX_VSS_JOURNAL_BYTES {
        return Err(format!(
            "VSS 孤儿日志读取长度超限（>{MAX_VSS_JOURNAL_BYTES}B）"
        ));
    }

    let record: VssOrphanJournal = serde_json::from_slice(&bytes)
        .map_err(|e| format!("解析 VSS 孤儿日志 JSON 失败：{e}"))?;
    if record.version != VSS_JOURNAL_VERSION {
        return Err(format!(
            "不支持的 VSS 孤儿日志版本 {}（期望 {VSS_JOURNAL_VERSION}）",
            record.version
        ));
    }
    Ok(record)
}

/// Removes a `VssOrphanJournal` file if present (idempotent), refusing symlinks and reparse points.
pub fn remove_vss_journal(path: &Path) -> Result<(), String> {
    if path_contains_symlink_or_reparse(path)? {
        return Err("VSS 孤儿日志路径包含符号链接或 NTFS 重解析点，已拒绝删除".to_string());
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("删除 VSS 孤儿日志 '{}' 失败：{e}", path.display())),
    }
}

/// Scans `journal_dir` for `*.rslim-vssjournal` files and invokes `delete_fn` for each valid
/// `ShadowID` (treating already-absent snapshots as success via `delete_fn`).
///
/// A journal file is deleted ONLY when every recorded `ShadowID` is valid and `delete_fn` succeeds
/// for all of them. Partial failures or malformed entries retain the journal file for retry.
pub fn sweep_orphan_vss_journals<F>(
    journal_dir: &Path,
    mut delete_fn: F,
) -> Result<VssOrphanSweepReport, String>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let mut report = VssOrphanSweepReport::default();

    match fs::symlink_metadata(journal_dir) {
        Ok(meta) => {
            if path_contains_symlink_or_reparse(journal_dir)? {
                return Err(format!(
                    "VSS 孤儿日志目录 '{}' 包含符号链接或 NTFS 重解析点，已拒绝扫描",
                    journal_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "VSS 孤儿日志路径 '{}' 不是目录",
                    journal_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
        Err(e) => {
            return Err(format!(
                "无法访问 VSS 孤儿日志目录 '{}'：{e}",
                journal_dir.display()
            ));
        }
    }

    let entries = fs::read_dir(journal_dir)
        .map_err(|e| format!("无法枚举 VSS 孤儿日志目录 '{}'：{e}", journal_dir.display()))?;
    let mut journal_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "读取 VSS 孤儿日志目录 '{}' 条目失败：{e}",
                journal_dir.display()
            )
        })?;
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(VSS_JOURNAL_EXT))
        {
            journal_paths.push(path);
        }
    }
    journal_paths.sort();

    for path in journal_paths {
        report.journals_scanned += 1;
        let record = match load_vss_journal(&path) {
            Ok(rec) => rec,
            Err(err) => {
                report.journals_retained += 1;
                report.errors.push(format!("{}: {err}", path.display()));
                continue;
            }
        };

        let mut all_ok = true;
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        for sid in &record.shadow_ids {
            if !is_valid_vss_shadow_id(sid) {
                all_ok = false;
                report.invalid_shadow_ids_skipped += 1;
                report.errors.push(format!(
                    "{}: 跳过非法 ShadowID（已阻止传给删除回调）：{sid:?}",
                    path.display()
                ));
                continue;
            }
            if !seen_ids.insert(sid.to_ascii_uppercase()) {
                continue;
            }
            match delete_fn(sid) {
                Ok(()) => {
                    report.shadows_deleted += 1;
                }
                Err(err) => {
                    all_ok = false;
                    report.errors.push(format!(
                        "{}: 删除孤儿快照 {sid} 失败：{err}",
                        path.display()
                    ));
                }
            }
        }

        if all_ok {
            match remove_vss_journal(&path) {
                Ok(()) => {
                    report.journals_removed += 1;
                }
                Err(err) => {
                    report.journals_retained += 1;
                    report.errors.push(err);
                }
            }
        } else {
            report.journals_retained += 1;
        }
    }

    Ok(report)
}

fn create_unique_temp_path(parent: &Path, base_name: &str) -> Result<PathBuf, String> {
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("生成临时文件随机后缀失败：{e}"))?;
    let suffix = u64::from_le_bytes(rand_bytes);
    let pid = std::process::id();
    Ok(parent.join(format!(".{base_name}.{pid}.{suffix:016x}.tmp")))
}

fn rename_replace_write_through(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let from_w: Vec<u16> = from
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let to_w: Vec<u16> = to
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are NUL-terminated UTF-16 buffers; return value is checked immediately.
        let ok = unsafe {
            MoveFileExW(
                from_w.as_ptr(),
                to_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(format!(
                "原子替换 VSS 孤儿日志失败：{}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to).map_err(|e| format!("原子替换 VSS 孤儿日志失败：{e}"))
    }
}

// ============================================================================
// Windows WMI `Win32_ShadowCopy` Client (`#[cfg(windows)]`)
// ============================================================================

#[cfg(windows)]
mod win_wmi_vss {
    use std::ptr;

    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, RPC_E_TOO_LATE};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize,
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
    use windows::Win32::System::Variant::{
        VariantClear, VARIANT, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_INT, VT_NULL, VT_UI1, VT_UI2,
        VT_UI4, VT_UINT,
    };
    use windows::Win32::System::Wmi::{
        IWbemClassObject, IWbemLocator, IWbemServices, WbemLocator, WBEM_E_NOT_FOUND,
        WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_NO_ERROR,
    };
    use windows_core::{w, BSTR, PCWSTR};

    use super::{
        describe_vss_create_return_code, is_valid_vss_shadow_id, normalize_vss_volume_root,
    };

    const WMI_CIMV2_NAMESPACE: &str = r"ROOT\CIMV2";
    const WMI_NEXT_TIMEOUT_MS: i32 = 15_000;
    const VSS_CONTEXT_CLIENT_ACCESSIBLE: &str = "ClientAccessible";

    /// Metadata handle for a live Windows VSS shadow copy created via `Win32_ShadowCopy`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WinVssShadowHandle {
        pub shadow_id: String,
        pub device_object: String,
        pub volume_root: String,
    }

    /// Stateless WMI `Win32_ShadowCopy` client against `ROOT\CIMV2`.
    #[derive(Debug, Clone, Default)]
    pub struct WinVssManager;

    impl WinVssManager {
        pub fn new() -> Self {
            Self
        }

        /// Creates a `ClientAccessible` VSS shadow copy for `volume_root` (normalized to `X:\`),
        /// verifies `ReturnValue == 0` and canonical `ShadowID`, and resolves its `DeviceObject`
        /// with trailing backslashes stripped.
        pub fn create_shadow(&self, volume_root: &str) -> Result<WinVssShadowHandle, String> {
            let norm_vol = normalize_vss_volume_root(volume_root)?;
            let session = Cimv2Session::connect()?;

            let class_name = BSTR::from("Win32_ShadowCopy");
            let mut class_obj: Option<IWbemClassObject> = None;
            // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY.
            unsafe {
                session.services.GetObject(
                    &class_name,
                    Default::default(),
                    None,
                    Some(&mut class_obj),
                    None,
                )
            }
            .map_err(|e| {
                format!(
                    "GetObject(Win32_ShadowCopy) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                )
            })?;
            let Some(class_obj) = class_obj else {
                return Err("GetObject(Win32_ShadowCopy) 返回空对象".to_string());
            };

            let mut in_sig: Option<IWbemClassObject> = None;
            // SAFETY: valid Win32_ShadowCopy class object; out-signature unused.
            unsafe { class_obj.GetMethod(w!("Create"), 0, &mut in_sig, ptr::null_mut()) }
                .map_err(|e| {
                    format!(
                        "GetMethod(Win32_ShadowCopy::Create) 失败（HRESULT {}）",
                        fmt_hresult(e.code().0)
                    )
                })?;
            let Some(in_sig) = in_sig else {
                return Err("GetMethod(Win32_ShadowCopy::Create) 未返回输入参数签名".to_string());
            };

            // SAFETY: spawns writable method input parameter instance.
            let in_params = unsafe { in_sig.SpawnInstance(0) }.map_err(|e| {
                format!(
                    "SpawnInstance(Win32_ShadowCopy::Create params) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                )
            })?;

            let v_volume = VARIANT::from(BSTR::from(norm_vol.as_str()));
            let v_context = VARIANT::from(BSTR::from(VSS_CONTEXT_CLIENT_ACCESSIBLE));
            // SAFETY: valid IWbemClassObject and initialized BSTR VARIANTs.
            unsafe {
                in_params.Put(w!("Volume"), 0, &v_volume, 0).map_err(|e| {
                    format!(
                        "Put(Win32_ShadowCopy::Create Volume) 失败（HRESULT {}）",
                        fmt_hresult(e.code().0)
                    )
                })?;
                in_params
                    .Put(w!("Context"), 0, &v_context, 0)
                    .map_err(|e| {
                        format!(
                            "Put(Win32_ShadowCopy::Create Context) 失败（HRESULT {}）",
                            fmt_hresult(e.code().0)
                        )
                    })?;
            }

            let method_bstr = BSTR::from("Create");
            let mut out_params: Option<IWbemClassObject> = None;
            // SAFETY: static method call on `Win32_ShadowCopy` over PKT_PRIVACY proxy.
            unsafe {
                session.services.ExecMethod(
                    &class_name,
                    &method_bstr,
                    Default::default(),
                    None,
                    &in_params,
                    Some(&mut out_params),
                    None,
                )
            }
            .map_err(|e| {
                format!(
                    "ExecMethod(Win32_ShadowCopy::Create) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                )
            })?;

            let Some(out_obj) = out_params else {
                return Err("Win32_ShadowCopy::Create 未返回输出参数对象".to_string());
            };
            let rv = read_wmi_u32(&out_obj, w!("ReturnValue"), "ReturnValue")?
                .ok_or_else(|| "Win32_ShadowCopy::Create 未返回 ReturnValue".to_string())?;
            if rv != 0 {
                return Err(format!(
                    "Win32_ShadowCopy::Create({norm_vol}) 失败（ReturnValue={rv}：{}）",
                    describe_vss_create_return_code(rv)
                ));
            }

            let shadow_id = read_wmi_string(&out_obj, w!("ShadowID"), "ShadowID")?
                .ok_or_else(|| "Win32_ShadowCopy::Create 返回空 ShadowID".to_string())?;
            if !is_valid_vss_shadow_id(&shadow_id) {
                return Err(format!(
                    "Win32_ShadowCopy::Create 返回非法 ShadowID 格式：{shadow_id:?}"
                ));
            }

            let device_object = match query_shadow_device_object(&session.services, &shadow_id) {
                Ok(dev) => dev,
                Err(err) => {
                    // Best-effort cleanup so a newly created shadow copy does not leak.
                    let _ = delete_shadow_with_services(&session.services, &shadow_id);
                    return Err(err);
                }
            };

            Ok(WinVssShadowHandle {
                shadow_id,
                device_object,
                volume_root: norm_vol,
            })
        }

        /// Creates a VSS shadow copy and immediately wraps it in a `VssShadowGuard`.
        pub fn create_shadow_guard(&self, volume_root: &str) -> Result<VssShadowGuard, String> {
            let handle = self.create_shadow(volume_root)?;
            Ok(VssShadowGuard::new(self.clone(), handle))
        }

        /// Deletes a `Win32_ShadowCopy` instance by validated GUID. Missing targets succeed
        /// idempotently.
        pub fn delete_shadow(&self, shadow_id: &str) -> Result<(), String> {
            if !is_valid_vss_shadow_id(shadow_id) {
                return Err(format!("拒绝删除非法 ShadowID 格式：{shadow_id:?}"));
            }
            let session = Cimv2Session::connect()?;
            delete_shadow_with_services(&session.services, shadow_id)
        }
    }

    /// RAII guard that deletes a live VSS shadow copy on explicit `release()` or `Drop`.
    pub struct VssShadowGuard {
        manager: WinVssManager,
        handle: Option<WinVssShadowHandle>,
    }

    impl VssShadowGuard {
        pub fn new(manager: WinVssManager, handle: WinVssShadowHandle) -> Self {
            Self {
                manager,
                handle: Some(handle),
            }
        }

        pub fn create(manager: WinVssManager, volume_root: &str) -> Result<Self, String> {
            let handle = manager.create_shadow(volume_root)?;
            Ok(Self::new(manager, handle))
        }

        pub fn handle(&self) -> Option<&WinVssShadowHandle> {
            self.handle.as_ref()
        }

        /// Explicitly deletes the guarded shadow copy and returns any deletion error.
        pub fn release(mut self) -> Result<(), String> {
            if let Some(handle) = self.handle.take() {
                self.manager.delete_shadow(&handle.shadow_id)?;
            }
            Ok(())
        }
    }

    impl Drop for VssShadowGuard {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                let _ = self.manager.delete_shadow(&handle.shadow_id);
            }
        }
    }

    fn fmt_hresult(hr: i32) -> String {
        format!("0x{:08X}", hr as u32)
    }

    /// RAII COM apartment guard: invokes `CoUninitialize` strictly when `CoInitializeEx` succeeded.
    struct ComApartmentGuard {
        should_uninit: bool,
    }

    impl ComApartmentGuard {
        fn init_mta() -> Result<Self, String> {
            // SAFETY: standard COM MTA initialization on current thread; HRESULT checked immediately.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(format!(
                    "CoInitializeEx(COINIT_MULTITHREADED) 失败（HRESULT {}）",
                    fmt_hresult(hr.0)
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

    /// Holds `IWbemServices` BEFORE `_com` so Rust drops the COM proxy before `CoUninitialize`.
    struct Cimv2Session {
        services: IWbemServices,
        _com: ComApartmentGuard,
    }

    impl Cimv2Session {
        fn connect() -> Result<Self, String> {
            let com = ComApartmentGuard::init_mta()?;

            // SAFETY: standard process-wide COM security initialization; RPC_E_TOO_LATE is benign.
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
                    return Err(format!(
                        "CoInitializeSecurity 失败（HRESULT {}）",
                        fmt_hresult(err.code().0)
                    ));
                }
            }

            // SAFETY: standard in-proc WbemLocator COM instantiation.
            let locator: IWbemLocator =
                unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(
                    |e| {
                        format!(
                            "CoCreateInstance(WbemLocator) 失败（HRESULT {}）",
                            fmt_hresult(e.code().0)
                        )
                    },
                )?;

            let ns_bstr = BSTR::from(WMI_CIMV2_NAMESPACE);
            let empty = BSTR::new();
            // SAFETY: valid BSTR namespace and locator interface.
            let services = unsafe {
                locator.ConnectServer(&ns_bstr, &empty, &empty, &empty, 0, &empty, None)
            }
            .map_err(|e| {
                format!(
                    "WMI ConnectServer({WMI_CIMV2_NAMESPACE}) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                )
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
                format!(
                    "CoSetProxyBlanket(CIMV2 IWbemServices) 失败（HRESULT {}）",
                    fmt_hresult(e.code().0)
                )
            })?;

            Ok(Self {
                services,
                _com: com,
            })
        }
    }

    fn query_shadow_device_object(
        services: &IWbemServices,
        shadow_id: &str,
    ) -> Result<String, String> {
        if !is_valid_vss_shadow_id(shadow_id) {
            return Err(format!("拒绝查询非法 ShadowID：{shadow_id:?}"));
        }
        let wql = BSTR::from("WQL");
        let query = BSTR::from(format!(
            "SELECT DeviceObject FROM Win32_ShadowCopy WHERE ID = '{shadow_id}'"
        ));
        // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY; shadow_id strictly validated.
        let enumerator = unsafe {
            services.ExecQuery(
                &wql,
                &query,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
        }
        .map_err(|e| {
            format!(
                "WMI ExecQuery(Win32_ShadowCopy DeviceObject) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;

        // SAFETY: enforce PKT_PRIVACY on enumerator proxy.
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
            format!(
                "CoSetProxyBlanket(Win32_ShadowCopy enumerator) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;

        let mut objs: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0u32;
        // SAFETY: valid enumerator and single-element output buffer; HRESULT checked immediately.
        let hr = unsafe { enumerator.Next(WMI_NEXT_TIMEOUT_MS, &mut objs, &mut returned) };
        if hr.0 == WBEM_S_FALSE.0 || returned == 0 {
            return Err(format!(
                "未在 Win32_ShadowCopy 中查到已创建快照 {shadow_id} 的 DeviceObject"
            ));
        }
        if hr.0 != WBEM_S_NO_ERROR.0 {
            return Err(format!(
                "IEnumWbemClassObject::Next(Win32_ShadowCopy) 失败（HRESULT {}）",
                fmt_hresult(hr.0)
            ));
        }
        let Some(obj) = objs[0].take() else {
            return Err(format!(
                "IEnumWbemClassObject::Next(Win32_ShadowCopy) 返回空对象（ShadowID={shadow_id}）"
            ));
        };

        let raw_dev = read_wmi_string(&obj, w!("DeviceObject"), "DeviceObject")?
            .ok_or_else(|| format!("快照 {shadow_id} 的 DeviceObject 属性为空"))?;
        let trimmed = raw_dev.trim().trim_end_matches('\\').to_string();
        if trimmed.is_empty() {
            return Err(format!("快照 {shadow_id} 的 DeviceObject 规范化后为空"));
        }
        Ok(trimmed)
    }

    fn delete_shadow_with_services(
        services: &IWbemServices,
        shadow_id: &str,
    ) -> Result<(), String> {
        if !is_valid_vss_shadow_id(shadow_id) {
            return Err(format!("拒绝删除非法 ShadowID：{shadow_id:?}"));
        }

        let wql = BSTR::from("WQL");
        let query = BSTR::from(format!(
            "SELECT __PATH FROM Win32_ShadowCopy WHERE ID = '{shadow_id}'"
        ));
        // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY; shadow_id strictly validated.
        let enumerator = unsafe {
            services.ExecQuery(
                &wql,
                &query,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
        }
        .map_err(|e| {
            format!(
                "WMI ExecQuery(Win32_ShadowCopy __PATH) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;

        // SAFETY: enforce PKT_PRIVACY on enumerator proxy.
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
            format!(
                "CoSetProxyBlanket(Win32_ShadowCopy delete enumerator) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;

        let mut objs: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0u32;
        // SAFETY: valid enumerator and single-element output buffer; HRESULT checked immediately.
        let hr = unsafe { enumerator.Next(WMI_NEXT_TIMEOUT_MS, &mut objs, &mut returned) };
        if hr.0 == WBEM_S_FALSE.0 || returned == 0 {
            // Target shadow copy does not exist: treat as idempotent success.
            return Ok(());
        }
        if hr.0 != WBEM_S_NO_ERROR.0 {
            return Err(format!(
                "IEnumWbemClassObject::Next(Win32_ShadowCopy delete) 失败（HRESULT {}）",
                fmt_hresult(hr.0)
            ));
        }
        let Some(obj) = objs[0].take() else {
            return Ok(());
        };
        let instance_path = read_wmi_string(&obj, w!("__PATH"), "__PATH")?
            .unwrap_or_else(|| format!("Win32_ShadowCopy.ID=\"{shadow_id}\""));
        let path_bstr = BSTR::from(instance_path);

        // SAFETY: valid IWbemServices proxy secured with PKT_PRIVACY and verified instance path.
        match unsafe { services.DeleteInstance(&path_bstr, Default::default(), None, None) } {
            Ok(()) => Ok(()),
            Err(err) if err.code().0 == WBEM_E_NOT_FOUND.0 => Ok(()),
            Err(err) => Err(format!(
                "IWbemServices::DeleteInstance({shadow_id}) 失败（HRESULT {}）",
                fmt_hresult(err.code().0)
            )),
        }
    }

    /// RAII wrapper ensuring `VariantClear` releases any BSTR/COM storage inside `VARIANT`.
    #[derive(Default)]
    struct VariantGuard(VARIANT);

    impl Drop for VariantGuard {
        fn drop(&mut self) {
            // SAFETY: self.0 is always an initialized VARIANT or zeroed VT_EMPTY.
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
        unsafe { obj.Get(name, 0, &mut vg.0, None, None) }.map_err(|e| {
            format!(
                "IWbemClassObject::Get({field}) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;
        extract_variant_u32(&vg.0, field)
    }

    fn read_wmi_string(
        obj: &IWbemClassObject,
        name: PCWSTR,
        field: &str,
    ) -> Result<Option<String>, String> {
        let mut vg = VariantGuard::default();
        // SAFETY: valid IWbemClassObject and writable initialized VARIANT.
        unsafe { obj.Get(name, 0, &mut vg.0, None, None) }.map_err(|e| {
            format!(
                "IWbemClassObject::Get({field}) 失败（HRESULT {}）",
                fmt_hresult(e.code().0)
            )
        })?;
        extract_variant_string(&vg.0, field)
    }
}

#[cfg(windows)]
pub use win_wmi_vss::{VssShadowGuard, WinVssManager, WinVssShadowHandle};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const GUID_A: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}";
    const GUID_B: &str = "{a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90}";

    #[test]
    fn is_valid_vss_shadow_id_accepts_canonical_guids_and_blocks_wql_injection() {
        assert!(is_valid_vss_shadow_id(GUID_A));
        assert!(is_valid_vss_shadow_id(GUID_B));
        assert!(is_valid_vss_shadow_id(
            "{00000000-0000-0000-0000-000000000000}"
        ));
        assert!(is_valid_vss_shadow_id(
            "{FfEeDdCc-BbAa-9988-7766-554433221100}"
        ));

        // Single quotes / WQL injection payloads
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}' OR '1'='1"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDE'0}"
        ));
        assert!(!is_valid_vss_shadow_id(
            "'{12345678-9ABC-DEF0-1234-56789ABCDEF0}'"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}; DROP"
        ));

        // Wrong length / missing braces / wrong hyphen positions / non-hex / whitespace
        assert!(!is_valid_vss_shadow_id(""));
        assert!(!is_valid_vss_shadow_id(
            "12345678-9ABC-DEF0-1234-56789ABCDEF0"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEF}"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEF00}"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEFG}"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{123456789-ABC-DEF0-1234-56789ABCDEF0}"
        ));
        assert!(!is_valid_vss_shadow_id(
            " {12345678-9ABC-DEF0-1234-56789ABCDEF0}"
        ));
        assert!(!is_valid_vss_shadow_id(
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}\n"
        ));
    }

    #[test]
    fn normalize_vss_volume_root_and_return_code_diagnostics() {
        assert_eq!(normalize_vss_volume_root("c").unwrap(), r"C:\");
        assert_eq!(normalize_vss_volume_root("C:").unwrap(), r"C:\");
        assert_eq!(normalize_vss_volume_root(r" d:\ ").unwrap(), r"D:\");
        assert_eq!(normalize_vss_volume_root(r"\\?\e:\").unwrap(), r"E:\");
        assert_eq!(normalize_vss_volume_root(r"\\.\f:").unwrap(), r"F:\");
        assert!(normalize_vss_volume_root("").is_err());
        assert!(normalize_vss_volume_root(r"C:\Windows").is_err());
        assert!(normalize_vss_volume_root(r"\\server\share").is_err());

        for code in [5u32, 6, 8, 12] {
            let desc = describe_vss_create_return_code(code);
            assert!(
                !desc.is_empty() && !desc.contains("未文档化"),
                "expected explicit diagnostic for ReturnValue={code}"
            );
        }
    }

    #[test]
    fn vss_orphan_journal_atomic_roundtrip_and_idempotent_remove() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("op-001.rslim-vssjournal");

        let rec1 = VssOrphanJournal {
            version: VSS_JOURNAL_VERSION,
            op_id: "op-001".to_string(),
            created_at_unix_ms: 1_700_000_000_000,
            shadow_ids: vec![GUID_A.to_string()],
        };
        write_vss_journal_atomically(&path, &rec1).expect("initial write");
        assert_eq!(load_vss_journal(&path).expect("load 1"), rec1);

        // Atomic overwrite with updated shadow_ids.
        let rec2 = VssOrphanJournal {
            shadow_ids: vec![GUID_A.to_string(), GUID_B.to_string()],
            ..rec1
        };
        write_vss_journal_atomically(&path, &rec2).expect("atomic overwrite");
        assert_eq!(load_vss_journal(&path).expect("load 2"), rec2);

        // Writing invalid ShadowID is rejected without clobbering the existing journal.
        let bad = VssOrphanJournal {
            version: VSS_JOURNAL_VERSION,
            op_id: "op-bad".to_string(),
            created_at_unix_ms: 1_700_000_000_001,
            shadow_ids: vec!["{bad}' OR '1'='1".to_string()],
        };
        assert!(write_vss_journal_atomically(&path, &bad).is_err());
        assert_eq!(load_vss_journal(&path).expect("existing preserved"), rec2);

        remove_vss_journal(&path).expect("remove 1");
        assert!(!path.exists());
        // Removing an already-absent journal is idempotent.
        remove_vss_journal(&path).expect("remove 2");
    }

    #[test]
    fn sweep_orphan_vss_journals_deletes_on_full_success_and_retains_on_partial_failure() {
        let dir = TempDir::new().expect("tempdir");
        let ok_journal = dir.path().join("01-ok.rslim-vssjournal");
        let partial_journal = dir.path().join("02-partial.rslim-vssjournal");
        let unrelated = dir.path().join("keep-me.txt");
        fs::write(&unrelated, b"untouched").expect("write unrelated");

        write_vss_journal_atomically(
            &ok_journal,
            &VssOrphanJournal {
                version: VSS_JOURNAL_VERSION,
                op_id: "op-ok".to_string(),
                created_at_unix_ms: 1_700_000_000_010,
                shadow_ids: vec![GUID_A.to_string()],
            },
        )
        .expect("write ok journal");

        write_vss_journal_atomically(
            &partial_journal,
            &VssOrphanJournal {
                version: VSS_JOURNAL_VERSION,
                op_id: "op-partial".to_string(),
                created_at_unix_ms: 1_700_000_000_020,
                shadow_ids: vec![GUID_A.to_string(), GUID_B.to_string()],
            },
        )
        .expect("write partial journal");

        let mut deleted_calls: Vec<String> = Vec::new();
        let report = sweep_orphan_vss_journals(dir.path(), |sid| {
            deleted_calls.push(sid.to_string());
            if sid == GUID_B {
                Err("模拟 VSS 服务暂时不可用".to_string())
            } else {
                Ok(())
            }
        })
        .expect("sweep 1");

        assert_eq!(report.journals_scanned, 2);
        assert_eq!(report.journals_removed, 1);
        assert_eq!(report.journals_retained, 1);
        assert_eq!(report.shadows_deleted, 2); // GUID_A in ok_journal + GUID_A in partial_journal
        assert_eq!(report.invalid_shadow_ids_skipped, 0);
        assert_eq!(report.errors.len(), 1);
        assert!(!ok_journal.exists(), "all-success journal must be removed");
        assert!(
            partial_journal.exists(),
            "partial-failure journal must be retained"
        );
        assert!(unrelated.exists(), "non-journal file must stay untouched");
        assert_eq!(deleted_calls, vec![GUID_A, GUID_A, GUID_B]);

        // Second sweep where GUID_A is already gone (idempotent Ok) and GUID_B now succeeds.
        let mut retry_calls: Vec<String> = Vec::new();
        let report2 = sweep_orphan_vss_journals(dir.path(), |sid| {
            retry_calls.push(sid.to_string());
            Ok(())
        })
        .expect("sweep 2");

        assert_eq!(report2.journals_scanned, 1);
        assert_eq!(report2.journals_removed, 1);
        assert_eq!(report2.journals_retained, 0);
        assert_eq!(report2.shadows_deleted, 2);
        assert!(report2.errors.is_empty());
        assert!(!partial_journal.exists(), "recovered journal must be removed");
        assert_eq!(retry_calls, vec![GUID_A, GUID_B]);
    }

    #[test]
    fn sweep_orphan_vss_journals_blocks_tampered_invalid_guid_from_callback() {
        let dir = TempDir::new().expect("tempdir");
        let tampered_journal = dir.path().join("tampered.rslim-vssjournal");
        let raw_json = serde_json::json!({
            "version": VSS_JOURNAL_VERSION,
            "op_id": "op-tampered",
            "created_at_unix_ms": 1_700_000_000_030u64,
            "shadow_ids": [
                "{12345678-9ABC-DEF0-1234-56789ABCDEF0}' OR '1'='1",
                GUID_A
            ]
        });
        fs::write(&tampered_journal, serde_json::to_vec(&raw_json).unwrap())
            .expect("write tampered json");

        let mut seen: Vec<String> = Vec::new();
        let report = sweep_orphan_vss_journals(dir.path(), |sid| {
            seen.push(sid.to_string());
            Ok(())
        })
        .expect("sweep tampered");

        assert_eq!(seen, vec![GUID_A]);
        assert_eq!(report.journals_scanned, 1);
        assert_eq!(report.journals_removed, 0);
        assert_eq!(report.journals_retained, 1);
        assert_eq!(report.shadows_deleted, 1);
        assert_eq!(report.invalid_shadow_ids_skipped, 1);
        assert_eq!(report.errors.len(), 1);
        assert!(tampered_journal.exists());
    }
}
