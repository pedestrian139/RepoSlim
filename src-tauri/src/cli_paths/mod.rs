//! CLI command download & cache path management ("软件搬家 → 命令路径").
//!
//! Architecture:
//! - Two-phase IPC: `scan_cli_paths` (fast metadata) + `measure_cli_path_sizes` (async Rayon sizing).
//! - All target paths pass C1–C7 namespace/system/reparse/drive/length/character guards before any write.
//! - Zero external commands, zero UAC, never writes `HKLM`, never deletes or moves user caches.

pub mod catalog;
pub mod config_files;
pub mod env_win;
pub mod ledger;
pub mod old_cache_cleaner;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::cli_paths::catalog::{
    find_tool_spec, is_on_system_drive, read_key_state, resolve_config_file_path,
    resolve_local_app_data, resolve_user_home, scan_all_tools, system_drive_letter, ToolKeyKind,
    ToolSpec,
};
use crate::cli_paths::config_files::{ConfigRollbackAction, WingetFieldBaseline};
use crate::cli_paths::env_win::{RegEnvValue, RegValueKind};
use crate::cli_paths::ledger::{
    backup_config_file_once, load_ledger, now_unix_ms, save_ledger,
    upsert_ledger_entry_preserving_baseline, CliLedgerEntry, ConfigKeyBaseline,
};
use crate::migrator::preflight::{is_common_container_path, is_protected_system_path};
use crate::rules::blacklist::{is_blacklisted, is_blocked_windows_namespace};
use crate::rules::path_norm::{has_reparse_ancestor, is_symlink_or_reparse, strip_verbatim_prefix_str};
use crate::rules::to_fs_path;

pub const MAX_TARGET_ROOT_LEN: usize = 120;
pub const MAX_TOOL_TARGET_LEN: usize = 160;
const FORBIDDEN_PATH_CHARS: &[char] = &['#', ';', '"', '\'', '\r', '\n', '|', '<', '>', '*', '?'];
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// IPC DTOs (strictly camelCase)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CliToolGroup {
    SafeCache,
    AdvancedStateful,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CliToolStatus {
    OnSystemDrive,
    RedirectedOffSystemDrive,
    JunctionMigrated,
    NotDetected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CliCarrierKind {
    EnvVar,
    IniFile,
    JsoncFile,
    XmlFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CliValueSource {
    Hkcu,
    Hklm,
    ConfigFile,
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CliEffectiveTiming {
    ImmediateConfigFile,
    RestartTerminal,
    RestartAppService,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliKeyCurrentState {
    pub key_id: String,
    pub label: String,
    pub display_key: String,
    pub effective_value: Option<String>,
    pub default_value: Option<String>,
    pub source: CliValueSource,
    pub target_subdir: String,
    pub optional_flag: Option<String>,
    pub is_junction_migrated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliToolStatusItem {
    pub id: String,
    pub name: String,
    pub group: CliToolGroup,
    pub status: CliToolStatus,
    pub carrier_kind: CliCarrierKind,
    pub carrier_path: Option<String>,
    pub effective_timing: CliEffectiveTiming,
    pub detected: bool,
    pub primary_effective_path: Option<String>,
    pub primary_source: CliValueSource,
    pub old_default_path: Option<String>,
    pub old_default_exists: bool,
    #[serde(default)]
    pub can_trash_old_default: bool,
    pub can_rollback: bool,
    pub has_existing_toolchains: bool,
    pub updates_path_env: bool,
    pub keys: Vec<CliKeyCurrentState>,
    pub notes: Vec<String>,
    pub risk_note: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathsScanResult {
    pub system_drive: String,
    pub suggested_target_root: String,
    pub tools: Vec<CliToolStatusItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliSizeMeasureRequest {
    pub tool_id: String,
    pub path: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliSizeMeasureResult {
    pub tool_id: String,
    pub path: String,
    pub role: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliToolChangeInput {
    pub tool_id: String,
    #[serde(default)]
    pub custom_target_path: Option<String>,
    #[serde(default)]
    pub include_install_root: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathChangeRequest {
    pub target_root: String,
    pub items: Vec<CliToolChangeInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliKeyDiff {
    pub key_id: String,
    pub display_key: String,
    pub old_value: Option<String>,
    pub old_source: CliValueSource,
    pub new_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathEnvDiff {
    pub action: String,
    pub entry: String,
    pub already_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliToolDiffPreview {
    pub tool_id: String,
    pub tool_name: String,
    pub carrier_kind: CliCarrierKind,
    pub carrier_label: String,
    pub effective_timing: CliEffectiveTiming,
    pub key_diffs: Vec<CliKeyDiff>,
    pub path_env_diff: Option<CliPathEnvDiff>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathPreviewResult {
    pub valid: bool,
    pub normalized_target_root: String,
    pub diffs: Vec<CliToolDiffPreview>,
    pub global_errors: Vec<String>,
    pub global_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliToolApplyItemResult {
    pub tool_id: String,
    pub tool_name: String,
    pub success: bool,
    pub effective_timing: CliEffectiveTiming,
    pub message: String,
    pub applied_targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathApplyReport {
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub broadcasted_env_change: bool,
    pub items: Vec<CliToolApplyItemResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathRollbackResult {
    pub tool_id: String,
    pub tool_name: String,
    pub success: bool,
    pub broadcasted_env_change: bool,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Path Normalization & C1–C7 Security Guardrails
// ---------------------------------------------------------------------------

pub(crate) fn is_bare_drive_root(s: &str) -> bool {
    let trimmed = s.trim().replace('/', r"\");
    let b = trimmed.as_bytes();
    match b.len() {
        2 => b[0].is_ascii_alphabetic() && b[1] == b':',
        3 => b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\',
        _ => false,
    }
}

pub(crate) fn normalize_clean_win_path(raw: &str) -> String {
    let trimmed = strip_verbatim_prefix_str(raw.trim()).replace('/', r"\");
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = (b[0] as char).to_ascii_uppercase();
        let rest = trimmed[2..].trim_end_matches('\\');
        if rest.is_empty() {
            return format!(r"{drive}:\");
        }
        // Collapse repeated backslashes inside the tail
        let segs: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            return format!(r"{drive}:\");
        }
        return format!(r"{drive}:\{}", segs.join(r"\"));
    }
    trimmed.trim_end_matches('\\').to_string()
}

fn join_win_path(base: &str, sub: &str) -> String {
    let clean_base = normalize_clean_win_path(base);
    let clean_sub = sub.trim().replace('/', r"\").trim_matches('\\').to_string();
    if clean_base.is_empty() {
        return clean_sub;
    }
    if clean_sub.is_empty() {
        return clean_base;
    }
    if clean_base.ends_with('\\') {
        format!("{clean_base}{clean_sub}")
    } else {
        format!(r"{clean_base}\{clean_sub}")
    }
}

pub(crate) fn paths_same_or_parent_child(a: &str, b: &str) -> bool {
    let na = normalize_clean_win_path(a).to_ascii_lowercase();
    let nb = normalize_clean_win_path(b).to_ascii_lowercase();
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let pa = if na.ends_with('\\') { na.clone() } else { format!(r"{na}\") };
    let pb = if nb.ends_with('\\') { nb.clone() } else { format!(r"{nb}\") };
    nb.starts_with(&pa) || na.starts_with(&pb)
}

fn contains_forbidden_chars(raw: &str) -> Option<char> {
    let clean = strip_verbatim_prefix_str(raw.trim());
    for (idx, ch) in clean.char_indices() {
        if FORBIDDEN_PATH_CHARS.contains(&ch) {
            return Some(ch);
        }
        // Only index 1 (`C:`) may contain a colon.
        if ch == ':' && idx != 1 {
            return Some(ch);
        }
    }
    None
}

fn has_non_ascii_or_space(raw: &str) -> bool {
    raw.chars().any(|c| c.is_whitespace() || !c.is_ascii())
}

/// Pure cross-platform validation for either a batch target root or a per-tool destination path.
pub fn validate_target_path_pure(
    raw: &str,
    is_root: bool,
    sys_drive: &str,
    existing_paths_to_disjoint: &[&str],
) -> (String, Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let trimmed = raw.trim();

    if trimmed.is_empty() {
        errors.push(if is_root {
            "目标根目录不能为空".to_string()
        } else {
            "目标路径不能为空".to_string()
        });
        return (String::new(), errors, warnings);
    }

    // C1-C7 device / NT namespace & UNC rejection (check raw before stripping prefixes).
    if is_blocked_windows_namespace(trimmed) {
        errors.push(format!("禁止使用设备或 NT 命名空间路径：{trimmed}"));
        return (trimmed.to_string(), errors, warnings);
    }
    if trimmed.starts_with(r"\\") && !trimmed.starts_with(r"\\?\") {
        errors.push(format!("禁止使用网络 UNC 路径作为缓存目标：{trimmed}"));
        return (trimmed.to_string(), errors, warnings);
    }
    if let Some(bad_ch) = contains_forbidden_chars(trimmed) {
        let shown = match bad_ch {
            '\r' => "\\r".to_string(),
            '\n' => "\\n".to_string(),
            c => c.to_string(),
        };
        errors.push(format!("路径包含非法或危险字符 `{shown}`：{trimmed}"));
        return (trimmed.to_string(), errors, warnings);
    }

    let normalized = normalize_clean_win_path(trimmed);
    let b = normalized.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        errors.push(format!("请输入有效的绝对盘符路径（例如 D:\\DevCache）：{trimmed}"));
        return (normalized, errors, warnings);
    }

    // Reject path traversal segments in user input.
    if normalized
        .split(['\\', '/'])
        .any(|seg| seg == ".." || seg == ".")
    {
        errors.push(format!("路径不得包含 `.` 或 `..` 相对跳转段：{normalized}"));
        return (normalized, errors, warnings);
    }

    let max_len = if is_root {
        MAX_TARGET_ROOT_LEN
    } else {
        MAX_TOOL_TARGET_LEN
    };
    if normalized.chars().count() > max_len {
        errors.push(format!(
            "路径长度超过安全上限（最多 {max_len} 字符，防 MAX_PATH 溢出）：当前 {} 字符",
            normalized.chars().count()
        ));
        return (normalized, errors, warnings);
    }

    let bare = is_bare_drive_root(&normalized);
    if bare {
        if is_on_system_drive(&normalized, sys_drive) {
            errors.push(format!("禁止将系统盘根目录 {normalized} 设为目标路径"));
            return (normalized, errors, warnings);
        }
        if !is_root {
            errors.push(format!("单工具目标目录不能是裸盘符根目录：{normalized}"));
            return (normalized, errors, warnings);
        }
        warnings.push(format!(
            "当前选择的是裸盘符根目录（{normalized}），建议新建如 {normalized}DevCache 的独立子文件夹以便管理。"
        ));
    } else {
        let p = Path::new(&normalized);
        if is_protected_system_path(p)
            || is_common_container_path(p)
            || is_blacklisted(p)
        {
            errors.push(format!("目标路径命中系统禁区或公共容器红线，已拦截：{normalized}"));
            return (normalized, errors, warnings);
        }
    }

    for &old in existing_paths_to_disjoint {
        if !old.trim().is_empty() && paths_same_or_parent_child(&normalized, old) {
            errors.push(format!(
                "目标目录（{normalized}）与当前/旧目录（{old}）相同或互为父子路径，已拦截。"
            ));
            return (normalized, errors, warnings);
        }
    }

    if has_non_ascii_or_space(&normalized) {
        warnings.push(
            "目标路径包含空格或非 ASCII（如中文）字符，部分原生构建工具（node-gyp / pip / cmake）可能报错，建议使用纯英文无空格路径。"
                .to_string(),
        );
    }
    if is_on_system_drive(&normalized, sys_drive) {
        warnings.push(format!(
            "目标盘仍位于系统盘 {sys_drive}:\\，改道后无法释放系统盘空间。"
        ));
    }

    (normalized, errors, warnings)
}

#[cfg(windows)]
fn validate_windows_volume_and_reparse(path_str: &str) -> Vec<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};

    const DRIVE_FIXED: u32 = 3;
    let mut errors = Vec::new();

    let Some(drive_ch) = catalog::extract_drive_letter(path_str) else {
        errors.push(format!("无法识别盘符：{path_str}"));
        return errors;
    };
    let root_str = format!(r"{drive_ch}:\");
    let wide_root: Vec<u16> = OsStr::new(&root_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let dtype = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
    if dtype != DRIVE_FIXED {
        errors.push(format!(
            "目标磁盘 {root_str} 不是本地固定硬盘（禁止指向 U 盘/移动硬盘/网络盘）"
        ));
        return errors;
    }

    let mut fs_buf = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        errors.push(format!("无法读取磁盘 {root_str} 文件系统信息"));
        return errors;
    }
    let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let fs_name = String::from_utf16_lossy(&fs_buf[..len]);
    if !fs_name.eq_ignore_ascii_case("NTFS") {
        errors.push(format!(
            "目标磁盘 {root_str} 文件系统为 {fs_name}，仅支持 NTFS 固定磁盘"
        ));
        return errors;
    }

    let p = Path::new(path_str);
    if has_reparse_ancestor(p).unwrap_or(false) {
        errors.push(format!(
            "目标路径或其祖先目录包含符号链接 / NTFS Junction，已拦截：{path_str}"
        ));
    }
    errors
}

#[cfg(not(windows))]
fn validate_windows_volume_and_reparse(path_str: &str) -> Vec<String> {
    let p = Path::new(path_str);
    if has_reparse_ancestor(p).unwrap_or(false) {
        return vec![format!("目标路径或其祖先目录包含符号链接，已拦截：{path_str}")];
    }
    Vec::new()
}

fn find_nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if to_fs_path(cur).is_dir() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn probe_dir_writable(dir: &Path) -> Result<(), String> {
    let fs_dir = to_fs_path(dir);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_path = fs_dir.join(format!(".reposlim_write_probe_{}_{seq}.tmp", std::process::id()));
    let mut file = File::create(&probe_path)
        .map_err(|err| format!("目标目录不可写（{}）：{err}", dir.display()))?;
    let write_res = file.write_all(b"ok");
    drop(file);
    let _ = fs::remove_file(&probe_path);
    write_res.map_err(|err| format!("目标目录写入探测失败（{}）：{err}", dir.display()))
}

fn probe_writable_ancestor(target: &str) -> Result<(), String> {
    let p = Path::new(target);
    let Some(ancestor) = find_nearest_existing_ancestor(p) else {
        return Err(format!("目标路径所在磁盘或上级目录不存在：{target}"));
    };
    probe_dir_writable(&ancestor)
}

fn ensure_and_probe_target_dir(target: &str) -> Result<(), String> {
    let fs_target = to_fs_path(Path::new(target));
    fs::create_dir_all(&fs_target)
        .map_err(|err| format!("创建目标目录失败（{target}）：{err}"))?;
    probe_dir_writable(Path::new(target))
}

fn suggest_default_target_root(sys_drive: &str) -> String {
    #[cfg(windows)]
    {
        let sys_ch = sys_drive.chars().next().unwrap_or('C').to_ascii_uppercase();
        for ch in 'D'..='Z' {
            if ch == sys_ch {
                continue;
            }
            let root = format!(r"{ch}:\");
            if validate_windows_volume_and_reparse(&root).is_empty() {
                return format!(r"{ch}:\DevCache");
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = sys_drive;
    }
    r"D:\DevCache".to_string()
}

fn carrier_label(spec: &ToolSpec, config_path: Option<&Path>) -> String {
    match spec.carrier_kind {
        CliCarrierKind::EnvVar => r"HKCU\Environment".to_string(),
        CliCarrierKind::IniFile | CliCarrierKind::JsoncFile | CliCarrierKind::XmlFile => config_path
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "配置文件".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Two-Phase Public API
// ---------------------------------------------------------------------------

/// Phase 1: fast metadata-only scan of all 12 CLI tools (no recursive directory size traversal).
pub fn scan_cli_paths(app_data_dir: &Path) -> Result<CliPathsScanResult, String> {
    let ledger = load_ledger(app_data_dir)?;
    let sys_drive = system_drive_letter();
    let suggested_target_root = suggest_default_target_root(&sys_drive);
    let tools = scan_all_tools(&ledger);
    Ok(CliPathsScanResult {
        system_drive: sys_drive,
        suggested_target_root,
        tools,
    })
}

/// Phase 2: concurrent non-following directory size measurement (`FindFirstFileExW` on Windows).
pub fn measure_cli_path_sizes(
    requests: Vec<CliSizeMeasureRequest>,
) -> Result<Vec<CliSizeMeasureResult>, String> {
    let results = requests
        .into_par_iter()
        .map(|req| {
            let trimmed = req.path.trim();
            if trimmed.is_empty() {
                return CliSizeMeasureResult {
                    tool_id: req.tool_id,
                    path: req.path,
                    role: req.role,
                    size_bytes: 0,
                    file_count: 0,
                    exists: false,
                };
            }
            let p = Path::new(trimmed);
            let fs_p = to_fs_path(p);
            let Ok(meta) = fs::symlink_metadata(&fs_p) else {
                return CliSizeMeasureResult {
                    tool_id: req.tool_id,
                    path: req.path,
                    role: req.role,
                    size_bytes: 0,
                    file_count: 0,
                    exists: false,
                };
            };
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return CliSizeMeasureResult {
                    tool_id: req.tool_id,
                    path: req.path,
                    role: req.role,
                    size_bytes: 0,
                    file_count: 0,
                    exists: true,
                };
            }
            let (size_bytes, file_count) = measure_dir_no_follow(p);
            CliSizeMeasureResult {
                tool_id: req.tool_id,
                path: req.path,
                role: req.role,
                size_bytes,
                file_count,
                exists: true,
            }
        })
        .collect();
    Ok(results)
}

#[cfg(windows)]
pub(crate) fn measure_dir_no_follow(root: &Path) -> (u64, u64) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
        WIN32_FIND_DATAW,
    };

    struct FindGuard(HANDLE);
    impl Drop for FindGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    let mut stack = vec![to_fs_path(root)];
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;

    while let Some(dir) = stack.pop() {
        let mut pattern = dir.as_os_str().to_os_string();
        if !dir.to_string_lossy().ends_with('\\') {
            pattern.push(r"\");
        }
        pattern.push("*");
        let wide: Vec<u16> = OsStr::new(&pattern)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let handle = unsafe {
            FindFirstFileExW(
                wide.as_ptr(),
                FindExInfoBasic,
                (&mut data as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            continue;
        }
        let _guard = FindGuard(handle);

        loop {
            let name_len = data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.cFileName.len());
            let name = String::from_utf16_lossy(&data.cFileName[..name_len]);
            if name != "." && name != ".." {
                let attrs = data.dwFileAttributes;
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
                    if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        stack.push(dir.join(&name));
                    } else {
                        let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                        total_bytes = total_bytes.saturating_add(size);
                        total_files = total_files.saturating_add(1);
                    }
                }
            }
            let more = unsafe { FindNextFileW(handle, &mut data) };
            if more == 0 {
                break;
            }
        }
    }
    (total_bytes, total_files)
}

#[cfg(not(windows))]
pub(crate) fn measure_dir_no_follow(root: &Path) -> (u64, u64) {
    let mut stack = vec![root.to_path_buf()];
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                total_files = total_files.saturating_add(1);
            }
        }
    }
    (total_bytes, total_files)
}

/// Computes full validation + transparent Diff preview for batch or single-tool edits.
pub fn preview_cli_path_changes(
    req: CliPathChangeRequest,
    _app_data_dir: &Path,
) -> Result<CliPathPreviewResult, String> {
    let home = resolve_user_home();
    let local_app_data = resolve_local_app_data(&home);
    let sys_drive = system_drive_letter();

    let mut global_errors = Vec::new();
    let mut global_warnings = Vec::new();
    let mut normalized_root = String::new();

    let needs_root = req
        .items
        .iter()
        .any(|item| item.custom_target_path.as_deref().unwrap_or("").trim().is_empty());

    if needs_root || !req.target_root.trim().is_empty() {
        let (norm, errs, warns) =
            validate_target_path_pure(&req.target_root, true, &sys_drive, &[]);
        normalized_root = norm;
        global_errors.extend(errs);
        global_warnings.extend(warns);
        if global_errors.is_empty() && cfg!(windows) {
            global_errors.extend(validate_windows_volume_and_reparse(&normalized_root));
            if global_errors.is_empty() {
                if let Err(err) = probe_writable_ancestor(&normalized_root) {
                    global_errors.push(err);
                }
            }
        }
    }

    let mut diffs = Vec::new();
    for item in &req.items {
        let Some(spec) = find_tool_spec(&item.tool_id) else {
            global_errors.push(format!("未知的工具 ID：{}", item.tool_id));
            continue;
        };

        let config_path = resolve_config_file_path(spec, &home, &local_app_data);
        let mut tool_errors = Vec::new();
        let mut tool_warnings = Vec::new();

        let winget_map = if spec.carrier_kind == CliCarrierKind::JsoncFile {
            match config_path.as_deref().map(config_files::read_winget_settings) {
                Some(Ok(m)) => m,
                Some(Err(err)) => {
                    tool_errors.push(err);
                    None
                }
                None => None,
            }
        } else {
            None
        };

        // Fail closed on UTF-16 / invalid UTF-8 existing INI config files.
        if spec.carrier_kind == CliCarrierKind::IniFile {
            if let Some(ref cfg_p) = config_path {
                match config_files::read_config_bytes_optional(cfg_p) {
                    Ok(Some(bytes)) => {
                        if let Err(err) = config_files::decode_utf8_strict(&bytes) {
                            tool_errors.push(err);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => tool_errors.push(err),
                }
            }
        }

        // Fail closed on malformed XML or non-UTF-8 Maven settings.xml.
        if spec.carrier_kind == CliCarrierKind::XmlFile {
            if let Some(ref cfg_p) = config_path {
                match config_files::read_config_bytes_optional(cfg_p) {
                    Ok(Some(bytes)) => {
                        if let Err(err) = config_files::read_maven_local_repository_from_bytes(&bytes) {
                            tool_errors.push(err);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => tool_errors.push(err),
                }
            }
        }

        // Check override env conflicts strictly via persistent registry & Cargo existing toolchains
        tool_warnings.extend(catalog::collect_override_env_warnings(spec));
        if spec.id == "cargo_rustup" {
            let tc = home.join(".rustup").join("toolchains");
            if tc.is_dir() && fs::read_dir(&tc).map(|mut r| r.next().is_some()).unwrap_or(false) {
                tool_warnings.push(
                    "检测到已有 Rust 工具链，直接改变量会导致新终端找不到旧工具链；建议优先在「全部软件」中做目录联接。"
                        .to_string(),
                );
            }
        }

        let custom_override = item
            .custom_target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut key_diffs = Vec::new();
        let mut cargo_new_home: Option<String> = None;

        for key_spec in spec.keys {
            if key_spec.optional_flag == Some("includeInstallRoot") && !item.include_install_root {
                continue;
            }
            let (old_val, old_source, default_val) = read_key_state(
                spec,
                key_spec,
                config_path.as_deref(),
                winget_map.as_ref(),
                &home,
                &local_app_data,
            );

            let candidate_raw = if let Some(custom) = custom_override {
                if spec.keys.len() == 1 || spec.id == "winget" && key_spec.optional_flag.is_some() {
                    custom.to_string()
                } else {
                    join_win_path(custom, key_spec.target_subdir)
                }
            } else {
                join_win_path(&normalized_root, key_spec.target_subdir)
            };

            let mut disjoint = Vec::new();
            if let Some(ref o) = old_val {
                disjoint.push(o.as_str());
            }
            if let Some(ref d) = default_val {
                disjoint.push(d.as_str());
            }

            let (norm_target, errs, warns) =
                validate_target_path_pure(&candidate_raw, false, &sys_drive, &disjoint);
            tool_errors.extend(errs);
            for w in warns {
                if !tool_warnings.contains(&w) && !global_warnings.contains(&w) {
                    tool_warnings.push(w);
                }
            }

            if cfg!(windows) && tool_errors.is_empty() {
                tool_errors.extend(validate_windows_volume_and_reparse(&norm_target));
                if tool_errors.is_empty() {
                    if let Err(err) = probe_writable_ancestor(&norm_target) {
                        tool_errors.push(err);
                    }
                }
            }

            if spec.id == "cargo_rustup" && key_spec.id == "CARGO_HOME" {
                cargo_new_home = Some(norm_target.clone());
            }

            key_diffs.push(CliKeyDiff {
                key_id: key_spec.id.to_string(),
                display_key: key_spec.display_key.to_string(),
                old_value: old_val,
                old_source,
                new_value: norm_target,
            });
        }

        let path_env_diff = if spec.updates_cargo_path {
            cargo_new_home.as_deref().map(|cargo_home| {
                let bin_dir = join_win_path(cargo_home, "bin");
                let existing_path = env_win::read_hkcu_env("Path")
                    .ok()
                    .flatten()
                    .map(|v| v.value);
                let (_, added) = env_win::upsert_path_entry(existing_path.as_deref(), &bin_dir);
                CliPathEnvDiff {
                    action: if added {
                        "append".to_string()
                    } else {
                        "alreadyPresent".to_string()
                    },
                    entry: bin_dir,
                    already_present: !added,
                }
            })
        } else {
            None
        };

        diffs.push(CliToolDiffPreview {
            tool_id: spec.id.to_string(),
            tool_name: spec.name.to_string(),
            carrier_kind: spec.carrier_kind,
            carrier_label: carrier_label(spec, config_path.as_deref()),
            effective_timing: spec.effective_timing,
            key_diffs,
            path_env_diff,
            warnings: tool_warnings,
            errors: tool_errors,
        });
    }

    let valid = global_errors.is_empty()
        && !diffs.is_empty()
        && diffs.iter().all(|d| d.errors.is_empty());

    Ok(CliPathPreviewResult {
        valid,
        normalized_target_root: normalized_root,
        diffs,
        global_errors,
        global_warnings,
    })
}

/// Validates ALL requested changes up-front (fail-closed) before creating directories or writing
/// any config file / registry entry. Records first-write baselines atomically in the ledger.
pub fn apply_cli_path_changes(
    req: CliPathChangeRequest,
    app_data_dir: &Path,
) -> Result<CliPathApplyReport, String> {
    let preview = preview_cli_path_changes(req, app_data_dir)?;
    if !preview.valid {
        let mut reasons = preview.global_errors.clone();
        for d in &preview.diffs {
            for e in &d.errors {
                reasons.push(format!("{}：{e}", d.tool_name));
            }
        }
        return Err(if reasons.is_empty() {
            "没有可应用的有效变更".to_string()
        } else {
            format!("预检未通过，未写入任何配置：{}", reasons.join("；"))
        });
    }

    // Create & write-probe every target directory BEFORE modifying any config or registry value.
    for diff in &preview.diffs {
        for kd in &diff.key_diffs {
            ensure_and_probe_target_dir(&kd.new_value)?;
        }
        if let Some(ref pd) = diff.path_env_diff {
            ensure_and_probe_target_dir(&pd.entry)?;
        }
    }

    let home = resolve_user_home();
    let local_app_data = resolve_local_app_data(&home);
    let mut ledger = load_ledger(app_data_dir)?;
    let now = now_unix_ms();
    let mut touched_env = false;
    let mut results = Vec::new();
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;

    for diff in preview.diffs {
        let Some(spec) = find_tool_spec(&diff.tool_id) else {
            failed_count += 1;
            results.push(CliToolApplyItemResult {
                tool_id: diff.tool_id,
                tool_name: diff.tool_name,
                success: false,
                effective_timing: diff.effective_timing,
                message: "未找到工具定义".to_string(),
                applied_targets: Vec::new(),
            });
            continue;
        };

        let config_path = resolve_config_file_path(spec, &home, &local_app_data);
        let apply_res = apply_single_tool(
            spec,
            &diff,
            config_path.as_deref(),
            app_data_dir,
            &mut ledger,
            now,
        );

        match apply_res {
            Ok(did_touch_env) => {
                if did_touch_env {
                    touched_env = true;
                }
                succeeded_count += 1;
                results.push(CliToolApplyItemResult {
                    tool_id: diff.tool_id,
                    tool_name: diff.tool_name,
                    success: true,
                    effective_timing: diff.effective_timing,
                    message: "已应用新路径".to_string(),
                    applied_targets: diff.key_diffs.into_iter().map(|k| k.new_value).collect(),
                });
            }
            Err(err) => {
                failed_count += 1;
                results.push(CliToolApplyItemResult {
                    tool_id: diff.tool_id,
                    tool_name: diff.tool_name,
                    success: false,
                    effective_timing: diff.effective_timing,
                    message: err,
                    applied_targets: Vec::new(),
                });
            }
        }
    }

    save_ledger(app_data_dir, &ledger)?;

    Ok(CliPathApplyReport {
        succeeded_count,
        failed_count,
        broadcasted_env_change: touched_env,
        items: results,
    })
}

fn apply_single_tool(
    spec: &ToolSpec,
    diff: &CliToolDiffPreview,
    config_path: Option<&Path>,
    app_data_dir: &Path,
    ledger: &mut ledger::CliPathsLedger,
    now: u64,
) -> Result<bool, String> {
    let mut env_baselines: BTreeMap<String, Option<RegEnvValue>> = BTreeMap::new();
    let mut config_baselines: BTreeMap<String, ConfigKeyBaseline> = BTreeMap::new();
    let mut current_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut added_path_entries: Vec<String> = Vec::new();
    let mut path_existed_before: Option<bool> = None;
    let mut touched_env = false;

    let already_in_ledger = ledger.entries.contains_key(spec.id);
    let file_existed_before = config_path.map(|p| p.exists()).unwrap_or(false);
    let backup_file_path = if !already_in_ledger && file_existed_before {
        if let Some(cfg_p) = config_path {
            backup_config_file_once(app_data_dir, spec.id, cfg_p)?
        } else {
            None
        }
    } else {
        None
    };

    match spec.carrier_kind {
        CliCarrierKind::EnvVar => {
            for kd in &diff.key_diffs {
                let prev = env_win::read_hkcu_env(&kd.key_id)?;
                let write_kind = prev.as_ref().map(|v| v.kind).unwrap_or(RegValueKind::Sz);
                env_baselines.insert(kd.key_id.clone(), prev);
                env_win::write_hkcu_env(&kd.key_id, &kd.new_value, write_kind)?;
                current_targets.insert(kd.key_id.clone(), kd.new_value.clone());
                touched_env = true;
            }
            if let Some(ref pd) = diff.path_env_diff {
                let outcome = env_win::upsert_hkcu_path_entry(&pd.entry)?;
                path_existed_before = Some(outcome.path_value_existed_before);
                if outcome.added {
                    added_path_entries.push(pd.entry.clone());
                }
                touched_env = true;
            }
        }
        CliCarrierKind::IniFile => {
            let cfg_p = config_path.ok_or_else(|| "无法解析配置文件路径".to_string())?;
            let existing_bytes = config_files::read_config_bytes_optional(cfg_p)?;
            let mut next_bytes = existing_bytes.clone();
            for kd in &diff.key_diffs {
                let prev_val = config_files::read_ini_key(cfg_p, &kd.key_id)?;
                config_baselines.insert(
                    kd.key_id.clone(),
                    ConfigKeyBaseline {
                        original_value: prev_val,
                        section_existed_before: true,
                    },
                );
                next_bytes = Some(config_files::set_ini_key_in_bytes(
                    next_bytes.as_deref(),
                    &kd.key_id,
                    &kd.new_value,
                )?);
                current_targets.insert(kd.key_id.clone(), kd.new_value.clone());
            }
            if let Some(bytes) = next_bytes {
                config_files::atomic_write_config(cfg_p, &bytes)?;
            }
        }
        CliCarrierKind::JsoncFile => {
            let cfg_p = config_path.ok_or_else(|| "无法解析 WinGet settings.json 路径".to_string())?;
            let existing_bytes = config_files::read_config_bytes_optional(cfg_p)?;
            let existing_map = match existing_bytes.as_deref() {
                Some(b) => Some(config_files::parse_jsonc_object(b)?),
                None => None,
            };

            let mut updates: Vec<(&str, &str, &str)> = Vec::new();
            for kd in &diff.key_diffs {
                let Some(key_spec) = spec.keys.iter().find(|k| k.id == kd.key_id) else {
                    continue;
                };
                if let ToolKeyKind::WingetJson { section, field } = key_spec.kind {
                    let section_existed_before = existing_map
                        .as_ref()
                        .and_then(|m| m.get(section))
                        .is_some();
                    let original_value = existing_map
                        .as_ref()
                        .and_then(|m| config_files::read_winget_nested_string(m, section, field));
                    config_baselines.insert(
                        kd.key_id.clone(),
                        ConfigKeyBaseline {
                            original_value,
                            section_existed_before,
                        },
                    );
                    updates.push((section, field, kd.new_value.as_str()));
                    current_targets.insert(kd.key_id.clone(), kd.new_value.clone());
                }
            }
            let next_bytes =
                config_files::apply_winget_fields_in_bytes(existing_bytes.as_deref(), &updates)?;
            config_files::atomic_write_config(cfg_p, &next_bytes)?;
        }
        CliCarrierKind::XmlFile => {
            let cfg_p = config_path.ok_or_else(|| "无法解析 Maven settings.xml 路径".to_string())?;
            let existing_bytes = config_files::read_config_bytes_optional(cfg_p)?;
            let prev_val = match existing_bytes.as_deref() {
                Some(b) => config_files::read_maven_local_repository_from_bytes(b)?,
                None => None,
            };
            let mut next_bytes = existing_bytes;
            for kd in &diff.key_diffs {
                config_baselines.insert(
                    kd.key_id.clone(),
                    ConfigKeyBaseline {
                        original_value: prev_val.clone(),
                        section_existed_before: true,
                    },
                );
                next_bytes = Some(config_files::set_maven_local_repository_in_bytes(
                    next_bytes.as_deref(),
                    &kd.new_value,
                )?);
                current_targets.insert(kd.key_id.clone(), kd.new_value.clone());
            }
            if let Some(bytes) = next_bytes {
                config_files::atomic_write_config(cfg_p, &bytes)?;
            }
        }
    }

    upsert_ledger_entry_preserving_baseline(
        ledger,
        CliLedgerEntry {
            tool_id: spec.id.to_string(),
            carrier_kind: spec.carrier_kind,
            config_file_path: config_path.map(|p| p.to_string_lossy().to_string()),
            file_existed_before,
            backup_file_path,
            env_baselines,
            config_baselines,
            path_existed_before,
            added_path_entries,
            current_targets,
            first_applied_at: now,
            updated_at: now,
        },
    );

    Ok(touched_env)
}

/// Performs key-level rollback of a single RepoSlim-managed tool to its original pre-RepoSlim baseline.
pub fn rollback_cli_path(
    tool_id: &str,
    app_data_dir: &Path,
) -> Result<CliPathRollbackResult, String> {
    let spec = find_tool_spec(tool_id)
        .ok_or_else(|| format!("未知的工具 ID：{tool_id}"))?;
    let mut ledger = load_ledger(app_data_dir)?;
    let entry = ledger
        .entries
        .get(tool_id)
        .cloned()
        .ok_or_else(|| format!("{} 当前没有可还原的 RepoSlim 修改记录", spec.name))?;

    let mut touched_env = false;

    match entry.carrier_kind {
        CliCarrierKind::EnvVar => {
            for (name, orig_opt) in &entry.env_baselines {
                match orig_opt {
                    Some(orig) => env_win::write_hkcu_env(name, &orig.value, orig.kind)?,
                    None => env_win::delete_hkcu_env(name)?,
                }
                touched_env = true;
            }
            let delete_if_empty = entry.path_existed_before == Some(false);
            for p in &entry.added_path_entries {
                if env_win::remove_hkcu_path_entry(p, delete_if_empty)? {
                    touched_env = true;
                }
            }
        }
        CliCarrierKind::IniFile => {
            let cfg_p_str = entry
                .config_file_path
                .as_deref()
                .ok_or_else(|| "账本缺少原配置文件路径".to_string())?;
            let cfg_p = Path::new(cfg_p_str);
            if let Some(mut bytes) = config_files::read_config_bytes_optional(cfg_p)? {
                let created = !entry.file_existed_before;
                let mut should_delete = false;
                let mut modified = false;
                for (key, baseline) in &entry.config_baselines {
                    match config_files::rollback_ini_key_in_bytes(
                        &bytes,
                        key,
                        baseline.original_value.as_deref(),
                        created,
                    )? {
                        ConfigRollbackAction::Write(next) => {
                            bytes = next;
                            modified = true;
                        }
                        ConfigRollbackAction::DeleteFile => {
                            should_delete = true;
                            modified = true;
                            break;
                        }
                        ConfigRollbackAction::NoOp => {}
                    }
                }
                if should_delete {
                    config_files::remove_config_file_if_exists(cfg_p)?;
                } else if modified {
                    config_files::atomic_write_config(cfg_p, &bytes)?;
                }
            }
        }
        CliCarrierKind::JsoncFile => {
            let cfg_p_str = entry
                .config_file_path
                .as_deref()
                .ok_or_else(|| "账本缺少 WinGet settings.json 路径".to_string())?;
            let cfg_p = Path::new(cfg_p_str);
            if let Some(bytes) = config_files::read_config_bytes_optional(cfg_p)? {
                let mut baselines = Vec::new();
                for (key_id, b) in &entry.config_baselines {
                    if let Some(key_spec) = spec.keys.iter().find(|k| k.id == key_id) {
                        if let ToolKeyKind::WingetJson { section, field } = key_spec.kind {
                            baselines.push(WingetFieldBaseline {
                                section: section.to_string(),
                                field: field.to_string(),
                                original_value: b.original_value.clone(),
                                section_existed_before: b.section_existed_before,
                            });
                        }
                    }
                }
                match config_files::rollback_winget_fields_in_bytes(
                    &bytes,
                    &baselines,
                    !entry.file_existed_before,
                )? {
                    ConfigRollbackAction::Write(next) => {
                        config_files::atomic_write_config(cfg_p, &next)?;
                    }
                    ConfigRollbackAction::DeleteFile => {
                        config_files::remove_config_file_if_exists(cfg_p)?;
                    }
                    ConfigRollbackAction::NoOp => {}
                }
            }
        }
        CliCarrierKind::XmlFile => {
            let cfg_p_str = entry
                .config_file_path
                .as_deref()
                .ok_or_else(|| "账本缺少 Maven settings.xml 路径".to_string())?;
            let cfg_p = Path::new(cfg_p_str);
            if let Some(bytes) = config_files::read_config_bytes_optional(cfg_p)? {
                let created = !entry.file_existed_before;
                let baseline_val = entry
                    .config_baselines
                    .get("localRepository")
                    .and_then(|b| b.original_value.as_deref());
                match config_files::rollback_maven_local_repository_in_bytes(
                    &bytes,
                    baseline_val,
                    created,
                )? {
                    ConfigRollbackAction::Write(next) => {
                        config_files::atomic_write_config(cfg_p, &next)?;
                    }
                    ConfigRollbackAction::DeleteFile => {
                        config_files::remove_config_file_if_exists(cfg_p)?;
                    }
                    ConfigRollbackAction::NoOp => {}
                }
            }
        }
    }

    ledger.entries.remove(tool_id);
    save_ledger(app_data_dir, &ledger)?;

    Ok(CliPathRollbackResult {
        tool_id: spec.id.to_string(),
        tool_name: spec.name.to_string(),
        success: true,
        broadcasted_env_change: touched_env,
        message: format!("已将「{}」精准还原至 RepoSlim 修改前状态", spec.name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_guardrails_block_system_namespaces_bad_chars_overlong_and_nesting() {
        let (_, e1, _) = validate_target_path_pure(r"C:\Windows\Temp", false, "C", &[]);
        assert!(!e1.is_empty(), "must block C:\\Windows");

        let (_, e2, _) = validate_target_path_pure(r"\\.\C:\DevCache", true, "C", &[]);
        assert!(!e2.is_empty(), "must block device namespace");

        let (_, e3, _) =
            validate_target_path_pure(r"\\?\GLOBALROOT\Device\HarddiskVolume1", true, "C", &[]);
        assert!(!e3.is_empty(), "must block GLOBALROOT namespace");

        let (_, e4, _) = validate_target_path_pure(r"D:\Cache;Bad", false, "C", &[]);
        assert!(!e4.is_empty(), "must block semicolon");

        let (_, e5, _) = validate_target_path_pure(r"D:\Cache#Hash", false, "C", &[]);
        assert!(!e5.is_empty(), "must block hash");

        let long_root = format!(r"D:\{}", "a".repeat(MAX_TARGET_ROOT_LEN));
        let (_, e6, _) = validate_target_path_pure(&long_root, true, "C", &[]);
        assert!(!e6.is_empty(), "must block overlong root");

        let long_tool = format!(r"D:\{}", "b".repeat(MAX_TOOL_TARGET_LEN));
        let (_, e7, _) = validate_target_path_pure(&long_tool, false, "C", &[]);
        assert!(!e7.is_empty(), "must block overlong tool path");

        let (_, e8, _) =
            validate_target_path_pure(r"C:\Users\dev\cache\sub", false, "C", &[r"C:\Users\dev\cache"]);
        assert!(!e8.is_empty(), "must block child of old cache dir");

        let (_, e9, _) =
            validate_target_path_pure(r"C:\Users\dev", false, "C", &[r"C:\Users\dev\cache"]);
        assert!(!e9.is_empty(), "must block parent of old cache dir");
    }

    #[test]
    fn path_guardrails_emit_soft_warnings_for_bare_root_spaces_cjk_and_system_drive() {
        let (norm_bare, errs_bare, warns_bare) =
            validate_target_path_pure(r"D:\", true, "C", &[]);
        assert!(errs_bare.is_empty(), "non-system bare root should be allowed with warning");
        assert_eq!(norm_bare, r"D:\");
        assert!(!warns_bare.is_empty());

        let (_, errs_cjk, warns_cjk) =
            validate_target_path_pure(r"D:\开发 缓存", true, "C", &[]);
        assert!(errs_cjk.is_empty());
        assert!(warns_cjk.iter().any(|w| w.contains("空格或非 ASCII")));

        let (_, errs_sys, warns_sys) =
            validate_target_path_pure(r"C:\DevCache", true, "C", &[]);
        assert!(errs_sys.is_empty());
        assert!(warns_sys.iter().any(|w| w.contains("系统盘")));
    }

    #[test]
    fn all_ipc_dtos_serialize_with_camel_case_keys() {
        let scan = CliPathsScanResult {
            system_drive: "C".to_string(),
            suggested_target_root: r"D:\DevCache".to_string(),
            tools: vec![CliToolStatusItem {
                id: "npm_cache".to_string(),
                name: "npm / npx".to_string(),
                group: CliToolGroup::SafeCache,
                status: CliToolStatus::OnSystemDrive,
                carrier_kind: CliCarrierKind::IniFile,
                carrier_path: Some(r"C:\Users\dev\.npmrc".to_string()),
                effective_timing: CliEffectiveTiming::ImmediateConfigFile,
                detected: true,
                primary_effective_path: Some(r"C:\Users\dev\AppData\Local\npm-cache".to_string()),
                primary_source: CliValueSource::Default,
                old_default_path: None,
                old_default_exists: false,
                can_trash_old_default: false,
                can_rollback: false,
                has_existing_toolchains: false,
                updates_path_env: false,
                keys: vec![CliKeyCurrentState {
                    key_id: "cache".to_string(),
                    label: "npm 缓存目录".to_string(),
                    display_key: "cache".to_string(),
                    effective_value: None,
                    default_value: None,
                    source: CliValueSource::Default,
                    target_subdir: "npm-cache".to_string(),
                    optional_flag: None,
                    is_junction_migrated: false,
                }],
                notes: vec![],
                risk_note: None,
                warnings: vec![],
            }],
        };
        let v = serde_json::to_value(&scan).unwrap();
        assert_eq!(v["systemDrive"], "C");
        assert_eq!(v["suggestedTargetRoot"], r"D:\DevCache");
        assert_eq!(v["tools"][0]["group"], "safeCache");
        assert_eq!(v["tools"][0]["status"], "onSystemDrive");
        assert_eq!(v["tools"][0]["carrierKind"], "iniFile");
        assert_eq!(v["tools"][0]["effectiveTiming"], "immediateConfigFile");
        assert_eq!(v["tools"][0]["primarySource"], "default");
        assert_eq!(v["tools"][0]["keys"][0]["targetSubdir"], "npm-cache");

        let size_res = CliSizeMeasureResult {
            tool_id: "npm_cache".to_string(),
            path: r"C:\old".to_string(),
            role: "current".to_string(),
            size_bytes: 1024,
            file_count: 5,
            exists: true,
        };
        let sv = serde_json::to_value(&size_res).unwrap();
        assert_eq!(sv["toolId"], "npm_cache");
        assert_eq!(sv["sizeBytes"], 1024);
        assert_eq!(sv["fileCount"], 5);

        let preview = CliPathPreviewResult {
            valid: true,
            normalized_target_root: r"D:\DevCache".to_string(),
            diffs: vec![CliToolDiffPreview {
                tool_id: "cargo_rustup".to_string(),
                tool_name: "Cargo / Rustup".to_string(),
                carrier_kind: CliCarrierKind::EnvVar,
                carrier_label: r"HKCU\Environment".to_string(),
                effective_timing: CliEffectiveTiming::RestartTerminal,
                key_diffs: vec![CliKeyDiff {
                    key_id: "CARGO_HOME".to_string(),
                    display_key: "CARGO_HOME".to_string(),
                    old_value: None,
                    old_source: CliValueSource::Default,
                    new_value: r"D:\DevCache\cargo".to_string(),
                }],
                path_env_diff: Some(CliPathEnvDiff {
                    action: "append".to_string(),
                    entry: r"D:\DevCache\cargo\bin".to_string(),
                    already_present: false,
                }),
                warnings: vec![],
                errors: vec![],
            }],
            global_errors: vec![],
            global_warnings: vec![],
        };
        let pv = serde_json::to_value(&preview).unwrap();
        assert_eq!(pv["normalizedTargetRoot"], r"D:\DevCache");
        assert_eq!(pv["diffs"][0]["pathEnvDiff"]["alreadyPresent"], false);
        assert_eq!(pv["diffs"][0]["keyDiffs"][0]["newValue"], r"D:\DevCache\cargo");

        let report = CliPathApplyReport {
            succeeded_count: 1,
            failed_count: 0,
            broadcasted_env_change: true,
            items: vec![CliToolApplyItemResult {
                tool_id: "pip".to_string(),
                tool_name: "pip".to_string(),
                success: true,
                effective_timing: CliEffectiveTiming::RestartTerminal,
                message: "ok".to_string(),
                applied_targets: vec![r"D:\DevCache\pip".to_string()],
            }],
        };
        let rv = serde_json::to_value(&report).unwrap();
        assert_eq!(rv["succeededCount"], 1);
        assert_eq!(rv["broadcastedEnvChange"], true);
        assert_eq!(rv["items"][0]["appliedTargets"][0], r"D:\DevCache\pip");

        let rollback = CliPathRollbackResult {
            tool_id: "pip".to_string(),
            tool_name: "pip".to_string(),
            success: true,
            broadcasted_env_change: true,
            message: "ok".to_string(),
        };
        let rbv = serde_json::to_value(&rollback).unwrap();
        assert_eq!(rbv["toolId"], "pip");
        assert_eq!(rbv["broadcastedEnvChange"], true);

        assert_eq!(
            serde_json::to_value(CliCarrierKind::XmlFile).unwrap(),
            serde_json::json!("xmlFile")
        );
        let trash_res = old_cache_cleaner::CliOldCacheTrashResult {
            tool_id: "conda".to_string(),
            tool_name: "Conda / Mamba".to_string(),
            cleaned_path: r"C:\Users\dev\.conda\pkgs".to_string(),
            freed_bytes: 2048,
            file_count: 10,
            message: "ok".to_string(),
        };
        let tv = serde_json::to_value(&trash_res).unwrap();
        assert_eq!(tv["toolId"], "conda");
        assert_eq!(tv["cleanedPath"], r"C:\Users\dev\.conda\pkgs");
        assert_eq!(tv["freedBytes"], 2048);
        assert_eq!(tv["fileCount"], 10);
    }
}
