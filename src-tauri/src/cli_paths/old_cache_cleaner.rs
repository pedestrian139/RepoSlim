//! Safe Recycle-Bin cleaner for old default cache directories of redirected pure-cache CLI tools.
//!
//! 5-layer backend guardrails (never trusts frontend-supplied paths):
//! 1. Pure-cache safe group only (`SafeCache`, explicitly excluding `winget` whose default is `Downloads`).
//! 2. Must be actively redirected in `cli_paths_ledger.json` AND live config/env source != `Default`.
//! 3. Backend-derived old default path must be completely disjoint from both live effective path and ledger target.
//! 4. Old directory must exist as a real directory and NOT be a symlink, NTFS junction, or reparse point.
//! 5. Must pass C1–C7 hard blacklist checks AND be a strict descendant of user home / `LOCALAPPDATA`
//!    (never a personal folder like `Downloads` / `Desktop` / `Documents`).
//!
//! Zero permanent deletion: strictly uses OS Recycle Bin (Win32 `SHFileOperationW` with `FOF_ALLOWUNDO`).
//! Never calls `std::fs::remove_dir_all`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::audit::atomic_write_bytes_with_retry;
use crate::cli_paths::catalog::{
    default_path_for_key, find_tool_spec, is_junction_or_reparse_path, read_key_state,
    resolve_config_file_path, resolve_local_app_data, resolve_user_home, ToolSpec,
};
use crate::cli_paths::config_files;
use crate::cli_paths::ledger::{load_ledger, now_unix_ms, CliLedgerEntry};
use crate::cli_paths::{
    is_bare_drive_root, measure_dir_no_follow, normalize_clean_win_path,
    paths_same_or_parent_child, CliCarrierKind, CliToolGroup, CliValueSource,
};
use crate::migrator::preflight::{is_common_container_path, is_protected_system_path};
use crate::rules::blacklist::{is_blacklisted, is_blocked_windows_namespace};
use crate::rules::path_norm::is_symlink_or_reparse;
use crate::rules::to_fs_path;

pub const CLI_PATHS_CLEANUP_AUDIT_FILENAME: &str = "cli_paths_cleanup_audit.json";

const PERSONAL_USER_FOLDERS: &[&str] = &[
    "downloads",
    "desktop",
    "documents",
    "pictures",
    "videos",
    "music",
];

static AUDIT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliOldCacheTrashResult {
    pub tool_id: String,
    pub tool_name: String,
    pub cleaned_path: String,
    pub freed_bytes: u64,
    pub file_count: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliOldCacheAuditRecord {
    pub timestamp_ms: u64,
    pub tool_id: String,
    pub tool_name: String,
    pub cleaned_path: String,
    pub active_target_path: String,
    pub freed_bytes: u64,
    pub file_count: u64,
    pub method: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedOldCacheTarget {
    pub tool_id: String,
    pub tool_name: String,
    pub old_path: PathBuf,
    pub active_target_path: String,
}

fn normalize_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let cleaned = normalize_clean_win_path(&raw);
    if cfg!(windows) || (cleaned.len() >= 2 && cleaned.as_bytes()[1] == b':') {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned.trim_end_matches('/').to_string()
    }
}

fn paths_equal_or_nested(a: &Path, b: &Path) -> bool {
    let raw_a = a.to_string_lossy();
    let raw_b = b.to_string_lossy();
    if paths_same_or_parent_child(&raw_a, &raw_b) {
        return true;
    }
    let na = normalize_for_compare(a);
    let nb = normalize_for_compare(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let sep = if na.contains('\\') || nb.contains('\\') {
        '\\'
    } else {
        '/'
    };
    let pa = if na.ends_with(sep) {
        na.clone()
    } else {
        format!("{na}{sep}")
    };
    let pb = if nb.ends_with(sep) {
        nb.clone()
    } else {
        format!("{nb}{sep}")
    };
    nb.starts_with(&pa) || na.starts_with(&pb)
}

fn is_strict_descendant(candidate: &Path, root: &Path) -> bool {
    let nc = normalize_for_compare(candidate);
    let nr = normalize_for_compare(root);
    if nc.is_empty() || nr.is_empty() || nc == nr {
        return false;
    }
    let sep = if nc.contains('\\') || nr.contains('\\') {
        '\\'
    } else {
        '/'
    };
    let prefix = if nr.ends_with(sep) {
        nr
    } else {
        format!("{nr}{sep}")
    };
    nc.starts_with(&prefix)
}

fn is_personal_user_folder(candidate: &Path, home: &Path) -> bool {
    let nc = normalize_for_compare(candidate);
    PERSONAL_USER_FOLDERS.iter().any(|folder| {
        let personal = home.join(folder);
        normalize_for_compare(&personal).eq_ignore_ascii_case(&nc)
    })
}

/// Validates a candidate old default cache directory against all 5 backend security guardrails.
/// Exposed as `pub(crate)` so both `scan_all_tools` and `trash_cli_old_cache` enforce identical rules.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_old_cache_target_with<R>(
    spec: &ToolSpec,
    ledger_entry: Option<&CliLedgerEntry>,
    live_primary_effective: Option<&str>,
    live_primary_source: CliValueSource,
    old_path_override: Option<&Path>,
    home: &Path,
    local_app_data: &Path,
    check_reparse: R,
) -> Result<ValidatedOldCacheTarget, String>
where
    R: Fn(&Path) -> bool,
{
    // Guard 1: Pure-cache safe group only (and never WinGet whose default is user's Downloads).
    if spec.group != CliToolGroup::SafeCache {
        return Err(format!(
            "「{}」属于进阶/有状态工具组，为保护已有数据严禁一键清理旧目录，请手动核查。",
            spec.name
        ));
    }
    if spec.id == "winget" {
        return Err("WinGet 默认下载目录为个人 Downloads 文件夹，严禁一键清理。".to_string());
    }

    let primary_key = spec
        .keys
        .iter()
        .find(|k| k.optional_flag.is_none())
        .ok_or_else(|| format!("「{}」缺少主配置键定义，已拦截清理。", spec.name))?;

    // Guard 2: Must be actively redirected in cli_paths_ledger.json AND live config/env != Default.
    let entry = ledger_entry.ok_or_else(|| {
        format!(
            "「{}」未在 RepoSlim 账本中处于已改道状态，已拦截旧缓存清理。",
            spec.name
        )
    })?;
    let ledger_target = entry
        .current_targets
        .get(primary_key.id)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("「{}」账本缺少生效目标路径记录，已拦截。", spec.name))?;

    if live_primary_source == CliValueSource::Default {
        return Err(format!(
            "「{}」当前仍在使用默认路径，严禁清理旧缓存。",
            spec.name
        ));
    }
    let live_eff = live_primary_effective
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("「{}」当前生效路径为空，已拦截。", spec.name))?;

    // Guard 3: Derive old default path strictly server-side and verify completely disjoint from active target.
    let old_path = match old_path_override {
        Some(p) => p.to_path_buf(),
        None => default_path_for_key(spec.id, primary_key.id, home, local_app_data)
            .ok_or_else(|| format!("无法确定「{}」的默认旧缓存路径。", spec.name))?,
    };

    if paths_equal_or_nested(&old_path, Path::new(live_eff))
        || paths_equal_or_nested(&old_path, Path::new(ledger_target))
    {
        return Err(format!(
            "待清理目录（{}）与当前生效目标目录相同或存在父子嵌套关系，已拦截。",
            old_path.display()
        ));
    }

    // Guard 5 (path rules before filesystem inspection): C1–C7 hard blacklist + home/LOCALAPPDATA scope.
    let old_str = old_path.to_string_lossy().to_string();
    if old_str.trim().is_empty()
        || is_blocked_windows_namespace(&old_str)
        || is_bare_drive_root(&old_str)
        || old_str.trim() == "/"
        || old_path.components().any(|c| matches!(c, Component::ParentDir))
        || is_protected_system_path(&old_path)
        || is_common_container_path(&old_path)
        || is_blacklisted(&old_path)
    {
        return Err(format!(
            "待清理目录命中 C1–C7 安全黑名单或非法路径规则，已拦截：{}",
            old_path.display()
        ));
    }

    let in_allowed_scope =
        is_strict_descendant(&old_path, home) || is_strict_descendant(&old_path, local_app_data);
    if !in_allowed_scope || is_personal_user_folder(&old_path, home) {
        return Err(format!(
            "待清理目录不在用户家目录或白名单默认缓存范围内，已拦截：{}",
            old_path.display()
        ));
    }

    // Guard 4: Must exist as a real directory and NOT be a symlink / NTFS junction / reparse point.
    let fs_old = to_fs_path(&old_path);
    let meta = fs::symlink_metadata(&fs_old).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            format!("旧缓存目录不存在：{}", old_path.display())
        } else {
            format!("无法读取旧缓存目录元数据（{}）：{err}", old_path.display())
        }
    })?;
    if !meta.is_dir() {
        return Err(format!("待清理路径不是普通目录，已拦截：{}", old_path.display()));
    }
    if is_symlink_or_reparse(&meta) || check_reparse(&old_path) {
        return Err(format!(
            "待清理目录或其祖先为符号链接 / NTFS Junction，已拦截：{}",
            old_path.display()
        ));
    }

    Ok(ValidatedOldCacheTarget {
        tool_id: spec.id.to_string(),
        tool_name: spec.name.to_string(),
        old_path,
        active_target_path: live_eff.to_string(),
    })
}

/// Read-only check used by `scan_all_tools` to populate `can_trash_old_default`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_tool_old_cache_trashable(
    spec: &ToolSpec,
    ledger_entry: Option<&CliLedgerEntry>,
    live_primary_effective: Option<&str>,
    live_primary_source: CliValueSource,
    old_default_path: Option<&str>,
    home: &Path,
    local_app_data: &Path,
) -> bool {
    let old_override = old_default_path.map(Path::new);
    validate_old_cache_target_with(
        spec,
        ledger_entry,
        live_primary_effective,
        live_primary_source,
        old_override,
        home,
        local_app_data,
        is_junction_or_reparse_path,
    )
    .is_ok()
}

pub(crate) fn audit_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(CLI_PATHS_CLEANUP_AUDIT_FILENAME)
}

pub(crate) fn append_cleanup_audit(
    app_data_dir: &Path,
    record: CliOldCacheAuditRecord,
) -> Result<(), String> {
    let _guard = AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&audit_file_path(app_data_dir));
    let mut records: Vec<CliOldCacheAuditRecord> = match fs::read_to_string(&path) {
        Ok(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw).unwrap_or_default(),
        _ => Vec::new(),
    };
    records.push(record);
    let mut payload = serde_json::to_vec_pretty(&records)
        .map_err(|err| format!("序列化旧缓存清理审计记录失败：{err}"))?;
    payload.push(b'\n');
    atomic_write_bytes_with_retry(&path, &payload, CLI_PATHS_CLEANUP_AUDIT_FILENAME, 5, 100)
        .map_err(|err| format!("写入旧缓存清理审计记录失败：{err}"))
}

/// Moves a directory to the Windows Recycle Bin via Win32 `SHFileOperationW` (`FOF_ALLOWUNDO`).
/// NEVER performs permanent deletion (`remove_dir_all` is strictly forbidden here).
#[cfg(windows)]
fn move_dir_to_recycle_bin(path: &Path) -> Result<(), String> {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;

    const FO_DELETE: u32 = 0x0003;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;

    #[cfg_attr(not(target_pointer_width = "64"), repr(C, packed(1)))]
    #[cfg_attr(target_pointer_width = "64", repr(C))]
    struct ShFileOpStructW {
        hwnd: *mut c_void,
        w_func: u32,
        p_from: *const u16,
        p_to: *const u16,
        f_flags: u16,
        f_any_operations_aborted: i32,
        h_name_mappings: *mut c_void,
        lpsz_progress_title: *const u16,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32;
    }

    let raw = path.to_string_lossy();
    let clean = crate::rules::path_norm::strip_verbatim_prefix_str(&raw);
    let clean = clean.trim_end_matches(['\\', '/']);
    let wide_from: Vec<u16> = OsStr::new(clean)
        .encode_wide()
        .chain([0u16, 0u16])
        .collect();

    let mut op = ShFileOpStructW {
        hwnd: std::ptr::null_mut(),
        w_func: FO_DELETE,
        p_from: wide_from.as_ptr(),
        p_to: std::ptr::null(),
        f_flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT,
        f_any_operations_aborted: 0,
        h_name_mappings: std::ptr::null_mut(),
        lpsz_progress_title: std::ptr::null(),
    };

    let code = unsafe { SHFileOperationW(&mut op) };
    if code != 0 {
        return Err(format!("移入 Windows 回收站失败（错误码 {code:#x}）：{clean}"));
    }
    if op.f_any_operations_aborted != 0 {
        return Err(format!("移入 Windows 回收站操作被中止：{clean}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn move_dir_to_recycle_bin(path: &Path) -> Result<(), String> {
    Err(format!(
        "当前平台暂不支持一键移入回收站清理旧缓存（{}）",
        path.display()
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn trash_old_cache_core_with<R, T>(
    spec: &ToolSpec,
    ledger_entry: Option<&CliLedgerEntry>,
    live_primary_effective: Option<&str>,
    live_primary_source: CliValueSource,
    old_path_override: Option<&Path>,
    home: &Path,
    local_app_data: &Path,
    app_data_dir: &Path,
    check_reparse: R,
    trash_fn: T,
) -> Result<CliOldCacheTrashResult, String>
where
    R: Fn(&Path) -> bool,
    T: Fn(&Path) -> Result<(), String>,
{
    let validated = validate_old_cache_target_with(
        spec,
        ledger_entry,
        live_primary_effective,
        live_primary_source,
        old_path_override,
        home,
        local_app_data,
        check_reparse,
    )?;

    let (freed_bytes, file_count) = measure_dir_no_follow(&validated.old_path);
    trash_fn(&validated.old_path)?;

    let cleaned_path = validated.old_path.to_string_lossy().to_string();
    let _ = append_cleanup_audit(
        app_data_dir,
        CliOldCacheAuditRecord {
            timestamp_ms: now_unix_ms(),
            tool_id: validated.tool_id.clone(),
            tool_name: validated.tool_name.clone(),
            cleaned_path: cleaned_path.clone(),
            active_target_path: validated.active_target_path,
            freed_bytes,
            file_count,
            method: "recycleBin".to_string(),
        },
    );

    Ok(CliOldCacheTrashResult {
        tool_id: validated.tool_id,
        tool_name: validated.tool_name.clone(),
        cleaned_path,
        freed_bytes,
        file_count,
        message: format!(
            "已将「{}」旧缓存移入回收站（可随时还原），新路径缓存不受影响",
            validated.tool_name
        ),
    })
}

pub fn trash_old_cache_for_tool(
    tool_id: &str,
    app_data_dir: &Path,
) -> Result<CliOldCacheTrashResult, String> {
    let spec = find_tool_spec(tool_id).ok_or_else(|| format!("未知的工具 ID：{tool_id}"))?;
    let ledger = load_ledger(app_data_dir)?;
    let home = resolve_user_home();
    let local_app_data = resolve_local_app_data(&home);
    let config_path = resolve_config_file_path(spec, &home, &local_app_data);
    let winget_map = if spec.carrier_kind == CliCarrierKind::JsoncFile {
        config_path
            .as_deref()
            .and_then(|p| config_files::read_winget_settings(p).ok())
            .flatten()
    } else {
        None
    };

    let primary_key = spec
        .keys
        .iter()
        .find(|k| k.optional_flag.is_none())
        .ok_or_else(|| format!("「{}」缺少主配置键定义，已拦截清理。", spec.name))?;

    let (live_eff, live_src, _) = read_key_state(
        spec,
        primary_key,
        config_path.as_deref(),
        winget_map.as_ref(),
        &home,
        &local_app_data,
    );

    trash_old_cache_core_with(
        spec,
        ledger.entries.get(tool_id),
        live_eff.as_deref(),
        live_src,
        None,
        &home,
        &local_app_data,
        app_data_dir,
        is_junction_or_reparse_path,
        move_dir_to_recycle_bin,
    )
}

#[tauri::command]
pub async fn trash_cli_old_cache(
    app: tauri::AppHandle,
    tool_id: String,
) -> Result<CliOldCacheTrashResult, String> {
    let app_data_dir = app
        .path()
        .app_data_dir()
        .map_err(|err| format!("无法获取应用数据目录：{err}"))?;
    tauri::async_runtime::spawn_blocking(move || trash_old_cache_for_tool(&tool_id, &app_data_dir))
        .await
        .map_err(|err| format!("旧缓存清理任务异常中断：{err}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "reposlim_old_cache_test_{}_{}_{}",
            label,
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_ledger_entry(tool_id: &str, key_id: &str, target: &str) -> CliLedgerEntry {
        let mut current_targets = BTreeMap::new();
        current_targets.insert(key_id.to_string(), target.to_string());
        CliLedgerEntry {
            tool_id: tool_id.to_string(),
            carrier_kind: CliCarrierKind::EnvVar,
            config_file_path: None,
            file_existed_before: false,
            backup_file_path: None,
            env_baselines: BTreeMap::new(),
            config_baselines: BTreeMap::new(),
            path_existed_before: None,
            added_path_entries: Vec::new(),
            current_targets,
            first_applied_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn blocks_unredirected_tool_not_in_ledger_or_default_source() {
        let root = make_temp_root("unredirected");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        let old_cache = home.join(".conda").join("pkgs");
        fs::create_dir_all(&old_cache).unwrap();

        let spec = find_tool_spec("conda").unwrap();
        let entry = make_ledger_entry("conda", "CONDA_PKGS_DIRS", r"D:\DevCache\conda\pkgs");

        // Missing ledger entry
        let err1 = validate_old_cache_target_with(
            spec,
            None,
            Some(r"D:\DevCache\conda\pkgs"),
            CliValueSource::Hkcu,
            None,
            &home,
            &local,
            |_| false,
        )
        .unwrap_err();
        assert!(err1.contains("账本"));

        // Live source is still Default
        let err2 = validate_old_cache_target_with(
            spec,
            Some(&entry),
            Some(&old_cache.to_string_lossy()),
            CliValueSource::Default,
            None,
            &home,
            &local,
            |_| false,
        )
        .unwrap_err();
        assert!(err2.contains("默认路径"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_advanced_stateful_tools_and_winget_downloads() {
        let root = make_temp_root("stateful");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        fs::create_dir_all(&local).unwrap();

        for (id, key_id) in [
            ("cargo_rustup", "CARGO_HOME"),
            ("gradle", "GRADLE_USER_HOME"),
            ("ollama", "OLLAMA_MODELS"),
            ("maven", "localRepository"),
            ("android_avd", "ANDROID_AVD_HOME"),
            ("winget", "downloadBehavior.defaultDownloadDirectory"),
        ] {
            let spec = find_tool_spec(id).unwrap();
            let entry = make_ledger_entry(id, key_id, r"D:\DevCache\target");
            let res = validate_old_cache_target_with(
                spec,
                Some(&entry),
                Some(r"D:\DevCache\target"),
                CliValueSource::Hkcu,
                None,
                &home,
                &local,
                |_| false,
            );
            assert!(res.is_err(), "expected {id} to be blocked");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_when_old_cache_equals_or_nests_active_target() {
        let root = make_temp_root("nested");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        let old_cache = home.join(".conda").join("pkgs");
        fs::create_dir_all(&old_cache).unwrap();
        let old_str = old_cache.to_string_lossy().to_string();
        let child_str = old_cache.join("sub").to_string_lossy().to_string();
        let parent_str = home.join(".conda").to_string_lossy().to_string();
        let traversal_str = home.join(".conda").join("other").join("..").join("pkgs").to_string_lossy().to_string();

        let spec = find_tool_spec("conda").unwrap();
        for target in [&old_str, &child_str, &parent_str, &traversal_str] {
            let entry = make_ledger_entry("conda", "CONDA_PKGS_DIRS", target);
            let err = validate_old_cache_target_with(
                spec,
                Some(&entry),
                Some(target),
                CliValueSource::Hkcu,
                None,
                &home,
                &local,
                |_| false,
            )
            .unwrap_err();
            assert!(err.contains("相同或存在父子嵌套"), "unexpected err: {err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_reparse_point_or_junction_old_cache() {
        let root = make_temp_root("reparse");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        let app_data = root.join("app_data");
        let old_cache = home.join(".bun").join("install").join("cache");
        fs::create_dir_all(&old_cache).unwrap();

        assert!(
            !is_junction_or_reparse_path(&old_cache),
            "plain temp directory should not be classified as reparse/junction"
        );

        let spec = find_tool_spec("bun").unwrap();
        let entry = make_ledger_entry("bun", "BUN_INSTALL_CACHE_DIR", r"D:\DevCache\bun\cache");
        let err = validate_old_cache_target_with(
            spec,
            Some(&entry),
            Some(r"D:\DevCache\bun\cache"),
            CliValueSource::Hkcu,
            None,
            &home,
            &local,
            |_| true,
        )
        .unwrap_err();
        assert!(err.contains("Junction") || err.contains("符号链接"));

        let trash_called = std::cell::Cell::new(false);
        let core_err = trash_old_cache_core_with(
            spec,
            Some(&entry),
            Some(r"D:\DevCache\bun\cache"),
            CliValueSource::Hkcu,
            None,
            &home,
            &local,
            &app_data,
            |_| true,
            |_| {
                trash_called.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(core_err.contains("Junction") || core_err.contains("符号链接"));
        assert!(!trash_called.get(), "trash callback must never execute for reparse/junction paths");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_c1_c7_blacklisted_and_out_of_scope_paths() {
        let root = make_temp_root("blacklist");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        fs::create_dir_all(home.join("Downloads")).unwrap();

        let spec = find_tool_spec("conda").unwrap();
        let entry = make_ledger_entry("conda", "CONDA_PKGS_DIRS", r"D:\DevCache\conda\pkgs");

        let bad_paths = [
            PathBuf::from(r"C:\Windows\Temp"),
            PathBuf::from(r"\\.\C:\DevCache"),
            home.join(".git"),
            home.join(".ssh"),
            home.clone(),
            home.join("Downloads"),
            root.join("outside_home"),
        ];

        for bad in &bad_paths {
            let res = validate_old_cache_target_with(
                spec,
                Some(&entry),
                Some(r"D:\DevCache\conda\pkgs"),
                CliValueSource::Hkcu,
                Some(bad),
                &home,
                &local,
                |_| false,
            );
            assert!(res.is_err(), "expected blacklisted/out-of-scope path {} to be blocked", bad.display());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trashes_eligible_safe_cache_and_writes_audit_log() {
        let root = make_temp_root("happy");
        let home = root.join("home");
        let local = home.join("AppData").join("Local");
        let app_data = root.join("app_data");
        let old_cache = home.join(".conda").join("pkgs");
        fs::create_dir_all(&old_cache).unwrap();
        fs::write(old_cache.join("a.bin"), vec![1u8; 1024]).unwrap();
        fs::write(old_cache.join("b.bin"), vec![2u8; 512]).unwrap();
        let trash_dest = root.join("mock_recycle_bin");

        let spec = find_tool_spec("conda").unwrap();
        let entry = make_ledger_entry("conda", "CONDA_PKGS_DIRS", r"D:\DevCache\conda\pkgs");

        let res = trash_old_cache_core_with(
            spec,
            Some(&entry),
            Some(r"D:\DevCache\conda\pkgs"),
            CliValueSource::Hkcu,
            None,
            &home,
            &local,
            &app_data,
            |_| false,
            |p| {
                fs::rename(p, &trash_dest).map_err(|e| e.to_string())
            },
        )
        .expect("eligible safe cache should succeed");

        assert_eq!(res.tool_id, "conda");
        assert_eq!(res.freed_bytes, 1536);
        assert_eq!(res.file_count, 2);
        assert!(!old_cache.exists());
        assert!(trash_dest.exists());

        let audit_raw = fs::read_to_string(audit_file_path(&app_data)).unwrap();
        let records: Vec<CliOldCacheAuditRecord> = serde_json::from_str(&audit_raw).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tool_id, "conda");
        assert_eq!(records[0].freed_bytes, 1536);
        assert_eq!(records[0].file_count, 2);
        assert_eq!(records[0].method, "recycleBin");

        let _ = fs::remove_dir_all(&root);
    }
}
