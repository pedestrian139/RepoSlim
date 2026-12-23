//! Cross-platform duplicate file finder (3-stage funnel + hardlink dedup)
//! and fail-closed Recycle-Bin-only duplicate cleaner.

pub mod cleaner;
pub mod safety;
pub mod scanner;

pub use safety::DuplicateSafetyTier;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

/// Tauri event name pushed during duplicate scans.
pub const DUPLICATE_SCAN_PROGRESS_EVENT: &str = "duplicate-scan-progress";

/// Default minimum file size threshold (1 MiB).
pub const DEFAULT_MIN_SIZE_BYTES: u64 = 1_048_576;

/// Shared Tauri managed state for duplicate file scanning.
#[derive(Clone, Default)]
pub struct DuplicateScanState {
    pub cancel_flag: Arc<AtomicBool>,
    pub scanning: Arc<AtomicBool>,
}

struct ScanningGuard(Arc<AtomicBool>);

impl Drop for ScanningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Request payload for `scan_duplicate_files`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanRequest {
    pub roots: Vec<String>,
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
    #[serde(default)]
    pub skip_dev_dirs: Option<bool>,
    #[serde(default)]
    pub skip_software_dirs: Option<bool>,
    #[serde(default)]
    pub ignore_extensions: Option<Vec<String>>,
    #[serde(default)]
    pub ignore_dirs: Option<Vec<String>>,
}

/// Current stage of the 3-stage duplicate detection funnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DuplicateScanPhase {
    Traversing,
    PartialHashing,
    FullHashing,
    Done,
}

/// Throttled progress payload emitted via [`DUPLICATE_SCAN_PROGRESS_EVENT`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanProgress {
    pub phase: DuplicateScanPhase,
    pub scanned_files: u64,
    pub candidate_files: u64,
    pub matched_groups: usize,
    pub skipped_count: u64,
    pub current_path: String,
}

/// Single file entry within a duplicate group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFileEntry {
    pub path: String,
    pub name: String,
    pub parent_dir: String,
    pub extension: String,
    pub size_bytes: u64,
    pub modified_ms: i64,
    #[serde(default)]
    pub safety_tier: DuplicateSafetyTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_reason: Option<String>,
}

/// Verified group of byte-identical distinct physical files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub id: String,
    pub full_hash: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub safety_tier: DuplicateSafetyTier,
    pub files: Vec<DuplicateFileEntry>,
}

/// Summary result returned by `scan_duplicate_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanResult {
    pub roots: Vec<String>,
    pub groups: Vec<DuplicateGroup>,
    pub total_groups: usize,
    pub total_duplicate_files: usize,
    pub total_reclaimable_bytes: u64,
    pub scanned_files: u64,
    pub skipped_count: u64,
    pub hardlink_deduped_count: u64,
    #[serde(default)]
    pub hidden_protected_groups: usize,
    pub cancelled: bool,
    pub elapsed_ms: u64,
}

/// Per-group deletion payload for `trash_duplicate_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashDuplicateGroupPayload {
    pub group_id: String,
    pub expected_size_bytes: u64,
    pub expected_hash: String,
    pub keep_paths: Vec<String>,
    pub delete_paths: Vec<String>,
    #[serde(default)]
    pub allow_delete_all: bool,
}

/// Per-item failure detail returned by `trash_duplicate_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashDuplicateFailure {
    pub group_id: String,
    pub path: String,
    pub reason: String,
}

/// Per-group outcome returned by `trash_duplicate_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashDuplicateGroupOutcome {
    pub group_id: String,
    pub trashed_paths: Vec<String>,
    pub kept_baseline_path: Option<String>,
    pub freed_bytes: u64,
    pub failed_items: Vec<TrashDuplicateFailure>,
}

/// Aggregated result returned by `trash_duplicate_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashDuplicateResult {
    pub freed_bytes: u64,
    pub succeeded_count: usize,
    pub trashed_paths: Vec<String>,
    pub failed_items: Vec<TrashDuplicateFailure>,
    pub group_outcomes: Vec<TrashDuplicateGroupOutcome>,
    pub audit_log_id: Option<String>,
}

/// Normalizes a path into a cross-platform comparison key (strips `\\?\`, unifies separators,
/// lowercases on Windows).
pub(crate) fn comparable_path_key(path: &Path) -> String {
    crate::migrator::normalize_comparable_path(path)
}

/// Precomputed forbidden-path context avoiding per-file `current_exe()` and env var syscalls.
pub(crate) struct ForbiddenContext {
    home_dir: Option<std::path::PathBuf>,
    app_data_key: Option<String>,
    exe_dir_key: Option<String>,
}

fn key_is_same_or_descendant(cand_key: &str, anc_key: &str) -> bool {
    if cand_key == anc_key {
        return true;
    }
    let sep = if cfg!(windows)
        || anc_key.as_bytes().get(1) == Some(&b':')
        || anc_key.starts_with(r"\\")
    {
        '\\'
    } else {
        '/'
    };
    if anc_key.ends_with(sep) {
        cand_key.starts_with(anc_key)
    } else {
        cand_key.starts_with(anc_key) && cand_key.as_bytes().get(anc_key.len()) == Some(&(sep as u8))
    }
}

impl ForbiddenContext {
    pub(crate) fn new(app_data_dir: Option<&Path>) -> Self {
        let home_dir = crate::rules::user_home_dir();
        let app_data_key = app_data_dir
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| comparable_path_key(&crate::rules::to_fs_path(d)));
        let exe_dir_key = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| comparable_path_key(&crate::rules::to_fs_path(&d)));
        Self {
            home_dir,
            app_data_key,
            exe_dir_key,
        }
    }

    pub(crate) fn is_forbidden_dir(&self, path: &Path) -> bool {
        if crate::rules::is_blacklisted_with_home(path, self.home_dir.as_deref())
            || crate::migrator::preflight::is_protected_system_path(path)
        {
            return true;
        }
        if self.app_data_key.is_some() || self.exe_dir_key.is_some() {
            let cand_key = comparable_path_key(path);
            if let Some(ref ad) = self.app_data_key {
                if key_is_same_or_descendant(&cand_key, ad) {
                    return true;
                }
            }
            if let Some(ref ed) = self.exe_dir_key {
                if key_is_same_or_descendant(&cand_key, ed) {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn is_forbidden_file_name(name: &std::ffi::OsStr) -> bool {
        let Some(s) = name.to_str() else {
            return false;
        };
        let trimmed = s.trim_end_matches(['.', ' ']);
        trimmed.eq_ignore_ascii_case(".git")
            || trimmed.eq_ignore_ascii_case(".env")
            || trimmed.eq_ignore_ascii_case(".ssh")
    }
}

/// Reuses C1–C7 system/sensitive/self-data forbidden-path checks.
pub(crate) fn is_forbidden_path(path: &Path, app_data_dir: Option<&Path>) -> bool {
    ForbiddenContext::new(app_data_dir).is_forbidden_dir(path)
}

/// Allows scanning from a drive root (`C:\`, `D:\`), filesystem root (`/`), or exact user home
/// root while child traversal still enforces [`is_forbidden_path`] on every descendant.
/// All other forbidden paths (e.g. `C:\Windows`, `C:\Program Files`, `/System`, `.git`) are denied.
pub(crate) fn is_allowed_scan_root(path: &Path, app_data_dir: Option<&Path>) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || crate::rules::blacklist::is_blocked_windows_namespace(trimmed) {
        return false;
    }

    let stripped = crate::rules::strip_verbatim_prefix_str(trimmed);
    let bytes = stripped.as_bytes();
    let is_windows_drive_root = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && stripped[2..].trim_matches(['\\', '/']).is_empty();
    let is_unix_root = stripped == "/";
    if is_windows_drive_root || is_unix_root {
        return true;
    }

    if let Some(home) = crate::rules::user_home_dir() {
        if comparable_path_key(path) == comparable_path_key(&home) {
            return true;
        }
    }

    !is_forbidden_path(path, app_data_dir)
}

/// Encodes raw bytes as lowercase hexadecimal.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Starts a cancellable 3-stage duplicate file scan with throttled progress events.
#[tauri::command]
pub async fn scan_duplicate_files(
    request: DuplicateScanRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, DuplicateScanState>,
) -> Result<DuplicateScanResult, String> {
    if state
        .scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有重复文件扫描任务正在进行中，请先等待完成或停止扫描".to_string());
    }

    let scanning_guard = ScanningGuard(Arc::clone(&state.scanning));
    state.cancel_flag.store(false, Ordering::SeqCst);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let app_data_dir = app.path().app_data_dir().ok();
    let emitter = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _guard = scanning_guard;
        scanner::scan_duplicate_files_with_progress(
            &request,
            &cancel_flag,
            app_data_dir.as_deref(),
            |progress| {
                let _ = emitter.emit(DUPLICATE_SCAN_PROGRESS_EVENT, progress);
            },
        )
    })
    .await
    .map_err(|err| format!("重复文件扫描任务异常: {err}"))?
}

/// Requests cancellation of the active duplicate file scan.
#[tauri::command]
pub fn cancel_duplicate_scan(state: tauri::State<'_, DuplicateScanState>) -> Result<(), String> {
    state.cancel_flag.store(true, Ordering::Relaxed);
    Ok(())
}

/// Safely moves verified duplicate files to the OS Recycle Bin / Trash.
#[tauri::command]
pub async fn trash_duplicate_files(
    groups: Vec<TrashDuplicateGroupPayload>,
    app: tauri::AppHandle,
) -> Result<TrashDuplicateResult, String> {
    let app_data_dir = app.path().app_data_dir().ok();
    let audit_log_path = app_data_dir
        .as_ref()
        .map(|dir| dir.join(crate::audit::AUDIT_LOG_FILENAME));

    tauri::async_runtime::spawn_blocking(move || {
        cleaner::trash_duplicate_groups(&groups, app_data_dir.as_deref(), audit_log_path.as_deref())
    })
    .await
    .map_err(|err| format!("重复文件清理任务异常: {err}"))
}
