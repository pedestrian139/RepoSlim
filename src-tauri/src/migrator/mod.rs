//! Atomic cross-volume software migration engine (M1 foundation):
//! - Layer 1: Static safety red-line pre-flight validation (`preflight`)
//! - Layer 3: WAL-backed transactional copy -> verify -> atomic NTFS junction swap -> clean (`engine`)
//! - Layer 4: Startup WAL crash recovery & ledger health inspection (`journal`)
//! - Layer 5: Equal-grade transactional lossless restore (`engine`)

pub mod elevated;
pub mod engine;
pub mod health;
pub mod journal;
pub mod preflight;
pub mod process_lock;
pub mod scanner;

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, strip_verbatim_prefix_str, to_fs_path};

pub use engine::{migrate_directory, restore_migrated_dir, RestoreReport, RestoreRequest};
pub use health::{
    inspect_migrated_records_in_dir, repair_rebuild_junction_core, repair_relink_target_core,
    repair_remove_orphan_record_core, RecordHealthDiagnostic, RecordHealthStatus,
};
pub use journal::{
    inspect_migration_health, load_migrations, read_journal, recover_incomplete_journal,
    remove_orphan_migration_record, JournalStage, MigrationHealthItem,
    MigrationHealthItem as MigrationHealthEntry, MigrationHealthStatus, MigrationJournal,
    RecoveryAction, RecoveryReport, RecoveryReport as JournalRecoveryReport,
    MIGRATIONS_LEDGER_FILENAME, MIGRATION_JOURNAL_FILENAME,
};
pub use preflight::{
    has_cloud_placeholder_attributes, has_sparse_file_attribute, is_virtual_disk_image_path,
    run_preflight, PreflightErrorCode, PreflightIssue, PreflightReport,
};
pub use process_lock::{
    close_locking_processes, detect_locking_processes, evaluate_process_close_policy,
    CloseProcessReport, LockingProcess,
};
pub use scanner::{
    inspect_custom_migration_target, list_available_target_drives, scan_advanced_migration_targets,
    scan_all_migration_targets, scan_common_migration_targets, DriveInfo, MigrationCandidate,
    MigrationCategory, MigrationRiskLevel, MigrationSource, MigrationStatus,
};

/// Tauri-managed state coordinating migration cancellation and single-flight execution.
#[derive(Debug, Default)]
pub struct MigrationState {
    pub cancel_flag: Arc<AtomicBool>,
    pub run_mutex: Arc<Mutex<()>>,
    pub active_elevated_cancel_flag: Arc<Mutex<Option<PathBuf>>>,
}

impl MigrationState {
    /// Registers or clears the active elevated worker's cancel flag file path.
    pub fn set_elevated_cancel_flag(&self, path: Option<PathBuf>) {
        let mut guard = self
            .active_elevated_cancel_flag
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = path;
    }

    /// Signals cancellation to both in-process tasks and any active elevated worker.
    pub fn trigger_cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        let cancel_path = self
            .active_elevated_cancel_flag
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(path) = cancel_path {
            let _ = fs::write(to_fs_path(&path), b"1");
        }
    }
}

/// Default free-space safety buffer added on top of the percentage overhead (512 MiB).
pub const DEFAULT_EXTRA_FREE_SPACE_MARGIN_BYTES: u64 = 512 * 1024 * 1024;

/// Default percentage of source size required on the target volume (115%).
pub const DEFAULT_FREE_SPACE_RATIO_PERCENT: u64 = 115;

/// Default number of swap retries to absorb transient AV / Defender file locks.
pub const DEFAULT_SWAP_RETRY_COUNT: usize = 5;

/// Default per-retry delay in milliseconds during swap/delete retries (~1.5s across 5 retries).
pub const DEFAULT_SWAP_RETRY_DELAY_MS: u64 = 300;

/// Suffix used for the isolated staging directory on the target volume.
pub const STAGING_DIR_SUFFIX: &str = ".__reposlim_staging__";

/// Suffix used for the atomic source backup directory during swap.
pub const BACKUP_DIR_SUFFIX: &str = ".__reposlim_bak__";

/// Suffix used for the isolated restore staging directory on the source volume.
pub const RESTORE_DIR_SUFFIX: &str = ".__reposlim_restore__";

#[cfg(windows)]
static TX_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Process-wide single-flight transaction lock ensuring at most one migration or restore runs at once.
pub static GLOBAL_MIGRATION_LOCK: MigrationLock = MigrationLock::new();

/// Serializes unit tests that exercise functions acquiring [`GLOBAL_MIGRATION_LOCK`].
#[cfg(all(test, windows))]
pub(crate) static GLOBAL_MIGRATION_TEST_MUTEX: Mutex<()> = Mutex::new(());

/// Non-blocking single-flight lock for migration / restore / recovery transactions.
#[derive(Debug, Default)]
pub struct MigrationLock {
    active: AtomicBool,
}

impl MigrationLock {
    /// Creates a new unlocked single-flight coordinator lock.
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
        }
    }

    /// Attempts to acquire the lock without blocking; returns [`MigratorError::Busy`] if held.
    pub fn try_acquire(&self) -> Result<MigrationLockGuard<'_>, MigratorError> {
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Ok(MigrationLockGuard { lock: self })
        } else {
            Err(MigratorError::Busy)
        }
    }

    /// Returns `true` if a transaction currently holds the lock.
    pub fn is_locked(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

/// RAII guard releasing [`MigrationLock`] on drop.
#[derive(Debug)]
pub struct MigrationLockGuard<'a> {
    lock: &'a MigrationLock,
}

impl Drop for MigrationLockGuard<'_> {
    fn drop(&mut self) {
        self.lock.active.store(false, Ordering::Release);
    }
}

/// Lifecycle phase reported through progress callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationPhase {
    Preflight,
    Copying,
    Verifying,
    Swapping,
    Cleaning,
    Restoring,
}

/// Real-time progress snapshot emitted during migration and restore operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationProgress {
    pub phase: MigrationPhase,
    pub copied_bytes: u64,
    pub total_bytes: u64,
    pub copied_files: u64,
    pub total_files: u64,
    pub current_file: String,
}

/// Configurable thresholds and internal test switches for migration & restore operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationOptions {
    /// Allows migrating within the same volume (intended for single-drive CI / unit tests).
    #[serde(default)]
    pub allow_same_volume_for_test: bool,
    /// Extra free-space margin in bytes required on the destination volume.
    #[serde(default = "default_extra_free_space_margin_bytes")]
    pub extra_free_space_margin_bytes: u64,
    /// Percentage multiplier applied to source bytes when computing required free space (e.g. 115).
    #[serde(default = "default_free_space_ratio_percent")]
    pub free_space_ratio_percent: u64,
    /// Maximum retry attempts for atomic rename / junction / cleanup steps.
    #[serde(default = "default_swap_retry_count")]
    pub swap_retry_count: usize,
    /// Delay in milliseconds between retry attempts.
    #[serde(default = "default_swap_retry_delay_ms")]
    pub swap_retry_delay_ms: u64,
    /// Optional deterministic free-space override for cross-platform unit testing.
    #[serde(default)]
    pub override_target_free_bytes_for_test: Option<u64>,
    /// When `true`, skips persisting `migrations.json` inside the engine (used by elevated workers
    /// so the standard-privilege main process remains the sole owner of the ledger file).
    #[serde(default)]
    pub skip_ledger_write: bool,
    /// When `true`, hardens target directory ACLs after `Swapping` to match `Program Files`.
    #[serde(default)]
    pub harden_program_files_acl: bool,
}

fn default_extra_free_space_margin_bytes() -> u64 {
    DEFAULT_EXTRA_FREE_SPACE_MARGIN_BYTES
}

fn default_free_space_ratio_percent() -> u64 {
    DEFAULT_FREE_SPACE_RATIO_PERCENT
}

fn default_swap_retry_count() -> usize {
    DEFAULT_SWAP_RETRY_COUNT
}

fn default_swap_retry_delay_ms() -> u64 {
    DEFAULT_SWAP_RETRY_DELAY_MS
}

impl Default for MigrationOptions {
    fn default() -> Self {
        Self {
            allow_same_volume_for_test: false,
            extra_free_space_margin_bytes: DEFAULT_EXTRA_FREE_SPACE_MARGIN_BYTES,
            free_space_ratio_percent: DEFAULT_FREE_SPACE_RATIO_PERCENT,
            swap_retry_count: DEFAULT_SWAP_RETRY_COUNT,
            swap_retry_delay_ms: DEFAULT_SWAP_RETRY_DELAY_MS,
            override_target_free_bytes_for_test: None,
            skip_ledger_write: false,
            harden_program_files_acl: false,
        }
    }
}

impl MigrationOptions {
    /// Computes the minimum required free bytes on the destination volume for `source_bytes`.
    pub fn required_free_bytes(&self, source_bytes: u64) -> u64 {
        let scaled = ((source_bytes as u128).saturating_mul(self.free_space_ratio_percent as u128)
            / 100u128)
            .min(u64::MAX as u128) as u64;
        scaled.saturating_add(self.extra_free_space_margin_bytes)
    }
}

/// Input parameters for a transactional directory migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationRequest {
    /// Human-readable software/folder label stored in the migration ledger.
    pub app_name: String,
    /// Existing source directory to move off the source volume.
    pub source_path: PathBuf,
    /// Non-existent final destination directory path on the target volume.
    pub target_path: PathBuf,
    /// RepoSlim AppData directory hosting `migration_journal.json` and `migrations.json`.
    pub app_data_dir: PathBuf,
    /// Whether this migration requires elevated administrator privileges.
    #[serde(default)]
    pub requires_admin: bool,
    /// Explicit user acknowledgement allowing forced migration of `HighRisk` entries.
    /// Hard-blocked invariants (C1-C7) can NEVER be bypassed by this flag.
    #[serde(default)]
    pub allow_high_risk: bool,
    /// Tuning & test options.
    #[serde(default)]
    pub options: MigrationOptions,
}

/// Persisted ledger record in `<AppData>/migrations.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationRecord {
    pub id: String,
    pub app_name: String,
    pub source_path: String,
    pub target_path: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub migrated_at: u64,
    #[serde(default)]
    pub requires_admin: bool,
}

/// Structured error returned by the migration engine, preflight, journal, or restore flow.
#[derive(Debug)]
pub enum MigratorError {
    UnsupportedPlatform(String),
    Busy,
    PreflightFailed(Box<PreflightReport>),
    Cancelled,
    UserCancelledUac,
    SourceModifiedDuringCopy {
        path: String,
    },
    VerificationFailed {
        expected_files: u64,
        actual_files: u64,
        expected_bytes: u64,
        actual_bytes: u64,
    },
    SwapFailed {
        stage: String,
        reason: String,
        rolled_back: bool,
        rollback_error: Option<String>,
    },
    RestoreFailed {
        stage: String,
        reason: String,
    },
    RecordNotFound(String),
    JournalError(String),
    Io {
        context: String,
        message: String,
    },
}

impl fmt::Display for MigratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform(msg) => write!(f, "当前系统不支持此操作：{msg}"),
            Self::Busy => write!(f, "已有正在进行的搬家或还原任务，请等待其完成"),
            Self::PreflightFailed(report) => {
                if report.issues.is_empty() && report.needs_elevation {
                    match report.restricted_path.as_deref() {
                        Some(path) => write!(
                            f,
                            "检测到受权限保护的子目录（{path}），需要管理员权限才能继续迁移"
                        ),
                        None => write!(f, "检测到受权限保护的子目录，需要管理员权限才能继续迁移"),
                    }
                } else {
                    let summary = report
                        .issues
                        .iter()
                        .map(|issue| issue.message.as_str())
                        .collect::<Vec<_>>()
                        .join("；");
                    write!(f, "迁移前检查未通过：{summary}")
                }
            }
            Self::Cancelled => write!(f, "已取消本次迁移操作"),
            Self::UserCancelledUac => write!(
                f,
                "{}: 已取消管理员授权，原目录未做任何改动",
                elevated::USER_CANCELLED_UAC_CODE
            ),
            Self::SourceModifiedDuringCopy { path } => {
                write!(f, "拷贝过程中检测到源目录内容发生变化，已自动中止以防数据不一致：{path}")
            }
            Self::VerificationFailed {
                expected_files,
                actual_files,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "完整性校验不一致：预期 {expected_files} 个文件（{expected_bytes} 字节），实际 {actual_files} 个文件（{actual_bytes} 字节）"
            ),
            Self::SwapFailed {
                stage,
                reason,
                rolled_back,
                rollback_error,
            } => match rollback_error {
                Some(rb) => write!(
                    f,
                    "原子切换失败（{stage}）：{reason}（已回滚={rolled_back}，回滚异常={rb}）"
                ),
                None => write!(
                    f,
                    "原子切换失败（{stage}）：{reason}（已回滚={rolled_back}）"
                ),
            },
            Self::RestoreFailed { stage, reason } => {
                write!(f, "回迁失败（{stage}）：{reason}")
            }
            Self::RecordNotFound(id) => write!(f, "未找到对应的迁移记录：{id}"),
            Self::JournalError(msg) => write!(f, "迁移事务日志异常：{msg}"),
            Self::Io { context, message } => write!(f, "{context}：{message}"),
        }
    }
}

impl std::error::Error for MigratorError {}

pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(windows)]
pub(crate) fn next_tx_id() -> String {
    let seq = TX_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mig-{}-{}-{seq}", current_unix_ms(), std::process::id())
}

/// Appends a suffix directly to the final path component (staying in the same parent directory
/// so `fs::rename` stays atomic on the same volume).
pub(crate) fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let clean = strip_nt_and_verbatim_prefix(path);
    let mut os = clean.into_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Strips Windows verbatim (`\\?\`, `\\?\UNC\`), device (`\\.\` drive/UNC), and NT object
/// namespace (`\??\`, `\??\UNC\`) prefixes from a string path.
pub(crate) fn strip_nt_and_verbatim_prefix_str(raw: &str) -> String {
    let mut s = raw;
    loop {
        if let Some(head) = s.as_bytes().get(..8) {
            if head.eq_ignore_ascii_case(br"\\?\unc\")
                || head.eq_ignore_ascii_case(br"\??\unc\")
                || head.eq_ignore_ascii_case(br"\\.\unc\")
            {
                return format!(r"\\{}", &s[8..]);
            }
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\??\") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\\.\") {
            let b = rest.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                s = rest;
                continue;
            }
        }
        break;
    }
    strip_verbatim_prefix_str(s)
}

/// Strips Windows verbatim (`\\?\`) and NT object namespace (`\??\`) prefixes from a [`Path`].
pub(crate) fn strip_nt_and_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = strip_nt_and_verbatim_prefix_str(&raw);
    if stripped.as_str() == raw.as_ref() {
        strip_verbatim_prefix(path)
    } else {
        PathBuf::from(stripped)
    }
}

/// Normalizes a path for Windows NTFS junction APIs: strips `\\?\` / `\??\`, converts `/` to `\`,
/// and lexically collapses `.` and `..`.
#[cfg(windows)]
pub(crate) fn normalize_windows_junction_path(path: &Path) -> PathBuf {
    let stripped = strip_nt_and_verbatim_prefix(path);
    let unified = stripped.to_string_lossy().replace('/', r"\");
    lexical_normalize_path(Path::new(&unified))
}

/// Produces a clean display path with any `\\?\` or `\??\` prefix removed and `.`/`..` collapsed.
pub(crate) fn clean_display_path(path: &Path) -> String {
    let stripped = strip_nt_and_verbatim_prefix(path);
    let normalized = lexical_normalize_path(&stripped);
    strip_nt_and_verbatim_prefix_str(&normalized.to_string_lossy())
}

/// Lexically resolves `.` and `..` without touching the filesystem or following symlinks.
pub(crate) fn lexical_normalize_path(path: &Path) -> PathBuf {
    let stripped = strip_nt_and_verbatim_prefix(path);
    let mut out = PathBuf::new();
    for comp in stripped.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn is_windows_style_path_str(s: &str) -> bool {
    let b = s.as_bytes();
    let is_drive = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || matches!(b[2], b'\\' | b'/'));
    is_drive || s.starts_with(r"\\")
}

fn normalize_windows_style_comparable(raw: &str) -> Option<String> {
    let unified = raw.replace('/', r"\");
    let bytes = unified.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let mut stack: Vec<&str> = Vec::new();
        for seg in unified[2..].split('\\').filter(|s| !s.is_empty()) {
            match seg {
                "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
        return if stack.is_empty() {
            Some(format!(r"{drive}:\"))
        } else {
            Some(format!(r"{drive}:\{}", stack.join(r"\").to_ascii_lowercase()))
        };
    }

    if let Some(rest) = unified.strip_prefix(r"\\") {
        let mut parts = rest.split('\\').filter(|s| !s.is_empty());
        if let (Some(host), Some(share)) = (parts.next(), parts.next()) {
            let mut stack: Vec<&str> = Vec::new();
            for seg in parts {
                match seg {
                    "." => {}
                    ".." => {
                        stack.pop();
                    }
                    other => stack.push(other),
                }
            }
            let base = format!(
                r"\\{}\{}",
                host.to_ascii_lowercase(),
                share.to_ascii_lowercase()
            );
            return if stack.is_empty() {
                Some(base)
            } else {
                Some(format!(r"{base}\{}", stack.join(r"\").to_ascii_lowercase()))
            };
        }
    }

    None
}

/// Normalizes a path into a canonical comparable string (case-folded on Windows, no trailing slash
/// except drive/filesystem root). Strips `\??\` and `\\?\` BEFORE checking `is_absolute()`.
pub(crate) fn normalize_comparable_path(path: &Path) -> String {
    let stripped = strip_nt_and_verbatim_prefix(path);
    let stripped_str = stripped.to_string_lossy();
    if is_windows_style_path_str(&stripped_str) {
        if let Some(norm) = normalize_windows_style_comparable(&stripped_str) {
            return norm;
        }
    }

    let abs = if stripped.is_absolute() {
        lexical_normalize_path(&stripped)
    } else if let Ok(cwd) = std::env::current_dir() {
        lexical_normalize_path(&cwd.join(&stripped))
    } else {
        lexical_normalize_path(&stripped)
    };

    let mut raw = strip_nt_and_verbatim_prefix_str(&abs.to_string_lossy());

    #[cfg(windows)]
    {
        raw = raw.replace('/', r"\");
        while raw.len() > 3 && raw.ends_with('\\') {
            raw.pop();
        }
        raw.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        while raw.len() > 1 && raw.ends_with('/') {
            raw.pop();
        }
        raw
    }
}

pub(crate) fn paths_equal(a: &Path, b: &Path) -> bool {
    normalize_comparable_path(a) == normalize_comparable_path(b)
}

/// Returns `true` when `candidate` is identical to or strictly nested under `ancestor`.
pub(crate) fn path_is_same_or_descendant(candidate: &Path, ancestor: &Path) -> bool {
    let cand = normalize_comparable_path(candidate);
    let anc = normalize_comparable_path(ancestor);

    if cand == anc {
        return true;
    }

    #[cfg(windows)]
    let sep = '\\';
    #[cfg(not(windows))]
    let sep = if is_windows_style_path_str(&anc) {
        '\\'
    } else {
        '/'
    };

    if anc.ends_with(sep) {
        cand.starts_with(&anc)
    } else {
        cand.starts_with(&anc) && cand.as_bytes().get(anc.len()) == Some(&(sep as u8))
    }
}

/// Retries an I/O closure with a fixed short backoff to absorb transient OS / Defender file locks.
pub(crate) fn retry_io<T, F>(retries: usize, delay_ms: u64, mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let attempts = retries.max(1);
    let mut last_err = None;
    for attempt in 0..attempts {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                let retryable = matches!(
                    err.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) || err.raw_os_error().is_some_and(is_windows_transient_lock_code);
                last_err = Some(err);
                if !retryable || attempt + 1 >= attempts {
                    break;
                }
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("operation failed without error")))
}

fn is_windows_transient_lock_code(code: i32) -> bool {
    // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33),
    // ERROR_DIR_NOT_EMPTY (145) during concurrent AV scans.
    matches!(code, 5 | 32 | 33 | 145)
}

#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn clear_readonly_flag(path_fs: &Path, meta: &fs::Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path_fs, perms);
    }
}

/// Recursively removes a directory (or single file/reparse point) safely:
/// - Uses `to_fs_path` for Windows extended-length (`\\?\`) support.
/// - Never follows symlinks or NTFS junctions (unlinks only the link itself).
/// - Clears read-only attributes on files and directories before deletion.
/// - Retries transient lock errors.
pub(crate) fn remove_dir_all_safe(path: &Path, retries: usize, delay_ms: u64) -> Result<(), String> {
    let fs_path = to_fs_path(path);
    let meta = match fs::symlink_metadata(&fs_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "failed to inspect {} before removal: {err}",
                clean_display_path(path)
            ));
        }
    };

    if is_symlink_or_reparse(&meta) {
        return unlink_reparse_or_symlink(&fs_path, &meta);
    }

    if !meta.is_dir() {
        clear_readonly_flag(&fs_path, &meta);
        return retry_io(retries, delay_ms, || match fs::remove_file(&fs_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        })
        .map_err(|err| format!("failed to remove file {}: {err}", clean_display_path(path)));
    }

    let mut visit_stack = vec![fs_path.clone()];
    let mut dir_order = Vec::new();

    while let Some(dir) = visit_stack.pop() {
        if let Ok(dir_meta) = fs::symlink_metadata(&dir) {
            clear_readonly_flag(&dir, &dir_meta);
        }
        dir_order.push(dir.clone());

        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "failed to read directory {} during cleanup: {err}",
                    clean_display_path(&dir)
                ));
            }
        };

        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                format!(
                    "failed to read entry in {} during cleanup: {err}",
                    clean_display_path(&dir)
                )
            })?;
            let child_fs = to_fs_path(&entry.path());
            let child_meta = match fs::symlink_metadata(&child_fs) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to inspect {} during cleanup: {err}",
                        clean_display_path(&child_fs)
                    ));
                }
            };

            if is_symlink_or_reparse(&child_meta) {
                unlink_reparse_or_symlink(&child_fs, &child_meta)?;
            } else if child_meta.is_dir() {
                visit_stack.push(child_fs);
            } else {
                clear_readonly_flag(&child_fs, &child_meta);
                retry_io(retries, delay_ms, || match fs::remove_file(&child_fs) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                })
                .map_err(|err| {
                    format!(
                        "failed to remove file {} during cleanup: {err}",
                        clean_display_path(&child_fs)
                    )
                })?;
            }
        }
    }

    for dir in dir_order.into_iter().rev() {
        retry_io(retries, delay_ms, || match fs::remove_dir(&dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        })
        .map_err(|err| {
            format!(
                "failed to remove directory {} during cleanup: {err}",
                clean_display_path(&dir)
            )
        })?;
    }

    Ok(())
}

fn unlink_reparse_or_symlink(fs_path: &Path, meta: &fs::Metadata) -> Result<(), String> {
    clear_readonly_flag(fs_path, meta);
    if meta.is_dir() {
        #[cfg(windows)]
        {
            let _ = junction::delete(fs_path);
        }
        match fs::remove_dir(fs_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!(
                "failed to unlink directory symlink/junction {}: {err}",
                clean_display_path(fs_path)
            )),
        }
    } else {
        match fs::remove_file(fs_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!(
                "failed to unlink symlink {}: {err}",
                clean_display_path(fs_path)
            )),
        }
    }
}

#[cfg(windows)]
fn junction_link_fs_path(link: &Path) -> PathBuf {
    let clean = normalize_windows_junction_path(link);
    if clean.as_os_str().len() > 240 {
        to_fs_path(&clean)
    } else {
        clean
    }
}

/// Creates an NTFS directory junction at `link` pointing to `target`.
#[cfg(windows)]
pub(crate) fn create_junction(target: &Path, link: &Path) -> Result<(), MigratorError> {
    let target_clean = normalize_windows_junction_path(target);
    let link_path = junction_link_fs_path(link);
    junction::create(&target_clean, &link_path).map_err(|err| MigratorError::Io {
        context: format!(
            "failed to create NTFS junction {} -> {}",
            clean_display_path(link),
            clean_display_path(target)
        ),
        message: err.to_string(),
    })
}

/// Removes ONLY the NTFS junction reparse point and its empty directory shell at `link`,
/// never traversing or deleting the target directory contents.
#[cfg(windows)]
pub(crate) fn remove_junction_only(link: &Path) -> Result<(), MigratorError> {
    let clean_link = normalize_windows_junction_path(link);
    let fs_link = to_fs_path(&clean_link);
    let meta = match fs::symlink_metadata(&fs_link) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(MigratorError::Io {
                context: format!("failed to inspect junction {}", clean_display_path(link)),
                message: err.to_string(),
            });
        }
    };

    if !is_symlink_or_reparse(&meta) {
        return Err(MigratorError::RestoreFailed {
            stage: "remove_junction".to_string(),
            reason: format!(
                "refusing to unlink non-reparse path as junction: {}",
                clean_display_path(link)
            ),
        });
    }

    let link_for_junction = junction_link_fs_path(&clean_link);

    if junction::exists(&link_for_junction).unwrap_or(false) {
        junction::delete(&link_for_junction).map_err(|err| MigratorError::Io {
            context: format!(
                "failed to remove junction reparse point at {}",
                clean_display_path(link)
            ),
            message: err.to_string(),
        })?;
    }

    match fs::symlink_metadata(&fs_link) {
        Ok(remaining_meta) => {
            clear_readonly_flag(&fs_link, &remaining_meta);
            retry_io(
                DEFAULT_SWAP_RETRY_COUNT,
                DEFAULT_SWAP_RETRY_DELAY_MS,
                || match fs::remove_dir(&fs_link) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                },
            )
            .map_err(|err| MigratorError::Io {
                context: format!(
                    "failed to remove empty junction directory shell {}",
                    clean_display_path(link)
                ),
                message: err.to_string(),
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(MigratorError::Io {
            context: format!(
                "failed to verify junction removal at {}",
                clean_display_path(link)
            ),
            message: err.to_string(),
        }),
    }
}

/// Non-Windows fallback returning [`MigratorError::UnsupportedPlatform`].
#[cfg(not(windows))]
pub(crate) fn remove_junction_only(_link: &Path) -> Result<(), MigratorError> {
    Err(MigratorError::UnsupportedPlatform(
        "NTFS junction removal is only supported on Windows".to_string(),
    ))
}

/// Reads the resolved target path of an NTFS junction at `link`, or `Ok(None)` if not a junction.
#[cfg(windows)]
pub(crate) fn read_junction_target(link: &Path) -> Result<Option<PathBuf>, MigratorError> {
    let clean_link = normalize_windows_junction_path(link);
    let fs_link = to_fs_path(&clean_link);
    let meta = match fs::symlink_metadata(&fs_link) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MigratorError::Io {
                context: format!(
                    "failed to inspect NTFS junction metadata at {}",
                    clean_display_path(link)
                ),
                message: err.to_string(),
            });
        }
    };

    if !is_symlink_or_reparse(&meta) {
        return Ok(None);
    }

    let link_path = junction_link_fs_path(&clean_link);

    match junction::get_target(&link_path) {
        Ok(target) => Ok(Some(strip_nt_and_verbatim_prefix(&target))),
        Err(_) => match fs::read_link(&fs_link) {
            Ok(raw_target) => Ok(Some(strip_nt_and_verbatim_prefix(&raw_target))),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Ok(None),
        },
    }
}

/// Non-Windows fallback returning `Ok(None)`.
#[cfg(not(windows))]
pub(crate) fn read_junction_target(_link: &Path) -> Result<Option<PathBuf>, MigratorError> {
    Ok(None)
}

/// Returns `true` when `link` is an NTFS junction pointing to `expected_target`.
pub(crate) fn is_valid_junction_to(
    link: &Path,
    expected_target: &Path,
) -> Result<bool, MigratorError> {
    match read_junction_target(link)? {
        Some(actual) => Ok(paths_equal(&actual, expected_target)),
        None => Ok(false),
    }
}

#[cfg(test)]
mod path_norm_tests {
    use super::*;

    #[test]
    fn strips_nt_and_verbatim_prefixes_before_path_comparison() {
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\??\D:\RepoSlim\App"),
            r"D:\RepoSlim\App"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\\?\D:\RepoSlim\App"),
            r"D:\RepoSlim\App"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\??\UNC\fileserver\share\App"),
            r"\\fileserver\share\App"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\\?\unc\fileserver\share\App"),
            r"\\fileserver\share\App"
        );

        assert!(paths_equal(
            Path::new(r"\??\D:\RepoSlim-Moved\MyApp"),
            Path::new(r"D:\RepoSlim-Moved\MyApp"),
        ));

        #[cfg(windows)]
        assert!(paths_equal(
            Path::new(r"\??\D:\RepoSlim-Moved\MyApp\"),
            Path::new(r"\\?\D:\RepoSlim-Moved\MyApp"),
        ));
    }

    #[cfg(windows)]
    #[test]
    fn normalizes_junction_paths_with_slashes_and_dot_segments() {
        let normalized = normalize_windows_junction_path(Path::new(r"\??\D:/Moved/tmp/../App"));
        assert_eq!(normalized.to_string_lossy(), r"D:\Moved\App");
    }

    #[test]
    fn strips_nt_and_verbatim_prefixes_with_multibyte_utf8_paths_without_panic() {
        // Byte offset 8 lands inside multi-byte CJK characters; must never panic.
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"D:\中文软件"),
            r"D:\中文软件"
        );
        assert_eq!(
            clean_display_path(Path::new(r"D:\中文软件")),
            r"D:\中文软件"
        );
        let _ = normalize_comparable_path(Path::new(r"D:\中文软件"));

        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\\?\UNC\server\中文"),
            r"\\server\中文"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\??\UNC\server\中文"),
            r"\\server\中文"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\\.\unc\server\中文"),
            r"\\server\中文"
        );
        assert_eq!(
            strip_nt_and_verbatim_prefix_str(r"\\?\D:\中文软件\数据"),
            r"D:\中文软件\数据"
        );
    }
}
