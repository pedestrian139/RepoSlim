//! Pure cross-platform policy validation, free-space reserve/step planning,
//! leftover filename verification, and redacted audit log builders.
//! Contains zero destructive I/O.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::models::{AuditLogEntry, AuditStatus, CleanMode};
use crate::rules::blacklist::is_blocked_windows_namespace;
use crate::rules::{is_blacklisted_with_home, strip_verbatim_prefix_str, to_fs_path, user_home_dir};

use super::{
    ShredFileBlockReason, ShredPassMode, ShredPhase, WIPE_CHUNK_MAX_BYTES, WIPE_MARKER_FILENAME,
};

pub const GIB: u64 = 1024 * 1024 * 1024;
pub const MIB: u64 = 1024 * 1024;
pub const SYSTEM_RESERVE_MIN_BYTES: u64 = 5 * GIB;
pub const SYSTEM_RESERVE_MAX_BYTES: u64 = 32 * GIB;
pub const NON_SYSTEM_RESERVE_MIN_BYTES: u64 = GIB;
pub const NON_SYSTEM_RESERVE_MAX_BYTES: u64 = 16 * GIB;
pub const LOW_SPACE_RECHECK_THRESHOLD_BYTES: u64 = 256 * MIB;
pub const NORMAL_RECHECK_INTERVAL_BYTES: u64 = 64 * MIB;
pub const TIGHT_RECHECK_INTERVAL_BYTES: u64 = 4 * MIB;

static SHRED_AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Normalizes any path string into a clean forward-slash lowercase comparison key
/// (strips `\\?\` / `\\?\UNC\`, unifies `\` -> `/`, collapses redundant trailing slashes).
pub fn normalize_slashes_for_compare(raw: &str) -> String {
    let stripped = strip_verbatim_prefix_str(raw.trim());
    let unified = stripped.replace('\\', "/");
    if unified.is_empty() {
        return String::new();
    }
    let lowered = unified.to_ascii_lowercase();
    if lowered == "/" {
        return "/".to_string();
    }
    let bytes = lowered.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = lowered[2..].trim_matches('/');
        if rest.is_empty() {
            return format!("{}/", &lowered[..2]);
        }
        return format!("{}/{rest}", &lowered[..2]);
    }
    lowered.trim_end_matches('/').to_string()
}

/// Computes the operation-list deduplication key for a user-selected file path.
/// Never trims whitespace (preserves trailing spaces). On Windows, normalizes verbatim
/// prefix, slash direction, and ASCII case; on Unix/macOS, preserves case and backslashes.
#[cfg_attr(not(test), allow(dead_code))]
pub fn dedup_key_for_path(raw: &str) -> String {
    dedup_key_for_path_with_mode(raw, cfg!(windows))
}

pub(crate) fn dedup_key_for_path_with_mode(raw: &str, windows_semantics: bool) -> String {
    if windows_semantics {
        let stripped = strip_verbatim_prefix_str(raw);
        let unified = stripped.replace('\\', "/");
        let lowered = unified.to_ascii_lowercase();
        let bytes = lowered.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let rest = lowered[2..].trim_start_matches('/');
            if rest.is_empty() {
                return format!("{}/", &lowered[..2]);
            }
            return format!("{}/{rest}", &lowered[..2]);
        }
        lowered
    } else {
        raw.to_string()
    }
}

fn path_is_same_or_descendant_key(cand: &str, anc: &str) -> bool {
    if cand.is_empty() || anc.is_empty() {
        return false;
    }
    if cand == anc {
        return true;
    }
    if anc.ends_with('/') {
        cand.starts_with(anc)
    } else {
        cand.starts_with(anc) && cand.as_bytes().get(anc.len()) == Some(&b'/')
    }
}

/// Returns `true` if `raw` is a bare drive root (`C:\`, `C:/`, `C:`) or Unix filesystem root (`/`).
pub fn is_bare_root_path(raw: &str) -> bool {
    let norm = normalize_slashes_for_compare(raw);
    if norm.is_empty() || norm == "/" {
        return true;
    }
    let b = norm.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

/// Detects Windows NTFS Alternate Data Streams (`file.txt:secret`) without false-positiving
/// on the drive letter colon (`C:\...`).
pub fn has_alternate_data_stream(raw: &str) -> bool {
    let stripped = strip_verbatim_prefix_str(raw.trim());
    let unified = stripped.replace('\\', "/");
    if unified.is_empty() {
        return false;
    }
    let after_drive = {
        let b = unified.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            &unified[2..]
        } else if cfg!(windows) {
            unified.as_str()
        } else {
            return false;
        }
    };
    after_drive.contains(':')
}

/// Precomputed path safety context reusing RepoSlim's C1-C7 blacklist, protected system paths,
/// self/AppData directories, and migration ledger records.
pub struct ShredPolicyContext {
    home_dir: Option<PathBuf>,
    self_keys: Vec<String>,
    migrated_keys: Vec<String>,
}

impl ShredPolicyContext {
    /// Builds context by read-only loading RepoSlim's migration ledger from `app_data_dir`.
    pub fn new(app_data_dir: Option<&Path>) -> Self {
        let home_dir = user_home_dir();
        let mut self_keys = Vec::new();
        if let Some(dir) = app_data_dir.filter(|d| !d.as_os_str().is_empty()) {
            let key = normalize_slashes_for_compare(&to_fs_path(dir).to_string_lossy());
            if !key.is_empty() {
                self_keys.push(key);
            }
        }
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|d| !d.as_os_str().is_empty())
        {
            let key = normalize_slashes_for_compare(&to_fs_path(&exe_dir).to_string_lossy());
            if !key.is_empty() {
                self_keys.push(key);
            }
        }

        let mut migrated_keys = Vec::new();
        if let Some(dir) = app_data_dir {
            if let Ok(records) = crate::migrator::load_migrations(dir) {
                for rec in records {
                    for raw in [rec.source_path, rec.target_path] {
                        let key = normalize_slashes_for_compare(&raw);
                        if !key.is_empty() {
                            migrated_keys.push(key);
                        }
                    }
                }
            }
        }
        Self {
            home_dir,
            self_keys,
            migrated_keys,
        }
    }

    /// Deterministic constructor for unit and property tests.
    pub fn from_parts(
        home_dir: Option<PathBuf>,
        self_paths: Vec<String>,
        migrated_paths: Vec<String>,
    ) -> Self {
        let self_keys = self_paths
            .into_iter()
            .map(|p| normalize_slashes_for_compare(&p))
            .filter(|s| !s.is_empty())
            .collect();
        let migrated_keys = migrated_paths
            .into_iter()
            .map(|p| normalize_slashes_for_compare(&p))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            home_dir,
            self_keys,
            migrated_keys,
        }
    }

    /// Validates a raw file path against all lexical security boundaries before opening it.
    pub fn check_path(&self, raw_path: &str) -> Result<(), (ShredFileBlockReason, String)> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err((ShredFileBlockReason::EmptyPath, "文件路径为空".to_string()));
        }

        if is_blocked_windows_namespace(raw_path) || is_blocked_windows_namespace(trimmed) {
            return Err((
                ShredFileBlockReason::BlacklistedPath,
                "拒绝访问 Windows 设备或 NT 对象命名空间路径".to_string(),
            ));
        }

        if has_alternate_data_stream(raw_path) || has_alternate_data_stream(trimmed) {
            return Err((
                ShredFileBlockReason::AlternateDataStream,
                "拒绝粉碎 NTFS 备用数据流（ADS）路径".to_string(),
            ));
        }

        if is_bare_root_path(raw_path) || is_bare_root_path(trimmed) {
            return Err((
                ShredFileBlockReason::BlacklistedPath,
                "拒绝粉碎盘符根目录或文件系统根目录".to_string(),
            ));
        }

        // Check raw, trimmed, and verbatim-stripped representations so neither prefix tricks
        // nor surrounding whitespace can escape C1-C7 security boundaries.
        let raw_stripped_str = strip_verbatim_prefix_str(raw_path);
        let stripped_str = strip_verbatim_prefix_str(trimmed);
        let raw_orig_p = Path::new(raw_path);
        let raw_orig_stripped_p = Path::new(&raw_stripped_str);
        let raw_p = Path::new(trimmed);
        let stripped_p = Path::new(&stripped_str);

        if is_blacklisted_with_home(raw_orig_p, self.home_dir.as_deref())
            || is_blacklisted_with_home(raw_orig_stripped_p, self.home_dir.as_deref())
            || is_blacklisted_with_home(raw_p, self.home_dir.as_deref())
            || is_blacklisted_with_home(stripped_p, self.home_dir.as_deref())
        {
            return Err((
                ShredFileBlockReason::BlacklistedPath,
                "命中 C1–C7 系统或敏感路径黑名单（如 .git/.env/.ssh、系统目录或用户主目录根）"
                    .to_string(),
            ));
        }

        if crate::migrator::preflight::is_protected_system_path(raw_orig_p)
            || crate::migrator::preflight::is_protected_system_path(raw_orig_stripped_p)
            || crate::migrator::preflight::is_protected_system_path(raw_p)
            || crate::migrator::preflight::is_protected_system_path(stripped_p)
        {
            return Err((
                ShredFileBlockReason::ProtectedSystemPath,
                "命中系统受保护路径，禁止粉碎".to_string(),
            ));
        }

        let key = normalize_slashes_for_compare(trimmed);
        if self
            .self_keys
            .iter()
            .any(|s| path_is_same_or_descendant_key(&key, s))
        {
            return Err((
                ShredFileBlockReason::RepoSlimSelfPath,
                "位于 RepoSlim 程序或本地数据目录内，禁止粉碎".to_string(),
            ));
        }

        if self
            .migrated_keys
            .iter()
            .any(|m| path_is_same_or_descendant_key(&key, m))
        {
            return Err((
                ShredFileBlockReason::MigratedAppPath,
                "位于 RepoSlim 迁移账本记录的目录内，禁止粉碎".to_string(),
            ));
        }

        Ok(())
    }
}

/// Pure free-space wipe capacity plan honoring bounded safety reserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeSpacePlan {
    pub reserve_bytes: u64,
    pub planned_write_bytes: u64,
    pub chunk_size_bytes: u64,
    pub estimated_chunks: u64,
}

/// Computes bounded safety reserve and planned write bytes for a volume:
/// - System drive: `clamp(total * 5%, 5 GiB, 32 GiB).min(total)`
/// - Non-system drive: `clamp(total * 2%, 1 GiB, 16 GiB).min(total)`
///
/// Invariant: `planned_write_bytes <= free_bytes.saturating_sub(reserve_bytes)`.
pub fn compute_free_space_plan(
    total_bytes: u64,
    free_bytes: u64,
    is_system_drive: bool,
) -> FreeSpacePlan {
    let reserve_raw = if is_system_drive {
        let pct = total_bytes.saturating_mul(5) / 100;
        pct.clamp(SYSTEM_RESERVE_MIN_BYTES, SYSTEM_RESERVE_MAX_BYTES)
    } else {
        let pct = total_bytes.saturating_mul(2) / 100;
        pct.clamp(NON_SYSTEM_RESERVE_MIN_BYTES, NON_SYSTEM_RESERVE_MAX_BYTES)
    };
    let reserve_bytes = reserve_raw.min(total_bytes);
    let planned_write_bytes = free_bytes.saturating_sub(reserve_bytes);
    let chunk_size_bytes = WIPE_CHUNK_MAX_BYTES;
    let estimated_chunks = if planned_write_bytes == 0 {
        0
    } else {
        planned_write_bytes.div_ceil(chunk_size_bytes)
    };

    FreeSpacePlan {
        reserve_bytes,
        planned_write_bytes,
        chunk_size_bytes,
        estimated_chunks,
    }
}

/// Computes the safe byte count for the next single write step during free-space wiping.
/// Returns `0` immediately whenever `live_free_bytes <= reserve_bytes`.
pub fn compute_live_step_bytes(
    live_free_bytes: u64,
    reserve_bytes: u64,
    remaining_plan_bytes: u64,
    chunk_remaining_bytes: u64,
    buffer_len: usize,
) -> usize {
    if live_free_bytes <= reserve_bytes || remaining_plan_bytes == 0 || chunk_remaining_bytes == 0 {
        return 0;
    }
    let live_safe = live_free_bytes.saturating_sub(reserve_bytes);
    let max_u64 = live_safe
        .min(remaining_plan_bytes)
        .min(chunk_remaining_bytes)
        .min(buffer_len as u64);
    max_u64 as usize
}

/// Selects the dynamic free-space re-check cadence: tightens from `64 MiB` to `4 MiB`
/// once remaining headroom above reserve drops to `256 MiB` or below.
pub fn recheck_interval_for_headroom(headroom_bytes: u64) -> u64 {
    if headroom_bytes <= LOW_SPACE_RECHECK_THRESHOLD_BYTES {
        TIGHT_RECHECK_INTERVAL_BYTES
    } else {
        NORMAL_RECHECK_INTERVAL_BYTES
    }
}

/// Returns `true` iff `name` strictly matches `chunk_XXXXXX.tmp` (6 ASCII digits).
pub fn is_valid_wipe_chunk_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 16
        && &b[..6] == b"chunk_"
        && &b[12..16] == b".tmp"
        && b[6..12].iter().all(|c| c.is_ascii_digit())
}

/// Returns `true` iff `name` is an allowed direct child file inside a RepoSlim wipe leftover dir.
pub fn is_allowed_wipe_dir_file(name: &str) -> bool {
    name == WIPE_MARKER_FILENAME || is_valid_wipe_chunk_name(name)
}

/// Returns a short redacted drive/volume descriptor (e.g. `"卷 D:"` or `"本地卷"`).
pub fn redact_volume_label(drive_letters: &[Option<String>]) -> String {
    let mut unique: Vec<&str> = Vec::new();
    for item in drive_letters {
        if let Some(s) = item.as_deref() {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !unique.contains(&trimmed) {
                unique.push(trimmed);
            }
        }
    }
    match unique.as_slice() {
        [] => "本地卷（路径已脱敏）".to_string(),
        [only] => format!("卷 {only}（路径已脱敏）"),
        _ => format!("{} 个卷（路径已脱敏）", unique.len()),
    }
}

/// Builds a strictly redacted audit log entry for file shredding.
/// Never stores filenames, full paths, parent directories, or raw OS error strings containing paths.
#[allow(clippy::too_many_arguments)]
pub fn build_redacted_file_shred_audit(
    timestamp_ms: i64,
    mode: ShredPassMode,
    drive_labels: &[Option<String>],
    total_files: usize,
    succeeded_count: usize,
    failed_count: usize,
    cancelled_count: usize,
    shredded_bytes: u64,
    phase: ShredPhase,
) -> AuditLogEntry {
    let seq = SHRED_AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let status = match phase {
        ShredPhase::Completed if failed_count == 0 => AuditStatus::Success,
        ShredPhase::Completed | ShredPhase::Cancelled if succeeded_count > 0 => {
            AuditStatus::Partial
        }
        _ => AuditStatus::Failed,
    };
    let error_msg = match phase {
        ShredPhase::Cancelled => Some(format!(
            "任务已取消（成功 {succeeded_count}，失败 {failed_count}，未执行 {cancelled_count}）"
        )),
        _ if failed_count > 0 => Some(format!("共 {failed_count} 个文件未完成粉碎（详情已脱敏）")),
        _ => None,
    };
    AuditLogEntry {
        id: format!("shred-{timestamp_ms}-{seq}"),
        timestamp: timestamp_ms,
        project_name: "文件粉碎（脱敏记录）".to_string(),
        project_root: redact_volume_label(drive_labels),
        cleaned_items: vec![format!(
            "mode={}, total={total_files}, succeeded={succeeded_count}, failed={failed_count}, cancelled={cancelled_count}",
            mode.as_audit_str()
        )],
        freed_bytes: shredded_bytes,
        mode: CleanMode::Permanent,
        status,
        error_msg,
    }
}

/// Builds a redacted audit log entry for free-space wiping (only records volume label and metrics).
#[allow(clippy::too_many_arguments)]
pub fn build_redacted_free_space_audit(
    timestamp_ms: i64,
    volume_root: &str,
    mode: ShredPassMode,
    written_bytes: u64,
    chunks_created: u64,
    phase: ShredPhase,
    leftover_warning: Option<&str>,
) -> AuditLogEntry {
    let seq = SHRED_AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let status = match phase {
        ShredPhase::Completed | ShredPhase::StoppedLowSpace => AuditStatus::Success,
        ShredPhase::Cancelled => AuditStatus::Partial,
        _ => AuditStatus::Failed,
    };
    let clean_vol = strip_verbatim_prefix_str(volume_root.trim());
    let vol_display = if clean_vol.is_empty() {
        "本地卷".to_string()
    } else {
        format!("卷 {clean_vol}")
    };
    let error_msg = if leftover_warning.is_some() {
        Some("临时擦除目录存在未自动清除项，请前往「文件粉碎」检测残留并清理".to_string())
    } else {
        match phase {
            ShredPhase::StoppedLowSpace => Some("达到安全保留余量，已提前安全收尾".to_string()),
            ShredPhase::Cancelled => Some("用户已取消擦除，临时分片已清理".to_string()),
            ShredPhase::Failed => Some("空闲空间擦除未完成（临时分片已尝试清理）".to_string()),
            _ => None,
        }
    };

    AuditLogEntry {
        id: format!("wipe-{timestamp_ms}-{seq}"),
        timestamp: timestamp_ms,
        project_name: "空闲空间擦除".to_string(),
        project_root: vol_display,
        cleaned_items: vec![format!(
            "mode={}, written_bytes={written_bytes}, chunks={chunks_created}, outcome={}",
            mode.as_audit_str(),
            phase.as_audit_str()
        )],
        freed_bytes: 0,
        mode: CleanMode::Permanent,
        status,
        error_msg,
    }
}

/// Checks if an `io::Error` indicates disk full / out of space on Windows or Unix.
pub fn is_disk_full_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    match err.raw_os_error() {
        // Windows: ERROR_HANDLE_DISK_FULL (39), ERROR_DISK_FULL (112)
        #[cfg(windows)]
        Some(39 | 112) => true,
        // Unix: ENOSPC (28 on Linux/macOS), EDQUOT (122 Linux / 69 macOS)
        #[cfg(unix)]
        Some(code) => code == libc::ENOSPC || code == libc::EDQUOT,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_c1_c7_namespaces_ads_self_and_migrated_paths() {
        let ctx = ShredPolicyContext::from_parts(
            Some(PathBuf::from(r"C:\Users\alice")),
            vec![r"C:\Users\alice\AppData\Roaming\RepoSlim".to_string()],
            vec![r"D:\MovedApps\MyApp".to_string()],
        );

        let blocked = [
            "",
            "   ",
            r"C:\",
            "/",
            r"C:\Windows\System32\notepad.exe",
            r"\\?\C:\WINDOWS\Temp\a.tmp",
            r"\??\C:\Windows\System32\cmd.exe",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\a.bin",
            r"\\?\Volume{12345678-1234-1234-1234-123456789012}\a.bin",
            r"C:\Users\alice",
            r"D:\repo\.git\config",
            r"D:\repo\.env",
            r"D:\repo\.ssh\id_rsa",
            r"D:\secret\file.txt:hidden_stream",
            r"C:\Users\alice\AppData\Roaming\RepoSlim\audit_logs.json",
            r"D:\MovedApps\MyApp\data.db",
            "/System/Library/CoreServices/boot.efi",
            "/etc/passwd",
        ];
        for p in blocked {
            assert!(
                ctx.check_path(p).is_err(),
                "expected path to be blocked: {p}"
            );
        }

        let allowed = [
            r"D:\Work\scratch.tmp",
            r"C:\Users\alice\Documents\temp_note.txt",
            "/Users/alice/tmp/note.txt",
        ];
        for p in allowed {
            assert!(
                ctx.check_path(p).is_ok(),
                "expected path to be allowed: {p}"
            );
        }
    }

    #[test]
    fn free_space_plan_clamps_reserves_for_multi_tb_and_small_volumes() {
        // 4 TB system drive: 5% = 200 GiB -> clamped to 32 GiB
        let sys_4tb = compute_free_space_plan(4096 * GIB, 1000 * GIB, true);
        assert_eq!(sys_4tb.reserve_bytes, 32 * GIB);
        assert_eq!(sys_4tb.planned_write_bytes, 968 * GIB);
        assert_eq!(sys_4tb.estimated_chunks, 968);

        // 80 GB system drive: 5% = 4 GiB -> clamped up to 5 GiB
        let sys_80g = compute_free_space_plan(80 * GIB, 20 * GIB, true);
        assert_eq!(sys_80g.reserve_bytes, 5 * GIB);
        assert_eq!(sys_80g.planned_write_bytes, 15 * GIB);

        // 2 TB data drive: 2% = 40 GiB -> clamped to 16 GiB
        let data_2tb = compute_free_space_plan(2048 * GIB, 500 * GIB, false);
        assert_eq!(data_2tb.reserve_bytes, 16 * GIB);
        assert_eq!(data_2tb.planned_write_bytes, 484 * GIB);

        // Tiny volume smaller than reserve minimum
        let tiny = compute_free_space_plan(2 * GIB, 512 * MIB, true);
        assert_eq!(tiny.reserve_bytes, 2 * GIB);
        assert_eq!(tiny.planned_write_bytes, 0);
        assert_eq!(tiny.estimated_chunks, 0);
    }

    #[test]
    fn live_step_stops_at_or_below_reserve() {
        assert_eq!(compute_live_step_bytes(5 * GIB, 5 * GIB, 10 * GIB, GIB, 1024), 0);
        assert_eq!(compute_live_step_bytes(4 * GIB, 5 * GIB, 10 * GIB, GIB, 1024), 0);
        assert_eq!(
            compute_live_step_bytes(5 * GIB + 300, 5 * GIB, 10 * GIB, GIB, 1024),
            300
        );
    }

    #[test]
    fn chunk_filename_validator_is_strict() {
        assert!(is_valid_wipe_chunk_name("chunk_000000.tmp"));
        assert!(is_valid_wipe_chunk_name("chunk_001234.tmp"));
        assert!(!is_valid_wipe_chunk_name("chunk_12345.tmp"));
        assert!(!is_valid_wipe_chunk_name("chunk_abcdef.tmp"));
        assert!(!is_valid_wipe_chunk_name("../chunk_000000.tmp"));
        assert!(!is_valid_wipe_chunk_name("important.docx"));
        assert!(is_allowed_wipe_dir_file(WIPE_MARKER_FILENAME));
    }
}
