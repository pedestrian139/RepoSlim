//! Local JSON audit log persistence (`<AppData>/audit_logs.json`) with atomic writes
//! and a bounded 200-entry rolling history.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::models::AuditLogEntry;
use crate::rules::to_fs_path;

/// Default filename inside Tauri's `app_data_dir()`.
pub const AUDIT_LOG_FILENAME: &str = "audit_logs.json";

/// Maximum number of audit log entries retained on disk (newest first).
pub const MAX_AUDIT_LOGS: usize = 200;

static AUDIT_FILE_LOCK: Mutex<()> = Mutex::new(());
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Appends `new_entries` to `file_path`, keeping at most [`MAX_AUDIT_LOGS`] entries
/// sorted in reverse chronological order (`timestamp` descending).
///
/// - Automatically creates missing parent directories.
/// - Recovers safely without panicking if an existing file is corrupted or unparseable.
/// - Persists via same-directory temp file + rename to avoid half-written JSON.
pub fn append_audit_logs(file_path: &Path, new_entries: Vec<AuditLogEntry>) -> Result<(), String> {
    if new_entries.is_empty() {
        return Ok(());
    }

    let _guard = AUDIT_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_fs = to_fs_path(file_path);

    if let Some(parent) = target_fs.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create audit log directory: {err}"))?;
        }
    }

    let mut existing = load_existing_lenient(&target_fs);
    let mut combined = Vec::with_capacity(new_entries.len().saturating_add(existing.len()));
    combined.extend(new_entries);
    combined.append(&mut existing);

    combined.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    combined.truncate(MAX_AUDIT_LOGS);

    let payload = serde_json::to_vec_pretty(&combined)
        .map_err(|err| format!("failed to serialize audit logs: {err}"))?;

    atomic_write_bytes(&target_fs, &payload)
}

/// Reads persisted audit logs from `file_path` in reverse chronological order.
///
/// Returns an empty `Vec` if the file does not yet exist.
pub fn read_audit_logs(file_path: &Path, limit: Option<usize>) -> Result<Vec<AuditLogEntry>, String> {
    let _guard = AUDIT_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_fs = to_fs_path(file_path);

    let raw = match fs::read_to_string(&target_fs) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("failed to read audit log file: {err}")),
    };

    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut entries = match serde_json::from_str::<Vec<AuditLogEntry>>(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!(
                "[RepoSlim] warning: audit log JSON is corrupted, returning empty history: {err}"
            );
            return Ok(Vec::new());
        }
    };

    entries.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    if let Some(max) = limit {
        entries.truncate(max);
    }

    Ok(entries)
}

/// Resets `file_path` to an empty JSON array `[]` atomically using the shared audit file lock.
pub fn clear_audit_logs_in_file(file_path: &Path) -> Result<(), String> {
    let _guard = AUDIT_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_fs = to_fs_path(file_path);

    if let Some(parent) = target_fs.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create audit log directory: {err}"))?;
        }
    }

    let payload = serde_json::to_vec_pretty(&Vec::<AuditLogEntry>::new())
        .map_err(|err| format!("failed to serialize empty audit logs: {err}"))?;
    atomic_write_bytes(&target_fs, &payload)
}

fn load_existing_lenient(target_fs: &Path) -> Vec<AuditLogEntry> {
    let raw = match fs::read_to_string(target_fs) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            eprintln!(
                "[RepoSlim] warning: unable to read existing audit log, starting fresh: {err}"
            );
            return Vec::new();
        }
    };

    if raw.trim().is_empty() {
        return Vec::new();
    }

    match serde_json::from_str::<Vec<AuditLogEntry>>(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!(
                "[RepoSlim] warning: existing audit log JSON is corrupted, resetting history: {err}"
            );
            Vec::new()
        }
    }
}

/// Atomically writes `bytes` to `target_fs` via a same-directory temp file + `sync_all` + rename,
/// retrying transient rename failures (e.g. antivirus/indexer locks) when `retries > 1`.
pub(crate) fn atomic_write_bytes_with_retry(
    target_fs: &Path,
    bytes: &[u8],
    fallback_name: &str,
    retries: usize,
    retry_delay_ms: u64,
) -> std::io::Result<()> {
    if let Some(parent) = target_fs.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let parent = target_fs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_fs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback_name);

    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let attempts = retries.max(1);
    let mut last_err = None;
    for attempt in 0..attempts {
        match fs::rename(&tmp_path, target_fs) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < attempts && retry_delay_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(retry_delay_ms));
                }
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}

fn atomic_write_bytes(target_fs: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_bytes_with_retry(target_fs, bytes, AUDIT_LOG_FILENAME, 1, 0)
        .map_err(|err| format!("failed to replace audit log file atomically: {err}"))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::models::{AuditStatus, CleanMode};

    fn sample_entry(idx: i64) -> AuditLogEntry {
        AuditLogEntry {
            id: format!("audit-{idx:04}"),
            timestamp: 1_700_000_000_000 + idx,
            project_name: format!("proj-{idx}"),
            project_root: format!("/workspace/proj-{idx}"),
            cleaned_items: vec!["target".to_string()],
            freed_bytes: (idx as u64) * 1024,
            mode: CleanMode::Permanent,
            status: AuditStatus::Success,
            error_msg: None,
        }
    }

    #[test]
    fn returns_empty_when_missing_and_enforces_200_entry_cap_and_limit() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("nested/data/audit_logs.json");

        assert!(read_audit_logs(&log_path, None).unwrap().is_empty());

        // Write 120 entries first, then 115 more (235 total > 200 cap).
        let first_batch: Vec<_> = (1..=120).map(sample_entry).collect();
        let second_batch: Vec<_> = (121..=235).map(sample_entry).collect();
        append_audit_logs(&log_path, first_batch).unwrap();
        append_audit_logs(&log_path, second_batch).unwrap();

        let all = read_audit_logs(&log_path, None).unwrap();
        assert_eq!(all.len(), MAX_AUDIT_LOGS);
        assert_eq!(all[0].id, "audit-0235");
        assert_eq!(all[0].timestamp, 1_700_000_000_235);
        assert_eq!(all[MAX_AUDIT_LOGS - 1].id, "audit-0036");
        assert_eq!(all[MAX_AUDIT_LOGS - 1].timestamp, 1_700_000_000_036);

        let top5 = read_audit_logs(&log_path, Some(5)).unwrap();
        assert_eq!(top5.len(), 5);
        assert_eq!(top5[0].id, "audit-0235");
        assert_eq!(top5[4].id, "audit-0231");

        assert!(read_audit_logs(&log_path, Some(0)).unwrap().is_empty());
    }

    #[test]
    fn recovers_gracefully_from_corrupted_json_without_panicking() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit_logs.json");
        fs::write(&log_path, "{ not valid json [").unwrap();

        assert!(read_audit_logs(&log_path, None).unwrap().is_empty());

        append_audit_logs(&log_path, vec![sample_entry(42)]).unwrap();
        let recovered = read_audit_logs(&log_path, None).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, "audit-0042");
    }

    #[test]
    fn clear_audit_logs_in_file_resets_history_to_empty() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("nested/audit_logs.json");

        append_audit_logs(&log_path, vec![sample_entry(1), sample_entry(2)]).unwrap();
        assert_eq!(read_audit_logs(&log_path, None).unwrap().len(), 2);

        clear_audit_logs_in_file(&log_path).unwrap();
        assert!(read_audit_logs(&log_path, None).unwrap().is_empty());
        assert_eq!(fs::read_to_string(&log_path).unwrap().trim(), "[]");
    }
}
