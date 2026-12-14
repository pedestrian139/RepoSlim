//! Layer 4 WAL journal (`migration_journal.json`), atomic migration ledger (`migrations.json`),
//! startup crash recovery, and ledger health inspection.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::migrator::{
    clean_display_path, current_unix_ms, is_valid_junction_to, paths_equal, read_junction_target,
    remove_dir_all_safe, remove_junction_only, retry_io, MigrationLock, MigrationRecord,
    MigratorError, GLOBAL_MIGRATION_LOCK,
};
use crate::rules::{is_symlink_or_reparse, to_fs_path};

/// Filename for the active write-ahead log inside RepoSlim AppData.
pub const MIGRATION_JOURNAL_FILENAME: &str = "migration_journal.json";

/// Filename for the completed migration ledger inside RepoSlim AppData.
pub const MIGRATIONS_LEDGER_FILENAME: &str = "migrations.json";

static FILE_IO_LOCK: Mutex<()> = Mutex::new(());
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persisted WAL stage written atomically prior to entering each state-machine transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JournalStage {
    Copying,
    Verifying,
    Swapping,
    Cleaning,
}

/// Write-ahead log persisted to `<AppData>/migration_journal.json` during an active migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationJournal {
    pub tx_id: String,
    pub app_name: String,
    pub source_path: String,
    pub target_path: String,
    pub staging_path: String,
    pub backup_path: String,
    pub stage: JournalStage,
    pub started_at: u64,
    pub total_files: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub requires_admin: bool,
}

/// Action taken by [`recover_incomplete_journal`] when reconciling a crashed transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryAction {
    CleanedStaging,
    RolledBackSourceFromBackup,
    CompletedCleaningFromValidJunction,
    ClearedStaleJournal,
}

/// Summary returned when startup recovery reconciles an unfinished WAL journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryReport {
    pub tx_id: String,
    pub found_stage: JournalStage,
    pub action: RecoveryAction,
    pub detail: String,
    #[serde(default)]
    pub needs_admin_recovery: bool,
    #[serde(default)]
    pub pending_source_path: Option<String>,
}

/// Health classification for an entry recorded in `migrations.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationHealthStatus {
    Healthy,
    SourceJunctionMissing,
    TargetMissing,
    TargetMismatch,
}

/// Result of inspecting a single [`MigrationRecord`] against the live filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationHealthItem {
    pub record: MigrationRecord,
    pub status: MigrationHealthStatus,
    pub actual_junction_target: Option<String>,
    pub detail: String,
}

/// Returns the full path to `migration_journal.json` under `app_data_dir`.
pub fn journal_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(MIGRATION_JOURNAL_FILENAME)
}

/// Returns the full path to `migrations.json` under `app_data_dir`.
pub fn ledger_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(MIGRATIONS_LEDGER_FILENAME)
}

/// Atomically writes `journal` to `<app_data_dir>/migration_journal.json`.
pub fn write_journal_atomic(
    app_data_dir: &Path,
    journal: &MigrationJournal,
) -> Result<(), MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&journal_file_path(app_data_dir));
    let payload = serde_json::to_vec_pretty(journal)
        .map_err(|err| MigratorError::JournalError(format!("failed to serialize journal: {err}")))?;
    atomic_write_bytes(&path, &payload)
}

/// Reads `<app_data_dir>/migration_journal.json`, returning `Ok(None)` when absent.
pub fn read_journal(app_data_dir: &Path) -> Result<Option<MigrationJournal>, MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&journal_file_path(app_data_dir));
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MigratorError::JournalError(format!(
                "failed to read migration journal: {err}"
            )));
        }
    };

    if raw.trim().is_empty() {
        return Ok(None);
    }

    serde_json::from_str::<MigrationJournal>(&raw)
        .map(Some)
        .map_err(|err| MigratorError::JournalError(format!("corrupted migration journal: {err}")))
}

/// Removes `<app_data_dir>/migration_journal.json` if present.
pub fn remove_journal(app_data_dir: &Path) -> Result<(), MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&journal_file_path(app_data_dir));
    retry_io(5, 100, || match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    })
    .map_err(|err| MigratorError::JournalError(format!("failed to remove migration journal: {err}")))
}

/// Loads all completed migration records from `<app_data_dir>/migrations.json`.
pub fn load_migrations(app_data_dir: &Path) -> Result<Vec<MigrationRecord>, MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_migrations_unlocked(app_data_dir)
}

fn load_migrations_unlocked(app_data_dir: &Path) -> Result<Vec<MigrationRecord>, MigratorError> {
    let path = to_fs_path(&ledger_file_path(app_data_dir));
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(MigratorError::JournalError(format!(
                "failed to read migrations ledger: {err}"
            )));
        }
    };

    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    serde_json::from_str::<Vec<MigrationRecord>>(&raw)
        .map_err(|err| MigratorError::JournalError(format!("corrupted migrations ledger: {err}")))
}

/// Atomically inserts or updates `record` in `<app_data_dir>/migrations.json` (idempotent by id or source path).
pub fn upsert_migration_record(
    app_data_dir: &Path,
    record: MigrationRecord,
) -> Result<(), MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut records = load_migrations_unlocked(app_data_dir)?;
    records.retain(|existing| {
        existing.id != record.id
            && !paths_equal(Path::new(&existing.source_path), Path::new(&record.source_path))
    });
    records.push(record);
    records.sort_by_key(|r| std::cmp::Reverse(r.migrated_at));
    save_migrations_unlocked(app_data_dir, &records)
}

/// Atomically removes the record with matching `id` from `<app_data_dir>/migrations.json`.
pub fn remove_migration_record(
    app_data_dir: &Path,
    id: &str,
) -> Result<Option<MigrationRecord>, MigratorError> {
    let _guard = FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut records = load_migrations_unlocked(app_data_dir)?;
    let Some(pos) = records.iter().position(|r| r.id == id) else {
        return Ok(None);
    };
    let removed = records.remove(pos);
    save_migrations_unlocked(app_data_dir, &records)?;
    Ok(Some(removed))
}

fn save_migrations_unlocked(
    app_data_dir: &Path,
    records: &[MigrationRecord],
) -> Result<(), MigratorError> {
    let path = to_fs_path(&ledger_file_path(app_data_dir));
    let payload = serde_json::to_vec_pretty(records)
        .map_err(|err| MigratorError::JournalError(format!("failed to serialize ledger: {err}")))?;
    atomic_write_bytes(&path, &payload)
}

fn atomic_write_bytes(target_fs: &Path, bytes: &[u8]) -> Result<(), MigratorError> {
    if let Some(parent) = target_fs.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to create directory {}: {err}",
                    clean_display_path(parent)
                ))
            })?;
        }
    }

    let parent = target_fs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_fs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("reposlim.json");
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
        return Err(MigratorError::JournalError(format!(
            "failed to write temporary journal/ledger file: {err}"
        )));
    }

    if let Err(err) = retry_io(5, 100, || fs::rename(&tmp_path, target_fs)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(MigratorError::JournalError(format!(
            "failed to replace {} atomically: {err}",
            clean_display_path(target_fs)
        )));
    }

    Ok(())
}

/// Layer 4 startup crash recovery: reconciles any incomplete `migration_journal.json`
/// left behind by a power loss or process termination.
pub fn recover_incomplete_journal(
    app_data_dir: &Path,
) -> Result<Option<RecoveryReport>, MigratorError> {
    let is_elevated = crate::migrator::elevated::is_current_process_elevated();
    recover_incomplete_journal_with_options(
        app_data_dir,
        &GLOBAL_MIGRATION_LOCK,
        is_elevated,
        false,
    )
    .map(|opt| opt.map(|(report, _)| report))
}

#[cfg(test)]
pub(crate) fn recover_incomplete_journal_with_lock(
    app_data_dir: &Path,
    lock: &MigrationLock,
) -> Result<Option<RecoveryReport>, MigratorError> {
    recover_incomplete_journal_with_options(app_data_dir, lock, true, false)
        .map(|opt| opt.map(|(report, _)| report))
}

/// Runs WAL journal recovery inside an elevated worker without mutating `migrations.json`.
/// Returns `(report, completed_record_to_upsert)` so the standard-privilege main process can
/// persist the ledger entry under the user's own account.
#[cfg(windows)]
pub(crate) fn recover_incomplete_journal_for_worker(
    app_data_dir: &Path,
) -> Result<Option<(RecoveryReport, Option<MigrationRecord>)>, MigratorError> {
    recover_incomplete_journal_with_options(app_data_dir, &GLOBAL_MIGRATION_LOCK, true, true)
}

pub(crate) fn recover_incomplete_journal_with_options(
    app_data_dir: &Path,
    lock: &MigrationLock,
    is_elevated: bool,
    skip_ledger_write: bool,
) -> Result<Option<(RecoveryReport, Option<MigrationRecord>)>, MigratorError> {
    let _guard = lock.try_acquire()?;
    let Some(journal) = read_journal(app_data_dir)? else {
        return Ok(None);
    };

    let source = PathBuf::from(&journal.source_path);
    let target = PathBuf::from(&journal.target_path);
    let staging = PathBuf::from(&journal.staging_path);
    let backup = PathBuf::from(&journal.backup_path);

    let journal_needs_admin =
        journal.requires_admin || crate::migrator::elevated::path_requires_admin(&source);
    if journal_needs_admin && !is_elevated {
        let intended_action = match journal.stage {
            JournalStage::Copying | JournalStage::Verifying => RecoveryAction::CleanedStaging,
            JournalStage::Swapping => RecoveryAction::RolledBackSourceFromBackup,
            JournalStage::Cleaning => RecoveryAction::CompletedCleaningFromValidJunction,
        };
        return Ok(Some((
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: journal.stage,
                action: intended_action,
                detail: format!(
                    "检测到系统受保护目录的未完成迁移事务（{}），需要管理员权限执行自动恢复",
                    clean_display_path(&source)
                ),
                needs_admin_recovery: true,
                pending_source_path: Some(clean_display_path(&source)),
            },
            None,
        )));
    }

    let mut completed_record: Option<MigrationRecord> = None;

    let report = match journal.stage {
        JournalStage::Copying | JournalStage::Verifying => {
            remove_dir_all_safe(&staging, 5, 200).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to remove staging directory during recovery: {err}"
                ))
            })?;
            remove_journal(app_data_dir)?;
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: journal.stage,
                action: RecoveryAction::CleanedStaging,
                detail: format!(
                    "removed incomplete staging directory {} and cleared journal",
                    clean_display_path(&staging)
                ),
                needs_admin_recovery: false,
                pending_source_path: None,
            }
        }
        JournalStage::Swapping => {
            let target_is_real_dir = is_existing_real_dir(&target);
            let junction_ok = target_is_real_dir && is_valid_junction_to(&source, &target)?;

            if junction_ok {
                let rec = record_from_journal(&journal);
                if skip_ledger_write {
                    completed_record = Some(rec);
                } else {
                    upsert_migration_record(app_data_dir, rec)?;
                }
                remove_dir_all_safe(&backup, 5, 200).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to remove backup directory after completing swap recovery: {err}"
                    ))
                })?;
                let _ = remove_dir_all_safe(&staging, 3, 150);
                remove_journal(app_data_dir)?;
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::Swapping,
                    action: RecoveryAction::CompletedCleaningFromValidJunction,
                    detail: format!(
                        "verified intact junction {} -> {}, reconciled ledger, and removed backup",
                        clean_display_path(&source),
                        clean_display_path(&target)
                    ),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            } else if path_exists_no_follow(&backup) {
                // Remove any half-created junction/reparse point at source before restoring backup.
                let source_fs = to_fs_path(&source);
                if let Ok(meta) = fs::symlink_metadata(&source_fs) {
                    if is_symlink_or_reparse(&meta) {
                        remove_junction_only(&source)?;
                    } else {
                        return Err(MigratorError::JournalError(format!(
                            "cannot roll back backup {} because a real directory already exists at {}",
                            clean_display_path(&backup),
                            clean_display_path(&source)
                        )));
                    }
                }

                let backup_fs = to_fs_path(&backup);
                retry_io(5, 200, || fs::rename(&backup_fs, &source_fs)).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to rename backup {} back to {}: {err}",
                        clean_display_path(&backup),
                        clean_display_path(&source)
                    ))
                })?;

                let _ = remove_dir_all_safe(&staging, 3, 150);
                if is_existing_real_dir(&source) && path_exists_no_follow(&target) {
                    let _ = remove_dir_all_safe(&target, 3, 150);
                }
                remove_journal(app_data_dir)?;
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::Swapping,
                    action: RecoveryAction::RolledBackSourceFromBackup,
                    detail: format!(
                        "restored original source directory {} from backup {}",
                        clean_display_path(&source),
                        clean_display_path(&backup)
                    ),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            } else {
                let _ = remove_dir_all_safe(&staging, 3, 150);
                if is_existing_real_dir(&source) && path_exists_no_follow(&target) {
                    let _ = remove_dir_all_safe(&target, 3, 150);
                }
                remove_journal(app_data_dir)?;
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::Swapping,
                    action: RecoveryAction::ClearedStaleJournal,
                    detail: "no backup directory found; cleaned staging leftovers and cleared journal"
                        .to_string(),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            }
        }
        JournalStage::Cleaning => {
            if is_existing_real_dir(&target) && is_valid_junction_to(&source, &target)? {
                let rec = record_from_journal(&journal);
                if skip_ledger_write {
                    completed_record = Some(rec);
                } else {
                    upsert_migration_record(app_data_dir, rec)?;
                }
            }
            remove_dir_all_safe(&backup, 5, 200).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to finish deleting backup directory during recovery: {err}"
                ))
            })?;
            remove_journal(app_data_dir)?;
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: JournalStage::Cleaning,
                action: RecoveryAction::CompletedCleaningFromValidJunction,
                detail: format!(
                    "finished cleaning backup {} and cleared journal",
                    clean_display_path(&backup)
                ),
                needs_admin_recovery: false,
                pending_source_path: None,
            }
        }
    };

    Ok(Some((report, completed_record)))
}

/// Inspects every persisted entry in `migrations.json` against the live filesystem so callers
/// can detect manually uninstalled software or broken junctions.
pub fn inspect_migration_health(
    app_data_dir: &Path,
) -> Result<Vec<MigrationHealthItem>, MigratorError> {
    let records = load_migrations(app_data_dir)?;
    let mut results = Vec::with_capacity(records.len());

    for record in records {
        let source = PathBuf::from(&record.source_path);
        let target = PathBuf::from(&record.target_path);

        let source_is_reparse = fs::symlink_metadata(to_fs_path(&source))
            .map(|m| is_symlink_or_reparse(&m))
            .unwrap_or(false);
        let actual_target = read_link_or_junction_target(&source)?;
        let target_ok = is_existing_real_dir(&target);

        let (status, detail) = if !source_is_reparse {
            (
                MigrationHealthStatus::SourceJunctionMissing,
                format!(
                    "source junction is missing or is no longer a junction: {}",
                    record.source_path
                ),
            )
        } else {
            match &actual_target {
                Some(actual) if !paths_equal(actual, &target) => (
                    MigrationHealthStatus::TargetMismatch,
                    format!(
                        "source junction points to {} instead of expected {}",
                        clean_display_path(actual),
                        record.target_path
                    ),
                ),
                _ if !target_ok => (
                    MigrationHealthStatus::TargetMissing,
                    format!(
                        "migrated target directory is missing or invalid: {}",
                        record.target_path
                    ),
                ),
                None => (
                    MigrationHealthStatus::SourceJunctionMissing,
                    format!(
                        "source reparse point is not a readable junction: {}",
                        record.source_path
                    ),
                ),
                Some(_) => (
                    MigrationHealthStatus::Healthy,
                    "source junction and migrated target directory are intact".to_string(),
                ),
            }
        };

        results.push(MigrationHealthItem {
            record,
            status,
            actual_junction_target: actual_target.map(|p| clean_display_path(&p)),
            detail,
        });
    }

    Ok(results)
}

/// Removes an unhealthy (orphan) record from `migrations.json` and optionally unlinks its
/// dangling NTFS junction at `source_path` without touching any real directory contents.
pub fn remove_orphan_migration_record(
    app_data_dir: &Path,
    record_id: &str,
    remove_dangling_junction: bool,
) -> Result<(), MigratorError> {
    let _guard = GLOBAL_MIGRATION_LOCK.try_acquire()?;

    if let Some(existing) = read_journal(app_data_dir)? {
        return Err(MigratorError::JournalError(format!(
            "incomplete migration journal found (tx_id={}); run crash recovery first",
            existing.tx_id
        )));
    }

    let health_items = inspect_migration_health(app_data_dir)?;
    let Some(entry) = health_items.into_iter().find(|item| item.record.id == record_id) else {
        return Err(MigratorError::RecordNotFound(record_id.to_string()));
    };

    if entry.status == MigrationHealthStatus::Healthy {
        return Err(MigratorError::RestoreFailed {
            stage: "remove_orphan".to_string(),
            reason: "该迁移记录状态正常，请使用「一键还原」而非清理孤儿记录".to_string(),
        });
    }

    if remove_dangling_junction {
        let source = PathBuf::from(&entry.record.source_path);
        let fs_source = to_fs_path(&source);
        if let Ok(meta) = fs::symlink_metadata(&fs_source) {
            if is_symlink_or_reparse(&meta) {
                remove_junction_only(&source)?;
            }
        }
    }

    remove_migration_record(app_data_dir, record_id)?;
    Ok(())
}

fn record_from_journal(journal: &MigrationJournal) -> MigrationRecord {
    MigrationRecord {
        id: journal.tx_id.clone(),
        app_name: journal.app_name.clone(),
        source_path: journal.source_path.clone(),
        target_path: journal.target_path.clone(),
        total_bytes: journal.total_bytes,
        total_files: journal.total_files,
        migrated_at: current_unix_ms(),
        requires_admin: journal.requires_admin
            || crate::migrator::elevated::path_requires_admin(Path::new(&journal.source_path)),
    }
}

fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(to_fs_path(path)).is_ok()
}

fn is_existing_real_dir(path: &Path) -> bool {
    match fs::symlink_metadata(to_fs_path(path)) {
        Ok(meta) => meta.is_dir() && !is_symlink_or_reparse(&meta),
        Err(_) => false,
    }
}

fn read_link_or_junction_target(path: &Path) -> Result<Option<PathBuf>, MigratorError> {
    #[cfg(windows)]
    {
        read_junction_target(path)
    }
    #[cfg(not(windows))]
    {
        let _ = read_junction_target(path)?;
        let fs_path = to_fs_path(path);
        match fs::symlink_metadata(&fs_path) {
            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(&fs_path)
                .map(Some)
                .map_err(|err| MigratorError::Io {
                    context: format!("failed to read symlink {}", clean_display_path(path)),
                    message: err.to_string(),
                }),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::migrator::{append_path_suffix, BACKUP_DIR_SUFFIX, STAGING_DIR_SUFFIX};

    fn make_journal(
        source: &Path,
        target: &Path,
        stage: JournalStage,
    ) -> MigrationJournal {
        MigrationJournal {
            tx_id: "tx-crash-test".to_string(),
            app_name: "TestApp".to_string(),
            source_path: clean_display_path(source),
            target_path: clean_display_path(target),
            staging_path: clean_display_path(&append_path_suffix(target, STAGING_DIR_SUFFIX)),
            backup_path: clean_display_path(&append_path_suffix(source, BACKUP_DIR_SUFFIX)),
            stage,
            started_at: 1_700_000_000_000,
            total_files: 2,
            total_bytes: 128,
            requires_admin: false,
        }
    }

    #[test]
    fn wal_crash_recovery_cleans_copying_staging_and_restores_swapping_backup() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        // Case 1: Crash during `Copying` -> staging directory removed, source untouched, journal cleared.
        let src1 = tmp.path().join("app1_src");
        let dst1 = tmp.path().join("app1_dst");
        let stg1 = append_path_suffix(&dst1, STAGING_DIR_SUFFIX);
        fs::create_dir_all(&src1).unwrap();
        fs::write(src1.join("keep.txt"), b"original").unwrap();
        fs::create_dir_all(&stg1).unwrap();
        fs::write(stg1.join("partial.bin"), b"half").unwrap();

        let j1 = make_journal(&src1, &dst1, JournalStage::Copying);
        write_journal_atomic(&app_data, &j1).unwrap();

        let rep1 = recover_incomplete_journal_with_lock(&app_data, &lock)
            .unwrap()
            .expect("expected recovery report for Copying");
        assert_eq!(rep1.found_stage, JournalStage::Copying);
        assert_eq!(rep1.action, RecoveryAction::CleanedStaging);
        assert!(!stg1.exists());
        assert_eq!(fs::read(src1.join("keep.txt")).unwrap(), b"original");
        assert!(read_journal(&app_data).unwrap().is_none());

        // Case 2: Crash during `Swapping` after source was renamed to `.__reposlim_bak__`.
        let src2 = tmp.path().join("app2_src");
        let dst2 = tmp.path().join("app2_dst");
        let bak2 = append_path_suffix(&src2, BACKUP_DIR_SUFFIX);
        fs::create_dir_all(&bak2).unwrap();
        fs::write(bak2.join("important.dat"), b"precious-data").unwrap();
        fs::create_dir_all(&dst2).unwrap();
        fs::write(dst2.join("important.dat"), b"precious-data").unwrap();

        let j2 = make_journal(&src2, &dst2, JournalStage::Swapping);
        write_journal_atomic(&app_data, &j2).unwrap();

        let rep2 = recover_incomplete_journal_with_lock(&app_data, &lock)
            .unwrap()
            .expect("expected recovery report for Swapping");
        assert_eq!(rep2.found_stage, JournalStage::Swapping);
        assert_eq!(rep2.action, RecoveryAction::RolledBackSourceFromBackup);
        assert!(src2.is_dir());
        assert!(!bak2.exists());
        assert!(!dst2.exists());
        assert_eq!(
            fs::read(src2.join("important.dat")).unwrap(),
            b"precious-data"
        );
        assert!(read_journal(&app_data).unwrap().is_none());
    }

    #[test]
    fn ledger_roundtrip_and_health_inspection_detects_missing_and_mismatch() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let src = tmp.path().join("missing_junction");
        let dst = tmp.path().join("missing_target");

        let rec = MigrationRecord {
            id: "mig-health-1".to_string(),
            app_name: "OrphanApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 512,
            total_files: 3,
            migrated_at: 1_700_000_000_001,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec.clone()).unwrap();
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);

        let health = inspect_migration_health(&app_data).unwrap();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].status, MigrationHealthStatus::SourceJunctionMissing);

        // Verify valid junction states on Windows.
        #[cfg(windows)]
        {
            use crate::migrator::create_junction;

            fs::create_dir_all(&dst).unwrap();
            create_junction(&dst, &src).unwrap();
            let healthy = inspect_migration_health(&app_data).unwrap();
            assert_eq!(healthy[0].status, MigrationHealthStatus::Healthy);

            // Delete target while junction remains -> TargetMissing.
            remove_dir_all_safe(&dst, 3, 50).unwrap();
            let missing_target = inspect_migration_health(&app_data).unwrap();
            assert_eq!(
                missing_target[0].status,
                MigrationHealthStatus::TargetMissing
            );

            // Point junction at another target -> TargetMismatch.
            let other_dst = tmp.path().join("other_target");
            fs::create_dir_all(&other_dst).unwrap();
            remove_junction_only(&src).unwrap();
            create_junction(&other_dst, &src).unwrap();
            let mismatch = inspect_migration_health(&app_data).unwrap();
            assert_eq!(mismatch[0].status, MigrationHealthStatus::TargetMismatch);
            assert!(mismatch[0].actual_junction_target.is_some());
        }

        let removed = remove_migration_record(&app_data, &rec.id).unwrap();
        assert!(removed.is_some());
        assert!(load_migrations(&app_data).unwrap().is_empty());
    }

    #[test]
    fn non_elevated_recovery_defers_admin_swapping_journal_without_corrupting_it() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("ProgramFilesApp");
        let dst = tmp.path().join("Migrated/ProgramFilesApp");
        let bak = append_path_suffix(&src, BACKUP_DIR_SUFFIX);
        fs::create_dir_all(&bak).unwrap();
        fs::write(bak.join("core.dll"), b"important-binary").unwrap();

        let mut journal = make_journal(&src, &dst, JournalStage::Swapping);
        journal.requires_admin = true;
        write_journal_atomic(&app_data, &journal).unwrap();

        let (report, pending_record) =
            recover_incomplete_journal_with_options(&app_data, &lock, false, false)
                .unwrap()
                .expect("expected deferred admin recovery report");

        assert!(report.needs_admin_recovery);
        assert_eq!(report.found_stage, JournalStage::Swapping);
        assert_eq!(
            report.pending_source_path.as_deref(),
            Some(clean_display_path(&src).as_str())
        );
        assert!(pending_record.is_none());

        // Journal and backup must stay completely intact until elevated recovery runs.
        let persisted = read_journal(&app_data)
            .unwrap()
            .expect("journal must not be discarded before admin recovery");
        assert!(persisted.requires_admin);
        assert_eq!(persisted.tx_id, journal.tx_id);
        assert!(bak.join("core.dll").exists());
    }
}
