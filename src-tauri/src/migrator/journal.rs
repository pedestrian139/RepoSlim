//! Layer 4 WAL journal (`migration_journal.json`), atomic migration ledger (`migrations.json`),
//! startup crash recovery, and ledger health inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::audit::atomic_write_bytes_with_retry;

use crate::migrator::{
    append_path_suffix, clean_display_path, current_unix_ms, is_valid_junction_to, paths_equal,
    read_junction_target, remove_dir_all_safe, remove_junction_only, retry_io, MigrationLock,
    MigrationRecord, MigratorError, BACKUP_DIR_SUFFIX, GLOBAL_MIGRATION_LOCK, RESTORE_DIR_SUFFIX,
    STAGING_DIR_SUFFIX,
};
use crate::rules::{is_symlink_or_reparse, to_fs_path};

/// Filename for the active write-ahead log inside RepoSlim AppData.
pub const MIGRATION_JOURNAL_FILENAME: &str = "migration_journal.json";

/// Filename for the completed migration ledger inside RepoSlim AppData.
pub const MIGRATIONS_LEDGER_FILENAME: &str = "migrations.json";

static FILE_IO_LOCK: Mutex<()> = Mutex::new(());

/// Persisted WAL stage written atomically prior to entering each state-machine transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JournalStage {
    Copying,
    Verifying,
    Swapping,
    Cleaning,
    RestoringCopying,
    RestoringSwapping,
    RestoringCleaning,
}

/// Write-ahead log persisted to `<AppData>/migration_journal.json` during an active migration
/// or transactional restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationJournal {
    pub tx_id: String,
    pub app_name: String,
    pub source_path: String,
    pub target_path: String,
    pub staging_path: String,
    pub backup_path: String,
    #[serde(default)]
    pub restore_path: Option<String>,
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
    CompletedRestoreFromStaging,
    ClearedStaleJournal,
}

/// Deferred ledger synchronization payload returned when recovery runs with
/// `skip_ledger_write == true` (inside an elevated worker).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct JournalRecoveryLedgerOp {
    pub upsert_record: Option<MigrationRecord>,
    pub remove_record_id: Option<String>,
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
    atomic_write_bytes_with_retry(target_fs, bytes, "reposlim.json", 5, 100).map_err(|err| {
        MigratorError::JournalError(format!(
            "failed to replace {} atomically: {err}",
            clean_display_path(target_fs)
        ))
    })
}

/// Validates that a journal's auxiliary staging/backup/restore paths strictly match the
/// canonical suffix paths derived from `source_path` and `target_path` (fail-closed against
/// tampered or corrupted journals).
pub(crate) fn validate_journal_suffix_invariants(
    journal: &MigrationJournal,
) -> Result<(), MigratorError> {
    let source = Path::new(&journal.source_path);
    let target = Path::new(&journal.target_path);
    let staging = Path::new(&journal.staging_path);
    let backup = Path::new(&journal.backup_path);

    let expected_staging = append_path_suffix(target, STAGING_DIR_SUFFIX);
    if !paths_equal(staging, &expected_staging) {
        return Err(MigratorError::JournalError(format!(
            "journal staging_path {} does not match expected {}",
            clean_display_path(staging),
            clean_display_path(&expected_staging)
        )));
    }

    let expected_backup = append_path_suffix(source, BACKUP_DIR_SUFFIX);
    if !paths_equal(backup, &expected_backup) {
        return Err(MigratorError::JournalError(format!(
            "journal backup_path {} does not match expected {}",
            clean_display_path(backup),
            clean_display_path(&expected_backup)
        )));
    }

    let is_restore_stage = matches!(
        journal.stage,
        JournalStage::RestoringCopying
            | JournalStage::RestoringSwapping
            | JournalStage::RestoringCleaning
    );
    let expected_restore = append_path_suffix(source, RESTORE_DIR_SUFFIX);
    match journal.restore_path.as_deref() {
        Some(raw) => {
            let restore = Path::new(raw);
            if !paths_equal(restore, &expected_restore) {
                return Err(MigratorError::JournalError(format!(
                    "journal restore_path {} does not match expected {}",
                    clean_display_path(restore),
                    clean_display_path(&expected_restore)
                )));
            }
        }
        None if is_restore_stage => {
            return Err(MigratorError::JournalError(
                "restore journal is missing required restore_path".to_string(),
            ));
        }
        None => {}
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
        |_| Ok(()),
    )
    .map(|opt| opt.map(|(report, _)| report))
}

#[cfg(test)]
pub(crate) fn recover_incomplete_journal_with_lock(
    app_data_dir: &Path,
    lock: &MigrationLock,
) -> Result<Option<RecoveryReport>, MigratorError> {
    recover_incomplete_journal_with_options(app_data_dir, lock, true, false, |_| Ok(()))
        .map(|opt| opt.map(|(report, _)| report))
}

/// Runs WAL journal recovery inside an elevated worker in a single read (no TOCTOU double-read),
/// running `validate_journal` on the exact parsed journal before any filesystem mutation, and
/// keeping `migration_journal.json` at its terminal cleaning stage when ledger sync is deferred
/// to the standard-privilege main process.
#[cfg(windows)]
pub(crate) fn recover_incomplete_journal_for_worker<F>(
    app_data_dir: &Path,
    validate_journal: F,
) -> Result<Option<(RecoveryReport, JournalRecoveryLedgerOp)>, MigratorError>
where
    F: FnOnce(&MigrationJournal) -> Result<(), String>,
{
    recover_incomplete_journal_with_options(
        app_data_dir,
        &GLOBAL_MIGRATION_LOCK,
        true,
        true,
        validate_journal,
    )
}

pub(crate) fn recover_incomplete_journal_with_options<F>(
    app_data_dir: &Path,
    lock: &MigrationLock,
    is_elevated: bool,
    skip_ledger_write: bool,
    validate_journal: F,
) -> Result<Option<(RecoveryReport, JournalRecoveryLedgerOp)>, MigratorError>
where
    F: FnOnce(&MigrationJournal) -> Result<(), String>,
{
    let _guard = lock.try_acquire()?;
    let Some(mut journal) = read_journal(app_data_dir)? else {
        return Ok(None);
    };

    validate_journal_suffix_invariants(&journal)?;
    validate_journal(&journal).map_err(MigratorError::JournalError)?;

    let source = PathBuf::from(&journal.source_path);
    let target = PathBuf::from(&journal.target_path);
    let staging = PathBuf::from(&journal.staging_path);
    let backup = PathBuf::from(&journal.backup_path);
    let restore = journal
        .restore_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| append_path_suffix(&source, RESTORE_DIR_SUFFIX));

    // When an elevated worker already finished filesystem cleanup and left the journal in
    // `Cleaning` / `RestoringCleaning` solely for the standard-privilege parent to commit
    // `migrations.json`, non-elevated startup recovery can finish ledger reconciliation safely
    // without prompting UAC again.
    let can_finish_ledger_only_without_admin = match journal.stage {
        JournalStage::Cleaning => !path_exists_no_follow(&backup),
        JournalStage::RestoringCleaning => {
            !path_exists_no_follow(&target) && !path_exists_no_follow(&restore)
        }
        _ => false,
    };

    let journal_needs_admin =
        journal.requires_admin || crate::migrator::elevated::path_requires_admin(&source);
    if journal_needs_admin && !is_elevated && !can_finish_ledger_only_without_admin {
        let intended_action = match journal.stage {
            JournalStage::Copying | JournalStage::Verifying | JournalStage::RestoringCopying => {
                RecoveryAction::CleanedStaging
            }
            JournalStage::Swapping => RecoveryAction::RolledBackSourceFromBackup,
            JournalStage::Cleaning => RecoveryAction::CompletedCleaningFromValidJunction,
            JournalStage::RestoringSwapping | JournalStage::RestoringCleaning => {
                RecoveryAction::CompletedRestoreFromStaging
            }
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
            JournalRecoveryLedgerOp::default(),
        )));
    }

    let mut ledger_op = JournalRecoveryLedgerOp::default();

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
                // Close the Verifying -> Swapping live-write window on crash recovery:
                // never delete `<backup>` unless its full directory/file content matches `<target>`.
                if path_exists_no_follow(&backup) && !trees_content_equal(&backup, &target)? {
                    return Err(MigratorError::JournalError(format!(
                        "检测到交换阶段崩溃且原备份目录 {} 与目标目录 {} 内容不一致；为防止丢失增量写入数据，已完整保留两份目录、联接点与 WAL 日志，请先手动核对处理",
                        clean_display_path(&backup),
                        clean_display_path(&target)
                    )));
                }
                // Idempotently ensure Program Files ACL hardening is never bypassed on crash recovery.
                if is_elevated && crate::migrator::elevated::is_program_files_path(&source) {
                    crate::migrator::elevated::harden_program_files_acl(&target).map_err(
                        |err| {
                            MigratorError::JournalError(format!(
                                "failed to enforce Program Files ACL during swap recovery: {err}"
                            ))
                        },
                    )?;
                }
                let rec = record_from_journal(&journal);
                if skip_ledger_write {
                    journal.stage = JournalStage::Cleaning;
                    write_journal_atomic(app_data_dir, &journal)?;
                    ledger_op.upsert_record = Some(rec);
                } else {
                    upsert_migration_record(app_data_dir, rec)?;
                }
                remove_dir_all_safe(&backup, 5, 200).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to remove backup directory after completing swap recovery: {err}"
                    ))
                })?;
                let _ = remove_dir_all_safe(&staging, 3, 150);
                if !skip_ledger_write {
                    remove_journal(app_data_dir)?;
                }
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
                    if !trees_content_equal(&source, &target)? {
                        return Err(MigratorError::JournalError(format!(
                            "检测到交换阶段崩溃且无备份目录，原目录 {} 与目标目录 {} 内容不一致；为防止丢失数据，已完整保留两份目录与 WAL 日志，请先手动核对处理",
                            clean_display_path(&source),
                            clean_display_path(&target)
                        )));
                    }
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
            let target_intact = is_existing_real_dir(&target) && is_valid_junction_to(&source, &target)?;
            if !target_intact && path_exists_no_follow(&backup) {
                return Err(MigratorError::JournalError(format!(
                    "检测到 Cleaning 阶段恢复异常：目标目录 {} 缺失或源联接点 {} 已失效，无法安全删除原备份目录 {}；已完整保留备份与 WAL 日志，请先手动核对处理",
                    clean_display_path(&target),
                    clean_display_path(&source),
                    clean_display_path(&backup)
                )));
            }
            if target_intact {
                if is_elevated && crate::migrator::elevated::is_program_files_path(&source) {
                    crate::migrator::elevated::harden_program_files_acl(&target).map_err(
                        |err| {
                            MigratorError::JournalError(format!(
                                "failed to enforce Program Files ACL during cleaning recovery: {err}"
                            ))
                        },
                    )?;
                }
                let rec = record_from_journal(&journal);
                if skip_ledger_write {
                    ledger_op.upsert_record = Some(rec);
                } else {
                    upsert_migration_record(app_data_dir, rec)?;
                }
            }
            remove_dir_all_safe(&backup, 5, 200).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to finish deleting backup directory during recovery: {err}"
                ))
            })?;
            if !skip_ledger_write {
                remove_journal(app_data_dir)?;
            }
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: JournalStage::Cleaning,
                action: RecoveryAction::CompletedCleaningFromValidJunction,
                detail: format!(
                    "finished cleaning backup {} and reconciled journal",
                    clean_display_path(&backup)
                ),
                needs_admin_recovery: false,
                pending_source_path: None,
            }
        }
        JournalStage::RestoringCopying => {
            remove_dir_all_safe(&restore, 5, 200).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to remove incomplete restore staging directory during recovery: {err}"
                ))
            })?;
            remove_journal(app_data_dir)?;
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: JournalStage::RestoringCopying,
                action: RecoveryAction::CleanedStaging,
                detail: format!(
                    "removed incomplete restore staging directory {} and cleared journal",
                    clean_display_path(&restore)
                ),
                needs_admin_recovery: false,
                pending_source_path: None,
            }
        }
        JournalStage::RestoringSwapping => {
            let source_fs = to_fs_path(&source);
            let source_meta = fs::symlink_metadata(&source_fs).ok();
            let source_is_reparse = source_meta.as_ref().is_some_and(is_symlink_or_reparse);
            let source_is_real_path = source_meta.is_some() && !source_is_reparse;

            if source_is_real_path {
                // NEVER treat a regular directory/file at `<source>` during `RestoringSwapping`
                // as proof of completed restore or delete `<target>`. Only `RestoringCleaning`
                // (persisted strictly after rename + post-swap snapshot check) authorizes target
                // deletion and ledger removal.
                if path_exists_no_follow(&restore) {
                    return Err(MigratorError::JournalError(format!(
                        "检测到回迁冲突：原路径 {} 已存在普通目录或文件，且回迁暂存目录 {} 仍未完成改名；为防止误删真实数据，已完整保留原目标目录 {}、暂存目录与 WAL 日志，请先手动核对并处理冲突目录",
                        clean_display_path(&source),
                        clean_display_path(&restore),
                        clean_display_path(&target)
                    )));
                }
                return Err(MigratorError::JournalError(format!(
                    "回迁事务停留在 RestoringSwapping 阶段且尚未进入 RestoringCleaning 终态，不能仅凭 {} 为普通目录而删除目标目录 {}；已完整保留 {} 与 WAL 日志，请手动核对后处理",
                    clean_display_path(&source),
                    clean_display_path(&target),
                    clean_display_path(&target)
                )));
            } else if is_valid_junction_to(&source, &target)? {
                // Crashed before removing the original junction; clean restore staging and keep migration intact.
                remove_dir_all_safe(&restore, 5, 200).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to clean restore staging while junction intact: {err}"
                    ))
                })?;
                remove_journal(app_data_dir)?;
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::RestoringSwapping,
                    action: RecoveryAction::CleanedStaging,
                    detail: format!(
                        "original junction {} -> {} still intact; removed restore staging {}",
                        clean_display_path(&source),
                        clean_display_path(&target),
                        clean_display_path(&restore)
                    ),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            } else if is_existing_real_dir(&restore) {
                // Guard against data divergence if `<target>` was modified before reboot.
                if path_exists_no_follow(&target) && !trees_content_equal(&restore, &target)? {
                    return Err(MigratorError::JournalError(format!(
                        "检测到回迁暂存目录 {} 与目标目录 {} 内容不一致（重启前目标目录可能已被新增或修改）；为防止丢失新数据，已中止自动删除并完整保留两份目录与 WAL 日志，请手动核对后处理",
                        clean_display_path(&restore),
                        clean_display_path(&target)
                    )));
                }
                // Crashed after removing junction (or with partial reparse point) before rename completed.
                if source_is_reparse {
                    remove_junction_only(&source)?;
                }
                let restore_fs = to_fs_path(&restore);
                retry_io(5, 200, || fs::rename(&restore_fs, &source_fs)).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to move restore staging {} into {}: {err}",
                        clean_display_path(&restore),
                        clean_display_path(&source)
                    ))
                })?;
                // Atomically advance WAL to `RestoringCleaning` before reconciling ledger & deleting target.
                journal.stage = JournalStage::RestoringCleaning;
                write_journal_atomic(app_data_dir, &journal)?;
                if skip_ledger_write {
                    ledger_op.remove_record_id = Some(journal.tx_id.clone());
                } else {
                    let _ = remove_migration_record(app_data_dir, &journal.tx_id)?;
                }
                remove_dir_all_safe(&target, 5, 200).map_err(|err| {
                    MigratorError::JournalError(format!(
                        "failed to clean target {} after completing restore recovery: {err}",
                        clean_display_path(&target)
                    ))
                })?;
                if !skip_ledger_write {
                    remove_journal(app_data_dir)?;
                }
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::RestoringSwapping,
                    action: RecoveryAction::CompletedRestoreFromStaging,
                    detail: format!(
                        "completed atomic restore {} -> {} and cleaned {}",
                        clean_display_path(&restore),
                        clean_display_path(&source),
                        clean_display_path(&target)
                    ),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            } else {
                let _ = remove_dir_all_safe(&restore, 3, 150);
                remove_journal(app_data_dir)?;
                RecoveryReport {
                    tx_id: journal.tx_id,
                    found_stage: JournalStage::RestoringSwapping,
                    action: RecoveryAction::ClearedStaleJournal,
                    detail: "no restore staging directory found; cleared stale restore journal"
                        .to_string(),
                    needs_admin_recovery: false,
                    pending_source_path: None,
                }
            }
        }
        JournalStage::RestoringCleaning => {
            let source_intact = is_existing_real_dir(&source);
            if !source_intact && path_exists_no_follow(&target) {
                return Err(MigratorError::JournalError(format!(
                    "检测到 RestoringCleaning 阶段恢复异常：原目录 {} 不存在，无法安全删除目标目录 {}；已完整保留目标目录、账本与 WAL 日志，请先手动核对处理",
                    clean_display_path(&source),
                    clean_display_path(&target)
                )));
            }
            if source_intact {
                if skip_ledger_write {
                    ledger_op.remove_record_id = Some(journal.tx_id.clone());
                } else {
                    let _ = remove_migration_record(app_data_dir, &journal.tx_id)?;
                }
            }
            let _ = remove_dir_all_safe(&restore, 3, 150);
            remove_dir_all_safe(&target, 5, 200).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to finish cleaning target directory {} during restore recovery: {err}",
                    clean_display_path(&target)
                ))
            })?;
            if !skip_ledger_write {
                remove_journal(app_data_dir)?;
            }
            RecoveryReport {
                tx_id: journal.tx_id,
                found_stage: JournalStage::RestoringCleaning,
                action: RecoveryAction::CompletedRestoreFromStaging,
                detail: format!(
                    "finished cleaning migrated target {} and reconciled restore ledger",
                    clean_display_path(&target)
                ),
                needs_admin_recovery: false,
                pending_source_path: None,
            }
        }
    };

    Ok(Some((report, ledger_op)))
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

/// Which side(s) of a persisted NTFS Junction migration record depend on affected drive letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationAffectedSide {
    Source,
    Target,
    Both,
}

/// Single persisted migration record impacted if any listed drive letter changes or disappears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationDriveDependencyItem {
    pub record: MigrationRecord,
    pub source_drive: Option<String>,
    pub target_drive: Option<String>,
    pub affected_side: MigrationAffectedSide,
    pub impact_summary: String,
}

/// Strictly read-only audit report of `migrations.json` drive-letter dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationDriveAuditReport {
    pub physical_disk_index: Option<u32>,
    pub affected_drive_letters: Vec<String>,
    pub total_records_checked: usize,
    pub affected_items: Vec<MigrationDriveDependencyItem>,
}

fn normalize_drive_letter_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix("//?/"))
        .or_else(|| trimmed.strip_prefix("//./"))
        .unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && (bytes.len() == 1 || bytes[1] == b':')
    {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Pure-Rust read-only dependency audit over an in-memory slice of [`MigrationRecord`]s.
pub fn audit_migrations_for_drive_letters(
    records: &[MigrationRecord],
    drive_letters: &[String],
    physical_disk_index: Option<u32>,
) -> MigrationDriveAuditReport {
    let affected_set: BTreeSet<String> = drive_letters
        .iter()
        .filter_map(|raw| normalize_drive_letter_token(raw))
        .collect();

    let mut affected_items = Vec::new();
    for record in records {
        let source_drive = normalize_drive_letter_token(&record.source_path);
        let target_drive = normalize_drive_letter_token(&record.target_path);
        let source_hit = source_drive
            .as_ref()
            .is_some_and(|d| affected_set.contains(d));
        let target_hit = target_drive
            .as_ref()
            .is_some_and(|d| affected_set.contains(d));

        let (affected_side, impact_summary) = match (source_hit, target_hit) {
            (true, true) => (
                MigrationAffectedSide::Both,
                format!(
                    "「{}」的源 Junction（{}）与目标真实目录（{}）均位于受影响盘符上，盘符变动会导致软链接失效与路径失联",
                    record.app_name, record.source_path, record.target_path
                ),
            ),
            (false, true) => (
                MigrationAffectedSide::Target,
                format!(
                    "「{}」的源 Junction 指向 {}，若目标盘符变动，NTFS Junction 的重解析目标将悬空失效",
                    record.app_name, record.target_path
                ),
            ),
            (true, false) => (
                MigrationAffectedSide::Source,
                format!(
                    "「{}」的源 Junction 位于 {}，盘符变动会影响依赖原路径访问该目录的应用",
                    record.app_name, record.source_path
                ),
            ),
            (false, false) => continue,
        };

        affected_items.push(MigrationDriveDependencyItem {
            record: record.clone(),
            source_drive,
            target_drive,
            affected_side,
            impact_summary,
        });
    }

    MigrationDriveAuditReport {
        physical_disk_index,
        affected_drive_letters: affected_set.into_iter().collect(),
        total_records_checked: records.len(),
        affected_items,
    }
}

/// Strictly read-only query against `<app_data_dir>/migrations.json` for a set of drive letters.
pub fn audit_migrations_file_for_drives(
    app_data_dir: &Path,
    drive_letters: &[String],
    physical_disk_index: Option<u32>,
) -> Result<MigrationDriveAuditReport, MigratorError> {
    let records = load_migrations(app_data_dir)?;
    Ok(audit_migrations_for_drive_letters(
        &records,
        drive_letters,
        physical_disk_index,
    ))
}

/// Strictly read-only query against `<app_data_dir>/migrations.json` for all drive letters
/// residing on `physical_index`.
pub fn audit_migrations_for_physical_disk(
    app_data_dir: &Path,
    physical_index: u32,
) -> Result<MigrationDriveAuditReport, MigratorError> {
    #[cfg(windows)]
    let drive_letters =
        crate::disk_smart::win_ioctl::query_drive_letters_for_physical_disk(physical_index);
    #[cfg(not(windows))]
    let drive_letters: Vec<String> = Vec::new();

    audit_migrations_file_for_drives(app_data_dir, &drive_letters, Some(physical_index))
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

type TreeCompareEntries = (BTreeSet<PathBuf>, BTreeMap<PathBuf, u64>);

fn collect_tree_for_compare(root: &Path) -> Result<Option<TreeCompareEntries>, MigratorError> {
    let root_fs = to_fs_path(root);
    let root_meta = match fs::symlink_metadata(&root_fs) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MigratorError::JournalError(format!(
                "failed to inspect directory {} during recovery check: {err}",
                clean_display_path(root)
            )));
        }
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Ok(None);
    }

    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut stack = vec![(root_fs, PathBuf::new())];

    while let Some((dir_fs, rel_dir)) = stack.pop() {
        let entries = fs::read_dir(&dir_fs).map_err(|err| {
            MigratorError::JournalError(format!(
                "failed to read directory {} during recovery check: {err}",
                clean_display_path(&dir_fs)
            ))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to iterate directory {} during recovery check: {err}",
                    clean_display_path(&dir_fs)
                ))
            })?;
            let child_fs = to_fs_path(&entry.path());
            let child_rel = rel_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&child_fs).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to inspect {} during recovery check: {err}",
                    clean_display_path(&child_fs)
                ))
            })?;
            if is_symlink_or_reparse(&meta) {
                return Ok(None);
            }
            if meta.is_dir() {
                dirs.insert(child_rel.clone());
                stack.push((child_fs, child_rel));
            } else if meta.is_file() {
                files.insert(child_rel, meta.len());
            } else {
                return Ok(None);
            }
        }
    }

    Ok(Some((dirs, files)))
}

fn files_bytes_equal(a_fs: &Path, b_fs: &Path) -> Result<bool, MigratorError> {
    let mut fa = File::open(a_fs).map_err(|err| {
        MigratorError::JournalError(format!(
            "failed to open {} during recovery check: {err}",
            clean_display_path(a_fs)
        ))
    })?;
    let mut fb = File::open(b_fs).map_err(|err| {
        MigratorError::JournalError(format!(
            "failed to open {} during recovery check: {err}",
            clean_display_path(b_fs)
        ))
    })?;

    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    let mut fill_a = 0usize;
    let mut fill_b = 0usize;

    loop {
        if fill_a == 0 {
            fill_a = fa.read(&mut buf_a).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to read {} during recovery check: {err}",
                    clean_display_path(a_fs)
                ))
            })?;
        }
        if fill_b == 0 {
            fill_b = fb.read(&mut buf_b).map_err(|err| {
                MigratorError::JournalError(format!(
                    "failed to read {} during recovery check: {err}",
                    clean_display_path(b_fs)
                ))
            })?;
        }
        if fill_a == 0 && fill_b == 0 {
            return Ok(true);
        }
        if fill_a == 0 || fill_b == 0 {
            return Ok(false);
        }
        let n = fill_a.min(fill_b);
        if buf_a[..n] != buf_b[..n] {
            return Ok(false);
        }
        buf_a.copy_within(n..fill_a, 0);
        buf_b.copy_within(n..fill_b, 0);
        fill_a -= n;
        fill_b -= n;
    }
}

fn trees_content_equal(a: &Path, b: &Path) -> Result<bool, MigratorError> {
    let Some((dirs_a, files_a)) = collect_tree_for_compare(a)? else {
        return Ok(false);
    };
    let Some((dirs_b, files_b)) = collect_tree_for_compare(b)? else {
        return Ok(false);
    };
    if dirs_a != dirs_b || files_a != files_b {
        return Ok(false);
    }

    let a_fs_root = to_fs_path(a);
    let b_fs_root = to_fs_path(b);
    for rel in files_a.keys() {
        if !files_bytes_equal(&a_fs_root.join(rel), &b_fs_root.join(rel))? {
            return Ok(false);
        }
    }

    Ok(true)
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
            restore_path: None,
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

        let (report, ledger_op) =
            recover_incomplete_journal_with_options(&app_data, &lock, false, false, |_| Ok(()))
                .unwrap()
                .expect("expected deferred admin recovery report");

        assert!(report.needs_admin_recovery);
        assert_eq!(report.found_stage, JournalStage::Swapping);
        assert_eq!(
            report.pending_source_path.as_deref(),
            Some(clean_display_path(&src).as_str())
        );
        assert!(ledger_op.upsert_record.is_none());
        assert!(ledger_op.remove_record_id.is_none());

        // Journal and backup must stay completely intact until elevated recovery runs.
        let persisted = read_journal(&app_data)
            .unwrap()
            .expect("journal must not be discarded before admin recovery");
        assert!(persisted.requires_admin);
        assert_eq!(persisted.tx_id, journal.tx_id);
        assert!(bak.join("core.dll").exists());
    }

    #[test]
    fn restore_wal_recovery_cleans_copying_and_completes_swapping() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        // Case 1: Crash during RestoringCopying -> removes restore staging, keeps target intact.
        let src1 = tmp.path().join("restore_src_1");
        let dst1 = tmp.path().join("restore_dst_1");
        let rst1 = append_path_suffix(&src1, RESTORE_DIR_SUFFIX);
        fs::create_dir_all(&dst1).unwrap();
        fs::write(dst1.join("real.bin"), b"keep-me").unwrap();
        fs::create_dir_all(&rst1).unwrap();
        fs::write(rst1.join("partial.bin"), b"half").unwrap();

        let mut j1 = make_journal(&src1, &dst1, JournalStage::RestoringCopying);
        j1.restore_path = Some(clean_display_path(&rst1));
        write_journal_atomic(&app_data, &j1).unwrap();

        let rep1 = recover_incomplete_journal_with_lock(&app_data, &lock)
            .unwrap()
            .expect("expected RestoringCopying recovery");
        assert_eq!(rep1.action, RecoveryAction::CleanedStaging);
        assert!(!rst1.exists());
        assert_eq!(fs::read(dst1.join("real.bin")).unwrap(), b"keep-me");
        assert!(read_journal(&app_data).unwrap().is_none());

        // Case 2: Crash during RestoringSwapping after junction removed, before rename completed.
        let src2 = tmp.path().join("restore_src_2");
        let dst2 = tmp.path().join("restore_dst_2");
        let rst2 = append_path_suffix(&src2, RESTORE_DIR_SUFFIX);
        fs::create_dir_all(&dst2).unwrap();
        fs::write(dst2.join("data.bin"), b"full-payload").unwrap();
        fs::create_dir_all(&rst2).unwrap();
        fs::write(rst2.join("data.bin"), b"full-payload").unwrap();

        let rec = MigrationRecord {
            id: "tx-restore-swap".to_string(),
            app_name: "RestoreApp".to_string(),
            source_path: clean_display_path(&src2),
            target_path: clean_display_path(&dst2),
            total_bytes: 12,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j2 = make_journal(&src2, &dst2, JournalStage::RestoringSwapping);
        j2.tx_id = "tx-restore-swap".to_string();
        j2.restore_path = Some(clean_display_path(&rst2));
        write_journal_atomic(&app_data, &j2).unwrap();

        let rep2 = recover_incomplete_journal_with_lock(&app_data, &lock)
            .unwrap()
            .expect("expected RestoringSwapping recovery");
        assert_eq!(rep2.action, RecoveryAction::CompletedRestoreFromStaging);
        assert!(src2.is_dir());
        assert_eq!(fs::read(src2.join("data.bin")).unwrap(), b"full-payload");
        assert!(!rst2.exists());
        assert!(!dst2.exists());
        assert!(load_migrations(&app_data).unwrap().is_empty());
        assert!(read_journal(&app_data).unwrap().is_none());
    }

    #[test]
    fn non_elevated_recovery_reconciles_admin_cleaning_journal_when_backup_already_removed() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        // Simulate elevated restore finishing target cleanup and leaving RestoringCleaning journal
        // because parent crashed before updating migrations.json.
        let src = tmp.path().join("AdminRestoredApp");
        let dst = tmp.path().join("Migrated/AdminRestoredApp");
        let rst = append_path_suffix(&src, RESTORE_DIR_SUFFIX);
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("app.exe"), b"restored").unwrap();

        let rec = MigrationRecord {
            id: "tx-admin-restore-clean".to_string(),
            app_name: "AdminRestoredApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 8,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: true,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j = make_journal(&src, &dst, JournalStage::RestoringCleaning);
        j.tx_id = "tx-admin-restore-clean".to_string();
        j.restore_path = Some(clean_display_path(&rst));
        j.requires_admin = true;
        write_journal_atomic(&app_data, &j).unwrap();

        let (report, _) =
            recover_incomplete_journal_with_options(&app_data, &lock, false, false, |_| Ok(()))
                .unwrap()
                .expect("non-elevated startup should reconcile ledger-only RestoringCleaning");
        assert!(!report.needs_admin_recovery);
        assert_eq!(report.action, RecoveryAction::CompletedRestoreFromStaging);
        assert!(load_migrations(&app_data).unwrap().is_empty());
        assert!(read_journal(&app_data).unwrap().is_none());
    }

    #[test]
    fn journal_recovery_rejects_tampered_staging_and_backup_paths() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("LegitApp");
        let dst = tmp.path().join("Migrated/LegitApp");
        let victim = tmp.path().join("VictimDir");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.txt"), b"must-not-delete").unwrap();

        let mut tampered = make_journal(&src, &dst, JournalStage::Copying);
        tampered.staging_path = clean_display_path(&victim);
        write_journal_atomic(&app_data, &tampered).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("tampered staging_path must fail closed");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert!(victim.join("keep.txt").exists());
    }

    #[test]
    fn restore_swapping_recovery_never_deletes_target_when_source_recreated_with_restore_present() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        // Simulate crash during RestoringSwapping after junction removal where the app auto-started
        // and recreated an empty `<source>` directory while `<source>.__reposlim_restore__` still exists.
        let src = tmp.path().join("RecreatedApp");
        let dst = tmp.path().join("Migrated/RecreatedApp");
        let rst = append_path_suffix(&src, RESTORE_DIR_SUFFIX);

        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("empty_init.cfg"), b"app-recreated").unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("real_user_data.db"), b"precious-user-database").unwrap();
        fs::create_dir_all(&rst).unwrap();
        fs::write(rst.join("real_user_data.db"), b"precious-user-database").unwrap();

        let rec = MigrationRecord {
            id: "tx-restore-conflict".to_string(),
            app_name: "RecreatedApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 22,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j = make_journal(&src, &dst, JournalStage::RestoringSwapping);
        j.tx_id = "tx-restore-conflict".to_string();
        j.restore_path = Some(clean_display_path(&rst));
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("recreated source directory must block target deletion");
        assert!(matches!(err, MigratorError::JournalError(_)));

        // Target, restore staging, ledger record, and WAL journal must ALL remain intact.
        assert_eq!(
            fs::read(dst.join("real_user_data.db")).unwrap(),
            b"precious-user-database"
        );
        assert_eq!(
            fs::read(rst.join("real_user_data.db")).unwrap(),
            b"precious-user-database"
        );
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[test]
    fn restore_swapping_recovery_never_deletes_target_before_cleaning_stage() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        // Even if `<restore>` is missing, `RestoringSwapping` (not `RestoringCleaning`) must never
        // assume `<source>` is valid and delete `<target>`.
        let src = tmp.path().join("UnconfirmedRestoreApp");
        let dst = tmp.path().join("Migrated/UnconfirmedRestoreApp");
        let rst = append_path_suffix(&src, RESTORE_DIR_SUFFIX);

        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("keep.dat"), b"do-not-delete-before-cleaning").unwrap();

        let rec = MigrationRecord {
            id: "tx-restore-unconfirmed".to_string(),
            app_name: "UnconfirmedRestoreApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 29,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j = make_journal(&src, &dst, JournalStage::RestoringSwapping);
        j.tx_id = "tx-restore-unconfirmed".to_string();
        j.restore_path = Some(clean_display_path(&rst));
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("RestoringSwapping with existing source must not delete target");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert_eq!(
            fs::read(dst.join("keep.dat")).unwrap(),
            b"do-not-delete-before-cleaning"
        );
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[test]
    fn restore_swapping_recovery_aborts_when_restore_and_target_diverge() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("DivergedRestoreApp");
        let dst = tmp.path().join("Migrated/DivergedRestoreApp");
        let rst = append_path_suffix(&src, RESTORE_DIR_SUFFIX);

        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("data.bin"), b"old-snapshot").unwrap();
        fs::write(dst.join("new_user_work.db"), b"written-before-reboot").unwrap();
        fs::create_dir_all(&rst).unwrap();
        fs::write(rst.join("data.bin"), b"old-snapshot").unwrap();

        let rec = MigrationRecord {
            id: "tx-restore-diverged".to_string(),
            app_name: "DivergedRestoreApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 12,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j = make_journal(&src, &dst, JournalStage::RestoringSwapping);
        j.tx_id = "tx-restore-diverged".to_string();
        j.restore_path = Some(clean_display_path(&rst));
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("diverged restore staging and target must abort automatic deletion");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert!(!src.exists());
        assert_eq!(
            fs::read(dst.join("new_user_work.db")).unwrap(),
            b"written-before-reboot"
        );
        assert_eq!(fs::read(rst.join("data.bin")).unwrap(), b"old-snapshot");
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[cfg(windows)]
    #[test]
    fn swapping_recovery_refuses_to_delete_backup_when_backup_and_target_diverge() {
        use crate::migrator::create_junction;

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("DivergedApp");
        let dst = tmp.path().join("Migrated/DivergedApp");
        let bak = append_path_suffix(&src, BACKUP_DIR_SUFFIX);

        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("data.bin"), b"old-copy").unwrap();
        fs::create_dir_all(&bak).unwrap();
        fs::write(bak.join("data.bin"), b"newer-write").unwrap();
        create_junction(&dst, &src).unwrap();

        let j = make_journal(&src, &dst, JournalStage::Swapping);
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("diverged backup must block deletion during Swapping recovery");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert_eq!(fs::read(bak.join("data.bin")).unwrap(), b"newer-write");
        assert_eq!(fs::read(dst.join("data.bin")).unwrap(), b"old-copy");
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[cfg(windows)]
    #[test]
    fn swapping_recovery_completes_when_junction_valid_and_backup_matches_target() {
        use crate::migrator::create_junction;

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("MatchingApp");
        let dst = tmp.path().join("Migrated/MatchingApp");
        let bak = append_path_suffix(&src, BACKUP_DIR_SUFFIX);

        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("data.bin"), b"identical-bytes").unwrap();
        fs::create_dir_all(&bak).unwrap();
        fs::write(bak.join("data.bin"), b"identical-bytes").unwrap();
        create_junction(&dst, &src).unwrap();

        let j = make_journal(&src, &dst, JournalStage::Swapping);
        write_journal_atomic(&app_data, &j).unwrap();

        let rep = recover_incomplete_journal_with_lock(&app_data, &lock)
            .unwrap()
            .expect("matching backup & target should complete swap recovery");
        assert_eq!(rep.action, RecoveryAction::CompletedCleaningFromValidJunction);
        assert!(!bak.exists());
        assert_eq!(fs::read(dst.join("data.bin")).unwrap(), b"identical-bytes");
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
        assert!(read_journal(&app_data).unwrap().is_none());
    }

    #[test]
    fn cleaning_recovery_refuses_to_delete_backup_when_target_or_junction_missing() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("BrokenCleanApp");
        let dst = tmp.path().join("Migrated/BrokenCleanApp");
        let bak = append_path_suffix(&src, BACKUP_DIR_SUFFIX);

        fs::create_dir_all(&bak).unwrap();
        fs::write(bak.join("sole.dat"), b"only-copy").unwrap();

        let j = make_journal(&src, &dst, JournalStage::Cleaning);
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("Cleaning recovery must fail closed when target/junction is missing");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert_eq!(fs::read(bak.join("sole.dat")).unwrap(), b"only-copy");
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[test]
    fn restoring_cleaning_recovery_refuses_to_delete_target_when_source_missing() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let lock = MigrationLock::new();

        let src = tmp.path().join("MissingRestoredSource");
        let dst = tmp.path().join("Migrated/MissingRestoredSource");
        let rst = append_path_suffix(&src, RESTORE_DIR_SUFFIX);

        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("sole.dat"), b"only-copy").unwrap();

        let rec = MigrationRecord {
            id: "tx-restore-missing-src".to_string(),
            app_name: "MissingRestoredSource".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            total_bytes: 9,
            total_files: 1,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        };
        upsert_migration_record(&app_data, rec).unwrap();

        let mut j = make_journal(&src, &dst, JournalStage::RestoringCleaning);
        j.tx_id = "tx-restore-missing-src".to_string();
        j.restore_path = Some(clean_display_path(&rst));
        write_journal_atomic(&app_data, &j).unwrap();

        let err = recover_incomplete_journal_with_lock(&app_data, &lock)
            .expect_err("RestoringCleaning must fail closed when source is missing");
        assert!(matches!(err, MigratorError::JournalError(_)));
        assert_eq!(fs::read(dst.join("sole.dat")).unwrap(), b"only-copy");
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
        assert!(read_journal(&app_data).unwrap().is_some());
    }

    #[test]
    fn readonly_migration_drive_dependency_audit_matches_source_target_and_both() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");

        let recs = vec![
            MigrationRecord {
                id: "m1".to_string(),
                app_name: "NodeCache".to_string(),
                source_path: r"C:\Users\dev\.npm".to_string(),
                target_path: r"D:\Migrated\.npm".to_string(),
                total_bytes: 100,
                total_files: 5,
                migrated_at: 100,
                requires_admin: false,
            },
            MigrationRecord {
                id: "m2".to_string(),
                app_name: "CargoCache".to_string(),
                source_path: r"\\?\d:\work\cargo".to_string(),
                target_path: r"E:\Migrated\cargo".to_string(),
                total_bytes: 200,
                total_files: 10,
                migrated_at: 200,
                requires_admin: false,
            },
            MigrationRecord {
                id: "m3".to_string(),
                app_name: "SameDisk".to_string(),
                source_path: r"D:\src\app".to_string(),
                target_path: r"d:\dst\app".to_string(),
                total_bytes: 300,
                total_files: 15,
                migrated_at: 300,
                requires_admin: false,
            },
            MigrationRecord {
                id: "m4".to_string(),
                app_name: "Unrelated".to_string(),
                source_path: r"C:\Apps\Foo".to_string(),
                target_path: r"\\server\share\Foo".to_string(),
                total_bytes: 50,
                total_files: 1,
                migrated_at: 400,
                requires_admin: false,
            },
        ];

        for r in recs {
            upsert_migration_record(&app_data, r).unwrap();
        }

        let report = audit_migrations_file_for_drives(
            &app_data,
            &["d".to_string(), "D:\\".to_string()],
            Some(1),
        )
        .expect("readonly audit must succeed");
        assert_eq!(report.physical_disk_index, Some(1));
        assert_eq!(report.affected_drive_letters, vec!["D:".to_string()]);
        assert_eq!(report.total_records_checked, 4);
        assert_eq!(report.affected_items.len(), 3);

        let by_id: BTreeMap<String, MigrationAffectedSide> = report
            .affected_items
            .iter()
            .map(|i| (i.record.id.clone(), i.affected_side))
            .collect();
        assert_eq!(by_id.get("m1"), Some(&MigrationAffectedSide::Target));
        assert_eq!(by_id.get("m2"), Some(&MigrationAffectedSide::Source));
        assert_eq!(by_id.get("m3"), Some(&MigrationAffectedSide::Both));
        assert!(!by_id.contains_key("m4"));
    }
}
