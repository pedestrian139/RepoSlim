//! Layers 3 & 5 transactional migration and lossless restore state machine.
//!
//! Guarantees:
//! - WAL journal written atomically before every stage transition (`Copying -> Verifying -> Swapping -> Cleaning`).
//! - Cooperative cancellation via `&AtomicBool` with complete staging & journal rollback.
//! - Live post-copy verification of file counts, total bytes, and source modification timestamps.
//! - Atomic rename swap + NTFS junction creation with short retries and automatic rollback on failure.
//! - Equal-grade transactional restore that never touches target contents until the restored copy is verified.

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::fs::{self, File};
#[cfg(windows)]
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
#[cfg(any(windows, test))]
use std::path::Path;
use std::sync::atomic::AtomicBool;
#[cfg(windows)]
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::migrator::journal::{load_migrations, read_journal};
#[cfg(windows)]
use crate::migrator::journal::{
    remove_journal, remove_migration_record, upsert_migration_record, write_journal_atomic,
    JournalStage, MigrationJournal,
};
use crate::migrator::preflight::run_preflight;
#[cfg(windows)]
use crate::migrator::preflight::{
    query_available_free_bytes, scan_source_tree_readonly, PreflightErrorCode, PreflightIssue,
    PreflightReport,
};
use crate::migrator::{
    clean_display_path, MigrationLock, MigrationOptions, MigrationPhase, MigrationProgress,
    MigrationRecord, MigrationRequest, MigratorError, GLOBAL_MIGRATION_LOCK,
};
#[cfg(windows)]
use crate::migrator::{
    append_path_suffix, create_junction, current_unix_ms, is_valid_junction_to, next_tx_id,
    remove_dir_all_safe, remove_junction_only, retry_io, BACKUP_DIR_SUFFIX, RESTORE_DIR_SUFFIX,
    STAGING_DIR_SUFFIX,
};
#[cfg(windows)]
use crate::rules::{is_symlink_or_reparse, to_fs_path};

#[cfg(windows)]
const COPY_CHUNK_BYTES: usize = 1024 * 1024;
#[cfg(windows)]
const PROGRESS_BYTE_INTERVAL: u64 = 4 * 1024 * 1024;

/// Request payload for Layer 5 lossless transactional restore.
#[derive(Debug, Clone)]
pub struct RestoreRequest {
    /// Identifier of the persisted [`MigrationRecord`] in `migrations.json`.
    pub record_id: String,
    /// RepoSlim AppData directory hosting `migration_journal.json` and `migrations.json`.
    pub app_data_dir: PathBuf,
    /// Free-space margin and retry options.
    pub options: MigrationOptions,
}

/// Summary returned after a migrated directory has been losslessly restored to its original path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub record: MigrationRecord,
    pub restored_files: u64,
    pub restored_bytes: u64,
}

#[cfg(test)]
pub(crate) type AfterCopyHook = Box<dyn Fn(&Path, &Path) + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct EngineHooks {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub after_copy_before_verify: Option<AfterCopyHook>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub after_swap_before_backup_clean: Option<AfterCopyHook>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub after_restore_swap_before_target_clean: Option<AfterCopyHook>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fail_junction_create: bool,
}

#[cfg(not(test))]
pub(crate) struct EngineHooks;

impl EngineHooks {
    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        Self::default()
    }

    #[cfg(not(test))]
    pub(crate) const fn noop() -> Self {
        Self
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
struct TreeStats {
    files: u64,
    bytes: u64,
}

/// Executes a full transactional cross-volume directory migration using the process-wide lock.
pub fn migrate_directory<F>(
    request: &MigrationRequest,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<MigrationRecord, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    migrate_directory_internal(
        request,
        cancel_flag,
        on_progress,
        &GLOBAL_MIGRATION_LOCK,
        &EngineHooks::noop(),
    )
}

pub(crate) fn migrate_directory_internal<F>(
    request: &MigrationRequest,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
    lock: &MigrationLock,
    hooks: &EngineHooks,
) -> Result<MigrationRecord, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    let _guard = lock.try_acquire()?;

    // Refuse to start a new transaction if an unresolved crash journal exists.
    if let Some(existing) = read_journal(&request.app_data_dir)? {
        return Err(MigratorError::JournalError(format!(
            "incomplete migration journal found (tx_id={}, stage={:?}); run crash recovery first",
            existing.tx_id, existing.stage
        )));
    }

    on_progress(MigrationProgress {
        phase: MigrationPhase::Preflight,
        copied_bytes: 0,
        total_bytes: 0,
        copied_files: 0,
        total_files: 0,
        current_file: clean_display_path(&request.source_path),
    });

    let preflight = run_preflight(request);
    if !preflight.passed {
        return Err(MigratorError::PreflightFailed(Box::new(preflight)));
    }

    #[cfg(not(windows))]
    {
        let _ = (cancel_flag, hooks);
        Err(MigratorError::UnsupportedPlatform(
            "NTFS junction migration is only supported on Windows".to_string(),
        ))
    }

    #[cfg(windows)]
    {
        execute_migration_windows(request, &preflight, cancel_flag, &mut on_progress, hooks)
    }
}

#[cfg(windows)]
fn execute_migration_windows<F>(
    request: &MigrationRequest,
    preflight: &PreflightReport,
    cancel_flag: &AtomicBool,
    on_progress: &mut F,
    hooks: &EngineHooks,
) -> Result<MigrationRecord, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    let tx_id = next_tx_id();
    let started_at_ms = current_unix_ms();

    let source = &request.source_path;
    let target = &request.target_path;
    let staging = append_path_suffix(target, STAGING_DIR_SUFFIX);
    let backup = append_path_suffix(source, BACKUP_DIR_SUFFIX);

    // Defense-in-depth: refuse to start if staging or backup temp path already exists.
    // Never auto-delete pre-existing paths outside WAL crash recovery.
    ensure_temp_path_absent(&staging, "temporary staging", source, target)?;
    ensure_temp_path_absent(&backup, "temporary backup", source, target)?;

    let effective_requires_admin =
        request.requires_admin || crate::migrator::elevated::path_requires_admin(source);

    let mut journal = MigrationJournal {
        tx_id: tx_id.clone(),
        app_name: request.app_name.clone(),
        source_path: clean_display_path(source),
        target_path: clean_display_path(target),
        staging_path: clean_display_path(&staging),
        backup_path: clean_display_path(&backup),
        restore_path: None,
        stage: JournalStage::Copying,
        started_at: started_at_ms,
        total_files: preflight.source_files,
        total_bytes: preflight.source_bytes,
        requires_admin: effective_requires_admin,
    };

    // Stage 1: Copying -> isolated `<target>.__reposlim_staging__`.
    write_journal_atomic(&request.app_data_dir, &journal)?;

    let source_snapshot = match capture_tree_snapshot(source) {
        Ok(snap) => snap,
        Err(err) => {
            let _ = remove_journal(&request.app_data_dir);
            return Err(err);
        }
    };

    if let Some(target_parent) = target.parent() {
        if !target_parent.as_os_str().is_empty() {
            fs::create_dir_all(to_fs_path(target_parent)).map_err(|err| MigratorError::Io {
                context: format!(
                    "failed to create target parent directory {}",
                    clean_display_path(target_parent)
                ),
                message: err.to_string(),
            })?;
        }
    }

    let copy_result = copy_tree_cancellable(
        source,
        &staging,
        preflight.source_files,
        preflight.source_bytes,
        MigrationPhase::Copying,
        cancel_flag,
        on_progress,
    );

    if let Err(err) = copy_result {
        if remove_dir_all_safe(&staging, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(err);
    }

    #[cfg(test)]
    if let Some(ref hook) = hooks.after_copy_before_verify {
        hook(source, &staging);
    }

    // Stage 2: Verifying -> exact file/byte match + source metadata unchanged vs pre-copy snapshot.
    journal.stage = JournalStage::Verifying;
    write_journal_atomic(&request.app_data_dir, &journal)?;

    if cancel_flag.load(Ordering::Acquire) {
        if remove_dir_all_safe(&staging, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::Cancelled);
    }

    on_progress(MigrationProgress {
        phase: MigrationPhase::Verifying,
        copied_bytes: preflight.source_bytes,
        total_bytes: preflight.source_bytes,
        copied_files: preflight.source_files,
        total_files: preflight.source_files,
        current_file: clean_display_path(source),
    });

    let verified_stats =
        match verify_copy_and_source_integrity(source, &staging, &source_snapshot) {
            Ok(stats) => stats,
            Err(err) => {
                if remove_dir_all_safe(&staging, 5, 150).is_ok() {
                    let _ = remove_journal(&request.app_data_dir);
                }
                return Err(err);
            }
        };

    journal.total_files = verified_stats.files;
    journal.total_bytes = verified_stats.bytes;

    // Stage 3: Swapping -> atomic rename + NTFS junction + readability verification.
    journal.stage = JournalStage::Swapping;
    write_journal_atomic(&request.app_data_dir, &journal)?;

    on_progress(MigrationProgress {
        phase: MigrationPhase::Swapping,
        copied_bytes: verified_stats.bytes,
        total_bytes: verified_stats.bytes,
        copied_files: verified_stats.files,
        total_files: verified_stats.files,
        current_file: clean_display_path(source),
    });

    let retries = request.options.swap_retry_count;
    let delay_ms = request.options.swap_retry_delay_ms;
    let source_fs = to_fs_path(source);
    let target_fs = to_fs_path(target);
    let staging_fs = to_fs_path(&staging);
    let backup_fs = to_fs_path(&backup);

    // 3a. Rename staging -> target.
    if let Err(err) = retry_io(retries, delay_ms, || fs::rename(&staging_fs, &target_fs)) {
        if remove_dir_all_safe(&staging, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::SwapFailed {
            stage: "rename_staging_to_target".to_string(),
            reason: err.to_string(),
            rolled_back: true,
            rollback_error: None,
        });
    }

    // 3b. Harden target directory ACLs BEFORE touching `<source>` when migrating `Program Files`.
    if request.options.harden_program_files_acl {
        if let Err(reason) = crate::migrator::elevated::harden_program_files_acl(target) {
            let cleaned = remove_dir_all_safe(target, retries, delay_ms).is_ok();
            if cleaned {
                let _ = remove_journal(&request.app_data_dir);
            }
            return Err(MigratorError::SwapFailed {
                stage: "harden_program_files_acl".to_string(),
                reason,
                rolled_back: true,
                rollback_error: if cleaned {
                    None
                } else {
                    Some("failed to clean target directory after ACL hardening error".to_string())
                },
            });
        }
    }

    // 3c. Atomically rename source -> source.__reposlim_bak__ (OS handle-lock gate).
    if let Err(err) = retry_io(retries, delay_ms, || fs::rename(&source_fs, &backup_fs)) {
        if remove_dir_all_safe(target, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::SwapFailed {
            stage: "rename_source_to_backup".to_string(),
            reason: format!("源目录正被其他程序占用，请先关闭相关软件后重试：{err}"),
            rolled_back: true,
            rollback_error: None,
        });
    }

    // 3d. Create NTFS Junction at `<source>` pointing to `<target>`.
    let junction_res = create_junction_with_hook(target, source, retries, delay_ms, hooks);
    if let Err(err) = junction_res {
        let (rolled_back, rollback_error) =
            rollback_after_source_renamed(source, &backup, target, retries, delay_ms);
        if rolled_back {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::SwapFailed {
            stage: "create_junction".to_string(),
            reason: err.to_string(),
            rolled_back,
            rollback_error,
        });
    }

    // 3e. Verify `<source>` junction opens cleanly and points to readable `<target>`.
    if let Err(reason) = verify_live_junction(source, target) {
        let (rolled_back, rollback_error) =
            rollback_after_source_renamed(source, &backup, target, retries, delay_ms);
        if rolled_back {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::SwapFailed {
            stage: "verify_junction".to_string(),
            reason,
            rolled_back,
            rollback_error,
        });
    }

    #[cfg(test)]
    if let Some(ref hook) = hooks.after_swap_before_backup_clean {
        hook(&backup, target);
    }

    // 3f. Re-verify frozen `<backup>` against the pre-copy source snapshot BEFORE advancing to
    // `Cleaning` or deleting `<backup>` (closes the Verifying -> Swapping live-write window).
    if let Err(verify_err) = verify_tree_matches_snapshot(&backup, &source_snapshot) {
        let (rolled_back, rollback_error) =
            rollback_after_source_renamed(source, &backup, target, retries, delay_ms);
        if rolled_back {
            let _ = remove_journal(&request.app_data_dir);
            return Err(verify_err);
        }
        return Err(MigratorError::SwapFailed {
            stage: "verify_backup_post_swap".to_string(),
            reason: format!(
                "source directory changed during swap window ({verify_err}); automatic rollback failed, original backup {} has been preserved intact",
                clean_display_path(&backup)
            ),
            rolled_back: false,
            rollback_error,
        });
    }

    // Stage 4: Cleaning -> persist ledger FIRST, then delete backup, then clear journal
    // (when `skip_ledger_write` is true, keep journal in `Cleaning` until parent commits ledger).
    journal.stage = JournalStage::Cleaning;
    write_journal_atomic(&request.app_data_dir, &journal)?;

    on_progress(MigrationProgress {
        phase: MigrationPhase::Cleaning,
        copied_bytes: verified_stats.bytes,
        total_bytes: verified_stats.bytes,
        copied_files: verified_stats.files,
        total_files: verified_stats.files,
        current_file: clean_display_path(&backup),
    });

    let record = MigrationRecord {
        id: tx_id,
        app_name: request.app_name.clone(),
        source_path: clean_display_path(source),
        target_path: clean_display_path(target),
        total_bytes: verified_stats.bytes,
        total_files: verified_stats.files,
        migrated_at: current_unix_ms(),
        requires_admin: effective_requires_admin,
    };
    if !request.options.skip_ledger_write {
        upsert_migration_record(&request.app_data_dir, record.clone())?;
    }

    remove_dir_all_safe(&backup, retries, delay_ms).map_err(|err| MigratorError::Io {
        context: format!(
            "migration succeeded and was recorded, but failed to clean backup {}",
            clean_display_path(&backup)
        ),
        message: err,
    })?;

    if !request.options.skip_ledger_write {
        remove_journal(&request.app_data_dir)?;
    }
    Ok(record)
}

#[cfg(windows)]
fn create_junction_with_hook(
    target: &Path,
    link: &Path,
    retries: usize,
    delay_ms: u64,
    hooks: &EngineHooks,
) -> Result<(), MigratorError> {
    #[cfg(test)]
    if hooks.fail_junction_create {
        return Err(MigratorError::Io {
            context: "injected junction creation failure".to_string(),
            message: "simulated DeviceIoControl failure".to_string(),
        });
    }
    #[cfg(not(test))]
    let _ = hooks;

    let attempts = retries.max(1);
    let mut last_err = None;
    for attempt in 0..attempts {
        match create_junction(target, link) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < attempts && delay_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| MigratorError::Io {
        context: "create_junction".to_string(),
        message: "unknown junction creation failure".to_string(),
    }))
}

#[cfg(windows)]
fn verify_live_junction(source: &Path, target: &Path) -> Result<(), String> {
    match is_valid_junction_to(source, target) {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "junction at {} does not resolve to {}",
                clean_display_path(source),
                clean_display_path(target)
            ));
        }
        Err(err) => return Err(err.to_string()),
    }

    fs::read_dir(to_fs_path(source))
        .map_err(|err| format!("unable to open junction directory {}: {err}", clean_display_path(source)))?;
    fs::read_dir(to_fs_path(target))
        .map_err(|err| format!("unable to open target directory {}: {err}", clean_display_path(target)))?;
    Ok(())
}

#[cfg(windows)]
fn rollback_after_source_renamed(
    source: &Path,
    backup: &Path,
    target: &Path,
    retries: usize,
    delay_ms: u64,
) -> (bool, Option<String>) {
    // 1. Remove any partial junction/reparse point at source (never touches target contents).
    if let Ok(meta) = fs::symlink_metadata(to_fs_path(source)) {
        if is_symlink_or_reparse(&meta) {
            if let Err(err) = remove_junction_only(source) {
                return (
                    false,
                    Some(format!("failed to remove partial junction during rollback: {err}")),
                );
            }
        }
    }

    // 2. Atomically restore `<source>.__reposlim_bak__` -> `<source>`.
    let backup_fs = to_fs_path(backup);
    let source_fs = to_fs_path(source);
    if let Err(err) = retry_io(retries, delay_ms, || fs::rename(&backup_fs, &source_fs)) {
        return (
            false,
            Some(format!(
                "failed to rename backup {} back to {}: {err}",
                clean_display_path(backup),
                clean_display_path(source)
            )),
        );
    }

    // 3. Only after original source is safely restored, clean up the copied `<target>`.
    let _ = remove_dir_all_safe(target, retries, delay_ms);
    (true, None)
}

#[cfg(windows)]
fn ensure_temp_path_absent(
    temp_path: &Path,
    label: &str,
    source: &Path,
    target: &Path,
) -> Result<(), MigratorError> {
    let display = clean_display_path(temp_path);
    match fs::symlink_metadata(to_fs_path(temp_path)) {
        Ok(_) => Err(MigratorError::PreflightFailed(Box::new(PreflightReport {
            passed: false,
            source_path: clean_display_path(source),
            target_path: clean_display_path(target),
            source_bytes: 0,
            source_files: 0,
            target_free_bytes: None,
            required_free_bytes: 0,
            needs_elevation: false,
            restricted_path: None,
            issues: vec![PreflightIssue {
                code: PreflightErrorCode::TargetAlreadyExists,
                path: Some(display.clone()),
                message: format!(
                    "检测到上次迁移残留的临时目录（{label}），请先确认或清理后再重试：{display}"
                ),
            }],
        }))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(MigratorError::Io {
            context: format!("failed to inspect {label} path {display}"),
            message: err.to_string(),
        }),
    }
}

/// Layer 5 equal-grade transactional lossless restore using the process-wide lock.
pub fn restore_migrated_dir<F>(
    request: &RestoreRequest,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<RestoreReport, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    restore_migrated_dir_internal(request, cancel_flag, on_progress, &GLOBAL_MIGRATION_LOCK)
}

/// Restores a verified [`MigrationRecord`] directly (used by the elevated worker with
/// `options.skip_ledger_write = true` so the normal-privilege main process updates `migrations.json`).
#[cfg(windows)]
pub(crate) fn restore_migrated_record_direct<F>(
    record: MigrationRecord,
    app_data_dir: &Path,
    options: MigrationOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<RestoreReport, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    let _guard = GLOBAL_MIGRATION_LOCK.try_acquire()?;

    if let Some(existing) = read_journal(app_data_dir)? {
        return Err(MigratorError::JournalError(format!(
            "incomplete migration journal found (tx_id={}); run crash recovery before restoring",
            existing.tx_id
        )));
    }

    let req = RestoreRequest {
        record_id: record.id.clone(),
        app_data_dir: app_data_dir.to_path_buf(),
        options,
    };
    execute_restore_windows(&req, record, cancel_flag, &mut on_progress, &EngineHooks::noop())
}

pub(crate) fn restore_migrated_dir_internal<F>(
    request: &RestoreRequest,
    cancel_flag: &AtomicBool,
    on_progress: F,
    lock: &MigrationLock,
) -> Result<RestoreReport, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    restore_migrated_dir_with_hooks(request, cancel_flag, on_progress, lock, &EngineHooks::noop())
}

pub(crate) fn restore_migrated_dir_with_hooks<F>(
    request: &RestoreRequest,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
    lock: &MigrationLock,
    hooks: &EngineHooks,
) -> Result<RestoreReport, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    let _guard = lock.try_acquire()?;

    if let Some(existing) = read_journal(&request.app_data_dir)? {
        return Err(MigratorError::JournalError(format!(
            "incomplete migration journal found (tx_id={}); run crash recovery before restoring",
            existing.tx_id
        )));
    }

    let records = load_migrations(&request.app_data_dir)?;
    let record = records
        .into_iter()
        .find(|r| r.id == request.record_id)
        .ok_or_else(|| MigratorError::RecordNotFound(request.record_id.clone()))?;

    #[cfg(not(windows))]
    {
        let _ = (cancel_flag, &mut on_progress, record, hooks);
        Err(MigratorError::UnsupportedPlatform(
            "NTFS junction restore is only supported on Windows".to_string(),
        ))
    }

    #[cfg(windows)]
    {
        execute_restore_windows(request, record, cancel_flag, &mut on_progress, hooks)
    }
}

#[cfg(windows)]
fn execute_restore_windows<F>(
    request: &RestoreRequest,
    record: MigrationRecord,
    cancel_flag: &AtomicBool,
    on_progress: &mut F,
    hooks: &EngineHooks,
) -> Result<RestoreReport, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    #[cfg(not(test))]
    let _ = hooks;

    let source = PathBuf::from(&record.source_path);
    let target = PathBuf::from(&record.target_path);
    let restore_staging = append_path_suffix(&source, RESTORE_DIR_SUFFIX);

    // 0. Refuse to start if `<source>.__reposlim_restore__` already exists (never auto-delete).
    match fs::symlink_metadata(to_fs_path(&restore_staging)) {
        Ok(_) => {
            return Err(MigratorError::RestoreFailed {
                stage: "check_restore_staging".to_string(),
                reason: format!(
                    "temporary restore path already exists and will not be overwritten or deleted: {}",
                    clean_display_path(&restore_staging)
                ),
            });
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(MigratorError::RestoreFailed {
                stage: "check_restore_staging".to_string(),
                reason: format!(
                    "failed to inspect temporary restore path {}: {err}",
                    clean_display_path(&restore_staging)
                ),
            });
        }
    }

    // 1. Validate source is currently a valid junction pointing to target, and target exists.
    if !is_valid_junction_to(&source, &target)? {
        return Err(MigratorError::RestoreFailed {
            stage: "validate_junction".to_string(),
            reason: format!(
                "{} is not an active NTFS junction pointing to {}",
                record.source_path, record.target_path
            ),
        });
    }

    let target_fs = to_fs_path(&target);
    let target_meta = fs::symlink_metadata(&target_fs).map_err(|err| MigratorError::RestoreFailed {
        stage: "validate_target".to_string(),
        reason: format!("target directory {} is inaccessible: {err}", record.target_path),
    })?;
    if !target_meta.is_dir() || is_symlink_or_reparse(&target_meta) {
        return Err(MigratorError::RestoreFailed {
            stage: "validate_target".to_string(),
            reason: format!(
                "target path {} is not a real non-reparse directory",
                record.target_path
            ),
        });
    }

    // 2. Pre-scan target without following links and verify free space on source volume.
    let mut scan_issues: Vec<PreflightIssue> = Vec::new();
    let (target_files, target_bytes) = scan_source_tree_readonly(&target_fs, &mut scan_issues);
    if !scan_issues.is_empty() {
        return Err(MigratorError::PreflightFailed(Box::new(PreflightReport {
            passed: false,
            source_path: record.target_path.clone(),
            target_path: record.source_path.clone(),
            source_bytes: target_bytes,
            source_files: target_files,
            target_free_bytes: None,
            required_free_bytes: request.options.required_free_bytes(target_bytes),
            needs_elevation: false,
            restricted_path: None,
            issues: scan_issues,
        })));
    }

    let required_bytes = request.options.required_free_bytes(target_bytes);
    let source_parent = source.parent().unwrap_or(&source);
    let source_free = query_available_free_bytes(
        source_parent,
        request.options.override_target_free_bytes_for_test,
    )
    .map_err(|err| MigratorError::RestoreFailed {
        stage: "check_source_space".to_string(),
        reason: err,
    })?;

    if let Some(avail) = source_free {
        if avail < required_bytes {
            return Err(MigratorError::PreflightFailed(Box::new(PreflightReport {
                passed: false,
                source_path: record.target_path.clone(),
                target_path: record.source_path.clone(),
                source_bytes: target_bytes,
                source_files: target_files,
                target_free_bytes: Some(avail),
                required_free_bytes: required_bytes,
                needs_elevation: false,
                restricted_path: None,
                issues: vec![PreflightIssue {
                    code: PreflightErrorCode::InsufficientDiskSpace,
                    path: Some(record.source_path.clone()),
                    message: format!(
                        "源分区可用空间不足，无法回迁：当前可用 {avail} 字节，至少需要 {required_bytes} 字节"
                    ),
                }],
            })));
        }
    }

    if cancel_flag.load(Ordering::Acquire) {
        return Err(MigratorError::Cancelled);
    }

    // 3. Persist restore WAL journal (`RestoringCopying`) and snapshot `<target>` before copy.
    let mut journal = MigrationJournal {
        tx_id: record.id.clone(),
        app_name: record.app_name.clone(),
        source_path: clean_display_path(&source),
        target_path: clean_display_path(&target),
        staging_path: clean_display_path(&append_path_suffix(&target, STAGING_DIR_SUFFIX)),
        backup_path: clean_display_path(&append_path_suffix(&source, BACKUP_DIR_SUFFIX)),
        restore_path: Some(clean_display_path(&restore_staging)),
        stage: JournalStage::RestoringCopying,
        started_at: current_unix_ms(),
        total_files: target_files,
        total_bytes: target_bytes,
        requires_admin: record.requires_admin
            || crate::migrator::elevated::path_requires_admin(&source),
    };
    write_journal_atomic(&request.app_data_dir, &journal)?;

    let target_snapshot = match capture_tree_snapshot(&target) {
        Ok(snap) => snap,
        Err(err) => {
            let _ = remove_journal(&request.app_data_dir);
            return Err(err);
        }
    };

    // Copy `<target>` -> `<source>.__reposlim_restore__` with progress & cancellation.
    if let Err(err) = copy_tree_cancellable(
        &target,
        &restore_staging,
        target_files,
        target_bytes,
        MigrationPhase::Restoring,
        cancel_flag,
        on_progress,
    ) {
        if remove_dir_all_safe(&restore_staging, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(err);
    }

    if cancel_flag.load(Ordering::Acquire) {
        if remove_dir_all_safe(&restore_staging, 5, 150).is_ok() {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::Cancelled);
    }

    // 4. Verify restored copy matches `<target>` and `<target>` was not modified during copy.
    on_progress(MigrationProgress {
        phase: MigrationPhase::Verifying,
        copied_bytes: target_bytes,
        total_bytes: target_bytes,
        copied_files: target_files,
        total_files: target_files,
        current_file: clean_display_path(&target),
    });

    let verified_stats =
        match verify_copy_and_source_integrity(&target, &restore_staging, &target_snapshot) {
            Ok(stats) => stats,
            Err(err) => {
                if remove_dir_all_safe(&restore_staging, 5, 150).is_ok() {
                    let _ = remove_journal(&request.app_data_dir);
                }
                return Err(err);
            }
        };

    let retries = request.options.swap_retry_count;
    let delay_ms = request.options.swap_retry_delay_ms;

    // 5. Persist `RestoringSwapping` WAL BEFORE removing the original junction at `<source>`.
    journal.stage = JournalStage::RestoringSwapping;
    journal.total_files = verified_stats.files;
    journal.total_bytes = verified_stats.bytes;
    write_journal_atomic(&request.app_data_dir, &journal)?;

    on_progress(MigrationProgress {
        phase: MigrationPhase::Swapping,
        copied_bytes: verified_stats.bytes,
        total_bytes: verified_stats.bytes,
        copied_files: verified_stats.files,
        total_files: verified_stats.files,
        current_file: clean_display_path(&source),
    });

    // Remove ONLY the junction at `<source>` (never penetrates `<target>`).
    if let Err(err) = remove_junction_only(&source) {
        if is_valid_junction_to(&source, &target).unwrap_or(false)
            && remove_dir_all_safe(&restore_staging, 5, 150).is_ok()
        {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(err);
    }

    // 6. Atomically rename `<source>.__reposlim_restore__` -> `<source>`.
    let restore_fs = to_fs_path(&restore_staging);
    let source_fs = to_fs_path(&source);
    if let Err(err) = retry_io(retries, delay_ms, || fs::rename(&restore_fs, &source_fs)) {
        // Emergency fallback: recreate original junction so the application keeps working.
        let recreated = create_junction(&target, &source).is_ok();
        let cleaned = remove_dir_all_safe(&restore_staging, 5, 150).is_ok();
        if recreated && cleaned {
            let _ = remove_journal(&request.app_data_dir);
        }
        return Err(MigratorError::RestoreFailed {
            stage: "rename_restore_to_source".to_string(),
            reason: format!("failed to rename restored directory into place: {err}"),
        });
    }

    // 7. Verify `<source>` is a readable real directory.
    let restored_meta =
        fs::symlink_metadata(&source_fs).map_err(|err| MigratorError::RestoreFailed {
            stage: "verify_restored_source".to_string(),
            reason: format!("failed to inspect restored directory: {err}"),
        })?;
    if !restored_meta.is_dir() || is_symlink_or_reparse(&restored_meta) {
        return Err(MigratorError::RestoreFailed {
            stage: "verify_restored_source".to_string(),
            reason: "restored path is not a regular directory".to_string(),
        });
    }
    fs::read_dir(&source_fs).map_err(|err| MigratorError::RestoreFailed {
        stage: "verify_restored_source".to_string(),
        reason: format!("restored directory is not readable: {err}"),
    })?;

    #[cfg(test)]
    if let Some(ref hook) = hooks.after_restore_swap_before_target_clean {
        hook(&source, &target);
    }

    // 7b. Re-verify `<target>` against pre-copy snapshot AFTER swap and BEFORE advancing to
    // `RestoringCleaning` or deleting `<target>` (closes Verifying -> Swapping write window).
    if let Err(verify_err) = verify_tree_matches_snapshot(&target, &target_snapshot) {
        let rollback_err = match retry_io(retries, delay_ms, || fs::rename(&source_fs, &restore_fs))
        {
            Ok(()) => match create_junction(&target, &source) {
                Ok(()) => {
                    if remove_dir_all_safe(&restore_staging, retries, delay_ms).is_ok() {
                        let _ = remove_journal(&request.app_data_dir);
                    }
                    return Err(verify_err);
                }
                Err(j_err) => format!("failed to recreate junction after moving source aside: {j_err}"),
            },
            Err(r_err) => format!("failed to rename restored directory back to temporary path: {r_err}"),
        };
        return Err(MigratorError::RestoreFailed {
            stage: "verify_target_post_swap".to_string(),
            reason: format!(
                "target directory changed during restore swap window ({verify_err}); automatic rollback failed ({rollback_err}); original target {}, WAL journal, and migration ledger have been preserved intact",
                record.target_path
            ),
        });
    }

    // 8. Persist `RestoringCleaning`, remove ledger entry FIRST (unless deferred to parent),
    // then delete `<target>`, then clear journal (unless deferred to parent).
    journal.stage = JournalStage::RestoringCleaning;
    write_journal_atomic(&request.app_data_dir, &journal)?;

    on_progress(MigrationProgress {
        phase: MigrationPhase::Cleaning,
        copied_bytes: verified_stats.bytes,
        total_bytes: verified_stats.bytes,
        copied_files: verified_stats.files,
        total_files: verified_stats.files,
        current_file: clean_display_path(&target),
    });

    if !request.options.skip_ledger_write {
        let _ = remove_migration_record(&request.app_data_dir, &record.id)?;
    }

    remove_dir_all_safe(&target, retries, delay_ms).map_err(|err| MigratorError::RestoreFailed {
        stage: "cleanup_target".to_string(),
        reason: format!(
            "source directory was restored and ledger updated, but cleaning {} failed: {err}",
            record.target_path
        ),
    })?;

    if !request.options.skip_ledger_write {
        remove_journal(&request.app_data_dir)?;
    }

    Ok(RestoreReport {
        record,
        restored_files: verified_stats.files,
        restored_bytes: verified_stats.bytes,
    })
}

#[cfg(windows)]
fn copy_tree_cancellable<F>(
    src_root: &Path,
    dst_root: &Path,
    total_files: u64,
    total_bytes: u64,
    phase: MigrationPhase,
    cancel_flag: &AtomicBool,
    on_progress: &mut F,
) -> Result<TreeStats, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    let src_root_fs = to_fs_path(src_root);
    let dst_root_fs = to_fs_path(dst_root);
    fs::create_dir(&dst_root_fs).map_err(|err| MigratorError::Io {
        context: format!("failed to create staging root {}", clean_display_path(dst_root)),
        message: err.to_string(),
    })?;

    let mut stack = vec![(src_root_fs, dst_root_fs)];
    let mut copied_files = 0u64;
    let mut copied_bytes = 0u64;
    let mut bytes_since_progress = 0u64;
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];

    while let Some((src_dir, dst_dir)) = stack.pop() {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(MigratorError::Cancelled);
        }

        let entries = fs::read_dir(&src_dir).map_err(|err| MigratorError::Io {
            context: format!("failed to read source directory {}", clean_display_path(&src_dir)),
            message: err.to_string(),
        })?;

        for entry_res in entries {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(MigratorError::Cancelled);
            }

            let entry = entry_res.map_err(|err| MigratorError::Io {
                context: format!("failed to iterate {}", clean_display_path(&src_dir)),
                message: err.to_string(),
            })?;

            let src_child = to_fs_path(&entry.path());
            let dst_child = to_fs_path(&dst_dir.join(entry.file_name()));
            let meta = fs::symlink_metadata(&src_child).map_err(|err| MigratorError::Io {
                context: format!("failed to inspect {}", clean_display_path(&src_child)),
                message: err.to_string(),
            })?;

            if is_symlink_or_reparse(&meta) {
                return Err(MigratorError::Io {
                    context: format!(
                        "unexpected symlink or reparse point encountered during copy: {}",
                        clean_display_path(&src_child)
                    ),
                    message: "refusing to follow reparse point".to_string(),
                });
            }

            if meta.is_dir() {
                fs::create_dir_all(&dst_child).map_err(|err| MigratorError::Io {
                    context: format!(
                        "failed to create destination directory {}",
                        clean_display_path(&dst_child)
                    ),
                    message: err.to_string(),
                })?;
                stack.push((src_child, dst_child));
            } else if meta.is_file() {
                let mut reader = File::open(&src_child).map_err(|err| MigratorError::Io {
                    context: format!("failed to open source file {}", clean_display_path(&src_child)),
                    message: err.to_string(),
                })?;
                let mut writer = File::create(&dst_child).map_err(|err| MigratorError::Io {
                    context: format!(
                        "failed to create destination file {}",
                        clean_display_path(&dst_child)
                    ),
                    message: err.to_string(),
                })?;

                let file_display = clean_display_path(&src_child);
                loop {
                    if cancel_flag.load(Ordering::Acquire) {
                        drop(writer);
                        return Err(MigratorError::Cancelled);
                    }
                    let n = reader.read(&mut buf).map_err(|err| MigratorError::Io {
                        context: format!("failed to read {file_display}"),
                        message: err.to_string(),
                    })?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n]).map_err(|err| MigratorError::Io {
                        context: format!("failed to write {}", clean_display_path(&dst_child)),
                        message: err.to_string(),
                    })?;
                    copied_bytes = copied_bytes.saturating_add(n as u64);
                    bytes_since_progress = bytes_since_progress.saturating_add(n as u64);
                    if bytes_since_progress >= PROGRESS_BYTE_INTERVAL {
                        bytes_since_progress = 0;
                        on_progress(MigrationProgress {
                            phase,
                            copied_bytes,
                            total_bytes,
                            copied_files,
                            total_files,
                            current_file: file_display.clone(),
                        });
                    }
                }

                drop(writer);
                // Preserve read-only permission after closing the file handle.
                let src_perms = meta.permissions();
                if src_perms.readonly() {
                    let _ = fs::set_permissions(&dst_child, src_perms);
                }

                copied_files = copied_files.saturating_add(1);
                on_progress(MigrationProgress {
                    phase,
                    copied_bytes,
                    total_bytes,
                    copied_files,
                    total_files,
                    current_file: file_display,
                });
            }
        }
    }

    Ok(TreeStats {
        files: copied_files,
        bytes: copied_bytes,
    })
}

#[cfg(windows)]
type FileMetadataSnapshot = HashMap<PathBuf, (u64, Option<SystemTime>)>;

#[cfg(windows)]
fn capture_tree_snapshot(root: &Path) -> Result<FileMetadataSnapshot, MigratorError> {
    let root_fs = to_fs_path(root);
    let mut stack = vec![(root_fs, PathBuf::new())];
    let mut snapshot = HashMap::new();

    while let Some((dir, rel_dir)) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| MigratorError::Io {
            context: format!(
                "failed to read directory {} during snapshot",
                clean_display_path(&dir)
            ),
            message: err.to_string(),
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|err| MigratorError::Io {
                context: format!("failed to iterate {} during snapshot", clean_display_path(&dir)),
                message: err.to_string(),
            })?;
            let child_fs = to_fs_path(&entry.path());
            let child_rel = rel_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&child_fs).map_err(|err| MigratorError::Io {
                context: format!(
                    "failed to inspect {} during snapshot",
                    clean_display_path(&child_fs)
                ),
                message: err.to_string(),
            })?;

            if is_symlink_or_reparse(&meta) {
                return Err(MigratorError::Io {
                    context: format!(
                        "reparse point found during snapshot: {}",
                        clean_display_path(&child_fs)
                    ),
                    message: "reparse points are forbidden".to_string(),
                });
            }

            if meta.is_dir() {
                stack.push((child_fs, child_rel));
            } else if meta.is_file() {
                snapshot.insert(child_rel, (meta.len(), meta.modified().ok()));
            }
        }
    }

    Ok(snapshot)
}

#[cfg(windows)]
fn verify_copy_and_source_integrity(
    source: &Path,
    staging: &Path,
    pre_copy_snapshot: &FileMetadataSnapshot,
) -> Result<TreeStats, MigratorError> {
    let source_stats = verify_tree_matches_snapshot(source, pre_copy_snapshot)?;
    let staging_stats = scan_tree_stats(staging)?;

    if source_stats.files != staging_stats.files || source_stats.bytes != staging_stats.bytes {
        return Err(MigratorError::VerificationFailed {
            expected_files: source_stats.files,
            actual_files: staging_stats.files,
            expected_bytes: source_stats.bytes,
            actual_bytes: staging_stats.bytes,
        });
    }

    Ok(staging_stats)
}

#[cfg(windows)]
fn verify_tree_matches_snapshot(
    root: &Path,
    snapshot: &FileMetadataSnapshot,
) -> Result<TreeStats, MigratorError> {
    let root_fs = to_fs_path(root);
    let mut stack = vec![(root_fs, PathBuf::new())];
    let mut stats = TreeStats::default();

    while let Some((dir, rel_dir)) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| MigratorError::Io {
            context: format!("failed to read directory {} during verify", clean_display_path(&dir)),
            message: err.to_string(),
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|err| MigratorError::Io {
                context: format!("failed to iterate {} during verify", clean_display_path(&dir)),
                message: err.to_string(),
            })?;
            let child_fs = to_fs_path(&entry.path());
            let child_rel = rel_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&child_fs).map_err(|err| MigratorError::Io {
                context: format!("failed to inspect {} during verify", clean_display_path(&child_fs)),
                message: err.to_string(),
            })?;

            if is_symlink_or_reparse(&meta) {
                return Err(MigratorError::Io {
                    context: format!(
                        "reparse point found during verification: {}",
                        clean_display_path(&child_fs)
                    ),
                    message: "reparse points are forbidden".to_string(),
                });
            }

            if meta.is_dir() {
                stack.push((child_fs, child_rel));
            } else if meta.is_file() {
                let live = (meta.len(), meta.modified().ok());
                match snapshot.get(&child_rel) {
                    Some(expected) if *expected == live => {
                        stats.files = stats.files.saturating_add(1);
                        stats.bytes = stats.bytes.saturating_add(meta.len());
                    }
                    _ => {
                        return Err(MigratorError::SourceModifiedDuringCopy {
                            path: clean_display_path(&child_fs),
                        });
                    }
                }
            }
        }
    }

    if stats.files != snapshot.len() as u64 {
        return Err(MigratorError::SourceModifiedDuringCopy {
            path: clean_display_path(root),
        });
    }

    Ok(stats)
}

#[cfg(windows)]
fn scan_tree_stats(root: &Path) -> Result<TreeStats, MigratorError> {
    let root_fs = to_fs_path(root);
    let mut stack = vec![root_fs];
    let mut stats = TreeStats::default();

    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| MigratorError::Io {
            context: format!("failed to read directory {} during verify", clean_display_path(&dir)),
            message: err.to_string(),
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|err| MigratorError::Io {
                context: format!("failed to iterate {} during verify", clean_display_path(&dir)),
                message: err.to_string(),
            })?;
            let child_fs = to_fs_path(&entry.path());
            let meta = fs::symlink_metadata(&child_fs).map_err(|err| MigratorError::Io {
                context: format!("failed to inspect {} during verify", clean_display_path(&child_fs)),
                message: err.to_string(),
            })?;

            if is_symlink_or_reparse(&meta) {
                return Err(MigratorError::Io {
                    context: format!(
                        "reparse point found during verification: {}",
                        clean_display_path(&child_fs)
                    ),
                    message: "reparse points are forbidden".to_string(),
                });
            }

            if meta.is_dir() {
                stack.push(child_fs);
            } else if meta.is_file() {
                stats.files = stats.files.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(meta.len());
            }
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    use tempfile::TempDir;

    #[cfg(windows)]
    use crate::migrator::journal::{inspect_migration_health, MigrationHealthStatus};

    #[cfg(windows)]
    fn test_options() -> MigrationOptions {
        MigrationOptions {
            allow_same_volume_for_test: true,
            extra_free_space_margin_bytes: 1024,
            swap_retry_count: 3,
            swap_retry_delay_ms: 50,
            ..MigrationOptions::default()
        }
    }

    #[cfg(windows)]
    fn seed_sample_app(dir: &Path) {
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("assets/nested/empty_dir")).unwrap();
        fs::write(dir.join("bin/app.exe"), b"MZ-binary-payload-1234567890").unwrap();
        fs::write(dir.join("assets/nested/config.json"), b"{\"version\":1}").unwrap();

        // Include a read-only file to verify preservation & safe backup cleanup.
        let ro_path = dir.join("assets/readonly.lock");
        fs::write(&ro_path, b"readonly-content-verified").unwrap();
        let mut perms = fs::metadata(&ro_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_path, perms).unwrap();
    }

    #[test]
    fn migration_lock_rejects_concurrent_acquisition_and_releases_on_drop() {
        let lock = MigrationLock::new();
        assert!(!lock.is_locked());

        let guard = lock.try_acquire().expect("first acquire should succeed");
        assert!(lock.is_locked());
        assert!(matches!(lock.try_acquire(), Err(MigratorError::Busy)));

        drop(guard);
        assert!(!lock.is_locked());
        assert!(lock.try_acquire().is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_migration_returns_unsupported_platform_cleanly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("MyApp");
        let target = tmp.path().join("Migrated/MyApp");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("file.txt"), b"hello").unwrap();

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let req = MigrationRequest {
            app_name: "MyApp".to_string(),
            source_path: source,
            target_path: target,
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: MigrationOptions {
                allow_same_volume_for_test: true,
                extra_free_space_margin_bytes: 1024,
                ..MigrationOptions::default()
            },
        };

        let err = migrate_directory_internal(&req, &cancel, |_| {}, &lock, &EngineHooks::noop())
            .expect_err("non-Windows should return UnsupportedPlatform");
        assert!(matches!(err, MigratorError::UnsupportedPlatform(_)));
    }

    #[cfg(windows)]
    #[test]
    fn full_forward_migration_and_lossless_restore_roundtrip_on_windows() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("MyApp");
        let target = tmp.path().join("Migrated/MyApp");
        seed_sample_app(&source);

        // Give file timestamps a small margin before transaction start.
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let mut phases_seen = Vec::new();

        let req = MigrationRequest {
            app_name: "MyApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let record = migrate_directory_internal(
            &req,
            &cancel,
            |p| phases_seen.push(p.phase),
            &lock,
            &EngineHooks::default(),
        )
        .expect("forward migration should succeed");

        assert_eq!(record.total_files, 3);
        assert!(phases_seen.contains(&MigrationPhase::Copying));
        assert!(phases_seen.contains(&MigrationPhase::Verifying));
        assert!(phases_seen.contains(&MigrationPhase::Swapping));
        assert!(phases_seen.contains(&MigrationPhase::Cleaning));

        // Verify source is now an NTFS Junction pointing to target and all files (incl. readonly) read back.
        assert!(is_valid_junction_to(&source, &target).unwrap());
        assert_eq!(
            fs::read(source.join("bin/app.exe")).unwrap(),
            b"MZ-binary-payload-1234567890"
        );
        assert_eq!(
            fs::read(source.join("assets/nested/config.json")).unwrap(),
            b"{\"version\":1}"
        );
        assert_eq!(
            fs::read(source.join("assets/readonly.lock")).unwrap(),
            b"readonly-content-verified"
        );
        assert!(source.join("assets/nested/empty_dir").is_dir());

        // Backup, staging, and WAL journal must be cleaned; ledger persisted and healthy.
        assert!(!append_path_suffix(&source, BACKUP_DIR_SUFFIX).exists());
        assert!(!append_path_suffix(&target, STAGING_DIR_SUFFIX).exists());
        assert!(read_journal(&app_data).unwrap().is_none());

        let ledger = load_migrations(&app_data).unwrap();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].id, record.id);

        let health = inspect_migration_health(&app_data).unwrap();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].status, MigrationHealthStatus::Healthy);

        // Now execute Layer 5 one-click lossless restore.
        let restore_req = RestoreRequest {
            record_id: record.id.clone(),
            app_data_dir: app_data.clone(),
            options: test_options(),
        };
        let mut restore_phases = Vec::new();
        let restore_report = restore_migrated_dir_internal(
            &restore_req,
            &cancel,
            |p| restore_phases.push(p.phase),
            &lock,
        )
        .expect("lossless restore should succeed");

        assert_eq!(restore_report.restored_files, 3);
        assert!(restore_phases.contains(&MigrationPhase::Restoring));
        assert!(restore_phases.contains(&MigrationPhase::Verifying));
        assert!(restore_phases.contains(&MigrationPhase::Swapping));
        assert!(restore_phases.contains(&MigrationPhase::Cleaning));

        // Source is once again a real non-reparse directory; content matches byte-for-byte; target & ledger cleared.
        let restored_meta = fs::symlink_metadata(&source).unwrap();
        assert!(restored_meta.is_dir());
        assert!(!is_symlink_or_reparse(&restored_meta));
        assert!(!target.exists());
        assert!(load_migrations(&app_data).unwrap().is_empty());
        assert_eq!(
            fs::read(source.join("bin/app.exe")).unwrap(),
            b"MZ-binary-payload-1234567890"
        );
        assert_eq!(
            fs::read(source.join("assets/nested/config.json")).unwrap(),
            b"{\"version\":1}"
        );
        assert_eq!(
            fs::read(source.join("assets/readonly.lock")).unwrap(),
            b"readonly-content-verified"
        );
    }

    #[cfg(windows)]
    #[test]
    fn cancel_mid_copy_leaves_source_intact_and_cleans_staging_and_journal() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("CancelApp");
        let target = tmp.path().join("Migrated/CancelApp");
        seed_sample_app(&source);
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);

        let req = MigrationRequest {
            app_name: "CancelApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let err = migrate_directory_internal(
            &req,
            &cancel,
            |p| {
                if p.phase == MigrationPhase::Copying && p.copied_files >= 1 {
                    cancel.store(true, Ordering::Release);
                }
            },
            &lock,
            &EngineHooks::default(),
        )
        .expect_err("migration should abort on cancel");

        assert!(matches!(err, MigratorError::Cancelled));
        let src_meta = fs::symlink_metadata(&source).unwrap();
        assert!(src_meta.is_dir() && !is_symlink_or_reparse(&src_meta));
        assert!(!append_path_suffix(&target, STAGING_DIR_SUFFIX).exists());
        assert!(!target.exists());
        assert!(read_journal(&app_data).unwrap().is_none());
        assert!(load_migrations(&app_data).unwrap().is_empty());
        assert_eq!(
            fs::read(source.join("bin/app.exe")).unwrap(),
            b"MZ-binary-payload-1234567890"
        );
    }

    #[cfg(windows)]
    #[test]
    fn detects_source_modification_during_copy_and_rolls_back_staging() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("LiveWriteApp");
        let target = tmp.path().join("Migrated/LiveWriteApp");
        seed_sample_app(&source);
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let hooks = EngineHooks {
            after_copy_before_verify: Some(Box::new(|src, _stg| {
                std::thread::sleep(std::time::Duration::from_millis(30));
                fs::write(src.join("bin/runtime_new.log"), b"app wrote during copy").unwrap();
            })),
            ..EngineHooks::default()
        };

        let req = MigrationRequest {
            app_name: "LiveWriteApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let err = migrate_directory_internal(&req, &cancel, |_| {}, &lock, &hooks)
            .expect_err("verification should catch live writes to source");

        assert!(matches!(
            err,
            MigratorError::SourceModifiedDuringCopy { .. }
        ));
        assert!(!append_path_suffix(&target, STAGING_DIR_SUFFIX).exists());
        assert!(!target.exists());
        assert!(read_journal(&app_data).unwrap().is_none());
        assert_eq!(
            fs::read(source.join("bin/runtime_new.log")).unwrap(),
            b"app wrote during copy"
        );
    }

    #[cfg(windows)]
    #[test]
    fn swapping_junction_failure_automatically_rolls_back_backup_to_source() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("RollbackApp");
        let target = tmp.path().join("Migrated/RollbackApp");
        seed_sample_app(&source);
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let hooks = EngineHooks {
            fail_junction_create: true,
            ..EngineHooks::default()
        };

        let req = MigrationRequest {
            app_name: "RollbackApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let err = migrate_directory_internal(&req, &cancel, |_| {}, &lock, &hooks)
            .expect_err("injected junction error must fail swap");

        assert!(matches!(
            err,
            MigratorError::SwapFailed {
                rolled_back: true,
                rollback_error: None,
                ..
            }
        ));

        // Original source directory must be restored atomically with zero data loss.
        let src_meta = fs::symlink_metadata(&source).unwrap();
        assert!(src_meta.is_dir() && !is_symlink_or_reparse(&src_meta));
        assert!(!append_path_suffix(&source, BACKUP_DIR_SUFFIX).exists());
        assert!(!target.exists());
        assert!(read_journal(&app_data).unwrap().is_none());
        assert!(load_migrations(&app_data).unwrap().is_empty());
        assert_eq!(
            fs::read(source.join("bin/app.exe")).unwrap(),
            b"MZ-binary-payload-1234567890"
        );
        assert_eq!(
            fs::read(source.join("assets/readonly.lock")).unwrap(),
            b"readonly-content-verified"
        );
    }

    #[cfg(windows)]
    #[test]
    fn future_timestamp_file_does_not_trigger_false_positive_during_verify() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("FutureTimeApp");
        let target = tmp.path().join("Migrated/FutureTimeApp");
        seed_sample_app(&source);

        // Set a file's mtime 365 days into the future; snapshot verification must still pass.
        let future_file = source.join("bin/app.exe");
        let file = fs::OpenOptions::new().write(true).open(&future_file).unwrap();
        let future_time = SystemTime::now() + std::time::Duration::from_secs(86_400 * 365);
        file.set_modified(future_time).unwrap();
        drop(file);

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let req = MigrationRequest {
            app_name: "FutureTimeApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let record = migrate_directory_internal(
            &req,
            &cancel,
            |_| {},
            &lock,
            &EngineHooks::default(),
        )
        .expect("future-dated file must not fail snapshot verification");
        assert!(is_valid_junction_to(&source, &target).unwrap());

        // Restore with future-dated file on target must also succeed cleanly.
        let restore_req = RestoreRequest {
            record_id: record.id,
            app_data_dir: app_data,
            options: test_options(),
        };
        restore_migrated_dir_internal(&restore_req, &cancel, |_| {}, &lock)
            .expect("restore with future-dated file should succeed");
        assert!(fs::symlink_metadata(&source).unwrap().is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn skip_ledger_write_preserves_cleaning_journal_until_parent_commits() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("ElevatedWorkerApp");
        let target = tmp.path().join("Migrated/ElevatedWorkerApp");
        seed_sample_app(&source);

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let mut opts = test_options();
        opts.skip_ledger_write = true;

        let req = MigrationRequest {
            app_name: "ElevatedWorkerApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: true,
            allow_high_risk: false,
            options: opts,
        };

        let _record = migrate_directory_internal(
            &req,
            &cancel,
            |_| {},
            &lock,
            &EngineHooks::default(),
        )
        .expect("worker-mode migration should succeed");

        assert!(!append_path_suffix(&source, BACKUP_DIR_SUFFIX).exists());
        assert!(load_migrations(&app_data).unwrap().is_empty());
        let pending_journal = read_journal(&app_data)
            .unwrap()
            .expect("worker must keep Cleaning journal until parent commits migrations.json");
        assert_eq!(pending_journal.stage, JournalStage::Cleaning);
    }

    #[cfg(windows)]
    #[test]
    fn blocks_preexisting_staging_backup_and_restore_paths_without_deleting() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("GuardApp");
        let target = tmp.path().join("Migrated/GuardApp");
        seed_sample_app(&source);

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let req = MigrationRequest {
            app_name: "GuardApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        // 1. Pre-existing staging dir must block forward migration and remain untouched.
        let staging = append_path_suffix(&target, STAGING_DIR_SUFFIX);
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("precious.txt"), b"user-staging").unwrap();
        let err_stg =
            migrate_directory_internal(&req, &cancel, |_| {}, &lock, &EngineHooks::default())
                .expect_err("existing staging dir must block migration");
        assert!(matches!(err_stg, MigratorError::PreflightFailed(_)));
        assert_eq!(fs::read(staging.join("precious.txt")).unwrap(), b"user-staging");
        fs::remove_dir_all(&staging).unwrap();

        // 2. Migrate cleanly, then create pre-existing restore staging dir and verify restore blocks.
        let record =
            migrate_directory_internal(&req, &cancel, |_| {}, &lock, &EngineHooks::default())
                .expect("migration should succeed once staging is gone");
        let restore_staging = append_path_suffix(&source, RESTORE_DIR_SUFFIX);
        fs::create_dir_all(&restore_staging).unwrap();
        fs::write(restore_staging.join("precious.txt"), b"user-restore").unwrap();

        let restore_req = RestoreRequest {
            record_id: record.id,
            app_data_dir: app_data,
            options: test_options(),
        };
        let err_rst = restore_migrated_dir_internal(&restore_req, &cancel, |_| {}, &lock)
            .expect_err("existing restore staging dir must block restore");
        assert!(matches!(err_rst, MigratorError::RestoreFailed { .. }));
        assert_eq!(
            fs::read(restore_staging.join("precious.txt")).unwrap(),
            b"user-restore"
        );
        assert!(is_valid_junction_to(&source, &target).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn post_swap_backup_snapshot_mismatch_rolls_back_and_preserves_modified_data() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("SwapWindowApp");
        let target = tmp.path().join("Migrated/SwapWindowApp");
        seed_sample_app(&source);
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let hooks = EngineHooks {
            after_swap_before_backup_clean: Some(Box::new(|bak, _tgt| {
                fs::write(bak.join("bin/late_write.dat"), b"written-in-swap-window").unwrap();
            })),
            ..EngineHooks::default()
        };

        let req = MigrationRequest {
            app_name: "SwapWindowApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };

        let err = migrate_directory_internal(&req, &cancel, |_| {}, &lock, &hooks)
            .expect_err("post-swap backup modification must abort before deleting backup");
        assert!(matches!(err, MigratorError::SourceModifiedDuringCopy { .. }));

        // Source was rolled back from backup with the late-written file completely intact.
        let src_meta = fs::symlink_metadata(&source).unwrap();
        assert!(src_meta.is_dir() && !is_symlink_or_reparse(&src_meta));
        assert_eq!(
            fs::read(source.join("bin/late_write.dat")).unwrap(),
            b"written-in-swap-window"
        );
        assert!(!append_path_suffix(&source, BACKUP_DIR_SUFFIX).exists());
        assert!(!target.exists());
        assert!(read_journal(&app_data).unwrap().is_none());
        assert!(load_migrations(&app_data).unwrap().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn post_restore_swap_target_snapshot_mismatch_rolls_back_and_preserves_target() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let source = tmp.path().join("RestoreWindowApp");
        let target = tmp.path().join("Migrated/RestoreWindowApp");
        seed_sample_app(&source);
        std::thread::sleep(std::time::Duration::from_millis(20));

        let lock = MigrationLock::new();
        let cancel = AtomicBool::new(false);
        let req = MigrationRequest {
            app_name: "RestoreWindowApp".to_string(),
            source_path: source.clone(),
            target_path: target.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };
        let record =
            migrate_directory_internal(&req, &cancel, |_| {}, &lock, &EngineHooks::default())
                .expect("initial migration should succeed");

        let hooks = EngineHooks {
            after_restore_swap_before_target_clean: Some(Box::new(|_src, tgt| {
                fs::write(tgt.join("bin/late_target.dat"), b"written-during-restore-swap").unwrap();
            })),
            ..EngineHooks::default()
        };
        let restore_req = RestoreRequest {
            record_id: record.id.clone(),
            app_data_dir: app_data.clone(),
            options: test_options(),
        };

        let err =
            restore_migrated_dir_with_hooks(&restore_req, &cancel, |_| {}, &lock, &hooks)
                .expect_err("post-restore target modification must abort before deleting target");
        assert!(matches!(err, MigratorError::SourceModifiedDuringCopy { .. }));

        // Target is preserved with the late write, junction restored, ledger still intact.
        assert!(is_valid_junction_to(&source, &target).unwrap());
        assert_eq!(
            fs::read(target.join("bin/late_target.dat")).unwrap(),
            b"written-during-restore-swap"
        );
        assert!(!append_path_suffix(&source, RESTORE_DIR_SUFFIX).exists());
        assert!(read_journal(&app_data).unwrap().is_none());
        assert_eq!(load_migrations(&app_data).unwrap().len(), 1);
    }
}
