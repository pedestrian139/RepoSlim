//! Thin Tauri IPC command handlers (`#[tauri::command]`) and DTO serialization.
//! Contains no core scanning or deletion business logic.

use crate::rules::{self, CleanRule};

/// Returns metadata for all built-in T1 cleaning rules.
#[tauri::command]
pub fn get_rules() -> Result<Vec<CleanRule>, String> {
    Ok(rules::default_rules().to_vec())
}

/// Frozen v0.5 Beta Tauri command handlers.
pub mod v05 {
    use std::collections::HashSet;
    use std::path::PathBuf;

    use tauri::Manager;

    use crate::audit::{self, AUDIT_LOG_FILENAME};
    use crate::cleaner::v05 as v05_cleaner;
    use crate::fs_browser;
    use crate::ignored::{self, IGNORED_PROJECTS_FILENAME};
    use crate::models::{
        AuditLogEntry, CleanReport, CleanRequest, DirBrowseResult, IgnoreProjectInput,
        IgnoredProjectEntry, ScanResult,
    };
    use crate::scanner::v05::{self as v05_scanner, ScanSessionState};

    /// Scans `path` and returns project-aggregated cleanable items while refreshing session state.
    #[tauri::command]
    pub async fn scan_workspace(
        path: String,
        app: tauri::AppHandle,
        state: tauri::State<'_, ScanSessionState>,
    ) -> Result<ScanResult, String> {
        let trimmed = path.trim().to_string();
        if trimmed.is_empty() {
            return Err("Scan workspace path cannot be empty.".to_string());
        }

        let target_path = if trimmed == "~"
            || trimmed.starts_with("~/")
            || trimmed.starts_with(r"~\")
        {
            fs_browser::resolve_user_path(&trimmed)?
        } else {
            PathBuf::from(&trimmed)
        };

        let ignored_path = app
            .path()
            .app_data_dir()
            .ok()
            .map(|dir| dir.join(IGNORED_PROJECTS_FILENAME));

        let (result, cached_targets) = tauri::async_runtime::spawn_blocking(move || {
            let ignored_keys = match ignored_path.as_deref() {
                Some(path) => match ignored::load_ignored_keys_from_file(path) {
                    Ok(keys) => keys,
                    Err(err) => {
                        eprintln!(
                            "[RepoSlim] warning: failed to load ignored projects, proceeding without ignore filter: {err}"
                        );
                        HashSet::new()
                    }
                },
                None => HashSet::new(),
            };
            v05_scanner::scan_workspace_with_cache_and_ignored(&target_path, &ignored_keys)
                .map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("Workspace scan task failed: {err}"))??;

        state.replace_all(cached_targets);
        Ok(result)
    }

    /// Re-verifies and cleans requested items with optional Rust release protection and audit logging.
    #[tauri::command]
    pub async fn clean_items(
        request: CleanRequest,
        app: tauri::AppHandle,
        state: tauri::State<'_, ScanSessionState>,
    ) -> Result<CleanReport, String> {
        let session = state.inner().clone();
        let audit_path = app
            .path()
            .app_data_dir()
            .ok()
            .map(|dir| dir.join(AUDIT_LOG_FILENAME));

        tauri::async_runtime::spawn_blocking(move || {
            v05_cleaner::clean_items_v05(&request, &session, audit_path.as_deref())
        })
        .await
        .map_err(|err| format!("Workspace clean task failed: {err}"))
    }

    /// Reads persisted cleanup audit logs from `<AppData>/audit_logs.json`.
    #[tauri::command]
    pub async fn get_audit_logs(
        limit: Option<usize>,
        app: tauri::AppHandle,
    ) -> Result<Vec<AuditLogEntry>, String> {
        let audit_path = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?
            .join(AUDIT_LOG_FILENAME);

        tauri::async_runtime::spawn_blocking(move || audit::read_audit_logs(&audit_path, limit))
            .await
            .map_err(|err| format!("Audit log read task failed: {err}"))?
    }

    /// Returns the runtime OS identifier (`"windows" | "macos" | "linux"`).
    #[tauri::command]
    pub fn get_runtime_os() -> String {
        match std::env::consts::OS {
            "windows" => "windows".to_string(),
            "macos" => "macos".to_string(),
            _ => "linux".to_string(),
        }
    }

    /// Lists direct subdirectories of `path` (or OS root locations when `path` is empty).
    #[tauri::command]
    pub async fn list_subdirectories(path: Option<String>) -> Result<DirBrowseResult, String> {
        tauri::async_runtime::spawn_blocking(move || {
            fs_browser::list_subdirectories(path.as_deref())
        })
        .await
        .map_err(|err| format!("Directory browse task failed: {err}"))?
    }

    /// Resolves `path` (with `~` expansion) to itself if it is an existing directory,
    /// otherwise walks up to the nearest existing ancestor directory.
    #[tauri::command]
    pub async fn resolve_existing_dir(path: Option<String>) -> Option<String> {
        tauri::async_runtime::spawn_blocking(move || {
            fs_browser::resolve_existing_dir(path.as_deref())
        })
        .await
        .ok()
        .flatten()
    }

    /// Opens `path` (or nearest ancestor / OS root) in the OS native file manager (Explorer / Finder / xdg-open).
    #[tauri::command]
    pub async fn open_in_file_manager(path: Option<String>) -> Result<(), String> {
        tauri::async_runtime::spawn_blocking(move || {
            fs_browser::open_in_file_manager(path.as_deref())
        })
        .await
        .map_err(|err| format!("Open file manager task failed: {err}"))?
    }

    /// Reads all permanently ignored projects from `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn get_ignored_projects(
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let ignored_path = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?
            .join(IGNORED_PROJECTS_FILENAME);

        tauri::async_runtime::spawn_blocking(move || ignored::load_ignored_from_file(&ignored_path))
            .await
            .map_err(|err| format!("Ignored projects read task failed: {err}"))?
    }

    /// Adds or updates permanently ignored projects in `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn ignore_projects(
        projects: Vec<IgnoreProjectInput>,
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let ignored_path = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?
            .join(IGNORED_PROJECTS_FILENAME);

        tauri::async_runtime::spawn_blocking(move || {
            ignored::add_ignored_to_file(&ignored_path, projects)
        })
        .await
        .map_err(|err| format!("Ignore projects task failed: {err}"))?
    }

    /// Removes ignored projects matching `paths` from `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn restore_ignored_projects(
        paths: Vec<String>,
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let ignored_path = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?
            .join(IGNORED_PROJECTS_FILENAME);

        tauri::async_runtime::spawn_blocking(move || {
            ignored::remove_ignored_from_file(&ignored_path, paths)
        })
        .await
        .map_err(|err| format!("Restore ignored projects task failed: {err}"))?
    }

    /// Ensures the application data directory exists and opens it in the OS native file manager.
    #[tauri::command]
    pub async fn open_app_data_dir(app: tauri::AppHandle) -> Result<(), String> {
        let app_data_dir = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?;

        tauri::async_runtime::spawn_blocking(move || {
            fs_browser::open_dir_ensuring_exists(&app_data_dir)
        })
        .await
        .map_err(|err| format!("Open AppData directory task failed: {err}"))?
    }

    /// Clears persisted cleanup audit logs in `<AppData>/audit_logs.json` to an empty array.
    #[tauri::command]
    pub async fn clear_audit_logs(app: tauri::AppHandle) -> Result<(), String> {
        let audit_path = app
            .path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))?
            .join(AUDIT_LOG_FILENAME);

        tauri::async_runtime::spawn_blocking(move || audit::clear_audit_logs_in_file(&audit_path))
            .await
            .map_err(|err| format!("Audit log clear task failed: {err}"))?
    }
}

/// Software migration (M2) Tauri IPC command handlers & real-time progress event emitter.
pub mod migrator_ipc {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    use serde::Deserialize;
    use tauri::{Emitter, Manager};

    use crate::migrator::elevated::{self, ElevatedAction, ElevatedJobResult};
    use crate::migrator::{
        self, CloseProcessReport, DriveInfo, JournalRecoveryReport, LockingProcess,
        MigrationCandidate, MigrationCategory, MigrationHealthEntry, MigrationHealthStatus,
        MigrationOptions, MigrationRecord, MigrationRequest, MigrationState, RestoreRequest,
    };
    use crate::rules::{is_symlink_or_reparse, to_fs_path};

    /// Real-time Tauri event channel emitted during forward migration and restore operations.
    pub const MIGRATION_PROGRESS_EVENT: &str = "migration://progress";

    /// IPC request DTO sent by the frontend for `run_directory_migration`.
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MigrationCommandRequest {
        pub app_name: String,
        pub source_path: String,
        pub target_path: String,
        #[serde(default)]
        pub requires_admin: bool,
        #[serde(default)]
        pub category: Option<MigrationCategory>,
    }

    fn resolve_app_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
        app.path()
            .app_data_dir()
            .map_err(|err| format!("Failed to resolve AppData directory: {err}"))
    }

    /// Lists all local fixed NTFS drives available as migration targets.
    #[tauri::command]
    pub async fn list_migration_drives() -> Result<Vec<DriveInfo>, String> {
        tauri::async_runtime::spawn_blocking(migrator::list_available_target_drives)
            .await
            .map_err(|err| format!("List migration drives task failed: {err}"))?
    }

    /// Scans common user-facing migration targets (Social apps, `%LOCALAPPDATA%\Programs`, Steam/Epic).
    #[tauri::command]
    pub async fn scan_common_migration_targets(
        app: tauri::AppHandle,
    ) -> Result<Vec<MigrationCandidate>, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        tauri::async_runtime::spawn_blocking(move || {
            migrator::scan_common_migration_targets(&app_data_dir)
        })
        .await
        .map_err(|err| format!("Common migration scan task failed: {err}"))?
    }

    /// Scans advanced migration targets (developer C-drive caches + Win32 Uninstall registry).
    #[tauri::command]
    pub async fn scan_advanced_migration_targets(
        app: tauri::AppHandle,
    ) -> Result<Vec<MigrationCandidate>, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        tauri::async_runtime::spawn_blocking(move || {
            migrator::scan_advanced_migration_targets(&app_data_dir)
        })
        .await
        .map_err(|err| format!("Advanced migration scan task failed: {err}"))?
    }

    /// Audits an arbitrary user-selected local directory for migration eligibility and size.
    #[tauri::command]
    pub async fn inspect_custom_migration_target(
        path: String,
        app: tauri::AppHandle,
    ) -> Result<MigrationCandidate, String> {
        let trimmed = path.trim().to_string();
        if trimmed.is_empty() {
            return Err("请选择有效的本地目录".to_string());
        }
        let app_data_dir = resolve_app_data_dir(&app)?;
        tauri::async_runtime::spawn_blocking(move || {
            migrator::inspect_custom_migration_target(&PathBuf::from(trimmed), &app_data_dir)
        })
        .await
        .map_err(|err| format!("Custom migration inspect task failed: {err}"))?
    }

    /// Probes processes holding open handles inside `source_path` via Windows Restart Manager.
    #[tauri::command]
    pub async fn check_migration_locks(
        source_path: String,
    ) -> Result<Vec<LockingProcess>, String> {
        let trimmed = source_path.trim().to_string();
        if trimmed.is_empty() {
            return Err("源目录路径不能为空".to_string());
        }
        tauri::async_runtime::spawn_blocking(move || {
            migrator::detect_locking_processes(&PathBuf::from(trimmed))
        })
        .await
        .map_err(|err| format!("Process lock detection task failed: {err}"))?
    }

    /// Closes allowed locking processes in two stages (`force == false` graceful `WM_CLOSE`,
    /// `force == true` explicitly confirmed `TerminateProcess`).
    #[tauri::command]
    pub async fn close_migration_locks(
        pids: Vec<u32>,
        force: bool,
    ) -> Result<CloseProcessReport, String> {
        tauri::async_runtime::spawn_blocking(move || migrator::close_locking_processes(pids, force))
            .await
            .map_err(|err| format!("Process close task failed: {err}"))?
    }

    /// Executes a transactional cross-volume directory migration, emitting `migration://progress`.
    /// Automatically routes `Program Files` / admin-required targets to an on-demand elevated worker.
    #[tauri::command]
    pub async fn run_directory_migration(
        req: MigrationCommandRequest,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<MigrationRecord, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        let cancel_flag = state.cancel_flag.clone();
        let run_mutex = state.run_mutex.clone();
        let elevated_cancel_slot = state.active_elevated_cancel_flag.clone();
        let app_handle = app.clone();

        tauri::async_runtime::spawn_blocking(move || {
            let _run_guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;
            cancel_flag.store(false, Ordering::SeqCst);

            let source_path = PathBuf::from(req.source_path.trim());
            let target_path = PathBuf::from(req.target_path.trim());
            let needs_admin = req.requires_admin || elevated::path_requires_admin(&source_path);
            let harden_acl = elevated::is_program_files_path(&source_path);

            if needs_admin && !elevated::is_current_process_elevated() {
                let result = elevated::run_elevated_job(
                    &app_data_dir,
                    ElevatedAction::Migrate {
                        source_path: req.source_path.trim().to_string(),
                        target_path: req.target_path.trim().to_string(),
                        name: req.app_name,
                        category: req.category,
                        harden_acl,
                    },
                    &elevated_cancel_slot,
                    |progress| {
                        let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &progress);
                    },
                )
                .map_err(|err| err.to_string())?;

                return match result {
                    ElevatedJobResult::Migrated { mut record } => {
                        record.requires_admin = true;
                        migrator::journal::upsert_migration_record(&app_data_dir, record.clone())
                            .map_err(|err| err.to_string())?;
                        migrator::journal::remove_journal(&app_data_dir)
                            .map_err(|err| err.to_string())?;
                        Ok(record)
                    }
                    _ => Err("提权 Worker 返回了意外的迁移结果类型".to_string()),
                };
            }

            let internal_req = MigrationRequest {
                app_name: req.app_name,
                source_path,
                target_path,
                app_data_dir,
                requires_admin: needs_admin,
                options: MigrationOptions {
                    harden_program_files_acl: harden_acl && elevated::is_current_process_elevated(),
                    ..MigrationOptions::default()
                },
            };

            migrator::migrate_directory(&internal_req, &cancel_flag, |progress| {
                let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &progress);
            })
            .map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("Directory migration task failed: {err}"))?
    }

    /// Signals the active migration or restore transaction to cancel safely at the next checkpoint.
    #[tauri::command]
    pub fn cancel_active_migration(state: tauri::State<'_, MigrationState>) -> Result<(), String> {
        state.trigger_cancel();
        Ok(())
    }

    /// Lists all persisted migration records along with live junction & target health status.
    #[tauri::command]
    pub async fn list_migrated_records(
        app: tauri::AppHandle,
    ) -> Result<Vec<MigrationHealthEntry>, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        tauri::async_runtime::spawn_blocking(move || {
            migrator::inspect_migration_health(&app_data_dir).map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("List migrated records task failed: {err}"))?
    }

    /// Restores a previously migrated record losslessly back to its original path, emitting
    /// `migration://progress`. Automatically elevates when the record requires administrator rights.
    #[tauri::command]
    pub async fn restore_migrated_record(
        record_id: String,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<(), String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        let cancel_flag = state.cancel_flag.clone();
        let run_mutex = state.run_mutex.clone();
        let elevated_cancel_slot = state.active_elevated_cancel_flag.clone();
        let app_handle = app.clone();

        tauri::async_runtime::spawn_blocking(move || {
            let _run_guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;
            cancel_flag.store(false, Ordering::SeqCst);

            let records =
                migrator::load_migrations(&app_data_dir).map_err(|err| err.to_string())?;
            let record = records
                .into_iter()
                .find(|r| r.id == record_id)
                .ok_or_else(|| format!("migration record not found: {record_id}"))?;

            let needs_admin = record.requires_admin
                || elevated::path_requires_admin(Path::new(&record.source_path));

            if needs_admin && !elevated::is_current_process_elevated() {
                let result = elevated::run_elevated_job(
                    &app_data_dir,
                    ElevatedAction::Restore { record },
                    &elevated_cancel_slot,
                    |progress| {
                        let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &progress);
                    },
                )
                .map_err(|err| err.to_string())?;

                return match result {
                    ElevatedJobResult::Restored { report } => {
                        let _ = migrator::journal::remove_migration_record(
                            &app_data_dir,
                            &report.record.id,
                        )
                        .map_err(|err| err.to_string())?;
                        migrator::journal::remove_journal(&app_data_dir)
                            .map_err(|err| err.to_string())?;
                        Ok(())
                    }
                    _ => Err("提权 Worker 返回了意外的回迁结果类型".to_string()),
                };
            }

            let restore_req = RestoreRequest {
                record_id,
                app_data_dir,
                options: MigrationOptions::default(),
            };

            migrator::restore_migrated_dir(&restore_req, &cancel_flag, |progress| {
                let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &progress);
            })
            .map(|_report| ())
            .map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("Restore migrated record task failed: {err}"))?
    }

    /// Removes an unhealthy/orphan migration ledger entry and optionally unlinks its dangling junction.
    /// Automatically elevates when unlinking a dangling junction inside a protected system directory.
    #[tauri::command]
    pub async fn remove_orphan_migration_record(
        record_id: String,
        remove_dangling_junction: bool,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<(), String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        let run_mutex = state.run_mutex.clone();
        let elevated_cancel_slot = state.active_elevated_cancel_flag.clone();

        tauri::async_runtime::spawn_blocking(move || {
            let _run_guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;

            if remove_dangling_junction && !elevated::is_current_process_elevated() {
                if let Some(existing) =
                    migrator::read_journal(&app_data_dir).map_err(|err| err.to_string())?
                {
                    return Err(format!(
                        "incomplete migration journal found (tx_id={}); run crash recovery first",
                        existing.tx_id
                    ));
                }

                let health_items = migrator::inspect_migration_health(&app_data_dir)
                    .map_err(|err| err.to_string())?;
                if let Some(entry) = health_items.into_iter().find(|i| i.record.id == record_id) {
                    if entry.status == MigrationHealthStatus::Healthy {
                        return Err(
                            "该迁移记录状态正常，请使用「一键还原」而非清理孤儿记录".to_string(),
                        );
                    }
                    let src = PathBuf::from(&entry.record.source_path);
                    let needs_admin =
                        entry.record.requires_admin || elevated::path_requires_admin(&src);
                    let has_reparse = fs::symlink_metadata(to_fs_path(&src))
                        .map(|m| is_symlink_or_reparse(&m))
                        .unwrap_or(false);

                    if needs_admin && has_reparse {
                        let result = elevated::run_elevated_job(
                            &app_data_dir,
                            ElevatedAction::RemoveDanglingJunction {
                                source_path: entry.record.source_path,
                            },
                            &elevated_cancel_slot,
                            |_| {},
                        )
                        .map_err(|err| err.to_string())?;

                        return match result {
                            ElevatedJobResult::RemovedDanglingJunction => {
                                let _ = migrator::journal::remove_migration_record(
                                    &app_data_dir,
                                    &record_id,
                                )
                                .map_err(|err| err.to_string())?;
                                Ok(())
                            }
                            _ => Err("提权 Worker 返回了意外的悬空联接清理结果".to_string()),
                        };
                    }
                }
            }

            migrator::remove_orphan_migration_record(
                &app_data_dir,
                &record_id,
                remove_dangling_junction,
            )
            .map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("Remove orphan migration record task failed: {err}"))?
    }

    /// Checks `<AppData>/migration_journal.json` on startup and recovers any crashed transaction.
    /// For admin-required journals when running non-elevated, defers recovery and sets
    /// `needs_admin_recovery = true` so the UI can prompt the user for on-demand UAC recovery.
    #[tauri::command]
    pub async fn check_and_recover_migration_journal(
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<Option<JournalRecoveryReport>, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        let run_mutex = state.run_mutex.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let Ok(_run_guard) = run_mutex.try_lock() else {
                return Ok(None);
            };
            migrator::recover_incomplete_journal(&app_data_dir).map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| format!("Journal recovery task failed: {err}"))?
    }

    /// Launches a one-shot elevated worker to recover an incomplete admin-protected WAL journal
    /// and synchronizes `migrations.json` in the standard-privilege main process on success.
    #[tauri::command]
    pub async fn recover_admin_migration_journal(
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<JournalRecoveryReport, String> {
        let app_data_dir = resolve_app_data_dir(&app)?;
        let run_mutex = state.run_mutex.clone();
        let elevated_cancel_slot = state.active_elevated_cancel_flag.clone();

        tauri::async_runtime::spawn_blocking(move || {
            let _run_guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;

            if elevated::is_current_process_elevated() {
                return migrator::recover_incomplete_journal(&app_data_dir)
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| "未检测到待恢复的迁移事务日志".to_string());
            }

            let result = elevated::run_elevated_job(
                &app_data_dir,
                ElevatedAction::RecoverJournal,
                &elevated_cancel_slot,
                |_| {},
            )
            .map_err(|err| err.to_string())?;

            match result {
                ElevatedJobResult::RecoveredJournal {
                    report,
                    completed_record,
                    removed_record_id,
                } => {
                    if let Some(rec) = completed_record {
                        migrator::journal::upsert_migration_record(&app_data_dir, rec)
                            .map_err(|err| err.to_string())?;
                    }
                    if let Some(rec_id) = removed_record_id {
                        let _ = migrator::journal::remove_migration_record(&app_data_dir, &rec_id)
                            .map_err(|err| err.to_string())?;
                    }
                    if report.is_some() {
                        migrator::journal::remove_journal(&app_data_dir)
                            .map_err(|err| err.to_string())?;
                    }
                    report.ok_or_else(|| "未检测到待恢复的管理员迁移事务日志".to_string())
                }
                _ => Err("提权 Worker 返回了意外的日志恢复结果类型".to_string()),
            }
        })
        .await
        .map_err(|err| format!("Admin journal recovery task failed: {err}"))?
    }
}

/// Windows-only beginner basic cleanup ("一键清理") Tauri command handlers.
pub mod sys_cleaner_ipc {
    use crate::sys_cleaner::{
        self, BasicCleanupRunResult, BasicCleanupScanResult, FixedDrivesInfo,
    };

    /// Lists local fixed drives (`DRIVE_FIXED`) on Windows and resolves the default drive.
    #[tauri::command]
    pub async fn list_fixed_drives() -> Result<FixedDrivesInfo, String> {
        tauri::async_runtime::spawn_blocking(sys_cleaner::list_fixed_drives)
            .await
            .map_err(|err| format!("Fixed drives query task failed: {err}"))?
    }

    /// Scans the five basic cleanup categories for `drive` (e.g. `C:\`).
    #[tauri::command]
    pub async fn scan_basic_cleanup(drive: String) -> Result<BasicCleanupScanResult, String> {
        tauri::async_runtime::spawn_blocking(move || sys_cleaner::scan_basic_cleanup(drive))
            .await
            .map_err(|err| format!("Basic cleanup scan task failed: {err}"))?
    }

    /// Runs basic cleanup for selected category IDs belonging to `drive`.
    #[tauri::command]
    pub async fn run_basic_cleanup(
        drive: String,
        item_ids: Vec<String>,
    ) -> Result<BasicCleanupRunResult, String> {
        tauri::async_runtime::spawn_blocking(move || {
            sys_cleaner::run_basic_cleanup(drive, item_ids)
        })
        .await
        .map_err(|err| format!("Basic cleanup run task failed: {err}"))?
    }
}

/// Windows-only no-UAC memory release ("内存释放") Tauri command handlers.
pub mod memory_cleaner_ipc {
    use crate::memory_cleaner::{self, MemorySnapshot, MemoryTrimResult};

    /// Reads current physical memory usage and estimated system cache size.
    #[tauri::command]
    pub async fn get_memory_snapshot() -> Result<MemorySnapshot, String> {
        tauri::async_runtime::spawn_blocking(memory_cleaner::get_memory_snapshot)
            .await
            .map_err(|err| format!("Memory snapshot task failed: {err}"))?
    }

    /// Trims working sets of eligible background processes while skipping protected targets.
    #[tauri::command]
    pub async fn trim_memory(
        protected_processes: Vec<String>,
        app: tauri::AppHandle,
    ) -> Result<MemoryTrimResult, String> {
        tauri::async_runtime::spawn_blocking(move || {
            memory_cleaner::trim_memory(protected_processes, &app)
        })
        .await
        .map_err(|err| format!("Memory trim task failed: {err}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_rules_returns_builtin_t1_rules_with_camel_case_json() {
        let rules = get_rules().expect("get_rules should succeed");
        assert!(!rules.is_empty());

        let json = serde_json::to_value(&rules).unwrap();
        let first = &json[0];
        assert_eq!(first["id"], "node-modules");
        assert_eq!(first["ecosystem"], "node");
        assert_eq!(first["targetDir"], "node_modules");
        assert_eq!(first["anchors"][0]["kind"], "siblingFile");
        assert_eq!(first["anchors"][0]["value"], "package.json");
    }
}
