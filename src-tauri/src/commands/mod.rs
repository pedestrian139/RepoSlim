//! Thin Tauri IPC command handlers (`#[tauri::command]`) and DTO serialization.
//! Contains no core scanning or deletion business logic.

use std::path::PathBuf;
use tauri::Manager;

use crate::rules::{self, CleanRule};

async fn spawn_cmd<T, F>(label: &'static str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|err| format!("{label} failed: {err}"))?
}

fn app_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map_err(|err| format!("Failed to resolve AppData directory: {err}"))
}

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

    use super::{app_data_dir, spawn_cmd};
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
        let target_path =
            if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with(r"~\") {
                fs_browser::resolve_user_path(&trimmed)?
            } else {
                PathBuf::from(&trimmed)
            };
        let ignored_path = app
            .path()
            .app_data_dir()
            .ok()
            .map(|d| d.join(IGNORED_PROJECTS_FILENAME));

        let (result, cached) = spawn_cmd("Workspace scan task", move || {
            let ignored_keys = ignored_path
                .as_deref()
                .and_then(|p| {
                    ignored::load_ignored_keys_from_file(p)
                        .map_err(|err| {
                            eprintln!("[RepoSlim] warning: failed to load ignored projects: {err}");
                        })
                        .ok()
                })
                .unwrap_or_else(HashSet::new);
            v05_scanner::scan_workspace_with_cache_and_ignored(&target_path, &ignored_keys)
                .map_err(|err| err.to_string())
        })
        .await?;

        state.replace_all(cached);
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
            .map(|d| d.join(AUDIT_LOG_FILENAME));
        spawn_cmd("Workspace clean task", move || {
            Ok(v05_cleaner::clean_items_v05(
                &request,
                &session,
                audit_path.as_deref(),
            ))
        })
        .await
    }

    /// Reads persisted cleanup audit logs from `<AppData>/audit_logs.json`.
    #[tauri::command]
    pub async fn get_audit_logs(
        limit: Option<usize>,
        app: tauri::AppHandle,
    ) -> Result<Vec<AuditLogEntry>, String> {
        let p = app_data_dir(&app)?.join(AUDIT_LOG_FILENAME);
        spawn_cmd("Audit log read task", move || {
            audit::read_audit_logs(&p, limit)
        })
        .await
    }

    /// Clears persisted cleanup audit logs in `<AppData>/audit_logs.json`.
    #[tauri::command]
    pub async fn clear_audit_logs(app: tauri::AppHandle) -> Result<(), String> {
        let p = app_data_dir(&app)?.join(AUDIT_LOG_FILENAME);
        spawn_cmd("Audit log clear task", move || {
            audit::clear_audit_logs_in_file(&p)
        })
        .await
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
        spawn_cmd("Directory browse task", move || {
            fs_browser::list_subdirectories(path.as_deref())
        })
        .await
    }

    /// Resolves `path` (with `~` expansion) to itself or the nearest existing ancestor directory.
    #[tauri::command]
    pub async fn resolve_existing_dir(path: Option<String>) -> Option<String> {
        tauri::async_runtime::spawn_blocking(move || {
            fs_browser::resolve_existing_dir(path.as_deref())
        })
        .await
        .ok()
        .flatten()
    }

    /// Opens `path` (or nearest ancestor / OS root) in the native file manager.
    #[tauri::command]
    pub async fn open_in_file_manager(path: Option<String>) -> Result<(), String> {
        spawn_cmd("Open file manager task", move || {
            fs_browser::open_in_file_manager(path.as_deref())
        })
        .await
    }

    /// Reads all permanently ignored projects from `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn get_ignored_projects(
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let p = app_data_dir(&app)?.join(IGNORED_PROJECTS_FILENAME);
        spawn_cmd("Ignored projects read task", move || {
            ignored::load_ignored_from_file(&p)
        })
        .await
    }

    /// Adds or updates permanently ignored projects in `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn ignore_projects(
        projects: Vec<IgnoreProjectInput>,
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let p = app_data_dir(&app)?.join(IGNORED_PROJECTS_FILENAME);
        spawn_cmd("Ignore projects task", move || {
            ignored::add_ignored_to_file(&p, projects)
        })
        .await
    }

    /// Removes ignored projects matching `paths` from `<AppData>/ignored_projects.json`.
    #[tauri::command]
    pub async fn restore_ignored_projects(
        paths: Vec<String>,
        app: tauri::AppHandle,
    ) -> Result<Vec<IgnoredProjectEntry>, String> {
        let p = app_data_dir(&app)?.join(IGNORED_PROJECTS_FILENAME);
        spawn_cmd("Restore ignored projects task", move || {
            ignored::remove_ignored_from_file(&p, paths)
        })
        .await
    }

    /// Ensures the application data directory exists and opens it in the native file manager.
    #[tauri::command]
    pub async fn open_app_data_dir(app: tauri::AppHandle) -> Result<(), String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("Open AppData directory task", move || {
            fs_browser::open_dir_ensuring_exists(&dir)
        })
        .await
    }
}

/// Software migration (M2) Tauri IPC command handlers & real-time progress event emitter.
pub mod migrator_ipc {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    use serde::Deserialize;
    use tauri::Emitter;

    use super::{app_data_dir, spawn_cmd};
    use crate::migrator::elevated::{self, ElevatedAction, ElevatedJobResult};
    use crate::migrator::{
        self, CloseProcessReport, DriveInfo, JournalRecoveryReport, LockingProcess,
        MigrationCandidate, MigrationCategory, MigrationHealthEntry, MigrationHealthStatus,
        MigrationOptions, MigrationRecord, MigrationRequest, MigrationState, RestoreRequest,
    };
    use crate::rules::{is_symlink_or_reparse, to_fs_path};

    /// Real-time Tauri event channel emitted during migration and restore operations.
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
        pub allow_high_risk: bool,
        #[serde(default)]
        pub category: Option<MigrationCategory>,
    }

    /// Lists all local fixed NTFS drives available as migration targets.
    #[tauri::command]
    pub async fn list_migration_drives() -> Result<Vec<DriveInfo>, String> {
        spawn_cmd(
            "List migration drives task",
            migrator::list_available_target_drives,
        )
        .await
    }

    /// Scans common user-facing migration targets (social apps, `%LOCALAPPDATA%\Programs`, Steam/Epic).
    #[tauri::command]
    pub async fn scan_common_migration_targets(
        app: tauri::AppHandle,
    ) -> Result<Vec<MigrationCandidate>, String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("Common migration scan task", move || {
            migrator::scan_common_migration_targets(&dir)
        })
        .await
    }

    /// Scans advanced migration targets (developer caches + Win32 Uninstall registry).
    #[tauri::command]
    pub async fn scan_advanced_migration_targets(
        app: tauri::AppHandle,
    ) -> Result<Vec<MigrationCandidate>, String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("Advanced migration scan task", move || {
            migrator::scan_advanced_migration_targets(&dir)
        })
        .await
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
        let dir = app_data_dir(&app)?;
        spawn_cmd("Custom migration inspect task", move || {
            migrator::inspect_custom_migration_target(&PathBuf::from(trimmed), &dir)
        })
        .await
    }

    /// Probes processes holding open handles inside `source_path` via Windows Restart Manager.
    #[tauri::command]
    pub async fn check_migration_locks(source_path: String) -> Result<Vec<LockingProcess>, String> {
        let trimmed = source_path.trim().to_string();
        if trimmed.is_empty() {
            return Err("源目录路径不能为空".to_string());
        }
        spawn_cmd("Process lock detection task", move || {
            migrator::detect_locking_processes(&PathBuf::from(trimmed))
        })
        .await
    }

    /// Closes allowed locking processes (`force == false` graceful `WM_CLOSE`, `true` terminate).
    #[tauri::command]
    pub async fn close_migration_locks(
        pids: Vec<u32>,
        force: bool,
    ) -> Result<CloseProcessReport, String> {
        spawn_cmd("Process close task", move || {
            migrator::close_locking_processes(pids, force)
        })
        .await
    }

    /// Executes a transactional cross-volume directory migration, auto-elevating when required.
    #[tauri::command]
    pub async fn run_directory_migration(
        req: MigrationCommandRequest,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
        disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
    ) -> Result<MigrationRecord, String> {
        let dir = app_data_dir(&app)?;
        let (cancel_flag, run_mutex, elevated_slot) = (
            state.cancel_flag.clone(),
            state.run_mutex.clone(),
            state.active_elevated_cancel_flag.clone(),
        );
        let disk_gate_handle = disk_gate.inner().clone();
        let app_handle = app.clone();

        spawn_cmd("Directory migration task", move || {
            let _guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;
            cancel_flag.store(false, Ordering::SeqCst);

            let source_path = PathBuf::from(req.source_path.trim());
            let target_path = PathBuf::from(req.target_path.trim());
            let gate_keys = crate::disk_gate::resolve_keys_for_paths(&[
                source_path.as_path(),
                target_path.as_path(),
            ]);
            let _disk_gate_guard = disk_gate_handle
                .try_acquire(
                    gate_keys,
                    crate::disk_gate::DiskTaskKind::Migration,
                    req.app_name.clone(),
                )
                .map_err(|e| e.to_string())?;
            let needs_admin = req.requires_admin || elevated::path_requires_admin(&source_path);
            let harden_acl = elevated::is_program_files_path(&source_path);
            let app_name = req.app_name;
            let raw_source = req.source_path.trim().to_string();
            let raw_target = req.target_path.trim().to_string();

            let run_elevated = || -> Result<MigrationRecord, String> {
                // Fast pre-elevation hard-invariant and high-risk gate (avoids pointless UAC prompts).
                if migrator::preflight::is_protected_system_path(&source_path)
                    || migrator::preflight::is_common_container_path(&source_path)
                    || migrator::preflight::is_protected_system_path(&target_path)
                    || migrator::preflight::is_common_container_path(&target_path)
                {
                    return Err("目标或源路径命中系统硬保护红线，禁止迁移".to_string());
                }
                if migrator::preflight::has_reparse_ancestor(&source_path)
                    || migrator::preflight::has_reparse_ancestor(&target_path)
                {
                    return Err("源路径或目标路径祖先目录包含符号链接或联接点，禁止迁移".to_string());
                }
                if !req.allow_high_risk {
                    #[cfg(windows)]
                    let has_service = migrator::scanner::has_service_binary_inside(
                        &source_path,
                        &migrator::scanner::read_windows_service_image_paths_for_preflight(),
                    );
                    #[cfg(not(windows))]
                    let has_service = false;
                    let (risk_level, risk_reason) = migrator::scanner::classify_migration_risk(
                        &app_name,
                        None,
                        &source_path,
                        has_service,
                        false,
                    );
                    if risk_level == migrator::MigrationRiskLevel::HighRisk {
                        let detail = risk_reason
                            .unwrap_or_else(|| "检测到高风险软件/驱动/运行库组件".to_string());
                        return Err(format!(
                            "HIGH_RISK_CONFIRMATION_REQUIRED: {detail}，请先勾选高风险免责声明确认强制迁移"
                        ));
                    }
                }

                let result = elevated::run_elevated_job(
                    &dir,
                    ElevatedAction::Migrate {
                        source_path: raw_source.clone(),
                        target_path: raw_target.clone(),
                        name: app_name.clone(),
                        category: req.category,
                        harden_acl,
                        allow_high_risk: req.allow_high_risk,
                    },
                    &elevated_slot,
                    |p| {
                        let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &p);
                    },
                )
                .map_err(|e| e.to_string())?;

                match result {
                    ElevatedJobResult::Migrated { mut record } => {
                        record.requires_admin = true;
                        migrator::journal::upsert_migration_record(&dir, record.clone())
                            .map_err(|e| e.to_string())?;
                        migrator::journal::remove_journal(&dir).map_err(|e| e.to_string())?;
                        Ok(record)
                    }
                    _ => Err("提权 Worker 返回了意外的迁移结果类型".to_string()),
                }
            };

            if needs_admin && !elevated::is_current_process_elevated() {
                return run_elevated();
            }

            let res = migrator::migrate_directory(
                &MigrationRequest {
                    app_name: app_name.clone(),
                    source_path: source_path.clone(),
                    target_path: target_path.clone(),
                    app_data_dir: dir.clone(),
                    requires_admin: needs_admin,
                    allow_high_risk: req.allow_high_risk,
                    options: MigrationOptions {
                        harden_program_files_acl: harden_acl
                            && elevated::is_current_process_elevated(),
                        ..MigrationOptions::default()
                    },
                },
                &cancel_flag,
                |p| {
                    let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &p);
                },
            );

            match res {
                Ok(record) => Ok(record),
                Err(migrator::MigratorError::PreflightFailed(report))
                    if cfg!(windows)
                        && !elevated::is_current_process_elevated()
                        && report.needs_elevation
                        && report.issues.is_empty() =>
                {
                    run_elevated()
                }
                Err(err) => Err(err.to_string()),
            }
        })
        .await
    }

    /// Signals the active migration or restore transaction to cancel at the next checkpoint.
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
        let dir = app_data_dir(&app)?;
        spawn_cmd("List migrated records task", move || {
            migrator::inspect_migration_health(&dir).map_err(|e| e.to_string())
        })
        .await
    }

    /// Strictly read-only audit of `migrations.json` NTFS Junction dependencies for a physical
    /// disk index or explicit set of drive letters.
    #[tauri::command]
    pub async fn audit_migration_drive_dependencies(
        physical_disk_index: Option<u32>,
        drive_letters: Option<Vec<String>>,
        app: tauri::AppHandle,
    ) -> Result<migrator::journal::MigrationDriveAuditReport, String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("Audit migration drive dependencies", move || {
            if let Some(letters) = drive_letters {
                migrator::journal::audit_migrations_file_for_drives(
                    &dir,
                    &letters,
                    physical_disk_index,
                )
                .map_err(|e| e.to_string())
            } else if let Some(idx) = physical_disk_index {
                migrator::journal::audit_migrations_for_physical_disk(&dir, idx)
                    .map_err(|e| e.to_string())
            } else {
                Err("请至少指定 physicalDiskIndex 或 driveLetters 之一".to_string())
            }
        })
        .await
    }

    /// Restores a previously migrated record losslessly back to its original path.
    #[tauri::command]
    pub async fn restore_migrated_record(
        record_id: String,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
        disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
    ) -> Result<(), String> {
        let dir = app_data_dir(&app)?;
        let (cancel_flag, run_mutex, elevated_slot) = (
            state.cancel_flag.clone(),
            state.run_mutex.clone(),
            state.active_elevated_cancel_flag.clone(),
        );
        let disk_gate_handle = disk_gate.inner().clone();
        let app_handle = app.clone();

        spawn_cmd("Restore migrated record task", move || {
            let _guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;
            cancel_flag.store(false, Ordering::SeqCst);

            let record = migrator::load_migrations(&dir)
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|r| r.id == record_id)
                .ok_or_else(|| format!("migration record not found: {record_id}"))?;
            let gate_keys = crate::disk_gate::resolve_keys_for_paths(&[
                Path::new(&record.source_path),
                Path::new(&record.target_path),
            ]);
            let _disk_gate_guard = disk_gate_handle
                .try_acquire(
                    gate_keys,
                    crate::disk_gate::DiskTaskKind::MigrationRestore,
                    record.app_name.clone(),
                )
                .map_err(|e| e.to_string())?;
            let needs_admin = record.requires_admin
                || elevated::path_requires_admin(Path::new(&record.source_path));

            if needs_admin && !elevated::is_current_process_elevated() {
                let result = elevated::run_elevated_job(
                    &dir,
                    ElevatedAction::Restore { record },
                    &elevated_slot,
                    |p| {
                        let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &p);
                    },
                )
                .map_err(|e| e.to_string())?;

                return match result {
                    ElevatedJobResult::Restored { report } => {
                        let _ = migrator::journal::remove_migration_record(&dir, &report.record.id)
                            .map_err(|e| e.to_string())?;
                        migrator::journal::remove_journal(&dir).map_err(|e| e.to_string())?;
                        Ok(())
                    }
                    _ => Err("提权 Worker 返回了意外的回迁结果类型".to_string()),
                };
            }

            migrator::restore_migrated_dir(
                &RestoreRequest {
                    record_id,
                    app_data_dir: dir,
                    options: MigrationOptions::default(),
                },
                &cancel_flag,
                |p| {
                    let _ = app_handle.emit(MIGRATION_PROGRESS_EVENT, &p);
                },
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        })
        .await
    }

    /// Removes an orphan migration record and optionally unlinks its dangling junction.
    #[tauri::command]
    pub async fn remove_orphan_migration_record(
        record_id: String,
        remove_dangling_junction: bool,
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<(), String> {
        let dir = app_data_dir(&app)?;
        let (run_mutex, elevated_slot) = (
            state.run_mutex.clone(),
            state.active_elevated_cancel_flag.clone(),
        );

        spawn_cmd("Remove orphan migration record task", move || {
            let _guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;

            if remove_dangling_junction && !elevated::is_current_process_elevated() {
                if let Some(existing) = migrator::read_journal(&dir).map_err(|e| e.to_string())? {
                    return Err(format!(
                        "incomplete migration journal found (tx_id={}); run crash recovery first",
                        existing.tx_id
                    ));
                }
                if let Some(entry) = migrator::inspect_migration_health(&dir)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|i| i.record.id == record_id)
                {
                    if entry.status == MigrationHealthStatus::Healthy {
                        return Err(
                            "该迁移记录状态正常，请使用「一键还原」而非清理孤儿记录".to_string()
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
                            &dir,
                            ElevatedAction::RemoveDanglingJunction {
                                source_path: entry.record.source_path,
                            },
                            &elevated_slot,
                            |_| {},
                        )
                        .map_err(|e| e.to_string())?;

                        return match result {
                            ElevatedJobResult::RemovedDanglingJunction => {
                                let _ =
                                    migrator::journal::remove_migration_record(&dir, &record_id)
                                        .map_err(|e| e.to_string())?;
                                Ok(())
                            }
                            _ => Err("提权 Worker 返回了意外的悬空联接清理结果".to_string()),
                        };
                    }
                }
            }

            migrator::remove_orphan_migration_record(&dir, &record_id, remove_dangling_junction)
                .map_err(|e| e.to_string())
        })
        .await
    }

    /// Checks `<AppData>/migration_journal.json` on startup and recovers any crashed transaction.
    #[tauri::command]
    pub async fn check_and_recover_migration_journal(
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<Option<JournalRecoveryReport>, String> {
        let dir = app_data_dir(&app)?;
        let run_mutex = state.run_mutex.clone();
        spawn_cmd("Journal recovery task", move || {
            let Ok(_guard) = run_mutex.try_lock() else {
                return Ok(None);
            };
            migrator::recover_incomplete_journal(&dir).map_err(|e| e.to_string())
        })
        .await
    }

    /// Launches a one-shot elevated worker to recover an admin-protected WAL journal.
    #[tauri::command]
    pub async fn recover_admin_migration_journal(
        app: tauri::AppHandle,
        state: tauri::State<'_, MigrationState>,
    ) -> Result<JournalRecoveryReport, String> {
        let dir = app_data_dir(&app)?;
        let (run_mutex, elevated_slot) = (
            state.run_mutex.clone(),
            state.active_elevated_cancel_flag.clone(),
        );
        spawn_cmd("Admin journal recovery task", move || {
            let _guard = run_mutex
                .try_lock()
                .map_err(|_| "已有正在进行的搬家或还原任务，请等待其完成".to_string())?;
            if elevated::is_current_process_elevated() {
                return migrator::recover_incomplete_journal(&dir)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "未检测到待恢复的迁移事务日志".to_string());
            }
            match elevated::run_elevated_job(
                &dir,
                ElevatedAction::RecoverJournal,
                &elevated_slot,
                |_| {},
            )
            .map_err(|e| e.to_string())?
            {
                ElevatedJobResult::RecoveredJournal {
                    report,
                    completed_record,
                    removed_record_id,
                } => {
                    if let Some(rec) = completed_record {
                        migrator::journal::upsert_migration_record(&dir, rec)
                            .map_err(|e| e.to_string())?;
                    }
                    if let Some(rec_id) = removed_record_id {
                        let _ = migrator::journal::remove_migration_record(&dir, &rec_id)
                            .map_err(|e| e.to_string())?;
                    }
                    if report.is_some() {
                        migrator::journal::remove_journal(&dir).map_err(|e| e.to_string())?;
                    }
                    report.ok_or_else(|| "未检测到待恢复的管理员迁移事务日志".to_string())
                }
                _ => Err("提权 Worker 返回了意外的日志恢复结果类型".to_string()),
            }
        })
        .await
    }
}

/// Windows-only beginner basic cleanup ("一键清理") Tauri command handlers.
pub mod sys_cleaner_ipc {
    use super::spawn_cmd;
    use crate::sys_cleaner::{
        self, BasicCleanupRunResult, BasicCleanupScanResult, FixedDrivesInfo,
    };

    /// Lists local fixed drives (`DRIVE_FIXED`) on Windows and resolves the default drive.
    #[tauri::command]
    pub async fn list_fixed_drives() -> Result<FixedDrivesInfo, String> {
        spawn_cmd("Fixed drives query task", sys_cleaner::list_fixed_drives).await
    }

    /// Scans all five basic cleanup categories across the machine in a single pass.
    #[tauri::command]
    pub async fn scan_basic_cleanup() -> Result<BasicCleanupScanResult, String> {
        spawn_cmd("Basic cleanup scan task", sys_cleaner::scan_basic_cleanup).await
    }

    /// Runs basic cleanup for selected category IDs and optional single-drive recycle bin target.
    #[tauri::command]
    pub async fn run_basic_cleanup(
        item_ids: Vec<String>,
        recycle_bin_drive: Option<String>,
    ) -> Result<BasicCleanupRunResult, String> {
        spawn_cmd("Basic cleanup run task", move || {
            sys_cleaner::run_basic_cleanup(item_ids, recycle_bin_drive)
        })
        .await
    }
}

/// Windows-only no-UAC memory release ("内存释放") Tauri command handlers.
pub mod memory_cleaner_ipc {
    use super::spawn_cmd;
    use crate::memory_cleaner::{self, MemorySnapshot, MemoryTrimResult};

    /// Reads current physical memory usage and estimated system cache size.
    #[tauri::command]
    pub async fn get_memory_snapshot() -> Result<MemorySnapshot, String> {
        spawn_cmd("Memory snapshot task", memory_cleaner::get_memory_snapshot).await
    }

    /// Trims working sets of eligible background processes while skipping protected targets.
    #[tauri::command]
    pub async fn trim_memory(
        protected_processes: Vec<String>,
        app: tauri::AppHandle,
    ) -> Result<MemoryTrimResult, String> {
        spawn_cmd("Memory trim task", move || {
            memory_cleaner::trim_memory(protected_processes, &app)
        })
        .await
    }
}

/// Cross-platform disk space analyzer ("空间分析") Tauri command handlers.
pub mod space_analyzer_ipc {
    use super::spawn_cmd;
    use crate::space_analyzer::{
        self, SpaceAnalyzerState, SpaceChildrenView, SpaceScanSummary, SpaceTrashResult,
        TopFileEntry, SPACE_SCAN_PROGRESS_EVENT,
    };
    use tauri::Emitter;

    /// Concurrently scans `target_path` into an in-memory arena tree with throttled progress events.
    #[tauri::command]
    pub async fn start_space_scan(
        app: tauri::AppHandle,
        state: tauri::State<'_, SpaceAnalyzerState>,
        target_path: String,
    ) -> Result<SpaceScanSummary, String> {
        let shared = state.inner().clone();
        spawn_cmd("Space scan task", move || {
            space_analyzer::run_space_scan_with_state(&shared, &target_path, |p| {
                let _ = app.emit(SPACE_SCAN_PROGRESS_EVENT, p);
            })
        })
        .await
    }

    /// Signals the active space scan to cancel as soon as possible.
    #[tauri::command]
    pub fn cancel_space_scan(state: tauri::State<'_, SpaceAnalyzerState>) -> Result<(), String> {
        space_analyzer::cancel_scan(state.inner());
        Ok(())
    }

    /// Releases the in-memory space scan arena tree to free backend RAM.
    #[tauri::command]
    pub fn clear_space_scan(state: tauri::State<'_, SpaceAnalyzerState>) -> Result<(), String> {
        space_analyzer::clear_scan_tree(state.inner())
    }

    /// Returns immediate children and breadcrumbs for `dir_path` (or root when `None`).
    #[tauri::command]
    pub async fn get_space_children(
        state: tauri::State<'_, SpaceAnalyzerState>,
        dir_path: Option<String>,
    ) -> Result<SpaceChildrenView, String> {
        let shared = state.inner().clone();
        spawn_cmd("Space children query", move || {
            space_analyzer::get_children_view(&shared, dir_path)
        })
        .await
    }

    /// Returns the largest regular files (up to 100) from the current scanned tree.
    #[tauri::command]
    pub async fn get_space_top_files(
        state: tauri::State<'_, SpaceAnalyzerState>,
    ) -> Result<Vec<TopFileEntry>, String> {
        let shared = state.inner().clone();
        spawn_cmd("Space top files query", move || {
            space_analyzer::get_top_files(&shared)
        })
        .await
    }

    /// Moves a validated item inside the scanned root to the OS Recycle Bin and updates the tree.
    #[tauri::command]
    pub async fn trash_space_item(
        state: tauri::State<'_, SpaceAnalyzerState>,
        path: String,
    ) -> Result<SpaceTrashResult, String> {
        let shared = state.inner().clone();
        spawn_cmd("Space trash task", move || {
            space_analyzer::trash_item(&shared, path)
        })
        .await
    }
}

/// CLI command download & cache path management ("软件搬家 → 命令路径") IPC handlers.
pub mod cli_paths_ipc {
    use super::{app_data_dir, spawn_cmd};
    use crate::cli_paths::{
        self, env_win, CliPathApplyReport, CliPathChangeRequest, CliPathPreviewResult,
        CliPathRollbackResult, CliPathsScanResult, CliSizeMeasureRequest, CliSizeMeasureResult,
    };

    /// Fast metadata-only scan of the 12 supported CLI tools (no recursive size traversal).
    #[tauri::command]
    pub async fn scan_cli_paths(app: tauri::AppHandle) -> Result<CliPathsScanResult, String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("CLI paths scan task", move || cli_paths::scan_cli_paths(&dir)).await
    }

    /// Asynchronously measures directory sizes without following symlinks or reparse points.
    #[tauri::command]
    pub async fn measure_cli_path_sizes(
        requests: Vec<CliSizeMeasureRequest>,
    ) -> Result<Vec<CliSizeMeasureResult>, String> {
        spawn_cmd("CLI path size measure task", move || {
            cli_paths::measure_cli_path_sizes(requests)
        })
        .await
    }

    /// Validates all requested path changes and builds a transparent Diff preview.
    #[tauri::command]
    pub async fn preview_cli_path_changes(
        request: CliPathChangeRequest,
        app: tauri::AppHandle,
    ) -> Result<CliPathPreviewResult, String> {
        let dir = app_data_dir(&app)?;
        spawn_cmd("CLI path preview task", move || {
            cli_paths::preview_cli_path_changes(request, &dir)
        })
        .await
    }

    /// Applies validated CLI path changes and broadcasts `WM_SETTINGCHANGE` once asynchronously.
    #[tauri::command]
    pub async fn apply_cli_path_changes(
        request: CliPathChangeRequest,
        app: tauri::AppHandle,
    ) -> Result<CliPathApplyReport, String> {
        let dir = app_data_dir(&app)?;
        let report = spawn_cmd("CLI path apply task", move || {
            cli_paths::apply_cli_path_changes(request, &dir)
        })
        .await?;
        if report.broadcasted_env_change {
            let _ = tauri::async_runtime::spawn_blocking(env_win::broadcast_environment_change).await;
        }
        Ok(report)
    }

    /// Rolls back a single RepoSlim-managed CLI tool and broadcasts `WM_SETTINGCHANGE` once if needed.
    #[tauri::command]
    pub async fn rollback_cli_path(
        tool_id: String,
        app: tauri::AppHandle,
    ) -> Result<CliPathRollbackResult, String> {
        let dir = app_data_dir(&app)?;
        let result = spawn_cmd("CLI path rollback task", move || {
            cli_paths::rollback_cli_path(&tool_id, &dir)
        })
        .await?;
        if result.broadcasted_env_change {
            let _ = tauri::async_runtime::spawn_blocking(env_win::broadcast_environment_change).await;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_rules_returns_builtin_t1_rules_with_camel_case_json() {
        let rules = get_rules().expect("get_rules should succeed");
        let json = serde_json::to_value(&rules).unwrap();
        assert_eq!(json[0]["id"], "node-modules");
        assert_eq!(json[0]["ecosystem"], "node");
        assert_eq!(json[0]["targetDir"], "node_modules");
        assert_eq!(json[0]["anchors"][0]["kind"], "siblingFile");
        assert_eq!(json[0]["anchors"][0]["value"], "package.json");
    }
}
