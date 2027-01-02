pub mod audit;
pub mod cleaner;
pub mod cli_paths;
pub mod commands;
pub mod disk_gate;
pub mod disk_ops;
pub mod disk_smart;
pub mod duplicate_finder;
pub mod fs_browser;
pub mod heavy_storage;
pub mod ignored;
pub mod in_place_updater;
pub mod memory_cleaner;
pub mod migrator;
pub mod models;
pub mod recovery;
pub mod rules;
pub mod scanner;
pub mod shredder;
pub mod space_analyzer;
pub mod sys_cleaner;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let updater_plugin = {
        let mut builder = tauri_plugin_updater::Builder::new();
        if let Some(dir_arg) = in_place_updater::nsis_installer_dir_arg() {
            builder = builder.installer_arg(dir_arg);
        }
        builder.build()
    };
    #[cfg(not(windows))]
    let updater_plugin = tauri_plugin_updater::Builder::new().build();

    let recovery_state = recovery::RecoveryState::default();
    let part_search_state = recovery::part_search::PartSearchSessionManager::with_worker(
        std::sync::Arc::clone(&recovery_state.worker),
    );

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(updater_plugin)
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            #[cfg(windows)]
            in_place_updater::cleanup_stale_old_files();
            if let Some(window) = app.get_webview_window("main") {
                // Windows draws its own Fluent caption buttons in the webview; macOS keeps native traffic lights via Overlay.
                #[cfg(target_os = "windows")]
                let _ = window.set_decorations(false);
                // Window starts hidden to avoid a first-frame flash of the native title bar.
                let _ = window.show();
            }
            Ok(())
        })
        .manage(scanner::v05::ScanSessionState::default())
        .manage(migrator::MigrationState::default())
        .manage(space_analyzer::SpaceAnalyzerState::default())
        .manage(duplicate_finder::DuplicateScanState::default())
        .manage(disk_gate::DiskTaskGate::default())
        .manage(disk_ops::ActiveDiskOpCancelRegistry::default())
        .manage(disk_smart::surface_scan::SurfaceScanState::default())
        .manage(recovery_state)
        .manage(part_search_state)
        .manage(shredder::ShredderState::default())
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                window
                    .state::<disk_smart::surface_scan::SurfaceScanState>()
                    .cancel_flag
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                window
                    .state::<recovery::part_search::PartSearchSessionManager>()
                    .cancel_active();
                let rec = window.state::<recovery::RecoveryState>();
                rec.cancel_flag
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                rec.shutdown_recovery_worker();
                window
                    .state::<shredder::ShredderState>()
                    .best_effort_cleanup_active_wipe_dir();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_rules,
            commands::v05::scan_workspace,
            commands::v05::clean_items,
            commands::v05::get_audit_logs,
            commands::v05::get_runtime_os,
            commands::v05::list_subdirectories,
            commands::v05::resolve_existing_dir,
            commands::v05::open_in_file_manager,
            commands::v05::get_ignored_projects,
            commands::v05::ignore_projects,
            commands::v05::restore_ignored_projects,
            commands::v05::open_app_data_dir,
            commands::v05::clear_audit_logs,
            commands::migrator_ipc::list_migration_drives,
            commands::migrator_ipc::scan_common_migration_targets,
            commands::migrator_ipc::scan_advanced_migration_targets,
            commands::migrator_ipc::inspect_custom_migration_target,
            commands::migrator_ipc::check_migration_locks,
            commands::migrator_ipc::close_migration_locks,
            commands::migrator_ipc::run_directory_migration,
            commands::migrator_ipc::cancel_active_migration,
            commands::migrator_ipc::list_migrated_records,
            commands::migrator_ipc::audit_migration_drive_dependencies,
            commands::migrator_ipc::restore_migrated_record,
            commands::migrator_ipc::remove_orphan_migration_record,
            commands::migrator_ipc::check_and_recover_migration_journal,
            commands::migrator_ipc::recover_admin_migration_journal,
            migrator::health::inspect_migrated_records,
            migrator::health::repair_rebuild_junction,
            migrator::health::repair_relink_target,
            migrator::health::repair_remove_orphan_record,
            commands::sys_cleaner_ipc::list_fixed_drives,
            commands::sys_cleaner_ipc::scan_basic_cleanup,
            commands::sys_cleaner_ipc::run_basic_cleanup,
            commands::memory_cleaner_ipc::get_memory_snapshot,
            commands::memory_cleaner_ipc::trim_memory,
            commands::space_analyzer_ipc::start_space_scan,
            commands::space_analyzer_ipc::cancel_space_scan,
            commands::space_analyzer_ipc::clear_space_scan,
            commands::space_analyzer_ipc::get_space_children,
            commands::space_analyzer_ipc::get_space_top_files,
            commands::space_analyzer_ipc::trash_space_item,
            commands::cli_paths_ipc::scan_cli_paths,
            commands::cli_paths_ipc::measure_cli_path_sizes,
            commands::cli_paths_ipc::preview_cli_path_changes,
            commands::cli_paths_ipc::apply_cli_path_changes,
            commands::cli_paths_ipc::rollback_cli_path,
            cli_paths::old_cache_cleaner::trash_cli_old_cache,
            disk_smart::scan_disk_smart_health,
            disk_smart::shrink_inspector::inspect_volume_shrink_blockers,
            disk_smart::mbr2gpt_audit::audit_mbr2gpt_compliance,
            disk_smart::surface_scan::start_disk_surface_scan,
            disk_smart::surface_scan::cancel_disk_surface_scan,
            disk_ops::commands::diskops_preflight_plan,
            disk_ops::commands::diskops_list_user_session_drive_letters,
            disk_ops::commands::diskops_execute_plan_streaming,
            disk_ops::commands::diskops_cancel_active_plan,
            disk_ops::commands::diskops_scan_recovery_artifacts,
            disk_ops::commands::diskops_resume_shift_journal,
            disk_ops::commands::diskops_restore_disk_snapshot,
            recovery::list_recovery_volumes,
            recovery::inspect_recovery_image,
            recovery::start_recovery_scan,
            recovery::cancel_recovery_scan,
            recovery::clear_recovery_session,
            recovery::release_recovery_worker,
            recovery::query_recovery_entries,
            recovery::preview_recovery_file,
            recovery::preflight_recovery_export,
            recovery::export_recovery_files,
            recovery::part_search::commands::recovery_part_search_scan,
            recovery::part_search::commands::recovery_part_search_cancel,
            recovery::part_search::commands::recovery_part_search_browse_dir,
            recovery::part_search::commands::recovery_part_search_export_files,
            shredder::preflight_shred_files,
            shredder::start_shred_files,
            shredder::preflight_free_space_wipe,
            shredder::start_free_space_wipe,
            shredder::cancel_shredder_task,
            shredder::detect_wipe_leftovers,
            shredder::cleanup_wipe_leftovers,
            heavy_storage::inspect_heavy_storage_path,
            duplicate_finder::scan_duplicate_files,
            duplicate_finder::cancel_duplicate_scan,
            duplicate_finder::trash_duplicate_files,
            in_place_updater::get_update_runtime_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RepoSlim");
}
