pub mod audit;
pub mod cleaner;
pub mod commands;
pub mod models;
pub mod rules;
pub mod scanner;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(scanner::v05::ScanSessionState::default())
        .invoke_handler(tauri::generate_handler![
            commands::get_rules,
            commands::scan_directory,
            commands::v05::scan_workspace,
            commands::v05::clean_items,
            commands::v05::get_audit_logs,
            commands::v05::get_runtime_os,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RepoSlim");
}
