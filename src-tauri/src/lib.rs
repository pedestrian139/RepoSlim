pub mod cleaner;
pub mod commands;
pub mod rules;
pub mod scanner;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::get_rules,
            commands::scan_directory,
            commands::clean_items,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RepoSlim");
}
