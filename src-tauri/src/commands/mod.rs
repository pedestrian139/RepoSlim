//! Thin Tauri IPC command handlers (`#[tauri::command]`) and DTO serialization.
//! Contains no core scanning or deletion business logic.

use std::path::Path;

use crate::cleaner::{self, CleanMode, CleanRequestItem, CleanResult};
use crate::rules::{self, CleanRule};
use crate::scanner::{self, ScanResult};

/// Returns metadata for all built-in T1 cleaning rules.
#[tauri::command]
pub fn get_rules() -> Result<Vec<CleanRule>, String> {
    Ok(rules::default_rules().to_vec())
}

/// Scans `root_path` on a blocking worker thread so the UI thread is never blocked.
#[tauri::command]
pub async fn scan_directory(root_path: String) -> Result<ScanResult, String> {
    let trimmed = root_path.trim().to_string();
    if trimmed.is_empty() {
        return Err("Scan directory path cannot be empty.".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || {
        scanner::scan_directory(Path::new(&trimmed)).map_err(|err| err.to_string())
    })
    .await
    .map_err(|err| format!("Scan task failed: {err}"))?
}

/// Cleans the requested items on a blocking worker thread after mandatory pre-delete re-verification.
#[tauri::command]
pub async fn clean_items(
    items: Vec<CleanRequestItem>,
    mode: CleanMode,
) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || cleaner::clean_items(&items, mode))
        .await
        .map_err(|err| format!("Clean task failed: {err}"))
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
