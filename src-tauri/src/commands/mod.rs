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
/// Retained as a legacy v0.1 helper; `#[tauri::command]` moved to `commands::v05::clean_items`
/// because Tauri exports command macros into the crate root namespace.
pub async fn clean_items(
    items: Vec<CleanRequestItem>,
    mode: CleanMode,
) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || cleaner::clean_items(&items, mode))
        .await
        .map_err(|err| format!("Clean task failed: {err}"))
}

/// Frozen v0.5 Beta Tauri command handlers.
pub mod v05 {
    use std::path::Path;

    use tauri::Manager;

    use crate::audit::{self, AUDIT_LOG_FILENAME};
    use crate::cleaner::v05 as v05_cleaner;
    use crate::models::{AuditLogEntry, CleanReport, CleanRequest, ScanResult};
    use crate::scanner::v05::{self as v05_scanner, ScanSessionState};

    /// Scans `path` and returns project-aggregated cleanable items while refreshing session state.
    #[tauri::command]
    pub async fn scan_workspace(
        path: String,
        state: tauri::State<'_, ScanSessionState>,
    ) -> Result<ScanResult, String> {
        let trimmed = path.trim().to_string();
        if trimmed.is_empty() {
            return Err("Scan workspace path cannot be empty.".to_string());
        }

        let (result, cached_targets) = tauri::async_runtime::spawn_blocking(move || {
            v05_scanner::scan_workspace_with_cache(Path::new(&trimmed))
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
