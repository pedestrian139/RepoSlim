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
