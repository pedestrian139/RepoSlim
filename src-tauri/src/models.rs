//! Frozen v0.5 Beta frontend/backend data contracts (`#[serde(rename_all = "camelCase")]`).
//! Mirrors `src/types/contract.ts` 1:1.

use serde::{Deserialize, Serialize};

/// A single verified cleanable build-artifact directory belonging to a [`ProjectGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlimItem {
    /// Stable identifier for this cleanable item.
    pub id: String,
    /// Absolute normalized filesystem path to the target directory.
    pub path: String,
    /// Path relative to the owning [`ProjectGroup::root_path`].
    pub relative_path: String,
    /// Rule / artifact category identifier (e.g. `"node-modules"`, `"rust-target"`).
    pub category: String,
    /// Total reclaimable size in bytes.
    pub size_bytes: u64,
    /// Mandatory anchor file that validated this target (e.g. `"package.json"`, `"Cargo.toml"`).
    pub anchor_file: String,
    /// True when a `rust-target` directory contains a valid non-symlink `release/` subdirectory.
    #[serde(default)]
    pub has_rust_release: bool,
}

/// Aggregated developer project containing one or more cleanable [`SlimItem`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectGroup {
    /// Stable identifier derived from the normalized `root_path`.
    pub id: String,
    /// Display name of the project (typically the `root_path` directory name).
    pub name: String,
    /// Resolved project root path (`.git` parent preferred, else outermost anchor parent).
    pub root_path: String,
    /// Days since the latest non-build, non-hidden source file modification; `None` if no source files exist.
    pub source_active_days: Option<u32>,
    /// Latest source file modification timestamp in Unix epoch milliseconds; `None` if no source files exist.
    pub last_modified_ts: Option<i64>,
    /// Deduplicated technology tags present in this project (e.g. `["rust", "node"]`).
    pub tech_tags: Vec<String>,
    /// Sum of `size_bytes` across all `items` in this project.
    pub total_bloat_bytes: u64,
    /// Cleanable artifact directories under this project.
    pub items: Vec<SlimItem>,
    /// Default recommendation flag (`true` when `source_active_days >= Some(30)`).
    pub recommended_to_clean: bool,
}

/// Workspace-level aggregated scan result returned by `scan_workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    /// Scanned workspace root directory path.
    pub workspace_path: String,
    /// Discovered project groups containing cleanable items.
    pub projects: Vec<ProjectGroup>,
    /// Total reclaimable size in bytes across all projects.
    pub total_bloat_bytes: u64,
    /// Total number of cleanable [`SlimItem`] entries across all projects.
    pub total_items: usize,
    /// Total scan duration in milliseconds.
    pub elapsed_ms: u64,
    /// Number of projects filtered out because they matched the permanent ignore list.
    #[serde(default)]
    pub ignored_project_count: usize,
}

/// Persisted entry in `<AppData>/ignored_projects.json` for permanently ignored projects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoredProjectEntry {
    /// Display name of the ignored project.
    pub project_name: String,
    /// Normalized project root path.
    pub project_path: String,
    /// Unix epoch timestamp in milliseconds when the project was ignored.
    pub ignored_at: u64,
}

/// Request payload entry for adding a project to the permanent ignore list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoreProjectInput {
    /// Display name of the project.
    pub project_name: String,
    /// Project root path to ignore.
    pub project_path: String,
}

/// Deletion mode for v0.5 cleanup requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CleanMode {
    /// Move items to the OS recycle bin / Trash (default, safest).
    #[default]
    Recycle,
    /// Permanently delete items from disk.
    Permanent,
}

/// Request payload for `clean_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequest {
    /// Selected item IDs (or verified target paths) to clean; each target undergoes mandatory pre-delete re-verification.
    pub item_ids: Vec<String>,
    /// Deletion mode (`"recycle"` or `"permanent"`).
    #[serde(default)]
    pub mode: CleanMode,
    /// When `true`, preserves `target/release` for `rust-target` items and cleans only non-release artifacts.
    #[serde(default)]
    pub keep_rust_release: bool,
}

/// Per-path failure detail reported when an item cannot be cleaned (e.g. locked by another process).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanFailure {
    /// Path of the target that failed to clean.
    pub path: String,
    /// Human-readable failure reason.
    pub reason: String,
}

/// Summary report returned by `clean_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanReport {
    /// Total bytes successfully freed.
    pub freed_bytes: u64,
    /// Number of items cleaned successfully.
    pub succeeded_count: usize,
    /// Items that failed cleanup without aborting the batch.
    pub failed_items: Vec<CleanFailure>,
    /// Identifier of the persisted [`AuditLogEntry`], or `None` if audit persistence failed.
    pub audit_log_id: Option<String>,
}

/// Outcome classification for a persisted cleanup audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditStatus {
    Success,
    Partial,
    Failed,
}

/// Single audit record stored in `<AppData>/audit_logs.json` (max 200 most recent entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogEntry {
    /// Unique audit entry identifier.
    pub id: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub timestamp: i64,
    /// Name of the cleaned project.
    pub project_name: String,
    /// Root path of the cleaned project.
    pub project_root: String,
    /// Relative or normalized paths of items cleaned in this entry.
    pub cleaned_items: Vec<String>,
    /// Total bytes freed in this operation.
    pub freed_bytes: u64,
    /// Deletion mode used.
    pub mode: CleanMode,
    /// Execution status (`"success" | "partial" | "failed"`).
    pub status: AuditStatus,
    /// Optional error summary when `status` is `"partial"` or `"failed"`.
    pub error_msg: Option<String>,
}

/// A single direct child directory returned by `list_subdirectories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirEntryInfo {
    /// Directory display name (or drive label like `"D:"`).
    pub name: String,
    /// Normalized absolute directory path (no `\\?\` verbatim prefix).
    pub path: String,
}

/// Lightweight directory listing response returned by `list_subdirectories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirBrowseResult {
    /// Resolved directory path (empty string when returning OS root locations).
    pub resolved_path: String,
    /// Detected user home directory when available (used for `~` abbreviation).
    pub home_dir: Option<String>,
    /// Direct non-hidden subdirectories sorted case-insensitively (capped at 200).
    pub entries: Vec<DirEntryInfo>,
    /// True when the directory contained more than 200 eligible subdirectories.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v05_contract_models_serialize_to_camel_case_json() {
        let scan = ScanResult {
            workspace_path: "/workspace".to_string(),
            projects: vec![ProjectGroup {
                id: "proj-1".to_string(),
                name: "demo".to_string(),
                root_path: "/workspace/demo".to_string(),
                source_active_days: Some(45),
                last_modified_ts: Some(1_700_000_000_000),
                tech_tags: vec!["rust".to_string()],
                total_bloat_bytes: 1024,
                items: vec![SlimItem {
                    id: "item-1".to_string(),
                    path: "/workspace/demo/target".to_string(),
                    relative_path: "target".to_string(),
                    category: "rust-target".to_string(),
                    size_bytes: 1024,
                    anchor_file: "Cargo.toml".to_string(),
                    has_rust_release: true,
                }],
                recommended_to_clean: true,
            }],
            total_bloat_bytes: 1024,
            total_items: 1,
            elapsed_ms: 12,
            ignored_project_count: 2,
        };

        let scan_json = serde_json::to_value(&scan).unwrap();
        assert_eq!(scan_json["workspacePath"], "/workspace");
        assert_eq!(scan_json["ignoredProjectCount"], 2);
        assert_eq!(scan_json["projects"][0]["sourceActiveDays"], 45);
        assert_eq!(scan_json["projects"][0]["recommendedToClean"], true);
        assert_eq!(scan_json["projects"][0]["items"][0]["hasRustRelease"], true);

        let legacy_scan: ScanResult = serde_json::from_str(
            r#"{"workspacePath":"/workspace","projects":[],"totalBloatBytes":0,"totalItems":0,"elapsedMs":1}"#,
        )
        .unwrap();
        assert_eq!(legacy_scan.ignored_project_count, 0);

        let ignored_entry = IgnoredProjectEntry {
            project_name: "demo".to_string(),
            project_path: "/workspace/demo".to_string(),
            ignored_at: 1_700_000_000_000,
        };
        let ignored_json = serde_json::to_value(&ignored_entry).unwrap();
        assert_eq!(ignored_json["projectName"], "demo");
        assert_eq!(ignored_json["projectPath"], "/workspace/demo");
        assert_eq!(ignored_json["ignoredAt"], 1_700_000_000_000u64);

        let ignore_input: IgnoreProjectInput = serde_json::from_str(
            r#"{"projectName":"demo","projectPath":"/workspace/demo"}"#,
        )
        .unwrap();
        assert_eq!(ignore_input.project_name, "demo");
        assert_eq!(ignore_input.project_path, "/workspace/demo");

        let req: CleanRequest = serde_json::from_str(
            r#"{"itemIds":["item-1"],"mode":"recycle","keepRustRelease":true}"#,
        )
        .unwrap();
        assert_eq!(req.mode, CleanMode::Recycle);
        assert!(req.keep_rust_release);

        let entry = AuditLogEntry {
            id: "audit-1".to_string(),
            timestamp: 1_700_000_000_000,
            project_name: "demo".to_string(),
            project_root: "/workspace/demo".to_string(),
            cleaned_items: vec!["target".to_string()],
            freed_bytes: 1024,
            mode: CleanMode::Permanent,
            status: AuditStatus::Partial,
            error_msg: Some("file locked".to_string()),
        };
        let entry_json = serde_json::to_value(&entry).unwrap();
        assert_eq!(entry_json["mode"], "permanent");
        assert_eq!(entry_json["status"], "partial");
        assert_eq!(entry_json["errorMsg"], "file locked");
    }
}
