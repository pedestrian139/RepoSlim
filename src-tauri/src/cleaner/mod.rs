//! Safe deletion executor (Trash-first + permanent delete) with mandatory pre-delete re-verification.

pub mod v05;

use std::fs::Metadata;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::rules::path_norm::has_reparse_ancestor;
use crate::rules::{
    default_rules, is_blacklisted, is_symlink_or_reparse, match_directory_with_rules,
    strip_verbatim_prefix, to_fs_path, CleanRule,
};
use crate::scanner::measure_directory_size;

/// Deletion mode selected by the caller. Defaults to system Trash for safety.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CleanMode {
    #[default]
    Trash,
    Permanent,
}

/// Single clean request item received from the UI or caller.
/// Never trusted blindly: always re-verified against blacklist, symlink, and anchor rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequestItem {
    pub path: PathBuf,
    #[serde(default)]
    pub rule_id: Option<String>,
}

/// Per-item execution outcome for a clean batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanItemResult {
    pub path: PathBuf,
    pub rule_id: Option<String>,
    pub success: bool,
    pub freed_bytes: u64,
    pub error: Option<String>,
}

/// Aggregated summary returned after processing a batch of clean requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanResult {
    pub mode: CleanMode,
    pub items: Vec<CleanItemResult>,
    pub succeeded_count: u64,
    pub failed_count: u64,
    pub total_freed_bytes: u64,
    pub duration_ms: u64,
}

pub(crate) struct VerifiedTarget {
    pub(crate) fs_path: PathBuf,
    pub(crate) display_path: PathBuf,
    pub(crate) meta: Metadata,
    pub(crate) rule_id: &'static str,
}

#[derive(Default)]
pub(crate) struct DeleteOutcome {
    pub(crate) freed_bytes: u64,
    pub(crate) first_error: Option<String>,
}

impl DeleteOutcome {
    fn merge(mut self, other: Self) -> Self {
        self.freed_bytes = self.freed_bytes.saturating_add(other.freed_bytes);
        if self.first_error.is_none() {
            self.first_error = other.first_error;
        }
        self
    }

    fn record_error(&mut self, msg: String) {
        if self.first_error.is_none() {
            self.first_error = Some(msg);
        }
    }
}

/// Prepares a path for `trash::delete`.
///
/// Strips Windows `\\?\` and `\\?\UNC\` verbatim prefixes because Windows Shell
/// Recycle Bin APIs reject extended-length verbatim paths.
pub fn prepare_trash_path(path: &Path) -> PathBuf {
    strip_verbatim_prefix(path)
}

/// Cleans the requested items using the built-in T1 rules after mandatory pre-delete re-verification.
///
/// Failures on individual items are isolated and reported in `CleanResult.items` without aborting
/// the rest of the batch.
pub fn clean_items(items: &[CleanRequestItem], mode: CleanMode) -> CleanResult {
    clean_items_with_rules(items, mode, default_rules())
}

/// Cleans the requested items against a caller-supplied rule slice.
pub fn clean_items_with_rules(
    items: &[CleanRequestItem],
    mode: CleanMode,
    rules: &[CleanRule],
) -> CleanResult {
    let started = Instant::now();
    let mut results = Vec::with_capacity(items.len());
    let mut succeeded_count = 0u64;
    let mut failed_count = 0u64;
    let mut total_freed_bytes = 0u64;

    for item in items {
        let outcome = clean_single_item(item, mode, rules);
        if outcome.success {
            succeeded_count = succeeded_count.saturating_add(1);
        } else {
            failed_count = failed_count.saturating_add(1);
        }
        total_freed_bytes = total_freed_bytes.saturating_add(outcome.freed_bytes);
        results.push(outcome);
    }

    CleanResult {
        mode,
        items: results,
        succeeded_count,
        failed_count,
        total_freed_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn clean_single_item(
    item: &CleanRequestItem,
    mode: CleanMode,
    rules: &[CleanRule],
) -> CleanItemResult {
    let verified = match verify_target_before_delete(item, rules) {
        Ok(v) => v,
        Err((display_path, err_msg)) => {
            return CleanItemResult {
                path: display_path,
                rule_id: item.rule_id.clone(),
                success: false,
                freed_bytes: 0,
                error: Some(err_msg),
            };
        }
    };

    match mode {
        CleanMode::Trash => execute_trash_delete(&verified),
        CleanMode::Permanent => execute_permanent_delete(&verified),
    }
}

/// Mandatory pre-delete security gate:
/// 1. Rejects empty paths.
/// 2. Rejects any hardcoded blacklisted path.
/// 3. Inspects `symlink_metadata` only and rejects symlinks / Windows reparse points (junctions).
/// 4. Requires target to be an existing directory.
/// 5. Re-validates against T1 rules and mandatory anchor files (and optional caller `rule_id`).
pub(crate) fn verify_target_before_delete(
    item: &CleanRequestItem,
    rules: &[CleanRule],
) -> Result<VerifiedTarget, (PathBuf, String)> {
    let is_blank = item.path.as_os_str().is_empty()
        || item
            .path
            .to_str()
            .map(|s| s.trim().is_empty())
            .unwrap_or(false);
    if is_blank {
        return Err((item.path.clone(), "target path is empty".to_string()));
    }

    let fs_path = to_fs_path(&item.path);
    let display_path = strip_verbatim_prefix(&fs_path);

    if is_blacklisted(&fs_path) {
        return Err((
            display_path.clone(),
            format!(
                "refusing to delete blacklisted path: {}",
                display_path.display()
            ),
        ));
    }

    match has_reparse_ancestor(&fs_path) {
        Ok(true) => {
            return Err((
                display_path.clone(),
                format!(
                    "refusing to delete symlink/reparse point or path with reparse-point ancestor: {}",
                    display_path.display()
                ),
            ));
        }
        Ok(false) => {}
        Err(err) => {
            return Err((
                display_path.clone(),
                format!(
                    "failed to inspect path ancestors for {}: {err}",
                    display_path.display()
                ),
            ));
        }
    }

    let meta = std::fs::symlink_metadata(&fs_path).map_err(|err| {
        let msg = match err.kind() {
            ErrorKind::NotFound => format!("target does not exist: {}", display_path.display()),
            _ => format!("failed to inspect target {}: {err}", display_path.display()),
        };
        (display_path.clone(), msg)
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err((
            display_path.clone(),
            format!(
                "refusing to delete symlink or reparse point: {}",
                display_path.display()
            ),
        ));
    }

    if !meta.is_dir() {
        return Err((
            display_path.clone(),
            format!("target is not a directory: {}", display_path.display()),
        ));
    }

    let Some(matched) = match_directory_with_rules(&fs_path, rules) else {
        return Err((
            display_path.clone(),
            format!(
                "target failed T1 rule or mandatory anchor verification: {}",
                display_path.display()
            ),
        ));
    };

    if let Some(expected_rule_id) = item.rule_id.as_deref() {
        if matched.rule_id != expected_rule_id {
            return Err((
                display_path.clone(),
                format!(
                    "rule mismatch for {}: expected '{}', verified '{}'",
                    display_path.display(),
                    expected_rule_id,
                    matched.rule_id
                ),
            ));
        }
    }

    Ok(VerifiedTarget {
        fs_path,
        display_path,
        meta,
        rule_id: matched.rule_id,
    })
}

fn execute_trash_delete(target: &VerifiedTarget) -> CleanItemResult {
    let estimated_bytes = measure_directory_size(&target.fs_path);
    match has_reparse_ancestor(&target.fs_path) {
        Ok(true) => {
            return CleanItemResult {
                path: target.display_path.clone(),
                rule_id: Some(target.rule_id.to_string()),
                success: false,
                freed_bytes: 0,
                error: Some(format!(
                    "refusing to move path with symlink or reparse-point ancestor to trash: {}",
                    target.display_path.display()
                )),
            };
        }
        Ok(false) => {}
        Err(err) => {
            return CleanItemResult {
                path: target.display_path.clone(),
                rule_id: Some(target.rule_id.to_string()),
                success: false,
                freed_bytes: 0,
                error: Some(format!(
                    "failed to re-verify path ancestors before trash delete {}: {err}",
                    target.display_path.display()
                )),
            };
        }
    }
    let trash_path = prepare_trash_path(&target.fs_path);

    match trash::delete(&trash_path) {
        Ok(()) => CleanItemResult {
            path: target.display_path.clone(),
            rule_id: Some(target.rule_id.to_string()),
            success: true,
            freed_bytes: estimated_bytes,
            error: None,
        },
        Err(err) => CleanItemResult {
            path: target.display_path.clone(),
            rule_id: Some(target.rule_id.to_string()),
            success: false,
            freed_bytes: 0,
            error: Some(format!(
                "failed to move {} to trash: {err}",
                target.display_path.display()
            )),
        },
    }
}

fn execute_permanent_delete(target: &VerifiedTarget) -> CleanItemResult {
    let outcome = remove_dir_recursive(&target.fs_path, &target.meta);
    CleanItemResult {
        path: target.display_path.clone(),
        rule_id: Some(target.rule_id.to_string()),
        success: outcome.first_error.is_none(),
        freed_bytes: outcome.freed_bytes,
        error: outcome.first_error,
    }
}

/// Recursively deletes a verified non-symlink directory using Rayon parallelism.
///
/// Safety guarantees:
/// - Expects `dir_fs` to already be normalized (`\\?\` on Windows) so deep paths succeed.
/// - Clears Read-Only attributes on real files and directories before deletion.
/// - Never traverses internal symlinks or Windows directory junctions; unlinks only the link itself.
pub(crate) fn remove_dir_recursive(dir_fs: &Path, dir_meta: &Metadata) -> DeleteOutcome {
    clear_readonly(dir_fs, dir_meta);

    let entries = match std::fs::read_dir(dir_fs) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return DeleteOutcome::default(),
        Err(err) => {
            return DeleteOutcome {
                freed_bytes: 0,
                first_error: Some(format!("{}: {err}", strip_verbatim_prefix(dir_fs).display())),
            };
        }
    };

    let mut local = DeleteOutcome::default();
    let mut subdirs: Vec<(PathBuf, Metadata)> = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                local.record_error(format!("{}: {err}", strip_verbatim_prefix(dir_fs).display()));
                continue;
            }
        };

        let child_fs = entry.path();
        let meta = match std::fs::symlink_metadata(&child_fs) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                local.record_error(format!(
                    "{}: {err}",
                    strip_verbatim_prefix(&child_fs).display()
                ));
                continue;
            }
        };

        if is_symlink_or_reparse(&meta) {
            // Unlink only the link/junction itself; never touch permissions or contents of its target.
            if let Err(err) = remove_symlink_or_reparse(&child_fs, &meta) {
                if err.kind() != ErrorKind::NotFound {
                    local.record_error(format!(
                        "{}: {err}",
                        strip_verbatim_prefix(&child_fs).display()
                    ));
                }
            }
            continue;
        }

        if meta.is_dir() {
            subdirs.push((child_fs, meta));
            continue;
        }

        let file_size = if meta.is_file() { meta.len() } else { 0 };
        clear_readonly(&child_fs, &meta);

        match std::fs::remove_file(&child_fs) {
            Ok(()) => {
                local.freed_bytes = local.freed_bytes.saturating_add(file_size);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                local.record_error(format!(
                    "{}: {err}",
                    strip_verbatim_prefix(&child_fs).display()
                ));
            }
        }
    }

    if !subdirs.is_empty() {
        let child_outcome = subdirs
            .into_par_iter()
            .map(|(sub_fs, sub_meta)| remove_dir_recursive(&sub_fs, &sub_meta))
            .reduce(DeleteOutcome::default, DeleteOutcome::merge);
        local = local.merge(child_outcome);
    }

    if let Err(err) = std::fs::remove_dir(dir_fs) {
        if err.kind() != ErrorKind::NotFound {
            local.record_error(format!("{}: {err}", strip_verbatim_prefix(dir_fs).display()));
        }
    }

    local
}

/// Clears the read-only flag on a verified non-symlink file or directory.
#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn clear_readonly(path: &Path, meta: &Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
}

/// Removes a symlink or Windows directory junction without following it.
pub(crate) fn remove_symlink_or_reparse(path: &Path, meta: &Metadata) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        if meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
            std::fs::remove_dir(path)
        } else {
            std::fs::remove_file(path)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        std::fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    fn write_bytes(path: &Path, data: &[u8]) {
        let fs_path = to_fs_path(path);
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&fs_path, data).unwrap();
    }

    fn create_dir_link(target: &Path, link: &Path) {
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        #[cfg(windows)]
        {
            let link_win = link.to_string_lossy().replace('/', r"\");
            let target_win = target.to_string_lossy().replace('/', r"\");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link_win)
                .arg(&target_win)
                .output()
                .expect("failed to execute mklink /J");
            assert!(
                status.status.success(),
                "mklink /J failed: stdout={} stderr={}",
                String::from_utf8_lossy(&status.stdout),
                String::from_utf8_lossy(&status.stderr)
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("failed to create unix dir symlink");
        }
    }

    #[test]
    fn permanent_deletes_valid_t1_with_readonly_long_path_and_preserves_internal_link_target() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let precious = root.join("precious-external");
        let precious_file = precious.join("secret.bin");
        write_bytes(&precious_file, &[b'S'; 4096]);

        let app = root.join("valid-node-app");
        let pkg_json = app.join("package.json");
        write_bytes(&pkg_json, br#"{"name":"demo"}"#);

        let nm = app.join("node_modules");
        write_bytes(&nm.join("pkg/index.js"), &[b'A'; 1024]);

        // Read-only file inside node_modules
        let ro_file = nm.join("readonly-pkg/locked.txt");
        write_bytes(&ro_file, &[b'R'; 512]);
        let ro_fs = to_fs_path(&ro_file);
        let mut perms = fs::metadata(&ro_fs).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_fs, perms).unwrap();

        // Deep >260 char path inside node_modules
        let mut deep_dir = nm.clone();
        for i in 0..12 {
            deep_dir = deep_dir.join(format!("nested_pkg_segment_{i:02}_padding"));
        }
        let deep_file = deep_dir.join("deep.js");
        assert!(deep_file.to_string_lossy().len() > 260);
        write_bytes(&deep_file, &[b'L'; 2048]);

        // Internal junction/symlink pointing outside node_modules
        let internal_link = nm.join("linked-external");
        create_dir_link(&precious, &internal_link);

        let result = clean_items(
            &[CleanRequestItem {
                path: nm.clone(),
                rule_id: Some("node-modules".to_string()),
            }],
            CleanMode::Permanent,
        );

        assert_eq!(result.mode, CleanMode::Permanent);
        assert_eq!(result.succeeded_count, 1);
        assert_eq!(result.failed_count, 0);
        assert_eq!(result.total_freed_bytes, 1024 + 512 + 2048);
        assert_eq!(result.items.len(), 1);
        assert!(result.items[0].success);
        assert_eq!(result.items[0].rule_id.as_deref(), Some("node-modules"));
        assert!(result.items[0].error.is_none());

        // node_modules is completely gone, sibling anchor and external link target remain intact
        assert!(!to_fs_path(&nm).exists());
        assert!(pkg_json.exists());
        assert_eq!(fs::read(&precious_file).unwrap(), vec![b'S'; 4096]);
    }

    #[test]
    fn re_verification_blocks_anchorless_blacklisted_symlink_and_rule_mismatch() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // 1. Anchorless directory
        let anchorless_nm = root.join("trap-anchorless/node_modules");
        let anchorless_keep = anchorless_nm.join("precious.txt");
        write_bytes(&anchorless_keep, b"keep-anchorless");

        // 2. Blacklisted directory (even with valid sibling package.json!)
        let git_dir = root.join(".git");
        write_bytes(&git_dir.join("package.json"), br#"{"name":"inside-git"}"#);
        let git_nm = git_dir.join("node_modules");
        let git_keep = git_nm.join("objects.bin");
        write_bytes(&git_keep, b"keep-git");

        // 3. Symlink / Windows Junction masquerading as valid node_modules
        let precious = root.join("precious-target");
        let precious_file = precious.join("do-not-delete.txt");
        write_bytes(&precious_file, b"keep-symlink-target");

        let trap_link_app = root.join("trap-symlink-app");
        write_bytes(&trap_link_app.join("package.json"), br#"{"name":"trap"}"#);
        let symlink_nm = trap_link_app.join("node_modules");
        create_dir_link(&precious, &symlink_nm);

        // 4. Valid directory but mismatched rule_id passed by caller
        let valid_app = root.join("mismatch-app");
        write_bytes(&valid_app.join("package.json"), br#"{"name":"mismatch"}"#);
        let mismatch_nm = valid_app.join("node_modules");
        let mismatch_keep = mismatch_nm.join("index.js");
        write_bytes(&mismatch_keep, b"keep-mismatch");

        let requests = vec![
            CleanRequestItem {
                path: anchorless_nm.clone(),
                rule_id: None,
            },
            CleanRequestItem {
                path: git_nm.clone(),
                rule_id: Some("node-modules".to_string()),
            },
            CleanRequestItem {
                path: symlink_nm.clone(),
                rule_id: Some("node-modules".to_string()),
            },
            CleanRequestItem {
                path: mismatch_nm.clone(),
                rule_id: Some("rust-target".to_string()),
            },
        ];

        for mode in [CleanMode::Permanent, CleanMode::Trash] {
            let result = clean_items(&requests, mode);
            assert_eq!(result.succeeded_count, 0);
            assert_eq!(result.failed_count, 4);
            assert_eq!(result.total_freed_bytes, 0);
            assert!(result.items.iter().all(|i| !i.success && i.error.is_some()));
        }

        // Every single protected file must remain untouched
        assert!(anchorless_keep.exists());
        assert!(git_keep.exists());
        assert!(precious_file.exists());
        assert!(mismatch_keep.exists());

        // Clean up junction before TempDir drops
        let _ = fs::remove_dir(&symlink_nm);
    }

    #[test]
    fn batch_isolates_invalid_and_missing_paths_while_cleaning_valid_items() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Valid Node
        let node_app = root.join("app-node");
        write_bytes(&node_app.join("package.json"), br#"{"name":"n"}"#);
        let node_nm = node_app.join("node_modules");
        write_bytes(&node_nm.join("a.js"), &[b'N'; 256]);

        // Missing path
        let missing_nm = root.join("does-not-exist/node_modules");

        // Invalid anchorless Rust target
        let trap_target = root.join("trap-rust/target");
        let trap_keep = trap_target.join("keep.dat");
        write_bytes(&trap_keep, &[b'K'; 128]);

        // Valid Rust
        let rust_app = root.join("app-rust");
        write_bytes(&rust_app.join("Cargo.toml"), b"[package]\nname=\"r\"\n");
        let rust_target = rust_app.join("target");
        write_bytes(&rust_target.join("debug/app.bin"), &[b'R'; 512]);

        let result = clean_items(
            &[
                CleanRequestItem {
                    path: node_nm.clone(),
                    rule_id: Some("node-modules".to_string()),
                },
                CleanRequestItem {
                    path: missing_nm,
                    rule_id: None,
                },
                CleanRequestItem {
                    path: trap_target.clone(),
                    rule_id: Some("rust-target".to_string()),
                },
                CleanRequestItem {
                    path: rust_target.clone(),
                    rule_id: Some("rust-target".to_string()),
                },
            ],
            CleanMode::Permanent,
        );

        assert_eq!(result.items.len(), 4);
        assert_eq!(result.succeeded_count, 2);
        assert_eq!(result.failed_count, 2);
        assert_eq!(result.total_freed_bytes, 256 + 512);

        assert!(result.items[0].success);
        assert_eq!(result.items[0].freed_bytes, 256);
        assert!(!result.items[1].success);
        assert!(result.items[1].error.as_deref().unwrap().contains("does not exist"));
        assert!(!result.items[2].success);
        assert!(result.items[2].error.as_deref().unwrap().contains("anchor"));
        assert!(result.items[3].success);
        assert_eq!(result.items[3].freed_bytes, 512);

        assert!(!node_nm.exists());
        assert!(trap_keep.exists());
        assert!(!rust_target.exists());
    }

    #[test]
    fn prepares_trash_paths_without_windows_verbatim_prefix() {
        assert_eq!(
            prepare_trash_path(Path::new(r"\\?\C:\Users\dev\app\node_modules")),
            PathBuf::from(r"C:\Users\dev\app\node_modules")
        );
        assert_eq!(
            prepare_trash_path(Path::new(r"\\?\UNC\nas01\share\app\target")),
            PathBuf::from(r"\\nas01\share\app\target")
        );
        assert_eq!(
            prepare_trash_path(Path::new("/Users/dev/app/target")),
            PathBuf::from("/Users/dev/app/target")
        );
    }

    #[test]
    fn serde_matches_frontend_camel_case_contract() {
        let req: CleanRequestItem =
            serde_json::from_str(r#"{"path":"/tmp/app/node_modules","ruleId":"node-modules"}"#)
                .unwrap();
        assert_eq!(req.path, PathBuf::from("/tmp/app/node_modules"));
        assert_eq!(req.rule_id.as_deref(), Some("node-modules"));

        let req_minimal: CleanRequestItem =
            serde_json::from_str(r#"{"path":"/tmp/app/target"}"#).unwrap();
        assert!(req_minimal.rule_id.is_none());

        assert_eq!(
            serde_json::from_str::<CleanMode>(r#""trash""#).unwrap(),
            CleanMode::Trash
        );
        assert_eq!(
            serde_json::from_str::<CleanMode>(r#""permanent""#).unwrap(),
            CleanMode::Permanent
        );

        let res = CleanResult {
            mode: CleanMode::Trash,
            items: vec![CleanItemResult {
                path: PathBuf::from("/tmp/app/node_modules"),
                rule_id: Some("node-modules".to_string()),
                success: true,
                freed_bytes: 1234,
                error: None,
            }],
            succeeded_count: 1,
            failed_count: 0,
            total_freed_bytes: 1234,
            duration_ms: 5,
        };
        let json = serde_json::to_value(&res).unwrap();
        assert_eq!(json["mode"], "trash");
        assert_eq!(json["succeededCount"], 1);
        assert_eq!(json["failedCount"], 0);
        assert_eq!(json["totalFreedBytes"], 1234);
        assert_eq!(json["durationMs"], 5);
        assert_eq!(json["items"][0]["ruleId"], "node-modules");
        assert_eq!(json["items"][0]["freedBytes"], 1234);
        assert!(json["items"][0]["error"].is_null());
    }

    #[test]
    #[ignore = "moves a temp directory to the real OS Recycle Bin / Trash; run manually with -- --ignored"]
    fn manual_trash_mode_moves_valid_target_to_system_trash() {
        let tmp = TempDir::new().unwrap();
        let app = tmp.path().join("manual-trash-app");
        write_bytes(&app.join("package.json"), br#"{"name":"trash-demo"}"#);
        let nm = app.join("node_modules");
        write_bytes(&nm.join("pkg.js"), &[b'T'; 64]);

        let result = clean_items(
            &[CleanRequestItem {
                path: nm.clone(),
                rule_id: Some("node-modules".to_string()),
            }],
            CleanMode::Trash,
        );

        assert_eq!(result.succeeded_count, 1);
        assert_eq!(result.total_freed_bytes, 64);
        assert!(!nm.exists());
    }
}
