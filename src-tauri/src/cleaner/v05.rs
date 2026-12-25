//! v0.5 Beta safe batch cleaner with `ScanSessionState` lookup, mandatory pre-delete
//! re-verification, `keep_rust_release` protection, and best-effort JSON audit logging.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit;
use crate::cleaner::{
    clear_readonly, format_trash_error, prepare_trash_path, remove_dir_recursive,
    remove_symlink_or_reparse, verify_target_before_delete, CleanRequestItem, VerifiedTarget,
};
use crate::models::{
    AuditLogEntry, AuditStatus, CleanFailure, CleanMode, CleanReport, CleanRequest,
};
use crate::rules::path_norm::has_reparse_ancestor;
use crate::rules::{default_rules, is_blacklisted, is_symlink_or_reparse, strip_verbatim_prefix};
use crate::scanner::measure_directory_size;
use crate::scanner::v05::{CachedSlimTarget, ScanSessionState};

static AUDIT_ID_SEQ: AtomicU64 = AtomicU64::new(0);

struct ProjectAuditAccumulator {
    project_name: String,
    project_root: String,
    cleaned_items: Vec<String>,
    freed_bytes: u64,
    succeeded_count: usize,
    errors: Vec<String>,
}

/// Executes a v0.5 cleanup batch using only targets resolved from `session_state`.
///
/// Guarantees:
/// - Never accepts arbitrary client paths bypassing `ScanSessionState`.
/// - Re-verifies blacklist, symlink/junction, and mandatory T1 anchor rules before deletion.
/// - Preserves `target/` and `target/release/` when `keep_rust_release == true`.
/// - Isolates per-item/per-child errors into `CleanReport.failed_items` without aborting the batch.
/// - Best-effort audit persistence: logging failure warns to stderr and never aborts cleanup.
pub fn clean_items_v05(
    request: &CleanRequest,
    session_state: &ScanSessionState,
    audit_log_path: Option<&Path>,
) -> CleanReport {
    let mut freed_bytes = 0u64;
    let mut succeeded_count = 0usize;
    let mut failed_items = Vec::new();
    let mut seen_ids = HashSet::new();

    let mut project_order: Vec<String> = Vec::new();
    let mut project_audits: HashMap<String, ProjectAuditAccumulator> = HashMap::new();
    let mut unknown_errors: Vec<String> = Vec::new();

    for raw_id in &request.item_ids {
        let item_id = raw_id.trim();
        if !seen_ids.insert(item_id.to_string()) {
            continue;
        }

        let Some(cached) = session_state.get(item_id) else {
            let reason = "item_id not found in active scan session (expired or invalid); please re-scan workspace".to_string();
            failed_items.push(CleanFailure {
                path: item_id.to_string(),
                reason: reason.clone(),
            });
            unknown_errors.push(format!("{item_id}: {reason}"));
            continue;
        };

        let project_key = cached.project_root.clone();
        if !project_audits.contains_key(&project_key) {
            project_order.push(project_key.clone());
            project_audits.insert(
                project_key.clone(),
                ProjectAuditAccumulator {
                    project_name: cached.project_name.clone(),
                    project_root: cached.project_root.clone(),
                    cleaned_items: Vec::new(),
                    freed_bytes: 0,
                    succeeded_count: 0,
                    errors: Vec::new(),
                },
            );
        }

        let outcome = execute_cached_target(&cached, request.mode, request.keep_rust_release);
        freed_bytes = freed_bytes.saturating_add(outcome.freed_bytes);

        let proj = project_audits
            .get_mut(&project_key)
            .expect("project audit entry inserted above");
        proj.freed_bytes = proj.freed_bytes.saturating_add(outcome.freed_bytes);

        if outcome.failures.is_empty() {
            succeeded_count = succeeded_count.saturating_add(1);
            session_state.remove(item_id);
            proj.succeeded_count = proj.succeeded_count.saturating_add(1);
            proj.cleaned_items.push(cached.relative_path.clone());
        } else {
            for failure in outcome.failures {
                proj.errors
                    .push(format!("{}: {}", failure.path, failure.reason));
                failed_items.push(failure);
            }
        }
    }

    let audit_log_id = persist_audit_entries(
        audit_log_path,
        request.mode,
        project_order,
        project_audits,
        unknown_errors,
    );

    CleanReport {
        freed_bytes,
        succeeded_count,
        failed_items,
        audit_log_id,
    }
}

struct TargetCleanOutcome {
    freed_bytes: u64,
    failures: Vec<CleanFailure>,
}

fn execute_cached_target(
    cached: &CachedSlimTarget,
    mode: CleanMode,
    keep_rust_release: bool,
) -> TargetCleanOutcome {
    let req_item = CleanRequestItem {
        path: PathBuf::from(&cached.path),
        rule_id: Some(cached.category.clone()),
    };

    let verified = match verify_target_before_delete(&req_item, default_rules()) {
        Ok(v) => v,
        Err((display_path, reason)) => {
            return TargetCleanOutcome {
                freed_bytes: 0,
                failures: vec![CleanFailure {
                    path: display_path.display().to_string(),
                    reason,
                }],
            };
        }
    };

    if cached.category == "rust-target"
        && verified.rule_id == "rust-target"
        && keep_rust_release
    {
        #[cfg(unix)]
        if let Some(release_id) = probe_non_symlink_release_identity(&verified.fs_path) {
            return clean_rust_target_preserving_release(&verified, mode, Some(release_id));
        }
        #[cfg(not(unix))]
        if has_non_symlink_release_dir(&verified.fs_path) {
            return clean_rust_target_preserving_release(&verified, mode, None);
        }
    }

    clean_whole_target(&verified, mode)
}

fn ensure_no_reparse_ancestor(
    path_fs: &Path,
    display: &str,
    context: &str,
) -> Result<(), CleanFailure> {
    match has_reparse_ancestor(path_fs) {
        Ok(true) => Err(CleanFailure {
            path: display.to_string(),
            reason: format!(
                "refusing to delete path with symlink or reparse-point ancestor {context}: {display}"
            ),
        }),
        Ok(false) => Ok(()),
        Err(err) => Err(CleanFailure {
            path: display.to_string(),
            reason: format!("failed to re-verify path ancestors {context} {display}: {err}"),
        }),
    }
}

fn clean_whole_target(target: &VerifiedTarget, mode: CleanMode) -> TargetCleanOutcome {
    match mode {
        CleanMode::Permanent => {
            let outcome = remove_dir_recursive(&target.fs_path, &target.meta);
            let failures = outcome
                .first_error
                .map(|reason| {
                    vec![CleanFailure {
                        path: target.display_path.display().to_string(),
                        reason,
                    }]
                })
                .unwrap_or_default();
            TargetCleanOutcome {
                freed_bytes: outcome.freed_bytes,
                failures,
            }
        }
        CleanMode::Recycle => {
            let estimated_bytes = measure_directory_size(&target.fs_path);
            let display = target.display_path.display().to_string();
            if let Err(failure) = ensure_no_reparse_ancestor(
                &target.fs_path,
                &display,
                "before moving to recycle bin",
            ) {
                return TargetCleanOutcome {
                    freed_bytes: 0,
                    failures: vec![failure],
                };
            }
            let trash_path = prepare_trash_path(&target.fs_path);
            match trash::delete(&trash_path) {
                Ok(()) => TargetCleanOutcome {
                    freed_bytes: estimated_bytes,
                    failures: Vec::new(),
                },
                Err(err) => TargetCleanOutcome {
                    freed_bytes: 0,
                    failures: vec![CleanFailure {
                        path: target.display_path.display().to_string(),
                        reason: format_trash_error(&err),
                    }],
                },
            }
        }
    }
}

/// Cleans direct children of a verified Rust `target/` directory while keeping `target/`
/// and `target/release/` completely untouched.
fn clean_rust_target_preserving_release(
    target: &VerifiedTarget,
    mode: CleanMode,
    release_identity: Option<(u64, u64)>,
) -> TargetCleanOutcome {
    let entries = match std::fs::read_dir(&target.fs_path) {
        Ok(rd) => rd,
        Err(err) => {
            return TargetCleanOutcome {
                freed_bytes: 0,
                failures: vec![CleanFailure {
                    path: target.display_path.display().to_string(),
                    reason: format!("failed to read target directory: {err}"),
                }],
            };
        }
    };

    let mut freed_bytes = 0u64;
    let mut failures = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                failures.push(CleanFailure {
                    path: target.display_path.display().to_string(),
                    reason: format!("failed to read target entry: {err}"),
                });
                continue;
            }
        };

        if is_release_dir_name(&entry.file_name()) {
            continue;
        }

        let child_fs = entry.path();
        let child_display = strip_verbatim_prefix(&child_fs).display().to_string();

        if is_blacklisted(&child_fs) {
            failures.push(CleanFailure {
                path: child_display,
                reason: "refusing to delete blacklisted child path".to_string(),
            });
            continue;
        }

        let meta = match std::fs::symlink_metadata(&child_fs) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                failures.push(CleanFailure {
                    path: child_display,
                    reason: format!("failed to inspect child entry: {err}"),
                });
                continue;
            }
        };

        #[cfg(unix)]
        if !is_symlink_or_reparse(&meta) && meta.is_dir() {
            use std::os::unix::fs::MetadataExt;
            if should_skip_release_entry(
                &entry.file_name(),
                Some((meta.dev(), meta.ino())),
                release_identity,
            ) {
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = release_identity;

        if is_symlink_or_reparse(&meta) {
            // Unlink only the link/junction itself; never touch or traverse its target.
            if let Err(err) = remove_symlink_or_reparse(&child_fs, &meta) {
                if err.kind() != ErrorKind::NotFound {
                    failures.push(CleanFailure {
                        path: child_display,
                        reason: format!("failed to unlink symlink or junction: {err}"),
                    });
                }
            }
            continue;
        }

        if meta.is_dir() {
            match has_reparse_ancestor(&child_fs) {
                Ok(true) => {
                    failures.push(CleanFailure {
                        path: child_display,
                        reason: "refusing to delete child directory with symlink or reparse-point ancestor".to_string(),
                    });
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    failures.push(CleanFailure {
                        path: child_display,
                        reason: format!("failed to re-verify child path ancestors: {err}"),
                    });
                    continue;
                }
            }
            match mode {
                CleanMode::Permanent => {
                    let outcome = remove_dir_recursive(&child_fs, &meta);
                    freed_bytes = freed_bytes.saturating_add(outcome.freed_bytes);
                    if let Some(reason) = outcome.first_error {
                        failures.push(CleanFailure {
                            path: child_display,
                            reason,
                        });
                    }
                }
                CleanMode::Recycle => {
                    let est = measure_directory_size(&child_fs);
                    if let Err(failure) = ensure_no_reparse_ancestor(
                        &child_fs,
                        &child_display,
                        "before moving child directory to recycle bin",
                    ) {
                        failures.push(failure);
                        continue;
                    }
                    let trash_path = prepare_trash_path(&child_fs);
                    match trash::delete(&trash_path) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(est);
                        }
                        Err(err) => {
                            failures.push(CleanFailure {
                                path: child_display,
                                reason: format_trash_error(&err),
                            });
                        }
                    }
                }
            }
        } else {
            let file_size = if meta.is_file() { meta.len() } else { 0 };
            if let Err(failure) =
                ensure_no_reparse_ancestor(&child_fs, &child_display, "before deleting child file")
            {
                failures.push(failure);
                continue;
            }
            match mode {
                CleanMode::Permanent => {
                    clear_readonly(&child_fs, &meta);
                    match std::fs::remove_file(&child_fs) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(file_size);
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => {
                            failures.push(CleanFailure {
                                path: child_display,
                                reason: format!("failed to delete file: {err}"),
                            });
                        }
                    }
                }
                CleanMode::Recycle => {
                    let trash_path = prepare_trash_path(&child_fs);
                    match trash::delete(&trash_path) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(file_size);
                        }
                        Err(err) => {
                            failures.push(CleanFailure {
                                path: child_display,
                                reason: format_trash_error(&err),
                            });
                        }
                    }
                }
            }
        }
    }

    TargetCleanOutcome {
        freed_bytes,
        failures,
    }
}

#[cfg(not(unix))]
fn has_non_symlink_release_dir(target_fs: &Path) -> bool {
    let release_fs = target_fs.join("release");
    match std::fs::symlink_metadata(&release_fs) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_dir(),
        Err(_) => false,
    }
}

#[cfg(unix)]
fn probe_non_symlink_release_identity(target_fs: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let release_fs = target_fs.join("release");
    let meta = std::fs::symlink_metadata(&release_fs).ok()?;
    if !is_symlink_or_reparse(&meta) && meta.is_dir() {
        Some((meta.dev(), meta.ino()))
    } else {
        None
    }
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn should_skip_release_entry(
    name: &OsStr,
    entry_identity: Option<(u64, u64)>,
    release_identity: Option<(u64, u64)>,
) -> bool {
    if is_release_dir_name(name) {
        return true;
    }
    matches!((entry_identity, release_identity), (Some(a), Some(b)) if a == b)
}

fn is_release_dir_name(name: &OsStr) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    #[cfg(windows)]
    {
        s.eq_ignore_ascii_case("release")
    }
    #[cfg(not(windows))]
    {
        s == "release"
    }
}

fn persist_audit_entries(
    audit_log_path: Option<&Path>,
    mode: CleanMode,
    project_order: Vec<String>,
    mut project_audits: HashMap<String, ProjectAuditAccumulator>,
    unknown_errors: Vec<String>,
) -> Option<String> {
    let path = audit_log_path?;
    let now_ms = current_unix_ms();
    let mut entries = Vec::new();

    for key in project_order {
        let Some(proj) = project_audits.remove(&key) else {
            continue;
        };

        let status = if proj.errors.is_empty() && proj.succeeded_count > 0 {
            AuditStatus::Success
        } else if proj.succeeded_count > 0 || proj.freed_bytes > 0 {
            AuditStatus::Partial
        } else {
            AuditStatus::Failed
        };

        let error_msg = if proj.errors.is_empty() {
            None
        } else {
            Some(proj.errors.join("; "))
        };

        entries.push(AuditLogEntry {
            id: next_audit_id(now_ms),
            timestamp: now_ms,
            project_name: proj.project_name,
            project_root: proj.project_root,
            cleaned_items: proj.cleaned_items,
            freed_bytes: proj.freed_bytes,
            mode,
            status,
            error_msg,
        });
    }

    if entries.is_empty() && !unknown_errors.is_empty() {
        entries.push(AuditLogEntry {
            id: next_audit_id(now_ms),
            timestamp: now_ms,
            project_name: "Unknown".to_string(),
            project_root: String::new(),
            cleaned_items: Vec::new(),
            freed_bytes: 0,
            mode,
            status: AuditStatus::Failed,
            error_msg: Some(unknown_errors.join("; ")),
        });
    }

    if entries.is_empty() {
        return None;
    }

    let primary_id = entries[0].id.clone();
    match audit::append_audit_logs(path, entries) {
        Ok(()) => Some(primary_id),
        Err(err) => {
            eprintln!("[RepoSlim] warning: failed to persist audit log: {err}");
            None
        }
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn next_audit_id(now_ms: i64) -> String {
    let seq = AUDIT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("audit-{now_ms}-{seq:04x}")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::rules::to_fs_path;
    use crate::scanner::v05::scan_workspace_with_cache;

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
    fn keep_rust_release_preserves_release_dir_and_cleans_other_target_artifacts() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let app = workspace.join("rust-service");

        write_bytes(&app.join("Cargo.toml"), b"[package]\nname=\"svc\"\n");
        write_bytes(&app.join("src/main.rs"), b"fn main() {}");

        let release_bin = app.join("target/release/svc.exe");
        let release_dep = app.join("target/release/deps/libsvc.rlib");
        write_bytes(&release_bin, &[b'R'; 4096]);
        write_bytes(&release_dep, &[b'D'; 512]);

        let debug_bin = app.join("target/debug/svc.exe");
        let incr_cache = app.join("target/incremental/session/cache.bin");
        let loose_file = app.join("target/.rustc_info.json");
        write_bytes(&debug_bin, &[b'd'; 2048]);
        write_bytes(&incr_cache, &[b'i'; 1024]);
        write_bytes(&loose_file, &[b'j'; 128]);

        let (scan, cache) = scan_workspace_with_cache(&workspace).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(cache);

        let item = &scan.projects[0].items[0];
        assert!(item.has_rust_release);

        let audit_path = tmp.path().join("audit_logs.json");
        let report = clean_items_v05(
            &CleanRequest {
                item_ids: vec![item.id.clone()],
                mode: CleanMode::Permanent,
                keep_rust_release: true,
            },
            &session,
            Some(&audit_path),
        );

        let expected_freed = 2048 + 1024 + 128;
        assert_eq!(report.succeeded_count, 1);
        assert!(report.failed_items.is_empty());
        assert_eq!(report.freed_bytes, expected_freed);
        assert!(report.audit_log_id.is_some());
        assert!(session.is_empty());

        // target/ and target/release/ artifacts remain intact
        assert!(app.join("target").is_dir());
        assert_eq!(fs::read(&release_bin).unwrap(), vec![b'R'; 4096]);
        assert_eq!(fs::read(&release_dep).unwrap(), vec![b'D'; 512]);

        // debug, incremental, and loose files are deleted
        assert!(!app.join("target/debug").exists());
        assert!(!app.join("target/incremental").exists());
        assert!(!loose_file.exists());

        // Audit log recorded accurately
        let logs = audit::read_audit_logs(&audit_path, None).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].id, report.audit_log_id.unwrap());
        assert_eq!(logs[0].project_name, "rust-service");
        assert_eq!(logs[0].freed_bytes, expected_freed);
        assert_eq!(logs[0].status, AuditStatus::Success);
    }

    #[test]
    fn cleans_artifacts_with_nested_symlinks_or_junctions_without_touching_external_target() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let external = tmp.path().join("precious-external");
        let external_secret = external.join("important.dat");
        write_bytes(&external_secret, &[b'P'; 4096]);

        // 1. Node project with nested junction inside node_modules
        let node_app = workspace.join("web-app");
        write_bytes(&node_app.join("package.json"), br#"{"name":"web"}"#);
        write_bytes(&node_app.join("node_modules/pkg/index.js"), &[b'N'; 512]);
        let nm_link = node_app.join("node_modules/linked-external");
        create_dir_link(&external, &nm_link);

        // 2. Rust project with direct junction inside target/ under keep_rust_release
        let rust_app = workspace.join("rust-app");
        write_bytes(&rust_app.join("Cargo.toml"), b"[package]\nname=\"r\"\n");
        write_bytes(&rust_app.join("target/release/app.exe"), &[b'R'; 1024]);
        write_bytes(&rust_app.join("target/debug/app.exe"), &[b'D'; 256]);
        let target_link = rust_app.join("target/linked-external");
        create_dir_link(&external, &target_link);

        let (scan, cache) = scan_workspace_with_cache(&workspace).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(cache);

        let all_ids: Vec<String> = scan
            .projects
            .iter()
            .flat_map(|p| p.items.iter().map(|i| i.id.clone()))
            .collect();
        assert_eq!(all_ids.len(), 2);

        let report = clean_items_v05(
            &CleanRequest {
                item_ids: all_ids,
                mode: CleanMode::Permanent,
                keep_rust_release: true,
            },
            &session,
            None,
        );

        assert_eq!(report.succeeded_count, 2);
        assert!(report.failed_items.is_empty());
        assert_eq!(report.freed_bytes, 512 + 256);

        // External target must be 100% untouched
        assert_eq!(fs::read(&external_secret).unwrap(), vec![b'P'; 4096]);
        // Artifacts cleaned safely
        assert!(!node_app.join("node_modules").exists());
        assert!(rust_app.join("target/release/app.exe").exists());
        assert!(!rust_app.join("target/debug").exists());
        assert!(!target_link.exists());
    }

    #[test]
    fn isolates_invalid_ids_in_mixed_batch_and_tolerates_audit_write_failure() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let app = workspace.join("mixed-node");

        write_bytes(&app.join("package.json"), br#"{"name":"mixed"}"#);
        write_bytes(&app.join("node_modules/a/index.js"), &[b'M'; 768]);

        let (scan, cache) = scan_workspace_with_cache(&workspace).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(cache);

        let valid_id = scan.projects[0].items[0].id.clone();

        // Pass an existing directory as audit_log_path to force audit persistence failure
        let unwritable_audit_path = tmp.path().join("dir-blocking-audit-file");
        fs::create_dir_all(&unwritable_audit_path).unwrap();

        let report = clean_items_v05(
            &CleanRequest {
                item_ids: vec![
                    "item-nonexistent-deadbeef".to_string(),
                    valid_id.clone(),
                    app.join("package.json").display().to_string(),
                ],
                mode: CleanMode::Permanent,
                keep_rust_release: false,
            },
            &session,
            Some(&unwritable_audit_path),
        );

        assert_eq!(report.succeeded_count, 1);
        assert_eq!(report.failed_items.len(), 2);
        assert_eq!(report.freed_bytes, 768);
        // Audit write failed, so audit_log_id must be None without failing cleanup
        assert!(report.audit_log_id.is_none());

        // Valid target was deleted and evicted from session cache; anchor file untouched
        assert!(!app.join("node_modules").exists());
        assert!(app.join("package.json").exists());
        assert!(session.get(&valid_id).is_none());
    }

    #[test]
    fn keep_rust_release_does_not_affect_maven_or_scala_target_dirs() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");

        let rust_app = workspace.join("rust-svc");
        write_bytes(&rust_app.join("Cargo.toml"), b"[package]\nname=\"svc\"\n");
        write_bytes(&rust_app.join("target/release/svc.exe"), &[b'R'; 512]);
        write_bytes(&rust_app.join("target/debug/svc.exe"), &[b'D'; 256]);

        let maven_app = workspace.join("maven-svc");
        write_bytes(&maven_app.join("pom.xml"), b"<project/>");
        write_bytes(&maven_app.join("target/release/svc.jar"), &[b'M'; 512]);
        write_bytes(&maven_app.join("target/classes/Main.class"), &[b'C'; 256]);

        let scala_app = workspace.join("scala-svc");
        write_bytes(&scala_app.join("build.sbt"), b"name := \"svc\"\n");
        write_bytes(&scala_app.join("target/release/svc.jar"), &[b'S'; 512]);

        let (scan, cache) = scan_workspace_with_cache(&workspace).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(cache);

        let all_ids: Vec<String> = scan
            .projects
            .iter()
            .flat_map(|p| p.items.iter().map(|i| i.id.clone()))
            .collect();
        assert_eq!(all_ids.len(), 3);

        let report = clean_items_v05(
            &CleanRequest {
                item_ids: all_ids,
                mode: CleanMode::Permanent,
                keep_rust_release: true,
            },
            &session,
            None,
        );

        assert_eq!(report.succeeded_count, 3);
        assert!(report.failed_items.is_empty());
        assert_eq!(report.freed_bytes, 256 + 512 + 256 + 512);

        // Rust release is preserved while debug is deleted
        assert!(rust_app.join("target/release/svc.exe").exists());
        assert!(!rust_app.join("target/debug").exists());

        // Maven & Scala target/ (including target/release/) are fully deleted
        assert!(!maven_app.join("target").exists());
        assert!(!scala_app.join("target").exists());
    }

    #[cfg(windows)]
    #[test]
    fn clean_items_v05_blocks_target_after_ancestor_replaced_with_junction() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let project = workspace.join("Project");
        write_bytes(&project.join("package.json"), br#"{"name":"orig"}"#);
        write_bytes(&project.join("node_modules/a/index.js"), &[b'A'; 512]);

        let other_project = tmp.path().join("precious_other_project");
        write_bytes(&other_project.join("package.json"), br#"{"name":"other"}"#);
        let other_nm_file = other_project.join("node_modules/keep/secret.js");
        write_bytes(&other_nm_file, &[b'P'; 1024]);

        // 1. Scan clean workspace first so item_id is cached in ScanSessionState.
        let (scan, cache) = scan_workspace_with_cache(&workspace).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(cache);
        let item_id = scan.projects[0].items[0].id.clone();

        // 2. TOCTOU simulation: replace `ws\Project` with a junction pointing to `precious_other_project`.
        fs::remove_dir_all(&project).unwrap();
        create_dir_link(&other_project, &project);

        // 3. Both v05 cleaner and low-level cleaner must block deletion and keep external files intact.
        for mode in [CleanMode::Permanent, CleanMode::Recycle] {
            let report = clean_items_v05(
                &CleanRequest {
                    item_ids: vec![item_id.clone()],
                    mode,
                    keep_rust_release: false,
                },
                &session,
                None,
            );
            assert_eq!(report.succeeded_count, 0);
            assert_eq!(report.failed_items.len(), 1);
            assert_eq!(report.freed_bytes, 0);
        }

        assert!(verify_target_before_delete(
            &CleanRequestItem {
                path: project.join("node_modules"),
                rule_id: Some("node-modules".to_string()),
            },
            default_rules(),
        )
        .is_err());

        assert_eq!(fs::read(&other_nm_file).unwrap(), vec![b'P'; 1024]);
        let _ = fs::remove_dir(&project);
    }

    #[test]
    fn should_skip_release_entry_matches_unix_identity_for_capitalized_release() {
        assert!(should_skip_release_entry(
            OsStr::new("Release"),
            Some((1, 42)),
            Some((1, 42)),
        ));
        #[cfg(not(windows))]
        assert!(!should_skip_release_entry(
            OsStr::new("Release"),
            Some((1, 99)),
            Some((1, 42)),
        ));
        #[cfg(windows)]
        assert!(should_skip_release_entry(
            OsStr::new("Release"),
            Some((1, 99)),
            Some((1, 42)),
        ));
        assert!(should_skip_release_entry(
            OsStr::new("release"),
            None,
            None,
        ));
    }
}
