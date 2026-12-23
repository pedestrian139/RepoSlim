//! Read-only concurrent directory traversal, rule matching, pruning, and size aggregation.
//! Never modifies the filesystem.

pub mod v05;

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;

use crate::rules::path_norm::{entry_symlink_metadata, has_reparse_ancestor};
use crate::rules::registry::match_verified_dir_fs;
use crate::rules::{
    default_rules, is_blacklisted_with_home, is_symlink_or_reparse, match_directory_with_rules,
    strip_verbatim_prefix, to_fs_path, user_home_dir, CleanRule, Ecosystem,
};

/// A single matched build-artifact directory discovered during scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanItem {
    /// Display path to the matched artifact directory.
    pub path: PathBuf,
    /// ID of the T1 rule that matched this directory.
    pub rule_id: String,
    /// Human-readable rule name.
    pub rule_name: String,
    /// Ecosystem classification (Node, Rust, Python, Java/Gradle).
    pub ecosystem: Ecosystem,
    /// Path to the mandatory anchor file that validated this match.
    pub anchor_path: PathBuf,
    /// Total bytes across all regular files inside this directory.
    pub size_bytes: u64,
    /// Total number of regular files inside this directory.
    pub file_count: u64,
}

/// Summary of a completed read-only scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    /// Root directory scanned.
    pub root_path: PathBuf,
    /// Matched T1 artifact directories, sorted by `size_bytes` descending then `path` ascending.
    pub items: Vec<ScanItem>,
    /// Sum of `size_bytes` across all matched items.
    pub total_reclaimable_bytes: u64,
    /// Total scan wall-clock time in milliseconds.
    pub duration_ms: u64,
    /// Count of skipped entries (blacklisted dirs, symlinks/junctions, permission-denied or unreadable entries).
    pub skipped_count: u64,
    /// Subset of `skipped_count` caused specifically by permission-denied errors.
    pub permission_denied_count: u64,
}

/// Errors returned when the scan root itself cannot be safely scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
pub enum ScanError {
    BlacklistedRoot(String),
    SymlinkRoot(String),
    NotFound(String),
    NotADirectory(String),
    Io(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlacklistedRoot(p) => write!(f, "refusing to scan blacklisted path: {p}"),
            Self::SymlinkRoot(p) => write!(f, "refusing to scan symlink or reparse point: {p}"),
            Self::NotFound(p) => write!(f, "scan root does not exist: {p}"),
            Self::NotADirectory(p) => write!(f, "scan root is not a directory: {p}"),
            Self::Io(msg) => write!(f, "I/O error while opening scan root: {msg}"),
        }
    }
}

impl std::error::Error for ScanError {}

#[derive(Default)]
struct DirStats {
    size_bytes: u64,
    file_count: u64,
    skipped_count: u64,
    permission_denied_count: u64,
}

impl DirStats {
    fn merge(mut self, other: Self) -> Self {
        self.size_bytes = self.size_bytes.saturating_add(other.size_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.skipped_count = self.skipped_count.saturating_add(other.skipped_count);
        self.permission_denied_count = self
            .permission_denied_count
            .saturating_add(other.permission_denied_count);
        self
    }
}

#[derive(Default)]
struct PartialScan {
    items: Vec<ScanItem>,
    skipped_count: u64,
    permission_denied_count: u64,
}

impl PartialScan {
    fn merge(mut self, mut other: Self) -> Self {
        self.items.append(&mut other.items);
        self.skipped_count = self.skipped_count.saturating_add(other.skipped_count);
        self.permission_denied_count = self
            .permission_denied_count
            .saturating_add(other.permission_denied_count);
        self
    }
}

/// Scans `root` concurrently using the default T1 rules.
///
/// Guarantees:
/// - Strictly read-only (never modifies the filesystem).
/// - Never follows symlinks or Windows reparse points/junctions (`symlink_metadata` everywhere).
/// - Never enters blacklisted directories (`.git`, `.env`, `.ssh`, system roots).
/// - Prunes immediately upon a verified T1 rule hit and measures size/file count concurrently.
pub fn scan_directory(root: &Path) -> Result<ScanResult, ScanError> {
    scan_directory_with_rules(root, default_rules())
}

/// Measures total regular-file bytes inside `dir`, strictly skipping symlinks and reparse points.
pub fn measure_directory_size(dir: &Path) -> u64 {
    crate::rules::path_norm::measure_dir_tree_no_follow(dir).0
}

/// Strips trailing path separators (preserving drive/filesystem roots like `C:\` and `/`)
/// so Windows `symlink_metadata` inspects a directory junction itself rather than traversing it.
pub(crate) fn strip_trailing_separators(path: &Path) -> PathBuf {
    let raw = strip_verbatim_prefix(path).to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        let mut s = raw;
        while s.ends_with('\\') || s.ends_with('/') {
            let bytes = s.as_bytes();
            let is_bare_root = bytes.len() == 1;
            let is_drive_root =
                bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            if is_bare_root || is_drive_root {
                break;
            }
            s.pop();
        }
        PathBuf::from(s)
    }
    #[cfg(not(windows))]
    {
        let mut s = raw;
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        PathBuf::from(s)
    }
}

/// Scans `root` concurrently using a custom rule set.
pub fn scan_directory_with_rules(root: &Path, rules: &[CleanRule]) -> Result<ScanResult, ScanError> {
    let started = Instant::now();
    let trimmed_root = strip_trailing_separators(root);
    let root_fs = to_fs_path(&trimmed_root);
    let root_display = strip_verbatim_prefix(&root_fs);

    let home = user_home_dir();
    if is_blacklisted_with_home(&root_fs, home.as_deref()) {
        return Err(ScanError::BlacklistedRoot(
            root_display.display().to_string(),
        ));
    }

    match has_reparse_ancestor(&root_fs) {
        Ok(true) => return Err(ScanError::SymlinkRoot(root_display.display().to_string())),
        Ok(false) => {}
        Err(err) => {
            return Err(ScanError::Io(format!("{}: {err}", root_display.display())));
        }
    }

    let meta = std::fs::symlink_metadata(&root_fs).map_err(|err| match err.kind() {
        ErrorKind::NotFound => ScanError::NotFound(root_display.display().to_string()),
        _ => ScanError::Io(format!("{}: {err}", root_display.display())),
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(ScanError::SymlinkRoot(root_display.display().to_string()));
    }
    if !meta.is_dir() {
        return Err(ScanError::NotADirectory(
            root_display.display().to_string(),
        ));
    }

    // If the caller pointed directly at a matched T1 artifact directory, prune immediately.
    let mut partial = if let Some(matched) = match_directory_with_rules(&root_fs, rules) {
        let stats = measure_dir_fs(&root_fs);
        PartialScan {
            items: vec![ScanItem {
                path: root_display.clone(),
                rule_id: matched.rule_id.to_string(),
                rule_name: matched.rule_name.to_string(),
                ecosystem: matched.ecosystem,
                anchor_path: matched.anchor_path,
                size_bytes: stats.size_bytes,
                file_count: stats.file_count,
            }],
            skipped_count: stats.skipped_count,
            permission_denied_count: stats.permission_denied_count,
        }
    } else {
        scan_dir_recursive(&root_fs, rules, home.as_deref())
    };

    partial.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_reclaimable_bytes = partial
        .items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    Ok(ScanResult {
        root_path: root_display,
        items: partial.items,
        total_reclaimable_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        skipped_count: partial.skipped_count,
        permission_denied_count: partial.permission_denied_count,
    })
}

fn scan_dir_recursive(dir_fs: &Path, rules: &[CleanRule], home: Option<&Path>) -> PartialScan {
    let entries = match std::fs::read_dir(dir_fs) {
        Ok(rd) => rd,
        Err(err) => {
            return PartialScan {
                items: Vec::new(),
                skipped_count: 1,
                permission_denied_count: u64::from(err.kind() == ErrorKind::PermissionDenied),
            };
        }
    };

    let mut local_skipped = 0u64;
    let mut local_perm_denied = 0u64;
    let mut subdirs = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                local_skipped += 1;
                if err.kind() == ErrorKind::PermissionDenied {
                    local_perm_denied += 1;
                }
                continue;
            }
        };

        // Zero-extra-syscall on Windows via cached WIN32_FIND_DATAW (never follows symlinks).
        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(err) => {
                local_skipped += 1;
                if err.kind() == ErrorKind::PermissionDenied {
                    local_perm_denied += 1;
                }
                continue;
            }
        };

        // Never follow symlinks or Windows directory junctions/reparse points.
        if is_symlink_or_reparse(&meta) {
            local_skipped += 1;
            continue;
        }

        if !meta.is_dir() {
            continue;
        }

        let child_fs = entry.path();

        // Hardcoded blacklist: never enter or match.
        if is_blacklisted_with_home(&child_fs, home) {
            local_skipped += 1;
            continue;
        }

        subdirs.push(child_fs);
    }

    let child_scan = subdirs
        .into_par_iter()
        .map(|subdir_fs| {
            let matched = subdir_fs
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|name| match_verified_dir_fs(&subdir_fs, name, rules));
            if let Some(matched) = matched {
                // Hit-and-prune: stop rule traversal and measure total bytes/files concurrently.
                let stats = measure_dir_fs(&subdir_fs);
                PartialScan {
                    items: vec![ScanItem {
                        path: strip_verbatim_prefix(&subdir_fs),
                        rule_id: matched.rule_id.to_string(),
                        rule_name: matched.rule_name.to_string(),
                        ecosystem: matched.ecosystem,
                        anchor_path: matched.anchor_path,
                        size_bytes: stats.size_bytes,
                        file_count: stats.file_count,
                    }],
                    skipped_count: stats.skipped_count,
                    permission_denied_count: stats.permission_denied_count,
                }
            } else {
                scan_dir_recursive(&subdir_fs, rules, home)
            }
        })
        .reduce(PartialScan::default, PartialScan::merge);

    PartialScan {
        items: child_scan.items,
        skipped_count: local_skipped.saturating_add(child_scan.skipped_count),
        permission_denied_count: local_perm_denied.saturating_add(child_scan.permission_denied_count),
    }
}

/// Concurrently sums total bytes and regular file count inside `dir_fs`,
/// strictly skipping any symlinks or Windows reparse points.
fn measure_dir_fs(dir_fs: &Path) -> DirStats {
    let entries = match std::fs::read_dir(dir_fs) {
        Ok(rd) => rd,
        Err(err) => {
            return DirStats {
                size_bytes: 0,
                file_count: 0,
                skipped_count: 1,
                permission_denied_count: u64::from(err.kind() == ErrorKind::PermissionDenied),
            };
        }
    };

    let mut local = DirStats::default();
    let mut subdirs = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                local.skipped_count += 1;
                if err.kind() == ErrorKind::PermissionDenied {
                    local.permission_denied_count += 1;
                }
                continue;
            }
        };

        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(err) => {
                local.skipped_count += 1;
                if err.kind() == ErrorKind::PermissionDenied {
                    local.permission_denied_count += 1;
                }
                continue;
            }
        };

        // Never follow symlinks or Windows reparse points while measuring size.
        if is_symlink_or_reparse(&meta) {
            local.skipped_count += 1;
            continue;
        }

        if meta.is_file() {
            local.size_bytes = local.size_bytes.saturating_add(meta.len());
            local.file_count = local.file_count.saturating_add(1);
        } else if meta.is_dir() {
            subdirs.push(entry.path());
        }
    }

    if subdirs.is_empty() {
        return local;
    }

    let child_stats = subdirs
        .into_par_iter()
        .map(|d| measure_dir_fs(&d))
        .reduce(DirStats::default, DirStats::merge);

    local.merge(child_stats)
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

    /// Creates a directory junction on Windows (no admin privileges required via `mklink /J`)
    /// or a directory symlink on Unix.
    fn create_dir_link(target: &Path, link: &Path) {
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        #[cfg(windows)]
        {
            // cmd.exe's `mklink` treats `/` as a switch delimiter, so normalize to `\`.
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
    fn scans_valid_t1_targets_with_accurate_sizes_and_prunes_nested_matches() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Valid Node app with nested node_modules inside node_modules (must be pruned, not duplicated)
        write_bytes(&root.join("app-node/package.json"), br#"{"name":"a"}"#);
        write_bytes(&root.join("app-node/node_modules/pkg/index.js"), &[b'a'; 1000]);
        write_bytes(
            &root.join("app-node/node_modules/pkg/package.json"),
            br#"{"name":"nested"}"#,
        );
        write_bytes(
            &root.join("app-node/node_modules/pkg/node_modules/sub/lib.js"),
            &[b'b'; 500],
        );

        // Valid Rust app
        write_bytes(&root.join("app-rust/Cargo.toml"), b"[package]\nname=\"r\"\n");
        write_bytes(&root.join("app-rust/target/debug/bin.exe"), &[0u8; 4096]);

        // Valid Python app
        write_bytes(&root.join("app-py/.venv/pyvenv.cfg"), b"home=/usr/bin\n");
        write_bytes(&root.join("app-py/.venv/lib/a.py"), &[b'p'; 200]);

        // Anchorless traps (must be ignored)
        write_bytes(&root.join("trap-rust/target/keep.txt"), &[b'k'; 9999]);
        write_bytes(&root.join("trap-node/node_modules/keep.txt"), &[b'k'; 9999]);

        // Blacklist trap (must be skipped even with package.json inside .git)
        write_bytes(&root.join("trap-git/.git/package.json"), br#"{"name":"git"}"#);
        write_bytes(&root.join("trap-git/.git/node_modules/a.js"), &[b'g'; 800]);

        let result = scan_directory(root).expect("scan should succeed");

        assert_eq!(result.items.len(), 3, "expected exactly 3 valid T1 items");
        assert!(result.skipped_count >= 1, ".git should be counted as skipped");

        // Sorted descending by size_bytes: rust (4096) > node (1517) > py (214)
        assert_eq!(result.items[0].rule_id, "rust-target");
        assert_eq!(result.items[0].size_bytes, 4096);
        assert_eq!(result.items[0].file_count, 1);

        let expected_node_bytes = 1000 + br#"{"name":"nested"}"#.len() as u64 + 500;
        assert_eq!(result.items[1].rule_id, "node-modules");
        assert_eq!(result.items[1].size_bytes, expected_node_bytes);
        assert_eq!(result.items[1].file_count, 3);

        let expected_py_bytes = b"home=/usr/bin\n".len() as u64 + 200;
        assert_eq!(result.items[2].rule_id, "python-venv-dot");
        assert_eq!(result.items[2].size_bytes, expected_py_bytes);
        assert_eq!(result.items[2].file_count, 2);

        assert_eq!(
            result.total_reclaimable_bytes,
            4096 + expected_node_bytes + expected_py_bytes
        );

        let json = serde_json::to_value(&result).expect("ScanResult must serialize");
        assert_eq!(json["totalReclaimableBytes"], result.total_reclaimable_bytes);
        assert_eq!(json["items"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn never_follows_symlinks_or_windows_junctions() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let precious = root.join("precious-data");
        write_bytes(&precious.join("secret.bin"), &[b'S'; 8192]);

        // Trap 1: node_modules itself is a junction/symlink pointing to precious data
        let trap_app = root.join("trap-symlink-app");
        write_bytes(&trap_app.join("package.json"), br#"{"name":"trap"}"#);
        let nm_link = trap_app.join("node_modules");
        create_dir_link(&precious, &nm_link);

        // Trap 2: real node_modules containing an internal junction/symlink to precious data
        let valid_app = root.join("valid-app");
        write_bytes(&valid_app.join("package.json"), br#"{"name":"valid"}"#);
        write_bytes(&valid_app.join("node_modules/real.js"), &[b'R'; 128]);
        let internal_link = valid_app.join("node_modules/linked-external");
        create_dir_link(&precious, &internal_link);

        let result = scan_directory(root).expect("scan should succeed");

        // Only `valid-app/node_modules` should match, and its size must NOT include `precious` (8192)
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].rule_id, "node-modules");
        assert_eq!(result.items[0].size_bytes, 128);
        assert_eq!(result.items[0].file_count, 1);
        assert!(result.skipped_count >= 2);
        assert!(precious.join("secret.bin").exists());

        // Clean up links explicitly before TempDir drops
        let _ = fs::remove_dir(&nm_link);
        let _ = fs::remove_dir(&internal_link);
    }

    #[test]
    fn scans_windows_long_paths_exceeding_max_path() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let app = root.join("long-path-node");
        write_bytes(&app.join("package.json"), br#"{"name":"long"}"#);

        let mut deep_dir = app.join("node_modules");
        for i in 0..12 {
            deep_dir = deep_dir.join(format!("nested_pkg_segment_{i:02}_padding"));
        }
        let deep_file = deep_dir.join("deep.js");
        assert!(
            deep_file.to_string_lossy().len() > 260,
            "test fixture path should exceed Windows MAX_PATH (260)"
        );
        write_bytes(&deep_file, &[b'L'; 2048]);

        let result = scan_directory(root).expect("long-path scan should succeed");
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].rule_id, "node-modules");
        assert_eq!(result.items[0].size_bytes, 2048);
        assert_eq!(result.items[0].file_count, 1);

        let _ = fs::remove_dir_all(to_fs_path(root));
    }

    #[test]
    fn rejects_blacklisted_or_symlink_scan_root() {
        let tmp = TempDir::new().unwrap();
        let git_root = tmp.path().join(".git");
        fs::create_dir_all(&git_root).unwrap();
        assert!(matches!(
            scan_directory(&git_root),
            Err(ScanError::BlacklistedRoot(_))
        ));

        let real_dir = tmp.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let link_root = tmp.path().join("link-root");
        create_dir_link(&real_dir, &link_root);
        assert!(matches!(
            scan_directory(&link_root),
            Err(ScanError::SymlinkRoot(_))
        ));
        let _ = fs::remove_dir(&link_root);
    }

    #[test]
    fn integration_scan_repo_sandbox_if_present() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("src-tauri should have repo root parent");

        // Check `sandbox-mock/` (created by `npm run sandbox:reset`)
        let sandbox_mock = repo_root.join("sandbox-mock");
        if sandbox_mock.is_dir() {
            let result = scan_directory(&sandbox_mock).expect("sandbox-mock scan should succeed");

            // All 7 valid T1 targets in scripts/create-sandbox.mjs
            assert_eq!(
                result.items.len(),
                7,
                "expected 7 valid T1 targets in sandbox-mock, got: {:#?}",
                result.items
            );

            for item in &result.items {
                let p = item.path.to_string_lossy();
                assert!(!p.contains("trap-anchorless"), "anchorless trap leaked: {p}");
                assert!(!p.contains("trap-symlink"), "symlink/junction trap leaked: {p}");
                assert!(!p.contains("trap-blacklist"), "blacklist trap leaked: {p}");
                assert!(
                    !p.contains("precious-external-data"),
                    "external symlink target leaked: {p}"
                );
            }

            let long_path_item = result
                .items
                .iter()
                .find(|i| i.path.to_string_lossy().contains("valid-long-path-node"))
                .expect("valid-long-path-node/node_modules should be detected");
            assert_eq!(long_path_item.size_bytes, 4 * 1024);
            assert_eq!(long_path_item.file_count, 1);

            let summed: u64 = result.items.iter().map(|i| i.size_bytes).sum();
            assert_eq!(result.total_reclaimable_bytes, summed);
            assert!(result.skipped_count >= 3);
        }

        // Also safely check optional `.sandbox/` if it exists in repo root
        let dot_sandbox = repo_root.join(".sandbox");
        if dot_sandbox.is_dir() {
            let result = scan_directory(&dot_sandbox).expect(".sandbox scan should succeed");
            for item in &result.items {
                assert!(!crate::rules::is_blacklisted(&item.path));
            }
        }
    }

    #[test]
    fn strip_trailing_separators_handles_short_relative_paths_and_roots() {
        #[cfg(windows)]
        {
            assert_eq!(strip_trailing_separators(Path::new(r"C:\")), PathBuf::from(r"C:\"));
            assert_eq!(strip_trailing_separators(Path::new(r"C:\\\")), PathBuf::from(r"C:\"));
            assert_eq!(strip_trailing_separators(Path::new(r"a\")), PathBuf::from("a"));
            assert_eq!(strip_trailing_separators(Path::new(r"ab\")), PathBuf::from("ab"));
            assert_eq!(strip_trailing_separators(Path::new(r"\")), PathBuf::from(r"\"));
            assert_eq!(strip_trailing_separators(Path::new("a/")), PathBuf::from("a"));
        }
        #[cfg(not(windows))]
        {
            assert_eq!(strip_trailing_separators(Path::new("/")), PathBuf::from("/"));
            assert_eq!(strip_trailing_separators(Path::new("a/")), PathBuf::from("a"));
            assert_eq!(strip_trailing_separators(Path::new("ab/")), PathBuf::from("ab"));
        }
    }
}
