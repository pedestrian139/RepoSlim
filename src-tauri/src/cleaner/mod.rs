//! Safe deletion primitives with mandatory pre-delete re-verification.

pub mod v05;

use std::fs::Metadata;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::rules::path_norm::{entry_symlink_metadata, has_reparse_ancestor};
use crate::rules::{
    is_blacklisted, is_symlink_or_reparse, match_directory_with_rules, strip_verbatim_prefix,
    to_fs_path, CleanRule,
};

/// Single clean request item; never trusted blindly, always re-verified before deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequestItem {
    pub path: PathBuf,
    #[serde(default)]
    pub rule_id: Option<String>,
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

/// Strips Windows `\\?\` / `\\?\UNC\` prefixes because Shell Recycle Bin APIs reject them.
pub fn prepare_trash_path(path: &Path) -> PathBuf {
    strip_verbatim_prefix(path)
}

/// Mandatory pre-delete security gate checking empty paths, blacklist, reparse ancestors/target,
/// directory type, T1 anchor rules, and optional expected `rule_id`.
pub(crate) fn verify_target_before_delete(
    item: &CleanRequestItem,
    rules: &[CleanRule],
) -> Result<VerifiedTarget, (PathBuf, String)> {
    let is_blank =
        item.path.as_os_str().is_empty() || item.path.to_str().is_some_and(|s| s.trim().is_empty());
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

/// Recursively deletes a verified non-symlink directory using Rayon parallelism.
/// Never traverses internal symlinks or Windows directory junctions; unlinks only the link itself.
pub(crate) fn remove_dir_recursive(dir_fs: &Path, dir_meta: &Metadata) -> DeleteOutcome {
    clear_readonly(dir_fs, dir_meta);

    let entries = match std::fs::read_dir(dir_fs) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return DeleteOutcome::default(),
        Err(err) => {
            return DeleteOutcome {
                freed_bytes: 0,
                first_error: Some(format!(
                    "{}: {err}",
                    strip_verbatim_prefix(dir_fs).display()
                )),
            };
        }
    };

    let mut local = DeleteOutcome::default();
    let mut subdirs: Vec<(PathBuf, Metadata)> = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                local.record_error(format!(
                    "{}: {err}",
                    strip_verbatim_prefix(dir_fs).display()
                ));
                continue;
            }
        };

        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                local.record_error(format!(
                    "{}: {err}",
                    strip_verbatim_prefix(&entry.path()).display()
                ));
                continue;
            }
        };

        let child_fs = entry.path();
        if is_symlink_or_reparse(&meta) {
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
            Ok(()) => local.freed_bytes = local.freed_bytes.saturating_add(file_size),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => local.record_error(format!(
                "{}: {err}",
                strip_verbatim_prefix(&child_fs).display()
            )),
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
            local.record_error(format!(
                "{}: {err}",
                strip_verbatim_prefix(dir_fs).display()
            ));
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
    use crate::rules::default_rules;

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
        junction::create(target, link).unwrap();
        #[cfg(not(windows))]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[test]
    fn permanent_deletes_readonly_long_path_and_preserves_internal_link_target() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("valid-node");
        let nm = proj.join("node_modules");
        let external = tmp.path().join("external-keep");
        write_bytes(&proj.join("package.json"), br#"{"name":"demo"}"#);
        write_bytes(&external.join("secret.txt"), b"do-not-touch");

        let deep = (0..8)
            .map(|i| format!("pkg_segment_{i:02}_padding_name"))
            .collect::<PathBuf>();
        let ro_file = nm.join(deep).join("locked.js");
        write_bytes(&ro_file, &[b'x'; 256]);
        let ro_fs = to_fs_path(&ro_file);
        let mut perms = fs::symlink_metadata(&ro_fs).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_fs, perms).unwrap();

        create_dir_link(&external, &nm.join("linked-external"));

        let verified = verify_target_before_delete(
            &CleanRequestItem {
                path: nm.clone(),
                rule_id: Some("node-modules".to_string()),
            },
            default_rules(),
        )
        .unwrap();
        let outcome = remove_dir_recursive(&verified.fs_path, &verified.meta);
        assert!(outcome.first_error.is_none());
        assert_eq!(outcome.freed_bytes, 256);
        assert!(!nm.exists());
        assert_eq!(
            fs::read(external.join("secret.txt")).unwrap(),
            b"do-not-touch"
        );
    }

    #[test]
    fn verify_blocks_anchorless_blacklisted_symlink_and_rule_mismatch() {
        let tmp = TempDir::new().unwrap();
        let rules = default_rules();

        let anchorless = tmp.path().join("no-anchor/node_modules");
        write_bytes(&anchorless.join("keep.js"), b"keep");
        let git_nm = tmp.path().join("repo/.git/node_modules");
        write_bytes(&git_nm.join("../package.json"), b"{}");
        let real = tmp.path().join("real/node_modules");
        write_bytes(&real.join("../package.json"), b"{}");
        let link = tmp.path().join("link-proj/node_modules");
        write_bytes(&tmp.path().join("link-proj/package.json"), b"{}");
        create_dir_link(&real, &link);

        for bad in [
            CleanRequestItem {
                path: PathBuf::from("  "),
                rule_id: None,
            },
            CleanRequestItem {
                path: anchorless,
                rule_id: Some("node-modules".into()),
            },
            CleanRequestItem {
                path: git_nm,
                rule_id: Some("node-modules".into()),
            },
            CleanRequestItem {
                path: link,
                rule_id: Some("node-modules".into()),
            },
            CleanRequestItem {
                path: real,
                rule_id: Some("rust-target".into()),
            },
        ] {
            assert!(
                verify_target_before_delete(&bad, rules).is_err(),
                "expected block for {bad:?}"
            );
        }
    }

    #[test]
    fn prepares_trash_paths_without_windows_verbatim_prefix() {
        assert_eq!(
            prepare_trash_path(Path::new(r"\\?\D:\repos\app\node_modules")),
            PathBuf::from(r"D:\repos\app\node_modules")
        );
        assert_eq!(
            prepare_trash_path(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
    }
}
