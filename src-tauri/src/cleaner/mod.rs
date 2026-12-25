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

fn format_os_error_code(code: i32) -> String {
    if code < 0 {
        format!("0x{:08X}", code as u32)
    } else {
        code.to_string()
    }
}

/// Converts a `trash::Error` into a concise, human-readable Chinese message without leaking raw
/// `Os { code, description }` debug structs or double-escaped filesystem paths.
pub fn format_trash_error(err: &trash::Error) -> String {
    match err {
        trash::Error::Os { code, .. } => {
            let tag = format_os_error_code(*code);
            let hresult = *code as u32;
            match hresult {
                // COPYENGINE_E_ACCESS_DENIED_SRC / COPYENGINE_E_REQUIRES_ELEVATION / E_ACCESSDENIED
                0x8027_0021 | 0x8027_0002 | 0x8007_0005 => {
                    format!("权限不足或文件受系统/管理员权限保护，请检查文件权限或以管理员身份运行（错误码 {tag}）")
                }
                // COPYENGINE_E_ACCESSDENIED_READONLY
                0x8027_003F => {
                    format!("文件为只读属性或受写保护，无法移入回收站（错误码 {tag}）")
                }
                // COPYENGINE_E_ACCESS_DENIED_DEST
                0x8027_0022 => {
                    format!("无法写入目标盘回收站，回收站权限异常或已禁用（错误码 {tag}）")
                }
                // COPYENGINE_E_RECYCLE_FORCE_NUKE / COPYENGINE_E_RECYCLE_BIN_NOT_FOUND
                0x8027_0036 | 0x8027_003A => {
                    format!("当前磁盘未启用回收站或回收站不可用（错误码 {tag}）")
                }
                // COPYENGINE_E_SHARING_VIOLATION_{SRC,DEST} / ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
                0x8027_0027 | 0x8027_0028 | 0x8007_0020 | 0x8007_0021 => {
                    format!("文件正被其他程序占用，请关闭相关程序后重试（错误码 {tag}）")
                }
                // COPYENGINE_E_USER_CANCELLED / COPYENGINE_E_CANCELLED / ERROR_CANCELLED
                0x8027_0000 | 0x8027_0001 | 0x8007_04C7 => {
                    format!("移入回收站操作被系统或用户取消（错误码 {tag}）")
                }
                // COPYENGINE_E_RECYCLE_SIZE_TOO_BIG / COPYENGINE_E_FILE_TOO_LARGE / COPYENGINE_E_DISK_FULL*
                0x8027_0037 | 0x8027_000D | 0x8027_0032 | 0x8027_0033 => {
                    format!("文件过大超出回收站配额或目标盘空间不足（错误码 {tag}）")
                }
                // COPYENGINE_E_PATH_NOT_FOUND_{SRC,DEST} / ERROR_{FILE,PATH}_NOT_FOUND
                0x8027_0023 | 0x8027_0024 | 0x8007_0002 | 0x8007_0003 => {
                    format!("文件或路径不存在，可能已被移动或删除（错误码 {tag}）")
                }
                // COPYENGINE_E_PATH_TOO_DEEP_{SRC,DEST} / COPYENGINE_E_RECYCLE_PATH_TOO_LONG / ERROR_FILENAME_EXCED_RANGE
                0x8027_001D | 0x8027_001E | 0x8027_0038 | 0x8007_00CE => {
                    format!("文件路径过长，超出回收站支持限制（错误码 {tag}）")
                }
                // COPYENGINE_E_NET_DISCONNECT_{SRC,DEST} / storage provider errors
                0x8027_0025 | 0x8027_0026 | 0x8027_0045 | 0x8027_0046 => {
                    format!("所在网络位置或云盘存储当前不可用（错误码 {tag}）")
                }
                // COPYENGINE_E_BLOCKED_BY_{EDP,DLP}_POLICY / SILENT_FAIL_BY_DLP_POLICY
                0x8027_0048 | 0x8027_004E | 0x8027_004F => {
                    format!("操作被系统安全策略拦截（错误码 {tag}）")
                }
                _ => {
                    #[cfg(windows)]
                    match *code {
                        5 => return format!("权限不足或文件受系统/管理员权限保护，请检查文件权限或以管理员身份运行（错误码 {tag}）"),
                        32 | 33 => return format!("文件正被其他程序占用，请关闭相关程序后重试（错误码 {tag}）"),
                        2 | 3 => return format!("文件或路径不存在，可能已被移动或删除（错误码 {tag}）"),
                        112 => return format!("文件过大超出回收站配额或目标盘空间不足（错误码 {tag}）"),
                        19 => return format!("文件为只读属性或受写保护，无法移入回收站（错误码 {tag}）"),
                        206 => return format!("文件路径过长，超出回收站支持限制（错误码 {tag}）"),
                        _ => {}
                    }
                    #[cfg(unix)]
                    match *code {
                        1 | 13 => return format!("权限不足或文件受系统权限保护，请检查文件权限（错误码 {tag}）"),
                        2 => return format!("文件或路径不存在，可能已被移动或删除（错误码 {tag}）"),
                        16 => return format!("文件正被其他程序占用，请关闭相关程序后重试（错误码 {tag}）"),
                        28 => return format!("文件过大超出废纸篓配额或目标盘空间不足（错误码 {tag}）"),
                        30 => return format!("所在磁盘为只读文件系统，无法移入废纸篓（错误码 {tag}）"),
                        36 | 63 => return format!("文件路径过长，超出废纸篓支持限制（错误码 {tag}）"),
                        _ => {}
                    }
                    format!("移入回收站失败（错误码 {tag}）")
                }
            }
        }
        trash::Error::TargetedRoot => "禁止将磁盘根目录移入回收站".to_string(),
        trash::Error::CouldNotAccess { .. } => "文件不存在或当前权限不足，无法访问".to_string(),
        trash::Error::CanonicalizePath { .. } => {
            "无法解析目标文件路径，可能已被移动或路径无效".to_string()
        }
        trash::Error::ConvertOsString { .. } => {
            "文件路径包含系统无法识别的字符，无法移入回收站".to_string()
        }
        trash::Error::Unknown { .. } => "移入回收站失败（未知系统错误）".to_string(),
        _ => "移入回收站失败（系统回收站返回异常）".to_string(),
    }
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

    #[test]
    fn formats_trash_errors_cleanly_without_raw_debug_or_paths() {
        let access_denied = trash::Error::Os {
            code: -2144927711, // 0x80270021 COPYENGINE_E_ACCESS_DENIED_SRC
            description: r"windows error: D:\texlive\2026\texmf-dist\ma-cb-en.pdf: access denied to the source (0x80270021)".into(),
        };
        let msg = format_trash_error(&access_denied);
        assert!(msg.contains("权限不足"));
        assert!(msg.contains("0x80270021"));
        assert!(!msg.contains("Os {"));
        assert!(!msg.contains("windows error"));
        assert!(!msg.contains('\\'));

        let cases = [
            (0x8027_0022_u32 as i32, "回收站"),
            (0x8027_0027_u32 as i32, "占用"),
            (0x8007_0020_u32 as i32, "占用"),
            (0x8027_0000_u32 as i32, "取消"),
            (0x8027_0037_u32 as i32, "过大"),
            (0x8027_003F_u32 as i32, "只读"),
            (0x8027_0023_u32 as i32, "不存在"),
        ];
        for (code, expected) in cases {
            let formatted = format_trash_error(&trash::Error::Os {
                code,
                description: r"raw: C:\\secret\\file.bin".into(),
            });
            assert!(
                formatted.contains(expected),
                "code {code:#x} expected '{expected}', got '{formatted}'"
            );
            assert!(!formatted.contains("Os {"));
            assert!(!formatted.contains("\\\\"));
            assert!(!formatted.contains("secret"));
        }

        let unknown = format_trash_error(&trash::Error::Os {
            code: 0x8027_0090_u32 as i32,
            description: r"Os { raw: D:\\secret\\path }".into(),
        });
        assert!(unknown.contains("0x80270090"));
        assert!(!unknown.contains("Os {"));
        assert!(!unknown.contains("\\\\"));
        assert!(!unknown.contains("secret"));

        assert!(format_trash_error(&trash::Error::TargetedRoot).contains("根目录"));
        assert!(
            format_trash_error(&trash::Error::CouldNotAccess {
                target: r"D:\secret\x".into(),
            })
            .contains("权限不足")
        );
    }
}
