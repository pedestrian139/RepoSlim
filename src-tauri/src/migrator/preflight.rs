//! Layer 1 static safety red-line pre-flight validation.
//!
//! Runs completely read-only before copying a single byte and produces a structured
//! [`PreflightReport`] explaining every blocking violation.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::migrator::{
    append_path_suffix, clean_display_path, normalize_comparable_path, path_is_same_or_descendant,
    strip_nt_and_verbatim_prefix, strip_nt_and_verbatim_prefix_str, MigrationOptions,
    MigrationRequest, BACKUP_DIR_SUFFIX, STAGING_DIR_SUFFIX,
};
use crate::rules::path_norm::entry_symlink_metadata;
use crate::rules::{is_symlink_or_reparse, to_fs_path};

/// Windows `FILE_ATTRIBUTE_SPARSE_FILE` (`0x00000200`).
pub const FILE_ATTRIBUTE_SPARSE_FILE_FLAG: u32 = 0x0000_0200;
/// Windows `FILE_ATTRIBUTE_OFFLINE` (`0x00001000`).
pub const FILE_ATTRIBUTE_OFFLINE_FLAG: u32 = 0x0000_1000;
/// Windows `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x00040000`).
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN_FLAG: u32 = 0x0004_0000;
/// Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (`0x00400000`).
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_FLAG: u32 = 0x0040_0000;

#[cfg(windows)]
const _: () = {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_SPARSE_FILE,
    };
    assert!(FILE_ATTRIBUTE_SPARSE_FILE_FLAG == FILE_ATTRIBUTE_SPARSE_FILE);
    assert!(FILE_ATTRIBUTE_OFFLINE_FLAG == FILE_ATTRIBUTE_OFFLINE);
    assert!(FILE_ATTRIBUTE_RECALL_ON_OPEN_FLAG == FILE_ATTRIBUTE_RECALL_ON_OPEN);
    assert!(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_FLAG == FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS);
};

/// Machine-readable classification for a pre-flight validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PreflightErrorCode {
    SourceNotFound,
    SourceNotDirectory,
    TargetAlreadyExists,
    ProtectedSystemPath,
    CommonContainerPath,
    SelfOrAppDataPath,
    SourceIsReparsePoint,
    NestedReparsePoint,
    CloudPlaceholderDetected,
    SparseOrVirtualDiskDetected,
    NestedParentChildPath,
    SourceNotNtfs,
    TargetNotFixedDrive,
    SameVolumeNotAllowed,
    InsufficientDiskSpace,
    HighRiskRequiresConfirmation,
    InspectionError,
}

/// Single blocking issue recorded in a [`PreflightReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightIssue {
    pub code: PreflightErrorCode,
    pub path: Option<String>,
    pub message: String,
}

/// Complete structured pre-flight report returned prior to migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub passed: bool,
    pub source_path: String,
    pub target_path: String,
    pub source_bytes: u64,
    pub source_files: u64,
    pub target_free_bytes: Option<u64>,
    pub required_free_bytes: u64,
    #[serde(default)]
    pub needs_elevation: bool,
    #[serde(default)]
    pub restricted_path: Option<String>,
    pub issues: Vec<PreflightIssue>,
}

/// Returns `true` if Windows file attributes indicate a cloud-backed placeholder (e.g. OneDrive
/// Files On-Demand) that must not be migrated blindly.
pub fn has_cloud_placeholder_attributes(file_attributes: u32) -> bool {
    const CLOUD_MASK: u32 = FILE_ATTRIBUTE_OFFLINE_FLAG
        | FILE_ATTRIBUTE_RECALL_ON_OPEN_FLAG
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_FLAG;
    (file_attributes & CLOUD_MASK) != 0
}

/// Returns `true` if Windows file attributes indicate a sparse file (`FILE_ATTRIBUTE_SPARSE_FILE`)
/// whose naive copy could balloon disk usage on the destination volume.
pub fn has_sparse_file_attribute(file_attributes: u32) -> bool {
    (file_attributes & FILE_ATTRIBUTE_SPARSE_FILE_FLAG) != 0
}

/// Returns `true` when `path` ends with a known virtual disk image extension
/// (`.vhdx`, `.vhd`, `.vmdk`, `.vdi`, `.qcow2`).
pub fn is_virtual_disk_image_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("vhdx")
                || ext.eq_ignore_ascii_case("vhd")
                || ext.eq_ignore_ascii_case("vmdk")
                || ext.eq_ignore_ascii_case("vdi")
                || ext.eq_ignore_ascii_case("qcow2")
        })
}

/// Returns `true` if `err` represents access denied (`ErrorKind::PermissionDenied` or Win32 `ERROR_ACCESS_DENIED`).
pub(crate) fn is_permission_denied_io_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(5)
}

/// Formats an [`std::io::Error`] into a concise Chinese reason for user-facing error messages.
pub(crate) fn format_io_error_cn(err: &std::io::Error) -> String {
    if is_permission_denied_io_error(err) {
        "拒绝访问（权限不足）".to_string()
    } else if matches!(err.raw_os_error(), Some(32 | 33)) {
        "文件正被其他程序占用".to_string()
    } else if err.kind() == ErrorKind::NotFound {
        "路径不存在".to_string()
    } else {
        err.to_string()
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_role_cn(role: &str) -> &'static str {
    if role == "source" {
        "源目录"
    } else {
        "目标目录"
    }
}

fn format_sample_summary(samples: &[String], total: usize) -> String {
    if total == 1 {
        samples[0].clone()
    } else if total <= 3 {
        samples.join("、")
    } else {
        format!("如 {} 等 3 项，共 {total} 项", samples.join("、"))
    }
}

/// Runs all Layer 1 static safety red-line checks without modifying the filesystem.
pub fn run_preflight(request: &MigrationRequest) -> PreflightReport {
    run_preflight_with_elevation_state(
        request,
        crate::migrator::elevated::is_current_process_elevated(),
    )
}

/// Runs Layer 1 pre-flight checks with explicit elevation state so non-elevated Windows runs
/// can defer `os error 5` access-denied paths to the UAC elevated worker (which re-runs full preflight).
pub(crate) fn run_preflight_with_elevation_state(
    request: &MigrationRequest,
    is_elevated: bool,
) -> PreflightReport {
    let source_display = clean_display_path(&request.source_path);
    let target_display = clean_display_path(&request.target_path);
    let defer_elevation = cfg!(windows) && !is_elevated;
    let mut restricted_path: Option<String> = None;
    let mut issues = Vec::new();

    // 1. System / high-risk / self / AppData path checks on both source and target.
    check_protected_path(
        &request.source_path,
        "source",
        &request.app_data_dir,
        &mut issues,
    );
    check_protected_path(
        &request.target_path,
        "target",
        &request.app_data_dir,
        &mut issues,
    );

    // 1b. High-risk confirmation gate (only evaluated when NOT already hard-blocked by C1-C7).
    // Hard-blocked paths can NEVER be bypassed by `allow_high_risk: true`.
    let source_hard_blocked_early = issues.iter().any(|issue| {
        matches!(
            issue.code,
            PreflightErrorCode::ProtectedSystemPath
                | PreflightErrorCode::CommonContainerPath
                | PreflightErrorCode::SelfOrAppDataPath
        )
    });
    if !source_hard_blocked_early && !request.allow_high_risk {
        #[cfg(windows)]
        let has_service = crate::migrator::scanner::has_service_binary_inside(
            &request.source_path,
            &crate::migrator::scanner::read_windows_service_image_paths_for_preflight(),
        );
        #[cfg(not(windows))]
        let has_service = false;

        let (risk_level, risk_reason) = crate::migrator::scanner::classify_migration_risk(
            &request.app_name,
            None,
            &request.source_path,
            has_service,
            false,
        );
        if risk_level == crate::migrator::scanner::MigrationRiskLevel::HighRisk {
            let detail = risk_reason
                .unwrap_or_else(|| "检测到高风险软件/驱动/运行库组件".to_string());
            issues.push(PreflightIssue {
                code: PreflightErrorCode::HighRiskRequiresConfirmation,
                path: Some(source_display.clone()),
                message: format!(
                    "HIGH_RISK_CONFIRMATION_REQUIRED: {detail}，请先勾选高风险免责声明确认强制迁移"
                ),
            });
        }
    }

    // 2. Parent-child nesting prohibition.
    if path_is_same_or_descendant(&request.source_path, &request.target_path)
        || path_is_same_or_descendant(&request.target_path, &request.source_path)
    {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::NestedParentChildPath,
            path: Some(target_display.clone()),
            message: format!(
                "源目录（{source_display}）与目标目录（{target_display}）不能相同或互为父子目录"
            ),
        });
    }

    // 2b. Reject any existing ancestor directory that is a symlink/junction/reparse point
    // (blocks `D:\LinkToC\App` same-volume or loop bypasses).
    check_ancestor_reparse_points(&request.source_path, "source", &mut issues);
    check_ancestor_reparse_points(&request.target_path, "target", &mut issues);

    // 3. Target must NOT exist yet (never overwrite an existing directory or file).
    let target_fs = to_fs_path(&request.target_path);
    match fs::symlink_metadata(&target_fs) {
        Ok(_) => issues.push(PreflightIssue {
            code: PreflightErrorCode::TargetAlreadyExists,
            path: Some(target_display.clone()),
            message: format!("目标路径已存在，为防覆盖已有数据无法继续迁移：{target_display}"),
        }),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => issues.push(PreflightIssue {
            code: PreflightErrorCode::InspectionError,
            path: Some(target_display.clone()),
            message: format!(
                "无法检查目标路径（{target_display}）：{}",
                format_io_error_cn(&err)
            ),
        }),
    }

    // 3b. Refuse to start if temporary staging or backup paths already exist (never auto-delete
    // a user-owned directory or unresolved leftover outside WAL crash recovery).
    if !is_protected_system_path(&request.target_path) {
        let staging_path = append_path_suffix(&request.target_path, STAGING_DIR_SUFFIX);
        let staging_display = clean_display_path(&staging_path);
        match fs::symlink_metadata(to_fs_path(&staging_path)) {
            Ok(_) => issues.push(PreflightIssue {
                code: PreflightErrorCode::TargetAlreadyExists,
                path: Some(staging_display.clone()),
                message: format!(
                    "检测到上次迁移残留的临时暂存目录，请先确认或清理后再重试：{staging_display}"
                ),
            }),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(staging_display.clone()),
                message: format!(
                    "无法检查临时暂存目录（{staging_display}）：{}",
                    format_io_error_cn(&err)
                ),
            }),
        }
    }

    if !is_protected_system_path(&request.source_path) {
        let backup_path = append_path_suffix(&request.source_path, BACKUP_DIR_SUFFIX);
        let backup_display = clean_display_path(&backup_path);
        match fs::symlink_metadata(to_fs_path(&backup_path)) {
            Ok(_) => issues.push(PreflightIssue {
                code: PreflightErrorCode::TargetAlreadyExists,
                path: Some(backup_display.clone()),
                message: format!(
                    "检测到上次迁移残留的临时备份目录，请先确认或清理后再重试：{backup_display}"
                ),
            }),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(backup_display.clone()),
                message: format!(
                    "无法检查临时备份目录（{backup_display}）：{}",
                    format_io_error_cn(&err)
                ),
            }),
        }
    }

    // 4. Source existence, directory type, and top-level reparse-point check.
    let source_fs = to_fs_path(&request.source_path);
    let mut source_can_scan = false;
    match fs::symlink_metadata(&source_fs) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::SourceIsReparsePoint,
                    path: Some(source_display.clone()),
                    message: format!(
                        "源目录本身已是符号链接、目录联接或重解析点，禁止重复迁移：{source_display}"
                    ),
                });
            } else if !meta.is_dir() {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::SourceNotDirectory,
                    path: Some(source_display.clone()),
                    message: format!("源路径不是有效文件夹：{source_display}"),
                });
            } else if metadata_is_cloud_placeholder(&meta) {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::CloudPlaceholderDetected,
                    path: Some(source_display.clone()),
                    message: format!(
                        "检测到源目录为云端按需占位目录（如 OneDrive），请先下载到本地完整保留后再迁移：{source_display}"
                    ),
                });
            } else {
                source_can_scan = true;
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            issues.push(PreflightIssue {
                code: PreflightErrorCode::SourceNotFound,
                path: Some(source_display.clone()),
                message: format!("源目录不存在：{source_display}"),
            });
        }
        Err(err) if defer_elevation && is_permission_denied_io_error(&err) => {
            restricted_path.get_or_insert_with(|| source_display.clone());
        }
        Err(err) => {
            issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(source_display.clone()),
                message: format!(
                    "无法检查源目录（{source_display}）：{}",
                    format_io_error_cn(&err)
                ),
            });
        }
    }

    // 5. Recursive non-following source pre-scan (size, file count, nested reparse & cloud placeholders).
    // Never crawl protected system roots (e.g. C:\, C:\Windows) or AppData/self directories.
    let source_blocked_early = issues.iter().any(|issue| {
        matches!(
            issue.code,
            PreflightErrorCode::ProtectedSystemPath
                | PreflightErrorCode::CommonContainerPath
                | PreflightErrorCode::SelfOrAppDataPath
        )
    });
    let (source_files, source_bytes) = if source_can_scan && !source_blocked_early {
        let (files, bytes, tree_restricted) =
            scan_source_tree_readonly_with_elevation(&source_fs, defer_elevation, &mut issues);
        if restricted_path.is_none() {
            restricted_path = tree_restricted;
        }
        (files, bytes)
    } else {
        (0, 0)
    };

    // 6. Volume filesystem, drive type, cross-volume, and destination free-space checks.
    let required_free_bytes = request.options.required_free_bytes(source_bytes);
    let target_free_bytes = check_volumes_and_space(
        &request.source_path,
        &request.target_path,
        required_free_bytes,
        &request.options,
        &mut issues,
    );

    let needs_elevation = restricted_path.is_some();

    PreflightReport {
        passed: issues.is_empty() && !needs_elevation,
        source_path: source_display,
        target_path: target_display,
        source_bytes,
        source_files,
        target_free_bytes,
        required_free_bytes,
        needs_elevation,
        restricted_path,
        issues,
    }
}

/// Scans `root_fs` iteratively without following symlinks/junctions, counting regular files & bytes
/// and reporting nested reparse points or Windows cloud placeholders.
#[cfg(windows)]
pub(crate) fn scan_source_tree_readonly(
    root_fs: &Path,
    issues: &mut Vec<PreflightIssue>,
) -> (u64, u64) {
    let (files, bytes, _) = scan_source_tree_readonly_with_elevation(root_fs, false, issues);
    (files, bytes)
}

#[derive(Default)]
struct TreeScanAcc {
    file_count: u64,
    total_bytes: u64,
    first_restricted: Option<String>,
    nested_reparse_total: usize,
    nested_reparse_samples: Vec<String>,
    cloud_total: usize,
    cloud_samples: Vec<String>,
    sparse_total: usize,
    sparse_samples: Vec<String>,
    issues: Vec<PreflightIssue>,
}

impl TreeScanAcc {
    fn merge(mut self, mut other: Self) -> Self {
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.total_bytes = self.total_bytes.saturating_add(other.total_bytes);
        if self.first_restricted.is_none() {
            self.first_restricted = other.first_restricted;
        }
        self.nested_reparse_total += other.nested_reparse_total;
        for s in other.nested_reparse_samples {
            if self.nested_reparse_samples.len() < 3 {
                self.nested_reparse_samples.push(s);
            }
        }
        self.cloud_total += other.cloud_total;
        for s in other.cloud_samples {
            if self.cloud_samples.len() < 3 {
                self.cloud_samples.push(s);
            }
        }
        self.sparse_total += other.sparse_total;
        for s in other.sparse_samples {
            if self.sparse_samples.len() < 3 {
                self.sparse_samples.push(s);
            }
        }
        self.issues.append(&mut other.issues);
        self
    }
}

const MAX_PREFLIGHT_SCAN_DEPTH: usize = 256;

fn scan_subtree_par(dir: &Path, defer_permission_denied: bool, depth: usize) -> TreeScanAcc {
    let mut acc = TreeScanAcc::default();
    if depth >= MAX_PREFLIGHT_SCAN_DEPTH {
        let dir_display = clean_display_path(dir);
        acc.issues.push(PreflightIssue {
            code: PreflightErrorCode::InspectionError,
            path: Some(dir_display.clone()),
            message: format!("源目录嵌套层级超过安全上限（{MAX_PREFLIGHT_SCAN_DEPTH} 层）：{dir_display}"),
        });
        return acc;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if defer_permission_denied && is_permission_denied_io_error(&err) => {
            acc.first_restricted = Some(clean_display_path(dir));
            return acc;
        }
        Err(err) => {
            let dir_display = clean_display_path(dir);
            acc.issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(dir_display.clone()),
                message: format!(
                    "读取目录失败（{dir_display}）：{}",
                    format_io_error_cn(&err)
                ),
            });
            return acc;
        }
    };

    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) if defer_permission_denied && is_permission_denied_io_error(&err) => {
                acc.first_restricted
                    .get_or_insert_with(|| clean_display_path(dir));
                continue;
            }
            Err(err) => {
                let dir_display = clean_display_path(dir);
                acc.issues.push(PreflightIssue {
                    code: PreflightErrorCode::InspectionError,
                    path: Some(dir_display.clone()),
                    message: format!(
                        "读取目录项失败（{dir_display}）：{}",
                        format_io_error_cn(&err)
                    ),
                });
                continue;
            }
        };

        // Zero-extra-syscall on Windows via cached WIN32_FIND_DATAW (never follows symlinks).
        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(err) if defer_permission_denied && is_permission_denied_io_error(&err) => {
                let child_display = clean_display_path(&entry.path());
                acc.first_restricted.get_or_insert(child_display);
                continue;
            }
            Err(err) => {
                let child_display = clean_display_path(&entry.path());
                acc.issues.push(PreflightIssue {
                    code: PreflightErrorCode::InspectionError,
                    path: Some(child_display.clone()),
                    message: format!(
                        "检查路径失败（{child_display}）：{}",
                        format_io_error_cn(&err)
                    ),
                });
                continue;
            }
        };

        if is_symlink_or_reparse(&meta) {
            acc.nested_reparse_total += 1;
            if acc.nested_reparse_samples.len() < 3 {
                acc.nested_reparse_samples
                    .push(clean_display_path(&entry.path()));
            }
            continue;
        }

        if metadata_is_cloud_placeholder(&meta) {
            acc.cloud_total += 1;
            if acc.cloud_samples.len() < 3 {
                acc.cloud_samples.push(clean_display_path(&entry.path()));
            }
            continue;
        }

        if meta.is_dir() {
            subdirs.push(entry.path());
        } else if meta.is_file() {
            let child_path = entry.path();
            if metadata_is_sparse_file(&meta) || is_virtual_disk_image_path(&child_path) {
                acc.sparse_total += 1;
                if acc.sparse_samples.len() < 3 {
                    acc.sparse_samples.push(clean_display_path(&child_path));
                }
                continue;
            }
            acc.file_count = acc.file_count.saturating_add(1);
            acc.total_bytes = acc.total_bytes.saturating_add(meta.len());
        }
    }

    if !subdirs.is_empty() {
        let sub_acc = if subdirs.len() == 1 {
            scan_subtree_par(&subdirs[0], defer_permission_denied, depth + 1)
        } else {
            subdirs
                .into_par_iter()
                .map(|sub| scan_subtree_par(&sub, defer_permission_denied, depth + 1))
                .reduce(TreeScanAcc::default, TreeScanAcc::merge)
        };
        acc = acc.merge(sub_acc);
    }

    acc
}

/// Scans `root_fs` without following links; when `defer_permission_denied` is true, records the
/// first `PermissionDenied` (`os error 5`) path instead of emitting a hard `InspectionError`.
pub(crate) fn scan_source_tree_readonly_with_elevation(
    root_fs: &Path,
    defer_permission_denied: bool,
    issues: &mut Vec<PreflightIssue>,
) -> (u64, u64, Option<String>) {
    let acc = scan_subtree_par(root_fs, defer_permission_denied, 0);
    issues.extend(acc.issues);

    if acc.nested_reparse_total > 0 {
        let message = if acc.nested_reparse_total == 1 {
            format!(
                "检测到源目录内部包含符号链接或目录联接（{}），为避免跨盘搬家损坏链接或波及外部目录，暂不支持直接迁移",
                acc.nested_reparse_samples[0]
            )
        } else {
            format!(
                "检测到源目录内部包含 {} 个符号链接或目录联接（{}），为避免跨盘搬家损坏链接或波及外部目录，暂不支持直接迁移",
                acc.nested_reparse_total,
                format_sample_summary(&acc.nested_reparse_samples, acc.nested_reparse_total)
            )
        };
        issues.push(PreflightIssue {
            code: PreflightErrorCode::NestedReparsePoint,
            path: acc.nested_reparse_samples.first().cloned(),
            message,
        });
    }

    if acc.cloud_total > 0 {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::CloudPlaceholderDetected,
            path: acc.cloud_samples.first().cloned(),
            message: format!(
                "检测到源目录内部包含云端按需占位文件/目录（{}），请先下载到本地完整保留后再迁移",
                format_sample_summary(&acc.cloud_samples, acc.cloud_total)
            ),
        });
    }

    if acc.sparse_total > 0 {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::SparseOrVirtualDiskDetected,
            path: acc.sparse_samples.first().cloned(),
            message: format!(
                "检测到稀疏文件或虚拟磁盘镜像（{}），直接搬家可能导致体积膨胀撑爆目标盘，请改用 WSL / Docker / 虚拟机官方迁移方式",
                format_sample_summary(&acc.sparse_samples, acc.sparse_total)
            ),
        });
    }

    (acc.file_count, acc.total_bytes, acc.first_restricted)
}

fn metadata_is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        has_cloud_placeholder_attributes(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn metadata_is_sparse_file(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        has_sparse_file_attribute(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn check_protected_path(
    path: &Path,
    role: &str,
    app_data_dir: &Path,
    issues: &mut Vec<PreflightIssue>,
) {
    let display = clean_display_path(path);
    let role_cn = format_role_cn(role);

    if is_protected_system_path(path) {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::ProtectedSystemPath,
            path: Some(display.clone()),
            message: format!("{role_cn}命中受保护的系统目录或盘符根目录，禁止迁移：{display}"),
        });
    } else if is_common_container_path(path) {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::CommonContainerPath,
            path: Some(display.clone()),
            message: format!(
                "{role_cn}为系统公共容器目录，禁止整体迁移（请选择其下具体软件子目录）：{display}"
            ),
        });
    }

    if !app_data_dir.as_os_str().is_empty()
        && (path_is_same_or_descendant(path, app_data_dir)
            || path_is_same_or_descendant(app_data_dir, path))
    {
        issues.push(PreflightIssue {
            code: PreflightErrorCode::SelfOrAppDataPath,
            path: Some(display.clone()),
            message: format!(
                "{role_cn}与 RepoSlim 数据/程序目录重叠，禁止迁移：{display}"
            ),
        });
    }

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if !exe_dir.as_os_str().is_empty()
                && (path_is_same_or_descendant(path, exe_dir)
                    || path_is_same_or_descendant(exe_dir, path))
            {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::SelfOrAppDataPath,
                    path: Some(display.clone()),
                    message: format!(
                        "{role_cn}与 RepoSlim 数据/程序目录重叠，禁止迁移：{display}"
                    ),
                });
            }
        }
    }
}

/// Returns `true` if any existing ancestor directory of `path` is a symlink, junction, or reparse point.
/// Fails closed (returns `true`) if inspecting an ancestor fails with a non-NotFound I/O error.
pub(crate) fn has_reparse_ancestor(path: &Path) -> bool {
    !matches!(find_reparse_ancestor(path), Ok(None))
}

fn find_reparse_ancestor(path: &Path) -> Result<Option<PathBuf>, (PathBuf, std::io::Error)> {
    let clean = strip_nt_and_verbatim_prefix(path);
    let mut current = clean.parent();
    while let Some(anc) = current {
        // Stop at drive/filesystem roots (`C:\`, `/`).
        if anc.parent().is_none() {
            break;
        }
        #[cfg(not(windows))]
        if matches!(anc.to_str(), Some("/var" | "/tmp" | "/etc")) {
            current = anc.parent();
            continue;
        }
        let anc_fs = to_fs_path(anc);
        match fs::symlink_metadata(&anc_fs) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Ok(Some(anc.to_path_buf()));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err((anc.to_path_buf(), err)),
        }
        current = anc.parent();
    }
    Ok(None)
}

fn check_ancestor_reparse_points(path: &Path, role: &str, issues: &mut Vec<PreflightIssue>) {
    let role_cn = format_role_cn(role);
    match find_reparse_ancestor(path) {
        Ok(Some(anc)) => {
            let code = if role == "source" {
                PreflightErrorCode::SourceIsReparsePoint
            } else {
                PreflightErrorCode::NestedReparsePoint
            };
            issues.push(PreflightIssue {
                code,
                path: Some(clean_display_path(&anc)),
                message: format!(
                    "{role_cn}的上级目录包含符号链接或目录联接，禁止跨链接迁移：{}",
                    clean_display_path(&anc)
                ),
            });
        }
        Ok(None) => {}
        Err((anc, err)) => {
            let anc_display = clean_display_path(&anc);
            issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(anc_display.clone()),
                message: format!(
                    "无法校验{role_cn}上级目录是否为符号链接/目录联接（{anc_display}）：{}",
                    format_io_error_cn(&err)
                ),
            });
        }
    }
}

/// Normalizes a path before blacklist matching:
/// - Strips `\\?\`, `\\.\`, `\??\` prefixes.
/// - On Windows, expands full path + 8.3 short names (`GetFullPathNameW` + `GetLongPathNameW`)
///   for non-reparse existing prefixes without following reparse points.
/// - Lexically collapses `.` / `..` and repeated separators across both Windows and Unix syntax.
pub(crate) fn canonicalize_path_for_blacklist(path: &Path) -> String {
    let raw = strip_nt_and_verbatim_prefix_str(path.to_string_lossy().trim());
    if raw.is_empty() {
        return String::new();
    }

    #[cfg(windows)]
    let raw = windows_volume::expand_windows_path_for_blacklist(&raw);

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Windows drive-prefixed path (e.g. `C:\.\Windows`, `C:\Program Files\Foo\..`) folded
    // lexically cross-platform so macOS/Linux unit tests also exercise identical normalization.
    let unified = trimmed.replace('/', r"\");
    let bytes = unified.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let mut stack: Vec<&str> = Vec::new();
        for seg in unified[2..].split('\\').filter(|s| !s.is_empty()) {
            match seg {
                "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
        if stack.is_empty() {
            return format!(r"{drive}:\");
        }
        return format!(r"{drive}:\{}", stack.join(r"\").to_ascii_lowercase());
    }

    // Unix / POSIX path lexical folding via Path::components().
    let slash = trimmed.replace('\\', "/");
    let mut stack: Vec<String> = Vec::new();
    let is_abs = slash.starts_with('/');
    for comp in Path::new(&slash).components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                stack.pop();
            }
            std::path::Component::Normal(s) => {
                stack.push(s.to_string_lossy().to_ascii_lowercase());
            }
            std::path::Component::Prefix(p) => {
                stack.push(p.as_os_str().to_string_lossy().to_ascii_lowercase());
            }
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// Checks whether `path` is a volume root, protected OS directory, or blocked system container.
pub(crate) fn is_protected_system_path(path: &Path) -> bool {
    let raw_trimmed = path.to_string_lossy();
    if crate::rules::blacklist::is_blocked_windows_namespace(raw_trimmed.trim()) {
        return true;
    }

    let lower = canonicalize_path_for_blacklist(path);
    if lower.is_empty() {
        return true;
    }

    // Volume roots: `C:\`, `C:`, `/`
    if lower == "/" || lower == r"\" {
        return true;
    }
    let bytes = lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &lower[2..];
        let trimmed_rest = rest.trim_matches('\\');
        if trimmed_rest.is_empty() {
            return true;
        }

        // Entirely forbidden Windows system subtrees (exact match or any descendant).
        const FORBIDDEN_SUBTREES: &[&str] = &[
            "windows",
            r"programdata\microsoft",
            r"program files\windowsapps",
            "system volume information",
            "$recycle.bin",
        ];
        for forbidden in FORBIDDEN_SUBTREES {
            if trimmed_rest == *forbidden
                || trimmed_rest
                    .strip_prefix(forbidden)
                    .is_some_and(|tail| tail.starts_with('\\'))
            {
                return true;
            }
        }

        // Block any path segment named `WindowsApps` regardless of drive or nesting.
        if trimmed_rest.split('\\').any(|seg| seg == "windowsapps") {
            return true;
        }
    }

    // Unix / macOS system paths (exact match or descendant), checked cross-platform.
    let slash_trimmed = lower.trim_end_matches('/');
    const UNIX_FORBIDDEN: &[&str] = &[
        "/system",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/library",
        "/private/etc",
    ];
    for forbidden in UNIX_FORBIDDEN {
        if slash_trimmed == *forbidden
            || slash_trimmed
                .strip_prefix(forbidden)
                .is_some_and(|tail| tail.starts_with('/'))
        {
            return true;
        }
    }

    false
}

/// Checks whether `path` is a Windows/user common container directory itself (such as
/// `Program Files`, `AppData\Local`, `Documents`, or `Users\<name>`) that must never be
/// migrated as a whole, while still permitting specific child application directories beneath it.
pub(crate) fn is_common_container_path(path: &Path) -> bool {
    let lower = canonicalize_path_for_blacklist(path);
    if lower.is_empty() {
        return false;
    }

    let bytes = lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = lower[2..].trim_matches('\\');
        if !rest.is_empty() {
            let segs: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
            let is_windows_container = match segs.as_slice() {
                [single] => matches!(
                    *single,
                    "program files"
                        | "program files (x86)"
                        | "programdata"
                        | "users"
                        | "appdata"
                        | "documents"
                        | "desktop"
                        | "downloads"
                ),
                ["program files", "common files"]
                | ["program files (x86)", "common files"]
                | ["users", "public"]
                | ["users", "default"] => true,
                ["users", _username] => true,
                ["users", _username, folder] => {
                    matches!(*folder, "appdata" | "documents" | "desktop" | "downloads")
                }
                ["users", _username, "appdata", tier] => {
                    matches!(*tier, "local" | "roaming" | "locallow")
                }
                ["users", _username, "appdata", "local", "programs"] => true,
                ["appdata", tier] => matches!(*tier, "local" | "roaming" | "locallow"),
                ["appdata", "local", "programs"] => true,
                _ => false,
            };
            if is_windows_container {
                return true;
            }
        }
    }

    // Unix / macOS user home container patterns (cross-platform safety).
    let slash_trimmed = lower.trim_end_matches('/');
    let unix_segs: Vec<&str> = slash_trimmed
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if matches!(
        unix_segs.as_slice(),
        ["users" | "home", _]
            | ["users" | "home", _, "documents" | "desktop" | "downloads"]
    ) {
        return true;
    }

    // Dynamic comparison against actual environment container paths (handles redirected profiles).
    let target_norm = normalize_comparable_path(Path::new(&lower));
    if let Some(home) = detect_user_home_dir() {
        let home_containers = [
            home.clone(),
            home.join("AppData"),
            home.join("AppData").join("Local"),
            home.join("AppData").join("Local").join("Programs"),
            home.join("AppData").join("LocalLow"),
            home.join("AppData").join("Roaming"),
            home.join("Documents"),
            home.join("Desktop"),
            home.join("Downloads"),
        ];
        if home_containers
            .iter()
            .any(|container| normalize_comparable_path(container) == target_norm)
        {
            return true;
        }
    }

    for env_key in [
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "ProgramData",
        "PUBLIC",
    ] {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let env_path = PathBuf::from(val);
            if normalize_comparable_path(&env_path) == target_norm {
                return true;
            }
            if env_key.eq_ignore_ascii_case("LOCALAPPDATA")
                && normalize_comparable_path(&env_path.join("Programs")) == target_norm
            {
                return true;
            }
        }
    }

    false
}

fn detect_user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Finds the nearest existing directory ancestor of `path` (used to query free space / volume
/// info for a destination path that does not yet exist).
#[cfg(windows)]
pub(crate) fn nearest_existing_dir(path: &Path) -> Option<PathBuf> {
    let clean = strip_nt_and_verbatim_prefix(path);
    let mut cur = clean.as_path();
    loop {
        let fs_cur = to_fs_path(cur);
        if let Ok(meta) = fs::symlink_metadata(&fs_cur) {
            if meta.is_dir() {
                return Some(cur.to_path_buf());
            }
        }
        cur = cur.parent()?;
    }
}

/// Queries available free bytes on the volume containing `path` (or its nearest existing ancestor).
pub(crate) fn query_available_free_bytes(
    path: &Path,
    override_for_test: Option<u64>,
) -> Result<Option<u64>, String> {
    if let Some(v) = override_for_test {
        return Ok(Some(v));
    }
    #[cfg(windows)]
    {
        let existing = nearest_existing_dir(path).ok_or_else(|| {
            format!(
                "无法定位目标路径所在的已存在上级目录：{}",
                clean_display_path(path)
            )
        })?;
        windows_volume::disk_free_bytes(&existing).map(Some)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(None)
    }
}

fn check_volumes_and_space(
    source_path: &Path,
    target_path: &Path,
    required_free_bytes: u64,
    options: &MigrationOptions,
    issues: &mut Vec<PreflightIssue>,
) -> Option<u64> {
    #[cfg(windows)]
    {
        let source_vol = windows_volume::volume_root(source_path);
        let target_anchor = nearest_existing_dir(target_path);
        let target_vol = target_anchor
            .as_deref()
            .and_then(|p| windows_volume::volume_root(p).ok())
            .or_else(|| windows_volume::fallback_drive_root(target_path));

        match source_vol {
            Ok(ref src_root) => match windows_volume::filesystem_name(src_root) {
                Ok(fs_name) if fs_name.eq_ignore_ascii_case("NTFS") => {}
                Ok(fs_name) => {
                    issues.push(PreflightIssue {
                        code: PreflightErrorCode::SourceNotNtfs,
                        path: Some(clean_display_path(source_path)),
                        message: format!(
                            "源分区 {src_root} 文件系统为 {fs_name}，NTFS 目录联接仅支持 NTFS 分区"
                        ),
                    });
                }
                Err(err) => {
                    issues.push(PreflightIssue {
                        code: PreflightErrorCode::InspectionError,
                        path: Some(clean_display_path(source_path)),
                        message: format!("无法查询源分区文件系统信息：{err}"),
                    });
                }
            },
            Err(ref err) => {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::InspectionError,
                    path: Some(clean_display_path(source_path)),
                    message: format!("无法识别源分区根目录：{err}"),
                });
            }
        }

        if let Some(ref dst_root) = target_vol {
            if !windows_volume::is_fixed_drive(dst_root) {
                issues.push(PreflightIssue {
                    code: PreflightErrorCode::TargetNotFixedDrive,
                    path: Some(clean_display_path(target_path)),
                    message: format!(
                        "目标磁盘 {dst_root} 不是本地固定硬盘，暂不支持迁移到移动设备或网络驱动器"
                    ),
                });
            }
        } else {
            issues.push(PreflightIssue {
                code: PreflightErrorCode::TargetNotFixedDrive,
                path: Some(clean_display_path(target_path)),
                message: format!(
                    "无法识别目标路径所在的本地固定磁盘：{}",
                    clean_display_path(target_path)
                ),
            });
        }

        if !options.allow_same_volume_for_test {
            if let (Ok(ref src_root), Some(ref dst_root)) = (&source_vol, &target_vol) {
                if src_root.eq_ignore_ascii_case(dst_root) {
                    issues.push(PreflightIssue {
                        code: PreflightErrorCode::SameVolumeNotAllowed,
                        path: Some(clean_display_path(target_path)),
                        message: format!(
                            "源目录与目标目录位于同一分区（{src_root}），无法释放空间，请选择其他磁盘分区"
                        ),
                    });
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = source_path;
    }

    let free_bytes = match query_available_free_bytes(
        target_path,
        options.override_target_free_bytes_for_test,
    ) {
        Ok(bytes) => bytes,
        Err(err) => {
            issues.push(PreflightIssue {
                code: PreflightErrorCode::InspectionError,
                path: Some(clean_display_path(target_path)),
                message: err,
            });
            None
        }
    };

    if let Some(avail) = free_bytes {
        if avail < required_free_bytes {
            issues.push(PreflightIssue {
                code: PreflightErrorCode::InsufficientDiskSpace,
                path: Some(clean_display_path(target_path)),
                message: format!(
                    "目标磁盘可用空间不足：当前可用 {}，本次迁移至少需要 {}（含安全缓冲）",
                    format_bytes_human(avail),
                    format_bytes_human(required_free_bytes)
                ),
            });
        }
    }

    free_bytes
}

#[cfg(windows)]
mod windows_volume {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetFullPathNameW, GetLongPathNameW,
        GetVolumeInformationW, GetVolumePathNameW,
    };

    use crate::migrator::{strip_nt_and_verbatim_prefix, strip_nt_and_verbatim_prefix_str};
    use crate::rules::{is_symlink_or_reparse, to_fs_path};

    const DRIVE_FIXED: u32 = 3;

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn from_wide_null(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn call_get_full_path_name(raw: &str) -> Option<String> {
        let wide_in = to_wide_null(OsStr::new(raw));
        let needed = unsafe { GetFullPathNameW(wide_in.as_ptr(), 0, std::ptr::null_mut(), std::ptr::null_mut()) };
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe {
            GetFullPathNameW(
                wide_in.as_ptr(),
                buf.len() as u32,
                buf.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        };
        if written == 0 || written as usize >= buf.len() {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..written as usize]))
    }

    fn call_get_long_path_name(path: &Path) -> Option<PathBuf> {
        let wide_in = to_wide_null(path.as_os_str());
        let needed = unsafe { GetLongPathNameW(wide_in.as_ptr(), std::ptr::null_mut(), 0) };
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe { GetLongPathNameW(wide_in.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if written == 0 || written as usize >= buf.len() {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..written as usize])))
    }

    /// Expands Windows relative/dot segments (`GetFullPathNameW`) and 8.3 short filenames
    /// (`GetLongPathNameW`) on the nearest existing non-reparse prefix, never following junctions.
    pub(super) fn expand_windows_path_for_blacklist(raw: &str) -> String {
        let b = raw.as_bytes();
        // Do not convert Unix-style test paths (e.g. `/usr/local`) into `C:\usr\local` on Windows.
        if raw.starts_with('/') && !raw.starts_with("//") {
            return raw.to_string();
        }
        let is_drive_or_unc = (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            || raw.starts_with(r"\\");
        if !is_drive_or_unc {
            return raw.to_string();
        }

        let full = call_get_full_path_name(raw)
            .map(|s| strip_nt_and_verbatim_prefix_str(&s))
            .unwrap_or_else(|| raw.to_string());

        let full_path = PathBuf::from(&full);
        let mut tail_segments: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = full_path.as_path();
        let mut expanded_prefix: Option<PathBuf> = None;

        loop {
            let fs_cur = to_fs_path(cur);
            if let Ok(meta) = fs::symlink_metadata(&fs_cur) {
                if !is_symlink_or_reparse(&meta) {
                    if let Some(long) = call_get_long_path_name(cur) {
                        expanded_prefix = Some(strip_nt_and_verbatim_prefix(&long));
                    }
                }
                break;
            }
            if let Some(name) = cur.file_name() {
                tail_segments.push(name.to_os_string());
            } else {
                break;
            }
            match cur.parent() {
                Some(parent) => cur = parent,
                None => break,
            }
        }

        if let Some(mut base) = expanded_prefix {
            for seg in tail_segments.into_iter().rev() {
                base.push(seg);
            }
            strip_nt_and_verbatim_prefix_str(&base.to_string_lossy())
        } else {
            full
        }
    }

    pub(super) fn fallback_drive_root(path: &Path) -> Option<String> {
        let clean = strip_nt_and_verbatim_prefix(path).to_string_lossy().to_string();
        let b = clean.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let letter = (b[0] as char).to_ascii_uppercase();
            return Some(format!(r"{letter}:\"));
        }
        None
    }

    pub(super) fn volume_root(path: &Path) -> Result<String, String> {
        let clean = strip_nt_and_verbatim_prefix(path);
        let wide_in = to_wide_null(clean.as_os_str());
        let mut buf = vec![0u16; 260];
        let ok = unsafe {
            GetVolumePathNameW(wide_in.as_ptr(), buf.as_mut_ptr(), buf.len() as u32)
        };
        if ok != 0 {
            let root = from_wide_null(&buf);
            if !root.is_empty() {
                return Ok(root);
            }
        }
        fallback_drive_root(path)
            .ok_or_else(|| format!("GetVolumePathNameW failed for {}", clean.display()))
    }

    pub(super) fn filesystem_name(volume_root: &str) -> Result<String, String> {
        let wide_root = to_wide_null(OsStr::new(volume_root));
        let mut fs_name_buf = [0u16; 64];
        let ok = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_name_buf.as_mut_ptr(),
                fs_name_buf.len() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetVolumeInformationW failed for {volume_root}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(from_wide_null(&fs_name_buf))
    }

    pub(super) fn is_fixed_drive(volume_root: &str) -> bool {
        let wide_root = to_wide_null(OsStr::new(volume_root));
        let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        drive_type == DRIVE_FIXED
    }

    pub(super) fn disk_free_bytes(existing_dir: &Path) -> Result<u64, String> {
        let clean = strip_nt_and_verbatim_prefix(existing_dir);
        let wide_dir = to_wide_null(clean.as_os_str());
        let mut free_available = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_dir.as_ptr(),
                &mut free_available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetDiskFreeSpaceExW failed for {}: {}",
                clean.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(free_available)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_options() -> MigrationOptions {
        MigrationOptions {
            allow_same_volume_for_test: true,
            extra_free_space_margin_bytes: 1024,
            ..MigrationOptions::default()
        }
    }

    #[test]
    fn cloud_placeholder_attribute_bitmask_detects_all_three_flags() {
        assert!(!has_cloud_placeholder_attributes(0));
        assert!(has_cloud_placeholder_attributes(FILE_ATTRIBUTE_OFFLINE_FLAG));
        assert!(has_cloud_placeholder_attributes(
            FILE_ATTRIBUTE_RECALL_ON_OPEN_FLAG
        ));
        assert!(has_cloud_placeholder_attributes(
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_FLAG
        ));
    }

    #[test]
    fn blocks_protected_system_paths_and_volume_roots() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let dst = tmp.path().join("dst");

        for blocked in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\ProgramData\Microsoft\Windows",
            r"C:\Program Files\WindowsApps\Foo",
            r"D:\System Volume Information",
            r"C:\$Recycle.Bin",
            "/System/Library",
            "/usr/local",
        ] {
            let req = MigrationRequest {
                app_name: "Blocked".to_string(),
                source_path: PathBuf::from(blocked),
                target_path: dst.clone(),
                app_data_dir: app_data.clone(),
                requires_admin: false,
                allow_high_risk: false,
                options: test_options(),
            };
            let report = run_preflight(&req);
            assert!(!report.passed, "expected {blocked} to fail preflight");
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.code == PreflightErrorCode::ProtectedSystemPath),
                "expected ProtectedSystemPath for {blocked}, got {:?}",
                report.issues
            );
        }
    }

    #[test]
    fn blocks_appdata_and_current_exe_directory() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        fs::create_dir_all(&app_data).unwrap();
        let dst = tmp.path().join("dst");

        let req_appdata = MigrationRequest {
            app_name: "AppData".to_string(),
            source_path: app_data.clone(),
            target_path: dst.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        };
        let report_appdata = run_preflight(&req_appdata);
        assert!(!report_appdata.passed);
        assert!(report_appdata
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::SelfOrAppDataPath));

        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                let req_exe = MigrationRequest {
                    app_name: "SelfExe".to_string(),
                    source_path: exe_dir.to_path_buf(),
                    target_path: dst,
                    app_data_dir: app_data,
                    requires_admin: false,
                    allow_high_risk: false,
                    options: test_options(),
                };
                let report_exe = run_preflight(&req_exe);
                assert!(!report_exe.passed);
                assert!(report_exe
                    .issues
                    .iter()
                    .any(|i| i.code == PreflightErrorCode::SelfOrAppDataPath));
            }
        }
    }

    #[test]
    fn blocks_existing_target_parent_child_nesting_and_insufficient_space() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let src = tmp.path().join("app_src");
        let existing_dst = tmp.path().join("app_dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&existing_dst).unwrap();
        fs::write(src.join("data.bin"), vec![42u8; 4096]).unwrap();

        // Target already exists.
        let report_exists = run_preflight(&MigrationRequest {
            app_name: "Exists".to_string(),
            source_path: src.clone(),
            target_path: existing_dst,
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_exists.passed);
        assert!(report_exists
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::TargetAlreadyExists));

        // Target nested inside source.
        let report_nested = run_preflight(&MigrationRequest {
            app_name: "Nested".to_string(),
            source_path: src.clone(),
            target_path: src.join("sub_target"),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_nested.passed);
        assert!(report_nested
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::NestedParentChildPath));

        // Insufficient disk space (deterministic via override + huge margin).
        let mut tight_opts = test_options();
        tight_opts.override_target_free_bytes_for_test = Some(128);
        let report_space = run_preflight(&MigrationRequest {
            app_name: "LowSpace".to_string(),
            source_path: src,
            target_path: tmp.path().join("fresh_dst"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: tight_opts,
        });
        assert!(!report_space.passed);
        assert!(report_space
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::InsufficientDiskSpace));
    }

    #[cfg(windows)]
    #[test]
    fn blocks_source_junction_and_nested_junction_on_windows() {
        use crate::migrator::create_junction;

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let real_target = tmp.path().join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        fs::write(real_target.join("a.txt"), b"hello").unwrap();

        // Source itself is a junction.
        let src_junction = tmp.path().join("src_junction");
        create_junction(&real_target, &src_junction).unwrap();

        let report_top = run_preflight(&MigrationRequest {
            app_name: "TopJunction".to_string(),
            source_path: src_junction.clone(),
            target_path: tmp.path().join("dst_1"),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_top.passed);
        assert!(report_top
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::SourceIsReparsePoint));

        // Nested junction inside source directory.
        let src_with_nested = tmp.path().join("src_with_nested");
        fs::create_dir_all(&src_with_nested).unwrap();
        let nested_link = src_with_nested.join("inner_link");
        create_junction(&real_target, &nested_link).unwrap();

        let report_nested = run_preflight(&MigrationRequest {
            app_name: "NestedJunction".to_string(),
            source_path: src_with_nested,
            target_path: tmp.path().join("dst_2"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_nested.passed);
        let nested_issue = report_nested
            .issues
            .iter()
            .find(|i| i.code == PreflightErrorCode::NestedReparsePoint)
            .expect("expected NestedReparsePoint issue");
        assert!(nested_issue
            .path
            .as_deref()
            .unwrap_or_default()
            .contains("inner_link"));
    }

    #[cfg(unix)]
    #[test]
    fn blocks_source_symlink_and_nested_symlink_on_unix() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let real_target = tmp.path().join("real_target");
        fs::create_dir_all(&real_target).unwrap();

        let src_link = tmp.path().join("src_link");
        symlink(&real_target, &src_link).unwrap();
        let report_top = run_preflight(&MigrationRequest {
            app_name: "TopLink".to_string(),
            source_path: src_link,
            target_path: tmp.path().join("dst_1"),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(report_top
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::SourceIsReparsePoint));

        let src_nested = tmp.path().join("src_nested");
        fs::create_dir_all(&src_nested).unwrap();
        symlink(&real_target, src_nested.join("inner_link")).unwrap();
        let report_nested = run_preflight(&MigrationRequest {
            app_name: "NestedLink".to_string(),
            source_path: src_nested,
            target_path: tmp.path().join("dst_2"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(report_nested
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::NestedReparsePoint));
    }

    #[test]
    fn blocks_common_container_directories_but_allows_specific_children() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let dst = tmp.path().join("dst");

        for blocked in [
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users\Alice",
            r"C:\Users\Alice\AppData",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Local\Programs",
            r"C:\Users\Alice\AppData\Roaming",
            r"C:\Users\Alice\Documents",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\Downloads",
        ] {
            let report = run_preflight(&MigrationRequest {
                app_name: "Container".to_string(),
                source_path: PathBuf::from(blocked),
                target_path: dst.clone(),
                app_data_dir: app_data.clone(),
                requires_admin: false,
                allow_high_risk: false,
                options: test_options(),
            });
            assert!(!report.passed, "expected container {blocked} to fail preflight");
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.code == PreflightErrorCode::CommonContainerPath),
                "expected CommonContainerPath for {blocked}, got {:?}",
                report.issues
            );
        }

        // Specific child folders beneath those containers must NOT be flagged as containers.
        for allowed_child in [
            r"C:\Program Files\MyApp",
            r"C:\Users\Alice\AppData\Local\Programs\Cursor",
            r"C:\Users\Alice\Documents\WeChat Files",
            r"C:\Users\Alice\.cargo",
        ] {
            assert!(
                !is_common_container_path(Path::new(allowed_child)),
                "expected child path {allowed_child} not to be treated as common container"
            );
        }
    }

    #[test]
    fn blocks_sparse_attribute_and_virtual_disk_images() {
        assert!(!has_sparse_file_attribute(0));
        assert!(has_sparse_file_attribute(FILE_ATTRIBUTE_SPARSE_FILE_FLAG));

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let src = tmp.path().join("wsl_distro");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested").join("ext4.vhdx"), b"fake-vhdx").unwrap();
        fs::write(src.join("disk.vmdk"), b"fake-vmdk").unwrap();
        fs::write(src.join("machine.vdi"), b"fake-vdi").unwrap();

        let report = run_preflight(&MigrationRequest {
            app_name: "WSL".to_string(),
            source_path: src,
            target_path: tmp.path().join("dst"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report.passed);
        let issue = report
            .issues
            .iter()
            .find(|i| i.code == PreflightErrorCode::SparseOrVirtualDiskDetected)
            .expect("expected SparseOrVirtualDiskDetected issue");
        assert!(
            issue.message.contains("官方迁移方式"),
            "expected official migration guidance, got: {}",
            issue.message
        );
    }

    #[test]
    fn blocks_obfuscated_system_and_container_paths_and_extended_virtual_disks() {
        for blocked_sys in [
            r"C:\.\Windows",
            r"C:\ProgramData\\Microsoft",
            r"\\.\C:\Windows",
            r"\??\C:\Windows\System32",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows",
            r"\\?\Volume{12345678-0000-0000-0000-000000000000}\Windows",
        ] {
            assert!(
                is_protected_system_path(Path::new(blocked_sys)),
                "expected {blocked_sys} to be blocked as protected system path"
            );
        }

        for blocked_container in [
            r"C:\Program Files\Foo\..",
            r"C:\Program Files\Common Files",
            r"C:\Program Files (x86)\Common Files",
            r"C:\Users\Public",
            r"C:\Users\Default",
            r"C:\Users\Alice\AppData\LocalLow",
        ] {
            assert!(
                is_common_container_path(Path::new(blocked_container)),
                "expected {blocked_container} to be blocked as common container path"
            );
        }

        assert!(is_virtual_disk_image_path(Path::new("vm.qcow2")));
        assert!(is_virtual_disk_image_path(Path::new("disk.vhd")));
        assert!(is_virtual_disk_image_path(Path::new("UPPER.QCOW2")));
        assert!(!is_virtual_disk_image_path(Path::new("readme.txt")));
    }

    #[cfg(windows)]
    #[test]
    fn blocks_ancestor_junction_on_source_and_target_on_windows() {
        use crate::migrator::create_junction;

        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let real_parent = tmp.path().join("real_parent");
        let real_app = real_parent.join("App");
        fs::create_dir_all(&real_app).unwrap();
        fs::write(real_app.join("file.txt"), b"data").unwrap();

        let linked_parent = tmp.path().join("linked_parent");
        create_junction(&real_parent, &linked_parent).unwrap();

        // Source under a junction ancestor must fail preflight.
        let report_src = run_preflight(&MigrationRequest {
            app_name: "SrcAncestorLink".to_string(),
            source_path: linked_parent.join("App"),
            target_path: tmp.path().join("fresh_dst"),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_src.passed);
        assert!(report_src
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::SourceIsReparsePoint));

        // Target under a junction ancestor must fail preflight.
        let report_dst = run_preflight(&MigrationRequest {
            app_name: "DstAncestorLink".to_string(),
            source_path: real_app,
            target_path: linked_parent.join("NewTarget"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_dst.passed);
        assert!(report_dst
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::NestedReparsePoint));
    }

    #[test]
    fn blocks_preexisting_staging_and_backup_paths_without_deleting_them() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let src = tmp.path().join("MyApp");
        let dst = tmp.path().join("Moved").join("MyApp");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("app.bin"), b"payload").unwrap();

        let staging = append_path_suffix(&dst, STAGING_DIR_SUFFIX);
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("user_file.txt"), b"keep-staging").unwrap();

        let report_staging = run_preflight(&MigrationRequest {
            app_name: "MyApp".to_string(),
            source_path: src.clone(),
            target_path: dst.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_staging.passed);
        assert!(report_staging
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::TargetAlreadyExists));
        assert_eq!(
            fs::read(staging.join("user_file.txt")).unwrap(),
            b"keep-staging"
        );

        fs::remove_dir_all(&staging).unwrap();

        let backup = append_path_suffix(&src, BACKUP_DIR_SUFFIX);
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("user_backup.txt"), b"keep-backup").unwrap();

        let report_backup = run_preflight(&MigrationRequest {
            app_name: "MyApp".to_string(),
            source_path: src,
            target_path: dst,
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: test_options(),
        });
        assert!(!report_backup.passed);
        assert!(report_backup
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::TargetAlreadyExists));
        assert_eq!(
            fs::read(backup.join("user_backup.txt")).unwrap(),
            b"keep-backup"
        );
    }

    #[test]
    fn high_risk_gate_requires_flag_and_never_bypasses_hard_system_invariants() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let src = tmp.path().join("NVIDIA Graphics Driver");
        let dst = tmp.path().join("fresh_dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("nv.bin"), b"driver-data").unwrap();

        let mut opts = test_options();
        opts.override_target_free_bytes_for_test = Some(1024 * 1024 * 1024);

        // HighRisk without allow_high_risk must be rejected.
        let blocked = run_preflight(&MigrationRequest {
            app_name: "NVIDIA Graphics Driver".to_string(),
            source_path: src.clone(),
            target_path: dst.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: false,
            options: opts.clone(),
        });
        assert!(!blocked.passed);
        assert!(blocked
            .issues
            .iter()
            .any(|i| i.code == PreflightErrorCode::HighRiskRequiresConfirmation));

        // HighRisk WITH allow_high_risk passes preflight.
        let allowed = run_preflight(&MigrationRequest {
            app_name: "NVIDIA Graphics Driver".to_string(),
            source_path: src,
            target_path: dst.clone(),
            app_data_dir: app_data.clone(),
            requires_admin: false,
            allow_high_risk: true,
            options: opts.clone(),
        });
        assert!(allowed.passed, "expected allowed HighRisk preflight, got {:?}", allowed.issues);

        // Hard invariants remain blocked EVEN WITH allow_high_risk = true.
        for hard in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"\\.\C:\Windows",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Users",
            r"C:\ProgramData",
        ] {
            let report = run_preflight(&MigrationRequest {
                app_name: "AttemptBypass".to_string(),
                source_path: PathBuf::from(hard),
                target_path: dst.clone(),
                app_data_dir: app_data.clone(),
                requires_admin: true,
                allow_high_risk: true,
                options: opts.clone(),
            });
            assert!(!report.passed, "allow_high_risk must NEVER bypass {hard}");
            assert!(
                report.issues.iter().any(|i| matches!(
                    i.code,
                    PreflightErrorCode::ProtectedSystemPath
                        | PreflightErrorCode::CommonContainerPath
                )),
                "expected hard-block code for {hard}, got {:?}",
                report.issues
            );
        }

        // Verify camelCase serialization of new enum variant.
        let code_json = serde_json::to_value(PreflightErrorCode::HighRiskRequiresConfirmation)
            .expect("PreflightErrorCode should serialize");
        assert_eq!(code_json.as_str(), Some("highRiskRequiresConfirmation"));
    }

    #[test]
    fn consolidates_multiple_nested_reparse_points_in_chinese_and_serializes_elevation_fields() {
        let tmp = TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        let real_target = tmp.path().join("real_target");
        fs::create_dir_all(&real_target).unwrap();

        let src = tmp.path().join("src_many_links");
        fs::create_dir_all(&src).unwrap();

        for i in 1..=4 {
            let link = src.join(format!("link_{i}"));
            #[cfg(windows)]
            crate::migrator::create_junction(&real_target, &link).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&real_target, &link).unwrap();
        }

        let mut opts = test_options();
        opts.override_target_free_bytes_for_test = Some(1024 * 1024 * 1024);

        let report = run_preflight(&MigrationRequest {
            app_name: "ManyLinks".to_string(),
            source_path: src,
            target_path: tmp.path().join("dst_many_links"),
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: opts,
        });
        assert!(!report.passed);
        let nested_issues: Vec<_> = report
            .issues
            .iter()
            .filter(|i| i.code == PreflightErrorCode::NestedReparsePoint)
            .collect();
        assert_eq!(nested_issues.len(), 1, "should consolidate into 1 issue");
        let msg = &nested_issues[0].message;
        assert!(msg.contains("检测到源目录内部包含 4 个符号链接或目录联接"), "got: {msg}");
        assert!(msg.contains("等 3 项，共 4 项"), "got: {msg}");
        assert_eq!(msg.matches("link_").count(), 3, "should list at most 3 paths: {msg}");

        let val = serde_json::to_value(&report).expect("PreflightReport should serialize");
        let obj = val.as_object().unwrap();
        assert!(obj.contains_key("needsElevation"));
        assert!(obj.contains_key("restrictedPath"));
    }
}
