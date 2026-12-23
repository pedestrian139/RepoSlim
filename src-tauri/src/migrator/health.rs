//! Read-only health inspection engine and C1-C7 guarded repair commands for migrated ledger records.
//!
//! Zero external commands are spawned. Every filesystem inspection uses `fs::symlink_metadata`
//! without following symlinks or NTFS reparse points.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::migrator::journal;
use crate::migrator::preflight;
use crate::migrator::{
    clean_display_path, path_is_same_or_descendant, paths_equal, GLOBAL_MIGRATION_LOCK,
    MigrationRecord, MigrationState, MigratorError,
};
#[cfg(windows)]
use crate::migrator::{
    create_junction, is_valid_junction_to, read_junction_target, remove_junction_only,
};
use crate::rules::{is_symlink_or_reparse, to_fs_path};

/// Orthogonal health classification for a persisted migration ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecordHealthStatus {
    Healthy,
    DriveOffline,
    TargetMissing,
    JunctionMissing,
    JunctionOverwritten,
    TargetMismatch,
}

/// Structured read-only diagnostic snapshot for a single migrated ledger record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordHealthDiagnostic {
    pub record_id: String,
    pub app_name: String,
    pub source_path: String,
    pub target_path: String,
    pub actual_junction_target: Option<String>,
    pub status: RecordHealthStatus,
    pub reason: String,
    pub can_rebuild_junction: bool,
    pub can_relocate_target: bool,
    pub can_remove_stale_record: bool,
    pub requires_admin: bool,
    pub recorded_bytes: u64,
    pub source_bytes: Option<u64>,
    pub target_bytes: Option<u64>,
    pub source_files: Option<u64>,
    pub target_files: Option<u64>,
    pub migrated_at: u64,
}

enum SourceState {
    Missing,
    Reparse(Option<PathBuf>),
    RealDir,
    RegularFile(u64),
    Inaccessible(String),
}

fn format_bytes_cn(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn is_existing_real_dir(path: &Path) -> bool {
    match fs::symlink_metadata(to_fs_path(path)) {
        Ok(meta) => meta.is_dir() && !is_symlink_or_reparse(&meta),
        Err(_) => false,
    }
}

fn equivalent_paths(a: &Path, b: &Path) -> bool {
    if paths_equal(a, b) {
        return true;
    }
    let ca = preflight::canonicalize_path_for_blacklist(a);
    let cb = preflight::canonicalize_path_for_blacklist(b);
    !ca.is_empty() && ca == cb
}

fn read_link_target(path: &Path) -> Result<Option<PathBuf>, MigratorError> {
    #[cfg(windows)]
    {
        read_junction_target(path)
    }
    #[cfg(not(windows))]
    {
        let fs_path = to_fs_path(path);
        match fs::symlink_metadata(&fs_path) {
            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(&fs_path)
                .map(Some)
                .map_err(|err| MigratorError::Io {
                    context: format!("无法读取符号链接 {}", clean_display_path(path)),
                    message: err.to_string(),
                }),
            _ => Ok(None),
        }
    }
}

fn measure_dir_readonly(root: &Path) -> Option<(u64, u64)> {
    let root_fs = to_fs_path(root);
    let root_meta = fs::symlink_metadata(&root_fs).ok()?;
    if is_symlink_or_reparse(&root_meta) {
        return None;
    }
    if !root_meta.is_dir() {
        return Some((root_meta.len(), 1));
    }

    Some(crate::rules::path_norm::measure_dir_tree_no_follow(&root_fs))
}

#[cfg(windows)]
mod win_volume {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;

    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW,
    };

    use crate::migrator::preflight::{
        has_cloud_placeholder_attributes, has_sparse_file_attribute,
    };
    use crate::migrator::{clean_display_path, strip_nt_and_verbatim_prefix, MigratorError};
    use crate::rules::to_fs_path;

    const DRIVE_UNKNOWN: u32 = 0;
    const DRIVE_NO_ROOT_DIR: u32 = 1;
    const DRIVE_FIXED: u32 = 3;

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn from_wide_null(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub(super) fn extract_drive_root(path: &Path) -> Option<String> {
        let clean = strip_nt_and_verbatim_prefix(path)
            .to_string_lossy()
            .to_string();
        let b = clean.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let letter = (b[0] as char).to_ascii_uppercase();
            return Some(format!(r"{letter}:\"));
        }
        None
    }

    pub(super) fn is_drive_online(path: &Path) -> (bool, Option<String>) {
        if let Some(root) = extract_drive_root(path) {
            let wide = to_wide_null(OsStr::new(&root));
            let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dtype == DRIVE_UNKNOWN || dtype == DRIVE_NO_ROOT_DIR {
                return (false, Some(root));
            }
            if fs::symlink_metadata(Path::new(&root)).is_err() {
                return (false, Some(root));
            }
            return (true, Some(root));
        }
        (true, None)
    }

    fn volume_root(path: &Path) -> Result<String, String> {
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
        extract_drive_root(path)
            .ok_or_else(|| format!("无法解析路径所在卷根：{}", clean.display()))
    }

    fn is_fixed_drive(volume_root: &str) -> bool {
        let wide_root = to_wide_null(OsStr::new(volume_root));
        unsafe { GetDriveTypeW(wide_root.as_ptr()) == DRIVE_FIXED }
    }

    fn filesystem_name(volume_root: &str) -> Result<String, String> {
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
                "无法读取卷 {volume_root} 文件系统信息：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(from_wide_null(&fs_name_buf))
    }

    pub(super) fn validate_fixed_ntfs_volume(
        path: &Path,
        role_cn: &str,
    ) -> Result<(), MigratorError> {
        let root = volume_root(path).map_err(|msg| MigratorError::RestoreFailed {
            stage: "volume_check".to_string(),
            reason: format!("{role_cn}卷校验失败：{msg}"),
        })?;
        if !is_fixed_drive(&root) {
            return Err(MigratorError::RestoreFailed {
                stage: "volume_check".to_string(),
                reason: format!(
                    "{role_cn}所在磁盘（{root}）不是固定本地硬盘，禁止建立跨卷联接"
                ),
            });
        }
        let fs_name = filesystem_name(&root).map_err(|msg| MigratorError::RestoreFailed {
            stage: "volume_check".to_string(),
            reason: format!("{role_cn}卷校验失败：{msg}"),
        })?;
        if !fs_name.eq_ignore_ascii_case("NTFS") {
            return Err(MigratorError::RestoreFailed {
                stage: "volume_check".to_string(),
                reason: format!(
                    "{role_cn}所在卷（{root}）文件系统为 {fs_name}，仅支持 NTFS 固定本地盘"
                ),
            });
        }
        Ok(())
    }

    pub(super) fn validate_ntfs_volume(path: &Path, role_cn: &str) -> Result<(), MigratorError> {
        let root = volume_root(path).map_err(|msg| MigratorError::RestoreFailed {
            stage: "volume_check".to_string(),
            reason: format!("{role_cn}卷校验失败：{msg}"),
        })?;
        let fs_name = filesystem_name(&root).map_err(|msg| MigratorError::RestoreFailed {
            stage: "volume_check".to_string(),
            reason: format!("{role_cn}卷校验失败：{msg}"),
        })?;
        if !fs_name.eq_ignore_ascii_case("NTFS") {
            return Err(MigratorError::RestoreFailed {
                stage: "volume_check".to_string(),
                reason: format!(
                    "{role_cn}所在卷（{root}）文件系统为 {fs_name}，不支持创建 NTFS 目录联接"
                ),
            });
        }
        Ok(())
    }

    pub(super) fn check_target_windows_attributes(path: &Path) -> Result<(), MigratorError> {
        let meta =
            fs::symlink_metadata(to_fs_path(path)).map_err(|err| MigratorError::Io {
                context: format!("无法读取目标目录属性 {}", clean_display_path(path)),
                message: err.to_string(),
            })?;
        let attrs = meta.file_attributes();
        if has_cloud_placeholder_attributes(attrs) {
            return Err(MigratorError::RestoreFailed {
                stage: "target_attr_check".to_string(),
                reason: format!(
                    "目标目录包含云盘占位符属性（OneDrive 等），拒绝联接：{}",
                    clean_display_path(path)
                ),
            });
        }
        if has_sparse_file_attribute(attrs) {
            return Err(MigratorError::RestoreFailed {
                stage: "target_attr_check".to_string(),
                reason: format!(
                    "目标目录包含稀疏文件属性，拒绝联接：{}",
                    clean_display_path(path)
                ),
            });
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn is_drive_online(path: &Path) -> (bool, Option<String>) {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix("/Volumes/") {
        if let Some(vol) = rest.split('/').next().filter(|s| !s.is_empty()) {
            let vol_root = format!("/Volumes/{vol}");
            let online = fs::symlink_metadata(&vol_root).is_ok();
            return (online, Some(vol_root));
        }
    }
    (true, None)
}

#[cfg(windows)]
fn is_drive_online(path: &Path) -> (bool, Option<String>) {
    win_volume::is_drive_online(path)
}

fn inspect_source_state(source: &Path) -> SourceState {
    match fs::symlink_metadata(to_fs_path(source)) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                SourceState::Reparse(read_link_target(source).ok().flatten())
            } else if meta.is_dir() {
                SourceState::RealDir
            } else {
                SourceState::RegularFile(meta.len())
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => SourceState::Missing,
        Err(err) => SourceState::Inaccessible(err.to_string()),
    }
}

fn inspect_single_record(record: &MigrationRecord) -> RecordHealthDiagnostic {
    let source = PathBuf::from(&record.source_path);
    let target = PathBuf::from(&record.target_path);
    let requires_admin =
        record.requires_admin || crate::migrator::elevated::path_requires_admin(&source);

    let (drive_online, drive_label) = is_drive_online(&target);
    let target_ok = drive_online && is_existing_real_dir(&target);
    let source_state = inspect_source_state(&source);

    let mut actual_junction_target = match &source_state {
        SourceState::Reparse(Some(actual)) => Some(clean_display_path(actual)),
        _ => None,
    };
    let mut source_bytes = None;
    let mut target_bytes = None;
    let mut source_files = None;
    let mut target_files = None;

    let (status, reason, can_rebuild_junction, can_relocate_target, can_remove_stale_record) =
        if !drive_online {
            let label = drive_label.unwrap_or_else(|| "目标卷".to_string());
            (
                RecordHealthStatus::DriveOffline,
                format!(
                    "目标磁盘 {label} 当前离线或未挂载（可能移动硬盘已拔出或盘符变更）。恢复连接后再刷新巡检，或重新指定目标目录。"
                ),
                false,
                true,
                true,
            )
        } else if !target_ok {
            (
                RecordHealthStatus::TargetMissing,
                format!(
                    "目标盘在线，但账本记录的目标目录已不存在或非普通目录：{}（可能被手动删除或改名）。",
                    record.target_path
                ),
                false,
                true,
                true,
            )
        } else {
            match source_state {
                SourceState::RealDir => {
                    let src_stats = measure_dir_readonly(&source);
                    let dst_stats = measure_dir_readonly(&target);
                    if let Some((b, f)) = src_stats {
                        source_bytes = Some(b);
                        source_files = Some(f);
                    }
                    if let Some((b, f)) = dst_stats {
                        target_bytes = Some(b);
                        target_files = Some(f);
                    }
                    let src_desc = src_stats
                        .map(|(b, f)| format!("{}（{} 个文件）", format_bytes_cn(b), f))
                        .unwrap_or_else(|| "体积不可读取".to_string());
                    let dst_desc = dst_stats
                        .map(|(b, f)| format!("{}（{} 个文件）", format_bytes_cn(b), f))
                        .unwrap_or_else(|| "体积不可读取".to_string());
                    (
                        RecordHealthStatus::JunctionOverwritten,
                        format!(
                            "高危分裂态：源路径已不再是联接点，而是被普通目录覆盖（常见于软件静默更新）。源目录 {src_desc}，目标目录 {dst_desc}。系统严禁自动删除任一侧数据，请手动打开双目录核对合并。"
                        ),
                        false,
                        false,
                        false,
                    )
                }
                SourceState::RegularFile(len) => {
                    let dst_stats = measure_dir_readonly(&target);
                    source_bytes = Some(len);
                    source_files = Some(1);
                    if let Some((b, f)) = dst_stats {
                        target_bytes = Some(b);
                        target_files = Some(f);
                    }
                    let dst_desc = dst_stats
                        .map(|(b, f)| format!("{}（{} 个文件）", format_bytes_cn(b), f))
                        .unwrap_or_else(|| "体积不可读取".to_string());
                    (
                        RecordHealthStatus::JunctionOverwritten,
                        format!(
                            "高危分裂态：源路径已被普通文件覆盖（{}），而目标目录仍存在（{dst_desc}）。系统严禁自动删除任一侧数据，请手动核对。",
                            format_bytes_cn(len)
                        ),
                        false,
                        false,
                        false,
                    )
                }
                SourceState::Missing => (
                    RecordHealthStatus::JunctionMissing,
                    format!(
                        "源路径联接点已缺失，但目标目录数据完好：{}\n可执行「一键重建联接」，零拷贝恢复原路径。",
                        record.target_path
                    ),
                    true,
                    false,
                    false,
                ),
                SourceState::Reparse(Some(ref actual)) if equivalent_paths(actual, &target) => {
                    actual_junction_target = Some(clean_display_path(actual));
                    (
                        RecordHealthStatus::Healthy,
                        "源路径联接点与目标目录完整一致，状态正常。".to_string(),
                        false,
                        false,
                        false,
                    )
                }
                SourceState::Reparse(Some(ref actual)) => (
                    RecordHealthStatus::TargetMismatch,
                    format!(
                        "源路径联接点当前指向 {}，与账本记录的目标 {} 不一致。请重新指定目标目录或确认后清理失效记录。",
                        clean_display_path(actual),
                        record.target_path
                    ),
                    false,
                    true,
                    true,
                ),
                SourceState::Reparse(None) => (
                    RecordHealthStatus::TargetMismatch,
                    format!(
                        "源路径存在重解析点，但无法解析其真实目标路径（预期 {}）。",
                        record.target_path
                    ),
                    false,
                    true,
                    true,
                ),
                SourceState::Inaccessible(ref err) => (
                    RecordHealthStatus::TargetMismatch,
                    format!("无法检查源路径权限或状态：{err}"),
                    false,
                    false,
                    false,
                ),
            }
        };

    RecordHealthDiagnostic {
        record_id: record.id.clone(),
        app_name: record.app_name.clone(),
        source_path: record.source_path.clone(),
        target_path: record.target_path.clone(),
        actual_junction_target,
        status,
        reason,
        can_rebuild_junction,
        can_relocate_target,
        can_remove_stale_record,
        requires_admin,
        recorded_bytes: record.total_bytes,
        source_bytes,
        target_bytes,
        source_files,
        target_files,
        migrated_at: record.migrated_at,
    }
}

/// Read-only inspection of every migrated ledger record under `app_data_dir`.
pub fn inspect_migrated_records_in_dir(
    app_data_dir: &Path,
) -> Result<Vec<RecordHealthDiagnostic>, MigratorError> {
    let records = journal::load_migrations(app_data_dir)?;
    Ok(records.iter().map(inspect_single_record).collect())
}

fn ensure_no_pending_journal(app_data_dir: &Path) -> Result<(), MigratorError> {
    if let Some(existing) = journal::read_journal(app_data_dir)? {
        return Err(MigratorError::JournalError(format!(
            "检测到未完成的搬家事务日志（tx_id={}），请先完成崩溃恢复后再执行修复",
            existing.tx_id
        )));
    }
    Ok(())
}

/// Shared C1-C5 safety guard protecting repair targets and junction paths.
fn validate_path_safety_c1_c7(
    path: &Path,
    role_cn: &str,
    app_data_dir: &Path,
) -> Result<(), MigratorError> {
    let display = clean_display_path(path);
    if display.trim().is_empty() || !path.is_absolute() {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!("{role_cn}必须为有效的绝对路径：{display}"),
        });
    }

    // C1: OS protected paths & drive roots
    if preflight::is_protected_system_path(path) {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!("{role_cn}命中受保护的系统目录或盘符根目录，禁止操作：{display}"),
        });
    }

    // C2: Common container roots
    if preflight::is_common_container_path(path) {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!(
                "{role_cn}属于系统公共容器目录，禁止直接作为联接目标或源路径：{display}"
            ),
        });
    }

    // C3: RepoSlim app_data_dir & executable directory overlap
    if !app_data_dir.as_os_str().is_empty()
        && (path_is_same_or_descendant(path, app_data_dir)
            || path_is_same_or_descendant(app_data_dir, path))
    {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!("{role_cn}与 RepoSlim 数据目录重叠，禁止操作：{display}"),
        });
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if !exe_dir.as_os_str().is_empty()
                && (path_is_same_or_descendant(path, exe_dir)
                    || path_is_same_or_descendant(exe_dir, path))
            {
                return Err(MigratorError::RestoreFailed {
                    stage: "safety_guard".to_string(),
                    reason: format!("{role_cn}与 RepoSlim 程序目录重叠，禁止操作：{display}"),
                });
            }
        }
    }

    // C4: Ancestor reparse point / symlink traversal
    if preflight::has_reparse_ancestor(path) {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!(
                "{role_cn}的上级目录包含符号链接或目录联接，禁止跨链接修复：{display}"
            ),
        });
    }

    // C5: Virtual disk image path guard
    if preflight::is_virtual_disk_image_path(path) {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!("{role_cn}涉及虚拟磁盘镜像路径，禁止操作：{display}"),
        });
    }

    Ok(())
}

/// C7: Forbid parent-child nesting / self-loop between source and target.
fn validate_no_nesting_c7(source: &Path, target: &Path) -> Result<(), MigratorError> {
    if path_is_same_or_descendant(source, target) || path_is_same_or_descendant(target, source) {
        return Err(MigratorError::RestoreFailed {
            stage: "safety_guard".to_string(),
            reason: format!(
                "源路径与目标路径存在包含或自环关系，禁止建立联接：{} <-> {}",
                clean_display_path(source),
                clean_display_path(target)
            ),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn map_junction_permission_error(err: MigratorError, action_cn: &str) -> MigratorError {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let is_perm = lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("os error 5")
        || lower.contains("os error 1314")
        || lower.contains("privilege")
        || raw.contains("拒绝访问");
    if is_perm {
        MigratorError::RestoreFailed {
            stage: "permission_denied".to_string(),
            reason: format!(
                "{action_cn}权限不足，请以管理员身份运行 RepoSlim 后重试。（原始信息：{raw}）"
            ),
        }
    } else {
        err
    }
}

/// Zero-copy rebuild of a missing source NTFS junction when `target_path` is intact.
pub fn repair_rebuild_junction_core(
    app_data_dir: &Path,
    record_id: &str,
) -> Result<RecordHealthDiagnostic, MigratorError> {
    let _guard = GLOBAL_MIGRATION_LOCK.try_acquire()?;
    ensure_no_pending_journal(app_data_dir)?;

    let record = journal::load_migrations(app_data_dir)?
        .into_iter()
        .find(|r| r.id == record_id)
        .ok_or_else(|| MigratorError::RecordNotFound(record_id.to_string()))?;

    let diag = inspect_single_record(&record);
    if diag.status != RecordHealthStatus::JunctionMissing {
        let reason = match diag.status {
            RecordHealthStatus::JunctionOverwritten => {
                "源路径已被普通目录或文件覆盖（高危分裂态），严禁自动重建或覆盖任一侧数据。"
                    .to_string()
            }
            RecordHealthStatus::Healthy => "该记录当前健康正常，无需重建联接。".to_string(),
            RecordHealthStatus::DriveOffline => {
                "目标磁盘当前离线，无法重建联接。请先连接磁盘或使用「重新指定目标目录」。"
                    .to_string()
            }
            RecordHealthStatus::TargetMissing => {
                "目标目录不存在，无法重建联接。请使用「重新指定目标目录」或「清理失效记录」。"
                    .to_string()
            }
            RecordHealthStatus::TargetMismatch => {
                "源路径已存在指向异常的联接点，请使用「重新指定目标目录」处理。".to_string()
            }
            RecordHealthStatus::JunctionMissing => unreachable!(),
        };
        return Err(MigratorError::RestoreFailed {
            stage: "rebuild_junction".to_string(),
            reason,
        });
    }

    let source = PathBuf::from(&record.source_path);
    let target = PathBuf::from(&record.target_path);

    validate_path_safety_c1_c7(&source, "源路径", app_data_dir)?;
    validate_path_safety_c1_c7(&target, "目标路径", app_data_dir)?;
    validate_no_nesting_c7(&source, &target)?;

    let Some(source_parent) = source.parent() else {
        return Err(MigratorError::RestoreFailed {
            stage: "rebuild_junction".to_string(),
            reason: format!("源路径缺少有效的上级目录：{}", record.source_path),
        });
    };
    if !is_existing_real_dir(source_parent) {
        return Err(MigratorError::RestoreFailed {
            stage: "rebuild_junction".to_string(),
            reason: format!(
                "源路径的上级目录不存在或不是普通目录：{}",
                clean_display_path(source_parent)
            ),
        });
    }

    #[cfg(windows)]
    {
        win_volume::validate_fixed_ntfs_volume(&target, "目标目录")?;
        win_volume::validate_ntfs_volume(source_parent, "源路径上级目录")?;
        win_volume::check_target_windows_attributes(&target)?;

        // Re-verify live filesystem state immediately before creating the junction.
        match fs::symlink_metadata(to_fs_path(&source)) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            _ => {
                return Err(MigratorError::RestoreFailed {
                    stage: "rebuild_junction".to_string(),
                    reason: format!(
                        "源路径在重建前状态发生变化，已中止以防覆盖：{}",
                        record.source_path
                    ),
                });
            }
        }
        if !is_existing_real_dir(&target) {
            return Err(MigratorError::RestoreFailed {
                stage: "rebuild_junction".to_string(),
                reason: format!("目标目录已不存在或非普通目录：{}", record.target_path),
            });
        }

        create_junction(&target, &source)
            .map_err(|err| map_junction_permission_error(err, "重建 NTFS 目录联接"))?;

        if !is_valid_junction_to(&source, &target)? {
            return Err(MigratorError::RestoreFailed {
                stage: "rebuild_junction".to_string(),
                reason: "联接重建后校验未通过，请刷新巡检确认状态。".to_string(),
            });
        }

        Ok(inspect_single_record(&record))
    }

    #[cfg(not(windows))]
    {
        Err(MigratorError::UnsupportedPlatform(
            "NTFS 目录联接重建仅在 Windows 上受支持".to_string(),
        ))
    }
}

/// Safely relinks a `TargetMissing`, `DriveOffline`, or `TargetMismatch` ledger record to a
/// verified new target directory, updating `migrations.json` and rebuilding the junction.
pub fn repair_relink_target_core(
    app_data_dir: &Path,
    record_id: &str,
    new_target_path: &Path,
) -> Result<RecordHealthDiagnostic, MigratorError> {
    repair_relink_target_core_with(
        app_data_dir,
        record_id,
        new_target_path,
        journal::upsert_migration_record,
    )
}

fn repair_relink_target_core_with<F>(
    app_data_dir: &Path,
    record_id: &str,
    new_target_path: &Path,
    upsert_record: F,
) -> Result<RecordHealthDiagnostic, MigratorError>
where
    F: FnOnce(&Path, MigrationRecord) -> Result<(), MigratorError>,
{
    let _guard = GLOBAL_MIGRATION_LOCK.try_acquire()?;
    ensure_no_pending_journal(app_data_dir)?;

    let all_records = journal::load_migrations(app_data_dir)?;
    let Some(record) = all_records.iter().find(|r| r.id == record_id).cloned() else {
        return Err(MigratorError::RecordNotFound(record_id.to_string()));
    };

    let diag = inspect_single_record(&record);
    if !matches!(
        diag.status,
        RecordHealthStatus::TargetMissing
            | RecordHealthStatus::DriveOffline
            | RecordHealthStatus::TargetMismatch
    ) {
        let reason = match diag.status {
            RecordHealthStatus::JunctionOverwritten => {
                "源路径已被普通目录或文件覆盖（高危分裂态），禁止重新指向或改动任一侧数据。"
            }
            RecordHealthStatus::Healthy => "该记录当前健康正常，无需重新指定目标目录。",
            RecordHealthStatus::JunctionMissing => {
                "目标目录完好，请直接使用「一键重建联接」。"
            }
            _ => "当前状态不支持重新指定目标目录。",
        };
        return Err(MigratorError::RestoreFailed {
            stage: "relink_target".to_string(),
            reason: reason.to_string(),
        });
    }

    let source = PathBuf::from(&record.source_path);
    if !is_existing_real_dir(new_target_path) {
        return Err(MigratorError::RestoreFailed {
            stage: "relink_target".to_string(),
            reason: format!(
                "新目标目录不存在，或不是普通真实目录（禁止链接到文件/符号链接）：{}",
                clean_display_path(new_target_path)
            ),
        });
    }

    validate_path_safety_c1_c7(&source, "源路径", app_data_dir)?;
    validate_path_safety_c1_c7(new_target_path, "新目标路径", app_data_dir)?;
    validate_no_nesting_c7(&source, new_target_path)?;

    for other in &all_records {
        if other.id == record.id {
            continue;
        }
        let other_src = Path::new(&other.source_path);
        let other_dst = Path::new(&other.target_path);
        if equivalent_paths(new_target_path, other_src)
            || equivalent_paths(new_target_path, other_dst)
        {
            return Err(MigratorError::RestoreFailed {
                stage: "relink_target".to_string(),
                reason: format!(
                    "新目标目录已被其他已迁移记录「{}」占用，禁止重复绑定。",
                    other.app_name
                ),
            });
        }
        if path_is_same_or_descendant(new_target_path, other_src)
            || path_is_same_or_descendant(other_src, new_target_path)
            || path_is_same_or_descendant(new_target_path, other_dst)
            || path_is_same_or_descendant(other_dst, new_target_path)
        {
            return Err(MigratorError::RestoreFailed {
                stage: "relink_target".to_string(),
                reason: format!(
                    "新目标目录与其他已迁移记录「{}」存在父子嵌套关系，禁止套娃绑定。",
                    other.app_name
                ),
            });
        }
    }

    let Some(source_parent) = source.parent() else {
        return Err(MigratorError::RestoreFailed {
            stage: "relink_target".to_string(),
            reason: format!("源路径缺少有效的上级目录：{}", record.source_path),
        });
    };
    if !is_existing_real_dir(source_parent) {
        return Err(MigratorError::RestoreFailed {
            stage: "relink_target".to_string(),
            reason: format!(
                "源路径的上级目录不存在或不是普通目录：{}",
                clean_display_path(source_parent)
            ),
        });
    }

    #[cfg(windows)]
    {
        win_volume::validate_fixed_ntfs_volume(new_target_path, "新目标目录")?;
        win_volume::validate_ntfs_volume(source_parent, "源路径上级目录")?;
        win_volume::check_target_windows_attributes(new_target_path)?;

        let old_target = match fs::symlink_metadata(to_fs_path(&source)) {
            Ok(meta) => {
                if !is_symlink_or_reparse(&meta) {
                    return Err(MigratorError::RestoreFailed {
                        stage: "relink_target".to_string(),
                        reason: format!(
                            "源路径当前为普通目录或文件，拒绝删除真实数据：{}",
                            record.source_path
                        ),
                    });
                }
                let prev = read_junction_target(&source).ok().flatten();
                remove_junction_only(&source)
                    .map_err(|err| map_junction_permission_error(err, "移除旧目录联接"))?;
                prev
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => {
                return Err(MigratorError::Io {
                    context: format!("无法检查源路径 {}", record.source_path),
                    message: err.to_string(),
                });
            }
        };

        if let Err(err) = create_junction(new_target_path, &source) {
            if let Some(prev) = old_target.as_deref() {
                let _ = create_junction(prev, &source);
            }
            return Err(map_junction_permission_error(err, "创建新 NTFS 目录联接"));
        }

        let rollback_junction = |prev_target: Option<&Path>| {
            let _ = remove_junction_only(&source);
            if let Some(prev) = prev_target {
                let _ = create_junction(prev, &source);
            }
        };

        match is_valid_junction_to(&source, new_target_path) {
            Ok(true) => {}
            Ok(false) => {
                rollback_junction(old_target.as_deref());
                return Err(MigratorError::RestoreFailed {
                    stage: "relink_target".to_string(),
                    reason: "新联接创建后校验未通过，已回滚联接状态，请刷新巡检确认。".to_string(),
                });
            }
            Err(err) => {
                rollback_junction(old_target.as_deref());
                return Err(err);
            }
        }

        let mut updated = record;
        updated.target_path = clean_display_path(new_target_path);
        if let Some((bytes, files)) = measure_dir_readonly(new_target_path) {
            updated.total_bytes = bytes;
            updated.total_files = files;
        }
        if let Err(err) = upsert_record(app_data_dir, updated.clone()) {
            rollback_junction(old_target.as_deref());
            return Err(err);
        }
        Ok(inspect_single_record(&updated))
    }

    #[cfg(not(windows))]
    {
        let _ = upsert_record;
        Err(MigratorError::UnsupportedPlatform(
            "NTFS 目录联接重绑定仅在 Windows 上受支持".to_string(),
        ))
    }
}

/// Removes an orphan/stale ledger record after user confirmation. Unlinks the source reparse
/// point ONLY if it is dangling or points to the record's original target; never touches real dirs.
pub fn repair_remove_orphan_record_core(
    app_data_dir: &Path,
    record_id: &str,
) -> Result<(), MigratorError> {
    let _guard = GLOBAL_MIGRATION_LOCK.try_acquire()?;
    ensure_no_pending_journal(app_data_dir)?;

    let record = journal::load_migrations(app_data_dir)?
        .into_iter()
        .find(|r| r.id == record_id)
        .ok_or_else(|| MigratorError::RecordNotFound(record_id.to_string()))?;

    let diag = inspect_single_record(&record);
    if !matches!(
        diag.status,
        RecordHealthStatus::TargetMissing
            | RecordHealthStatus::DriveOffline
            | RecordHealthStatus::TargetMismatch
    ) {
        let reason = match diag.status {
            RecordHealthStatus::Healthy => "该记录状态健康正常，请使用「一键回迁」。",
            RecordHealthStatus::JunctionMissing => {
                "目标目录数据完好，请使用「一键重建联接」，不要直接清理记录。"
            }
            RecordHealthStatus::JunctionOverwritten => {
                "源路径已被普通目录覆盖（高危分裂态），请先人工核对合并双目录后再处理。"
            }
            _ => "当前状态不允许直接清理记录。",
        };
        return Err(MigratorError::RestoreFailed {
            stage: "remove_orphan".to_string(),
            reason: reason.to_string(),
        });
    }

    let source = PathBuf::from(&record.source_path);
    let target = PathBuf::from(&record.target_path);

    validate_path_safety_c1_c7(&source, "源路径", app_data_dir)?;

    if let Ok(meta) = fs::symlink_metadata(to_fs_path(&source)) {
        if is_symlink_or_reparse(&meta) {
            let actual = read_link_target(&source).ok().flatten();
            let should_unlink = match actual {
                Some(ref actual_path) => {
                    equivalent_paths(actual_path, &target) || !is_existing_real_dir(actual_path)
                }
                None => true,
            };
            if should_unlink {
                #[cfg(windows)]
                {
                    remove_junction_only(&source)
                        .map_err(|err| map_junction_permission_error(err, "移除失效联接点"))?;
                }
                #[cfg(not(windows))]
                {
                    let _ = fs::remove_file(to_fs_path(&source));
                }
            }
        }
    }

    journal::remove_migration_record(app_data_dir, record_id)?;
    Ok(())
}

fn resolve_app_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map_err(|err| format!("Failed to resolve AppData directory: {err}"))
}

async fn run_blocking<T, F>(label: &'static str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|err| format!("{label} failed: {err}"))?
}

/// Tauri command: read-only health inspection of all migrated ledger entries.
#[tauri::command]
pub async fn inspect_migrated_records(
    app: tauri::AppHandle,
) -> Result<Vec<RecordHealthDiagnostic>, String> {
    let dir = resolve_app_data_dir(&app)?;
    run_blocking("Inspect migrated records task", move || {
        inspect_migrated_records_in_dir(&dir).map_err(|e| e.to_string())
    })
    .await
}

/// Tauri command: zero-copy rebuild of a missing junction whose target directory is intact.
#[tauri::command]
pub async fn repair_rebuild_junction(
    record_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, MigrationState>,
) -> Result<RecordHealthDiagnostic, String> {
    let dir = resolve_app_data_dir(&app)?;
    let run_mutex = state.run_mutex.clone();
    run_blocking("Repair rebuild junction task", move || {
        let _guard = run_mutex
            .try_lock()
            .map_err(|_| "已有正在进行的搬家或修复任务，请等待其完成".to_string())?;
        repair_rebuild_junction_core(&dir, &record_id).map_err(|e| e.to_string())
    })
    .await
}

/// Tauri command: relink a record to a new verified local fixed NTFS target directory.
#[tauri::command]
pub async fn repair_relink_target(
    record_id: String,
    new_target_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, MigrationState>,
) -> Result<RecordHealthDiagnostic, String> {
    let dir = resolve_app_data_dir(&app)?;
    let run_mutex = state.run_mutex.clone();
    run_blocking("Repair relink target task", move || {
        let _guard = run_mutex
            .try_lock()
            .map_err(|_| "已有正在进行的搬家或修复任务，请等待其完成".to_string())?;
        let new_target = PathBuf::from(new_target_path.trim());
        repair_relink_target_core(&dir, &record_id, &new_target).map_err(|e| e.to_string())
    })
    .await
}

/// Tauri command: archive/remove an orphan record and safely unlink its dangling junction only.
#[tauri::command]
pub async fn repair_remove_orphan_record(
    record_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, MigrationState>,
) -> Result<(), String> {
    let dir = resolve_app_data_dir(&app)?;
    let run_mutex = state.run_mutex.clone();
    run_blocking("Repair remove orphan record task", move || {
        let _guard = run_mutex
            .try_lock()
            .map_err(|_| "已有正在进行的搬家或修复任务，请等待其完成".to_string())?;
        repair_remove_orphan_record_core(&dir, &record_id).map_err(|e| e.to_string())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_diagnostic_serializes_exact_camel_case_fields() {
        let diag = RecordHealthDiagnostic {
            record_id: "tx-1".to_string(),
            app_name: "DemoApp".to_string(),
            source_path: "/sandbox/src".to_string(),
            target_path: "/sandbox/dst".to_string(),
            actual_junction_target: Some("/sandbox/dst".to_string()),
            status: RecordHealthStatus::JunctionOverwritten,
            reason: "分裂高危态".to_string(),
            can_rebuild_junction: false,
            can_relocate_target: false,
            can_remove_stale_record: false,
            requires_admin: false,
            recorded_bytes: 2048,
            source_bytes: Some(1024),
            target_bytes: Some(2048),
            source_files: Some(2),
            target_files: Some(4),
            migrated_at: 1_700_000_000_000,
        };
        let value = serde_json::to_value(&diag).expect("serialize diagnostic");
        assert_eq!(value["recordId"], "tx-1");
        assert_eq!(value["appName"], "DemoApp");
        assert_eq!(value["sourcePath"], "/sandbox/src");
        assert_eq!(value["targetPath"], "/sandbox/dst");
        assert_eq!(value["actualJunctionTarget"], "/sandbox/dst");
        assert_eq!(value["status"], "junctionOverwritten");
        assert_eq!(value["canRebuildJunction"], false);
        assert_eq!(value["canRelocateTarget"], false);
        assert_eq!(value["canRemoveStaleRecord"], false);
        assert_eq!(value["sourceBytes"], 1024);
        assert_eq!(value["targetBytes"], 2048);
        assert_eq!(value["sourceFiles"], 2);
        assert_eq!(value["targetFiles"], 4);
    }

    #[test]
    fn c1_c7_guard_blocks_protected_paths_and_self_nesting() {
        let app_data = Path::new(if cfg!(windows) {
            r"C:\Temp\RepoSlimAppData"
        } else {
            "/tmp/reposlim-app-data"
        });

        #[cfg(windows)]
        {
            assert!(validate_path_safety_c1_c7(Path::new(r"C:\Windows"), "源", app_data).is_err());
            assert!(
                validate_path_safety_c1_c7(Path::new(r"C:\Program Files"), "源", app_data).is_err()
            );
            assert!(validate_path_safety_c1_c7(
                Path::new(r"C:\Temp\RepoSlimAppData\sub"),
                "目标",
                app_data
            )
            .is_err());
            assert!(validate_no_nesting_c7(
                Path::new(r"D:\Apps\Demo"),
                Path::new(r"D:\Apps\Demo\Data")
            )
            .is_err());
        }

        #[cfg(not(windows))]
        {
            assert!(validate_path_safety_c1_c7(Path::new("/System"), "源", app_data).is_err());
            assert!(validate_path_safety_c1_c7(Path::new("/usr/bin"), "源", app_data).is_err());
            assert!(validate_path_safety_c1_c7(
                Path::new("/tmp/reposlim-app-data/sub"),
                "目标",
                app_data
            )
            .is_err());
            assert!(validate_no_nesting_c7(
                Path::new("/tmp/demo"),
                Path::new("/tmp/demo/nested")
            )
            .is_err());
        }
    }

    #[cfg(windows)]
    mod windows_tests {
        use super::*;
        use tempfile::TempDir;

        fn make_record(id: &str, name: &str, src: &Path, dst: &Path) -> MigrationRecord {
            MigrationRecord {
                id: id.to_string(),
                app_name: name.to_string(),
                source_path: clean_display_path(src),
                target_path: clean_display_path(dst),
                total_bytes: 128,
                total_files: 2,
                migrated_at: 1_700_000_000_000,
                requires_admin: false,
            }
        }

        fn find_offline_drive_letter() -> Option<String> {
            for ch in (b'E'..=b'Z').rev() {
                let letter = ch as char;
                let root = format!(r"{letter}:\");
                if fs::symlink_metadata(&root).is_err() {
                    return Some(root);
                }
            }
            None
        }

        #[test]
        fn inspect_classifies_all_six_orthogonal_states() {
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let sources = temp.path().join("sources");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&targets).unwrap();

            // 1. Healthy
            let h_src = sources.join("HealthyApp");
            let h_dst = targets.join("HealthyApp");
            fs::create_dir_all(&h_dst).unwrap();
            fs::write(h_dst.join("a.bin"), b"hello").unwrap();
            create_junction(&h_dst, &h_src).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-healthy", "Healthy", &h_src, &h_dst)).unwrap();

            // 2. DriveOffline
            let offline_root = find_offline_drive_letter().expect("unmounted drive letter for test");
            let off_src = sources.join("OfflineApp");
            let off_dst = PathBuf::from(format!(r"{offline_root}Moved\OfflineApp"));
            journal::upsert_migration_record(&app_data, make_record("r-offline", "Offline", &off_src, &off_dst)).unwrap();

            // 3. TargetMissing
            let tm_src = sources.join("TargetMissingApp");
            let tm_dst = targets.join("TargetMissingApp");
            fs::create_dir_all(&tm_dst).unwrap();
            create_junction(&tm_dst, &tm_src).unwrap();
            fs::remove_dir_all(&tm_dst).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-tmissing", "TargetMissing", &tm_src, &tm_dst)).unwrap();

            // 4. JunctionMissing
            let jm_src = sources.join("JunctionMissingApp");
            let jm_dst = targets.join("JunctionMissingApp");
            fs::create_dir_all(&jm_dst).unwrap();
            fs::write(jm_dst.join("data.bin"), b"intact").unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-jmissing", "JunctionMissing", &jm_src, &jm_dst)).unwrap();

            // 5. JunctionOverwritten
            let ov_src = sources.join("OverwrittenApp");
            let ov_dst = targets.join("OverwrittenApp");
            fs::create_dir_all(&ov_src).unwrap();
            fs::create_dir_all(&ov_dst).unwrap();
            fs::write(ov_src.join("new.bin"), vec![1u8; 64]).unwrap();
            fs::write(ov_dst.join("old.bin"), vec![2u8; 128]).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-overwritten", "Overwritten", &ov_src, &ov_dst)).unwrap();

            // 6. TargetMismatch
            let mm_src = sources.join("MismatchApp");
            let mm_dst_recorded = targets.join("MismatchRecorded");
            let mm_dst_other = targets.join("MismatchOther");
            fs::create_dir_all(&mm_dst_recorded).unwrap();
            fs::create_dir_all(&mm_dst_other).unwrap();
            create_junction(&mm_dst_other, &mm_src).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-mismatch", "Mismatch", &mm_src, &mm_dst_recorded)).unwrap();

            let diags = inspect_migrated_records_in_dir(&app_data).unwrap();
            let by_id = |id: &str| diags.iter().find(|d| d.record_id == id).expect(id);

            assert_eq!(by_id("r-healthy").status, RecordHealthStatus::Healthy);
            assert_eq!(by_id("r-offline").status, RecordHealthStatus::DriveOffline);
            assert!(by_id("r-offline").can_relocate_target);
            assert!(by_id("r-offline").can_remove_stale_record);

            assert_eq!(by_id("r-tmissing").status, RecordHealthStatus::TargetMissing);
            assert!(by_id("r-tmissing").can_relocate_target);
            assert!(by_id("r-tmissing").can_remove_stale_record);

            assert_eq!(by_id("r-jmissing").status, RecordHealthStatus::JunctionMissing);
            assert!(by_id("r-jmissing").can_rebuild_junction);
            assert!(!by_id("r-jmissing").can_remove_stale_record);

            let ov = by_id("r-overwritten");
            assert_eq!(ov.status, RecordHealthStatus::JunctionOverwritten);
            assert_eq!(ov.source_bytes, Some(64));
            assert_eq!(ov.source_files, Some(1));
            assert_eq!(ov.target_bytes, Some(128));
            assert_eq!(ov.target_files, Some(1));
            assert!(!ov.can_rebuild_junction);
            assert!(!ov.can_relocate_target);
            assert!(!ov.can_remove_stale_record);

            let mm = by_id("r-mismatch");
            assert_eq!(mm.status, RecordHealthStatus::TargetMismatch);
            assert!(mm.can_relocate_target);
            assert!(mm.can_remove_stale_record);
            assert!(mm.actual_junction_target.is_some());
        }

        #[test]
        fn repair_rebuild_junction_succeeds_for_junction_missing_and_rejects_overwritten() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let sources = temp.path().join("sources");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&targets).unwrap();

            // JunctionMissing -> Healthy
            let jm_src = sources.join("RebuildMe");
            let jm_dst = targets.join("RebuildMe");
            fs::create_dir_all(&jm_dst).unwrap();
            fs::write(jm_dst.join("keep.txt"), b"preserved").unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-rebuild", "RebuildMe", &jm_src, &jm_dst)).unwrap();

            let repaired = repair_rebuild_junction_core(&app_data, "r-rebuild").unwrap();
            assert_eq!(repaired.status, RecordHealthStatus::Healthy);
            assert!(is_valid_junction_to(&jm_src, &jm_dst).unwrap());
            assert_eq!(fs::read(jm_src.join("keep.txt")).unwrap(), b"preserved");

            // JunctionOverwritten -> Rejected, both sides untouched
            let ov_src = sources.join("DoNotOverwrite");
            let ov_dst = targets.join("DoNotOverwrite");
            fs::create_dir_all(&ov_src).unwrap();
            fs::create_dir_all(&ov_dst).unwrap();
            fs::write(ov_src.join("src.txt"), b"src-data").unwrap();
            fs::write(ov_dst.join("dst.txt"), b"dst-data").unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-ov", "DoNotOverwrite", &ov_src, &ov_dst)).unwrap();

            assert!(repair_rebuild_junction_core(&app_data, "r-ov").is_err());
            assert_eq!(fs::read(ov_src.join("src.txt")).unwrap(), b"src-data");
            assert_eq!(fs::read(ov_dst.join("dst.txt")).unwrap(), b"dst-data");
        }

        #[test]
        fn repair_relink_target_updates_ledger_and_blocks_illegal_targets() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let sources = temp.path().join("sources");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&targets).unwrap();

            let src = sources.join("RelinkApp");
            let old_dst = targets.join("RelinkOld");
            let new_dst = targets.join("RelinkRenamed");
            let regular_file = targets.join("not_a_dir.txt");
            let nested_under_src_parent = sources.join("RelinkApp").join("nested");

            fs::create_dir_all(&old_dst).unwrap();
            create_junction(&old_dst, &src).unwrap();
            fs::remove_dir_all(&old_dst).unwrap();
            fs::create_dir_all(&new_dst).unwrap();
            fs::write(new_dst.join("ok.txt"), b"moved-data").unwrap();
            fs::write(&regular_file, b"file").unwrap();

            journal::upsert_migration_record(&app_data, make_record("r-relink", "RelinkApp", &src, &old_dst)).unwrap();

            // Illegal targets rejected
            assert!(repair_relink_target_core(&app_data, "r-relink", &targets.join("DoesNotExist")).is_err());
            assert!(repair_relink_target_core(&app_data, "r-relink", Path::new(r"C:\Windows")).is_err());
            assert!(repair_relink_target_core(&app_data, "r-relink", Path::new(r"C:\Program Files")).is_err());
            assert!(repair_relink_target_core(&app_data, "r-relink", &regular_file).is_err());
            assert!(repair_relink_target_core(&app_data, "r-relink", &nested_under_src_parent).is_err());

            // Valid target succeeds
            let relinked = repair_relink_target_core(&app_data, "r-relink", &new_dst).unwrap();
            assert_eq!(relinked.status, RecordHealthStatus::Healthy);
            assert!(equivalent_paths(Path::new(&relinked.target_path), &new_dst));
            assert!(is_valid_junction_to(&src, &new_dst).unwrap());

            let loaded = journal::load_migrations(&app_data).unwrap();
            assert_eq!(loaded.len(), 1);
            assert!(equivalent_paths(Path::new(&loaded[0].target_path), &new_dst));

            // JunctionOverwritten must reject relink
            let ov_src = sources.join("OvRelink");
            let ov_dst = targets.join("OvRelink");
            fs::create_dir_all(&ov_src).unwrap();
            fs::create_dir_all(&ov_dst).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-ov-relink", "OvRelink", &ov_src, &ov_dst)).unwrap();
            assert!(repair_relink_target_core(&app_data, "r-ov-relink", &new_dst).is_err());
        }

        #[test]
        fn repair_remove_orphan_record_unlinks_dangling_and_preserves_real_dir() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let sources = temp.path().join("sources");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&targets).unwrap();

            // TargetMissing with dangling junction -> unlinks junction & removes record
            let tm_src = sources.join("OrphanDangling");
            let tm_dst = targets.join("OrphanDangling");
            fs::create_dir_all(&tm_dst).unwrap();
            create_junction(&tm_dst, &tm_src).unwrap();
            fs::remove_dir_all(&tm_dst).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-del", "OrphanDangling", &tm_src, &tm_dst)).unwrap();

            repair_remove_orphan_record_core(&app_data, "r-del").unwrap();
            assert!(fs::symlink_metadata(&tm_src).is_err());
            assert!(journal::load_migrations(&app_data).unwrap().is_empty());

            // TargetMissing where source is a REAL dir -> removes record, NEVER deletes real dir
            let real_src = sources.join("OrphanRealDir");
            let missing_dst = targets.join("MissingDstForReal");
            fs::create_dir_all(&real_src).unwrap();
            fs::write(real_src.join("precious.txt"), b"must-survive").unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-real", "OrphanRealDir", &real_src, &missing_dst)).unwrap();

            repair_remove_orphan_record_core(&app_data, "r-real").unwrap();
            assert_eq!(fs::read(real_src.join("precious.txt")).unwrap(), b"must-survive");
            assert!(journal::load_migrations(&app_data).unwrap().is_empty());

            // Healthy, JunctionMissing, JunctionOverwritten must all be refused
            let h_src = sources.join("H");
            let h_dst = targets.join("H");
            fs::create_dir_all(&h_dst).unwrap();
            create_junction(&h_dst, &h_src).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-h", "H", &h_src, &h_dst)).unwrap();
            assert!(repair_remove_orphan_record_core(&app_data, "r-h").is_err());

            let jm_src = sources.join("JM");
            let jm_dst = targets.join("JM");
            fs::create_dir_all(&jm_dst).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-jm", "JM", &jm_src, &jm_dst)).unwrap();
            assert!(repair_remove_orphan_record_core(&app_data, "r-jm").is_err());

            let ov_src = sources.join("OV");
            let ov_dst = targets.join("OV");
            fs::create_dir_all(&ov_src).unwrap();
            fs::create_dir_all(&ov_dst).unwrap();
            journal::upsert_migration_record(&app_data, make_record("r-ov", "OV", &ov_src, &ov_dst)).unwrap();
            assert!(repair_remove_orphan_record_core(&app_data, "r-ov").is_err());
        }

        #[test]
        fn repair_remove_orphan_record_blocks_protected_system_and_appdata_paths() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&targets).unwrap();

            // 1. Tampered ledger entry pointing source to a protected system directory (C1)
            let missing_sys_dst = targets.join("MissingSysDst");
            journal::upsert_migration_record(
                &app_data,
                make_record("r-sys", "TamperedSys", Path::new(r"C:\Windows"), &missing_sys_dst),
            )
            .unwrap();
            let sys_err = repair_remove_orphan_record_core(&app_data, "r-sys")
                .expect_err("protected system source must be blocked before metadata/unlink");
            assert!(matches!(
                sys_err,
                MigratorError::RestoreFailed { ref stage, .. } if stage == "safety_guard"
            ));

            // 2. Tampered ledger entry whose source is a dangling junction inside app_data_dir (C3)
            let bad_src = app_data.join("tampered_junction");
            let ephemeral_dst = targets.join("EphemeralDst");
            fs::create_dir_all(&ephemeral_dst).unwrap();
            create_junction(&ephemeral_dst, &bad_src).unwrap();
            fs::remove_dir_all(&ephemeral_dst).unwrap();
            journal::upsert_migration_record(
                &app_data,
                make_record("r-appdata", "TamperedAppData", &bad_src, &ephemeral_dst),
            )
            .unwrap();

            let appdata_err = repair_remove_orphan_record_core(&app_data, "r-appdata")
                .expect_err("app_data overlap source must be blocked before unlinking junction");
            assert!(matches!(
                appdata_err,
                MigratorError::RestoreFailed { ref stage, .. } if stage == "safety_guard"
            ));
            assert!(
                fs::symlink_metadata(&bad_src).is_ok(),
                "C1-C7 guard must block before touching or unlinking the source reparse point"
            );
            assert_eq!(journal::load_migrations(&app_data).unwrap().len(), 2);

            let _ = remove_junction_only(&bad_src);
        }

        #[test]
        fn repair_relink_target_rejects_parent_child_nesting_with_other_records() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let other_sources = temp.path().join("other_sources");
            let other_targets = temp.path().join("other_targets");
            let my_sources = temp.path().join("my_sources");
            let my_targets = temp.path().join("my_targets");

            let other_src = other_sources.join("OtherApp");
            let other_src_child = other_src.join("Sub");
            let other_dst = other_targets.join("OtherMoved");
            let other_dst_child = other_dst.join("Sub");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&other_src_child).unwrap();
            fs::create_dir_all(&other_dst_child).unwrap();
            fs::create_dir_all(&my_sources).unwrap();
            fs::create_dir_all(&my_targets).unwrap();

            journal::upsert_migration_record(
                &app_data,
                make_record("r-other", "OtherApp", &other_src, &other_dst),
            )
            .unwrap();

            let my_src = my_sources.join("MyApp");
            let my_missing_dst = my_targets.join("MissingOld");
            journal::upsert_migration_record(
                &app_data,
                make_record("r-my", "MyApp", &my_src, &my_missing_dst),
            )
            .unwrap();

            for candidate in [
                other_src_child.as_path(),
                other_sources.as_path(),
                other_dst_child.as_path(),
                other_targets.as_path(),
            ] {
                let err = repair_relink_target_core(&app_data, "r-my", candidate)
                    .expect_err("parent-child nesting with another record must be rejected");
                assert!(
                    matches!(
                        err,
                        MigratorError::RestoreFailed { ref stage, ref reason }
                            if stage == "relink_target" && reason.contains("父子嵌套")
                    ),
                    "expected nesting rejection for {}, got: {err}",
                    candidate.display()
                );
            }
        }

        #[test]
        fn repair_relink_target_rolls_back_junction_when_ledger_upsert_fails() {
            let _serial = crate::migrator::GLOBAL_MIGRATION_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let temp = TempDir::new().expect("tempdir");
            let app_data = temp.path().join("app_data");
            let sources = temp.path().join("sources");
            let targets = temp.path().join("targets");
            fs::create_dir_all(&app_data).unwrap();
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&targets).unwrap();

            // Case 1: old_target = Some(prev) -> rollback restores junction back to prev_dst
            let src_prev = sources.join("RollbackWithPrev");
            let recorded_dst = targets.join("RecordedDst");
            let prev_dst = targets.join("PrevActualDst");
            let new_dst = targets.join("NewTargetDst");
            fs::create_dir_all(&recorded_dst).unwrap();
            fs::create_dir_all(&prev_dst).unwrap();
            fs::create_dir_all(&new_dst).unwrap();
            create_junction(&prev_dst, &src_prev).unwrap();
            journal::upsert_migration_record(
                &app_data,
                make_record("r-rb-prev", "RollbackWithPrev", &src_prev, &recorded_dst),
            )
            .unwrap();

            let err1 = repair_relink_target_core_with(&app_data, "r-rb-prev", &new_dst, |_, _| {
                Err(MigratorError::JournalError(
                    "simulated ledger write failure".to_string(),
                ))
            })
            .expect_err("ledger failure must propagate error");
            assert!(matches!(err1, MigratorError::JournalError(_)));
            assert!(
                is_valid_junction_to(&src_prev, &prev_dst).unwrap(),
                "junction must be rolled back to previous target on ledger failure"
            );
            let loaded1 = journal::load_migrations(&app_data).unwrap();
            let rec1 = loaded1.iter().find(|r| r.id == "r-rb-prev").unwrap();
            assert!(equivalent_paths(Path::new(&rec1.target_path), &recorded_dst));

            // Case 2: old_target = None -> rollback removes newly created junction completely
            let src_none = sources.join("RollbackNoPrev");
            let missing_dst = targets.join("MissingDstForRb");
            let new_dst2 = targets.join("NewTargetDst2");
            fs::create_dir_all(&new_dst2).unwrap();
            journal::upsert_migration_record(
                &app_data,
                make_record("r-rb-none", "RollbackNoPrev", &src_none, &missing_dst),
            )
            .unwrap();

            let err2 = repair_relink_target_core_with(&app_data, "r-rb-none", &new_dst2, |_, _| {
                Err(MigratorError::JournalError(
                    "simulated ledger write failure".to_string(),
                ))
            })
            .expect_err("ledger failure must propagate error");
            assert!(matches!(err2, MigratorError::JournalError(_)));
            assert!(
                fs::symlink_metadata(&src_none).is_err(),
                "newly created junction must be removed when old_target was None"
            );
        }
    }
}
