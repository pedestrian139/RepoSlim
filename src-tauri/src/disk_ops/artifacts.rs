//! Safe, read-only scanner & path validator for `.rslim-diskbak` snapshots and
//! `.rslim-shiftjournal` crash-resume journals.
//!
//! Security invariants:
//! - ZERO `unsafe`, ZERO disk writes, ZERO directory recursion.
//! - Rejects symlinks, NTFS reparse points, UNC/device namespace paths, `..` traversal,
//!   blacklisted system directories, and cross-drive canonicalization redirections.
//! - Caps scanned entry count and per-file byte size BEFORE loading into memory.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use diskops_proto::{
    check_delete_partition_snapshot_restore_eligibility,
    check_rebuild_snapshot_restore_eligibility,
    check_snapshot_restore_against_live_partitions, decode_and_verify_shift_journal,
    decode_and_verify_snapshot, verify_journal_hardware_compat, verify_snapshot_hardware_compat,
    DiskFingerprint, LiveOnlinePartitionSpan, PartitionStyle, ShiftJournalPhase, SnapshotSourceOp,
    MAX_SHIFT_JOURNAL_BYTES, MAX_SNAPSHOT_TOTAL_BYTES, SHIFT_JOURNAL_EXTENSION, SNAPSHOT_EXTENSION,
};

use crate::disk_gate::extract_drive_letter_key;
use crate::rules::{is_blacklisted, is_symlink_or_reparse};

/// Subdirectory under AppData used as the default recovery artifacts location.
pub const DEFAULT_RECOVERY_SUBDIR: &str = "diskops-recovery";

/// Hard upper bound on files inspected per scan to prevent UI stalls on huge folders.
pub const MAX_SCANNED_ARTIFACT_FILES: usize = 256;

const MAX_ARTIFACT_PATH_LEN: usize = 4096;

/// Hardware compatibility verdict between a recovery artifact and the live target disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactHardwareMatch {
    Matched,
    Mismatched,
    DiskNotFound,
    Unchecked,
}

/// Live physical disk attributes used to validate artifact compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveDiskMatchTarget {
    pub physical_index: u32,
    pub disk_length_bytes: u64,
    pub logical_sector_size: u32,
    pub partition_style: PartitionStyle,
    pub serial_number: Option<String>,
    pub is_virtual_disk: bool,
    pub fingerprint: Option<DiskFingerprint>,
    pub is_hybrid_or_corrupt: bool,
    pub live_online_partitions: Vec<LiveOnlinePartitionSpan>,
    pub is_system_disk: bool,
    pub live_all_partition_spans: Vec<(u64, u64)>,
}

/// Summary DTO for a discovered `.rslim-diskbak` snapshot file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotArtifactSummary {
    pub file_path: String,
    pub file_name: String,
    pub file_size_bytes: u64,
    pub modified_at_ms: u64,
    pub valid: bool,
    pub validation_error: Option<String>,
    pub snapshot_sha256: Option<String>,
    pub package_sha256: Option<String>,
    pub op_id: Option<String>,
    pub created_at_unix_ms: Option<u64>,
    pub target_disk_number: Option<u32>,
    pub disk_length_bytes: Option<u64>,
    pub logical_sector_size: Option<u32>,
    pub partition_style: Option<PartitionStyle>,
    pub segment_count: usize,
    pub is_virtual_disk: Option<bool>,
    pub fingerprint: Option<DiskFingerprint>,
    pub hardware_match: ArtifactHardwareMatch,
    pub hardware_match_reason: Option<String>,
    pub can_execute: bool,
    #[serde(default)]
    pub source_operation: Option<SnapshotSourceOp>,
}

/// Summary DTO for a discovered `.rslim-shiftjournal` crash-resume journal file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftJournalArtifactSummary {
    pub file_path: String,
    pub file_name: String,
    pub file_size_bytes: u64,
    pub modified_at_ms: u64,
    pub valid: bool,
    pub validation_error: Option<String>,
    pub journal_sha256: Option<String>,
    pub op_id: Option<String>,
    pub created_at_unix_ms: Option<u64>,
    pub updated_at_unix_ms: Option<u64>,
    pub target_disk_number: Option<u32>,
    pub partition_number: Option<u32>,
    pub partition_style: Option<PartitionStyle>,
    pub disk_length_bytes: Option<u64>,
    pub logical_sector_size: Option<u32>,
    pub serial_number: Option<String>,
    pub old_starting_offset: Option<u64>,
    pub new_starting_offset: Option<u64>,
    pub partition_length: Option<u64>,
    pub phase_name: Option<String>,
    pub chunks_completed: Option<u64>,
    pub total_chunks: Option<u64>,
    pub remaining_bytes: Option<u64>,
    pub is_completed: bool,
    pub backup_path: Option<String>,
    pub snapshot_sha256: Option<String>,
    pub backup_exists: bool,
    pub backup_valid_path: bool,
    pub was_winre_partition: bool,
    pub hardware_match: ArtifactHardwareMatch,
    pub hardware_match_reason: Option<String>,
    pub can_execute: bool,
}

/// Aggregate response returned by `diskops_scan_recovery_artifacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryArtifactsScanResult {
    pub scanned_directory: String,
    pub default_recovery_dir: String,
    pub directory_exists: bool,
    pub snapshots: Vec<SnapshotArtifactSummary>,
    pub journals: Vec<ShiftJournalArtifactSummary>,
    pub skipped_entries: Vec<String>,
    pub scanned_at_ms: u64,
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn modified_time_ms(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn is_absolute_local_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let is_win_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let is_win_verbatim_drive = raw.strip_prefix(r"\\?\").is_some_and(|rest| {
        let b = rest.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    });
    let is_unix_abs = raw.starts_with('/') && !raw.starts_with("//");
    is_win_drive_abs || is_win_verbatim_drive || is_unix_abs
}

fn validate_path_syntax_common(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("INVALID_PATH: 路径为空".to_string());
    }
    if trimmed.len() > MAX_ARTIFACT_PATH_LEN {
        return Err("INVALID_PATH: 路径长度超出安全上限".to_string());
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("INVALID_PATH: 路径包含控制字符或 NUL 字节".to_string());
    }
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with("//./") {
        return Err("INVALID_PATH: 禁止访问设备命名空间路径".to_string());
    }
    if !is_absolute_local_path(trimmed) {
        return Err("INVALID_PATH: 路径必须为本地绝对路径（禁止相对路径与 UNC 共享路径）".to_string());
    }
    if trimmed.split(['\\', '/']).any(|seg| seg == "..") {
        return Err("INVALID_PATH: 路径禁止包含 `..` 上级目录跳转段".to_string());
    }
    let path = PathBuf::from(trimmed);
    if is_blacklisted(&path) {
        return Err(format!("BLACKLISTED_PATH: 拒绝访问受保护路径：{}", path.display()));
    }
    Ok(path)
}

fn verify_no_reparse_ancestors(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        #[cfg(not(windows))]
        if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(format!(
                        "REPARSE_POINT_REJECTED: 检测到符号链接或重解析点，已拒绝访问：{}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "PATH_INSPECT_FAILED: 无法核验路径安全性（{}）：{e}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

fn verify_same_drive_boundary(input_path: &Path, existing_dir: &Path) -> Result<(), String> {
    if !existing_dir.exists() {
        return Ok(());
    }
    let canonical = fs::canonicalize(existing_dir)
        .map_err(|e| format!("PATH_INSPECT_FAILED: 无法解析规范路径（{}）：{e}", existing_dir.display()))?;
    let input_raw = input_path.to_string_lossy();
    let canon_raw = canonical.to_string_lossy();
    let input_drive = extract_drive_letter_key(&input_raw);
    let canon_drive = extract_drive_letter_key(&canon_raw);
    if input_drive != canon_drive {
        return Err(format!(
            "CROSS_DRIVE_BOUNDARY_REJECTED: 路径发生跨盘重定向（输入={}，实际={}）",
            input_path.display(),
            canonical.display()
        ));
    }
    Ok(())
}

/// Validates a directory path for scanning recovery artifacts:
/// rejects relative/UNC/device/`..`/blacklisted/symlink/reparse/cross-drive paths.
pub fn validate_safe_directory_path(raw: &str) -> Result<PathBuf, String> {
    let path = validate_path_syntax_common(raw)?;
    verify_no_reparse_ancestors(&path)?;
    if path.exists() {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("PATH_INSPECT_FAILED: 无法读取目录元数据（{}）：{e}", path.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "REPARSE_POINT_REJECTED: 目标目录为符号链接或重解析点：{}",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!("INVALID_PATH: 目标路径不是目录：{}", path.display()));
        }
        verify_same_drive_boundary(&path, &path)?;
    }
    Ok(path)
}

/// Validates a `.rslim-diskbak` or `.rslim-shiftjournal` artifact file path strictly.
pub fn validate_safe_artifact_file_path(
    raw: &str,
    required_ext: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    let path = validate_path_syntax_common(raw)?;
    let lower = raw.trim().to_ascii_lowercase();
    if !lower.ends_with(required_ext) {
        return Err(format!(
            "INVALID_PATH: 制品文件必须以 {required_ext} 结尾：{}",
            path.display()
        ));
    }
    verify_no_reparse_ancestors(&path)?;
    if let Some(parent) = path.parent() {
        verify_same_drive_boundary(&path, parent)?;
    }
    if must_exist {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("ARTIFACT_NOT_FOUND: 无法访问制品文件（{}）：{e}", path.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "REPARSE_POINT_REJECTED: 制品文件为符号链接或重解析点：{}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("INVALID_PATH: 制品路径不是常规文件：{}", path.display()));
        }
    }
    Ok(path)
}

/// Reads an artifact file via an already-opened handle with `take(max_bytes + 1)` so size
/// limits cannot be bypassed by TOCTOU growth between `symlink_metadata` and read.
pub fn read_artifact_bytes_bounded(path: &Path, max_bytes: usize) -> Result<(Vec<u8>, u64, u64), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取文件元数据：{e}"))?;
    if is_symlink_or_reparse(&meta) {
        return Err("检测到符号链接或重解析点，已拒绝读取".to_string());
    }
    if !meta.is_file() {
        return Err("目标不是常规文件".to_string());
    }
    let file = fs::File::open(path).map_err(|e| format!("打开文件失败：{e}"))?;
    let file_meta = file
        .metadata()
        .map_err(|e| format!("无法读取文件句柄元数据：{e}"))?;
    if !file_meta.is_file() {
        return Err("目标不是常规文件".to_string());
    }
    let mut bytes = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取文件失败：{e}"))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "文件体积超出安全上限（>{max_bytes} 字节）"
        ));
    }
    let size = bytes.len() as u64;
    Ok((bytes, size, modified_time_ms(&file_meta)))
}

fn phase_summary(phase: &ShiftJournalPhase) -> (&'static str, Option<u64>, Option<u64>, Option<u64>, bool) {
    match phase {
        ShiftJournalPhase::CopyingData {
            remaining_bytes,
            chunks_completed,
            total_chunks,
        } => (
            "copying_data",
            Some(*chunks_completed),
            Some(*total_chunks),
            Some(*remaining_bytes),
            false,
        ),
        ShiftJournalPhase::PatchingVbr => ("patching_vbr", None, None, Some(0), false),
        ShiftJournalPhase::UpdatingPartitionTable => {
            ("updating_partition_table", None, None, Some(0), false)
        }
        ShiftJournalPhase::RestoringMountPoints => {
            ("restoring_mount_points", None, None, Some(0), false)
        }
        ShiftJournalPhase::Completed => ("completed", None, None, Some(0), true),
    }
}

fn inspect_snapshot_file<F>(
    path: &Path,
    file_name: String,
    resolve_live_disk: &mut F,
) -> SnapshotArtifactSummary
where
    F: FnMut(u32) -> Option<LiveDiskMatchTarget>,
{
    let file_path = path.to_string_lossy().to_string();
    let (bytes, file_size_bytes, modified_at_ms) =
        match read_artifact_bytes_bounded(path, MAX_SNAPSHOT_TOTAL_BYTES) {
            Ok(v) => v,
            Err(err) => {
                return SnapshotArtifactSummary {
                    file_path,
                    file_name,
                    file_size_bytes: 0,
                    modified_at_ms: 0,
                    valid: false,
                    validation_error: Some(err),
                    snapshot_sha256: None,
                    package_sha256: None,
                    op_id: None,
                    created_at_unix_ms: None,
                    target_disk_number: None,
                    disk_length_bytes: None,
                    logical_sector_size: None,
                    partition_style: None,
                    segment_count: 0,
                    is_virtual_disk: None,
                    fingerprint: None,
                    hardware_match: ArtifactHardwareMatch::Unchecked,
                    hardware_match_reason: None,
                    can_execute: false,
                    source_operation: None,
                };
            }
        };

    match decode_and_verify_snapshot(&bytes) {
        Ok(snapshot) => {
            let m = &snapshot.manifest;
            let (hardware_match, hardware_match_reason, layout_conflict) =
                match resolve_live_disk(m.target_disk_number) {
                    Some(live) => match verify_snapshot_hardware_compat(
                        &snapshot,
                        live.logical_sector_size,
                        live.disk_length_bytes,
                        live.serial_number.as_deref(),
                    ) {
                        Ok(()) => {
                            let live_matches_exact = live
                                .fingerprint
                                .as_ref()
                                .is_some_and(|fp| m.fingerprint.verify_against(fp).is_ok());
                            if m.source_operation == Some(SnapshotSourceOp::RebuildPartitionTable) {
                                if live.is_system_disk {
                                    (
                                        ArtifactHardwareMatch::Matched,
                                        Some("系统盘禁止撤销 RebuildPartitionTable 快照恢复".to_string()),
                                        true,
                                    )
                                } else if !live.is_hybrid_or_corrupt
                                    && !matches!(
                                        live.partition_style,
                                        PartitionStyle::Raw | PartitionStyle::Unknown
                                    )
                                {
                                    match check_rebuild_snapshot_restore_eligibility(
                                        m,
                                        live.is_system_disk,
                                        &live.live_all_partition_spans,
                                    ) {
                                        Ok(()) => (ArtifactHardwareMatch::Matched, None, false),
                                        Err(msg) => (ArtifactHardwareMatch::Matched, Some(msg), true),
                                    }
                                } else {
                                    (ArtifactHardwareMatch::Matched, None, false)
                                }
                            } else if m.source_operation == Some(SnapshotSourceOp::DeletePartition)
                                && live.is_system_disk
                            {
                                (
                                    ArtifactHardwareMatch::Matched,
                                    Some("系统盘产生的 DeletePartition 快照禁止原地整表恢复（仅限取证参考）".to_string()),
                                    true,
                                )
                            } else if m.source_operation == Some(SnapshotSourceOp::DeletePartition)
                                && !live.is_hybrid_or_corrupt
                                && !matches!(
                                    live.partition_style,
                                    PartitionStyle::Raw | PartitionStyle::Unknown
                                )
                            {
                                if let Err(msg) =
                                    check_delete_partition_snapshot_restore_eligibility(
                                        &snapshot,
                                        &live.live_all_partition_spans,
                                        live_matches_exact,
                                    )
                                {
                                    (ArtifactHardwareMatch::Matched, Some(msg), true)
                                } else {
                                    match check_snapshot_restore_against_live_partitions(
                                        &snapshot,
                                        live.partition_style,
                                        live.is_hybrid_or_corrupt,
                                        &live.live_online_partitions,
                                    ) {
                                        Ok(()) => (ArtifactHardwareMatch::Matched, None, false),
                                        Err(conflict) => (
                                            ArtifactHardwareMatch::Matched,
                                            Some(conflict.to_string()),
                                            true,
                                        ),
                                    }
                                }
                            } else {
                                match check_snapshot_restore_against_live_partitions(
                                    &snapshot,
                                    live.partition_style,
                                    live.is_hybrid_or_corrupt,
                                    &live.live_online_partitions,
                                ) {
                                    Ok(()) => (ArtifactHardwareMatch::Matched, None, false),
                                    Err(conflict) => (
                                        ArtifactHardwareMatch::Matched,
                                        Some(conflict.to_string()),
                                        true,
                                    ),
                                }
                            }
                        }
                        Err(e) => (ArtifactHardwareMatch::Mismatched, Some(e.to_string()), false),
                    },
                    None => (
                        ArtifactHardwareMatch::DiskNotFound,
                        Some(format!(
                            "未检测到物理磁盘 PhysicalDrive{} 或无法读取硬件信息",
                            m.target_disk_number
                        )),
                        false,
                    ),
                };
            let can_execute = hardware_match == ArtifactHardwareMatch::Matched && !layout_conflict;
            SnapshotArtifactSummary {
                file_path,
                file_name,
                file_size_bytes,
                modified_at_ms,
                valid: true,
                validation_error: None,
                snapshot_sha256: Some(snapshot.file_sha256),
                package_sha256: Some(snapshot.package_sha256),
                op_id: Some(m.op_id.clone()),
                created_at_unix_ms: Some(m.created_at_unix_ms),
                target_disk_number: Some(m.target_disk_number),
                disk_length_bytes: Some(m.disk_length_bytes),
                logical_sector_size: Some(m.logical_sector_size),
                partition_style: Some(m.partition_style),
                segment_count: m.segments.len(),
                is_virtual_disk: Some(m.is_virtual_disk),
                fingerprint: Some(m.fingerprint.clone()),
                hardware_match,
                hardware_match_reason,
                can_execute,
                source_operation: m.source_operation,
            }
        }
        Err(err) => SnapshotArtifactSummary {
            file_path,
            file_name,
            file_size_bytes,
            modified_at_ms,
            valid: false,
            validation_error: Some(err.to_string()),
            snapshot_sha256: None,
            package_sha256: None,
            op_id: None,
            created_at_unix_ms: None,
            target_disk_number: None,
            disk_length_bytes: None,
            logical_sector_size: None,
            partition_style: None,
            segment_count: 0,
            is_virtual_disk: None,
            fingerprint: None,
            hardware_match: ArtifactHardwareMatch::Unchecked,
            hardware_match_reason: None,
            can_execute: false,
            source_operation: None,
        },
    }
}

fn inspect_journal_file<F>(
    path: &Path,
    file_name: String,
    resolve_live_disk: &mut F,
) -> ShiftJournalArtifactSummary
where
    F: FnMut(u32) -> Option<LiveDiskMatchTarget>,
{
    let file_path = path.to_string_lossy().to_string();
    let (bytes, file_size_bytes, modified_at_ms) =
        match read_artifact_bytes_bounded(path, MAX_SHIFT_JOURNAL_BYTES) {
            Ok(v) => v,
            Err(err) => {
                return ShiftJournalArtifactSummary {
                    file_path,
                    file_name,
                    file_size_bytes: 0,
                    modified_at_ms: 0,
                    valid: false,
                    validation_error: Some(err),
                    journal_sha256: None,
                    op_id: None,
                    created_at_unix_ms: None,
                    updated_at_unix_ms: None,
                    target_disk_number: None,
                    partition_number: None,
                    partition_style: None,
                    disk_length_bytes: None,
                    logical_sector_size: None,
                    serial_number: None,
                    old_starting_offset: None,
                    new_starting_offset: None,
                    partition_length: None,
                    phase_name: None,
                    chunks_completed: None,
                    total_chunks: None,
                    remaining_bytes: None,
                    is_completed: false,
                    backup_path: None,
                    snapshot_sha256: None,
                    backup_exists: false,
                    backup_valid_path: false,
                    was_winre_partition: false,
                    hardware_match: ArtifactHardwareMatch::Unchecked,
                    hardware_match_reason: None,
                    can_execute: false,
                };
            }
        };

    match decode_and_verify_shift_journal(&bytes) {
        Ok(journal) => {
            let rec = &journal.record;
            let (phase_name, chunks_completed, total_chunks, remaining_bytes, is_completed) =
                phase_summary(&rec.phase);
            let backup_valid_path =
                validate_safe_artifact_file_path(&rec.backup_path, SNAPSHOT_EXTENSION, false).is_ok();
            let backup_exists = backup_valid_path
                && validate_safe_artifact_file_path(&rec.backup_path, SNAPSHOT_EXTENSION, true).is_ok();

            let (hardware_match, hardware_match_reason) =
                match resolve_live_disk(rec.target_disk_number) {
                    Some(live) => match verify_journal_hardware_compat(
                        &journal,
                        live.logical_sector_size,
                        live.disk_length_bytes,
                        live.serial_number.as_deref(),
                        live.partition_style,
                        live.is_virtual_disk,
                    ) {
                        Ok(()) => (ArtifactHardwareMatch::Matched, None),
                        Err(e) => (ArtifactHardwareMatch::Mismatched, Some(e.to_string())),
                    },
                    None => (
                        ArtifactHardwareMatch::DiskNotFound,
                        Some(format!(
                            "未检测到物理磁盘 PhysicalDrive{} 或无法读取硬件信息",
                            rec.target_disk_number
                        )),
                    ),
                };

            let can_execute = !is_completed
                && backup_valid_path
                && backup_exists
                && hardware_match == ArtifactHardwareMatch::Matched;

            ShiftJournalArtifactSummary {
                file_path,
                file_name,
                file_size_bytes,
                modified_at_ms,
                valid: true,
                validation_error: None,
                journal_sha256: Some(journal.journal_sha256),
                op_id: Some(rec.op_id.clone()),
                created_at_unix_ms: Some(rec.created_at_unix_ms),
                updated_at_unix_ms: Some(rec.updated_at_unix_ms),
                target_disk_number: Some(rec.target_disk_number),
                partition_number: Some(rec.partition_number),
                partition_style: Some(rec.partition_style),
                disk_length_bytes: Some(rec.disk_length_bytes),
                logical_sector_size: Some(rec.logical_sector_size),
                serial_number: rec.serial_number.clone(),
                old_starting_offset: Some(rec.old_starting_offset),
                new_starting_offset: Some(rec.new_starting_offset),
                partition_length: Some(rec.partition_length),
                phase_name: Some(phase_name.to_string()),
                chunks_completed,
                total_chunks,
                remaining_bytes,
                is_completed,
                backup_path: Some(rec.backup_path.clone()),
                snapshot_sha256: Some(rec.snapshot_sha256.clone()),
                backup_exists,
                backup_valid_path,
                was_winre_partition: rec.was_winre_partition,
                hardware_match,
                hardware_match_reason,
                can_execute,
            }
        }
        Err(err) => ShiftJournalArtifactSummary {
            file_path,
            file_name,
            file_size_bytes,
            modified_at_ms,
            valid: false,
            validation_error: Some(err.to_string()),
            journal_sha256: None,
            op_id: None,
            created_at_unix_ms: None,
            updated_at_unix_ms: None,
            target_disk_number: None,
            partition_number: None,
            partition_style: None,
            disk_length_bytes: None,
            logical_sector_size: None,
            serial_number: None,
            old_starting_offset: None,
            new_starting_offset: None,
            partition_length: None,
            phase_name: None,
            chunks_completed: None,
            total_chunks: None,
            remaining_bytes: None,
            is_completed: false,
            backup_path: None,
            snapshot_sha256: None,
            backup_exists: false,
            backup_valid_path: false,
            was_winre_partition: false,
            hardware_match: ArtifactHardwareMatch::Unchecked,
            hardware_match_reason: None,
            can_execute: false,
        },
    }
}

/// Flat-scans `dir` for `.rslim-diskbak` and `.rslim-shiftjournal` artifacts, verifying
/// SHA-256 containers and checking hardware compatibility against `resolve_live_disk`.
pub fn scan_recovery_artifacts_in_dir<F>(
    dir: &Path,
    default_dir: &Path,
    target_disk_filter: Option<u32>,
    mut resolve_live_disk: F,
) -> Result<RecoveryArtifactsScanResult, String>
where
    F: FnMut(u32) -> Option<LiveDiskMatchTarget>,
{
    let scanned_directory = dir.to_string_lossy().to_string();
    let default_recovery_dir = default_dir.to_string_lossy().to_string();
    let scanned_at_ms = current_unix_ms();

    if !dir.exists() {
        return Ok(RecoveryArtifactsScanResult {
            scanned_directory,
            default_recovery_dir,
            directory_exists: false,
            snapshots: Vec::new(),
            journals: Vec::new(),
            skipped_entries: Vec::new(),
            scanned_at_ms,
        });
    }

    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("无法读取目录元数据（{}）：{e}", dir.display()))?;
    if is_symlink_or_reparse(&dir_meta) {
        return Err(format!(
            "REPARSE_POINT_REJECTED: 扫描目录为符号链接或重解析点：{}",
            dir.display()
        ));
    }
    if !dir_meta.is_dir() {
        return Err(format!("INVALID_PATH: 扫描路径不是目录：{}", dir.display()));
    }

    let mut snapshots = Vec::new();
    let mut journals = Vec::new();
    let mut skipped_entries = Vec::new();
    let mut inspected = 0usize;

    let rd = fs::read_dir(dir)
        .map_err(|e| format!("无法枚举灾备目录（{}）：{e}", dir.display()))?;
    for entry_res in rd {
        if inspected >= MAX_SCANNED_ARTIFACT_FILES {
            skipped_entries.push(format!(
                "已达到单次扫描上限（{MAX_SCANNED_ARTIFACT_FILES} 个文件），其余条目已忽略"
            ));
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                skipped_entries.push(format!("读取目录项失败：{e}"));
                continue;
            }
        };
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        let lower = file_name.to_ascii_lowercase();
        let is_snapshot = lower.ends_with(SNAPSHOT_EXTENSION);
        let is_journal = lower.ends_with(SHIFT_JOURNAL_EXTENSION);
        if !is_snapshot && !is_journal {
            continue;
        }
        inspected += 1;

        match fs::symlink_metadata(&path) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                skipped_entries.push(format!("已跳过符号链接/重解析点：{file_name}"));
                continue;
            }
            Ok(meta) if !meta.is_file() => {
                skipped_entries.push(format!("已跳过非常规文件：{file_name}"));
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                skipped_entries.push(format!("无法访问 {file_name}：{e}"));
                continue;
            }
        }

        if is_snapshot {
            let summary = inspect_snapshot_file(&path, file_name, &mut resolve_live_disk);
            if let Some(filter) = target_disk_filter {
                if summary.target_disk_number != Some(filter) {
                    continue;
                }
            }
            snapshots.push(summary);
        } else if is_journal {
            let summary = inspect_journal_file(&path, file_name, &mut resolve_live_disk);
            if let Some(filter) = target_disk_filter {
                if summary.target_disk_number != Some(filter) {
                    continue;
                }
            }
            journals.push(summary);
        }
    }

    snapshots.sort_by(|a, b| {
        b.created_at_unix_ms
            .unwrap_or(b.modified_at_ms)
            .cmp(&a.created_at_unix_ms.unwrap_or(a.modified_at_ms))
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    journals.sort_by(|a, b| {
        b.updated_at_unix_ms
            .unwrap_or(b.modified_at_ms)
            .cmp(&a.updated_at_unix_ms.unwrap_or(a.modified_at_ms))
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    Ok(RecoveryArtifactsScanResult {
        scanned_directory,
        default_recovery_dir,
        directory_exists: true,
        snapshots,
        journals,
        skipped_entries,
        scanned_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskops_proto::snapshot::{build_and_encode_snapshot, SegmentKind, SnapshotBuildInput};
    use diskops_proto::{encode_shift_journal, ShiftJournalRecord, SHIFT_JOURNAL_FORMAT_VERSION};
    use tempfile::TempDir;

    fn sample_fingerprint(serial: Option<&str>) -> DiskFingerprint {
        DiskFingerprint {
            serial_number: serial.map(ToString::to_string),
            disk_length_bytes: 128 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "a".repeat(64),
        }
    }

    fn write_sample_snapshot(dir: &Path, name: &str, disk_num: u32, serial: &str) -> (PathBuf, String) {
        let input = SnapshotBuildInput {
            created_at_unix_ms: 1_700_000_000_000,
            op_id: "snap-test-01".to_string(),
            target_disk_number: disk_num,
            disk_length_bytes: 128 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Gpt,
            fingerprint: sample_fingerprint(Some(serial)),
            is_virtual_disk: true,
            partition_offsets: vec![1024 * 1024],
            source_operation: None,
            partition_geometries: Vec::new(),
            expected_post_op_partitions: None,
            raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
        };
        let (bytes, snap) = build_and_encode_snapshot(input).expect("encode snapshot");
        let path = dir.join(name);
        fs::write(&path, bytes).expect("write snapshot");
        (path, snap.file_sha256)
    }

    fn write_sample_journal(
        dir: &Path,
        name: &str,
        disk_num: u32,
        serial: &str,
        backup_path: &Path,
        snapshot_sha256: &str,
        phase: ShiftJournalPhase,
    ) -> PathBuf {
        let rec = ShiftJournalRecord {
            format_version: SHIFT_JOURNAL_FORMAT_VERSION,
            created_at_unix_ms: 1_700_000_001_000,
            updated_at_unix_ms: 1_700_000_002_000,
            op_id: "shift-test-01".to_string(),
            target_disk_number: disk_num,
            serial_number: Some(serial.to_string()),
            disk_length_bytes: 128 * 1024 * 1024,
            logical_sector_size: 512,
            partition_style: PartitionStyle::Gpt,
            partition_number: 2,
            old_starting_offset: 16 * 1024 * 1024,
            new_starting_offset: 20 * 1024 * 1024,
            partition_length: 8 * 1024 * 1024,
            shift_distance_bytes: 4 * 1024 * 1024,
            chunk_size_bytes: 4 * 1024 * 1024,
            phase,
            backup_path: backup_path.to_string_lossy().to_string(),
            snapshot_sha256: snapshot_sha256.to_string(),
            original_volume_guid_path: None,
            original_drive_letter: Some("D:".to_string()),
            original_mount_points: vec!["D:\\".to_string()],
            was_winre_partition: false,
            winre_disabled_by_us: false,
        };
        let (bytes, _) = encode_shift_journal(&rec).expect("encode journal");
        let path = dir.join(name);
        fs::write(&path, bytes).expect("write journal");
        path
    }

    #[test]
    fn scans_valid_corrupted_mismatched_and_completed_artifacts() {
        let tmp = TempDir::new().expect("tempdir");
        let (snap_path, snap_hash) = write_sample_snapshot(tmp.path(), "ok.rslim-diskbak", 3, "VHD-SN-3");
        write_sample_journal(
            tmp.path(),
            "resume-ok.rslim-shiftjournal",
            3,
            "VHD-SN-3",
            &snap_path,
            &snap_hash,
            ShiftJournalPhase::CopyingData {
                remaining_bytes: 4 * 1024 * 1024,
                chunks_completed: 1,
                total_chunks: 2,
            },
        );
        write_sample_journal(
            tmp.path(),
            "done.rslim-shiftjournal",
            3,
            "VHD-SN-3",
            &snap_path,
            &snap_hash,
            ShiftJournalPhase::Completed,
        );
        let missing_backup = tmp.path().join("missing.rslim-diskbak");
        write_sample_journal(
            tmp.path(),
            "no-backup.rslim-shiftjournal",
            3,
            "VHD-SN-3",
            &missing_backup,
            &snap_hash,
            ShiftJournalPhase::PatchingVbr,
        );
        fs::write(tmp.path().join("bad.rslim-diskbak"), b"RSLIMBAKcorruptedpayloaddata1234567890")
            .expect("write bad snap");

        // Case 1: Matching live disk
        let res = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |disk| {
            (disk == 3).then(|| LiveDiskMatchTarget {
                physical_index: 3,
                disk_length_bytes: 128 * 1024 * 1024,
                logical_sector_size: 512,
                partition_style: PartitionStyle::Gpt,
                serial_number: Some("VHD-SN-3".to_string()),
                is_virtual_disk: true,
                fingerprint: Some(sample_fingerprint(Some("VHD-SN-3"))),
                is_hybrid_or_corrupt: false,
                live_online_partitions: Vec::new(),
                is_system_disk: false,
                live_all_partition_spans: Vec::new(),
            })
        })
        .expect("scan must succeed");

        assert!(res.directory_exists);
        assert_eq!(res.snapshots.len(), 2);
        let ok_snap = res.snapshots.iter().find(|s| s.file_name == "ok.rslim-diskbak").unwrap();
        assert!(ok_snap.valid);
        assert_eq!(ok_snap.hardware_match, ArtifactHardwareMatch::Matched);
        assert!(ok_snap.can_execute);

        let bad_snap = res.snapshots.iter().find(|s| s.file_name == "bad.rslim-diskbak").unwrap();
        assert!(!bad_snap.valid);
        assert!(!bad_snap.can_execute);

        let resume_ok = res.journals.iter().find(|j| j.file_name == "resume-ok.rslim-shiftjournal").unwrap();
        assert!(resume_ok.valid);
        assert!(resume_ok.backup_exists);
        assert!(resume_ok.can_execute);
        assert_eq!(resume_ok.chunks_completed, Some(1));
        assert_eq!(resume_ok.total_chunks, Some(2));

        let done = res.journals.iter().find(|j| j.file_name == "done.rslim-shiftjournal").unwrap();
        assert!(done.is_completed);
        assert!(!done.can_execute);

        let no_bak = res.journals.iter().find(|j| j.file_name == "no-backup.rslim-shiftjournal").unwrap();
        assert!(!no_bak.backup_exists);
        assert!(!no_bak.can_execute);

        // Case 2: Mismatched serial number disables execution
        let mismatched = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |disk| {
            (disk == 3).then(|| LiveDiskMatchTarget {
                physical_index: 3,
                disk_length_bytes: 128 * 1024 * 1024,
                logical_sector_size: 512,
                partition_style: PartitionStyle::Gpt,
                serial_number: Some("OTHER-SERIAL".to_string()),
                is_virtual_disk: true,
                fingerprint: None,
                is_hybrid_or_corrupt: false,
                live_online_partitions: Vec::new(),
                is_system_disk: false,
                live_all_partition_spans: Vec::new(),
            })
        })
        .expect("mismatch scan");
        assert!(mismatched.snapshots.iter().all(|s| !s.can_execute));
        assert!(mismatched.journals.iter().all(|j| !j.can_execute));
    }

    #[test]
    fn rejects_traversal_unc_device_and_blacklisted_paths() {
        for bad in [
            "",
            "relative/path.rslim-diskbak",
            r"\\server\share\a.rslim-diskbak",
            r"\\.\PhysicalDrive0",
            r"C:\safe\..\evil\a.rslim-diskbak",
            r"C:\Windows\System32\a.rslim-diskbak",
            "/etc/bad.rslim-diskbak",
            r"C:\safe\bad.txt",
        ] {
            assert!(
                validate_safe_artifact_file_path(bad, SNAPSHOT_EXTENSION, false).is_err(),
                "must reject unsafe path: {bad}"
            );
        }
        assert!(validate_safe_directory_path(r"C:\Windows\Temp").is_err());
        assert!(validate_safe_directory_path(r"\\server\share").is_err());
        assert!(validate_safe_directory_path("relative/dir").is_err());
    }

    #[test]
    fn scanner_disables_snapshot_that_truncates_or_shifts_healthy_live_partition() {
        let tmp = TempDir::new().expect("tempdir");
        let mut lba0 = vec![0u8; 512];
        lba0[446 + 4] = 0x07;
        lba0[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes()); // 1 MiB offset
        lba0[446 + 12..446 + 16].copy_from_slice(&((100 * 1024 * 1024 / 512) as u32).to_le_bytes()); // 100 MiB
        lba0[510..512].copy_from_slice(&[0x55, 0xAA]);

        let (bytes, _) = build_and_encode_snapshot(SnapshotBuildInput {
            created_at_unix_ms: 1_700_000_000_000,
            op_id: "pre-grow".to_string(),
            target_disk_number: 3,
            disk_length_bytes: 256 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Mbr,
            fingerprint: sample_fingerprint(Some("VHD-SN-3")),
            is_virtual_disk: true,
            partition_offsets: vec![1024 * 1024],
            source_operation: Some(diskops_proto::SnapshotSourceOp::OnlineGrow),
            partition_geometries: Vec::new(),
            expected_post_op_partitions: None,
            raw_segments: vec![(SegmentKind::MbrLba0, 0, lba0)],
        })
        .expect("encode snapshot");
        fs::write(tmp.path().join("pre_grow.rslim-diskbak"), bytes).expect("write");

        // Live partition grew from 100 MiB to 150 MiB -> scanner must disable restore!
        let grown = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |disk| {
            (disk == 3).then(|| LiveDiskMatchTarget {
                physical_index: 3,
                disk_length_bytes: 256 * 1024 * 1024,
                logical_sector_size: 512,
                partition_style: PartitionStyle::Mbr,
                serial_number: Some("VHD-SN-3".to_string()),
                is_virtual_disk: true,
                fingerprint: None,
                is_hybrid_or_corrupt: false,
                live_online_partitions: vec![LiveOnlinePartitionSpan {
                    partition_number: Some(1),
                    starting_offset: 1024 * 1024,
                    effective_length: 150 * 1024 * 1024,
                    filesystem: Some("NTFS".to_string()),
                }],
                is_system_disk: false,
                live_all_partition_spans: vec![(1024 * 1024, 150 * 1024 * 1024)],
            })
        })
        .expect("scan grown");
        let s = &grown.snapshots[0];
        assert!(!s.can_execute);
        assert!(s.hardware_match_reason.as_deref().unwrap().contains("裁切"));

        // Bounded read rejects oversized files cleanly.
        let big_path = tmp.path().join("too_big.bin");
        fs::write(&big_path, vec![0u8; 64]).expect("write big");
        assert!(read_artifact_bytes_bounded(&big_path, 32).is_err());
        assert_eq!(read_artifact_bytes_bounded(&big_path, 64).unwrap().0.len(), 64);
    }

    #[test]
    fn scanner_marks_system_disk_delete_partition_snapshot_forensic_only() {
        let tmp = TempDir::new().expect("tempdir");
        let (bytes, _) = build_and_encode_snapshot(SnapshotBuildInput {
            created_at_unix_ms: 1_700_000_000_000,
            op_id: "del-sys-snap".to_string(),
            target_disk_number: 0,
            disk_length_bytes: 128 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Gpt,
            fingerprint: sample_fingerprint(Some("SYS-SN-0")),
            is_virtual_disk: true,
            partition_offsets: vec![1024 * 1024],
            source_operation: Some(SnapshotSourceOp::DeletePartition),
            partition_geometries: vec![diskops_proto::SnapshotPartitionGeometry {
                partition_number: 1,
                starting_offset: 1024 * 1024,
                partition_length: 64 * 1024 * 1024,
            }],
            expected_post_op_partitions: None,
            raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
        })
        .expect("encode snapshot");
        fs::write(tmp.path().join("del_sys.rslim-diskbak"), bytes).expect("write");

        let scan = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |disk| {
            (disk == 0).then(|| LiveDiskMatchTarget {
                physical_index: 0,
                disk_length_bytes: 128 * 1024 * 1024,
                logical_sector_size: 512,
                partition_style: PartitionStyle::Gpt,
                serial_number: Some("SYS-SN-0".to_string()),
                is_virtual_disk: true,
                fingerprint: Some(sample_fingerprint(Some("SYS-SN-0"))),
                is_hybrid_or_corrupt: false,
                live_online_partitions: Vec::new(),
                is_system_disk: true,
                live_all_partition_spans: Vec::new(),
            })
        })
        .expect("scan");

        assert_eq!(scan.snapshots.len(), 1);
        assert!(!scan.snapshots[0].can_execute);
        assert_eq!(
            scan.snapshots[0].source_operation,
            Some(SnapshotSourceOp::DeletePartition)
        );
        assert!(scan.snapshots[0]
            .hardware_match_reason
            .as_deref()
            .unwrap()
            .contains("取证"));
    }

    #[test]
    fn scanner_evaluates_rebuild_partition_table_undo_eligibility() {
        let tmp = TempDir::new().expect("tempdir");
        let mib = 1024 * 1024u64;
        let (bytes, _) = build_and_encode_snapshot(SnapshotBuildInput {
            created_at_unix_ms: 1_700_000_000_000,
            op_id: "rebuild-undo".to_string(),
            target_disk_number: 5,
            disk_length_bytes: 128 * mib,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Raw,
            fingerprint: sample_fingerprint(Some("RB-SN-5")),
            is_virtual_disk: true,
            partition_offsets: Vec::new(),
            source_operation: Some(SnapshotSourceOp::RebuildPartitionTable),
            partition_geometries: Vec::new(),
            expected_post_op_partitions: Some(vec![diskops_proto::SnapshotPartitionRange {
                starting_offset: mib,
                partition_length: 64 * mib,
            }]),
            raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
        })
        .expect("encode rebuild snap");
        fs::write(tmp.path().join("rb_undo.rslim-diskbak"), bytes).expect("write");

        let make_live = |sys: bool, spans: Vec<(u64, u64)>| LiveDiskMatchTarget {
            physical_index: 5,
            disk_length_bytes: 128 * mib,
            logical_sector_size: 512,
            partition_style: PartitionStyle::Gpt,
            serial_number: Some("RB-SN-5".to_string()),
            is_virtual_disk: true,
            fingerprint: None,
            is_hybrid_or_corrupt: false,
            live_online_partitions: Vec::new(),
            is_system_disk: sys,
            live_all_partition_spans: spans,
        };

        // Exact post-op match -> can_execute = true.
        let ok_scan = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |_| {
            Some(make_live(false, vec![(mib, 64 * mib)]))
        })
        .expect("scan ok");
        assert!(ok_scan.snapshots[0].can_execute);
        assert_eq!(
            ok_scan.snapshots[0].source_operation,
            Some(SnapshotSourceOp::RebuildPartitionTable)
        );

        // Drifted live layout (grown partition) -> can_execute = false.
        let drift_scan = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |_| {
            Some(make_live(false, vec![(mib, 80 * mib)]))
        })
        .expect("scan drift");
        assert!(!drift_scan.snapshots[0].can_execute);

        // System disk -> can_execute = false.
        let sys_scan = scan_recovery_artifacts_in_dir(tmp.path(), tmp.path(), None, |_| {
            Some(make_live(true, vec![(mib, 64 * mib)]))
        })
        .expect("scan sys");
        assert!(!sys_scan.snapshots[0].can_execute);
    }
}
