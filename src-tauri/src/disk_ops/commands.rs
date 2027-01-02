//! Thin, `DiskTaskGate`-guarded Tauri IPC commands for Stage 3C-2 DiskOps.
//!
//! Security & isolation invariants:
//! - ZERO `unsafe`, ZERO direct disk handles, ZERO write primitives.
//! - Every command acquires `DiskTaskGate` (both target physical disk AND global DiskOps key)
//!   before performing work, failing immediately with `DISK_TASK_GATE_BUSY` on conflict.
//! - Non-Windows platforms return `UNSUPPORTED_PLATFORM` cleanly without side effects.
//! - Window close / event listener teardown only flips `emit_disconnected`; it never aborts
//!   or prematurely drops the `DiskTaskGuard` RAII lease before helper completion.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use tauri::{Emitter, Manager};

use diskops_proto::plan::MAX_OP_ID_LEN;
use diskops_proto::{
    canonicalize_drive_letter, constant_time_eq, decode_and_verify_shift_journal,
    decode_and_verify_snapshot, validate_shift_disk_serial_requirement, BitLockerDiagnostics,
    DiskFingerprint, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, DiskOpReceipt, HelperBitLockerStatus,
    PartitionStyle, RollbackScope, ShiftJournalPhase, ShrinkBlockerInfo, SHIFT_JOURNAL_EXTENSION,
    SNAPSHOT_EXTENSION,
};
#[cfg(windows)]
use diskops_proto::validate_assignable_drive_letter;
#[cfg(any(windows, test))]
use diskops_proto::DiskOpProgress;
#[cfg(windows)]
use diskops_proto::{
    check_delete_partition_snapshot_restore_eligibility,
    check_rebuild_snapshot_restore_eligibility,
    check_snapshot_restore_against_live_partitions, LiveOnlinePartitionSpan, SnapshotSourceOp,
    MAX_SHIFT_JOURNAL_BYTES, MAX_SNAPSHOT_TOTAL_BYTES,
};

use crate::disk_gate::DiskTaskGate;
#[cfg(windows)]
use crate::disk_gate::{DiskTaskGuard, DiskTaskKind};
use crate::disk_ops::artifacts::{
    validate_safe_artifact_file_path, RecoveryArtifactsScanResult,
};
#[cfg(windows)]
use crate::disk_ops::artifacts::{
    read_artifact_bytes_bounded, scan_recovery_artifacts_in_dir, validate_safe_directory_path,
    LiveDiskMatchTarget, DEFAULT_RECOVERY_SUBDIR,
};
#[cfg(not(windows))]
use crate::disk_ops::ERR_UNSUPPORTED_PLATFORM;
use crate::disk_ops::ActiveDiskOpCancelRegistry;
#[cfg(windows)]
use crate::disk_ops::{
    diskops_lock_keys, execute_sealed_plan_streaming_with_lease, fingerprint_from_stage1,
    key_for_diskops_global, resolve_diskops_helper_path, ERR_DISK_TASK_GATE_BUSY,
};
use crate::disk_smart::mbr2gpt_audit::{evaluate_mbr2gpt_compliance, Mbr2GptAuditInput};
use crate::disk_smart::partition::{
    sanitize_sector_size, AlignmentStatus, BitLockerStatus, DirtyBitStatus, DiskAttributesInfo,
    DiskPartitionEntry, DiskPartitionLayout, MountedVolumeInfo, ParsedRawDriveLayout,
    PartitionLayoutStatus, PartitionTableStyle,
};
use crate::disk_smart::shrink_inspector::{ShrinkBlockerEntry, VolumeShrinkInspectReport};
use crate::recovery::part_search::PartSearchSessionEntry;

/// Tauri event emitted for live DiskOps progress and keepalive heartbeat frames.
pub const DISKOPS_PROGRESS_EVENT: &str = "diskops://progress";

/// Warning code emitted by local read-only preflight when BitLocker status could not be
/// confirmed without elevation. Pruned once an elevated `VerifyPlanDryRun` resolves the status.
pub const WARN_CODE_BITLOCKER_UNKNOWN: &str = "BITLOCKER_UNKNOWN";

/// High-level risk classification returned by `diskops_preflight_plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskOpsRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Single preflight finding (blocking or advisory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsPreflightIssue {
    pub code: String,
    pub title: String,
    pub detail: String,
    pub blocking: bool,
}

/// WinRE detection summary attached to `DiskOpsPreflightReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WinRePreflightInfo {
    pub detected: bool,
    pub sandwiched: bool,
    pub partition_number: Option<u32>,
    pub starting_offset: Option<u64>,
    pub size_bytes: Option<u64>,
    pub summary: String,
}

/// Request payload for `diskops_preflight_plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsPreflightRequest {
    pub draft: DiskOpPlanDraft,
    #[serde(default)]
    pub run_elevated_dry_run: bool,
    #[serde(default)]
    pub inspect_drive_letter: Option<String>,
}

/// Consolidated preflight report returned by `diskops_preflight_plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsPreflightReport {
    pub op_id: String,
    pub plan_sha256: String,
    pub target_disk_number: u32,
    pub risk_level: DiskOpsRiskLevel,
    pub can_proceed: bool,
    pub is_system_disk: bool,
    pub recommend_official_mbr2gpt: bool,
    #[serde(default)]
    pub official_mbr2gpt_guidance: Vec<String>,
    pub bitlocker_status: HelperBitLockerStatus,
    #[serde(default)]
    pub bitlocker_diagnostics: Option<BitLockerDiagnostics>,
    pub winre: WinRePreflightInfo,
    #[serde(default)]
    pub blockers: Vec<DiskOpsPreflightIssue>,
    #[serde(default)]
    pub warnings: Vec<DiskOpsPreflightIssue>,
    #[serde(default)]
    pub shrink_blockers: Vec<ShrinkBlockerInfo>,
    #[serde(default)]
    pub conservative_shrinkable_bytes: Option<u64>,
    pub elevated_dry_run_executed: bool,
    #[serde(default)]
    pub dry_run_receipt: Option<DiskOpReceipt>,
    pub helper_available: bool,
    #[serde(default)]
    pub helper_status_note: Option<String>,
    #[serde(default)]
    pub user_session_occupied_letters: Vec<String>,
    pub checked_at_ms: u64,
}

/// Event payload pushed on [`DISKOPS_PROGRESS_EVENT`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsProgressEvent {
    pub request_id: String,
    pub op_id: String,
    pub stage: String,
    pub percent: f32,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub moved_clusters: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_chunks: Option<u64>,
    pub message: String,
    pub heartbeat_seq: u64,
    pub is_heartbeat_only: bool,
    pub emitted_at_ms: u64,
}

/// Minimum spacing between consecutive non-critical same-stage progress IPC events sent to WebView2.
#[cfg(any(windows, test))]
pub const PROGRESS_THROTTLE_MIN_INTERVAL_MS: u64 = 120;

/// Lightweight time throttler for forwarding helper progress events to WebView2.
/// Always forwards immediately on first event, stage transitions, terminal/100% events,
/// and keepalive heartbeats (`is_heartbeat_only == true`).
#[cfg(any(windows, test))]
#[derive(Debug, Clone)]
pub struct ProgressEventThrottler {
    min_interval_ms: u64,
    last_emit_ms: Option<u64>,
    last_stage: Option<String>,
}

#[cfg(any(windows, test))]
impl ProgressEventThrottler {
    pub fn new(min_interval_ms: u64) -> Self {
        Self {
            min_interval_ms,
            last_emit_ms: None,
            last_stage: None,
        }
    }

    pub fn should_emit(&mut self, progress: &DiskOpProgress, now_ms: u64) -> bool {
        let is_terminal = progress.stage == "completed" || progress.percent >= 100.0;
        let stage_changed = self.last_stage.as_deref() != Some(progress.stage.as_str());
        let elapsed_ok = self
            .last_emit_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.min_interval_ms);
        if progress.is_heartbeat_only || stage_changed || is_terminal || elapsed_ok {
            self.last_emit_ms = Some(now_ms);
            self.last_stage = Some(progress.stage.clone());
            true
        } else {
            false
        }
    }
}

/// Request payload for `diskops_execute_plan_streaming`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsExecuteRequest {
    pub request_id: String,
    pub draft: DiskOpPlanDraft,
    pub expected_plan_sha256: String,
    pub confirmed_disk_number: u32,
}

/// Request payload for `diskops_scan_recovery_artifacts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecoveryArtifactsRequest {
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default)]
    pub target_disk_number: Option<u32>,
}

/// Request payload for `diskops_resume_shift_journal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeShiftJournalRequest {
    pub request_id: String,
    pub journal_path: String,
    #[serde(default)]
    pub expected_journal_sha256: Option<String>,
    pub target_disk_number: u32,
    pub expected_fingerprint: DiskFingerprint,
    pub rollback_scope: RollbackScope,
    pub require_virtual_disk_only: bool,
    pub confirmed_disk_number: u32,
}

/// Request payload for `diskops_restore_disk_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDiskSnapshotRequest {
    pub request_id: String,
    pub backup_path: String,
    #[serde(default)]
    pub expected_snapshot_sha256: Option<String>,
    pub target_disk_number: u32,
    pub expected_fingerprint: DiskFingerprint,
    pub require_virtual_disk_only: bool,
    pub confirmed_disk_number: u32,
}

/// Pure snapshot of live physical disk state fed into [`evaluate_local_preflight`].
#[derive(Debug, Clone)]
pub struct LocalDiskPreflightSnapshot {
    pub physical_index: u32,
    pub disk_model: String,
    pub disk_length_bytes: u64,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub layout: DiskPartitionLayout,
    pub raw_layout: Option<ParsedRawDriveLayout>,
    pub partition_free_bytes: std::collections::BTreeMap<u64, u64>,
    pub requires_elevation: bool,
    pub fingerprint: Option<DiskFingerprint>,
    /// Optional physical disk numbers backing the plan's backup path (for cross-disk check).
    pub backup_physical_disks: Option<Vec<u32>>,
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn validate_request_id(request_id: &str) -> Result<String, String> {
    let trimmed = request_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_OP_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("INVALID_REQUEST_ID: request_id 为空、过长或包含非法字符".to_string());
    }
    Ok(trimmed.to_string())
}

#[cfg(any(windows, test))]
fn make_progress_event(request_id: &str, p: DiskOpProgress) -> DiskOpsProgressEvent {
    DiskOpsProgressEvent {
        request_id: request_id.to_string(),
        op_id: p.op_id,
        stage: p.stage,
        percent: if p.percent.is_finite() {
            p.percent.clamp(0.0, 100.0)
        } else {
            0.0
        },
        processed_bytes: p.processed_bytes,
        total_bytes: p.total_bytes,
        moved_clusters: p.moved_clusters,
        moved_chunks: p.moved_chunks,
        message: p.message,
        heartbeat_seq: p.heartbeat_seq,
        is_heartbeat_only: p.is_heartbeat_only,
        emitted_at_ms: current_unix_ms(),
    }
}

fn validate_plan_paths(plan: &DiskOpPlan) -> Result<(), String> {
    if let Some(ref p) = plan.backup_path {
        validate_safe_artifact_file_path(p, SNAPSHOT_EXTENSION, false)?;
    }
    match &plan.operation {
        DiskOpKind::OnlineShiftPartitionRight {
            journal_path,
            backup_path,
            ..
        } => {
            validate_safe_artifact_file_path(journal_path, SHIFT_JOURNAL_EXTENSION, false)?;
            validate_safe_artifact_file_path(backup_path, SNAPSHOT_EXTENSION, false)?;
        }
        DiskOpKind::ResumePartitionShift {
            journal_path,
            backup_path,
            ..
        } => {
            validate_safe_artifact_file_path(journal_path, SHIFT_JOURNAL_EXTENSION, true)?;
            validate_safe_artifact_file_path(backup_path, SNAPSHOT_EXTENSION, true)?;
        }
        DiskOpKind::ReclaimRightPartitionToLeft {
            backup_path,
            journal_path,
            winre_journal_path,
            ..
        } => {
            validate_safe_artifact_file_path(backup_path, SNAPSHOT_EXTENSION, false)?;
            validate_safe_artifact_file_path(journal_path, SHIFT_JOURNAL_EXTENSION, false)?;
            if let Some(ref wj) = winre_journal_path {
                validate_safe_artifact_file_path(wj, SHIFT_JOURNAL_EXTENSION, false)?;
            }
        }
        DiskOpKind::ConvertMbrToGpt { backup_path }
        | DiskOpKind::ConvertGptToMbr { backup_path }
        | DiskOpKind::SetPartitionHidden { backup_path, .. }
        | DiskOpKind::CreatePartition { backup_path, .. }
        | DiskOpKind::DeletePartition { backup_path, .. }
        | DiskOpKind::RebuildPartitionTable { backup_path, .. } => {
            validate_safe_artifact_file_path(backup_path, SNAPSHOT_EXTENSION, false)?;
        }
        DiskOpKind::VerifyMetadataSnapshot | DiskOpKind::RestoreMetadataSnapshot => {
            if let Some(ref p) = plan.backup_path {
                validate_safe_artifact_file_path(p, SNAPSHOT_EXTENSION, true)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn base_risk_level(op: &DiskOpKind) -> DiskOpsRiskLevel {
    match op {
        DiskOpKind::VerifyPlanDryRun
        | DiskOpKind::CreateMetadataSnapshot
        | DiskOpKind::VerifyMetadataSnapshot
        | DiskOpKind::ChangeVolumeLabel { .. } => DiskOpsRiskLevel::Low,
        DiskOpKind::OnlineGrowPartition { .. } | DiskOpKind::ChangeDriveLetter { .. } => {
            DiskOpsRiskLevel::Medium
        }
        DiskOpKind::OnlineShrinkPartition { .. }
        | DiskOpKind::SetPartitionHidden { .. }
        | DiskOpKind::CreatePartition { .. } => DiskOpsRiskLevel::High,
        DiskOpKind::OnlineShiftPartitionRight { .. }
        | DiskOpKind::ResumePartitionShift { .. }
        | DiskOpKind::ReclaimRightPartitionToLeft { .. }
        | DiskOpKind::ConvertMbrToGpt { .. }
        | DiskOpKind::ConvertGptToMbr { .. }
        | DiskOpKind::FormatPartition { .. }
        | DiskOpKind::DeletePartition { .. }
        | DiskOpKind::RebuildPartitionTable { .. }
        | DiskOpKind::RestoreMetadataSnapshot
        | DiskOpKind::CloneDisk(_) => DiskOpsRiskLevel::Critical,
    }
}

/// Collects drive letters currently occupied in the non-elevated main-process user session.
pub fn collect_user_session_occupied_letters() -> Vec<String> {
    #[cfg(windows)]
    {
        crate::disk_ops::win_client::query_user_session_drive_letters()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Returns the non-elevated user session's currently occupied Windows drive letters
/// (`GetLogicalDrives()`), so the frontend never submits an empty `[]` list and bypasses
/// Split-Token conflict checks.
#[tauri::command]
pub fn diskops_list_user_session_drive_letters() -> Result<Vec<String>, String> {
    #[cfg(not(windows))]
    {
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持查询 Windows 用户会话已占盘符"
        ))
    }
    #[cfg(windows)]
    {
        Ok(collect_user_session_occupied_letters())
    }
}

/// Verifies that plans assigning a drive letter include every live user-session occupied letter
/// in `user_session_occupied_letters` (prevents bypassing Split-Token checks with `[]`).
pub fn check_draft_user_session_occupied_letters(
    op: &DiskOpKind,
    live_user_occupied: &[String],
) -> Option<DiskOpsPreflightIssue> {
    let (requested_new_letter, draft_occupied) = match op {
        DiskOpKind::ChangeDriveLetter {
            new_drive_letter,
            user_session_occupied_letters,
            ..
        } => (new_drive_letter.as_deref(), user_session_occupied_letters.as_slice()),
        DiskOpKind::SetPartitionHidden {
            hidden: false,
            assign_drive_letter_on_unhide,
            user_session_occupied_letters,
            ..
        } => (
            assign_drive_letter_on_unhide.as_deref(),
            user_session_occupied_letters.as_slice(),
        ),
        DiskOpKind::CreatePartition {
            drive_letter,
            user_session_occupied_letters,
            ..
        } => (drive_letter.as_deref(), user_session_occupied_letters.as_slice()),
        _ => return None,
    };

    if requested_new_letter.is_none() || live_user_occupied.is_empty() {
        return None;
    }

    let draft_set: std::collections::BTreeSet<String> = draft_occupied
        .iter()
        .filter_map(|s| canonicalize_drive_letter(s))
        .collect();
    let missing: Vec<String> = live_user_occupied
        .iter()
        .filter_map(|s| canonicalize_drive_letter(s))
        .filter(|ltr| !draft_set.contains(ltr))
        .collect();
    if missing.is_empty() {
        None
    } else {
        Some(DiskOpsPreflightIssue {
            code: "USER_SESSION_OCCUPIED_LETTERS_STALE".to_string(),
            title: "缺少完整的用户会话已占盘符清单".to_string(),
            detail: format!(
                "计划携带的 userSessionOccupiedLetters 缺少当前用户会话已占盘符（{}），已拦截以防 Split-Token 盘符冲突。请刷新盘符占用列表后重新提交。",
                missing.join("、")
            ),
            blocking: true,
        })
    }
}

/// Converts a verified read-only `PartSearchSessionEntry` (including RAW disk 5-tuple
/// fingerprint and geometry) into a `LocalDiskPreflightSnapshot` for `RebuildPartitionTable`.
pub fn build_preflight_snapshot_from_part_search_session(
    session: &PartSearchSessionEntry,
    disk_model: Option<String>,
    backup_physical_disks: Option<Vec<u32>>,
) -> LocalDiskPreflightSnapshot {
    let meta = &session.open_meta;
    let table_style = match session.fingerprint.partition_style {
        PartitionStyle::Gpt => PartitionTableStyle::Gpt,
        PartitionStyle::Mbr => PartitionTableStyle::Mbr,
        PartitionStyle::Raw => PartitionTableStyle::Raw,
        PartitionStyle::Unknown => PartitionTableStyle::Unknown,
    };
    let mut partitions = Vec::with_capacity(
        meta.live_partitions.len() + meta.mbr_extended_containers.len(),
    );
    let mut next_part_num = 1u32;
    for range in &meta.live_partitions {
        partitions.push(DiskPartitionEntry {
            partition_number: next_part_num,
            starting_offset: range.start,
            size_bytes: range.len(),
            type_label: "Live Partition".to_string(),
            drive_letter: None,
            volume_label: None,
            filesystem: None,
            alignment_status: AlignmentStatus::Unknown,
            alignment_unit_bytes: meta.physical_sector_size.max(4096),
            dirty_bit: DirtyBitStatus::Unknown,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: None,
            mount_points: Vec::new(),
            is_spanned: false,
            bitlocker_status: BitLockerStatus::Unknown,
            is_ldm_dynamic: meta.is_ldm_dynamic,
            mbr_type: None,
            mbr_boot_indicator: false,
            gpt_type_guid: None,
            gpt_attributes: 0,
        });
        next_part_num = next_part_num.saturating_add(1);
    }
    for ext in &meta.mbr_extended_containers {
        partitions.push(DiskPartitionEntry {
            partition_number: next_part_num,
            starting_offset: ext.start,
            size_bytes: ext.len(),
            type_label: "Extended Container".to_string(),
            drive_letter: None,
            volume_label: None,
            filesystem: None,
            alignment_status: AlignmentStatus::Unknown,
            alignment_unit_bytes: meta.physical_sector_size.max(4096),
            dirty_bit: DirtyBitStatus::Unknown,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: None,
            mount_points: Vec::new(),
            is_spanned: false,
            bitlocker_status: BitLockerStatus::Unknown,
            is_ldm_dynamic: meta.is_ldm_dynamic,
            mbr_type: Some(0x0F),
            mbr_boot_indicator: false,
            gpt_type_guid: None,
            gpt_attributes: 0,
        });
        next_part_num = next_part_num.saturating_add(1);
    }
    let volumes = if meta.is_system_disk {
        vec![MountedVolumeInfo {
            drive_letter: "C:".to_string(),
            volume_label: None,
            filesystem: None,
            dirty_bit: DirtyBitStatus::Clean,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: None,
            mount_points: Vec::new(),
            has_drive_letter: true,
            is_spanned: false,
            extent_count: 1,
            bitlocker_status: BitLockerStatus::Unknown,
        }]
    } else {
        Vec::new()
    };
    let sec = u64::from(meta.logical_sector_size);
    let usable_start_bytes = meta.gpt_first_usable_lba.and_then(|lba| lba.checked_mul(sec));
    let usable_end_bytes = meta
        .gpt_last_usable_lba
        .and_then(|lba| lba.checked_add(1)?.checked_mul(sec));

    LocalDiskPreflightSnapshot {
        physical_index: session.disk_number,
        disk_model: disk_model.unwrap_or_else(|| format!("PhysicalDrive{}", session.disk_number)),
        disk_length_bytes: meta.disk_size_bytes,
        logical_sector_size: Some(meta.logical_sector_size),
        physical_sector_size: Some(meta.physical_sector_size),
        layout: DiskPartitionLayout {
            status: PartitionLayoutStatus::Available,
            table_style,
            logical_sector_size: Some(meta.logical_sector_size),
            physical_sector_size: Some(meta.physical_sector_size),
            alignment_unit_bytes: meta.physical_sector_size.max(4096),
            status_note: None,
            partitions,
            volumes,
            is_hybrid_mbr: false,
            is_ldm_dynamic: meta.is_ldm_dynamic,
            has_spanned_volume: false,
            disk_attributes: DiskAttributesInfo {
                is_read_only: meta.is_read_only,
                is_offline: meta.is_offline,
                is_storage_spaces: meta.is_storage_spaces,
                is_virtual_disk: meta.is_virtual_disk,
                raw_attributes: None,
            },
            hardware_fingerprint: None,
            usable_start_bytes,
            usable_end_bytes,
        },
        raw_layout: None,
        partition_free_bytes: std::collections::BTreeMap::new(),
        requires_elevation: false,
        fingerprint: Some(session.fingerprint.clone()),
        backup_physical_disks,
    }
}

/// Resolves the live preflight snapshot for `RebuildPartitionTable` when non-elevated
/// `disk_smart` cannot read the RAW disk's 5-tuple fingerprint or layout.
/// Falls back strictly to a matching `PartSearchSessionEntry`; missing or mismatched sessions
/// fail closed with `RAW_DISK_PART_SEARCH_SESSION_MISSING`.
pub fn resolve_preflight_snapshot_with_part_search_handoff(
    plan: &DiskOpPlan,
    live: Option<LocalDiskPreflightSnapshot>,
    part_search_session: Option<&PartSearchSessionEntry>,
    fallback_backup_disks: Option<Vec<u32>>,
) -> Result<Option<LocalDiskPreflightSnapshot>, DiskOpsPreflightIssue> {
    if !plan.operation.is_rebuild_partition_table() {
        return Ok(live);
    }
    if live
        .as_ref()
        .is_some_and(|snap| !snap.requires_elevation && snap.fingerprint.is_some())
    {
        return Ok(live);
    }
    if let Some(session) = part_search_session {
        if session.disk_number == plan.target_disk_number {
            let (disk_model, backup_disks) = match live {
                Some(snap) => (
                    Some(snap.disk_model),
                    snap.backup_physical_disks.or(fallback_backup_disks),
                ),
                None => (None, fallback_backup_disks),
            };
            return Ok(Some(build_preflight_snapshot_from_part_search_session(
                session,
                disk_model,
                backup_disks,
            )));
        }
    }
    Err(DiskOpsPreflightIssue {
        code: "RAW_DISK_PART_SEARCH_SESSION_MISSING".to_string(),
        title: "缺少 RAW 盘只读扫描会话指纹（硬拒绝）".to_string(),
        detail: format!(
            "非提权状态下无法获取 PhysicalDrive{} 的完整布局与 5 元组指纹，且未找到匹配的丢失分区搜索会话；请先执行一次只读「丢失分区搜索」扫描后再进行重建预检。",
            plan.target_disk_number
        ),
        blocking: true,
    })
}

/// Returns `true` when `diskops_preflight_plan` should skip spawning an elevated
/// `VerifyPlanDryRun` helper (avoids double UAC prompts and whole-disk BitLocker false rejects
/// on lightweight volume label / drive letter updates and per-volume `FormatPartition`).
pub fn should_skip_elevated_dry_run(op: &DiskOpKind) -> bool {
    op.is_lightweight_volume_property_op() || matches!(op, DiskOpKind::FormatPartition { .. })
}

/// Collects drive letters to audit against `migrator` journal/ledger state for a DiskOps plan.
pub fn collect_migrator_audit_drive_letters(
    plan: &DiskOpPlan,
    live: Option<&LocalDiskPreflightSnapshot>,
) -> Vec<String> {
    let mut drive_letters = std::collections::BTreeSet::new();
    match &plan.operation {
        DiskOpKind::ChangeDriveLetter {
            target,
            expected_old_drive_letter,
            new_drive_letter,
            ..
        } => {
            if let Some(old_c) = expected_old_drive_letter
                .as_deref()
                .and_then(canonicalize_drive_letter)
            {
                drive_letters.insert(old_c);
            }
            if let Some(new_c) = new_drive_letter
                .as_deref()
                .and_then(canonicalize_drive_letter)
            {
                drive_letters.insert(new_c);
            }
            if let Some(snap) = live {
                for p in &snap.layout.partitions {
                    if p.partition_number == target.partition_number
                        || p.starting_offset == target.expected_starting_offset
                    {
                        if let Some(drv) = p.drive_letter.as_deref().and_then(canonicalize_drive_letter)
                        {
                            drive_letters.insert(drv);
                        }
                    }
                }
            }
        }
        DiskOpKind::SetPartitionHidden { target, .. }
        | DiskOpKind::FormatPartition { target, .. }
        | DiskOpKind::DeletePartition { target, .. } => {
            if let Some(snap) = live {
                let matched_part = snap.layout.partitions.iter().find(|p| {
                    p.partition_number == target.partition_number
                        || p.starting_offset == target.expected_starting_offset
                });
                if let Some(p) = matched_part {
                    if let Some(drv) = p.drive_letter.as_deref().and_then(canonicalize_drive_letter)
                    {
                        drive_letters.insert(drv);
                    }
                    for v in &snap.layout.volumes {
                        let same_guid = p.volume_guid.as_deref().is_some_and(|pg| {
                            v.volume_guid
                                .as_deref()
                                .is_some_and(|vg| pg.eq_ignore_ascii_case(vg))
                        });
                        if same_guid && v.has_drive_letter {
                            if let Some(drv) = canonicalize_drive_letter(&v.drive_letter) {
                                drive_letters.insert(drv);
                            }
                        }
                    }
                }
            }
        }
        DiskOpKind::CreatePartition { drive_letter, .. } => {
            if let Some(drv) = drive_letter
                .as_deref()
                .and_then(canonicalize_drive_letter)
            {
                drive_letters.insert(drv);
            }
        }
        _ => {
            if let Some(snap) = live {
                for vol in &snap.layout.volumes {
                    if vol.has_drive_letter && !vol.drive_letter.trim().is_empty() {
                        drive_letters.insert(vol.drive_letter.clone());
                    }
                }
                for part in &snap.layout.partitions {
                    if let Some(ref drv) = part.drive_letter {
                        if !drv.trim().is_empty() {
                            drive_letters.insert(drv.clone());
                        }
                    }
                }
            }
        }
    }
    drive_letters.into_iter().collect()
}

fn is_winre_partition_entry(part: &DiskPartitionEntry) -> bool {
    if part.mbr_type == Some(0x27) {
        return true;
    }
    let lower = part.type_label.to_ascii_lowercase();
    lower.contains("winre") || lower.contains("recovery") || part.type_label.contains("恢复")
}

fn is_system_disk_layout(layout: &DiskPartitionLayout) -> bool {
    let has_c_drive = layout.volumes.iter().any(|v| {
        v.drive_letter
            .trim()
            .to_ascii_uppercase()
            .starts_with("C:")
    }) || layout.partitions.iter().any(|p| {
        p.drive_letter
            .as_deref()
            .is_some_and(|d| d.trim().to_ascii_uppercase().starts_with("C:"))
    });
    let has_efi = layout.partitions.iter().any(|p| {
        let lower = p.type_label.to_ascii_lowercase();
        lower.contains("efi") || lower.contains("esp") || p.mbr_type == Some(0xEF)
    });
    let has_active_boot = layout.partitions.iter().any(|p| p.mbr_boot_indicator);
    has_c_drive || (has_efi && has_active_boot) || (has_efi && layout.table_style == PartitionTableStyle::Gpt)
}

fn map_shrink_blocker(entry: &ShrinkBlockerEntry) -> ShrinkBlockerInfo {
    ShrinkBlockerInfo {
        path: entry.path.clone(),
        highest_lcn: entry.highest_lcn,
        flags: entry.flags,
        is_immovable_system: entry.is_immovable_hint,
        reason: entry.reason.clone(),
    }
}

/// Returns the exclusive usable end byte ceiling for partition growth/shift preflight.
/// For GPT disks, prefers `layout.usable_end_bytes` and otherwise deducts the standard backup GPT
/// header + 16 KiB entry array reserve (33 sectors = 16,896 B for 512 B sectors).
pub fn effective_disk_usable_end_bytes(
    layout: &DiskPartitionLayout,
    disk_length_bytes: u64,
    logical_sector_size: Option<u32>,
) -> u64 {
    if layout.table_style == PartitionTableStyle::Gpt {
        if let Some(end) = layout.usable_end_bytes.filter(|&v| v > 0) {
            return end.min(disk_length_bytes);
        }
        let sec = u64::from(
            logical_sector_size
                .or(layout.logical_sector_size)
                .and_then(sanitize_sector_size)
                .unwrap_or(512),
        );
        let backup_sectors = 1u64.saturating_add(16_384u64.div_ceil(sec));
        return disk_length_bytes.saturating_sub(backup_sectors.saturating_mul(sec));
    }
    disk_length_bytes
}

fn find_next_partition_start(partitions: &[DiskPartitionEntry], start_offset: u64, usable_end: u64) -> u64 {
    partitions
        .iter()
        .map(|p| p.starting_offset)
        .filter(|&off| off > start_offset)
        .min()
        .unwrap_or(usable_end)
}

fn merge_bitlocker_status(layout: &DiskPartitionLayout) -> HelperBitLockerStatus {
    let mut saw_unknown = false;
    let mut saw_not_encrypted = false;
    for vol in &layout.volumes {
        match vol.bitlocker_status {
            BitLockerStatus::Locked => return HelperBitLockerStatus::Locked,
            BitLockerStatus::Unlocked => return HelperBitLockerStatus::EncryptedOrUnlocked,
            BitLockerStatus::Unknown => saw_unknown = true,
            BitLockerStatus::NotEncrypted => saw_not_encrypted = true,
        }
    }
    for part in &layout.partitions {
        match part.bitlocker_status {
            BitLockerStatus::Locked => return HelperBitLockerStatus::Locked,
            BitLockerStatus::Unlocked => return HelperBitLockerStatus::EncryptedOrUnlocked,
            BitLockerStatus::Unknown => saw_unknown = true,
            BitLockerStatus::NotEncrypted => saw_not_encrypted = true,
        }
    }
    if saw_unknown {
        HelperBitLockerStatus::Unknown
    } else if saw_not_encrypted {
        HelperBitLockerStatus::NotEncrypted
    } else {
        HelperBitLockerStatus::Unknown
    }
}

/// Pure, cross-platform local preflight evaluator (zero I/O, zero `unsafe`).
pub fn evaluate_local_preflight(
    plan: &DiskOpPlan,
    live: Option<&LocalDiskPreflightSnapshot>,
    helper_check: Result<&Path, &str>,
    shrink_report: Option<&VolumeShrinkInspectReport>,
) -> DiskOpsPreflightReport {
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    let mut risk_level = base_risk_level(&plan.operation);
    let mut is_system_disk = false;
    let mut recommend_official_mbr2gpt = false;
    let mut official_mbr2gpt_guidance = Vec::new();
    let mut bitlocker_status = HelperBitLockerStatus::Unknown;
    let mut winre = WinRePreflightInfo {
        summary: "未检测到 WinRE 恢复分区".to_string(),
        ..WinRePreflightInfo::default()
    };

    let (helper_available, helper_status_note) = match helper_check {
        Ok(path) => (true, Some(format!("已定位写盘助手：{}", path.display()))),
        Err(msg) => (false, Some(msg.to_string())),
    };
    if !helper_available {
        warnings.push(DiskOpsPreflightIssue {
            code: "HELPER_NOT_FOUND".to_string(),
            title: "未找到独立写盘底座".to_string(),
            detail: helper_status_note
                .clone()
                .unwrap_or_else(|| "缺少 reposlim-diskops.exe".to_string()),
            blocking: false,
        });
    }

    if let Err(err) = validate_plan_paths(plan) {
        blockers.push(DiskOpsPreflightIssue {
            code: "UNSAFE_ARTIFACT_PATH".to_string(),
            title: "快照或日志路径未通过安全校验".to_string(),
            detail: err,
            blocking: true,
        });
    }

    if let Some(snap) = live {
        let layout = &snap.layout;
        is_system_disk = is_system_disk_layout(layout);
        bitlocker_status = if let DiskOpKind::FormatPartition { target, .. } = &plan.operation {
            let map_bl = |s: BitLockerStatus| match s {
                BitLockerStatus::Locked => HelperBitLockerStatus::Locked,
                BitLockerStatus::Unlocked => HelperBitLockerStatus::EncryptedOrUnlocked,
                BitLockerStatus::NotEncrypted => HelperBitLockerStatus::NotEncrypted,
                BitLockerStatus::Unknown => HelperBitLockerStatus::Unknown,
            };
            let target_part = layout.partitions.iter().find(|p| {
                p.partition_number == target.partition_number
                    && p.starting_offset == target.expected_starting_offset
            });
            target_part
                .map(|p| {
                    let vol_status = layout
                        .volumes
                        .iter()
                        .find(|v| {
                            let same_guid = p.volume_guid.as_deref().is_some_and(|pg| {
                                v.volume_guid
                                    .as_deref()
                                    .is_some_and(|vg| pg.eq_ignore_ascii_case(vg))
                            });
                            let same_drv = p.drive_letter.as_deref().is_some_and(|pd| {
                                !pd.trim().is_empty() && pd.eq_ignore_ascii_case(&v.drive_letter)
                            });
                            same_guid || same_drv
                        })
                        .map(|v| map_bl(v.bitlocker_status));
                    match vol_status {
                        Some(HelperBitLockerStatus::Locked) => HelperBitLockerStatus::Locked,
                        Some(HelperBitLockerStatus::EncryptedOrUnlocked) => {
                            HelperBitLockerStatus::EncryptedOrUnlocked
                        }
                        Some(HelperBitLockerStatus::NotEncrypted) => {
                            HelperBitLockerStatus::NotEncrypted
                        }
                        _ => map_bl(p.bitlocker_status),
                    }
                })
                .unwrap_or(HelperBitLockerStatus::Unknown)
        } else {
            merge_bitlocker_status(layout)
        };

        if snap.requires_elevation {
            warnings.push(DiskOpsPreflightIssue {
                code: "ELEVATION_REQUIRED_FOR_LOCAL_AUDIT".to_string(),
                title: "当前非管理员权限，部分本地预检信息受限".to_string(),
                detail: "无法读取完整分区布局与原始引导扇区，建议勾选「提权 DryRun」进行双保险核验。"
                    .to_string(),
                blocking: false,
            });
        } else {
            // 1. 5-tuple fingerprint drift check
            if let Some(ref actual_fp) = snap.fingerprint {
                if let Err(mismatch) = plan.expected_fingerprint.verify_against(actual_fp) {
                    blockers.push(DiskOpsPreflightIssue {
                        code: "FINGERPRINT_MISMATCH".to_string(),
                        title: "目标磁盘 5 元组指纹已变化".to_string(),
                        detail: mismatch.to_string(),
                        blocking: true,
                    });
                }
            }

            // 2. Hard disk topology & attribute guards
            if layout.is_hybrid_mbr {
                blockers.push(DiskOpsPreflightIssue {
                    code: "HYBRID_MBR_FORBIDDEN".to_string(),
                    title: "检测到 Hybrid MBR 混合分区表".to_string(),
                    detail: "Hybrid MBR 存在双重分区表一致性风险，禁止执行写盘操作。".to_string(),
                    blocking: true,
                });
            }
            if layout.is_ldm_dynamic {
                blockers.push(DiskOpsPreflightIssue {
                    code: "LDM_DYNAMIC_FORBIDDEN".to_string(),
                    title: "检测到动态磁盘（LDM）".to_string(),
                    detail: "动态磁盘暂不支持安全分区操作。".to_string(),
                    blocking: true,
                });
            }
            if layout.disk_attributes.is_storage_spaces {
                blockers.push(DiskOpsPreflightIssue {
                    code: "STORAGE_SPACES_FORBIDDEN".to_string(),
                    title: "检测到存储空间（Storage Spaces）虚拟卷".to_string(),
                    detail: "存储空间由驱动层聚合管理，禁止直接修改分区表。".to_string(),
                    blocking: true,
                });
            }
            if layout.has_spanned_volume {
                blockers.push(DiskOpsPreflightIssue {
                    code: "SPANNED_VOLUME_FORBIDDEN".to_string(),
                    title: "检测到跨盘/跨区卷".to_string(),
                    detail: "跨区卷涉及多个物理磁盘，已触发安全阻断。".to_string(),
                    blocking: true,
                });
            }
            if plan.operation.requires_cross_process_mutex() && layout.disk_attributes.is_read_only {
                blockers.push(DiskOpsPreflightIssue {
                    code: "DISK_READ_ONLY".to_string(),
                    title: "目标磁盘处于只读状态".to_string(),
                    detail: "请先确认硬件只读开关或策略后再试。".to_string(),
                    blocking: true,
                });
            }
            if plan.operation.requires_cross_process_mutex() && layout.disk_attributes.is_offline {
                blockers.push(DiskOpsPreflightIssue {
                    code: "DISK_OFFLINE".to_string(),
                    title: "目标磁盘处于脱机状态".to_string(),
                    detail: "本底座仅支持联机锁卷写入模型，拒绝操作脱机盘。".to_string(),
                    blocking: true,
                });
            }

            // 3. Cross-disk rollback requirement for whole-disk table operations
            if plan.rollback_scope == RollbackScope::WholeDiskTableChange {
                if let Some(ref backup_disks) = snap.backup_physical_disks {
                    if backup_disks.contains(&plan.target_disk_number) {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "CROSS_DISK_BACKUP_REQUIRED".to_string(),
                            title: "整盘操作强制要求异盘备份".to_string(),
                            detail: format!(
                                "当前快照位于目标物理磁盘 PhysicalDrive{} 上，请改为存放在另一块独立物理磁盘。",
                                plan.target_disk_number
                            ),
                            blocking: true,
                        });
                    }
                }
            }

            // 4. Dirty volume check
            for vol in &layout.volumes {
                if vol.dirty_bit == DirtyBitStatus::Dirty {
                    let cmd_hint = vol
                        .chkdsk_command
                        .as_deref()
                        .unwrap_or("chkdsk <盘符> /scan");
                    let issue = DiskOpsPreflightIssue {
                        code: "DIRTY_VOLUME".to_string(),
                        title: format!("检测到脏卷（Dirty Bit）：{}", vol.drive_letter),
                        detail: format!("写盘前请先排查并修复文件系统异常（建议命令：{cmd_hint}）。"),
                        blocking: plan.operation.mutates_partition_table(),
                    };
                    if issue.blocking {
                        blockers.push(issue);
                    } else {
                        warnings.push(issue);
                    }
                }
            }

            // 5. BitLocker check (tiered: lightweight volume ops allow unlocked BitLocker)
            if plan.operation.is_lightweight_volume_property_op() {
                if bitlocker_status == HelperBitLockerStatus::Locked {
                    blockers.push(DiskOpsPreflightIssue {
                        code: "BITLOCKER_LOCKED".to_string(),
                        title: "检测到已锁定的 BitLocker 加密卷".to_string(),
                        detail: "请先解锁目标卷后再修改卷标或盘符。".to_string(),
                        blocking: true,
                    });
                } else if bitlocker_status == HelperBitLockerStatus::EncryptedOrUnlocked {
                    warnings.push(DiskOpsPreflightIssue {
                        code: "BITLOCKER_UNLOCKED_ALLOWED".to_string(),
                        title: "目标盘存在已解锁 BitLocker 卷（已放行轻量操作）".to_string(),
                        detail: "改卷标/改盘符仅以只读方式校验物理盘，不会改动分区表。".to_string(),
                        blocking: false,
                    });
                }
            } else if plan.operation.is_disk_write() {
                match bitlocker_status {
                    HelperBitLockerStatus::Locked => blockers.push(DiskOpsPreflightIssue {
                        code: "BITLOCKER_LOCKED".to_string(),
                        title: "检测到已锁定的 BitLocker 加密卷".to_string(),
                        detail: "严禁对已锁定 BitLocker 卷执行写盘操作；请先在 Windows 中关闭/解密 BitLocker 后再执行写盘。".to_string(),
                        blocking: true,
                    }),
                    HelperBitLockerStatus::EncryptedOrUnlocked => {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "BITLOCKER_ENCRYPTED".to_string(),
                            title: "检测到已启用或已解锁的 BitLocker / 设备加密卷".to_string(),
                            detail: "写盘底座严禁直接改动 BitLocker 加密卷；请先在 Windows 中关闭/解密 BitLocker 后再执行写盘。".to_string(),
                            blocking: true,
                        });
                    }
                    HelperBitLockerStatus::Unknown => warnings.push(DiskOpsPreflightIssue {
                        code: WARN_CODE_BITLOCKER_UNKNOWN.to_string(),
                        title: "本地只读预检尚未确认 BitLocker 状态".to_string(),
                        detail: "执行前写盘底座会通过双保险（原始扇区 + WMI Win32_EncryptableVolume）再次核验，建议勾选「提权 DryRun」提前探查。".to_string(),
                        blocking: false,
                    }),
                    HelperBitLockerStatus::NotEncrypted => {}
                }
            }

            // 5b. GPT-only & PLATFORM_REQUIRED checks for SetPartitionHidden
            if let DiskOpKind::SetPartitionHidden { target, .. } = &plan.operation {
                if layout.table_style == PartitionTableStyle::Mbr {
                    blockers.push(DiskOpsPreflightIssue {
                        code: "MBR_HIDE_UNSUPPORTED".to_string(),
                        title: "MBR 分区表不支持 GPT 隐藏属性位".to_string(),
                        detail: "仅支持对 GPT 基本数据分区切换 NO_DRIVE_LETTER（bit 63）属性。".to_string(),
                        blocking: true,
                    });
                } else if let Some(part) = layout
                    .partitions
                    .iter()
                    .find(|p| p.partition_number == target.partition_number)
                {
                    if (part.gpt_attributes & 1) != 0 {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "GPT_PLATFORM_REQUIRED_BLOCKED".to_string(),
                            title: "目标 GPT 分区带有 PLATFORM_REQUIRED（bit 0）受保护标志".to_string(),
                            detail: "严禁对固件/系统必需分区切换隐藏属性。".to_string(),
                            blocking: true,
                        });
                    }
                }
            }

            // 5c. Batch 3A pure in-memory preflight checks (NEVER open PhysicalDriveN for unallocated VBR!)
            match &plan.operation {
                DiskOpKind::CreatePartition {
                    starting_offset,
                    partition_length,
                    ..
                } => {
                    if matches!(
                        layout.table_style,
                        PartitionTableStyle::Raw | PartitionTableStyle::Unknown
                    ) {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "UNSUPPORTED_PARTITION_STYLE".to_string(),
                            title: "目标磁盘尚未初始化为 GPT 或 MBR".to_string(),
                            detail: "请先初始化分区表后再新建分区。".to_string(),
                            blocking: true,
                        });
                    } else if layout.table_style == PartitionTableStyle::Mbr {
                        if layout.logical_sector_size.is_some_and(|s| s != 512) {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "MBR_4KN_UNSUPPORTED".to_string(),
                                title: "4Kn MBR 磁盘不支持新建分区".to_string(),
                                detail: "MBR 仅支持 512B 逻辑扇区。".to_string(),
                                blocking: true,
                            });
                        }
                        let primary_slots = layout
                            .partitions
                            .iter()
                            .filter(|p| {
                                !p.type_label.to_ascii_lowercase().contains("logical")
                                    && !p.type_label.contains("逻辑")
                            })
                            .count();
                        if primary_slots >= 4 {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "MBR_PRIMARY_SLOTS_FULL".to_string(),
                                title: "MBR 主分区槽位已满（4/4）".to_string(),
                                detail: "MBR 最多支持 4 个主分区槽位，无法再新建主分区。".to_string(),
                                blocking: true,
                            });
                        }
                    }
                    let new_end = starting_offset.saturating_add(*partition_length);
                    if layout.partitions.iter().any(|p| {
                        p.size_bytes > 0
                            && *starting_offset < p.starting_offset.saturating_add(p.size_bytes)
                            && p.starting_offset < new_end
                    }) {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "PARTITION_OVERLAP_BLOCKED".to_string(),
                            title: "新建分区区间与现存分区重叠".to_string(),
                            detail: "请选择完全未分配的空闲区间。".to_string(),
                            blocking: true,
                        });
                    }
                    warnings.push(DiskOpsPreflightIssue {
                        code: "UNALLOCATED_GAP_LEFTOVER_HINT".to_string(),
                        title: "未分配区可能存在历史残留分区数据".to_string(),
                        detail: "非提权预检不直接读取未分配区原始 VBR；若该区域曾存有重要分区，请先跳转「丢失分区搜索」确认后再建区。".to_string(),
                        blocking: false,
                    });
                }
                DiskOpKind::DeletePartition { target, .. } => {
                    if let Some(part) = layout
                        .partitions
                        .iter()
                        .find(|p| p.partition_number == target.partition_number)
                    {
                        let is_c = part
                            .drive_letter
                            .as_deref()
                            .is_some_and(|d| d.trim().to_ascii_uppercase().starts_with("C:"));
                        let is_protected = is_c
                            || is_winre_partition_entry(part)
                            || (part.gpt_attributes & 1) != 0
                            || part.mbr_boot_indicator
                            || matches!(part.mbr_type, Some(0x05 | 0x0F | 0x85 | 0x27 | 0xEF | 0xEE));
                        if is_protected {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "PROTECTED_SYSTEM_VOLUME_BLOCKED".to_string(),
                                title: "目标分区受保护，严禁删除".to_string(),
                                detail: "禁止删除系统卷、ESP/MSR/WinRE、PLATFORM_REQUIRED、MBR 活动引导或扩展容器分区。".to_string(),
                                blocking: true,
                            });
                        }
                    }
                }
                DiskOpKind::RestoreMetadataSnapshot if is_system_disk => {
                    blockers.push(DiskOpsPreflightIssue {
                        code: "SYSTEM_DISK_RESTORE_FORBIDDEN".to_string(),
                        title: "禁止对系统盘原地整表恢复快照".to_string(),
                        detail: "系统盘产生的分区快照仅供取证参考，严禁原地覆盖系统盘分区表。".to_string(),
                        blocking: true,
                    });
                }
                DiskOpKind::RebuildPartitionTable {
                    target_style,
                    preserve_existing_partitions,
                    partitions_to_add,
                    ..
                } => {
                    if is_system_disk {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "SYSTEM_DISK_REBUILD_FORBIDDEN".to_string(),
                            title: "禁止对系统盘执行分区表重建写回".to_string(),
                            detail: "v1 严禁对系统盘/引导盘写回重建的分区表。".to_string(),
                            blocking: true,
                        });
                    }
                    if *target_style == PartitionStyle::Mbr
                        && layout.logical_sector_size.is_some_and(|s| s != 512)
                    {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "MBR_4KN_UNSUPPORTED".to_string(),
                            title: "4Kn 磁盘不支持重建为 MBR 分区表".to_string(),
                            detail: "MBR 仅支持 512B 逻辑扇区。".to_string(),
                            blocking: true,
                        });
                    }
                    let live_style = match layout.table_style {
                        PartitionTableStyle::Gpt => PartitionStyle::Gpt,
                        PartitionTableStyle::Mbr => PartitionStyle::Mbr,
                        PartitionTableStyle::Raw => PartitionStyle::Raw,
                        PartitionTableStyle::Unknown => PartitionStyle::Unknown,
                    };
                    if *preserve_existing_partitions && live_style != *target_style {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "SOURCE_PARTITION_STYLE_MISMATCH".to_string(),
                            title: "态 B 增量重建目标样式与当前分区表不一致".to_string(),
                            detail: format!(
                                "当前磁盘样式为 {live_style:?}，无法在保留现存分区的同时按 {target_style:?} 写入。"
                            ),
                            blocking: true,
                        });
                    }
                    if *preserve_existing_partitions && *target_style == PartitionStyle::Mbr {
                        let primary_slots = layout
                            .partitions
                            .iter()
                            .filter(|p| {
                                !p.type_label.to_ascii_lowercase().contains("logical")
                                    && !p.type_label.contains("逻辑")
                            })
                            .count();
                        if primary_slots.saturating_add(partitions_to_add.len()) > 4 {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "MBR_PRIMARY_SLOTS_FULL".to_string(),
                                title: "MBR 主分区槽位不足".to_string(),
                                detail: format!(
                                    "现存主槽位 {primary_slots} 个，新增 {} 个将超出 MBR 4 槽上限。",
                                    partitions_to_add.len()
                                ),
                                blocking: true,
                            });
                        }
                    }
                    let sec_opt = layout.logical_sector_size.map(u64::from);
                    let mut add_intervals: Vec<(u64, u64)> =
                        Vec::with_capacity(partitions_to_add.len());
                    for spec in partitions_to_add {
                        if let Some(sec) = sec_opt {
                            if !spec.starting_offset.is_multiple_of(sec)
                                || !spec.partition_length.is_multiple_of(sec)
                            {
                                blockers.push(DiskOpsPreflightIssue {
                                    code: "CANDIDATE_MISALIGNED".to_string(),
                                    title: "候选分区未按磁盘逻辑扇区对齐".to_string(),
                                    detail: format!(
                                        "偏移 0x{:X} 或长度 {}B 不是 {sec}B 的整数倍。",
                                        spec.starting_offset, spec.partition_length
                                    ),
                                    blocking: true,
                                });
                            }
                        }
                        let end = spec.starting_offset.saturating_add(spec.partition_length);
                        if end > snap.disk_length_bytes {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "CANDIDATE_OUT_OF_BOUNDS".to_string(),
                                title: "候选分区超出目标磁盘容量".to_string(),
                                detail: format!("候选末尾 {end} > 磁盘长度 {}。", snap.disk_length_bytes),
                                blocking: true,
                            });
                        }
                        if *preserve_existing_partitions
                            && layout.partitions.iter().any(|p| {
                                p.size_bytes > 0
                                    && spec.starting_offset
                                        < p.starting_offset.saturating_add(p.size_bytes)
                                    && p.starting_offset < end
                            })
                        {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "PARTITION_OVERLAP_BLOCKED".to_string(),
                                title: "待写回候选与现存分区或扩展容器重叠".to_string(),
                                detail: format!(
                                    "候选（0x{:X}+{}B）与现有分区表记录存在交集，已拦截。",
                                    spec.starting_offset, spec.partition_length
                                ),
                                blocking: true,
                            });
                        }
                        add_intervals.push((spec.starting_offset, end));
                    }
                    add_intervals.sort_by_key(|&(s, _)| s);
                    if add_intervals.windows(2).any(|w| w[0].1 > w[1].0) {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "PARTITION_OVERLAP_BLOCKED".to_string(),
                            title: "待写回候选分区之间存在重叠".to_string(),
                            detail: "请取消勾选冲突候选后重试。".to_string(),
                            blocking: true,
                        });
                    }
                }
                _ => {}
            }

            // 6. System disk MBR <-> GPT rule (always point users to official mbr2gpt.exe!)
            if is_system_disk && matches!(plan.operation, DiskOpKind::ConvertMbrToGpt { .. }) {
                recommend_official_mbr2gpt = true;
                risk_level = DiskOpsRiskLevel::Critical;
                let audit = evaluate_mbr2gpt_compliance(&Mbr2GptAuditInput {
                    physical_index: snap.physical_index,
                    disk_model: snap.disk_model.clone(),
                    disk_length_bytes: snap.disk_length_bytes,
                    logical_sector_size: snap.logical_sector_size,
                    physical_sector_size: snap.physical_sector_size,
                    layout: snap.layout.clone(),
                    raw_layout: snap.raw_layout.clone(),
                    partition_free_bytes: snap.partition_free_bytes.clone(),
                    requires_elevation: snap.requires_elevation,
                    hardware_fingerprint: snap.layout.hardware_fingerprint.clone(),
                });
                official_mbr2gpt_guidance = audit.official_guidance;
                if official_mbr2gpt_guidance.is_empty() {
                    official_mbr2gpt_guidance = vec![
                        format!(
                            "只读校验命令：mbr2gpt /validate /disk:{} /allowFullOS",
                            snap.physical_index
                        ),
                        format!(
                            "WinRE 转换命令：mbr2gpt /convert /disk:{}（完成后切换 BIOS 为 UEFI 启动）",
                            snap.physical_index
                        ),
                    ];
                }
                blockers.push(DiskOpsPreflightIssue {
                    code: "SYSTEM_DISK_USE_MBR2GPT".to_string(),
                    title: "系统盘 MBR → GPT 必须使用微软官方 mbr2gpt.exe".to_string(),
                    detail: "RepoSlim 的 MBR ↔ GPT 互转仅限非系统数据盘。请使用下方微软官方 mbr2gpt.exe 流程安全转换系统盘并切换 UEFI 启动。".to_string(),
                    blocking: true,
                });
            } else if is_system_disk && matches!(plan.operation, DiskOpKind::ConvertGptToMbr { .. }) {
                risk_level = DiskOpsRiskLevel::Critical;
                blockers.push(DiskOpsPreflightIssue {
                    code: "SYSTEM_DISK_CONVERT_FORBIDDEN".to_string(),
                    title: "严禁对系统盘执行 GPT → MBR 转换".to_string(),
                    detail: "转换系统盘分区表会导致系统无法启动，RepoSlim 已永久阻断此路径。".to_string(),
                    blocking: true,
                });
            }

            // 7. WinRE detection & sandwiched WinRE enforcement
            if let Some(winre_part) = layout.partitions.iter().find(|p| is_winre_partition_entry(p)) {
                winre.detected = true;
                winre.partition_number = Some(winre_part.partition_number);
                winre.starting_offset = Some(winre_part.starting_offset);
                winre.size_bytes = Some(winre_part.size_bytes);
                winre.summary = format!(
                    "检测到 WinRE 恢复分区 #{}（偏移 0x{:X}）",
                    winre_part.partition_number, winre_part.starting_offset
                );
            }

            // 8. Partition boundary & gap checks (plus physical-disk serial requirement for shifts)
            if matches!(
                plan.operation,
                DiskOpKind::OnlineShiftPartitionRight { .. }
                    | DiskOpKind::ReclaimRightPartitionToLeft { .. }
            ) {
                let effective_serial = snap
                    .fingerprint
                    .as_ref()
                    .and_then(|fp| fp.serial_number.as_deref())
                    .or(plan.expected_fingerprint.serial_number.as_deref());
                let is_virtual_disk =
                    plan.require_virtual_disk_only || snap.layout.disk_attributes.is_virtual_disk;
                if validate_shift_disk_serial_requirement(effective_serial, is_virtual_disk).is_err()
                {
                    blockers.push(DiskOpsPreflightIssue {
                        code: "MISSING_SERIAL_ON_PHYSICAL_DISK".to_string(),
                        title: "目标物理盘缺少硬件序列号".to_string(),
                        detail: "非虚拟物理盘缺少硬件序列号，断电后无法安全绑定续传日志，禁止启动分区右移或 C ← D 空间回收。".to_string(),
                        blocking: true,
                    });
                }
            }
            let usable_end = effective_disk_usable_end_bytes(
                layout,
                snap.disk_length_bytes,
                snap.logical_sector_size,
            );
            match &plan.operation {
                DiskOpKind::OnlineGrowPartition {
                    expected_starting_offset,
                    target_partition_length,
                    ..
                } => {
                    let next_start = find_next_partition_start(
                        &layout.partitions,
                        *expected_starting_offset,
                        usable_end,
                    );
                    let target_end = expected_starting_offset.saturating_add(*target_partition_length);
                    if target_end > next_start {
                        let gap = next_start.saturating_sub(*expected_starting_offset);
                        blockers.push(DiskOpsPreflightIssue {
                            code: "RIGHT_GAP_INSUFFICIENT".to_string(),
                            title: "目标分区右侧未分配空间不足".to_string(),
                            detail: format!(
                                "目标结束位置超出右侧相邻边界，当前最大可用总长度约为 {gap} 字节。"
                            ),
                            blocking: true,
                        });
                    }
                }
                DiskOpKind::OnlineShiftPartitionRight {
                    expected_starting_offset,
                    expected_partition_length,
                    new_starting_offset,
                    ..
                } => {
                    let next_start = find_next_partition_start(
                        &layout.partitions,
                        *expected_starting_offset,
                        usable_end,
                    );
                    let new_end = new_starting_offset.saturating_add(*expected_partition_length);
                    if new_end > next_start {
                        blockers.push(DiskOpsPreflightIssue {
                            code: "SHIFT_GAP_INSUFFICIENT".to_string(),
                            title: "右移后分区将与右侧分区重叠或越界".to_string(),
                            detail: "请缩小右移距离，确保右侧有足够未分配空间。".to_string(),
                            blocking: true,
                        });
                    }
                }
                DiskOpKind::ReclaimRightPartitionToLeft {
                    left_partition,
                    right_partition,
                    sandwiched_winre_partition,
                    ..
                } => {
                    let left_end = left_partition
                        .expected_starting_offset
                        .saturating_add(left_partition.expected_partition_length);
                    let between_winre = layout.partitions.iter().find(|p| {
                        is_winre_partition_entry(p)
                            && p.starting_offset >= left_end
                            && p.starting_offset.saturating_add(p.size_bytes)
                                <= right_partition.expected_starting_offset
                    });
                    if let Some(w) = between_winre {
                        winre.detected = true;
                        winre.sandwiched = true;
                        winre.partition_number = Some(w.partition_number);
                        winre.starting_offset = Some(w.starting_offset);
                        winre.size_bytes = Some(w.size_bytes);
                        winre.summary = format!(
                            "检测到夹心 WinRE 分区 #{}（位于左分区 #{} 与右分区 #{} 之间），需同步右移",
                            w.partition_number,
                            left_partition.partition_number,
                            right_partition.partition_number
                        );
                        if sandwiched_winre_partition.is_none() {
                            blockers.push(DiskOpsPreflightIssue {
                                code: "SANDWICHED_WINRE_OMITTED".to_string(),
                                title: "检测到夹心 WinRE 恢复分区未纳入平移计划".to_string(),
                                detail: "请在向导中保留夹心 WinRE 选项并提供独立的 winreJournalPath 后重新预检。".to_string(),
                                blocking: true,
                            });
                        } else {
                            warnings.push(DiskOpsPreflightIssue {
                                code: "SANDWICHED_WINRE_SHIFT".to_string(),
                                title: "将同步右移夹心 WinRE 恢复分区".to_string(),
                                detail: "写盘底座将先核验 WinRE 非活动态，再使用独立 Journal 平移；操作后请核验恢复环境状态。".to_string(),
                                blocking: false,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    } else {
        warnings.push(DiskOpsPreflightIssue {
            code: "NO_LIVE_LAYOUT".to_string(),
            title: "未获取到目标磁盘实时布局快照".to_string(),
            detail: "将在提权执行前由独立写盘底座再次校验 5 元组指纹与拓扑约束。".to_string(),
            blocking: false,
        });
    }

    let mut shrink_blockers = Vec::new();
    let mut conservative_shrinkable_bytes = None;
    if let Some(sr) = shrink_report {
        conservative_shrinkable_bytes = sr.conservative_shrinkable_bytes;
        shrink_blockers = sr.blockers.iter().map(map_shrink_blocker).collect();
        if let (
            Some(avail),
            DiskOpKind::OnlineShrinkPartition {
                expected_partition_length,
                target_partition_length,
                ..
            },
        ) = (sr.conservative_shrinkable_bytes, &plan.operation)
        {
            let requested = expected_partition_length.saturating_sub(*target_partition_length);
            if requested > avail {
                warnings.push(DiskOpsPreflightIssue {
                    code: "TAIL_BLOCKERS_EXCEED_REQUEST".to_string(),
                    title: "卷尾存在不可移动或未搬移文件".to_string(),
                    detail: format!(
                        "当前保守可缩空间约 {avail} 字节，小于请求收缩量 {requested} 字节；执行前将尝试搬移可移动簇，但系统锁定文件可能触发拒绝。"
                    ),
                    blocking: false,
                });
            }
        }
    }

    let can_proceed = blockers.is_empty();
    DiskOpsPreflightReport {
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        target_disk_number: plan.target_disk_number,
        risk_level,
        can_proceed,
        is_system_disk,
        recommend_official_mbr2gpt,
        official_mbr2gpt_guidance,
        bitlocker_status,
        bitlocker_diagnostics: None,
        winre,
        blockers,
        warnings,
        shrink_blockers,
        conservative_shrinkable_bytes,
        elevated_dry_run_executed: false,
        dry_run_receipt: None,
        helper_available,
        helper_status_note,
        user_session_occupied_letters: Vec::new(),
        checked_at_ms: current_unix_ms(),
    }
}

/// Validates and builds a sealed `ResumePartitionShift` draft from a verified `.rslim-shiftjournal`.
pub fn build_resume_draft_from_verified_journal(
    journal_bytes: &[u8],
    journal_path: &str,
    expected_journal_sha256: Option<&str>,
    target_disk_number: u32,
    expected_fingerprint: DiskFingerprint,
    rollback_scope: RollbackScope,
    require_virtual_disk_only: bool,
) -> Result<DiskOpPlan, String> {
    let verified = decode_and_verify_shift_journal(journal_bytes)
        .map_err(|e| format!("JOURNAL_INVALID: {e}"))?;
    if let Some(expected) = expected_journal_sha256 {
        let norm = expected.trim().to_ascii_lowercase();
        if !constant_time_eq(verified.journal_sha256.as_bytes(), norm.as_bytes()) {
            return Err("JOURNAL_HASH_MISMATCH: 续传日志 SHA-256 与用户确认值不一致".to_string());
        }
    }
    if matches!(verified.record.phase, ShiftJournalPhase::Completed) {
        return Err("JOURNAL_ALREADY_COMPLETED: 该续传日志已处于完成态，无需再次续传".to_string());
    }
    if verified.record.target_disk_number != target_disk_number {
        return Err(format!(
            "TARGET_DISK_MISMATCH: 续传日志记录磁盘 {} 与请求目标磁盘 {} 不一致",
            verified.record.target_disk_number, target_disk_number
        ));
    }
    validate_safe_artifact_file_path(&verified.record.backup_path, SNAPSHOT_EXTENSION, true)?;

    let raw_op_id = format!("resume-{}", verified.record.op_id);
    let op_id = raw_op_id.chars().take(MAX_OP_ID_LEN).collect::<String>();
    let draft = DiskOpPlanDraft {
        op_id,
        target_disk_number,
        expected_fingerprint,
        operation: DiskOpKind::ResumePartitionShift {
            journal_path: journal_path.to_string(),
            expected_journal_sha256: Some(verified.journal_sha256),
            backup_path: verified.record.backup_path.clone(),
        },
        backup_path: Some(verified.record.backup_path),
        expected_snapshot_sha256: Some(verified.record.snapshot_sha256),
        rollback_scope,
        require_virtual_disk_only,
    };
    DiskOpPlan::seal(draft).map_err(|e| format!("PLAN_SEAL_FAILED: {e}"))
}

/// Validates and builds a sealed `RestoreMetadataSnapshot` draft from a verified `.rslim-diskbak`.
pub fn build_restore_draft_from_verified_snapshot(
    snapshot_bytes: &[u8],
    backup_path: &str,
    expected_snapshot_sha256: Option<&str>,
    target_disk_number: u32,
    expected_fingerprint: DiskFingerprint,
    require_virtual_disk_only: bool,
) -> Result<DiskOpPlan, String> {
    let verified = decode_and_verify_snapshot(snapshot_bytes)
        .map_err(|e| format!("SNAPSHOT_INVALID: {e}"))?;
    if let Some(expected) = expected_snapshot_sha256 {
        let norm = expected.trim().to_ascii_lowercase();
        if !constant_time_eq(verified.file_sha256.as_bytes(), norm.as_bytes()) {
            return Err("SNAPSHOT_HASH_MISMATCH: 快照文件 SHA-256 与用户确认值不一致".to_string());
        }
    }
    if verified.manifest.target_disk_number != target_disk_number {
        return Err(format!(
            "TARGET_DISK_MISMATCH: 快照记录磁盘 {} 与请求目标磁盘 {} 不一致",
            verified.manifest.target_disk_number, target_disk_number
        ));
    }

    let raw_op_id = format!("restore-{}", verified.manifest.op_id);
    let op_id = raw_op_id.chars().take(MAX_OP_ID_LEN).collect::<String>();
    let draft = DiskOpPlanDraft {
        op_id,
        target_disk_number,
        expected_fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(backup_path.to_string()),
        expected_snapshot_sha256: Some(verified.file_sha256),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only,
    };
    DiskOpPlan::seal(draft).map_err(|e| format!("PLAN_SEAL_FAILED: {e}"))
}

#[cfg(windows)]
fn acquire_diskops_lease(
    gate: &DiskTaskGate,
    target_disk_number: u32,
    detail: impl Into<String>,
) -> Result<DiskTaskGuard, String> {
    gate.try_acquire(
        diskops_lock_keys(target_disk_number),
        DiskTaskKind::DiskOpsHelper,
        detail,
    )
    .map_err(|conflict| format!("{ERR_DISK_TASK_GATE_BUSY}: {conflict}"))
}

/// Builds a strictly read-only elevated `VerifyPlanDryRun` plan preserving the target
/// operation's `rollback_scope` so system-disk online resize / `C <- D` preflight is not
/// misclassified as `WholeDiskTableChange`.
pub fn build_elevated_dry_run_plan(sealed: &DiskOpPlan) -> Result<DiskOpPlan, String> {
    let dry_op_id = format!("dry-{}", sealed.op_id)
        .chars()
        .take(MAX_OP_ID_LEN)
        .collect::<String>();
    let dry_scope = if sealed.operation.is_partition_style_convert()
        || matches!(
            sealed.operation,
            DiskOpKind::RestoreMetadataSnapshot | DiskOpKind::CreateMetadataSnapshot
        )
    {
        RollbackScope::WholeDiskTableChange
    } else {
        sealed.rollback_scope
    };
    let dry_draft = DiskOpPlanDraft {
        op_id: dry_op_id,
        target_disk_number: sealed.target_disk_number,
        expected_fingerprint: sealed.expected_fingerprint.clone(),
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: dry_scope,
        require_virtual_disk_only: sealed.require_virtual_disk_only,
    };
    DiskOpPlan::seal(dry_draft).map_err(|e| format!("PLAN_SEAL_FAILED: {e}"))
}

#[cfg(windows)]
fn emit_streaming_plan_with_lease(
    lease: DiskTaskGuard,
    plan: &DiskOpPlan,
    app: &tauri::AppHandle,
    request_id: &str,
    cancel_registry: &ActiveDiskOpCancelRegistry,
) -> Result<DiskOpReceipt, String> {
    let mut emit_disconnected = false;
    let mut throttler = ProgressEventThrottler::new(PROGRESS_THROTTLE_MIN_INTERVAL_MS);
    let started_at = std::time::Instant::now();
    let req_id = request_id.to_string();
    execute_sealed_plan_streaming_with_lease(
        lease,
        plan,
        None,
        Some(cancel_registry),
        move |progress| {
            if emit_disconnected {
                return;
            }
            let now_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !throttler.should_emit(&progress, now_ms) {
                return;
            }
            let evt = make_progress_event(&req_id, progress);
            if app.emit(DISKOPS_PROGRESS_EVENT, evt).is_err() {
                // Window closed or listener gone: stop forwarding events without disturbing lease/helper.
                emit_disconnected = true;
            }
        },
    )
}

#[cfg(windows)]
fn default_recovery_dir(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    let app_data = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("无法解析应用数据目录：{e}"))?;
    Ok(app_data.join(DEFAULT_RECOVERY_SUBDIR))
}

#[cfg(windows)]
fn collect_local_preflight_snapshot(
    physical_index: u32,
    plan: &DiskOpPlan,
) -> Option<LocalDiskPreflightSnapshot> {
    let snap = crate::disk_smart::win_ioctl::collect_physical_disk_audit_snapshot(physical_index).ok()?;
    let backup_path = plan
        .operation
        .embedded_backup_path()
        .or(plan.backup_path.as_deref());
    let backup_physical_disks = backup_path.and_then(|raw| {
        let disks = crate::disk_smart::win_ioctl::resolve_physical_disks_for_mount_path(Path::new(raw));
        (!disks.is_empty()).then_some(disks)
    });
    let fingerprint = snap.hardware_fingerprint.as_ref().map(fingerprint_from_stage1);
    Some(LocalDiskPreflightSnapshot {
        physical_index: snap.physical_index,
        disk_model: snap.disk_model,
        disk_length_bytes: snap.disk_length_bytes,
        logical_sector_size: snap.logical_sector_size,
        physical_sector_size: snap.physical_sector_size,
        layout: snap.layout,
        raw_layout: snap.raw_layout,
        partition_free_bytes: snap.partition_free_bytes,
        requires_elevation: snap.requires_elevation,
        fingerprint,
        backup_physical_disks,
    })
}

#[cfg(windows)]
fn resolve_live_disk_match_target(physical_index: u32) -> Option<LiveDiskMatchTarget> {
    let snap = crate::disk_smart::win_ioctl::collect_physical_disk_audit_snapshot(physical_index).ok()?;
    let logical_sector_size = snap.logical_sector_size?;
    let fp = snap.hardware_fingerprint.as_ref().map(fingerprint_from_stage1)?;
    let exact_disk_length_bytes = fp.disk_length_bytes;
    let partition_style = match snap.layout.table_style {
        PartitionTableStyle::Gpt => PartitionStyle::Gpt,
        PartitionTableStyle::Mbr => PartitionStyle::Mbr,
        PartitionTableStyle::Raw => PartitionStyle::Raw,
        PartitionTableStyle::Unknown => PartitionStyle::Unknown,
    };
    let serial_number = fp.serial_number.clone();
    let is_virtual_disk = snap.layout.disk_attributes.is_virtual_disk;
    let is_hybrid_or_corrupt = snap.layout.is_hybrid_mbr
        || matches!(partition_style, PartitionStyle::Raw | PartitionStyle::Unknown);
    let is_system_disk = is_system_disk_layout(&snap.layout);
    let live_all_partition_spans = snap
        .layout
        .partitions
        .iter()
        .filter(|p| {
            p.starting_offset > 0
                && p.size_bytes > 0
                && !matches!(p.mbr_type, Some(0x05 | 0x0F | 0x85))
        })
        .map(|p| (p.starting_offset, p.size_bytes))
        .collect();
    let live_online_partitions = snap
        .layout
        .partitions
        .iter()
        .filter(|p| {
            p.starting_offset > 0
                && p.size_bytes > 0
                && p.filesystem
                    .as_deref()
                    .is_some_and(|fs| !fs.trim().is_empty())
        })
        .map(|p| LiveOnlinePartitionSpan {
            partition_number: Some(p.partition_number),
            starting_offset: p.starting_offset,
            effective_length: p.size_bytes,
            filesystem: p.filesystem.clone(),
        })
        .collect();
    Some(LiveDiskMatchTarget {
        physical_index,
        disk_length_bytes: exact_disk_length_bytes,
        logical_sector_size,
        partition_style,
        serial_number,
        is_virtual_disk,
        fingerprint: Some(fp),
        is_hybrid_or_corrupt,
        live_online_partitions,
        is_system_disk,
        live_all_partition_spans,
    })
}

/// Merges an elevated `VerifyPlanDryRun` receipt into a local preflight report.
/// Once the authoritative BitLocker probe resolves to any non-`Unknown` status, prunes the
/// stale `BITLOCKER_UNKNOWN` warning produced during non-elevated local preflight.
pub fn apply_elevated_dry_run_receipt(
    report: &mut DiskOpsPreflightReport,
    receipt: DiskOpReceipt,
) {
    report.elevated_dry_run_executed = true;
    report.bitlocker_status = receipt.bitlocker_status;
    report.bitlocker_diagnostics = receipt.diagnostics.as_ref().map(|d| d.bitlocker.clone());
    if report.bitlocker_status != HelperBitLockerStatus::Unknown {
        report
            .warnings
            .retain(|w| w.code != WARN_CODE_BITLOCKER_UNKNOWN);
    }
    if !receipt.ok {
        report.blockers.push(DiskOpsPreflightIssue {
            code: receipt
                .error_code
                .clone()
                .unwrap_or_else(|| "DRY_RUN_BLOCKED".to_string()),
            title: "提权只读预检未通过".to_string(),
            detail: receipt.message.clone(),
            blocking: true,
        });
    }
    report.dry_run_receipt = Some(receipt);
    report.can_proceed = report.blockers.is_empty();
}

/// Appends hard-blocker and strong-warning preflight issues produced by auditing `migrator`
/// journal/ledger state against the target disk's drive letters.
pub fn apply_migrator_audit_to_preflight_issues(
    audit: &crate::disk_ops::DiskOpsMigrationAudit,
    blockers: &mut Vec<DiskOpsPreflightIssue>,
    warnings: &mut Vec<DiskOpsPreflightIssue>,
) {
    if audit.has_incomplete_journal {
        let detail = audit.incomplete_journal_detail.clone().unwrap_or_else(|| {
            "检测到未完成的应用搬家事务，必须先完成搬家崩溃恢复后再执行写盘操作".to_string()
        });
        blockers.push(DiskOpsPreflightIssue {
            code: "MIGRATION_JOURNAL_INCOMPLETE".to_string(),
            title: "存在未完成的软件搬家事务（硬阻断）".to_string(),
            detail,
            blocking: true,
        });
    }
    if !audit.affected_migrations.is_empty() {
        let apps: Vec<&str> = audit
            .affected_migrations
            .iter()
            .map(|item| item.record.app_name.as_str())
            .collect();
        let summaries: Vec<&str> = audit
            .affected_migrations
            .iter()
            .map(|item| item.impact_summary.as_str())
            .collect();
        warnings.push(DiskOpsPreflightIssue {
            code: "MIGRATION_JUNCTION_DEPENDENCIES".to_string(),
            title: format!(
                "检测到 {} 个已搬家软件依赖目标盘符（强提醒）",
                audit.affected_migrations.len()
            ),
            detail: format!("受影响软件：{}。{}", apps.join("、"), summaries.join("；")),
            blocking: false,
        });
    }
    if let Some(ref msg) = audit.ledger_read_warning {
        warnings.push(DiskOpsPreflightIssue {
            code: "MIGRATION_LEDGER_UNREADABLE".to_string(),
            title: "无法完整读取搬家账本 migrations.json".to_string(),
            detail: msg.clone(),
            blocking: false,
        });
    }
}

/// Seals a draft plan, runs read-only local preflight (and optional elevated `VerifyPlanDryRun`),
/// and returns risk level, BitLocker/WinRE status, blockers, and `plan_sha256`.
#[tauri::command]
pub async fn diskops_preflight_plan(
    request: DiskOpsPreflightRequest,
    app: tauri::AppHandle,
    gate: tauri::State<'_, DiskTaskGate>,
    part_search: tauri::State<'_, crate::recovery::part_search::PartSearchSessionManager>,
) -> Result<DiskOpsPreflightReport, String> {
    #[cfg(not(windows))]
    {
        let _ = (request, app, gate, part_search);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 底层写盘预检"
        ))
    }
    #[cfg(windows)]
    {
        let sealed = DiskOpPlan::seal(request.draft).map_err(|e| format!("PLAN_SEAL_FAILED: {e}"))?;
        let app_data_dir = app.path().app_data_dir().ok();
        let part_search_session = part_search.get_session(sealed.target_disk_number);
        let lease = acquire_diskops_lease(
            gate.inner(),
            sealed.target_disk_number,
            format!("Preflight PhysicalDrive{}", sealed.target_disk_number),
        )?;
        let run_dry_run = request.run_elevated_dry_run;
        let inspect_drive = request.inspect_drive_letter;

        tauri::async_runtime::spawn_blocking(move || {
            let live = collect_local_preflight_snapshot(sealed.target_disk_number, &sealed);
            let fallback_backup_disks = if live
                .as_ref()
                .is_none_or(|snap| snap.backup_physical_disks.is_none())
            {
                sealed
                    .operation
                    .embedded_backup_path()
                    .or(sealed.backup_path.as_deref())
                    .and_then(|raw| {
                        let disks =
                            crate::disk_smart::win_ioctl::resolve_physical_disks_for_mount_path(
                                Path::new(raw),
                            );
                        (!disks.is_empty()).then_some(disks)
                    })
            } else {
                None
            };
            let (effective_live, handoff_blocker) =
                match resolve_preflight_snapshot_with_part_search_handoff(
                    &sealed,
                    live,
                    part_search_session.as_ref(),
                    fallback_backup_disks,
                ) {
                    Ok(resolved) => (resolved, None),
                    Err(issue) => (None, Some(issue)),
                };
            let helper_res = resolve_diskops_helper_path(None);
            let shrink_report = inspect_drive.as_deref().and_then(|drv| {
                let trimmed = drv.trim();
                (!trimmed.is_empty()).then(|| {
                    crate::disk_smart::shrink_inspector::inspect_volume_shrink_blockers_sync(trimmed)
                })
            }).and_then(Result::ok);

            let mut report = evaluate_local_preflight(
                &sealed,
                effective_live.as_ref(),
                helper_res.as_deref().map_err(String::as_str),
                shrink_report.as_ref(),
            );
            if let Some(ref issue) = handoff_blocker {
                report.blockers.push(issue.clone());
                report.can_proceed = false;
            }

            let user_occupied = collect_user_session_occupied_letters();
            report.user_session_occupied_letters = user_occupied.clone();
            if let Some(stale_issue) =
                check_draft_user_session_occupied_letters(&sealed.operation, &user_occupied)
            {
                report.blockers.push(stale_issue);
                report.can_proceed = report.blockers.is_empty();
            }
            let requested_new_letter = match &sealed.operation {
                DiskOpKind::ChangeDriveLetter { new_drive_letter, .. } => new_drive_letter.as_deref(),
                DiskOpKind::SetPartitionHidden {
                    hidden: false,
                    assign_drive_letter_on_unhide,
                    ..
                } => assign_drive_letter_on_unhide.as_deref(),
                DiskOpKind::CreatePartition { drive_letter, .. } => drive_letter.as_deref(),
                _ => None,
            };
            if let Some(new_ltr) = requested_new_letter {
                if let Err(err) = validate_assignable_drive_letter(new_ltr, &user_occupied, &[]) {
                    report.blockers.push(DiskOpsPreflightIssue {
                        code: "DRIVE_LETTER_CONFLICT".to_string(),
                        title: "目标盘符与当前用户会话冲突或不可分配".to_string(),
                        detail: err,
                        blocking: true,
                    });
                    report.can_proceed = report.blockers.is_empty();
                }
            }

            if let Some(dir) = app_data_dir.as_deref() {
                let letters_vec =
                    collect_migrator_audit_drive_letters(&sealed, effective_live.as_ref());
                let audit = crate::disk_ops::audit_migrator_state_for_drives(
                    dir,
                    &letters_vec,
                    Some(sealed.target_disk_number),
                );
                apply_migrator_audit_to_preflight_issues(
                    &audit,
                    &mut report.blockers,
                    &mut report.warnings,
                );
                report.can_proceed = report.blockers.is_empty();
            }

            let mut dry_run_lease = Some(lease);
            if handoff_blocker.is_none()
                && run_dry_run
                && helper_res.is_ok()
                && !should_skip_elevated_dry_run(&sealed.operation)
            {
                if let Ok(dry_plan) = build_elevated_dry_run_plan(&sealed) {
                    report.elevated_dry_run_executed = true;
                    if let Some(exec_lease) = dry_run_lease.take() {
                        match execute_sealed_plan_streaming_with_lease(
                            exec_lease,
                            &dry_plan,
                            None,
                            None,
                            |_| {},
                        ) {
                            Ok(receipt) => {
                                apply_elevated_dry_run_receipt(&mut report, receipt);
                            }
                            Err(err) => {
                                report.blockers.push(DiskOpsPreflightIssue {
                                    code: "DRY_RUN_FAILED".to_string(),
                                    title: "提权只读 DryRun 执行失败".to_string(),
                                    detail: err,
                                    blocking: true,
                                });
                                report.can_proceed = report.blockers.is_empty();
                            }
                        }
                    }
                }
            }
            drop(dry_run_lease);
            Ok(report)
        })
        .await
        .map_err(|e| format!("写盘预检任务异常终止：{e}"))?
    }
}

/// Executes a user-confirmed sealed DiskOps plan under `DiskTaskGate`, streaming
/// `diskops://progress` events and returning the verified terminal `DiskOpReceipt`.
#[tauri::command]
pub async fn diskops_execute_plan_streaming(
    request: DiskOpsExecuteRequest,
    app: tauri::AppHandle,
    gate: tauri::State<'_, DiskTaskGate>,
    cancel_registry: tauri::State<'_, ActiveDiskOpCancelRegistry>,
) -> Result<DiskOpReceipt, String> {
    #[cfg(not(windows))]
    {
        let _ = (request, app, gate, cancel_registry);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 底层写盘执行"
        ))
    }
    #[cfg(windows)]
    {
        let request_id = validate_request_id(&request.request_id)?;
        let sealed = DiskOpPlan::seal(request.draft).map_err(|e| format!("PLAN_SEAL_FAILED: {e}"))?;
        let expected_hash = request.expected_plan_sha256.trim().to_ascii_lowercase();
        if !constant_time_eq(sealed.plan_sha256.as_bytes(), expected_hash.as_bytes()) {
            return Err("PLAN_HASH_MISMATCH: 计划参数与预检确认的 planSha256 不一致，请重新预检".to_string());
        }
        if request.confirmed_disk_number != sealed.target_disk_number {
            return Err(format!(
                "CONFIRMATION_MISMATCH: 二次确认磁盘号（{}）与目标磁盘（{}）不一致",
                request.confirmed_disk_number, sealed.target_disk_number
            ));
        }
        validate_plan_paths(&sealed)?;
        let lease = acquire_diskops_lease(
            gate.inner(),
            sealed.target_disk_number,
            format!("Execute PhysicalDrive{} ({})", sealed.target_disk_number, sealed.op_id),
        )?;
        let cancel_reg = cancel_registry.inner().clone();

        tauri::async_runtime::spawn_blocking(move || {
            emit_streaming_plan_with_lease(lease, &sealed, &app, &request_id, &cancel_reg)
        })
        .await
        .map_err(|e| format!("写盘执行任务异常终止：{e}"))?
    }
}

/// Signals the out-of-band cooperative cancellation event for an active DiskOps plan (`op_id`).
/// Returns `Ok(true)` if an active operation matched and was signaled, or `Ok(false)` otherwise.
#[tauri::command]
pub fn diskops_cancel_active_plan(
    state: tauri::State<'_, ActiveDiskOpCancelRegistry>,
    op_id: String,
) -> Result<bool, String> {
    #[cfg(not(windows))]
    {
        let _ = (state, op_id);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持取消 Windows 底层写盘任务"
        ))
    }
    #[cfg(windows)]
    {
        let trimmed = op_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        state.cancel(trimmed)
    }
}

/// Flat-scans a safe local directory (default `<AppData>/diskops-recovery`) for
/// `.rslim-diskbak` snapshots and `.rslim-shiftjournal` crash-resume journals.
#[tauri::command]
pub async fn diskops_scan_recovery_artifacts(
    request: ScanRecoveryArtifactsRequest,
    app: tauri::AppHandle,
    gate: tauri::State<'_, DiskTaskGate>,
) -> Result<RecoveryArtifactsScanResult, String> {
    #[cfg(not(windows))]
    {
        let _ = (request, app, gate);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持扫描 Windows 磁盘灾备制品"
        ))
    }
    #[cfg(windows)]
    {
        let default_dir = default_recovery_dir(&app)?;
        let scan_dir = match request.directory.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => validate_safe_directory_path(raw)?,
            _ => validate_safe_directory_path(&default_dir.to_string_lossy())?,
        };
        let lease = gate
            .try_acquire(
                [key_for_diskops_global()],
                DiskTaskKind::DiskOpsHelper,
                "ScanRecoveryArtifacts",
            )
            .map_err(|conflict| format!("{ERR_DISK_TASK_GATE_BUSY}: {conflict}"))?;
        let filter = request.target_disk_number;

        tauri::async_runtime::spawn_blocking(move || {
            let mut cache: std::collections::HashMap<u32, Option<LiveDiskMatchTarget>> =
                std::collections::HashMap::new();
            let res = scan_recovery_artifacts_in_dir(&scan_dir, &default_dir, filter, |disk| {
                cache
                    .entry(disk)
                    .or_insert_with(|| resolve_live_disk_match_target(disk))
                    .clone()
            });
            drop(lease);
            res
        })
        .await
        .map_err(|e| format!("扫描灾备制品任务异常终止：{e}"))?
    }
}

/// Resumes a half-shifted partition from a verified `.rslim-shiftjournal` under `DiskTaskGate`.
#[tauri::command]
pub async fn diskops_resume_shift_journal(
    request: ResumeShiftJournalRequest,
    app: tauri::AppHandle,
    gate: tauri::State<'_, DiskTaskGate>,
    cancel_registry: tauri::State<'_, ActiveDiskOpCancelRegistry>,
) -> Result<DiskOpReceipt, String> {
    #[cfg(not(windows))]
    {
        let _ = (request, app, gate, cancel_registry);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 分区平移断点续传"
        ))
    }
    #[cfg(windows)]
    {
        let request_id = validate_request_id(&request.request_id)?;
        if request.confirmed_disk_number != request.target_disk_number {
            return Err("CONFIRMATION_MISMATCH: 二次确认磁盘号与目标磁盘不一致".to_string());
        }
        let journal_path = validate_safe_artifact_file_path(
            &request.journal_path,
            SHIFT_JOURNAL_EXTENSION,
            true,
        )?;
        let lease = acquire_diskops_lease(
            gate.inner(),
            request.target_disk_number,
            format!("ResumeShiftJournal PhysicalDrive{}", request.target_disk_number),
        )?;
        let cancel_reg = cancel_registry.inner().clone();

        tauri::async_runtime::spawn_blocking(move || {
            let (bytes, _, _) = read_artifact_bytes_bounded(&journal_path, MAX_SHIFT_JOURNAL_BYTES)
                .map_err(|e| format!("JOURNAL_READ_FAILED: 读取续传日志失败：{e}"))?;
            let plan = build_resume_draft_from_verified_journal(
                &bytes,
                &journal_path.to_string_lossy(),
                request.expected_journal_sha256.as_deref(),
                request.target_disk_number,
                request.expected_fingerprint,
                request.rollback_scope,
                request.require_virtual_disk_only,
            )?;
            emit_streaming_plan_with_lease(lease, &plan, &app, &request_id, &cancel_reg)
        })
        .await
        .map_err(|e| format!("断点续传任务异常终止：{e}"))?
    }
}

/// Restores a verified `.rslim-diskbak` raw-sector snapshot under `DiskTaskGate`.
#[tauri::command]
pub async fn diskops_restore_disk_snapshot(
    request: RestoreDiskSnapshotRequest,
    app: tauri::AppHandle,
    gate: tauri::State<'_, DiskTaskGate>,
    cancel_registry: tauri::State<'_, ActiveDiskOpCancelRegistry>,
) -> Result<DiskOpReceipt, String> {
    #[cfg(not(windows))]
    {
        let _ = (request, app, gate, cancel_registry);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 磁盘元数据快照恢复"
        ))
    }
    #[cfg(windows)]
    {
        let request_id = validate_request_id(&request.request_id)?;
        if request.confirmed_disk_number != request.target_disk_number {
            return Err("CONFIRMATION_MISMATCH: 二次确认磁盘号与目标磁盘不一致".to_string());
        }
        let backup_path = validate_safe_artifact_file_path(
            &request.backup_path,
            SNAPSHOT_EXTENSION,
            true,
        )?;
        let lease = acquire_diskops_lease(
            gate.inner(),
            request.target_disk_number,
            format!("RestoreSnapshot PhysicalDrive{}", request.target_disk_number),
        )?;
        let cancel_reg = cancel_registry.inner().clone();

        tauri::async_runtime::spawn_blocking(move || {
            let (bytes, _, _) = read_artifact_bytes_bounded(&backup_path, MAX_SNAPSHOT_TOTAL_BYTES)
                .map_err(|e| format!("SNAPSHOT_READ_FAILED: 读取快照文件失败：{e}"))?;
            let verified = decode_and_verify_snapshot(&bytes)
                .map_err(|e| format!("SNAPSHOT_INVALID: {e}"))?;
            if let Some(live) = resolve_live_disk_match_target(request.target_disk_number) {
                if verified.manifest.source_operation
                    == Some(SnapshotSourceOp::RebuildPartitionTable)
                {
                    if live.is_system_disk {
                        return Err(
                            "SNAPSHOT_RESTORE_SYSTEM_DISK_FORBIDDEN: 系统盘禁止撤销 RebuildPartitionTable 快照恢复"
                                .to_string(),
                        );
                    }
                    if !live.is_hybrid_or_corrupt
                        && !matches!(
                            live.partition_style,
                            PartitionStyle::Raw | PartitionStyle::Unknown
                        )
                    {
                        check_rebuild_snapshot_restore_eligibility(
                            &verified.manifest,
                            live.is_system_disk,
                            &live.live_all_partition_spans,
                        )
                        .map_err(|e| format!("SNAPSHOT_RESTORE_CONFLICT: {e}"))?;
                    }
                } else {
                    if verified.manifest.source_operation == Some(SnapshotSourceOp::DeletePartition)
                        && live.is_system_disk
                    {
                        return Err(
                            "SNAPSHOT_RESTORE_SYSTEM_DISK_FORBIDDEN: 系统盘产生的 DeletePartition 快照禁止原地整表恢复（仅限取证参考）"
                                .to_string(),
                        );
                    }
                    if verified.manifest.source_operation == Some(SnapshotSourceOp::DeletePartition)
                        && !live.is_hybrid_or_corrupt
                        && !matches!(
                            live.partition_style,
                            PartitionStyle::Raw | PartitionStyle::Unknown
                        )
                    {
                        let live_matches_exact = live
                            .fingerprint
                            .as_ref()
                            .is_some_and(|fp| verified.manifest.fingerprint.verify_against(fp).is_ok());
                        check_delete_partition_snapshot_restore_eligibility(
                            &verified,
                            &live.live_all_partition_spans,
                            live_matches_exact,
                        )
                        .map_err(|e| format!("SNAPSHOT_RESTORE_CONFLICT: {e}"))?;
                    }
                    check_snapshot_restore_against_live_partitions(
                        &verified,
                        live.partition_style,
                        live.is_hybrid_or_corrupt,
                        &live.live_online_partitions,
                    )
                    .map_err(|conflict| format!("SNAPSHOT_RESTORE_CONFLICT: {conflict}"))?;
                }
            }
            let plan = build_restore_draft_from_verified_snapshot(
                &bytes,
                &backup_path.to_string_lossy(),
                request.expected_snapshot_sha256.as_deref(),
                request.target_disk_number,
                request.expected_fingerprint,
                request.require_virtual_disk_only,
            )?;
            emit_streaming_plan_with_lease(lease, &plan, &app, &request_id, &cancel_reg)
        })
        .await
        .map_err(|e| format!("快照恢复任务异常终止：{e}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_smart::partition::{
        AlignmentStatus, DiskAttributesInfo, MountedVolumeInfo, PartitionLayoutStatus,
    };
    use diskops_proto::snapshot::{build_and_encode_snapshot, SegmentKind, SnapshotBuildInput};
    use diskops_proto::{
        encode_shift_journal, PartitionLocator, ShiftJournalRecord, SHIFT_JOURNAL_FORMAT_VERSION,
    };
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn sample_fp() -> DiskFingerprint {
        DiskFingerprint {
            serial_number: Some("SN-123".to_string()),
            disk_length_bytes: 200 * 1024 * 1024,
            partition_style: PartitionStyle::Mbr,
            disk_id: Some("0xAABBCCDD".to_string()),
            raw_layout_sha256: "b".repeat(64),
        }
    }

    fn sample_layout(
        style: PartitionTableStyle,
        partitions: Vec<DiskPartitionEntry>,
        volumes: Vec<MountedVolumeInfo>,
    ) -> DiskPartitionLayout {
        DiskPartitionLayout {
            status: PartitionLayoutStatus::Available,
            table_style: style,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            alignment_unit_bytes: 4096,
            status_note: None,
            partitions,
            volumes,
            is_hybrid_mbr: false,
            is_ldm_dynamic: false,
            has_spanned_volume: false,
            disk_attributes: DiskAttributesInfo::default(),
            hardware_fingerprint: None,
            usable_start_bytes: None,
            usable_end_bytes: None,
        }
    }

    fn sample_part(
        num: u32,
        start: u64,
        len: u64,
        type_label: &str,
        drive: Option<&str>,
        mbr_type: Option<u8>,
        bl: BitLockerStatus,
    ) -> DiskPartitionEntry {
        DiskPartitionEntry {
            partition_number: num,
            starting_offset: start,
            size_bytes: len,
            type_label: type_label.to_string(),
            drive_letter: drive.map(ToString::to_string),
            volume_label: None,
            filesystem: Some("NTFS".to_string()),
            alignment_status: AlignmentStatus::Aligned,
            alignment_unit_bytes: 4096,
            dirty_bit: DirtyBitStatus::Clean,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: None,
            mount_points: Vec::new(),
            is_spanned: false,
            bitlocker_status: bl,
            is_ldm_dynamic: false,
            mbr_type,
            mbr_boot_indicator: drive == Some("C:"),
            gpt_type_guid: None,
            gpt_attributes: 0,
        }
    }

    #[test]
    fn request_id_validation_and_dto_serialization_round_trip() {
        assert!(validate_request_id("req-2026_01").is_ok());
        assert!(validate_request_id("").is_err());
        assert!(validate_request_id("bad id with spaces").is_err());
        assert!(validate_request_id(&"a".repeat(MAX_OP_ID_LEN + 1)).is_err());

        let evt = make_progress_event(
            "req-1",
            DiskOpProgress {
                op_id: "op-1".to_string(),
                stage: "shifting".to_string(),
                percent: 150.0,
                processed_bytes: 4096,
                total_bytes: 8192,
                moved_clusters: 1,
                moved_chunks: None,
                message: "moving".to_string(),
                heartbeat_seq: 7,
                is_heartbeat_only: false,
            },
        );
        assert_eq!(evt.percent, 100.0);
        let json = serde_json::to_string(&evt).expect("serialize event");
        assert!(json.contains("\"requestId\":\"req-1\""));
        assert!(json.contains("\"heartbeatSeq\":7"));
        assert!(json.contains("\"isHeartbeatOnly\":false"));
    }

    #[test]
    fn preflight_blocks_system_disk_mbr2gpt_and_points_to_official_tool() {
        let draft = DiskOpPlanDraft {
            op_id: "convert-sys-01".to_string(),
            target_disk_number: 0,
            expected_fingerprint: sample_fp(),
            operation: DiskOpKind::ConvertMbrToGpt {
                backup_path: r"E:\bak\disk0.rslim-diskbak".to_string(),
            },
            backup_path: Some(r"E:\bak\disk0.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: false,
        };
        let plan = DiskOpPlan::seal(draft).expect("seal");
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 0,
            disk_model: "System SSD".to_string(),
            disk_length_bytes: 200 * 1024 * 1024,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Mbr,
                vec![sample_part(
                    1,
                    1024 * 1024,
                    100 * 1024 * 1024,
                    "Basic Data",
                    Some("C:"),
                    Some(0x07),
                    BitLockerStatus::NotEncrypted,
                )],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(sample_fp()),
            backup_physical_disks: Some(vec![1]),
        };

        let report = evaluate_local_preflight(&plan, Some(&snap), Ok(Path::new("helper.exe")), None);
        assert!(report.is_system_disk);
        assert!(report.recommend_official_mbr2gpt);
        assert!(!report.can_proceed);
        assert!(!report.official_mbr2gpt_guidance.is_empty());
        assert!(report
            .blockers
            .iter()
            .any(|b| b.code == "SYSTEM_DISK_USE_MBR2GPT"));
    }

    #[test]
    fn preflight_detects_omitted_sandwiched_winre_and_unlocked_bitlocker() {
        let draft = DiskOpPlanDraft {
            op_id: "reclaim-01".to_string(),
            target_disk_number: 2,
            expected_fingerprint: sample_fp(),
            operation: DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: 1,
                    expected_starting_offset: 1024 * 1024,
                    expected_partition_length: 40 * 1024 * 1024,
                },
                right_partition: PartitionLocator {
                    partition_number: 3,
                    expected_starting_offset: 60 * 1024 * 1024,
                    expected_partition_length: 80 * 1024 * 1024,
                },
                transfer_bytes: 16 * 1024 * 1024,
                sandwiched_winre_partition: None,
                backup_path: r"E:\bak\d2.rslim-diskbak".to_string(),
                journal_path: r"E:\bak\d2.rslim-shiftjournal".to_string(),
                winre_journal_path: None,
            },
            backup_path: Some(r"E:\bak\d2.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        };
        let plan = DiskOpPlan::seal(draft).expect("seal");
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 2,
            disk_model: "Virtual Disk".to_string(),
            disk_length_bytes: 200 * 1024 * 1024,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Mbr,
                vec![
                    sample_part(
                        1,
                        1024 * 1024,
                        40 * 1024 * 1024,
                        "Basic Data",
                        Some("F:"),
                        Some(0x07),
                        BitLockerStatus::Unlocked,
                    ),
                    sample_part(
                        2,
                        42 * 1024 * 1024,
                        10 * 1024 * 1024,
                        "Windows Recovery Environment",
                        None,
                        Some(0x27),
                        BitLockerStatus::NotEncrypted,
                    ),
                    sample_part(
                        3,
                        60 * 1024 * 1024,
                        80 * 1024 * 1024,
                        "Basic Data",
                        Some("G:"),
                        Some(0x07),
                        BitLockerStatus::NotEncrypted,
                    ),
                ],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(sample_fp()),
            backup_physical_disks: Some(vec![1]),
        };

        let report = evaluate_local_preflight(&plan, Some(&snap), Ok(Path::new("helper.exe")), None);
        assert!(!report.can_proceed);
        assert!(report.winre.sandwiched);
        assert_eq!(report.bitlocker_status, HelperBitLockerStatus::EncryptedOrUnlocked);
        assert!(report
            .blockers
            .iter()
            .any(|b| b.code == "SANDWICHED_WINRE_OMITTED"));
        assert!(report
            .blockers
            .iter()
            .any(|b| b.code == "BITLOCKER_ENCRYPTED"));
    }

    #[test]
    fn resume_and_restore_builders_reject_completed_or_mismatched_artifacts() {
        let tmp = TempDir::new().expect("tempdir");
        let fp = DiskFingerprint {
            serial_number: Some("VHD-9".to_string()),
            disk_length_bytes: 128 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "c".repeat(64),
        };
        let (snap_bytes, snap) = build_and_encode_snapshot(SnapshotBuildInput {
            created_at_unix_ms: 100,
            op_id: "s1".to_string(),
            target_disk_number: 4,
            disk_length_bytes: 128 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Gpt,
            fingerprint: fp.clone(),
            is_virtual_disk: true,
            partition_offsets: vec![1024 * 1024],
            source_operation: None,
            partition_geometries: Vec::new(),
            expected_post_op_partitions: None,
            raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
        })
        .expect("snap");
        let snap_path = tmp.path().join("s1.rslim-diskbak");
        std::fs::write(&snap_path, &snap_bytes).expect("write snap");

        let ok_restore = build_restore_draft_from_verified_snapshot(
            &snap_bytes,
            &snap_path.to_string_lossy(),
            Some(&snap.file_sha256),
            4,
            fp.clone(),
            true,
        );
        assert!(ok_restore.is_ok());

        let bad_disk = build_restore_draft_from_verified_snapshot(
            &snap_bytes,
            &snap_path.to_string_lossy(),
            Some(&snap.file_sha256),
            9,
            fp.clone(),
            true,
        );
        assert!(bad_disk.unwrap_err().contains("TARGET_DISK_MISMATCH"));

        let rec = ShiftJournalRecord {
            format_version: SHIFT_JOURNAL_FORMAT_VERSION,
            created_at_unix_ms: 10,
            updated_at_unix_ms: 20,
            op_id: "sh1".to_string(),
            target_disk_number: 4,
            serial_number: Some("VHD-9".to_string()),
            disk_length_bytes: 128 * 1024 * 1024,
            logical_sector_size: 512,
            partition_style: PartitionStyle::Gpt,
            partition_number: 2,
            old_starting_offset: 16 * 1024 * 1024,
            new_starting_offset: 20 * 1024 * 1024,
            partition_length: 8 * 1024 * 1024,
            shift_distance_bytes: 4 * 1024 * 1024,
            chunk_size_bytes: 4 * 1024 * 1024,
            phase: ShiftJournalPhase::Completed,
            backup_path: snap_path.to_string_lossy().to_string(),
            snapshot_sha256: snap.file_sha256.clone(),
            original_volume_guid_path: None,
            original_drive_letter: None,
            original_mount_points: Vec::new(),
            was_winre_partition: false,
            winre_disabled_by_us: false,
        };
        let (j_bytes, j_hash) = encode_shift_journal(&rec).expect("encode");
        let done_err = build_resume_draft_from_verified_journal(
            &j_bytes,
            &tmp.path().join("sh1.rslim-shiftjournal").to_string_lossy(),
            Some(&j_hash),
            4,
            fp,
            RollbackScope::NonSystemPartitionShift,
            true,
        )
        .unwrap_err();
        assert!(done_err.contains("JOURNAL_ALREADY_COMPLETED"));
    }

    #[test]
    fn preflight_and_seal_accept_4gib_gpt_last_partition_at_last_usable_lba() {
        const DISK_4GIB: u64 = 4_294_967_296;
        const LAST_USABLE_END: u64 = DISK_4GIB - 16_896;
        const MSR_START: u64 = 17_408;
        const MSR_LEN: u64 = 16_759_808;
        const E_START: u64 = 16 * 1024 * 1024;
        const E_LEN: u64 = 1_536 * 1024 * 1024;
        const F_START: u64 = E_START + E_LEN;
        const F_LEN: u64 = LAST_USABLE_END - F_START;
        const MIB: u64 = 1024 * 1024;

        let fp = DiskFingerprint {
            serial_number: Some("VHDX-4G-TEST".to_string()),
            disk_length_bytes: DISK_4GIB,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("aabbccdd-1122-3344-5566-778899aabbcc".to_string()),
            raw_layout_sha256: "d".repeat(64),
        };
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 3,
            disk_model: "Msft Virtual Disk".to_string(),
            disk_length_bytes: DISK_4GIB,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Gpt,
                vec![
                    sample_part(
                        1,
                        MSR_START,
                        MSR_LEN,
                        "MSR",
                        None,
                        None,
                        BitLockerStatus::NotEncrypted,
                    ),
                    sample_part(
                        2,
                        E_START,
                        E_LEN,
                        "Basic Data",
                        Some("E:"),
                        None,
                        BitLockerStatus::NotEncrypted,
                    ),
                    sample_part(
                        3,
                        F_START,
                        F_LEN,
                        "Basic Data",
                        Some("F:"),
                        None,
                        BitLockerStatus::NotEncrypted,
                    ),
                ],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp.clone()),
            backup_physical_disks: Some(vec![1]),
        };

        for delta in [1024 * MIB, 512 * MIB, MIB] {
            let draft = DiskOpPlanDraft {
                op_id: format!("shrink-4g-{delta}"),
                target_disk_number: 3,
                expected_fingerprint: fp.clone(),
                operation: DiskOpKind::OnlineShrinkPartition {
                    partition_number: 3,
                    expected_starting_offset: F_START,
                    expected_partition_length: F_LEN,
                    target_partition_length: F_LEN - delta,
                    max_move_clusters_budget: None,
                    allow_legacy_layout_fallback: false,
                },
                backup_path: Some(r"D:\bak\vhdx3.rslim-diskbak".to_string()),
                expected_snapshot_sha256: None,
                rollback_scope: RollbackScope::OnlinePartitionResize,
                require_virtual_disk_only: true,
            };
            let plan = DiskOpPlan::seal(draft).expect("4GiB last partition must seal cleanly");
            let report =
                evaluate_local_preflight(&plan, Some(&snap), Ok(Path::new("helper.exe")), None);
            assert!(
                report.can_proceed,
                "preflight must pass for shrink delta={delta}; blockers={:?}",
                report.blockers
            );
        }
    }

    #[test]
    fn elevated_dry_run_prunes_bitlocker_unknown_warning_when_resolved_and_keeps_others() {
        let fp = sample_fp();
        let draft = DiskOpPlanDraft {
            op_id: "shrink-bl-prune".to_string(),
            target_disk_number: 2,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::OnlineShrinkPartition {
                partition_number: 1,
                expected_starting_offset: 1024 * 1024,
                expected_partition_length: 100 * 1024 * 1024,
                target_partition_length: 80 * 1024 * 1024,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            backup_path: Some(r"E:\bak\d2.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: true,
        };
        let plan = DiskOpPlan::seal(draft).expect("seal");
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 2,
            disk_model: "Virtual Disk".to_string(),
            disk_length_bytes: fp.disk_length_bytes,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Mbr,
                vec![sample_part(
                    1,
                    1024 * 1024,
                    100 * 1024 * 1024,
                    "Basic Data",
                    Some("F:"),
                    Some(0x07),
                    BitLockerStatus::Unknown,
                )],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp),
            backup_physical_disks: Some(vec![1]),
        };

        // Case 1: No elevated DryRun yet -> BITLOCKER_UNKNOWN + HELPER_NOT_FOUND are both kept.
        let mut report = evaluate_local_preflight(&plan, Some(&snap), Err("missing"), None);
        assert_eq!(report.bitlocker_status, HelperBitLockerStatus::Unknown);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == WARN_CODE_BITLOCKER_UNKNOWN));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == "HELPER_NOT_FOUND"));

        let make_receipt = |status: HelperBitLockerStatus| DiskOpReceipt {
            plan_version: diskops_proto::PLAN_VERSION,
            op_id: "dry-shrink-bl-prune".to_string(),
            plan_sha256: plan.plan_sha256.clone(),
            ok: true,
            stage: "completed".to_string(),
            error_code: None,
            message: "ok".to_string(),
            warnings: Vec::new(),
            bitlocker_status: status,
            snapshot_sha256: None,
            snapshot_matches_live_layout: None,
            restored_segment_count: None,
            verified_virtual_disk: Some(true),
            diagnostics: None,
            resize_result: None,
            shift_result: None,
            convert_result: None,
            crud_result: None,
            rebuild_result: None,
            clone_result: None,
        };

        // Case 2: DryRun still reports Unknown -> warning remains.
        apply_elevated_dry_run_receipt(&mut report, make_receipt(HelperBitLockerStatus::Unknown));
        assert!(report.elevated_dry_run_executed);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == WARN_CODE_BITLOCKER_UNKNOWN));

        // Case 3: DryRun confirms NotEncrypted -> stale BITLOCKER_UNKNOWN removed, other warnings kept.
        apply_elevated_dry_run_receipt(
            &mut report,
            make_receipt(HelperBitLockerStatus::NotEncrypted),
        );
        assert_eq!(report.bitlocker_status, HelperBitLockerStatus::NotEncrypted);
        assert!(report
            .warnings
            .iter()
            .all(|w| w.code != WARN_CODE_BITLOCKER_UNKNOWN));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == "HELPER_NOT_FOUND"));
        assert!(report.can_proceed);
    }

    #[test]
    fn preflight_blocks_missing_serial_on_physical_shift_but_allows_virtual() {
        let fp_no_serial = DiskFingerprint {
            serial_number: None,
            disk_length_bytes: 200 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "d".repeat(64),
        };
        let make_plan = |op_id: &str, require_virtual: bool| {
            DiskOpPlan::seal(DiskOpPlanDraft {
                op_id: op_id.to_string(),
                target_disk_number: 2,
                expected_fingerprint: fp_no_serial.clone(),
                operation: DiskOpKind::OnlineShiftPartitionRight {
                    partition_number: 1,
                    expected_starting_offset: 1024 * 1024,
                    expected_partition_length: 40 * 1024 * 1024,
                    new_starting_offset: 5 * 1024 * 1024,
                    journal_path: r"E:\bak\d2.rslim-shiftjournal".to_string(),
                    backup_path: r"E:\bak\d2.rslim-diskbak".to_string(),
                    allow_inactive_winre: false,
                    fault_inject_abort_after_chunks: None,
                },
                backup_path: Some(r"E:\bak\d2.rslim-diskbak".to_string()),
                expected_snapshot_sha256: None,
                rollback_scope: RollbackScope::NonSystemPartitionShift,
                require_virtual_disk_only: require_virtual,
            })
            .expect("seal")
        };
        let make_snap = |model: &str| LocalDiskPreflightSnapshot {
            physical_index: 2,
            disk_model: model.to_string(),
            disk_length_bytes: 200 * 1024 * 1024,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Gpt,
                vec![sample_part(
                    1,
                    1024 * 1024,
                    40 * 1024 * 1024,
                    "Basic Data",
                    Some("F:"),
                    None,
                    BitLockerStatus::NotEncrypted,
                )],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp_no_serial.clone()),
            backup_physical_disks: Some(vec![1]),
        };

        let phys_plan = make_plan("shift-phys-no-sn", false);
        let phys_report = evaluate_local_preflight(
            &phys_plan,
            Some(&make_snap("USB Generic Bridge Disk")),
            Ok(Path::new("helper.exe")),
            None,
        );
        assert!(!phys_report.can_proceed);
        assert!(phys_report
            .blockers
            .iter()
            .any(|b| b.code == "MISSING_SERIAL_ON_PHYSICAL_DISK"));

        let virt_plan = make_plan("shift-virt-no-sn", true);
        let virt_report = evaluate_local_preflight(
            &virt_plan,
            Some(&make_snap("Msft Virtual Disk")),
            Ok(Path::new("helper.exe")),
            None,
        );
        assert!(virt_report
            .blockers
            .iter()
            .all(|b| b.code != "MISSING_SERIAL_ON_PHYSICAL_DISK"));
    }
    #[test]
    fn build_elevated_dry_run_plan_preserves_scope_and_keeps_convert_whole_disk() {
        let fp = DiskFingerprint {
            serial_number: Some("SYS-DISK-0".to_string()),
            disk_length_bytes: 512 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "e".repeat(64),
        };

        let shrink = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "sys_shrink".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::OnlineShrinkPartition {
                partition_number: 3,
                expected_starting_offset: 1024 * 1024,
                expected_partition_length: 200 * 1024 * 1024,
                target_partition_length: 150 * 1024 * 1024,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            backup_path: Some(r"E:\bak\s.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: false,
        })
        .unwrap();
        let dry_shrink = build_elevated_dry_run_plan(&shrink).expect("dry shrink");
        assert_eq!(dry_shrink.operation, DiskOpKind::VerifyPlanDryRun);
        assert_eq!(dry_shrink.rollback_scope, RollbackScope::OnlinePartitionResize);

        let grow = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "sys_grow".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::OnlineGrowPartition {
                partition_number: 3,
                expected_starting_offset: 1024 * 1024,
                expected_partition_length: 150 * 1024 * 1024,
                target_partition_length: 200 * 1024 * 1024,
            },
            backup_path: Some(r"E:\bak\g.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: false,
        })
        .unwrap();
        let dry_grow = build_elevated_dry_run_plan(&grow).expect("dry grow");
        assert_eq!(dry_grow.rollback_scope, RollbackScope::OnlinePartitionResize);

        let reclaim = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "sys_reclaim".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: diskops_proto::PartitionLocator {
                    partition_number: 3,
                    expected_starting_offset: 1024 * 1024,
                    expected_partition_length: 100 * 1024 * 1024,
                },
                right_partition: diskops_proto::PartitionLocator {
                    partition_number: 4,
                    expected_starting_offset: 101 * 1024 * 1024,
                    expected_partition_length: 100 * 1024 * 1024,
                },
                transfer_bytes: 16 * 1024 * 1024,
                sandwiched_winre_partition: None,
                backup_path: r"C:\bak\r.rslim-diskbak".to_string(),
                journal_path: r"C:\bak\r.rslim-shiftjournal".to_string(),
                winre_journal_path: None,
            },
            backup_path: Some(r"C:\bak\r.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: false,
        })
        .unwrap();
        let dry_reclaim = build_elevated_dry_run_plan(&reclaim).expect("dry reclaim");
        assert_eq!(dry_reclaim.rollback_scope, RollbackScope::NonSystemPartitionShift);

        let convert = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "sys_convert".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp,
            operation: DiskOpKind::ConvertMbrToGpt {
                backup_path: r"E:\bak\c.rslim-diskbak".to_string(),
            },
            backup_path: Some(r"E:\bak\c.rslim-diskbak".to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: false,
        })
        .unwrap();
        let dry_convert = build_elevated_dry_run_plan(&convert).expect("dry convert");
        assert_eq!(dry_convert.rollback_scope, RollbackScope::WholeDiskTableChange);
    }

    #[test]
    fn b_p1_6_gpt_last_partition_grow_preflight_deducts_33_sector_backup_gpt() {
        const DISK_LEN: u64 = 256 * 1024 * 1024;
        const BACKUP_GPT_RESERVE: u64 = 33 * 512; // 16,896 bytes
        const USABLE_END: u64 = DISK_LEN - BACKUP_GPT_RESERVE;
        let part_start = 1024 * 1024;
        let part_len = 128 * 1024 * 1024;

        let fp = DiskFingerprint {
            serial_number: Some("GPT-512".to_string()),
            disk_length_bytes: DISK_LEN,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "f".repeat(64),
        };
        let make_grow_plan = |target_len: u64| {
            DiskOpPlan::seal(DiskOpPlanDraft {
                op_id: "gpt_grow_bound".to_string(),
                target_disk_number: 2,
                expected_fingerprint: fp.clone(),
                operation: DiskOpKind::OnlineGrowPartition {
                    partition_number: 1,
                    expected_starting_offset: part_start,
                    expected_partition_length: part_len,
                    target_partition_length: target_len,
                },
                backup_path: Some(r"E:\bak\g.rslim-diskbak".to_string()),
                expected_snapshot_sha256: None,
                rollback_scope: RollbackScope::OnlinePartitionResize,
                require_virtual_disk_only: true,
            })
            .expect("seal")
        };

        let make_snap = |usable_end_bytes: Option<u64>| {
            let mut layout = sample_layout(
                PartitionTableStyle::Gpt,
                vec![sample_part(
                    1,
                    part_start,
                    part_len,
                    "Basic Data",
                    Some("F:"),
                    None,
                    BitLockerStatus::NotEncrypted,
                )],
                Vec::new(),
            );
            layout.usable_end_bytes = usable_end_bytes;
            LocalDiskPreflightSnapshot {
                physical_index: 2,
                disk_model: "Test Disk".to_string(),
                disk_length_bytes: DISK_LEN,
                logical_sector_size: Some(512),
                physical_sector_size: Some(4096),
                layout,
                raw_layout: None,
                partition_free_bytes: BTreeMap::new(),
                requires_elevation: false,
                fingerprint: Some(fp.clone()),
                backup_physical_disks: Some(vec![1]),
            }
        };

        let max_valid_len = USABLE_END - part_start;
        // Both explicit usable_end_bytes and None fallback must reject growing into the 33-sector backup GPT.
        for opt_usable in [Some(USABLE_END), None] {
            let snap = make_snap(opt_usable);
            let ok_report = evaluate_local_preflight(
                &make_grow_plan(max_valid_len),
                Some(&snap),
                Ok(Path::new("helper.exe")),
                None,
            );
            assert!(
                ok_report.blockers.iter().all(|b| b.code != "RIGHT_GAP_INSUFFICIENT"),
                "exact usable_end should pass (usable={opt_usable:?})"
            );

            let over_report = evaluate_local_preflight(
                &make_grow_plan(max_valid_len + 512),
                Some(&snap),
                Ok(Path::new("helper.exe")),
                None,
            );
            assert!(
                over_report.blockers.iter().any(|b| b.code == "RIGHT_GAP_INSUFFICIENT"),
                "growing into backup GPT must fail preflight (usable={opt_usable:?})"
            );
        }
    }

    #[test]
    fn b_p1_8_progress_throttler_coalesces_same_stage_and_passes_stage_changes_and_heartbeats() {
        let mut throttler = ProgressEventThrottler::new(PROGRESS_THROTTLE_MIN_INTERVAL_MS);
        let mk = |stage: &str, pct: f32, hb: bool| DiskOpProgress {
            op_id: "op-t".to_string(),
            stage: stage.to_string(),
            percent: pct,
            processed_bytes: 0,
            total_bytes: 100,
            moved_clusters: 0,
            moved_chunks: None,
            message: String::new(),
            heartbeat_seq: 1,
            is_heartbeat_only: hb,
        };

        assert!(throttler.should_emit(&mk("copying_data", 10.0, false), 0));
        assert!(!throttler.should_emit(&mk("copying_data", 11.0, false), 20));
        assert!(!throttler.should_emit(&mk("copying_data", 12.0, false), 119));
        // Heartbeat must pass immediately even within interval.
        assert!(throttler.should_emit(&mk("copying_data", 12.0, true), 50));
        // Stage transition must pass immediately even within interval.
        assert!(throttler.should_emit(&mk("patching_vbr", 80.0, false), 55));
        // Same stage again within 120ms is throttled.
        assert!(!throttler.should_emit(&mk("patching_vbr", 81.0, false), 100));
        // After >=120ms elapses, normal update passes.
        assert!(throttler.should_emit(&mk("patching_vbr", 82.0, false), 175));
        // Terminal event (completed / 100%) always passes immediately.
        assert!(throttler.should_emit(&mk("completed", 100.0, false), 180));
    }

    #[test]
    fn batch2_preflight_skips_dry_run_for_lightweight_ops_and_audits_migrator_warnings() {
        let fp = sample_fp();
        let target = diskops_proto::PartitionLocator {
            partition_number: 1,
            expected_starting_offset: 1024 * 1024,
            expected_partition_length: 64 * 1024 * 1024,
        };
        let lbl_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "b2-lbl".to_string(),
            target_disk_number: 1,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::ChangeVolumeLabel {
                target,
                expected_filesystem: "NTFS".to_string(),
                new_label: "Data".to_string(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NoSnapshotRequired,
            require_virtual_disk_only: false,
        })
        .expect("seal label");
        assert!(should_skip_elevated_dry_run(&lbl_plan.operation));

        let ltr_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "b2-ltr".to_string(),
            target_disk_number: 1,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::ChangeDriveLetter {
                target,
                expected_old_drive_letter: Some("D:".to_string()),
                new_drive_letter: Some("E:".to_string()),
                user_session_occupied_letters: Vec::new(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NoSnapshotRequired,
            require_virtual_disk_only: false,
        })
        .expect("seal letter");
        assert!(should_skip_elevated_dry_run(&ltr_plan.operation));
        let letters = collect_migrator_audit_drive_letters(&ltr_plan, None);
        assert_eq!(letters, vec!["D:", "E:"]);

        // Unlocked BitLocker volume is allowed in local preflight for ChangeVolumeLabel.
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 1,
            disk_model: "Data SSD".to_string(),
            disk_length_bytes: 200 * 1024 * 1024,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Gpt,
                vec![sample_part(
                    1,
                    1024 * 1024,
                    64 * 1024 * 1024,
                    "Basic Data",
                    Some("D:"),
                    None,
                    BitLockerStatus::Unlocked,
                )],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp.clone()),
            backup_physical_disks: None,
        };
        let report = evaluate_local_preflight(&lbl_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(report.can_proceed, "unlocked BitLocker label preflight must pass: {:?}", report.blockers);
        assert!(report.warnings.iter().any(|w| w.code == "BITLOCKER_UNLOCKED_ALLOWED"));

        // SetPartitionHidden does NOT skip elevated dry-run and blocks MBR tables.
        let hide_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "b2-hide".to_string(),
            target_disk_number: 1,
            expected_fingerprint: fp,
            operation: DiskOpKind::SetPartitionHidden {
                target,
                hidden: true,
                assign_drive_letter_on_unhide: None,
                user_session_occupied_letters: Vec::new(),
                backup_path: r"E:\bak\h.rslim-diskbak".to_string(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: false,
        })
        .expect("seal hide");
        assert!(!should_skip_elevated_dry_run(&hide_plan.operation));
        let mut mbr_snap = snap;
        mbr_snap.layout.table_style = PartitionTableStyle::Mbr;
        let hide_report = evaluate_local_preflight(&hide_plan, Some(&mbr_snap), Ok(Path::new("h.exe")), None);
        assert!(hide_report.blockers.iter().any(|b| b.code == "MBR_HIDE_UNSUPPORTED"));
    }

    #[test]
    fn batch3a_format_skips_whole_disk_dry_run_allows_unencrypted_d_and_audits_migrator() {
        let fp = DiskFingerprint {
            serial_number: Some("SN-SYS-0".to_string()),
            disk_length_bytes: 200 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "c".repeat(64),
        };
        let target_d = PartitionLocator {
            partition_number: 2,
            expected_starting_offset: 66 * 1024 * 1024,
            expected_partition_length: 64 * 1024 * 1024,
        };
        let fmt_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "b3a-fmt-d".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::FormatPartition {
                target: target_d,
                format: diskops_proto::QuickFormatSpec {
                    filesystem: diskops_proto::TargetFileSystem::Ntfs,
                    volume_label: "DATA".to_string(),
                    allocation_unit_size: None,
                },
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NoSnapshotRequired,
            require_virtual_disk_only: false,
        })
        .expect("seal format");
        assert!(should_skip_elevated_dry_run(&fmt_plan.operation));

        // Same-disk C: is BitLocker Unlocked, D: is NotEncrypted -> D: preflight must pass!
        let snap = LocalDiskPreflightSnapshot {
            physical_index: 0,
            disk_model: "NVMe System".to_string(),
            disk_length_bytes: 200 * 1024 * 1024,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(
                PartitionTableStyle::Gpt,
                vec![
                    sample_part(
                        1,
                        1024 * 1024,
                        64 * 1024 * 1024,
                        "Basic Data",
                        Some("C:"),
                        None,
                        BitLockerStatus::Unlocked,
                    ),
                    sample_part(
                        2,
                        66 * 1024 * 1024,
                        64 * 1024 * 1024,
                        "Basic Data",
                        Some("D:"),
                        None,
                        BitLockerStatus::NotEncrypted,
                    ),
                ],
                Vec::new(),
            ),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp.clone()),
            backup_physical_disks: None,
        };
        let report = evaluate_local_preflight(&fmt_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(
            report.can_proceed,
            "formatting unencrypted D: must not be blocked by encrypted C: {:?}",
            report.blockers
        );
        assert_eq!(report.bitlocker_status, HelperBitLockerStatus::NotEncrypted);

        // Migrator audit collects D: for FormatPartition & DeletePartition.
        assert_eq!(
            collect_migrator_audit_drive_letters(&fmt_plan, Some(&snap)),
            vec!["D:".to_string()]
        );
        let del_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "b3a-del-d".to_string(),
            target_disk_number: 0,
            expected_fingerprint: fp,
            operation: DiskOpKind::DeletePartition {
                target: target_d,
                backup_path: r"E:\bak\d.rslim-diskbak".to_string(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: false,
        })
        .expect("seal delete");
        assert_eq!(
            collect_migrator_audit_drive_letters(&del_plan, Some(&snap)),
            vec!["D:".to_string()]
        );
    }

    #[test]
    fn rebuild_partition_table_local_preflight_blocks_system_disk_same_disk_backup_and_overlap() {
        use diskops_proto::{RebuildPartitionFsHint, RebuildPartitionSpec};

        let mib = 1024 * 1024u64;
        let fp = DiskFingerprint {
            serial_number: Some("SN-REBUILD".to_string()),
            disk_length_bytes: 256 * mib,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-4333-8444-555555555555".to_string()),
            raw_layout_sha256: "d".repeat(64),
        };
        let make_plan = |start: u64, len: u64, preserve: bool| {
            DiskOpPlan::seal(DiskOpPlanDraft {
                op_id: "b3b-preflight".to_string(),
                target_disk_number: 2,
                expected_fingerprint: fp.clone(),
                operation: DiskOpKind::RebuildPartitionTable {
                    target_style: PartitionStyle::Gpt,
                    preserve_existing_partitions: preserve,
                    preserved_gpt_disk_guid: None,
                    partitions_to_add: vec![RebuildPartitionSpec {
                        starting_offset: start,
                        partition_length: len,
                        fs_hint: RebuildPartitionFsHint::Ntfs,
                        gpt_type_guid: None,
                        gpt_unique_guid: None,
                        gpt_attributes: None,
                        gpt_name: None,
                        mbr_type: None,
                    }],
                    backup_path: r"E:\bak\rb.rslim-diskbak".to_string(),
                },
                backup_path: None,
                expected_snapshot_sha256: None,
                rollback_scope: RollbackScope::WholeDiskTableChange,
                require_virtual_disk_only: true,
            })
            .expect("seal rebuild")
        };

        let data_p1 = sample_part(
            1,
            mib,
            64 * mib,
            "Basic Data",
            Some("D:"),
            None,
            BitLockerStatus::NotEncrypted,
        );
        let mut snap = LocalDiskPreflightSnapshot {
            physical_index: 2,
            disk_model: "Test VHDX".to_string(),
            disk_length_bytes: 256 * mib,
            logical_sector_size: Some(512),
            physical_sector_size: Some(4096),
            layout: sample_layout(PartitionTableStyle::Gpt, vec![data_p1.clone()], Vec::new()),
            raw_layout: None,
            partition_free_bytes: BTreeMap::new(),
            requires_elevation: false,
            fingerprint: Some(fp.clone()),
            backup_physical_disks: Some(vec![0]),
        };

        // Clean non-system State B append in free gap passes local preflight.
        let ok_plan = make_plan(65 * mib, 64 * mib, true);
        let ok_report =
            evaluate_local_preflight(&ok_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(ok_report.can_proceed, "unexpected blockers: {:?}", ok_report.blockers);

        // Overlapping candidate blocked.
        let ov_plan = make_plan(32 * mib, 64 * mib, true);
        let ov_report =
            evaluate_local_preflight(&ov_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(!ov_report.can_proceed);
        assert!(ov_report
            .blockers
            .iter()
            .any(|b| b.code == "PARTITION_OVERLAP_BLOCKED"));

        // Same-disk backup blocked.
        snap.backup_physical_disks = Some(vec![2]);
        let same_report =
            evaluate_local_preflight(&ok_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(!same_report.can_proceed);
        assert!(same_report
            .blockers
            .iter()
            .any(|b| b.code == "CROSS_DISK_BACKUP_REQUIRED"));

        // System disk blocked.
        snap.backup_physical_disks = Some(vec![0]);
        let mut sys_p1 = data_p1;
        sys_p1.drive_letter = Some("C:".to_string());
        snap.layout = sample_layout(PartitionTableStyle::Gpt, vec![sys_p1], Vec::new());
        let sys_report =
            evaluate_local_preflight(&ok_plan, Some(&snap), Ok(Path::new("h.exe")), None);
        assert!(!sys_report.can_proceed);
        assert!(sys_report
            .blockers
            .iter()
            .any(|b| b.code == "SYSTEM_DISK_REBUILD_FORBIDDEN"));
    }

    #[test]
    fn batch4a1_raw_disk_rebuild_handoff_from_part_search_session() {
        use crate::recovery::part_search::types::{
            CandidateConfidence, CandidateFsKind, PartSearchResult, PartitionCandidate, SearchMode,
            WritebackEligibility,
        };
        use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;
        use diskops_proto::{RebuildPartitionFsHint, RebuildPartitionSpec};

        let mib = 1024 * 1024u64;
        let disk_len = 256 * mib;
        let raw_fp = DiskFingerprint {
            serial_number: Some("SN-RAW-3".to_string()),
            disk_length_bytes: disk_len,
            partition_style: PartitionStyle::Raw,
            disk_id: None,
            raw_layout_sha256: "e".repeat(64),
        };
        let make_session = |disk_number: u32, is_system_disk: bool| PartSearchSessionEntry {
            disk_number,
            fingerprint: raw_fp.clone(),
            open_meta: PhysicalDiskOpenMeta {
                disk_size_bytes: disk_len,
                logical_sector_size: 512,
                physical_sector_size: 4096,
                buffer_align_bytes: 4096,
                fingerprint: raw_fp.clone(),
                is_read_only: false,
                is_offline: false,
                is_virtual_disk: true,
                is_ldm_dynamic: false,
                is_storage_spaces: false,
                is_system_disk,
                live_partitions: Vec::new(),
                mbr_extended_containers: Vec::new(),
                gpt_first_usable_lba: Some(34),
                gpt_last_usable_lba: Some((disk_len / 512) - 34),
            },
            scan_result: PartSearchResult {
                mode: SearchMode::Quick,
                tier0_backup_gpt_hit: false,
                ldm_detected: false,
                storage_spaces_detected: false,
                skipped_hit_ranges: false,
                cancelled: false,
                scanned_gaps: Vec::new(),
                candidates: vec![PartitionCandidate {
                    id: "cand-raw-1".to_string(),
                    starting_offset: mib,
                    partition_length: 64 * mib,
                    fs_kind: CandidateFsKind::Ntfs,
                    confidence: CandidateConfidence::High,
                    writeback_eligibility: WritebackEligibility::Eligible,
                    volume_label: Some("RESCUED".to_string()),
                    conflict_group_id: None,
                    backup_gpt_meta: None,
                    warnings: Vec::new(),
                }],
                warnings: Vec::new(),
            },
            scanned_at_unix_ms: 1234,
        };

        let make_rebuild_plan = |fp: DiskFingerprint| {
            DiskOpPlan::seal(DiskOpPlanDraft {
                op_id: "b4a1-raw-rb".to_string(),
                target_disk_number: 3,
                expected_fingerprint: fp,
                operation: DiskOpKind::RebuildPartitionTable {
                    target_style: PartitionStyle::Gpt,
                    preserve_existing_partitions: false,
                    preserved_gpt_disk_guid: None,
                    partitions_to_add: vec![RebuildPartitionSpec {
                        starting_offset: mib,
                        partition_length: 64 * mib,
                        fs_hint: RebuildPartitionFsHint::Ntfs,
                        gpt_type_guid: None,
                        gpt_unique_guid: None,
                        gpt_attributes: None,
                        gpt_name: None,
                        mbr_type: None,
                    }],
                    backup_path: r"E:\bak\raw.rslim-diskbak".to_string(),
                },
                backup_path: None,
                expected_snapshot_sha256: None,
                rollback_scope: RollbackScope::WholeDiskTableChange,
                require_virtual_disk_only: true,
            })
            .expect("seal raw rebuild")
        };

        let plan = make_rebuild_plan(raw_fp.clone());

        // Missing session or mismatched disk number -> hard blocker.
        let missing_err =
            resolve_preflight_snapshot_with_part_search_handoff(&plan, None, None, Some(vec![0]))
                .expect_err("missing session must fail closed");
        assert_eq!(missing_err.code, "RAW_DISK_PART_SEARCH_SESSION_MISSING");
        assert!(missing_err.blocking);

        let wrong_disk_session = make_session(4, false);
        let wrong_err = resolve_preflight_snapshot_with_part_search_handoff(
            &plan,
            None,
            Some(&wrong_disk_session),
            Some(vec![0]),
        )
        .expect_err("mismatched disk session must fail closed");
        assert_eq!(wrong_err.code, "RAW_DISK_PART_SEARCH_SESSION_MISSING");

        // Matching non-elevated RAW disk session -> handoff succeeds and local preflight passes.
        let ok_session = make_session(3, false);
        let handed_off = resolve_preflight_snapshot_with_part_search_handoff(
            &plan,
            None,
            Some(&ok_session),
            Some(vec![0]),
        )
        .expect("matching session must hand off")
        .expect("snapshot populated");
        let report =
            evaluate_local_preflight(&plan, Some(&handed_off), Ok(Path::new("h.exe")), None);
        assert!(
            report.can_proceed,
            "RAW handoff preflight should pass: {:?}",
            report.blockers
        );

        // Drifted fingerprint still blocked.
        let mut drifted_fp = raw_fp.clone();
        drifted_fp.raw_layout_sha256 = "f".repeat(64);
        let drifted_plan = make_rebuild_plan(drifted_fp);
        let drifted_report =
            evaluate_local_preflight(&drifted_plan, Some(&handed_off), Ok(Path::new("h.exe")), None);
        assert!(drifted_report
            .blockers
            .iter()
            .any(|b| b.code == "FINGERPRINT_MISMATCH"));

        // Same-disk backup still blocked.
        let same_disk_snap = resolve_preflight_snapshot_with_part_search_handoff(
            &plan,
            None,
            Some(&ok_session),
            Some(vec![3]),
        )
        .expect("handoff ok")
        .expect("snapshot populated");
        let same_disk_report =
            evaluate_local_preflight(&plan, Some(&same_disk_snap), Ok(Path::new("h.exe")), None);
        assert!(same_disk_report
            .blockers
            .iter()
            .any(|b| b.code == "CROSS_DISK_BACKUP_REQUIRED"));

        // System disk still blocked.
        let sys_session = make_session(3, true);
        let sys_snap = resolve_preflight_snapshot_with_part_search_handoff(
            &plan,
            None,
            Some(&sys_session),
            Some(vec![0]),
        )
        .expect("handoff ok")
        .expect("snapshot populated");
        let sys_report =
            evaluate_local_preflight(&plan, Some(&sys_snap), Ok(Path::new("h.exe")), None);
        assert!(sys_report
            .blockers
            .iter()
            .any(|b| b.code == "SYSTEM_DISK_REBUILD_FORBIDDEN"));
    }

    #[test]
    fn batch4a1_user_session_occupied_letters_and_serde_wire_names() {
        let target = PartitionLocator {
            partition_number: 1,
            expected_starting_offset: 1024 * 1024,
            expected_partition_length: 64 * 1024 * 1024,
        };
        let live_occ = vec!["C:".to_string(), "D:".to_string(), "M:".to_string()];

        // Empty list when assigning Z: -> hard blocker.
        let assign_empty = DiskOpKind::ChangeDriveLetter {
            target,
            expected_old_drive_letter: Some("F:".to_string()),
            new_drive_letter: Some("Z:".to_string()),
            user_session_occupied_letters: Vec::new(),
        };
        let issue = check_draft_user_session_occupied_letters(&assign_empty, &live_occ)
            .expect("empty occupied letters must be blocked");
        assert_eq!(issue.code, "USER_SESSION_OCCUPIED_LETTERS_STALE");
        assert!(issue.blocking);

        // Complete list -> passes.
        let assign_complete = DiskOpKind::ChangeDriveLetter {
            target,
            expected_old_drive_letter: Some("F:".to_string()),
            new_drive_letter: Some("Z:".to_string()),
            user_session_occupied_letters: vec!["c:\\".to_string(), "D:".to_string(), "m:".to_string()],
        };
        assert!(check_draft_user_session_occupied_letters(&assign_complete, &live_occ).is_none());

        // Removing a drive letter (new_drive_letter: None) -> exempt.
        let remove_only = DiskOpKind::ChangeDriveLetter {
            target,
            expected_old_drive_letter: Some("F:".to_string()),
            new_drive_letter: None,
            user_session_occupied_letters: Vec::new(),
        };
        assert!(check_draft_user_session_occupied_letters(&remove_only, &live_occ).is_none());

        // Exact Rust serde wire names consumed by TS contracts.
        assert_eq!(
            serde_json::to_string(&diskops_proto::TargetFileSystem::ExFat).unwrap(),
            "\"ex_fat\""
        );
        assert_eq!(
            serde_json::to_string(
                &crate::recovery::part_search::types::CandidateFsKind::BitLockerProtectedBoundary
            )
            .unwrap(),
            "\"bit_locker_protected_boundary\""
        );
    }
}
