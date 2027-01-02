//! Batch 2 lightweight volume property operations (`ChangeVolumeLabel`, `ChangeDriveLetter`)
//! and GPT hidden-attribute toggle (`SetPartitionHidden`).
//!
//! Security & durability invariants:
//! - `ChangeVolumeLabel` and `ChangeDriveLetter` open `PhysicalDriveN` read-only solely to verify
//!   the 5-tuple fingerprint and target volume state; they allow unlocked BitLocker volumes and
//!   hard-block locked BitLocker, RAW/unmounted, read-only, offline, non-local, and protected
//!   system/pagefile/WinRE/ESP/MSR volumes (except volume label edits on unlocked system disks).
//! - `SetPartitionHidden` opens `PhysicalDriveN` writable under the cross-process mutex, requires
//!   whole-disk dual-layer BitLocker `NotEncrypted`, rejects MBR and GPT `PLATFORM_REQUIRED` (bit 0),
//!   captures & persists a verified `.rslim-diskbak` before modifying bit 63 (`NO_DRIVE_LETTER`),
//!   removes any online drive letter before hiding (preserving folder mount points), flushes and
//!   refreshes kernel state, and re-verifies the persisted attribute bit.
//! - All Win32 return-value checks in `WinVolumePropertyBackend` inspect the API return BOOL first
//!   and read `GetLastError()` ONLY on failure.

use std::fs;
use std::path::Path;

use diskops_proto::{
    canonicalize_drive_letter, decode_and_verify_shift_journal, evaluate_rollback_policy,
    validate_assignable_drive_letter, validate_volume_label, CompensationStatus, CrudOpResult,
    DiskFingerprint, DiskOpKind, DiskOpPlan, DiskOpReceipt, HelperBitLockerStatus,
    PartitionLocator, PartitionStyle, ProgressReporter, QuickFormatSpec, ShiftJournalPhase,
    TargetFileSystem, MAX_FAT32_PARTITION_BYTES, MAX_SHIFT_JOURNAL_BYTES,
    MIN_FAT32_4KN_PARTITION_BYTES, PLAN_VERSION, SHIFT_JOURNAL_EXTENSION,
};

use crate::block_device::{
    BitLockerProbeStatus, BlockDevice, BlockWriteError, LiveVolumeInfo, RollbackPathResolver,
    VolumeLocker,
};
use crate::crud_codec::{
    compute_gpt_hidden_attributes, compute_pre_zero_ranges, is_gpt_partition_hidden,
    is_protected_partition_entry, plan_new_partition_slot, validate_partition_deletable,
    PlannedNewPartitionSlot,
};
use crate::guards::run_preflight_guards;
use crate::resize_ops::BackendIoError;
use crate::shift_ops::extract_drive_letter_root;
use crate::snapshot_ops::{
    capture_metadata_snapshot, make_error_receipt, path_contains_symlink_or_reparse,
    persist_snapshot_atomically,
};

/// Platform-abstracted backend for volume labels, mount points, Split-Token drive letters,
/// and single-slot GPT `NO_DRIVE_LETTER` (bit 63) updates.
pub trait VolumePropertyBackend {
    fn set_volume_label(
        &mut self,
        volume_guid_path: &str,
        new_label: &str,
    ) -> Result<(), BackendIoError>;

    fn delete_mount_point(
        &mut self,
        mount_point: &str,
        expected_volume_guid_path: &str,
    ) -> Result<(), BackendIoError>;

    fn set_mount_point(
        &mut self,
        mount_point: &str,
        volume_guid_path: &str,
    ) -> Result<(), BackendIoError>;

    fn query_admin_occupied_letters(&mut self) -> Result<Vec<String>, BackendIoError>;

    /// Updates ONLY bit 63 (`NO_DRIVE_LETTER`) on the target GPT Basic Data slot via
    /// `IOCTL_DISK_SET_DRIVE_LAYOUT_EX` (keeping `RewritePartition = 0` on all other slots).
    /// Returns the new GPT `Attributes` qword written to disk.
    fn set_gpt_partition_no_drive_letter(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        hidden: bool,
    ) -> Result<u64, BackendIoError>;

    /// Calls `IOCTL_DISK_UPDATE_PROPERTIES` and polls until the target volume is visible online
    /// (or returns `Ok(None)` if the volume did not appear before timeout).
    fn update_disk_properties_and_wait_volume(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError>;
}

/// Stub backend used by legacy compatibility wrappers that do not enable Batch 2 CRUD ops.
pub struct UnsupportedVolumePropertyBackend;

impl VolumePropertyBackend for UnsupportedVolumePropertyBackend {
    fn set_volume_label(
        &mut self,
        _volume_guid_path: &str,
        _new_label: &str,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用卷标修改后端"))
    }

    fn delete_mount_point(
        &mut self,
        _mount_point: &str,
        _expected_volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用挂载点卸载后端"))
    }

    fn set_mount_point(
        &mut self,
        _mount_point: &str,
        _volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用挂载点绑定后端"))
    }

    fn query_admin_occupied_letters(&mut self) -> Result<Vec<String>, BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用管理员盘符查询后端"))
    }

    fn set_gpt_partition_no_drive_letter(
        &mut self,
        _partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        _hidden: bool,
    ) -> Result<u64, BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用 GPT 隐藏属性后端"))
    }

    fn update_disk_properties_and_wait_volume(
        &mut self,
        _disk_number: u32,
        _starting_offset: u64,
        _partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用卷刷新等待后端"))
    }
}

fn ensure_trailing_backslash(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.ends_with('\\') {
        trimmed.to_string()
    } else {
        format!("{trimmed}\\")
    }
}

fn canonical_letter_from_mount_points(mount_points: &[String]) -> Option<String> {
    extract_drive_letter_root(mount_points).and_then(|root| canonicalize_drive_letter(&root))
}

fn is_volume_c_root(vol: &LiveVolumeInfo) -> bool {
    vol.mount_points.iter().any(|mp| {
        let up = mp.trim().to_ascii_uppercase();
        up == "C:\\" || up == "C:"
    })
}

fn is_volume_locked(vol: &LiveVolumeInfo) -> bool {
    if vol.bitlocker_probe == BitLockerProbeStatus::Locked {
        return true;
    }
    vol.bitlocker_probe == BitLockerProbeStatus::Unknown
        && vol
            .bitlocker_diag
            .as_ref()
            .is_some_and(|d| d.protection_status == Some(2))
        && vol.filesystem.is_none()
}

#[allow(clippy::too_many_arguments)]
fn make_crud_error_receipt(
    plan: &DiskOpPlan,
    stage: &str,
    error_code: &str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    diagnostics: Option<diskops_proto::DiskOpDiagnostics>,
    crud_result: Option<CrudOpResult>,
) -> DiskOpReceipt {
    let mut receipt = make_error_receipt(
        plan,
        stage,
        error_code,
        message,
        bitlocker_status,
        warnings,
        diagnostics,
    );
    receipt.crud_result = crud_result;
    receipt
}

fn verify_target_partition_locator<'a>(
    live: &'a crate::block_device::LiveDiskInspection,
    target: &PartitionLocator,
) -> Result<&'a crate::block_device::LivePartitionInfo, String> {
    let Some(part) = live
        .partitions
        .iter()
        .find(|p| p.partition_number == target.partition_number)
    else {
        return Err(format!(
            "目标磁盘上未找到分区 #{}，疑似发生分区号漂移",
            target.partition_number
        ));
    };
    if part.starting_offset != target.expected_starting_offset
        || part.partition_length != target.expected_partition_length
    {
        return Err(format!(
            "目标分区 #{} 几何不一致（实时 offset={}, len={}；预期 offset={}, len={}）",
            target.partition_number,
            part.starting_offset,
            part.partition_length,
            target.expected_starting_offset,
            target.expected_partition_length
        ));
    }
    Ok(part)
}

/// Executes `DiskOpKind::ChangeVolumeLabel` using `Volume{GUID}` paths (supports letterless volumes).
pub fn execute_change_volume_label<D, P>(
    plan: &DiskOpPlan,
    device: &mut D,
    prop_backend: &mut P,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    P: VolumePropertyBackend,
{
    let DiskOpKind::ChangeVolumeLabel {
        target,
        expected_filesystem,
        new_label,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 ChangeVolumeLabel 操作调用了 execute_change_volume_label".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 10.0, 0, 100, 0, "正在校验目标卷状态与安全护栏");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    if let Err(msg) = verify_target_partition_locator(&live, target) {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_PARTITION_MISMATCH",
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let Some(target_vol) = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == target.expected_starting_offset)
    else {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            format!(
                "未找到偏移 0x{:X} 对应的已挂载目标卷，无法修改卷标",
                target.expected_starting_offset
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    if is_volume_locked(target_vol) {
        return make_error_receipt(
            plan,
            "bitlocker",
            "BITLOCKER_LOCKED_BLOCKED",
            "目标卷处于 BitLocker 已锁定状态，请先解锁后再修改卷标".to_string(),
            HelperBitLockerStatus::Locked,
            warnings,
            Some(diagnostics),
        );
    }

    let Some(live_fs_raw) = target_vol
        .filesystem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return make_error_receipt(
            plan,
            "volume_label",
            "UNSUPPORTED_FILESYSTEM",
            "目标卷为 RAW 或未识别文件系统，禁止修改卷标".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    let Some(live_fs) = TargetFileSystem::parse_os_name(live_fs_raw) else {
        return make_error_receipt(
            plan,
            "volume_label",
            "UNSUPPORTED_FILESYSTEM",
            format!("不支持修改文件系统 {live_fs_raw} 的卷标（仅支持 NTFS / exFAT / FAT32）"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    let expected_fs = TargetFileSystem::parse_os_name(expected_filesystem);
    if expected_fs != Some(live_fs) {
        return make_error_receipt(
            plan,
            "volume_label",
            "FILESYSTEM_MISMATCH",
            format!(
                "目标卷实时文件系统（{live_fs_raw}）与计划预期（{expected_filesystem}）不一致"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let canonical_label = match validate_volume_label(live_fs, new_label) {
        Ok(lbl) => lbl,
        Err(err) => {
            return make_error_receipt(
                plan,
                "volume_label",
                "INVALID_VOLUME_LABEL",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    progress.report("volume_label", 60.0, 50, 100, 0, "正在写入新卷标");
    let vol_guid = ensure_trailing_backslash(&target_vol.volume_guid_path);
    if let Err(err) = prop_backend.set_volume_label(&vol_guid, &canonical_label) {
        return make_error_receipt(
            plan,
            "volume_label",
            "SET_VOLUME_LABEL_FAILED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let effective_letter = canonical_letter_from_mount_points(&target_vol.mount_points);
    progress.report("completed", 100.0, 100, 100, 0, "卷标修改完成");
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!("已将卷标更新为 \"{canonical_label}\""),
        warnings,
        bitlocker_status,
        snapshot_sha256: None,
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "change_volume_label".to_string(),
            affected_partition: Some(*target),
            volume_guid: Some(vol_guid),
            effective_drive_letter: effective_letter,
            applied_label: Some(canonical_label),
            hidden_state: None,
            formatted_filesystem: Some(live_fs_raw.to_string()),
            format_backend_used: None,
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}

/// Executes `DiskOpKind::ChangeDriveLetter` with Split-Token dual-session conflict checking and
/// automatic old-letter rebind compensation if binding the new letter fails.
pub fn execute_change_drive_letter<D, P>(
    plan: &DiskOpPlan,
    device: &mut D,
    prop_backend: &mut P,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    P: VolumePropertyBackend,
{
    let DiskOpKind::ChangeDriveLetter {
        target,
        expected_old_drive_letter,
        new_drive_letter,
        user_session_occupied_letters,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 ChangeDriveLetter 操作调用了 execute_change_drive_letter".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 10.0, 0, 100, 0, "正在校验目标卷保护属性与双会话盘符");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let target_part = match verify_target_partition_locator(&live, target) {
        Ok(p) => p,
        Err(msg) => {
            return make_error_receipt(
                plan,
                "topology",
                "TARGET_PARTITION_MISMATCH",
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    if live
        .protected_system_offsets
        .contains(&target.expected_starting_offset)
        || is_protected_partition_entry(target_part)
    {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            format!(
                "目标分区 #{} 属于受保护系统/引导/ESP/MSR/WinRE/页文件/休眠/转储卷，严禁修改或卸载盘符",
                target.partition_number
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let Some(target_vol) = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == target.expected_starting_offset)
    else {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            format!(
                "未找到偏移 0x{:X} 对应的联机目标卷，无法修改盘符",
                target.expected_starting_offset
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    if target_vol.is_system_volume || is_volume_c_root(target_vol) {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            "目标卷为系统卷（含 C:），严禁修改或卸载盘符".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    if is_volume_locked(target_vol) {
        return make_error_receipt(
            plan,
            "bitlocker",
            "BITLOCKER_LOCKED_BLOCKED",
            "目标卷处于 BitLocker 已锁定状态，请先解锁后再修改盘符".to_string(),
            HelperBitLockerStatus::Locked,
            warnings,
            Some(diagnostics),
        );
    }

    let vol_guid = ensure_trailing_backslash(&target_vol.volume_guid_path);
    let actual_old = canonical_letter_from_mount_points(&target_vol.mount_points);
    let expected_old = expected_old_drive_letter
        .as_deref()
        .and_then(canonicalize_drive_letter);

    if expected_old != actual_old {
        return make_error_receipt(
            plan,
            "drive_letter",
            "OLD_DRIVE_LETTER_MISMATCH",
            format!(
                "目标卷当前盘符（{actual_old:?}）与计划预期（{expected_old:?}）不一致，疑似发生状态漂移"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let validated_new = if let Some(ref raw_new) = new_drive_letter {
        let admin_occupied = match prop_backend.query_admin_occupied_letters() {
            Ok(list) => list,
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "drive_letter",
                    "ADMIN_DRIVE_QUERY_FAILED",
                    format!("无法查询管理员会话已占盘符：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        };
        match validate_assignable_drive_letter(
            raw_new,
            user_session_occupied_letters,
            &admin_occupied,
        ) {
            Ok(canon) => Some(canon),
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "drive_letter",
                    "DRIVE_LETTER_CONFLICT",
                    err,
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    } else {
        None
    };

    // 1. Remove old drive letter if present.
    let mut removed_old = false;
    if let Some(ref old_canon) = actual_old {
        let old_mp = format!("{old_canon}\\");
        progress.report("drive_letter", 45.0, 35, 100, 0, "正在卸载旧盘符");
        if let Err(err) = prop_backend.delete_mount_point(&old_mp, &vol_guid) {
            return make_error_receipt(
                plan,
                "drive_letter",
                "DELETE_MOUNT_POINT_FAILED",
                format!("卸载旧盘符 {old_mp} 失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        removed_old = true;
    }

    // 2. Bind new drive letter if requested; automatically rebind old letter on failure.
    if let Some(ref new_canon) = validated_new {
        let new_mp = format!("{new_canon}\\");
        progress.report("drive_letter", 75.0, 70, 100, 0, "正在绑定新盘符");
        if let Err(bind_err) = prop_backend.set_mount_point(&new_mp, &vol_guid) {
            if removed_old {
                let old_canon = actual_old.clone().expect("removed_old implies actual_old");
                let old_mp = format!("{old_canon}\\");
                match prop_backend.set_mount_point(&old_mp, &vol_guid) {
                    Ok(()) => {
                        let detail = format!("已成功回绑原盘符 {old_canon}");
                        return make_crud_error_receipt(
                            plan,
                            "drive_letter",
                            "SET_MOUNT_POINT_FAILED",
                            format!("绑定新盘符 {new_mp} 失败：{bind_err}；{detail}"),
                            bitlocker_status,
                            warnings,
                            Some(diagnostics),
                            Some(CrudOpResult {
                                operation_tag: "change_drive_letter".to_string(),
                                affected_partition: Some(*target),
                                volume_guid: Some(vol_guid),
                                effective_drive_letter: Some(old_canon),
                                applied_label: None,
                                hidden_state: None,
                                formatted_filesystem: target_vol.filesystem.clone(),
                                format_backend_used: None,
                                partial_state: None,
                                compensation: CompensationStatus::Succeeded,
                                compensation_detail: Some(detail),
                            }),
                        );
                    }
                    Err(rebind_err) => {
                        let detail =
                            format!("尝试回绑原盘符 {old_canon} 也失败：{rebind_err}，卷当前处于无盘符状态");
                        return make_crud_error_receipt(
                            plan,
                            "drive_letter",
                            "SET_MOUNT_POINT_FAILED_COMPENSATION_FAILED",
                            format!("绑定新盘符 {new_mp} 失败：{bind_err}；{detail}"),
                            bitlocker_status,
                            warnings,
                            Some(diagnostics),
                            Some(CrudOpResult {
                                operation_tag: "change_drive_letter".to_string(),
                                affected_partition: Some(*target),
                                volume_guid: Some(vol_guid),
                                effective_drive_letter: None,
                                applied_label: None,
                                hidden_state: None,
                                formatted_filesystem: target_vol.filesystem.clone(),
                                format_backend_used: None,
                                partial_state: Some("old_letter_removed_no_letter_bound".to_string()),
                                compensation: CompensationStatus::Failed,
                                compensation_detail: Some(detail),
                            }),
                        );
                    }
                }
            }
            return make_error_receipt(
                plan,
                "drive_letter",
                "SET_MOUNT_POINT_FAILED",
                format!("绑定新盘符 {new_mp} 失败：{bind_err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    progress.report("completed", 100.0, 100, 100, 0, "盘符变更完成");
    let message = match (&actual_old, &validated_new) {
        (Some(o), Some(n)) => format!("已将盘符从 {o} 变更至 {n}"),
        (Some(o), None) => format!("已卸载盘符 {o}"),
        (None, Some(n)) => format!("已为卷分配盘符 {n}"),
        (None, None) => "无盘符变更".to_string(),
    };
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message,
        warnings,
        bitlocker_status,
        snapshot_sha256: None,
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "change_drive_letter".to_string(),
            affected_partition: Some(*target),
            volume_guid: Some(vol_guid),
            effective_drive_letter: validated_new,
            applied_label: None,
            hidden_state: None,
            formatted_filesystem: target_vol.filesystem.clone(),
            format_backend_used: None,
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}

/// Executes `DiskOpKind::SetPartitionHidden` (GPT `NO_DRIVE_LETTER` bit 63 only) with mandatory
/// pre-write `.rslim-diskbak` snapshot, drive-letter removal on hide, kernel refresh, and
/// post-write bit-63 verification.
pub fn execute_set_partition_hidden<D, R, P>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &R,
    prop_backend: &mut P,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    R: RollbackPathResolver,
    P: VolumePropertyBackend,
{
    let DiskOpKind::SetPartitionHidden {
        target,
        hidden,
        assign_drive_letter_on_unhide,
        user_session_occupied_letters,
        backup_path: backup_path_str,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 SetPartitionHidden 操作调用了 execute_set_partition_hidden".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 5.0, 0, 100, 0, "正在执行整盘 BitLocker 与保护分区校验");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let target_part = match verify_target_partition_locator(&live, target) {
        Ok(p) => p,
        Err(msg) => {
            return make_error_receipt(
                plan,
                "topology",
                "TARGET_PARTITION_MISMATCH",
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    if let Err(err) = compute_gpt_hidden_attributes(target_part, *hidden) {
        return make_error_receipt(
            plan,
            "topology",
            err.error_code(),
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let target_vol_opt = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == target.expected_starting_offset)
        .cloned();

    if live
        .protected_system_offsets
        .contains(&target.expected_starting_offset)
        || is_protected_partition_entry(target_part)
        || target_vol_opt
            .as_ref()
            .is_some_and(|v| v.is_system_volume || is_volume_c_root(v))
    {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            format!(
                "目标分区 #{} 属于受保护系统/引导/ESP/MSR/WinRE/页文件/休眠/转储卷，严禁切换隐藏属性",
                target.partition_number
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let validated_unhide_letter = if !*hidden {
        if let Some(ref raw_letter) = assign_drive_letter_on_unhide {
            let admin_occupied = match prop_backend.query_admin_occupied_letters() {
                Ok(list) => list,
                Err(err) => {
                    return make_error_receipt(
                        plan,
                        "drive_letter",
                        "ADMIN_DRIVE_QUERY_FAILED",
                        format!("无法查询管理员会话已占盘符：{err}"),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            };
            match validate_assignable_drive_letter(
                raw_letter,
                user_session_occupied_letters,
                &admin_occupied,
            ) {
                Ok(canon) => Some(canon),
                Err(err) => {
                    return make_error_receipt(
                        plan,
                        "drive_letter",
                        "DRIVE_LETTER_CONFLICT",
                        err,
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    // Enforce rollback path isolation against the target volume (other unaffected online volumes
    // on the same disk remain allowed under `RollbackScope::SinglePartitionTableChange`).
    let backup_path = Path::new(backup_path_str);
    match path_contains_symlink_or_reparse(backup_path) {
        Ok(true) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "REPARSE_PATH_BLOCKED",
                "回滚快照路径包含符号链接或 NTFS 重解析点，已拒绝执行".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        Ok(false) => {}
        Err(err) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                format!("回滚快照路径重解析点核验失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }
    let affected_vols: Vec<LiveVolumeInfo> = target_vol_opt.iter().cloned().collect();
    let rb_ctx = match resolver.resolve_backup_path(
        backup_path,
        plan.target_disk_number,
        &affected_vols,
    ) {
        Ok(ctx) => ctx,
        Err(err) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &rb_ctx) {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "ROLLBACK_POLICY_REJECTED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    progress.report("snapshot", 25.0, 20, 100, 0, "正在捕获写前 .rslim-diskbak 快照");
    let (encoded, snapshot) = match capture_metadata_snapshot(plan, device, &live) {
        Ok(pair) => pair,
        Err(err) => {
            return make_error_receipt(
                plan,
                "snapshot",
                "SNAPSHOT_CAPTURE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = persist_snapshot_atomically(backup_path, &encoded, &snapshot.file_sha256) {
        return make_error_receipt(
            plan,
            "snapshot",
            "SNAPSHOT_PERSIST_FAILED",
            err,
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let existing_drive_letter = target_vol_opt
        .as_ref()
        .and_then(|v| canonical_letter_from_mount_points(&v.mount_points));
    let target_vol_guid = target_vol_opt
        .as_ref()
        .map(|v| ensure_trailing_backslash(&v.volume_guid_path));

    // When hiding: remove any online drive letter first (folder mount points stay intact).
    let mut removed_drive_letter: Option<String> = None;
    if *hidden {
        if let (Some(ref letter), Some(ref vol_guid)) = (&existing_drive_letter, &target_vol_guid) {
            progress.report("drive_letter", 45.0, 40, 100, 0, "隐藏前正在同步卸载盘符");
            let mp = format!("{letter}\\");
            if let Err(err) = prop_backend.delete_mount_point(&mp, vol_guid) {
                return make_error_receipt(
                    plan,
                    "drive_letter",
                    "DELETE_MOUNT_POINT_FAILED",
                    format!("隐藏前卸载盘符 {mp} 失败：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
            removed_drive_letter = Some(letter.clone());
        }
    }

    progress.report(
        "gpt_attribute",
        65.0,
        60,
        100,
        0,
        if *hidden {
            "正在写入 GPT NO_DRIVE_LETTER（bit 63）隐藏属性"
        } else {
            "正在清除 GPT NO_DRIVE_LETTER（bit 63）隐藏属性"
        },
    );
    if let Err(err) = prop_backend.set_gpt_partition_no_drive_letter(
        target.partition_number,
        target.expected_starting_offset,
        target.expected_partition_length,
        *hidden,
    ) {
        if let (Some(old_letter), Some(ref vol_guid)) = (removed_drive_letter, &target_vol_guid) {
            let old_mp = format!("{old_letter}\\");
            let (comp_status, comp_detail) = match prop_backend.set_mount_point(&old_mp, vol_guid) {
                Ok(()) => (
                    CompensationStatus::Succeeded,
                    format!("已回绑原盘符 {old_letter}"),
                ),
                Err(rebind_err) => (
                    CompensationStatus::Failed,
                    format!("回绑原盘符 {old_letter} 失败：{rebind_err}"),
                ),
            };
            return make_crud_error_receipt(
                plan,
                "gpt_attribute",
                "SET_GPT_HIDDEN_FAILED",
                format!("更新 GPT 隐藏属性失败：{err}；{comp_detail}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(CrudOpResult {
                    operation_tag: "set_partition_hidden".to_string(),
                    affected_partition: Some(*target),
                    volume_guid: target_vol_guid.clone(),
                    effective_drive_letter: if comp_status == CompensationStatus::Succeeded {
                        Some(old_letter)
                    } else {
                        None
                    },
                    applied_label: None,
                    hidden_state: Some(false),
                    formatted_filesystem: target_vol_opt.as_ref().and_then(|v| v.filesystem.clone()),
                    format_backend_used: None,
                    partial_state: (comp_status == CompensationStatus::Failed)
                        .then(|| "drive_letter_removed_attribute_unchanged".to_string()),
                    compensation: comp_status,
                    compensation_detail: Some(comp_detail),
                }),
            );
        }
        return make_error_receipt(
            plan,
            "gpt_attribute",
            "SET_GPT_HIDDEN_FAILED",
            format!("更新 GPT 隐藏属性失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    if let Err(err) = device.flush() {
        return make_error_receipt(
            plan,
            "flush",
            "DISK_FLUSH_FAILED",
            format!("FlushFileBuffers(hDisk) 失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let ready_vol = if *hidden {
        if let Err(err) = device.update_properties() {
            return make_error_receipt(
                plan,
                "refresh",
                "UPDATE_PROPERTIES_FAILED",
                format!("IOCTL_DISK_UPDATE_PROPERTIES 失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        None
    } else {
        match prop_backend.update_disk_properties_and_wait_volume(
            plan.target_disk_number,
            target.expected_starting_offset,
            target.expected_partition_length,
        ) {
            Ok(v) => v,
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "refresh",
                    "UPDATE_PROPERTIES_FAILED",
                    format!("刷新分区表并等待卷就绪失败：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    };

    // Re-read live layout to verify bit 63 actually persisted on disk.
    let (_, _, live_parts) = match device.query_live_layout_brief() {
        Ok(brief) => brief,
        Err(err) => {
            return make_error_receipt(
                plan,
                "verify",
                "HIDDEN_VERIFY_FAILED",
                format!("回查分区表确认 bit 63 失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    let persisted_hidden = live_parts
        .iter()
        .find(|p| {
            p.partition_number == target.partition_number
                && p.starting_offset == target.expected_starting_offset
        })
        .map(|p| is_gpt_partition_hidden(p.gpt_attributes));
    if persisted_hidden != Some(*hidden) {
        return make_error_receipt(
            plan,
            "verify",
            "HIDDEN_VERIFY_FAILED",
            format!("回查发现 GPT NO_DRIVE_LETTER（bit 63）状态未按预期落盘（期望 hidden={hidden}，实测 {persisted_hidden:?}）"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let final_vol_guid = ready_vol
        .as_ref()
        .map(|v| ensure_trailing_backslash(&v.volume_guid_path))
        .or(target_vol_guid);
    let mut effective_letter = if *hidden {
        None
    } else {
        ready_vol
            .as_ref()
            .and_then(|v| canonical_letter_from_mount_points(&v.mount_points))
            .or(existing_drive_letter)
    };

    if !*hidden {
        if let Some(ref assign_canon) = validated_unhide_letter {
            let Some(ref vguid) = final_vol_guid else {
                return make_crud_error_receipt(
                    plan,
                    "drive_letter",
                    "TARGET_VOLUME_NOT_READY",
                    format!("已清除隐藏位，但未等到目标卷就绪，未能绑定盘符 {assign_canon}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "set_partition_hidden".to_string(),
                        affected_partition: Some(*target),
                        volume_guid: None,
                        effective_drive_letter: None,
                        applied_label: None,
                        hidden_state: Some(false),
                        formatted_filesystem: None,
                        format_backend_used: None,
                        partial_state: Some("unhidden_but_volume_not_ready_for_letter".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            };
            progress.report("drive_letter", 90.0, 90, 100, 0, "正在为已取消隐藏的卷绑定盘符");
            let mp = format!("{assign_canon}\\");
            if let Err(err) = prop_backend.set_mount_point(&mp, vguid) {
                return make_crud_error_receipt(
                    plan,
                    "drive_letter",
                    "SET_MOUNT_POINT_FAILED",
                    format!("已清除隐藏位，但绑定盘符 {mp} 失败：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "set_partition_hidden".to_string(),
                        affected_partition: Some(*target),
                        volume_guid: Some(vguid.clone()),
                        effective_drive_letter: effective_letter,
                        applied_label: None,
                        hidden_state: Some(false),
                        formatted_filesystem: ready_vol
                            .as_ref()
                            .or(target_vol_opt.as_ref())
                            .and_then(|v| v.filesystem.clone()),
                        format_backend_used: None,
                        partial_state: Some("unhidden_but_drive_letter_bind_failed".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            }
            effective_letter = Some(assign_canon.clone());
        }
    }

    progress.report("completed", 100.0, 100, 100, 0, "GPT 隐藏属性切换完成");
    let message = if *hidden {
        format!("已隐藏 GPT 分区 #{} 并回查确认 bit 63 已置位", target.partition_number)
    } else {
        match &effective_letter {
            Some(l) => format!("已取消隐藏 GPT 分区 #{} 并绑定盘符 {l}", target.partition_number),
            None => format!("已取消隐藏 GPT 分区 #{}", target.partition_number),
        }
    };
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message,
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot.file_sha256),
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "set_partition_hidden".to_string(),
            affected_partition: Some(*target),
            volume_guid: final_vol_guid,
            effective_drive_letter: effective_letter,
            applied_label: None,
            hidden_state: Some(*hidden),
            formatted_filesystem: ready_vol
                .as_ref()
                .or(target_vol_opt.as_ref())
                .and_then(|v| v.filesystem.clone()),
            format_backend_used: None,
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}

// ============================================================================
// Batch 3A Heavy Partition CRUD: CreatePartition / FormatPartition / DeletePartition
// ============================================================================

/// Error returned by the Storage WMI (`ROOT\Microsoft\Windows\Storage` `MSFT_Volume::Format`) channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmiFormatError {
    /// WMI/COM service unavailable or `MSFT_Volume` provider unreachable: triggers `format.com /V:` fallback.
    ServiceUnavailable(String),
    /// WMI connected cleanly, invoked `Format`, and the operation returned a non-zero error: do NOT fall back.
    FormatFailed(String),
}

/// Platform-abstracted dual-channel quick-format backend.
pub trait VolumeFormatBackend {
    /// Primary channel: Storage WMI `MSFT_Volume::Format(FileSystem, FileSystemLabel, AllocationUnitSize, Full=false, Force=false)`.
    fn format_volume_wmi(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        label: &str,
        allocation_unit_size: Option<u32>,
    ) -> Result<(), WmiFormatError>;

    /// Fallback channel (enabled strictly when WMI service is unavailable):
    /// invokes `%SystemRoot%\System32\format.com <vol_no_slash> /FS:<FS> /Q /Y /V:` with empty label
    /// and checks exit code `0` ONLY (zero stdout text parsing).
    fn format_volume_cli_empty_label(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        allocation_unit_size: Option<u32>,
    ) -> Result<(), BackendIoError>;
}

/// Stub backend used by legacy compatibility wrappers that do not enable Batch 3A formatting.
pub struct UnsupportedVolumeFormatBackend;

impl VolumeFormatBackend for UnsupportedVolumeFormatBackend {
    fn format_volume_wmi(
        &mut self,
        _volume_guid_path: &str,
        _filesystem: TargetFileSystem,
        _label: &str,
        _allocation_unit_size: Option<u32>,
    ) -> Result<(), WmiFormatError> {
        Err(WmiFormatError::FormatFailed(
            "当前调用路径未启用 WMI 卷格式化后端".to_string(),
        ))
    }

    fn format_volume_cli_empty_label(
        &mut self,
        _volume_guid_path: &str,
        _filesystem: TargetFileSystem,
        _allocation_unit_size: Option<u32>,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(
            None,
            "当前调用路径未启用 format.com 兜底格式化后端",
        ))
    }
}

/// Platform-abstracted backend for partition-table slot creation/deletion and safety probes.
pub trait PartitionCrudBackend {
    fn create_partition_in_table(
        &mut self,
        planned: &PlannedNewPartitionSlot,
        logical_sector_size: u32,
    ) -> Result<(), BackendIoError>;

    fn delete_partition_in_table(
        &mut self,
        target: &PartitionLocator,
    ) -> Result<(), BackendIoError>;

    /// Returns partition starting offsets on `disk_number` hosting RepoSlim's own executable or
    /// `APPDATA` / `LOCALAPPDATA` directories so destructive ops never wipe the running app.
    fn query_self_protected_offsets(&mut self, disk_number: u32) -> Result<Vec<u64>, String>;

    /// Checks whether any incomplete `.rslim-shiftjournal` targets `disk_number` (Fail-Closed).
    fn check_incomplete_shift_journal(
        &mut self,
        disk_number: u32,
        fingerprint: &DiskFingerprint,
        backup_dir: Option<&Path>,
    ) -> Result<Option<String>, String>;

    /// Polls until the newly created partition's volume GUID appears online.
    fn wait_for_created_partition_volume(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError>;
}

/// Stub backend used by legacy compatibility wrappers that do not enable Batch 3A heavy CRUD.
pub struct UnsupportedPartitionCrudBackend;

impl PartitionCrudBackend for UnsupportedPartitionCrudBackend {
    fn create_partition_in_table(
        &mut self,
        _planned: &PlannedNewPartitionSlot,
        _logical_sector_size: u32,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(
            None,
            "当前调用路径未启用新建分区写表后端",
        ))
    }

    fn delete_partition_in_table(
        &mut self,
        _target: &PartitionLocator,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(
            None,
            "当前调用路径未启用删除分区写表后端",
        ))
    }

    fn query_self_protected_offsets(&mut self, _disk_number: u32) -> Result<Vec<u64>, String> {
        Ok(Vec::new())
    }

    fn check_incomplete_shift_journal(
        &mut self,
        _disk_number: u32,
        _fingerprint: &DiskFingerprint,
        _backup_dir: Option<&Path>,
    ) -> Result<Option<String>, String> {
        Ok(None)
    }

    fn wait_for_created_partition_volume(
        &mut self,
        _disk_number: u32,
        _starting_offset: u64,
        _partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Err(BackendIoError::new(
            None,
            "当前调用路径未启用新建分区卷轮询后端",
        ))
    }
}

/// Scans `dir` (skipping symlinks/reparse points) for any incomplete or unreadable
/// `.rslim-shiftjournal` associated with `disk_number` (Fail-Closed).
pub fn scan_dir_for_incomplete_shift_journal(
    dir: &Path,
    disk_number: u32,
    fingerprint: &DiskFingerprint,
) -> Result<Option<String>, String> {
    if !dir.exists() {
        return Ok(None);
    }
    if path_contains_symlink_or_reparse(dir)? {
        return Ok(Some(format!(
            "灾备目录 {} 含符号链接/重解析点，无法安全核验 .rslim-shiftjournal 状态",
            dir.display()
        )));
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            return Ok(Some(format!(
                "无法枚举灾备目录 {} 以核验 .rslim-shiftjournal：{e}",
                dir.display()
            )));
        }
    };
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                return Ok(Some(format!("读取灾备目录项失败：{e}")));
            }
        };
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        if !file_name
            .to_ascii_lowercase()
            .ends_with(SHIFT_JOURNAL_EXTENSION)
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Ok(Some(format!(
                "检测到无法读取元数据的续传日志：{file_name}（Fail-Closed 阻断）"
            )));
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        if meta.len() > MAX_SHIFT_JOURNAL_BYTES as u64 {
            return Ok(Some(format!(
                "检测到异常超大的续传日志 {file_name}（Fail-Closed 阻断）"
            )));
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                return Ok(Some(format!(
                    "无法读取续传日志 {file_name}：{e}（Fail-Closed 阻断）"
                )));
            }
        };
        let verified = match decode_and_verify_shift_journal(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return Ok(Some(format!(
                    "检测到损坏或无法校验的续传日志 {file_name}：{e}（Fail-Closed 阻断）"
                )));
            }
        };
        if matches!(verified.record.phase, ShiftJournalPhase::Completed) {
            continue;
        }
        let matches_disk = verified.record.target_disk_number == disk_number
            || (verified.record.disk_length_bytes == fingerprint.disk_length_bytes
                && verified.record.serial_number.is_some()
                && verified.record.serial_number == fingerprint.serial_number);
        if matches_disk {
            return Ok(Some(format!(
                "检测到目标盘 PhysicalDrive{disk_number} 存在未完成的分区平移事务日志 {file_name}（阶段 {:?}），请先完成断点续传",
                verified.record.phase
            )));
        }
    }
    Ok(None)
}

fn target_fs_display_name(fs: TargetFileSystem) -> &'static str {
    match fs {
        TargetFileSystem::Ntfs => "NTFS",
        TargetFileSystem::ExFat => "exFAT",
        TargetFileSystem::Fat32 => "FAT32",
    }
}

fn execute_dual_channel_quick_format<P, F>(
    vol_guid_with_slash: &str,
    spec: &QuickFormatSpec,
    prop_backend: &mut P,
    format_backend: &mut F,
    warnings: &mut Vec<String>,
) -> Result<(String, String, String), String>
where
    P: VolumePropertyBackend,
    F: VolumeFormatBackend,
{
    let canon_label = validate_volume_label(spec.filesystem, &spec.volume_label)?;
    let fs_name = target_fs_display_name(spec.filesystem).to_string();

    match format_backend.format_volume_wmi(
        vol_guid_with_slash,
        spec.filesystem,
        &canon_label,
        spec.allocation_unit_size,
    ) {
        Ok(()) => Ok(("wmi_msft_volume".to_string(), canon_label, fs_name)),
        Err(WmiFormatError::FormatFailed(msg)) => Err(format!("WMI 快速格式化失败：{msg}")),
        Err(WmiFormatError::ServiceUnavailable(wmi_err)) => {
            warnings.push(format!(
                "Storage WMI 服务不可用（{wmi_err}），已自动切换至 format.com /V: + SetVolumeLabelW 兜底通道"
            ));
            format_backend
                .format_volume_cli_empty_label(
                    vol_guid_with_slash,
                    spec.filesystem,
                    spec.allocation_unit_size,
                )
                .map_err(|e| format!("format.com /V: 兜底格式化失败：{e}"))?;
            prop_backend
                .set_volume_label(vol_guid_with_slash, &canon_label)
                .map_err(|e| {
                    format!("format.com 格式化成功，但后续 SetVolumeLabelW 写入卷标失败：{e}")
                })?;
            Ok(("format_com_fallback".to_string(), canon_label, fs_name))
        }
    }
}

fn ranges_overlap_bytes(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

fn is_system_reserved_letter(canon_letter: &str) -> bool {
    matches!(canon_letter, "A:" | "B:" | "C:")
}

/// Executes `DiskOpKind::CreatePartition` with full anti-TOCTOU pre-zeroing, honest failure
/// receipts, optional GPT bit-63 popup suppression, dual-channel quick format (NEVER deleting
/// the created table slot on format failure), and dual-session drive letter assignment.
#[allow(clippy::too_many_arguments)]
pub fn execute_create_partition<D, L, R, P, F, C>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    prop_backend: &mut P,
    format_backend: &mut F,
    crud_backend: &mut C,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    P: VolumePropertyBackend,
    F: VolumeFormatBackend,
    C: PartitionCrudBackend,
{
    let DiskOpKind::CreatePartition {
        starting_offset,
        partition_length,
        format,
        drive_letter,
        user_session_occupied_letters,
        backup_path: backup_path_str,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 CreatePartition 操作调用了 execute_create_partition".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 5.0, 0, 100, 0, "正在核验目标磁盘指纹与 BitLocker 安全门禁");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let mut warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    if matches!(
        live.fingerprint.partition_style,
        PartitionStyle::Raw | PartitionStyle::Unknown
    ) {
        return make_error_receipt(
            plan,
            "topology",
            "UNSUPPORTED_PARTITION_STYLE",
            "目标磁盘尚未初始化为 GPT 或 MBR 分区表，禁止新建分区".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let backup_path = Path::new(backup_path_str);
    match crud_backend.check_incomplete_shift_journal(
        plan.target_disk_number,
        &live.fingerprint,
        backup_path.parent(),
    ) {
        Ok(Some(detail)) => {
            return make_error_receipt(
                plan,
                "preflight",
                "INCOMPLETE_SHIFT_JOURNAL_BLOCKED",
                detail,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        Ok(None) => {}
        Err(err) => {
            return make_error_receipt(
                plan,
                "preflight",
                "INCOMPLETE_SHIFT_JOURNAL_CHECK_FAILED",
                format!("核验 .rslim-shiftjournal 状态失败（Fail-Closed）：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    // Pre-validate optional quick-format label.
    if let Some(ref spec) = format {
        if let Err(msg) = validate_volume_label(spec.filesystem, &spec.volume_label) {
            return make_error_receipt(
                plan,
                "preflight",
                "INVALID_VOLUME_LABEL",
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    // Pre-validate optional drive letter against both user and admin sessions.
    let validated_drive_letter = if let Some(ref raw_letter) = drive_letter {
        let admin_occupied = match prop_backend.query_admin_occupied_letters() {
            Ok(list) => list,
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "drive_letter",
                    "ADMIN_DRIVE_QUERY_FAILED",
                    format!("无法查询管理员会话已占盘符：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        };
        match validate_assignable_drive_letter(
            raw_letter,
            user_session_occupied_letters,
            &admin_occupied,
        ) {
            Ok(canon) => Some(canon),
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "drive_letter",
                    "DRIVE_LETTER_CONFLICT",
                    err,
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    } else {
        None
    };

    let mut rand_bytes = [0u8; 16];
    if let Err(err) = getrandom::fill(&mut rand_bytes) {
        return make_error_receipt(
            plan,
            "preflight",
            "CSPRNG_FAILED",
            format!("生成 GPT 分区 GUID 随机字节失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let planned = match plan_new_partition_slot(
        &live,
        *starting_offset,
        *partition_length,
        format.as_ref(),
        rand_bytes,
    ) {
        Ok(p) => p,
        Err(err) => {
            return make_error_receipt(
                plan,
                "geometry",
                err.error_code(),
                err.to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    // Rollback policy + atomic `.rslim-diskbak` capture (no existing volume is affected).
    let ctx = match resolver.resolve_backup_path(backup_path, plan.target_disk_number, &[]) {
        Ok(c) => c,
        Err(err) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &ctx) {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "ROLLBACK_POLICY_REJECTED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    progress.report("snapshot", 18.0, 15, 100, 0, "正在捕获新建分区前 .rslim-diskbak 快照");
    let (encoded_snap, snapshot) = match capture_metadata_snapshot(plan, device, &live) {
        Ok(pair) => pair,
        Err(err) => {
            return make_error_receipt(
                plan,
                "snapshot",
                "SNAPSHOT_CAPTURE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) =
        persist_snapshot_atomically(backup_path, &encoded_snap, &snapshot.file_sha256)
    {
        return make_error_receipt(
            plan,
            "snapshot",
            "SNAPSHOT_PERSIST_FAILED",
            err,
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Anti-TOCTOU re-inspection on the SAME handle right before pre-zeroing unallocated space.
    progress.report("pre_zero", 30.0, 28, 100, 0, "正在复核未分配空隙并预清零首尾扇区");
    let live_recheck = match device.query_live_inspection() {
        Ok(l) => l,
        Err(err) => {
            return make_error_receipt(
                plan,
                "pre_zero",
                "INSPECTION_FAILED",
                format!("预清零前复查实盘布局失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(mismatch) = live.fingerprint.verify_against(&live_recheck.fingerprint) {
        return make_error_receipt(
            plan,
            "pre_zero",
            "UNALLOCATED_GAP_CHANGED_TOCTOU",
            format!("预清零前检测到实盘布局已变化（TOCTOU）：{mismatch}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    for part in &live_recheck.partitions {
        if part.partition_length > 0
            && ranges_overlap_bytes(
                *starting_offset,
                *partition_length,
                part.starting_offset,
                part.partition_length,
            )
        {
            return make_error_receipt(
                plan,
                "pre_zero",
                "UNALLOCATED_GAP_CHANGED_TOCTOU",
                format!(
                    "预清零前发现目标区间与现存分区（偏移 0x{:X}）重叠，已零写入中止",
                    part.starting_offset
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }
    for vol in &live_recheck.volumes {
        if vol.extent_length > 0
            && ranges_overlap_bytes(
                *starting_offset,
                *partition_length,
                vol.starting_offset,
                vol.extent_length,
            )
        {
            return make_error_receipt(
                plan,
                "pre_zero",
                "UNALLOCATED_GAP_CHANGED_TOCTOU",
                format!(
                    "预清零前发现目标区间与现存卷（偏移 0x{:X}）重叠，已零写入中止",
                    vol.starting_offset
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let sec_u64 = u64::from(live_recheck.logical_sector_size);
    let (usable_start, usable_end) = match live_recheck.fingerprint.partition_style {
        PartitionStyle::Gpt => {
            let first = live_recheck.gpt_first_usable_lba.unwrap_or(0);
            let last = live_recheck.gpt_last_usable_lba.unwrap_or(0);
            (
                first.saturating_mul(sec_u64),
                last.saturating_add(1).saturating_mul(sec_u64),
            )
        }
        _ => (sec_u64, live_recheck.fingerprint.disk_length_bytes),
    };
    let zero_ranges = match compute_pre_zero_ranges(
        *starting_offset,
        *partition_length,
        live_recheck.logical_sector_size,
        usable_start,
        usable_end,
    ) {
        Ok(r) => r,
        Err(err) => {
            return make_error_receipt(
                plan,
                "pre_zero",
                err.error_code(),
                err.to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    const ZERO_CHUNK_BYTES: usize = 256 * 1024;
    let zero_buf = vec![0u8; ZERO_CHUNK_BYTES];
    for (range_start, range_len) in zero_ranges {
        let mut written = 0u64;
        while written < range_len {
            let step = (range_len - written).min(ZERO_CHUNK_BYTES as u64) as usize;
            let write_off = range_start + written;
            match device.write_exact_at_checked(write_off, &zero_buf[..step]) {
                Ok(()) => written += step as u64,
                Err(BlockWriteError::AccessDenied(msg)) => {
                    return make_error_receipt(
                        plan,
                        "pre_zero",
                        "UNALLOCATED_GAP_CHANGED_TOCTOU",
                        format!(
                            "预清零未分配区（偏移 0x{write_off:X}）遭遇拒绝访问，疑似区间已被系统卷占用；已中止写表：{msg}"
                        ),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
                Err(BlockWriteError::Other(msg)) => {
                    return make_error_receipt(
                        plan,
                        "pre_zero",
                        "PRE_ZERO_WRITE_FAILED",
                        format!("预清零未分配区（偏移 0x{write_off:X}）失败，未修改分区表：{msg}"),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            }
        }
    }
    if let Err(err) = device.flush() {
        return make_crud_error_receipt(
            plan,
            "pre_zero",
            "PRE_ZERO_FLUSH_FAILED",
            format!("未分配区已预清零，但 FlushFileBuffers 失败，尚未写入分区表：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(CrudOpResult {
                operation_tag: "create_partition".to_string(),
                affected_partition: None,
                volume_guid: None,
                effective_drive_letter: None,
                applied_label: None,
                hidden_state: None,
                formatted_filesystem: None,
                format_backend_used: None,
                partial_state: Some("unallocated_gap_prezeroed_table_write_failed".to_string()),
                compensation: CompensationStatus::None,
                compensation_detail: None,
            }),
        );
    }

    // Write the new partition slot into the partition table.
    progress.report("table_write", 50.0, 48, 100, 0, "正在写入新分区表项");
    if let Err(err) = crud_backend.create_partition_in_table(&planned, live_recheck.logical_sector_size) {
        return make_crud_error_receipt(
            plan,
            "table_write",
            "CREATE_PARTITION_TABLE_WRITE_FAILED",
            format!("未分配区已预清零但分区表写入失败，现存分区未受影响：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(CrudOpResult {
                operation_tag: "create_partition".to_string(),
                affected_partition: None,
                volume_guid: None,
                effective_drive_letter: None,
                applied_label: None,
                hidden_state: None,
                formatted_filesystem: None,
                format_backend_used: None,
                partial_state: Some("unallocated_gap_prezeroed_table_write_failed".to_string()),
                compensation: CompensationStatus::None,
                compensation_detail: None,
            }),
        );
    }
    if let Err(err) = device.flush() {
        return make_crud_error_receipt(
            plan,
            "flush",
            "DISK_FLUSH_FAILED",
            format!("新分区表项已提交，但 FlushFileBuffers(hDisk) 失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(CrudOpResult {
                operation_tag: "create_partition".to_string(),
                affected_partition: None,
                volume_guid: None,
                effective_drive_letter: None,
                applied_label: None,
                hidden_state: planned.temp_no_drive_letter_applied.then_some(true),
                formatted_filesystem: None,
                format_backend_used: None,
                partial_state: Some("partition_created_flush_failed".to_string()),
                compensation: CompensationStatus::None,
                compensation_detail: None,
            }),
        );
    }
    if let Err(err) = device.update_properties() {
        return make_crud_error_receipt(
            plan,
            "refresh",
            "UPDATE_PROPERTIES_FAILED",
            format!("新分区表项已写入，但 IOCTL_DISK_UPDATE_PROPERTIES 失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(CrudOpResult {
                operation_tag: "create_partition".to_string(),
                affected_partition: None,
                volume_guid: None,
                effective_drive_letter: None,
                applied_label: None,
                hidden_state: planned.temp_no_drive_letter_applied.then_some(true),
                formatted_filesystem: None,
                format_backend_used: None,
                partial_state: Some("partition_created_refresh_failed".to_string()),
                compensation: CompensationStatus::None,
                compensation_detail: None,
            }),
        );
    }

    // Confirm partition table landing by (starting_offset, partition_length).
    let created_locator = match device.query_live_layout_brief() {
        Ok((_, _, live_parts)) => live_parts
            .into_iter()
            .find(|p| {
                !p.is_mbr_extended_container
                    && !p.is_mbr_ebr_link
                    && p.starting_offset == *starting_offset
                    && p.partition_length == *partition_length
            })
            .map(|p| PartitionLocator {
                partition_number: p.partition_number,
                expected_starting_offset: p.starting_offset,
                expected_partition_length: p.partition_length,
            }),
        Err(_) => None,
    };

    let created_vol = match crud_backend.wait_for_created_partition_volume(
        plan.target_disk_number,
        *starting_offset,
        *partition_length,
    ) {
        Ok(Some(v)) => Some(v),
        Ok(None) => None,
        Err(err) => {
            warnings.push(format!("等待新建分区卷 GUID 就绪时发生异常：{err}"));
            None
        }
    };

    // MBR popup/race cleanup: remove any MountMgr auto-assigned non-target drive letter.
    let mut current_vol_guid = created_vol
        .as_ref()
        .map(|v| ensure_trailing_backslash(&v.volume_guid_path));
    let mut effective_letter = created_vol
        .as_ref()
        .and_then(|v| canonical_letter_from_mount_points(&v.mount_points));
    if planned.style == PartitionStyle::Mbr {
        if let (Some(ref assigned), Some(ref vol_guid)) = (&effective_letter, &current_vol_guid) {
            let should_remove = !is_system_reserved_letter(assigned)
                && (format.is_some()
                    || validated_drive_letter
                        .as_deref()
                        .is_some_and(|want| want != assigned.as_str()));
            if should_remove {
                let mp = format!("{assigned}\\");
                match prop_backend.delete_mount_point(&mp, vol_guid) {
                    Ok(()) => effective_letter = None,
                    Err(err) => warnings.push(format!(
                        "移除 MBR 新建分区自动分配的临时盘符 {mp} 失败：{err}"
                    )),
                }
            }
        }
    }

    // Optional quick format (probe lock & immediately release before WMI/format.com!).
    let mut applied_label: Option<String> = None;
    let mut formatted_fs: Option<String> = None;
    let mut format_backend_used: Option<String> = None;

    if let Some(ref spec) = format {
        let Some(ref vol) = created_vol else {
            return make_crud_error_receipt(
                plan,
                "format",
                "FORMAT_AFTER_CREATE_FAILED",
                "新分区已落表，但未能在超时内绑定卷 GUID 以执行快速格式化（未删表回滚）"
                    .to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(CrudOpResult {
                    operation_tag: "create_partition".to_string(),
                    affected_partition: created_locator,
                    volume_guid: None,
                    effective_drive_letter: effective_letter,
                    applied_label: None,
                    hidden_state: planned.temp_no_drive_letter_applied.then_some(true),
                    formatted_filesystem: None,
                    format_backend_used: None,
                    partial_state: Some("partition_created_format_failed".to_string()),
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                }),
            );
        };
        let vol_guid = ensure_trailing_backslash(&vol.volume_guid_path);
        progress.report("format", 65.0, 60, 100, 0, "正在探锁并执行双通道快速格式化");
        if let Err(err) = locker.probe_lock_unlock(std::slice::from_ref(vol)) {
            return make_crud_error_receipt(
                plan,
                "format",
                "FORMAT_AFTER_CREATE_FAILED",
                format!("新分区已创建但格式化前探锁失败（未删表回滚）：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(CrudOpResult {
                    operation_tag: "create_partition".to_string(),
                    affected_partition: created_locator,
                    volume_guid: Some(vol_guid),
                    effective_drive_letter: effective_letter,
                    applied_label: None,
                    hidden_state: planned.temp_no_drive_letter_applied.then_some(true),
                    formatted_filesystem: None,
                    format_backend_used: None,
                    partial_state: Some("partition_created_format_failed".to_string()),
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                }),
            );
        }
        match execute_dual_channel_quick_format(
            &vol_guid,
            spec,
            prop_backend,
            format_backend,
            &mut warnings,
        ) {
            Ok((backend_used, label, fs_name)) => {
                format_backend_used = Some(backend_used);
                applied_label = Some(label);
                formatted_fs = Some(fs_name);
            }
            Err(err) => {
                // Step A0 invariant: NEVER delete the partition table entry when post-create format fails.
                return make_crud_error_receipt(
                    plan,
                    "format",
                    "FORMAT_AFTER_CREATE_FAILED",
                    format!("新分区已创建但快速格式化失败（未删表回滚）：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "create_partition".to_string(),
                        affected_partition: created_locator,
                        volume_guid: Some(vol_guid),
                        effective_drive_letter: effective_letter,
                        applied_label: None,
                        hidden_state: planned.temp_no_drive_letter_applied.then_some(true),
                        formatted_filesystem: None,
                        format_backend_used: None,
                        partial_state: Some("partition_created_format_failed".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            }
        }
    }

    // Clear temporary GPT bit 63 (`NO_DRIVE_LETTER`) applied during create+format.
    let mut final_hidden_state = planned.temp_no_drive_letter_applied.then_some(false);
    if planned.temp_no_drive_letter_applied {
        let part_num = created_locator.map_or(0, |l| l.partition_number);
        progress.report("gpt_attribute", 82.0, 80, 100, 0, "正在清除临时 GPT NO_DRIVE_LETTER 隐藏位");
        if let Err(err) = prop_backend.set_gpt_partition_no_drive_letter(
            part_num,
            *starting_offset,
            *partition_length,
            false,
        ) {
            return make_crud_error_receipt(
                plan,
                "gpt_attribute",
                "CLEAR_TEMP_HIDDEN_FAILED",
                format!("新分区已创建并格式化，但清除临时 GPT bit 63 失败：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(CrudOpResult {
                    operation_tag: "create_partition".to_string(),
                    affected_partition: created_locator,
                    volume_guid: current_vol_guid,
                    effective_drive_letter: effective_letter,
                    applied_label,
                    hidden_state: Some(true),
                    formatted_filesystem: formatted_fs,
                    format_backend_used,
                    partial_state: Some("partition_created_formatted_clear_hidden_failed".to_string()),
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                }),
            );
        }
        if let Err(err) = device.flush() {
            warnings.push(format!("清除临时 bit 63 后 FlushFileBuffers 警告：{err}"));
        }
        if let Ok(Some(ready_vol)) = prop_backend.update_disk_properties_and_wait_volume(
            plan.target_disk_number,
            *starting_offset,
            *partition_length,
        ) {
            current_vol_guid = Some(ensure_trailing_backslash(&ready_vol.volume_guid_path));
            if let Some(l) = canonical_letter_from_mount_points(&ready_vol.mount_points) {
                effective_letter = Some(l);
            }
        }
        final_hidden_state = Some(false);
    }

    // Bind requested drive letter after re-verifying dual-session conflicts.
    if let Some(ref target_letter) = validated_drive_letter {
        let admin_now = prop_backend.query_admin_occupied_letters().unwrap_or_default();
        if effective_letter.as_deref() != Some(target_letter.as_str()) {
            if let Err(err) = validate_assignable_drive_letter(
                target_letter,
                user_session_occupied_letters,
                &admin_now,
            ) {
                return make_crud_error_receipt(
                    plan,
                    "drive_letter",
                    "DRIVE_LETTER_CONFLICT",
                    format!("新分区已创建，但绑定盘符 {target_letter} 前检测到双会话冲突：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "create_partition".to_string(),
                        affected_partition: created_locator,
                        volume_guid: current_vol_guid,
                        effective_drive_letter: effective_letter,
                        applied_label,
                        hidden_state: final_hidden_state,
                        formatted_filesystem: formatted_fs,
                        format_backend_used,
                        partial_state: Some("partition_created_drive_letter_bind_failed".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            }
            let Some(ref vguid) = current_vol_guid else {
                return make_crud_error_receipt(
                    plan,
                    "drive_letter",
                    "TARGET_VOLUME_NOT_READY",
                    format!("新分区已创建，但未获取到卷 GUID，未能绑定盘符 {target_letter}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "create_partition".to_string(),
                        affected_partition: created_locator,
                        volume_guid: None,
                        effective_drive_letter: effective_letter,
                        applied_label,
                        hidden_state: final_hidden_state,
                        formatted_filesystem: formatted_fs,
                        format_backend_used,
                        partial_state: Some("partition_created_drive_letter_bind_failed".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            };
            progress.report("drive_letter", 92.0, 90, 100, 0, "正在绑定目标盘符");
            let mp = format!("{target_letter}\\");
            if let Err(err) = prop_backend.set_mount_point(&mp, vguid) {
                return make_crud_error_receipt(
                    plan,
                    "drive_letter",
                    "SET_MOUNT_POINT_FAILED",
                    format!("新分区已创建，但绑定盘符 {mp} 失败：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(CrudOpResult {
                        operation_tag: "create_partition".to_string(),
                        affected_partition: created_locator,
                        volume_guid: Some(vguid.clone()),
                        effective_drive_letter: effective_letter,
                        applied_label,
                        hidden_state: final_hidden_state,
                        formatted_filesystem: formatted_fs,
                        format_backend_used,
                        partial_state: Some("partition_created_drive_letter_bind_failed".to_string()),
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                    }),
                );
            }
            effective_letter = Some(target_letter.clone());
        }
    }

    progress.report("completed", 100.0, 100, 100, 0, "新建分区完成");
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: match (&formatted_fs, &effective_letter) {
            (Some(fs_name), Some(ltr)) => format!("新建分区并快速格式化为 {fs_name}，已挂载盘符 {ltr}"),
            (Some(fs_name), None) => format!("新建分区并快速格式化为 {fs_name}"),
            (None, Some(ltr)) => format!("新建 RAW 分区并已绑定盘符 {ltr}"),
            (None, None) => "新建 RAW 分区完成".to_string(),
        },
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot.file_sha256),
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "create_partition".to_string(),
            affected_partition: created_locator,
            volume_guid: current_vol_guid,
            effective_drive_letter: effective_letter,
            applied_label,
            hidden_state: final_hidden_state,
            formatted_filesystem: formatted_fs,
            format_backend_used,
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}

/// Executes `DiskOpKind::FormatPartition` using strictly read-only physical disk inspection,
/// per-volume BitLocker `NotEncrypted` verification, probe-lock-and-release, and dual-channel format.
pub fn execute_format_partition<D, L, P, F, C>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    prop_backend: &mut P,
    format_backend: &mut F,
    crud_backend: &mut C,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    P: VolumePropertyBackend,
    F: VolumeFormatBackend,
    C: PartitionCrudBackend,
{
    let DiskOpKind::FormatPartition { target, format } = &plan.operation else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 FormatPartition 操作调用了 execute_format_partition".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 10.0, 0, 100, 0, "正在校验目标卷安全门禁与 BitLocker 状态");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let mut warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let target_part = match verify_target_partition_locator(&live, target) {
        Ok(p) => p,
        Err(msg) => {
            return make_error_receipt(
                plan,
                "topology",
                "TARGET_PARTITION_MISMATCH",
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    if live
        .protected_system_offsets
        .contains(&target.expected_starting_offset)
        || is_protected_partition_entry(target_part)
    {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            format!(
                "目标分区 #{} 属于受保护系统/引导/ESP/MSR/WinRE/页文件/休眠/转储卷，严禁格式化",
                target.partition_number
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if let Err(err) = validate_partition_deletable(target_part) {
        return make_error_receipt(
            plan,
            "topology",
            err.error_code(),
            format!("目标分区类型不允许直接格式化：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    if let Ok(self_offsets) = crud_backend.query_self_protected_offsets(plan.target_disk_number) {
        if self_offsets.contains(&target.expected_starting_offset) {
            return make_error_receipt(
                plan,
                "topology",
                "REPOSLIM_SELF_VOLUME_BLOCKED",
                "目标卷存放着 RepoSlim 程序自身或 AppData 数据目录，严禁格式化".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let Some(target_vol) = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == target.expected_starting_offset)
    else {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            format!(
                "未找到偏移 0x{:X} 对应的联机目标卷，无法格式化",
                target.expected_starting_offset
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    if target_vol.is_system_volume || is_volume_c_root(target_vol) {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            "目标卷为系统卷（含 C:），严禁格式化".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if target_vol.extent_count != 1 {
        return make_error_receipt(
            plan,
            "topology",
            "MULTI_EXTENT_VOLUME_BLOCKED",
            format!(
                "目标卷跨越 {} 个物理区间（跨区/跨盘卷），严禁格式化",
                target_vol.extent_count
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if is_volume_locked(target_vol) {
        return make_error_receipt(
            plan,
            "bitlocker",
            "BITLOCKER_LOCKED_BLOCKED",
            "目标卷处于 BitLocker 已锁定状态，严禁格式化".to_string(),
            HelperBitLockerStatus::Locked,
            warnings,
            Some(diagnostics),
        );
    }

    if format.filesystem == TargetFileSystem::Fat32 {
        if live.logical_sector_size == 4096
            && target.expected_partition_length < MIN_FAT32_4KN_PARTITION_BYTES
        {
            return make_error_receipt(
                plan,
                "geometry",
                "FAT32_SIZE_OUT_OF_RANGE",
                "4Kn 磁盘 FAT32 分区最小长度需为 260 MiB".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        if target.expected_partition_length > MAX_FAT32_PARTITION_BYTES {
            return make_error_receipt(
                plan,
                "geometry",
                "FAT32_SIZE_OUT_OF_RANGE",
                "FAT32 目标分区最大长度不得超过 32 GiB".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let vol_guid = ensure_trailing_backslash(&target_vol.volume_guid_path);
    let drive_letter = canonical_letter_from_mount_points(&target_vol.mount_points);

    // Step A0 invariant: probe lock and IMMEDIATELY release before invoking WMI / format.com.
    progress.report("lock_probe", 35.0, 30, 100, 0, "正在探锁确认目标卷未被占用（立即释放）");
    if let Err(err) = locker.probe_lock_unlock(std::slice::from_ref(target_vol)) {
        return make_error_receipt(
            plan,
            "lock_probe",
            "VOLUME_LOCK_FAILED",
            format!("格式化前探锁失败，未执行任何写入：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    progress.report("format", 65.0, 60, 100, 0, "正在执行双通道快速格式化");
    let (backend_used, applied_label, formatted_fs) = match execute_dual_channel_quick_format(
        &vol_guid,
        format,
        prop_backend,
        format_backend,
        &mut warnings,
    ) {
        Ok(res) => res,
        Err(err) => {
            return make_crud_error_receipt(
                plan,
                "format",
                "FORMAT_PARTITION_FAILED",
                format!("快速格式化失败或中断：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(CrudOpResult {
                    operation_tag: "format_partition".to_string(),
                    affected_partition: Some(*target),
                    volume_guid: Some(vol_guid),
                    effective_drive_letter: drive_letter,
                    applied_label: None,
                    hidden_state: None,
                    formatted_filesystem: None,
                    format_backend_used: None,
                    partial_state: Some("format_interrupted_volume_may_be_raw".to_string()),
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                }),
            );
        }
    };

    progress.report("completed", 100.0, 100, 100, 0, "快速格式化完成");
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!("已完成快速格式化（{formatted_fs}，通道：{backend_used}）"),
        warnings,
        bitlocker_status,
        snapshot_sha256: None,
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "format_partition".to_string(),
            affected_partition: Some(*target),
            volume_guid: Some(vol_guid),
            effective_drive_letter: drive_letter,
            applied_label: Some(applied_label),
            hidden_state: None,
            formatted_filesystem: Some(formatted_fs),
            format_backend_used: Some(backend_used),
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}

/// Executes `DiskOpKind::DeletePartition` by removing ONLY the partition table slot (retaining
/// data-area VBR intact) while holding `FSCTL_LOCK_VOLUME -> Flush -> FSCTL_DISMOUNT_VOLUME`
/// on the target mounted volume (NEVER `DISK_ATTRIBUTE_OFFLINE`).
pub fn execute_delete_partition<D, L, R, C>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    crud_backend: &mut C,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    C: PartitionCrudBackend,
{
    let DiskOpKind::DeletePartition {
        target,
        backup_path: backup_path_str,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 DeletePartition 操作调用了 execute_delete_partition".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 10.0, 0, 100, 0, "正在校验目标分区安全门禁与整盘 BitLocker 状态");
    let preflight = match run_preflight_guards(plan, device) {
        Ok(p) => p,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let backup_path = Path::new(backup_path_str);
    match crud_backend.check_incomplete_shift_journal(
        plan.target_disk_number,
        &live.fingerprint,
        backup_path.parent(),
    ) {
        Ok(Some(detail)) => {
            return make_error_receipt(
                plan,
                "preflight",
                "INCOMPLETE_SHIFT_JOURNAL_BLOCKED",
                detail,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        Ok(None) => {}
        Err(err) => {
            return make_error_receipt(
                plan,
                "preflight",
                "INCOMPLETE_SHIFT_JOURNAL_CHECK_FAILED",
                format!("核验 .rslim-shiftjournal 状态失败（Fail-Closed）：{err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let target_part = match verify_target_partition_locator(&live, target) {
        Ok(p) => p,
        Err(msg) => {
            return make_error_receipt(
                plan,
                "topology",
                "TARGET_PARTITION_MISMATCH",
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    if let Err(err) = validate_partition_deletable(target_part) {
        return make_error_receipt(
            plan,
            "topology",
            err.error_code(),
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    if live
        .protected_system_offsets
        .contains(&target.expected_starting_offset)
        || is_protected_partition_entry(target_part)
    {
        return make_error_receipt(
            plan,
            "topology",
            "PROTECTED_SYSTEM_VOLUME_BLOCKED",
            format!(
                "目标分区 #{} 属于受保护系统/引导/ESP/MSR/WinRE/页文件/休眠/转储卷，严禁删除",
                target.partition_number
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    if let Ok(self_offsets) = crud_backend.query_self_protected_offsets(plan.target_disk_number) {
        if self_offsets.contains(&target.expected_starting_offset) {
            return make_error_receipt(
                plan,
                "topology",
                "REPOSLIM_SELF_VOLUME_BLOCKED",
                "目标卷存放着 RepoSlim 程序自身或 AppData 数据目录，严禁删除".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let target_vol_opt = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == target.expected_starting_offset)
        .cloned();
    if let Some(ref vol) = target_vol_opt {
        if vol.is_system_volume || is_volume_c_root(vol) {
            return make_error_receipt(
                plan,
                "topology",
                "PROTECTED_SYSTEM_VOLUME_BLOCKED",
                "目标卷为系统卷（含 C:），严禁删除".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        if vol.extent_count != 1 {
            return make_error_receipt(
                plan,
                "topology",
                "MULTI_EXTENT_VOLUME_BLOCKED",
                format!(
                    "目标卷跨越 {} 个物理区间（跨区/跨盘卷），严禁删除",
                    vol.extent_count
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    // Validate backup path (forbids storing `.rslim-diskbak` on the deleted partition itself!).
    let affected_slice: &[LiveVolumeInfo] = match target_vol_opt {
        Some(ref v) => std::slice::from_ref(v),
        None => &[],
    };
    let ctx = match resolver.resolve_backup_path(
        backup_path,
        plan.target_disk_number,
        affected_slice,
    ) {
        Ok(c) => c,
        Err(err) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &ctx) {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "ROLLBACK_POLICY_REJECTED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    progress.report("snapshot", 30.0, 25, 100, 0, "正在捕获删除前 .rslim-diskbak 快照");
    let (encoded_snap, snapshot) = match capture_metadata_snapshot(plan, device, &live) {
        Ok(pair) => pair,
        Err(err) => {
            return make_error_receipt(
                plan,
                "snapshot",
                "SNAPSHOT_CAPTURE_FAILED",
                err,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) =
        persist_snapshot_atomically(backup_path, &encoded_snap, &snapshot.file_sha256)
    {
        return make_error_receipt(
            plan,
            "snapshot",
            "SNAPSHOT_PERSIST_FAILED",
            err,
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Lock & dismount ONLY the target mounted volume before removing its partition table slot.
    let locked_token = if !affected_slice.is_empty() {
        progress.report("lock", 50.0, 45, 100, 0, "正在联机锁卷并卸载目标卷");
        match locker.lock_and_dismount_all(affected_slice) {
            Ok(tok) => Some(tok),
            Err(err) => {
                return make_error_receipt(
                    plan,
                    "lock",
                    "VOLUME_LOCK_FAILED",
                    format!("目标卷锁卷/卸载失败，未修改分区表：{err}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    } else {
        None
    };

    progress.report("table_write", 70.0, 65, 100, 0, "正在移除分区表槽位（保留数据区 VBR）");
    if let Err(err) = crud_backend.delete_partition_in_table(target) {
        drop(locked_token);
        return make_error_receipt(
            plan,
            "table_write",
            "DELETE_PARTITION_TABLE_WRITE_FAILED",
            format!("删除分区表槽位失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if let Err(err) = device.flush() {
        drop(locked_token);
        return make_error_receipt(
            plan,
            "flush",
            "DISK_FLUSH_FAILED",
            format!("FlushFileBuffers(hDisk) 失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Release target volume lock BEFORE telling the kernel to rescan the partition table.
    drop(locked_token);

    if let Err(err) = device.update_properties() {
        return make_error_receipt(
            plan,
            "refresh",
            "UPDATE_PROPERTIES_FAILED",
            format!("IOCTL_DISK_UPDATE_PROPERTIES 失败：{err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Confirm target offset disappeared from live partition table.
    if let Ok((_, _, live_parts)) = device.query_live_layout_brief() {
        if live_parts.iter().any(|p| {
            !p.is_mbr_extended_container
                && !p.is_mbr_ebr_link
                && p.starting_offset == target.expected_starting_offset
                && p.partition_length == target.expected_partition_length
        }) {
            return make_error_receipt(
                plan,
                "verify",
                "DELETE_PARTITION_VERIFY_FAILED",
                format!(
                    "回查发现目标分区 #{}（偏移 0x{:X}）仍存在于内核分区表中",
                    target.partition_number, target.expected_starting_offset
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let vol_guid = target_vol_opt
        .as_ref()
        .map(|v| ensure_trailing_backslash(&v.volume_guid_path));
    let old_letter = target_vol_opt
        .as_ref()
        .and_then(|v| canonical_letter_from_mount_points(&v.mount_points));
    progress.report("completed", 100.0, 100, 100, 0, "安全删除分区表槽位完成");
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "已安全移除分区 #{} 表项（数据区 VBR 原样保留），快照已落盘",
            target.partition_number
        ),
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot.file_sha256),
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "delete_partition".to_string(),
            affected_partition: Some(*target),
            volume_guid: vol_guid,
            effective_drive_letter: old_letter,
            applied_label: None,
            hidden_state: None,
            formatted_filesystem: target_vol_opt.and_then(|v| v.filesystem),
            format_backend_used: None,
            partial_state: None,
            compensation: CompensationStatus::None,
            compensation_detail: None,
        }),
        rebuild_result: None,
        clone_result: None,
    }
}
