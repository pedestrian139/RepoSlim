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

use std::path::Path;

use diskops_proto::{
    canonicalize_drive_letter, evaluate_rollback_policy, validate_assignable_drive_letter,
    validate_volume_label, CompensationStatus, CrudOpResult, DiskOpKind, DiskOpPlan, DiskOpReceipt,
    HelperBitLockerStatus, PartitionLocator, ProgressReporter, TargetFileSystem, PLAN_VERSION,
};

use crate::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, RollbackPathResolver,
};
use crate::crud_codec::{
    compute_gpt_hidden_attributes, is_gpt_partition_hidden, is_protected_partition_entry,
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
    }
}
