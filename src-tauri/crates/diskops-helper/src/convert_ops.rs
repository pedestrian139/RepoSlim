//! Stage 3C-1 online-locked, lossless non-system data disk MBR <-> GPT conversion engine.
//!
//! Security & durability invariants:
//! - Strictly forbids `DISK_ATTRIBUTE_OFFLINE`; uses online full-volume `FSCTL_LOCK_VOLUME` ->
//!   `FlushFileBuffers` -> `FSCTL_DISMOUNT_VOLUME` with atomic RAII rollback on partial lock failure.
//! - Synthesizes and independently self-verifies the entire target table in memory BEFORE writing
//!   any snapshot or touching any volume lock.
//! - Captures & verifies a cross-disk `.rslim-diskbak` metadata snapshot before any lock/write.
//! - Performs post-lock raw-sector anti-TOCTOU verification directly on `hDisk` (zero WMI calls).
//! - Writes in crash-resilient order with LBA 0 strictly LAST, reads back and verifies SHA-256 of
//!   every written/wiped range, polls kernel `partmgr.sys` refresh via lightweight layout IOCTL,
//!   and restores drive letters & folder mount points across regenerated Volume GUIDs using
//!   conflict-free two-pass rebinding.

use std::collections::BTreeSet;
use std::path::Path;

use diskops_proto::{
    constant_time_eq, evaluate_rollback_policy, sha256_hex, ConvertOpResult, DiskOpKind,
    DiskOpPlan, DiskOpReceipt, HelperBitLockerStatus, PartitionStyle, ProgressReporter,
    RollbackScope, PLAN_VERSION,
};

use crate::block_device::{
    BlockDevice, LiveVolumeInfo, RollbackPathResolver, VolumeLocker,
};
use crate::convert_codec::{
    prepare_gpt_to_mbr_from_device, prepare_mbr_to_gpt_from_device, SectorWriteStep,
};
use crate::guards::run_preflight_guards_stage3c1;
use crate::shift_ops::{extract_drive_letter_root, PartitionShiftBackend};
use crate::snapshot_ops::{
    capture_metadata_snapshot, make_error_receipt, path_contains_symlink_or_reparse,
    persist_snapshot_atomically,
};

const KERNEL_POLL_MAX_ATTEMPTS: usize = 40;
const KERNEL_POLL_NUDGE_ATTEMPT: usize = 8;
const KERNEL_POLL_INTERVAL_MS: u64 = 250;

const MOUNT_POLL_MAX_ATTEMPTS: usize = 40;
const MOUNT_POLL_NUDGE_ATTEMPT: usize = 8;
const MOUNT_POLL_INTERVAL_MS: u64 = 250;

#[derive(Debug, Clone)]
pub(crate) struct SavedVolumeBinding {
    pub(crate) starting_offset: u64,
    pub(crate) extent_length: u64,
    pub(crate) old_volume_guid_path: String,
    pub(crate) mount_points: Vec<String>,
}

struct PreparedConversion {
    source_style: PartitionStyle,
    target_style: PartitionStyle,
    converted_partition_count: u32,
    flattened_logical_count: u32,
    new_disk_id: String,
    old_gpt_wiped: bool,
    expected_partitions: Vec<(u64, u64)>,
    write_steps: Vec<SectorWriteStep>,
}

fn csprng_16() -> Result<[u8; 16], String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("CSPRNG 随机字节生成失败：{e}"))?;
    Ok(b)
}

fn csprng_4() -> Result<[u8; 4], String> {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).map_err(|e| format!("CSPRNG 磁盘签名生成失败：{e}"))?;
    Ok(b)
}

fn is_drive_letter_root(mp: &str) -> bool {
    extract_drive_letter_root(std::slice::from_ref(&mp.to_string())).is_some()
}

/// Executes `ConvertMbrToGpt` or `ConvertGptToMbr` over abstract traits (100% memory-testable).
pub fn execute_partition_style_convert<D, L, R, S>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    shift_backend: &mut S,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    S: PartitionShiftBackend,
{
    let (target_style, backup_path_str) = match &plan.operation {
        DiskOpKind::ConvertMbrToGpt { backup_path } => (PartitionStyle::Gpt, backup_path.as_str()),
        DiskOpKind::ConvertGptToMbr { backup_path } => (PartitionStyle::Mbr, backup_path.as_str()),
        _ => {
            return make_error_receipt(
                plan,
                "dispatch",
                "INVALID_OPERATION",
                "非 Stage 3C-1 分区表互转操作调用了 execute_partition_style_convert".to_string(),
                HelperBitLockerStatus::Unknown,
                Vec::new(),
                None,
            );
        }
    };

    // ------------------------------------------------------------------------
    // Stage 1: preflight (guards + cross-disk backup policy + pure synthesis)
    // ------------------------------------------------------------------------
    progress.report("preflight", 5.0, 0, 100, 0, "正在执行非系统盘护栏与全盘安全预检");
    let preflight = match run_preflight_guards_stage3c1(plan, device) {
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
    let source_style = live.fingerprint.partition_style;

    let backup_path = Path::new(backup_path_str);
    match path_contains_symlink_or_reparse(backup_path) {
        Ok(true) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "ROLLBACK_POLICY_REJECTED",
                "回滚快照路径包含符号链接或 NTFS Junction 重解析点，已触发防绕过拦截"
                    .to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        Err(e) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                e,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
        Ok(false) => {}
    }

    let rb_ctx = match resolver.resolve_backup_path(
        backup_path,
        plan.target_disk_number,
        &live.volumes,
    ) {
        Ok(c) => c,
        Err(e) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                e,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &rb_ctx) {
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

    // Pure in-memory synthesis & self-verification BEFORE snapshot persistence or volume locking.
    let prepared = match target_style {
        PartitionStyle::Gpt => match prepare_mbr_to_gpt_from_device(device, csprng_16) {
            Ok(img) => PreparedConversion {
                source_style,
                target_style: PartitionStyle::Gpt,
                converted_partition_count: img.converted_partition_count,
                flattened_logical_count: img.flattened_logical_count,
                new_disk_id: img.new_disk_id,
                old_gpt_wiped: false,
                expected_partitions: img.expected_partitions,
                write_steps: img.write_steps,
            },
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "preflight",
                    e.error_code(),
                    e.to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        },
        PartitionStyle::Mbr => match prepare_gpt_to_mbr_from_device(device, csprng_4) {
            Ok(img) => PreparedConversion {
                source_style,
                target_style: PartitionStyle::Mbr,
                converted_partition_count: img.converted_partition_count,
                flattened_logical_count: 0,
                new_disk_id: img.new_disk_id,
                old_gpt_wiped: true,
                expected_partitions: img.expected_partitions,
                write_steps: img.write_steps,
            },
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "preflight",
                    e.error_code(),
                    e.to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        },
        _ => unreachable!(),
    };

    // ------------------------------------------------------------------------
    // Stage 2: creating_snapshot (mandatory cross-disk .rslim-diskbak)
    // ------------------------------------------------------------------------
    progress.report(
        "creating_snapshot",
        20.0,
        0,
        100,
        0,
        "正在捕获并回读校验整盘元数据快照（.rslim-diskbak）",
    );
    let (encoded_snap, snapshot) = match capture_metadata_snapshot(plan, device, &live) {
        Ok(pair) => pair,
        Err(e) => {
            return make_error_receipt(
                plan,
                "creating_snapshot",
                "SNAPSHOT_CAPTURE_FAILED",
                e,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(e) = persist_snapshot_atomically(backup_path, &encoded_snap, &snapshot.file_sha256) {
        return make_error_receipt(
            plan,
            "creating_snapshot",
            "SNAPSHOT_PERSIST_FAILED",
            e,
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    let snapshot_sha256 = snapshot.file_sha256.clone();

    // ------------------------------------------------------------------------
    // Stage 3: locking_volumes (deterministic atomic fail-fast, NO OFFLINE)
    // ------------------------------------------------------------------------
    progress.report(
        "locking_volumes",
        35.0,
        0,
        100,
        0,
        "正在对目标盘全部联机卷执行原子锁定、刷盘与卸载",
    );
    let mut sorted_volumes = live.volumes.clone();
    sorted_volumes.sort_by(|a, b| {
        (a.starting_offset, a.extent_length, a.device_path.as_str()).cmp(&(
            b.starting_offset,
            b.extent_length,
            b.device_path.as_str(),
        ))
    });
    let saved_bindings: Vec<SavedVolumeBinding> = sorted_volumes
        .iter()
        .map(|v| SavedVolumeBinding {
            starting_offset: v.starting_offset,
            extent_length: v.extent_length,
            old_volume_guid_path: v.volume_guid_path.clone(),
            mount_points: v.mount_points.clone(),
        })
        .collect();

    let locked_volumes = match locker.lock_and_dismount_all(&sorted_volumes) {
        Ok(token) => token,
        Err(e) => {
            let mut r = make_error_receipt(
                plan,
                "locking_volumes",
                "TARGET_VOLUME_BUSY_CANNOT_LOCK",
                format!("目标卷被占用或锁卷失败，已原子释放已持有卷锁且未写入任何扇区：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
    };

    // Post-lock raw-sector anti-TOCTOU check directly on hDisk (zero WMI / zero volume re-open).
    for seg in &snapshot.segments {
        let mut live_seg = vec![0u8; seg.data.len()];
        if let Err(e) = device.read_exact_at(seg.meta.byte_offset, &mut live_seg) {
            drop(locked_volumes);
            let mut r = make_error_receipt(
                plan,
                "locking_volumes",
                "FINGERPRINT_DRIFT_TOCTOU",
                format!("锁后复核读取原始扇区（LBA {}）失败：{e}", seg.meta.lba),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
        if live_seg != seg.data {
            drop(locked_volumes);
            let mut r = make_error_receipt(
                plan,
                "locking_volumes",
                "FINGERPRINT_DRIFT_TOCTOU",
                format!(
                    "锁后复核检测到原始分区表扇区（LBA {}）发生外部漂移，已零写入中止",
                    seg.meta.lba
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
    }

    // ------------------------------------------------------------------------
    // Stage 4: writing_partition_table (LBA 0 strictly LAST)
    // ------------------------------------------------------------------------
    progress.report(
        "writing_partition_table",
        55.0,
        0,
        100,
        0,
        "正在按崩溃安全顺序写入目标分区表",
    );
    let total_write_bytes: u64 = prepared
        .write_steps
        .iter()
        .map(|s| s.data.len() as u64)
        .sum();
    let mut written_bytes = 0u64;

    for step in &prepared.write_steps {
        if let Err(e) = device.write_exact_at(step.byte_offset, &step.data) {
            drop(locked_volumes);
            let mut r = make_error_receipt(
                plan,
                "writing_partition_table",
                "DISK_WRITE_FAILED",
                format!(
                    "写入 {}（offset=0x{:X}, len={}B）失败：{e}",
                    step.label,
                    step.byte_offset,
                    step.data.len()
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
        if step.flush_after {
            if let Err(e) = device.flush() {
                drop(locked_volumes);
                let mut r = make_error_receipt(
                    plan,
                    "writing_partition_table",
                    "DISK_FLUSH_FAILED",
                    format!("FlushFileBuffers（{} 后）失败：{e}", step.label),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
                r.snapshot_sha256 = Some(snapshot_sha256);
                return r;
            }
        }
        written_bytes = written_bytes.saturating_add(step.data.len() as u64);
    }

    // ------------------------------------------------------------------------
    // Stage 5: verifying_sectors (SHA-256 byte-exact readback)
    // ------------------------------------------------------------------------
    progress.report(
        "verifying_sectors",
        70.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        "正在逐区段回读并核验 SHA-256",
    );
    for step in &prepared.write_steps {
        let mut readback = vec![0u8; step.data.len()];
        if let Err(e) = device.read_exact_at(step.byte_offset, &mut readback) {
            drop(locked_volumes);
            let mut r = make_error_receipt(
                plan,
                "verifying_sectors",
                "SECTOR_VERIFY_FAILED",
                format!(
                    "回读 {}（offset=0x{:X}, len={}B）失败：{e}",
                    step.label,
                    step.byte_offset,
                    step.data.len()
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
        let actual_sha = sha256_hex(&readback);
        if !constant_time_eq(actual_sha.as_bytes(), step.sha256.as_bytes()) {
            drop(locked_volumes);
            let mut r = make_error_receipt(
                plan,
                "verifying_sectors",
                "SECTOR_VERIFY_FAILED",
                format!(
                    "区段 {}（offset=0x{:X}）回读 SHA-256 不匹配（expected={}, actual={}）",
                    step.label, step.byte_offset, step.sha256, actual_sha
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
            r.snapshot_sha256 = Some(snapshot_sha256);
            return r;
        }
    }

    // ------------------------------------------------------------------------
    // Stage 6: refreshing_kernel (unlock -> UPDATE_PROPERTIES -> poll layout)
    // ------------------------------------------------------------------------
    progress.report(
        "refreshing_kernel",
        82.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        "正在释放卷锁并等待内核 partmgr.sys 切换至目标分区表样式",
    );
    drop(locked_volumes);

    if let Err(e) = device.update_properties() {
        let mut r = make_error_receipt(
            plan,
            "refreshing_kernel",
            "UPDATE_PROPERTIES_FAILED",
            format!("IOCTL_DISK_UPDATE_PROPERTIES 刷新分区表失败：{e}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
        r.snapshot_sha256 = Some(snapshot_sha256);
        return r;
    }

    let expected_set: BTreeSet<(u64, u64)> = prepared.expected_partitions.iter().copied().collect();
    let mut verified_live_style: Option<PartitionStyle> = None;

    for attempt in 0..KERNEL_POLL_MAX_ATTEMPTS {
        if let Ok((live_style, _, live_parts)) = device.query_live_layout_brief() {
            let active_set: BTreeSet<(u64, u64)> = live_parts
                .iter()
                .filter(|p| !p.is_mbr_extended_container && !p.is_mbr_ebr_link)
                .map(|p| (p.starting_offset, p.partition_length))
                .collect();
            if live_style == target_style && active_set == expected_set {
                verified_live_style = Some(live_style);
                break;
            }
        }
        if attempt == KERNEL_POLL_NUDGE_ATTEMPT {
            let _ = device.update_properties();
        }
        shift_backend.sleep_ms(KERNEL_POLL_INTERVAL_MS);
    }

    let Some(verified_live_style) = verified_live_style else {
        let mut r = make_error_receipt(
            plan,
            "refreshing_kernel",
            "KERNEL_LAYOUT_REFRESH_TIMEOUT",
            format!(
                "超时（10s）未确认内核切换至目标分区表样式 {:?} 且匹配全部 {} 个分区偏移",
                target_style,
                expected_set.len()
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
        r.snapshot_sha256 = Some(snapshot_sha256);
        return r;
    };

    // ------------------------------------------------------------------------
    // Stage 7: restoring_mount_points (two-pass conflict-free rebinding)
    // ------------------------------------------------------------------------
    progress.report(
        "restoring_mount_points",
        92.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        "正在按分区偏移匹配新 Volume GUID 并恢复原盘符与挂载点",
    );
    let restored_mount_points = restore_saved_volume_mount_points(
        plan.target_disk_number,
        &saved_bindings,
        device,
        shift_backend,
        &mut warnings,
    );

    // ------------------------------------------------------------------------
    // Stage 8: completed
    // ------------------------------------------------------------------------
    progress.report(
        "completed",
        100.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        format!("分区表已无损转换为 {:?}", target_style),
    );

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "已完成非系统数据盘 {:?} -> {:?} 无损互转（转换 {} 个分区，展平 {} 个逻辑分区，旧 GPT 清零={}）",
            prepared.source_style,
            prepared.target_style,
            prepared.converted_partition_count,
            prepared.flattened_logical_count,
            prepared.old_gpt_wiped
        ),
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot_sha256),
        snapshot_matches_live_layout: Some(false),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: None,
        convert_result: Some(ConvertOpResult {
            source_style: prepared.source_style,
            target_style: prepared.target_style,
            converted_partition_count: prepared.converted_partition_count,
            flattened_logical_count: prepared.flattened_logical_count,
            new_disk_id: prepared.new_disk_id,
            old_gpt_wiped: prepared.old_gpt_wiped,
            restored_mount_points,
            verified_live_style,
        }),
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
    }
}

/// Shared Stage 7 two-pass conflict-free mount point restoration across regenerated Volume GUIDs.
/// Reused by both `convert_ops.rs` and `rebuild_ops.rs`.
pub(crate) fn restore_saved_volume_mount_points<D, S>(
    disk_number: u32,
    saved_bindings: &[SavedVolumeBinding],
    device: &mut D,
    shift_backend: &mut S,
    warnings: &mut Vec<String>,
) -> Vec<String>
where
    D: BlockDevice,
    S: PartitionShiftBackend,
{
    let mut restored_mount_points: Vec<String> = Vec::new();
    let targets: Vec<&SavedVolumeBinding> = saved_bindings
        .iter()
        .filter(|b| !b.mount_points.is_empty())
        .collect();

    if targets.is_empty() {
        return restored_mount_points;
    }

    let mut resolved: Vec<(&SavedVolumeBinding, Option<LiveVolumeInfo>)> =
        Vec::with_capacity(targets.len());
    let mut nudged_mount_poll = false;
    let mut remaining_polls = MOUNT_POLL_MAX_ATTEMPTS;

    for binding in &targets {
        let mut found = None;
        loop {
            if let Ok(Some(v)) = shift_backend.find_volume_at_offset(
                disk_number,
                binding.starting_offset,
                binding.extent_length,
            ) {
                found = Some(v);
                break;
            }
            if remaining_polls == 0 {
                break;
            }
            if !nudged_mount_poll
                && remaining_polls <= MOUNT_POLL_MAX_ATTEMPTS - MOUNT_POLL_NUDGE_ATTEMPT
            {
                nudged_mount_poll = true;
                let _ = device.update_properties();
            }
            shift_backend.sleep_ms(MOUNT_POLL_INTERVAL_MS);
            remaining_polls -= 1;
        }
        if found.is_none() {
            warnings.push(format!(
                "超时未重枚举到偏移 0x{:X} 对应的新卷，跳过挂载点 {:?} 恢复",
                binding.starting_offset, binding.mount_points
            ));
        }
        resolved.push((*binding, found));
    }

    // Collect all desired drive-letter roots so Pass 1 can clear cross-volume auto-assigned
    // collisions (e.g. Windows gave old G: to volume 1 and old F: to volume 2).
    let desired_letters: BTreeSet<String> = targets
        .iter()
        .flat_map(|b| b.mount_points.iter())
        .filter(|mp| is_drive_letter_root(mp))
        .map(|mp| mp.trim().to_ascii_uppercase())
        .collect();

    // Pass 1: detach conflicting temporary drive letters on newly arrived volumes of THIS disk.
    for (binding, opt_vol) in &mut resolved {
        let Some(ref mut new_vol) = opt_vol else {
            continue;
        };
        let own_desired: BTreeSet<String> = binding
            .mount_points
            .iter()
            .filter(|mp| is_drive_letter_root(mp))
            .map(|mp| mp.trim().to_ascii_uppercase())
            .collect();
        let mut kept_mps = Vec::with_capacity(new_vol.mount_points.len());
        for cur_mp in new_vol.mount_points.drain(..) {
            let norm = cur_mp.trim().to_ascii_uppercase();
            if is_drive_letter_root(&cur_mp)
                && desired_letters.contains(&norm)
                && !own_desired.contains(&norm)
            {
                if let Err(e) = shift_backend
                    .remove_mount_point_if_bound(&new_vol.volume_guid_path, &cur_mp)
                {
                    warnings.push(format!(
                        "预清理冲突临时盘符 {cur_mp} 失败（{}）：{e}",
                        new_vol.volume_guid_path
                    ));
                    kept_mps.push(cur_mp);
                }
            } else {
                kept_mps.push(cur_mp);
            }
        }
        new_vol.mount_points = kept_mps;
    }

    // Pass 2: restore every saved drive letter & folder mount point.
    for (binding, opt_vol) in &resolved {
        let Some(ref new_vol) = opt_vol else {
            continue;
        };
        for mp in &binding.mount_points {
            let already = new_vol
                .mount_points
                .iter()
                .any(|m| m.trim().eq_ignore_ascii_case(mp.trim()));
            if already {
                restored_mount_points.push(mp.clone());
                continue;
            }
            let mut ok = false;
            let mut last_err = None;
            for attempt in 0..3u32 {
                match shift_backend.restore_mount_point(
                    &new_vol.volume_guid_path,
                    mp,
                    Some(&binding.old_volume_guid_path),
                ) {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt < 2 {
                            shift_backend.sleep_ms(200);
                        }
                    }
                }
            }
            if ok {
                restored_mount_points.push(mp.clone());
            } else if let Some(e) = last_err {
                warnings.push(format!(
                    "恢复挂载点 {mp} 至新卷 {} 失败：{e}",
                    new_vol.volume_guid_path
                ));
            }
        }
    }

    restored_mount_points
}
