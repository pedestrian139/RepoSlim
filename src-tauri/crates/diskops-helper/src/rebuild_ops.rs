//! Batch 3B 7-stage crash-resilient `RebuildPartitionTable` execution engine.
//!
//! Security & durability invariants:
//! - NEVER invokes `IOCTL_DISK_SET_DRIVE_LAYOUT_EX` or `DISK_ATTRIBUTE_OFFLINE`.
//! - Reuses the proven raw-sector crash-safe pipeline from `convert_ops.rs` / `snapshot_ops.rs`:
//!   1. Preflight dual-layer guards (Phase 1/2, non-system, non-LDM incl. tail 1 MiB `PRIVHEAD`,
//!      no incomplete `.rslim-shiftjournal`, BitLocker Layer 1 injected with every candidate offset,
//!      independent helper-side first-sector VBR verification, cross-disk backup policy, pure synthesis).
//!   2. Mandatory pre-write `.rslim-diskbak` snapshot covering all modified sectors + RAW `0..34`/tail
//!      and recording `expected_post_op_partitions`.
//!   3. Online full-volume `FSCTL_LOCK_VOLUME -> Flush -> FSCTL_DISMOUNT_VOLUME` (skipped on 0-volume
//!      RAW State A) + post-lock raw-sector anti-TOCTOU verification.
//!   4. Crash-resilient write order with LBA 0 strictly LAST.
//!   5. Byte-exact SHA-256 readback of every written/wiped range.
//!   6. Unlock -> `IOCTL_DISK_UPDATE_PROPERTIES` -> kernel layout polling confirmation.
//!   7. Reuse `convert_ops::restore_saved_volume_mount_points` for surviving State B volumes + probe
//!      drive-letter assignment state of newly recovered partitions.

use std::collections::BTreeSet;
use std::path::Path;

use diskops_proto::{
    constant_time_eq, evaluate_rollback_policy, parse_rfc4122_guid_mixed_endian, sha256_hex,
    DiskOpKind, DiskOpPlan, DiskOpReceipt, HelperBitLockerStatus, PartitionStyle,
    ProgressReporter, RebuildOpResult, RebuildPartitionFsHint, RebuildPartitionSpec,
    RebuiltPartitionStatus, RollbackScope, SnapshotPartitionRange, PLAN_VERSION,
};

use crate::block_device::{
    BlockDevice, LivePartitionInfo, RollbackPathResolver, VolumeLocker,
};
use crate::convert_codec::{
    SectorWriteStep, GPT_TYPE_BASIC_DATA, GPT_TYPE_LDM_DATA, GPT_TYPE_LDM_META,
    GPT_TYPE_STORAGE_SPACES,
};
use crate::convert_ops::{restore_saved_volume_mount_points, SavedVolumeBinding};
use crate::crud_ops::PartitionCrudBackend;
use crate::guards::{boot_sector_has_any_bitlocker_signature, run_preflight_guards_rebuild};
use crate::rebuild_codec::{prepare_rebuilt_gpt_table, prepare_rebuilt_mbr_table};
use crate::shift_ops::{extract_drive_letter_root, PartitionShiftBackend};
use crate::snapshot_ops::{
    capture_metadata_snapshot_for_rebuild, make_error_receipt, path_contains_symlink_or_reparse,
    persist_snapshot_atomically,
};

const KERNEL_POLL_MAX_ATTEMPTS: usize = 40;
const KERNEL_POLL_NUDGE_ATTEMPT: usize = 8;
const KERNEL_POLL_INTERVAL_MS: u64 = 250;

const NEW_VOL_PROBE_ATTEMPTS: usize = 4;
const NEW_VOL_PROBE_INTERVAL_MS: u64 = 250;

struct PreparedRebuild {
    source_style: PartitionStyle,
    target_style: PartitionStyle,
    preserve_existing_partitions: bool,
    preserved_existing_count: u32,
    added_partition_count: u32,
    disk_id: String,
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

fn is_valid_ntfs_vbr(vbr: &[u8], logical_sector_size: u32, partition_length: u64) -> bool {
    if vbr.len() < 512 || vbr[510..512] != [0x55, 0xAA] || vbr.get(3..11) != Some(b"NTFS    ") {
        return false;
    }
    let bps = u16::from_le_bytes([vbr[11], vbr[12]]) as u32;
    let spc = vbr[13];
    let total_sectors = u64::from_le_bytes(vbr[40..48].try_into().unwrap());
    if bps != logical_sector_size || spc == 0 || !spc.is_power_of_two() || total_sectors == 0 {
        return false;
    }
    total_sectors
        .checked_mul(u64::from(bps))
        .is_some_and(|bytes| bytes <= partition_length)
}

fn is_valid_exfat_vbr(vbr: &[u8], logical_sector_size: u32, partition_length: u64) -> bool {
    if vbr.len() < 512 || vbr[510..512] != [0x55, 0xAA] || vbr.get(3..11) != Some(b"EXFAT   ") {
        return false;
    }
    let bps_shift = vbr[108];
    let spc_shift = vbr[109];
    if !(9..=12).contains(&bps_shift) || bps_shift.saturating_add(spc_shift) > 25 {
        return false;
    }
    let bps = 1u32 << bps_shift;
    let vol_len = u64::from_le_bytes(vbr[72..80].try_into().unwrap());
    if bps != logical_sector_size || vol_len == 0 {
        return false;
    }
    vol_len
        .checked_mul(u64::from(bps))
        .is_some_and(|bytes| bytes <= partition_length)
}

fn is_valid_fat32_vbr(vbr: &[u8], logical_sector_size: u32, partition_length: u64) -> bool {
    if vbr.len() < 512 || vbr[510..512] != [0x55, 0xAA] {
        return false;
    }
    let bps = u16::from_le_bytes([vbr[11], vbr[12]]) as u32;
    let spc = vbr[13] as u32;
    let reserved = u16::from_le_bytes([vbr[14], vbr[15]]) as u32;
    let num_fats = vbr[16] as u32;
    let root_entries = u16::from_le_bytes([vbr[17], vbr[18]]) as u32;
    let spf16 = u16::from_le_bytes([vbr[22], vbr[23]]) as u32;
    let spf32 = u32::from_le_bytes(vbr[36..40].try_into().unwrap());
    let total32 = u32::from_le_bytes(vbr[32..36].try_into().unwrap()) as u64;
    if bps != logical_sector_size
        || spc == 0
        || !spc.is_power_of_two()
        || reserved == 0
        || !(1..=2).contains(&num_fats)
        || root_entries != 0
        || spf16 != 0
        || spf32 == 0
        || total32 == 0
    {
        return false;
    }
    if !total32
        .checked_mul(u64::from(bps))
        .is_some_and(|bytes| bytes <= partition_length)
    {
        return false;
    }
    let fat_overhead = (reserved as u64).saturating_add((num_fats as u64).saturating_mul(spf32 as u64));
    let Some(data_secs) = total32.checked_sub(fat_overhead) else {
        return false;
    };
    let clusters = data_secs / u64::from(spc);
    vbr.get(82..90) == Some(b"FAT32   ") || clusters >= 65_525
}

fn verify_candidate_first_sector<D: BlockDevice>(
    device: &mut D,
    spec: &RebuildPartitionSpec,
    target_style: PartitionStyle,
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Result<(), (&'static str, String)> {
    let sec_u64 = u64::from(logical_sector_size);
    if !spec.starting_offset.is_multiple_of(sec_u64)
        || !spec.partition_length.is_multiple_of(sec_u64)
    {
        return Err((
            "CANDIDATE_VBR_VERIFICATION_FAILED",
            format!(
                "候选分区（offset=0x{:X}, len={}B）未按逻辑扇区 {logical_sector_size}B 对齐",
                spec.starting_offset, spec.partition_length
            ),
        ));
    }
    let Some(end) = spec.starting_offset.checked_add(spec.partition_length) else {
        return Err((
            "CANDIDATE_VBR_VERIFICATION_FAILED",
            "候选分区末尾偏移量溢出".to_string(),
        ));
    };
    if end > disk_length_bytes {
        return Err((
            "CANDIDATE_VBR_VERIFICATION_FAILED",
            format!(
                "候选分区（offset=0x{:X}, len={}B）超出磁盘总容量",
                spec.starting_offset, spec.partition_length
            ),
        ));
    }

    let mut vbr = vec![0u8; logical_sector_size as usize];
    device
        .read_exact_at(spec.starting_offset, &mut vbr)
        .map_err(|e| {
            (
                "CANDIDATE_VBR_VERIFICATION_FAILED",
                format!(
                    "无法直读候选分区首扇区（offset=0x{:X}）：{e}",
                    spec.starting_offset
                ),
            )
        })?;

    if let Some(sig) = boot_sector_has_any_bitlocker_signature(&vbr) {
        return Err((
            "BITLOCKER_ACTIVE_BLOCKED",
            format!(
                "候选分区（offset=0x{:X}）首扇区检测到 BitLocker 签名（{sig}），已硬拦截",
                spec.starting_offset
            ),
        ));
    }

    match spec.fs_hint {
        RebuildPartitionFsHint::Ntfs => {
            if !is_valid_ntfs_vbr(&vbr, logical_sector_size, spec.partition_length) {
                return Err((
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    format!(
                        "候选 NTFS 分区（offset=0x{:X}）主 $Boot 无效、已损毁或扇区大小不匹配（期望 {logical_sector_size}B）",
                        spec.starting_offset
                    ),
                ));
            }
        }
        RebuildPartitionFsHint::Exfat => {
            if !is_valid_exfat_vbr(&vbr, logical_sector_size, spec.partition_length) {
                return Err((
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    format!(
                        "候选 exFAT 分区（offset=0x{:X}）主引导扇区无效或扇区大小不匹配（期望 {logical_sector_size}B）",
                        spec.starting_offset
                    ),
                ));
            }
        }
        RebuildPartitionFsHint::Fat32 => {
            if !is_valid_fat32_vbr(&vbr, logical_sector_size, spec.partition_length) {
                return Err((
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    format!(
                        "候选 FAT32 分区（offset=0x{:X}）主引导扇区无效或扇区大小不匹配（期望 {logical_sector_size}B）",
                        spec.starting_offset
                    ),
                ));
            }
        }
        RebuildPartitionFsHint::BackupGptPreserved => {
            if target_style != PartitionStyle::Gpt {
                return Err((
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    "BackupGptPreserved 仅允许用于 GPT 目标表".to_string(),
                ));
            }
            let raw_tg = spec.gpt_type_guid.as_deref().ok_or_else(|| {
                (
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    "BackupGptPreserved 候选缺少 gpt_type_guid".to_string(),
                )
            })?;
            let tg = parse_rfc4122_guid_mixed_endian(raw_tg).ok_or_else(|| {
                (
                    "CANDIDATE_VBR_VERIFICATION_FAILED",
                    "BackupGptPreserved 候选 gpt_type_guid 非法".to_string(),
                )
            })?;
            if tg == GPT_TYPE_LDM_META || tg == GPT_TYPE_LDM_DATA || tg == GPT_TYPE_STORAGE_SPACES {
                return Err((
                    "LDM_DYNAMIC_DISK_BLOCKED",
                    "BackupGptPreserved 候选属于 LDM 或 Storage Spaces 类型 GUID，已硬拦截"
                        .to_string(),
                ));
            }
            if tg == GPT_TYPE_BASIC_DATA {
                let all_zero = vbr.iter().all(|&b| b == 0);
                let valid_fs = is_valid_ntfs_vbr(&vbr, logical_sector_size, spec.partition_length)
                    || is_valid_exfat_vbr(&vbr, logical_sector_size, spec.partition_length)
                    || is_valid_fat32_vbr(&vbr, logical_sector_size, spec.partition_length);
                if !all_zero && !valid_fs {
                    return Err((
                        "CANDIDATE_VBR_VERIFICATION_FAILED",
                        format!(
                            "BackupGptPreserved Basic Data 候选（offset=0x{:X}）主引导扇区既非全零也非合法 NTFS/exFAT/FAT32（或扇区规格不符）",
                            spec.starting_offset
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn is_user_data_candidate(spec: &RebuildPartitionSpec) -> bool {
    if spec.fs_hint != RebuildPartitionFsHint::BackupGptPreserved {
        return true;
    }
    spec.gpt_type_guid
        .as_deref()
        .and_then(parse_rfc4122_guid_mixed_endian)
        .is_some_and(|g| g == GPT_TYPE_BASIC_DATA)
}

/// Executes `DiskOpKind::RebuildPartitionTable` through the full 7-stage crash-resilient pipeline.
pub fn execute_rebuild_partition_table<D, L, R, S, C>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    shift_backend: &mut S,
    crud_backend: &mut C,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    S: PartitionShiftBackend,
    C: PartitionCrudBackend,
{
    let DiskOpKind::RebuildPartitionTable {
        target_style,
        preserve_existing_partitions,
        preserved_gpt_disk_guid,
        partitions_to_add,
        backup_path: backup_path_str,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "非 Batch 3B RebuildPartitionTable 操作调用了 execute_rebuild_partition_table"
                .to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    // ------------------------------------------------------------------------
    // Stage 1: preflight (dual-layer guards + shiftjournal + VBR re-check + synthesis)
    // ------------------------------------------------------------------------
    progress.report(
        "preflight",
        5.0,
        0,
        100,
        0,
        "正在执行无快照重建双层预检、盘尾 LDM 探测与候选引导扇区独立复核",
    );
    let preflight = match run_preflight_guards_rebuild(plan, device) {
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

    // Independent helper-side verification of every candidate's first sector.
    for spec in partitions_to_add {
        if let Err((code, msg)) = verify_candidate_first_sector(
            device,
            spec,
            *target_style,
            live.logical_sector_size,
            live.fingerprint.disk_length_bytes,
        ) {
            return make_error_receipt(
                plan,
                "preflight",
                code,
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    match path_contains_symlink_or_reparse(backup_path) {
        Ok(true) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "ROLLBACK_POLICY_REJECTED",
                "回滚快照路径包含符号链接或 NTFS Junction 重解析点，已触发防绕过拦截".to_string(),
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

    let prepared = match *target_style {
        PartitionStyle::Gpt => match prepare_rebuilt_gpt_table(
            device,
            *preserve_existing_partitions,
            preserved_gpt_disk_guid.as_deref(),
            partitions_to_add,
            csprng_16,
        ) {
            Ok(img) => PreparedRebuild {
                source_style,
                target_style: PartitionStyle::Gpt,
                preserve_existing_partitions: *preserve_existing_partitions,
                preserved_existing_count: img.preserved_existing_count,
                added_partition_count: img.added_partition_count,
                disk_id: img.disk_id,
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
        PartitionStyle::Mbr => match prepare_rebuilt_mbr_table(
            device,
            *preserve_existing_partitions,
            partitions_to_add,
            csprng_4,
        ) {
            Ok(img) => PreparedRebuild {
                source_style,
                target_style: PartitionStyle::Mbr,
                preserve_existing_partitions: *preserve_existing_partitions,
                preserved_existing_count: img.preserved_existing_count,
                added_partition_count: img.added_partition_count,
                disk_id: img.disk_id,
                old_gpt_wiped: img.old_gpt_wiped,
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
        _ => {
            return make_error_receipt(
                plan,
                "preflight",
                "INVALID_TARGET_STYLE",
                "RebuildPartitionTable 仅允许目标样式为 GPT 或 MBR".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };

    // ------------------------------------------------------------------------
    // Stage 2: creating_snapshot (mandatory cross-disk .rslim-diskbak + RAW patch)
    // ------------------------------------------------------------------------
    progress.report(
        "creating_snapshot",
        20.0,
        0,
        100,
        0,
        "正在捕获并回读校验写前整盘元数据快照（含 RAW 扇区与重建预期几何）",
    );
    let expected_ranges: Vec<SnapshotPartitionRange> = prepared
        .expected_partitions
        .iter()
        .map(|&(starting_offset, partition_length)| SnapshotPartitionRange {
            starting_offset,
            partition_length,
        })
        .collect();
    let (encoded_snap, snapshot) = match capture_metadata_snapshot_for_rebuild(
        plan,
        device,
        &live,
        &prepared.write_steps,
        expected_ranges,
    ) {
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
    // Stage 3: locking_volumes (skip on 0-volume State A; post-lock anti-TOCTOU)
    // ------------------------------------------------------------------------
    progress.report(
        "locking_volumes",
        35.0,
        0,
        100,
        0,
        "正在锁定卸载存活卷并执行锁后扇区反 TOCTOU 核验",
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

    let locked_volumes = if sorted_volumes.is_empty() {
        None
    } else {
        match locker.lock_and_dismount_all(&sorted_volumes) {
            Ok(token) => Some(token),
            Err(e) => {
                let mut r = make_error_receipt(
                    plan,
                    "locking_volumes",
                    "TARGET_VOLUME_BUSY_CANNOT_LOCK",
                    format!("目标存活卷被占用或锁卷失败，已原子释放已持有卷锁且未写入任何扇区：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
                r.snapshot_sha256 = Some(snapshot_sha256);
                return r;
            }
        }
    };

    // Post-lock raw-sector anti-TOCTOU check directly on hDisk.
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
        "正在按崩溃安全顺序写回目标分区表（LBA 0 严格最后）",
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
        "正在释放卷锁并等待内核 partmgr.sys 确认重建后的分区表布局",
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
    let mut matched_live_parts: Vec<LivePartitionInfo> = Vec::new();

    for attempt in 0..KERNEL_POLL_MAX_ATTEMPTS {
        if let Ok((live_style, _, live_parts)) = device.query_live_layout_brief() {
            let active_set: BTreeSet<(u64, u64)> = live_parts
                .iter()
                .filter(|p| !p.is_mbr_extended_container && !p.is_mbr_ebr_link)
                .map(|p| (p.starting_offset, p.partition_length))
                .collect();
            if live_style == prepared.target_style && active_set == expected_set {
                verified_live_style = Some(live_style);
                matched_live_parts = live_parts;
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
                "超时（10s）未确认内核切换至重建目标样式 {:?} 且匹配全部 {} 个分区区间",
                prepared.target_style,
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
    // Stage 7: restoring_mount_points + probe newly added partitions' drive letters
    // ------------------------------------------------------------------------
    progress.report(
        "restoring_mount_points",
        92.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        "正在恢复存活卷原盘符并探测新找回分区盘符分配状态",
    );
    let restored_existing_mount_points = restore_saved_volume_mount_points(
        plan.target_disk_number,
        &saved_bindings,
        device,
        shift_backend,
        &mut warnings,
    );

    let mut added_partitions: Vec<RebuiltPartitionStatus> =
        Vec::with_capacity(partitions_to_add.len());
    for spec in partitions_to_add {
        let part_num = matched_live_parts
            .iter()
            .find(|p| {
                !p.is_mbr_extended_container
                    && !p.is_mbr_ebr_link
                    && p.starting_offset == spec.starting_offset
                    && p.partition_length == spec.partition_length
            })
            .map_or(0, |p| p.partition_number);

        let mut volume_guid_path = None;
        let mut assigned_drive_letter = None;
        for attempt in 0..NEW_VOL_PROBE_ATTEMPTS {
            if let Ok(Some(v)) = shift_backend.find_volume_at_offset(
                plan.target_disk_number,
                spec.starting_offset,
                spec.partition_length,
            ) {
                assigned_drive_letter = extract_drive_letter_root(&v.mount_points)
                    .map(|mp| mp.trim_end_matches('\\').to_ascii_uppercase());
                volume_guid_path = Some(v.volume_guid_path);
                break;
            }
            if attempt + 1 < NEW_VOL_PROBE_ATTEMPTS {
                shift_backend.sleep_ms(NEW_VOL_PROBE_INTERVAL_MS);
            }
        }
        let needs_drive_letter = assigned_drive_letter.is_none() && is_user_data_candidate(spec);
        added_partitions.push(RebuiltPartitionStatus {
            partition_number: part_num,
            starting_offset: spec.starting_offset,
            partition_length: spec.partition_length,
            fs_hint: spec.fs_hint,
            volume_guid_path,
            assigned_drive_letter,
            needs_drive_letter,
        });
    }

    progress.report(
        "completed",
        100.0,
        written_bytes,
        total_write_bytes.max(1),
        prepared.write_steps.len() as u64,
        format!(
            "分区表已安全重建为 {:?}（保留 {} 个现存分区，写回 {} 个找回分区）",
            prepared.target_style,
            prepared.preserved_existing_count,
            prepared.added_partition_count
        ),
    );

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "已完成无快照分区表重建写回：{:?} -> {:?}（保留 {} 个现存分区，新增 {} 个分区，旧 GPT 清零={}）",
            prepared.source_style,
            prepared.target_style,
            prepared.preserved_existing_count,
            prepared.added_partition_count,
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
        convert_result: None,
        crud_result: None,
        rebuild_result: Some(RebuildOpResult {
            source_style: prepared.source_style,
            target_style: prepared.target_style,
            preserve_existing_partitions: prepared.preserve_existing_partitions,
            preserved_existing_count: prepared.preserved_existing_count,
            added_partition_count: prepared.added_partition_count,
            disk_id: prepared.disk_id,
            old_gpt_wiped: prepared.old_gpt_wiped,
            restored_existing_mount_points,
            added_partitions,
            verified_live_style,
        }),
        clone_result: None,
    }
}
