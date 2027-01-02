//! `.rslim-diskbak` raw-sector capture, atomic write-flush-readback-rename persistence,
//! offline verification, and online-locked crash-resilient metadata restore engine.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diskops_proto::{
    build_and_encode_snapshot, constant_time_eq, crc32_ieee, decode_and_verify_snapshot,
    evaluate_rollback_policy, sha256_hex, verify_snapshot_hardware_compat, DiskOpDiagnostics,
    DiskOpKind, DiskOpPlan, DiskOpReceipt, HelperBitLockerStatus, MetadataSnapshot, PartitionStyle,
    ProgressReporter, SegmentKind, MAX_SNAPSHOT_TOTAL_BYTES, PLAN_VERSION,
};
use diskops_proto::snapshot::{
    SnapshotBuildInput, SnapshotPartitionGeometry, SnapshotPartitionRange, SnapshotSourceOp,
};

use crate::block_device::{
    BlockDevice, LiveDiskInspection, RollbackPathResolver, VolumeLocker,
};
use crate::crud_ops::{
    execute_change_drive_letter, execute_change_volume_label, execute_create_partition,
    execute_delete_partition, execute_format_partition, execute_set_partition_hidden,
    PartitionCrudBackend, UnsupportedPartitionCrudBackend, UnsupportedVolumeFormatBackend,
    UnsupportedVolumePropertyBackend, VolumeFormatBackend, VolumePropertyBackend,
};
use crate::guards::{
    run_preflight_guards_with_snapshot, run_preflight_phase1_identity_and_hard_blockers,
    run_preflight_phase2_topology_and_bitlocker, RescueSnapshotContext,
};
use crate::resize_ops::{
    execute_online_grow, execute_online_shrink, UnsupportedResizeBackend, VolumeResizeBackend,
};
use crate::shift_ops::{
    execute_online_shift_right, execute_reclaim_right_to_left, execute_resume_partition_shift,
    NoopWinReController, PartitionShiftBackend, UnsupportedShiftBackend, WinReController,
};

/// Maximum EBR chain entries captured for MBR extended partitions (anti-loop bound).
pub const MAX_EBR_CHAIN_DEPTH: usize = 64;
/// Maximum GPT partition entry array byte size captured per side (4 MiB).
pub const MAX_GPT_ENTRY_ARRAY_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Checks whether any existing component of `path` (up to existing ancestor) is a symlink or
/// Windows reparse point.
pub fn path_contains_symlink_or_reparse(path: &Path) -> Result<bool, String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        // Bare root/prefix (e.g. `C:\` or `/`) is not a symlink/junction.
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(true);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Ok(true);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Non-existent trailing segment(s) are fine when creating a new file.
                break;
            }
            Err(e) => {
                return Err(format!("无法核验路径重解析点状态（{}）：{e}", cur.display()));
            }
        }
    }
    Ok(false)
}

/// Captures raw metadata sectors from `device` into a verified encoded `.rslim-diskbak` blob:
/// - LBA 0 (MBR / Protective MBR)
/// - GPT Primary Header (LBA 1) & Primary Partition Entry Array
/// - GPT Backup Header (`backup_lba` or last LBA) & Backup Partition Entry Array
/// - MBR Extended Boot Record (EBR) linked list (bounded & cycle-protected)
pub fn capture_metadata_snapshot<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: &LiveDiskInspection,
) -> Result<(Vec<u8>, MetadataSnapshot), String> {
    capture_metadata_snapshot_inner(plan, device, live, &[], None)
}

/// Captures a `.rslim-diskbak` snapshot for `RebuildPartitionTable`, guaranteeing full coverage of
/// every sector range modified by `write_steps` (including LBA `0..34` and trailing backup GPT
/// on RAW/damaged disks) and embedding `expected_post_op_partitions` for `P0-02` undo validation.
pub fn capture_metadata_snapshot_for_rebuild<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: &LiveDiskInspection,
    write_steps: &[crate::convert_codec::SectorWriteStep],
    expected_post_op_partitions: Vec<SnapshotPartitionRange>,
) -> Result<(Vec<u8>, MetadataSnapshot), String> {
    capture_metadata_snapshot_inner(
        plan,
        device,
        live,
        write_steps,
        Some(expected_post_op_partitions),
    )
}

fn classify_rebuild_segment_kind(start_lba: u64, total_sectors: u64) -> SegmentKind {
    if start_lba == 0 {
        SegmentKind::MbrLba0
    } else if start_lba == 1 {
        SegmentKind::GptPrimaryHeader
    } else if total_sectors > 0 && start_lba == total_sectors - 1 {
        SegmentKind::GptBackupHeader
    } else if total_sectors > 0 && start_lba >= total_sectors / 2 {
        SegmentKind::GptBackupEntries
    } else {
        SegmentKind::GptPrimaryEntries
    }
}

fn capture_metadata_snapshot_inner<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: &LiveDiskInspection,
    write_steps: &[crate::convert_codec::SectorWriteStep],
    expected_post_op_partitions: Option<Vec<SnapshotPartitionRange>>,
) -> Result<(Vec<u8>, MetadataSnapshot), String> {
    let sec = live.logical_sector_size as usize;
    let sec_u64 = u64::from(live.logical_sector_size);
    let total_sectors = live.fingerprint.disk_length_bytes / sec_u64;
    if total_sectors < 2 {
        return Err("目标磁盘总扇区数不足 2，无法捕获元数据快照".to_string());
    }

    let mut raw_segments: Vec<(SegmentKind, u64, Vec<u8>)> = Vec::new();
    let mut seen_ranges: Vec<(u64, u64)> = Vec::new();

    let mut push_segment = |kind: SegmentKind, lba: u64, data: Vec<u8>| {
        let start = lba.saturating_mul(sec_u64);
        let end = start.saturating_add(data.len() as u64);
        // Deduplicate if backup/primary ever point to identical sectors on corrupted media.
        if seen_ranges.iter().any(|&(s, e)| start < e && end > s) {
            return;
        }
        seen_ranges.push((start, end));
        raw_segments.push((kind, lba, data));
    };

    let strict_auto = plan.operation.is_disk_write() && !plan.operation.is_rebuild_partition_table();

    // 1. Always capture LBA 0.
    let mut lba0 = vec![0u8; sec];
    device.read_exact_at(0, &mut lba0)?;
    push_segment(SegmentKind::MbrLba0, 0, lba0.clone());

    // 2. Capture GPT primary & backup structures if GPT style or LBA 1 carries valid EFI PART.
    let mut lba1 = vec![0u8; sec];
    let lba1_read = device.read_exact_at(sec_u64, &mut lba1);
    let has_lba1_gpt = matches!(lba1_read, Ok(())) && is_valid_gpt_header(&lba1);

    if live.fingerprint.partition_style == PartitionStyle::Gpt || has_lba1_gpt {
        if !has_lba1_gpt {
            if strict_auto {
                return Err(match lba1_read {
                    Err(e) => format!("自动快照读取 GPT 主头（LBA 1）失败，已中止写盘：{e}"),
                    Ok(()) => "自动快照检测到 GPT 主头（LBA 1）签名或 CRC 校验失败，已中止写盘".to_string(),
                });
            }
        } else {
            push_segment(SegmentKind::GptPrimaryHeader, 1, lba1.clone());
            capture_gpt_entry_array(
                device,
                &lba1,
                sec_u64,
                total_sectors,
                SegmentKind::GptPrimaryEntries,
                strict_auto,
                &mut push_segment,
            )?;

            let backup_lba = u64::from_le_bytes(lba1[32..40].try_into().unwrap());
            let candidate_backup_lba = if backup_lba > 1 && backup_lba < total_sectors {
                backup_lba
            } else if strict_auto {
                return Err(format!(
                    "自动快照检测到 GPT 主头备份指针（backup_lba={backup_lba}）越界，已中止写盘"
                ));
            } else {
                total_sectors - 1
            };
            let mut backup_hdr = vec![0u8; sec];
            match device.read_exact_at(candidate_backup_lba.saturating_mul(sec_u64), &mut backup_hdr)
            {
                Ok(()) => {
                    push_segment(
                        SegmentKind::GptBackupHeader,
                        candidate_backup_lba,
                        backup_hdr.clone(),
                    );
                    if is_valid_gpt_header(&backup_hdr) {
                        capture_gpt_entry_array(
                            device,
                            &backup_hdr,
                            sec_u64,
                            total_sectors,
                            SegmentKind::GptBackupEntries,
                            strict_auto,
                            &mut push_segment,
                        )?;
                    } else if strict_auto {
                        return Err(format!(
                            "自动快照检测到 GPT 备份头（LBA {candidate_backup_lba}）签名或 CRC 校验失败，已中止写盘"
                        ));
                    }
                }
                Err(e) if strict_auto => {
                    return Err(format!(
                        "自动快照读取 GPT 备份头（LBA {candidate_backup_lba}）失败，已中止写盘：{e}"
                    ));
                }
                Err(_) => {}
            }
        }
    } else if live.fingerprint.partition_style == PartitionStyle::Mbr {
        if lba0.len() < 512 || lba0[510..512] != [0x55, 0xAA] {
            if strict_auto {
                return Err("自动快照检测到 MBR LBA 0 缺少 0x55AA 引导签名，已中止写盘".to_string());
            }
        } else {
            // 3. Capture MBR EBR linked-list sectors if an extended container exists.
            for slot in 0..4usize {
                let base = 446 + slot * 16;
                let pty = lba0[base + 4];
                if !matches!(pty, 0x05 | 0x0F | 0x85) {
                    continue;
                }
                let ext_base_lba = u32::from_le_bytes([
                    lba0[base + 8],
                    lba0[base + 9],
                    lba0[base + 10],
                    lba0[base + 11],
                ]) as u64;
                let ext_len = u32::from_le_bytes([
                    lba0[base + 12],
                    lba0[base + 13],
                    lba0[base + 14],
                    lba0[base + 15],
                ]) as u64;
                if ext_base_lba == 0 || ext_len == 0 || ext_base_lba >= total_sectors {
                    if strict_auto {
                        return Err(format!(
                            "自动快照检测到 MBR 扩展分区容器几何非法（base={ext_base_lba}, len={ext_len}），已中止写盘"
                        ));
                    }
                    continue;
                }

                let mut cur_lba = ext_base_lba;
                let mut visited = BTreeSet::new();
                let mut chain_ended_cleanly = false;
                for _ in 0..MAX_EBR_CHAIN_DEPTH {
                    if cur_lba == 0 || cur_lba >= total_sectors || !visited.insert(cur_lba) {
                        if strict_auto {
                            return Err(format!(
                                "自动快照遍历 MBR EBR 链遇到越界或环路（LBA {cur_lba}），已中止写盘"
                            ));
                        }
                        break;
                    }
                    let mut ebr = vec![0u8; sec];
                    if let Err(e) = device.read_exact_at(cur_lba.saturating_mul(sec_u64), &mut ebr) {
                        if strict_auto {
                            return Err(format!(
                                "自动快照读取 MBR EBR（LBA {cur_lba}）失败，已中止写盘：{e}"
                            ));
                        }
                        break;
                    }
                    if ebr.len() < 512 || ebr[510..512] != [0x55, 0xAA] {
                        if strict_auto {
                            return Err(format!(
                                "自动快照检测到 MBR EBR（LBA {cur_lba}）缺少 0x55AA 签名，已中止写盘"
                            ));
                        }
                        break;
                    }
                    let next_type = ebr[462 + 4];
                    let next_rel = u32::from_le_bytes([
                        ebr[462 + 8],
                        ebr[462 + 9],
                        ebr[462 + 10],
                        ebr[462 + 11],
                    ]) as u64;
                    push_segment(SegmentKind::MbrEbrSector, cur_lba, ebr);

                    if matches!(next_type, 0x05 | 0x0F | 0x85) && next_rel > 0 {
                        let Some(next_lba) = ext_base_lba.checked_add(next_rel) else {
                            if strict_auto {
                                return Err(format!(
                                    "自动快照遍历 MBR EBR 链偏移溢出（base={ext_base_lba}, rel={next_rel}），已中止写盘"
                                ));
                            }
                            break;
                        };
                        cur_lba = next_lba;
                    } else {
                        chain_ended_cleanly = true;
                        break;
                    }
                }
                if strict_auto && !chain_ended_cleanly {
                    return Err(format!(
                        "自动快照遍历 MBR EBR 链超出最大深度（{MAX_EBR_CHAIN_DEPTH}），已中止写盘"
                    ));
                }
            }
        }
    }

    // 4. For RebuildPartitionTable (especially RAW/damaged disks), guarantee every sector range
    //    touched by `write_steps` is captured verbatim (plus standard LBA 0..34 + tail 33 sectors
    //    when RAW/Unknown and disk is large enough).
    if plan.operation.is_rebuild_partition_table() {
        let mut required_ranges: Vec<(u64, u64)> = Vec::new();
        if matches!(
            live.fingerprint.partition_style,
            PartitionStyle::Raw | PartitionStyle::Unknown
        ) {
            if let Ok((_, first_usable, last_usable)) =
                crate::convert_codec::compute_gpt_bounds(total_sectors, live.logical_sector_size)
            {
                required_ranges.push((0, first_usable.saturating_mul(sec_u64)));
                let bak_start = last_usable.saturating_add(1).min(total_sectors);
                required_ranges.push((
                    bak_start.saturating_mul(sec_u64),
                    total_sectors.saturating_mul(sec_u64),
                ));
            }
        }
        for ws in write_steps {
            let end = ws.byte_offset.saturating_add(ws.data.len() as u64);
            required_ranges.push((ws.byte_offset, end));
        }

        for (req_start, req_end) in required_ranges {
            if req_end <= req_start || req_end > live.fingerprint.disk_length_bytes {
                continue;
            }
            let mut covered: Vec<(u64, u64)> = seen_ranges
                .iter()
                .copied()
                .filter(|&(s, e)| s < req_end && e > req_start)
                .collect();
            covered.sort_by_key(|&(s, _)| s);
            let mut cursor = req_start;
            let mut missing: Vec<(u64, u64)> = Vec::new();
            for (cs, ce) in covered {
                if cs > cursor {
                    missing.push((cursor, cs));
                }
                cursor = cursor.max(ce);
            }
            if cursor < req_end {
                missing.push((cursor, req_end));
            }
            for (ms, me) in missing {
                let len = (me - ms) as usize;
                let mut buf = vec![0u8; len];
                device.read_exact_at(ms, &mut buf)?;
                let start_lba = ms / sec_u64;
                let kind = classify_rebuild_segment_kind(start_lba, total_sectors);
                seen_ranges.push((ms, me));
                raw_segments.push((kind, start_lba, buf));
            }
        }
    }

    let source_operation = Some(match &plan.operation {
        DiskOpKind::CreateMetadataSnapshot => SnapshotSourceOp::ManualSnapshot,
        DiskOpKind::OnlineShrinkPartition { .. } => SnapshotSourceOp::OnlineShrink,
        DiskOpKind::OnlineGrowPartition { .. } => SnapshotSourceOp::OnlineGrow,
        DiskOpKind::OnlineShiftPartitionRight { .. }
        | DiskOpKind::ResumePartitionShift { .. } => SnapshotSourceOp::OnlineShift,
        DiskOpKind::ReclaimRightPartitionToLeft { .. } => SnapshotSourceOp::ReclaimRightToLeft,
        DiskOpKind::ConvertMbrToGpt { .. } => SnapshotSourceOp::ConvertMbrToGpt,
        DiskOpKind::ConvertGptToMbr { .. } => SnapshotSourceOp::ConvertGptToMbr,
        DiskOpKind::SetPartitionHidden { .. } => SnapshotSourceOp::SetPartitionHidden,
        DiskOpKind::CreatePartition { .. } => SnapshotSourceOp::CreatePartition,
        DiskOpKind::DeletePartition { .. } => SnapshotSourceOp::DeletePartition,
        DiskOpKind::RebuildPartitionTable { .. } => SnapshotSourceOp::RebuildPartitionTable,
        DiskOpKind::VerifyPlanDryRun
        | DiskOpKind::VerifyMetadataSnapshot
        | DiskOpKind::RestoreMetadataSnapshot
        | DiskOpKind::ChangeVolumeLabel { .. }
        | DiskOpKind::ChangeDriveLetter { .. }
        | DiskOpKind::FormatPartition { .. }
        | DiskOpKind::CloneDisk(_) => SnapshotSourceOp::ManualSnapshot,
    });
    let partition_geometries = live
        .partitions
        .iter()
        .filter(|p| {
            !p.is_mbr_extended_container
                && !p.is_mbr_ebr_link
                && p.starting_offset > 0
                && p.partition_length > 0
        })
        .map(|p| SnapshotPartitionGeometry {
            partition_number: p.partition_number,
            starting_offset: p.starting_offset,
            partition_length: p.partition_length,
        })
        .collect();

    let build_input = SnapshotBuildInput {
        created_at_unix_ms: now_unix_ms(),
        op_id: plan.op_id.clone(),
        target_disk_number: plan.target_disk_number,
        disk_length_bytes: live.fingerprint.disk_length_bytes,
        logical_sector_size: live.logical_sector_size,
        physical_sector_size: live.physical_sector_size,
        partition_style: live.fingerprint.partition_style,
        fingerprint: live.fingerprint.clone(),
        is_virtual_disk: live.is_virtual_disk,
        partition_offsets: live.partition_offsets.clone(),
        source_operation,
        partition_geometries,
        expected_post_op_partitions,
        raw_segments,
    };

    build_and_encode_snapshot(build_input).map_err(|e| e.to_string())
}

fn is_valid_gpt_header(hdr: &[u8]) -> bool {
    if hdr.len() < 92 || &hdr[0..8] != b"EFI PART" {
        return false;
    }
    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if !(92..=hdr.len()).contains(&header_size) {
        return false;
    }
    let stored_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    crc32_ieee(&crc_buf) == stored_crc
}

fn capture_gpt_entry_array<D, F>(
    device: &mut D,
    hdr: &[u8],
    sec_u64: u64,
    total_sectors: u64,
    kind: SegmentKind,
    strict: bool,
    push_segment: &mut F,
) -> Result<(), String>
where
    D: BlockDevice,
    F: FnMut(SegmentKind, u64, Vec<u8>),
{
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as u64;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as u64;
    let stored_arr_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());
    if num_entries == 0 || entry_size < 128 || entry_lba == 0 || entry_lba >= total_sectors {
        if strict {
            return Err(format!(
                "自动快照检测到 GPT 分区项数组元数据非法（entry_lba={entry_lba}, num_entries={num_entries}, entry_size={entry_size}），已中止写盘"
            ));
        }
        return Ok(());
    }
    let raw_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| "GPT 分区项数组长度溢出".to_string())?;
    let aligned_bytes = raw_bytes
        .div_ceil(sec_u64)
        .checked_mul(sec_u64)
        .ok_or_else(|| "GPT 分区项数组扇区对齐溢出".to_string())?;
    if aligned_bytes as usize > MAX_GPT_ENTRY_ARRAY_BYTES {
        return Err(format!(
            "GPT 分区项数组过大（{aligned_bytes} > {MAX_GPT_ENTRY_ARRAY_BYTES}）"
        ));
    }
    let start_off = entry_lba
        .checked_mul(sec_u64)
        .ok_or_else(|| "GPT 分区项数组起始偏移溢出".to_string())?;
    let disk_len = total_sectors.saturating_mul(sec_u64);
    if start_off.saturating_add(aligned_bytes) > disk_len {
        return Err("GPT 分区项数组超出磁盘总容量边界".to_string());
    }
    let mut buf = vec![0u8; aligned_bytes as usize];
    device.read_exact_at(start_off, &mut buf)?;
    if strict && crc32_ieee(&buf[..raw_bytes as usize]) != stored_arr_crc {
        return Err(format!(
            "自动快照检测到 GPT 分区项数组（{kind:?}）CRC32 校验失败，已中止写盘"
        ));
    }
    push_segment(kind, entry_lba, buf);
    Ok(())
}

/// Atomically persists `.rslim-diskbak` bytes:
/// 1. Refuses symlinks/reparse points and refuses clobbering an existing snapshot file.
/// 2. Creates a unique temp file in the SAME directory (`create_new(true)`).
/// 3. Writes bytes + `sync_all()` (`FlushFileBuffers`), closes handle.
/// 4. Re-reads temp file, verifies exact SHA-256 AND full `decode_and_verify_snapshot`.
/// 5. Atomically moves temp file into `target_path` (no overwrite).
pub fn persist_snapshot_atomically(
    target_path: &Path,
    encoded_bytes: &[u8],
    expected_file_sha256: &str,
) -> Result<(), String> {
    if path_contains_symlink_or_reparse(target_path)? {
        return Err("目标快照路径包含符号链接或 NTFS 重解析点，已拒绝落盘".to_string());
    }
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "快照路径缺少父目录".to_string())?;
    if !parent.exists() {
        return Err(format!("快照父目录不存在：{}", parent.display()));
    }
    if fs::symlink_metadata(target_path).is_ok() {
        return Err(format!(
            "目标快照文件已存在，为防覆盖已有回滚点已拒绝写入：{}",
            target_path.display()
        ));
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "快照文件名非法".to_string())?;
    let pid = std::process::id();
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| format!("生成临时快照安全随机后缀失败：{e}"))?;
    let rand_hex = u64::from_le_bytes(rand_bytes);
    let tmp_path = parent.join(format!("{file_name}.rslim-tmp-{pid}-{rand_hex:016x}"));

    let write_res = (|| -> Result<(), String> {
        {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Exclusive share_mode(0) prevents any local process from tampering with the temp
                // file between write, FlushFileBuffers, and readback verification.
                opts.share_mode(0);
            }
            let mut file = opts
                .open(&tmp_path)
                .map_err(|e| format!("创建同目录临时快照文件失败：{e}"))?;
            file.write_all(encoded_bytes)
                .map_err(|e| format!("写入临时快照文件失败：{e}"))?;
            file.sync_all()
                .map_err(|e| format!("刷新临时快照文件缓冲(FlushFileBuffers)失败：{e}"))?;

            // Re-read & cryptographically verify on the SAME exclusively-held handle before close.
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("回绕临时快照文件句柄失败：{e}"))?;
            let mut read_back = Vec::with_capacity(encoded_bytes.len());
            file.take((MAX_SNAPSHOT_TOTAL_BYTES as u64) + 1)
                .read_to_end(&mut read_back)
                .map_err(|e| format!("回读校验临时快照文件失败：{e}"))?;
            let actual_sha = sha256_hex(&read_back);
            if !constant_time_eq(actual_sha.as_bytes(), expected_file_sha256.as_bytes()) {
                return Err("临时快照文件回读 SHA-256 校验失败，已中止落盘".to_string());
            }
            decode_and_verify_snapshot(&read_back)
                .map_err(|e| format!("临时快照文件回读解析校验失败：{e}"))?;
        }

        // Re-verify target path has not been swapped for a symlink/junction immediately before rename.
        if path_contains_symlink_or_reparse(target_path)? {
            return Err("原子重命名前检测到目标路径重解析点篡改，已中止落盘".to_string());
        }
        rename_no_replace(&tmp_path, target_path)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn rename_no_replace(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let from_w: Vec<u16> = from
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let to_w: Vec<u16> = to
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are NUL-terminated UTF-16. Omitting MOVEFILE_REPLACE_EXISTING makes
        // the atomic rename fail cleanly if `to` appeared concurrently.
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok == 0 {
            return Err(format!(
                "原子重命名快照文件失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if fs::symlink_metadata(to).is_ok() {
            return Err("目标快照文件已存在，拒绝覆盖".to_string());
        }
        fs::rename(from, to).map_err(|e| format!("原子重命名快照文件失败：{e}"))
    }
}

/// Reads and verifies an existing `.rslim-diskbak` file strictly within `MAX_SNAPSHOT_TOTAL_BYTES`
/// and refusing symlink / reparse point paths (no TOCTOU window between metadata check and read).
pub fn load_and_verify_snapshot_file(path: &Path) -> Result<MetadataSnapshot, String> {
    if path_contains_symlink_or_reparse(path)? {
        return Err("快照文件路径包含符号链接或 NTFS 重解析点，已拒绝读取".to_string());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        // Prevents CreateFileW from following a concurrently swapped symlink/reparse point.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("无法打开快照文件：{e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("无法读取快照文件句柄元数据：{e}"))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("快照文件句柄为 NTFS 重解析点/符号链接，已拒绝读取".to_string());
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("快照路径不是普通文件".to_string());
    }
    if meta.len() as usize > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(format!(
            "快照文件大小超出上限（{} > {MAX_SNAPSHOT_TOTAL_BYTES}）",
            meta.len()
        ));
    }
    // Strictly cap memory allocation even if file grows concurrently during read.
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_SNAPSHOT_TOTAL_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取快照文件失败：{e}"))?;
    if bytes.len() > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(format!(
            "快照文件实际读取超出上限（>{MAX_SNAPSHOT_TOTAL_BYTES}）"
        ));
    }
    decode_and_verify_snapshot(&bytes).map_err(|e| e.to_string())
}

pub(crate) fn make_error_receipt(
    plan: &DiskOpPlan,
    stage: &str,
    error_code: &str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    diagnostics: Option<DiskOpDiagnostics>,
) -> DiskOpReceipt {
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: false,
        stage: stage.to_string(),
        error_code: Some(error_code.to_string()),
        message,
        warnings,
        bitlocker_status,
        snapshot_sha256: None,
        snapshot_matches_live_layout: None,
        restored_segment_count: None,
        verified_virtual_disk: None,
        diagnostics,
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
    }
}

/// Master streaming execution dispatcher running purely over abstract Stage 2/3A/3B/Batch-2/Batch-3A traits.
#[allow(clippy::too_many_arguments)]
pub fn execute_plan_streaming_with_heavy_crud<D, L, R, V, S, W, P, F, C>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    resize_backend: &mut V,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    prop_backend: &mut P,
    format_backend: &mut F,
    crud_backend: &mut C,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
    S: PartitionShiftBackend,
    W: WinReController,
    P: VolumePropertyBackend,
    F: VolumeFormatBackend,
    C: PartitionCrudBackend,
{
    match &plan.operation {
        DiskOpKind::CreatePartition { .. } => execute_create_partition(
            plan,
            device,
            locker,
            resolver,
            prop_backend,
            format_backend,
            crud_backend,
            progress,
        ),
        DiskOpKind::FormatPartition { .. } => execute_format_partition(
            plan,
            device,
            locker,
            prop_backend,
            format_backend,
            crud_backend,
            progress,
        ),
        DiskOpKind::DeletePartition { .. } => {
            execute_delete_partition(plan, device, locker, resolver, crud_backend, progress)
        }
        DiskOpKind::ChangeVolumeLabel { .. } => {
            execute_change_volume_label(plan, device, prop_backend, progress)
        }
        DiskOpKind::ChangeDriveLetter { .. } => {
            execute_change_drive_letter(plan, device, prop_backend, progress)
        }
        DiskOpKind::SetPartitionHidden { .. } => {
            execute_set_partition_hidden(plan, device, resolver, prop_backend, progress)
        }
        DiskOpKind::OnlineShrinkPartition { .. } => {
            execute_online_shrink(plan, device, resolver, resize_backend, progress)
        }
        DiskOpKind::OnlineGrowPartition { .. } => {
            execute_online_grow(plan, device, resolver, resize_backend, progress)
        }
        DiskOpKind::OnlineShiftPartitionRight { .. } => execute_online_shift_right(
            plan,
            device,
            locker,
            resolver,
            shift_backend,
            winre_ctrl,
            progress,
        ),
        DiskOpKind::ResumePartitionShift { .. } => execute_resume_partition_shift(
            plan,
            device,
            locker,
            resolver,
            shift_backend,
            winre_ctrl,
            progress,
        ),
        DiskOpKind::ReclaimRightPartitionToLeft { .. } => execute_reclaim_right_to_left(
            plan,
            device,
            locker,
            resolver,
            resize_backend,
            shift_backend,
            winre_ctrl,
            progress,
        ),
        DiskOpKind::ConvertMbrToGpt { .. } | DiskOpKind::ConvertGptToMbr { .. } => {
            crate::convert_ops::execute_partition_style_convert(
                plan,
                device,
                locker,
                resolver,
                shift_backend,
                progress,
            )
        }
        DiskOpKind::RebuildPartitionTable { .. } => {
            crate::rebuild_ops::execute_rebuild_partition_table(
                plan,
                device,
                locker,
                resolver,
                shift_backend,
                crud_backend,
                progress,
            )
        }
        DiskOpKind::CloneDisk(_) => make_error_receipt(
            plan,
            "dispatch",
            "CLONE_REQUIRES_DUAL_DISK_EXECUTOR",
            "CloneDisk 必须通过双盘执行引擎 execute_clone_disk 调度".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        ),
        DiskOpKind::VerifyPlanDryRun => {
            let preflight = match run_preflight_guards_with_snapshot(plan, device, None) {
                Ok(outcome) => outcome,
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
            DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: true,
                stage: "completed".to_string(),
                error_code: None,
                message: "提权只读预检通过：5 元组指纹、双保险 BitLocker 与拓扑禁区核验全部放行"
                    .to_string(),
                warnings: preflight.warnings,
                bitlocker_status: preflight.bitlocker_status,
                snapshot_sha256: None,
                snapshot_matches_live_layout: None,
                restored_segment_count: None,
                verified_virtual_disk: Some(preflight.live.is_virtual_disk),
                diagnostics: Some(preflight.diagnostics),
                resize_result: None,
                shift_result: None,
                convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
            }
        }

        DiskOpKind::CreateMetadataSnapshot => {
            let preflight = match run_preflight_guards_with_snapshot(plan, device, None) {
                Ok(outcome) => outcome,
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

            let Some(backup_path_str) = plan.backup_path.as_deref() else {
                return make_error_receipt(
                    plan,
                    "rollback_policy",
                    "MISSING_BACKUP_PATH",
                    "CreateMetadataSnapshot 缺少 backup_path".to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            };
            let backup_path = Path::new(backup_path_str);
            let ctx = match resolver.resolve_backup_path(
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

            let (encoded, snapshot) = match capture_metadata_snapshot(plan, device, &live) {
                Ok(pair) => pair,
                Err(e) => {
                    return make_error_receipt(
                        plan,
                        "snapshot",
                        "SNAPSHOT_CAPTURE_FAILED",
                        e,
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            };

            if let Err(e) =
                persist_snapshot_atomically(backup_path, &encoded, &snapshot.file_sha256)
            {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "SNAPSHOT_PERSIST_FAILED",
                    e,
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }

            DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: true,
                stage: "completed".to_string(),
                error_code: None,
                message: format!(
                    "已原子捕获 {} 个元数据扇区段并完成回读校验",
                    snapshot.segments.len()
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
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
            }
        }

        DiskOpKind::VerifyMetadataSnapshot => {
            let live_phase1 = match run_preflight_phase1_identity_and_hard_blockers(plan, device) {
                Ok(l) => l,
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

            let Some(backup_path_str) = plan.backup_path.as_deref() else {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "MISSING_BACKUP_PATH",
                    "VerifyMetadataSnapshot 缺少 backup_path".to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            };
            let snapshot = match load_and_verify_snapshot_file(Path::new(backup_path_str)) {
                Ok(s) => s,
                Err(e) => {
                    return make_error_receipt(
                        plan,
                        "snapshot",
                        "SNAPSHOT_VERIFY_FAILED",
                        e,
                        HelperBitLockerStatus::Unknown,
                        Vec::new(),
                        None,
                    );
                }
            };
            if let Some(ref pinned_sha) = plan.expected_snapshot_sha256 {
                if !constant_time_eq(snapshot.file_sha256.as_bytes(), pinned_sha.as_bytes()) {
                    return make_error_receipt(
                        plan,
                        "snapshot",
                        "SNAPSHOT_FILE_HASH_MISMATCH",
                        "快照文件 SHA-256 与计划绑定的 expected_snapshot_sha256 不一致"
                            .to_string(),
                        HelperBitLockerStatus::Unknown,
                        Vec::new(),
                        None,
                    );
                }
            }
            if let Err(e) = verify_snapshot_hardware_compat(
                &snapshot,
                live_phase1.logical_sector_size,
                live_phase1.fingerprint.disk_length_bytes,
                live_phase1.fingerprint.serial_number.as_deref(),
            ) {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "SNAPSHOT_HARDWARE_MISMATCH",
                    e.to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            }

            let preflight = match run_preflight_phase2_topology_and_bitlocker(
                plan,
                device,
                live_phase1,
                Some(RescueSnapshotContext {
                    snapshot: &snapshot,
                }),
            ) {
                Ok(outcome) => outcome,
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

            let matches_live_layout = snapshot
                .manifest
                .fingerprint
                .verify_against(&live.fingerprint)
                .is_ok();
            if !matches_live_layout {
                warnings.push(
                    "快照硬件规格与序列号匹配，但当前实时分区表布局与快照记录存在差异（可用于回滚恢复）"
                        .to_string(),
                );
            }

            DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: true,
                stage: "completed".to_string(),
                error_code: None,
                message: format!(
                    "快照完整性与目标盘硬件规格校验通过（共 {} 个扇区段）",
                    snapshot.segments.len()
                ),
                warnings,
                bitlocker_status,
                snapshot_sha256: Some(snapshot.file_sha256),
                snapshot_matches_live_layout: Some(matches_live_layout),
                restored_segment_count: None,
                verified_virtual_disk: Some(live.is_virtual_disk),
                diagnostics: Some(diagnostics),
                resize_result: None,
                shift_result: None,
                convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
            }
        }

        DiskOpKind::RestoreMetadataSnapshot => {
            let live_phase1 = match run_preflight_phase1_identity_and_hard_blockers(plan, device) {
                Ok(l) => l,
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

            let Some(backup_path_str) = plan.backup_path.as_deref() else {
                return make_error_receipt(
                    plan,
                    "restore",
                    "MISSING_BACKUP_PATH",
                    "RestoreMetadataSnapshot 缺少 backup_path".to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            };
            let backup_path = Path::new(backup_path_str);

            // Enforce rollback path isolation BEFORE reading snapshot or locking volumes.
            let ctx = match resolver.resolve_backup_path(
                backup_path,
                plan.target_disk_number,
                &live_phase1.volumes,
            ) {
                Ok(c) => c,
                Err(e) => {
                    return make_error_receipt(
                        plan,
                        "rollback_policy",
                        "BACKUP_PATH_RESOLVE_FAILED",
                        e,
                        HelperBitLockerStatus::Unknown,
                        Vec::new(),
                        None,
                    );
                }
            };
            if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &ctx) {
                return make_error_receipt(
                    plan,
                    "rollback_policy",
                    "ROLLBACK_POLICY_REJECTED",
                    err.to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            }

            let Some(ref pinned_sha) = plan.expected_snapshot_sha256 else {
                return make_error_receipt(
                    plan,
                    "restore",
                    "MISSING_EXPECTED_SNAPSHOT_SHA256",
                    "RestoreMetadataSnapshot 必须提供 expected_snapshot_sha256 以锁定快照文件防替换"
                        .to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            };

            let snapshot = match load_and_verify_snapshot_file(backup_path) {
                Ok(s) => s,
                Err(e) => {
                    return make_error_receipt(
                        plan,
                        "restore",
                        "SNAPSHOT_VERIFY_FAILED",
                        e,
                        HelperBitLockerStatus::Unknown,
                        Vec::new(),
                        None,
                    );
                }
            };
            if !constant_time_eq(snapshot.file_sha256.as_bytes(), pinned_sha.as_bytes()) {
                return make_error_receipt(
                    plan,
                    "restore",
                    "SNAPSHOT_FILE_HASH_MISMATCH",
                    "快照文件 SHA-256 与计划绑定的 expected_snapshot_sha256 不一致，拒绝写入"
                        .to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            }
            if let Err(e) = verify_snapshot_hardware_compat(
                &snapshot,
                live_phase1.logical_sector_size,
                live_phase1.fingerprint.disk_length_bytes,
                live_phase1.fingerprint.serial_number.as_deref(),
            ) {
                return make_error_receipt(
                    plan,
                    "restore",
                    "SNAPSHOT_HARDWARE_MISMATCH",
                    e.to_string(),
                    HelperBitLockerStatus::Unknown,
                    Vec::new(),
                    None,
                );
            }

            let preflight = match run_preflight_phase2_topology_and_bitlocker(
                plan,
                device,
                live_phase1,
                Some(RescueSnapshotContext {
                    snapshot: &snapshot,
                }),
            ) {
                Ok(outcome) => outcome,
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

            // Online full-volume lock -> flush -> dismount (NEVER DISK_ATTRIBUTE_OFFLINE!).
            let locked_volumes = match locker.lock_and_dismount_all(&live.volumes) {
                Ok(token) => token,
                Err(e) => {
                    return make_error_receipt(
                        plan,
                        "restore",
                        "VOLUME_LOCK_FAILED",
                        format!("联机锁卷/卸载失败，未向磁盘写入任何字节：{e}"),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            };

            // When rolling an MBR or RAW snapshot back onto a disk that currently carries a valid
            // GPT table (e.g. MBR+EBR -> GPT -> Restore, or RAW -> Rebuild GPT -> Undo), wipe the
            // stale backup & primary GPT headers/arrays FIRST to prevent leaving a pseudo-Hybrid disk.
            if matches!(
                snapshot.manifest.partition_style,
                PartitionStyle::Mbr | PartitionStyle::Raw
            ) {
                let sec_u64 = u64::from(live.logical_sector_size);
                let total_lbas = live.fingerprint.disk_length_bytes / sec_u64;
                if let Ok(stale_gpt) = crate::convert_codec::read_and_parse_gpt_table(device) {
                    let mut protected_ranges = Vec::new();
                    for seg in &snapshot.segments {
                        match seg.meta.kind {
                            SegmentKind::MbrLba0
                                if seg.data.len() >= 512 && seg.data[510..512] == [0x55, 0xAA] =>
                            {
                                for slot in 0..4usize {
                                    let b = 446 + slot * 16;
                                    let pty = seg.data[b + 4];
                                    let st = u32::from_le_bytes(
                                        seg.data[b + 8..b + 12].try_into().unwrap(),
                                    ) as u64;
                                    let len = u32::from_le_bytes(
                                        seg.data[b + 12..b + 16].try_into().unwrap(),
                                    ) as u64;
                                    if pty != 0
                                        && !matches!(pty, 0x05 | 0x0F | 0x85)
                                        && st > 0
                                        && len > 0
                                    {
                                        protected_ranges.push((st, st.saturating_add(len)));
                                    }
                                }
                            }
                            SegmentKind::MbrEbrSector => {
                                let ebr_secs = (seg.data.len() as u64).div_ceil(sec_u64);
                                protected_ranges
                                    .push((seg.meta.lba, seg.meta.lba.saturating_add(ebr_secs)));
                                if seg.data.len() >= 512 && seg.data[510..512] == [0x55, 0xAA] {
                                    let l_type = seg.data[446 + 4];
                                    let l_rel = u32::from_le_bytes(
                                        seg.data[446 + 8..446 + 12].try_into().unwrap(),
                                    ) as u64;
                                    let l_len = u32::from_le_bytes(
                                        seg.data[446 + 12..446 + 16].try_into().unwrap(),
                                    ) as u64;
                                    if l_type != 0 && l_len > 0 {
                                        let abs_st = seg.meta.lba.saturating_add(l_rel);
                                        protected_ranges
                                            .push((abs_st, abs_st.saturating_add(l_len)));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    let wipe_steps = match crate::convert_codec::compute_gpt_wipe_steps(
                        &stale_gpt,
                        total_lbas,
                        live.logical_sector_size,
                        &protected_ranges,
                    ) {
                        Ok(steps) => steps,
                        Err(e) => {
                            drop(locked_volumes);
                            return make_error_receipt(
                                plan,
                                "restore",
                                e.error_code(),
                                e.to_string(),
                                bitlocker_status,
                                warnings,
                                Some(diagnostics),
                            );
                        }
                    };
                    for ws in &wipe_steps {
                        if let Err(e) = device.write_exact_at(ws.byte_offset, &ws.data) {
                            drop(locked_volumes);
                            return make_error_receipt(
                                plan,
                                "restore",
                                "DISK_WRITE_FAILED",
                                format!("清理残留 GPT 元数据（{}）失败：{e}", ws.label),
                                bitlocker_status,
                                warnings,
                                Some(diagnostics),
                            );
                        }
                        if ws.flush_after {
                            if let Err(e) = device.flush() {
                                drop(locked_volumes);
                                return make_error_receipt(
                                    plan,
                                    "restore",
                                    "DISK_FLUSH_FAILED",
                                    format!("清理残留 GPT 后 FlushFileBuffers 失败：{e}"),
                                    bitlocker_status,
                                    warnings,
                                    Some(diagnostics),
                                );
                            }
                        }
                    }
                }
            }

            // Write segments in crash-resilient priority order:
            // secondary/backup GPT first, primary GPT next, MBR EBR chain TAIL-TO-HEAD (reverse
            // capture index so head EBR never points to an un-restored tail EBR), and LBA 0 LAST.
            let mut ordered: Vec<(usize, &_)> = snapshot.segments.iter().enumerate().collect();
            ordered.sort_by_key(|&(idx, seg)| {
                let tie_breaker = if seg.meta.kind == SegmentKind::MbrEbrSector {
                    usize::MAX - idx
                } else {
                    idx
                };
                (seg.meta.kind.restore_priority(), tie_breaker)
            });

            for (_, seg) in &ordered {
                if let Err(e) = device.write_exact_at(seg.meta.byte_offset, &seg.data) {
                    drop(locked_volumes);
                    return make_error_receipt(
                        plan,
                        "restore",
                        "DISK_WRITE_FAILED",
                        format!(
                            "写入元数据扇区段（LBA {}, 长度 {}B）失败：{e}",
                            seg.meta.lba, seg.meta.byte_len
                        ),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                    );
                }
            }

            if let Err(e) = device.flush() {
                drop(locked_volumes);
                return make_error_receipt(
                    plan,
                    "restore",
                    "DISK_FLUSH_FAILED",
                    format!("FlushFileBuffers(hDisk) 失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }

            // Release all volume locks BEFORE notifying partition manager to rescan.
            drop(locked_volumes);

            if let Err(e) = device.update_properties() {
                return make_error_receipt(
                    plan,
                    "restore",
                    "UPDATE_PROPERTIES_FAILED",
                    format!("IOCTL_DISK_UPDATE_PROPERTIES 刷新分区表失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }

            DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: true,
                stage: "completed".to_string(),
                error_code: None,
                message: format!(
                    "已通过联机持锁原子恢复 {} 个元数据扇区段并刷新分区表",
                    ordered.len()
                ),
                warnings,
                bitlocker_status,
                snapshot_sha256: Some(snapshot.file_sha256),
                snapshot_matches_live_layout: Some(true),
                restored_segment_count: Some(ordered.len() as u32),
                verified_virtual_disk: Some(live.is_virtual_disk),
                diagnostics: Some(diagnostics),
                resize_result: None,
                shift_result: None,
                convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
            }
        }
    }
}

/// Compatibility wrapper delegating to [`execute_plan_streaming_with_heavy_crud`] with stub
/// Batch 3A heavy CRUD backends.
#[allow(clippy::too_many_arguments)]
pub fn execute_plan_streaming_with_crud<D, L, R, V, S, W, P>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    resize_backend: &mut V,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    prop_backend: &mut P,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
    S: PartitionShiftBackend,
    W: WinReController,
    P: VolumePropertyBackend,
{
    let mut unsupported_format = UnsupportedVolumeFormatBackend;
    let mut unsupported_crud = UnsupportedPartitionCrudBackend;
    execute_plan_streaming_with_heavy_crud(
        plan,
        device,
        locker,
        resolver,
        resize_backend,
        shift_backend,
        winre_ctrl,
        prop_backend,
        &mut unsupported_format,
        &mut unsupported_crud,
        progress,
    )
}

/// Compatibility wrapper delegating to [`execute_plan_streaming_with_crud`] with a stub
/// Batch 2 volume-property backend.
#[allow(clippy::too_many_arguments)]
pub fn execute_plan_streaming_full<D, L, R, V, S, W>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    resize_backend: &mut V,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
    S: PartitionShiftBackend,
    W: WinReController,
{
    let mut unsupported_prop = UnsupportedVolumePropertyBackend;
    execute_plan_streaming_with_crud(
        plan,
        device,
        locker,
        resolver,
        resize_backend,
        shift_backend,
        winre_ctrl,
        &mut unsupported_prop,
        progress,
    )
}

/// Stage 3A compatibility wrapper delegating to [`execute_plan_streaming_full`] with stub
/// Stage 3B shift/WinRE backends.
pub fn execute_plan_streaming<D, L, R, V>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    resize_backend: &mut V,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
{
    let mut unsupported_shift = UnsupportedShiftBackend;
    let mut noop_winre = NoopWinReController;
    execute_plan_streaming_full(
        plan,
        device,
        locker,
        resolver,
        resize_backend,
        &mut unsupported_shift,
        &mut noop_winre,
        progress,
    )
}

/// Stage 2 compatibility wrapper delegating to [`execute_plan_streaming`] with a no-op reporter.
pub fn execute_plan<D, L, R>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
{
    let mut unsupported = UnsupportedResizeBackend;
    let noop = ProgressReporter::noop(&plan.op_id);
    execute_plan_streaming(plan, device, locker, resolver, &mut unsupported, &noop)
}
