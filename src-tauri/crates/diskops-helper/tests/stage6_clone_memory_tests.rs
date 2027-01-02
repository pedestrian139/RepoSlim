use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, MemoryBlockDevice, MemoryDiskConfig,
    MemoryVolumeLocker,
};
use diskops_helper::clone_codec::{
    build_cloned_gpt_layout, merge_bitmap_runs_into_extents,
    merge_bitmap_runs_into_extents_bounded, parse_ntfs_boot_geometry,
    patch_ntfs_boot_sector_hidden_sectors, ByteExtent, CloneCodecError,
};
use diskops_helper::clone_ops::{
    default_wipe_target_table_headers, execute_clone_disk_with_rng, CloneBlockCopyBackend,
    CloneHostEnvironment, CloneOsRepairBackend, CloneOsRepairContext, CloneOsRepairOutcome,
    CloneSourcePartitionRef, CloneVssBackend, ExtentCopyStats, NtfsBitmapQueryResult,
    SourceSector0AndTail, VssShadowLease,
};
use diskops_helper::convert_codec::{
    lba_to_mbr_chs, verify_gpt_image_in_memory, GPT_STANDARD_ARRAY_BYTES, GPT_STANDARD_ENTRY_SIZE,
    GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_MSR,
};
use diskops_proto::{
    crc32_ieee, BitLockerVolumeDiag, CancellationToken, CloneDiskSpec, CloneMode,
    ClonePartitionPlan, ClonePartitionStrategy, DiskOpKind, DiskOpPlan, DiskOpPlanDraft,
    PartitionStyle, ProgressReporter, RollbackScope, VssCleanupJournalRecord, ERR_USER_CANCELLED,
    ONE_MIB,
};

const MIB: u64 = ONE_MIB;

type GptEntrySpec<'a> = (usize, [u8; 16], [u8; 16], u64, u64, u64, &'a str);

fn encode_utf16le_72(name: &str) -> [u8; 72] {
    let mut out = [0u8; 72];
    for (idx, unit) in name.encode_utf16().take(36).enumerate() {
        out[idx * 2..idx * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    out
}

fn write_gpt_layout(
    raw: &mut [u8],
    sec: usize,
    disk_guid: [u8; 16],
    entries: &[GptEntrySpec<'_>],
) {
    let total_lbas = (raw.len() / sec) as u64;
    let array_sectors = (GPT_STANDARD_ARRAY_BYTES / sec) as u64;
    let first_usable = 2 + array_sectors;
    let last_usable = total_lbas - 2 - array_sectors;
    let backup_hdr_lba = total_lbas - 1;
    let backup_arr_lba = backup_hdr_lba - array_sectors;

    // Protective MBR
    raw[0..sec].fill(0);
    raw[446 + 4] = 0xEE;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1).min(u32::MAX as u64) as u32).to_le_bytes());
    raw[510] = 0x55;
    raw[511] = 0xAA;

    let mut arr = vec![0u8; GPT_STANDARD_ARRAY_BYTES];
    for &(slot, type_guid, unique_guid, start_lba, end_lba, attrs, name) in entries {
        let off = slot * GPT_STANDARD_ENTRY_SIZE;
        arr[off..off + 16].copy_from_slice(&type_guid);
        arr[off + 16..off + 32].copy_from_slice(&unique_guid);
        arr[off + 32..off + 40].copy_from_slice(&start_lba.to_le_bytes());
        arr[off + 40..off + 48].copy_from_slice(&end_lba.to_le_bytes());
        arr[off + 48..off + 56].copy_from_slice(&attrs.to_le_bytes());
        arr[off + 56..off + 128].copy_from_slice(&encode_utf16le_72(name));
    }
    let arr_crc = crc32_ieee(&arr);

    let make_hdr = |my_lba: u64, alt_lba: u64, entry_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; sec];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let h_crc = crc32_ieee(&h[..92]);
        h[16..20].copy_from_slice(&h_crc.to_le_bytes());
        h
    };

    let pri_hdr = make_hdr(1, backup_hdr_lba, 2);
    let bak_hdr = make_hdr(backup_hdr_lba, 1, backup_arr_lba);

    raw[sec..2 * sec].copy_from_slice(&pri_hdr);
    raw[2 * sec..2 * sec + arr.len()].copy_from_slice(&arr);
    let bak_arr_off = (backup_arr_lba as usize) * sec;
    raw[bak_arr_off..bak_arr_off + arr.len()].copy_from_slice(&arr);
    let bak_hdr_off = (backup_hdr_lba as usize) * sec;
    raw[bak_hdr_off..bak_hdr_off + sec].copy_from_slice(&bak_hdr);
}

fn write_ntfs_boot_sector(
    raw: &mut [u8],
    part_offset: usize,
    bps: u16,
    spc: u8,
    number_sectors: u64,
    hidden_sectors: u32,
) {
    let s = &mut raw[part_offset..part_offset + usize::from(bps)];
    s.fill(0);
    s[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    s[3..11].copy_from_slice(b"NTFS    ");
    s[11..13].copy_from_slice(&bps.to_le_bytes());
    s[13] = spc;
    s[0x1C..0x20].copy_from_slice(&hidden_sectors.to_le_bytes());
    s[0x28..0x30].copy_from_slice(&number_sectors.to_le_bytes());
    s[510] = 0x55;
    s[511] = 0xAA;
}

fn make_volume(
    suffix: &str,
    offset: u64,
    len: u64,
    fs: &str,
    bl: BitLockerProbeStatus,
    diag: Option<BitLockerVolumeDiag>,
) -> LiveVolumeInfo {
    let guid = format!(r"\\?\Volume{{{suffix}}}\");
    LiveVolumeInfo {
        device_path: guid.trim_end_matches('\\').to_string(),
        volume_guid_path: guid,
        starting_offset: offset,
        extent_length: len,
        extent_count: 1,
        filesystem: Some(fs.to_string()),
        mount_points: Vec::new(),
        is_system_volume: false,
        bitlocker_probe: bl,
        bitlocker_diag: diag,
    }
}

/// Mock VSS backend recording every shadow creation, deletion, and journal persist/clear.
#[derive(Default)]
struct MockVssBackend {
    next_id: u32,
    created_volumes: Vec<String>,
    active_shadows: BTreeSet<String>,
    deleted_shadows: Vec<String>,
    persisted_journals: Vec<VssCleanupJournalRecord>,
    cleared_journal_ops: Vec<String>,
}

impl CloneVssBackend for MockVssBackend {
    fn create_ntfs_shadow(
        &mut self,
        volume_root: &str,
        _op_id: &str,
    ) -> Result<VssShadowLease, String> {
        self.next_id += 1;
        let id = format!("shadow-{}", self.next_id);
        self.created_volumes.push(volume_root.to_string());
        self.active_shadows.insert(id.clone());
        Ok(VssShadowLease {
            shadow_id: id.clone(),
            volume_root: volume_root.to_string(),
            shadow_device_path: format!(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{}", self.next_id),
        })
    }

    fn delete_shadow(&mut self, shadow_id: &str) -> Result<(), String> {
        self.active_shadows.remove(shadow_id);
        self.deleted_shadows.push(shadow_id.to_string());
        Ok(())
    }

    fn persist_cleanup_journal(&mut self, record: &VssCleanupJournalRecord) -> Result<(), String> {
        self.persisted_journals.push(record.clone());
        Ok(())
    }

    fn clear_cleanup_journal(&mut self, op_id: &str) -> Result<(), String> {
        self.cleared_journal_ops.push(op_id.to_string());
        Ok(())
    }
}

/// Mock block copy backend backed by an immutable snapshot of source disk bytes,
/// simulating volsnap's Step A0-1 silent EOF at `NumberSectors * BPS` and optional
/// chunk-triggered cancellation!
struct MockBlockCopyBackend {
    src_bytes: Vec<u8>,
    bitmaps_by_src_offset: BTreeMap<u64, Vec<u8>>,
    ntfs_copy_calls: Vec<u64>,
    sequential_copy_calls: Vec<u64>,
    wipe_calls: u32,
    cancel_after_extent_idx: Option<usize>,
    extents_copied_count: usize,
}

impl MockBlockCopyBackend {
    fn new(src_bytes: Vec<u8>, bitmaps_by_src_offset: BTreeMap<u64, Vec<u8>>) -> Self {
        Self {
            src_bytes,
            bitmaps_by_src_offset,
            ntfs_copy_calls: Vec::new(),
            sequential_copy_calls: Vec::new(),
            wipe_calls: 0,
            cancel_after_extent_idx: None,
            extents_copied_count: 0,
        }
    }
}

impl CloneBlockCopyBackend for MockBlockCopyBackend {
    fn query_ntfs_bitmap_extents(
        &mut self,
        source: &CloneSourcePartitionRef,
        max_chunk_bytes: u64,
    ) -> Result<NtfsBitmapQueryResult, String> {
        assert!(
            source.shadow_device_path.is_some(),
            "NTFS bitmap query must read from an active VSS shadow device"
        );
        let start = source.source_offset as usize;
        let sec = source.logical_sector_size as usize;
        let geom = parse_ntfs_boot_geometry(&self.src_bytes[start..start + sec])
            .map_err(|e| e.to_string())?;
        let bitmap = self
            .bitmaps_by_src_offset
            .get(&source.source_offset)
            .cloned()
            .unwrap_or_else(|| vec![0xFFu8; (geom.total_clusters as usize).div_ceil(8)]);
        let mut allocated_clusters = 0u64;
        for c in 0..geom.total_clusters {
            let b = bitmap.get((c / 8) as usize).copied().unwrap_or(0);
            if (b & (1u8 << (c % 8))) != 0 {
                allocated_clusters += 1;
            }
        }
        let extents = merge_bitmap_runs_into_extents_bounded(
            &bitmap,
            geom.total_clusters,
            geom.bytes_per_cluster,
            max_chunk_bytes,
            64 * 1024,
        );
        Ok(NtfsBitmapQueryResult {
            bytes_per_sector: geom.bytes_per_sector,
            bytes_per_cluster: geom.bytes_per_cluster,
            total_clusters: geom.total_clusters,
            allocated_clusters,
            extents,
        })
    }

    fn copy_extents<D: BlockDevice>(
        &mut self,
        source: &CloneSourcePartitionRef,
        dst_disk: &mut D,
        dst_partition_offset: u64,
        extents: &[ByteExtent],
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<ExtentCopyStats, String> {
        self.ntfs_copy_calls.push(source.source_offset);
        let start = source.source_offset as usize;
        let sec = source.logical_sector_size as usize;
        let geom = parse_ntfs_boot_geometry(&self.src_bytes[start..start + sec])
            .map_err(|e| e.to_string())?;
        let mut copied = 0u64;
        for (idx, ext) in extents.iter().enumerate() {
            if let Some(limit) = self.cancel_after_extent_idx {
                if idx == limit {
                    cancel.trigger();
                }
            }
            if cancel.is_cancelled() {
                return Ok(ExtentCopyStats {
                    bytes_copied: copied,
                    cancelled: true,
                });
            }
            // Enforce Step A0-1: shadow reads MUST NOT cross into Backup $Boot silent-EOF sector.
            if ext.offset + ext.length > geom.backup_boot_sector_offset {
                return Err(format!(
                    "SILENT_EOF_AT_BACKUP_BOOT: attempted to read past NumberSectors*BPS ({})",
                    geom.backup_boot_sector_offset
                ));
            }
            let s_off = (source.source_offset + ext.offset) as usize;
            let len = ext.length as usize;
            dst_disk.write_exact_at(
                dst_partition_offset + ext.offset,
                &self.src_bytes[s_off..s_off + len],
            )?;
            copied += ext.length;
            self.extents_copied_count += 1;
            on_progress(ext.length);
        }
        Ok(ExtentCopyStats {
            bytes_copied: copied,
            cancelled: false,
        })
    }

    fn read_source_sector0_and_tail_remainder(
        &mut self,
        source: &CloneSourcePartitionRef,
    ) -> Result<SourceSector0AndTail, String> {
        let start = source.source_offset as usize;
        let sec = source.logical_sector_size as usize;
        let sector0 = self.src_bytes[start..start + sec].to_vec();
        let geom = parse_ntfs_boot_geometry(&sector0).map_err(|e| e.to_string())?;
        // Notice: ONLY reads `[TotalClusters*BPC, NumberSectors*BPS)`, NEVER reads Backup $Boot!
        let rem_start = start + geom.tail_remainder_offset as usize;
        let rem_len = geom.tail_remainder_length as usize;
        let tail_remainder_bytes = self.src_bytes[rem_start..rem_start + rem_len].to_vec();
        Ok(SourceSector0AndTail {
            sector0,
            tail_remainder_offset: geom.tail_remainder_offset,
            tail_remainder_bytes,
            backup_boot_sector_offset: geom.backup_boot_sector_offset,
        })
    }

    fn copy_sequential_partition<D: BlockDevice>(
        &mut self,
        source: &CloneSourcePartitionRef,
        dst_disk: &mut D,
        dst_partition_offset: u64,
        max_chunk_bytes: u64,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<ExtentCopyStats, String> {
        assert!(
            source.shadow_device_path.is_none(),
            "Non-NTFS sequential copy MUST NOT use a VSS shadow path"
        );
        self.sequential_copy_calls.push(source.source_offset);
        let mut off = 0u64;
        while off < source.source_length {
            if cancel.is_cancelled() {
                return Ok(ExtentCopyStats {
                    bytes_copied: off,
                    cancelled: true,
                });
            }
            let chunk = (source.source_length - off).min(max_chunk_bytes);
            let s = (source.source_offset + off) as usize;
            dst_disk.write_exact_at(
                dst_partition_offset + off,
                &self.src_bytes[s..s + chunk as usize],
            )?;
            off += chunk;
            on_progress(chunk);
        }
        Ok(ExtentCopyStats {
            bytes_copied: off,
            cancelled: false,
        })
    }

    fn wipe_target_table_headers<D: BlockDevice>(
        &mut self,
        dst_disk: &mut D,
    ) -> Result<(), String> {
        self.wipe_calls += 1;
        default_wipe_target_table_headers(dst_disk)
    }
}

#[derive(Default)]
struct MockOsRepairBackend {
    formatted_esps: Vec<(u64, u64)>,
    repair_calls: Vec<CloneOsRepairContext>,
    verify_calls: Vec<CloneOsRepairContext>,
    grow_calls: Vec<(u64, u64)>,
    fail_repair: bool,
    fail_verify: bool,
}

impl CloneOsRepairBackend for MockOsRepairBackend {
    fn format_fresh_esp<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        esp_offset: u64,
        esp_length: u64,
    ) -> Result<(), String> {
        self.formatted_esps.push((esp_offset, esp_length));
        let sec = target_disk.logical_sector_size() as usize;
        let mut vbr = vec![0u8; sec];
        vbr[82..90].copy_from_slice(b"FAT32   ");
        vbr[510] = 0x55;
        vbr[511] = 0xAA;
        target_disk.write_exact_at(esp_offset, &vbr)?;
        target_disk.flush()?;
        Ok(())
    }

    fn repair_cloned_os<D: BlockDevice>(
        &mut self,
        _target_disk: &mut D,
        ctx: &CloneOsRepairContext,
    ) -> Result<CloneOsRepairOutcome, String> {
        self.repair_calls.push(ctx.clone());
        if self.fail_repair {
            return Err("simulated bcdboot / offline hive repair failure".to_string());
        }
        Ok(CloneOsRepairOutcome {
            os_repair_applied: true,
            winre_reset_required_reenable: ctx.reset_target_winre_xml,
            warnings: Vec::new(),
        })
    }

    fn verify_cloned_target_offline<D: BlockDevice>(
        &mut self,
        _target_disk: &mut D,
        ctx: &CloneOsRepairContext,
    ) -> Result<(), String> {
        self.verify_calls.push(ctx.clone());
        if self.fail_verify {
            return Err("simulated offline BCD/bootmgfw verification failure".to_string());
        }
        Ok(())
    }

    fn grow_tail_ntfs_partition<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        part_offset: u64,
        new_length: u64,
    ) -> Result<u64, String> {
        self.grow_calls.push((part_offset, new_length));
        let sec = target_disk.logical_sector_size() as usize;
        let mut vbr = vec![0u8; sec];
        target_disk.read_exact_at(part_offset, &mut vbr)?;
        let old_secs = u64::from_le_bytes(vbr[0x28..0x30].try_into().unwrap());
        let old_len = (old_secs + 1) * (sec as u64);
        let new_secs = (new_length / (sec as u64)) - 1;
        vbr[0x28..0x30].copy_from_slice(&new_secs.to_le_bytes());
        target_disk.write_exact_at(part_offset, &vbr)?;
        target_disk.flush()?;
        Ok(new_length.saturating_sub(old_len))
    }
}

fn deterministic_rng16(seed_start: u8) -> impl FnMut() -> Result<[u8; 16], String> {
    let mut counter = seed_start;
    move || {
        counter = counter.wrapping_add(1);
        let mut b = [counter; 16];
        b[0] = counter.wrapping_mul(7).wrapping_add(3);
        b[15] = counter.wrapping_mul(13).wrapping_add(5);
        Ok(b)
    }
}

fn deterministic_rng4(seed_start: u32) -> impl FnMut() -> Result<[u8; 4], String> {
    let mut val = seed_start;
    move || {
        val = val.wrapping_add(0x0102_0305);
        Ok(val.to_le_bytes())
    }
}

fn make_clean_target_gpt_disk(disk_num: u32, size_bytes: usize, sec: u32) -> MemoryBlockDevice {
    let cfg = MemoryDiskConfig {
        disk_number: disk_num,
        serial_number: Some(format!("DST-{disk_num}")),
        logical_sector_size: sec,
        physical_sector_size: 4096,
        is_virtual_disk: true,
        wmi_available: true,
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(size_bytes, cfg).expect("create target disk");
    write_gpt_layout(dev.raw_bytes_mut(), sec as usize, [0x99; 16], &[]);
    dev
}

fn seal_plan(
    src_disk: &mut MemoryBlockDevice,
    dst_disk: &mut MemoryBlockDevice,
    mode: CloneMode,
    target_style: PartitionStyle,
    partitions: Vec<ClonePartitionPlan>,
    preserve_mbr_bootstrap: bool,
) -> DiskOpPlan {
    let src_fp = src_disk.compute_live_inspection().fingerprint;
    let dst_fp = dst_disk.compute_live_inspection().fingerprint;
    DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "stage6-clone-test".to_string(),
        target_disk_number: dst_disk.disk_number(),
        expected_fingerprint: dst_fp,
        operation: DiskOpKind::CloneDisk(CloneDiskSpec {
            source_disk_number: src_disk.disk_number(),
            source_expected_fingerprint: src_fp,
            mode,
            target_style,
            partitions,
            preserve_mbr_bootstrap,
            disable_target_hiberboot: true,
            reset_target_winre_xml: true,
        }),
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .expect("seal clone plan")
}

// ============================================================================
// Test 1: GPT Same-Size Clone + Disjoint GUIDs (dst ∩ src == ∅) + Compact Slot 0
// ============================================================================
#[test]
fn test1_gpt_same_size_clone_disjoint_guids_and_compact_slot0() {
    let disk_size = (32 * MIB) as usize;
    let sec = 512usize;
    let src_disk_guid = [0x10; 16];
    let src_p1_guid = [0x21; 16];
    let src_p2_guid = [0x22; 16];

    let p1_off = 2 * MIB;
    let p1_len = 8 * MIB;
    let p2_off = 12 * MIB;
    let p2_len = 8 * MIB;

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-GPT-1".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![
        make_volume("src-p1", p1_off, p1_len, "NTFS", BitLockerProbeStatus::NotEncrypted, None),
        make_volume("src-p2", p2_off, p2_len, "NTFS", BitLockerProbeStatus::NotEncrypted, None),
    ];
    let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
    // Deliberately leave Slot 0 & Slot 2 EMPTY on source (populate Slot 1 and Slot 3)!
    write_gpt_layout(
        src_disk.raw_bytes_mut(),
        sec,
        src_disk_guid,
        &[
            (
                1,
                GPT_TYPE_BASIC_DATA,
                src_p1_guid,
                p1_off / 512,
                (p1_off + p1_len) / 512 - 1,
                0,
                "PartA",
            ),
            (
                3,
                GPT_TYPE_BASIC_DATA,
                src_p2_guid,
                p2_off / 512,
                (p2_off + p2_len) / 512 - 1,
                0x8000_0000_0000_0000,
                "PartB",
            ),
        ],
    );
    write_ntfs_boot_sector(src_disk.raw_bytes_mut(), p1_off as usize, 512, 8, p1_len / 512 - 1, (p1_off / 512) as u32);
    write_ntfs_boot_sector(src_disk.raw_bytes_mut(), p2_off as usize, 512, 8, p2_len / 512 - 1, (p2_off / 512) as u32);

    let mut dst_disk = make_clean_target_gpt_disk(2, disk_size, 512);
    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::DataDisk,
        PartitionStyle::Gpt,
        vec![
            ClonePartitionPlan {
                source_partition_number: 1,
                source_offset: p1_off,
                source_length: p1_len,
                target_offset: p1_off,
                target_length: p1_len,
                strategy: ClonePartitionStrategy::NtfsBitmapVss,
                filesystem_hint: Some("NTFS".to_string()),
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("PartA".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 2,
                source_offset: p2_off,
                source_length: p2_len,
                target_offset: p2_off,
                target_length: p2_len,
                strategy: ClonePartitionStrategy::NtfsBitmapVss,
                filesystem_hint: Some("NTFS".to_string()),
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_attributes: Some(0x8000_0000_0000_0000),
                gpt_name: Some("PartB".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
        ],
        false,
    );

    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(trace);
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), BTreeMap::new());
    let mut os_be = MockOsRepairBackend::default();
    let env = CloneHostEnvironment::default();
    let cancel = CancellationToken::none();
    let progress = ProgressReporter::noop(&plan.op_id);

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &env,
        &cancel,
        &progress,
        deterministic_rng16(0x40),
        deterministic_rng4(0x1000),
    );
    assert!(receipt.ok, "clone failed: {:?}", receipt);
    let cr = receipt.clone_result.expect("clone_result present");
    assert_eq!(cr.partitions_cloned, 2);
    assert_eq!(cr.vss_shadows_cleaned, 2);
    assert!(!cr.cancelled_cleanly);
    assert!(vss.active_shadows.is_empty());
    assert_eq!(vss.cleared_journal_ops, vec![plan.op_id.clone()]);

    // Verify target GPT image in memory + Slot 0 compact layout + dst_guids ∩ src_guids == ∅.
    let raw = dst_disk.raw_bytes();
    let total_lbas = (disk_size / sec) as u64;
    let bak_arr_off = ((total_lbas - 1 - 32) as usize) * sec;
    let bak_hdr_off = ((total_lbas - 1) as usize) * sec;
    verify_gpt_image_in_memory(
        &raw[0..sec],
        &raw[sec..2 * sec],
        &raw[2 * sec..2 * sec + GPT_STANDARD_ARRAY_BYTES],
        &raw[bak_arr_off..bak_arr_off + GPT_STANDARD_ARRAY_BYTES],
        &raw[bak_hdr_off..bak_hdr_off + sec],
        total_lbas,
        512,
    )
    .expect("target GPT image passes independent self-verify");

    let mut src_guids = BTreeSet::new();
    src_guids.insert(src_disk_guid);
    src_guids.insert(src_p1_guid);
    src_guids.insert(src_p2_guid);

    let mut dst_guids = BTreeSet::new();
    let dst_disk_guid: [u8; 16] = raw[sec + 56..sec + 72].try_into().unwrap();
    dst_guids.insert(dst_disk_guid);

    let entries = &raw[2 * sec..2 * sec + GPT_STANDARD_ARRAY_BYTES];
    // Slot 0 and Slot 1 MUST be populated (zero leading empty slots), Slot 2..128 MUST be empty.
    for slot in 0..128usize {
        let e = &entries[slot * 128..(slot + 1) * 128];
        let is_empty = e[0..16].iter().all(|&b| b == 0);
        if slot < 2 {
            assert!(!is_empty, "Slot {slot} must be populated (compact from Slot 0)");
            let ug: [u8; 16] = e[16..32].try_into().unwrap();
            dst_guids.insert(ug);
        } else {
            assert!(is_empty, "Slot {slot} must be zeroed");
        }
    }
    assert!(
        dst_guids.is_disjoint(&src_guids),
        "target GPT GUIDs must be completely disjoint from source GUIDs"
    );
    // Verify 64-bit gpt_attributes preserved on Slot 1.
    let slot1_attrs = u64::from_le_bytes(entries[128 + 48..128 + 56].try_into().unwrap());
    assert_eq!(slot1_attrs, 0x8000_0000_0000_0000);
}

// ============================================================================
// Test 2: GPT Small-to-Large Clone + Automatic Tail NTFS Grow
// ============================================================================
#[test]
fn test2_gpt_small_to_large_auto_tail_ntfs_grow() {
    let src_size = (32 * MIB) as usize;
    let dst_size = (64 * MIB) as usize;
    let p_off = 2 * MIB;
    let p_len = 24 * MIB;

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-SMALL".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![make_volume(
        "src-ntfs",
        p_off,
        p_len,
        "NTFS",
        BitLockerProbeStatus::NotEncrypted,
        None,
    )];
    let mut src_disk = MemoryBlockDevice::new(src_size, src_cfg).unwrap();
    write_gpt_layout(
        src_disk.raw_bytes_mut(),
        512,
        [0x11; 16],
        &[(0, GPT_TYPE_BASIC_DATA, [0x12; 16], p_off / 512, (p_off + p_len) / 512 - 1, 0, "OS")],
    );
    write_ntfs_boot_sector(src_disk.raw_bytes_mut(), p_off as usize, 512, 8, p_len / 512 - 1, (p_off / 512) as u32);

    let mut dst_disk = make_clean_target_gpt_disk(2, dst_size, 512);
    // Pass target_length == source_length with grow_to_fill_tail = true -> state machine auto-expands to fill tail!
    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::DataDisk,
        PartitionStyle::Gpt,
        vec![ClonePartitionPlan {
            source_partition_number: 1,
            source_offset: p_off,
            source_length: p_len,
            target_offset: p_off,
            target_length: p_len,
            strategy: ClonePartitionStrategy::NtfsBitmapVss,
            filesystem_hint: Some("NTFS".to_string()),
            gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
            gpt_attributes: Some(0),
            gpt_name: Some("Data".to_string()),
            mbr_type: None,
            mbr_bootable: false,
            grow_to_fill_tail: true,
        }],
        false,
    );

    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), BTreeMap::new());
    let mut os_be = MockOsRepairBackend::default();

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &CloneHostEnvironment::default(),
        &CancellationToken::none(),
        &ProgressReporter::noop(&plan.op_id),
        deterministic_rng16(0x50),
        deterministic_rng4(0x2000),
    );
    assert!(receipt.ok, "small-to-large failed: {:?}", receipt);
    let cr = receipt.clone_result.unwrap();
    // 64 MiB disk minus 2 MiB head minus 1 MiB GPT tail alignment => 61 MiB grown from 24 MiB => +37 MiB!
    assert_eq!(os_be.grow_calls.len(), 1);
    assert_eq!(os_be.grow_calls[0], (p_off, 61 * MIB));
    assert_eq!(cr.tail_grown_bytes, 37 * MIB);
}

// ============================================================================
// Test 3: Shifted NTFS Primary $Boot + Backup $Boot Mirror & Tail Remainder (Step A0-1)
// ============================================================================
#[test]
fn test3_shifted_ntfs_boot_mirror_hidden_sectors_and_tail_remainder_bypass_silent_eof() {
    let disk_size = (32 * MIB) as usize;
    let src_off = 2 * MIB;
    let dst_off = 8 * MIB;
    let part_len = 8 * MIB;
    let bps = 512u16;
    let spc = 8u8; // 4 KiB clusters
    // NumberSectors = part_len / 512 - 1 = 16383 -> NOT a multiple of 8 (16383 = 2047 * 8 + 7)!
    // So tail remainder is 7 sectors [2047*4096, 16383*512) and Backup $Boot is at 16383*512!
    let number_sectors = part_len / 512 - 1;
    let total_clusters = number_sectors / u64::from(spc);
    let bpc = u64::from(bps) * u64::from(spc);
    let tail_rem_off = total_clusters * bpc;
    let backup_boot_off = number_sectors * u64::from(bps);
    assert_eq!(backup_boot_off - tail_rem_off, 7 * 512);

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-A01".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![make_volume(
        "src-a01",
        src_off,
        part_len,
        "NTFS",
        BitLockerProbeStatus::NotEncrypted,
        None,
    )];
    let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
    write_gpt_layout(
        src_disk.raw_bytes_mut(),
        512,
        [0x31; 16],
        &[(0, GPT_TYPE_BASIC_DATA, [0x32; 16], src_off / 512, (src_off + part_len) / 512 - 1, 0, "NTFS")],
    );
    write_ntfs_boot_sector(
        src_disk.raw_bytes_mut(),
        src_off as usize,
        bps,
        spc,
        number_sectors,
        (src_off / 512) as u32,
    );
    // Write distinct sentinel patterns in cluster 0 (after sector 0), cluster 10, and the 7-sector tail remainder!
    src_disk.raw_bytes_mut()[(src_off + 10 * bpc) as usize..(src_off + 11 * bpc) as usize].fill(0xA5);
    src_disk.raw_bytes_mut()[(src_off + tail_rem_off) as usize..(src_off + backup_boot_off) as usize]
        .fill(0x5C);
    // Poison source Backup $Boot with 0xDE to prove target Backup $Boot is synthesized from sector 0, NOT copied from shadow tail!
    src_disk.raw_bytes_mut()[(src_off + backup_boot_off) as usize..(src_off + backup_boot_off + 512) as usize]
        .fill(0xDE);

    // Sparse bitmap: only cluster 0 and cluster 10 allocated (all others skipped!).
    let mut bitmap = vec![0u8; (total_clusters as usize).div_ceil(8)];
    bitmap[0] = 0b0000_0001; // cluster 0
    bitmap[1] = 0b0000_0100; // cluster 10
    let mut bitmaps = BTreeMap::new();
    bitmaps.insert(src_off, bitmap);

    let mut dst_disk = make_clean_target_gpt_disk(2, disk_size, 512);
    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::DataDisk,
        PartitionStyle::Gpt,
        vec![ClonePartitionPlan {
            source_partition_number: 1,
            source_offset: src_off,
            source_length: part_len,
            target_offset: dst_off,
            target_length: part_len,
            strategy: ClonePartitionStrategy::NtfsBitmapVss,
            filesystem_hint: Some("NTFS".to_string()),
            gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
            gpt_attributes: Some(0),
            gpt_name: Some("ShiftedNTFS".to_string()),
            mbr_type: None,
            mbr_bootable: false,
            grow_to_fill_tail: false,
        }],
        false,
    );

    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), bitmaps);
    let mut os_be = MockOsRepairBackend::default();

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &CloneHostEnvironment::default(),
        &CancellationToken::none(),
        &ProgressReporter::noop(&plan.op_id),
        deterministic_rng16(0x60),
        deterministic_rng4(0x3000),
    );
    assert!(receipt.ok, "shifted NTFS clone failed: {:?}", receipt);
    let cr = receipt.clone_result.unwrap();
    assert!(cr.bytes_skipped_by_bitmap > 7 * MIB, "expected sparse bitmap to skip unallocated clusters");

    // Verify allocated cluster 10 copied, tail remainder copied verbatim, and BOTH Primary & Backup $Boot
    // match sector 0 with HiddenSectors patched to dst_off / 512!
    let dst_raw = dst_disk.raw_bytes();
    assert!(dst_raw[(dst_off + 10 * bpc) as usize..(dst_off + 11 * bpc) as usize]
        .iter()
        .all(|&b| b == 0xA5));
    assert!(dst_raw[(dst_off + tail_rem_off) as usize..(dst_off + backup_boot_off) as usize]
        .iter()
        .all(|&b| b == 0x5C));

    let pri_boot = &dst_raw[dst_off as usize..(dst_off + 512) as usize];
    let bak_boot = &dst_raw[(dst_off + backup_boot_off) as usize..(dst_off + backup_boot_off + 512) as usize];
    assert_eq!(pri_boot, bak_boot, "Primary and Backup $Boot must be identical");
    assert_eq!(&pri_boot[3..11], b"NTFS    ");
    assert_eq!(&pri_boot[510..512], &[0x55, 0xAA]);
    let patched_hidden = u32::from_le_bytes(pri_boot[0x1C..0x20].try_into().unwrap());
    assert_eq!(patched_hidden, (dst_off / 512) as u32);

    // Also verify > 2 TiB HiddenSectors saturates cleanly to u32::MAX.
    let mut big_boot = pri_boot.to_vec();
    let clamped = patch_ntfs_boot_sector_hidden_sectors(&mut big_boot, u64::from(u32::MAX) + 999)
        .expect("clamp > u32::MAX");
    assert_eq!(clamped, u32::MAX);
    assert_eq!(
        u32::from_le_bytes(big_boot[0x1C..0x20].try_into().unwrap()),
        u32::MAX
    );
}

// ============================================================================
// Test 4: MBR System Disk Clone Preserves LBA 0 Bootstrap 0..440 & Replaces Signature (Step A0-2)
// ============================================================================
#[test]
fn test4_mbr_system_disk_clone_preserves_bootstrap_and_replaces_signature() {
    let disk_size = (32 * MIB) as usize;
    let p_off = 2 * MIB;
    let p_len = 20 * MIB;
    let src_sig: u32 = 0x1234_5678;

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-MBR-SYS".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![make_volume(
        "mbr-sys",
        p_off,
        p_len,
        "NTFS",
        BitLockerProbeStatus::NotEncrypted,
        None,
    )];
    let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
    let mut expected_bootstrap = [0u8; 440];
    for (i, b) in expected_bootstrap.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    {
        let raw = src_disk.raw_bytes_mut();
        raw[0..440].copy_from_slice(&expected_bootstrap);
        raw[440..444].copy_from_slice(&src_sig.to_le_bytes());
        let start_lba = (p_off / 512) as u32;
        let sectors = (p_len / 512) as u32;
        raw[446] = 0x80; // active bootable
        raw[446 + 1..446 + 4].copy_from_slice(&lba_to_mbr_chs(u64::from(start_lba)));
        raw[446 + 4] = 0x07;
        raw[446 + 5..446 + 8].copy_from_slice(&lba_to_mbr_chs(u64::from(start_lba + sectors - 1)));
        raw[446 + 8..446 + 12].copy_from_slice(&start_lba.to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
        raw[510] = 0x55;
        raw[511] = 0xAA;
        write_ntfs_boot_sector(raw, p_off as usize, 512, 8, p_len / 512 - 1, start_lba);
    }

    let mut dst_disk = MemoryBlockDevice::new(
        disk_size,
        MemoryDiskConfig {
            disk_number: 2,
            serial_number: Some("DST-MBR".to_string()),
            logical_sector_size: 512,
            wmi_available: true,
            ..Default::default()
        },
    )
    .unwrap();
    // Initialize target as empty MBR.
    dst_disk.raw_bytes_mut()[440..444].copy_from_slice(&0x9988_7766u32.to_le_bytes());
    dst_disk.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);

    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::OsMigration,
        PartitionStyle::Mbr,
        vec![ClonePartitionPlan {
            source_partition_number: 1,
            source_offset: p_off,
            source_length: p_len,
            target_offset: p_off,
            target_length: p_len,
            strategy: ClonePartitionStrategy::NtfsBitmapVss,
            filesystem_hint: Some("NTFS".to_string()),
            gpt_type_guid: None,
            gpt_attributes: None,
            gpt_name: None,
            mbr_type: Some(0x07),
            mbr_bootable: true,
            grow_to_fill_tail: false,
        }],
        true,
    );

    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), BTreeMap::new());
    let mut os_be = MockOsRepairBackend::default();

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &CloneHostEnvironment::default(),
        &CancellationToken::none(),
        &ProgressReporter::noop(&plan.op_id),
        deterministic_rng16(0x70),
        deterministic_rng4(src_sig), // first call returns src_sig + delta != src_sig
    );
    assert!(receipt.ok, "MBR system clone failed: {:?}", receipt);
    let cr = receipt.clone_result.unwrap();
    assert!(cr.os_repair_applied);

    let dst_lba0 = &dst_disk.raw_bytes()[0..512];
    assert_eq!(
        &dst_lba0[0..440],
        &expected_bootstrap[..],
        "MBR LBA 0 bootstrap 0..440 must be preserved verbatim"
    );
    let dst_sig = u32::from_le_bytes(dst_lba0[440..444].try_into().unwrap());
    assert_ne!(dst_sig, 0);
    assert_ne!(dst_sig, src_sig);
    assert_eq!(dst_lba0[446], 0x80, "cloned MBR active bootable flag preserved");
    assert_eq!(dst_lba0[446 + 4], 0x07);
    assert_eq!(&dst_lba0[510..512], &[0x55, 0xAA]);
}

// ============================================================================
// Test 5: Hybrid Filesystem Dispatch (NTFS + exFAT + ESP + MSR; exFAT NEVER calls VSS)
// ============================================================================
#[test]
fn test5_hybrid_filesystem_dispatch_exfat_never_calls_vss() {
    let disk_size = (96 * MIB) as usize;
    let esp_off = MIB;
    let esp_len = 32 * MIB;
    let msr_off = 33 * MIB;
    let msr_len = 4 * MIB;
    let ntfs_off = 37 * MIB;
    let ntfs_len = 24 * MIB;
    let exfat_off = 61 * MIB;
    let exfat_len = 16 * MIB;

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-HYBRID".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![
        make_volume("vol-ntfs", ntfs_off, ntfs_len, "NTFS", BitLockerProbeStatus::NotEncrypted, None),
        make_volume("vol-exfat", exfat_off, exfat_len, "exFAT", BitLockerProbeStatus::NotEncrypted, None),
    ];
    let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
    write_gpt_layout(
        src_disk.raw_bytes_mut(),
        512,
        [0x41; 16],
        &[
            (0, GPT_TYPE_ESP, [0x42; 16], esp_off / 512, (esp_off + esp_len) / 512 - 1, 0, "ESP"),
            (1, GPT_TYPE_MSR, [0x43; 16], msr_off / 512, (msr_off + msr_len) / 512 - 1, 0, "MSR"),
            (2, GPT_TYPE_BASIC_DATA, [0x44; 16], ntfs_off / 512, (ntfs_off + ntfs_len) / 512 - 1, 0, "Win"),
            (3, GPT_TYPE_BASIC_DATA, [0x45; 16], exfat_off / 512, (exfat_off + exfat_len) / 512 - 1, 0, "DataExfat"),
        ],
    );
    write_ntfs_boot_sector(src_disk.raw_bytes_mut(), ntfs_off as usize, 512, 8, ntfs_len / 512 - 1, (ntfs_off / 512) as u32);
    // Fill exFAT region with unique pattern to verify sequential copy integrity.
    src_disk.raw_bytes_mut()[exfat_off as usize..(exfat_off + exfat_len) as usize].fill(0x7E);

    let mut dst_disk = make_clean_target_gpt_disk(2, disk_size, 512);
    // Pre-dirty target MSR region to prove ReserveZeroedMsr zeroes every byte.
    dst_disk.raw_bytes_mut()[msr_off as usize..(msr_off + msr_len) as usize].fill(0xFF);

    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::OsMigration,
        PartitionStyle::Gpt,
        vec![
            ClonePartitionPlan {
                source_partition_number: 1,
                source_offset: esp_off,
                source_length: esp_len,
                target_offset: esp_off,
                target_length: esp_len,
                strategy: ClonePartitionStrategy::RebuildFreshEsp,
                filesystem_hint: Some("FAT32".to_string()),
                gpt_type_guid: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("ESP".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 2,
                source_offset: msr_off,
                source_length: msr_len,
                target_offset: msr_off,
                target_length: msr_len,
                strategy: ClonePartitionStrategy::ReserveZeroedMsr,
                filesystem_hint: None,
                gpt_type_guid: Some("e3c9e316-0b5c-4db8-817d-f92df00215ae".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("MSR".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 3,
                source_offset: ntfs_off,
                source_length: ntfs_len,
                target_offset: ntfs_off,
                target_length: ntfs_len,
                strategy: ClonePartitionStrategy::NtfsBitmapVss,
                filesystem_hint: Some("NTFS".to_string()),
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("Win".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 4,
                source_offset: exfat_off,
                source_length: exfat_len,
                target_offset: exfat_off,
                target_length: exfat_len,
                strategy: ClonePartitionStrategy::FullPartitionSequential,
                filesystem_hint: Some("exFAT".to_string()),
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("DataExfat".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
        ],
        false,
    );

    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), BTreeMap::new());
    let mut os_be = MockOsRepairBackend::default();

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &CloneHostEnvironment::default(),
        &CancellationToken::none(),
        &ProgressReporter::noop(&plan.op_id),
        deterministic_rng16(0x80),
        deterministic_rng4(0x4000),
    );
    assert!(receipt.ok, "hybrid clone failed: {:?}", receipt);
    let cr = receipt.clone_result.unwrap();
    assert_eq!(cr.partitions_cloned, 4);
    assert!(cr.os_repair_applied);
    assert!(cr.winre_reset_required_reenable);
    assert_eq!(cr.vss_shadows_cleaned, 1);

    // CRITICAL Step A0-3 assertions: VSS ONLY called for NTFS volume, NEVER for exFAT!
    assert_eq!(vss.created_volumes.len(), 1);
    assert!(vss.created_volumes[0].contains("vol-ntfs"));
    assert_eq!(copy_be.ntfs_copy_calls, vec![ntfs_off]);
    assert_eq!(copy_be.sequential_copy_calls, vec![exfat_off]);
    assert_eq!(os_be.formatted_esps, vec![(esp_off, esp_len)]);
    assert_eq!(os_be.repair_calls.len(), 1);
    assert_eq!(os_be.verify_calls.len(), 1);

    // MSR must be completely zeroed; exFAT must be copied verbatim; ESP formatted with FAT32.
    let dst_raw = dst_disk.raw_bytes();
    assert!(dst_raw[msr_off as usize..(msr_off + msr_len) as usize]
        .iter()
        .all(|&b| b == 0));
    assert!(dst_raw[exfat_off as usize..(exfat_off + exfat_len) as usize]
        .iter()
        .all(|&b| b == 0x7E));
    assert_eq!(&dst_raw[esp_off as usize + 82..esp_off as usize + 90], b"FAT32   ");
}

// ============================================================================
// Test 6: v1 Hard Blockers (Large-to-Small, 512e<->4Kn, BitLocker Unlocked/Suspended,
//         Dual-Boot, Source==Target, Target==System/Protected/Migration)
// ============================================================================
#[test]
fn test6_preflight_hard_blockers_enforced_with_zero_writes() {
    let p_off = 2 * MIB;
    let p_len = 12 * MIB;

    let make_src = |disk_num: u32, size: usize, sec: u32, bl: BitLockerProbeStatus, diag: Option<BitLockerVolumeDiag>| {
        let mut cfg = MemoryDiskConfig {
            disk_number: disk_num,
            serial_number: Some("SRC-BLK".to_string()),
            logical_sector_size: sec,
            wmi_available: true,
            ..Default::default()
        };
        cfg.volumes = vec![make_volume("src-v", p_off, p_len, "NTFS", bl, diag)];
        let mut dev = MemoryBlockDevice::new(size, cfg).unwrap();
        write_gpt_layout(
            dev.raw_bytes_mut(),
            sec as usize,
            [0x51; 16],
            &[(0, GPT_TYPE_BASIC_DATA, [0x52; 16], p_off / u64::from(sec), (p_off + p_len) / u64::from(sec) - 1, 0, "P1")],
        );
        write_ntfs_boot_sector(dev.raw_bytes_mut(), p_off as usize, sec as u16, 8, p_len / u64::from(sec) - 1, (p_off / u64::from(sec)) as u32);
        dev
    };

    let make_part = || ClonePartitionPlan {
        source_partition_number: 1,
        source_offset: p_off,
        source_length: p_len,
        target_offset: p_off,
        target_length: p_len,
        strategy: ClonePartitionStrategy::NtfsBitmapVss,
        filesystem_hint: Some("NTFS".to_string()),
        gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
        gpt_attributes: Some(0),
        gpt_name: Some("P1".to_string()),
        mbr_type: None,
        mbr_bootable: false,
        grow_to_fill_tail: false,
    };

    // 6a. Large-to-small: target disk is 14 MiB so target_offset(2MiB) + target_length(12MiB) == 14MiB
    //     which collides with Backup GPT reserve (exceeds last_usable_lba)!
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, None);
        let mut dst = make_clean_target_gpt_disk(2, (14 * MIB) as usize, 512);
        let dst_before = dst.raw_bytes().to_vec();
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("TARGET_DISK_TOO_SMALL"));
        assert_eq!(dst.raw_bytes(), dst_before.as_slice(), "target must stay untouched on preflight block");
        assert!(vss.created_volumes.is_empty());
    }

    // 6b. 512e <-> 4Kn sector size mismatch
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, None);
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 4096);
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("LOGICAL_SECTOR_SIZE_MISMATCH"));
    }

    // 6c. BitLocker unlocked (EncryptedOrActive)
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::EncryptedOrActive, None);
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 512);
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
    }

    // 6d. BitLocker suspended (ProtectionStatus = 0, ConversionStatus = 1 FullyEncrypted)
    {
        let suspended_diag = BitLockerVolumeDiag {
            device_id: r"\\?\Volume{src-v}".to_string(),
            drive_letter: Some("C:".to_string()),
            mount_points: vec!["C:\\".to_string()],
            wmi_listed: true,
            protection_status: Some(0),
            conversion_status: Some(1),
            encryption_method: Some(6),
            persistent_volume_id_present: true,
            detail: Some("suspended".to_string()),
            classified_status: "suspended".to_string(),
        };
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, Some(suspended_diag));
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 512);
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
    }

    // 6e. Dual-boot multi-OS source disk
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, None);
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 512);
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let env = CloneHostEnvironment {
            source_is_dual_boot: true,
            ..Default::default()
        };
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &env, &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("DUAL_BOOT_SOURCE_BLOCKED"));
    }

    // 6f. Target is system disk
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, None);
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 512);
        dst.config_mut().is_system_or_boot_disk = true;
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("TARGET_IS_SYSTEM_OR_PROTECTED_DISK"));
    }

    // 6g. Target is protected / migration / RepoSlim self disk
    {
        let mut src = make_src(1, (32 * MIB) as usize, 512, BitLockerProbeStatus::NotEncrypted, None);
        let mut dst = make_clean_target_gpt_disk(2, (32 * MIB) as usize, 512);
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![make_part()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let env = CloneHostEnvironment {
            target_is_protected_or_migration_disk: true,
            ..Default::default()
        };
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &env, &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some("TARGET_IS_PROTECTED_OR_MIGRATION_DISK"));
    }
}

// ============================================================================
// Test 7: Cooperative Cancellation Mid-Copy -> USER_CANCELLED + VSS Cleanup + Wiped Headers
// ============================================================================
#[test]
fn test7_mid_copy_cancellation_cleans_vss_and_wipes_target_headers() {
    let disk_size = (32 * MIB) as usize;
    let p_off = 2 * MIB;
    let p_len = 16 * MIB;

    let mut src_cfg = MemoryDiskConfig {
        disk_number: 1,
        serial_number: Some("SRC-CANCEL".to_string()),
        logical_sector_size: 512,
        wmi_available: true,
        ..Default::default()
    };
    src_cfg.volumes = vec![make_volume(
        "src-cancel",
        p_off,
        p_len,
        "NTFS",
        BitLockerProbeStatus::NotEncrypted,
        None,
    )];
    let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
    write_gpt_layout(
        src_disk.raw_bytes_mut(),
        512,
        [0x61; 16],
        &[(0, GPT_TYPE_BASIC_DATA, [0x62; 16], p_off / 512, (p_off + p_len) / 512 - 1, 0, "CancelPart")],
    );
    write_ntfs_boot_sector(src_disk.raw_bytes_mut(), p_off as usize, 512, 8, p_len / 512 - 1, (p_off / 512) as u32);

    // Create 4 well-separated allocated extents (> 64 KiB apart so they don't coalesce into 1).
    let total_clusters = (p_len / 512 - 1) / 8;
    let mut bitmap = vec![0u8; (total_clusters as usize).div_ceil(8)];
    for cluster in [0usize, 100, 200, 300] {
        bitmap[cluster / 8] |= 1u8 << (cluster % 8);
    }
    let mut bitmaps = BTreeMap::new();
    bitmaps.insert(p_off, bitmap);

    let mut dst_disk = make_clean_target_gpt_disk(2, disk_size, 512);
    let plan = seal_plan(
        &mut src_disk,
        &mut dst_disk,
        CloneMode::DataDisk,
        PartitionStyle::Gpt,
        vec![ClonePartitionPlan {
            source_partition_number: 1,
            source_offset: p_off,
            source_length: p_len,
            target_offset: p_off,
            target_length: p_len,
            strategy: ClonePartitionStrategy::NtfsBitmapVss,
            filesystem_hint: Some("NTFS".to_string()),
            gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
            gpt_attributes: Some(0),
            gpt_name: Some("CancelPart".to_string()),
            mbr_type: None,
            mbr_bootable: false,
            grow_to_fill_tail: false,
        }],
        false,
    );

    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), bitmaps);
    // Trigger cooperative cancellation on extent index 2 (after copying 2 extents).
    copy_be.cancel_after_extent_idx = Some(2);
    let mut os_be = MockOsRepairBackend::default();
    let cancel = CancellationToken::new();

    let receipt = execute_clone_disk_with_rng(
        &plan,
        &mut src_disk,
        &mut dst_disk,
        &mut locker,
        &mut vss,
        &mut copy_be,
        &mut os_be,
        &CloneHostEnvironment::default(),
        &cancel,
        &ProgressReporter::noop(&plan.op_id),
        deterministic_rng16(0x90),
        deterministic_rng4(0x5000),
    );

    assert!(!receipt.ok);
    assert_eq!(receipt.stage, "cancelled");
    assert_eq!(receipt.error_code.as_deref(), Some(ERR_USER_CANCELLED));
    let cr = receipt.clone_result.expect("cancelled receipt includes CloneOpResult");
    assert!(cr.cancelled_cleanly);
    assert_eq!(cr.vss_shadows_cleaned, 1);
    assert_eq!(copy_be.extents_copied_count, 2, "must stop immediately at chunk boundary");
    assert!(vss.active_shadows.is_empty(), "all VSS shadows must be cleaned on cancel");
    assert_eq!(vss.cleared_journal_ops, vec![plan.op_id.clone()]);
    assert!(copy_be.wipe_calls >= 2, "target headers must be wiped before copy and on cancel");

    // Target LBA 0 and primary GPT header MUST be zeroed so OS cannot auto-mount stale partitions.
    assert!(dst_disk.raw_bytes()[0..1024].iter().all(|&b| b == 0));
}

// ============================================================================
// Test 8: OsMigration Offline Repair Failure -> Anti-Split-Brain ESP Wipe &
//         Offline Verification Gate Failure Blocking
// ============================================================================
#[test]
fn test8_os_migration_repair_and_offline_verify_failures_wipe_esp_anti_split_brain() {
    let disk_size = (80 * MIB) as usize;
    let esp_off = MIB;
    let esp_len = 32 * MIB;
    let os_off = 33 * MIB;
    let os_len = 32 * MIB;

    for (fail_repair, fail_verify, expected_code) in [
        (true, false, "OS_REPAIR_FAILED"),
        (false, true, "OFFLINE_VERIFY_FAILED"),
    ] {
        let mut src_cfg = MemoryDiskConfig {
            disk_number: 1,
            serial_number: Some("SRC-OSFAIL".to_string()),
            logical_sector_size: 512,
            wmi_available: true,
            ..Default::default()
        };
        src_cfg.volumes = vec![make_volume(
            "src-os",
            os_off,
            os_len,
            "NTFS",
            BitLockerProbeStatus::NotEncrypted,
            None,
        )];
        let mut src_disk = MemoryBlockDevice::new(disk_size, src_cfg).unwrap();
        write_gpt_layout(
            src_disk.raw_bytes_mut(),
            512,
            [0x71; 16],
            &[
                (0, GPT_TYPE_ESP, [0x72; 16], esp_off / 512, (esp_off + esp_len) / 512 - 1, 0, "ESP"),
                (1, GPT_TYPE_BASIC_DATA, [0x73; 16], os_off / 512, (os_off + os_len) / 512 - 1, 0, "OS"),
            ],
        );
        write_ntfs_boot_sector(src_disk.raw_bytes_mut(), os_off as usize, 512, 8, os_len / 512 - 1, (os_off / 512) as u32);

        let mut dst_disk = make_clean_target_gpt_disk(2, disk_size, 512);
        let plan = seal_plan(
            &mut src_disk,
            &mut dst_disk,
            CloneMode::OsMigration,
            PartitionStyle::Gpt,
            vec![
                ClonePartitionPlan {
                    source_partition_number: 1,
                    source_offset: esp_off,
                    source_length: esp_len,
                    target_offset: esp_off,
                    target_length: esp_len,
                    strategy: ClonePartitionStrategy::RebuildFreshEsp,
                    filesystem_hint: Some("FAT32".to_string()),
                    gpt_type_guid: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_string()),
                    gpt_attributes: Some(0),
                    gpt_name: Some("ESP".to_string()),
                    mbr_type: None,
                    mbr_bootable: false,
                    grow_to_fill_tail: false,
                },
                ClonePartitionPlan {
                    source_partition_number: 2,
                    source_offset: os_off,
                    source_length: os_len,
                    target_offset: os_off,
                    target_length: os_len,
                    strategy: ClonePartitionStrategy::NtfsBitmapVss,
                    filesystem_hint: Some("NTFS".to_string()),
                    gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                    gpt_attributes: Some(0),
                    gpt_name: Some("OS".to_string()),
                    mbr_type: None,
                    mbr_bootable: false,
                    grow_to_fill_tail: false,
                },
            ],
            false,
        );

        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src_disk.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend {
            fail_repair,
            fail_verify,
            ..Default::default()
        };

        let receipt = execute_clone_disk_with_rng(
            &plan,
            &mut src_disk,
            &mut dst_disk,
            &mut locker,
            &mut vss,
            &mut copy_be,
            &mut os_be,
            &CloneHostEnvironment::default(),
            &CancellationToken::none(),
            &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(0xA0),
            deterministic_rng4(0x6000),
        );

        assert!(!receipt.ok);
        assert_eq!(receipt.error_code.as_deref(), Some(expected_code));
        assert!(vss.active_shadows.is_empty(), "VSS must be cleaned on OS repair/verify failure");
        assert_eq!(os_be.formatted_esps.len(), 1);
        // Anti-split-brain assertion: ESP boot sector (previously written with FAT32 + 0x55AA)
        // MUST now be completely wiped to zeros so UEFI cannot accidentally boot it!
        assert!(
            dst_disk.raw_bytes()[esp_off as usize..esp_off as usize + 4096]
                .iter()
                .all(|&b| b == 0),
            "target ESP boot region must be zeroed after {expected_code}"
        );
    }
}

// ============================================================================
// Test 9: Pure Codec Checks (4Kn ESP >= 260 MiB + Bitmap Coalescing Boundaries)
// ============================================================================
#[test]
fn test9_4kn_esp_min_size_and_bitmap_extent_coalescing() {
    let esp_100m = ClonePartitionPlan {
        source_partition_number: 1,
        source_offset: MIB,
        source_length: 100 * MIB,
        target_offset: MIB,
        target_length: 100 * MIB,
        strategy: ClonePartitionStrategy::RebuildFreshEsp,
        filesystem_hint: Some("FAT32".to_string()),
        gpt_type_guid: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_string()),
        gpt_attributes: Some(0),
        gpt_name: Some("ESP".to_string()),
        mbr_type: None,
        mbr_bootable: false,
        grow_to_fill_tail: false,
    };
    let total_lbas_4k = (512 * MIB) / 4096;
    let err = build_cloned_gpt_layout(&[esp_100m], &[], total_lbas_4k, 4096, deterministic_rng16(1))
        .expect_err("4Kn ESP < 260 MiB must be rejected");
    assert!(matches!(err, CloneCodecError::EspTooSmallFor4Kn { .. }));

    let esp_260m = ClonePartitionPlan {
        source_partition_number: 1,
        source_offset: MIB,
        source_length: 260 * MIB,
        target_offset: MIB,
        target_length: 260 * MIB,
        strategy: ClonePartitionStrategy::RebuildFreshEsp,
        filesystem_hint: Some("FAT32".to_string()),
        gpt_type_guid: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_string()),
        gpt_attributes: Some(0),
        gpt_name: Some("ESP".to_string()),
        mbr_type: None,
        mbr_bootable: false,
        grow_to_fill_tail: false,
    };
    let ok_4k = build_cloned_gpt_layout(&[esp_260m], &[], total_lbas_4k, 4096, deterministic_rng16(10))
        .expect("4Kn ESP == 260 MiB must succeed");
    assert_eq!(ok_4k.write_steps.len(), 5);
    assert_eq!(ok_4k.write_steps.last().unwrap().label, "protective_mbr_lba0");

    // Bitmap coalescing: cluster=4 KiB, max_gap=16 KiB (4 clusters), max_extent=32 KiB (8 clusters).
    // Bits: cluster 0..2 allocated, gap of 2 clusters (2..4 <= 4 -> MERGE!), cluster 4..6 allocated,
    // gap of 6 clusters (6..12 > 4 -> SPLIT!), cluster 12..24 allocated (12 clusters = 48 KiB -> split 32 KiB + 16 KiB!).
    let mut bm = vec![0u8; 4]; // 32 bits
    for c in [0usize, 1, 4, 5, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23] {
        bm[c / 8] |= 1u8 << (c % 8);
    }
    let extents = merge_bitmap_runs_into_extents(&bm, 4096, 32 * 1024, 16 * 1024);
    assert_eq!(
        extents,
        vec![
            ByteExtent { offset: 0, length: 6 * 4096 },         // [0..6) merged across 2-cluster gap
            ByteExtent { offset: 12 * 4096, length: 8 * 4096 }, // [12..20) capped at 32 KiB
            ByteExtent { offset: 20 * 4096, length: 4 * 4096 }, // [20..24) remainder
        ]
    );
}

// ============================================================================
// Test 10: Adversarial Codec Edge Cases (GUID Collision, MBR 4Kn/>4/>2TiB/Sig Collision)
//          & Extra Preflight Blockers (LDM, Storage Spaces, Read-Only, Offline, Source==Target)
// ============================================================================
#[test]
fn test10_codec_collision_limits_and_extra_topology_blockers() {
    use diskops_helper::clone_codec::build_cloned_mbr_layout;
    use diskops_helper::convert_codec::guid_v4_from_random_bytes;

    // 10a. Constant RNG returning a source GUID MUST fail closed with GuidCollisionWithSource.
    let raw_seed = [0xAAu8; 16];
    let forced_src_guid = guid_v4_from_random_bytes(raw_seed);
    let sample_part = ClonePartitionPlan {
        source_partition_number: 1,
        source_offset: 2 * MIB,
        source_length: 8 * MIB,
        target_offset: 2 * MIB,
        target_length: 8 * MIB,
        strategy: ClonePartitionStrategy::NtfsBitmapVss,
        filesystem_hint: Some("NTFS".to_string()),
        gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
        gpt_attributes: Some(0),
        gpt_name: Some("P".to_string()),
        mbr_type: Some(0x07),
        mbr_bootable: false,
        grow_to_fill_tail: false,
    };
    let err = build_cloned_gpt_layout(
        std::slice::from_ref(&sample_part),
        &[forced_src_guid],
        (32 * MIB) / 512,
        512,
        || Ok(raw_seed),
    )
    .expect_err("constant RNG colliding with source GUID must fail closed");
    assert!(matches!(err, CloneCodecError::GuidCollisionWithSource(_)));

    // 10b. MBR 4Kn rejected, >4 slots rejected, >2TiB rejected, missing bootstrap rejected, sig collision rejected.
    let err_4kn = build_cloned_mbr_layout(
        std::slice::from_ref(&sample_part),
        None,
        Some(0x1122_3344),
        false,
        (32 * MIB) / 4096,
        4096,
        deterministic_rng4(1),
    )
    .expect_err("4Kn MBR must be rejected");
    assert!(matches!(err_4kn, CloneCodecError::Mbr4knUnsupported { .. }));

    let five_parts: Vec<ClonePartitionPlan> = (0..5u64)
        .map(|i| ClonePartitionPlan {
            target_offset: (2 + i * 4) * MIB,
            target_length: 2 * MIB,
            ..sample_part.clone()
        })
        .collect();
    let err_5 = build_cloned_mbr_layout(
        &five_parts,
        None,
        Some(0x1122_3344),
        false,
        (64 * MIB) / 512,
        512,
        deterministic_rng4(1),
    )
    .expect_err(">4 MBR primary slots must be rejected");
    assert!(matches!(err_5, CloneCodecError::MbrTooManyPartitions { count: 5 }));

    let over_2tb = ClonePartitionPlan {
        target_offset: (u64::from(u32::MAX) * 512) + MIB,
        target_length: 4 * MIB,
        ..sample_part.clone()
    };
    let err_2tb = build_cloned_mbr_layout(
        &[over_2tb],
        None,
        Some(0x1122_3344),
        false,
        u64::from(u32::MAX) + 100_000,
        512,
        deterministic_rng4(1),
    )
    .expect_err(">2TiB MBR partition must be rejected");
    assert!(matches!(err_2tb, CloneCodecError::MbrExceeds2TbLimit(_)));

    let err_boot = build_cloned_mbr_layout(
        std::slice::from_ref(&sample_part),
        None,
        Some(0x1122_3344),
        true,
        (32 * MIB) / 512,
        512,
        deterministic_rng4(1),
    )
    .expect_err("preserve_mbr_bootstrap without source_lba0 must fail");
    assert!(matches!(err_boot, CloneCodecError::MissingSourceMbrBootstrap));

    let err_sig = build_cloned_mbr_layout(
        std::slice::from_ref(&sample_part),
        None,
        Some(0xDEAD_BEEF),
        false,
        (32 * MIB) / 512,
        512,
        || Ok(0xDEAD_BEEFu32.to_le_bytes()),
    )
    .expect_err("MBR signature colliding with source signature must fail");
    assert!(matches!(err_sig, CloneCodecError::DiskSignatureCollision(_)));

    // 10c. Execute-level blockers: LDM, Storage Spaces, Read-Only target, Offline target, same handle disk number.
    let disk_size = (32 * MIB) as usize;
    let p_off = 2 * MIB;
    let p_len = 8 * MIB;
    let make_src = |ldm: bool, ss: bool| {
        let mut cfg = MemoryDiskConfig {
            disk_number: 1,
            serial_number: Some("SRC-10C".to_string()),
            logical_sector_size: 512,
            is_ldm_dynamic: ldm,
            is_storage_spaces: ss,
            wmi_available: true,
            ..Default::default()
        };
        cfg.volumes = vec![make_volume("v10", p_off, p_len, "NTFS", BitLockerProbeStatus::NotEncrypted, None)];
        let mut dev = MemoryBlockDevice::new(disk_size, cfg).unwrap();
        write_gpt_layout(
            dev.raw_bytes_mut(),
            512,
            [0x81; 16],
            &[(0, GPT_TYPE_BASIC_DATA, [0x82; 16], p_off / 512, (p_off + p_len) / 512 - 1, 0, "P")],
        );
        write_ntfs_boot_sector(dev.raw_bytes_mut(), p_off as usize, 512, 8, p_len / 512 - 1, (p_off / 512) as u32);
        dev
    };

    for (ldm, ss, dst_ro, dst_off, expected_code) in [
        (true, false, false, false, "LDM_DYNAMIC_DISK_BLOCKED"),
        (false, true, false, false, "STORAGE_SPACES_BLOCKED"),
        (false, false, true, false, "TARGET_DISK_READ_ONLY"),
        (false, false, false, true, "DISK_OFFLINE_BLOCKED"),
    ] {
        let mut src = make_src(ldm, ss);
        let mut dst = make_clean_target_gpt_disk(2, disk_size, 512);
        dst.config_mut().is_read_only = dst_ro;
        dst.config_mut().is_offline = dst_off;
        let plan = seal_plan(&mut src, &mut dst, CloneMode::DataDisk, PartitionStyle::Gpt, vec![sample_part.clone()], false);
        let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
        let mut vss = MockVssBackend::default();
        let mut copy_be = MockBlockCopyBackend::new(src.raw_bytes().to_vec(), BTreeMap::new());
        let mut os_be = MockOsRepairBackend::default();
        let r = execute_clone_disk_with_rng(
            &plan, &mut src, &mut dst, &mut locker, &mut vss, &mut copy_be, &mut os_be,
            &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan.op_id),
            deterministic_rng16(1), deterministic_rng4(1),
        );
        assert!(!r.ok);
        assert_eq!(r.error_code.as_deref(), Some(expected_code));
    }

    // Source handle disk number == target handle disk number hard block.
    let mut src_same = make_src(false, false);
    let mut dst_same = make_clean_target_gpt_disk(2, disk_size, 512);
    let plan_same = seal_plan(&mut src_same, &mut dst_same, CloneMode::DataDisk, PartitionStyle::Gpt, vec![sample_part], false);
    dst_same.config_mut().disk_number = 1; // simulate miswired identical physical handle
    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let mut vss = MockVssBackend::default();
    let mut copy_be = MockBlockCopyBackend::new(src_same.raw_bytes().to_vec(), BTreeMap::new());
    let mut os_be = MockOsRepairBackend::default();
    let r_same = execute_clone_disk_with_rng(
        &plan_same, &mut src_same, &mut dst_same, &mut locker, &mut vss, &mut copy_be, &mut os_be,
        &CloneHostEnvironment::default(), &CancellationToken::none(), &ProgressReporter::noop(&plan_same.op_id),
        deterministic_rng16(1), deterministic_rng4(1),
    );
    assert!(!r_same.ok);
    assert_eq!(r_same.error_code.as_deref(), Some("SOURCE_EQUALS_TARGET_DISK"));
}
