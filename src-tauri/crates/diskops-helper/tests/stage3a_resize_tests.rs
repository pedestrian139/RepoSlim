use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, MemoryBlockDevice, MemoryDiskConfig,
    MemoryVolumeLocker, StaticRollbackPathResolver,
};
use diskops_helper::resize_ops::{
    classify_tail_stream, scan_tail_bitmap_bounded, BackendIoError, FileClusterExtent,
    MemoryVolumeResizeBackend, NtfsVolumeGeometry, VolumeResizeBackend,
    LOOKUP_FLAG_DENY_DEFRAG_SET, LOOKUP_FLAG_PAGE_FILE, WIN32_ERROR_INVALID_PARAMETER,
};
use diskops_helper::snapshot_ops::execute_plan_streaming;
use diskops_proto::{
    crc32_ieee, CompensationStatus, DiskOpKind, DiskOpPlan, DiskOpPlanDraft,
    PartitionShrinkPath, ProgressReporter, RollbackPathContext, RollbackScope,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

// GPT type GUIDs in Windows mixed-endian on-disk bytes.
const GPT_BASIC_DATA_LE: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
    0xC7,
];
const GPT_ESP_LE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
    0x3B,
];
const GPT_WINRE_LE: [u8; 16] = [
    0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6,
    0xAC,
];

fn write_ntfs_oem(raw: &mut [u8], offset: u64) {
    let off = offset as usize;
    raw[off + 3..off + 11].copy_from_slice(b"NTFS    ");
    raw[off + 510..off + 512].copy_from_slice(&[0x55, 0xAA]);
}

/// Builds a synthetic 128 MiB GPT disk with 512B sectors (no real disks touched).
fn build_gpt_disk(
    parts: &[(u64, u64, [u8; 16])],
    custom_last_usable_lba: Option<u64>,
    is_system_disk: bool,
    extra_vol: Option<LiveVolumeInfo>,
) -> (MemoryBlockDevice, Arc<Mutex<Vec<String>>>) {
    let sec = 512u32;
    let total_bytes = 128 * MIB;
    let total_lbas = total_bytes / u64::from(sec);
    let last_usable = custom_last_usable_lba.unwrap_or(total_lbas - 34);
    let trace = Arc::new(Mutex::new(Vec::new()));

    let mut volumes = Vec::new();
    for (idx, &(start_off, len, type_guid)) in parts.iter().enumerate() {
        if type_guid == GPT_BASIC_DATA_LE {
            volumes.push(LiveVolumeInfo {
                volume_guid_path: format!(
                    r"\\?\Volume{{00000000-0000-0000-0000-{:012}}}",
                    idx + 1
                ) + "\\",
                device_path: format!(
                    r"\\?\Volume{{00000000-0000-0000-0000-{:012}}}",
                    idx + 1
                ),
                starting_offset: start_off,
                extent_length: len,
                extent_count: 1,
                filesystem: Some("NTFS".to_string()),
                mount_points: vec![format!("{}:\\", (b'D' + idx as u8) as char)],
                is_system_volume: false,
                bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
                bitlocker_diag: None,
            });
        }
    }
    if let Some(ev) = extra_vol {
        volumes.push(ev);
    }

    let cfg = MemoryDiskConfig {
        disk_number: 9,
        serial_number: Some("VHDX-STAGE3A-TEST".to_string()),
        logical_sector_size: sec,
        physical_sector_size: 4096,
        is_virtual_disk: true,
        is_system_or_boot_disk: is_system_disk,
        wmi_available: true,
        wmi_total_volumes: volumes.len() as u32,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(total_bytes as usize, cfg)
        .expect("new mem disk")
        .with_shared_trace(Arc::clone(&trace));
    let raw = dev.raw_bytes_mut();

    // Protective MBR
    raw[446 + 4] = 0xEE;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    // Primary partition entry array at LBA 2 (128 entries * 128 bytes = 16384 bytes = 32 sectors).
    let arr_off = 2 * sec as usize;
    let arr_len = 128 * 128;
    for (i, &(start_off, len, type_guid)) in parts.iter().enumerate() {
        let e = arr_off + i * 128;
        let first_lba = start_off / u64::from(sec);
        let last_lba = first_lba + (len / u64::from(sec)) - 1;
        raw[e..e + 16].copy_from_slice(&type_guid);
        raw[e + 16] = (i + 1) as u8;
        raw[e + 32..e + 40].copy_from_slice(&first_lba.to_le_bytes());
        raw[e + 40..e + 48].copy_from_slice(&last_lba.to_le_bytes());
        write_ntfs_oem(raw, start_off);
    }
    let arr_crc = crc32_ieee(&raw[arr_off..arr_off + arr_len]);

    // Primary GPT header at LBA 1
    let h = sec as usize;
    raw[h..h + 8].copy_from_slice(b"EFI PART");
    raw[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    raw[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
    raw[h + 24..h + 32].copy_from_slice(&1u64.to_le_bytes());
    raw[h + 32..h + 40].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    raw[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
    raw[h + 48..h + 56].copy_from_slice(&last_usable.to_le_bytes());
    raw[h + 56] = 0xAA;
    raw[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
    raw[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
    raw[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    raw[h + 88..h + 92].copy_from_slice(&arr_crc.to_le_bytes());
    let hcrc = crc32_ieee(&raw[h..h + 92]);
    raw[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());

    // Mirror backup GPT entry array and backup GPT header so strict auto-snapshot validation passes.
    let arr_sectors = (arr_len / sec as usize) as u64;
    let bak_hdr_lba = total_lbas - 1;
    let bak_arr_lba = bak_hdr_lba - arr_sectors;
    let bak_arr_off = (bak_arr_lba as usize) * sec as usize;
    let pri_entries = raw[arr_off..arr_off + arr_len].to_vec();
    raw[bak_arr_off..bak_arr_off + arr_len].copy_from_slice(&pri_entries);

    let bh = (bak_hdr_lba as usize) * sec as usize;
    raw[bh..bh + 8].copy_from_slice(b"EFI PART");
    raw[bh + 8..bh + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    raw[bh + 12..bh + 16].copy_from_slice(&92u32.to_le_bytes());
    raw[bh + 24..bh + 32].copy_from_slice(&bak_hdr_lba.to_le_bytes());
    raw[bh + 32..bh + 40].copy_from_slice(&1u64.to_le_bytes());
    raw[bh + 40..bh + 48].copy_from_slice(&34u64.to_le_bytes());
    raw[bh + 48..bh + 56].copy_from_slice(&last_usable.to_le_bytes());
    raw[bh + 56] = 0xAA;
    raw[bh + 72..bh + 80].copy_from_slice(&bak_arr_lba.to_le_bytes());
    raw[bh + 80..bh + 84].copy_from_slice(&128u32.to_le_bytes());
    raw[bh + 84..bh + 88].copy_from_slice(&128u32.to_le_bytes());
    raw[bh + 88..bh + 92].copy_from_slice(&arr_crc.to_le_bytes());
    let bhcrc = crc32_ieee(&raw[bh..bh + 92]);
    raw[bh + 16..bh + 20].copy_from_slice(&bhcrc.to_le_bytes());

    (dev, trace)
}

fn build_mbr_with_logical() -> (MemoryBlockDevice, Arc<Mutex<Vec<String>>>) {
    let sec = 512u32;
    let total_bytes = 128 * MIB;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let ext_lba = 2048u32; // 1 MiB
    let ext_len_sec = ((80 * MIB) / 512) as u32;
    let l1_rel = 2048u32; // logical 1 at 2 MiB
    let l1_len_sec = ((40 * MIB) / 512) as u32;
    let l1_off = u64::from(ext_lba + l1_rel) * 512;
    let l1_len = u64::from(l1_len_sec) * 512;

    let vol = LiveVolumeInfo {
        volume_guid_path: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        device_path: r"\\?\Volume{00000000-0000-0000-0000-000000000099}".to_string(),
        starting_offset: l1_off,
        extent_length: l1_len,
        extent_count: 1,
        filesystem: Some("NTFS".to_string()),
        mount_points: vec![r"E:\".to_string()],
        is_system_volume: false,
        bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
        bitlocker_diag: None,
    };

    let cfg = MemoryDiskConfig {
        disk_number: 9,
        logical_sector_size: sec,
        physical_sector_size: 4096,
        is_virtual_disk: true,
        wmi_available: true,
        wmi_total_volumes: 1,
        volumes: vec![vol],
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(total_bytes as usize, cfg)
        .expect("new mem disk")
        .with_shared_trace(Arc::clone(&trace));
    let raw = dev.raw_bytes_mut();

    // Slot 0: extended partition (0x0F)
    raw[446 + 4] = 0x0F;
    raw[446 + 8..446 + 12].copy_from_slice(&ext_lba.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&ext_len_sec.to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    // EBR1: logical partition 1 (0x07)
    let ebr1 = ext_lba as usize * 512;
    raw[ebr1 + 446 + 4] = 0x07;
    raw[ebr1 + 446 + 8..ebr1 + 446 + 12].copy_from_slice(&l1_rel.to_le_bytes());
    raw[ebr1 + 446 + 12..ebr1 + 446 + 16].copy_from_slice(&l1_len_sec.to_le_bytes());
    raw[ebr1 + 510..ebr1 + 512].copy_from_slice(&[0x55, 0xAA]);

    write_ntfs_oem(raw, l1_off);
    (dev, trace)
}

fn clean_resolver(backup_disk: u32, affected: bool) -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: 9,
            backup_disk_numbers: vec![backup_disk],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: false,
            backup_volume_affected_by_op: affected,
            backup_is_remote_or_unc: false,
        },
    }
}

fn ntfs_geom_for_len(part_len: u64) -> NtfsVolumeGeometry {
    let bps = 512u32;
    let bpc = 4096u32;
    let total_clusters = part_len / u64::from(bpc);
    NtfsVolumeGeometry {
        number_sectors: (part_len / u64::from(bps)) - 1,
        total_clusters,
        free_clusters: total_clusters / 2,
        bytes_per_sector: bps,
        bytes_per_cluster: bpc,
    }
}

#[test]
fn shrink_happy_path_evacuates_straddling_tail_creates_snapshot_and_uses_grow_neg() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("shrink_ok.rslim-diskbak");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let target_len = 48 * MIB;
    let (mut dev, trace) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, true, None);
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;

    let mut backend = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
    // Cutoff LCN = (48 MiB / 512 - 1) / 8 = 12287. Place a straddling extent [12280..12300) and a pure tail file [13000..13010).
    backend.add_file(
        r"data\straddle.bin",
        r"\data\straddle.bin::$DATA",
        0,
        vec![FileClusterExtent { vcn: 0, lcn: 12280, cluster_count: 20 }],
    );
    backend.add_file(
        r"data\tail.bin",
        r"\data\tail.bin::$DATA",
        0,
        vec![FileClusterExtent { vcn: 0, lcn: 13000, cluster_count: 10 }],
    );

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shrink_ok_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");

    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = clean_resolver(9, false); // Same-disk unaffected online volume allowed!
    let receipt = execute_plan_streaming(
        &plan,
        &mut dev,
        &mut locker,
        &resolver,
        &mut backend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(receipt.ok, "expected ok, got: {:?}", receipt);
    assert_eq!(receipt.snapshot_matches_live_layout, Some(false));
    assert!(bak.exists(), "auto snapshot must be persisted");
    assert!(receipt.snapshot_sha256.is_some());
    assert!(!backend.frozen);
    let rr = receipt.resize_result.expect("resize_result");
    assert_eq!(rr.partition_length_after, target_len);
    assert_eq!(rr.shrink_path, PartitionShrinkPath::GrowPartitionNeg);
    // 13 tail clusters from straddle.bin (12287..12300) + 10 from tail.bin = 23 clusters.
    assert_eq!(rr.moved_clusters, 23);
    assert_eq!(rr.compensation, CompensationStatus::None);
}

#[test]
fn shrink_immovable_blocker_aborts_and_unfreezes_tail() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("shrink_blocked.rslim-diskbak");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let (mut dev, trace) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;

    let mut backend = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
    backend.add_file(
        "pagefile.sys",
        r"\pagefile.sys::$DATA",
        LOOKUP_FLAG_PAGE_FILE,
        vec![FileClusterExtent { vcn: 0, lcn: 14000, cluster_count: 16 }],
    );

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shrink_blocked_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 48 * MIB,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");

    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let receipt = execute_plan_streaming(
        &plan,
        &mut dev,
        &mut locker,
        &clean_resolver(0, false),
        &mut backend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(!receipt.ok);
    assert_eq!(receipt.error_code.as_deref(), Some("SHRINK_BLOCKED_BY_IMMOVABLE_TAIL"));
    assert!(!backend.frozen, "ShrinkAbort MUST unfreeze tail");
    assert!(trace.lock().unwrap().iter().any(|e| e == "shrink_abort"));
    let rr = receipt.resize_result.expect("resize_result");
    assert_eq!(rr.blockers.len(), 1);
    assert!(rr.blockers[0].is_immovable_system);
    assert!(rr.conservative_min_partition_length.unwrap() > 14015 * 4096);
}

#[test]
fn shrink_stall_circuit_breaker_aborts_livelock() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("shrink_stall.rslim-diskbak");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let (mut dev, trace) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;

    let mut backend = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
    backend.inject_move_file_always_fail = true;
    backend.add_file(
        r"data\locked.bin",
        r"\data\locked.bin::$DATA",
        0,
        vec![FileClusterExtent { vcn: 0, lcn: 14000, cluster_count: 8 }],
    );

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shrink_stall_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 48 * MIB,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");

    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let receipt = execute_plan_streaming(
        &plan,
        &mut dev,
        &mut locker,
        &clean_resolver(0, false),
        &mut backend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(!receipt.ok);
    assert_eq!(receipt.error_code.as_deref(), Some("SHRINK_BLOCKED_BY_IMMOVABLE_TAIL"));
    assert!(!backend.frozen);
    assert!(trace.lock().unwrap().iter().any(|e| e == "shrink_abort"));
}

#[test]
fn shrink_legacy_fallback_on_err87_and_blocked_when_other_vol_encrypted() {
    // Part A: clean disk + err 87 + allow_legacy_layout_fallback => LegacyRawLayout succeeds.
    let tmp = TempDir::new().expect("tempdir");
    let bak1 = tmp.path().join("legacy_ok.rslim-diskbak");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let target_len = 48 * MIB;
    let (mut dev1, trace1) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp1 = dev1.query_live_inspection().expect("inspect").fingerprint;
    let mut backend1 = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace1));
    backend1.inject_grow_partition_err = Some(BackendIoError::new(
        Some(WIN32_ERROR_INVALID_PARAMETER),
        "ERROR_INVALID_PARAMETER",
    ));
    let plan1 = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "legacy_ok_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp1,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: true,
        },
        backup_path: Some(bak1.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r1 = execute_plan_streaming(
        &plan1,
        &mut dev1,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace1)),
        &clean_resolver(0, false),
        &mut backend1,
        &ProgressReporter::noop(&plan1.op_id),
    );
    assert!(r1.ok, "expected legacy fallback ok, got: {:?}", r1);
    assert_eq!(r1.resize_result.unwrap().shrink_path, PartitionShrinkPath::LegacyRawLayout);

    // Part B: coexisting encrypted volume on SAME disk => legacy fallback FORBIDDEN + auto-compensation!
    let bak2 = tmp.path().join("legacy_blocked.rslim-diskbak");
    let encrypted_sibling = LiveVolumeInfo {
        volume_guid_path: r"\\?\Volume{00000000-0000-0000-0000-000000000088}\".to_string(),
        device_path: r"\\?\Volume{00000000-0000-0000-0000-000000000088}".to_string(),
        starting_offset: 70 * MIB,
        extent_length: 16 * MIB,
        extent_count: 1,
        filesystem: Some("NTFS".to_string()),
        mount_points: vec![r"F:\".to_string()],
        is_system_volume: false,
        bitlocker_probe: BitLockerProbeStatus::EncryptedOrActive,
        bitlocker_diag: None,
    };
    let (mut dev2, trace2) = build_gpt_disk(
        &[(p1_off, p1_len, GPT_BASIC_DATA_LE)],
        None,
        false,
        Some(encrypted_sibling),
    );
    let fp2 = dev2.query_live_inspection().expect("inspect").fingerprint;
    let mut backend2 = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace2));
    backend2.inject_grow_partition_err = Some(BackendIoError::new(
        Some(WIN32_ERROR_INVALID_PARAMETER),
        "ERROR_INVALID_PARAMETER",
    ));
    let plan2 = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "legacy_blocked_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp2,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: true,
        },
        backup_path: Some(bak2.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r2 = execute_plan_streaming(
        &plan2,
        &mut dev2,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace2)),
        &clean_resolver(0, false),
        &mut backend2,
        &ProgressReporter::noop(&plan2.op_id),
    );
    assert!(!r2.ok);
    assert_eq!(r2.error_code.as_deref(), Some("PARTITION_TABLE_SHRINK_FAILED"));
    let rr2 = r2.resize_result.expect("resize_result");
    assert_eq!(rr2.compensation, CompensationStatus::Succeeded);
    assert_eq!(rr2.ntfs_sectors_after, rr2.ntfs_sectors_before);
    assert!(!trace2.lock().unwrap().iter().any(|e| e.starts_with("legacy_layout:")));
}

#[test]
fn shrink_backup_vbr_guard_clamps_or_compensates() {
    let tmp = TempDir::new().expect("tempdir");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let target_len = 48 * MIB;

    // Case A: post-commit NTFS requires +1 sector above target_len => safely clamps up.
    let bak_a = tmp.path().join("vbr_clamp.rslim-diskbak");
    let (mut dev_a, trace_a) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp_a = dev_a.query_live_inspection().expect("inspect").fingerprint;
    let mut backend_a = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace_a));
    backend_a.inject_post_commit_ntfs_sectors = Some(target_len / 512); // requires target_len + 512!
    let plan_a = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "vbr_clamp_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_a,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak_a.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_a = execute_plan_streaming(
        &plan_a,
        &mut dev_a,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_a)),
        &clean_resolver(0, false),
        &mut backend_a,
        &ProgressReporter::noop(&plan_a.op_id),
    );
    assert!(r_a.ok, "clamp should succeed: {:?}", r_a);
    assert_eq!(r_a.resize_result.unwrap().partition_length_after, target_len + 512);

    // Case B: post-commit NTFS + backup VBR >= original length => aborts & compensates.
    let bak_b = tmp.path().join("vbr_abort.rslim-diskbak");
    let (mut dev_b, trace_b) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp_b = dev_b.query_live_inspection().expect("inspect").fingerprint;
    let mut backend_b = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace_b));
    backend_b.inject_post_commit_ntfs_sectors = Some(p1_len / 512);
    let plan_b = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "vbr_abort_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_b,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak_b.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_b = execute_plan_streaming(
        &plan_b,
        &mut dev_b,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_b)),
        &clean_resolver(0, false),
        &mut backend_b,
        &ProgressReporter::noop(&plan_b.op_id),
    );
    assert!(!r_b.ok);
    assert_eq!(r_b.error_code.as_deref(), Some("SHRINK_BACKUP_VBR_GUARD_ABORT"));
    assert_eq!(r_b.resize_result.unwrap().compensation, CompensationStatus::Succeeded);
}

#[test]
fn grow_happy_path_boundaries_and_extend_failure_compensation() {
    let tmp = TempDir::new().expect("tempdir");
    let p1_off = MIB;
    let p1_len = 48 * MIB;
    let p2_off = 65 * MIB;
    let p2_len = 32 * MIB;

    // 1. Happy path: grow P1 from 48 MiB -> 60 MiB (stays strictly left of P2 at 65 MiB).
    let bak_ok = tmp.path().join("grow_ok.rslim-diskbak");
    let (mut dev_ok, trace_ok) = build_gpt_disk(
        &[
            (p1_off, p1_len, GPT_BASIC_DATA_LE),
            (p2_off, p2_len, GPT_BASIC_DATA_LE),
        ],
        None,
        false,
        None,
    );
    let fp_ok = dev_ok.query_live_inspection().expect("inspect").fingerprint;
    let mut backend_ok = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace_ok));
    let plan_ok = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_ok_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_ok.clone(),
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 60 * MIB,
        },
        backup_path: Some(bak_ok.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_ok = execute_plan_streaming(
        &plan_ok,
        &mut dev_ok,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_ok)),
        &clean_resolver(0, false),
        &mut backend_ok,
        &ProgressReporter::noop(&plan_ok.op_id),
    );
    assert!(r_ok.ok, "expected grow ok: {:?}", r_ok);
    assert_eq!(r_ok.resize_result.unwrap().partition_length_after, 60 * MIB);

    // 2. Adjacent partition collision rejected (zero writes).
    let bak_col = tmp.path().join("grow_col.rslim-diskbak");
    let plan_col = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_col_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_ok.clone(),
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 70 * MIB, // hits P2 at 65 MiB
        },
        backup_path: Some(bak_col.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_col = execute_plan_streaming(
        &plan_col,
        &mut dev_ok,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_ok)),
        &clean_resolver(0, false),
        &mut backend_ok,
        &ProgressReporter::noop(&plan_col.op_id),
    );
    assert_eq!(r_col.error_code.as_deref(), Some("GROW_BOUNDARY_COLLISION"));
    assert!(!bak_col.exists());

    // 3. Exceed GPT LastUsableLba rejected (zero writes).
    let bak_gpt = tmp.path().join("grow_gpt.rslim-diskbak");
    let plan_gpt = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_gpt_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_ok.clone(),
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 2,
            expected_starting_offset: p2_off,
            expected_partition_length: p2_len,
            target_partition_length: 63 * MIB, // 65 + 63 = 128 MiB > LastUsableLba
        },
        backup_path: Some(bak_gpt.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_gpt = execute_plan_streaming(
        &plan_gpt,
        &mut dev_ok,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_ok)),
        &clean_resolver(0, false),
        &mut backend_ok,
        &ProgressReporter::noop(&plan_gpt.op_id),
    );
    assert_eq!(r_gpt.error_code.as_deref(), Some("GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED"));
    assert!(!bak_gpt.exists());

    // 4. MBR logical partition exceeding extended container rejected (zero writes).
    let bak_mbr = tmp.path().join("grow_mbr.rslim-diskbak");
    let (mut dev_mbr, trace_mbr) = build_mbr_with_logical();
    let fp_mbr = dev_mbr.query_live_inspection().expect("inspect").fingerprint;
    let mut backend_mbr = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(40 * MIB), 40 * MIB, Arc::clone(&trace_mbr));
    let plan_mbr = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_mbr_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_mbr,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: 2 * MIB,
            expected_partition_length: 40 * MIB,
            target_partition_length: 85 * MIB, // exceeds extended container ending at 81 MiB
        },
        backup_path: Some(bak_mbr.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_mbr = execute_plan_streaming(
        &plan_mbr,
        &mut dev_mbr,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_mbr)),
        &clean_resolver(0, false),
        &mut backend_mbr,
        &ProgressReporter::noop(&plan_mbr.op_id),
    );
    assert_eq!(r_mbr.error_code.as_deref(), Some("MBR_EXTENDED_BOUNDARY_EXCEEDED"));
    assert!(!bak_mbr.exists());

    // 5. FSCTL_EXTEND_VOLUME failure triggers automatic GROW_PARTITION(-delta) compensation.
    let bak_comp = tmp.path().join("grow_comp.rslim-diskbak");
    let mut backend_comp = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace_ok));
    backend_comp.inject_extend_volume_err = Some(BackendIoError::new(Some(50), "mock extend fail"));
    let plan_comp = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_comp_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp_ok,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 56 * MIB,
        },
        backup_path: Some(bak_comp.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_comp = execute_plan_streaming(
        &plan_comp,
        &mut dev_ok,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_ok)),
        &clean_resolver(0, false),
        &mut backend_comp,
        &ProgressReporter::noop(&plan_comp.op_id),
    );
    assert!(!r_comp.ok);
    assert_eq!(r_comp.error_code.as_deref(), Some("EXTEND_VOLUME_FAILED"));
    let rr_comp = r_comp.resize_result.expect("resize_result");
    assert_eq!(rr_comp.compensation, CompensationStatus::Succeeded);
    assert_eq!(rr_comp.partition_length_after, p1_len);
    assert_eq!(backend_comp.partition_length, p1_len);
}

#[test]
fn online_grow_post_extend_readback_failure_never_shrinks_partition_table() {
    let tmp = TempDir::new().expect("tempdir");
    let p1_off = MIB;
    let p1_len = 48 * MIB;
    let p2_off = 65 * MIB;
    let p2_len = 32 * MIB;

    let (mut dev, trace) = build_gpt_disk(
        &[
            (p1_off, p1_len, GPT_BASIC_DATA_LE),
            (p2_off, p2_len, GPT_BASIC_DATA_LE),
        ],
        None,
        false,
        None,
    );
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;
    let mut backend =
        MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
    // Call #1 reads pre_ntfs; call #2 is immediately after extend_volume() returned Ok.
    backend.inject_get_ntfs_volume_data_err = Some(BackendIoError::new(
        Some(1117),
        "mock post-extend readback I/O error",
    ));
    backend.inject_get_ntfs_volume_data_err_on_call = Some(2);

    let bak = tmp.path().join("grow_readback_fail.rslim-diskbak");
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "grow_readback_fail_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 56 * MIB,
        },
        backup_path: Some(bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");

    let rcpt = execute_plan_streaming(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &clean_resolver(0, false),
        &mut backend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("POST_GROW_VERIFY_FAILED"));
    assert_eq!(
        backend.grow_partition_deltas.iter().filter(|&&d| d < 0).count(),
        0,
        "must never call negative grow_partition after extend_volume committed"
    );
    assert_eq!(backend.grow_partition_deltas, vec![(8 * MIB) as i64]);
    assert_eq!(backend.partition_length, 56 * MIB);

    let rr = rcpt.resize_result.expect("resize_result");
    assert_eq!(rr.compensation, CompensationStatus::None);
    assert_eq!(rr.partition_length_after, 56 * MIB);

    let log = trace.lock().unwrap();
    assert!(log.iter().any(|e| e.starts_with("extend_volume:")));
    assert!(!log.iter().any(|e| e.starts_with("grow_partition:1:-")));
}

#[test]
fn guards_block_self_backup_and_protected_partition_types() {
    let tmp = TempDir::new().expect("tempdir");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let (mut dev, trace) = build_gpt_disk(
        &[
            (p1_off, p1_len, GPT_BASIC_DATA_LE),
            (66 * MIB, 16 * MIB, GPT_ESP_LE),
            (84 * MIB, 16 * MIB, GPT_WINRE_LE),
        ],
        None,
        true,
        None,
    );
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;
    let mut backend = MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));

    // Self-partition backup rejected!
    let self_bak = tmp.path().join("self.rslim-diskbak");
    let self_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "self_bak_01".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: 48 * MIB,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(self_bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let r_self = execute_plan_streaming(
        &self_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &clean_resolver(9, true),
        &mut backend,
        &ProgressReporter::noop(&self_plan.op_id),
    );
    assert_eq!(r_self.error_code.as_deref(), Some("ROLLBACK_POLICY_REJECTED"));

    // ESP and WinRE target partitions MUST be hard-blocked!
    for (pnum, off) in [(2u32, 66 * MIB), (3u32, 84 * MIB)] {
        let prot_bak = tmp.path().join(format!("prot_{pnum}.rslim-diskbak"));
        let prot_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("prot_{pnum}"),
            target_disk_number: 9,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::OnlineShrinkPartition {
                partition_number: pnum,
                expected_starting_offset: off,
                expected_partition_length: 16 * MIB,
                target_partition_length: 12 * MIB,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            backup_path: Some(prot_bak.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: true,
        })
        .expect("seal");
        let r_prot = execute_plan_streaming(
            &prot_plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &clean_resolver(0, false),
            &mut backend,
            &ProgressReporter::noop(&prot_plan.op_id),
        );
        assert_eq!(r_prot.error_code.as_deref(), Some("FORBIDDEN_PARTITION_TYPE"));
    }
}

#[test]
fn b_p1_3_post_resize_length_query_error_never_fabricates_success_or_reverses() {
    let tmp = TempDir::new().expect("tempdir");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let p2_off = 96 * MIB;
    let p2_len = 16 * MIB;

    // 1. Shrink: query_partition_length fails after table update -> must NOT return ok and must NOT reverse-grow.
    {
        let (mut dev, trace) = build_gpt_disk(
            &[(p1_off, p1_len, GPT_BASIC_DATA_LE)],
            None,
            false,
            None,
        );
        let fp = dev.query_live_inspection().expect("inspect").fingerprint;
        let mut backend =
            MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
        backend.inject_query_partition_length_err = Some(BackendIoError::new(
            Some(1117),
            "mock post-shrink length query error",
        ));
        let bak = tmp.path().join("shrink_qlen_fail.rslim-diskbak");
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "shrink_qlen_fail".to_string(),
            target_disk_number: 9,
            expected_fingerprint: fp,
            operation: DiskOpKind::OnlineShrinkPartition {
                partition_number: 1,
                expected_starting_offset: p1_off,
                expected_partition_length: p1_len,
                target_partition_length: 48 * MIB,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            backup_path: Some(bak.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: true,
        })
        .expect("seal");
        let rcpt = execute_plan_streaming(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &clean_resolver(0, false),
            &mut backend,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(!rcpt.ok);
        assert_eq!(
            rcpt.error_code.as_deref(),
            Some("POST_SHRINK_LENGTH_QUERY_FAILED")
        );
        assert_eq!(
            backend
                .grow_partition_deltas
                .iter()
                .filter(|&&d| d > 0)
                .count(),
            0,
            "must never trigger reverse positive grow_partition on length readback failure"
        );
        assert_eq!(rcpt.resize_result.unwrap().partition_length_after, 0);
    }

    // 2. Grow: extend_volume committed, then query_partition_length fails -> must NOT return ok or reverse-shrink.
    {
        let (mut dev, trace) = build_gpt_disk(
            &[
                (p1_off, p1_len, GPT_BASIC_DATA_LE),
                (p2_off, p2_len, GPT_BASIC_DATA_LE),
            ],
            None,
            false,
            None,
        );
        let fp = dev.query_live_inspection().expect("inspect").fingerprint;
        let mut backend =
            MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
        backend.inject_query_partition_length_err = Some(BackendIoError::new(
            Some(1117),
            "mock post-grow length query error",
        ));
        let bak = tmp.path().join("grow_qlen_fail.rslim-diskbak");
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "grow_qlen_fail".to_string(),
            target_disk_number: 9,
            expected_fingerprint: fp,
            operation: DiskOpKind::OnlineGrowPartition {
                partition_number: 1,
                expected_starting_offset: p1_off,
                expected_partition_length: p1_len,
                target_partition_length: 72 * MIB,
            },
            backup_path: Some(bak.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::OnlinePartitionResize,
            require_virtual_disk_only: true,
        })
        .expect("seal");
        let rcpt = execute_plan_streaming(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &clean_resolver(0, false),
            &mut backend,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(!rcpt.ok);
        assert_eq!(rcpt.error_code.as_deref(), Some("POST_GROW_VERIFY_FAILED"));
        assert_eq!(
            backend
                .grow_partition_deltas
                .iter()
                .filter(|&&d| d < 0)
                .count(),
            0,
            "must never trigger negative grow_partition after extend_volume committed"
        );
        assert_eq!(rcpt.resize_result.unwrap().partition_length_after, 0);
    }
}

#[test]
fn b_p1_5_evacuates_35_contiguous_tail_small_files_and_aborts_on_stalled_immovable() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_ok = tmp.path().join("shrink_35.rslim-diskbak");
    let p1_off = MIB;
    let p1_len = 64 * MIB;
    let target_len = 48 * MIB;
    let cutoff_lcn = ((target_len / 512) - 1) / 8; // 12287

    // 1. 35 contiguous 1-cluster movable small files right at cutoff_lcn (1 single bitmap run).
    let (mut dev, trace) = build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp = dev.query_live_inspection().expect("inspect").fingerprint;
    let mut backend =
        MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace));
    for i in 0..35u64 {
        let name = format!(r"small\f_{i:02}.bin");
        let stream = format!(r"\{name}::$DATA");
        backend.add_file(
            &name,
            &stream,
            0,
            vec![FileClusterExtent {
                vcn: 0,
                lcn: cutoff_lcn + i,
                cluster_count: 1,
            }],
        );
    }
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shrink_35_small".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak_ok.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let rcpt = execute_plan_streaming(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &clean_resolver(0, false),
        &mut backend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "35 contiguous small files must evacuate cleanly: {:?}", rcpt);
    assert_eq!(rcpt.snapshot_matches_live_layout, Some(false));
    assert_eq!(rcpt.resize_result.unwrap().moved_clusters, 35);

    // 2. Truly stalled immovable file must still abort promptly with SHRINK_BLOCKED_BY_IMMOVABLE_TAIL.
    let bak_stall = tmp.path().join("shrink_35_stall.rslim-diskbak");
    let (mut dev2, trace2) =
        build_gpt_disk(&[(p1_off, p1_len, GPT_BASIC_DATA_LE)], None, false, None);
    let fp2 = dev2.query_live_inspection().expect("inspect").fingerprint;
    let mut backend2 =
        MemoryVolumeResizeBackend::new(ntfs_geom_for_len(p1_len), p1_len, Arc::clone(&trace2));
    backend2.inject_move_file_always_fail = true;
    backend2.add_file(
        r"small\stuck.bin",
        r"\small\stuck.bin::$DATA",
        0,
        vec![FileClusterExtent {
            vcn: 0,
            lcn: cutoff_lcn + 5,
            cluster_count: 1,
        }],
    );
    let plan2 = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shrink_stall_check".to_string(),
        target_disk_number: 9,
        expected_fingerprint: fp2,
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: p1_off,
            expected_partition_length: p1_len,
            target_partition_length: target_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(bak_stall.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let rcpt2 = execute_plan_streaming(
        &plan2,
        &mut dev2,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace2)),
        &clean_resolver(0, false),
        &mut backend2,
        &ProgressReporter::noop(&plan2.op_id),
    );
    assert!(!rcpt2.ok);
    assert_eq!(
        rcpt2.error_code.as_deref(),
        Some("SHRINK_BLOCKED_BY_IMMOVABLE_TAIL")
    );

    // 3. scan_tail_bitmap_bounded reports truncated=true when total_clusters exceeds bitmap coverage.
    let mut vol = backend2
        .open_volume_online(&dev2.query_live_inspection().expect("inspect").volumes[0])
        .expect("open");
    let truncated_scan =
        scan_tail_bitmap_bounded(&mut backend2, vol.as_mut(), cutoff_lcn, u64::MAX / 2, 16)
            .expect("scan");
    assert!(truncated_scan.truncated, "partial scan must report truncated=true");
}

#[test]
fn b_p1_7_user_files_with_meta_substrings_are_movable_while_root_ntfs_meta_blocked() {
    for user_file in [
        r"\Projects\$mft_notes.txt",
        r"\Projects\$mft_notes.txt::$DATA",
        r"\Docs\System Volume Information Guide.txt",
        r"\$mft_notes.txt",
        r"\System Volume Information Guide.txt",
        r"\Backup\pagefile.sys",
        r"\Backup\hiberfil.sys",
    ] {
        assert!(
            !classify_tail_stream(user_file, 0).0,
            "user file misclassified as immovable metadata: {user_file}"
        );
    }

    for meta in [
        r"\$Mft",
        r"\$Mft::$DATA",
        r"\$Extend\$UsnJrnl:$J:$DATA",
        r"\System Volume Information\{guid}",
        r"\pagefile.sys",
        r"\swapfile.sys",
        r"\hiberfil.sys",
    ] {
        assert!(
            classify_tail_stream(meta, 0).0,
            "core NTFS/system path must remain immovable: {meta}"
        );
    }

    assert!(classify_tail_stream(r"\Projects\$mft_notes.txt", LOOKUP_FLAG_DENY_DEFRAG_SET).0);
}
