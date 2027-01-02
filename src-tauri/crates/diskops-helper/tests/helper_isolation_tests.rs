use std::fs;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;

use diskops_helper::block_device::{
    classify_wmi_volume_record, normalize_volume_device_id, BitLockerProbeStatus, LiveVolumeInfo,
    MemoryBlockDevice, MemoryDiskConfig, MemoryVolumeLocker, StaticRollbackPathResolver,
    WmiEncryptableVolumeRecord,
};
use diskops_helper::guards::{BITLOCKER_TO_GO_GUID_EXFAT, BITLOCKER_TO_GO_GUID_FAT};
use diskops_helper::snapshot_ops::execute_plan;
use diskops_proto::{
    build_and_encode_snapshot, crc32_ieee, BitLockerVolumeDiag, DiskOpKind, DiskOpPlan,
    DiskOpPlanDraft, HelperBitLockerStatus, PartitionStyle, RollbackPathContext, RollbackScope,
    SegmentKind,
};
use diskops_proto::snapshot::SnapshotBuildInput;

fn build_gpt_memory_disk(
    sector_size: u32,
    total_sectors: usize,
    mut config: MemoryDiskConfig,
) -> MemoryBlockDevice {
    config.logical_sector_size = sector_size;
    let sec = sector_size as usize;
    let disk_bytes = total_sectors * sec;
    let mut dev = MemoryBlockDevice::new(disk_bytes, config).expect("create memory disk");

    // 1. Protective MBR at LBA 0
    {
        let raw = dev.raw_bytes_mut();
        raw[446 + 4] = 0xEE;
        raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&((total_sectors - 1) as u32).to_le_bytes());
        raw[510] = 0x55;
        raw[511] = 0xAA;
    }

    // 2. Build 128-entry GPT partition array (16 KiB = 32 sectors @ 512B, 4 sectors @ 4096B)
    let entry_array_bytes = 128 * 128;
    let entry_array_sectors = entry_array_bytes / sec;
    let mut entries = vec![0u8; entry_array_bytes];
    // Entry 0: Basic Data Partition (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`)
    let basic_data_guid: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let first_lba: u64 = 64;
    let last_lba: u64 = (total_sectors as u64) - (entry_array_sectors as u64) - 10;
    entries[0..16].copy_from_slice(&basic_data_guid);
    entries[16..32].copy_from_slice(&[0x11; 16]);
    entries[32..40].copy_from_slice(&first_lba.to_le_bytes());
    entries[40..48].copy_from_slice(&last_lba.to_le_bytes());
    let entries_crc = crc32_ieee(&entries);

    let primary_entries_lba: u64 = 2;
    let backup_hdr_lba: u64 = (total_sectors - 1) as u64;
    let backup_entries_lba: u64 = backup_hdr_lba - (entry_array_sectors as u64);

    let make_gpt_header = |my_lba: u64, alt_lba: u64, part_entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; sec];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_lba.to_le_bytes());
        h[48..56].copy_from_slice(&last_lba.to_le_bytes());
        // Disk GUID
        h[56..72].copy_from_slice(&[
            0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ]);
        h[72..80].copy_from_slice(&part_entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&h[..92]);
        h[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        h
    };

    let pri_hdr = make_gpt_header(1, backup_hdr_lba, primary_entries_lba);
    let bak_hdr = make_gpt_header(backup_hdr_lba, 1, backup_entries_lba);

    {
        let raw = dev.raw_bytes_mut();
        raw[sec..sec * 2].copy_from_slice(&pri_hdr);
        let pe_off = (primary_entries_lba as usize) * sec;
        raw[pe_off..pe_off + entries.len()].copy_from_slice(&entries);

        let be_off = (backup_entries_lba as usize) * sec;
        raw[be_off..be_off + entries.len()].copy_from_slice(&entries);
        let bh_off = (backup_hdr_lba as usize) * sec;
        raw[bh_off..bh_off + sec].copy_from_slice(&bak_hdr);

        // Clean NTFS boot sector at partition 1 (`first_lba`)
        let p_off = (first_lba as usize) * sec;
        raw[p_off + 3..p_off + 11].copy_from_slice(b"NTFS    ");
    }

    dev
}

fn build_mbr_ebr_memory_disk(mut config: MemoryDiskConfig) -> MemoryBlockDevice {
    config.logical_sector_size = 512;
    let total_sectors = 2048usize;
    let mut dev = MemoryBlockDevice::new(total_sectors * 512, config).expect("create mbr disk");
    let raw = dev.raw_bytes_mut();

    // Disk signature
    raw[440..444].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    // Slot 0: Primary NTFS at LBA 64, len 400
    raw[446 + 4] = 0x07;
    raw[446 + 8..446 + 12].copy_from_slice(&64u32.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&400u32.to_le_bytes());
    // Slot 1: Extended container (0x0F) at LBA 500, len 1000
    raw[462 + 4] = 0x0F;
    raw[462 + 8..462 + 12].copy_from_slice(&500u32.to_le_bytes());
    raw[462 + 12..462 + 16].copy_from_slice(&1000u32.to_le_bytes());
    raw[510] = 0x55;
    raw[511] = 0xAA;

    // EBR 1 at LBA 500: logical partition at +16 (LBA 516), next EBR at +200 (LBA 700)
    let ebr1 = 500 * 512;
    raw[ebr1 + 446 + 4] = 0x07;
    raw[ebr1 + 446 + 8..ebr1 + 446 + 12].copy_from_slice(&16u32.to_le_bytes());
    raw[ebr1 + 446 + 12..ebr1 + 446 + 16].copy_from_slice(&150u32.to_le_bytes());
    raw[ebr1 + 462 + 4] = 0x05;
    raw[ebr1 + 462 + 8..ebr1 + 462 + 12].copy_from_slice(&200u32.to_le_bytes());
    raw[ebr1 + 462 + 12..ebr1 + 462 + 16].copy_from_slice(&200u32.to_le_bytes());
    raw[ebr1 + 510] = 0x55;
    raw[ebr1 + 511] = 0xAA;

    // EBR 2 at LBA 700: logical partition at +16 (LBA 716), end of chain
    let ebr2 = 700 * 512;
    raw[ebr2 + 446 + 4] = 0x0C;
    raw[ebr2 + 446 + 8..ebr2 + 446 + 12].copy_from_slice(&16u32.to_le_bytes());
    raw[ebr2 + 446 + 12..ebr2 + 446 + 16].copy_from_slice(&150u32.to_le_bytes());
    raw[ebr2 + 510] = 0x55;
    raw[ebr2 + 511] = 0xAA;

    // Clean boot sectors for partitions
    raw[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"NTFS    ");
    raw[516 * 512 + 3..516 * 512 + 11].copy_from_slice(b"NTFS    ");
    raw[716 * 512 + 3..716 * 512 + 11].copy_from_slice(b"MSDOS5.0");

    dev
}

fn cross_disk_resolver() -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: 7,
            backup_disk_numbers: vec![0],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: true,
            backup_volume_affected_by_op: false,
            backup_is_remote_or_unc: false,
        },
    }
}

fn sample_clean_volume() -> LiveVolumeInfo {
    LiveVolumeInfo {
        volume_guid_path: r"\\?\Volume{11111111-2222-3333-4444-555555555555}\".to_string(),
        device_path: r"\\?\Volume{11111111-2222-3333-4444-555555555555}".to_string(),
        starting_offset: 64 * 512,
        extent_length: 150 * 512,
        extent_count: 1,
        filesystem: Some("NTFS".to_string()),
        mount_points: vec![r"Z:\".to_string(), r"D:\mnt\vhdx_vol\".to_string()],
        is_system_volume: false,
        bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
        bitlocker_diag: None,
    }
}

#[test]
fn closed_loop_gpt_512e_and_4kn_snapshot_corrupt_verify_restore_exact_match() {
    for &sec in &[512u32, 4096u32] {
        let tmp = TempDir::new().expect("tempdir");
        let bak_path = tmp.path().join(format!("gpt_{sec}.rslim-diskbak"));

        let trace = Arc::new(Mutex::new(Vec::new()));
        let cfg = MemoryDiskConfig {
            volumes: vec![sample_clean_volume()],
            ..Default::default()
        };
        let mut dev = build_gpt_memory_disk(sec, 256, cfg).with_shared_trace(Arc::clone(&trace));
        let original_bytes = dev.raw_bytes().to_vec();
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let resolver = cross_disk_resolver();

        // 1. CreateMetadataSnapshot
        let fp_clean = dev.compute_live_inspection().fingerprint;
        let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("create_gpt_{sec}"),
            target_disk_number: 7,
            expected_fingerprint: fp_clean,
            operation: DiskOpKind::CreateMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .expect("seal create plan");

        let create_rcpt = execute_plan(&create_plan, &mut dev, &mut locker, &resolver);
        assert!(create_rcpt.ok, "create failed: {}", create_rcpt.message);
        let snap_sha = create_rcpt
            .snapshot_sha256
            .clone()
            .expect("snapshot sha256 returned");
        assert!(bak_path.exists());
        // Verify zero leftover `.rslim-tmp-*` files in directory.
        let leftover: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rslim-tmp-"))
            .collect();
        assert!(leftover.is_empty());

        // 2. Corrupt MBR LBA 0 + Primary GPT Header/Entries + Backup GPT Header/Entries!
        {
            let sec_usize = sec as usize;
            let raw = dev.raw_bytes_mut();
            raw[0..sec_usize * 3].fill(0xDE);
            let len = raw.len();
            raw[len - sec_usize * 2..len].fill(0xAD);
        }
        assert_ne!(dev.raw_bytes(), original_bytes.as_slice());

        // 3. VerifyMetadataSnapshot against corrupted disk
        let fp_corrupt = dev.compute_live_inspection().fingerprint;
        let verify_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("verify_gpt_{sec}"),
            target_disk_number: 7,
            expected_fingerprint: fp_corrupt.clone(),
            operation: DiskOpKind::VerifyMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: Some(snap_sha.clone()),
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .expect("seal verify plan");

        let verify_rcpt = execute_plan(&verify_plan, &mut dev, &mut locker, &resolver);
        assert!(verify_rcpt.ok, "verify failed: {}", verify_rcpt.message);
        assert_eq!(verify_rcpt.snapshot_matches_live_layout, Some(false));

        // 4. RestoreMetadataSnapshot
        trace.lock().unwrap().clear();
        let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("restore_gpt_{sec}"),
            target_disk_number: 7,
            expected_fingerprint: fp_corrupt,
            operation: DiskOpKind::RestoreMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: Some(snap_sha),
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .expect("seal restore plan");

        let restore_rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
        assert!(restore_rcpt.ok, "restore failed: {}", restore_rcpt.message);
        assert_eq!(restore_rcpt.restored_segment_count, Some(5));

        // 5. Byte-for-byte 100% restoration proof!
        assert_eq!(dev.raw_bytes(), original_bytes.as_slice());

        // 6. Verify exact online-lock -> flush -> dismount -> write (LBA 0 LAST) -> flush_disk -> unlock -> update_properties order!
        let log = dev.trace_log();
        assert!(log[0].starts_with("lock:"));
        assert!(log[1].starts_with("flush_vol:"));
        assert!(log[2].starts_with("dismount:"));
        let write_events: Vec<&String> = log.iter().filter(|e| e.starts_with("write:")).collect();
        assert_eq!(write_events.len(), 5);
        assert_eq!(
            write_events.last().unwrap().as_str(),
            format!("write:0:{sec}").as_str(),
            "LBA 0 must be written strictly LAST"
        );
        let flush_idx = log.iter().position(|e| e == "flush_disk").unwrap();
        let unlock_idx = log.iter().position(|e| e.starts_with("unlock:")).unwrap();
        let update_idx = log.iter().position(|e| e == "update_properties").unwrap();
        assert!(flush_idx < unlock_idx && unlock_idx < update_idx);
        assert!(log.iter().all(|e| !e.contains("OFFLINE")));
    }
}

#[test]
fn closed_loop_mbr_ebr_chain_snapshot_corrupt_restore_exact_match() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("mbr_ebr.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        volumes: vec![sample_clean_volume()],
        ..Default::default()
    };
    let mut dev = build_mbr_ebr_memory_disk(cfg).with_shared_trace(Arc::clone(&trace));
    let original_bytes = dev.raw_bytes().to_vec();
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let fp_clean = dev.compute_live_inspection().fingerprint;
    let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "create_mbr_ebr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_clean,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let create_rcpt = execute_plan(&create_plan, &mut dev, &mut locker, &resolver);
    assert!(create_rcpt.ok, "mbr create failed: {}", create_rcpt.message);

    // Destroy LBA 0 + EBR1 (LBA 500) + EBR2 (LBA 700)
    {
        let raw = dev.raw_bytes_mut();
        raw[0..512].fill(0x00);
        raw[500 * 512..501 * 512].fill(0xFF);
        raw[700 * 512..701 * 512].fill(0xEE);
    }

    let fp_corrupt = dev.compute_live_inspection().fingerprint;
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_mbr_ebr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_corrupt,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: create_rcpt.snapshot_sha256,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
    assert!(restore_rcpt.ok, "mbr restore failed: {}", restore_rcpt.message);
    assert_eq!(restore_rcpt.restored_segment_count, Some(3));
    assert_eq!(dev.raw_bytes(), original_bytes.as_slice());

    // Verify crash-resilient EBR tail-to-head write order: EBR2 (700*512) -> EBR1 (500*512) -> LBA 0 (0).
    let writes: Vec<String> = dev
        .trace_log()
        .into_iter()
        .filter(|e| e.starts_with("write:"))
        .collect();
    assert_eq!(
        writes,
        vec![
            format!("write:{}:512", 700 * 512),
            format!("write:{}:512", 500 * 512),
            "write:0:512".to_string(),
        ]
    );

    // Verify atomic persistence refuses clobbering an existing `.rslim-diskbak` file.
    let clobber_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "no_clobber".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev.compute_live_inspection().fingerprint,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let clobber_rcpt = execute_plan(&clobber_plan, &mut dev, &mut locker, &resolver);
    assert!(!clobber_rcpt.ok);
    assert_eq!(clobber_rcpt.error_code.as_deref(), Some("SNAPSHOT_PERSIST_FAILED"));
}

#[test]
fn restore_rejects_sector_size_mismatch_and_writes_zero_bytes() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("512e_snap.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let mut dev_512 = build_gpt_memory_disk(512, 2048, MemoryDiskConfig::default());
    let fp_512 = dev_512.compute_live_inspection().fingerprint;
    let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_512".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_512,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let create_rcpt = execute_plan(&create_plan, &mut dev_512, &mut locker, &resolver);
    assert!(create_rcpt.ok);

    // Same total byte length (1 MiB) and same serial number, but 4Kn logical sectors!
    let mut dev_4k = build_gpt_memory_disk(4096, 256, MemoryDiskConfig::default())
        .with_shared_trace(Arc::clone(&trace));
    let before_4k = dev_4k.raw_bytes().to_vec();
    let fp_4k = dev_4k.compute_live_inspection().fingerprint;
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_wrong_sector".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_4k,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: create_rcpt.snapshot_sha256,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();

    let rcpt = execute_plan(&restore_plan, &mut dev_4k, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("SNAPSHOT_HARDWARE_MISMATCH"));
    assert_eq!(dev_4k.raw_bytes(), before_4k.as_slice());
}

#[test]
fn preflight_blocks_hybrid_mbr_ldm_bitlocker_variants_and_non_virtual_disk() {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let dryrun_for = |dev: &MemoryBlockDevice, require_virtual: bool| {
        DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "guard_test".to_string(),
            target_disk_number: 7,
            expected_fingerprint: dev.compute_live_inspection().fingerprint,
            operation: DiskOpKind::VerifyPlanDryRun,
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: require_virtual,
        })
        .unwrap()
    };

    // 1. require_virtual_disk_only blocks real physical disks
    let non_virt_cfg = MemoryDiskConfig {
        is_virtual_disk: false,
        ..Default::default()
    };
    let mut non_virt = build_gpt_memory_disk(512, 256, non_virt_cfg);
    let plan = dryrun_for(&non_virt, true);
    let rcpt = execute_plan(&plan, &mut non_virt, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("NON_VIRTUAL_DISK_REJECTED"));

    // 2. Hybrid MBR (0xEE + 0x07 in LBA 0 + valid EFI PART in LBA 1)
    let mut hybrid = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    hybrid.raw_bytes_mut()[462 + 4] = 0x07;
    let plan = dryrun_for(&hybrid, true);
    let rcpt = execute_plan(&plan, &mut hybrid, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("HYBRID_MBR_BLOCKED"));

    // 3. LDM dynamic disk (MBR 0x42)
    let mut ldm_mbr = build_mbr_ebr_memory_disk(MemoryDiskConfig::default());
    ldm_mbr.raw_bytes_mut()[446 + 4] = 0x42;
    let plan = dryrun_for(&ldm_mbr, true);
    let rcpt = execute_plan(&plan, &mut ldm_mbr, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("LDM_DYNAMIC_DISK_BLOCKED"));

    // 4. Storage Spaces + Read-Only + Offline + System disk
    for (mutate, expected_code) in [
        (
            Box::new(|c: &mut MemoryDiskConfig| c.is_storage_spaces = true)
                as Box<dyn FnOnce(&mut MemoryDiskConfig)>,
            "STORAGE_SPACES_BLOCKED",
        ),
        (
            Box::new(|c: &mut MemoryDiskConfig| c.is_read_only = true),
            "DISK_READ_ONLY_BLOCKED",
        ),
        (
            Box::new(|c: &mut MemoryDiskConfig| c.is_offline = true),
            "DISK_OFFLINE_BLOCKED",
        ),
        (
            Box::new(|c: &mut MemoryDiskConfig| c.is_system_or_boot_disk = true),
            "SYSTEM_OR_BOOT_DISK_BLOCKED",
        ),
    ] {
        let mut cfg = MemoryDiskConfig::default();
        mutate(&mut cfg);
        let mut dev = build_gpt_memory_disk(512, 256, cfg);
        let plan = dryrun_for(&dev, true);
        let rcpt = execute_plan(&plan, &mut dev, &mut locker, &resolver);
        assert!(!rcpt.ok);
        assert_eq!(rcpt.error_code.as_deref(), Some(expected_code));
    }

    // 5. BitLocker Layer 1: `-FVE-FS-` OEM ID
    let mut bl_ntfs = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    bl_ntfs.raw_bytes_mut()[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"-FVE-FS-");
    let plan = dryrun_for(&bl_ntfs, true);
    let rcpt = execute_plan(&plan, &mut bl_ntfs, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
    assert_eq!(rcpt.bitlocker_status, HelperBitLockerStatus::EncryptedOrUnlocked);

    // 6. BitLocker Layer 1: BitLocker To Go FAT32 GUID (`4967D63B-...`)
    let mut bl_togo_fat = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    bl_togo_fat.raw_bytes_mut()[64 * 512 + 0x1A8..64 * 512 + 0x1B8]
        .copy_from_slice(&BITLOCKER_TO_GO_GUID_FAT);
    let plan = dryrun_for(&bl_togo_fat, true);
    let rcpt = execute_plan(&plan, &mut bl_togo_fat, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));

    // 7. BitLocker Layer 1: BitLocker To Go exFAT GUID (`92A84D3B-...`)
    let mut bl_togo_exfat = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    bl_togo_exfat.raw_bytes_mut()[64 * 512 + 0x1A0..64 * 512 + 0x1B0]
        .copy_from_slice(&BITLOCKER_TO_GO_GUID_EXFAT);
    let plan = dryrun_for(&bl_togo_exfat, true);
    let rcpt = execute_plan(&plan, &mut bl_togo_exfat, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));

    // 8. BitLocker Layer 2: WMI Win32_EncryptableVolume unavailable -> Fail-Closed on dry-run & restore,
    //    but read-only CreateMetadataSnapshot records Unknown + warning and succeeds!
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("wmi_unknown.rslim-diskbak");
    let wmi_unavail_cfg = MemoryDiskConfig {
        wmi_available: false,
        wmi_query_hr: Some("0x80041003".to_string()),
        wmi_error: Some("WBEM_E_ACCESS_DENIED".to_string()),
        ..Default::default()
    };
    let mut wmi_unavail = build_gpt_memory_disk(512, 256, wmi_unavail_cfg);

    let dry_plan = dryrun_for(&wmi_unavail, true);
    let dry_rcpt = execute_plan(&dry_plan, &mut wmi_unavail, &mut locker, &resolver);
    assert!(!dry_rcpt.ok);
    assert_eq!(dry_rcpt.error_code.as_deref(), Some("BITLOCKER_UNKNOWN_FAIL_CLOSED"));
    assert!(dry_rcpt.message.contains("0x80041003"));

    let snap_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_unknown_wmi".to_string(),
        target_disk_number: 7,
        expected_fingerprint: wmi_unavail.compute_live_inspection().fingerprint,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let snap_rcpt = execute_plan(&snap_plan, &mut wmi_unavail, &mut locker, &resolver);
    assert!(snap_rcpt.ok);
    assert_eq!(snap_rcpt.bitlocker_status, HelperBitLockerStatus::Unknown);
    assert!(!snap_rcpt.warnings.is_empty());

    // Restore on same WMI-unavailable disk MUST Fail-Closed!
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_unknown_wmi".to_string(),
        target_disk_number: 7,
        expected_fingerprint: wmi_unavail.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: snap_rcpt.snapshot_sha256,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_rcpt = execute_plan(&restore_plan, &mut wmi_unavail, &mut locker, &resolver);
    assert!(!restore_rcpt.ok);
    assert_eq!(
        restore_rcpt.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );
}

#[test]
fn toctou_drift_and_volume_lock_failure_abort_before_any_write() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("toctou.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = MemoryDiskConfig::default();
    let vol1 = sample_clean_volume();
    let mut vol2 = sample_clean_volume();
    vol2.device_path = r"\\?\Volume{99999999-2222-3333-4444-555555555555}".to_string();
    vol2.volume_guid_path = format!("{}\\", vol2.device_path);
    cfg.volumes = vec![vol1.clone(), vol2.clone()];

    let mut dev = build_gpt_memory_disk(512, 256, cfg).with_shared_trace(Arc::clone(&trace));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let fp = dev.compute_live_inspection().fingerprint;
    let snap_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "toctou_snap".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let snap_rcpt = execute_plan(&snap_plan, &mut dev, &mut locker, &resolver);
    assert!(snap_rcpt.ok);
    let snap_sha = snap_rcpt.snapshot_sha256;

    // Mutate disk AFTER plan is sealed => anti-TOCTOU must fire!
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "toctou_restore".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: snap_sha.clone(),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    dev.raw_bytes_mut()[0] ^= 0xFF;
    let rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("FINGERPRINT_DRIFT_TOCTOU"));

    // Now test mid-way volume lock failure on vol2: vol1 must be unlocked cleanly and ZERO writes occur.
    trace.lock().unwrap().clear();
    locker.fail_on_volume = Some(vol2.device_path.clone());
    let fresh_restore = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "lock_fail_restore".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: snap_sha,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan(&fresh_restore, &mut dev, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("VOLUME_LOCK_FAILED"));
    let log = dev.trace_log();
    assert!(log.iter().all(|e| !e.starts_with("write:")));
    assert!(log.iter().any(|e| e == &format!("unlock:{}", vol1.device_path)));
}

#[test]
fn rescue_gpt_corrupted_to_raw_zero_volumes_restores_exact_bytes() {
    for &sec in &[512u32, 4096u32] {
        let tmp = TempDir::new().expect("tempdir");
        let bak_path = tmp.path().join(format!("raw_rescue_{sec}.rslim-diskbak"));
        let trace = Arc::new(Mutex::new(Vec::new()));
        let cfg = MemoryDiskConfig {
            volumes: vec![sample_clean_volume()],
            ..Default::default()
        };
        let mut dev = build_gpt_memory_disk(sec, 256, cfg).with_shared_trace(Arc::clone(&trace));
        let original = dev.raw_bytes().to_vec();
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let resolver = cross_disk_resolver();

        let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("snap_raw_{sec}"),
            target_disk_number: 7,
            expected_fingerprint: dev.compute_live_inspection().fingerprint,
            operation: DiskOpKind::CreateMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let create_rcpt = execute_plan(&create_plan, &mut dev, &mut locker, &resolver);
        assert!(create_rcpt.ok, "create failed: {}", create_rcpt.message);
        let snap_sha = create_rcpt.snapshot_sha256.unwrap();

        // Wipe LBA 0 + corrupt primary & backup GPT headers -> RAW disk with 0 mounted volumes.
        let s = sec as usize;
        {
            let raw = dev.raw_bytes_mut();
            raw[0..s * 2].fill(0x00);
            let len = raw.len();
            raw[len - s..len].fill(0x00);
        }
        dev.config_mut().volumes.clear();
        // Also simulate WMI unavailable to prove 0-volume rescue relies on Layer 1 scan.
        dev.config_mut().wmi_available = false;

        let fp_raw = dev.compute_live_inspection().fingerprint;
        assert_eq!(fp_raw.partition_style, PartitionStyle::Raw);

        let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("rescue_raw_{sec}"),
            target_disk_number: 7,
            expected_fingerprint: fp_raw,
            operation: DiskOpKind::RestoreMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: Some(snap_sha),
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
        assert!(rcpt.ok, "raw rescue failed: {}", rcpt.message);
        assert_eq!(dev.raw_bytes(), original.as_slice());

        let diag = rcpt.diagnostics.expect("diagnostics must be present");
        assert!(diag.rescue_whitelist_used);
        assert!(diag.bitlocker.zero_volume_layer1_fallback_used);
        assert!(diag.bitlocker.layer1_checked_offsets.contains(&(64u64 * u64::from(sec))));
    }
}

#[test]
fn rescue_gpt_corrupted_to_pseudo_hybrid_mbr_blocks_dryrun_but_restores_via_whitelist() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("pseudo_hybrid.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        volumes: vec![sample_clean_volume()],
        ..Default::default()
    };
    let mut dev = build_gpt_memory_disk(512, 256, cfg).with_shared_trace(Arc::clone(&trace));
    let original = dev.raw_bytes().to_vec();
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_pseudo".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev.compute_live_inspection().fingerprint,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let snap_sha = execute_plan(&create_plan, &mut dev, &mut locker, &resolver)
        .snapshot_sha256
        .expect("snap sha");

    // Corrupt LBA 0 into pseudo-Hybrid MBR (non-0xEE MBR entry 0x07 + 0x55AA), leaving EFI PART at LBA 1!
    {
        let raw = dev.raw_bytes_mut();
        raw[0..512].fill(0x00);
        raw[446 + 4] = 0x07;
        raw[446 + 8..446 + 12].copy_from_slice(&64u32.to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&128u32.to_le_bytes());
        raw[510] = 0x55;
        raw[511] = 0xAA;
    }
    let fp_corrupt = dev.compute_live_inspection().fingerprint;

    // 1. Ordinary VerifyPlanDryRun MUST STILL block pseudo-Hybrid MBR!
    let dry_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "dry_pseudo".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_corrupt.clone(),
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let dry_rcpt = execute_plan(&dry_plan, &mut dev, &mut locker, &resolver);
    assert!(!dry_rcpt.ok);
    assert_eq!(dry_rcpt.error_code.as_deref(), Some("HYBRID_MBR_BLOCKED"));

    // 2. VerifyMetadataSnapshot succeeds with rescue diagnostics.
    let ver_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "ver_pseudo".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_corrupt.clone(),
        operation: DiskOpKind::VerifyMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(snap_sha.clone()),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let ver_rcpt = execute_plan(&ver_plan, &mut dev, &mut locker, &resolver);
    assert!(ver_rcpt.ok, "verify pseudo failed: {}", ver_rcpt.message);
    assert_eq!(ver_rcpt.snapshot_matches_live_layout, Some(false));
    assert!(ver_rcpt.diagnostics.as_ref().unwrap().rescue_whitelist_used);

    // 3. RestoreMetadataSnapshot succeeds via controlled rescue whitelist and restores byte-for-byte.
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_pseudo".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_corrupt,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
    assert!(restore_rcpt.ok, "restore pseudo failed: {}", restore_rcpt.message);
    assert_eq!(dev.raw_bytes(), original.as_slice());
    let diag = restore_rcpt.diagnostics.expect("diagnostics present");
    assert!(diag.rescue_whitelist_used);
    assert_eq!(
        diag.rescue_whitelist_reason.as_deref(),
        Some("pseudo_hybrid_split_brain_rescue")
    );
}

#[test]
fn rescue_raw_zero_volumes_blocks_bitlocker_fve_fs_and_togo_in_snapshot_partition() {
    for &use_togo in &[false, true] {
        let tmp = TempDir::new().expect("tempdir");
        let bak_path = tmp.path().join("bl_raw.rslim-diskbak");
        let trace = Arc::new(Mutex::new(Vec::new()));
        let cfg = MemoryDiskConfig {
            volumes: vec![sample_clean_volume()],
            ..Default::default()
        };
        let mut dev = build_gpt_memory_disk(512, 256, cfg).with_shared_trace(Arc::clone(&trace));
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let resolver = cross_disk_resolver();

        let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "snap_bl_raw".to_string(),
            target_disk_number: 7,
            expected_fingerprint: dev.compute_live_inspection().fingerprint,
            operation: DiskOpKind::CreateMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let snap_sha = execute_plan(&create_plan, &mut dev, &mut locker, &resolver)
            .snapshot_sha256
            .expect("snap sha");

        // Corrupt to RAW + 0 mounted volumes AND stamp BitLocker signature on original partition offset!
        {
            let raw = dev.raw_bytes_mut();
            raw[0..1024].fill(0x00);
            if use_togo {
                raw[64 * 512 + 0x1A8..64 * 512 + 0x1B8]
                    .copy_from_slice(&BITLOCKER_TO_GO_GUID_FAT);
            } else {
                raw[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"-FVE-FS-");
            }
        }
        dev.config_mut().volumes.clear();
        let before = dev.raw_bytes().to_vec();

        let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "restore_bl_raw".to_string(),
            target_disk_number: 7,
            expected_fingerprint: dev.compute_live_inspection().fingerprint,
            operation: DiskOpKind::RestoreMetadataSnapshot,
            backup_path: Some(bak_path.to_string_lossy().into_owned()),
            expected_snapshot_sha256: Some(snap_sha),
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
        assert!(!rcpt.ok);
        assert_eq!(rcpt.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
        assert_eq!(rcpt.bitlocker_status, HelperBitLockerStatus::EncryptedOrUnlocked);
        assert_eq!(dev.raw_bytes(), before.as_slice());
    }
}

#[test]
fn rescue_rejects_missing_snapshot_hash_and_cross_serial_raw_disk() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_path = tmp.path().join("pin.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let mut dev_a = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    let snap_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_pin".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_a.compute_live_inspection().fingerprint,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let snap_sha = execute_plan(&snap_plan, &mut dev_a, &mut locker, &resolver)
        .snapshot_sha256
        .unwrap();

    // Missing expected_snapshot_sha256 MUST fail closed on restore.
    let no_pin = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_no_pin".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_a.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan(&no_pin, &mut dev_a, &mut locker, &resolver);
    assert_eq!(
        rcpt.error_code.as_deref(),
        Some("MISSING_EXPECTED_SNAPSHOT_SHA256")
    );

    // Mismatched expected_snapshot_sha256 MUST fail closed on restore.
    let bad_pin = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_bad_pin".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_a.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some("0".repeat(64)),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan(&bad_pin, &mut dev_a, &mut locker, &resolver);
    assert_eq!(rcpt.error_code.as_deref(), Some("SNAPSHOT_FILE_HASH_MISMATCH"));

    // Innocent RAW disk with different serial_number and identical capacity/sector MUST be blocked.
    let other_cfg = MemoryDiskConfig {
        serial_number: Some("OTHER-INNOCENT-DISK".to_string()),
        ..Default::default()
    };
    let mut dev_b = MemoryBlockDevice::new(256 * 512, other_cfg).unwrap();
    let before_b = dev_b.raw_bytes().to_vec();
    let cross_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_cross_serial".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_b.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_path.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan(&cross_plan, &mut dev_b, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("SNAPSHOT_HARDWARE_MISMATCH"));
    assert_eq!(dev_b.raw_bytes(), before_b.as_slice());
}

#[test]
fn rescue_rejects_hybrid_snapshot_and_reports_fve_diagnostics_on_unknown() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_hybrid = tmp.path().join("src_hybrid.rslim-diskbak");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    // Forge a cryptographically valid snapshot whose raw source LBA 0 + LBA 1 is Hybrid MBR.
    let mut hybrid_dev = build_gpt_memory_disk(512, 256, MemoryDiskConfig::default());
    hybrid_dev.raw_bytes_mut()[462 + 4] = 0x07;
    let lba0 = hybrid_dev.raw_bytes()[0..512].to_vec();
    let lba1 = hybrid_dev.raw_bytes()[512..1024].to_vec();
    let fp = hybrid_dev.compute_live_inspection().fingerprint;
    let (encoded, built) = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1_700_000_000_000,
        op_id: "forged_hybrid".to_string(),
        target_disk_number: 7,
        disk_length_bytes: 256 * 512,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        partition_style: PartitionStyle::Gpt,
        fingerprint: fp,
        is_virtual_disk: true,
        partition_offsets: vec![64 * 512],
        source_operation: None,
        partition_geometries: Vec::new(),
        expected_post_op_partitions: None,
        raw_segments: vec![
            (SegmentKind::MbrLba0, 0, lba0),
            (SegmentKind::GptPrimaryHeader, 1, lba1),
        ],
    })
    .unwrap();
    fs::write(&bak_hybrid, &encoded).unwrap();

    // Target disk is currently RAW with matching serial/capacity/sector.
    let mut raw_dev = MemoryBlockDevice::new(256 * 512, MemoryDiskConfig::default()).unwrap();
    let before = raw_dev.raw_bytes().to_vec();
    let restore_hybrid = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_forged_hybrid".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_dev.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_hybrid.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(built.file_sha256),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan(&restore_hybrid, &mut raw_dev, &mut locker, &resolver);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("HYBRID_MBR_BLOCKED"));
    assert_eq!(raw_dev.raw_bytes(), before.as_slice());

    // Verify BITLOCKER_UNKNOWN_FAIL_CLOSED includes exact WMI HRESULT diagnostics.
    let mut vol_unknown = sample_clean_volume();
    vol_unknown.bitlocker_probe = BitLockerProbeStatus::Unknown;
    vol_unknown.bitlocker_diag = Some(BitLockerVolumeDiag {
        device_id: normalize_volume_device_id(&vol_unknown.volume_guid_path),
        drive_letter: Some("Z:".to_string()),
        mount_points: vol_unknown.mount_points.clone(),
        wmi_listed: true,
        protection_status: Some(0),
        conversion_status: None,
        encryption_method: Some(0),
        persistent_volume_id_present: false,
        detail: Some("ConversionStatus missing".to_string()),
        classified_status: "unknown".to_string(),
    });
    let mut dev_u = build_gpt_memory_disk(
        512,
        256,
        MemoryDiskConfig {
            wmi_available: false,
            wmi_connect_hr: Some("0x00000000".to_string()),
            wmi_query_hr: Some("0x80041003".to_string()),
            wmi_error: Some("WBEM_E_ACCESS_DENIED".to_string()),
            volumes: vec![vol_unknown],
            ..Default::default()
        },
    );
    let dry_u = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "dry_wmi_diag".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_u.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_u = execute_plan(&dry_u, &mut dev_u, &mut locker, &resolver);
    assert!(!rcpt_u.ok);
    assert_eq!(
        rcpt_u.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );
    assert!(rcpt_u.message.contains("0x80041003"));
    let diag = rcpt_u.diagnostics.expect("diagnostics present");
    assert_eq!(diag.bitlocker.provider, "wmi_encryptable_volume");
    assert_eq!(diag.bitlocker.wmi_query_hr.as_deref(), Some("0x80041003"));
}

#[test]
fn wmi_encryptable_volume_classification_matrix_and_unlisted_layer1_rules() {
    assert_eq!(
        normalize_volume_device_id(r" \\?\volume{abc-123} "),
        r"\\?\VOLUME{ABC-123}\"
    );
    assert_eq!(
        normalize_volume_device_id(r"\\?\Volume{abc-123}\"),
        r"\\?\VOLUME{ABC-123}\"
    );

    let rec = |ps, cs, em, pvid: Option<&str>, err: Option<&str>| WmiEncryptableVolumeRecord {
        device_id: r"\\?\VOLUME{11111111-2222-3333-4444-555555555555}\".to_string(),
        drive_letter: Some("Z:".to_string()),
        protection_status: ps,
        conversion_status: cs,
        encryption_method: em,
        persistent_volume_id: pvid.map(ToString::to_string),
        parse_error: err.map(ToString::to_string),
    };

    // 1. All 4 fields clean -> NotEncrypted
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(0), Some(0), Some(0), Some(""), None)).0,
        BitLockerProbeStatus::NotEncrypted
    );
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(0), Some(0), Some(0), None, None)).0,
        BitLockerProbeStatus::NotEncrypted
    );

    // 2. Suspended protection while still encrypted -> EncryptedOrActive (blocked)
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(0), Some(1), Some(7), Some(""), None)).0,
        BitLockerProbeStatus::EncryptedOrActive
    );

    // 3. Waiting activation / encrypting / decrypting / paused / hardware / persistent ID -> EncryptedOrActive
    for (ps, cs, em, pvid) in [
        (Some(1), Some(1), Some(7), None), // Protection ON
        (Some(0), Some(2), Some(6), None), // Encryption in progress
        (Some(0), Some(3), Some(6), None), // Decryption in progress
        (Some(0), Some(4), Some(6), None), // Encryption paused
        (Some(0), Some(1), Some(0), None), // Hardware/fully encrypted
        (Some(0), Some(0), Some(5), None), // Non-zero encryption method
        (Some(0), Some(0), Some(0), Some("{DEAD-BEEF}")), // PersistentVolumeID non-empty
    ] {
        assert_eq!(
            classify_wmi_volume_record(&rec(ps, cs, em, pvid, None)).0,
            BitLockerProbeStatus::EncryptedOrActive
        );
    }

    // 4. ProtectionStatus == 2 -> Unknown (Fail-Closed: still blocks writes, not mislabeled Locked)
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(2), None, None, None, None)).0,
        BitLockerProbeStatus::Unknown
    );

    // 5. Missing numeric field or parse error -> Unknown (never defaults to 0)
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(0), None, Some(0), None, None)).0,
        BitLockerProbeStatus::Unknown
    );
    assert_eq!(
        classify_wmi_volume_record(&rec(Some(0), Some(0), Some(0), None, Some("bad vt"))).0,
        BitLockerProbeStatus::Unknown
    );

    // 6. Unlisted volume + Layer 1 clean -> PASS; unlisted + Layer 1 OOB -> Fail-Closed;
    //    unlisted + Layer 1 `-FVE-FS-` -> BITLOCKER_ACTIVE_BLOCKED.
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let mut unlisted_vol = sample_clean_volume();
    unlisted_vol.bitlocker_probe = BitLockerProbeStatus::UnlistedInWmi;
    unlisted_vol.bitlocker_diag = Some(BitLockerVolumeDiag {
        device_id: normalize_volume_device_id(&unlisted_vol.volume_guid_path),
        drive_letter: None,
        mount_points: vec![],
        wmi_listed: false,
        protection_status: None,
        conversion_status: None,
        encryption_method: None,
        persistent_volume_id_present: false,
        detail: None,
        classified_status: "unlisted_pending_layer1".to_string(),
    });

    let mut dev_clean = build_gpt_memory_disk(
        512,
        256,
        MemoryDiskConfig {
            wmi_available: true,
            wmi_total_volumes: 2,
            volumes: vec![unlisted_vol.clone()],
            ..Default::default()
        },
    );
    let dry_clean = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "unlisted_clean".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_clean.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_clean = execute_plan(&dry_clean, &mut dev_clean, &mut locker, &resolver);
    assert!(rcpt_clean.ok, "unlisted clean should pass: {}", rcpt_clean.message);
    assert!(
        !rcpt_clean.diagnostics.unwrap().bitlocker.volume_probes[0].wmi_listed
    );

    // Unlisted volume whose starting_offset is out of bounds -> Layer 1 fails -> Fail-Closed!
    let mut unlisted_oob = unlisted_vol.clone();
    unlisted_oob.starting_offset = 512 * 9999;
    let mut dev_oob = build_gpt_memory_disk(
        512,
        256,
        MemoryDiskConfig {
            wmi_available: true,
            volumes: vec![unlisted_oob],
            ..Default::default()
        },
    );
    let dry_oob = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "unlisted_oob".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_oob.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_oob = execute_plan(&dry_oob, &mut dev_oob, &mut locker, &resolver);
    assert!(!rcpt_oob.ok);
    assert_eq!(
        rcpt_oob.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );

    // Unlisted volume whose boot sector has `-FVE-FS-` -> BITLOCKER_ACTIVE_BLOCKED!
    let mut dev_fve = build_gpt_memory_disk(
        512,
        256,
        MemoryDiskConfig {
            wmi_available: true,
            volumes: vec![unlisted_vol],
            ..Default::default()
        },
    );
    dev_fve.raw_bytes_mut()[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"-FVE-FS-");
    let dry_fve = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "unlisted_fve".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_fve.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_fve = execute_plan(&dry_fve, &mut dev_fve, &mut locker, &resolver);
    assert!(!rcpt_fve.ok);
    assert_eq!(rcpt_fve.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
}

#[test]
fn p0_02_blocks_restoring_pre_grow_and_pre_shift_snapshots_over_healthy_live_partitions() {
    let tmp = TempDir::new().expect("tempdir");
    let sec = 512u32;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let resolver = cross_disk_resolver();
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));

    // Build GPT disk with one healthy online NTFS partition at LBA 64, length 100 sectors.
    let make_healthy_gpt = |start_lba: u64, num_secs: u64, tr: Arc<Mutex<Vec<String>>>| {
        let mut vol = sample_clean_volume();
        vol.starting_offset = start_lba * u64::from(sec);
        vol.extent_length = num_secs * u64::from(sec);
        let cfg = MemoryDiskConfig {
            volumes: vec![vol],
            ..Default::default()
        };
        let mut dev = build_gpt_memory_disk(sec, 512, cfg).with_shared_trace(tr);
        // Write exact partition entry [start_lba, start_lba + num_secs - 1] and NTFS VBR.
        {
            let raw = dev.raw_bytes_mut();
            let ent = 2 * sec as usize;
            let last_lba = start_lba + num_secs - 1;
            raw[ent + 32..ent + 40].copy_from_slice(&start_lba.to_le_bytes());
            raw[ent + 40..ent + 48].copy_from_slice(&last_lba.to_le_bytes());
            // Recompute GPT entry array CRC and header CRCs.
            let arr_len = 128 * 128;
            let arr_crc = diskops_proto::crc32_ieee(&raw[ent..ent + arr_len]);
            let bak_hdr_lba = 511usize;
            let bak_arr_off = (bak_hdr_lba - arr_len / sec as usize) * sec as usize;
            let copy = raw[ent..ent + arr_len].to_vec();
            raw[bak_arr_off..bak_arr_off + arr_len].copy_from_slice(&copy);
            for hdr_off in [sec as usize, bak_hdr_lba * sec as usize] {
                raw[hdr_off + 88..hdr_off + 92].copy_from_slice(&arr_crc.to_le_bytes());
                raw[hdr_off + 16..hdr_off + 20].fill(0);
                let hc = diskops_proto::crc32_ieee(&raw[hdr_off..hdr_off + 92]);
                raw[hdr_off + 16..hdr_off + 20].copy_from_slice(&hc.to_le_bytes());
            }
            let vo = (start_lba as usize) * sec as usize;
            raw[vo + 3..vo + 11].copy_from_slice(b"NTFS    ");
            raw[vo + 11..vo + 13].copy_from_slice(&(sec as u16).to_le_bytes());
            raw[vo + 0x28..vo + 0x30].copy_from_slice(&(num_secs - 1).to_le_bytes());
            raw[vo + 510..vo + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        dev
    };

    // 1. Capture pre-grow snapshot (100 sectors) -> simulate grown live partition (150 sectors).
    let pre_grow_bak = tmp.path().join("pre_grow.rslim-diskbak");
    let mut dev_pre = make_healthy_gpt(64, 100, Arc::clone(&trace));
    let snap_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_pre_grow".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_pre.compute_live_inspection().fingerprint,
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(pre_grow_bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let snap_sha = execute_plan(&snap_plan, &mut dev_pre, &mut locker, &resolver)
        .snapshot_sha256
        .expect("snap sha");

    let trace_grow = Arc::new(Mutex::new(Vec::new()));
    let mut dev_grown = make_healthy_gpt(64, 150, Arc::clone(&trace_grow));
    let restore_grow = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_over_grown".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_grown.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(pre_grow_bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(snap_sha.clone()),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_grow = execute_plan(
        &restore_grow,
        &mut dev_grown,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_grow)),
        &resolver,
    );
    assert!(!rcpt_grow.ok);
    assert_eq!(
        rcpt_grow.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_TRUNCATION_BLOCKED")
    );
    assert_eq!(
        trace_grow
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0,
        "must perform zero physical writes when blocking truncation restore"
    );

    // 2. Simulate right-shifted live partition (offset LBA 128 instead of LBA 64).
    let trace_shift = Arc::new(Mutex::new(Vec::new()));
    let mut dev_shifted = make_healthy_gpt(128, 100, Arc::clone(&trace_shift));
    let restore_shift = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore_over_shifted".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev_shifted.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(pre_grow_bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_shift = execute_plan(
        &restore_shift,
        &mut dev_shifted,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_shift)),
        &resolver,
    );
    assert!(!rcpt_shift.ok);
    assert_eq!(
        rcpt_shift.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_SHIFT_CONFLICT_BLOCKED")
    );
    assert!(rcpt_shift.message.contains(".rslim-shiftjournal"));
    assert_eq!(
        trace_shift
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0,
        "must perform zero physical writes when blocking shifted restore"
    );
}

#[test]
fn p1_03_system_disk_elevated_dry_run_respects_rollback_scope() {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();

    let cfg = MemoryDiskConfig {
        is_system_or_boot_disk: true,
        volumes: vec![sample_clean_volume()],
        ..Default::default()
    };
    let mut dev = build_gpt_memory_disk(512, 256, cfg).with_shared_trace(Arc::clone(&trace));
    let fp = dev.compute_live_inspection().fingerprint;

    for (op_id, scope) in [
        ("sys_dry_resize", RollbackScope::OnlinePartitionResize),
        ("sys_dry_shift", RollbackScope::NonSystemPartitionShift),
    ] {
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: op_id.to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::VerifyPlanDryRun,
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: scope,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan(&plan, &mut dev, &mut locker, &resolver);
        assert!(
            rcpt.ok,
            "system disk dry run ({scope:?}) must not be blocked: {} ({:?})",
            rcpt.message, rcpt.error_code
        );
    }

    // WholeDiskTableChange (MBR<->GPT / restore) dry run MUST remain blocked on system disk.
    let whole_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "sys_dry_whole".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_whole = execute_plan(&whole_plan, &mut dev, &mut locker, &resolver);
    assert!(!rcpt_whole.ok);
    assert_eq!(
        rcpt_whole.error_code.as_deref(),
        Some("SYSTEM_OR_BOOT_DISK_BLOCKED")
    );
    assert_eq!(
        trace
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0
    );
}

#[test]
fn p1_08_auto_snapshot_aborts_on_corrupt_gpt_or_ebr_while_manual_rescue_succeeds() {
    use diskops_helper::snapshot_ops::capture_metadata_snapshot;
    use diskops_helper::block_device::BlockDevice;

    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("rescue.rslim-diskbak").to_string_lossy().into_owned();

    // 1. Corrupt primary GPT header CRC.
    let mut gpt_dev = build_gpt_memory_disk(
        512,
        256,
        MemoryDiskConfig {
            volumes: vec![sample_clean_volume()],
            ..Default::default()
        },
    );
    // Capture live GPT inspection first (simulates kernel reporting GPT while on-disk LBA 1 is corrupt).
    let gpt_live = gpt_dev.query_live_inspection().expect("inspect gpt");
    assert_eq!(gpt_live.fingerprint.partition_style, PartitionStyle::Gpt);
    gpt_dev.raw_bytes_mut()[512 + 16] ^= 0xFF; // corrupt LBA 1 HeaderCRC32

    let auto_gpt_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "auto_corrupt_gpt".to_string(),
        target_disk_number: 7,
        expected_fingerprint: gpt_live.fingerprint.clone(),
        operation: DiskOpKind::ConvertGptToMbr { backup_path: bak.clone() },
        backup_path: Some(bak.clone()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("seal auto gpt");
    assert!(
        capture_metadata_snapshot(&auto_gpt_plan, &mut gpt_dev, &gpt_live).is_err(),
        "strict auto-snapshot must reject corrupt primary GPT"
    );

    let manual_gpt_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "manual_corrupt_gpt".to_string(),
        target_disk_number: 7,
        expected_fingerprint: gpt_live.fingerprint.clone(),
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak.clone()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("seal manual gpt");
    assert!(
        capture_metadata_snapshot(&manual_gpt_plan, &mut gpt_dev, &gpt_live).is_ok(),
        "read-only rescue snapshot must still capture damaged GPT best-effort"
    );

    // 2. Corrupt MBR EBR chain signature at LBA 700.
    let mut mbr_dev = build_mbr_ebr_memory_disk(MemoryDiskConfig {
        volumes: vec![sample_clean_volume()],
        ..Default::default()
    });
    mbr_dev.raw_bytes_mut()[700 * 512 + 510] = 0x00;
    let mbr_live = mbr_dev.query_live_inspection().expect("inspect mbr");

    let auto_mbr_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "auto_corrupt_ebr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: mbr_live.fingerprint.clone(),
        operation: DiskOpKind::ConvertMbrToGpt { backup_path: bak.clone() },
        backup_path: Some(bak.clone()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("seal auto mbr");
    assert!(
        capture_metadata_snapshot(&auto_mbr_plan, &mut mbr_dev, &mbr_live).is_err(),
        "strict auto-snapshot must reject broken MBR EBR chain"
    );

    let manual_mbr_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "manual_corrupt_ebr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: mbr_live.fingerprint.clone(),
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(bak),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("seal manual mbr");
    assert!(
        capture_metadata_snapshot(&manual_mbr_plan, &mut mbr_dev, &mbr_live).is_ok(),
        "read-only rescue snapshot must still capture damaged MBR EBR best-effort"
    );
}

fn build_empty_gpt_memory_disk(
    sector_size: u32,
    total_sectors: usize,
    mut config: MemoryDiskConfig,
) -> MemoryBlockDevice {
    config.logical_sector_size = sector_size;
    let sec = sector_size as usize;
    let disk_bytes = total_sectors * sec;
    let mut dev = MemoryBlockDevice::new(disk_bytes, config).expect("create empty gpt disk");

    // 1. Protective MBR at LBA 0 (single 0xEE entry, slots 1..4 zeroed).
    {
        let raw = dev.raw_bytes_mut();
        raw[446 + 4] = 0xEE;
        raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&((total_sectors - 1) as u32).to_le_bytes());
        raw[510] = 0x55;
        raw[511] = 0xAA;
    }

    // 2. All-zero 128-entry GPT partition array with valid CRC-32.
    let entry_array_bytes = 128 * 128;
    let entry_array_sectors = entry_array_bytes / sec;
    let entries = vec![0u8; entry_array_bytes];
    let entries_crc = crc32_ieee(&entries);

    let first_lba: u64 = 64;
    let last_lba: u64 = (total_sectors as u64) - (entry_array_sectors as u64) - 10;
    let primary_entries_lba: u64 = 2;
    let backup_hdr_lba: u64 = (total_sectors - 1) as u64;
    let backup_entries_lba: u64 = backup_hdr_lba - (entry_array_sectors as u64);

    let make_gpt_header = |my_lba: u64, alt_lba: u64, part_entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; sec];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_lba.to_le_bytes());
        h[48..56].copy_from_slice(&last_lba.to_le_bytes());
        h[56..72].copy_from_slice(&[
            0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ]);
        h[72..80].copy_from_slice(&part_entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&h[..92]);
        h[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        h
    };

    let pri_hdr = make_gpt_header(1, backup_hdr_lba, primary_entries_lba);
    let bak_hdr = make_gpt_header(backup_hdr_lba, 1, backup_entries_lba);
    {
        let raw = dev.raw_bytes_mut();
        raw[sec..sec * 2].copy_from_slice(&pri_hdr);
        let pe_off = (primary_entries_lba as usize) * sec;
        raw[pe_off..pe_off + entries.len()].copy_from_slice(&entries);
        let be_off = (backup_entries_lba as usize) * sec;
        raw[be_off..be_off + entries.len()].copy_from_slice(&entries);
        let bh_off = (backup_hdr_lba as usize) * sec;
        raw[bh_off..bh_off + sec].copy_from_slice(&bak_hdr);
    }

    dev
}

fn build_empty_mbr_memory_disk(total_sectors: usize, mut config: MemoryDiskConfig) -> MemoryBlockDevice {
    config.logical_sector_size = 512;
    let mut dev = MemoryBlockDevice::new(total_sectors * 512, config).expect("create empty mbr disk");
    let raw = dev.raw_bytes_mut();
    raw[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    raw[510] = 0x55;
    raw[511] = 0xAA;
    dev
}

#[test]
fn clean_empty_gpt_and_mbr_disks_allow_not_encrypted_when_wmi_unavailable_while_dirty_or_raw_fail_closed() {
    let mut locker = MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new())));
    let resolver = cross_disk_resolver();
    let wmi_off = || MemoryDiskConfig {
        wmi_available: false,
        wmi_query_hr: Some("0x80041003".to_string()),
        wmi_error: Some("WMI disabled on minimal OS".to_string()),
        volumes: Vec::new(),
        ..Default::default()
    };

    // 1. Clean 0-partition 0-volume GPT disk + wmi_available = false -> NotEncrypted + warning.
    let mut empty_gpt = build_empty_gpt_memory_disk(512, 256, wmi_off());
    let gpt_live = empty_gpt.compute_live_inspection();
    assert!(gpt_live.partitions.is_empty());
    assert!(gpt_live.volumes.is_empty());
    assert_eq!(gpt_live.gpt_first_usable_lba, Some(64));
    let gpt_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "empty_gpt_wmi_off".to_string(),
        target_disk_number: 7,
        expected_fingerprint: gpt_live.fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let gpt_rcpt = execute_plan(&gpt_plan, &mut empty_gpt, &mut locker, &resolver);
    assert!(gpt_rcpt.ok, "clean empty GPT must pass: {}", gpt_rcpt.message);
    assert_eq!(gpt_rcpt.bitlocker_status, HelperBitLockerStatus::NotEncrypted);
    assert!(!gpt_rcpt.warnings.is_empty());
    assert!(gpt_rcpt
        .diagnostics
        .expect("diagnostics")
        .bitlocker
        .zero_volume_layer1_fallback_used);

    // 2. Clean 0-partition 0-volume MBR disk + wmi_available = false -> NotEncrypted + warning.
    let mut empty_mbr = build_empty_mbr_memory_disk(256, wmi_off());
    let mbr_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "empty_mbr_wmi_off".to_string(),
        target_disk_number: 7,
        expected_fingerprint: empty_mbr.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let mbr_rcpt = execute_plan(&mbr_plan, &mut empty_mbr, &mut locker, &resolver);
    assert!(mbr_rcpt.ok, "clean empty MBR must pass: {}", mbr_rcpt.message);
    assert_eq!(mbr_rcpt.bitlocker_status, HelperBitLockerStatus::NotEncrypted);
    assert!(!mbr_rcpt.warnings.is_empty());

    // 3. Corrupted / RAW 0-volume disk + wmi_available = false -> MUST still fail-closed.
    let mut raw_disk = MemoryBlockDevice::new(256 * 512, wmi_off()).expect("raw disk");
    raw_disk.raw_bytes_mut()[0..8].copy_from_slice(b"\xEB\x52\x90NTFS ");
    let raw_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "raw_unknown_wmi_off".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_disk.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let raw_rcpt = execute_plan(&raw_plan, &mut raw_disk, &mut locker, &resolver);
    assert!(!raw_rcpt.ok);
    assert_eq!(
        raw_rcpt.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );

    // 4. 0-partition MBR with `-FVE-FS-` signature in LBA 0 + wmi_available = false -> MUST fail-closed.
    let mut fve_mbr = build_empty_mbr_memory_disk(256, wmi_off());
    fve_mbr.raw_bytes_mut()[3..11].copy_from_slice(b"-FVE-FS-");
    let fve_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "fve_mbr_wmi_off".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fve_mbr.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let fve_rcpt = execute_plan(&fve_plan, &mut fve_mbr, &mut locker, &resolver);
    assert!(!fve_rcpt.ok);
    assert_eq!(
        fve_rcpt.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );

    // 5. Empty GPT with corrupted partition array CRC + wmi_available = false -> MUST fail-closed.
    let mut bad_gpt = build_empty_gpt_memory_disk(512, 256, wmi_off());
    bad_gpt.raw_bytes_mut()[2 * 512] ^= 0xFF;
    let bad_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "bad_crc_gpt_wmi_off".to_string(),
        target_disk_number: 7,
        expected_fingerprint: bad_gpt.compute_live_inspection().fingerprint,
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let bad_rcpt = execute_plan(&bad_plan, &mut bad_gpt, &mut locker, &resolver);
    assert!(!bad_rcpt.ok);
    assert_eq!(
        bad_rcpt.error_code.as_deref(),
        Some("BITLOCKER_UNKNOWN_FAIL_CLOSED")
    );
}

#[test]
fn c0_canonicalize_lock_disk_numbers_sorts_and_deduplicates() {
    use diskops_helper::canonicalize_lock_disk_numbers;

    assert_eq!(canonicalize_lock_disk_numbers(&[]), Vec::<u32>::new());
    assert_eq!(canonicalize_lock_disk_numbers(&[7]), vec![7]);
    assert_eq!(canonicalize_lock_disk_numbers(&[99, 98, 99]), vec![98, 99]);
    assert_eq!(
        canonicalize_lock_disk_numbers(&[5, 1, 3, 1, 5, 2, 0]),
        vec![0, 1, 2, 3, 5]
    );
    assert_eq!(canonicalize_lock_disk_numbers(&[2, 2, 2]), vec![2]);
}
