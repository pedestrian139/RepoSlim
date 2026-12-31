use diskops_proto::{
    compute_raw_layout_sha256, normalize_disk_serial, sha256_hex, validate_assignable_drive_letter,
    validate_new_partition_geometry, validate_volume_label, DiskFingerprint, DiskOpKind,
    NewPartitionGeometryInput, PartitionLocator, PartitionStyle, TargetFileSystem,
    MAX_FAT32_PARTITION_BYTES, MIN_FAT32_4KN_PARTITION_BYTES, MIN_FAT32_512B_PARTITION_BYTES,
    MIN_NTFS_EXFAT_PARTITION_BYTES, ONE_MIB,
};

const GIB: u64 = 1024 * ONE_MIB;

#[test]
fn volume_label_validation_covers_utf16_surrogates_illegal_chars_and_fat32_uppercase() {
    // NTFS: <= 32 UTF-16 code units, no control chars.
    assert_eq!(validate_volume_label(TargetFileSystem::Ntfs, "").unwrap(), "");
    assert_eq!(
        validate_volume_label(TargetFileSystem::Ntfs, &"中".repeat(32)).unwrap(),
        "中".repeat(32)
    );
    assert!(validate_volume_label(TargetFileSystem::Ntfs, &"中".repeat(33)).is_err());
    // Emoji `😀` takes 2 UTF-16 code units (surrogate pair).
    assert!(validate_volume_label(TargetFileSystem::Ntfs, &"😀".repeat(16)).is_ok());
    assert!(validate_volume_label(TargetFileSystem::Ntfs, &format!("{}a", "😀".repeat(16))).is_err());
    assert!(validate_volume_label(TargetFileSystem::Ntfs, "bad\0label").is_err());
    assert!(validate_volume_label(TargetFileSystem::Ntfs, "bad\nlabel").is_err());
    assert!(validate_volume_label(TargetFileSystem::Ntfs, "bad\tlabel").is_err());

    // exFAT: <= 11 UTF-16 code units, forbidden chars & control chars.
    assert_eq!(
        validate_volume_label(TargetFileSystem::ExFat, "工作盘_01").unwrap(),
        "工作盘_01"
    );
    assert!(validate_volume_label(TargetFileSystem::ExFat, &format!("{}a", "😀".repeat(5))).is_ok());
    assert!(validate_volume_label(TargetFileSystem::ExFat, &"😀".repeat(6)).is_err());
    assert!(validate_volume_label(TargetFileSystem::ExFat, &"a".repeat(12)).is_err());
    for bad in ['*', '?', '/', '\\', '|', '<', '>', ':', '"'] {
        assert!(
            validate_volume_label(TargetFileSystem::ExFat, &format!("ok{bad}no")).is_err(),
            "exFAT must reject `{bad}`"
        );
    }
    assert!(validate_volume_label(TargetFileSystem::ExFat, "a\x07b").is_err());

    // FAT32: strict ASCII <= 11, auto-uppercase, extended forbidden char set.
    assert_eq!(
        validate_volume_label(TargetFileSystem::Fat32, "my_disk-01").unwrap(),
        "MY_DISK-01"
    );
    assert_eq!(
        validate_volume_label(TargetFileSystem::Fat32, "abcdefghijk").unwrap(),
        "ABCDEFGHIJK"
    );
    assert!(validate_volume_label(TargetFileSystem::Fat32, "abcdefghijkl").is_err());
    assert!(validate_volume_label(TargetFileSystem::Fat32, "中文").is_err());
    assert!(validate_volume_label(TargetFileSystem::Fat32, "disk😀").is_err());
    assert!(validate_volume_label(TargetFileSystem::Fat32, "café").is_err());
    for bad in ['*', '?', '/', '\\', '|', '.', ',', ';', ':', '+', '=', '[', ']', '<', '>', '"'] {
        assert!(
            validate_volume_label(TargetFileSystem::Fat32, &format!("A{bad}B")).is_err(),
            "FAT32 must reject `{bad}`"
        );
    }
    assert!(validate_volume_label(TargetFileSystem::Fat32, "A\x1FB").is_err());
}

#[test]
fn drive_letter_validation_blocks_abc_and_split_token_conflicts() {
    let user = vec!["E:\\".to_string(), "f".to_string()];
    let admin = vec![r"\\?\G:\".to_string(), "H:".to_string()];

    for reserved in ["A", "a:", "B:", "b:\\", "C", "C:", "c:\\"] {
        assert!(
            validate_assignable_drive_letter(reserved, &user, &admin).is_err(),
            "reserved letter {reserved} must be rejected"
        );
    }
    assert_eq!(
        validate_assignable_drive_letter("d", &user, &admin).unwrap(),
        "D:"
    );
    assert_eq!(
        validate_assignable_drive_letter("z:\\", &user, &admin).unwrap(),
        "Z:"
    );
    assert!(validate_assignable_drive_letter("e:", &user, &admin).is_err());
    assert!(validate_assignable_drive_letter("F", &user, &admin).is_err());
    assert!(validate_assignable_drive_letter("g:", &user, &admin).is_err());
    assert!(validate_assignable_drive_letter("h:\\", &user, &admin).is_err());
    assert!(validate_assignable_drive_letter("DD", &user, &admin).is_err());
    assert!(validate_assignable_drive_letter("D:\\sub", &user, &admin).is_err());
}

#[test]
fn new_partition_geometry_checks_alignment_fs_limits_gpt_and_mbr_bounds() {
    let base_gpt = |sec: u32, start: u64, len: u64, fs: Option<TargetFileSystem>| {
        let disk_len = 64 * GIB;
        NewPartitionGeometryInput {
            partition_style: PartitionStyle::Gpt,
            logical_sector_size: sec,
            disk_length_bytes: disk_len,
            starting_offset: start,
            partition_length: len,
            filesystem: fs,
            gpt_first_usable_lba: Some(34),
            gpt_last_usable_lba: Some((disk_len / u64::from(sec)) - 34),
            existing_mbr_slot_count: 0,
        }
    };

    // 1 MiB alignment enforcement.
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB + 512,
        MIN_NTFS_EXFAT_PARTITION_BYTES,
        Some(TargetFileSystem::Ntfs)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MIN_NTFS_EXFAT_PARTITION_BYTES + 4096,
        Some(TargetFileSystem::Ntfs)
    ))
    .is_err());

    // NTFS / exFAT >= 16 MiB.
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        15 * ONE_MIB,
        Some(TargetFileSystem::Ntfs)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MIN_NTFS_EXFAT_PARTITION_BYTES,
        Some(TargetFileSystem::Ntfs)
    ))
    .is_ok());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        15 * ONE_MIB,
        Some(TargetFileSystem::ExFat)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MIN_NTFS_EXFAT_PARTITION_BYTES,
        Some(TargetFileSystem::ExFat)
    ))
    .is_ok());

    // FAT32 512B: 32 MiB..=32 GiB.
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        31 * ONE_MIB,
        Some(TargetFileSystem::Fat32)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MIN_FAT32_512B_PARTITION_BYTES,
        Some(TargetFileSystem::Fat32)
    ))
    .is_ok());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MAX_FAT32_PARTITION_BYTES,
        Some(TargetFileSystem::Fat32)
    ))
    .is_ok());
    assert!(validate_new_partition_geometry(&base_gpt(
        512,
        ONE_MIB,
        MAX_FAT32_PARTITION_BYTES + ONE_MIB,
        Some(TargetFileSystem::Fat32)
    ))
    .is_err());

    // FAT32 4Kn: >= 260 MiB and <= 32 GiB.
    assert!(validate_new_partition_geometry(&base_gpt(
        4096,
        ONE_MIB,
        MIN_FAT32_512B_PARTITION_BYTES,
        Some(TargetFileSystem::Fat32)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        4096,
        ONE_MIB,
        259 * ONE_MIB,
        Some(TargetFileSystem::Fat32)
    ))
    .is_err());
    assert!(validate_new_partition_geometry(&base_gpt(
        4096,
        ONE_MIB,
        MIN_FAT32_4KN_PARTITION_BYTES,
        Some(TargetFileSystem::Fat32)
    ))
    .is_ok());
    assert!(validate_new_partition_geometry(&base_gpt(
        4096,
        ONE_MIB,
        MAX_FAT32_PARTITION_BYTES,
        Some(TargetFileSystem::Fat32)
    ))
    .is_ok());
    assert!(validate_new_partition_geometry(&base_gpt(
        4096,
        ONE_MIB,
        MAX_FAT32_PARTITION_BYTES + ONE_MIB,
        Some(TargetFileSystem::Fat32)
    ))
    .is_err());

    // GPT usable bounds.
    let mut missing_bounds = base_gpt(512, ONE_MIB, 32 * ONE_MIB, Some(TargetFileSystem::Ntfs));
    missing_bounds.gpt_first_usable_lba = None;
    assert!(validate_new_partition_geometry(&missing_bounds).is_err());

    let mut before_first = base_gpt(512, ONE_MIB, 32 * ONE_MIB, Some(TargetFileSystem::Ntfs));
    before_first.gpt_first_usable_lba = Some((ONE_MIB / 512) + 1);
    assert!(validate_new_partition_geometry(&before_first).is_err());

    let mut past_last = base_gpt(512, ONE_MIB, 32 * ONE_MIB, Some(TargetFileSystem::Ntfs));
    past_last.gpt_last_usable_lba = Some((ONE_MIB / 512) + 10);
    assert!(validate_new_partition_geometry(&past_last).is_err());

    // MBR bounds: 512B only, < 4 slots, <= u32::MAX LBAs.
    let mut mbr_ok = NewPartitionGeometryInput {
        partition_style: PartitionStyle::Mbr,
        logical_sector_size: 512,
        disk_length_bytes: 3 * 1024 * GIB,
        starting_offset: ONE_MIB,
        partition_length: 64 * ONE_MIB,
        filesystem: Some(TargetFileSystem::Ntfs),
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
        existing_mbr_slot_count: 3,
    };
    assert!(validate_new_partition_geometry(&mbr_ok).is_ok());

    mbr_ok.existing_mbr_slot_count = 4;
    assert!(validate_new_partition_geometry(&mbr_ok).is_err());

    mbr_ok.existing_mbr_slot_count = 0;
    mbr_ok.logical_sector_size = 4096;
    assert!(validate_new_partition_geometry(&mbr_ok).is_err());

    mbr_ok.logical_sector_size = 512;
    mbr_ok.starting_offset = (u64::from(u32::MAX) + 1) * 512;
    // Align offset up to 1 MiB past 2 TiB.
    mbr_ok.starting_offset = ((mbr_ok.starting_offset / ONE_MIB) + 1) * ONE_MIB;
    assert!(validate_new_partition_geometry(&mbr_ok).is_err());

    let mut raw_disk = mbr_ok;
    raw_disk.partition_style = PartitionStyle::Raw;
    raw_disk.starting_offset = ONE_MIB;
    assert!(validate_new_partition_geometry(&raw_disk).is_err());
}

#[test]
fn fingerprint_helpers_and_disk_op_kind_orthogonal_predicates() {
    assert_eq!(normalize_disk_serial(None), None);
    assert_eq!(normalize_disk_serial(Some("   \t  ")), None);
    assert_eq!(
        normalize_disk_serial(Some("  SN-VHD-001  ")),
        Some("SN-VHD-001".to_string())
    );

    let raw = b"synthetic-drive-layout-bytes";
    assert_eq!(compute_raw_layout_sha256(raw), sha256_hex(raw));

    let fp = DiskFingerprint::from_raw_layout(
        Some("  SN-VHD-001 "),
        4 * GIB,
        PartitionStyle::Gpt,
        Some("11223344-5566-7788-99aa-bbccddeeff00".to_string()),
        raw,
    );
    assert_eq!(fp.serial_number.as_deref(), Some("SN-VHD-001"));
    assert_eq!(fp.raw_layout_sha256, sha256_hex(raw));

    let read_only_ops = [
        DiskOpKind::VerifyPlanDryRun,
        DiskOpKind::CreateMetadataSnapshot,
        DiskOpKind::VerifyMetadataSnapshot,
    ];
    for op in read_only_ops {
        assert!(!op.is_disk_write());
        assert!(!op.requires_cross_process_mutex());
        assert!(!op.opens_physical_disk_writable());
        assert!(!op.mutates_partition_table());
        assert!(!op.is_destructive_to_volume_data());
    }

    let write_ops = [
        DiskOpKind::RestoreMetadataSnapshot,
        DiskOpKind::OnlineShrinkPartition {
            partition_number: 1,
            expected_starting_offset: ONE_MIB,
            expected_partition_length: GIB,
            target_partition_length: 512 * ONE_MIB,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: ONE_MIB,
            expected_partition_length: 512 * ONE_MIB,
            target_partition_length: GIB,
        },
        DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: ONE_MIB,
                expected_partition_length: GIB,
            },
            right_partition: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: GIB + ONE_MIB,
                expected_partition_length: GIB,
            },
            transfer_bytes: 256 * ONE_MIB,
            sandwiched_winre_partition: None,
            backup_path: r"E:\b.rslim-diskbak".to_string(),
            journal_path: r"E:\j.rslim-shiftjournal".to_string(),
            winre_journal_path: None,
        },
        DiskOpKind::ConvertMbrToGpt {
            backup_path: r"E:\b.rslim-diskbak".to_string(),
        },
        DiskOpKind::ConvertGptToMbr {
            backup_path: r"E:\b.rslim-diskbak".to_string(),
        },
    ];
    for op in write_ops {
        assert!(op.is_disk_write());
        assert!(op.requires_cross_process_mutex());
        assert!(op.opens_physical_disk_writable());
        assert!(op.mutates_partition_table());
        assert!(!op.is_destructive_to_volume_data());
    }
}
