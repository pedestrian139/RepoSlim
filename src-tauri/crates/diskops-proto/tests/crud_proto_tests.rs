use diskops_proto::snapshot::{SnapshotBuildInput, SnapshotPartitionGeometry};
use diskops_proto::{
    build_and_encode_snapshot, check_delete_partition_snapshot_restore_eligibility,
    compute_raw_layout_sha256, decode_and_verify_snapshot, evaluate_rollback_policy,
    normalize_disk_serial, sha256_hex, validate_assignable_drive_letter,
    validate_new_partition_geometry, validate_volume_label, CompensationStatus, CrudOpResult,
    DiskFingerprint, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, DiskOpReceipt,
    HelperBitLockerStatus, NewPartitionGeometryInput, PartitionLocator, PartitionStyle,
    QuickFormatSpec, RollbackPathContext, RollbackPolicyDecision, RollbackPolicyError,
    RollbackScope, SegmentKind, SnapshotSourceOp, TargetFileSystem, MAX_FAT32_PARTITION_BYTES,
    MIN_FAT32_4KN_PARTITION_BYTES, MIN_FAT32_512B_PARTITION_BYTES, MIN_NTFS_EXFAT_PARTITION_BYTES,
    ONE_MIB, PLAN_VERSION,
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

#[test]
fn batch2_ops_predicates_rollback_scopes_and_crud_receipt_serde() {
    let raw = b"batch2-layout";
    let fp = DiskFingerprint::from_raw_layout(
        Some("SN-B2-001"),
        10 * GIB,
        PartitionStyle::Gpt,
        Some("11111111-2222-3333-4444-555555555555".to_string()),
        raw,
    );
    let target = PartitionLocator {
        partition_number: 2,
        expected_starting_offset: 128 * ONE_MIB,
        expected_partition_length: 2 * GIB,
    };

    let lbl_op = DiskOpKind::ChangeVolumeLabel {
        target,
        expected_filesystem: "FAT32".to_string(),
        new_label: "DATA_01".to_string(),
    };
    assert!(!lbl_op.is_disk_write());
    assert!(lbl_op.requires_cross_process_mutex());
    assert!(!lbl_op.opens_physical_disk_writable());
    assert!(!lbl_op.mutates_partition_table());
    assert!(!lbl_op.is_destructive_to_volume_data());
    assert!(!lbl_op.requires_backup_path());
    assert_eq!(lbl_op.embedded_backup_path(), None);

    let letter_op = DiskOpKind::ChangeDriveLetter {
        target,
        expected_old_drive_letter: Some("E:".to_string()),
        new_drive_letter: Some("F:".to_string()),
        user_session_occupied_letters: vec!["G:".to_string()],
    };
    assert!(!letter_op.is_disk_write());
    assert!(letter_op.requires_cross_process_mutex());
    assert!(!letter_op.opens_physical_disk_writable());
    assert!(!letter_op.mutates_partition_table());
    assert!(!letter_op.is_destructive_to_volume_data());
    assert!(!letter_op.requires_backup_path());

    let hide_op = DiskOpKind::SetPartitionHidden {
        target,
        hidden: true,
        assign_drive_letter_on_unhide: None,
        user_session_occupied_letters: Vec::new(),
        backup_path: r"Z:\bak\hide.rslim-diskbak".to_string(),
    };
    assert!(hide_op.is_disk_write());
    assert!(hide_op.requires_cross_process_mutex());
    assert!(hide_op.opens_physical_disk_writable());
    assert!(hide_op.mutates_partition_table());
    assert!(!hide_op.is_destructive_to_volume_data());
    assert!(hide_op.requires_backup_path());
    assert_eq!(
        hide_op.embedded_backup_path(),
        Some(r"Z:\bak\hide.rslim-diskbak")
    );

    // Table-mutating ops MUST be forbidden from downgrading to NoSnapshotRequired.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "hide-bad-scope".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: hide_op.clone(),
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_err());

    // Valid seals for all 3 ops.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "lbl-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: lbl_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_ok());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "ltr-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: letter_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_ok());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "hide-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: hide_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .is_ok());

    // RollbackScope::SinglePartitionTableChange & NoSnapshotRequired rules.
    let cross_ctx = RollbackPathContext {
        target_disk_number: 2,
        backup_disk_numbers: vec![0],
        backup_path_has_reparse_or_symlink: false,
        backup_is_on_online_system_volume: true,
        backup_volume_affected_by_op: false,
        backup_is_remote_or_unc: false,
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::SinglePartitionTableChange, &cross_ctx),
        Ok(RollbackPolicyDecision::CrossDiskBackup)
    );
    let same_other_ctx = RollbackPathContext {
        backup_disk_numbers: vec![2],
        backup_is_on_online_system_volume: false,
        ..cross_ctx.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::SinglePartitionTableChange, &same_other_ctx),
        Ok(RollbackPolicyDecision::SameDiskOnlineOtherVolume)
    );
    let same_target_ctx = RollbackPathContext {
        backup_volume_affected_by_op: true,
        ..same_other_ctx.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::SinglePartitionTableChange, &same_target_ctx),
        Err(RollbackPolicyError::BackupVolumeAffectedByOperation)
    );
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::NoSnapshotRequired, &cross_ctx),
        Err(RollbackPolicyError::NoSnapshotScopeForbiddenForSnapshot)
    );

    // SnapshotSourceOp::SetPartitionHidden serde round-trip.
    let src_json = serde_json::to_string(&SnapshotSourceOp::SetPartitionHidden).unwrap();
    assert_eq!(src_json, "\"set_partition_hidden\"");
    assert_eq!(
        serde_json::from_str::<SnapshotSourceOp>(&src_json).unwrap(),
        SnapshotSourceOp::SetPartitionHidden
    );

    // DiskOpReceipt.crud_result backward-compat + round-trip.
    let receipt = DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: "b2-rcpt".to_string(),
        plan_sha256: "a".repeat(64),
        ok: false,
        stage: "drive_letter".to_string(),
        error_code: Some("SET_MOUNT_POINT_FAILED".to_string()),
        message: "bind failed".to_string(),
        warnings: Vec::new(),
        bitlocker_status: HelperBitLockerStatus::EncryptedOrUnlocked,
        snapshot_sha256: None,
        snapshot_matches_live_layout: Some(true),
        restored_segment_count: None,
        verified_virtual_disk: Some(true),
        diagnostics: None,
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: Some(CrudOpResult {
            operation_tag: "change_drive_letter".to_string(),
            affected_partition: Some(target),
            volume_guid: Some(r"\\?\Volume{00000000-0000-0000-0000-000000000001}\".to_string()),
            effective_drive_letter: Some("E:".to_string()),
            applied_label: None,
            hidden_state: None,
            formatted_filesystem: Some("NTFS".to_string()),
            format_backend_used: None,
            partial_state: None,
            compensation: CompensationStatus::Succeeded,
            compensation_detail: Some("rebound E:".to_string()),
        }),
        rebuild_result: None,
        clone_result: None,
    };
    let json = serde_json::to_string(&receipt).unwrap();
    let decoded: DiskOpReceipt = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, receipt);
}

#[test]
fn batch3a_heavy_crud_predicates_validation_and_delete_restore_eligibility() {
    let fp = DiskFingerprint::from_raw_layout(
        Some("SN-B3A-001"),
        2 * GIB,
        PartitionStyle::Gpt,
        Some("11111111-2222-3333-4444-555555555555".to_string()),
        b"batch3a-layout",
    );
    let target = PartitionLocator {
        partition_number: 2,
        expected_starting_offset: 64 * ONE_MIB,
        expected_partition_length: 128 * ONE_MIB,
    };

    let create_op = DiskOpKind::CreatePartition {
        starting_offset: 256 * ONE_MIB,
        partition_length: 128 * ONE_MIB,
        format: Some(QuickFormatSpec {
            filesystem: TargetFileSystem::Ntfs,
            volume_label: "新建数据盘".to_string(),
            allocation_unit_size: Some(4096),
        }),
        drive_letter: Some("F:".to_string()),
        user_session_occupied_letters: vec!["G:".to_string()],
        backup_path: r"Z:\bak\create.rslim-diskbak".to_string(),
    };
    assert!(create_op.is_disk_write());
    assert!(create_op.requires_cross_process_mutex());
    assert!(create_op.opens_physical_disk_writable());
    assert!(create_op.mutates_partition_table());
    assert!(!create_op.is_destructive_to_volume_data());
    assert!(create_op.requires_backup_path());
    assert_eq!(
        create_op.embedded_backup_path(),
        Some(r"Z:\bak\create.rslim-diskbak")
    );

    let format_op = DiskOpKind::FormatPartition {
        target,
        format: QuickFormatSpec {
            filesystem: TargetFileSystem::ExFat,
            volume_label: "测试卷标".to_string(),
            allocation_unit_size: None,
        },
    };
    assert!(format_op.is_disk_write());
    assert!(format_op.requires_cross_process_mutex());
    assert!(!format_op.opens_physical_disk_writable());
    assert!(!format_op.mutates_partition_table());
    assert!(format_op.is_destructive_to_volume_data());
    assert!(!format_op.requires_backup_path());
    assert_eq!(format_op.embedded_backup_path(), None);

    let delete_op = DiskOpKind::DeletePartition {
        target,
        backup_path: r"Z:\bak\delete.rslim-diskbak".to_string(),
    };
    assert!(delete_op.is_disk_write());
    assert!(delete_op.requires_cross_process_mutex());
    assert!(delete_op.opens_physical_disk_writable());
    assert!(delete_op.mutates_partition_table());
    assert!(delete_op.is_destructive_to_volume_data());
    assert!(delete_op.requires_backup_path());
    assert_eq!(
        delete_op.embedded_backup_path(),
        Some(r"Z:\bak\delete.rslim-diskbak")
    );

    // Valid seals.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-create-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: create_op.clone(),
        backup_path: Some(r"Z:\bak\create.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .is_ok());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-format-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: format_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_ok());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-delete-ok".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: delete_op.clone(),
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .is_ok());

    // Reject unaligned CreatePartition, occupied letter, bad AUS, bad FAT32 label, bad scope.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-unaligned".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::CreatePartition {
            starting_offset: 256 * ONE_MIB + 512,
            partition_length: 64 * ONE_MIB,
            format: None,
            drive_letter: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: r"Z:\bak\c.rslim-diskbak".to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-bad-scope".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: delete_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_err());
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "b3a-bad-label".to_string(),
        target_disk_number: 2,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::FormatPartition {
            target,
            format: QuickFormatSpec {
                filesystem: TargetFileSystem::Fat32,
                volume_label: "中文".to_string(),
                allocation_unit_size: None,
            },
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .is_err());

    // SnapshotSourceOp serde round-trip.
    for (op, expected) in [
        (SnapshotSourceOp::CreatePartition, "\"create_partition\""),
        (SnapshotSourceOp::DeletePartition, "\"delete_partition\""),
    ] {
        let s = serde_json::to_string(&op).unwrap();
        assert_eq!(s, expected);
        assert_eq!(serde_json::from_str::<SnapshotSourceOp>(&s).unwrap(), op);
    }

    // DeletePartition snapshot eligibility matrix.
    let (encoded, _) = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "del-snap".to_string(),
        target_disk_number: 2,
        disk_length_bytes: 2 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        partition_style: PartitionStyle::Gpt,
        fingerprint: fp,
        is_virtual_disk: true,
        partition_offsets: vec![ONE_MIB, 64 * ONE_MIB],
        source_operation: Some(SnapshotSourceOp::DeletePartition),
        partition_geometries: vec![
            SnapshotPartitionGeometry {
                partition_number: 1,
                starting_offset: ONE_MIB,
                partition_length: 32 * ONE_MIB,
            },
            SnapshotPartitionGeometry {
                partition_number: 2,
                starting_offset: 64 * ONE_MIB,
                partition_length: 128 * ONE_MIB,
            },
        ],
        expected_post_op_partitions: None,
        raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
    })
    .unwrap();
    let snap = decode_and_verify_snapshot(&encoded).unwrap();
    assert!(check_delete_partition_snapshot_restore_eligibility(
        &snap,
        &[(ONE_MIB, 32 * ONE_MIB)],
        false,
    )
    .is_ok());
    assert!(check_delete_partition_snapshot_restore_eligibility(
        &snap,
        &[(ONE_MIB, 32 * ONE_MIB), (64 * ONE_MIB, 64 * ONE_MIB)],
        false,
    )
    .is_err());
    assert!(check_delete_partition_snapshot_restore_eligibility(
        &snap,
        &[(ONE_MIB, 32 * ONE_MIB), (64 * ONE_MIB, 128 * ONE_MIB)],
        false,
    )
    .is_err());
}
