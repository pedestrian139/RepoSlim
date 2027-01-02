use diskops_proto::{
    CloneDiskSpec, CloneMode, CloneOpResult, ClonePartitionPlan, ClonePartitionStrategy,
    DiskFingerprint, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, DiskOpReceipt,
    HelperBitLockerStatus, PartitionStyle, PlanValidationError, RollbackScope,
    VssCleanupJournalRecord, ONE_MIB, PLAN_VERSION, VSS_CLEANUP_JOURNAL_VERSION,
};

const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sample_fp(style: PartitionStyle, disk_len: u64, disk_id: &str) -> DiskFingerprint {
    DiskFingerprint {
        disk_length_bytes: disk_len,
        partition_style: style,
        disk_id: Some(disk_id.to_string()),
        serial_number: Some("SN-CLONE-TEST".to_string()),
        raw_layout_sha256: VALID_SHA.to_string(),
    }
}

fn sample_gpt_os_spec() -> CloneDiskSpec {
    CloneDiskSpec {
        source_disk_number: 1,
        source_expected_fingerprint: sample_fp(
            PartitionStyle::Gpt,
            128 * ONE_MIB,
            "11111111-2222-4333-8444-555555555555",
        ),
        mode: CloneMode::OsMigration,
        target_style: PartitionStyle::Gpt,
        partitions: vec![
            ClonePartitionPlan {
                source_partition_number: 1,
                source_offset: ONE_MIB,
                source_length: 32 * ONE_MIB,
                target_offset: ONE_MIB,
                target_length: 32 * ONE_MIB,
                strategy: ClonePartitionStrategy::RebuildFreshEsp,
                filesystem_hint: Some("FAT32".to_string()),
                gpt_type_guid: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_string()),
                gpt_attributes: Some(0x8000_0000_0000_0001),
                gpt_name: Some("EFI system partition".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 2,
                source_offset: 33 * ONE_MIB,
                source_length: 16 * ONE_MIB,
                target_offset: 33 * ONE_MIB,
                target_length: 16 * ONE_MIB,
                strategy: ClonePartitionStrategy::ReserveZeroedMsr,
                filesystem_hint: None,
                gpt_type_guid: Some("e3c9e316-0b5c-4db8-817d-f92df00215ae".to_string()),
                gpt_attributes: Some(0x8000_0000_0000_0000),
                gpt_name: Some("Microsoft reserved partition".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: false,
            },
            ClonePartitionPlan {
                source_partition_number: 3,
                source_offset: 49 * ONE_MIB,
                source_length: 64 * ONE_MIB,
                target_offset: 49 * ONE_MIB,
                target_length: 64 * ONE_MIB,
                strategy: ClonePartitionStrategy::NtfsBitmapVss,
                filesystem_hint: Some("NTFS".to_string()),
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("Basic data partition".to_string()),
                mbr_type: None,
                mbr_bootable: false,
                grow_to_fill_tail: true,
            },
        ],
        preserve_mbr_bootstrap: false,
        disable_target_hiberboot: true,
        reset_target_winre_xml: true,
    }
}

fn seal_clone_plan(spec: CloneDiskSpec, target_disk: u32, target_len: u64) -> Result<DiskOpPlan, PlanValidationError> {
    DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "clone-proto-op-01".to_string(),
        target_disk_number: target_disk,
        expected_fingerprint: sample_fp(
            spec.target_style,
            target_len,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        ),
        operation: DiskOpKind::CloneDisk(spec),
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
}

#[test]
fn clone_disk_predicates_and_valid_plan_seal() {
    let spec = sample_gpt_os_spec();
    let op = DiskOpKind::CloneDisk(spec.clone());
    assert!(op.is_disk_write());
    assert!(op.requires_cross_process_mutex());
    assert!(op.opens_physical_disk_writable());
    assert!(op.mutates_partition_table());
    assert!(op.is_destructive_to_volume_data());
    assert!(op.is_clone_disk());
    assert!(!op.requires_backup_path());
    assert!(!op.is_lightweight_volume_property_op());

    let plan = seal_clone_plan(spec, 2, 128 * ONE_MIB).expect("valid GPT OsMigration plan seals");
    plan.verify_integrity().expect("sealed plan verifies cleanly");
}

#[test]
fn clone_disk_spec_and_vss_journal_serde_roundtrip_with_lossless_64bit_gpt_attributes() {
    let spec = sample_gpt_os_spec();
    let json = serde_json::to_string(&spec).expect("serialize CloneDiskSpec");
    // 64-bit gpt_attributes (bit 63 + bit 0) must serialize as lossless 16-digit hex string.
    assert!(
        json.contains("\"gptAttributes\":\"0x8000000000000001\""),
        "expected lossless hex gptAttributes in JSON: {json}"
    );
    let decoded: CloneDiskSpec = serde_json::from_str(&json).expect("deserialize CloneDiskSpec");
    assert_eq!(decoded, spec);
    assert_eq!(decoded.partitions[0].gpt_attributes, Some(0x8000_0000_0000_0001));

    let journal = VssCleanupJournalRecord {
        version: VSS_CLEANUP_JOURNAL_VERSION,
        op_id: "clone-journal-42".to_string(),
        created_at_unix_ms: 1_770_000_000_123,
        shadow_ids: vec!["{11111111-1111-1111-1111-111111111111}".to_string()],
        volume_paths: vec![r"\\?\Volume{22222222-2222-2222-2222-222222222222}\".to_string()],
    };
    let j_json = serde_json::to_string(&journal).expect("serialize VssCleanupJournalRecord");
    let j_dec: VssCleanupJournalRecord =
        serde_json::from_str(&j_json).expect("deserialize VssCleanupJournalRecord");
    assert_eq!(j_dec, journal);

    let receipt = DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: "clone-journal-42".to_string(),
        plan_sha256: VALID_SHA.to_string(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: "ok".to_string(),
        warnings: Vec::new(),
        bitlocker_status: HelperBitLockerStatus::NotEncrypted,
        snapshot_sha256: None,
        snapshot_matches_live_layout: None,
        restored_segment_count: None,
        verified_virtual_disk: Some(true),
        diagnostics: None,
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: Some(CloneOpResult {
            source_disk_number: 1,
            target_disk_number: 2,
            bytes_copied: 12_345_678,
            bytes_skipped_by_bitmap: 87_654_321,
            partitions_cloned: 3,
            tail_grown_bytes: 16 * ONE_MIB,
            new_disk_guid_or_signature: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string(),
            os_repair_applied: true,
            winre_reset_required_reenable: true,
            vss_shadows_cleaned: 1,
            cancelled_cleanly: false,
        }),
    };
    let r_json = serde_json::to_string(&receipt).expect("serialize DiskOpReceipt");
    let r_dec: DiskOpReceipt = serde_json::from_str(&r_json).expect("deserialize DiskOpReceipt");
    assert_eq!(r_dec, receipt);
}

#[test]
fn clone_disk_validate_fields_rejects_invalid_configurations() {
    // 1. Source == Target
    let spec = sample_gpt_os_spec();
    assert!(matches!(
        seal_clone_plan(spec, 1, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 2. Empty partitions
    let mut empty = sample_gpt_os_spec();
    empty.partitions.clear();
    assert!(matches!(
        seal_clone_plan(empty, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 3. Non-1-MiB aligned target offset
    let mut misaligned = sample_gpt_os_spec();
    misaligned.partitions[0].target_offset = ONE_MIB + 512;
    assert!(matches!(
        seal_clone_plan(misaligned, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 4. Overlapping target intervals
    let mut overlap = sample_gpt_os_spec();
    overlap.partitions[1].target_offset = 16 * ONE_MIB;
    assert!(matches!(
        seal_clone_plan(overlap, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 5. Two grow_to_fill_tail flags
    let mut two_grow = sample_gpt_os_spec();
    two_grow.partitions[0].grow_to_fill_tail = true;
    assert!(matches!(
        seal_clone_plan(two_grow, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 6. grow_to_fill_tail not on the last partition
    let mut non_last_grow = sample_gpt_os_spec();
    non_last_grow.partitions[2].grow_to_fill_tail = false;
    non_last_grow.partitions.push(ClonePartitionPlan {
        source_partition_number: 4,
        source_offset: 113 * ONE_MIB,
        source_length: 8 * ONE_MIB,
        target_offset: 113 * ONE_MIB,
        target_length: 8 * ONE_MIB,
        strategy: ClonePartitionStrategy::FullPartitionSequential,
        filesystem_hint: Some("exFAT".to_string()),
        gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
        gpt_attributes: Some(0),
        gpt_name: Some("Data".to_string()),
        mbr_type: None,
        mbr_bootable: false,
        grow_to_fill_tail: false,
    });
    non_last_grow.partitions[2].grow_to_fill_tail = true;
    assert!(matches!(
        seal_clone_plan(non_last_grow, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 7. OsMigration on GPT missing RebuildFreshEsp
    let mut no_esp = sample_gpt_os_spec();
    no_esp.partitions.remove(0);
    assert!(matches!(
        seal_clone_plan(no_esp, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 8. Cross-firmware MBR <-> GPT mismatch
    let mut cross_fw = sample_gpt_os_spec();
    cross_fw.source_expected_fingerprint.partition_style = PartitionStyle::Mbr;
    assert!(matches!(
        seal_clone_plan(cross_fw, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 9. Target style Raw forbidden
    let mut raw_style = sample_gpt_os_spec();
    raw_style.target_style = PartitionStyle::Raw;
    assert!(matches!(
        seal_clone_plan(raw_style, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // 10. Invalid source_expected_fingerprint
    let mut bad_fp = sample_gpt_os_spec();
    bad_fp.source_expected_fingerprint.raw_layout_sha256 = "not-a-sha".to_string();
    assert!(matches!(
        seal_clone_plan(bad_fp, 2, 128 * ONE_MIB),
        Err(PlanValidationError::InvalidFingerprint(_))
    ));
}
