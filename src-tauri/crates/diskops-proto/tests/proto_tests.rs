use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::thread;

use diskops_proto::ipc::{
    is_valid_diskops_pipe_name, is_valid_session_nonce, read_helper_pipe_message, read_ipc_frame,
    run_client_oneshot, run_client_streaming, run_helper_oneshot,
    run_helper_streaming_with_interval, write_helper_pipe_message, write_ipc_frame,
    DiskOpProgress, HelperPipeMessage, DISKOPS_IPC_MAGIC, DISKOPS_IPC_VERSION,
    FRAME_KIND_PLAN_EXEC, FRAME_KIND_PROGRESS, MAX_DISKOPS_FRAME_BYTES,
};
use diskops_proto::snapshot::SnapshotBuildInput;
use diskops_proto::{
    build_and_encode_snapshot, decode_and_verify_snapshot, evaluate_rollback_policy, sha256_bytes,
    verify_snapshot_fingerprint_exact, verify_snapshot_hardware_compat, DiskFingerprint, DiskOpKind,
    DiskOpPlan, DiskOpPlanDraft, DiskOpReceipt, HelperBitLockerStatus, IpcError, PartitionStyle,
    PlanValidationError, RollbackPathContext, RollbackPolicyDecision, RollbackPolicyError,
    RollbackScope, SegmentKind, SnapshotError, PLAN_VERSION,
};

fn sample_fingerprint() -> DiskFingerprint {
    DiskFingerprint {
        serial_number: Some("SN-VHDX-12345".to_string()),
        disk_length_bytes: 64 * 1024 * 1024,
        partition_style: PartitionStyle::Gpt,
        disk_id: Some("11223344-5566-7788-99aa-bbccddeeff00".to_string()),
        raw_layout_sha256: "a".repeat(64),
    }
}

fn sample_plan(op: DiskOpKind) -> DiskOpPlan {
    let backup_path = if op.requires_backup_path() {
        Some(r"D:\Backups\disk7.rslim-diskbak".to_string())
    } else {
        None
    };
    DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "op_stage2_test_01".to_string(),
        target_disk_number: 7,
        expected_fingerprint: sample_fingerprint(),
        operation: op,
        backup_path,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("valid draft must seal")
}

#[test]
fn plan_sha256_rejects_any_single_field_tampering() {
    let base = sample_plan(DiskOpKind::CreateMetadataSnapshot);
    base.verify_integrity().expect("sealed plan must verify");

    let mut t1 = base.clone();
    t1.target_disk_number = 0;
    assert_eq!(t1.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    let mut t2 = base.clone();
    t2.require_virtual_disk_only = false;
    assert_eq!(t2.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    let mut t3 = base.clone();
    t3.backup_path = Some(r"C:\evil.rslim-diskbak".to_string());
    assert_eq!(t3.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    let mut t4 = base.clone();
    t4.operation = DiskOpKind::RestoreMetadataSnapshot;
    assert_eq!(t4.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    let mut t5 = base.clone();
    t5.rollback_scope = RollbackScope::NonSystemPartitionShift;
    assert_eq!(t5.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    let mut t6 = base.clone();
    t6.expected_fingerprint.disk_length_bytes += 512;
    assert_eq!(t6.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    // Reject dry-run carrying backup_path or snapshot op missing `.rslim-diskbak` suffix.
    let bad_dry = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "dry_bad".to_string(),
        target_disk_number: 7,
        expected_fingerprint: sample_fingerprint(),
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: Some(r"D:\x.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    });
    assert!(matches!(bad_dry, Err(PlanValidationError::InvalidBackupPath(_))));

    let bad_ext = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "snap_bad".to_string(),
        target_disk_number: 7,
        expected_fingerprint: sample_fingerprint(),
        operation: DiskOpKind::CreateMetadataSnapshot,
        backup_path: Some(r"D:\x.bin".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    });
    assert!(matches!(bad_ext, Err(PlanValidationError::InvalidBackupPath(_))));

    // Reject relative backup paths (anti-UAC-CWD hijack) and `..` traversal segments.
    for bad_path in [
        "relative.rslim-diskbak",
        r"D:\Backups\..\evil\snap.rslim-diskbak",
        r"\\server\share\snap.rslim-diskbak",
    ] {
        let res = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "bad_path_check".to_string(),
            target_disk_number: 7,
            expected_fingerprint: sample_fingerprint(),
            operation: DiskOpKind::CreateMetadataSnapshot,
            backup_path: Some(bad_path.to_string()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        });
        assert!(
            matches!(res, Err(PlanValidationError::InvalidBackupPath(_))),
            "expected rejection for path {bad_path}"
        );
    }
}

#[test]
fn fingerprint_5_tuple_detects_every_single_field_drift() {
    let base = sample_fingerprint();
    base.verify_against(&base).expect("identical fingerprint matches");

    let mut f1 = base.clone();
    f1.serial_number = Some("DIFFERENT".to_string());
    assert_eq!(
        base.verify_against(&f1).unwrap_err().mismatched_fields,
        vec!["serial_number"]
    );

    let mut f2 = base.clone();
    f2.disk_length_bytes += 4096;
    assert_eq!(
        base.verify_against(&f2).unwrap_err().mismatched_fields,
        vec!["disk_length_bytes"]
    );

    let mut f3 = base.clone();
    f3.partition_style = PartitionStyle::Mbr;
    assert_eq!(
        base.verify_against(&f3).unwrap_err().mismatched_fields,
        vec!["partition_style"]
    );

    let mut f4 = base.clone();
    f4.disk_id = Some("00000000-0000-0000-0000-000000000000".to_string());
    assert_eq!(
        base.verify_against(&f4).unwrap_err().mismatched_fields,
        vec!["disk_id"]
    );

    let mut f5 = base.clone();
    f5.raw_layout_sha256 = "b".repeat(64);
    assert_eq!(
        base.verify_against(&f5).unwrap_err().mismatched_fields,
        vec!["raw_layout_sha256"]
    );
}

#[test]
fn snapshot_512e_and_4kn_roundtrip_truncation_bitflip_and_sector_mismatch() {
    for &sec in &[512u32, 4096u32] {
        let disk_len = u64::from(sec) * 2048;
        let mut fp = sample_fingerprint();
        fp.disk_length_bytes = disk_len;

        let lba0 = vec![0xA5u8; sec as usize];
        let lba1 = vec![0x5Au8; sec as usize];
        let (encoded, built) = build_and_encode_snapshot(SnapshotBuildInput {
            created_at_unix_ms: 1_700_000_000_000,
            op_id: format!("snap_{sec}"),
            target_disk_number: 7,
            disk_length_bytes: disk_len,
            logical_sector_size: sec,
            physical_sector_size: 4096,
            partition_style: PartitionStyle::Gpt,
            fingerprint: fp.clone(),
            is_virtual_disk: true,
            partition_offsets: vec![u64::from(sec) * 64],
            source_operation: None,
            partition_geometries: Vec::new(),
            expected_post_op_partitions: None,
            raw_segments: vec![
                (SegmentKind::MbrLba0, 0, lba0.clone()),
                (SegmentKind::GptPrimaryHeader, 1, lba1.clone()),
            ],
        })
        .expect("build snapshot");

        let decoded = decode_and_verify_snapshot(&encoded).expect("decode snapshot");
        assert_eq!(decoded.manifest.logical_sector_size, sec);
        assert_eq!(decoded.manifest.partition_offsets, vec![u64::from(sec) * 64]);
        assert_eq!(decoded.package_sha256, built.package_sha256);
        assert_eq!(decoded.segments[0].data, lba0);
        assert_eq!(decoded.segments[1].data, lba1);
        verify_snapshot_fingerprint_exact(&decoded, &fp).expect("exact fingerprint match");

        // Hardware compatibility must reject 512e <-> 4Kn cross-sector restore.
        let other_sec = if sec == 512 { 4096 } else { 512 };
        assert_eq!(
            verify_snapshot_hardware_compat(&decoded, other_sec, disk_len, fp.serial_number.as_deref()),
            Err(SnapshotError::SectorSizeMismatch {
                snapshot: sec,
                target: other_sec
            })
        );
        // Hardware compatibility must reject capacity mismatch and serial swap.
        assert!(matches!(
            verify_snapshot_hardware_compat(&decoded, sec, disk_len + u64::from(sec), fp.serial_number.as_deref()),
            Err(SnapshotError::DiskLengthMismatch { .. })
        ));
        assert!(matches!(
            verify_snapshot_hardware_compat(&decoded, sec, disk_len, Some("OTHER-SERIAL")),
            Err(SnapshotError::SerialNumberMismatch { .. })
        ));

        // Truncation must fail.
        assert!(decode_and_verify_snapshot(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode_and_verify_snapshot(&encoded[..20]).is_err());

        // Single-bit flip in manifest, payload, and trailer must all fail.
        for &pos in &[20usize, encoded.len() - 40, encoded.len() - 1] {
            let mut flipped = encoded.clone();
            flipped[pos] ^= 0x01;
            assert_eq!(
                decode_and_verify_snapshot(&flipped),
                Err(SnapshotError::PackageHashMismatch)
            );
        }

        // Recomputing package SHA-256 after mutating raw payload must STILL be caught by per-segment SHA-256!
        let mut forged = encoded.clone();
        let payload_pos = forged.len() - 32 - 10;
        forged[payload_pos] ^= 0xFF;
        let body_end = forged.len() - 32;
        let new_pkg = sha256_bytes(&forged[..body_end]);
        forged[body_end..].copy_from_slice(&new_pkg);
        assert!(matches!(
            decode_and_verify_snapshot(&forged),
            Err(SnapshotError::SegmentHashMismatch { .. })
        ));
    }
}

#[test]
fn snapshot_rejects_oob_lba_and_overlapping_segments() {
    let fp = sample_fingerprint();
    let oob = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "oob".to_string(),
        target_disk_number: 7,
        disk_length_bytes: 512 * 100,
        logical_sector_size: 512,
        physical_sector_size: 512,
        partition_style: PartitionStyle::Mbr,
        fingerprint: fp.clone(),
        is_virtual_disk: true,
        partition_offsets: Vec::new(),
        source_operation: None,
        partition_geometries: Vec::new(),
        expected_post_op_partitions: None,
        raw_segments: vec![(SegmentKind::MbrEbrSector, 100, vec![0u8; 512])],
    });
    assert!(matches!(oob, Err(SnapshotError::SegmentOutOfBounds { .. })));

    let overlap = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "overlap".to_string(),
        target_disk_number: 7,
        disk_length_bytes: 512 * 100,
        logical_sector_size: 512,
        physical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        fingerprint: fp.clone(),
        is_virtual_disk: true,
        partition_offsets: Vec::new(),
        source_operation: None,
        partition_geometries: Vec::new(),
        expected_post_op_partitions: None,
        raw_segments: vec![
            (SegmentKind::GptPrimaryEntries, 2, vec![0u8; 1024]),
            (SegmentKind::MbrEbrSector, 3, vec![0u8; 512]),
        ],
    });
    assert!(matches!(overlap, Err(SnapshotError::OverlappingSegments { .. })));

    let bad_part_off = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "bad_part_off".to_string(),
        target_disk_number: 7,
        disk_length_bytes: 512 * 100,
        logical_sector_size: 512,
        physical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        fingerprint: fp,
        is_virtual_disk: true,
        partition_offsets: vec![512 * 100],
        source_operation: None,
        partition_geometries: Vec::new(),
        expected_post_op_partitions: None,
        raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
    });
    assert_eq!(bad_part_off, Err(SnapshotError::InvalidPartitionOffset(512 * 100)));
}

#[test]
fn rollback_policy_matrix_blocks_same_disk_whole_table_and_junction_spoofing() {
    let cross_disk = RollbackPathContext {
        target_disk_number: 2,
        backup_disk_numbers: vec![0],
        backup_path_has_reparse_or_symlink: false,
        backup_is_on_online_system_volume: true,
        backup_volume_affected_by_op: false,
        backup_is_remote_or_unc: false,
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &cross_disk),
        Ok(RollbackPolicyDecision::CrossDiskBackup)
    );
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::NonSystemPartitionShift, &cross_disk),
        Ok(RollbackPolicyDecision::CrossDiskBackup)
    );

    // Same-disk online system volume: FORBIDDEN for WholeDiskTableChange, ALLOWED for NonSystemPartitionShift.
    let same_disk_sys = RollbackPathContext {
        target_disk_number: 0,
        backup_disk_numbers: vec![0],
        backup_path_has_reparse_or_symlink: false,
        backup_is_on_online_system_volume: true,
        backup_volume_affected_by_op: false,
        backup_is_remote_or_unc: false,
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &same_disk_sys),
        Err(RollbackPolicyError::SameDiskForbiddenForWholeDiskOp { target_disk: 0 })
    );
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::NonSystemPartitionShift, &same_disk_sys),
        Ok(RollbackPolicyDecision::SameDiskOnlineSystemVolume)
    );

    // Same-disk non-system volume: forbidden even for NonSystemPartitionShift.
    let same_disk_non_sys = RollbackPathContext {
        backup_is_on_online_system_volume: false,
        ..same_disk_sys.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::NonSystemPartitionShift, &same_disk_non_sys),
        Err(RollbackPolicyError::SameDiskRequiresUnaffectedOnlineSystemVolume { target_disk: 0 })
    );

    // Junction/symlink spoofing pretending to be cross-disk MUST be rejected!
    let junction_spoof = RollbackPathContext {
        backup_path_has_reparse_or_symlink: true,
        ..cross_disk.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &junction_spoof),
        Err(RollbackPolicyError::ReparseOrSymlinkSpoofingDetected)
    );

    // Spanned volume touching target disk MUST be rejected for WholeDiskTableChange.
    let spanned = RollbackPathContext {
        backup_disk_numbers: vec![0, 2],
        ..cross_disk.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &spanned),
        Err(RollbackPolicyError::SameDiskForbiddenForWholeDiskOp { target_disk: 2 })
    );

    // UNC / remote path and unresolved physical disk MUST fail closed.
    let unc = RollbackPathContext {
        backup_is_remote_or_unc: true,
        ..cross_disk.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &unc),
        Err(RollbackPolicyError::RemoteOrUncPathForbidden)
    );

    let unresolved = RollbackPathContext {
        backup_disk_numbers: Vec::new(),
        ..cross_disk
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::WholeDiskTableChange, &unresolved),
        Err(RollbackPolicyError::UnresolvedBackupPhysicalDisk)
    );
}

struct ChannelStream {
    rx: mpsc::Receiver<u8>,
    tx: mpsc::Sender<u8>,
}

impl Read for ChannelStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.rx.recv() {
            Ok(first) => {
                buf[0] = first;
                let mut count = 1;
                while count < buf.len() {
                    match self.rx.try_recv() {
                        Ok(b) => {
                            buf[count] = b;
                            count += 1;
                        }
                        Err(_) => break,
                    }
                }
                Ok(count)
            }
            Err(_) => Ok(0),
        }
    }
}

impl Write for ChannelStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &b in buf {
            self.tx
                .send(b)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn duplex_pair() -> (ChannelStream, ChannelStream) {
    let (tx_a, rx_b) = mpsc::channel();
    let (tx_b, rx_a) = mpsc::channel();
    (
        ChannelStream { rx: rx_a, tx: tx_a },
        ChannelStream { rx: rx_b, tx: tx_b },
    )
}

#[test]
fn oneshot_ipc_roundtrip_nonce_check_and_frame_cap() {
    let nonce = "0123456789abcdef0123456789abcdef";
    assert!(is_valid_session_nonce(nonce));
    assert!(is_valid_diskops_pipe_name(
        &format!(r"\\.\pipe\RepoSlim_DiskOps_1234_{nonce}"),
        1234
    ));
    assert!(!is_valid_diskops_pipe_name(
        &format!(r"\\.\pipe\RepoSlim_DiskOps_1234_{nonce}"),
        5678
    ));

    let plan = sample_plan(DiskOpKind::VerifyPlanDryRun);
    let (mut client_stream, mut helper_stream) = duplex_pair();

    let helper_thread = thread::spawn(move || {
        run_helper_oneshot(&mut helper_stream, 1234, 5678, nonce, |p| DiskOpReceipt {
            plan_version: PLAN_VERSION,
            op_id: p.op_id.clone(),
            plan_sha256: p.plan_sha256.clone(),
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
            clone_result: None,
        })
    });

    let receipt = run_client_oneshot(&mut client_stream, 1234, nonce, &plan)
        .expect("oneshot exchange succeeds");
    assert!(receipt.ok);
    assert_eq!(receipt.plan_sha256, plan.plan_sha256);
    helper_thread.join().expect("helper joins").expect("helper ok");

    // Nonce mismatch must abort immediately.
    let (mut c2, mut h2) = duplex_pair();
    let wrong_nonce = "fedcba9876543210fedcba9876543210";
    let h2_thread = thread::spawn(move || {
        run_helper_oneshot(&mut h2, 1234, 5678, wrong_nonce, |_| {
            panic!("must never execute on nonce mismatch")
        })
    });
    let err = run_client_oneshot(&mut c2, 1234, nonce, &plan).expect_err("must reject wrong nonce");
    assert_eq!(err, IpcError::NonceMismatch);
    drop(c2);
    let _ = h2_thread.join();

    // Oversized frame length header must be rejected BEFORE allocation!
    let mut bad_hdr = [0u8; 12];
    bad_hdr[0..4].copy_from_slice(&DISKOPS_IPC_MAGIC);
    bad_hdr[4..6].copy_from_slice(&DISKOPS_IPC_VERSION.to_le_bytes());
    bad_hdr[6..8].copy_from_slice(&FRAME_KIND_PLAN_EXEC.to_le_bytes());
    bad_hdr[8..12].copy_from_slice(&((MAX_DISKOPS_FRAME_BYTES as u32) + 1).to_le_bytes());
    let mut cursor = io::Cursor::new(bad_hdr.to_vec());
    assert_eq!(
        read_ipc_frame(&mut cursor, FRAME_KIND_PLAN_EXEC),
        Err(IpcError::FrameTooLarge {
            len: MAX_DISKOPS_FRAME_BYTES + 1,
            max: MAX_DISKOPS_FRAME_BYTES,
        })
    );

    // Sanity check write_ipc_frame rejects > MAX_DISKOPS_FRAME_BYTES.
    let mut sink = Vec::new();
    let huge = vec![0u8; MAX_DISKOPS_FRAME_BYTES + 1];
    assert!(matches!(
        write_ipc_frame(&mut sink, FRAME_KIND_PLAN_EXEC, &huge),
        Err(IpcError::FrameTooLarge { .. })
    ));
}

#[test]
fn receipt_serde_remains_backwards_compatible_without_diagnostics() {
    let legacy_json = serde_json::json!({
        "planVersion": 1,
        "opId": "legacy_op",
        "planSha256": "a".repeat(64),
        "ok": true,
        "stage": "completed",
        "errorCode": null,
        "message": "ok",
        "bitlockerStatus": "not_encrypted"
    });
    let parsed: DiskOpReceipt =
        serde_json::from_value(legacy_json).expect("legacy receipt JSON must deserialize");
    assert!(parsed.ok);
    assert!(parsed.diagnostics.is_none());

    let wmi_diag = diskops_proto::DiskOpDiagnostics {
        bitlocker: diskops_proto::BitLockerDiagnostics {
            provider: "wmi_encryptable_volume".to_string(),
            wmi_available: true,
            wmi_connect_hr: Some("0x00000000".to_string()),
            wmi_query_hr: Some("0x00000000".to_string()),
            wmi_error: None,
            wmi_total_volumes: 1,
            volume_probes: vec![diskops_proto::BitLockerVolumeDiag {
                device_id: r"\\?\VOLUME{11111111-2222-3333-4444-555555555555}\".to_string(),
                drive_letter: Some("Z:".to_string()),
                mount_points: vec![r"Z:\".to_string()],
                wmi_listed: true,
                protection_status: Some(0),
                conversion_status: Some(0),
                encryption_method: Some(0),
                persistent_volume_id_present: false,
                detail: None,
                classified_status: "not_encrypted".to_string(),
            }],
            zero_volume_layer1_fallback_used: false,
            layer1_checked_offsets: vec![1024 * 1024],
        },
        rescue_whitelist_used: false,
        rescue_whitelist_reason: None,
    };
    let encoded = serde_json::to_string(&wmi_diag).expect("serialize wmi diagnostics");
    let decoded: diskops_proto::DiskOpDiagnostics =
        serde_json::from_str(&encoded).expect("deserialize wmi diagnostics");
    assert_eq!(decoded, wmi_diag);
    assert!(parsed.resize_result.is_none());
}

#[test]
fn streaming_ipc_delivers_progress_heartbeats_and_oneshot_drains_them() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let plan = sample_plan(DiskOpKind::VerifyPlanDryRun);
    let (mut client_stream, mut helper_stream) = duplex_pair();
    let (hb_tx, hb_rx) = std::sync::mpsc::channel::<()>();

    let helper = thread::spawn(move || {
        run_helper_streaming_with_interval(
            &mut helper_stream,
            1234,
            5678,
            nonce,
            std::time::Duration::from_millis(25),
            move |p, reporter| {
                reporter.report("evacuating_tail", 25.0, 4096, 16384, 1, "moving chunk 1");
                // Wait until the client actually observes at least one keepalive heartbeat (bounded).
                let _ = hb_rx.recv_timeout(std::time::Duration::from_secs(3));
                reporter.report("completed", 100.0, 16384, 16384, 4, "done");
                DiskOpReceipt {
                    plan_version: PLAN_VERSION,
                    op_id: p.op_id.clone(),
                    plan_sha256: p.plan_sha256.clone(),
                    ok: true,
                    stage: "completed".to_string(),
                    error_code: None,
                    message: "stream ok".to_string(),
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
            clone_result: None,
                }
            },
        )
    });

    let mut seen = Vec::new();
    let receipt = run_client_streaming(&mut client_stream, 1234, nonce, &plan, |p| {
        if p.is_heartbeat_only {
            let _ = hb_tx.send(());
        }
        seen.push(p);
    })
    .expect("streaming client succeeds");
    assert!(receipt.ok);
    assert!(seen.iter().any(|p| !p.is_heartbeat_only && p.moved_clusters == 1));
    assert!(seen.iter().any(|p| p.is_heartbeat_only));
    assert!(seen.iter().any(|p| p.stage == "completed" && p.moved_clusters == 4));
    for pair in seen.windows(2) {
        assert!(pair[1].heartbeat_seq > pair[0].heartbeat_seq);
    }
    helper.join().expect("join").expect("helper ok");

    // Stage 2 compatibility: run_client_oneshot transparently drains Progress frames.
    let (mut c2, mut h2) = duplex_pair();
    let plan2 = sample_plan(DiskOpKind::VerifyPlanDryRun);
    let h2_thread = thread::spawn(move || {
        run_helper_streaming_with_interval(
            &mut h2,
            1234,
            5678,
            nonce,
            std::time::Duration::from_millis(200),
            |p, reporter| {
                reporter.report("step1", 50.0, 1, 2, 1, "halfway");
                DiskOpReceipt {
                    plan_version: PLAN_VERSION,
                    op_id: p.op_id.clone(),
                    plan_sha256: p.plan_sha256.clone(),
                    ok: true,
                    stage: "completed".to_string(),
                    error_code: None,
                    message: "compat ok".to_string(),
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
            clone_result: None,
                }
            },
        )
    });
    let r2 = run_client_oneshot(&mut c2, 1234, nonce, &plan2).expect("oneshot ignores progress");
    assert!(r2.ok);
    assert_eq!(r2.message, "compat ok");
    h2_thread.join().expect("join").expect("helper ok");

    // Reject oversized Progress frame header before allocation and reject non-finite percent.
    let mut bad_hdr = [0u8; 12];
    bad_hdr[0..4].copy_from_slice(&DISKOPS_IPC_MAGIC);
    bad_hdr[4..6].copy_from_slice(&DISKOPS_IPC_VERSION.to_le_bytes());
    bad_hdr[6..8].copy_from_slice(&FRAME_KIND_PROGRESS.to_le_bytes());
    bad_hdr[8..12].copy_from_slice(&((MAX_DISKOPS_FRAME_BYTES as u32) + 1).to_le_bytes());
    let mut cur = io::Cursor::new(bad_hdr.to_vec());
    assert_eq!(
        read_helper_pipe_message(&mut cur, nonce),
        Err(IpcError::FrameTooLarge {
            len: MAX_DISKOPS_FRAME_BYTES + 1,
            max: MAX_DISKOPS_FRAME_BYTES,
        })
    );

    let mut sink = Vec::new();
    let bad_progress = HelperPipeMessage::Progress(DiskOpProgress {
        op_id: "x".to_string(),
        stage: "s".to_string(),
        percent: f32::NAN,
        processed_bytes: 0,
        total_bytes: 0,
        moved_clusters: 0,
        moved_chunks: None,
        message: String::new(),
        heartbeat_seq: 1,
        is_heartbeat_only: false,
    });
    assert!(matches!(
        write_helper_pipe_message(&mut sink, nonce, &bad_progress),
        Err(IpcError::InvalidProgressPayload(_))
    ));
}

#[test]
fn stage3a_resize_plan_sealing_and_rollback_policy_matrix() {
    let mut fp = sample_fingerprint();
    fp.disk_length_bytes = 4 * 1024 * 1024 * 1024;
    let gib = 1024 * 1024 * 1024u64;

    let shrink = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "stage3a_shrink_01".to_string(),
        target_disk_number: 0,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: 2,
            expected_starting_offset: 1024 * 1024,
            expected_partition_length: 2 * gib,
            target_partition_length: gib,
            max_move_clusters_budget: Some(50_000),
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(r"C:\Temp\backup.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .expect("valid shrink plan must seal");
    shrink.verify_integrity().expect("integrity valid");

    let mut tampered = shrink.clone();
    tampered.operation = DiskOpKind::OnlineShrinkPartition {
        partition_number: 2,
        expected_starting_offset: 1024 * 1024,
        expected_partition_length: 2 * gib,
        target_partition_length: gib - 4096,
        max_move_clusters_budget: Some(50_000),
        allow_legacy_layout_fallback: false,
    };
    assert_eq!(tampered.verify_integrity(), Err(PlanValidationError::PlanHashMismatch));

    // Reject OnlinePartitionResize scope on WholeDisk / RestoreMetadataSnapshot.
    let downgraded = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "bad_scope".to_string(),
        target_disk_number: 0,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(r"D:\x.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    });
    assert!(matches!(downgraded, Err(PlanValidationError::InvalidOperationParams(_))));

    // Reject grow exceeding disk capacity.
    let oob_grow = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "oob_grow".to_string(),
        target_disk_number: 0,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: 1024 * 1024,
            expected_partition_length: 2 * gib,
            target_partition_length: 5 * gib,
        },
        backup_path: Some(r"D:\x.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    });
    assert!(matches!(oob_grow, Err(PlanValidationError::InvalidOperationParams(_))));

    // Rollback policy: same-disk unaffected non-system volume allowed for OnlinePartitionResize,
    // target volume itself and reparse point MUST be blocked.
    let same_disk_other = RollbackPathContext {
        target_disk_number: 0,
        backup_disk_numbers: vec![0],
        backup_path_has_reparse_or_symlink: false,
        backup_is_on_online_system_volume: false,
        backup_volume_affected_by_op: false,
        backup_is_remote_or_unc: false,
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::OnlinePartitionResize, &same_disk_other),
        Ok(RollbackPolicyDecision::SameDiskOnlineOtherVolume)
    );
    let self_vol = RollbackPathContext {
        backup_volume_affected_by_op: true,
        ..same_disk_other.clone()
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::OnlinePartitionResize, &self_vol),
        Err(RollbackPolicyError::BackupVolumeAffectedByOperation)
    );
    let reparse = RollbackPathContext {
        backup_path_has_reparse_or_symlink: true,
        ..same_disk_other
    };
    assert_eq!(
        evaluate_rollback_policy(RollbackScope::OnlinePartitionResize, &reparse),
        Err(RollbackPolicyError::ReparseOrSymlinkSpoofingDetected)
    );
}

#[test]
fn shift_journal_codec_roundtrip_tamper_and_invariants() {
    use diskops_proto::{
        compute_shift_chunk_size, decode_and_verify_shift_journal, encode_shift_journal,
        verify_journal_hardware_compat, ShiftJournalError, ShiftJournalPhase, ShiftJournalRecord,
        SHIFT_JOURNAL_FORMAT_VERSION,
    };

    let mib = 1024 * 1024u64;
    assert_eq!(compute_shift_chunk_size(64 * mib, 512), Some(16 * mib));
    assert_eq!(compute_shift_chunk_size(8 * mib, 4096), Some(8 * mib));
    assert_eq!(compute_shift_chunk_size(512 * 1024, 512), None);

    let snap_sha = "a".repeat(64);
    let rec = ShiftJournalRecord {
        format_version: SHIFT_JOURNAL_FORMAT_VERSION,
        created_at_unix_ms: 1000,
        updated_at_unix_ms: 2000,
        op_id: "stage3b_journal_1".to_string(),
        target_disk_number: 5,
        serial_number: Some("SN-3B-01".to_string()),
        disk_length_bytes: 4 * 1024 * mib,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        partition_number: 2,
        old_starting_offset: 1024 * mib,
        new_starting_offset: 1088 * mib,
        partition_length: 100 * mib,
        shift_distance_bytes: 64 * mib,
        chunk_size_bytes: 16 * mib,
        phase: ShiftJournalPhase::CopyingData {
            remaining_bytes: 68 * mib,
            chunks_completed: 2,
            total_chunks: 7,
        },
        backup_path: r"C:\Temp\snap.rslim-diskbak".to_string(),
        snapshot_sha256: snap_sha,
        original_volume_guid_path: Some(r"\\?\Volume{00000000-0000-0000-0000-000000000002}\".to_string()),
        original_drive_letter: Some("Z:\\".to_string()),
        original_mount_points: vec!["Z:\\".to_string()],
        was_winre_partition: false,
        winre_disabled_by_us: false,
    };

    let (encoded, file_sha) = encode_shift_journal(&rec).expect("encode journal");
    let decoded = decode_and_verify_shift_journal(&encoded).expect("decode journal");
    assert_eq!(decoded.record, rec);
    assert_eq!(decoded.journal_sha256, file_sha);

    // Hardware compatibility & physical serial check
    verify_journal_hardware_compat(
        &decoded,
        512,
        4 * 1024 * mib,
        Some("SN-3B-01"),
        PartitionStyle::Gpt,
        false,
    )
    .expect("exact match");
    assert_eq!(
        verify_journal_hardware_compat(&decoded, 4096, 4 * 1024 * mib, Some("SN-3B-01"), PartitionStyle::Gpt, true),
        Err(ShiftJournalError::SectorSizeMismatch { journal: 512, target: 4096 })
    );
    assert_eq!(
        verify_journal_hardware_compat(&decoded, 512, 4 * 1024 * mib, None, PartitionStyle::Gpt, false),
        Err(ShiftJournalError::MissingSerialOnPhysicalDisk)
    );
    assert_eq!(
        verify_journal_hardware_compat(&decoded, 512, 4 * 1024 * mib, Some("SN-3B-01"), PartitionStyle::Mbr, true),
        Err(ShiftJournalError::PartitionStyleMismatch {
            journal: PartitionStyle::Gpt,
            target: PartitionStyle::Mbr
        })
    );

    // Truncation rejected
    assert_eq!(
        decode_and_verify_shift_journal(&encoded[..encoded.len() - 1]),
        Err(ShiftJournalError::HashMismatch)
    );
    assert_eq!(
        decode_and_verify_shift_journal(&encoded[..10]),
        Err(ShiftJournalError::TooSmall)
    );

    // Single-bit flip in payload rejected
    let mut tampered = encoded.clone();
    tampered[24] ^= 0x01;
    assert_eq!(
        decode_and_verify_shift_journal(&tampered),
        Err(ShiftJournalError::HashMismatch)
    );

    // B > D rejected
    let mut bad_chunk = rec.clone();
    bad_chunk.chunk_size_bytes = 65 * mib;
    assert_eq!(
        encode_shift_journal(&bad_chunk),
        Err(ShiftJournalError::ChunkExceedsShiftDistance)
    );

    // Misaligned offset rejected
    let mut misaligned = rec.clone();
    misaligned.old_starting_offset += 1;
    misaligned.shift_distance_bytes -= 1;
    assert!(matches!(
        encode_shift_journal(&misaligned),
        Err(ShiftJournalError::Misaligned(_))
    ));

    // remaining_bytes > partition_length rejected
    let mut bad_rem = rec.clone();
    bad_rem.phase = ShiftJournalPhase::CopyingData {
        remaining_bytes: 101 * mib,
        chunks_completed: 0,
        total_chunks: 7,
    };
    assert!(matches!(
        encode_shift_journal(&bad_rem),
        Err(ShiftJournalError::InvalidPhaseState(_))
    ));

    // Arithmetic mismatch between chunks_completed and remaining_bytes rejected
    let mut bad_arith = rec;
    bad_arith.phase = ShiftJournalPhase::CopyingData {
        remaining_bytes: 50 * mib,
        chunks_completed: 1,
        total_chunks: 7,
    };
    assert!(matches!(
        encode_shift_journal(&bad_arith),
        Err(ShiftJournalError::InvalidPhaseState(_))
    ));
}

#[test]
fn stage3b_plan_sealing_and_fault_inject_gate() {
    use diskops_proto::PartitionLocator;
    let gib = 1024 * 1024 * 1024u64;
    let mib = 1024 * 1024u64;
    let fp = DiskFingerprint {
        serial_number: Some("SN-3B-PLAN".to_string()),
        disk_length_bytes: 8 * gib,
        partition_style: PartitionStyle::Gpt,
        disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
        raw_layout_sha256: "b".repeat(64),
    };

    // fault_inject_abort_after_chunks MUST be rejected when require_virtual_disk_only == false
    let non_virtual_fault = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shift_fi_blocked".to_string(),
        target_disk_number: 1,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: gib,
            expected_partition_length: 2 * gib,
            new_starting_offset: gib + 64 * mib,
            journal_path: r"C:\Temp\s.rslim-shiftjournal".to_string(),
            backup_path: r"C:\Temp\s.rslim-diskbak".to_string(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: Some(2),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: false,
    });
    assert!(matches!(
        non_virtual_fault,
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // Accepted when require_virtual_disk_only == true
    let virtual_fault = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shift_fi_ok".to_string(),
        target_disk_number: 1,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: gib,
            expected_partition_length: 2 * gib,
            new_starting_offset: gib + 64 * mib,
            journal_path: r"C:\Temp\s.rslim-shiftjournal".to_string(),
            backup_path: r"C:\Temp\s.rslim-diskbak".to_string(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: Some(2),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .expect("virtual disk fault inject accepted");
    virtual_fault.verify_integrity().expect("plan integrity");

    // Tampering fault_inject_abort_after_chunks breaks plan_sha256
    let mut tampered = virtual_fault.clone();
    if let DiskOpKind::OnlineShiftPartitionRight {
        ref mut fault_inject_abort_after_chunks,
        ..
    } = tampered.operation
    {
        *fault_inject_abort_after_chunks = Some(3);
    }
    assert_eq!(
        tampered.verify_integrity(),
        Err(PlanValidationError::PlanHashMismatch)
    );

    // ReclaimRightPartitionToLeft with sandwiched WinRE requires winre_journal_path
    let missing_wj = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "reclaim_no_wj".to_string(),
        target_disk_number: 1,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: mib,
                expected_partition_length: gib,
            },
            right_partition: PartitionLocator {
                partition_number: 3,
                expected_starting_offset: gib + 512 * mib,
                expected_partition_length: 2 * gib,
            },
            transfer_bytes: 512 * mib,
            sandwiched_winre_partition: Some(PartitionLocator {
                partition_number: 2,
                expected_starting_offset: mib + gib,
                expected_partition_length: 511 * mib,
            }),
            backup_path: r"C:\Temp\r.rslim-diskbak".to_string(),
            journal_path: r"C:\Temp\d.rslim-shiftjournal".to_string(),
            winre_journal_path: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    });
    assert!(matches!(
        missing_wj,
        Err(PlanValidationError::InvalidOperationParams(_))
    ));

    // ResumePartitionShift seals and verifies cleanly
    let resume_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "resume_ok".to_string(),
        target_disk_number: 1,
        expected_fingerprint: fp,
        operation: DiskOpKind::ResumePartitionShift {
            journal_path: r"C:\Temp\d.rslim-shiftjournal".to_string(),
            expected_journal_sha256: Some("c".repeat(64)),
            backup_path: r"C:\Temp\r.rslim-diskbak".to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .expect("resume seals");
    resume_plan.verify_integrity().expect("resume integrity");
}

#[test]
fn stage3c1_convert_plan_sealing_scope_and_receipt_compat() {
    use diskops_proto::{crc32_ieee, ConvertOpResult};

    // Standard IEEE 802.3 CRC-32 vector.
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let fp_mbr = DiskFingerprint {
        serial_number: Some("SN-CONV-01".to_string()),
        disk_length_bytes: 4 * 1024 * 1024 * 1024,
        partition_style: PartitionStyle::Mbr,
        disk_id: Some("0x12345678".to_string()),
        raw_layout_sha256: "b".repeat(64),
    };
    let backup = r"D:\Backups\stage3c1.rslim-diskbak".to_string();

    let mbr_to_gpt = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "conv_mbr_to_gpt".to_string(),
        target_disk_number: 8,
        expected_fingerprint: fp_mbr.clone(),
        operation: DiskOpKind::ConvertMbrToGpt {
            backup_path: backup.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("ConvertMbrToGpt seals with WholeDiskTableChange");
    mbr_to_gpt.verify_integrity().expect("integrity ok");
    assert!(mbr_to_gpt.operation.is_disk_write());
    assert!(mbr_to_gpt.operation.is_partition_style_convert());
    assert!(mbr_to_gpt.operation.requires_backup_path());

    // Tampering embedded backup_path must break plan_sha256.
    let mut tampered = mbr_to_gpt.clone();
    tampered.operation = DiskOpKind::ConvertMbrToGpt {
        backup_path: r"E:\Evil\stage3c1.rslim-diskbak".to_string(),
    };
    assert_eq!(
        tampered.verify_integrity(),
        Err(PlanValidationError::PlanHashMismatch)
    );

    // Reject rollback scope downgrade.
    for bad_scope in [
        RollbackScope::OnlinePartitionResize,
        RollbackScope::NonSystemPartitionShift,
    ] {
        let res = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "conv_bad_scope".to_string(),
            target_disk_number: 8,
            expected_fingerprint: fp_mbr.clone(),
            operation: DiskOpKind::ConvertGptToMbr {
                backup_path: backup.clone(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: bad_scope,
            require_virtual_disk_only: true,
        });
        assert!(matches!(
            res,
            Err(PlanValidationError::InvalidOperationParams(_))
        ));
    }

    // Reject relative, UNC, wrong-extension, and mismatched top-level backup_path.
    for bad_path in [
        r"relative\a.rslim-diskbak",
        r"\\server\share\a.rslim-diskbak",
        r"D:\Backups\a.bin",
    ] {
        let res = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "conv_bad_path".to_string(),
            target_disk_number: 8,
            expected_fingerprint: fp_mbr.clone(),
            operation: DiskOpKind::ConvertMbrToGpt {
                backup_path: bad_path.to_string(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        });
        assert!(matches!(
            res,
            Err(PlanValidationError::InvalidBackupPath(_))
        ));
    }
    let mismatch = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "conv_mismatch_top".to_string(),
        target_disk_number: 8,
        expected_fingerprint: fp_mbr,
        operation: DiskOpKind::ConvertGptToMbr {
            backup_path: backup,
        },
        backup_path: Some(r"D:\Backups\other.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    });
    assert!(matches!(
        mismatch,
        Err(PlanValidationError::InvalidBackupPath(_))
    ));

    // DiskOpReceipt backwards compatibility: missing `convertResult` deserializes as None.
    let legacy_json = serde_json::json!({
        "planVersion": 1,
        "opId": "legacy_op",
        "planSha256": "a".repeat(64),
        "ok": true,
        "stage": "completed",
        "errorCode": null,
        "message": "ok",
        "bitlockerStatus": "not_encrypted"
    });
    let parsed: DiskOpReceipt =
        serde_json::from_value(legacy_json).expect("legacy receipt deserializes");
    assert_eq!(parsed.convert_result, None);

    // Round-trip with populated ConvertOpResult.
    let mut with_conv = parsed;
    with_conv.convert_result = Some(ConvertOpResult {
        source_style: PartitionStyle::Mbr,
        target_style: PartitionStyle::Gpt,
        converted_partition_count: 3,
        flattened_logical_count: 2,
        new_disk_id: "11223344-5566-4788-99aa-bbccddeeff00".to_string(),
        old_gpt_wiped: false,
        restored_mount_points: vec!["F:\\".to_string(), "G:\\".to_string()],
        verified_live_style: PartitionStyle::Gpt,
    });
    let encoded = serde_json::to_string(&with_conv).expect("serialize");
    let decoded: DiskOpReceipt = serde_json::from_str(&encoded).expect("deserialize");
    assert_eq!(decoded, with_conv);
}

#[test]
fn legacy_snapshot_manifest_without_provenance_deserializes_and_blocks_truncation() {
    let legacy_manifest_json = serde_json::json!({
        "formatVersion": 1,
        "createdAtUnixMs": 1_700_000_000_000u64,
        "opId": "legacy_snap",
        "targetDiskNumber": 3,
        "diskLengthBytes": 512u64 * 1024,
        "logicalSectorSize": 512,
        "physicalSectorSize": 4096,
        "partitionStyle": "MBR",
        "fingerprint": sample_fingerprint(),
        "isVirtualDisk": true,
        "payloadTotalBytes": 512,
        "segments": []
    });
    let manifest: diskops_proto::SnapshotManifest =
        serde_json::from_value(legacy_manifest_json).expect("legacy manifest must deserialize");
    assert_eq!(manifest.source_operation, None);
    assert!(manifest.partition_geometries.is_empty());

    // Build an MBR snapshot with partition at LBA 2048 length 100 GiB (simulated in sectors via manifest fallback).
    let sec = 512u64;
    let mut lba0 = vec![0u8; 512];
    lba0[446 + 4] = 0x07;
    lba0[446 + 8..446 + 12].copy_from_slice(&64u32.to_le_bytes());
    lba0[446 + 12..446 + 16].copy_from_slice(&128u32.to_le_bytes());
    lba0[510..512].copy_from_slice(&[0x55, 0xAA]);
    let (_, snap) = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "pre_grow".to_string(),
        target_disk_number: 3,
        disk_length_bytes: sec * 512,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        partition_style: PartitionStyle::Mbr,
        fingerprint: sample_fingerprint(),
        is_virtual_disk: true,
        partition_offsets: vec![64 * sec],
        source_operation: Some(diskops_proto::SnapshotSourceOp::OnlineGrow),
        partition_geometries: vec![diskops_proto::SnapshotPartitionGeometry {
            partition_number: 1,
            starting_offset: 64 * sec,
            partition_length: 128 * sec,
        }],
        expected_post_op_partitions: None,
        raw_segments: vec![(SegmentKind::MbrLba0, 0, lba0)],
    })
    .expect("build snap");

    // Live grown partition (200 sectors > 128 sectors) -> TruncatesLivePartition.
    let err = diskops_proto::check_snapshot_restore_against_live_partitions(
        &snap,
        PartitionStyle::Mbr,
        false,
        &[diskops_proto::LiveOnlinePartitionSpan {
            partition_number: Some(1),
            starting_offset: 64 * sec,
            effective_length: 200 * sec,
            filesystem: Some("NTFS".to_string()),
        }],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        diskops_proto::SnapshotRestoreConflict::TruncatesLivePartition { .. }
    ));

    // VerifyPlanDryRun accepts OnlinePartitionResize rollback scope.
    let dry_ok = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "dry_resize_scope".to_string(),
        target_disk_number: 0,
        expected_fingerprint: sample_fingerprint(),
        operation: DiskOpKind::VerifyPlanDryRun,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: false,
    });
    assert!(dry_ok.is_ok());
}

#[test]
fn journal_rejects_chunk_size_above_16mib_cap() {
    use diskops_proto::{
        decode_and_verify_shift_journal, sha256_bytes, validate_shift_journal_record,
        ShiftJournalPhase, ShiftJournalRecord, SHIFT_JOURNAL_FORMAT_VERSION, SHIFT_JOURNAL_MAGIC,
    };

    const MIB: u64 = 1024 * 1024;
    let oversized_chunk = 17 * MIB;
    let rec = ShiftJournalRecord {
        format_version: SHIFT_JOURNAL_FORMAT_VERSION,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        op_id: "oversized_chunk_test".to_string(),
        target_disk_number: 2,
        serial_number: Some("SN-1".to_string()),
        disk_length_bytes: 256 * MIB,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        partition_number: 1,
        old_starting_offset: MIB,
        new_starting_offset: 33 * MIB,
        partition_length: 64 * MIB,
        shift_distance_bytes: 32 * MIB,
        chunk_size_bytes: oversized_chunk,
        phase: ShiftJournalPhase::CopyingData {
            remaining_bytes: 64 * MIB,
            chunks_completed: 0,
            total_chunks: (64 * MIB).div_ceil(oversized_chunk),
        },
        backup_path: r"E:\bak\t.rslim-diskbak".to_string(),
        snapshot_sha256: "a".repeat(64),
        original_volume_guid_path: None,
        original_drive_letter: None,
        original_mount_points: Vec::new(),
        was_winre_partition: false,
        winre_disabled_by_us: false,
    };

    assert!(validate_shift_journal_record(&rec).is_err());

    // Hand-frame a validly-signed container carrying chunk_size_bytes > 16 MiB and ensure decode rejects it.
    let json = serde_json::to_vec(&rec).expect("serialize");
    let mut framed = Vec::new();
    framed.extend_from_slice(&SHIFT_JOURNAL_MAGIC);
    framed.extend_from_slice(&SHIFT_JOURNAL_FORMAT_VERSION.to_le_bytes());
    framed.extend_from_slice(&(json.len() as u32).to_le_bytes());
    framed.extend_from_slice(&json);
    let digest = sha256_bytes(&framed);
    framed.extend_from_slice(&digest);
    assert!(decode_and_verify_shift_journal(&framed).is_err());
}

#[test]
fn rebuild_partition_table_predicates_and_validation() {
    use diskops_proto::{
        check_rebuild_snapshot_restore_eligibility, parse_rfc4122_guid_mixed_endian,
        RebuildPartitionFsHint, RebuildPartitionSpec, SnapshotPartitionRange, SnapshotSourceOp,
    };

    const MIB: u64 = 1024 * 1024;
    let raw_fp = DiskFingerprint {
        serial_number: Some("VHD-REBUILD-1".to_string()),
        disk_length_bytes: 512 * MIB,
        partition_style: PartitionStyle::Raw,
        disk_id: None,
        raw_layout_sha256: "a".repeat(64),
    };
    let valid_op = DiskOpKind::RebuildPartitionTable {
        target_style: PartitionStyle::Gpt,
        preserve_existing_partitions: false,
        preserved_gpt_disk_guid: Some("11111111-2222-4333-8444-555555555555".to_string()),
        partitions_to_add: vec![
            RebuildPartitionSpec {
                starting_offset: MIB,
                partition_length: 64 * MIB,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
                gpt_unique_guid: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string()),
                gpt_attributes: Some(0),
                gpt_name: Some("Data".to_string()),
                mbr_type: None,
            },
            RebuildPartitionSpec {
                starting_offset: 65 * MIB,
                partition_length: 32 * MIB,
                fs_hint: RebuildPartitionFsHint::Fat32,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: Some(0x0C),
            },
        ],
        backup_path: r"E:\bak\rebuild.rslim-diskbak".to_string(),
    };
    assert!(valid_op.is_disk_write());
    assert!(valid_op.requires_cross_process_mutex());
    assert!(valid_op.opens_physical_disk_writable());
    assert!(valid_op.mutates_partition_table());
    assert!(!valid_op.is_destructive_to_volume_data());
    assert!(valid_op.requires_backup_path());
    assert!(valid_op.is_rebuild_partition_table());
    assert_eq!(
        valid_op.embedded_backup_path(),
        Some(r"E:\bak\rebuild.rslim-diskbak")
    );

    let sealed = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-ok".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: valid_op.clone(),
        backup_path: Some(r"E:\bak\rebuild.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("valid rebuild plan seals");
    sealed.verify_integrity().expect("integrity ok");

    // Wrong rollback scope must be rejected.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-bad-scope".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: valid_op.clone(),
        backup_path: Some(r"E:\bak\rebuild.rslim-diskbak".to_string()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());

    // Overlapping candidates must be rejected.
    let overlap_op = DiskOpKind::RebuildPartitionTable {
        target_style: PartitionStyle::Gpt,
        preserve_existing_partitions: false,
        preserved_gpt_disk_guid: None,
        partitions_to_add: vec![
            RebuildPartitionSpec {
                starting_offset: MIB,
                partition_length: 64 * MIB,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            },
            RebuildPartitionSpec {
                starting_offset: 32 * MIB,
                partition_length: 64 * MIB,
                fs_hint: RebuildPartitionFsHint::Exfat,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            },
        ],
        backup_path: r"E:\bak\rebuild.rslim-diskbak".to_string(),
    };
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-overlap".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: overlap_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());

    // LDM GUID must be rejected.
    let ldm_op = DiskOpKind::RebuildPartitionTable {
        target_style: PartitionStyle::Gpt,
        preserve_existing_partitions: false,
        preserved_gpt_disk_guid: None,
        partitions_to_add: vec![RebuildPartitionSpec {
            starting_offset: MIB,
            partition_length: 64 * MIB,
            fs_hint: RebuildPartitionFsHint::BackupGptPreserved,
            gpt_type_guid: Some("5808c8aa-7e8f-42e0-85d2-e1e90434cfb3".to_string()),
            gpt_unique_guid: None,
            gpt_attributes: None,
            gpt_name: None,
            mbr_type: None,
        }],
        backup_path: r"E:\bak\rebuild.rslim-diskbak".to_string(),
    };
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-ldm".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: ldm_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());

    // BackupGptPreserved on MBR must be rejected.
    let mbr_bak_op = DiskOpKind::RebuildPartitionTable {
        target_style: PartitionStyle::Mbr,
        preserve_existing_partitions: false,
        preserved_gpt_disk_guid: None,
        partitions_to_add: vec![RebuildPartitionSpec {
            starting_offset: MIB,
            partition_length: 64 * MIB,
            fs_hint: RebuildPartitionFsHint::BackupGptPreserved,
            gpt_type_guid: Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".to_string()),
            gpt_unique_guid: None,
            gpt_attributes: None,
            gpt_name: None,
            mbr_type: None,
        }],
        backup_path: r"E:\bak\rebuild.rslim-diskbak".to_string(),
    };
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-mbr-bak".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: mbr_bak_op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());

    // preserve_existing_partitions == true with mismatched fingerprint style must fail.
    assert!(DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rebuild-style-mismatch".to_string(),
        target_disk_number: 7,
        expected_fingerprint: raw_fp.clone(),
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Gpt,
            preserve_existing_partitions: true,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: MIB,
                partition_length: 64 * MIB,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: r"E:\bak\rebuild.rslim-diskbak".to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .is_err());

    // GUID mixed-endian parser sanity + zero rejection.
    assert!(parse_rfc4122_guid_mixed_endian("00000000-0000-0000-0000-000000000000").is_none());
    assert!(parse_rfc4122_guid_mixed_endian("not-a-guid").is_none());
    let parsed_guid =
        parse_rfc4122_guid_mixed_endian("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").unwrap();
    assert_eq!(parsed_guid[0..4], [0xA2, 0xA0, 0xD0, 0xEB]);
    assert_eq!(parsed_guid[8..10], [0x87, 0xC0]);

    // Snapshot round-trip with expected_post_op_partitions & eligibility matrix.
    let (encoded, _) = build_and_encode_snapshot(SnapshotBuildInput {
        created_at_unix_ms: 1,
        op_id: "rebuild-snap".to_string(),
        target_disk_number: 7,
        disk_length_bytes: 512 * MIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        partition_style: PartitionStyle::Raw,
        fingerprint: raw_fp,
        is_virtual_disk: true,
        partition_offsets: Vec::new(),
        source_operation: Some(SnapshotSourceOp::RebuildPartitionTable),
        partition_geometries: Vec::new(),
        expected_post_op_partitions: Some(vec![
            SnapshotPartitionRange {
                starting_offset: MIB,
                partition_length: 64 * MIB,
            },
            SnapshotPartitionRange {
                starting_offset: 65 * MIB,
                partition_length: 32 * MIB,
            },
        ]),
        raw_segments: vec![(SegmentKind::MbrLba0, 0, vec![0u8; 512])],
    })
    .expect("build rebuild snapshot");
    let decoded = decode_and_verify_snapshot(&encoded).expect("decode rebuild snapshot");
    assert_eq!(
        decoded.manifest.source_operation,
        Some(SnapshotSourceOp::RebuildPartitionTable)
    );
    assert!(check_rebuild_snapshot_restore_eligibility(
        &decoded.manifest,
        false,
        &[(65 * MIB, 32 * MIB), (MIB, 64 * MIB)],
    )
    .is_ok());
    assert!(check_rebuild_snapshot_restore_eligibility(
        &decoded.manifest,
        true,
        &[(MIB, 64 * MIB), (65 * MIB, 32 * MIB)],
    )
    .is_err());
    assert!(check_rebuild_snapshot_restore_eligibility(
        &decoded.manifest,
        false,
        &[(MIB, 80 * MIB), (65 * MIB, 32 * MIB)],
    )
    .is_err());
    assert!(check_rebuild_snapshot_restore_eligibility(
        &decoded.manifest,
        false,
        &[(MIB, 64 * MIB)],
    )
    .is_err());

    // Backward compatibility: legacy SnapshotManifest JSON without expectedPostOpPartitions still parses.
    let mut legacy_val = serde_json::to_value(&decoded.manifest).unwrap();
    legacy_val.as_object_mut().unwrap().remove("expectedPostOpPartitions");
    let legacy_manifest: diskops_proto::SnapshotManifest =
        serde_json::from_value(legacy_val).expect("legacy manifest parses");
    assert!(legacy_manifest.expected_post_op_partitions.is_none());
    assert!(check_rebuild_snapshot_restore_eligibility(
        &legacy_manifest,
        false,
        &[(MIB, 64 * MIB), (65 * MIB, 32 * MIB)],
    )
    .is_err());
}

#[test]
fn rebuild_partition_spec_gpt_attributes_hex_serde_roundtrip_and_compat() {
    use diskops_proto::{RebuildPartitionFsHint, RebuildPartitionSpec};

    const MIB: u64 = 1024 * 1024;
    let base = |attrs: Option<u64>| RebuildPartitionSpec {
        starting_offset: MIB,
        partition_length: 64 * MIB,
        fs_hint: RebuildPartitionFsHint::BackupGptPreserved,
        gpt_type_guid: Some("de94bba4-06d1-4d40-a16a-bfd50179d6ac".to_string()),
        gpt_unique_guid: Some("11111111-2222-4333-8444-555555555555".to_string()),
        gpt_attributes: attrs,
        gpt_name: Some("WinRE".to_string()),
        mbr_type: None,
    };

    // WinRE high-bit + bit-0 attribute mask (would lose bit 0 in JS number).
    let winre_attr = 0x8000_0000_0000_0001u64;
    let winre_json = serde_json::to_value(base(Some(winre_attr))).expect("serialize winre spec");
    assert_eq!(
        winre_json["gptAttributes"],
        serde_json::Value::String("0x8000000000000001".to_string())
    );
    let rt_hex: RebuildPartitionSpec =
        serde_json::from_value(winre_json.clone()).expect("deserialize hex");
    assert_eq!(rt_hex.gpt_attributes, Some(winre_attr));

    let mut dec_json = winre_json.clone();
    dec_json["gptAttributes"] = serde_json::json!("9223372036854775809");
    let rt_dec: RebuildPartitionSpec =
        serde_json::from_value(dec_json).expect("deserialize decimal string");
    assert_eq!(rt_dec.gpt_attributes, Some(winre_attr));

    let mut int_json = winre_json;
    int_json["gptAttributes"] = serde_json::json!(winre_attr);
    let rt_int: RebuildPartitionSpec =
        serde_json::from_value(int_json).expect("deserialize raw u64");
    assert_eq!(rt_int.gpt_attributes, Some(winre_attr));

    // Extreme u64::MAX case.
    let max_json = serde_json::to_value(base(Some(u64::MAX))).expect("serialize u64::MAX");
    assert_eq!(
        max_json["gptAttributes"],
        serde_json::Value::String("0xffffffffffffffff".to_string())
    );
    let rt_max_hex: RebuildPartitionSpec =
        serde_json::from_value(max_json.clone()).expect("deserialize max hex");
    assert_eq!(rt_max_hex.gpt_attributes, Some(u64::MAX));
    let mut max_int_json = max_json;
    max_int_json["gptAttributes"] = serde_json::json!(u64::MAX);
    let rt_max_int: RebuildPartitionSpec =
        serde_json::from_value(max_int_json).expect("deserialize max raw u64");
    assert_eq!(rt_max_int.gpt_attributes, Some(u64::MAX));

    // None and omitted field compatibility.
    let none_json = serde_json::to_value(base(None)).expect("serialize None");
    assert!(none_json["gptAttributes"].is_null());
    let rt_none: RebuildPartitionSpec =
        serde_json::from_value(none_json.clone()).expect("deserialize null");
    assert_eq!(rt_none.gpt_attributes, None);
    let mut omitted = none_json;
    omitted.as_object_mut().unwrap().remove("gptAttributes");
    let rt_omitted: RebuildPartitionSpec =
        serde_json::from_value(omitted).expect("deserialize omitted");
    assert_eq!(rt_omitted.gpt_attributes, None);
}

#[test]
fn c0_plan_exec_message_cancel_event_name_backward_compat_and_round_trip() {
    use diskops_proto::ipc::{
        is_valid_cancel_event_name, run_client_streaming_with_cancel,
        run_helper_streaming_with_cancel, PlanExecMessage, CANCEL_EVENT_NAME_PREFIX,
        ERR_USER_CANCELLED,
    };

    assert_eq!(ERR_USER_CANCELLED, "USER_CANCELLED");

    let nonce = "0123456789abcdef0123456789abcdef";
    let plan = sample_plan(DiskOpKind::VerifyPlanDryRun);

    // 1. Legacy JSON payload WITHOUT `cancelEventName` must deserialize cleanly to `None`.
    let legacy_json = serde_json::json!({
        "sessionNonce": nonce,
        "plan": plan,
    });
    let decoded_legacy: PlanExecMessage =
        serde_json::from_value(legacy_json).expect("legacy PlanExecMessage without cancelEventName");
    assert_eq!(decoded_legacy.cancel_event_name, None);
    let reserialized_none =
        serde_json::to_value(&decoded_legacy).expect("serialize PlanExecMessage with None");
    assert!(
        reserialized_none.get("cancelEventName").is_none(),
        "None cancel_event_name must be omitted for wire backward compatibility"
    );

    // 2. Payload WITH `cancelEventName` round-trips cleanly.
    let event_name = format!("{CANCEL_EVENT_NAME_PREFIX}4242_op_stage2_test_01_{nonce}");
    assert!(is_valid_cancel_event_name(&event_name));
    assert!(!is_valid_cancel_event_name(r"Global\RepoSlim_DiskOps_Cancel_1_a_b"));
    assert!(!is_valid_cancel_event_name(r"Local\RepoSlim_DiskOps_Cancel_bad\path"));

    let with_cancel = PlanExecMessage {
        session_nonce: nonce.to_string(),
        plan: plan.clone(),
        cancel_event_name: Some(event_name.clone()),
    };
    let encoded = serde_json::to_string(&with_cancel).expect("serialize with cancelEventName");
    assert!(encoded.contains("cancelEventName"));
    let decoded: PlanExecMessage =
        serde_json::from_str(&encoded).expect("deserialize with cancelEventName");
    assert_eq!(decoded, with_cancel);

    // 3. End-to-end streaming IPC propagates cancel_event_name to helper callback.
    let (mut client_stream, mut helper_stream) = duplex_pair();
    let expected_ev = event_name.clone();
    let helper = thread::spawn(move || {
        run_helper_streaming_with_cancel(
            &mut helper_stream,
            4242,
            8888,
            nonce,
            std::time::Duration::from_millis(50),
            move |p, cancel_ev, _reporter| {
                assert_eq!(cancel_ev, Some(expected_ev.as_str()));
                DiskOpReceipt {
                    plan_version: PLAN_VERSION,
                    op_id: p.op_id.clone(),
                    plan_sha256: p.plan_sha256.clone(),
                    ok: true,
                    stage: "completed".to_string(),
                    error_code: None,
                    message: "cancel_ev propagated".to_string(),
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
            clone_result: None,
                }
            },
        )
    });
    let rcpt = run_client_streaming_with_cancel(
        &mut client_stream,
        4242,
        nonce,
        &plan,
        Some(event_name),
        |_| {},
    )
    .expect("streaming client with cancel_event_name succeeds");
    assert!(rcpt.ok);
    helper.join().expect("join").expect("helper ok");
}

#[test]
fn c0_cancellation_token_trigger_and_poller_are_monotonic() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use diskops_proto::CancellationToken;

    let none_tok = CancellationToken::none();
    assert!(!none_tok.is_cancelled());
    let cloned = none_tok.clone();
    none_tok.trigger();
    assert!(none_tok.is_cancelled());
    assert!(cloned.is_cancelled());

    let manual = CancellationToken::new();
    assert!(!manual.is_cancelled());
    manual.trigger();
    assert!(manual.is_cancelled());
    assert!(manual.is_cancelled());

    // Poller-backed token latches true monotonically even if the external signal flips back.
    let external = Arc::new(AtomicBool::new(false));
    let poll_count = Arc::new(AtomicUsize::new(0));
    let ext_cb = Arc::clone(&external);
    let cnt_cb = Arc::clone(&poll_count);
    let polled = CancellationToken::with_poller(move || {
        cnt_cb.fetch_add(1, Ordering::SeqCst);
        ext_cb.load(Ordering::SeqCst)
    });

    assert!(!polled.is_cancelled());
    assert_eq!(poll_count.load(Ordering::SeqCst), 1);

    external.store(true, Ordering::SeqCst);
    assert!(polled.is_cancelled());
    assert_eq!(poll_count.load(Ordering::SeqCst), 2);

    // Flip external back to false: token must remain latched true without even re-polling.
    external.store(false, Ordering::SeqCst);
    assert!(polled.is_cancelled());
    assert_eq!(poll_count.load(Ordering::SeqCst), 2);
}
