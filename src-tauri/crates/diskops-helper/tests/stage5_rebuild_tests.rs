use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, LiveVolumeInfo, LockedVolumesToken, MemoryBlockDevice,
    MemoryDiskConfig, MemoryVolumeLocker, StaticRollbackPathResolver, VolumeLocker,
};
use diskops_helper::convert_codec::{
    lba_to_mbr_chs, GPT_STANDARD_ARRAY_BYTES, GPT_STANDARD_ENTRY_SIZE, GPT_TYPE_BASIC_DATA,
};
use diskops_helper::crud_ops::UnsupportedPartitionCrudBackend;
use diskops_helper::rebuild_ops::execute_rebuild_partition_table;
use diskops_helper::resize_ops::BackendIoError;
use diskops_helper::shift_ops::{PartitionShiftBackend, PartitionTableUpdateOutcome};
use diskops_helper::snapshot_ops::execute_plan;
use diskops_proto::{
    crc32_ieee, decode_and_verify_snapshot, DiskOpKind, DiskOpPlan, DiskOpPlanDraft,
    PartitionLocator, PartitionStyle, ProgressReporter, RebuildPartitionFsHint,
    RebuildPartitionSpec, RollbackPathContext, RollbackScope, SnapshotSourceOp,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const DISK_SIZE: usize = 64 * 1024 * 1024; // 64 MiB

fn cross_disk_resolver(target_disk: u32) -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: target_disk,
            backup_disk_numbers: vec![0],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: true,
            backup_volume_affected_by_op: false,
            backup_is_remote_or_unc: false,
        },
    }
}

fn make_vol(
    guid_suffix: &str,
    start_off: u64,
    len: u64,
    mps: Vec<&str>,
    fs: &str,
    bl: BitLockerProbeStatus,
) -> LiveVolumeInfo {
    let guid = format!(r"\\?\Volume{{{guid_suffix}}}\");
    let dev = guid.trim_end_matches('\\').to_string();
    LiveVolumeInfo {
        volume_guid_path: guid,
        device_path: dev,
        starting_offset: start_off,
        extent_length: len,
        extent_count: 1,
        filesystem: Some(fs.to_string()),
        mount_points: mps.into_iter().map(ToString::to_string).collect(),
        is_system_volume: false,
        bitlocker_probe: bl,
        bitlocker_diag: None,
    }
}

fn write_valid_ntfs_vbr(raw: &mut [u8], byte_off: usize, bps: u16, part_len_bytes: u64) {
    let total_secs = part_len_bytes / u64::from(bps);
    raw[byte_off + 3..byte_off + 11].copy_from_slice(b"NTFS    ");
    raw[byte_off + 11..byte_off + 13].copy_from_slice(&bps.to_le_bytes());
    raw[byte_off + 13] = 8; // 8 sectors per cluster
    raw[byte_off + 40..byte_off + 48].copy_from_slice(&total_secs.to_le_bytes());
    raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
}

fn write_valid_fat32_vbr(raw: &mut [u8], byte_off: usize, bps: u16, part_len_bytes: u64) {
    let total_secs = (part_len_bytes / u64::from(bps)) as u32;
    raw[byte_off + 11..byte_off + 13].copy_from_slice(&bps.to_le_bytes());
    raw[byte_off + 13] = 8; // SPC
    raw[byte_off + 14..byte_off + 16].copy_from_slice(&32u16.to_le_bytes()); // reserved
    raw[byte_off + 16] = 2; // FATs
    raw[byte_off + 17..byte_off + 19].copy_from_slice(&0u16.to_le_bytes()); // root entries
    raw[byte_off + 22..byte_off + 24].copy_from_slice(&0u16.to_le_bytes()); // SPF16
    raw[byte_off + 32..byte_off + 36].copy_from_slice(&total_secs.to_le_bytes());
    raw[byte_off + 36..byte_off + 40].copy_from_slice(&128u32.to_le_bytes()); // SPF32
    raw[byte_off + 82..byte_off + 90].copy_from_slice(b"FAT32   ");
    raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
}

fn write_mbr_entry(
    raw: &mut [u8],
    table_off: usize,
    slot: usize,
    boot: u8,
    pty: u8,
    start_lba: u32,
    sectors: u32,
) {
    let b = table_off + 446 + slot * 16;
    raw[b] = boot;
    raw[b + 1..b + 4].copy_from_slice(&lba_to_mbr_chs(u64::from(start_lba)));
    raw[b + 4] = pty;
    raw[b + 5..b + 8].copy_from_slice(&lba_to_mbr_chs(
        u64::from(start_lba) + u64::from(sectors).saturating_sub(1),
    ));
    raw[b + 8..b + 12].copy_from_slice(&start_lba.to_le_bytes());
    raw[b + 12..b + 16].copy_from_slice(&sectors.to_le_bytes());
}

type GptEntrySpec<'a> = (usize, [u8; 16], [u8; 16], u64, u64, u64, &'a str);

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

    // Protective MBR at LBA 0.
    raw[0..sec].fill(0);
    raw[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    raw[446 + 4] = 0xEE;
    raw[446 + 5..446 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    let mut arr = vec![0u8; GPT_STANDARD_ARRAY_BYTES];
    for &(slot, type_guid, uniq_guid, start_lba, end_lba, attrs, name) in entries {
        let off = slot * GPT_STANDARD_ENTRY_SIZE;
        arr[off..off + 16].copy_from_slice(&type_guid);
        arr[off + 16..off + 32].copy_from_slice(&uniq_guid);
        arr[off + 32..off + 40].copy_from_slice(&start_lba.to_le_bytes());
        arr[off + 40..off + 48].copy_from_slice(&end_lba.to_le_bytes());
        arr[off + 48..off + 56].copy_from_slice(&attrs.to_le_bytes());
        for (i, u) in name.encode_utf16().take(36).enumerate() {
            arr[off + 56 + i * 2..off + 56 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    let arr_crc = crc32_ieee(&arr);
    let write_hdr = |buf: &mut [u8], my_lba: u64, alt_lba: u64, entry_lba: u64| {
        buf.fill(0);
        buf[0..8].copy_from_slice(b"EFI PART");
        buf[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        buf[12..16].copy_from_slice(&92u32.to_le_bytes());
        buf[24..32].copy_from_slice(&my_lba.to_le_bytes());
        buf[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        buf[40..48].copy_from_slice(&first_usable.to_le_bytes());
        buf[48..56].copy_from_slice(&last_usable.to_le_bytes());
        buf[56..72].copy_from_slice(&disk_guid);
        buf[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        buf[80..84].copy_from_slice(&128u32.to_le_bytes());
        buf[84..88].copy_from_slice(&128u32.to_le_bytes());
        buf[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let hcrc = crc32_ieee(&buf[0..92]);
        buf[16..20].copy_from_slice(&hcrc.to_le_bytes());
    };

    raw[2 * sec..2 * sec + GPT_STANDARD_ARRAY_BYTES].copy_from_slice(&arr);
    raw[(backup_arr_lba as usize) * sec..(backup_arr_lba as usize) * sec + GPT_STANDARD_ARRAY_BYTES]
        .copy_from_slice(&arr);
    write_hdr(&mut raw[sec..2 * sec], 1, backup_hdr_lba, 2);
    write_hdr(
        &mut raw[(backup_hdr_lba as usize) * sec..(backup_hdr_lba as usize + 1) * sec],
        backup_hdr_lba,
        1,
        backup_arr_lba,
    );
}

struct MockShiftBackend {
    volumes: BTreeMap<(u64, u64), (String, Vec<String>)>,
    mount_owner: BTreeMap<String, String>,
    trace: Arc<Mutex<Vec<String>>>,
}

impl MockShiftBackend {
    fn new(trace: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            volumes: BTreeMap::new(),
            mount_owner: BTreeMap::new(),
            trace,
        }
    }

    fn insert_volume(&mut self, off: u64, len: u64, guid: &str, mps: Vec<&str>) {
        let list: Vec<String> = mps.into_iter().map(ToString::to_string).collect();
        for mp in &list {
            self.mount_owner
                .insert(mp.trim().to_ascii_uppercase(), guid.to_string());
        }
        self.volumes.insert((off, len), (guid.to_string(), list));
    }
}

impl PartitionShiftBackend for MockShiftBackend {
    fn update_partition_starting_offset(
        &mut self,
        _partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        _new_starting_offset: u64,
        _new_hidden_sectors: u32,
    ) -> Result<PartitionTableUpdateOutcome, BackendIoError> {
        Ok(PartitionTableUpdateOutcome::Updated)
    }

    fn find_volume_at_offset(
        &mut self,
        _disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(self.volumes.get(&(starting_offset, partition_length)).map(|(guid, mps)| {
            LiveVolumeInfo {
                volume_guid_path: guid.clone(),
                device_path: guid.trim_end_matches('\\').to_string(),
                starting_offset,
                extent_length: partition_length,
                extent_count: 1,
                filesystem: Some("NTFS".to_string()),
                mount_points: mps.clone(),
                is_system_volume: false,
                bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
                bitlocker_diag: None,
            }
        }))
    }

    fn restore_mount_point(
        &mut self,
        volume_guid_path: &str,
        mount_point: &str,
        _previous_volume_guid_path: Option<&str>,
    ) -> Result<(), BackendIoError> {
        let key = mount_point.trim().to_ascii_uppercase();
        if let Some(owner) = self.mount_owner.get(&key) {
            if !owner.eq_ignore_ascii_case(volume_guid_path) {
                return Err(BackendIoError::new(Some(145), "mount point conflict"));
            }
        }
        self.mount_owner.insert(key, volume_guid_path.to_string());
        for (guid, mps) in self.volumes.values_mut() {
            if guid.eq_ignore_ascii_case(volume_guid_path)
                && !mps.iter().any(|m| m.eq_ignore_ascii_case(mount_point))
            {
                mps.push(mount_point.to_string());
            }
        }
        self.trace
            .lock()
            .unwrap()
            .push(format!("mount:{mount_point}->{volume_guid_path}"));
        Ok(())
    }

    fn remove_mount_point_if_bound(
        &mut self,
        expected_volume_guid_path: &str,
        mount_point: &str,
    ) -> Result<(), BackendIoError> {
        let key = mount_point.trim().to_ascii_uppercase();
        if self
            .mount_owner
            .get(&key)
            .is_some_and(|o| o.eq_ignore_ascii_case(expected_volume_guid_path))
        {
            self.mount_owner.remove(&key);
        }
        Ok(())
    }

    fn sleep_ms(&self, _ms: u64) {}
}

struct DriftInjectingLocker {
    raw_target: *mut u8,
}

unsafe impl Send for DriftInjectingLocker {}

struct NoopToken;
impl LockedVolumesToken for NoopToken {}

impl VolumeLocker for DriftInjectingLocker {
    fn lock_and_dismount_all(
        &mut self,
        _volumes: &[LiveVolumeInfo],
    ) -> Result<Box<dyn LockedVolumesToken>, String> {
        // Flip a byte in LBA 0 while acquiring locks to simulate external partition-table TOCTOU.
        unsafe {
            *self.raw_target ^= 0xFF;
        }
        Ok(Box::new(NoopToken))
    }
}

#[test]
fn state_a_raw_disk_rebuild_gpt_then_undo_rollback_wipes_all_gpt_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("raw_undo.rslim-diskbak");
    let bak_str = bak.to_string_lossy().to_string();

    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        wmi_available: false, // Exercise RAW 0-volume Layer 1 fallback!
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    let p1_off = MIB;
    let p1_len = 16 * MIB;
    let p2_off = 17 * MIB;
    let p2_len = 16 * MIB;
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    write_valid_fat32_vbr(dev.raw_bytes_mut(), p2_off as usize, 512, p2_len);

    let fp = dev.compute_live_inspection().fingerprint;
    assert_eq!(fp.partition_style, PartitionStyle::Raw);

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "state-a-raw-gpt".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Gpt,
            preserve_existing_partitions: false,
            preserved_gpt_disk_guid: Some("12345678-1234-4123-8123-1234567890ab".to_string()),
            partitions_to_add: vec![
                RebuildPartitionSpec {
                    starting_offset: p1_off,
                    partition_length: p1_len,
                    fs_hint: RebuildPartitionFsHint::Ntfs,
                    gpt_type_guid: None,
                    gpt_unique_guid: None,
                    gpt_attributes: None,
                    gpt_name: Some("Recovered NTFS".to_string()),
                    mbr_type: None,
                },
                RebuildPartitionSpec {
                    starting_offset: p2_off,
                    partition_length: p2_len,
                    fs_hint: RebuildPartitionFsHint::Fat32,
                    gpt_type_guid: None,
                    gpt_unique_guid: None,
                    gpt_attributes: None,
                    gpt_name: Some("Recovered FAT32".to_string()),
                    mbr_type: None,
                },
            ],
            backup_path: bak_str.clone(),
        },
        backup_path: Some(bak_str.clone()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();

    let mut shift = MockShiftBackend::new(Arc::clone(&trace));
    shift.insert_volume(p1_off, p1_len, r"\\?\Volume{00000000-0000-0000-0000-000000000011}\", vec!["F:\\"]);
    // p2 intentionally has NO auto-assigned volume -> needs_drive_letter = true.

    let rcpt = execute_rebuild_partition_table(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut shift,
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "expected ok, got: {:?}", rcpt);
    let rb = rcpt.rebuild_result.expect("rebuild_result");
    assert_eq!(rb.source_style, PartitionStyle::Raw);
    assert_eq!(rb.target_style, PartitionStyle::Gpt);
    assert_eq!(rb.verified_live_style, PartitionStyle::Gpt);
    assert_eq!(rb.added_partition_count, 2);
    assert_eq!(rb.disk_id, "12345678-1234-4123-8123-1234567890ab");
    assert_eq!(rb.added_partitions[0].assigned_drive_letter.as_deref(), Some("F:"));
    assert!(!rb.added_partitions[0].needs_drive_letter);
    assert!(rb.added_partitions[1].assigned_drive_letter.is_none());
    assert!(rb.added_partitions[1].needs_drive_letter);

    // Verify LBA 0 was written STRICTLY LAST among all write events.
    let write_events: Vec<String> = dev
        .trace_log()
        .into_iter()
        .filter(|e| e.starts_with("write:"))
        .collect();
    assert!(write_events.len() >= 5, "writes: {write_events:?}");
    assert!(
        write_events.last().unwrap().starts_with("write:0:"),
        "LBA 0 must be written strictly last, got: {write_events:?}"
    );

    // Verify snapshot records RebuildPartitionTable & expected_post_op_partitions.
    let snap_bytes = std::fs::read(&bak).unwrap();
    let snap = decode_and_verify_snapshot(&snap_bytes).unwrap();
    assert_eq!(
        snap.manifest.source_operation,
        Some(SnapshotSourceOp::RebuildPartitionTable)
    );
    assert_eq!(
        snap.manifest.expected_post_op_partitions.as_ref().map(Vec::len),
        Some(2)
    );
    let snap_sha = rcpt.snapshot_sha256.unwrap();

    // Now test one-click undo rollback onto the rebuilt GPT disk -> wipes LBA 1..33 + tail GPT!
    dev.config_mut().wmi_available = true;
    let live_gpt_fp = dev.compute_live_inspection().fingerprint;
    assert_eq!(live_gpt_fp.partition_style, PartitionStyle::Gpt);

    let undo_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "state-a-undo".to_string(),
        target_disk_number: 7,
        expected_fingerprint: live_gpt_fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_str),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();

    let undo_rcpt = execute_plan(
        &undo_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
    );
    assert!(undo_rcpt.ok, "undo should pass P0-02: {:?}", undo_rcpt);

    // Confirm LBA 0..34 and trailing 33 sectors are completely wiped back to clean RAW.
    let raw = dev.raw_bytes();
    assert!(raw[0..34 * 512].iter().all(|&b| b == 0), "LBA 0..34 must be clean zero");
    assert!(
        raw[DISK_SIZE - 33 * 512..DISK_SIZE].iter().all(|&b| b == 0),
        "tail 33 GPT sectors must be clean zero"
    );
    assert_eq!(dev.compute_live_inspection().fingerprint.partition_style, PartitionStyle::Raw);
}

#[test]
fn state_a_undo_blocked_by_p002_after_post_rebuild_grow_or_add() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("raw_drift.rslim-diskbak");
    let bak_str = bak.to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    let p1_off = MIB;
    let p1_len = 16 * MIB;
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    let fp = dev.compute_live_inspection().fingerprint;

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rb-drift-prep".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Gpt,
            preserve_existing_partitions: false,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: p1_off,
                partition_length: p1_len,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: bak_str.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_rebuild_partition_table(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "{rcpt:?}");
    let snap_sha = rcpt.snapshot_sha256.unwrap();

    // Simulate user adding a second partition after rebuild -> P0-02 MUST block undo!
    let custom_disk_guid = [0x11; 16];
    write_gpt_layout(
        dev.raw_bytes_mut(),
        512,
        custom_disk_guid,
        &[
            (0, GPT_TYPE_BASIC_DATA, [0x22; 16], 2048, 2048 + 32768 - 1, 0, "P1"),
            (1, GPT_TYPE_BASIC_DATA, [0x33; 16], 40000, 40000 + 8192 - 1, 0, "NewP2"),
        ],
    );
    let drifted_fp = dev.compute_live_inspection().fingerprint;
    let undo_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "undo-drifted".to_string(),
        target_disk_number: 7,
        expected_fingerprint: drifted_fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_str.clone()),
        expected_snapshot_sha256: Some(snap_sha.clone()),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let denied = execute_plan(
        &undo_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
    );
    assert!(!denied.ok);
    assert_eq!(
        denied.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_REBUILD_DRIFT_BLOCKED")
    );

    // Simulate user growing P1 instead of adding P2 -> P0-02 MUST ALSO block undo!
    write_gpt_layout(
        dev.raw_bytes_mut(),
        512,
        custom_disk_guid,
        &[(0, GPT_TYPE_BASIC_DATA, [0x22; 16], 2048, 2048 + 40960 - 1, 0, "P1Grown")],
    );
    let grown_fp = dev.compute_live_inspection().fingerprint;
    let undo_grown_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "undo-grown".to_string(),
        target_disk_number: 7,
        expected_fingerprint: grown_fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(bak_str),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let denied_grown = execute_plan(
        &undo_grown_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
    );
    assert!(!denied_grown.ok);
    assert_eq!(
        denied_grown.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_REBUILD_DRIFT_BLOCKED")
    );
}

#[test]
fn state_b_gpt_preserves_surviving_entry_and_disk_guid_byte_for_byte() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("state_b_gpt.rslim-diskbak");
    let bak_str = bak.to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));

    let p1_off = MIB;
    let p1_len = 16 * MIB;
    let p2_off = 17 * MIB;
    let p2_len = 16 * MIB;
    let surviving_vol = make_vol(
        "00000000-0000-0000-0000-000000000001",
        p1_off,
        p1_len,
        vec!["D:\\"],
        "NTFS",
        BitLockerProbeStatus::NotEncrypted,
    );
    let cfg = MemoryDiskConfig {
        volumes: vec![surviving_vol],
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    let disk_guid = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x88, 0x99, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let p1_unique = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x47, 0x08, 0x89, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10];
    let p1_attrs = 0x8000_0000_0000_0000u64; // Preserve exact non-zero attribute bit!
    write_gpt_layout(
        dev.raw_bytes_mut(),
        512,
        disk_guid,
        &[(
            0,
            GPT_TYPE_BASIC_DATA,
            p1_unique,
            p1_off / 512,
            (p1_off + p1_len) / 512 - 1,
            p1_attrs,
            "MySurviving中文卷",
        )],
    );
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p2_off as usize, 512, p2_len);

    // Snapshot original slot 0 entry bytes before rebuild.
    let orig_slot0 = dev.raw_bytes()[2 * 512..2 * 512 + 128].to_vec();
    let orig_disk_guid = dev.raw_bytes()[512 + 56..512 + 72].to_vec();

    let fp = dev.compute_live_inspection().fingerprint;
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "state-b-gpt".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Gpt,
            preserve_existing_partitions: true,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: p2_off,
                partition_length: p2_len,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: Some("RestoredP2".to_string()),
                mbr_type: None,
            }],
            backup_path: bak_str,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();

    let mut shift = MockShiftBackend::new(Arc::clone(&trace));
    shift.insert_volume(p1_off, p1_len, r"\\?\Volume{00000000-0000-0000-0000-000000000091}\", vec![]);
    let rcpt = execute_rebuild_partition_table(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut shift,
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "{rcpt:?}");
    let rb = rcpt.rebuild_result.unwrap();
    assert_eq!(rb.preserved_existing_count, 1);
    assert_eq!(rb.added_partition_count, 1);
    assert_eq!(rb.restored_existing_mount_points, vec!["D:\\".to_string()]);

    // Surviving DiskGUID and 128B slot 0 entry MUST be 100% byte-for-byte identical.
    assert_eq!(&dev.raw_bytes()[512 + 56..512 + 72], orig_disk_guid.as_slice());
    assert_eq!(&dev.raw_bytes()[2 * 512..2 * 512 + 128], orig_slot0.as_slice());
    // Newly added partition placed strictly into slot 1.
    let slot1 = &dev.raw_bytes()[2 * 512 + 128..2 * 512 + 256];
    assert_eq!(&slot1[0..16], &GPT_TYPE_BASIC_DATA);
    assert_eq!(u64::from_le_bytes(slot1[32..40].try_into().unwrap()), p2_off / 512);
}

#[test]
fn state_b_mbr_blocks_extended_overlap_and_preserves_bootstrap_and_signature() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_str = tmp.path().join("state_b_mbr.rslim-diskbak").to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    // Write custom 0..444 bootstrap code + disk signature.
    for (i, b) in dev.raw_bytes_mut()[0..440].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    dev.raw_bytes_mut()[440..444].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    // Slot 0: MBR extended container 0x0F covering [2048, 2048 + 32768) (1 MiB .. 17 MiB).
    let ext_start = 2048u32;
    let ext_secs = 32768u32;
    write_mbr_entry(dev.raw_bytes_mut(), 0, 0, 0x00, 0x0F, ext_start, ext_secs);
    dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    // Minimal valid empty EBR at ext_start.
    dev.raw_bytes_mut()[(ext_start as usize) * 512 + 510..(ext_start as usize) * 512 + 512]
        .copy_from_slice(&[0x55, 0xAA]);

    let orig_prefix = dev.raw_bytes()[0..444].to_vec();
    let orig_slot0 = dev.raw_bytes()[446..462].to_vec();

    // Case A: candidate overlaps extended container -> MUST be rejected with zero writes!
    let overlap_off = 8 * MIB;
    let overlap_len = 4 * MIB;
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), overlap_off as usize, 512, overlap_len);
    let fp = dev.compute_live_inspection().fingerprint;
    let ov_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr-ext-overlap".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Mbr,
            preserve_existing_partitions: true,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: overlap_off,
                partition_length: overlap_len,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: bak_str.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let ov_rcpt = execute_rebuild_partition_table(
        &ov_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&ov_plan.op_id),
    );
    assert!(!ov_rcpt.ok);
    assert_eq!(ov_rcpt.error_code.as_deref(), Some("PARTITION_OVERLAP_BLOCKED"));

    // Case B: candidate outside extended container -> succeeds and preserves 0..444 + slot 0!
    let free_off = 20 * MIB;
    let free_len = 16 * MIB;
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), free_off as usize, 512, free_len);
    let fp2 = dev.compute_live_inspection().fingerprint;
    let ok_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr-ext-ok".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp2,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Mbr,
            preserve_existing_partitions: true,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: free_off,
                partition_length: free_len,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: bak_str,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let ok_rcpt = execute_rebuild_partition_table(
        &ok_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&ok_plan.op_id),
    );
    assert!(ok_rcpt.ok, "{ok_rcpt:?}");
    assert_eq!(&dev.raw_bytes()[0..444], orig_prefix.as_slice());
    assert_eq!(&dev.raw_bytes()[446..462], orig_slot0.as_slice());
    assert_eq!(dev.raw_bytes()[462 + 4], 0x07);
}

#[test]
fn state_a_mbr_rebuild_over_stale_gpt_wipes_old_gpt() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_str = tmp.path().join("mbr_wipe_gpt.rslim-diskbak").to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    let p1_off = 2 * MIB;
    let p1_len = 16 * MIB;
    write_gpt_layout(dev.raw_bytes_mut(), 512, [0x55; 16], &[]);
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p1_off as usize, 512, p1_len);

    let fp = dev.compute_live_inspection().fingerprint;
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr-wipe-gpt".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Mbr,
            preserve_existing_partitions: false,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: p1_off,
                partition_length: p1_len,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: bak_str,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_rebuild_partition_table(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "{rcpt:?}");
    let rb = rcpt.rebuild_result.unwrap();
    assert!(rb.old_gpt_wiped);
    assert_eq!(rb.verified_live_style, PartitionStyle::Mbr);
    assert_ne!(&dev.raw_bytes()[512..520], b"EFI PART");
    assert_ne!(&dev.raw_bytes()[DISK_SIZE - 512..DISK_SIZE - 504], b"EFI PART");
}

#[test]
fn security_red_lines_block_bitlocker_bad_vbr_4kn_mismatch_ldm_system_and_toctou() {
    let tmp = TempDir::new().expect("tempdir");
    let bak_str = tmp.path().join("sec_test.rslim-diskbak").to_string_lossy().to_string();
    let p1_off = MIB;
    let p1_len = 16 * MIB;

    let make_plan = |fp, op_id: &str| {
        DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: op_id.to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::RebuildPartitionTable {
                target_style: PartitionStyle::Gpt,
                preserve_existing_partitions: false,
                preserved_gpt_disk_guid: None,
                partitions_to_add: vec![RebuildPartitionSpec {
                    starting_offset: p1_off,
                    partition_length: p1_len,
                    fs_hint: RebuildPartitionFsHint::Ntfs,
                    gpt_type_guid: None,
                    gpt_unique_guid: None,
                    gpt_attributes: None,
                    gpt_name: None,
                    mbr_type: None,
                }],
                backup_path: bak_str.clone(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap()
    };

    // 1. Candidate with `-FVE-FS-` signature -> BITLOCKER_ACTIVE_BLOCKED, zero writes.
    let trace1 = Arc::new(Mutex::new(Vec::new()));
    let mut dev1 = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace1));
    dev1.raw_bytes_mut()[p1_off as usize + 3..p1_off as usize + 11].copy_from_slice(b"-FVE-FS-");
    let r1 = execute_rebuild_partition_table(
        &make_plan(dev1.compute_live_inspection().fingerprint, "sec-fve"),
        &mut dev1,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace1)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace1)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-fve"),
    );
    assert!(!r1.ok);
    assert_eq!(r1.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
    assert!(dev1.trace_log().iter().all(|e| !e.starts_with("write:")));

    // 2. Candidate with BitLocker To Go FAT32 GUID -> BITLOCKER_ACTIVE_BLOCKED, zero writes.
    let trace2 = Arc::new(Mutex::new(Vec::new()));
    let mut dev2 = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace2));
    let to_go_fat: [u8; 16] = [
        0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0,
        0x01,
    ];
    dev2.raw_bytes_mut()[p1_off as usize + 64..p1_off as usize + 80].copy_from_slice(&to_go_fat);
    let r2 = execute_rebuild_partition_table(
        &make_plan(dev2.compute_live_inspection().fingerprint, "sec-togo"),
        &mut dev2,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace2)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace2)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-togo"),
    );
    assert!(!r2.ok);
    assert_eq!(r2.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
    assert!(dev2.trace_log().iter().all(|e| !e.starts_with("write:")));

    // 3. All-zero / damaged $Boot -> CANDIDATE_VBR_VERIFICATION_FAILED, zero writes.
    let trace3 = Arc::new(Mutex::new(Vec::new()));
    let mut dev3 = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace3));
    let r3 = execute_rebuild_partition_table(
        &make_plan(dev3.compute_live_inspection().fingerprint, "sec-zero-vbr"),
        &mut dev3,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace3)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace3)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-zero-vbr"),
    );
    assert!(!r3.ok);
    assert_eq!(r3.error_code.as_deref(), Some("CANDIDATE_VBR_VERIFICATION_FAILED"));

    // 4. 512B NTFS VBR placed on a 4Kn disk -> CANDIDATE_VBR_VERIFICATION_FAILED, zero writes.
    let trace4 = Arc::new(Mutex::new(Vec::new()));
    let cfg4 = MemoryDiskConfig {
        logical_sector_size: 4096,
        physical_sector_size: 4096,
        ..Default::default()
    };
    let mut dev4 = MemoryBlockDevice::new(DISK_SIZE, cfg4)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace4));
    write_valid_ntfs_vbr(dev4.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    let r4 = execute_rebuild_partition_table(
        &make_plan(dev4.compute_live_inspection().fingerprint, "sec-4kn"),
        &mut dev4,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace4)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace4)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-4kn"),
    );
    assert!(!r4.ok);
    assert_eq!(r4.error_code.as_deref(), Some("CANDIDATE_VBR_VERIFICATION_FAILED"));

    // 5. Tail 1 MiB LDM PRIVHEAD -> LDM_DYNAMIC_DISK_BLOCKED, zero writes.
    let trace5 = Arc::new(Mutex::new(Vec::new()));
    let mut dev5 = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace5));
    write_valid_ntfs_vbr(dev5.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    let priv_off = DISK_SIZE - 16 * 512;
    dev5.raw_bytes_mut()[priv_off..priv_off + 8].copy_from_slice(b"PRIVHEAD");
    let r5 = execute_rebuild_partition_table(
        &make_plan(dev5.compute_live_inspection().fingerprint, "sec-ldm"),
        &mut dev5,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace5)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace5)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-ldm"),
    );
    assert!(!r5.ok);
    assert_eq!(r5.error_code.as_deref(), Some("LDM_DYNAMIC_DISK_BLOCKED"));

    // 6. System/boot disk -> SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED, zero writes.
    let trace6 = Arc::new(Mutex::new(Vec::new()));
    let cfg6 = MemoryDiskConfig {
        is_system_or_boot_disk: true,
        ..Default::default()
    };
    let mut dev6 = MemoryBlockDevice::new(DISK_SIZE, cfg6)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace6));
    write_valid_ntfs_vbr(dev6.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    let r6 = execute_rebuild_partition_table(
        &make_plan(dev6.compute_live_inspection().fingerprint, "sec-sys"),
        &mut dev6,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace6)),
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace6)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop("sec-sys"),
    );
    assert!(!r6.ok);
    assert_eq!(r6.error_code.as_deref(), Some("SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED"));

    // 7. Post-lock raw-sector drift TOCTOU -> FINGERPRINT_DRIFT_TOCTOU, zero writes.
    let trace7 = Arc::new(Mutex::new(Vec::new()));
    let cfg7 = MemoryDiskConfig {
        volumes: vec![make_vol(
            "00000000-0000-0000-0000-000000000077",
            p1_off,
            p1_len,
            vec!["G:\\"],
            "NTFS",
            BitLockerProbeStatus::NotEncrypted,
        )],
        ..Default::default()
    };
    let mut dev7 = MemoryBlockDevice::new(DISK_SIZE, cfg7)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace7));
    write_gpt_layout(
        dev7.raw_bytes_mut(),
        512,
        [0x77; 16],
        &[(0, GPT_TYPE_BASIC_DATA, [0x78; 16], p1_off / 512, (p1_off + p1_len) / 512 - 1, 0, "P1")],
    );
    write_valid_ntfs_vbr(dev7.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    write_valid_ntfs_vbr(dev7.raw_bytes_mut(), (17 * MIB) as usize, 512, 16 * MIB);

    let fp7 = dev7.compute_live_inspection().fingerprint;
    let plan7 = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "sec-toctou".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp7,
        operation: DiskOpKind::RebuildPartitionTable {
            target_style: PartitionStyle::Gpt,
            preserve_existing_partitions: true,
            preserved_gpt_disk_guid: None,
            partitions_to_add: vec![RebuildPartitionSpec {
                starting_offset: 17 * MIB,
                partition_length: 16 * MIB,
                fs_hint: RebuildPartitionFsHint::Ntfs,
                gpt_type_guid: None,
                gpt_unique_guid: None,
                gpt_attributes: None,
                gpt_name: None,
                mbr_type: None,
            }],
            backup_path: bak_str,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let mut drift_locker = DriftInjectingLocker {
        raw_target: dev7.raw_bytes_mut().as_mut_ptr(),
    };
    let r7 = execute_rebuild_partition_table(
        &plan7,
        &mut dev7,
        &mut drift_locker,
        &cross_disk_resolver(7),
        &mut MockShiftBackend::new(Arc::clone(&trace7)),
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&plan7.op_id),
    );
    assert!(!r7.ok);
    assert_eq!(r7.error_code.as_deref(), Some("FINGERPRINT_DRIFT_TOCTOU"));
    assert!(dev7.trace_log().iter().all(|e| !e.starts_with("write:")));
}

#[test]
fn disk0_system_disk_single_partition_delete_allows_unprotected_data_and_blocks_c() {
    let p1_off = MIB;
    let p1_len = 16 * MIB;
    let p2_off = 17 * MIB;
    let p2_len = 16 * MIB;
    let cfg = MemoryDiskConfig {
        disk_number: 0,
        is_system_or_boot_disk: true,
        volumes: vec![
            make_vol(
                "00000000-0000-0000-0000-000000000001",
                p1_off,
                p1_len,
                vec!["C:\\"],
                "NTFS",
                BitLockerProbeStatus::NotEncrypted,
            ),
            make_vol(
                "00000000-0000-0000-0000-000000000002",
                p2_off,
                p2_len,
                vec!["D:\\"],
                "NTFS",
                BitLockerProbeStatus::NotEncrypted,
            ),
        ],
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg).unwrap();
    write_gpt_layout(
        dev.raw_bytes_mut(),
        512,
        [0x12; 16],
        &[
            (0, GPT_TYPE_BASIC_DATA, [0x21; 16], p1_off / 512, (p1_off + p1_len) / 512 - 1, 0, "OS"),
            (1, GPT_TYPE_BASIC_DATA, [0x22; 16], p2_off / 512, (p2_off + p2_len) / 512 - 1, 0, "Data"),
        ],
    );
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p1_off as usize, 512, p1_len);
    write_valid_ntfs_vbr(dev.raw_bytes_mut(), p2_off as usize, 512, p2_len);
    let fp = dev.compute_live_inspection().fingerprint;

    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("sys_del.rslim-diskbak").to_string_lossy().to_string();

    // Unprotected D: on Disk 0 MUST pass Phase 1/2 guards!
    let del_d = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "sys-del-d".to_string(),
        target_disk_number: 0,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::DeletePartition {
            target: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: p2_off,
                expected_partition_length: p2_len,
            },
            backup_path: bak.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    assert!(
        diskops_helper::guards::run_preflight_guards(&del_d, &mut dev).is_ok(),
        "Disk 0 unprotected data partition D: must not be falsely blocked by system_disk_forbidden"
    );

    // Protected C: on Disk 0 MUST be hard-blocked by execute_delete_partition!
    let del_c = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "sys-del-c".to_string(),
        target_disk_number: 0,
        expected_fingerprint: fp,
        operation: DiskOpKind::DeletePartition {
            target: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: p1_off,
                expected_partition_length: p1_len,
            },
            backup_path: bak,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_c = diskops_helper::crud_ops::execute_delete_partition(
        &del_c,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &StaticRollbackPathResolver {
            context: RollbackPathContext {
                target_disk_number: 0,
                backup_disk_numbers: vec![1],
                backup_path_has_reparse_or_symlink: false,
                backup_is_on_online_system_volume: false,
                backup_volume_affected_by_op: false,
                backup_is_remote_or_unc: false,
            },
        },
        &mut UnsupportedPartitionCrudBackend,
        &ProgressReporter::noop(&del_c.op_id),
    );
    assert!(!rcpt_c.ok);
    assert_eq!(
        rcpt_c.error_code.as_deref(),
        Some("PROTECTED_SYSTEM_VOLUME_BLOCKED")
    );
}
