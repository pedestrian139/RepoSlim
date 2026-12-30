use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveDiskInspection, LiveVolumeInfo, MemoryBlockDevice,
    MemoryDiskConfig, MemoryVolumeLocker, StaticRollbackPathResolver,
};
use diskops_helper::convert_codec::{
    build_gpt_from_mbr, build_mbr_from_gpt, detect_mbr_type_from_vbr, format_mixed_endian_guid,
    guid_v4_from_random_bytes, lba_to_mbr_chs, read_and_parse_gpt_table,
    GPT_STANDARD_ARRAY_BYTES, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_LINUX_DATA, GPT_TYPE_MSR,
    GPT_TYPE_WINRE,
};
use diskops_helper::convert_ops::execute_partition_style_convert;
use diskops_helper::resize_ops::BackendIoError;
use diskops_helper::shift_ops::{PartitionShiftBackend, PartitionTableUpdateOutcome};
use diskops_helper::snapshot_ops::execute_plan;
use diskops_proto::{
    crc32_ieee, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, PartitionStyle, ProgressReporter,
    RollbackPathContext, RollbackScope,
};
use tempfile::TempDir;

fn det_rng16(counter: Arc<Mutex<u8>>) -> impl FnMut() -> Result<[u8; 16], String> {
    move || {
        let mut g = counter.lock().unwrap();
        *g = g.wrapping_add(1);
        let v = *g;
        let mut out = [0u8; 16];
        for (i, b) in out.iter_mut().enumerate() {
            *b = v.wrapping_mul(17).wrapping_add(i as u8);
        }
        Ok(out)
    }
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

fn same_disk_resolver() -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: 7,
            backup_disk_numbers: vec![7],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: false,
            backup_volume_affected_by_op: true,
            backup_is_remote_or_unc: false,
        },
    }
}

fn make_vol(
    guid_suffix: &str,
    start_off: u64,
    len: u64,
    mp: Option<&str>,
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
        mount_points: mp.into_iter().map(|s| s.to_string()).collect(),
        is_system_volume: false,
        bitlocker_probe: bl,
        bitlocker_diag: None,
    }
}

fn write_clean_vbr(raw: &mut [u8], byte_off: usize, kind: &str) {
    match kind {
        "NTFS" => {
            raw[byte_off + 3..byte_off + 11].copy_from_slice(b"NTFS    ");
            raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        "EXFAT" => {
            raw[byte_off + 3..byte_off + 11].copy_from_slice(b"EXFAT   ");
            raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        "FAT32" => {
            raw[byte_off + 82..byte_off + 90].copy_from_slice(b"FAT32   ");
            raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        "FAT16" => {
            raw[byte_off + 54..byte_off + 62].copy_from_slice(b"FAT16   ");
            raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        "REFS" => {
            raw[byte_off + 3..byte_off + 11].copy_from_slice(b"ReFS\0\0\0\0");
            raw[byte_off + 510..byte_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        _ => {}
    }
}

fn write_mbr_entry(raw: &mut [u8], table_off: usize, slot: usize, boot: u8, pty: u8, start: u32, len: u32) {
    let b = table_off + 446 + slot * 16;
    raw[b] = boot;
    raw[b + 1..b + 4].copy_from_slice(&lba_to_mbr_chs(u64::from(start)));
    raw[b + 4] = pty;
    raw[b + 5..b + 8].copy_from_slice(&lba_to_mbr_chs(u64::from(start) + u64::from(len).saturating_sub(1)));
    raw[b + 8..b + 12].copy_from_slice(&start.to_le_bytes());
    raw[b + 12..b + 16].copy_from_slice(&len.to_le_bytes());
}

struct MockShiftBackend {
    /// Maps `(starting_offset, length)` -> `(new_volume_guid, current_mount_points)`.
    volumes: BTreeMap<(u64, u64), (String, Vec<String>)>,
    /// Tracks `mount_point_upper` -> `bound_guid`.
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

    fn insert_new_volume(&mut self, off: u64, len: u64, new_guid: &str, auto_mps: Vec<&str>) {
        let mps: Vec<String> = auto_mps.into_iter().map(|s| s.to_string()).collect();
        for mp in &mps {
            self.mount_owner
                .insert(mp.trim().to_ascii_uppercase(), new_guid.to_string());
        }
        self.volumes.insert((off, len), (new_guid.to_string(), mps));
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
                return Err(BackendIoError::new(
                    Some(145),
                    format!("mount point {mount_point} still held by {owner}"),
                ));
            }
        }
        self.mount_owner
            .insert(key, volume_guid_path.to_string());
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
            for (guid, mps) in self.volumes.values_mut() {
                if guid.eq_ignore_ascii_case(expected_volume_guid_path) {
                    mps.retain(|m| !m.eq_ignore_ascii_case(mount_point));
                }
            }
            self.trace
                .lock()
                .unwrap()
                .push(format!("unmount:{mount_point}:{expected_volume_guid_path}"));
        }
        Ok(())
    }

    fn sleep_ms(&self, _ms: u64) {}
}

fn seal_convert_plan(
    dev: &mut MemoryBlockDevice,
    op_id: &str,
    op: DiskOpKind,
) -> DiskOpPlan {
    let live = dev.compute_live_inspection();
    DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: op_id.to_string(),
        target_disk_number: dev.disk_number(),
        expected_fingerprint: live.fingerprint,
        operation: op,
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .expect("seal convert plan")
}

// ============================================================================
// 1. Primitive & GUID / CRC32 / CHS Tests
// ============================================================================

#[test]
fn crc32_mixed_endian_guids_v4_and_mbr_chs_match_specs() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    assert_eq!(
        format_mixed_endian_guid(&GPT_TYPE_BASIC_DATA),
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
    );
    assert_eq!(
        format_mixed_endian_guid(&GPT_TYPE_LINUX_DATA),
        "0fc63daf-8483-4772-8e79-3d69d8477de4"
    );
    assert_eq!(
        format_mixed_endian_guid(&GPT_TYPE_ESP),
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
    );
    assert_eq!(
        format_mixed_endian_guid(&GPT_TYPE_MSR),
        "e3c9e316-0b5c-4db8-817d-f92df00215ae"
    );
    assert_eq!(
        format_mixed_endian_guid(&GPT_TYPE_WINRE),
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
    );

    let g = guid_v4_from_random_bytes([0u8; 16]);
    assert_eq!(g[7] >> 4, 0x4);
    assert_eq!(g[8] >> 6, 0b10);
    let formatted = format_mixed_endian_guid(&g);
    assert_eq!(&formatted[14..15], "4");

    assert_eq!(lba_to_mbr_chs(0), [0, 1, 0]);
    assert_eq!(lba_to_mbr_chs(1), [0, 2, 0]);
    assert_eq!(lba_to_mbr_chs(1024 * 255 * 63), [0xFE, 0xFF, 0xFF]);
    assert_eq!(lba_to_mbr_chs(u64::from(u32::MAX)), [0xFE, 0xFF, 0xFF]);
}

// ============================================================================
// 2. MBR (+EBR 2 logical partitions) -> GPT -> Snapshot Rollback & Swap Rebind
// ============================================================================

#[test]
fn mbr_with_ebr_chain_flattens_to_gpt_rebinds_swapped_letters_and_restores_snapshot() {
    let total_lbas = 4096usize;
    let sec = 512usize;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        volumes: vec![
            make_vol("OLD-1", 64 * 512, 400 * 512, Some("F:\\"), "NTFS", BitLockerProbeStatus::NotEncrypted),
            make_vol("OLD-2", 600 * 512, 400 * 512, Some("G:\\"), "NTFS", BitLockerProbeStatus::NotEncrypted),
            make_vol("OLD-3", 1100 * 512, 400 * 512, Some("H:\\"), "FAT32", BitLockerProbeStatus::NotEncrypted),
        ],
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(total_lbas * sec, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));

    {
        let raw = dev.raw_bytes_mut();
        raw[440..444].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        // Slot 0: Primary NTFS [64, 463]
        write_mbr_entry(raw, 0, 0, 0x00, 0x07, 64, 400);
        write_clean_vbr(raw, 64 * sec, "NTFS");
        // Slot 1: Extended container 0x0F [550, 2549]
        write_mbr_entry(raw, 0, 1, 0x00, 0x0F, 550, 2000);
        raw[510..512].copy_from_slice(&[0x55, 0xAA]);

        // EBR 1 at LBA 550: logical NTFS at +50 -> abs 600, len 400; next EBR at ext_base + 500 = 1050
        write_mbr_entry(raw, 550 * sec, 0, 0x00, 0x07, 50, 400);
        write_mbr_entry(raw, 550 * sec, 1, 0x00, 0x05, 500, 500);
        raw[550 * sec + 510..550 * sec + 512].copy_from_slice(&[0x55, 0xAA]);
        write_clean_vbr(raw, 600 * sec, "NTFS");

        // EBR 2 at LBA 1050: logical FAT32 at +50 -> abs 1100, len 400; end of chain
        write_mbr_entry(raw, 1050 * sec, 0, 0x00, 0x0C, 50, 400);
        raw[1050 * sec + 510..1050 * sec + 512].copy_from_slice(&[0x55, 0xAA]);
        write_clean_vbr(raw, 1100 * sec, "FAT32");
    }

    let original_bytes = dev.raw_bytes().to_vec();
    let tmp = TempDir::new().unwrap();
    let snap_path = tmp.path().join("mbr_ebr.rslim-diskbak");
    let snap_str = snap_path.to_string_lossy().into_owned();

    let plan = seal_convert_plan(
        &mut dev,
        "op_mbr_ebr_to_gpt",
        DiskOpKind::ConvertMbrToGpt {
            backup_path: snap_str.clone(),
        },
    );
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();
    let mut shift_backend = MockShiftBackend::new(Arc::clone(&trace));
    // Deliberately assign swapped temporary letters (G: on vol 1, F: on vol 2) to test Pass 1!
    shift_backend.insert_new_volume(64 * 512, 400 * 512, r"\\?\Volume{NEW-1}\", vec!["G:\\"]);
    shift_backend.insert_new_volume(600 * 512, 400 * 512, r"\\?\Volume{NEW-2}\", vec!["F:\\"]);
    shift_backend.insert_new_volume(1100 * 512, 400 * 512, r"\\?\Volume{NEW-3}\", vec![]);

    let reporter = ProgressReporter::noop(&plan.op_id);

    let receipt = execute_partition_style_convert(
        &plan,
        &mut dev,
        &mut locker,
        &resolver,
        &mut shift_backend,
        &reporter,
    );
    assert!(receipt.ok, "convert failed: {:?}", receipt.message);
    let res = receipt.convert_result.expect("convert_result populated");
    assert_eq!(res.source_style, PartitionStyle::Mbr);
    assert_eq!(res.target_style, PartitionStyle::Gpt);
    assert_eq!(res.converted_partition_count, 3);
    assert_eq!(res.flattened_logical_count, 2);
    assert!(!res.old_gpt_wiped);
    assert_eq!(res.verified_live_style, PartitionStyle::Gpt);
    assert_eq!(res.restored_mount_points, vec!["F:\\", "G:\\", "H:\\"]);
    assert_eq!(
        shift_backend.mount_owner.get("F:\\").map(String::as_str),
        Some(r"\\?\Volume{NEW-1}\")
    );
    assert_eq!(
        shift_backend.mount_owner.get("G:\\").map(String::as_str),
        Some(r"\\?\Volume{NEW-2}\")
    );
    assert_eq!(
        shift_backend.mount_owner.get("H:\\").map(String::as_str),
        Some(r"\\?\Volume{NEW-3}\")
    );

    // Verify Protective MBR (LBA 0) was written strictly LAST among writes before unlock.
    let tr = trace.lock().unwrap().clone();
    let write_ops: Vec<&String> = tr.iter().filter(|e| e.starts_with("write:")).collect();
    assert_eq!(write_ops.len(), 5);
    assert!(write_ops[4].starts_with("write:0:512"), "LBA 0 must be written last: {write_ops:?}");
    let first_write_idx = tr.iter().position(|e| e.starts_with("write:")).unwrap();
    let unlock_idx = tr.iter().position(|e| e.starts_with("unlock:")).unwrap();
    let update_idx = tr.iter().position(|e| e == "update_properties").unwrap();
    assert!(first_write_idx < unlock_idx && unlock_idx < update_idx);

    // Verify GPT CRC32 and flattened partition offsets.
    let parsed_gpt = read_and_parse_gpt_table(&mut dev).expect("valid GPT");
    assert_eq!(parsed_gpt.partitions.len(), 3);
    assert_eq!(parsed_gpt.partitions[0].start_lba, 64);
    assert_eq!(parsed_gpt.partitions[1].start_lba, 600);
    assert_eq!(parsed_gpt.partitions[2].start_lba, 1100);

    // Round-trip rollback using the auto-captured `.rslim-diskbak` snapshot.
    let snap_sha = receipt.snapshot_sha256.expect("snapshot sha");
    let restore_live = dev.compute_live_inspection();
    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "op_restore_mbr_ebr".to_string(),
        target_disk_number: dev.disk_number(),
        expected_fingerprint: restore_live.fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(snap_str),
        expected_snapshot_sha256: Some(snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let r_rec = execute_plan(&restore_plan, &mut dev, &mut locker, &resolver);
    assert!(r_rec.ok, "snapshot restore failed: {:?}", r_rec.message);
    assert_eq!(dev.compute_live_inspection().fingerprint.partition_style, PartitionStyle::Mbr);
    // Original LBA 0 & EBR sectors must match byte-for-byte, AND stale GPT headers/arrays must be wiped!
    assert_eq!(&dev.raw_bytes()[0..512], &original_bytes[0..512]);
    assert_eq!(&dev.raw_bytes()[550 * sec..551 * sec], &original_bytes[550 * sec..551 * sec]);
    assert_eq!(&dev.raw_bytes()[1050 * sec..1051 * sec], &original_bytes[1050 * sec..1051 * sec]);
    assert!(dev.raw_bytes()[512..34 * 512].iter().all(|&b| b == 0), "stale primary GPT must be wiped on MBR restore");
    assert!(
        dev.raw_bytes()[(total_lbas - 33) * 512..total_lbas * 512].iter().all(|&b| b == 0),
        "stale backup GPT must be wiped on MBR restore"
    );
}

// ============================================================================
// 3. MBR -> GPT -> MBR Round-Trip (NTFS, exFAT, FAT32, Linux 0x83) + Old GPT Wipe
// ============================================================================

#[test]
fn mbr_to_gpt_to_mbr_round_trip_preserves_types_and_wipes_old_gpt() {
    let total_lbas = 4096usize;
    let sec = 512usize;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        volumes: vec![
            make_vol("V1", 64 * 512, 400 * 512, Some("F:\\"), "NTFS", BitLockerProbeStatus::NotEncrypted),
            make_vol("V2", 500 * 512, 400 * 512, Some("G:\\"), "EXFAT", BitLockerProbeStatus::NotEncrypted),
            make_vol("V3", 1000 * 512, 400 * 512, Some("H:\\"), "FAT32", BitLockerProbeStatus::NotEncrypted),
        ],
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(total_lbas * sec, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));
    {
        let raw = dev.raw_bytes_mut();
        raw[440..444].copy_from_slice(&0x1357_2468u32.to_le_bytes());
        write_mbr_entry(raw, 0, 0, 0x00, 0x07, 64, 400);
        write_clean_vbr(raw, 64 * sec, "NTFS");
        write_mbr_entry(raw, 0, 1, 0x00, 0x07, 500, 400);
        write_clean_vbr(raw, 500 * sec, "EXFAT");
        write_mbr_entry(raw, 0, 2, 0x00, 0x0C, 1000, 400);
        write_clean_vbr(raw, 1000 * sec, "FAT32");
        write_mbr_entry(raw, 0, 3, 0x00, 0x83, 1500, 400);
        raw[510..512].copy_from_slice(&[0x55, 0xAA]);
    }

    let tmp = TempDir::new().unwrap();
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver();
    let mut shift_backend = MockShiftBackend::new(Arc::clone(&trace));
    let noop = ProgressReporter::noop("rt");

    // Step 1: MBR -> GPT
    let p1 = seal_convert_plan(
        &mut dev,
        "rt_to_gpt",
        DiskOpKind::ConvertMbrToGpt {
            backup_path: tmp.path().join("s1.rslim-diskbak").to_string_lossy().into_owned(),
        },
    );
    let r1 = execute_partition_style_convert(&p1, &mut dev, &mut locker, &resolver, &mut shift_backend, &noop);
    assert!(r1.ok, "MBR->GPT failed: {:?}", r1.message);
    assert_eq!(r1.convert_result.unwrap().converted_partition_count, 4);

    // Step 2: GPT -> MBR
    let p2 = seal_convert_plan(
        &mut dev,
        "rt_to_mbr",
        DiskOpKind::ConvertGptToMbr {
            backup_path: tmp.path().join("s2.rslim-diskbak").to_string_lossy().into_owned(),
        },
    );
    let r2 = execute_partition_style_convert(&p2, &mut dev, &mut locker, &resolver, &mut shift_backend, &noop);
    assert!(r2.ok, "GPT->MBR failed: {:?}", r2.message);
    let cr2 = r2.convert_result.unwrap();
    assert!(cr2.old_gpt_wiped);
    assert_eq!(cr2.converted_partition_count, 4);
    assert_eq!(cr2.verified_live_style, PartitionStyle::Mbr);

    let raw = dev.raw_bytes();
    assert_eq!(&raw[510..512], &[0x55, 0xAA]);
    let new_sig = u32::from_le_bytes(raw[440..444].try_into().unwrap());
    assert_ne!(new_sig, 0);
    // Exact MBR types and non-bootable flags.
    let expected_slots = [(64u32, 400u32, 0x07u8), (500, 400, 0x07), (1000, 400, 0x0C), (1500, 400, 0x83)];
    for (slot, (st, len, pty)) in expected_slots.into_iter().enumerate() {
        let b = 446 + slot * 16;
        assert_eq!(raw[b], 0x00);
        assert_eq!(raw[b + 4], pty);
        assert_eq!(u32::from_le_bytes(raw[b + 8..b + 12].try_into().unwrap()), st);
        assert_eq!(u32::from_le_bytes(raw[b + 12..b + 16].try_into().unwrap()), len);
    }
    // Primary GPT (LBA 1..34) and Backup GPT (total_lbas - 33 .. total_lbas) MUST be 100% zeros!
    assert!(raw[512..34 * 512].iter().all(|&b| b == 0), "primary GPT not fully wiped");
    assert!(
        raw[(total_lbas - 33) * 512..total_lbas * 512].iter().all(|&b| b == 0),
        "backup GPT not fully wiped"
    );
}

// ============================================================================
// 4. Sparse 3 TiB (> 2 TiB) GPT -> MBR Rejection & 4Kn Handling
// ============================================================================

struct SparseBlockDevice {
    length_bytes: u64,
    sector_size: u32,
    sectors: BTreeMap<u64, Vec<u8>>,
}

impl BlockDevice for SparseBlockDevice {
    fn disk_number(&self) -> u32 { 9 }
    fn disk_length_bytes(&self) -> u64 { self.length_bytes }
    fn logical_sector_size(&self) -> u32 { self.sector_size }
    fn physical_sector_size(&self) -> u32 { 4096 }
    fn is_virtual_disk(&self) -> bool { true }
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let sec = u64::from(self.sector_size);
        let mut cur = 0usize;
        while cur < buf.len() {
            let abs = byte_offset + cur as u64;
            let lba = abs / sec;
            let chunk = self.sector_size as usize;
            if let Some(data) = self.sectors.get(&lba) {
                buf[cur..cur + chunk].copy_from_slice(data);
            } else {
                buf[cur..cur + chunk].fill(0);
            }
            cur += chunk;
        }
        Ok(())
    }
    fn write_exact_at(&mut self, _byte_offset: u64, _data: &[u8]) -> Result<(), String> {
        panic!("must never write during rejected conversion");
    }
    fn flush(&mut self) -> Result<(), String> { Ok(()) }
    fn update_properties(&mut self) -> Result<(), String> { Ok(()) }
    fn query_live_inspection(&mut self) -> Result<LiveDiskInspection, String> {
        unimplemented!()
    }
}

#[test]
fn sparse_3tb_gpt_rejects_mbr_conversion_with_2tb_limit() {
    let three_tib_lbas = (3u64 * 1024 * 1024 * 1024 * 1024) / 512;
    let parsed_straddle = diskops_helper::convert_codec::ParsedGptTable {
        first_usable_lba: 34,
        last_usable_lba: three_tib_lbas - 34,
        primary_entry_lba: 2,
        primary_array_sectors: 32,
        backup_header_lba: three_tib_lbas - 1,
        backup_entry_lba: three_tib_lbas - 33,
        backup_array_sectors: 32,
        partitions: vec![diskops_helper::convert_codec::ParsedGptPartition {
            type_guid: GPT_TYPE_BASIC_DATA,
            unique_guid: [1; 16],
            start_lba: 2048,
            end_lba_inclusive: u64::from(u32::MAX) + 100, // Straddles 2 TiB!
            attributes: 0,
            name_utf16le: [0; 72],
        }],
    };
    let err1 = build_mbr_from_gpt(&parsed_straddle, &[0x07], three_tib_lbas, 512, [1, 2, 3, 4])
        .expect_err("straddling 2 TiB must fail");
    assert_eq!(err1.error_code(), "GPT_EXCEEDS_MBR_2TB_LIMIT");

    let parsed_high_start = diskops_helper::convert_codec::ParsedGptTable {
        partitions: vec![diskops_helper::convert_codec::ParsedGptPartition {
            type_guid: GPT_TYPE_LINUX_DATA,
            unique_guid: [2; 16],
            start_lba: u64::from(u32::MAX) + 1,
            end_lba_inclusive: u64::from(u32::MAX) + 2048,
            attributes: 0,
            name_utf16le: [0; 72],
        }],
        ..parsed_straddle
    };
    let err2 = build_mbr_from_gpt(&parsed_high_start, &[0x83], three_tib_lbas, 512, [1, 2, 3, 4])
        .expect_err("start_lba > u32::MAX must fail");
    assert_eq!(err2.error_code(), "GPT_EXCEEDS_MBR_2TB_LIMIT");

    // Also verify high-level device path handles sparse 3 TiB without allocating 3 TiB RAM.
    let mut sparse = SparseBlockDevice {
        length_bytes: three_tib_lbas * 512,
        sector_size: 512,
        sectors: BTreeMap::new(),
    };
    let img = build_gpt_from_mbr(
        &[diskops_helper::convert_codec::ParsedMbrPartition {
            mbr_type: 0x07,
            boot_indicator: 0x00,
            start_lba: 2048,
            sector_count: 1024,
            is_logical: false,
        }],
        three_tib_lbas,
        512,
        det_rng16(Arc::new(Mutex::new(1))),
    )
    .expect("build protective GPT for 3 TiB");
    assert_eq!(img.new_disk_id.len(), 36);
    for step in &img.write_steps {
        for (idx, chunk) in step.data.as_chunks::<512>().0.iter().enumerate() {
            sparse
                .sectors
                .insert((step.byte_offset / 512) + idx as u64, chunk.to_vec());
        }
    }
    let parsed_on_sparse = read_and_parse_gpt_table(&mut sparse).expect("read sparse GPT");
    assert_eq!(parsed_on_sparse.last_usable_lba, three_tib_lbas - 34);
}

#[test]
fn gpt_4kn_rejects_mbr_while_mbr_4kn_converts_to_gpt_with_first_usable_6() {
    let total_lbas = 2048u64;
    let img = build_gpt_from_mbr(
        &[diskops_helper::convert_codec::ParsedMbrPartition {
            mbr_type: 0x07,
            boot_indicator: 0x00,
            start_lba: 6,
            sector_count: 100,
            is_logical: false,
        }],
        total_lbas,
        4096,
        det_rng16(Arc::new(Mutex::new(5))),
    )
    .expect("4Kn MBR at LBA 6 converts to GPT");
    assert_eq!(img.first_usable_lba, 6);
    assert_eq!(img.last_usable_lba, total_lbas - 6);

    let dummy_gpt = diskops_helper::convert_codec::ParsedGptTable {
        first_usable_lba: 6,
        last_usable_lba: total_lbas - 6,
        primary_entry_lba: 2,
        primary_array_sectors: 4,
        backup_header_lba: total_lbas - 1,
        backup_entry_lba: total_lbas - 5,
        backup_array_sectors: 4,
        partitions: vec![],
    };
    let err = build_mbr_from_gpt(&dummy_gpt, &[], total_lbas, 4096, [1, 2, 3, 4])
        .expect_err("4Kn GPT -> MBR must fail");
    assert_eq!(err.error_code(), "MBR_4KN_UNSUPPORTED");
}

// ============================================================================
// 5. Geometry Gaps, >4 Partitions, Unknown Types, Wipe Overlap Assertion
// ============================================================================

#[test]
fn geometry_gaps_too_many_partitions_unknown_types_and_wipe_overlap_are_blocked() {
    let rng_ctr = Arc::new(Mutex::new(9u8));
    // Head gap < 34
    let e_head = build_gpt_from_mbr(
        &[diskops_helper::convert_codec::ParsedMbrPartition {
            mbr_type: 0x07,
            boot_indicator: 0x00,
            start_lba: 20,
            sector_count: 200,
            is_logical: false,
        }],
        2048,
        512,
        det_rng16(Arc::clone(&rng_ctr)),
    )
    .unwrap_err();
    assert_eq!(e_head.error_code(), "MBR_TO_GPT_INSUFFICIENT_HEAD_GAP");

    // Tail gap < 33 (ends at 2037 => 10 sectors left out of 2048)
    let e_tail = build_gpt_from_mbr(
        &[diskops_helper::convert_codec::ParsedMbrPartition {
            mbr_type: 0x07,
            boot_indicator: 0x00,
            start_lba: 64,
            sector_count: 2038 - 64,
            is_logical: false,
        }],
        2048,
        512,
        det_rng16(Arc::clone(&rng_ctr)),
    )
    .unwrap_err();
    assert_eq!(e_tail.error_code(), "MBR_TO_GPT_INSUFFICIENT_TAIL_GAP");

    // Unknown MBR types (0xA5 FreeBSD, 0xEF EFI, 0xEE Protective)
    for bad_type in [0xA5u8, 0xEF, 0xEE] {
        let e = build_gpt_from_mbr(
            &[diskops_helper::convert_codec::ParsedMbrPartition {
                mbr_type: bad_type,
                boot_indicator: 0x00,
                start_lba: 64,
                sector_count: 100,
                is_logical: false,
            }],
            2048,
            512,
            det_rng16(Arc::clone(&rng_ctr)),
        )
        .unwrap_err();
        assert_eq!(e.error_code(), "UNSUPPORTED_PARTITION_TYPE_FOR_CONVERT");
    }

    // 5 GPT partitions -> GPT_TOO_MANY_PARTITIONS_FOR_MBR
    let five_parts: Vec<_> = (0..5u64)
        .map(|i| diskops_helper::convert_codec::ParsedGptPartition {
            type_guid: GPT_TYPE_BASIC_DATA,
            unique_guid: [i as u8 + 1; 16],
            start_lba: 100 + i * 200,
            end_lba_inclusive: 200 + i * 200,
            attributes: 0,
            name_utf16le: [0; 72],
        })
        .collect();
    let gpt5 = diskops_helper::convert_codec::ParsedGptTable {
        first_usable_lba: 34,
        last_usable_lba: 4000 - 34,
        primary_entry_lba: 2,
        primary_array_sectors: 32,
        backup_header_lba: 3999,
        backup_entry_lba: 3967,
        backup_array_sectors: 32,
        partitions: five_parts,
    };
    let e5 = build_mbr_from_gpt(&gpt5, &[0x07; 5], 4000, 512, [1, 2, 3, 4]).unwrap_err();
    assert_eq!(e5.error_code(), "GPT_TOO_MANY_PARTITIONS_FOR_MBR");

    // Unrecognized non-empty VBR (ReFS) -> Fail-Closed
    let mut refs_vbr = [0u8; 512];
    write_clean_vbr(&mut refs_vbr, 0, "REFS");
    assert_eq!(
        detect_mbr_type_from_vbr(&refs_vbr).unwrap_err().error_code(),
        "UNSUPPORTED_PARTITION_TYPE_FOR_CONVERT"
    );

    // Corrupted GPT whose partition overlaps wipe range [1, 34) -> WIPE_RANGE_OVERLAPS_DATA
    let bad_overlap_gpt = diskops_helper::convert_codec::ParsedGptTable {
        first_usable_lba: 34,
        last_usable_lba: 2048 - 34,
        primary_entry_lba: 2,
        primary_array_sectors: 32,
        backup_header_lba: 2047,
        backup_entry_lba: 2015,
        backup_array_sectors: 32,
        partitions: vec![diskops_helper::convert_codec::ParsedGptPartition {
            type_guid: GPT_TYPE_BASIC_DATA,
            unique_guid: [7; 16],
            start_lba: 20, // Inside primary GPT array!
            end_lba_inclusive: 200,
            attributes: 0,
            name_utf16le: [0; 72],
        }],
    };
    let e_ov = build_mbr_from_gpt(&bad_overlap_gpt, &[0x07], 2048, 512, [1, 2, 3, 4]).unwrap_err();
    assert_eq!(e_ov.error_code(), "WIPE_RANGE_OVERLAPS_DATA");
    assert_eq!(GPT_STANDARD_ARRAY_BYTES, 16_384);
}

// ============================================================================
// 6. Guards: System/Boot/ESP/MSR/WinRE, BitLocker, Hybrid, Same-Disk, Busy Vol
// ============================================================================

#[test]
fn guards_block_system_esp_msr_winre_bitlocker_same_disk_and_style_mismatch() {
    let tmp = TempDir::new().unwrap();
    let snap = tmp.path().join("g.rslim-diskbak").to_string_lossy().into_owned();
    let noop = ProgressReporter::noop("guard");

    // 6a. System disk blocked with mbr2gpt.exe hint.
    let mut sys_dev = MemoryBlockDevice::new(
        2048 * 512,
        MemoryDiskConfig {
            is_system_or_boot_disk: true,
            ..Default::default()
        },
    )
    .unwrap();
    write_mbr_entry(sys_dev.raw_bytes_mut(), 0, 0, 0x00, 0x07, 64, 400);
    sys_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let p_sys = seal_convert_plan(&mut sys_dev, "g_sys", DiskOpKind::ConvertMbrToGpt { backup_path: snap.clone() });
    let r_sys = execute_partition_style_convert(
        &p_sys,
        &mut sys_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert!(!r_sys.ok);
    assert_eq!(r_sys.error_code.as_deref(), Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED"));
    assert!(r_sys.message.contains("mbr2gpt.exe"));

    // 6b. MBR BootIndicator=0x80 blocked.
    let mut boot_dev = MemoryBlockDevice::new(2048 * 512, MemoryDiskConfig::default()).unwrap();
    write_mbr_entry(boot_dev.raw_bytes_mut(), 0, 0, 0x80, 0x07, 64, 400);
    boot_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let p_boot = seal_convert_plan(&mut boot_dev, "g_boot", DiskOpKind::ConvertMbrToGpt { backup_path: snap.clone() });
    let r_boot = execute_partition_style_convert(
        &p_boot,
        &mut boot_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert_eq!(r_boot.error_code.as_deref(), Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED"));

    // 6c. MBR 0x27 WinRE blocked.
    let mut winre_dev = MemoryBlockDevice::new(2048 * 512, MemoryDiskConfig::default()).unwrap();
    write_mbr_entry(winre_dev.raw_bytes_mut(), 0, 0, 0x00, 0x27, 64, 400);
    winre_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let p_wr = seal_convert_plan(&mut winre_dev, "g_winre", DiskOpKind::ConvertMbrToGpt { backup_path: snap.clone() });
    let r_wr = execute_partition_style_convert(
        &p_wr,
        &mut winre_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert_eq!(r_wr.error_code.as_deref(), Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED"));

    // 6d. GPT ESP / MSR / WinRE blocked.
    for protected_guid in [GPT_TYPE_ESP, GPT_TYPE_MSR, GPT_TYPE_WINRE] {
        let mut gdev = MemoryBlockDevice::new(2048 * 512, MemoryDiskConfig::default()).unwrap();
        let img = build_gpt_from_mbr(
            &[diskops_helper::convert_codec::ParsedMbrPartition {
                mbr_type: 0x07,
                boot_indicator: 0x00,
                start_lba: 64,
                sector_count: 200,
                is_logical: false,
            }],
            2048,
            512,
            det_rng16(Arc::new(Mutex::new(20))),
        )
        .unwrap();
        for s in &img.write_steps {
            gdev.write_exact_at(s.byte_offset, &s.data).unwrap();
        }
        // Patch entry 0 type GUID to protected GUID and recompute CRCs.
        let mut arr = gdev.raw_bytes()[2 * 512..34 * 512].to_vec();
        arr[0..16].copy_from_slice(&protected_guid);
        let acrc = crc32_ieee(&arr);
        gdev.raw_bytes_mut()[2 * 512..34 * 512].copy_from_slice(&arr);
        gdev.raw_bytes_mut()[(2048 - 33) * 512..(2048 - 1) * 512].copy_from_slice(&arr);
        for h_off in [512usize, (2048 - 1) * 512] {
            let raw = gdev.raw_bytes_mut();
            raw[h_off + 88..h_off + 92].copy_from_slice(&acrc.to_le_bytes());
            raw[h_off + 16..h_off + 20].fill(0);
            let hcrc = crc32_ieee(&raw[h_off..h_off + 92]);
            raw[h_off + 16..h_off + 20].copy_from_slice(&hcrc.to_le_bytes());
        }
        let pg = seal_convert_plan(&mut gdev, "g_prot", DiskOpKind::ConvertGptToMbr { backup_path: snap.clone() });
        let rg = execute_partition_style_convert(
            &pg,
            &mut gdev,
            &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
            &cross_disk_resolver(),
            &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
            &noop,
        );
        assert_eq!(rg.error_code.as_deref(), Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED"));
    }

    // 6e. Same-disk backup rejected with ROLLBACK_POLICY_REJECTED.
    let mut sd_dev = MemoryBlockDevice::new(2048 * 512, MemoryDiskConfig::default()).unwrap();
    write_mbr_entry(sd_dev.raw_bytes_mut(), 0, 0, 0x00, 0x07, 64, 400);
    write_clean_vbr(sd_dev.raw_bytes_mut(), 64 * 512, "NTFS");
    sd_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let p_sd = seal_convert_plan(&mut sd_dev, "g_same", DiskOpKind::ConvertMbrToGpt { backup_path: snap.clone() });
    let r_sd = execute_partition_style_convert(
        &p_sd,
        &mut sd_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &same_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert_eq!(r_sd.error_code.as_deref(), Some("ROLLBACK_POLICY_REJECTED"));

    // 6f. Source style mismatch (MBR disk given ConvertGptToMbr).
    let p_mis = seal_convert_plan(&mut sd_dev, "g_mis", DiskOpKind::ConvertGptToMbr { backup_path: snap.clone() });
    let r_mis = execute_partition_style_convert(
        &p_mis,
        &mut sd_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert_eq!(r_mis.error_code.as_deref(), Some("SOURCE_PARTITION_STYLE_MISMATCH"));

    // 6g. BitLocker volume blocked.
    let mut bl_dev = MemoryBlockDevice::new(
        2048 * 512,
        MemoryDiskConfig {
            volumes: vec![make_vol(
                "BL-1",
                64 * 512,
                400 * 512,
                Some("F:\\"),
                "NTFS",
                BitLockerProbeStatus::EncryptedOrActive,
            )],
            ..Default::default()
        },
    )
    .unwrap();
    write_mbr_entry(bl_dev.raw_bytes_mut(), 0, 0, 0x00, 0x07, 64, 400);
    write_clean_vbr(bl_dev.raw_bytes_mut(), 64 * 512, "NTFS");
    bl_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let p_bl = seal_convert_plan(&mut bl_dev, "g_bl", DiskOpKind::ConvertMbrToGpt { backup_path: snap });
    let r_bl = execute_partition_style_convert(
        &p_bl,
        &mut bl_dev,
        &mut MemoryVolumeLocker::new(Arc::new(Mutex::new(Vec::new()))),
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::new(Mutex::new(Vec::new()))),
        &noop,
    );
    assert_eq!(r_bl.error_code.as_deref(), Some("BITLOCKER_ACTIVE_BLOCKED"));
}

#[test]
fn busy_second_volume_fails_fast_releases_first_lock_and_writes_zero_sectors() {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        volumes: vec![
            make_vol("VOL-1", 64 * 512, 400 * 512, Some("F:\\"), "NTFS", BitLockerProbeStatus::NotEncrypted),
            make_vol("VOL-2", 500 * 512, 400 * 512, Some("G:\\"), "NTFS", BitLockerProbeStatus::NotEncrypted),
        ],
        ..Default::default()
    };
    let mut dev = MemoryBlockDevice::new(2048 * 512, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));
    write_mbr_entry(dev.raw_bytes_mut(), 0, 0, 0x00, 0x07, 64, 400);
    write_clean_vbr(dev.raw_bytes_mut(), 64 * 512, "NTFS");
    write_mbr_entry(dev.raw_bytes_mut(), 0, 1, 0x00, 0x07, 500, 400);
    write_clean_vbr(dev.raw_bytes_mut(), 500 * 512, "NTFS");
    dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    let before = dev.raw_bytes().to_vec();

    let tmp = TempDir::new().unwrap();
    let plan = seal_convert_plan(
        &mut dev,
        "op_busy_vol",
        DiskOpKind::ConvertMbrToGpt {
            backup_path: tmp.path().join("busy.rslim-diskbak").to_string_lossy().into_owned(),
        },
    );
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    locker.fail_on_volume = Some(r"\\?\Volume{VOL-2}".to_string());

    let receipt = execute_partition_style_convert(
        &plan,
        &mut dev,
        &mut locker,
        &cross_disk_resolver(),
        &mut MockShiftBackend::new(Arc::clone(&trace)),
        &ProgressReporter::noop("busy"),
    );
    assert!(!receipt.ok);
    assert_eq!(receipt.error_code.as_deref(), Some("TARGET_VOLUME_BUSY_CANNOT_LOCK"));
    assert_eq!(dev.raw_bytes(), before.as_slice(), "zero sectors may be modified");

    let tr = trace.lock().unwrap().clone();
    assert_eq!(
        tr,
        vec![
            r"lock:\\?\Volume{VOL-1}".to_string(),
            r"flush_vol:\\?\Volume{VOL-1}".to_string(),
            r"dismount:\\?\Volume{VOL-1}".to_string(),
            r"unlock:\\?\Volume{VOL-1}".to_string(),
        ],
        "partial lock on volume 1 must be atomically released with zero disk writes"
    );
}

#[test]
fn p1_08_gpt_to_mbr_rejects_corrupt_or_mismatched_backup_gpt_entry_array() {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cfg = MemoryDiskConfig {
        disk_number: 7,
        serial_number: Some("SN-GPT-BAK".to_string()),
        logical_sector_size: 512,
        physical_sector_size: 4096,
        is_virtual_disk: true,
        wmi_available: true,
        wmi_total_volumes: 1,
        volumes: vec![make_vol(
            "VOL-G1",
            64 * 512,
            400 * 512,
            Some("F:\\"),
            "NTFS",
            BitLockerProbeStatus::NotEncrypted,
        )],
        ..Default::default()
    };
    let mut mbr_dev = MemoryBlockDevice::new(2048 * 512, cfg.clone())
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));
    write_mbr_entry(mbr_dev.raw_bytes_mut(), 0, 0, 0x00, 0x07, 64, 400);
    write_clean_vbr(mbr_dev.raw_bytes_mut(), 64 * 512, "NTFS");
    mbr_dev.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);

    let tmp = TempDir::new().unwrap();
    let p_m2g = seal_convert_plan(
        &mut mbr_dev,
        "op_m2g_ok",
        DiskOpKind::ConvertMbrToGpt {
            backup_path: tmp.path().join("m2g.rslim-diskbak").to_string_lossy().into_owned(),
        },
    );
    let mut sb = MockShiftBackend::new(Arc::clone(&trace));
    sb.insert_new_volume(64 * 512, 400 * 512, r"\\?\Volume{VOL-G1}\", vec!["F:\\"]);
    let m2g_rcpt = execute_partition_style_convert(
        &p_m2g,
        &mut mbr_dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(),
        &mut sb,
        &ProgressReporter::noop("m2g"),
    );
    assert!(m2g_rcpt.ok, "setup MBR->GPT failed: {}", m2g_rcpt.message);
    assert_eq!(m2g_rcpt.snapshot_matches_live_layout, Some(false));

    // Corrupt a single byte in the backup GPT partition entry array (LBA total - 33).
    let parsed_ok = read_and_parse_gpt_table(&mut mbr_dev).expect("valid gpt");
    let bak_arr_byte = (parsed_ok.backup_entry_lba as usize) * 512;
    mbr_dev.raw_bytes_mut()[bak_arr_byte + 16] ^= 0x55;
    assert!(
        read_and_parse_gpt_table(&mut mbr_dev).is_err(),
        "corrupt backup GPT entry array must fail verification before GPT->MBR"
    );
}
