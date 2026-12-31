use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, MemoryBlockDevice, MemoryDiskConfig,
    MemoryVolumeLocker, StaticRollbackPathResolver,
};
use diskops_helper::convert_codec::{GPT_STANDARD_ARRAY_BYTES, GPT_TYPE_BASIC_DATA, GPT_TYPE_WINRE};
use diskops_helper::crud_codec::{
    compute_gpt_hidden_attributes, is_gpt_partition_hidden, parse_protected_volume_registry_refs,
    GPT_ATTRIBUTE_NO_DRIVE_LETTER, GPT_ATTRIBUTE_PLATFORM_REQUIRED,
};
use diskops_helper::crud_ops::VolumePropertyBackend;
use diskops_helper::resize_ops::{BackendIoError, UnsupportedResizeBackend};
use diskops_helper::shift_ops::{NoopWinReController, UnsupportedShiftBackend};
use diskops_helper::snapshot_ops::{execute_plan, execute_plan_streaming_with_crud};
use diskops_proto::{
    crc32_ieee, decode_and_verify_snapshot, CompensationStatus, DiskOpKind, DiskOpPlan,
    DiskOpPlanDraft, HelperBitLockerStatus, PartitionLocator, ProgressReporter,
    RollbackPathContext, RollbackScope, SnapshotSourceOp, ONE_MIB,
};
use tempfile::TempDir;

const SEC: usize = 512;
const DISK_SIZE: usize = 16 * ONE_MIB as usize;
const P1_START: u64 = ONE_MIB;
const P1_LEN: u64 = 4 * ONE_MIB;
const P2_START: u64 = 5 * ONE_MIB;
const P2_LEN: u64 = 4 * ONE_MIB;

fn make_guid(last: u8) -> [u8; 16] {
    [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        last,
    ]
}

fn write_gpt_header(raw: &mut [u8], my_lba: u64, alt_lba: u64, entries_lba: u64, num_entries: u32, entries_crc: u32) {
    let total_lbas = (raw.len() / SEC) as u64;
    let mut hdr = [0u8; 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&(total_lbas - 34).to_le_bytes());
    hdr[56..72].copy_from_slice(&make_guid(0xDD));
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32_ieee(&hdr);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    let off = my_lba as usize * SEC;
    raw[off..off + 92].copy_from_slice(&hdr);
}

#[allow(clippy::too_many_arguments)]
fn write_gpt_entry(raw: &mut [u8], array_off: usize, slot: usize, type_guid: &[u8; 16], uniq: &[u8; 16], start_off: u64, len: u64, attrs: u64) {
    let first_lba = start_off / SEC as u64;
    let last_lba = first_lba + (len / SEC as u64) - 1;
    let e = &mut raw[array_off + slot * 128..array_off + (slot + 1) * 128];
    e.fill(0);
    e[0..16].copy_from_slice(type_guid);
    e[16..32].copy_from_slice(uniq);
    e[32..40].copy_from_slice(&first_lba.to_le_bytes());
    e[40..48].copy_from_slice(&last_lba.to_le_bytes());
    e[48..56].copy_from_slice(&attrs.to_le_bytes());
}

fn build_gpt_disk(p1_type: [u8; 16], p1_attrs: u64, p2_type: [u8; 16], p2_attrs: u64, volumes: Vec<LiveVolumeInfo>) -> MemoryBlockDevice {
    let cfg = MemoryDiskConfig {
        disk_number: 7,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg).expect("mem disk");
    let raw = dev.raw_bytes_mut();
    // Protective MBR at LBA 0.
    raw[446 + 4] = 0xEE;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let total_lbas = (DISK_SIZE / SEC) as u32;
    raw[446 + 12..446 + 16].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    let prim_arr_off = 2 * SEC;
    let back_arr_lba = (DISK_SIZE / SEC) as u64 - 33;
    let back_arr_off = back_arr_lba as usize * SEC;
    write_gpt_entry(raw, prim_arr_off, 0, &p1_type, &make_guid(1), P1_START, P1_LEN, p1_attrs);
    write_gpt_entry(raw, prim_arr_off, 1, &p2_type, &make_guid(2), P2_START, P2_LEN, p2_attrs);
    let prim_copy = raw[prim_arr_off..prim_arr_off + GPT_STANDARD_ARRAY_BYTES].to_vec();
    raw[back_arr_off..back_arr_off + GPT_STANDARD_ARRAY_BYTES].copy_from_slice(&prim_copy);
    let arr_crc = crc32_ieee(&prim_copy);

    let last_lba = (DISK_SIZE / SEC) as u64 - 1;
    write_gpt_header(raw, 1, last_lba, 2, 128, arr_crc);
    write_gpt_header(raw, last_lba, 1, back_arr_lba, 128, arr_crc);

    // Write clean NTFS VBRs at P1 and P2.
    for off in [P1_START as usize, P2_START as usize] {
        raw[off + 3..off + 11].copy_from_slice(b"NTFS    ");
        raw[off + 510..off + 512].copy_from_slice(&[0x55, 0xAA]);
    }
    dev
}

fn build_mbr_disk(volumes: Vec<LiveVolumeInfo>) -> MemoryBlockDevice {
    let cfg = MemoryDiskConfig {
        disk_number: 7,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg).expect("mem disk");
    let raw = dev.raw_bytes_mut();
    let start_lba = (P1_START / SEC as u64) as u32;
    let len_lbas = (P1_LEN / SEC as u64) as u32;
    raw[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    raw[446 + 4] = 0x07;
    raw[446 + 8..446 + 12].copy_from_slice(&start_lba.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&len_lbas.to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);
    let off = P1_START as usize;
    raw[off + 3..off + 11].copy_from_slice(b"NTFS    ");
    raw[off + 510..off + 512].copy_from_slice(&[0x55, 0xAA]);
    dev
}

fn make_vol(guid_tail: &str, start_off: u64, len: u64, mps: Vec<&str>, fs: Option<&str>, bl: BitLockerProbeStatus) -> LiveVolumeInfo {
    let guid = format!(r"\\?\Volume{{00000000-0000-0000-0000-{guid_tail}}}\");
    let dev = guid.trim_end_matches('\\').to_string();
    LiveVolumeInfo {
        volume_guid_path: guid,
        device_path: dev,
        starting_offset: start_off,
        extent_length: len,
        extent_count: 1,
        filesystem: fs.map(ToString::to_string),
        mount_points: mps.into_iter().map(ToString::to_string).collect(),
        is_system_volume: false,
        bitlocker_probe: bl,
        bitlocker_diag: None,
    }
}

struct MockPropState {
    labels: BTreeMap<String, String>,
    mount_points: BTreeMap<String, String>,
    admin_occupied: Vec<String>,
    fail_set_mount_on: Option<String>,
    fail_rebind_on: Option<String>,
    pending_gpt_update: Option<(u32, u64, u64, bool)>,
    ops: Vec<String>,
}

struct MockVolumePropertyBackend {
    state: Arc<Mutex<MockPropState>>,
}

impl MockVolumePropertyBackend {
    fn new(admin_occupied: Vec<String>) -> (Self, Arc<Mutex<MockPropState>>) {
        let state = Arc::new(Mutex::new(MockPropState {
            labels: BTreeMap::new(),
            mount_points: BTreeMap::new(),
            admin_occupied,
            fail_set_mount_on: None,
            fail_rebind_on: None,
            pending_gpt_update: None,
            ops: Vec::new(),
        }));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    fn apply_gpt_attr_to_device(dev: &mut MemoryBlockDevice, part_num: u32, start_off: u64, hidden: bool) -> Result<u64, BackendIoError> {
        let slot = (part_num as usize).checked_sub(1).ok_or_else(|| BackendIoError::new(None, "invalid part_num"))?;
        let raw = dev.raw_bytes_mut();
        let prim_arr_off = 2 * SEC;
        let back_arr_lba = (DISK_SIZE / SEC) as u64 - 33;
        let back_arr_off = back_arr_lba as usize * SEC;
        let e = &mut raw[prim_arr_off + slot * 128..prim_arr_off + (slot + 1) * 128];
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        assert_eq!(first_lba * SEC as u64, start_off);
        let cur_attrs = u64::from_le_bytes(e[48..56].try_into().unwrap());
        let new_attrs = if hidden {
            cur_attrs | GPT_ATTRIBUTE_NO_DRIVE_LETTER
        } else {
            cur_attrs & !GPT_ATTRIBUTE_NO_DRIVE_LETTER
        };
        e[48..56].copy_from_slice(&new_attrs.to_le_bytes());
        let prim_copy = raw[prim_arr_off..prim_arr_off + GPT_STANDARD_ARRAY_BYTES].to_vec();
        raw[back_arr_off..back_arr_off + GPT_STANDARD_ARRAY_BYTES].copy_from_slice(&prim_copy);
        let arr_crc = crc32_ieee(&prim_copy);
        let last_lba = (DISK_SIZE / SEC) as u64 - 1;
        write_gpt_header(raw, 1, last_lba, 2, 128, arr_crc);
        write_gpt_header(raw, last_lba, 1, back_arr_lba, 128, arr_crc);
        Ok(new_attrs)
    }
}

struct SharedGptDevice {
    inner: MemoryBlockDevice,
    mirror: Arc<Mutex<MockPropState>>,
}

impl BlockDevice for SharedGptDevice {
    fn disk_number(&self) -> u32 { self.inner.disk_number() }
    fn disk_length_bytes(&self) -> u64 { self.inner.disk_length_bytes() }
    fn logical_sector_size(&self) -> u32 { self.inner.logical_sector_size() }
    fn physical_sector_size(&self) -> u32 { self.inner.physical_sector_size() }
    fn is_virtual_disk(&self) -> bool { self.inner.is_virtual_disk() }
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.sync_pending_gpt_update();
        self.inner.read_exact_at(byte_offset, buf)
    }
    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        self.inner.write_exact_at(byte_offset, data)
    }
    fn flush(&mut self) -> Result<(), String> {
        self.sync_pending_gpt_update();
        self.inner.flush()
    }
    fn update_properties(&mut self) -> Result<(), String> {
        self.sync_pending_gpt_update();
        self.inner.update_properties()
    }
    fn query_live_inspection(&mut self) -> Result<diskops_helper::block_device::LiveDiskInspection, String> {
        self.sync_pending_gpt_update();
        self.inner.query_live_inspection()
    }
}

impl SharedGptDevice {
    fn sync_pending_gpt_update(&mut self) {
        let pending = self.mirror.lock().unwrap().pending_gpt_update.take();
        if let Some((part_num, start_off, _len, hidden)) = pending {
            let _ = MockVolumePropertyBackend::apply_gpt_attr_to_device(&mut self.inner, part_num, start_off, hidden);
        }
    }
}

impl VolumePropertyBackend for MockVolumePropertyBackend {
    fn set_volume_label(&mut self, volume_guid_path: &str, new_label: &str) -> Result<(), BackendIoError> {
        let mut st = self.state.lock().unwrap();
        st.ops.push(format!("label:{volume_guid_path}={new_label}"));
        st.labels.insert(volume_guid_path.to_string(), new_label.to_string());
        Ok(())
    }

    fn delete_mount_point(&mut self, mount_point: &str, expected_volume_guid_path: &str) -> Result<(), BackendIoError> {
        let mut st = self.state.lock().unwrap();
        st.ops.push(format!("del:{mount_point}:{expected_volume_guid_path}"));
        st.mount_points.remove(&mount_point.to_ascii_uppercase());
        Ok(())
    }

    fn set_mount_point(&mut self, mount_point: &str, volume_guid_path: &str) -> Result<(), BackendIoError> {
        let mut st = self.state.lock().unwrap();
        let key = mount_point.to_ascii_uppercase();
        st.ops.push(format!("set:{mount_point}:{volume_guid_path}"));
        if st.fail_set_mount_on.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(mount_point)) {
            st.fail_set_mount_on = None;
            return Err(BackendIoError::new(Some(5), "mock bind new letter failed"));
        }
        if st.fail_rebind_on.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(mount_point)) {
            st.fail_rebind_on = None;
            return Err(BackendIoError::new(Some(5), "mock rebind old letter failed"));
        }
        st.mount_points.insert(key, volume_guid_path.to_string());
        Ok(())
    }

    fn query_admin_occupied_letters(&mut self) -> Result<Vec<String>, BackendIoError> {
        Ok(self.state.lock().unwrap().admin_occupied.clone())
    }

    fn set_gpt_partition_no_drive_letter(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        hidden: bool,
    ) -> Result<u64, BackendIoError> {
        let mut st = self.state.lock().unwrap();
        st.ops.push(format!("gpt_hidden:{partition_number}:{hidden}"));
        st.pending_gpt_update = Some((partition_number, expected_starting_offset, expected_partition_length, hidden));
        Ok(if hidden { GPT_ATTRIBUTE_NO_DRIVE_LETTER } else { 0 })
    }

    fn update_disk_properties_and_wait_volume(
        &mut self,
        _disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(Some(make_vol("000000000001", starting_offset, partition_length, Vec::new(), Some("NTFS"), BitLockerProbeStatus::NotEncrypted)))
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

fn run_with_mock<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &StaticRollbackPathResolver,
    prop_backend: &mut MockVolumePropertyBackend,
) -> diskops_proto::DiskOpReceipt {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(trace);
    let mut resize = UnsupportedResizeBackend;
    let mut shift = UnsupportedShiftBackend;
    let mut winre = NoopWinReController;
    let progress = ProgressReporter::noop(&plan.op_id);
    execute_plan_streaming_with_crud(
        plan,
        device,
        &mut locker,
        resolver,
        &mut resize,
        &mut shift,
        &mut winre,
        prop_backend,
        &progress,
    )
}

#[test]
fn change_volume_label_allows_unlocked_bitlocker_system_disk_blocks_locked_and_supports_letterless() {
    let p1_vol_unlocked = make_vol("000000000001", P1_START, P1_LEN, vec!["C:\\"], Some("NTFS"), BitLockerProbeStatus::EncryptedOrActive);
    let p2_vol_letterless = make_vol("000000000002", P2_START, P2_LEN, Vec::new(), Some("FAT32"), BitLockerProbeStatus::NotEncrypted);
    let mut dev = build_gpt_disk(GPT_TYPE_BASIC_DATA, 0, GPT_TYPE_BASIC_DATA, 0, vec![p1_vol_unlocked, p2_vol_letterless]);
    dev.config_mut().is_system_or_boot_disk = true;
    dev.raw_bytes_mut()[P1_START as usize + 3..P1_START as usize + 11].copy_from_slice(b"-FVE-FS-");
    let fp = dev.compute_live_inspection().fingerprint;

    let (mut prop, state) = MockVolumePropertyBackend::new(Vec::new());
    let resolver = cross_disk_resolver();

    // 1. Unlocked BitLocker on system disk -> ALLOWED!
    let p_sys = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "lbl-sys-unlocked".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ChangeVolumeLabel {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            expected_filesystem: "NTFS".to_string(),
            new_label: "Win11_OS".to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_sys = run_with_mock(&p_sys, &mut dev, &resolver, &mut prop);
    assert!(r_sys.ok, "unlocked BitLocker system disk label change must succeed: {r_sys:?}");
    assert_eq!(r_sys.bitlocker_status, HelperBitLockerStatus::EncryptedOrUnlocked);
    assert_eq!(r_sys.crud_result.unwrap().applied_label.as_deref(), Some("Win11_OS"));

    // 2. Letterless FAT32 volume -> succeeds and uppercases label.
    let p_letterless = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "lbl-fat32-noltr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ChangeVolumeLabel {
            target: PartitionLocator { partition_number: 2, expected_starting_offset: P2_START, expected_partition_length: P2_LEN },
            expected_filesystem: "FAT32".to_string(),
            new_label: "data_01".to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_noltr = run_with_mock(&p_letterless, &mut dev, &resolver, &mut prop);
    assert!(r_noltr.ok, "letterless volume label change must succeed: {r_noltr:?}");
    let cr = r_noltr.crud_result.unwrap();
    assert_eq!(cr.applied_label.as_deref(), Some("DATA_01"));
    assert_eq!(cr.effective_drive_letter, None);
    assert!(state.lock().unwrap().labels.contains_key(r"\\?\Volume{00000000-0000-0000-0000-000000000002}\"));

    // 3. Invalid FAT32 / exFAT / NTFS labels rejected at plan sealing.
    for (fs, bad) in [("FAT32", "中文"), ("EXFAT", "bad*name"), ("NTFS", "bad\nline")] {
        assert!(DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "lbl-bad".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp.clone(),
            operation: DiskOpKind::ChangeVolumeLabel {
                target: PartitionLocator { partition_number: 2, expected_starting_offset: P2_START, expected_partition_length: P2_LEN },
                expected_filesystem: fs.to_string(),
                new_label: bad.to_string(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NoSnapshotRequired,
            require_virtual_disk_only: true,
        }).is_err());
    }

    // 4. Locked BitLocker volume -> hard blocked.
    dev.config_mut().volumes[0].bitlocker_probe = BitLockerProbeStatus::Locked;
    let r_locked = run_with_mock(&p_sys, &mut dev, &resolver, &mut prop);
    assert!(!r_locked.ok);
    assert_eq!(r_locked.error_code.as_deref(), Some("BITLOCKER_LOCKED_BLOCKED"));
}

#[test]
fn change_drive_letter_handles_split_token_conflicts_protected_vols_and_compensation() {
    let p1 = make_vol("000000000001", P1_START, P1_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
    let p2_winre = make_vol("000000000002", P2_START, P2_LEN, vec!["W:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
    let mut dev = build_gpt_disk(GPT_TYPE_BASIC_DATA, 0, GPT_TYPE_WINRE, 0, vec![p1, p2_winre]);
    let fp = dev.compute_live_inspection().fingerprint;
    let resolver = cross_disk_resolver();

    // Admin session occupies F: (Split-Token conflict).
    let (mut prop, state) = MockVolumePropertyBackend::new(vec!["F:".to_string()]);

    let plan_conflict = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "ltr-admin-conflict".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ChangeDriveLetter {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            expected_old_drive_letter: Some("E:".to_string()),
            new_drive_letter: Some("F:".to_string()),
            user_session_occupied_letters: vec!["G:".to_string()],
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    }).expect("seal");
    let rcpt = run_with_mock(&plan_conflict, &mut dev, &resolver, &mut prop);
    assert!(!rcpt.ok);
    assert_eq!(rcpt.error_code.as_deref(), Some("DRIVE_LETTER_CONFLICT"));

    // Protected WinRE / pagefile volume blocked.
    let plan_winre = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "ltr-winre-block".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ChangeDriveLetter {
            target: PartitionLocator { partition_number: 2, expected_starting_offset: P2_START, expected_partition_length: P2_LEN },
            expected_old_drive_letter: Some("W:".to_string()),
            new_drive_letter: Some("H:".to_string()),
            user_session_occupied_letters: Vec::new(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    }).expect("seal");
    let rcpt_w = run_with_mock(&plan_winre, &mut dev, &resolver, &mut prop);
    assert!(!rcpt_w.ok);
    assert_eq!(rcpt_w.error_code.as_deref(), Some("PROTECTED_SYSTEM_VOLUME_BLOCKED"));

    // Bind new letter fails -> compensation SUCCEEDS (rebinds E:).
    let plan_move = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "ltr-comp".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ChangeDriveLetter {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            expected_old_drive_letter: Some("E:".to_string()),
            new_drive_letter: Some("H:".to_string()),
            user_session_occupied_letters: Vec::new(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    }).expect("seal");
    state.lock().unwrap().fail_set_mount_on = Some("H:\\".to_string());
    let rcpt_comp_ok = run_with_mock(&plan_move, &mut dev, &resolver, &mut prop);
    assert!(!rcpt_comp_ok.ok);
    let cr_ok = rcpt_comp_ok.crud_result.expect("crud_result");
    assert_eq!(cr_ok.compensation, CompensationStatus::Succeeded);
    assert_eq!(cr_ok.effective_drive_letter.as_deref(), Some("E:"));

    // Bind new letter fails AND rebind old letter fails -> compensation FAILED.
    {
        let mut st = state.lock().unwrap();
        st.fail_set_mount_on = Some("H:\\".to_string());
        st.fail_rebind_on = Some("E:\\".to_string());
    }
    let rcpt_comp_fail = run_with_mock(&plan_move, &mut dev, &resolver, &mut prop);
    assert!(!rcpt_comp_fail.ok);
    let cr_fail = rcpt_comp_fail.crud_result.expect("crud_result");
    assert_eq!(cr_fail.compensation, CompensationStatus::Failed);
    assert_eq!(cr_fail.effective_drive_letter, None);
    assert!(cr_fail.partial_state.is_some());
}

#[test]
fn set_partition_hidden_round_trip_blocks_platform_required_mbr_and_allows_matching_restore() {
    let tmp = TempDir::new().expect("tempdir");
    let hide_bak = tmp.path().join("hide.rslim-diskbak").to_string_lossy().to_string();
    let unhide_bak = tmp.path().join("unhide.rslim-diskbak").to_string_lossy().to_string();

    let p1 = make_vol("000000000001", P1_START, P1_LEN, vec!["E:\\", r"C:\mounts\data\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
    let p2_plat = make_vol("000000000002", P2_START, P2_LEN, Vec::new(), Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
    let base_dev = build_gpt_disk(GPT_TYPE_BASIC_DATA, 0, GPT_TYPE_BASIC_DATA, GPT_ATTRIBUTE_PLATFORM_REQUIRED, vec![p1, p2_plat]);
    let (mut prop, state) = MockVolumePropertyBackend::new(Vec::new());
    let mut dev = SharedGptDevice { inner: base_dev, mirror: Arc::clone(&state) };
    let resolver = cross_disk_resolver();

    // 1. PLATFORM_REQUIRED (bit 0) must be blocked both by pure codec and full execution.
    let fp0 = dev.query_live_inspection().unwrap().fingerprint;
    let p_plat = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "hide-plat-req".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp0.clone(),
        operation: DiskOpKind::SetPartitionHidden {
            target: PartitionLocator { partition_number: 2, expected_starting_offset: P2_START, expected_partition_length: P2_LEN },
            hidden: true,
            assign_drive_letter_on_unhide: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: hide_bak.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_plat = run_with_mock(&p_plat, &mut dev, &resolver, &mut prop);
    assert!(!r_plat.ok);
    assert_eq!(r_plat.error_code.as_deref(), Some("GPT_PLATFORM_REQUIRED_BLOCKED"));

    let plat_part = dev.query_live_inspection().unwrap().partitions[1].clone();
    assert!(compute_gpt_hidden_attributes(&plat_part, true).is_err());

    // 2. MBR hide request must be rejected with MBR_HIDE_UNSUPPORTED.
    let mut mbr_dev = build_mbr_disk(vec![make_vol("000000000009", P1_START, P1_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted)]);
    let mbr_fp = mbr_dev.compute_live_inspection().fingerprint;
    let p_mbr = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "hide-mbr".to_string(),
        target_disk_number: 7,
        expected_fingerprint: mbr_fp,
        operation: DiskOpKind::SetPartitionHidden {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            hidden: true,
            assign_drive_letter_on_unhide: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: tmp.path().join("mbr.rslim-diskbak").to_string_lossy().to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_mbr = run_with_mock(&p_mbr, &mut mbr_dev, &resolver, &mut prop);
    assert!(!r_mbr.ok);
    assert_eq!(r_mbr.error_code.as_deref(), Some("MBR_HIDE_UNSUPPORTED"));

    // 3. GPT hide: writes snapshot (SnapshotSourceOp::SetPartitionHidden), removes drive letter
    //    only (leaving folder mount point intact), sets bit 63, verifies persistence.
    let p_hide = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "hide-p1".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp0,
        operation: DiskOpKind::SetPartitionHidden {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            hidden: true,
            assign_drive_letter_on_unhide: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: hide_bak.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_hide = run_with_mock(&p_hide, &mut dev, &resolver, &mut prop);
    assert!(r_hide.ok, "GPT hide must succeed: {r_hide:?}");
    let hide_snap_sha = r_hide.snapshot_sha256.clone().expect("snapshot sha");
    assert_eq!(r_hide.crud_result.unwrap().hidden_state, Some(true));
    assert!(is_gpt_partition_hidden(dev.query_live_inspection().unwrap().partitions[0].gpt_attributes));
    let bak_bytes = std::fs::read(&hide_bak).expect("read snapshot");
    let decoded_snap = decode_and_verify_snapshot(&bak_bytes).expect("decode snapshot");
    assert_eq!(decoded_snap.manifest.source_operation, Some(SnapshotSourceOp::SetPartitionHidden));
    let ops = state.lock().unwrap().ops.clone();
    assert!(ops.iter().any(|o| o.starts_with("del:E:\\:")));
    assert!(!ops.iter().any(|o| o.contains(r"C:\mounts\data\")));

    // 4. Restore SetPartitionHidden snapshot when non-system disk geometry matches identically -> ALLOWED!
    let fp_hidden = dev.query_live_inspection().unwrap().fingerprint;
    let p_restore = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "restore-hide-snap".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_hidden,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(hide_bak),
        expected_snapshot_sha256: Some(hide_snap_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut locker = MemoryVolumeLocker::new(trace);
    let r_restore = execute_plan(&p_restore, &mut dev, &mut locker, &resolver);
    assert!(r_restore.ok, "P0-02 SetPartitionHidden restore with matching geometry must pass: {r_restore:?}");
    assert!(!is_gpt_partition_hidden(dev.query_live_inspection().unwrap().partitions[0].gpt_attributes));

    // 5. Re-hide and then unhide assigning new letter K:.
    let fp_after_restore = dev.query_live_inspection().unwrap().fingerprint;
    let p_rehide = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "rehide-p1".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_after_restore,
        operation: DiskOpKind::SetPartitionHidden {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            hidden: true,
            assign_drive_letter_on_unhide: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: tmp.path().join("rehide.rslim-diskbak").to_string_lossy().to_string(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    assert!(run_with_mock(&p_rehide, &mut dev, &resolver, &mut prop).ok);

    let fp_rehidden = dev.query_live_inspection().unwrap().fingerprint;
    let p_unhide = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "unhide-p1".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp_rehidden,
        operation: DiskOpKind::SetPartitionHidden {
            target: PartitionLocator { partition_number: 1, expected_starting_offset: P1_START, expected_partition_length: P1_LEN },
            hidden: false,
            assign_drive_letter_on_unhide: Some("K:".to_string()),
            user_session_occupied_letters: Vec::new(),
            backup_path: unhide_bak,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    }).expect("seal");
    let r_unhide = run_with_mock(&p_unhide, &mut dev, &resolver, &mut prop);
    assert!(r_unhide.ok, "GPT unhide must succeed: {r_unhide:?}");
    let cr_u = r_unhide.crud_result.unwrap();
    assert_eq!(cr_u.hidden_state, Some(false));
    assert_eq!(cr_u.effective_drive_letter.as_deref(), Some("K:"));
    assert!(!is_gpt_partition_hidden(dev.query_live_inspection().unwrap().partitions[0].gpt_attributes));
}

#[test]
fn registry_protected_volume_parser_handles_step_a0_formats_without_false_positives() {
    let existing = vec![
        r"\??\C:\pagefile.sys".to_string(),
        r"\??\D:\pagefile.sys".to_string(),
        r"\Device\HarddiskVolume5\pagefile.sys".to_string(),
    ];
    let paging = vec![r"?\pagefile.sys".to_string(), r"E:\pagefile.sys 0 0".to_string()];
    let dump = Some(r"F:\DedicatedDump.sys");
    let refs = parse_protected_volume_registry_refs(&existing, &paging, dump);
    assert_eq!(refs.drive_roots, vec!["C:\\", "D:\\", "E:\\", "F:\\"]);
    assert_eq!(refs.nt_device_prefixes, vec![r"\Device\HarddiskVolume5"]);
    assert!(!refs.drive_roots.contains(&"G:\\".to_string()));
}
