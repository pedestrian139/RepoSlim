use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, MemoryBlockDevice, MemoryDiskConfig,
    MemoryVolumeLocker, StaticRollbackPathResolver,
};
use diskops_helper::convert_codec::{
    GPT_STANDARD_ARRAY_BYTES, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_WINRE,
};
use diskops_helper::crud_codec::{
    compute_pre_zero_ranges, encode_create_partition_in_drive_layout_ex,
    encode_delete_partition_in_drive_layout_ex, is_gpt_partition_hidden,
    plan_new_partition_slot, GPT_ATTRIBUTE_NO_DRIVE_LETTER, GPT_ATTRIBUTE_PLATFORM_REQUIRED,
};
use diskops_helper::crud_ops::{
    PartitionCrudBackend, VolumeFormatBackend, VolumePropertyBackend, WmiFormatError,
};
use diskops_helper::resize_ops::{BackendIoError, UnsupportedResizeBackend};
use diskops_helper::shift_ops::{NoopWinReController, UnsupportedShiftBackend};
use diskops_helper::snapshot_ops::execute_plan_streaming_with_heavy_crud;
use diskops_proto::{
    crc32_ieee, decode_and_verify_snapshot, DiskFingerprint, DiskOpKind, DiskOpPlan,
    DiskOpPlanDraft, PartitionLocator, ProgressReporter, QuickFormatSpec, RollbackPathContext,
    RollbackScope, SnapshotSourceOp, TargetFileSystem, ONE_MIB,
};
use tempfile::TempDir;

const SEC: usize = 512;
const DISK_SIZE: usize = 64 * ONE_MIB as usize;
const P1_START: u64 = ONE_MIB;
const P1_LEN: u64 = 16 * ONE_MIB;
const P2_START: u64 = 17 * ONE_MIB;
const P2_LEN: u64 = 20 * ONE_MIB;
const GAP_START: u64 = 37 * ONE_MIB;
const GAP_LEN: u64 = 20 * ONE_MIB;

fn make_guid(last: u8) -> [u8; 16] {
    [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        last,
    ]
}

fn rewrite_gpt_crcs(raw: &mut [u8]) {
    let total_lbas = (raw.len() / SEC) as u64;
    let prim_arr_off = 2 * SEC;
    let back_arr_lba = total_lbas - 33;
    let back_arr_off = back_arr_lba as usize * SEC;
    let prim_copy = raw[prim_arr_off..prim_arr_off + GPT_STANDARD_ARRAY_BYTES].to_vec();
    raw[back_arr_off..back_arr_off + GPT_STANDARD_ARRAY_BYTES].copy_from_slice(&prim_copy);
    let arr_crc = crc32_ieee(&prim_copy);

    let last_lba = total_lbas - 1;
    for (my_lba, alt_lba, ent_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, back_arr_lba)] {
        let mut hdr = [0u8; 92];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
        hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
        hdr[48..56].copy_from_slice(&(total_lbas - 34).to_le_bytes());
        hdr[56..72].copy_from_slice(&make_guid(0xDD));
        hdr[72..80].copy_from_slice(&ent_lba.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let crc = crc32_ieee(&hdr);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        let off = my_lba as usize * SEC;
        raw[off..off + 92].copy_from_slice(&hdr);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_gpt_entry(
    raw: &mut [u8],
    slot: usize,
    type_guid: &[u8; 16],
    uniq: &[u8; 16],
    start_off: u64,
    len: u64,
    attrs: u64,
) {
    let array_off = 2 * SEC;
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

fn clear_gpt_entry_at_offset(raw: &mut [u8], start_off: u64) {
    let array_off = 2 * SEC;
    let target_first_lba = start_off / SEC as u64;
    for slot in 0..128usize {
        let e = &mut raw[array_off + slot * 128..array_off + (slot + 1) * 128];
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        if first_lba == target_first_lba {
            e.fill(0);
        }
    }
    rewrite_gpt_crcs(raw);
}

fn set_gpt_hidden_at_offset(raw: &mut [u8], start_off: u64, hidden: bool) -> u64 {
    let array_off = 2 * SEC;
    let target_first_lba = start_off / SEC as u64;
    let mut new_attrs = 0u64;
    for slot in 0..128usize {
        let e = &mut raw[array_off + slot * 128..array_off + (slot + 1) * 128];
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        if first_lba == target_first_lba {
            let cur = u64::from_le_bytes(e[48..56].try_into().unwrap());
            new_attrs = if hidden {
                cur | GPT_ATTRIBUTE_NO_DRIVE_LETTER
            } else {
                cur & !GPT_ATTRIBUTE_NO_DRIVE_LETTER
            };
            e[48..56].copy_from_slice(&new_attrs.to_le_bytes());
        }
    }
    rewrite_gpt_crcs(raw);
    new_attrs
}

fn build_gpt_disk(volumes: Vec<LiveVolumeInfo>) -> MemoryBlockDevice {
    let cfg = MemoryDiskConfig {
        disk_number: 7,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(DISK_SIZE, cfg).expect("mem disk");
    let raw = dev.raw_bytes_mut();
    raw[446 + 4] = 0xEE;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let total_lbas = (DISK_SIZE / SEC) as u32;
    raw[446 + 12..446 + 16].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    write_gpt_entry(raw, 0, &GPT_TYPE_BASIC_DATA, &make_guid(1), P1_START, P1_LEN, 0);
    write_gpt_entry(raw, 1, &GPT_TYPE_BASIC_DATA, &make_guid(2), P2_START, P2_LEN, 0);
    rewrite_gpt_crcs(raw);

    for off in [P1_START as usize, P2_START as usize] {
        raw[off + 3..off + 11].copy_from_slice(b"NTFS    ");
        raw[off + 510..off + 512].copy_from_slice(&[0x55, 0xAA]);
    }
    dev
}

fn make_vol(
    tail: &str,
    start_off: u64,
    len: u64,
    mps: Vec<&str>,
    fs: Option<&str>,
    bl: BitLockerProbeStatus,
) -> LiveVolumeInfo {
    let guid = format!(r"\\?\Volume{{00000000-0000-0000-0000-{tail}}}\");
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

fn cross_disk_resolver(disk_number: u32) -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: disk_number,
            backup_disk_numbers: vec![0],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: true,
            backup_volume_affected_by_op: false,
            backup_is_remote_or_unc: false,
        },
    }
}

#[derive(Clone)]
enum MockWmiMode {
    Ok,
    Unavailable,
    FormatFailed(String),
}

type PendingCreateSlot = Arc<Mutex<Option<(u64, u64, [u8; 16], [u8; 16], u64)>>>;

/// Wrapper `BlockDevice` that applies queued table mutations right before `flush()` so
/// `crud_backend` can update the in-memory GPT sectors without raw pointers or `unsafe`.
struct TestDevice {
    inner: MemoryBlockDevice,
    pending_create: PendingCreateSlot,
    pending_delete: Arc<Mutex<Option<u64>>>,
    pending_hidden: Arc<Mutex<Option<(u64, bool)>>>,
}

impl BlockDevice for TestDevice {
    fn disk_number(&self) -> u32 {
        self.inner.disk_number()
    }
    fn disk_length_bytes(&self) -> u64 {
        self.inner.disk_length_bytes()
    }
    fn logical_sector_size(&self) -> u32 {
        self.inner.logical_sector_size()
    }
    fn physical_sector_size(&self) -> u32 {
        self.inner.physical_sector_size()
    }
    fn is_virtual_disk(&self) -> bool {
        self.inner.is_virtual_disk()
    }
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.inner.read_exact_at(byte_offset, buf)
    }
    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        self.inner.write_exact_at(byte_offset, data)
    }
    fn write_exact_at_checked(
        &mut self,
        byte_offset: u64,
        data: &[u8],
    ) -> Result<(), diskops_helper::block_device::BlockWriteError> {
        self.inner.write_exact_at_checked(byte_offset, data)
    }
    fn flush(&mut self) -> Result<(), String> {
        if let Some((off, len, ty, id, attrs)) = self.pending_create.lock().unwrap().take() {
            let raw = self.inner.raw_bytes_mut();
            write_gpt_entry(raw, 2, &ty, &id, off, len, attrs);
            rewrite_gpt_crcs(raw);
        }
        if let Some(off) = self.pending_delete.lock().unwrap().take() {
            clear_gpt_entry_at_offset(self.inner.raw_bytes_mut(), off);
        }
        if let Some((off, hidden)) = self.pending_hidden.lock().unwrap().take() {
            set_gpt_hidden_at_offset(self.inner.raw_bytes_mut(), off, hidden);
        }
        self.inner.flush()
    }
    fn update_properties(&mut self) -> Result<(), String> {
        self.inner.update_properties()
    }
    fn query_live_inspection(
        &mut self,
    ) -> Result<diskops_helper::block_device::LiveDiskInspection, String> {
        self.inner.query_live_inspection()
    }
}

struct WiredCrud {
    trace: Arc<Mutex<Vec<String>>>,
    fail_create: bool,
    self_protected_offsets: Vec<u64>,
    incomplete_journal_msg: Option<String>,
    pending_create: PendingCreateSlot,
    pending_delete: Arc<Mutex<Option<u64>>>,
    created_volume_guid: String,
}

impl PartitionCrudBackend for WiredCrud {
    fn create_partition_in_table(
        &mut self,
        planned: &diskops_helper::crud_codec::PlannedNewPartitionSlot,
        _logical_sector_size: u32,
    ) -> Result<(), BackendIoError> {
        self.trace.lock().unwrap().push(format!(
            "create_table_slot:hidden={}",
            planned.temp_no_drive_letter_applied
        ));
        if self.fail_create {
            return Err(BackendIoError::new(Some(50), "mock table write failure"));
        }
        *self.pending_create.lock().unwrap() = Some((
            planned.starting_offset,
            planned.partition_length,
            planned.gpt_type_guid.unwrap_or(GPT_TYPE_BASIC_DATA),
            planned.gpt_partition_id.unwrap_or(make_guid(0x99)),
            planned.gpt_attributes,
        ));
        Ok(())
    }

    fn delete_partition_in_table(
        &mut self,
        target: &PartitionLocator,
    ) -> Result<(), BackendIoError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("delete_table_slot:{}", target.expected_starting_offset));
        *self.pending_delete.lock().unwrap() = Some(target.expected_starting_offset);
        Ok(())
    }

    fn query_self_protected_offsets(&mut self, _disk_number: u32) -> Result<Vec<u64>, String> {
        Ok(self.self_protected_offsets.clone())
    }

    fn check_incomplete_shift_journal(
        &mut self,
        _disk_number: u32,
        _fingerprint: &DiskFingerprint,
        _backup_dir: Option<&Path>,
    ) -> Result<Option<String>, String> {
        Ok(self.incomplete_journal_msg.clone())
    }

    fn wait_for_created_partition_volume(
        &mut self,
        _disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(Some(LiveVolumeInfo {
            volume_guid_path: self.created_volume_guid.clone(),
            device_path: self.created_volume_guid.trim_end_matches('\\').to_string(),
            starting_offset,
            extent_length: partition_length,
            extent_count: 1,
            filesystem: None,
            mount_points: Vec::new(),
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        }))
    }
}

struct WiredProp {
    trace: Arc<Mutex<Vec<String>>>,
    labels: BTreeMap<String, String>,
    mounts: BTreeMap<String, String>,
    admin_occupied: Vec<String>,
    pending_hidden: Arc<Mutex<Option<(u64, bool)>>>,
    vol_guid: String,
}

impl VolumePropertyBackend for WiredProp {
    fn set_volume_label(
        &mut self,
        volume_guid_path: &str,
        new_label: &str,
    ) -> Result<(), BackendIoError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("set_label:{new_label}"));
        self.labels
            .insert(volume_guid_path.to_string(), new_label.to_string());
        Ok(())
    }

    fn delete_mount_point(
        &mut self,
        mount_point: &str,
        _expected_volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        self.mounts.remove(mount_point);
        Ok(())
    }

    fn set_mount_point(
        &mut self,
        mount_point: &str,
        volume_guid_path: &str,
    ) -> Result<(), BackendIoError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("set_mp:{mount_point}"));
        self.mounts
            .insert(mount_point.to_string(), volume_guid_path.to_string());
        Ok(())
    }

    fn query_admin_occupied_letters(&mut self) -> Result<Vec<String>, BackendIoError> {
        Ok(self.admin_occupied.clone())
    }

    fn set_gpt_partition_no_drive_letter(
        &mut self,
        _partition_number: u32,
        expected_starting_offset: u64,
        _expected_partition_length: u64,
        hidden: bool,
    ) -> Result<u64, BackendIoError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("clear_hidden:{hidden}"));
        *self.pending_hidden.lock().unwrap() = Some((expected_starting_offset, hidden));
        Ok(if hidden {
            GPT_ATTRIBUTE_NO_DRIVE_LETTER
        } else {
            0
        })
    }

    fn update_disk_properties_and_wait_volume(
        &mut self,
        _disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(Some(LiveVolumeInfo {
            volume_guid_path: self.vol_guid.clone(),
            device_path: self.vol_guid.trim_end_matches('\\').to_string(),
            starting_offset,
            extent_length: partition_length,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: Vec::new(),
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        }))
    }
}

struct SimpleFormat {
    trace: Arc<Mutex<Vec<String>>>,
    mode: MockWmiMode,
}

impl VolumeFormatBackend for SimpleFormat {
    fn format_volume_wmi(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        label: &str,
        _allocation_unit_size: Option<u32>,
    ) -> Result<(), WmiFormatError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("wmi_format:{volume_guid_path}:{filesystem:?}:{label}"));
        match &self.mode {
            MockWmiMode::Ok => Ok(()),
            MockWmiMode::Unavailable => {
                Err(WmiFormatError::ServiceUnavailable("WMI disabled".to_string()))
            }
            MockWmiMode::FormatFailed(msg) => Err(WmiFormatError::FormatFailed(msg.clone())),
        }
    }

    fn format_volume_cli_empty_label(
        &mut self,
        volume_guid_path: &str,
        filesystem: TargetFileSystem,
        _allocation_unit_size: Option<u32>,
    ) -> Result<(), BackendIoError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("cli_format_empty_label:{volume_guid_path}:{filesystem:?}"));
        Ok(())
    }
}

type PendingDeleteSlot = Arc<Mutex<Option<u64>>>;
type PendingHiddenSlot = Arc<Mutex<Option<(u64, bool)>>>;

fn new_wired_dev(
    inner: MemoryBlockDevice,
) -> (TestDevice, PendingCreateSlot, PendingDeleteSlot, PendingHiddenSlot) {
    let pc = Arc::new(Mutex::new(None));
    let pd = Arc::new(Mutex::new(None));
    let ph = Arc::new(Mutex::new(None));
    let dev = TestDevice {
        inner,
        pending_create: Arc::clone(&pc),
        pending_delete: Arc::clone(&pd),
        pending_hidden: Arc::clone(&ph),
    };
    (dev, pc, pd, ph)
}

#[test]
fn create_partition_gpt_full_lifecycle_prezeros_edges_hides_formats_unhides_and_binds_letter() {
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("create_ok.rslim-diskbak").to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let vols = vec![
        make_vol("000000000001", P1_START, P1_LEN, vec!["D:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted),
        make_vol("000000000002", P2_START, P2_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted),
    ];
    let mut base = build_gpt_disk(vols).with_shared_trace(Arc::clone(&trace));
    // Fill leftover bytes in the gap's head and tail 1 MiB.
    let gap_head = GAP_START as usize;
    let gap_tail = (GAP_START + GAP_LEN - ONE_MIB) as usize;
    base.raw_bytes_mut()[gap_head..gap_head + 4096].fill(0xAA);
    base.raw_bytes_mut()[gap_tail..gap_tail + 4096].fill(0xBB);
    let fp = base.compute_live_inspection().fingerprint;

    let (mut dev, pc, pd, ph) = new_wired_dev(base);
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let resolver = cross_disk_resolver(7);
    let mut prop = WiredProp {
        trace: Arc::clone(&trace),
        labels: BTreeMap::new(),
        mounts: BTreeMap::new(),
        admin_occupied: vec!["D:".to_string(), "E:".to_string()],
        pending_hidden: ph,
        vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
    };
    let mut fmt = SimpleFormat {
        trace: Arc::clone(&trace),
        mode: MockWmiMode::Ok,
    };
    let mut crud = WiredCrud {
        trace: Arc::clone(&trace),
        fail_create: false,
        self_protected_offsets: Vec::new(),
        incomplete_journal_msg: None,
        pending_create: pc,
        pending_delete: pd,
        created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
    };
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "create-gpt-ok".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::CreatePartition {
            starting_offset: GAP_START,
            partition_length: GAP_LEN,
            format: Some(QuickFormatSpec {
                filesystem: TargetFileSystem::Ntfs,
                volume_label: "新建数据".to_string(),
                allocation_unit_size: Some(4096),
            }),
            drive_letter: Some("F:".to_string()),
            user_session_occupied_letters: Vec::new(),
            backup_path: bak.clone(),
        },
        backup_path: Some(bak.clone()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();

    let rcpt = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut locker,
        &resolver,
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "unexpected failure: {:?}", rcpt);
    let cr = rcpt.crud_result.unwrap();
    assert_eq!(cr.effective_drive_letter.as_deref(), Some("F:"));
    assert_eq!(cr.applied_label.as_deref(), Some("新建数据"));
    assert_eq!(cr.format_backend_used.as_deref(), Some("wmi_msft_volume"));
    assert_eq!(cr.hidden_state, Some(false));
    assert_eq!(prop.mounts.get("F:\\").map(String::as_str), Some(r"\\?\Volume{00000000-0000-0000-0000-000000000099}\"));

    // Verify head & tail 1 MiB were pre-zeroed.
    assert!(dev.inner.raw_bytes()[gap_head..gap_head + 4096].iter().all(|&b| b == 0));
    assert!(dev.inner.raw_bytes()[gap_tail..gap_tail + 4096].iter().all(|&b| b == 0));

    // Verify snapshot source_operation == CreatePartition.
    let snap = decode_and_verify_snapshot(&std::fs::read(&bak).unwrap()).unwrap();
    assert_eq!(snap.manifest.source_operation, Some(SnapshotSourceOp::CreatePartition));

    // Verify order: temp hidden on create -> probe lock & unlock -> wmi format -> clear hidden -> set mp.
    let log = trace.lock().unwrap().clone();
    let i_create = log.iter().position(|e| e == "create_table_slot:hidden=true").unwrap();
    let i_probe = log.iter().position(|e| e.starts_with("probe_lock:")).unwrap();
    let i_unprobe = log.iter().position(|e| e.starts_with("probe_unlock:")).unwrap();
    let i_fmt = log.iter().position(|e| e.starts_with("wmi_format:")).unwrap();
    let i_clear = log.iter().position(|e| e == "clear_hidden:false").unwrap();
    let i_mp = log.iter().position(|e| e == "set_mp:F:\\").unwrap();
    assert!(i_create < i_probe && i_probe < i_unprobe && i_unprobe < i_fmt && i_fmt < i_clear && i_clear < i_mp);

    // Final on-disk GPT entry has bit 63 cleared.
    let p3 = dev
        .inner
        .compute_live_inspection()
        .partitions
        .into_iter()
        .find(|p| p.starting_offset == GAP_START)
        .unwrap();
    assert!(!is_gpt_partition_hidden(p3.gpt_attributes));
}

#[test]
fn create_partition_error_paths_toctou_honest_table_fail_format_fail_and_mbr_limits() {
    let tmp = TempDir::new().unwrap();

    // 1. Pre-zero ACCESS_DENIED -> zero table write, UNALLOCATED_GAP_CHANGED_TOCTOU.
    {
        let bak = tmp.path().join("c_denied.rslim-diskbak").to_string_lossy().to_string();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let mut base = build_gpt_disk(Vec::new()).with_shared_trace(Arc::clone(&trace));
        base.set_fail_writes_with_access_denied(true);
        let fp = base.compute_live_inspection().fingerprint;
        let (mut dev, pc, pd, ph) = new_wired_dev(base);
        let mut prop = WiredProp {
            trace: Arc::clone(&trace),
            labels: BTreeMap::new(),
            mounts: BTreeMap::new(),
            admin_occupied: Vec::new(),
            pending_hidden: ph,
            vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let mut fmt = SimpleFormat {
            trace: Arc::clone(&trace),
            mode: MockWmiMode::Ok,
        };
        let mut crud = WiredCrud {
            trace: Arc::clone(&trace),
            fail_create: false,
            self_protected_offsets: Vec::new(),
            incomplete_journal_msg: None,
            pending_create: pc,
            pending_delete: pd,
            created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "c-denied".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::CreatePartition {
                starting_offset: GAP_START,
                partition_length: GAP_LEN,
                format: None,
                drive_letter: None,
                user_session_occupied_letters: Vec::new(),
                backup_path: bak,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan_streaming_with_heavy_crud(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &cross_disk_resolver(7),
            &mut UnsupportedResizeBackend,
            &mut UnsupportedShiftBackend,
            &mut NoopWinReController,
            &mut prop,
            &mut fmt,
            &mut crud,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(!rcpt.ok);
        assert_eq!(rcpt.error_code.as_deref(), Some("UNALLOCATED_GAP_CHANGED_TOCTOU"));
        assert!(!trace.lock().unwrap().iter().any(|e| e.starts_with("create_table_slot")));
    }

    // 2. Pre-zero succeeds, table write fails -> honest non-zero-write receipt.
    {
        let bak = tmp.path().join("c_tbl_fail.rslim-diskbak").to_string_lossy().to_string();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let base = build_gpt_disk(Vec::new()).with_shared_trace(Arc::clone(&trace));
        let fp = base.compute_live_inspection().fingerprint;
        let (mut dev, pc, pd, ph) = new_wired_dev(base);
        let mut prop = WiredProp {
            trace: Arc::clone(&trace),
            labels: BTreeMap::new(),
            mounts: BTreeMap::new(),
            admin_occupied: Vec::new(),
            pending_hidden: ph,
            vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let mut fmt = SimpleFormat {
            trace: Arc::clone(&trace),
            mode: MockWmiMode::Ok,
        };
        let mut crud = WiredCrud {
            trace: Arc::clone(&trace),
            fail_create: true,
            self_protected_offsets: Vec::new(),
            incomplete_journal_msg: None,
            pending_create: pc,
            pending_delete: pd,
            created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "c-tbl-fail".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::CreatePartition {
                starting_offset: GAP_START,
                partition_length: GAP_LEN,
                format: None,
                drive_letter: None,
                user_session_occupied_letters: Vec::new(),
                backup_path: bak,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan_streaming_with_heavy_crud(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &cross_disk_resolver(7),
            &mut UnsupportedResizeBackend,
            &mut UnsupportedShiftBackend,
            &mut NoopWinReController,
            &mut prop,
            &mut fmt,
            &mut crud,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(!rcpt.ok);
        assert!(rcpt.message.contains("已预清零"));
        assert_eq!(
            rcpt.crud_result.unwrap().partial_state.as_deref(),
            Some("unallocated_gap_prezeroed_table_write_failed")
        );
    }

    // 3. Create succeeds, post-create format fails -> partition NOT deleted, partial_state set.
    {
        let bak = tmp.path().join("c_fmt_fail.rslim-diskbak").to_string_lossy().to_string();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let base = build_gpt_disk(Vec::new()).with_shared_trace(Arc::clone(&trace));
        let fp = base.compute_live_inspection().fingerprint;
        let (mut dev, pc, pd, ph) = new_wired_dev(base);
        let mut prop = WiredProp {
            trace: Arc::clone(&trace),
            labels: BTreeMap::new(),
            mounts: BTreeMap::new(),
            admin_occupied: Vec::new(),
            pending_hidden: ph,
            vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let mut fmt = SimpleFormat {
            trace: Arc::clone(&trace),
            mode: MockWmiMode::FormatFailed("ReturnValue=4".to_string()),
        };
        let mut crud = WiredCrud {
            trace: Arc::clone(&trace),
            fail_create: false,
            self_protected_offsets: Vec::new(),
            incomplete_journal_msg: None,
            pending_create: pc,
            pending_delete: pd,
            created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
        };
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "c-fmt-fail".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::CreatePartition {
                starting_offset: GAP_START,
                partition_length: GAP_LEN,
                format: Some(QuickFormatSpec {
                    filesystem: TargetFileSystem::Ntfs,
                    volume_label: "DATA".to_string(),
                    allocation_unit_size: None,
                }),
                drive_letter: None,
                user_session_occupied_letters: Vec::new(),
                backup_path: bak,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan_streaming_with_heavy_crud(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &cross_disk_resolver(7),
            &mut UnsupportedResizeBackend,
            &mut UnsupportedShiftBackend,
            &mut NoopWinReController,
            &mut prop,
            &mut fmt,
            &mut crud,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(!rcpt.ok);
        assert_eq!(rcpt.error_code.as_deref(), Some("FORMAT_AFTER_CREATE_FAILED"));
        assert_eq!(
            rcpt.crud_result.as_ref().unwrap().partial_state.as_deref(),
            Some("partition_created_format_failed")
        );
        assert!(rcpt.crud_result.as_ref().unwrap().affected_partition.is_some());
        assert!(!trace.lock().unwrap().iter().any(|e| e.starts_with("delete_table_slot")));
        assert!(dev
            .inner
            .compute_live_inspection()
            .partitions
            .iter()
            .any(|p| p.starting_offset == GAP_START));
    }

    // 4. MBR 4 slots full, 4Kn MBR, and MBR extended container overlap hard blocks.
    let mut mbr_full = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default()).unwrap();
    let raw = mbr_full.raw_bytes_mut();
    raw[440..444].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    for slot in 0..4usize {
        let base = 446 + slot * 16;
        raw[base + 4] = 0x07;
        raw[base + 8..base + 12].copy_from_slice(&((2048 * (slot + 1)) as u32).to_le_bytes());
        raw[base + 12..base + 16].copy_from_slice(&2048u32.to_le_bytes());
    }
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);
    assert_eq!(
        plan_new_partition_slot(&mbr_full.compute_live_inspection(), GAP_START, GAP_LEN, None, [1; 16])
            .unwrap_err()
            .error_code(),
        "MBR_PRIMARY_SLOTS_FULL"
    );

    let cfg_4kn = MemoryDiskConfig {
        logical_sector_size: 4096,
        ..MemoryDiskConfig::default()
    };
    let mut mbr_4kn = MemoryBlockDevice::new(DISK_SIZE, cfg_4kn).unwrap();
    mbr_4kn.raw_bytes_mut()[510..512].copy_from_slice(&[0x55, 0xAA]);
    assert_eq!(
        plan_new_partition_slot(&mbr_4kn.compute_live_inspection(), GAP_START, GAP_LEN, None, [2; 16])
            .unwrap_err()
            .error_code(),
        "MBR_4KN_UNSUPPORTED"
    );

    let mut mbr_ext = MemoryBlockDevice::new(DISK_SIZE, MemoryDiskConfig::default()).unwrap();
    let r = mbr_ext.raw_bytes_mut();
    r[440..444].copy_from_slice(&0x5566_7788u32.to_le_bytes());
    r[446 + 4] = 0x0F; // extended container spanning 30 MiB..50 MiB
    r[446 + 8..446 + 12].copy_from_slice(&((30 * ONE_MIB / 512) as u32).to_le_bytes());
    r[446 + 12..446 + 16].copy_from_slice(&((20 * ONE_MIB / 512) as u32).to_le_bytes());
    r[510..512].copy_from_slice(&[0x55, 0xAA]);
    assert_eq!(
        plan_new_partition_slot(&mbr_ext.compute_live_inspection(), GAP_START, 16 * ONE_MIB, None, [3; 16])
            .unwrap_err()
            .error_code(),
        "MBR_EXTENDED_CONTAINER_OVERLAP"
    );
}

#[test]
fn format_partition_wmi_fallback_protected_bitlocker_and_same_disk_c_encrypted_d_allowed() {
    let target_d = PartitionLocator {
        partition_number: 2,
        expected_starting_offset: P2_START,
        expected_partition_length: P2_LEN,
    };

    // 1. Same-disk C: encrypted does NOT block formatting unencrypted D:, AND WMI Unavailable falls back to format.com /V: + SetVolumeLabelW.
    let trace = Arc::new(Mutex::new(Vec::new()));
    let vols = vec![
        make_vol("000000000001", P1_START, P1_LEN, vec!["C:\\"], Some("NTFS"), BitLockerProbeStatus::EncryptedOrActive),
        make_vol("000000000002", P2_START, P2_LEN, vec!["D:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted),
    ];
    let mut base = build_gpt_disk(vols).with_shared_trace(Arc::clone(&trace));
    base.config_mut().is_system_or_boot_disk = true;
    // Mark C: boot sector with `-FVE-FS-` signature while D: stays clean NTFS.
    base.raw_bytes_mut()[P1_START as usize + 3..P1_START as usize + 11].copy_from_slice(b"-FVE-FS-");
    let fp = base.compute_live_inspection().fingerprint;
    let (mut dev, pc, pd, ph) = new_wired_dev(base);
    let mut prop = WiredProp {
        trace: Arc::clone(&trace),
        labels: BTreeMap::new(),
        mounts: BTreeMap::new(),
        admin_occupied: Vec::new(),
        pending_hidden: ph,
        vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000002}\".to_string(),
    };
    let mut fmt = SimpleFormat {
        trace: Arc::clone(&trace),
        mode: MockWmiMode::Unavailable,
    };
    let mut crud = WiredCrud {
        trace: Arc::clone(&trace),
        fail_create: false,
        self_protected_offsets: Vec::new(),
        incomplete_journal_msg: None,
        pending_create: pc,
        pending_delete: pd,
        created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000002}\".to_string(),
    };
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "fmt-d-fallback".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::FormatPartition {
            target: target_d,
            format: QuickFormatSpec {
                filesystem: TargetFileSystem::Ntfs,
                volume_label: "数据盘中文".to_string(),
                allocation_unit_size: None,
            },
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NoSnapshotRequired,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "unexpected format failure: {:?}", rcpt);
    let cr = rcpt.crud_result.unwrap();
    assert_eq!(cr.format_backend_used.as_deref(), Some("format_com_fallback"));
    assert_eq!(cr.applied_label.as_deref(), Some("数据盘中文"));
    let log = trace.lock().unwrap().clone();
    assert!(log.iter().any(|e| e.starts_with("cli_format_empty_label:")));
    assert!(log.iter().any(|e| e == "set_label:数据盘中文"));
    let i_unlock = log.iter().position(|e| e.starts_with("probe_unlock:")).unwrap();
    let i_cli = log.iter().position(|e| e.starts_with("cli_format_empty_label:")).unwrap();
    assert!(i_unlock < i_cli, "probe lock MUST release before calling format.com");

    // 2. Protected pagefile offset and RepoSlim self-volume blocked.
    dev.inner.config_mut().protected_system_offsets = vec![P2_START];
    let rcpt_prot = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt_prot.error_code.as_deref(), Some("PROTECTED_SYSTEM_VOLUME_BLOCKED"));

    dev.inner.config_mut().protected_system_offsets.clear();
    crud.self_protected_offsets = vec![P2_START];
    let rcpt_self = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt_self.error_code.as_deref(), Some("REPOSLIM_SELF_VOLUME_BLOCKED"));

    // 3. Locked target volume blocked.
    crud.self_protected_offsets.clear();
    dev.inner.config_mut().volumes[1].bitlocker_probe = BitLockerProbeStatus::Locked;
    let rcpt_locked = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt_locked.error_code.as_deref(), Some("BITLOCKER_LOCKED_BLOCKED"));

    // 4. Format failure returns honest partial_state.
    dev.inner.config_mut().volumes[1].bitlocker_probe = BitLockerProbeStatus::NotEncrypted;
    fmt.mode = MockWmiMode::FormatFailed("ReturnValue=2".to_string());
    let rcpt_fail = execute_plan_streaming_with_heavy_crud(
        &plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt_fail.error_code.as_deref(), Some("FORMAT_PARTITION_FAILED"));
    assert_eq!(
        rcpt_fail.crud_result.unwrap().partial_state.as_deref(),
        Some("format_interrupted_volume_may_be_raw")
    );
}

#[test]
fn delete_partition_lock_fail_zero_write_success_keeps_vbr_and_blocks_protected_entries() {
    let tmp = TempDir::new().unwrap();
    let target_p2 = PartitionLocator {
        partition_number: 2,
        expected_starting_offset: P2_START,
        expected_partition_length: P2_LEN,
    };

    // 1. Lock failure -> zero table write.
    {
        let bak = tmp.path().join("del_lock_fail.rslim-diskbak").to_string_lossy().to_string();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let v2 = make_vol("000000000002", P2_START, P2_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
        let base = build_gpt_disk(vec![v2.clone()]).with_shared_trace(Arc::clone(&trace));
        let fp = base.compute_live_inspection().fingerprint;
        let (mut dev, pc, pd, ph) = new_wired_dev(base);
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        locker.fail_on_volume = Some(v2.device_path);
        let mut prop = WiredProp {
            trace: Arc::clone(&trace),
            labels: BTreeMap::new(),
            mounts: BTreeMap::new(),
            admin_occupied: Vec::new(),
            pending_hidden: ph,
            vol_guid: v2.volume_guid_path,
        };
        let mut fmt = SimpleFormat {
            trace: Arc::clone(&trace),
            mode: MockWmiMode::Ok,
        };
        let mut crud = WiredCrud {
            trace: Arc::clone(&trace),
            fail_create: false,
            self_protected_offsets: Vec::new(),
            incomplete_journal_msg: None,
            pending_create: pc,
            pending_delete: pd,
            created_volume_guid: String::new(),
        };
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "del-lock-fail".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::DeletePartition {
                target: target_p2,
                backup_path: bak,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan_streaming_with_heavy_crud(
            &plan,
            &mut dev,
            &mut locker,
            &cross_disk_resolver(7),
            &mut UnsupportedResizeBackend,
            &mut UnsupportedShiftBackend,
            &mut NoopWinReController,
            &mut prop,
            &mut fmt,
            &mut crud,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert_eq!(rcpt.error_code.as_deref(), Some("VOLUME_LOCK_FAILED"));
        assert!(!trace.lock().unwrap().iter().any(|e| e.starts_with("delete_table_slot")));
    }

    // 2. Successful delete removes slot, preserves VBR verbatim, and records DeletePartition snapshot.
    {
        let bak = tmp.path().join("del_ok.rslim-diskbak").to_string_lossy().to_string();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let v2 = make_vol("000000000002", P2_START, P2_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
        let base = build_gpt_disk(vec![v2.clone()]).with_shared_trace(Arc::clone(&trace));
        let orig_vbr = base.raw_bytes()[P2_START as usize..P2_START as usize + SEC].to_vec();
        let fp = base.compute_live_inspection().fingerprint;
        let (mut dev, pc, pd, ph) = new_wired_dev(base);
        let mut prop = WiredProp {
            trace: Arc::clone(&trace),
            labels: BTreeMap::new(),
            mounts: BTreeMap::new(),
            admin_occupied: Vec::new(),
            pending_hidden: ph,
            vol_guid: v2.volume_guid_path,
        };
        let mut fmt = SimpleFormat {
            trace: Arc::clone(&trace),
            mode: MockWmiMode::Ok,
        };
        let mut crud = WiredCrud {
            trace: Arc::clone(&trace),
            fail_create: false,
            self_protected_offsets: Vec::new(),
            incomplete_journal_msg: None,
            pending_create: pc,
            pending_delete: pd,
            created_volume_guid: String::new(),
        };
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "del-ok".to_string(),
            target_disk_number: 7,
            expected_fingerprint: fp,
            operation: DiskOpKind::DeletePartition {
                target: target_p2,
                backup_path: bak.clone(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::SinglePartitionTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let rcpt = execute_plan_streaming_with_heavy_crud(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &cross_disk_resolver(7),
            &mut UnsupportedResizeBackend,
            &mut UnsupportedShiftBackend,
            &mut NoopWinReController,
            &mut prop,
            &mut fmt,
            &mut crud,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(rcpt.ok, "unexpected delete failure: {:?}", rcpt);
        assert_eq!(
            &dev.inner.raw_bytes()[P2_START as usize..P2_START as usize + SEC],
            orig_vbr.as_slice(),
            "DeletePartition MUST leave data-area VBR untouched"
        );
        assert!(!dev
            .inner
            .compute_live_inspection()
            .partitions
            .iter()
            .any(|p| p.starting_offset == P2_START));
        let snap = decode_and_verify_snapshot(&std::fs::read(&bak).unwrap()).unwrap();
        assert_eq!(snap.manifest.source_operation, Some(SnapshotSourceOp::DeletePartition));
    }
}

#[test]
fn p0_02_rollback_matrix_delete_gap_and_create_online_fs() {
    let tmp = TempDir::new().unwrap();

    // DeletePartition snapshot: allowed when deleted gap stays free; rejected when occupied; rejected on system disk.
    let del_bak = tmp.path().join("p002_del.rslim-diskbak").to_string_lossy().to_string();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let v2 = make_vol("000000000002", P2_START, P2_LEN, vec!["E:\\"], Some("NTFS"), BitLockerProbeStatus::NotEncrypted);
    let base = build_gpt_disk(vec![v2.clone()]).with_shared_trace(Arc::clone(&trace));
    let fp = base.compute_live_inspection().fingerprint;
    let (mut dev, pc, pd, ph) = new_wired_dev(base);
    let mut prop = WiredProp {
        trace: Arc::clone(&trace),
        labels: BTreeMap::new(),
        mounts: BTreeMap::new(),
        admin_occupied: Vec::new(),
        pending_hidden: ph,
        vol_guid: v2.volume_guid_path,
    };
    let mut fmt = SimpleFormat {
        trace: Arc::clone(&trace),
        mode: MockWmiMode::Ok,
    };
    let mut crud = WiredCrud {
        trace: Arc::clone(&trace),
        fail_create: false,
        self_protected_offsets: Vec::new(),
        incomplete_journal_msg: None,
        pending_create: pc,
        pending_delete: pd,
        created_volume_guid: String::new(),
    };
    let del_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "p002-del".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp,
        operation: DiskOpKind::DeletePartition {
            target: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: P2_START,
                expected_partition_length: P2_LEN,
            },
            backup_path: del_bak.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let del_rcpt = execute_plan_streaming_with_heavy_crud(
        &del_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&del_plan.op_id),
    );
    assert!(del_rcpt.ok);
    let del_sha = del_rcpt.snapshot_sha256.unwrap();

    // Remove v2 from live volumes now that P2 was deleted.
    dev.inner.config_mut().volumes.clear();
    let post_del_fp = dev.inner.compute_live_inspection().fingerprint;

    let restore_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "p002-restore-del".to_string(),
        target_disk_number: 7,
        expected_fingerprint: post_del_fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(del_bak.clone()),
        expected_snapshot_sha256: Some(del_sha.clone()),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_ok = execute_plan_streaming_with_heavy_crud(
        &restore_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&restore_plan.op_id),
    );
    assert!(restore_ok.ok, "DeletePartition snapshot must restore into free gap: {:?}", restore_ok);

    // Now occupy deleted gap with a smaller partition -> restore MUST be blocked.
    write_gpt_entry(
        dev.inner.raw_bytes_mut(),
        1,
        &GPT_TYPE_BASIC_DATA,
        &make_guid(0x77),
        P2_START,
        8 * ONE_MIB,
        0,
    );
    rewrite_gpt_crcs(dev.inner.raw_bytes_mut());
    let occ_fp = dev.inner.compute_live_inspection().fingerprint;
    let restore_occ_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "p002-restore-occ".to_string(),
        target_disk_number: 7,
        expected_fingerprint: occ_fp,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(del_bak),
        expected_snapshot_sha256: Some(del_sha),
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_occ = execute_plan_streaming_with_heavy_crud(
        &restore_occ_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&restore_occ_plan.op_id),
    );
    assert_eq!(
        restore_occ.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_GAP_OCCUPIED_BLOCKED")
    );

    // System disk DeletePartition snapshot restore MUST be hard-blocked.
    dev.inner.config_mut().is_system_or_boot_disk = true;
    let restore_sys = execute_plan_streaming_with_heavy_crud(
        &restore_occ_plan,
        &mut dev,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop,
        &mut fmt,
        &mut crud,
        &ProgressReporter::noop(&restore_occ_plan.op_id),
    );
    assert_eq!(
        restore_sys.error_code.as_deref(),
        Some("SYSTEM_OR_BOOT_DISK_BLOCKED")
    );

    // CreatePartition snapshot: rejected when newly created partition carries a healthy online FS.
    let create_bak = tmp.path().join("p002_create.rslim-diskbak").to_string_lossy().to_string();
    let trace2 = Arc::new(Mutex::new(Vec::new()));
    let base2 = build_gpt_disk(Vec::new()).with_shared_trace(Arc::clone(&trace2));
    let fp2 = base2.compute_live_inspection().fingerprint;
    let (mut dev2, pc2, pd2, ph2) = new_wired_dev(base2);
    let mut prop2 = WiredProp {
        trace: Arc::clone(&trace2),
        labels: BTreeMap::new(),
        mounts: BTreeMap::new(),
        admin_occupied: Vec::new(),
        pending_hidden: ph2,
        vol_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
    };
    let mut fmt2 = SimpleFormat {
        trace: Arc::clone(&trace2),
        mode: MockWmiMode::Ok,
    };
    let mut crud2 = WiredCrud {
        trace: Arc::clone(&trace2),
        fail_create: false,
        self_protected_offsets: Vec::new(),
        incomplete_journal_msg: None,
        pending_create: pc2,
        pending_delete: pd2,
        created_volume_guid: r"\\?\Volume{00000000-0000-0000-0000-000000000099}\".to_string(),
    };
    let create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "p002-create".to_string(),
        target_disk_number: 7,
        expected_fingerprint: fp2,
        operation: DiskOpKind::CreatePartition {
            starting_offset: GAP_START,
            partition_length: GAP_LEN,
            format: None,
            drive_letter: None,
            user_session_occupied_letters: Vec::new(),
            backup_path: create_bak.clone(),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::SinglePartitionTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let create_rcpt = execute_plan_streaming_with_heavy_crud(
        &create_plan,
        &mut dev2,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace2)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop2,
        &mut fmt2,
        &mut crud2,
        &ProgressReporter::noop(&create_plan.op_id),
    );
    assert!(create_rcpt.ok);
    // Attach healthy NTFS volume onto the newly created partition and write clean VBR.
    dev2.inner.raw_bytes_mut()[GAP_START as usize + 3..GAP_START as usize + 11]
        .copy_from_slice(b"NTFS    ");
    dev2.inner.raw_bytes_mut()[GAP_START as usize + 510..GAP_START as usize + 512]
        .copy_from_slice(&[0x55, 0xAA]);
    dev2.inner.config_mut().volumes.push(make_vol(
        "000000000099",
        GAP_START,
        GAP_LEN,
        vec!["F:\\"],
        Some("NTFS"),
        BitLockerProbeStatus::NotEncrypted,
    ));
    let restore_create_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "p002-restore-create".to_string(),
        target_disk_number: 7,
        expected_fingerprint: dev2.inner.compute_live_inspection().fingerprint,
        operation: DiskOpKind::RestoreMetadataSnapshot,
        backup_path: Some(create_bak),
        expected_snapshot_sha256: create_rcpt.snapshot_sha256,
        rollback_scope: RollbackScope::WholeDiskTableChange,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let restore_create = execute_plan_streaming_with_heavy_crud(
        &restore_create_plan,
        &mut dev2,
        &mut MemoryVolumeLocker::new(Arc::clone(&trace2)),
        &cross_disk_resolver(7),
        &mut UnsupportedResizeBackend,
        &mut UnsupportedShiftBackend,
        &mut NoopWinReController,
        &mut prop2,
        &mut fmt2,
        &mut crud2,
        &ProgressReporter::noop(&restore_create_plan.op_id),
    );
    assert_eq!(
        restore_create.error_code.as_deref(),
        Some("SNAPSHOT_RESTORE_SHIFT_CONFLICT_BLOCKED")
    );
}

#[test]
fn drive_layout_ex_codec_preserves_untouched_slots_and_blocks_protected_deletes() {
    // GPT layout: 2 entries (ESP + Basic Data)
    let mut raw = vec![0u8; 48 + 2 * 144];
    raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
    raw[4..8].copy_from_slice(&2u32.to_le_bytes()); // PartitionCount = 2
    raw[40..44].copy_from_slice(&128u32.to_le_bytes()); // MaxPartitionCount = 128

    // Slot 0: ESP
    let b0 = 48;
    raw[b0..b0 + 4].copy_from_slice(&1u32.to_le_bytes());
    raw[b0 + 8..b0 + 16].copy_from_slice(&(P1_START as i64).to_le_bytes());
    raw[b0 + 16..b0 + 24].copy_from_slice(&(P1_LEN as i64).to_le_bytes());
    raw[b0 + 24..b0 + 28].copy_from_slice(&1u32.to_le_bytes());
    raw[b0 + 28] = 1; // intentionally stale RewritePartition=1 to verify codec clears it
    raw[b0 + 32..b0 + 48].copy_from_slice(&GPT_TYPE_ESP);

    // Slot 1: Basic Data
    let b1 = 48 + 144;
    raw[b1..b1 + 4].copy_from_slice(&1u32.to_le_bytes());
    raw[b1 + 8..b1 + 16].copy_from_slice(&(P2_START as i64).to_le_bytes());
    raw[b1 + 16..b1 + 24].copy_from_slice(&(P2_LEN as i64).to_le_bytes());
    raw[b1 + 24..b1 + 28].copy_from_slice(&2u32.to_le_bytes());
    raw[b1 + 32..b1 + 48].copy_from_slice(&GPT_TYPE_BASIC_DATA);

    // Reject deleting ESP.
    assert!(encode_delete_partition_in_drive_layout_ex(
        &raw,
        &PartitionLocator {
            partition_number: 1,
            expected_starting_offset: P1_START,
            expected_partition_length: P1_LEN,
        },
    )
    .is_err());

    // Delete Basic Data -> PartitionCount == 1, surviving ESP RewritePartition == 0.
    let after_del = encode_delete_partition_in_drive_layout_ex(
        &raw,
        &PartitionLocator {
            partition_number: 2,
            expected_starting_offset: P2_START,
            expected_partition_length: P2_LEN,
        },
    )
    .unwrap();
    assert_eq!(u32::from_le_bytes(after_del[4..8].try_into().unwrap()), 1);
    assert_eq!(after_del[48 + 28], 0);

    // Pre-zero ranges clamp strictly within partition bounds.
    let ranges = compute_pre_zero_ranges(GAP_START, GAP_LEN, 512, 34 * 512, DISK_SIZE as u64 - 33 * 512).unwrap();
    assert_eq!(ranges, vec![(GAP_START, ONE_MIB), (GAP_START + GAP_LEN - ONE_MIB, ONE_MIB)]);

    // Create into raw GPT layout: untouched slots keep RewritePartition == 0, new slot has RewritePartition == 1 and bit 63.
    let dev = build_gpt_disk(Vec::new());
    let planned = plan_new_partition_slot(
        &dev.compute_live_inspection(),
        GAP_START,
        GAP_LEN,
        Some(&QuickFormatSpec {
            filesystem: TargetFileSystem::Ntfs,
            volume_label: "DATA".to_string(),
            allocation_unit_size: None,
        }),
        [0x55; 16],
    )
    .unwrap();
    let after_create = encode_create_partition_in_drive_layout_ex(&raw, &planned, 512).unwrap();
    assert_eq!(u32::from_le_bytes(after_create[4..8].try_into().unwrap()), 3);
    assert_eq!(after_create[48 + 28], 0);
    assert_eq!(after_create[48 + 144 + 28], 0);
    let b2 = 48 + 2 * 144;
    assert_eq!(after_create[b2 + 28], 1);
    assert_eq!(
        u64::from_le_bytes(after_create[b2 + 64..b2 + 72].try_into().unwrap()),
        GPT_ATTRIBUTE_NO_DRIVE_LETTER
    );

    // Verify MBR FAT32 >= 32 MiB selects partition type 0x0C and encodes cleanly.
    let mbr_dev = MemoryBlockDevice::new(64 * ONE_MIB as usize, MemoryDiskConfig::default()).unwrap();
    let mut mbr_live = mbr_dev.compute_live_inspection();
    mbr_live.fingerprint.partition_style = diskops_proto::PartitionStyle::Mbr;
    let mbr_planned = plan_new_partition_slot(
        &mbr_live,
        ONE_MIB,
        32 * ONE_MIB,
        Some(&QuickFormatSpec {
            filesystem: TargetFileSystem::Fat32,
            volume_label: "FAT".to_string(),
            allocation_unit_size: None,
        }),
        [0x66; 16],
    )
    .unwrap();
    assert_eq!(mbr_planned.mbr_partition_type, Some(0x0C));
    let mut empty_mbr_layout = vec![0u8; 48 + 4 * 144];
    empty_mbr_layout[0..4].copy_from_slice(&0u32.to_le_bytes());
    empty_mbr_layout[4..8].copy_from_slice(&4u32.to_le_bytes());
    let mbr_after = encode_create_partition_in_drive_layout_ex(&empty_mbr_layout, &mbr_planned, 512).unwrap();
    assert_eq!(mbr_after[48 + 28], 1);
    assert_eq!(mbr_after[48 + 32], 0x0C);

    // Also verify WinRE and PLATFORM_REQUIRED delete blocks.
    let mut winre_raw = raw.clone();
    winre_raw[b1 + 32..b1 + 48].copy_from_slice(&GPT_TYPE_WINRE);
    assert!(encode_delete_partition_in_drive_layout_ex(
        &winre_raw,
        &PartitionLocator {
            partition_number: 2,
            expected_starting_offset: P2_START,
            expected_partition_length: P2_LEN,
        },
    )
    .is_err());

    let mut plat_raw = raw;
    plat_raw[b1 + 64..b1 + 72].copy_from_slice(&GPT_ATTRIBUTE_PLATFORM_REQUIRED.to_le_bytes());
    assert!(encode_delete_partition_in_drive_layout_ex(
        &plat_raw,
        &PartitionLocator {
            partition_number: 2,
            expected_starting_offset: P2_START,
            expected_partition_length: P2_LEN,
        },
    )
    .is_err());

    // MBR active boot and extended container delete hard blocks.
    let mut mbr_raw = vec![0u8; 48 + 4 * 144];
    mbr_raw[0..4].copy_from_slice(&0u32.to_le_bytes()); // MBR
    mbr_raw[4..8].copy_from_slice(&4u32.to_le_bytes());
    let mb0 = 48;
    mbr_raw[mb0 + 8..mb0 + 16].copy_from_slice(&(P1_START as i64).to_le_bytes());
    mbr_raw[mb0 + 16..mb0 + 24].copy_from_slice(&(P1_LEN as i64).to_le_bytes());
    mbr_raw[mb0 + 24..mb0 + 28].copy_from_slice(&1u32.to_le_bytes());
    mbr_raw[mb0 + 32] = 0x07;
    mbr_raw[mb0 + 33] = 1; // BootIndicator = active
    assert_eq!(
        encode_delete_partition_in_drive_layout_ex(
            &mbr_raw,
            &PartitionLocator {
                partition_number: 1,
                expected_starting_offset: P1_START,
                expected_partition_length: P1_LEN,
            },
        )
        .unwrap_err()
        .error_code(),
        "MBR_ACTIVE_BOOT_DELETE_BLOCKED"
    );
    mbr_raw[mb0 + 33] = 0;
    mbr_raw[mb0 + 32] = 0x0F; // extended container
    assert_eq!(
        encode_delete_partition_in_drive_layout_ex(
            &mbr_raw,
            &PartitionLocator {
                partition_number: 1,
                expected_starting_offset: P1_START,
                expected_partition_length: P1_LEN,
            },
        )
        .unwrap_err()
        .error_code(),
        "MBR_EXTENDED_OR_LOGICAL_DELETE_BLOCKED"
    );
}
