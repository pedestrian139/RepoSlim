use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use diskops_helper::block_device::{
    BitLockerProbeStatus, BlockDevice, LiveVolumeInfo, MemoryBlockDevice, MemoryDiskConfig,
    MemoryVolumeLocker, StaticRollbackPathResolver,
};
use diskops_helper::guards::{run_preflight_guards_stage3b, validate_shift_geometry_bounds};
use diskops_helper::resize_ops::{
    BackendIoError, BitmapWindow, FileClusterExtent, NtfsVolumeGeometry, OnlineVolumeHandle,
    VolumeResizeBackend,
};
use diskops_helper::shift_ops::{
    compute_ntfs_hidden_sectors, load_and_verify_journal_file, parse_reagentc_info_output,
    persist_journal_atomically, MemoryWinReBehavior, MemoryWinReController, PartitionShiftBackend,
    PartitionTableUpdateOutcome,
};
use diskops_helper::snapshot_ops::execute_plan_streaming_full;
use diskops_proto::{
    crc32_ieee, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, PartitionLocator, PartitionStyle,
    ProgressReporter, RollbackPathContext, RollbackScope, ShiftJournalPhase,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

const GPT_BASIC_DATA_LE: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
    0xC7,
];
const GPT_WINRE_LE: [u8; 16] = [
    0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6,
    0xAC,
];

fn fill_deterministic(slice: &mut [u8], seed: u64) {
    let mut state = seed;
    for chunk in slice.as_chunks_mut::<8>().0 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
}

fn write_ntfs_primary_and_backup_vbr(
    raw: &mut [u8],
    start_off: u64,
    part_len: u64,
    sec: u32,
) {
    let sec_u64 = u64::from(sec);
    let total_sectors = (part_len / sec_u64) - 1;
    let hidden = compute_ntfs_hidden_sectors(start_off, sec);
    let write_one = |buf: &mut [u8], abs_off: u64| {
        let o = abs_off as usize;
        buf[o + 3..o + 11].copy_from_slice(b"NTFS    ");
        buf[o + 11..o + 13].copy_from_slice(&(sec as u16).to_le_bytes());
        buf[o + 0x1C..o + 0x20].copy_from_slice(&hidden.to_le_bytes());
        buf[o + 0x28..o + 0x30].copy_from_slice(&total_sectors.to_le_bytes());
        buf[o + 510..o + 512].copy_from_slice(&[0x55, 0xAA]);
    };
    write_one(raw, start_off);
    write_one(raw, start_off + total_sectors * sec_u64);
}

fn read_hidden_sectors(raw: &[u8], off: u64) -> u32 {
    let o = off as usize;
    u32::from_le_bytes(raw[o + 0x1C..o + 0x20].try_into().unwrap())
}

fn recompute_gpt_crcs(raw: &mut [u8], sec: usize, total_lbas: u64) {
    let arr_len = 128 * 128;
    let arr_secs = arr_len / sec;
    let arr_off = 2 * sec;
    let arr_crc = crc32_ieee(&raw[arr_off..arr_off + arr_len]);

    let bak_hdr_lba = total_lbas - 1;
    let bak_arr_lba = bak_hdr_lba - arr_secs as u64;
    let bak_arr_off = (bak_arr_lba as usize) * sec;
    let entries_copy = raw[arr_off..arr_off + arr_len].to_vec();
    raw[bak_arr_off..bak_arr_off + arr_len].copy_from_slice(&entries_copy);

    let pri_hdr_off = sec;
    raw[pri_hdr_off + 88..pri_hdr_off + 92].copy_from_slice(&arr_crc.to_le_bytes());
    raw[pri_hdr_off + 16..pri_hdr_off + 20].fill(0);
    let pri_crc = crc32_ieee(&raw[pri_hdr_off..pri_hdr_off + 92]);
    raw[pri_hdr_off + 16..pri_hdr_off + 20].copy_from_slice(&pri_crc.to_le_bytes());

    let bak_hdr_off = (bak_hdr_lba as usize) * sec;
    raw[bak_hdr_off + 88..bak_hdr_off + 92].copy_from_slice(&arr_crc.to_le_bytes());
    raw[bak_hdr_off + 16..bak_hdr_off + 20].fill(0);
    let bak_crc = crc32_ieee(&raw[bak_hdr_off..bak_hdr_off + 92]);
    raw[bak_hdr_off + 16..bak_hdr_off + 20].copy_from_slice(&bak_crc.to_le_bytes());
}

type GptPartSpec<'a> = (u64, u64, [u8; 16], u64, Option<&'a str>);

fn build_gpt_shift_disk(
    sec: u32,
    disk_bytes: u64,
    parts: &[GptPartSpec<'_>],
    extra_bitlocker: bool,
    is_virtual: bool,
) -> (Rc<RefCell<MemoryBlockDevice>>, Arc<Mutex<Vec<String>>>) {
    let sec_u64 = u64::from(sec);
    let total_lbas = disk_bytes / sec_u64;
    let arr_secs = (128 * 128) / sec_u64;
    let last_usable = total_lbas - arr_secs - 2;
    let trace = Arc::new(Mutex::new(Vec::new()));

    let mut volumes = Vec::new();
    for (idx, &(start_off, len, type_guid, _attrs, letter)) in parts.iter().enumerate() {
        let is_data = type_guid == GPT_BASIC_DATA_LE;
        if is_data || letter.is_some() {
            let bl = if extra_bitlocker && idx == 0 {
                BitLockerProbeStatus::EncryptedOrActive
            } else {
                BitLockerProbeStatus::NotEncrypted
            };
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
                mount_points: letter.into_iter().map(ToString::to_string).collect(),
                is_system_volume: letter == Some("C:\\"),
                bitlocker_probe: bl,
                bitlocker_diag: None,
            });
        }
    }

    let cfg = MemoryDiskConfig {
        disk_number: 5,
        serial_number: Some("VHDX-3B-TEST".to_string()),
        logical_sector_size: sec,
        physical_sector_size: 4096,
        is_virtual_disk: is_virtual,
        wmi_available: true,
        wmi_total_volumes: volumes.len() as u32,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(disk_bytes as usize, cfg)
        .expect("new mem disk")
        .with_shared_trace(Arc::clone(&trace));
    let raw = dev.raw_bytes_mut();

    // Protective MBR
    raw[446 + 4] = 0xEE;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);

    let arr_off = 2 * sec as usize;
    for (i, &(start_off, len, type_guid, attrs, _)) in parts.iter().enumerate() {
        let e = arr_off + i * 128;
        let first_lba = start_off / sec_u64;
        let last_lba = first_lba + (len / sec_u64) - 1;
        raw[e..e + 16].copy_from_slice(&type_guid);
        raw[e + 16] = (i + 1) as u8;
        raw[e + 32..e + 40].copy_from_slice(&first_lba.to_le_bytes());
        raw[e + 40..e + 48].copy_from_slice(&last_lba.to_le_bytes());
        raw[e + 48..e + 56].copy_from_slice(&attrs.to_le_bytes());
        fill_deterministic(
            &mut raw[start_off as usize..(start_off + len) as usize],
            0x3B00_0000 + i as u64,
        );
        write_ntfs_primary_and_backup_vbr(raw, start_off, len, sec);
    }

    let pri_hdr_off = sec as usize;
    let bak_hdr_lba = total_lbas - 1;
    let bak_arr_lba = bak_hdr_lba - arr_secs;
    let write_hdr = |buf: &mut [u8], off: usize, my: u64, alt: u64, entries_lba: u64| {
        buf[off..off + 8].copy_from_slice(b"EFI PART");
        buf[off + 8..off + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&92u32.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&my.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&alt.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&(arr_secs + 2).to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&last_usable.to_le_bytes());
        buf[off + 56..off + 72].copy_from_slice(&[0x42; 16]);
        buf[off + 72..off + 80].copy_from_slice(&entries_lba.to_le_bytes());
        buf[off + 80..off + 84].copy_from_slice(&128u32.to_le_bytes());
        buf[off + 84..off + 88].copy_from_slice(&128u32.to_le_bytes());
    };
    write_hdr(raw, pri_hdr_off, 1, bak_hdr_lba, 2);
    write_hdr(raw, (bak_hdr_lba as usize) * sec as usize, bak_hdr_lba, 1, bak_arr_lba);
    recompute_gpt_crcs(raw, sec as usize, total_lbas);

    (Rc::new(RefCell::new(dev)), trace)
}

fn build_mbr_shift_disk(
    disk_bytes: u64,
    with_logical: bool,
) -> (Rc<RefCell<MemoryBlockDevice>>, Arc<Mutex<Vec<String>>>) {
    let sec = 512u32;
    let total_lbas = disk_bytes / 512;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let mut volumes = vec![LiveVolumeInfo {
        volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000001}\".to_string(),
        device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000001}".to_string(),
        starting_offset: 2 * MIB,
        extent_length: 8 * MIB,
        extent_count: 1,
        filesystem: Some("NTFS".to_string()),
        mount_points: vec!["D:\\".to_string()],
        is_system_volume: false,
        bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
        bitlocker_diag: None,
    }];
    if with_logical {
        volumes.push(LiveVolumeInfo {
            volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000002}\".to_string(),
            device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000002}".to_string(),
            starting_offset: 13 * MIB,
            extent_length: 4 * MIB,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: vec!["E:\\".to_string()],
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        });
    }
    let cfg = MemoryDiskConfig {
        disk_number: 5,
        serial_number: Some("VHDX-MBR-3B".to_string()),
        logical_sector_size: sec,
        physical_sector_size: 512,
        is_virtual_disk: true,
        wmi_available: true,
        wmi_total_volumes: volumes.len() as u32,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(disk_bytes as usize, cfg)
        .expect("new mbr disk")
        .with_shared_trace(Arc::clone(&trace));
    let raw = dev.raw_bytes_mut();
    raw[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    raw[446 + 4] = 0x07;
    raw[446 + 8..446 + 12].copy_from_slice(&(((2 * MIB) / 512) as u32).to_le_bytes());
    raw[446 + 12..446 + 16].copy_from_slice(&(((8 * MIB) / 512) as u32).to_le_bytes());
    raw[510..512].copy_from_slice(&[0x55, 0xAA]);
    fill_deterministic(&mut raw[(2 * MIB) as usize..(10 * MIB) as usize], 0xAABB_CCDD);
    write_ntfs_primary_and_backup_vbr(raw, 2 * MIB, 8 * MIB, sec);

    if with_logical {
        let ext_lba = (12 * MIB) / 512;
        let ext_len_lba = (10 * MIB) / 512;
        raw[462 + 4] = 0x0F;
        raw[462 + 8..462 + 12].copy_from_slice(&(ext_lba as u32).to_le_bytes());
        raw[462 + 12..462 + 16].copy_from_slice(&(ext_len_lba as u32).to_le_bytes());
        let ebr_off = (12 * MIB) as usize;
        raw[ebr_off + 446 + 4] = 0x07;
        raw[ebr_off + 446 + 8..ebr_off + 446 + 12]
            .copy_from_slice(&((MIB / 512) as u32).to_le_bytes());
        raw[ebr_off + 446 + 12..ebr_off + 446 + 16]
            .copy_from_slice(&(((4 * MIB) / 512) as u32).to_le_bytes());
        raw[ebr_off + 510..ebr_off + 512].copy_from_slice(&[0x55, 0xAA]);
        write_ntfs_primary_and_backup_vbr(raw, 13 * MIB, 4 * MIB, sec);
    }
    let _ = total_lbas;
    (Rc::new(RefCell::new(dev)), trace)
}

/// Wrapper implementing `BlockDevice` while forwarding to shared `Rc<RefCell<MemoryBlockDevice>>`.
struct SharedMemDev(Rc<RefCell<MemoryBlockDevice>>);

impl BlockDevice for SharedMemDev {
    fn disk_number(&self) -> u32 {
        self.0.borrow().disk_number()
    }
    fn disk_length_bytes(&self) -> u64 {
        self.0.borrow().disk_length_bytes()
    }
    fn logical_sector_size(&self) -> u32 {
        self.0.borrow().logical_sector_size()
    }
    fn physical_sector_size(&self) -> u32 {
        self.0.borrow().physical_sector_size()
    }
    fn is_virtual_disk(&self) -> bool {
        self.0.borrow().is_virtual_disk()
    }
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.0.borrow_mut().read_exact_at(byte_offset, buf)
    }
    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        self.0.borrow_mut().write_exact_at(byte_offset, data)
    }
    fn flush(&mut self) -> Result<(), String> {
        self.0.borrow_mut().flush()
    }
    fn update_properties(&mut self) -> Result<(), String> {
        self.0.borrow_mut().update_properties()
    }
    fn query_live_inspection(&mut self) -> Result<diskops_helper::block_device::LiveDiskInspection, String> {
        self.0.borrow_mut().query_live_inspection()
    }
}

struct SharedMemShiftBackend {
    dev: Rc<RefCell<MemoryBlockDevice>>,
    drop_mount_points_on_update: bool,
    simulate_mbr_new_guid: bool,
    restored_mounts: Vec<(String, String)>,
}

impl SharedMemShiftBackend {
    fn new(dev: Rc<RefCell<MemoryBlockDevice>>) -> Self {
        Self {
            dev,
            drop_mount_points_on_update: false,
            simulate_mbr_new_guid: false,
            restored_mounts: Vec::new(),
        }
    }
}

impl PartitionShiftBackend for SharedMemShiftBackend {
    fn update_partition_starting_offset(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_starting_offset: u64,
        new_hidden_sectors: u32,
    ) -> Result<PartitionTableUpdateOutcome, BackendIoError> {
        let mut dev = self.dev.borrow_mut();
        let sec = dev.logical_sector_size() as usize;
        let sec_u64 = sec as u64;
        let total_lbas = dev.disk_length_bytes() / sec_u64;
        let style = dev.compute_live_inspection().fingerprint.partition_style;
        let raw = dev.raw_bytes_mut();

        if style == PartitionStyle::Gpt {
            let e = 2 * sec + (partition_number as usize - 1) * 128;
            let cur_first = u64::from_le_bytes(raw[e + 32..e + 40].try_into().unwrap()) * sec_u64;
            let cur_last = u64::from_le_bytes(raw[e + 40..e + 48].try_into().unwrap());
            let cur_len = (cur_last - cur_first / sec_u64 + 1) * sec_u64;
            assert_eq!(cur_len, expected_partition_length);
            if cur_first == new_starting_offset {
                return Ok(PartitionTableUpdateOutcome::AlreadyAtTarget);
            }
            assert_eq!(cur_first, expected_starting_offset);
            let new_first = new_starting_offset / sec_u64;
            let new_last = new_first + expected_partition_length / sec_u64 - 1;
            raw[e + 32..e + 40].copy_from_slice(&new_first.to_le_bytes());
            raw[e + 40..e + 48].copy_from_slice(&new_last.to_le_bytes());
            recompute_gpt_crcs(raw, sec, total_lbas);
        } else {
            let base = 446 + (partition_number as usize - 1) * 16;
            let cur_first = u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap()) as u64 * sec_u64;
            if cur_first == new_starting_offset {
                return Ok(PartitionTableUpdateOutcome::AlreadyAtTarget);
            }
            assert_eq!(cur_first, expected_starting_offset);
            assert_eq!(new_hidden_sectors, compute_ntfs_hidden_sectors(new_starting_offset, sec as u32));
            let new_first = (new_starting_offset / sec_u64) as u32;
            raw[base + 8..base + 12].copy_from_slice(&new_first.to_le_bytes());
        }

        for vol in &mut dev.config_mut().volumes {
            if vol.starting_offset == expected_starting_offset {
                vol.starting_offset = new_starting_offset;
                if self.drop_mount_points_on_update {
                    vol.mount_points.clear();
                }
                if self.simulate_mbr_new_guid {
                    vol.volume_guid_path = r"\\?\Volume{BBBB0000-0000-0000-0000-999999999999}\".to_string();
                    vol.device_path = r"\\?\Volume{BBBB0000-0000-0000-0000-999999999999}".to_string();
                }
            }
        }
        Ok(PartitionTableUpdateOutcome::Updated)
    }

    fn find_volume_at_offset(
        &mut self,
        _disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(self
            .dev
            .borrow()
            .compute_live_inspection()
            .volumes
            .into_iter()
            .find(|v| v.starting_offset == starting_offset && v.extent_length == partition_length))
    }

    fn restore_mount_point(
        &mut self,
        volume_guid_path: &str,
        mount_point: &str,
        _previous_volume_guid_path: Option<&str>,
    ) -> Result<(), BackendIoError> {
        self.restored_mounts
            .push((volume_guid_path.to_string(), mount_point.to_string()));
        let mut dev = self.dev.borrow_mut();
        for vol in &mut dev.config_mut().volumes {
            if vol.volume_guid_path == volume_guid_path {
                vol.mount_points.push(mount_point.to_string());
            }
        }
        Ok(())
    }

    fn sleep_ms(&self, _ms: u64) {}
}

struct MockVolHandle(String);
impl OnlineVolumeHandle for MockVolHandle {
    fn volume_guid_path(&self) -> &str {
        &self.0
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

struct SharedMemResizeBackend {
    dev: Rc<RefCell<MemoryBlockDevice>>,
    pending_shrink_sectors: BTreeMap<String, u64>,
    inject_query_length_err: bool,
    pending_post_shrink_hook: bool,
    post_shrink_hook: Option<Box<dyn FnMut()>>,
}

impl SharedMemResizeBackend {
    fn new(dev: Rc<RefCell<MemoryBlockDevice>>) -> Self {
        Self {
            dev,
            pending_shrink_sectors: BTreeMap::new(),
            inject_query_length_err: false,
            pending_post_shrink_hook: false,
            post_shrink_hook: None,
        }
    }
}

impl VolumeResizeBackend for SharedMemResizeBackend {
    fn open_volume_online(
        &mut self,
        volume: &LiveVolumeInfo,
    ) -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError> {
        Ok(Box::new(MockVolHandle(volume.volume_guid_path.clone())))
    }

    fn get_ntfs_volume_data(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
    ) -> Result<NtfsVolumeGeometry, BackendIoError> {
        let dev = self.dev.borrow();
        let sec = dev.logical_sector_size();
        let v = dev
            .compute_live_inspection()
            .volumes
            .into_iter()
            .find(|v| v.volume_guid_path == vol.volume_guid_path())
            .ok_or_else(|| BackendIoError::new(None, "volume missing"))?;
        let off = v.starting_offset as usize;
        let num_sectors = u64::from_le_bytes(dev.raw_bytes()[off + 0x28..off + 0x30].try_into().unwrap());
        let bpc = 4096u32;
        let total_clusters = (num_sectors * u64::from(sec)) / u64::from(bpc);
        Ok(NtfsVolumeGeometry {
            number_sectors: num_sectors,
            total_clusters,
            free_clusters: total_clusters / 2,
            bytes_per_sector: sec,
            bytes_per_cluster: bpc,
        })
    }

    fn get_volume_bitmap_window(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        start_lcn: u64,
        _max_window_bytes: usize,
    ) -> Result<BitmapWindow, BackendIoError> {
        Ok(BitmapWindow {
            starting_lcn: start_lcn,
            valid_bits: 0,
            bytes: Vec::new(),
        })
    }

    fn lookup_streams_from_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _lcns: &[u64],
    ) -> Result<Vec<diskops_helper::resize_ops::StreamClusterMatch>, BackendIoError> {
        Ok(Vec::new())
    }

    fn get_file_extents(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _rel_path: &str,
    ) -> Result<Vec<FileClusterExtent>, BackendIoError> {
        Ok(Vec::new())
    }

    fn move_file_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _rel_path: &str,
        _starting_vcn: u64,
        _target_lcn: u64,
        _cluster_count: u32,
    ) -> Result<(), BackendIoError> {
        Ok(())
    }

    fn shrink_prepare(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        self.pending_shrink_sectors
            .insert(vol.volume_guid_path().to_string(), new_number_of_sectors);
        Ok(())
    }

    fn shrink_commit(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        let new_secs = self
            .pending_shrink_sectors
            .remove(vol.volume_guid_path())
            .ok_or_else(|| BackendIoError::new(None, "no pending shrink"))?;
        let mut dev = self.dev.borrow_mut();
        let sec = dev.logical_sector_size() as u64;
        let start = dev
            .compute_live_inspection()
            .volumes
            .into_iter()
            .find(|v| v.volume_guid_path == vol.volume_guid_path())
            .unwrap()
            .starting_offset;
        let raw = dev.raw_bytes_mut();
        raw[start as usize + 0x28..start as usize + 0x30].copy_from_slice(&new_secs.to_le_bytes());
        let bkp = start + new_secs * sec;
        raw[bkp as usize + 3..bkp as usize + 11].copy_from_slice(b"NTFS    ");
        raw[bkp as usize + 11..bkp as usize + 13].copy_from_slice(&(sec as u16).to_le_bytes());
        raw[bkp as usize + 0x28..bkp as usize + 0x30].copy_from_slice(&new_secs.to_le_bytes());
        raw[bkp as usize + 510..bkp as usize + 512].copy_from_slice(&[0x55, 0xAA]);
        Ok(())
    }

    fn shrink_abort(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        self.pending_shrink_sectors.remove(vol.volume_guid_path());
        Ok(())
    }

    fn extend_volume(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        let mut dev = self.dev.borrow_mut();
        let sec = dev.logical_sector_size() as u64;
        let start = dev
            .compute_live_inspection()
            .volumes
            .into_iter()
            .find(|v| v.volume_guid_path == vol.volume_guid_path())
            .unwrap()
            .starting_offset;
        let raw = dev.raw_bytes_mut();
        raw[start as usize + 0x28..start as usize + 0x30]
            .copy_from_slice(&new_number_of_sectors.to_le_bytes());
        let bkp = start + new_number_of_sectors * sec;
        raw[bkp as usize + 3..bkp as usize + 11].copy_from_slice(b"NTFS    ");
        raw[bkp as usize + 11..bkp as usize + 13].copy_from_slice(&(sec as u16).to_le_bytes());
        raw[bkp as usize + 0x28..bkp as usize + 0x30]
            .copy_from_slice(&new_number_of_sectors.to_le_bytes());
        raw[bkp as usize + 510..bkp as usize + 512].copy_from_slice(&[0x55, 0xAA]);
        Ok(())
    }

    fn grow_partition(
        &mut self,
        partition_number: u32,
        bytes_to_grow: i64,
    ) -> Result<(), BackendIoError> {
        let mut dev = self.dev.borrow_mut();
        let sec = dev.logical_sector_size() as usize;
        let sec_u64 = sec as u64;
        let total_lbas = dev.disk_length_bytes() / sec_u64;
        let raw = dev.raw_bytes_mut();
        let e = 2 * sec + (partition_number as usize - 1) * 128;
        let first_lba = u64::from_le_bytes(raw[e + 32..e + 40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(raw[e + 40..e + 48].try_into().unwrap());
        let cur_len = (last_lba - first_lba + 1) * sec_u64;
        let new_len = (cur_len as i64 + bytes_to_grow) as u64;
        let new_last = first_lba + new_len / sec_u64 - 1;
        raw[e + 40..e + 48].copy_from_slice(&new_last.to_le_bytes());
        recompute_gpt_crcs(raw, sec, total_lbas);
        let start = first_lba * sec_u64;
        for vol in &mut dev.config_mut().volumes {
            if vol.starting_offset == start {
                vol.extent_length = new_len;
            }
        }
        if bytes_to_grow < 0 {
            self.pending_post_shrink_hook = true;
        }
        Ok(())
    }

    fn set_partition_length_legacy_raw_layout(
        &mut self,
        _partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        _new_partition_length: u64,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unused in mock"))
    }

    fn query_partition_length(&mut self, partition_number: u32) -> Result<u64, BackendIoError> {
        if self.inject_query_length_err {
            return Err(BackendIoError::new(
                Some(1117),
                "mock query_partition_length failure",
            ));
        }
        let len = self
            .dev
            .borrow()
            .compute_live_inspection()
            .partitions
            .into_iter()
            .find(|p| p.partition_number == partition_number)
            .map(|p| p.partition_length)
            .ok_or_else(|| BackendIoError::new(None, "partition missing"))?;
        if self.pending_post_shrink_hook {
            self.pending_post_shrink_hook = false;
            if let Some(mut hook) = self.post_shrink_hook.take() {
                hook();
            }
        }
        Ok(len)
    }
}

fn ok_resolver() -> StaticRollbackPathResolver {
    StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: 5,
            backup_disk_numbers: vec![0],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: true,
            backup_volume_affected_by_op: false,
            backup_is_remote_or_unc: false,
        },
    }
}

#[test]
fn overlapping_right_shift_512e_4kn_and_mbr_patch_vbr_and_restore_letter() {
    for &sec in &[512u32, 4096u32] {
        let tmp = TempDir::new().unwrap();
        let bak = tmp.path().join(format!("snap_{sec}.rslim-diskbak"));
        let jrn = tmp.path().join(format!("shift_{sec}.rslim-shiftjournal"));

        // Overlapping shift: partition len = 10 MiB, shift distance D = 2 MiB (< 10 MiB!).
        let old_off = 2 * MIB;
        let len = 10 * MIB;
        let new_off = old_off + 2 * MIB;
        let (dev_rc, trace) = build_gpt_shift_disk(
            sec,
            24 * MIB,
            &[(old_off, len, GPT_BASIC_DATA_LE, 0, Some("Z:\\"))],
            false,
            true,
        );
        let orig_payload = dev_rc.borrow().raw_bytes()[old_off as usize..(old_off + len) as usize].to_vec();
        let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("shift_gpt_{sec}"),
            target_disk_number: 5,
            expected_fingerprint: fp,
            operation: DiskOpKind::OnlineShiftPartitionRight {
                partition_number: 1,
                expected_starting_offset: old_off,
                expected_partition_length: len,
                new_starting_offset: new_off,
                journal_path: jrn.to_string_lossy().into_owned(),
                backup_path: bak.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        })
        .unwrap();

        let mut dev = SharedMemDev(Rc::clone(&dev_rc));
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let mut shift_backend = SharedMemShiftBackend::new(Rc::clone(&dev_rc));
        shift_backend.drop_mount_points_on_update = true;
        let mut resize_backend = SharedMemResizeBackend::new(Rc::clone(&dev_rc));
        let mut winre = MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace));
        let reporter = ProgressReporter::noop(&plan.op_id);

        let rcpt = execute_plan_streaming_full(
            &plan,
            &mut dev,
            &mut locker,
            &ok_resolver(),
            &mut resize_backend,
            &mut shift_backend,
            &mut winre,
            &reporter,
        );
        assert!(rcpt.ok, "shift {sec} failed: {}", rcpt.message);
        let sr = rcpt.shift_result.expect("shift_result");
        assert!(sr.primary_vbr_patched && sr.backup_vbr_patched);
        assert_eq!(sr.chunk_size_bytes, 2 * MIB);
        assert_eq!(sr.restored_drive_letter.as_deref(), Some("Z:\\"));
        assert!(sr.mount_point_restored);

        // Verify ALL bytes except patched HiddenSectors (0x1C..0x20) in primary & backup VBR match identically!
        let expected_hidden = compute_ntfs_hidden_sectors(new_off, sec);
        let raw = dev_rc.borrow();
        let moved = raw.raw_bytes()[new_off as usize..(new_off + len) as usize].to_vec();
        let mut expected = orig_payload;
        expected[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
        let total_secs = (len / u64::from(sec)) - 1;
        let bkp_rel = (total_secs * u64::from(sec)) as usize;
        expected[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
        assert_eq!(moved, expected);
        assert_eq!(read_hidden_sectors(raw.raw_bytes(), new_off), expected_hidden);
        assert_eq!(read_hidden_sectors(raw.raw_bytes(), new_off + bkp_rel as u64), expected_hidden);
    }

    // Verify > 2 TiB HiddenSectors clamps safely to u32::MAX
    assert_eq!(compute_ntfs_hidden_sectors(3 * 1024 * 1024 * 1024 * 1024u64, 512), u32::MAX);

    // MBR overlapping shift + new GUID drive-letter restore
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("mbr.rslim-diskbak");
    let jrn = tmp.path().join("mbr.rslim-shiftjournal");
    let (dev_rc, trace) = build_mbr_shift_disk(24 * MIB, false);
    let old_off = 2 * MIB;
    let len = 8 * MIB;
    let new_off = 4 * MIB;
    let orig = dev_rc.borrow().raw_bytes()[old_off as usize..(old_off + len) as usize].to_vec();
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shift_mbr".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 1,
            expected_starting_offset: old_off,
            expected_partition_length: len,
            new_starting_offset: new_off,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let mut dev = SharedMemDev(Rc::clone(&dev_rc));
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    let mut shift_backend = SharedMemShiftBackend::new(Rc::clone(&dev_rc));
    shift_backend.drop_mount_points_on_update = true;
    shift_backend.simulate_mbr_new_guid = true;
    let mut resize_backend = SharedMemResizeBackend::new(Rc::clone(&dev_rc));
    let mut winre = MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace));
    let rcpt = execute_plan_streaming_full(
        &plan,
        &mut dev,
        &mut locker,
        &ok_resolver(),
        &mut resize_backend,
        &mut shift_backend,
        &mut winre,
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "mbr shift failed: {}", rcpt.message);
    assert_eq!(shift_backend.restored_mounts.len(), 1);
    assert_eq!(shift_backend.restored_mounts[0].1, "D:\\");
    let expected_hidden = compute_ntfs_hidden_sectors(new_off, 512);
    let mut expected = orig;
    expected[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
    let bkp_rel = (((len / 512) - 1) * 512) as usize;
    expected[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
    assert_eq!(
        &dev_rc.borrow().raw_bytes()[new_off as usize..(new_off + len) as usize],
        expected.as_slice()
    );
}

#[test]
fn all_five_crash_points_resume_losslessly_from_journal() {
    for crash_point in ["before_b1", "between_b1_b2", "between_vbrs", "after_table", "before_mount"] {
        let tmp = TempDir::new().unwrap();
        let bak = tmp.path().join(format!("{crash_point}.rslim-diskbak"));
        let jrn = tmp.path().join(format!("{crash_point}.rslim-shiftjournal"));
        let old_off = 2 * MIB;
        let len = 8 * MIB;
        let new_off = 4 * MIB; // D = 2 MiB, B = 2 MiB => 4 chunks
        let sec = 512u32;

        let (dev_rc, trace) = build_gpt_shift_disk(
            sec,
            24 * MIB,
            &[(old_off, len, GPT_BASIC_DATA_LE, 0, Some("Z:\\"))],
            false,
            true,
        );
        let orig_payload = dev_rc.borrow().raw_bytes()[old_off as usize..(old_off + len) as usize].to_vec();
        let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

        // First run a controlled abort at chunk 2 to obtain a genuine snapshot + journal pair.
        let abort_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("abort_{crash_point}"),
            target_disk_number: 5,
            expected_fingerprint: fp,
            operation: DiskOpKind::OnlineShiftPartitionRight {
                partition_number: 1,
                expected_starting_offset: old_off,
                expected_partition_length: len,
                new_starting_offset: new_off,
                journal_path: jrn.to_string_lossy().into_owned(),
                backup_path: bak.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: Some(2),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        })
        .unwrap();

        let mut dev = SharedMemDev(Rc::clone(&dev_rc));
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let mut shift_backend = SharedMemShiftBackend::new(Rc::clone(&dev_rc));
        let mut resize_backend = SharedMemResizeBackend::new(Rc::clone(&dev_rc));
        let mut winre = MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace));
        let abort_rcpt = execute_plan_streaming_full(
            &abort_plan,
            &mut dev,
            &mut locker,
            &ok_resolver(),
            &mut resize_backend,
            &mut shift_backend,
            &mut winre,
            &ProgressReporter::noop(&abort_plan.op_id),
        );
        assert!(!abort_rcpt.ok);
        assert_eq!(
            abort_rcpt.error_code.as_deref(),
            Some("FAULT_INJECTED_MID_SHIFT_ABORT")
        );

        let mut j = load_and_verify_journal_file(&jrn).unwrap().record;
        let expected_hidden = compute_ntfs_hidden_sectors(new_off, sec);

        // Mutate state to precisely represent each of the 5 crash boundaries.
        match crash_point {
            "before_b1" => {
                // Simulate torn destination write of chunk 3 (rel_off = 2 MiB, dst = 6 MiB)
                let dst = (new_off + 2 * MIB) as usize;
                dev_rc.borrow_mut().raw_bytes_mut()[dst..dst + (MIB as usize)].fill(0xCC);
                // Half-shifted volume appears RAW in OS
                dev_rc.borrow_mut().config_mut().volumes[0].filesystem = None;
                dev_rc.borrow_mut().config_mut().volumes[0].bitlocker_probe =
                    BitLockerProbeStatus::UnlistedInWmi;
            }
            "between_b1_b2" => {
                // Chunk 3 completely copied & flushed to dst, but journal still at chunks_completed = 2
                let src_rel = (2 * MIB) as usize;
                let src_end = (4 * MIB) as usize;
                let dst = (new_off + 2 * MIB) as usize;
                dev_rc.borrow_mut().raw_bytes_mut()[dst..dst + (2 * MIB) as usize]
                    .copy_from_slice(&orig_payload[src_rel..src_end]);
            }
            "between_vbrs" => {
                // All 4 chunks copied, ONLY primary VBR patched, backup VBR untouched
                let dst = new_off as usize;
                let mut staged = orig_payload.clone();
                staged[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
                dev_rc.borrow_mut().raw_bytes_mut()[dst..dst + (len as usize)]
                    .copy_from_slice(&staged);
                j.phase = ShiftJournalPhase::PatchingVbr;
                persist_journal_atomically(&jrn, &j).unwrap();
            }
            "after_table" => {
                // All chunks + both VBRs patched + partition table updated, journal still at UpdatingPartitionTable
                let dst = new_off as usize;
                let mut staged = orig_payload.clone();
                staged[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
                let bkp_rel = (((len / 512) - 1) * 512) as usize;
                staged[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
                dev_rc.borrow_mut().raw_bytes_mut()[dst..dst + (len as usize)]
                    .copy_from_slice(&staged);
                shift_backend
                    .update_partition_starting_offset(1, old_off, len, new_off, expected_hidden)
                    .unwrap();
                dev_rc.borrow_mut().config_mut().volumes[0].mount_points.clear();
                j.phase = ShiftJournalPhase::UpdatingPartitionTable;
                persist_journal_atomically(&jrn, &j).unwrap();
            }
            "before_mount" => {
                // Table already updated, mount point missing, journal at RestoringMountPoints
                let dst = new_off as usize;
                let mut staged = orig_payload.clone();
                staged[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
                let bkp_rel = (((len / 512) - 1) * 512) as usize;
                staged[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
                dev_rc.borrow_mut().raw_bytes_mut()[dst..dst + (len as usize)]
                    .copy_from_slice(&staged);
                shift_backend
                    .update_partition_starting_offset(1, old_off, len, new_off, expected_hidden)
                    .unwrap();
                dev_rc.borrow_mut().config_mut().volumes[0].mount_points.clear();
                j.phase = ShiftJournalPhase::RestoringMountPoints;
                persist_journal_atomically(&jrn, &j).unwrap();
            }
            _ => unreachable!(),
        }

        let jsha = load_and_verify_journal_file(&jrn).unwrap().journal_sha256;
        let fp_resume = dev_rc.borrow().compute_live_inspection().fingerprint;
        let resume_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("resume_{crash_point}"),
            target_disk_number: 5,
            expected_fingerprint: fp_resume,
            operation: DiskOpKind::ResumePartitionShift {
                journal_path: jrn.to_string_lossy().into_owned(),
                expected_journal_sha256: Some(jsha),
                backup_path: bak.to_string_lossy().into_owned(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        })
        .unwrap();

        let resume_rcpt = execute_plan_streaming_full(
            &resume_plan,
            &mut dev,
            &mut locker,
            &ok_resolver(),
            &mut resize_backend,
            &mut shift_backend,
            &mut winre,
            &ProgressReporter::noop(&resume_plan.op_id),
        );
        assert!(
            resume_rcpt.ok,
            "resume failed at {crash_point}: {}",
            resume_rcpt.message
        );
        let final_j = load_and_verify_journal_file(&jrn).unwrap().record;
        assert_eq!(final_j.phase, ShiftJournalPhase::Completed);

        let mut expected = orig_payload;
        expected[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
        let bkp_rel = (((len / 512) - 1) * 512) as usize;
        expected[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
        assert_eq!(
            &dev_rc.borrow().raw_bytes()[new_off as usize..(new_off + len) as usize],
            expected.as_slice(),
            "byte mismatch after resume from {crash_point}"
        );
        if matches!(crash_point, "after_table" | "before_mount") {
            assert_eq!(
                dev_rc.borrow_mut().config_mut().volumes[0].mount_points,
                vec!["Z:\\".to_string()]
            );
        }
    }
}

#[test]
fn reclaim_with_sandwiched_winre_and_host_reagentc_lifecycle() {
    for (virtual_mode, behavior, expect_disable_enable, expect_warning) in [
        (true, MemoryWinReBehavior::Active { disk: 5, part: 2 }, false, false),
        (false, MemoryWinReBehavior::Active { disk: 5, part: 2 }, true, false),
        (false, MemoryWinReBehavior::Active { disk: 9, part: 2 }, false, false),
        (
            false,
            MemoryWinReBehavior::EnableFailsAfterDisable { disk: 5, part: 2 },
            true,
            true,
        ),
    ] {
        let tmp = TempDir::new().unwrap();
        let bak = tmp.path().join("reclaim.rslim-diskbak");
        let jrn_d = tmp.path().join("d.rslim-shiftjournal");
        let jrn_w = tmp.path().join("w.rslim-shiftjournal");

        let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("C:\\"));
        let winre_p = (17 * MIB, 8 * MIB, GPT_WINRE_LE, 0x1u64, None);
        let p2 = (25 * MIB, 40 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("D:\\"));
        let (dev_rc, trace) = build_gpt_shift_disk(512, 96 * MIB, &[p1, winre_p, p2], false, virtual_mode);
        let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "reclaim_winre".to_string(),
            target_disk_number: 5,
            expected_fingerprint: fp,
            operation: DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: 1,
                    expected_starting_offset: MIB,
                    expected_partition_length: 16 * MIB,
                },
                right_partition: PartitionLocator {
                    partition_number: 3,
                    expected_starting_offset: 25 * MIB,
                    expected_partition_length: 40 * MIB,
                },
                transfer_bytes: 4 * MIB,
                sandwiched_winre_partition: Some(PartitionLocator {
                    partition_number: 2,
                    expected_starting_offset: 17 * MIB,
                    expected_partition_length: 8 * MIB,
                }),
                backup_path: bak.to_string_lossy().into_owned(),
                journal_path: jrn_d.to_string_lossy().into_owned(),
                winre_journal_path: Some(jrn_w.to_string_lossy().into_owned()),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: virtual_mode,
        })
        .unwrap();

        let mut dev = SharedMemDev(Rc::clone(&dev_rc));
        let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
        let mut shift_backend = SharedMemShiftBackend::new(Rc::clone(&dev_rc));
        let mut resize_backend = SharedMemResizeBackend::new(Rc::clone(&dev_rc));
        let mut winre = MemoryWinReController::new(behavior, Arc::clone(&trace));
        let rcpt = execute_plan_streaming_full(
            &plan,
            &mut dev,
            &mut locker,
            &ok_resolver(),
            &mut resize_backend,
            &mut shift_backend,
            &mut winre,
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(rcpt.ok, "reclaim failed: {}", rcpt.message);
        let live_after = dev_rc.borrow().compute_live_inspection();
        assert_eq!(live_after.partitions[0].partition_length, 20 * MIB);
        assert_eq!(live_after.partitions[1].starting_offset, 21 * MIB);
        assert_eq!(live_after.partitions[1].gpt_attributes, 0x1);
        assert_eq!(
            live_after.partitions[1].gpt_type_guid.as_deref(),
            Some("de94bba4-06d1-4d40-a16a-bfd50179d6ac")
        );
        assert_eq!(live_after.partitions[2].starting_offset, 29 * MIB);
        assert_eq!(live_after.partitions[2].partition_length, 36 * MIB);

        let log = trace.lock().unwrap().clone();
        assert_eq!(log.iter().any(|e| e == "winre_disable"), expect_disable_enable);
        assert_eq!(log.iter().any(|e| e == "winre_enable"), expect_disable_enable);
        if expect_warning {
            assert!(rcpt.warnings.iter().any(|w| w.contains("reagentc /enable")));
            assert!(rcpt.warnings.iter().all(|w| !w.contains("Winre.wim")));
        }
    }
}

#[test]
fn guard_rejections_busy_lock_bitlocker_mbr_logical_and_oob() {
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("g.rslim-diskbak");
    let jrn = tmp.path().join("g.rslim-shiftjournal");

    // 1. Busy volume -> TARGET_VOLUME_BUSY_CANNOT_LOCK with ZERO writes
    let (dev_rc, trace) = build_gpt_shift_disk(
        512,
        24 * MIB,
        &[
            (MIB, 8 * MIB, GPT_BASIC_DATA_LE, 0, Some("C:\\")),
            (9 * MIB, 10 * MIB, GPT_BASIC_DATA_LE, 0, Some("D:\\")),
        ],
        false,
        true,
    );
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "busy_reclaim".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp,
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 8 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 9 * MIB,
                expected_partition_length: 10 * MIB,
            },
            transfer_bytes: 2 * MIB,
            sandwiched_winre_partition: None,
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn.to_string_lossy().into_owned(),
            winre_journal_path: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let mut locker = MemoryVolumeLocker::new(Arc::clone(&trace));
    locker.fail_on_volume =
        Some(r"\\?\Volume{00000000-0000-0000-0000-000000000002}".to_string());
    let rcpt = execute_plan_streaming_full(
        &plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut locker,
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt.error_code.as_deref(), Some("TARGET_VOLUME_BUSY_CANNOT_LOCK"));
    assert!(
        !trace.lock().unwrap().iter().any(|e| e.starts_with("write:")),
        "must perform zero disk writes when probe lock fails"
    );

    // 2. Same-disk BitLocker -> DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED
    let (dev_bl, trace_bl) = build_gpt_shift_disk(
        512,
        24 * MIB,
        &[
            (MIB, 8 * MIB, GPT_BASIC_DATA_LE, 0, Some("C:\\")),
            (9 * MIB, 10 * MIB, GPT_BASIC_DATA_LE, 0, Some("D:\\")),
        ],
        true,
        true,
    );
    let plan_bl = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "bl_shift".to_string(),
        target_disk_number: 5,
        expected_fingerprint: dev_bl.borrow().compute_live_inspection().fingerprint,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: 9 * MIB,
            expected_partition_length: 10 * MIB,
            new_starting_offset: 11 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_bl = execute_plan_streaming_full(
        &plan_bl,
        &mut SharedMemDev(Rc::clone(&dev_bl)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_bl)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_bl)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_bl)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_bl)),
        &ProgressReporter::noop(&plan_bl.op_id),
    );
    assert_eq!(
        rcpt_bl.error_code.as_deref(),
        Some("DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED")
    );

    // 3. MBR logical partition shift -> MBR_LOGICAL_SHIFT_UNSUPPORTED
    let (dev_mbr, trace_mbr) = build_mbr_shift_disk(24 * MIB, true);
    let plan_mbr = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr_logical".to_string(),
        target_disk_number: 5,
        expected_fingerprint: dev_mbr.borrow().compute_live_inspection().fingerprint,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: 13 * MIB,
            expected_partition_length: 4 * MIB,
            new_starting_offset: 15 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_mbr = execute_plan_streaming_full(
        &plan_mbr,
        &mut SharedMemDev(Rc::clone(&dev_mbr)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_mbr)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_mbr)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_mbr)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_mbr)),
        &ProgressReporter::noop(&plan_mbr.op_id),
    );
    assert_eq!(
        rcpt_mbr.error_code.as_deref(),
        Some("MBR_LOGICAL_SHIFT_UNSUPPORTED")
    );

    // 4. Self-stored journal rejected
    let self_resolver = StaticRollbackPathResolver {
        context: RollbackPathContext {
            target_disk_number: 5,
            backup_disk_numbers: vec![5],
            backup_path_has_reparse_or_symlink: false,
            backup_is_on_online_system_volume: false,
            backup_volume_affected_by_op: true,
            backup_is_remote_or_unc: false,
        },
    };
    let rcpt_self = execute_plan_streaming_full(
        &plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &self_resolver,
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&plan.op_id),
    );
    assert_eq!(rcpt_self.error_code.as_deref(), Some("ROLLBACK_POLICY_REJECTED"));

    // 5. Out-of-bounds GPT LastUsableLba rejected
    let plan_oob = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "shift_oob".to_string(),
        target_disk_number: 5,
        expected_fingerprint: dev_rc.borrow().compute_live_inspection().fingerprint,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: 9 * MIB,
            expected_partition_length: 10 * MIB,
            new_starting_offset: 14 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_oob = execute_plan_streaming_full(
        &plan_oob,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&plan_oob.op_id),
    );
    assert_eq!(rcpt_oob.error_code.as_deref(), Some("SHIFT_OUT_OF_BOUNDS"));
}

#[test]
fn reagentc_info_parser_is_locale_independent() {
    let en = "Windows Recovery Environment (Windows RE) and system reset configuration\n\
              Windows RE status:         Enabled\n\
              Windows RE location:       \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE\n\
              Boot Configuration Data (BCD) identifier: a1b2c3d4-1111-2222-3333-444455556666\n";
    assert_eq!(parse_reagentc_info_output(en), Some((0, 4)));

    let zh = "Windows 恢复环境(Windows RE)和系统重置配置\n\
              Windows RE 状态:           Enabled\n\
              Windows RE 位置:           \\\\?\\GLOBALROOT\\device\\harddisk2\\partition3\\Recovery\\WindowsRE\n\
              启动配置数据(BCD)标识符:   12345678-aaaa-bbbb-cccc-ddddeeeeffff\n";
    assert_eq!(parse_reagentc_info_output(zh), Some((2, 3)));

    let disabled_zero = "Windows RE status: Disabled\n\
                         Windows RE location: \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE\n\
                         Boot Configuration Data (BCD) identifier: 00000000-0000-0000-0000-000000000000\n";
    assert_eq!(parse_reagentc_info_output(disabled_zero), None);

    let ja_oem = "Windows RE の場所: \\\\?\\GLOBALROOT\\device\\harddisk1\\partition5\\Recovery\\WindowsRE\n\
                  BCD ID: deadbeef-0000-0000-0000-000000000001\n";
    assert_eq!(parse_reagentc_info_output(ja_oem), Some((1, 5)));
}

struct SharedMemDevWithErr {
    inner: Rc<RefCell<MemoryBlockDevice>>,
    inject_next_inspection_err: Rc<RefCell<Option<String>>>,
}

impl BlockDevice for SharedMemDevWithErr {
    fn disk_number(&self) -> u32 {
        self.inner.borrow().disk_number()
    }
    fn disk_length_bytes(&self) -> u64 {
        self.inner.borrow().disk_length_bytes()
    }
    fn logical_sector_size(&self) -> u32 {
        self.inner.borrow().logical_sector_size()
    }
    fn physical_sector_size(&self) -> u32 {
        self.inner.borrow().physical_sector_size()
    }
    fn is_virtual_disk(&self) -> bool {
        self.inner.borrow().is_virtual_disk()
    }
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.inner.borrow_mut().read_exact_at(byte_offset, buf)
    }
    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        self.inner.borrow_mut().write_exact_at(byte_offset, data)
    }
    fn flush(&mut self) -> Result<(), String> {
        self.inner.borrow_mut().flush()
    }
    fn update_properties(&mut self) -> Result<(), String> {
        self.inner.borrow_mut().update_properties()
    }
    fn query_live_inspection(
        &mut self,
    ) -> Result<diskops_helper::block_device::LiveDiskInspection, String> {
        if let Some(err) = self.inject_next_inspection_err.borrow_mut().take() {
            return Err(err);
        }
        self.inner.borrow_mut().query_live_inspection()
    }
}

#[test]
fn reclaim_post_shrink_anomalies_abort_with_zero_shift_writes() {
    let cases = [
        ("empty_vols", "POST_SHRINK_TARGET_VOLUME_MISSING"),
        ("extent_err", "INSPECTION_FAILED"),
        ("guid_changed", "POST_SHRINK_VOLUME_GUID_CHANGED"),
        ("len_query_err", "POST_SHRINK_LENGTH_QUERY_FAILED"),
        ("len_drift", "POST_SHRINK_PARTITION_DRIFT"),
        ("bitlocker_changed", "DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED"),
    ];

    for (name, expected_code) in cases {
        let tmp = TempDir::new().unwrap();
        let bak = tmp.path().join(format!("{name}.rslim-diskbak"));
        let jrn = tmp.path().join(format!("{name}.rslim-shiftjournal"));

        let (dev_rc, trace) = build_gpt_shift_disk(
            512,
            96 * MIB,
            &[
                (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0, Some("C:\\")),
                (17 * MIB, 40 * MIB, GPT_BASIC_DATA_LE, 0, Some("D:\\")),
            ],
            false,
            true,
        );
        let fp = dev_rc.borrow().compute_live_inspection().fingerprint;
        let plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: format!("p0_03_{name}"),
            target_disk_number: 5,
            expected_fingerprint: fp,
            operation: DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: 1,
                    expected_starting_offset: MIB,
                    expected_partition_length: 16 * MIB,
                },
                right_partition: PartitionLocator {
                    partition_number: 2,
                    expected_starting_offset: 17 * MIB,
                    expected_partition_length: 40 * MIB,
                },
                transfer_bytes: 4 * MIB,
                sandwiched_winre_partition: None,
                backup_path: bak.to_string_lossy().into_owned(),
                journal_path: jrn.to_string_lossy().into_owned(),
                winre_journal_path: None,
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        })
        .unwrap();

        let inject_err = Rc::new(RefCell::new(None));
        let mut resize_backend = SharedMemResizeBackend::new(Rc::clone(&dev_rc));
        let dev_hook = Rc::clone(&dev_rc);
        let err_hook = Rc::clone(&inject_err);

        match name {
            "empty_vols" => {
                resize_backend.post_shrink_hook = Some(Box::new(move || {
                    dev_hook
                        .borrow_mut()
                        .config_mut()
                        .volumes
                        .retain(|v| v.starting_offset != 17 * MIB);
                }));
            }
            "extent_err" => {
                resize_backend.post_shrink_hook = Some(Box::new(move || {
                    *err_hook.borrow_mut() =
                        Some("mock volume extent enumeration failed".to_string());
                }));
            }
            "guid_changed" => {
                resize_backend.post_shrink_hook = Some(Box::new(move || {
                    let mut d = dev_hook.borrow_mut();
                    for v in &mut d.config_mut().volumes {
                        if v.starting_offset == 17 * MIB {
                            v.volume_guid_path =
                                r"\\?\Volume{CCCC0000-0000-0000-0000-1234567890AB}\".to_string();
                            v.device_path =
                                r"\\?\Volume{CCCC0000-0000-0000-0000-1234567890AB}".to_string();
                        }
                    }
                }));
            }
            "len_query_err" => {
                resize_backend.inject_query_length_err = true;
            }
            "len_drift" => {
                resize_backend.post_shrink_hook = Some(Box::new(move || {
                    let mut d = dev_hook.borrow_mut();
                    let sec = d.logical_sector_size() as usize;
                    let total_lbas = d.disk_length_bytes() / sec as u64;
                    let raw = d.raw_bytes_mut();
                    let e = 2 * sec + 128; // GPT partition #2
                    let last_lba = u64::from_le_bytes(raw[e + 40..e + 48].try_into().unwrap());
                    raw[e + 40..e + 48].copy_from_slice(&(last_lba - 2048).to_le_bytes());
                    recompute_gpt_crcs(raw, sec, total_lbas);
                }));
            }
            "bitlocker_changed" => {
                resize_backend.post_shrink_hook = Some(Box::new(move || {
                    let mut d = dev_hook.borrow_mut();
                    for v in &mut d.config_mut().volumes {
                        if v.starting_offset == 17 * MIB {
                            v.bitlocker_probe = BitLockerProbeStatus::EncryptedOrActive;
                        }
                    }
                }));
            }
            _ => unreachable!(),
        }

        let mut dev = SharedMemDevWithErr {
            inner: Rc::clone(&dev_rc),
            inject_next_inspection_err: inject_err,
        };
        let rcpt = execute_plan_streaming_full(
            &plan,
            &mut dev,
            &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
            &ok_resolver(),
            &mut resize_backend,
            &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
            &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
            &ProgressReporter::noop(&plan.op_id),
        );
        assert!(
            !rcpt.ok,
            "case {name} unexpectedly succeeded: {}",
            rcpt.message
        );
        assert_eq!(
            rcpt.error_code.as_deref(),
            Some(expected_code),
            "case {name}: got {:?} ({})",
            rcpt.error_code,
            rcpt.message
        );
        let write_count = trace
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count();
        assert_eq!(
            write_count, 0,
            "case {name} performed {write_count} physical writes"
        );
    }
}

#[test]
fn missing_serial_physical_disk_blocked_before_shift_and_reclaim_while_virtual_allowed() {
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("nosn.rslim-diskbak");
    let jrn_s = tmp.path().join("nosn_shift.rslim-shiftjournal");
    let jrn_r = tmp.path().join("nosn_reclaim.rslim-shiftjournal");

    // 1. Physical disk (is_virtual_disk = false) with serial_number = None
    let (dev_phys, trace_phys) = build_gpt_shift_disk(
        512,
        64 * MIB,
        &[
            (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0, Some("C:\\")),
            (17 * MIB, 32 * MIB, GPT_BASIC_DATA_LE, 0, Some("D:\\")),
        ],
        false,
        false,
    );
    dev_phys.borrow_mut().config_mut().serial_number = None;
    let fp_phys = dev_phys.borrow().compute_live_inspection().fingerprint;
    assert_eq!(fp_phys.serial_number, None);

    let shift_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "nosn_phys_shift".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp_phys.clone(),
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: 17 * MIB,
            expected_partition_length: 32 * MIB,
            new_starting_offset: 19 * MIB,
            journal_path: jrn_s.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: false,
    })
    .unwrap();
    let rcpt_shift = execute_plan_streaming_full(
        &shift_plan,
        &mut SharedMemDev(Rc::clone(&dev_phys)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_phys)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_phys)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_phys)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_phys)),
        &ProgressReporter::noop(&shift_plan.op_id),
    );
    assert!(!rcpt_shift.ok);
    assert_eq!(
        rcpt_shift.error_code.as_deref(),
        Some("MISSING_SERIAL_ON_PHYSICAL_DISK")
    );
    assert_eq!(
        trace_phys
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0
    );
    assert!(!jrn_s.exists());

    let reclaim_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "nosn_phys_reclaim".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp_phys,
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 16 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 17 * MIB,
                expected_partition_length: 32 * MIB,
            },
            transfer_bytes: 4 * MIB,
            sandwiched_winre_partition: None,
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn_r.to_string_lossy().into_owned(),
            winre_journal_path: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: false,
    })
    .unwrap();
    let rcpt_reclaim = execute_plan_streaming_full(
        &reclaim_plan,
        &mut SharedMemDev(Rc::clone(&dev_phys)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_phys)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_phys)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_phys)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_phys)),
        &ProgressReporter::noop(&reclaim_plan.op_id),
    );
    assert!(!rcpt_reclaim.ok);
    assert_eq!(
        rcpt_reclaim.error_code.as_deref(),
        Some("MISSING_SERIAL_ON_PHYSICAL_DISK")
    );
    assert_eq!(
        trace_phys
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0
    );
    assert!(!jrn_r.exists());

    // 2. Virtual disk (is_virtual_disk = true) with serial_number = None remains allowed
    let (dev_virt, trace_virt) = build_gpt_shift_disk(
        512,
        64 * MIB,
        &[
            (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0, Some("C:\\")),
            (17 * MIB, 32 * MIB, GPT_BASIC_DATA_LE, 0, Some("D:\\")),
        ],
        false,
        true,
    );
    dev_virt.borrow_mut().config_mut().serial_number = None;
    let fp_virt = dev_virt.borrow().compute_live_inspection().fingerprint;
    let jrn_v = tmp.path().join("nosn_virt.rslim-shiftjournal");
    let bak_v = tmp.path().join("nosn_virt.rslim-diskbak");
    let virt_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "nosn_virt_shift".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp_virt,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 2,
            expected_starting_offset: 17 * MIB,
            expected_partition_length: 32 * MIB,
            new_starting_offset: 19 * MIB,
            journal_path: jrn_v.to_string_lossy().into_owned(),
            backup_path: bak_v.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_virt = execute_plan_streaming_full(
        &virt_plan,
        &mut SharedMemDev(Rc::clone(&dev_virt)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_virt)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_virt)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_virt)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_virt)),
        &ProgressReporter::noop(&virt_plan.op_id),
    );
    assert!(rcpt_virt.ok, "virtual disk without serial failed: {}", rcpt_virt.message);
}

#[test]
fn mbr_primary_shift_protects_extended_container_and_ebr() {
    let sec = 512u32;
    let disk_bytes = 120 * MIB;
    let trace = Arc::new(Mutex::new(Vec::new()));
    let volumes = vec![
        LiveVolumeInfo {
            volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000011}\".to_string(),
            device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000011}".to_string(),
            starting_offset: MIB,
            extent_length: 100 * MIB,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: vec!["D:\\".to_string()],
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        },
        LiveVolumeInfo {
            volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000012}\".to_string(),
            device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000012}".to_string(),
            starting_offset: 103 * MIB,
            extent_length: 10 * MIB,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: vec!["E:\\".to_string()],
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        },
    ];
    let cfg = MemoryDiskConfig {
        disk_number: 5,
        serial_number: Some("VHDX-MBR-EBR".to_string()),
        logical_sector_size: sec,
        physical_sector_size: 512,
        is_virtual_disk: true,
        wmi_available: true,
        wmi_total_volumes: volumes.len() as u32,
        volumes,
        ..MemoryDiskConfig::default()
    };
    let mut dev = MemoryBlockDevice::new(disk_bytes as usize, cfg)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace));
    {
        let raw = dev.raw_bytes_mut();
        raw[440..444].copy_from_slice(&0x5678_1234u32.to_le_bytes());
        // Primary #1: [1, 101) MiB
        raw[446 + 4] = 0x07;
        raw[446 + 8..446 + 12].copy_from_slice(&((MIB / 512) as u32).to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&(((100 * MIB) / 512) as u32).to_le_bytes());
        // Extended container (0x0F): [102, 118) MiB, first EBR at 102 MiB
        raw[462 + 4] = 0x0F;
        raw[462 + 8..462 + 12].copy_from_slice(&(((102 * MIB) / 512) as u32).to_le_bytes());
        raw[462 + 12..462 + 16].copy_from_slice(&(((16 * MIB) / 512) as u32).to_le_bytes());
        raw[510..512].copy_from_slice(&[0x55, 0xAA]);

        let ebr_off = (102 * MIB) as usize;
        raw[ebr_off + 446 + 4] = 0x07;
        raw[ebr_off + 446 + 8..ebr_off + 446 + 12]
            .copy_from_slice(&((MIB / 512) as u32).to_le_bytes());
        raw[ebr_off + 446 + 12..ebr_off + 446 + 16]
            .copy_from_slice(&(((10 * MIB) / 512) as u32).to_le_bytes());
        raw[ebr_off + 510..ebr_off + 512].copy_from_slice(&[0x55, 0xAA]);

        write_ntfs_primary_and_backup_vbr(raw, MIB, 100 * MIB, sec);
        write_ntfs_primary_and_backup_vbr(raw, 103 * MIB, 10 * MIB, sec);
    }
    let ebr_before = dev.raw_bytes()[(102 * MIB) as usize..(102 * MIB) as usize + 512].to_vec();
    let dev_rc = Rc::new(RefCell::new(dev));
    let live = dev_rc.borrow().compute_live_inspection();
    let fp = live.fingerprint.clone();

    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("ebr.rslim-diskbak");
    let jrn = tmp.path().join("ebr.rslim-shiftjournal");

    // 1. Shift right 2 MiB -> [3, 103) MiB crosses EBR at 102 MiB -> hard blocked, zero writes
    let plan_2m = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr_shift_2m_ebr".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 1,
            expected_starting_offset: MIB,
            expected_partition_length: 100 * MIB,
            new_starting_offset: 3 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_2m = execute_plan_streaming_full(
        &plan_2m,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&plan_2m.op_id),
    );
    assert!(!rcpt_2m.ok);
    assert_eq!(rcpt_2m.error_code.as_deref(), Some("SHIFT_OUT_OF_BOUNDS"));
    assert_eq!(
        trace
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0
    );
    assert_eq!(
        &dev_rc.borrow().raw_bytes()[(102 * MIB) as usize..(102 * MIB) as usize + 512],
        ebr_before.as_slice()
    );

    // 2. Shift right 1 MiB -> [2, 102) MiB stops right before EBR at 102 MiB -> passes bounds & preflight
    assert!(validate_shift_geometry_bounds(&live, 1, MIB, 2 * MIB, 100 * MIB).is_ok());
    let plan_1m = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr_shift_1m_ok".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 1,
            expected_starting_offset: MIB,
            expected_partition_length: 100 * MIB,
            new_starting_offset: 2 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    assert!(
        run_preflight_guards_stage3b(&plan_1m, &mut SharedMemDev(Rc::clone(&dev_rc)), None).is_ok()
    );

    // 3. C <- D with an MBR extended container/EBR between primary #1 and primary #2 -> blocked
    let trace_c = Arc::new(Mutex::new(Vec::new()));
    let vols_c = vec![
        LiveVolumeInfo {
            volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000021}\".to_string(),
            device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000021}".to_string(),
            starting_offset: MIB,
            extent_length: 10 * MIB,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: vec!["D:\\".to_string()],
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        },
        LiveVolumeInfo {
            volume_guid_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000022}\".to_string(),
            device_path: r"\\?\Volume{AAAA0000-0000-0000-0000-000000000022}".to_string(),
            starting_offset: 22 * MIB,
            extent_length: 10 * MIB,
            extent_count: 1,
            filesystem: Some("NTFS".to_string()),
            mount_points: vec!["E:\\".to_string()],
            is_system_volume: false,
            bitlocker_probe: BitLockerProbeStatus::NotEncrypted,
            bitlocker_diag: None,
        },
    ];
    let cfg_c = MemoryDiskConfig {
        disk_number: 5,
        serial_number: Some("VHDX-MBR-GAP".to_string()),
        logical_sector_size: sec,
        physical_sector_size: 512,
        is_virtual_disk: true,
        wmi_available: true,
        wmi_total_volumes: vols_c.len() as u32,
        volumes: vols_c,
        ..MemoryDiskConfig::default()
    };
    let mut dev_c = MemoryBlockDevice::new((40 * MIB) as usize, cfg_c)
        .unwrap()
        .with_shared_trace(Arc::clone(&trace_c));
    {
        let raw = dev_c.raw_bytes_mut();
        raw[440..444].copy_from_slice(&0x9988_7766u32.to_le_bytes());
        // Primary #1: [1, 11) MiB
        raw[446 + 4] = 0x07;
        raw[446 + 8..446 + 12].copy_from_slice(&((MIB / 512) as u32).to_le_bytes());
        raw[446 + 12..446 + 16].copy_from_slice(&(((10 * MIB) / 512) as u32).to_le_bytes());
        // Extended container (0x0F): [12, 22) MiB
        raw[462 + 4] = 0x0F;
        raw[462 + 8..462 + 12].copy_from_slice(&(((12 * MIB) / 512) as u32).to_le_bytes());
        raw[462 + 12..462 + 16].copy_from_slice(&(((10 * MIB) / 512) as u32).to_le_bytes());
        // Primary #2: [22, 32) MiB
        raw[478 + 4] = 0x07;
        raw[478 + 8..478 + 12].copy_from_slice(&(((22 * MIB) / 512) as u32).to_le_bytes());
        raw[478 + 12..478 + 16].copy_from_slice(&(((10 * MIB) / 512) as u32).to_le_bytes());
        raw[510..512].copy_from_slice(&[0x55, 0xAA]);

        let ebr_off = (12 * MIB) as usize;
        raw[ebr_off + 446 + 4] = 0x07;
        raw[ebr_off + 446 + 8..ebr_off + 446 + 12]
            .copy_from_slice(&((MIB / 512) as u32).to_le_bytes());
        raw[ebr_off + 446 + 12..ebr_off + 446 + 16]
            .copy_from_slice(&(((4 * MIB) / 512) as u32).to_le_bytes());
        raw[ebr_off + 510..ebr_off + 512].copy_from_slice(&[0x55, 0xAA]);

        write_ntfs_primary_and_backup_vbr(raw, MIB, 10 * MIB, sec);
        write_ntfs_primary_and_backup_vbr(raw, 22 * MIB, 10 * MIB, sec);
    }
    let dev_c_rc = Rc::new(RefCell::new(dev_c));
    let fp_c = dev_c_rc.borrow().compute_live_inspection().fingerprint;
    let plan_c = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "mbr_reclaim_ebr_gap".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp_c,
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 10 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 22 * MIB,
                expected_partition_length: 10 * MIB,
            },
            transfer_bytes: 2 * MIB,
            sandwiched_winre_partition: None,
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn.to_string_lossy().into_owned(),
            winre_journal_path: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt_c = execute_plan_streaming_full(
        &plan_c,
        &mut SharedMemDev(Rc::clone(&dev_c_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace_c)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_c_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_c_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace_c)),
        &ProgressReporter::noop(&plan_c.op_id),
    );
    assert!(!rcpt_c.ok);
    assert_eq!(rcpt_c.error_code.as_deref(), Some("ADJACENCY_OBSTACLE_BLOCKED"));
    assert_eq!(
        trace_c
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("write:"))
            .count(),
        0
    );
}
#[test]
fn p1_02_reclaim_c_from_d_allows_snapshot_on_c_while_standalone_grow_blocks_it() {
    struct CDriveResolver {
        c_vol_guid: String,
    }
    impl diskops_helper::block_device::RollbackPathResolver for CDriveResolver {
        fn resolve_backup_path(
            &self,
            _backup_path: &std::path::Path,
            target_disk_number: u32,
            affected_volumes: &[LiveVolumeInfo],
        ) -> Result<RollbackPathContext, String> {
            let affected = affected_volumes
                .iter()
                .any(|v| v.volume_guid_path.eq_ignore_ascii_case(&self.c_vol_guid));
            Ok(RollbackPathContext {
                target_disk_number,
                backup_disk_numbers: vec![target_disk_number],
                backup_path_has_reparse_or_symlink: false,
                backup_is_on_online_system_volume: true,
                backup_volume_affected_by_op: affected,
                backup_is_remote_or_unc: false,
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("c_drive.rslim-diskbak");
    let jrn = tmp.path().join("c_drive.rslim-shiftjournal");
    let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("C:\\"));
    let p2 = (17 * MIB, 40 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("D:\\"));
    let (dev_rc, trace) = build_gpt_shift_disk(512, 80 * MIB, &[p1, p2], false, true);
    let c_guid = dev_rc.borrow().compute_live_inspection().volumes[0]
        .volume_guid_path
        .clone();
    let resolver = CDriveResolver { c_vol_guid: c_guid };
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

    let reclaim_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "reclaim_snap_on_c".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 16 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 17 * MIB,
                expected_partition_length: 40 * MIB,
            },
            transfer_bytes: 4 * MIB,
            sandwiched_winre_partition: None,
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn.to_string_lossy().into_owned(),
            winre_journal_path: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan_streaming_full(
        &reclaim_plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &resolver,
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&reclaim_plan.op_id),
    );
    assert!(
        rcpt.ok,
        "C <- D with snapshot on C: must succeed: {} ({:?})",
        rcpt.message, rcpt.error_code
    );

    // Standalone OnlineGrowPartition on C: with snapshot on C: MUST remain rejected.
    let fp_after = dev_rc.borrow().compute_live_inspection().fingerprint;
    let grow_bak = tmp.path().join("standalone_c.rslim-diskbak");
    let grow_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "standalone_grow_c_self_bak".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp_after,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: 1,
            expected_starting_offset: MIB,
            expected_partition_length: 20 * MIB,
            target_partition_length: 24 * MIB,
        },
        backup_path: Some(grow_bak.to_string_lossy().into_owned()),
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let grow_rcpt = execute_plan_streaming_full(
        &grow_plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &resolver,
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&grow_plan.op_id),
    );
    assert!(!grow_rcpt.ok);
    assert_eq!(
        grow_rcpt.error_code.as_deref(),
        Some("ROLLBACK_POLICY_REJECTED")
    );
}

#[test]
fn p1_06_winre_utf16le_tristate_resume_reenable_and_no_silent_swallow() {
    use diskops_helper::shift_ops::{parse_reagentc_info_bytes, WinReQueryStatus};

    // 1. UTF-16LE with BOM & BOM-less enabled/disabled + garbled/unknown bytes.
    let to_utf16le = |s: &str, with_bom: bool| -> Vec<u8> {
        let mut out = Vec::new();
        if with_bom {
            out.extend_from_slice(&[0xFF, 0xFE]);
        }
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    };
    let active_txt = "Windows RE location: \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE\r\nBCD: 11111111-2222-3333-4444-555555555555\r\n";
    let disabled_txt = "Windows RE status: Disabled\r\nBCD: 00000000-0000-0000-0000-000000000000\r\n";
    assert_eq!(
        parse_reagentc_info_bytes(&to_utf16le(active_txt, true)),
        WinReQueryStatus::Active { disk: 0, partition: 4 }
    );
    assert_eq!(
        parse_reagentc_info_bytes(&to_utf16le(active_txt, false)),
        WinReQueryStatus::Active { disk: 0, partition: 4 }
    );
    assert_eq!(
        parse_reagentc_info_bytes(&to_utf16le(disabled_txt, false)),
        WinReQueryStatus::Disabled
    );
    assert!(matches!(
        parse_reagentc_info_bytes(b"unrecognized garbled output"),
        WinReQueryStatus::Unknown(_)
    ));
    assert!(matches!(
        parse_reagentc_info_bytes(b""),
        WinReQueryStatus::Unknown(_)
    ));

    // 2. Unknown WinRE status blocks moving sandwiched WinRE with zero writes.
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("unk.rslim-diskbak");
    let jrn_d = tmp.path().join("unk_d.rslim-shiftjournal");
    let jrn_w = tmp.path().join("unk_w.rslim-shiftjournal");
    let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("C:\\"));
    let winre_p = (17 * MIB, 8 * MIB, GPT_WINRE_LE, 0x1u64, None);
    let p2 = (25 * MIB, 40 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("D:\\"));
    let (dev_rc, trace) = build_gpt_shift_disk(512, 96 * MIB, &[p1, winre_p, p2], false, false);
    let plan_unk = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "reclaim_winre_unk".to_string(),
        target_disk_number: 5,
        expected_fingerprint: dev_rc.borrow().compute_live_inspection().fingerprint,
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 16 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 3,
                expected_starting_offset: 25 * MIB,
                expected_partition_length: 40 * MIB,
            },
            transfer_bytes: 4 * MIB,
            sandwiched_winre_partition: Some(PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 17 * MIB,
                expected_partition_length: 8 * MIB,
            }),
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn_d.to_string_lossy().into_owned(),
            winre_journal_path: Some(jrn_w.to_string_lossy().into_owned()),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: false,
    })
    .unwrap();
    let rcpt_unk = execute_plan_streaming_full(
        &plan_unk,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(
            MemoryWinReBehavior::UnknownOutput("mock bad encoding".to_string()),
            Arc::clone(&trace),
        ),
        &ProgressReporter::noop(&plan_unk.op_id),
    );
    assert!(!rcpt_unk.ok);
    assert_eq!(rcpt_unk.error_code.as_deref(), Some("WINRE_STATUS_UNKNOWN"));
    assert_eq!(
        trace.lock().unwrap().iter().filter(|e| e.starts_with("write:")).count(),
        0
    );

    // 3. Resume with winre_disabled_by_us = true calls enable_winre() and surfaces failure warnings.
    for (disabled_by_us, fail_enable, expect_enable_call) in [
        (true, false, true),
        (true, true, true),
        (false, false, false),
    ] {
        let rt = TempDir::new().unwrap();
        let rbak = rt.path().join("rw.rslim-diskbak");
        let rjrn = rt.path().join("rw.rslim-shiftjournal");
        let old_off = 17 * MIB;
        let new_off = 21 * MIB;
        let len = 8 * MIB;
        let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("C:\\"));
        let w = (old_off, len, GPT_WINRE_LE, 0x1u64, None);
        let (rdev, rtrace) = build_gpt_shift_disk(512, 64 * MIB, &[p1, w], false, true);

        let snap_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "rw_snap".to_string(),
            target_disk_number: 5,
            expected_fingerprint: rdev.borrow().compute_live_inspection().fingerprint,
            operation: DiskOpKind::CreateMetadataSnapshot,
            backup_path: Some(rbak.to_string_lossy().into_owned()),
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let snap_sha = execute_plan_streaming_full(
            &snap_plan,
            &mut SharedMemDev(Rc::clone(&rdev)),
            &mut MemoryVolumeLocker::new(Arc::clone(&rtrace)),
            &ok_resolver(),
            &mut SharedMemResizeBackend::new(Rc::clone(&rdev)),
            &mut SharedMemShiftBackend::new(Rc::clone(&rdev)),
            &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&rtrace)),
            &ProgressReporter::noop(&snap_plan.op_id),
        )
        .snapshot_sha256
        .unwrap();

        let rec = diskops_proto::ShiftJournalRecord {
            format_version: diskops_proto::SHIFT_JOURNAL_FORMAT_VERSION,
            created_at_unix_ms: 100,
            updated_at_unix_ms: 100,
            op_id: "rw_shift".to_string(),
            target_disk_number: 5,
            serial_number: rdev.borrow().compute_live_inspection().fingerprint.serial_number,
            disk_length_bytes: 64 * MIB,
            logical_sector_size: 512,
            partition_style: PartitionStyle::Gpt,
            partition_number: 2,
            old_starting_offset: old_off,
            new_starting_offset: new_off,
            partition_length: len,
            shift_distance_bytes: 4 * MIB,
            chunk_size_bytes: 4 * MIB,
            phase: ShiftJournalPhase::CopyingData {
                remaining_bytes: len,
                chunks_completed: 0,
                total_chunks: 2,
            },
            backup_path: rbak.to_string_lossy().into_owned(),
            snapshot_sha256: snap_sha,
            original_volume_guid_path: None,
            original_drive_letter: None,
            original_mount_points: Vec::new(),
            was_winre_partition: true,
            winre_disabled_by_us: disabled_by_us,
        };
        let jsha = persist_journal_atomically(&rjrn, &rec).unwrap();
        let resume_plan = DiskOpPlan::seal(DiskOpPlanDraft {
            op_id: "rw_resume".to_string(),
            target_disk_number: 5,
            expected_fingerprint: rdev.borrow().compute_live_inspection().fingerprint,
            operation: DiskOpKind::ResumePartitionShift {
                journal_path: rjrn.to_string_lossy().into_owned(),
                expected_journal_sha256: Some(jsha),
                backup_path: rbak.to_string_lossy().into_owned(),
            },
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::NonSystemPartitionShift,
            require_virtual_disk_only: true,
        })
        .unwrap();
        let w_behavior = if fail_enable {
            MemoryWinReBehavior::EnableFailsAfterDisable { disk: 5, part: 2 }
        } else {
            MemoryWinReBehavior::Disabled
        };
        rtrace.lock().unwrap().clear();
        let r_rcpt = execute_plan_streaming_full(
            &resume_plan,
            &mut SharedMemDev(Rc::clone(&rdev)),
            &mut MemoryVolumeLocker::new(Arc::clone(&rtrace)),
            &ok_resolver(),
            &mut SharedMemResizeBackend::new(Rc::clone(&rdev)),
            &mut SharedMemShiftBackend::new(Rc::clone(&rdev)),
            &mut MemoryWinReController::new(w_behavior, Arc::clone(&rtrace)),
            &ProgressReporter::noop(&resume_plan.op_id),
        );
        assert!(r_rcpt.ok, "resume failed: {}", r_rcpt.message);
        let enable_called = rtrace.lock().unwrap().iter().any(|e| e == "winre_enable");
        assert_eq!(enable_called, expect_enable_call);
        if fail_enable {
            assert_eq!(
                r_rcpt.shift_result.unwrap().winre_status.as_deref(),
                Some("disabled_shifted_reenable_failed")
            );
            assert!(r_rcpt.warnings.iter().any(|w| w.contains("reagentc /enable")));
            assert!(r_rcpt.warnings.iter().all(|w| !w.contains("Winre.wim")));
        } else if disabled_by_us {
            assert_eq!(
                r_rcpt.shift_result.unwrap().winre_status.as_deref(),
                Some("reenabled")
            );
        }
    }
}

#[test]
fn p1_09_fresh_shift_refuses_to_overwrite_existing_unfinished_journal() {
    let tmp = TempDir::new().unwrap();
    let bak = tmp.path().join("fresh.rslim-diskbak");
    let jrn = tmp.path().join("existing.rslim-shiftjournal");

    let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("D:\\"));
    let (dev_rc, trace) = build_gpt_shift_disk(512, 64 * MIB, &[p1], false, true);
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

    let old_rec = diskops_proto::ShiftJournalRecord {
        format_version: diskops_proto::SHIFT_JOURNAL_FORMAT_VERSION,
        created_at_unix_ms: 100,
        updated_at_unix_ms: 200,
        op_id: "unfinished_prev_op".to_string(),
        target_disk_number: 5,
        serial_number: fp.serial_number.clone(),
        disk_length_bytes: 64 * MIB,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        partition_number: 1,
        old_starting_offset: MIB,
        new_starting_offset: 5 * MIB,
        partition_length: 16 * MIB,
        shift_distance_bytes: 4 * MIB,
        chunk_size_bytes: 4 * MIB,
        phase: ShiftJournalPhase::CopyingData {
            remaining_bytes: 8 * MIB,
            chunks_completed: 2,
            total_chunks: 4,
        },
        backup_path: bak.to_string_lossy().into_owned(),
        snapshot_sha256: "a".repeat(64),
        original_volume_guid_path: None,
        original_drive_letter: Some("D:\\".to_string()),
        original_mount_points: vec!["D:\\".to_string()],
        was_winre_partition: false,
        winre_disabled_by_us: false,
    };
    persist_journal_atomically(&jrn, &old_rec).unwrap();
    let old_bytes = std::fs::read(&jrn).unwrap();

    // 1. Fresh OnlineShiftPartitionRight targeting the same journal path must fail with zero writes.
    let new_plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "new_shift_collision".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp.clone(),
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 1,
            expected_starting_offset: MIB,
            expected_partition_length: 16 * MIB,
            new_starting_offset: 5 * MIB,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .unwrap();
    let rcpt = execute_plan_streaming_full(
        &new_plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&new_plan.op_id),
    );
    assert!(!rcpt.ok);
    assert_eq!(
        rcpt.error_code.as_deref(),
        Some("JOURNAL_PATH_ALREADY_EXISTS")
    );
    assert_eq!(
        trace.lock().unwrap().iter().filter(|e| e.starts_with("write:")).count(),
        0
    );
    assert_eq!(
        std::fs::read(&jrn).unwrap(),
        old_bytes,
        "unfinished journal must stay byte-for-byte intact"
    );

    // 2. persist_journal_atomically must also reject updates with mismatched op_id.
    let mut wrong_tx = old_rec;
    wrong_tx.op_id = "different_tx_op".to_string();
    assert!(persist_journal_atomically(&jrn, &wrong_tx).is_err());
    assert_eq!(std::fs::read(&jrn).unwrap(), old_bytes);
}

#[test]
fn p1_10_reusable_aligned_buf_and_varying_chunk_copy_byte_exact() {
    use diskops_helper::block_device::ReusableAlignedBuf;

    let mut rbuf = ReusableAlignedBuf::new();
    let s1 = rbuf.acquire(1024 * 1024, 4096).expect("1 MiB aligned");
    assert_eq!((s1.as_ptr() as usize) % 4096, 0);
    s1[0] = 0xAB;
    s1[1024 * 1024 - 1] = 0xCD;
    assert_eq!(rbuf.alloc_count(), 1);

    // Smaller acquire must reuse the existing allocation without reallocating.
    let s2 = rbuf.acquire(512, 512).expect("512B tail reuse");
    assert_eq!((s2.as_ptr() as usize) % 512, 0);
    assert_eq!(rbuf.alloc_count(), 1);
    assert_eq!(rbuf.capacity(), 1024 * 1024);

    // Larger acquire grows once and reuses thereafter.
    let s3 = rbuf.acquire(4 * 1024 * 1024, 4096).expect("4 MiB grow");
    assert_eq!((s3.as_ptr() as usize) % 4096, 0);
    assert_eq!(rbuf.alloc_count(), 2);
    let _s4 = rbuf.acquire(2 * 1024 * 1024, 4096).expect("2 MiB reuse");
    assert_eq!(rbuf.alloc_count(), 2);

    // Non-multiple partition length shift (9 MiB shifted by 4 MiB => 4M + 4M + 1M tail chunk).
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("var_chunk.rslim-diskbak");
    let jrn = tmp.path().join("var_chunk.rslim-shiftjournal");
    let old_off = MIB;
    let len = 9 * MIB;
    let new_off = 5 * MIB;
    let (dev_rc, trace) = build_gpt_shift_disk(
        512,
        32 * MIB,
        &[(old_off, len, GPT_BASIC_DATA_LE, 0u64, Some("G:\\"))],
        false,
        true,
    );
    // Stamp deterministic pattern across all bytes (outside primary/backup VBR HiddenSectors).
    {
        let mut d = dev_rc.borrow_mut();
        let raw = d.raw_bytes_mut();
        for i in 512..((len as usize) - 512) {
            raw[old_off as usize + i] = ((i.wrapping_mul(31)) ^ (i >> 8)) as u8;
        }
    }
    let orig = dev_rc.borrow().raw_bytes()[old_off as usize..(old_off + len) as usize].to_vec();
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;
    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "var_chunk_shift".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp,
        operation: DiskOpKind::OnlineShiftPartitionRight {
            partition_number: 1,
            expected_starting_offset: old_off,
            expected_partition_length: len,
            new_starting_offset: new_off,
            journal_path: jrn.to_string_lossy().into_owned(),
            backup_path: bak.to_string_lossy().into_owned(),
            allow_inactive_winre: false,
            fault_inject_abort_after_chunks: None,
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .expect("seal");
    let rcpt = execute_plan_streaming_full(
        &plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &ProgressReporter::noop(&plan.op_id),
    );
    assert!(rcpt.ok, "varying chunk shift failed: {}", rcpt.message);
    assert_eq!(rcpt.snapshot_matches_live_layout, Some(false));
    let expected_hidden = compute_ntfs_hidden_sectors(new_off, 512);
    let mut expected = orig;
    expected[0x1C..0x20].copy_from_slice(&expected_hidden.to_le_bytes());
    let bkp_rel = (((len / 512) - 1) * 512) as usize;
    expected[bkp_rel + 0x1C..bkp_rel + 0x20].copy_from_slice(&expected_hidden.to_le_bytes());
    assert_eq!(
        &dev_rc.borrow().raw_bytes()[new_off as usize..(new_off + len) as usize],
        expected.as_slice()
    );
}

#[test]
fn p2_03_reclaim_c_from_d_progress_is_strictly_monotonic_with_single_terminal_completed() {
    let tmp = TempDir::new().expect("tempdir");
    let bak = tmp.path().join("mono.rslim-diskbak");
    let jrn_d = tmp.path().join("mono_d.rslim-shiftjournal");
    let jrn_w = tmp.path().join("mono_w.rslim-shiftjournal");

    let p1 = (MIB, 16 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("C:\\"));
    let winre_p = (17 * MIB, 8 * MIB, GPT_WINRE_LE, 0x1u64, None);
    let p2 = (25 * MIB, 40 * MIB, GPT_BASIC_DATA_LE, 0u64, Some("D:\\"));
    let (dev_rc, trace) = build_gpt_shift_disk(512, 96 * MIB, &[p1, winre_p, p2], false, true);
    let fp = dev_rc.borrow().compute_live_inspection().fingerprint;

    let plan = DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: "reclaim_monotonic".to_string(),
        target_disk_number: 5,
        expected_fingerprint: fp,
        operation: DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition: PartitionLocator {
                partition_number: 1,
                expected_starting_offset: MIB,
                expected_partition_length: 16 * MIB,
            },
            right_partition: PartitionLocator {
                partition_number: 3,
                expected_starting_offset: 25 * MIB,
                expected_partition_length: 40 * MIB,
            },
            transfer_bytes: 4 * MIB,
            sandwiched_winre_partition: Some(PartitionLocator {
                partition_number: 2,
                expected_starting_offset: 17 * MIB,
                expected_partition_length: 8 * MIB,
            }),
            backup_path: bak.to_string_lossy().into_owned(),
            journal_path: jrn_d.to_string_lossy().into_owned(),
            winre_journal_path: Some(jrn_w.to_string_lossy().into_owned()),
        },
        backup_path: None,
        expected_snapshot_sha256: None,
        rollback_scope: RollbackScope::NonSystemPartitionShift,
        require_virtual_disk_only: true,
    })
    .expect("seal");

    let (reporter, recorded) = ProgressReporter::with_recorder(&plan.op_id);
    let rcpt = execute_plan_streaming_full(
        &plan,
        &mut SharedMemDev(Rc::clone(&dev_rc)),
        &mut MemoryVolumeLocker::new(Arc::clone(&trace)),
        &ok_resolver(),
        &mut SharedMemResizeBackend::new(Rc::clone(&dev_rc)),
        &mut SharedMemShiftBackend::new(Rc::clone(&dev_rc)),
        &mut MemoryWinReController::new(MemoryWinReBehavior::Disabled, Arc::clone(&trace)),
        &reporter,
    );
    assert!(rcpt.ok, "reclaim failed: {}", rcpt.message);
    assert_eq!(rcpt.snapshot_matches_live_layout, Some(false));

    let events = recorded.lock().unwrap();
    assert!(!events.is_empty(), "expected recorded progress events");
    for w in events.windows(2) {
        assert!(
            w[1].percent >= w[0].percent,
            "progress regressed: {:?} ({}) -> {:?} ({})",
            w[0].stage,
            w[0].percent,
            w[1].stage,
            w[1].percent
        );
    }
    let completed_indices: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.stage == "completed")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        completed_indices,
        vec![events.len() - 1],
        "stage=='completed' must appear exactly once as the final event"
    );
    assert_eq!(events.last().unwrap().percent, 100.0);
    assert!(
        events.iter().any(|e| e.stage == "copying_data" && e.moved_chunks.is_some()),
        "shift copying_data events must expose moved_chunks"
    );
}
