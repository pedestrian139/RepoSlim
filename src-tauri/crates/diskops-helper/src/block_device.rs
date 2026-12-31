//! Abstract `BlockDevice`, `VolumeLocker`, and `RollbackPathResolver` traits plus an in-memory
//! `Cursor<Vec<u8>>`-backed implementation for zero-risk isolated testing.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use diskops_proto::{
    crc32_ieee, sanitize_sector_size, BitLockerVolumeDiag, DiskFingerprint, PartitionStyle,
    RollbackPathContext,
};

/// Sector-aligned heap buffer for direct physical disk I/O (cross-platform, zero Win32 FFI).
pub struct AlignedSectorBuf {
    ptr: *mut u8,
    layout: Layout,
}

// SAFETY: `AlignedSectorBuf` exclusively owns its heap allocation and never aliases it across threads.
unsafe impl Send for AlignedSectorBuf {}

impl AlignedSectorBuf {
    pub fn new(len: usize, align: usize) -> Result<Self, String> {
        if len == 0 || !align.is_power_of_two() {
            return Err("非法扇区对齐缓冲区参数".to_string());
        }
        let layout = Layout::from_size_align(len, align)
            .map_err(|e| format!("构造对齐内存布局失败：{e}"))?;
        // SAFETY: layout has non-zero size and power-of-two alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err("分配扇区对齐缓冲区失败（内存不足）".to_string());
        }
        Ok(Self { ptr, layout })
    }

    pub fn capacity(&self) -> usize {
        self.layout.size()
    }

    pub fn alignment(&self) -> usize {
        self.layout.align()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr is valid for layout.size() initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.layout.size()) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: ptr is exclusively owned and valid for layout.size() bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
    }
}

impl Drop for AlignedSectorBuf {
    fn drop(&mut self) {
        // SAFETY: ptr was allocated by alloc_zeroed with the exact same layout.
        unsafe {
            dealloc(self.ptr, self.layout);
        }
    }
}

/// Reusable grow-on-demand sector-aligned working buffer eliminating per-chunk allocation overhead.
#[derive(Default)]
pub struct ReusableAlignedBuf {
    inner: Option<AlignedSectorBuf>,
    alloc_count: u64,
}

impl ReusableAlignedBuf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a mutable slice of at least `len` bytes aligned to `align`, reallocating only when
    /// current capacity or alignment is insufficient.
    pub fn acquire(&mut self, len: usize, align: usize) -> Result<&mut [u8], String> {
        if len == 0 || !align.is_power_of_two() {
            return Err("非法扇区对齐缓冲区参数".to_string());
        }
        let need_alloc = match self.inner {
            Some(ref buf) => buf.capacity() < len || buf.alignment() < align,
            None => true,
        };
        if need_alloc {
            let new_cap = match self.inner {
                Some(ref buf) => len.max(buf.capacity()),
                None => len,
            };
            let new_align = match self.inner {
                Some(ref buf) => align.max(buf.alignment()),
                None => align,
            };
            self.inner = Some(AlignedSectorBuf::new(new_cap, new_align)?);
            self.alloc_count = self.alloc_count.saturating_add(1);
        }
        let buf = self.inner.as_mut().expect("buffer allocated above");
        Ok(&mut buf.as_mut_slice()[..len])
    }

    pub fn capacity(&self) -> usize {
        self.inner.as_ref().map_or(0, AlignedSectorBuf::capacity)
    }

    pub fn alignment(&self) -> usize {
        self.inner.as_ref().map_or(0, AlignedSectorBuf::alignment)
    }

    pub fn alloc_count(&self) -> u64 {
        self.alloc_count
    }
}

/// Error returned by [`BlockDevice::copy_chunk_exact`], preserving read vs. write stage attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkCopyError {
    Read(String),
    Write(String),
}

/// Typed error returned by [`BlockDevice::write_exact_at_checked`] so anti-TOCTOU pre-zeroing
/// can distinguish `ERROR_ACCESS_DENIED` (gap claimed by a mounted volume) from generic I/O errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockWriteError {
    AccessDenied(String),
    Other(String),
}

impl std::fmt::Display for BlockWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BlockWriteError {}

/// Result of Layer 2 (WMI `Win32_EncryptableVolume`) read-only encryption check on a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitLockerProbeStatus {
    /// WMI explicitly confirmed all 4 encryption fields are clean (0 / empty).
    NotEncrypted,
    /// Volume is BitLocker-encrypted (unlocked, suspended, waiting activation, converting, or hardware FVE).
    EncryptedOrActive,
    /// Volume is BitLocker-encrypted and currently locked (reserved for explicit locked probes;
    /// WMI `ProtectionStatus == 2` maps to `Unknown` per Microsoft documentation).
    Locked,
    /// WMI query succeeded, but volume is absent from `Win32_EncryptableVolume` (requires Layer 1 proof).
    UnlistedInWmi,
    /// WMI query failed, or fields were missing/malformed (Fail-Closed for writes).
    Unknown,
}

/// Cross-platform representation of one `Win32_EncryptableVolume` instance returned by WMI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiEncryptableVolumeRecord {
    pub device_id: String,
    pub drive_letter: Option<String>,
    pub protection_status: Option<u32>,
    pub conversion_status: Option<u32>,
    pub encryption_method: Option<u32>,
    pub persistent_volume_id: Option<String>,
    pub parse_error: Option<String>,
}

/// Normalizes a Windows volume GUID path (`DeviceID`) to uppercase with a trailing backslash,
/// e.g. `\\?\VOLUME{GUID}\`, so WMI and `FindFirstVolumeW` keys always match reliably.
pub fn normalize_volume_device_id(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\").to_ascii_uppercase();
    if !s.is_empty() && !s.ends_with('\\') {
        s.push('\\');
    }
    s
}

/// Strict Fail-Closed classification matrix for one `Win32_EncryptableVolume` record.
pub fn classify_wmi_volume_record(
    rec: &WmiEncryptableVolumeRecord,
) -> (BitLockerProbeStatus, Option<String>) {
    let persistent_present = rec
        .persistent_volume_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    if rec.protection_status == Some(2) {
        return (
            BitLockerProbeStatus::Unknown,
            Some("Win32_EncryptableVolume.ProtectionStatus == 2 (状态未知/可能已锁定，按 Fail-Closed 拦截)".to_string()),
        );
    }

    let mut active_reasons = Vec::new();
    if let Some(ps) = rec.protection_status {
        if ps != 0 {
            active_reasons.push(format!("ProtectionStatus={ps}"));
        }
    }
    if let Some(cs) = rec.conversion_status {
        if cs != 0 {
            active_reasons.push(format!("ConversionStatus={cs}"));
        }
    }
    if let Some(em) = rec.encryption_method {
        if em != 0 {
            active_reasons.push(format!("EncryptionMethod={em}"));
        }
    }
    if persistent_present {
        active_reasons.push("PersistentVolumeID non-empty".to_string());
    }
    if !active_reasons.is_empty() {
        return (
            BitLockerProbeStatus::EncryptedOrActive,
            Some(format!(
                "Win32_EncryptableVolume 检测到加密/激活/挂起特征（{}）",
                active_reasons.join(", ")
            )),
        );
    }

    if let Some(ref err) = rec.parse_error {
        return (
            BitLockerProbeStatus::Unknown,
            Some(format!("Win32_EncryptableVolume 字段解析异常：{err}")),
        );
    }

    if rec.protection_status == Some(0)
        && rec.conversion_status == Some(0)
        && rec.encryption_method == Some(0)
    {
        return (BitLockerProbeStatus::NotEncrypted, None);
    }

    (
        BitLockerProbeStatus::Unknown,
        Some(format!(
            "Win32_EncryptableVolume 关键字段缺失（ProtectionStatus={:?}, ConversionStatus={:?}, EncryptionMethod={:?}），Fail-Closed",
            rec.protection_status, rec.conversion_status, rec.encryption_method
        )),
    )
}

/// Returns the canonical diagnostic string for a [`BitLockerProbeStatus`].
pub fn bitlocker_probe_label(status: BitLockerProbeStatus) -> String {
    match status {
        BitLockerProbeStatus::NotEncrypted => "not_encrypted",
        BitLockerProbeStatus::EncryptedOrActive => "encrypted_or_active",
        BitLockerProbeStatus::Locked => "locked",
        BitLockerProbeStatus::UnlistedInWmi => "unlisted_pending_layer1",
        BitLockerProbeStatus::Unknown => "unknown",
    }
    .to_string()
}

/// Live partition slot metadata extracted from `DRIVE_LAYOUT_INFORMATION_EX` or raw MBR/GPT sectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePartitionInfo {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub style: PartitionStyle,
    pub mbr_type: Option<u8>,
    /// Lowercase RFC 4122 GPT partition type GUID.
    pub gpt_type_guid: Option<String>,
    pub is_mbr_logical: bool,
    pub is_mbr_extended_container: bool,
    pub is_mbr_ebr_link: bool,
    pub is_mbr_boot_active: bool,
    pub gpt_attributes: u64,
}

/// Live volume descriptor discovered on the target physical disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVolumeInfo {
    /// Volume GUID path with trailing backslash (e.g. `\\?\Volume{...}\`).
    pub volume_guid_path: String,
    /// Volume device path without trailing backslash (e.g. `\\?\Volume{...}`).
    pub device_path: String,
    pub starting_offset: u64,
    pub extent_length: u64,
    /// Number of physical extents backing this volume (>1 indicates spanned/striped volume).
    pub extent_count: u32,
    /// Filesystem name reported by OS (e.g. `"NTFS"`), if available.
    pub filesystem: Option<String>,
    pub mount_points: Vec<String>,
    pub is_system_volume: bool,
    pub bitlocker_probe: BitLockerProbeStatus,
    pub bitlocker_diag: Option<BitLockerVolumeDiag>,
}

/// Live hardware & topology snapshot queried directly from the open disk handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveDiskInspection {
    pub fingerprint: DiskFingerprint,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub is_virtual_disk: bool,
    pub is_storage_spaces: bool,
    pub is_read_only: bool,
    pub is_offline: bool,
    pub is_ldm_dynamic: bool,
    pub is_system_or_boot_disk: bool,
    /// True when the disk/volume is reported as non-local (`DRIVE_REMOTE`/`DRIVE_CDROM`/`DRIVE_RAMDISK`).
    pub is_non_local_disk: bool,
    /// Sorted, deduplicated partition starting offsets of protected system/boot/ESP/MSR/WinRE/
    /// `PLATFORM_REQUIRED`/pagefile/hiberfil/DedicatedDumpFile volumes on this disk.
    pub protected_system_offsets: Vec<u64>,
    /// True only when Layer 2 WMI `Win32_EncryptableVolume` connected & queried cleanly.
    pub wmi_available: bool,
    pub wmi_connect_hr: Option<String>,
    pub wmi_query_hr: Option<String>,
    pub wmi_error: Option<String>,
    pub wmi_total_volumes: u32,
    /// Byte offsets of every non-zero partition entry on this disk (for Layer 1 boot-sector checks).
    pub partition_offsets: Vec<u64>,
    /// Detailed partition table entries (including MBR extended containers & logical partitions).
    pub partitions: Vec<LivePartitionInfo>,
    /// `FirstUsableLba` from primary GPT header (LBA 1 bytes `40..48`), if GPT header is valid.
    pub gpt_first_usable_lba: Option<u64>,
    /// `LastUsableLba` from primary GPT header (LBA 1 bytes `48..56`), if GPT header is valid.
    pub gpt_last_usable_lba: Option<u64>,
    /// All volumes (drive-letter + folder-mounted + letterless) having extents on this disk.
    pub volumes: Vec<LiveVolumeInfo>,
}

/// Abstract physical or in-memory block device.
pub trait BlockDevice {
    fn disk_number(&self) -> u32;
    fn disk_length_bytes(&self) -> u64;
    fn logical_sector_size(&self) -> u32;
    fn physical_sector_size(&self) -> u32;
    fn is_virtual_disk(&self) -> bool;

    /// Sector-aligned read at `byte_offset` filling `buf`.
    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String>;

    /// Sector-aligned write at `byte_offset` of `data`.
    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String>;

    /// Sector-aligned write preserving `ERROR_ACCESS_DENIED` vs. generic I/O error classification.
    fn write_exact_at_checked(
        &mut self,
        byte_offset: u64,
        data: &[u8],
    ) -> Result<(), BlockWriteError> {
        self.write_exact_at(byte_offset, data)
            .map_err(BlockWriteError::Other)
    }

    /// Copies `len` sector-aligned bytes from `src_offset` to `dst_offset`.
    /// Default implementation reuses caller-provided `scratch`; real block backends can override
    /// to read and write directly using an internal reusable aligned buffer without extra copy.
    fn copy_chunk_exact(
        &mut self,
        src_offset: u64,
        dst_offset: u64,
        len: usize,
        scratch: &mut Vec<u8>,
    ) -> Result<(), ChunkCopyError> {
        if scratch.len() < len {
            scratch.resize(len, 0);
        }
        let slice = &mut scratch[..len];
        self.read_exact_at(src_offset, slice)
            .map_err(ChunkCopyError::Read)?;
        self.write_exact_at(dst_offset, slice)
            .map_err(ChunkCopyError::Write)
    }

    /// Flushes OS/device buffers (`FlushFileBuffers(hDisk)` on Windows).
    fn flush(&mut self) -> Result<(), String>;

    /// Notifies OS partition manager to re-read partition tables (`IOCTL_DISK_UPDATE_PROPERTIES`).
    fn update_properties(&mut self) -> Result<(), String>;

    /// Re-queries live disk fingerprint, topology, and volume metadata from the SAME open handle.
    fn query_live_inspection(&mut self) -> Result<LiveDiskInspection, String>;

    /// Lightweight layout-only probe (zero WMI calls) used for post-write kernel refresh polling.
    fn query_live_layout_brief(
        &mut self,
    ) -> Result<(PartitionStyle, Option<String>, Vec<LivePartitionInfo>), String> {
        let live = self.query_live_inspection()?;
        Ok((
            live.fingerprint.partition_style,
            live.fingerprint.disk_id,
            live.partitions,
        ))
    }
}

/// RAII token holding all locked & dismounted volumes on a target disk until drop.
pub trait LockedVolumesToken: Send {}

/// Online volume locking abstraction (strictly `FSCTL_LOCK_VOLUME` -> `FlushFileBuffers` ->
/// `FSCTL_DISMOUNT_VOLUME`, NEVER `DISK_ATTRIBUTE_OFFLINE`).
pub trait VolumeLocker {
    fn lock_and_dismount_all(
        &mut self,
        volumes: &[LiveVolumeInfo],
    ) -> Result<Box<dyn LockedVolumesToken>, String>;

    /// Fail-Fast transient lock probe (`FSCTL_LOCK_VOLUME` -> immediate `FSCTL_UNLOCK_VOLUME`,
    /// zero dismount, zero writes).
    fn probe_lock_unlock(&mut self, volumes: &[LiveVolumeInfo]) -> Result<(), String> {
        let _ = volumes;
        Ok(())
    }
}

/// Resolves a backup snapshot file path to its physical disk(s) and reparse/symlink safety state.
pub trait RollbackPathResolver {
    fn resolve_backup_path(
        &self,
        backup_path: &Path,
        target_disk_number: u32,
        affected_volumes: &[LiveVolumeInfo],
    ) -> Result<RollbackPathContext, String>;
}

// ============================================================================
// Pure In-Memory BlockDevice (`Cursor<Vec<u8>>`) & Mock Traits for Testing
// ============================================================================

/// Configuration flags for [`MemoryBlockDevice`].
#[derive(Debug, Clone)]
pub struct MemoryDiskConfig {
    pub disk_number: u32,
    pub serial_number: Option<String>,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub is_virtual_disk: bool,
    pub is_storage_spaces: bool,
    pub is_read_only: bool,
    pub is_offline: bool,
    pub is_ldm_dynamic: bool,
    pub is_system_or_boot_disk: bool,
    pub is_non_local_disk: bool,
    pub protected_system_offsets: Vec<u64>,
    pub wmi_available: bool,
    pub wmi_connect_hr: Option<String>,
    pub wmi_query_hr: Option<String>,
    pub wmi_error: Option<String>,
    pub wmi_total_volumes: u32,
    pub volumes: Vec<LiveVolumeInfo>,
}

impl Default for MemoryDiskConfig {
    fn default() -> Self {
        Self {
            disk_number: 7,
            serial_number: Some("VHDX-MEM-0001".to_string()),
            logical_sector_size: 512,
            physical_sector_size: 4096,
            is_virtual_disk: true,
            is_storage_spaces: false,
            is_read_only: false,
            is_offline: false,
            is_ldm_dynamic: false,
            is_system_or_boot_disk: false,
            is_non_local_disk: false,
            protected_system_offsets: Vec::new(),
            wmi_available: true,
            wmi_connect_hr: Some("0x00000000".to_string()),
            wmi_query_hr: Some("0x00000000".to_string()),
            wmi_error: None,
            wmi_total_volumes: 0,
            volumes: Vec::new(),
        }
    }
}

/// Pure in-memory block device backed by `Cursor<Vec<u8>>` with strict sector-alignment checks
/// and an optional shared operation trace log.
pub struct MemoryBlockDevice {
    cursor: Cursor<Vec<u8>>,
    config: MemoryDiskConfig,
    trace: Arc<Mutex<Vec<String>>>,
    fail_writes_with_access_denied: bool,
}

impl MemoryBlockDevice {
    pub fn new(size_bytes: usize, config: MemoryDiskConfig) -> Result<Self, String> {
        let logical = sanitize_sector_size(config.logical_sector_size)
            .ok_or_else(|| format!("非法逻辑扇区大小：{}", config.logical_sector_size))?;
        if size_bytes == 0 || !size_bytes.is_multiple_of(logical as usize) {
            return Err(format!("内存镜像长度({size_bytes})必须是扇区大小({logical})的整数倍"));
        }
        Ok(Self {
            cursor: Cursor::new(vec![0u8; size_bytes]),
            config,
            trace: Arc::new(Mutex::new(Vec::new())),
            fail_writes_with_access_denied: false,
        })
    }

    pub fn set_fail_writes_with_access_denied(&mut self, fail: bool) {
        self.fail_writes_with_access_denied = fail;
    }

    pub fn with_shared_trace(mut self, trace: Arc<Mutex<Vec<String>>>) -> Self {
        self.trace = trace;
        self
    }

    pub fn config_mut(&mut self) -> &mut MemoryDiskConfig {
        &mut self.config
    }

    pub fn raw_bytes(&self) -> &[u8] {
        self.cursor.get_ref()
    }

    pub fn raw_bytes_mut(&mut self) -> &mut [u8] {
        self.cursor.get_mut()
    }

    pub fn trace_log(&self) -> Vec<String> {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn record(&self, event: impl Into<String>) {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(event.into());
    }

    /// Synthesizes a deterministic 5-tuple fingerprint and partition offset list directly from
    /// the current in-memory MBR/GPT sectors (so any corruption changes `raw_layout_sha256`!).
    pub fn compute_live_inspection(&self) -> LiveDiskInspection {
        let bytes = self.cursor.get_ref();
        let sec = self.config.logical_sector_size as usize;
        let mut partition_offsets = Vec::new();
        let mut partitions = Vec::new();
        let mut gpt_first_usable_lba: Option<u64> = None;
        let mut gpt_last_usable_lba: Option<u64> = None;
        let mut is_ldm_dynamic = self.config.is_ldm_dynamic;

        let mut table_style = PartitionStyle::Raw;
        let mut disk_id = None;
        let mut layout_digest_input = Vec::new();

        // Check GPT first (LBA 1 == "EFI PART" with valid header CRC-32)
        let mut parsed_gpt = false;
        if bytes.len() >= sec * 2 {
            let hdr = &bytes[sec..sec * 2];
            if hdr.len() >= 92 && &hdr[0..8] == b"EFI PART" {
                let hdr_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
                if (92..=hdr.len()).contains(&hdr_size) {
                    let stored_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
                    let mut crc_buf = hdr[..hdr_size].to_vec();
                    crc_buf[16..20].fill(0);
                    if crc32_ieee(&crc_buf) == stored_crc {
                        parsed_gpt = true;
                        table_style = PartitionStyle::Gpt;
                        gpt_first_usable_lba =
                            Some(u64::from_le_bytes(hdr[40..48].try_into().unwrap()));
                        gpt_last_usable_lba =
                            Some(u64::from_le_bytes(hdr[48..56].try_into().unwrap()));
                        let g = &hdr[56..72];
                        let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
                        let d2 = u16::from_le_bytes([g[4], g[5]]);
                        let d3 = u16::from_le_bytes([g[6], g[7]]);
                        disk_id = Some(format!(
                            "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                            g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
                        ));
                        layout_digest_input.extend_from_slice(&bytes[0..sec]);
                        layout_digest_input.extend_from_slice(hdr);

                        let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
                        let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
                        let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
                        if entry_sz >= 128 && num_entries <= 256 {
                            let arr_off = (entries_lba as usize).saturating_mul(sec);
                            let arr_len = num_entries.saturating_mul(entry_sz);
                            if arr_off.saturating_add(arr_len) <= bytes.len() {
                                let arr = &bytes[arr_off..arr_off + arr_len];
                                layout_digest_input.extend_from_slice(arr);
                                let mut part_num = 0u32;
                                for i in 0..num_entries {
                                    let e = &arr[i * entry_sz..(i + 1) * entry_sz];
                                    if e[0..16].iter().all(|&b| b == 0) {
                                        continue;
                                    }
                                    part_num += 1;
                                    // LDM GPT Type GUIDs: 5808C8AA-... and AF9B60A0-...
                                    let t1 = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
                                    let t2 = u16::from_le_bytes([e[4], e[5]]);
                                    let t3 = u16::from_le_bytes([e[6], e[7]]);
                                    let t4: [u8; 8] = e[8..16].try_into().unwrap();
                                    let type_guid = format!(
                                        "{t1:08x}-{t2:04x}-{t3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                                        t4[0], t4[1], t4[2], t4[3], t4[4], t4[5], t4[6], t4[7]
                                    );
                                    if matches!(
                                        (t1, t2, t3, t4),
                                        (
                                            0x5808_C8AA,
                                            0x7E8F,
                                            0x42E0,
                                            [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]
                                        ) | (
                                            0xAF9B_60A0,
                                            0x1431,
                                            0x4F62,
                                            [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD]
                                        )
                                    ) {
                                        is_ldm_dynamic = true;
                                    }
                                    let first_lba =
                                        u64::from_le_bytes(e[32..40].try_into().unwrap());
                                    let last_lba =
                                        u64::from_le_bytes(e[40..48].try_into().unwrap());
                                    let gpt_attributes =
                                        u64::from_le_bytes(e[48..56].try_into().unwrap());
                                    if first_lba > 0 {
                                        let start_off = first_lba.saturating_mul(sec as u64);
                                        let part_len = last_lba
                                            .checked_sub(first_lba)
                                            .and_then(|d| d.checked_add(1))
                                            .map_or(0, |lbas| lbas.saturating_mul(sec as u64));
                                        partition_offsets.push(start_off);
                                        partitions.push(LivePartitionInfo {
                                            partition_number: part_num,
                                            starting_offset: start_off,
                                            partition_length: part_len,
                                            style: PartitionStyle::Gpt,
                                            mbr_type: None,
                                            gpt_type_guid: Some(type_guid),
                                            is_mbr_logical: false,
                                            is_mbr_extended_container: false,
                                            is_mbr_ebr_link: false,
                                            is_mbr_boot_active: false,
                                            gpt_attributes,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !parsed_gpt && bytes.len() >= 512 && bytes[510..512] == [0x55, 0xAA] {
            table_style = PartitionStyle::Mbr;
            let sig = u32::from_le_bytes([bytes[440], bytes[441], bytes[442], bytes[443]]);
            disk_id = Some(format!("0x{sig:08X}"));
            layout_digest_input.extend_from_slice(&bytes[0..sec]);
            let mut next_part_num = 1u32;
            let mut primary_non_ext = 0u32;
            for slot in 0..4usize {
                let base = 446 + slot * 16;
                let boot_ind = bytes[base] == 0x80;
                let pty = bytes[base + 4];
                let first_lba = u32::from_le_bytes([
                    bytes[base + 8],
                    bytes[base + 9],
                    bytes[base + 10],
                    bytes[base + 11],
                ]) as u64;
                let num_sec = u32::from_le_bytes([
                    bytes[base + 12],
                    bytes[base + 13],
                    bytes[base + 14],
                    bytes[base + 15],
                ]) as u64;
                if pty == 0x42 && num_sec > 0 {
                    is_ldm_dynamic = true;
                }
                if pty != 0 && !matches!(pty, 0x05 | 0x0F | 0x85) && num_sec > 0 && first_lba > 0 {
                    let start_off = first_lba.saturating_mul(sec as u64);
                    let part_len = num_sec.saturating_mul(sec as u64);
                    partition_offsets.push(start_off);
                    partitions.push(LivePartitionInfo {
                        partition_number: next_part_num,
                        starting_offset: start_off,
                        partition_length: part_len,
                        style: PartitionStyle::Mbr,
                        mbr_type: Some(pty),
                        gpt_type_guid: None,
                        is_mbr_logical: false,
                        is_mbr_extended_container: false,
                        is_mbr_ebr_link: false,
                        is_mbr_boot_active: boot_ind,
                        gpt_attributes: 0,
                    });
                    next_part_num += 1;
                    primary_non_ext += 1;
                }
                if matches!(pty, 0x05 | 0x0F | 0x85) && num_sec > 0 && first_lba > 0 {
                    partitions.push(LivePartitionInfo {
                        partition_number: 0,
                        starting_offset: first_lba.saturating_mul(sec as u64),
                        partition_length: num_sec.saturating_mul(sec as u64),
                        style: PartitionStyle::Mbr,
                        mbr_type: Some(pty),
                        gpt_type_guid: None,
                        is_mbr_logical: false,
                        is_mbr_extended_container: true,
                        is_mbr_ebr_link: false,
                        is_mbr_boot_active: boot_ind,
                        gpt_attributes: 0,
                    });
                    let ext_base = first_lba;
                    let mut cur_ebr = ext_base;
                    let mut visited = std::collections::BTreeSet::new();
                    let mut logical_num = primary_non_ext.max(1);
                    if primary_non_ext > 0 {
                        logical_num = primary_non_ext + 1;
                    }
                    for _ in 0..64 {
                        if !visited.insert(cur_ebr) {
                            break;
                        }
                        let off = (cur_ebr as usize).saturating_mul(sec);
                        if off.saturating_add(sec) > bytes.len() {
                            break;
                        }
                        let ebr = &bytes[off..off + sec];
                        if ebr.len() < 512 || ebr[510..512] != [0x55, 0xAA] {
                            break;
                        }
                        layout_digest_input.extend_from_slice(ebr);
                        let l_type = ebr[446 + 4];
                        let l_rel = u32::from_le_bytes([
                            ebr[446 + 8],
                            ebr[446 + 9],
                            ebr[446 + 10],
                            ebr[446 + 11],
                        ]) as u64;
                        let l_len = u32::from_le_bytes([
                            ebr[446 + 12],
                            ebr[446 + 13],
                            ebr[446 + 14],
                            ebr[446 + 15],
                        ]) as u64;
                        if l_type == 0x42 && l_len > 0 {
                            is_ldm_dynamic = true;
                        }
                        if l_type != 0 && l_len > 0 {
                            let start_off =
                                cur_ebr.saturating_add(l_rel).saturating_mul(sec as u64);
                            let part_len = l_len.saturating_mul(sec as u64);
                            partition_offsets.push(start_off);
                            partitions.push(LivePartitionInfo {
                                partition_number: logical_num,
                                starting_offset: start_off,
                                partition_length: part_len,
                                style: PartitionStyle::Mbr,
                                mbr_type: Some(l_type),
                                gpt_type_guid: None,
                                is_mbr_logical: true,
                                is_mbr_extended_container: false,
                                is_mbr_ebr_link: false,
                                is_mbr_boot_active: false,
                                gpt_attributes: 0,
                            });
                            logical_num += 1;
                        }
                        let n_type = ebr[462 + 4];
                        let n_rel = u32::from_le_bytes([
                            ebr[462 + 8],
                            ebr[462 + 9],
                            ebr[462 + 10],
                            ebr[462 + 11],
                        ]) as u64;
                        let n_len = u32::from_le_bytes([
                            ebr[462 + 12],
                            ebr[462 + 13],
                            ebr[462 + 14],
                            ebr[462 + 15],
                        ]) as u64;
                        if matches!(n_type, 0x05 | 0x0F | 0x85) && n_rel > 0 {
                            let link_lba = ext_base.saturating_add(n_rel);
                            partitions.push(LivePartitionInfo {
                                partition_number: 0,
                                starting_offset: link_lba.saturating_mul(sec as u64),
                                partition_length: n_len.saturating_mul(sec as u64),
                                style: PartitionStyle::Mbr,
                                mbr_type: Some(n_type),
                                gpt_type_guid: None,
                                is_mbr_logical: false,
                                is_mbr_extended_container: false,
                                is_mbr_ebr_link: true,
                                is_mbr_boot_active: false,
                                gpt_attributes: 0,
                            });
                            cur_ebr = link_lba;
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        if layout_digest_input.is_empty() && bytes.len() >= sec {
            layout_digest_input.extend_from_slice(&bytes[0..sec]);
        }

        let mut protected_set: std::collections::BTreeSet<u64> =
            self.config.protected_system_offsets.iter().copied().collect();
        for p in &partitions {
            if crate::crud_codec::is_protected_partition_entry(p) {
                protected_set.insert(p.starting_offset);
            }
        }
        for v in &self.config.volumes {
            let is_c = v.mount_points.iter().any(|mp| {
                let up = mp.trim().to_ascii_uppercase();
                up == "C:\\" || up == "C:"
            });
            if v.is_system_volume || is_c {
                protected_set.insert(v.starting_offset);
            }
        }

        LiveDiskInspection {
            fingerprint: DiskFingerprint::from_raw_layout(
                self.config.serial_number.as_deref(),
                bytes.len() as u64,
                table_style,
                disk_id,
                &layout_digest_input,
            ),
            logical_sector_size: self.config.logical_sector_size,
            physical_sector_size: self.config.physical_sector_size,
            is_virtual_disk: self.config.is_virtual_disk,
            is_storage_spaces: self.config.is_storage_spaces,
            is_read_only: self.config.is_read_only,
            is_offline: self.config.is_offline,
            is_ldm_dynamic,
            is_system_or_boot_disk: self.config.is_system_or_boot_disk,
            is_non_local_disk: self.config.is_non_local_disk,
            protected_system_offsets: protected_set.into_iter().collect(),
            wmi_available: self.config.wmi_available,
            wmi_connect_hr: self.config.wmi_connect_hr.clone(),
            wmi_query_hr: self.config.wmi_query_hr.clone(),
            wmi_error: if self.config.wmi_available {
                self.config.wmi_error.clone()
            } else {
                self.config
                    .wmi_error
                    .clone()
                    .or_else(|| Some("mock: WMI Win32_EncryptableVolume unavailable".to_string()))
            },
            wmi_total_volumes: self.config.wmi_total_volumes,
            partition_offsets,
            partitions,
            gpt_first_usable_lba,
            gpt_last_usable_lba,
            volumes: self.config.volumes.clone(),
        }
    }
}

impl BlockDevice for MemoryBlockDevice {
    fn disk_number(&self) -> u32 {
        self.config.disk_number
    }

    fn disk_length_bytes(&self) -> u64 {
        self.cursor.get_ref().len() as u64
    }

    fn logical_sector_size(&self) -> u32 {
        self.config.logical_sector_size
    }

    fn physical_sector_size(&self) -> u32 {
        self.config.physical_sector_size
    }

    fn is_virtual_disk(&self) -> bool {
        self.config.is_virtual_disk
    }

    fn read_exact_at(&mut self, byte_offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let sec = u64::from(self.config.logical_sector_size);
        if !byte_offset.is_multiple_of(sec) || !(buf.len() as u64).is_multiple_of(sec) {
            return Err("内存块设备读请求未按逻辑扇区对齐".to_string());
        }
        let end = byte_offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| "读偏移溢出".to_string())?;
        if end > self.disk_length_bytes() {
            return Err("读请求超出内存磁盘容量边界".to_string());
        }
        self.cursor
            .seek(SeekFrom::Start(byte_offset))
            .map_err(|e| e.to_string())?;
        self.cursor.read_exact(buf).map_err(|e| e.to_string())
    }

    fn write_exact_at(&mut self, byte_offset: u64, data: &[u8]) -> Result<(), String> {
        let sec = u64::from(self.config.logical_sector_size);
        if !byte_offset.is_multiple_of(sec) || !(data.len() as u64).is_multiple_of(sec) {
            return Err("内存块设备写请求未按逻辑扇区对齐".to_string());
        }
        let end = byte_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| "写偏移溢出".to_string())?;
        if end > self.disk_length_bytes() {
            return Err("写请求超出内存磁盘容量边界".to_string());
        }
        self.record(format!("write:{byte_offset}:{}", data.len()));
        self.cursor
            .seek(SeekFrom::Start(byte_offset))
            .map_err(|e| e.to_string())?;
        self.cursor.write_all(data).map_err(|e| e.to_string())
    }

    fn write_exact_at_checked(
        &mut self,
        byte_offset: u64,
        data: &[u8],
    ) -> Result<(), BlockWriteError> {
        if self.fail_writes_with_access_denied {
            self.record(format!("write_access_denied:{byte_offset}:{}", data.len()));
            return Err(BlockWriteError::AccessDenied(
                "mock: WriteFile failed with ERROR_ACCESS_DENIED (5)".to_string(),
            ));
        }
        self.write_exact_at(byte_offset, data)
            .map_err(BlockWriteError::Other)
    }

    fn flush(&mut self) -> Result<(), String> {
        self.record("flush_disk");
        self.cursor.flush().map_err(|e| e.to_string())
    }

    fn update_properties(&mut self) -> Result<(), String> {
        self.record("update_properties");
        Ok(())
    }

    fn query_live_inspection(&mut self) -> Result<LiveDiskInspection, String> {
        Ok(self.compute_live_inspection())
    }
}

/// Recorded mock volume locker verifying online lock/flush/dismount/unlock ordering.
pub struct MemoryVolumeLocker {
    pub trace: Arc<Mutex<Vec<String>>>,
    pub fail_on_volume: Option<String>,
}

impl MemoryVolumeLocker {
    pub fn new(trace: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            trace,
            fail_on_volume: None,
        }
    }
}

struct MemoryLockedToken {
    trace: Arc<Mutex<Vec<String>>>,
    locked_paths: Vec<String>,
}

impl LockedVolumesToken for MemoryLockedToken {}

impl Drop for MemoryLockedToken {
    fn drop(&mut self) {
        let mut log = self.trace.lock().unwrap_or_else(|p| p.into_inner());
        for path in self.locked_paths.iter().rev() {
            log.push(format!("unlock:{path}"));
        }
    }
}

impl VolumeLocker for MemoryVolumeLocker {
    fn lock_and_dismount_all(
        &mut self,
        volumes: &[LiveVolumeInfo],
    ) -> Result<Box<dyn LockedVolumesToken>, String> {
        let mut locked_paths = Vec::new();
        for vol in volumes {
            if self.fail_on_volume.as_deref() == Some(vol.device_path.as_str()) {
                // Release any already-locked volumes in reverse order on failure.
                let mut log = self.trace.lock().unwrap_or_else(|p| p.into_inner());
                for prev in locked_paths.iter().rev() {
                    log.push(format!("unlock:{prev}"));
                }
                return Err(format!("模拟锁卷失败：{}", vol.device_path));
            }
            {
                let mut log = self.trace.lock().unwrap_or_else(|p| p.into_inner());
                log.push(format!("lock:{}", vol.device_path));
                log.push(format!("flush_vol:{}", vol.device_path));
                log.push(format!("dismount:{}", vol.device_path));
            }
            locked_paths.push(vol.device_path.clone());
        }
        Ok(Box::new(MemoryLockedToken {
            trace: Arc::clone(&self.trace),
            locked_paths,
        }))
    }

    fn probe_lock_unlock(&mut self, volumes: &[LiveVolumeInfo]) -> Result<(), String> {
        for vol in volumes {
            if self.fail_on_volume.as_deref() == Some(vol.device_path.as_str()) {
                let mut log = self.trace.lock().unwrap_or_else(|p| p.into_inner());
                log.push(format!("probe_lock_failed:{}", vol.device_path));
                return Err(format!("模拟探锁失败：{}", vol.device_path));
            }
            let mut log = self.trace.lock().unwrap_or_else(|p| p.into_inner());
            log.push(format!("probe_lock:{}", vol.device_path));
            log.push(format!("probe_unlock:{}", vol.device_path));
        }
        Ok(())
    }
}

/// Deterministic mock [`RollbackPathResolver`] for pure `TempDir` tests.
pub struct StaticRollbackPathResolver {
    pub context: RollbackPathContext,
}

impl RollbackPathResolver for StaticRollbackPathResolver {
    fn resolve_backup_path(
        &self,
        _backup_path: &Path,
        target_disk_number: u32,
        _affected_volumes: &[LiveVolumeInfo],
    ) -> Result<RollbackPathContext, String> {
        let mut ctx = self.context.clone();
        ctx.target_disk_number = target_disk_number;
        Ok(ctx)
    }
}
