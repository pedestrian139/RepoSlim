//! Pure cross-platform in-memory layout synthesizer, NTFS `$Bitmap` extent coalescer,
//! and NTFS `$Boot` `HiddenSectors` patcher for `DiskOpKind::CloneDisk`.
//!
//! Zero Win32 FFI, zero OS I/O side effects. All outputs are deterministically verifiable in memory.

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::{
    crc32_ieee, parse_rfc4122_guid_mixed_endian, sanitize_sector_size, ClonePartitionPlan,
    ClonePartitionStrategy, MIN_FAT32_4KN_PARTITION_BYTES, MIN_FAT32_512B_PARTITION_BYTES, ONE_MIB,
};

use crate::block_device::BlockDevice;
use crate::convert_codec::{
    build_gpt_header_sector, build_protective_mbr_sector, compute_gpt_bounds, encode_utf16le_name,
    format_mixed_endian_guid, guid_v4_from_random_bytes, lba_to_mbr_chs,
    verify_gpt_image_in_memory, ConvertCodecError, SectorWriteStep, GPT_HEADER_SIZE_BYTES,
    GPT_STANDARD_ARRAY_BYTES, GPT_STANDARD_ENTRY_SIZE, GPT_STANDARD_NUM_ENTRIES,
    GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_LDM_DATA, GPT_TYPE_LDM_META, GPT_TYPE_MSR,
    GPT_TYPE_STORAGE_SPACES, MBR_MAX_U32_LBA,
};
use crate::shift_ops::compute_ntfs_hidden_sectors;

/// Maximum retries when regenerating random GUIDs / MBR signatures to avoid source collisions.
const MAX_UNIQUE_ID_ATTEMPTS: usize = 64;

/// Maximum GPT entry array size accepted when inspecting source GPT GUIDs (4 MiB).
const MAX_SOURCE_GPT_ARRAY_BYTES: u64 = 4 * 1024 * 1024;

/// Structured error emitted by the pure `CloneDisk` codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloneCodecError {
    Convert(ConvertCodecError),
    InvalidPlan(String),
    GuidCollisionWithSource(String),
    DiskSignatureCollision(String),
    EspTooSmallFor4Kn {
        actual_bytes: u64,
        required_bytes: u64,
    },
    EspTooSmallFor512B {
        actual_bytes: u64,
        required_bytes: u64,
    },
    Mbr4knUnsupported {
        logical_sector_size: u32,
    },
    MbrTooManyPartitions {
        count: usize,
    },
    MbrExceeds2TbLimit(String),
    MissingSourceMbrBootstrap,
    InvalidNtfsBootSector(String),
    RngFailed(String),
    IoReadFailed(String),
}

impl CloneCodecError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Convert(e) => e.error_code(),
            Self::InvalidPlan(_) => "CLONE_CODEC_INVALID_PLAN",
            Self::GuidCollisionWithSource(_) => "CLONE_GUID_COLLISION_WITH_SOURCE",
            Self::DiskSignatureCollision(_) => "CLONE_MBR_SIGNATURE_COLLISION",
            Self::EspTooSmallFor4Kn { .. } => "CLONE_4KN_ESP_TOO_SMALL",
            Self::EspTooSmallFor512B { .. } => "CLONE_512B_ESP_TOO_SMALL",
            Self::Mbr4knUnsupported { .. } => "MBR_4KN_UNSUPPORTED",
            Self::MbrTooManyPartitions { .. } => "MBR_TOO_MANY_PARTITIONS",
            Self::MbrExceeds2TbLimit(_) => "MBR_EXCEEDS_2TB_LIMIT",
            Self::MissingSourceMbrBootstrap => "MISSING_SOURCE_MBR_BOOTSTRAP",
            Self::InvalidNtfsBootSector(_) => "INVALID_NTFS_BOOT_SECTOR",
            Self::RngFailed(_) => "CLONE_RNG_FAILED",
            Self::IoReadFailed(_) => "IO_READ_FAILED",
        }
    }
}

impl fmt::Display for CloneCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Convert(e) => write!(f, "{e}"),
            Self::InvalidPlan(m)
            | Self::GuidCollisionWithSource(m)
            | Self::DiskSignatureCollision(m)
            | Self::MbrExceeds2TbLimit(m)
            | Self::InvalidNtfsBootSector(m)
            | Self::RngFailed(m)
            | Self::IoReadFailed(m) => f.write_str(m),
            Self::EspTooSmallFor4Kn {
                actual_bytes,
                required_bytes,
            } => write!(
                f,
                "4Kn 目标磁盘 ESP 分区容量不足（当前 {} MiB，FAT32 4Kn 规范要求至少 {} MiB）",
                actual_bytes / ONE_MIB,
                required_bytes / ONE_MIB
            ),
            Self::EspTooSmallFor512B {
                actual_bytes,
                required_bytes,
            } => write!(
                f,
                "512B 目标磁盘 ESP 分区容量不足（当前 {} MiB，FAT32 至少需要 {} MiB）",
                actual_bytes / ONE_MIB,
                required_bytes / ONE_MIB
            ),
            Self::Mbr4knUnsupported {
                logical_sector_size,
            } => write!(
                f,
                "MBR 克隆不支持 {logical_sector_size}B（4Kn）逻辑扇区磁盘"
            ),
            Self::MbrTooManyPartitions { count } => write!(
                f,
                "MBR 目标分区数为 {count}，超过 4 个主分区硬上限"
            ),
            Self::MissingSourceMbrBootstrap => write!(
                f,
                "启用了 preserve_mbr_bootstrap，但未提供合法的源盘 LBA 0（>= 512 字节）引导代码"
            ),
        }
    }
}

impl std::error::Error for CloneCodecError {}

impl From<ConvertCodecError> for CloneCodecError {
    fn from(value: ConvertCodecError) -> Self {
        Self::Convert(value)
    }
}

/// Verified in-memory GPT layout synthesized for a cloned target disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClonedGptImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub new_disk_guid: [u8; 16],
    pub new_disk_id: String,
    pub new_unique_partition_guids: Vec<[u8; 16]>,
    pub expected_partitions: Vec<(u64, u64)>,
    /// Crash-safe write order: Backup Array -> Backup Header [flush] -> Primary Array ->
    /// Primary Header [flush] -> Protective MBR (LBA 0) [flush].
    pub write_steps: Vec<SectorWriteStep>,
}

/// Verified in-memory MBR layout synthesized for a cloned target disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClonedMbrImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub new_disk_signature: u32,
    pub new_disk_id: String,
    pub expected_partitions: Vec<(u64, u64)>,
    /// Single LBA 0 commit step (`flush_after: true`), strictly executed last.
    pub write_steps: Vec<SectorWriteStep>,
}

/// Coalesced byte-range extent relative to the start of a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteExtent {
    pub offset: u64,
    pub length: u64,
}

/// Parsed NTFS BPB geometry needed for Step A0-1 tail-remainder copy and Backup `$Boot` synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBootGeometry {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u64,
    /// BPB `NumberSectors` (`0x28..0x30`), equal to `partition_sectors - 1` on Windows NTFS.
    pub number_sectors: u64,
    /// `number_sectors / sectors_per_cluster` (cluster count covered by `$Bitmap`).
    pub total_clusters: u64,
    /// Byte offset where tail unaligned sectors begin: `total_clusters * bytes_per_cluster`.
    pub tail_remainder_offset: u64,
    /// Byte length of tail unaligned sectors: `number_sectors * bytes_per_sector - tail_remainder_offset`.
    pub tail_remainder_length: u64,
    /// Byte offset of Backup `$Boot` (the silent-EOF sector on volsnap): `number_sectors * bytes_per_sector`.
    pub backup_boot_sector_offset: u64,
}

fn is_forbidden_gpt_type(guid: &[u8; 16]) -> bool {
    *guid == GPT_TYPE_LDM_META || *guid == GPT_TYPE_LDM_DATA || *guid == GPT_TYPE_STORAGE_SPACES
}

fn resolve_cloned_gpt_type_guid(plan: &ClonePartitionPlan) -> Result<[u8; 16], CloneCodecError> {
    if let Some(ref raw) = plan.gpt_type_guid {
        let parsed = parse_rfc4122_guid_mixed_endian(raw).ok_or_else(|| {
            CloneCodecError::InvalidPlan(format!("非法的 GPT 类型 GUID：{raw:?}"))
        })?;
        if is_forbidden_gpt_type(&parsed) {
            return Err(CloneCodecError::InvalidPlan(format!(
                "CloneDisk 禁止写入 LDM/Storage Spaces GPT 类型 GUID：{raw}"
            )));
        }
        return Ok(parsed);
    }
    Ok(match plan.strategy {
        ClonePartitionStrategy::RebuildFreshEsp => GPT_TYPE_ESP,
        ClonePartitionStrategy::ReserveZeroedMsr => GPT_TYPE_MSR,
        _ => GPT_TYPE_BASIC_DATA,
    })
}

fn default_gpt_name_for_type(type_guid: &[u8; 16]) -> &'static str {
    if *type_guid == GPT_TYPE_ESP {
        "EFI system partition"
    } else if *type_guid == GPT_TYPE_MSR {
        "Microsoft reserved partition"
    } else {
        "Basic data partition"
    }
}

/// Collects the source disk's GPT `DiskGUID` and all non-zero `UniquePartitionGUID`s from LBA 1
/// and the primary partition entry array, used to assert `dst_guids ∩ src_guids == ∅`.
pub fn collect_source_gpt_guids<D: BlockDevice>(
    device: &mut D,
) -> Result<Vec<[u8; 16]>, CloneCodecError> {
    let sec = sanitize_sector_size(device.logical_sector_size()).ok_or_else(|| {
        CloneCodecError::InvalidPlan(format!(
            "源磁盘逻辑扇区大小不受支持：{}",
            device.logical_sector_size()
        ))
    })?;
    let sec_u64 = u64::from(sec);
    let total_lbas = device.disk_length_bytes() / sec_u64;
    if total_lbas < 4 {
        return Ok(Vec::new());
    }

    let mut pri_hdr = vec![0u8; sec as usize];
    device
        .read_exact_at(sec_u64, &mut pri_hdr)
        .map_err(CloneCodecError::IoReadFailed)?;
    if pri_hdr.len() < GPT_HEADER_SIZE_BYTES || &pri_hdr[0..8] != b"EFI PART" {
        return Ok(Vec::new());
    }

    let mut guids = Vec::new();
    let disk_guid: [u8; 16] = pri_hdr[56..72].try_into().unwrap();
    if disk_guid.iter().any(|&b| b != 0) {
        guids.push(disk_guid);
    }

    let entry_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(pri_hdr[80..84].try_into().unwrap()) as u64;
    let entry_size = u32::from_le_bytes(pri_hdr[84..88].try_into().unwrap()) as u64;
    if entry_lba < 2
        || entry_lba >= total_lbas
        || num_entries == 0
        || entry_size < GPT_STANDARD_ENTRY_SIZE as u64
    {
        return Ok(guids);
    }
    let Some(raw_arr_bytes) = num_entries.checked_mul(entry_size) else {
        return Ok(guids);
    };
    if raw_arr_bytes > MAX_SOURCE_GPT_ARRAY_BYTES {
        return Ok(guids);
    }
    let arr_sectors = raw_arr_bytes.div_ceil(sec_u64);
    let read_bytes = arr_sectors.saturating_mul(sec_u64);
    let arr_off = entry_lba.saturating_mul(sec_u64);
    if arr_off.saturating_add(read_bytes) > device.disk_length_bytes() {
        return Ok(guids);
    }

    let mut arr_buf = vec![0u8; read_bytes as usize];
    device
        .read_exact_at(arr_off, &mut arr_buf)
        .map_err(CloneCodecError::IoReadFailed)?;
    let entry_step = entry_size as usize;
    let total_valid = raw_arr_bytes as usize;
    for chunk in arr_buf[..total_valid].chunks_exact(entry_step) {
        if chunk[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let unique: [u8; 16] = chunk[16..32].try_into().unwrap();
        if unique.iter().any(|&b| b != 0) {
            guids.push(unique);
        }
    }
    Ok(guids)
}

/// Pure in-memory GPT layout synthesizer for `CloneDisk`.
///
/// Guarantees:
/// - Fresh RFC 4122 v4 `DiskGUID` and `UniquePartitionGUID`s with hard assertion
///   `dst_guids ∩ src_guids == ∅`.
/// - Compact Slot 0..N-1 layout (zero leading empty slots).
/// - 4Kn target ESP `>= 260 MiB` (`MIN_FAT32_4KN_PARTITION_BYTES`).
/// - Independent `verify_gpt_image_in_memory` check before returning write steps.
/// - Crash-safe commit order: Backup Array -> Backup Header -> Primary Array -> Primary Header ->
///   Protective MBR (LBA 0) strictly last.
pub fn build_cloned_gpt_layout<F>(
    partitions: &[ClonePartitionPlan],
    source_guids: &[[u8; 16]],
    total_lbas: u64,
    logical_sector_size: u32,
    mut rng16: F,
) -> Result<ClonedGptImage, CloneCodecError>
where
    F: FnMut() -> Result<[u8; 16], String>,
{
    let sec = sanitize_sector_size(logical_sector_size).ok_or_else(|| {
        CloneCodecError::InvalidPlan(format!("不支持的逻辑扇区大小：{logical_sector_size}"))
    })?;
    let sec_u64 = u64::from(sec);
    let (array_sectors, first_usable_lba, last_usable_lba) =
        compute_gpt_bounds(total_lbas, logical_sector_size)?;

    let mut active: Vec<&ClonePartitionPlan> = partitions
        .iter()
        .filter(|p| p.strategy != ClonePartitionStrategy::SkipUnallocated)
        .collect();
    if active.is_empty() {
        return Err(CloneCodecError::InvalidPlan(
            "CloneDisk GPT 布局缺少有效分区".to_string(),
        ));
    }
    if active.len() > GPT_STANDARD_NUM_ENTRIES {
        return Err(CloneCodecError::InvalidPlan(format!(
            "CloneDisk GPT 分区数（{}）超过 128 槽上限",
            active.len()
        )));
    }
    active.sort_by_key(|p| p.target_offset);

    let mut lba_spans: Vec<(u64, u64, [u8; 16], &ClonePartitionPlan)> =
        Vec::with_capacity(active.len());
    for part in &active {
        if part.target_offset < ONE_MIB
            || !part.target_offset.is_multiple_of(sec_u64)
            || part.target_length == 0
            || !part.target_length.is_multiple_of(sec_u64)
        {
            return Err(CloneCodecError::InvalidPlan(format!(
                "GPT 目标分区几何非法或未按扇区对齐：offset={}, len={}",
                part.target_offset, part.target_length
            )));
        }
        let type_guid = resolve_cloned_gpt_type_guid(part)?;
        let is_esp =
            part.strategy == ClonePartitionStrategy::RebuildFreshEsp || type_guid == GPT_TYPE_ESP;
        if is_esp {
            if logical_sector_size == 4096 && part.target_length < MIN_FAT32_4KN_PARTITION_BYTES {
                return Err(CloneCodecError::EspTooSmallFor4Kn {
                    actual_bytes: part.target_length,
                    required_bytes: MIN_FAT32_4KN_PARTITION_BYTES,
                });
            }
            if logical_sector_size == 512 && part.target_length < MIN_FAT32_512B_PARTITION_BYTES {
                return Err(CloneCodecError::EspTooSmallFor512B {
                    actual_bytes: part.target_length,
                    required_bytes: MIN_FAT32_512B_PARTITION_BYTES,
                });
            }
        }
        let start_lba = part.target_offset / sec_u64;
        let sector_count = part.target_length / sec_u64;
        let end_lba_incl = start_lba
            .checked_add(sector_count.saturating_sub(1))
            .ok_or_else(|| CloneCodecError::InvalidPlan("GPT 分区结束 LBA 溢出".to_string()))?;
        if start_lba < first_usable_lba || end_lba_incl > last_usable_lba {
            return Err(CloneCodecError::InvalidPlan(format!(
                "GPT 分区 LBA 区间 [{start_lba}, {end_lba_incl}] 超出可用边界 [{first_usable_lba}, {last_usable_lba}]"
            )));
        }
        lba_spans.push((start_lba, end_lba_incl, type_guid, *part));
    }

    for w in lba_spans.windows(2) {
        if w[0].1 >= w[1].0 {
            return Err(CloneCodecError::InvalidPlan(format!(
                "GPT 目标分区区间存在重叠：[{}, {}] 与 [{}, {}]",
                w[0].0, w[0].1, w[1].0, w[1].1
            )));
        }
    }

    let src_guid_set: BTreeSet<[u8; 16]> = source_guids.iter().copied().collect();
    let mut dst_guid_set: BTreeSet<[u8; 16]> = BTreeSet::new();

    let mut next_fresh_guid = || -> Result<[u8; 16], CloneCodecError> {
        for _ in 0..MAX_UNIQUE_ID_ATTEMPTS {
            let candidate =
                guid_v4_from_random_bytes(rng16().map_err(CloneCodecError::RngFailed)?);
            if !src_guid_set.contains(&candidate) && dst_guid_set.insert(candidate) {
                return Ok(candidate);
            }
        }
        Err(CloneCodecError::GuidCollisionWithSource(
            "无法生成与源盘无交集的新 GPT v4 GUID（已超过最大重试次数）".to_string(),
        ))
    };

    let new_disk_guid = next_fresh_guid()?;
    let mut entry_array = vec![0u8; GPT_STANDARD_ARRAY_BYTES];
    let mut new_unique_partition_guids = Vec::with_capacity(lba_spans.len());
    let mut expected_partitions = Vec::with_capacity(lba_spans.len());

    // Compact placement strictly from Slot 0 (zero leading empty slots).
    for (slot_idx, (start_lba, end_lba_incl, type_guid, part)) in lba_spans.iter().enumerate() {
        let unique_guid = next_fresh_guid()?;
        let attributes = part.gpt_attributes.unwrap_or(0);
        let name_str = part
            .gpt_name
            .as_deref()
            .unwrap_or_else(|| default_gpt_name_for_type(type_guid));

        let off = slot_idx * GPT_STANDARD_ENTRY_SIZE;
        entry_array[off..off + 16].copy_from_slice(type_guid);
        entry_array[off + 16..off + 32].copy_from_slice(&unique_guid);
        entry_array[off + 32..off + 40].copy_from_slice(&start_lba.to_le_bytes());
        entry_array[off + 40..off + 48].copy_from_slice(&end_lba_incl.to_le_bytes());
        entry_array[off + 48..off + 56].copy_from_slice(&attributes.to_le_bytes());
        entry_array[off + 56..off + 128].copy_from_slice(&encode_utf16le_name(name_str));

        new_unique_partition_guids.push(unique_guid);
        expected_partitions.push((part.target_offset, part.target_length));
    }

    // Hard invariant assertion: dst_guids ∩ src_guids == ∅.
    if !dst_guid_set.is_disjoint(&src_guid_set) {
        return Err(CloneCodecError::GuidCollisionWithSource(
            "硬断言失败：目标 GPT GUID 集合与源盘 GUID 集合存在交集".to_string(),
        ));
    }
    // Hard invariant assertion: Slot 0..N-1 are all populated (zero leading empty slots).
    for (slot_idx, entry) in entry_array
        .as_chunks::<GPT_STANDARD_ENTRY_SIZE>()
        .0
        .iter()
        .enumerate()
    {
        let is_empty = entry[0..16].iter().all(|&b| b == 0);
        if slot_idx < lba_spans.len() && is_empty {
            return Err(CloneCodecError::InvalidPlan(format!(
                "GPT 分区数组 Slot {slot_idx} 意外为空，违反 Slot 0 紧凑排列约束"
            )));
        }
        if slot_idx >= lba_spans.len() && !is_empty {
            return Err(CloneCodecError::InvalidPlan(format!(
                "GPT 分区数组尾槽 Slot {slot_idx} 非零"
            )));
        }
    }

    let entry_array_crc = crc32_ieee(&entry_array);
    let backup_hdr_lba = total_lbas - 1;
    let backup_arr_lba = backup_hdr_lba - array_sectors;

    let primary_hdr = build_gpt_header_sector(
        sec as usize,
        1,
        backup_hdr_lba,
        first_usable_lba,
        last_usable_lba,
        &new_disk_guid,
        2,
        entry_array_crc,
    );
    let backup_hdr = build_gpt_header_sector(
        sec as usize,
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &new_disk_guid,
        backup_arr_lba,
        entry_array_crc,
    );
    let protective_mbr = build_protective_mbr_sector(sec as usize, total_lbas);

    // Mandatory independent in-memory self-check before emitting any write plan.
    verify_gpt_image_in_memory(
        &protective_mbr,
        &primary_hdr,
        &entry_array,
        &entry_array,
        &backup_hdr,
        total_lbas,
        logical_sector_size,
    )?;

    // Crash-safe order: Backup Array -> Backup Header -> Primary Array -> Primary Header -> LBA 0 Protective MBR.
    let write_steps = vec![
        SectorWriteStep::new(
            "gpt_backup_array",
            backup_arr_lba * sec_u64,
            entry_array.clone(),
            false,
        ),
        SectorWriteStep::new(
            "gpt_backup_header",
            backup_hdr_lba * sec_u64,
            backup_hdr,
            true,
        ),
        SectorWriteStep::new("gpt_primary_array", 2 * sec_u64, entry_array, false),
        SectorWriteStep::new("gpt_primary_header", sec_u64, primary_hdr, true),
        SectorWriteStep::new("protective_mbr_lba0", 0, protective_mbr, true),
    ];

    Ok(ClonedGptImage {
        logical_sector_size,
        total_lbas,
        first_usable_lba,
        last_usable_lba,
        new_disk_guid,
        new_disk_id: format_mixed_endian_guid(&new_disk_guid),
        new_unique_partition_guids,
        expected_partitions,
        write_steps,
    })
}

/// Pure in-memory MBR layout synthesizer for `CloneDisk`.
///
/// Guarantees:
/// - Hard-rejects 4Kn (`logical_sector_size != 512`), >4 primary partitions, and >2 TiB bounds.
/// - Generates a fresh 32-bit disk signature satisfying `new_sig != 0 && new_sig != src_sig`.
/// - When `preserve_mbr_bootstrap == true`, preserves source LBA 0 `0..440` bootstrap code verbatim
///   while replacing ONLY `0x1B8..0x1BC` (`440..444`) signature and `0x1BE..0x1FE` (`446..510`)
///   partition entries (Step A0-2).
pub fn build_cloned_mbr_layout<F>(
    partitions: &[ClonePartitionPlan],
    source_lba0: Option<&[u8]>,
    source_disk_signature: Option<u32>,
    preserve_mbr_bootstrap: bool,
    total_lbas: u64,
    logical_sector_size: u32,
    mut rng4: F,
) -> Result<ClonedMbrImage, CloneCodecError>
where
    F: FnMut() -> Result<[u8; 4], String>,
{
    if logical_sector_size != 512 {
        return Err(CloneCodecError::Mbr4knUnsupported {
            logical_sector_size,
        });
    }
    let sec_u64 = 512u64;

    let mut active: Vec<&ClonePartitionPlan> = partitions
        .iter()
        .filter(|p| p.strategy != ClonePartitionStrategy::SkipUnallocated)
        .collect();
    if active.is_empty() {
        return Err(CloneCodecError::InvalidPlan(
            "CloneDisk MBR 布局缺少有效分区".to_string(),
        ));
    }
    if active.len() > 4 {
        return Err(CloneCodecError::MbrTooManyPartitions {
            count: active.len(),
        });
    }
    active.sort_by_key(|p| p.target_offset);

    let mut mbr_entries: Vec<(u64, u64, u8, bool, u64, u64)> = Vec::with_capacity(active.len());
    for part in &active {
        if part.target_offset < ONE_MIB
            || !part.target_offset.is_multiple_of(sec_u64)
            || part.target_length == 0
            || !part.target_length.is_multiple_of(sec_u64)
        {
            return Err(CloneCodecError::InvalidPlan(format!(
                "MBR 目标分区几何非法：offset={}, len={}",
                part.target_offset, part.target_length
            )));
        }
        let start_lba = part.target_offset / sec_u64;
        let sector_count = part.target_length / sec_u64;
        let end_lba_incl = start_lba
            .checked_add(sector_count.saturating_sub(1))
            .ok_or_else(|| CloneCodecError::MbrExceeds2TbLimit("MBR 分区结束 LBA 溢出".to_string()))?;
        if end_lba_incl >= total_lbas {
            return Err(CloneCodecError::InvalidPlan(format!(
                "MBR 目标分区结束 LBA（{end_lba_incl}）超出磁盘总扇区数（{total_lbas}）"
            )));
        }
        if start_lba > MBR_MAX_U32_LBA
            || sector_count > MBR_MAX_U32_LBA
            || end_lba_incl > MBR_MAX_U32_LBA
        {
            return Err(CloneCodecError::MbrExceeds2TbLimit(format!(
                "MBR 目标分区超出 2 TiB（u32 LBA）硬上限：start={start_lba}, count={sector_count}, end={end_lba_incl}"
            )));
        }
        let mbr_type = part.mbr_type.unwrap_or_else(|| match part.filesystem_hint.as_deref() {
            Some(fs) if fs.trim().eq_ignore_ascii_case("fat32") => 0x0C,
            _ => 0x07,
        });
        if matches!(mbr_type, 0x00 | 0x05 | 0x0F | 0x42 | 0x85 | 0xEE | 0xEF) {
            return Err(CloneCodecError::InvalidPlan(format!(
                "MBR 分区类型 0x{mbr_type:02X} 受禁（扩展容器/LDM/GPT 保护槽）"
            )));
        }
        mbr_entries.push((
            start_lba,
            sector_count,
            mbr_type,
            part.mbr_bootable,
            part.target_offset,
            part.target_length,
        ));
    }

    for w in mbr_entries.windows(2) {
        let prev_end = w[0].0 + w[0].1 - 1;
        if prev_end >= w[1].0 {
            return Err(CloneCodecError::InvalidPlan(format!(
                "MBR 目标分区区间存在重叠：[{}, {prev_end}] 与 [{}, ...]",
                w[0].0, w[1].0
            )));
        }
    }

    let src_sig = source_disk_signature.unwrap_or_else(|| {
        source_lba0
            .filter(|b| b.len() >= 444)
            .map(|b| u32::from_le_bytes(b[440..444].try_into().unwrap()))
            .unwrap_or(0)
    });

    let mut new_sig = 0u32;
    for _ in 0..MAX_UNIQUE_ID_ATTEMPTS {
        let candidate = u32::from_le_bytes(rng4().map_err(CloneCodecError::RngFailed)?);
        if candidate != 0 && candidate != src_sig {
            new_sig = candidate;
            break;
        }
    }
    if new_sig == 0 || new_sig == src_sig {
        return Err(CloneCodecError::DiskSignatureCollision(format!(
            "无法生成与源盘签名（0x{src_sig:08X}）不同且非零的新 32-bit MBR 签名"
        )));
    }

    let mut mbr = vec![0u8; 512];
    if preserve_mbr_bootstrap {
        let Some(src_bytes) = source_lba0.filter(|b| b.len() >= 512) else {
            return Err(CloneCodecError::MissingSourceMbrBootstrap);
        };
        // Step A0-2: preserve source LBA 0 bytes 0..440 verbatim.
        mbr[0..440].copy_from_slice(&src_bytes[0..440]);
    }

    // Replace 0x1B8..0x1BC (440..444) with the new 4-byte disk signature.
    mbr[440..444].copy_from_slice(&new_sig.to_le_bytes());
    mbr[444..446].copy_from_slice(&[0x00, 0x00]);

    let mut expected_partitions = Vec::with_capacity(mbr_entries.len());
    for (slot_idx, &(start_lba, sector_count, mbr_type, bootable, byte_off, byte_len)) in
        mbr_entries.iter().enumerate()
    {
        let base = 446 + slot_idx * 16;
        let end_lba_incl = start_lba + sector_count - 1;
        mbr[base] = if bootable { 0x80 } else { 0x00 };
        mbr[base + 1..base + 4].copy_from_slice(&lba_to_mbr_chs(start_lba));
        mbr[base + 4] = mbr_type;
        mbr[base + 5..base + 8].copy_from_slice(&lba_to_mbr_chs(end_lba_incl));
        mbr[base + 8..base + 12].copy_from_slice(&(start_lba as u32).to_le_bytes());
        mbr[base + 12..base + 16].copy_from_slice(&(sector_count as u32).to_le_bytes());
        expected_partitions.push((byte_off, byte_len));
    }

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let write_steps = vec![SectorWriteStep::new("cloned_mbr_lba0", 0, mbr, true)];

    Ok(ClonedMbrImage {
        logical_sector_size,
        total_lbas,
        new_disk_signature: new_sig,
        new_disk_id: format!("0x{new_sig:08x}"),
        expected_partitions,
        write_steps,
    })
}

/// Coalesces LSB-first cluster allocation bitmap runs into large contiguous [`ByteExtent`]s,
/// bridging tiny free gaps (`<= max_gap_merge_bytes`) while splitting extents at `max_extent_bytes`.
///
/// Only the first `total_clusters` bits of `bitmap_bytes` are inspected so padding bits in the
/// final byte of `$Bitmap` are never mistaken for allocated clusters.
pub fn merge_bitmap_runs_into_extents_bounded(
    bitmap_bytes: &[u8],
    total_clusters: u64,
    cluster_size: u64,
    max_extent_bytes: u64,
    max_gap_merge_bytes: u64,
) -> Vec<ByteExtent> {
    if bitmap_bytes.is_empty() || total_clusters == 0 || cluster_size == 0 {
        return Vec::new();
    }
    let max_bits_in_buf = (bitmap_bytes.len() as u64).saturating_mul(8);
    let effective_clusters = total_clusters.min(max_bits_in_buf);
    if effective_clusters == 0 {
        return Vec::new();
    }
    // Always allow at least one cluster per extent, rounded down to a cluster multiple.
    let effective_max = if max_extent_bytes < cluster_size {
        cluster_size
    } else {
        (max_extent_bytes / cluster_size) * cluster_size
    };

    let mut out: Vec<ByteExtent> = Vec::new();
    let mut cur_start: Option<u64> = None;
    let mut cur_end: u64 = 0;

    let mut push_allocated_run = |run_start_byte: u64, run_end_byte: u64| {
        if run_end_byte <= run_start_byte {
            return;
        }
        let mut r_start = run_start_byte;
        if let Some(c_start) = cur_start {
            let gap = r_start.saturating_sub(cur_end);
            let can_merge = gap <= max_gap_merge_bytes
                && r_start.saturating_sub(c_start) < effective_max;
            if can_merge {
                // Bridge the gap into the active extent without ever emitting trailing gap bytes.
                let mut span_start = c_start;
                while run_end_byte.saturating_sub(span_start) > effective_max {
                    out.push(ByteExtent {
                        offset: span_start,
                        length: effective_max,
                    });
                    span_start += effective_max;
                }
                cur_start = Some(span_start);
                cur_end = run_end_byte;
                return;
            }
            // Flush current extent before starting a new one.
            out.push(ByteExtent {
                offset: c_start,
                length: cur_end - c_start,
            });
            cur_start = None;
        }

        while run_end_byte.saturating_sub(r_start) > effective_max {
            out.push(ByteExtent {
                offset: r_start,
                length: effective_max,
            });
            r_start += effective_max;
        }
        cur_start = Some(r_start);
        cur_end = run_end_byte;
    };

    let mut run_start_cluster: Option<u64> = None;
    let full_bytes = (effective_clusters / 8) as usize;
    let rem_bits = (effective_clusters % 8) as u8;

    for (byte_idx, &b) in bitmap_bytes[..full_bytes].iter().enumerate() {
        let base_cluster = (byte_idx as u64) * 8;
        if b == 0x00 {
            if let Some(rs) = run_start_cluster.take() {
                push_allocated_run(rs * cluster_size, base_cluster * cluster_size);
            }
            continue;
        }
        if b == 0xFF {
            if run_start_cluster.is_none() {
                run_start_cluster = Some(base_cluster);
            }
            continue;
        }
        for bit in 0..8u8 {
            let cluster = base_cluster + u64::from(bit);
            if (b & (1u8 << bit)) != 0 {
                if run_start_cluster.is_none() {
                    run_start_cluster = Some(cluster);
                }
            } else if let Some(rs) = run_start_cluster.take() {
                push_allocated_run(rs * cluster_size, cluster * cluster_size);
            }
        }
    }

    if rem_bits > 0 {
        let b = bitmap_bytes[full_bytes];
        let base_cluster = (full_bytes as u64) * 8;
        for bit in 0..rem_bits {
            let cluster = base_cluster + u64::from(bit);
            if (b & (1u8 << bit)) != 0 {
                if run_start_cluster.is_none() {
                    run_start_cluster = Some(cluster);
                }
            } else if let Some(rs) = run_start_cluster.take() {
                push_allocated_run(rs * cluster_size, cluster * cluster_size);
            }
        }
    }

    if let Some(rs) = run_start_cluster.take() {
        push_allocated_run(rs * cluster_size, effective_clusters * cluster_size);
    }
    if let Some(c_start) = cur_start {
        if cur_end > c_start {
            out.push(ByteExtent {
                offset: c_start,
                length: cur_end - c_start,
            });
        }
    }
    out
}

/// Coalesces LSB-first bitmap runs across all `bitmap_bytes.len() * 8` cluster bits into
/// contiguous [`ByteExtent`]s (bridging gaps `<= max_gap_merge_bytes`, capped at `max_extent_bytes`).
pub fn merge_bitmap_runs_into_extents(
    bitmap_bytes: &[u8],
    cluster_size: u64,
    max_extent_bytes: u64,
    max_gap_merge_bytes: u64,
) -> Vec<ByteExtent> {
    let total_clusters = (bitmap_bytes.len() as u64).saturating_mul(8);
    merge_bitmap_runs_into_extents_bounded(
        bitmap_bytes,
        total_clusters,
        cluster_size,
        max_extent_bytes,
        max_gap_merge_bytes,
    )
}

/// Validates NTFS Primary `$Boot` signature (`"NTFS    "` + `0x55AA`) and patches BPB
/// `HiddenSectors` (`0x1C..0x20`) to `new_start_lba` clamped to `u32::MAX` (matching Windows).
pub fn patch_ntfs_boot_sector_hidden_sectors(
    boot_sector: &mut [u8],
    new_start_lba: u64,
) -> Result<u32, CloneCodecError> {
    if boot_sector.len() < 512 {
        return Err(CloneCodecError::InvalidNtfsBootSector(format!(
            "NTFS 引导扇区长度不足 512 字节（实际 {} 字节）",
            boot_sector.len()
        )));
    }
    if &boot_sector[3..11] != b"NTFS    " {
        return Err(CloneCodecError::InvalidNtfsBootSector(
            "引导扇区 OEM ID 不是 \"NTFS    \"".to_string(),
        ));
    }
    if boot_sector[510..512] != [0x55, 0xAA] {
        return Err(CloneCodecError::InvalidNtfsBootSector(
            "NTFS 引导扇区缺少 0x55AA 尾部签名".to_string(),
        ));
    }
    let bps = u32::from(u16::from_le_bytes([boot_sector[11], boot_sector[12]]));
    let sanitized_bps = sanitize_sector_size(bps).ok_or_else(|| {
        CloneCodecError::InvalidNtfsBootSector(format!(
            "NTFS BPB BytesPerSector 非法：{bps}"
        ))
    })?;
    let clamped = compute_ntfs_hidden_sectors(
        new_start_lba.saturating_mul(u64::from(sanitized_bps)),
        sanitized_bps,
    );
    // Double-check direct LBA clamp in case `new_start_lba * bps` saturated u64.
    let final_hidden = new_start_lba.min(u64::from(u32::MAX)) as u32;
    debug_assert_eq!(
        if new_start_lba <= u64::from(u32::MAX) {
            clamped
        } else {
            u32::MAX
        },
        final_hidden
    );
    boot_sector[0x1C..0x20].copy_from_slice(&final_hidden.to_le_bytes());
    Ok(final_hidden)
}

/// Parses NTFS BPB geometry from Primary `$Boot` to compute the exact `$Bitmap` coverage,
/// tail unaligned remainder `[TotalClusters*BPC, NumberSectors*BPS)`, and Backup `$Boot` offset
/// `NumberSectors * BPS` (Step A0-1).
pub fn parse_ntfs_boot_geometry(boot_sector: &[u8]) -> Result<NtfsBootGeometry, CloneCodecError> {
    if boot_sector.len() < 512
        || &boot_sector[3..11] != b"NTFS    "
        || boot_sector[510..512] != [0x55, 0xAA]
    {
        return Err(CloneCodecError::InvalidNtfsBootSector(
            "无法解析 NTFS BPB：缺少合法 \"NTFS    \" 或 0x55AA 签名".to_string(),
        ));
    }
    let bps_raw = u32::from(u16::from_le_bytes([boot_sector[11], boot_sector[12]]));
    let bytes_per_sector = sanitize_sector_size(bps_raw).ok_or_else(|| {
        CloneCodecError::InvalidNtfsBootSector(format!(
            "NTFS BPB BytesPerSector 不受支持：{bps_raw}"
        ))
    })?;
    let spc_byte = boot_sector[13];
    let sectors_per_cluster: u32 = if (1..=128).contains(&spc_byte) && spc_byte.is_power_of_two()
    {
        u32::from(spc_byte)
    } else if spc_byte >= 0xF4 {
        let shift = (-(spc_byte as i8)) as u32;
        1u32 << shift
    } else {
        return Err(CloneCodecError::InvalidNtfsBootSector(format!(
            "NTFS BPB SectorsPerCluster 非法：0x{spc_byte:02X}"
        )));
    };
    let bytes_per_cluster = u64::from(bytes_per_sector)
        .checked_mul(u64::from(sectors_per_cluster))
        .ok_or_else(|| CloneCodecError::InvalidNtfsBootSector("NTFS 簇大小溢出".to_string()))?;
    let number_sectors = u64::from_le_bytes(boot_sector[0x28..0x30].try_into().unwrap());
    if number_sectors == 0 {
        return Err(CloneCodecError::InvalidNtfsBootSector(
            "NTFS BPB NumberSectors 不能为 0".to_string(),
        ));
    }
    let total_clusters = number_sectors / u64::from(sectors_per_cluster);
    let tail_remainder_offset = total_clusters
        .checked_mul(bytes_per_cluster)
        .ok_or_else(|| {
            CloneCodecError::InvalidNtfsBootSector("NTFS TotalClusters*BPC 溢出".to_string())
        })?;
    let backup_boot_sector_offset = number_sectors
        .checked_mul(u64::from(bytes_per_sector))
        .ok_or_else(|| {
            CloneCodecError::InvalidNtfsBootSector("NTFS NumberSectors*BPS 溢出".to_string())
        })?;
    let tail_remainder_length = backup_boot_sector_offset.saturating_sub(tail_remainder_offset);

    Ok(NtfsBootGeometry {
        bytes_per_sector,
        sectors_per_cluster,
        bytes_per_cluster,
        number_sectors,
        total_clusters,
        tail_remainder_offset,
        tail_remainder_length,
        backup_boot_sector_offset,
    })
}
