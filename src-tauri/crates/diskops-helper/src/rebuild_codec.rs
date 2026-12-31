//! Pure cross-platform partition-table rebuild synthesizer for Batch 3B (`RebuildPartitionTable`).
//!
//! Security & correctness invariants:
//! - State B (`preserve_existing_partitions == true`) preserves existing GPT `DiskGUID` and ALL
//!   occupied 128-byte GPT partition entries byte-for-byte (never regenerating `UniquePartitionGUID`,
//!   partition name, attributes, or type GUID for surviving partitions).
//! - State B MBR preserves bytes `0..444` (bootstrap code + 4-byte disk signature) and all
//!   existing 16-byte slots byte-for-byte, and hard-blocks any new primary slot that overlaps any
//!   existing MBR extended partition container (`0x05`/`0x0F`/`0x85`).
//! - Never synthesizes EBR chains; rejects 4Kn MBR, >4 MBR primary slots, and >2 TiB MBR bounds.
//! - Reuses `convert_codec`'s GPT header/MBR builders and `compute_gpt_wipe_steps` zero-overlap proof.
//! - Always orders GPT commits with Protective MBR (LBA 0) strictly LAST.

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::{
    crc32_ieee, parse_rfc4122_guid_mixed_endian, sanitize_sector_size, RebuildPartitionFsHint,
    RebuildPartitionSpec,
};

use crate::block_device::BlockDevice;
use crate::convert_codec::{
    build_gpt_header_sector, build_protective_mbr_sector, compute_gpt_bounds,
    compute_gpt_wipe_steps, encode_utf16le_name, format_mixed_endian_guid,
    guid_v4_from_random_bytes, lba_to_mbr_chs, read_and_parse_gpt_table, read_mbr_and_ebr_chain,
    ConvertCodecError, SectorWriteStep, GPT_HEADER_SIZE_BYTES, GPT_REVISION_1_0,
    GPT_STANDARD_ARRAY_BYTES, GPT_STANDARD_ENTRY_SIZE, GPT_STANDARD_NUM_ENTRIES,
    GPT_TYPE_BASIC_DATA, GPT_TYPE_LDM_DATA, GPT_TYPE_LDM_META, GPT_TYPE_STORAGE_SPACES,
    MBR_MAX_U32_LBA,
};

/// Structured failure emitted by the pure `RebuildPartitionTable` synthesizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildCodecError {
    Convert(ConvertCodecError),
    InvalidCandidate(String),
    SlotExhausted(String),
    OverlapDetected(String),
    UnsupportedGuidOrType(String),
    Mbr4knUnsupported { logical_sector_size: u32 },
    GptSelfVerifyFailed(String),
}

impl RebuildCodecError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Convert(e) => e.error_code(),
            Self::InvalidCandidate(_) => "INVALID_REBUILD_CANDIDATE",
            Self::SlotExhausted(_) => "PARTITION_SLOTS_EXHAUSTED",
            Self::OverlapDetected(_) => "PARTITION_OVERLAP_BLOCKED",
            Self::UnsupportedGuidOrType(_) => "UNSUPPORTED_PARTITION_TYPE_FOR_REBUILD",
            Self::Mbr4knUnsupported { .. } => "MBR_4KN_UNSUPPORTED",
            Self::GptSelfVerifyFailed(_) => "GPT_SELF_VERIFY_FAILED",
        }
    }
}

impl fmt::Display for RebuildCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Convert(e) => write!(f, "{e}"),
            Self::InvalidCandidate(m)
            | Self::SlotExhausted(m)
            | Self::OverlapDetected(m)
            | Self::UnsupportedGuidOrType(m)
            | Self::GptSelfVerifyFailed(m) => f.write_str(m),
            Self::Mbr4knUnsupported {
                logical_sector_size,
            } => write!(
                f,
                "拒绝在 {logical_sector_size}B 逻辑扇区（4Kn）磁盘上构建 MBR 分区表"
            ),
        }
    }
}

impl std::error::Error for RebuildCodecError {}

impl From<ConvertCodecError> for RebuildCodecError {
    fn from(value: ConvertCodecError) -> Self {
        Self::Convert(value)
    }
}

/// Verified GPT write plan synthesized by [`prepare_rebuilt_gpt_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltGptImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_id: String,
    pub preserved_existing_count: u32,
    pub added_partition_count: u32,
    /// ALL expected `(starting_offset_bytes, partition_length_bytes)` after writeback (existing + added).
    pub expected_partitions: Vec<(u64, u64)>,
    /// Crash-safe ordered writes: Backup Array -> Backup Header [flush] -> Primary Array ->
    /// Primary Header [flush] -> Protective MBR (LBA 0) [flush].
    pub write_steps: Vec<SectorWriteStep>,
}

/// Verified MBR write plan synthesized by [`prepare_rebuilt_mbr_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltMbrImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub disk_id: String,
    pub preserved_existing_count: u32,
    pub added_partition_count: u32,
    pub old_gpt_wiped: bool,
    /// ALL expected non-container/non-ebr-link `(starting_offset_bytes, partition_length_bytes)`.
    pub expected_partitions: Vec<(u64, u64)>,
    /// Ordered writes/wipes: optional stale GPT wipe [flush] -> MBR (LBA 0) [flush].
    pub write_steps: Vec<SectorWriteStep>,
}

fn is_forbidden_gpt_type_guid(guid: &[u8; 16]) -> bool {
    *guid == GPT_TYPE_LDM_META || *guid == GPT_TYPE_LDM_DATA || *guid == GPT_TYPE_STORAGE_SPACES
}

fn is_valid_protective_mbr(lba0: &[u8], total_lbas: u64) -> bool {
    if lba0.len() < 512 || lba0[510..512] != [0x55, 0xAA] {
        return false;
    }
    let mut ee_count = 0usize;
    let mut ee_start = 0u32;
    let mut ee_len = 0u32;
    for slot in 0..4usize {
        let b = 446 + slot * 16;
        let pty = lba0[b + 4];
        if pty == 0xEE {
            ee_count += 1;
            ee_start = u32::from_le_bytes(lba0[b + 8..b + 12].try_into().unwrap());
            ee_len = u32::from_le_bytes(lba0[b + 12..b + 16].try_into().unwrap());
        } else if pty != 0 {
            return false;
        }
    }
    let expected_len = (total_lbas.saturating_sub(1)).min(MBR_MAX_U32_LBA) as u32;
    ee_count == 1 && ee_start == 1 && ee_len > 0 && ee_len <= expected_len
}

fn is_valid_gpt_header_basic(hdr: &[u8]) -> bool {
    if hdr.len() < GPT_HEADER_SIZE_BYTES || &hdr[0..8] != b"EFI PART" {
        return false;
    }
    let hsz = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if !(GPT_HEADER_SIZE_BYTES..=hdr.len()).contains(&hsz) {
        return false;
    }
    let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let mut tmp = hdr[..hsz].to_vec();
    tmp[16..20].fill(0);
    crc32_ieee(&tmp) == stored_crc
}

#[allow(clippy::too_many_arguments)]
fn verify_rebuilt_gpt_header(
    hdr: &[u8],
    expected_my_lba: u64,
    expected_alt_lba: u64,
    expected_first_usable: u64,
    expected_last_usable: u64,
    expected_entry_lba: u64,
    expected_disk_guid: &[u8; 16],
    expected_array_crc: u32,
) -> Result<(), RebuildCodecError> {
    if hdr.len() < GPT_HEADER_SIZE_BYTES || &hdr[0..8] != b"EFI PART" {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "GPT 头签名不是 \"EFI PART\"".to_string(),
        ));
    }
    let rev = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let hsz = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if rev != GPT_REVISION_1_0 || hsz != GPT_HEADER_SIZE_BYTES {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "GPT 头版本或长度不符合 UEFI 1.0 规范".to_string(),
        ));
    }
    let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let mut tmp = hdr[..hsz].to_vec();
    tmp[16..20].fill(0);
    if crc32_ieee(&tmp) != stored_crc {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "GPT HeaderCRC32 自检失败".to_string(),
        ));
    }
    let my_lba = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let alt_lba = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let first_u = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let last_u = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let disk_guid: [u8; 16] = hdr[56..72].try_into().unwrap();
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let arr_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());
    if my_lba != expected_my_lba
        || alt_lba != expected_alt_lba
        || first_u != expected_first_usable
        || last_u != expected_last_usable
        || &disk_guid != expected_disk_guid
        || entry_lba != expected_entry_lba
        || num_entries != GPT_STANDARD_NUM_ENTRIES
        || entry_sz != GPT_STANDARD_ENTRY_SIZE
        || arr_crc != expected_array_crc
    {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "主备 GPT 头镜像字段与预期不一致".to_string(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_rebuilt_gpt_in_memory(
    protective_mbr: &[u8],
    primary_header: &[u8],
    primary_array: &[u8],
    backup_array: &[u8],
    backup_header: &[u8],
    total_lbas: u64,
    array_sectors: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
) -> Result<(), RebuildCodecError> {
    if !is_valid_protective_mbr(protective_mbr, total_lbas) {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "Protective MBR 自检失败（非合法纯 0xEE 保护 MBR）".to_string(),
        ));
    }
    if primary_array != backup_array || primary_array.len() != GPT_STANDARD_ARRAY_BYTES {
        return Err(RebuildCodecError::GptSelfVerifyFailed(
            "主备 GPT 分区数组字节不一致或长度异常".to_string(),
        ));
    }
    let arr_crc = crc32_ieee(primary_array);
    let backup_hdr_lba = total_lbas - 1;
    let backup_arr_lba = backup_hdr_lba - array_sectors;

    verify_rebuilt_gpt_header(
        primary_header,
        1,
        backup_hdr_lba,
        first_usable_lba,
        last_usable_lba,
        2,
        disk_guid,
        arr_crc,
    )?;
    verify_rebuilt_gpt_header(
        backup_header,
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        backup_arr_lba,
        disk_guid,
        arr_crc,
    )?;

    let mut ranges = Vec::new();
    let mut seen_guids = BTreeSet::new();
    for entry in primary_array.as_chunks::<GPT_STANDARD_ENTRY_SIZE>().0 {
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_guid: [u8; 16] = entry[0..16].try_into().unwrap();
        if is_forbidden_gpt_type_guid(&type_guid) {
            return Err(RebuildCodecError::UnsupportedGuidOrType(
                "GPT 自检拦截到 LDM 或 Storage Spaces 分区类型 GUID".to_string(),
            ));
        }
        let unique: [u8; 16] = entry[16..32].try_into().unwrap();
        if unique.iter().all(|&b| b == 0) || !seen_guids.insert(unique) {
            return Err(RebuildCodecError::GptSelfVerifyFailed(
                "GPT 分区 UniquePartitionGUID 为空或重复".to_string(),
            ));
        }
        let start = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let end = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        if start < first_usable_lba || end > last_usable_lba || end < start {
            return Err(RebuildCodecError::GptSelfVerifyFailed(format!(
                "GPT 分区区间 [{start}, {end}] 越出可用区间 [{first_usable_lba}, {last_usable_lba}]"
            )));
        }
        ranges.push((start, end));
    }
    ranges.sort_by_key(|&(s, _)| s);
    for w in ranges.windows(2) {
        if w[0].1 >= w[1].0 {
            return Err(RebuildCodecError::OverlapDetected(format!(
                "GPT 分区区间发生重叠：[{}, {}] 与 [{}, {}]",
                w[0].0, w[0].1, w[1].0, w[1].1
            )));
        }
    }
    Ok(())
}

fn spec_to_lba_span(
    spec: &RebuildPartitionSpec,
    logical_sector_size: u32,
) -> Result<(u64, u64, u64), RebuildCodecError> {
    let sec_u64 = u64::from(logical_sector_size);
    if spec.starting_offset == 0
        || spec.partition_length == 0
        || !spec.starting_offset.is_multiple_of(sec_u64)
        || !spec.partition_length.is_multiple_of(sec_u64)
    {
        return Err(RebuildCodecError::InvalidCandidate(format!(
            "候选分区（offset=0x{:X}, len={}B）未按逻辑扇区大小 {logical_sector_size}B 对齐或长度为 0",
            spec.starting_offset, spec.partition_length
        )));
    }
    let start_lba = spec.starting_offset / sec_u64;
    let sector_count = spec.partition_length / sec_u64;
    let end_lba_inclusive = start_lba
        .checked_add(sector_count.saturating_sub(1))
        .ok_or_else(|| RebuildCodecError::InvalidCandidate("候选分区结束 LBA 溢出".to_string()))?;
    Ok((start_lba, sector_count, end_lba_inclusive))
}

fn resolve_mbr_type_for_spec(spec: &RebuildPartitionSpec) -> Result<u8, RebuildCodecError> {
    if spec.fs_hint == RebuildPartitionFsHint::BackupGptPreserved {
        return Err(RebuildCodecError::UnsupportedGuidOrType(
            "MBR 分区表不支持写入 BackupGptPreserved 候选".to_string(),
        ));
    }
    if let Some(ty) = spec.mbr_type {
        if matches!(ty, 0x06 | 0x07 | 0x0B | 0x0C | 0x0E | 0x83) {
            return Ok(ty);
        }
        return Err(RebuildCodecError::UnsupportedGuidOrType(format!(
            "非白名单 MBR 分区类型码：0x{ty:02X}"
        )));
    }
    Ok(match spec.fs_hint {
        RebuildPartitionFsHint::Ntfs | RebuildPartitionFsHint::Exfat => 0x07,
        RebuildPartitionFsHint::Fat32 => 0x0C,
        RebuildPartitionFsHint::BackupGptPreserved => unreachable!(),
    })
}

/// Pure in-memory synthesizer for `RebuildPartitionTable` targeting GPT.
///
/// - When `preserve_existing_partitions == true` (State B): preserves existing `DiskGUID` and
///   every occupied 128-byte GPT entry byte-for-byte; appends `partitions_to_add` strictly into
///   all-zero empty slots.
/// - When `preserve_existing_partitions == false` (State A): optionally preserves
///   `preserved_gpt_disk_guid` (from a verified Tier 0 Backup GPT) or generates a new v4 GUID.
pub fn prepare_rebuilt_gpt_table<D, F>(
    device: &mut D,
    preserve_existing_partitions: bool,
    preserved_gpt_disk_guid: Option<&str>,
    partitions_to_add: &[RebuildPartitionSpec],
    mut rng16: F,
) -> Result<RebuiltGptImage, RebuildCodecError>
where
    D: BlockDevice,
    F: FnMut() -> Result<[u8; 16], String>,
{
    if partitions_to_add.is_empty() {
        return Err(RebuildCodecError::InvalidCandidate(
            "partitions_to_add 不能为空".to_string(),
        ));
    }
    let logical_sector_size = device.logical_sector_size();
    let sec = sanitize_sector_size(logical_sector_size).ok_or_else(|| {
        RebuildCodecError::InvalidCandidate(format!(
            "不支持的逻辑扇区大小：{logical_sector_size}"
        ))
    })?;
    let sec_u64 = u64::from(sec);
    let total_lbas = device.disk_length_bytes() / sec_u64;
    let (array_sectors, std_first_usable, std_last_usable) =
        compute_gpt_bounds(total_lbas, logical_sector_size)?;

    let mut entry_array = vec![0u8; GPT_STANDARD_ARRAY_BYTES];
    let mut occupied_lba_ranges: Vec<(u64, u64)> = Vec::new();
    let mut used_unique_guids: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut empty_slots: Vec<usize> = Vec::new();
    let mut expected_partitions: Vec<(u64, u64)> = Vec::new();
    let mut preserved_existing_count = 0u32;

    let (disk_guid, first_usable_lba, last_usable_lba, protective_mbr) =
        if preserve_existing_partitions {
            let mut lba0 = vec![0u8; sec as usize];
            device
                .read_exact_at(0, &mut lba0)
                .map_err(ConvertCodecError::IoReadFailed)?;
            let pmbr = if is_valid_protective_mbr(&lba0, total_lbas) {
                lba0
            } else {
                return Err(RebuildCodecError::InvalidCandidate(
                    "态 B GPT 增量重建检测到 LBA 0 不是合法纯 0xEE Protective MBR（疑似 Hybrid MBR 或已损坏）".to_string(),
                ));
            };

            let mut pri_hdr = vec![0u8; sec as usize];
            device
                .read_exact_at(sec_u64, &mut pri_hdr)
                .map_err(ConvertCodecError::IoReadFailed)?;
            if !is_valid_gpt_header_basic(&pri_hdr) {
                return Err(RebuildCodecError::InvalidCandidate(
                    "态 B GPT 增量重建检测到主 GPT 头（LBA 1）签名或 CRC32 无效".to_string(),
                ));
            }
            let entry_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap());
            let num_entries = u32::from_le_bytes(pri_hdr[80..84].try_into().unwrap()) as usize;
            let entry_sz = u32::from_le_bytes(pri_hdr[84..88].try_into().unwrap()) as usize;
            let expected_arr_crc = u32::from_le_bytes(pri_hdr[88..92].try_into().unwrap());
            let hdr_first_u = u64::from_le_bytes(pri_hdr[40..48].try_into().unwrap());
            let hdr_last_u = u64::from_le_bytes(pri_hdr[48..56].try_into().unwrap());
            let raw_disk_guid: [u8; 16] = pri_hdr[56..72].try_into().unwrap();

            if entry_lba != 2
                || num_entries != GPT_STANDARD_NUM_ENTRIES
                || entry_sz != GPT_STANDARD_ENTRY_SIZE
            {
                return Err(RebuildCodecError::InvalidCandidate(format!(
                    "态 B GPT 增量重建仅支持标准 128×128B（LBA 2 起始）分区项数组，实盘为 entry_lba={entry_lba}, num={num_entries}, size={entry_sz}"
                )));
            }
            if hdr_first_u < std_first_usable
                || hdr_last_u > std_last_usable
                || hdr_first_u > hdr_last_u
            {
                return Err(RebuildCodecError::InvalidCandidate(format!(
                    "态 B GPT 头可用区间 [{hdr_first_u}, {hdr_last_u}] 越出标准安全边界 [{std_first_usable}, {std_last_usable}]"
                )));
            }

            device
                .read_exact_at(2 * sec_u64, &mut entry_array)
                .map_err(ConvertCodecError::IoReadFailed)?;
            if crc32_ieee(&entry_array) != expected_arr_crc {
                return Err(RebuildCodecError::InvalidCandidate(
                    "态 B 主 GPT PartitionEntryArrayCRC32 校验失败，拒绝增量写回".to_string(),
                ));
            }

            for (slot_idx, entry) in entry_array
                .as_chunks::<GPT_STANDARD_ENTRY_SIZE>()
                .0
                .iter()
                .enumerate()
            {
                if entry[0..16].iter().all(|&b| b == 0) {
                    if entry.iter().all(|&b| b == 0) {
                        empty_slots.push(slot_idx);
                    }
                    continue;
                }
                let type_guid: [u8; 16] = entry[0..16].try_into().unwrap();
                if is_forbidden_gpt_type_guid(&type_guid) {
                    return Err(RebuildCodecError::UnsupportedGuidOrType(
                        "现存 GPT 分区包含 LDM 或 Storage Spaces 分区，禁止增量写回".to_string(),
                    ));
                }
                let unique_guid: [u8; 16] = entry[16..32].try_into().unwrap();
                used_unique_guids.insert(unique_guid);
                let start_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
                let end_lba_incl = u64::from_le_bytes(entry[40..48].try_into().unwrap());
                if start_lba == 0 || end_lba_incl < start_lba {
                    return Err(RebuildCodecError::InvalidCandidate(format!(
                        "现存 GPT 分区槽位 #{slot_idx} 几何非法"
                    )));
                }
                occupied_lba_ranges.push((start_lba, end_lba_incl));
                let len_lbas = end_lba_incl - start_lba + 1;
                expected_partitions.push((start_lba * sec_u64, len_lbas * sec_u64));
                preserved_existing_count += 1;
            }

            (raw_disk_guid, hdr_first_u, hdr_last_u, pmbr)
        } else {
            let guid = match preserved_gpt_disk_guid {
                Some(raw) => parse_rfc4122_guid_mixed_endian(raw).ok_or_else(|| {
                    RebuildCodecError::InvalidCandidate(
                        "preserved_gpt_disk_guid 不是合法的非零 RFC 4122 GUID".to_string(),
                    )
                })?,
                None => guid_v4_from_random_bytes(
                    rng16().map_err(ConvertCodecError::IoReadFailed)?,
                ),
            };
            empty_slots.extend(0..GPT_STANDARD_NUM_ENTRIES);
            (
                guid,
                std_first_usable,
                std_last_usable,
                build_protective_mbr_sector(sec as usize, total_lbas),
            )
        };

    used_unique_guids.insert(disk_guid);

    if partitions_to_add.len() > empty_slots.len() {
        return Err(RebuildCodecError::SlotExhausted(format!(
            "GPT 空闲槽位不足：需要 {} 个，实际仅剩 {} 个",
            partitions_to_add.len(),
            empty_slots.len()
        )));
    }

    let mut ordered_specs: Vec<&RebuildPartitionSpec> = partitions_to_add.iter().collect();
    ordered_specs.sort_by_key(|s| s.starting_offset);

    for (spec, slot_idx) in ordered_specs.into_iter().zip(empty_slots) {
        let (start_lba, sector_count, end_lba_incl) =
            spec_to_lba_span(spec, logical_sector_size)?;
        if start_lba < first_usable_lba || end_lba_incl > last_usable_lba {
            return Err(RebuildCodecError::InvalidCandidate(format!(
                "候选分区 LBA [{start_lba}, {end_lba_incl}] 越出 GPT 可用区间 [{first_usable_lba}, {last_usable_lba}]"
            )));
        }
        if occupied_lba_ranges
            .iter()
            .any(|&(es, ee)| start_lba <= ee && es <= end_lba_incl)
        {
            return Err(RebuildCodecError::OverlapDetected(format!(
                "候选分区 LBA [{start_lba}, {end_lba_incl}] 与现存或其他待重建分区重叠"
            )));
        }

        let type_guid = match spec.gpt_type_guid.as_deref() {
            Some(raw) => {
                let parsed = parse_rfc4122_guid_mixed_endian(raw).ok_or_else(|| {
                    RebuildCodecError::InvalidCandidate(
                        "候选 gpt_type_guid 不是合法的非零 RFC 4122 GUID".to_string(),
                    )
                })?;
                if is_forbidden_gpt_type_guid(&parsed) {
                    return Err(RebuildCodecError::UnsupportedGuidOrType(
                        "禁止写入 LDM 或 Storage Spaces 分区类型 GUID".to_string(),
                    ));
                }
                parsed
            }
            None => GPT_TYPE_BASIC_DATA,
        };

        let unique_guid = match spec.gpt_unique_guid.as_deref() {
            Some(raw) => {
                let parsed = parse_rfc4122_guid_mixed_endian(raw).ok_or_else(|| {
                    RebuildCodecError::InvalidCandidate(
                        "候选 gpt_unique_guid 不是合法的非零 RFC 4122 GUID".to_string(),
                    )
                })?;
                if !used_unique_guids.insert(parsed) {
                    return Err(RebuildCodecError::InvalidCandidate(
                        "候选 gpt_unique_guid 与现存分区或磁盘 GUID 冲突".to_string(),
                    ));
                }
                parsed
            }
            None => {
                let mut g = guid_v4_from_random_bytes(
                    rng16().map_err(ConvertCodecError::IoReadFailed)?,
                );
                while !used_unique_guids.insert(g) {
                    g = guid_v4_from_random_bytes(
                        rng16().map_err(ConvertCodecError::IoReadFailed)?,
                    );
                }
                g
            }
        };

        let attrs = spec.gpt_attributes.unwrap_or(0);
        let name = spec
            .gpt_name
            .as_deref()
            .unwrap_or("Basic data partition");
        let off = slot_idx * GPT_STANDARD_ENTRY_SIZE;
        entry_array[off..off + GPT_STANDARD_ENTRY_SIZE].fill(0);
        entry_array[off..off + 16].copy_from_slice(&type_guid);
        entry_array[off + 16..off + 32].copy_from_slice(&unique_guid);
        entry_array[off + 32..off + 40].copy_from_slice(&start_lba.to_le_bytes());
        entry_array[off + 40..off + 48].copy_from_slice(&end_lba_incl.to_le_bytes());
        entry_array[off + 48..off + 56].copy_from_slice(&attrs.to_le_bytes());
        entry_array[off + 56..off + 128].copy_from_slice(&encode_utf16le_name(name));

        occupied_lba_ranges.push((start_lba, end_lba_incl));
        expected_partitions.push((start_lba * sec_u64, sector_count * sec_u64));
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
        &disk_guid,
        2,
        entry_array_crc,
    );
    let backup_hdr = build_gpt_header_sector(
        sec as usize,
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_arr_lba,
        entry_array_crc,
    );

    // Mandatory independent in-memory self-verification before returning any write plan.
    verify_rebuilt_gpt_in_memory(
        &protective_mbr,
        &primary_hdr,
        &entry_array,
        &entry_array,
        &backup_hdr,
        total_lbas,
        array_sectors,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
    )?;

    expected_partitions.sort_unstable();

    // Crash-safe commit order: Backup -> flush -> Primary -> flush -> Protective MBR (LBA 0) -> flush.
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

    Ok(RebuiltGptImage {
        logical_sector_size,
        total_lbas,
        first_usable_lba,
        last_usable_lba,
        disk_id: format_mixed_endian_guid(&disk_guid),
        preserved_existing_count,
        added_partition_count: partitions_to_add.len() as u32,
        expected_partitions,
        write_steps,
    })
}

/// Pure in-memory synthesizer for `RebuildPartitionTable` targeting MBR.
///
/// - Hard-rejects 4Kn (`logical_sector_size != 512`), >4 total primary slots, and >2 TiB bounds.
/// - Never generates EBR chains.
/// - State B preserves `mbr[0..444]` (bootstrap code + disk signature) and all existing 16-byte
///   slots verbatim, and enforces zero overlap with every MBR extended container (`0x05`/`0x0F`/`0x85`).
/// - State A wipes any residual GPT metadata with a hard zero-overlap assertion before writing LBA 0.
pub fn prepare_rebuilt_mbr_table<D, F>(
    device: &mut D,
    preserve_existing_partitions: bool,
    partitions_to_add: &[RebuildPartitionSpec],
    mut rng4: F,
) -> Result<RebuiltMbrImage, RebuildCodecError>
where
    D: BlockDevice,
    F: FnMut() -> Result<[u8; 4], String>,
{
    let logical_sector_size = device.logical_sector_size();
    if logical_sector_size != 512 {
        return Err(RebuildCodecError::Mbr4knUnsupported {
            logical_sector_size,
        });
    }
    if partitions_to_add.is_empty() {
        return Err(RebuildCodecError::InvalidCandidate(
            "partitions_to_add 不能为空".to_string(),
        ));
    }

    let sec_u64 = 512u64;
    let total_lbas = device.disk_length_bytes() / sec_u64;
    let mut mbr = vec![0u8; 512];
    let mut occupied_ranges: Vec<(u64, u64)> = Vec::new();
    let mut expected_partitions: Vec<(u64, u64)> = Vec::new();
    let mut free_slots: Vec<usize> = Vec::new();
    let mut preserved_existing_count = 0u32;

    if preserve_existing_partitions {
        device
            .read_exact_at(0, &mut mbr)
            .map_err(ConvertCodecError::IoReadFailed)?;
        if mbr[510..512] != [0x55, 0xAA] {
            return Err(RebuildCodecError::InvalidCandidate(
                "态 B MBR 增量重建检测到 LBA 0 缺少 0x55AA 签名".to_string(),
            ));
        }
        if total_lbas >= 2 {
            let mut lba1 = [0u8; 512];
            if device.read_exact_at(sec_u64, &mut lba1).is_ok() && is_valid_gpt_header_basic(&lba1)
            {
                return Err(RebuildCodecError::InvalidCandidate(
                    "态 B MBR 增量重建检测到 LBA 1 存在有效 GPT 头（疑似 Hybrid MBR）".to_string(),
                ));
            }
        }

        let mut has_extended = false;
        for slot in 0..4usize {
            let base = 446 + slot * 16;
            let pty = mbr[base + 4];
            if pty == 0 {
                free_slots.push(slot);
                continue;
            }
            if pty == 0x42 {
                return Err(RebuildCodecError::UnsupportedGuidOrType(
                    "现存 MBR 包含 LDM 动态磁盘槽位（0x42），禁止增量写回".to_string(),
                ));
            }
            if pty == 0xEE {
                return Err(RebuildCodecError::UnsupportedGuidOrType(
                    "现存 MBR 包含 GPT 保护槽（0xEE），禁止按 MBR 增量写回".to_string(),
                ));
            }
            let start_lba = u32::from_le_bytes(mbr[base + 8..base + 12].try_into().unwrap()) as u64;
            let sector_count =
                u32::from_le_bytes(mbr[base + 12..base + 16].try_into().unwrap()) as u64;
            if start_lba == 0 || sector_count == 0 {
                return Err(RebuildCodecError::InvalidCandidate(format!(
                    "现存 MBR 槽位 #{slot} LBA 几何非法"
                )));
            }
            let end_excl = start_lba
                .checked_add(sector_count)
                .ok_or_else(|| RebuildCodecError::InvalidCandidate("MBR 槽位结束 LBA 溢出".to_string()))?;
            // Block overlap against the ENTIRE extended container interval [ext_start, ext_end).
            occupied_ranges.push((start_lba, end_excl));
            if matches!(pty, 0x05 | 0x0F | 0x85) {
                has_extended = true;
            } else {
                expected_partitions.push((start_lba * sec_u64, sector_count * sec_u64));
                preserved_existing_count += 1;
            }
        }

        if has_extended {
            let parsed_all = read_mbr_and_ebr_chain(device)?;
            for p in parsed_all {
                if p.is_logical {
                    expected_partitions.push((p.start_lba * sec_u64, p.sector_count * sec_u64));
                    preserved_existing_count += 1;
                }
            }
        }
    } else {
        if partitions_to_add.len() > 4 {
            return Err(RebuildCodecError::SlotExhausted(format!(
                "MBR 目标表待写入分区数（{}）超过主分区上限 4",
                partitions_to_add.len()
            )));
        }
        let mut sig = u32::from_le_bytes(rng4().map_err(ConvertCodecError::IoReadFailed)?);
        if sig == 0 {
            sig = 0x5253_4C4D;
        }
        mbr[440..444].copy_from_slice(&sig.to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        free_slots.extend(0..4);
    }

    if partitions_to_add.len() > free_slots.len() {
        return Err(RebuildCodecError::SlotExhausted(format!(
            "MBR 空闲主分区槽位不足：需要 {} 个，实际仅剩 {} 个（严禁自动生成 EBR 链）",
            partitions_to_add.len(),
            free_slots.len()
        )));
    }

    let mut ordered_specs: Vec<&RebuildPartitionSpec> = partitions_to_add.iter().collect();
    ordered_specs.sort_by_key(|s| s.starting_offset);

    let mut protected_ranges_for_wipe: Vec<(u64, u64)> = occupied_ranges.clone();
    for (spec, slot) in ordered_specs.into_iter().zip(free_slots) {
        let (start_lba, sector_count, end_lba_incl) =
            spec_to_lba_span(spec, logical_sector_size)?;
        let end_excl = start_lba
            .checked_add(sector_count)
            .ok_or_else(|| RebuildCodecError::InvalidCandidate("MBR 分区结束 LBA 溢出".to_string()))?;
        if !(1..=MBR_MAX_U32_LBA).contains(&start_lba)
            || sector_count > MBR_MAX_U32_LBA
            || end_lba_incl > MBR_MAX_U32_LBA
            || end_excl > total_lbas
        {
            return Err(RebuildCodecError::InvalidCandidate(format!(
                "候选分区 LBA [{start_lba}, {end_lba_incl}] 越出 MBR 32 位 LBA 或磁盘容量边界（total={total_lbas}）"
            )));
        }
        if occupied_ranges
            .iter()
            .any(|&(es, ee)| start_lba < ee && es < end_excl)
        {
            return Err(RebuildCodecError::OverlapDetected(format!(
                "候选主分区 LBA [{start_lba}, {end_excl}) 与现存分区、扩展分区容器（0x05/0x0F/0x85）或其他候选重叠"
            )));
        }

        let mbr_type = resolve_mbr_type_for_spec(spec)?;
        let base = 446 + slot * 16;
        mbr[base] = 0x00;
        mbr[base + 1..base + 4].copy_from_slice(&lba_to_mbr_chs(start_lba));
        mbr[base + 4] = mbr_type;
        mbr[base + 5..base + 8].copy_from_slice(&lba_to_mbr_chs(end_lba_incl));
        mbr[base + 8..base + 12].copy_from_slice(&(start_lba as u32).to_le_bytes());
        mbr[base + 12..base + 16].copy_from_slice(&(sector_count as u32).to_le_bytes());

        occupied_ranges.push((start_lba, end_excl));
        protected_ranges_for_wipe.push((start_lba, end_excl));
        expected_partitions.push((start_lba * sec_u64, sector_count * sec_u64));
    }

    let mut write_steps: Vec<SectorWriteStep> = Vec::new();
    let mut old_gpt_wiped = false;

    if !preserve_existing_partitions {
        if let Ok(stale_gpt) = read_and_parse_gpt_table(device) {
            let wipe = compute_gpt_wipe_steps(
                &stale_gpt,
                total_lbas,
                logical_sector_size,
                &protected_ranges_for_wipe,
            )?;
            if !wipe.is_empty() {
                old_gpt_wiped = true;
                write_steps.extend(wipe);
            }
        } else if let Ok((array_sectors, std_first, std_last)) =
            compute_gpt_bounds(total_lbas, logical_sector_size)
        {
            let mut lba1 = [0u8; 512];
            let has_pri_sig = device.read_exact_at(sec_u64, &mut lba1).is_ok()
                && &lba1[0..8] == b"EFI PART";
            let mut tail = [0u8; 512];
            let has_bak_sig = total_lbas >= 2
                && device
                    .read_exact_at((total_lbas - 1) * sec_u64, &mut tail)
                    .is_ok()
                && &tail[0..8] == b"EFI PART";
            if has_pri_sig || has_bak_sig {
                let bak_start = std_last.saturating_add(1).min(total_lbas);
                for &(ws, we) in &[(1u64, std_first), (bak_start, total_lbas)] {
                    for &(ps, pe) in &protected_ranges_for_wipe {
                        if ws < pe && we > ps {
                            return Err(RebuildCodecError::OverlapDetected(format!(
                                "残留 GPT 清零区段 [{ws}, {we}) 与待写回数据分区 [{ps}, {pe}) 重叠，已中止"
                            )));
                        }
                    }
                }
                if has_bak_sig && bak_start < total_lbas {
                    let bak_bytes = ((total_lbas - bak_start) * sec_u64) as usize;
                    write_steps.push(SectorWriteStep::new(
                        "wipe_gpt_backup",
                        bak_start * sec_u64,
                        vec![0u8; bak_bytes],
                        false,
                    ));
                }
                if has_pri_sig && std_first > 1 {
                    let pri_bytes = ((std_first - 1) * sec_u64) as usize;
                    let _ = array_sectors;
                    write_steps.push(SectorWriteStep::new(
                        "wipe_gpt_primary",
                        sec_u64,
                        vec![0u8; pri_bytes],
                        true,
                    ));
                } else if let Some(last) = write_steps.last_mut() {
                    last.flush_after = true;
                }
                old_gpt_wiped = !write_steps.is_empty();
            }
        }
    }

    write_steps.push(SectorWriteStep::new("mbr_lba0", 0, mbr.clone(), true));

    let sig = u32::from_le_bytes(mbr[440..444].try_into().unwrap());
    expected_partitions.sort_unstable();

    Ok(RebuiltMbrImage {
        logical_sector_size,
        total_lbas,
        disk_id: format!("0x{sig:08X}"),
        preserved_existing_count,
        added_partition_count: partitions_to_add.len() as u32,
        old_gpt_wiped,
        expected_partitions,
        write_steps,
    })
}
