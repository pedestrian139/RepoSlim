//! Tier 0 Backup GPT detector (with 4 mandatory hard gates) and tail-1 MiB LDM `PRIVHEAD` probe.

use diskops_proto::PartitionStyle;

use super::scanner::probe_vbr_spot_check;
use super::types::{
    BackupGptEntryMeta, BackupGptProbeResult, CandidateConfidence, CandidateFsKind,
    DiskSearchGeometry, PartitionCandidate, WritebackEligibility,
};
use crate::recovery::image::partition::crc32_ieee;
use crate::recovery::reader::{read_exact_unaligned, VolumeReader};

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const LDM_PRIVHEAD_SIG: &[u8; 8] = b"PRIVHEAD";
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const TAIL_LDM_SCAN_BYTES: u64 = 1_048_576;
const GPT_MAX_ENTRIES: usize = 1024;
const GPT_MIN_ENTRY_SIZE: usize = 128;
const GPT_MAX_ENTRY_SIZE: usize = 4096;

/// Mixed-endian Microsoft Basic Data GUID (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`).
pub const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];
/// Mixed-endian LDM Metadata GUID (`5808C8AA-7E8F-42E0-85D2-E1E90434CFB3`).
pub const GPT_LDM_METADATA_GUID: [u8; 16] = [
    0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3,
];
/// Mixed-endian LDM Dynamic Data GUID (`AF9B60A0-1431-4F62-BC68-3311714A69AD`).
pub const GPT_LDM_DATA_GUID: [u8; 16] = [
    0xA0, 0x60, 0x9B, 0xAF, 0x31, 0x14, 0x62, 0x4F, 0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD,
];
/// Mixed-endian Windows Storage Spaces GUID (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`).
pub const GPT_STORAGE_SPACES_GUID: [u8; 16] = [
    0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC, 0x2D,
];

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let arr: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn decode_gpt_name_utf16le(slice: &[u8]) -> Option<String> {
    let mut units = Vec::with_capacity(slice.len() / 2);
    for chunk in slice.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let text = String::from_utf16_lossy(&units).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Scans the trailing 1 MiB of the disk on 512-byte boundaries for an LDM `PRIVHEAD` signature.
pub fn detect_ldm_privhead_in_tail(
    reader: &mut dyn VolumeReader,
    geometry: &DiskSearchGeometry,
) -> bool {
    let sector = u64::from(geometry.logical_sector_size);
    if sector == 0 || !sector.is_power_of_two() || geometry.disk_size_bytes < 512 {
        return false;
    }
    let scan_len = geometry.disk_size_bytes.min(TAIL_LDM_SCAN_BYTES);
    let raw_start = geometry.disk_size_bytes - scan_len;
    let aligned_start = raw_start - (raw_start % sector);
    let read_len = geometry.disk_size_bytes.saturating_sub(aligned_start);
    let Ok(read_usize) = usize::try_from(read_len) else {
        return false;
    };
    if read_usize < 512 {
        return false;
    }
    let mut buf = vec![0u8; read_usize];
    if read_exact_unaligned(reader, aligned_start, &mut buf).is_err() {
        return false;
    }
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        if &buf[off..off + 8] == LDM_PRIVHEAD_SIG {
            return true;
        }
        off += 512;
    }
    false
}

/// Returns `true` when LBA 0 contains a valid `0x55AA` MBR with at least one non-zero,
/// non-protective (`!= 0xEE`) partition entry whose byte span fits within `disk_size`.
fn has_valid_non_empty_mbr(
    reader: &mut dyn VolumeReader,
    disk_size: u64,
    lba_size: u64,
) -> bool {
    if disk_size < 512 {
        return false;
    }
    let mut mbr = [0u8; 512];
    if read_exact_unaligned(reader, 0, &mut mbr).is_err() || mbr[510..512] != MBR_SIGNATURE {
        return false;
    }
    for slot in 0..4usize {
        let base = 446 + slot * 16;
        let part_type = mbr[base + 4];
        let Some(start_lba) = read_u32_le(&mbr, base + 8).map(u64::from) else {
            continue;
        };
        let Some(num_sectors) = read_u32_le(&mbr, base + 12).map(u64::from) else {
            continue;
        };
        if part_type == 0x00 || part_type == 0xEE || start_lba == 0 || num_sectors == 0 {
            continue;
        }
        if let (Some(start_off), Some(len)) = (
            start_lba.checked_mul(lba_size),
            num_sectors.checked_mul(lba_size),
        ) {
            if start_off
                .checked_add(len)
                .is_some_and(|end| end <= disk_size)
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when the primary GPT header at LBA 1 and its entry array both pass CRC32.
fn is_primary_gpt_intact(
    reader: &mut dyn VolumeReader,
    disk_size: u64,
    lba_size: u64,
) -> bool {
    let Ok(hdr_len_usize) = usize::try_from(lba_size) else {
        return false;
    };
    let Some(hdr_end) = lba_size.checked_add(lba_size) else {
        return false;
    };
    if hdr_end > disk_size {
        return false;
    }
    let mut hdr = vec![0u8; hdr_len_usize];
    if read_exact_unaligned(reader, lba_size, &mut hdr).is_err() {
        return false;
    }
    if &hdr[0..8] != GPT_SIGNATURE {
        return false;
    }
    let Some(header_size) = read_u32_le(&hdr, 12).map(|v| v as usize) else {
        return false;
    };
    if !(92..=hdr_len_usize).contains(&header_size) {
        return false;
    }
    let Some(stored_hdr_crc) = read_u32_le(&hdr, 16) else {
        return false;
    };
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    if crc32_ieee(&crc_buf) != stored_hdr_crc {
        return false;
    }
    if read_u64_le(&hdr, 24) != Some(1) {
        return false;
    }
    let (Some(entry_lba), Some(num_entries), Some(entry_size), Some(stored_array_crc)) = (
        read_u64_le(&hdr, 72),
        read_u32_le(&hdr, 80).map(|v| v as usize),
        read_u32_le(&hdr, 84).map(|v| v as usize),
        read_u32_le(&hdr, 88),
    ) else {
        return false;
    };
    if num_entries == 0
        || num_entries > GPT_MAX_ENTRIES
        || !(GPT_MIN_ENTRY_SIZE..=GPT_MAX_ENTRY_SIZE).contains(&entry_size)
    {
        return false;
    }
    let Some(array_offset) = entry_lba.checked_mul(lba_size) else {
        return false;
    };
    let Some(array_len_usize) = num_entries.checked_mul(entry_size) else {
        return false;
    };
    let Ok(array_len_u64) = u64::try_from(array_len_usize) else {
        return false;
    };
    if array_offset
        .checked_add(array_len_u64)
        .is_none_or(|end| end > disk_size)
    {
        return false;
    }
    let mut array_buf = vec![0u8; array_len_usize];
    if read_exact_unaligned(reader, array_offset, &mut array_buf).is_err() {
        return false;
    }
    crc32_ieee(&array_buf) == stored_array_crc
}

/// Probes the trailing Backup GPT header/array and applies all 4 Tier 0 hard gates,
/// plus tail 1 MiB LDM `PRIVHEAD` detection.
pub fn probe_backup_gpt_and_ldm(
    reader: &mut dyn VolumeReader,
    geometry: &DiskSearchGeometry,
) -> BackupGptProbeResult {
    let mut result = BackupGptProbeResult {
        tier0_available: false,
        disk_guid: None,
        first_usable_lba: None,
        last_usable_lba: None,
        candidates: Vec::new(),
        ldm_detected: detect_ldm_privhead_in_tail(reader, geometry),
        storage_spaces_detected: false,
        warnings: Vec::new(),
    };

    if result.ldm_detected {
        result
            .warnings
            .push("盘尾 1 MiB 检测到 LDM PRIVHEAD 动态磁盘签名，已拦截自动写回方案".to_string());
    }

    let lba_size = u64::from(geometry.logical_sector_size);
    if lba_size == 0 || !lba_size.is_power_of_two() || !(512..=4096).contains(&lba_size) {
        return result;
    }
    let total_lbas = geometry.disk_size_bytes / lba_size;
    if total_lbas < 4 {
        return result;
    }
    let last_lba = total_lbas - 1;
    let Ok(hdr_len_usize) = usize::try_from(lba_size) else {
        return result;
    };
    let Some(bk_hdr_off) = last_lba.checked_mul(lba_size) else {
        return result;
    };
    if bk_hdr_off
        .checked_add(lba_size)
        .is_none_or(|end| end > geometry.disk_size_bytes)
    {
        return result;
    }

    let mut hdr = vec![0u8; hdr_len_usize];
    if read_exact_unaligned(reader, bk_hdr_off, &mut hdr).is_err() {
        return result;
    }
    if &hdr[0..8] != GPT_SIGNATURE {
        return result;
    }

    let Some(header_size) = read_u32_le(&hdr, 12).map(|v| v as usize) else {
        return result;
    };
    if !(92..=hdr_len_usize).contains(&header_size) {
        return result;
    }

    // Gate 1 (part A): Backup GPT Header CRC32 + LBA pointers (`alternate_lba == 1`).
    let Some(stored_hdr_crc) = read_u32_le(&hdr, 16) else {
        return result;
    };
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    if crc32_ieee(&crc_buf) != stored_hdr_crc {
        result
            .warnings
            .push("盘尾 Backup GPT 头部 CRC32 校验未通过".to_string());
        return result;
    }

    let current_lba = read_u64_le(&hdr, 24);
    let alternate_lba = read_u64_le(&hdr, 32);
    if current_lba != Some(last_lba) || alternate_lba != Some(1) {
        result
            .warnings
            .push("盘尾 Backup GPT 的 current_lba / alternate_lba 指针不合法".to_string());
        return result;
    }

    let first_usable_lba = read_u64_le(&hdr, 40);
    let last_usable_lba = read_u64_le(&hdr, 48);
    let disk_guid: Option<[u8; 16]> = hdr.get(56..72).and_then(|s| s.try_into().ok());

    let (Some(entry_lba), Some(num_entries), Some(entry_size), Some(stored_array_crc)) = (
        read_u64_le(&hdr, 72),
        read_u32_le(&hdr, 80).map(|v| v as usize),
        read_u32_le(&hdr, 84).map(|v| v as usize),
        read_u32_le(&hdr, 88),
    ) else {
        return result;
    };
    if num_entries == 0
        || num_entries > GPT_MAX_ENTRIES
        || !(GPT_MIN_ENTRY_SIZE..=GPT_MAX_ENTRY_SIZE).contains(&entry_size)
    {
        return result;
    }

    let Some(array_offset) = entry_lba.checked_mul(lba_size) else {
        return result;
    };
    let Some(array_len_usize) = num_entries.checked_mul(entry_size) else {
        return result;
    };
    let Ok(array_len_u64) = u64::try_from(array_len_usize) else {
        return result;
    };
    if array_offset
        .checked_add(array_len_u64)
        .is_none_or(|end| end > bk_hdr_off)
    {
        result
            .warnings
            .push("盘尾 Backup GPT 分区表项数组越界".to_string());
        return result;
    }

    let mut array_buf = vec![0u8; array_len_usize];
    if read_exact_unaligned(reader, array_offset, &mut array_buf).is_err() {
        return result;
    }

    // Gate 1 (part B): Backup GPT Partition Entry Array CRC32.
    if crc32_ieee(&array_buf) != stored_array_crc {
        result
            .warnings
            .push("盘尾 Backup GPT 分区表项数组 CRC32 校验未通过".to_string());
        return result;
    }

    result.disk_guid = disk_guid;
    result.first_usable_lba = first_usable_lba;
    result.last_usable_lba = last_usable_lba;

    // Parse all non-empty entries and inspect for LDM / Storage Spaces GUIDs.
    let mut parsed_entries = Vec::new();
    for idx in 0..num_entries {
        let Some(base) = idx.checked_mul(entry_size) else {
            break;
        };
        let Some(entry) = array_buf.get(base..base + entry_size) else {
            break;
        };
        let Ok(type_guid) = <[u8; 16]>::try_from(&entry[0..16]) else {
            continue;
        };
        if type_guid == [0u8; 16] {
            continue;
        }
        if type_guid == GPT_LDM_METADATA_GUID || type_guid == GPT_LDM_DATA_GUID {
            result.ldm_detected = true;
        }
        if type_guid == GPT_STORAGE_SPACES_GUID {
            result.storage_spaces_detected = true;
        }
        let Ok(unique_guid) = <[u8; 16]>::try_from(&entry[16..32]) else {
            continue;
        };
        let (Some(e_first_lba), Some(e_last_lba), Some(attributes)) = (
            read_u64_le(entry, 32),
            read_u64_le(entry, 40),
            read_u64_le(entry, 48),
        ) else {
            continue;
        };
        if e_first_lba == 0 || e_first_lba > e_last_lba {
            continue;
        }
        let Some(sectors) = e_last_lba.checked_sub(e_first_lba).and_then(|d| d.checked_add(1))
        else {
            continue;
        };
        let (Some(start_offset), Some(length)) = (
            e_first_lba.checked_mul(lba_size),
            sectors.checked_mul(lba_size),
        ) else {
            continue;
        };
        if start_offset
            .checked_add(length)
            .is_none_or(|end| end > geometry.disk_size_bytes)
        {
            continue;
        }
        let name = entry.get(56..128).and_then(decode_gpt_name_utf16le);
        parsed_entries.push((
            start_offset,
            length,
            BackupGptEntryMeta {
                partition_type_guid: type_guid,
                unique_partition_guid: unique_guid,
                first_lba: e_first_lba,
                last_lba: e_last_lba,
                attributes,
                name,
            },
        ));
    }

    // Gate 2: At least one non-empty partition entry.
    if parsed_entries.is_empty() {
        result
            .warnings
            .push("盘尾 Backup GPT 不含任何非空分区表项，已跳过 Tier 0 恢复方案".to_string());
        return result;
    }

    if result.ldm_detected {
        result
            .warnings
            .push("检测到 LDM 动态磁盘 GUID，拒绝将盘尾 Backup GPT 推为自动恢复方案".to_string());
        return result;
    }
    if result.storage_spaces_detected {
        result
            .warnings
            .push("检测到 Windows Storage Spaces GUID，拒绝将盘尾 Backup GPT 推为自动恢复方案".to_string());
        return result;
    }

    // Gate 3: Current live primary table must be RAW, corrupt GPT, or empty 0-partition table.
    let live_mbr_present = has_valid_non_empty_mbr(reader, geometry.disk_size_bytes, lba_size);
    if geometry.partition_style == PartitionStyle::Mbr && (geometry.is_state_b() || live_mbr_present)
    {
        result.warnings.push(
            "当前实盘存在合法非空 MBR 存活分区，盘尾 Backup GPT 视为历史残留，不作为自动恢复方案（转走未分配空间扫描）"
                .to_string(),
        );
        return result;
    }
    if geometry.partition_style != PartitionStyle::Gpt && geometry.is_state_b() && live_mbr_present {
        result.warnings.push(
            "当前实盘存在活跃 MBR 分区表项，盘尾 Backup GPT 视为历史残留，转走未分配空间扫描"
                .to_string(),
        );
        return result;
    }
    if geometry.partition_style == PartitionStyle::Gpt
        && geometry.is_state_b()
        && is_primary_gpt_intact(reader, geometry.disk_size_bytes, lba_size)
    {
        result.warnings.push(
            "当前实盘主 GPT 与分区状态完好，无需触发 Tier 0 Backup GPT 恢复方案".to_string(),
        );
        return result;
    }

    // Gate 4: At least one Basic Data entry must pass primary VBR spot-check on the live disk.
    let mut basic_data_verified = false;
    let mut candidates = Vec::with_capacity(parsed_entries.len());
    for (idx, (start_offset, length, meta)) in parsed_entries.into_iter().enumerate() {
        let is_basic_data = meta.partition_type_guid == GPT_BASIC_DATA_GUID;
        let spot = probe_vbr_spot_check(reader, start_offset, length, geometry.logical_sector_size);

        let (fs_kind, writeback_eligibility, volume_label, warnings) = match spot {
            Some(hit) => {
                if is_basic_data
                    && matches!(
                        hit.fs_kind,
                        CandidateFsKind::Ntfs
                            | CandidateFsKind::Exfat
                            | CandidateFsKind::Fat32
                            | CandidateFsKind::BitLockerProtectedBoundary
                    )
                {
                    basic_data_verified = true;
                }
                let label = hit.volume_label.or_else(|| meta.name.clone());
                (hit.fs_kind, hit.writeback_eligibility, label, hit.warnings)
            }
            None => (
                CandidateFsKind::BackupGptPreserved,
                WritebackEligibility::Eligible,
                meta.name.clone(),
                Vec::new(),
            ),
        };

        candidates.push(PartitionCandidate {
            id: format!("tier0-{idx}-{start_offset}"),
            starting_offset: start_offset,
            partition_length: length,
            fs_kind,
            confidence: CandidateConfidence::High,
            writeback_eligibility,
            volume_label,
            conflict_group_id: None,
            backup_gpt_meta: Some(meta),
            warnings,
        });
    }

    if !basic_data_verified {
        result.warnings.push(
            "盘尾 Backup GPT 的 Basic Data 表项未能通过实盘主 VBR 抽验，已拦截 Tier 0 方案并转走未分配空间扫描"
                .to_string(),
        );
        return result;
    }

    result.tier0_available = true;
    result.candidates = candidates;
    result
}
