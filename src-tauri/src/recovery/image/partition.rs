//! Pure Rust MBR / EBR / GPT partition table & bare-volume filesystem enumerator.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::recovery::exfat::bpb::ExfatBpb;
use crate::recovery::fat32::bpb::Fat32Bpb;
use crate::recovery::ntfs::bpb::NtfsBpb;
use crate::recovery::reader::{read_exact_unaligned, VolumeReader};

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const GPT_MAX_ENTRIES: usize = 1024;
const GPT_MIN_ENTRY_SIZE: usize = 128;
const GPT_MAX_ENTRY_SIZE: usize = 4096;
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const MBR_MAX_EBR_HOPS: usize = 64;

const CRC32_IEEE_POLY_REVERSED: u32 = 0xEDB8_8320;

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY_REVERSED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes IEEE 802.3 CRC-32 using a pure Rust lookup table (zero external dependencies).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32_IEEE_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Partition metadata returned to the frontend when inspecting an offline disk image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImagePartitionInfo {
    pub index: usize,
    pub start_offset: u64,
    pub length: u64,
    pub filesystem: String,
    pub label: Option<String>,
    pub partition_scheme: String,
    pub quick_scan_supported: bool,
    pub deep_scan_supported: bool,
    #[serde(default)]
    pub is_hybrid_mbr: bool,
    #[serde(default)]
    pub is_ldm_dynamic: bool,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn detect_filesystem_and_sector(boot: &[u8]) -> Option<(&'static str, u32)> {
    if boot.len() < 512 {
        return None;
    }
    if let Ok(bpb) = NtfsBpb::parse(boot) {
        return Some(("NTFS", bpb.bytes_per_sector));
    }
    if let Ok(bpb) = ExfatBpb::parse(boot) {
        return Some(("exFAT", bpb.bytes_per_sector));
    }
    if let Ok(bpb) = Fat32Bpb::parse(boot) {
        return Some(("FAT32", u32::from(bpb.bytes_per_sector)));
    }
    None
}

/// Probes the first 512 bytes at `offset` within `length` to classify `NTFS`/`exFAT`/`FAT32`/`RAW`.
pub fn probe_filesystem_at(reader: &mut dyn VolumeReader, offset: u64, length: u64) -> String {
    if length < 512 {
        return "RAW".to_string();
    }
    let mut boot = [0u8; 512];
    if read_exact_unaligned(reader, offset, &mut boot).is_err() {
        return "RAW".to_string();
    }
    detect_filesystem_and_sector(&boot)
        .map(|(fs, _)| fs.to_string())
        .unwrap_or_else(|| "RAW".to_string())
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
    let s = String::from_utf16_lossy(&units).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn known_gpt_type_label(type_guid: &[u8; 16]) -> Option<&'static str> {
    // Mixed-endian Microsoft/UEFI GUID byte sequences.
    const BASIC_DATA: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    const EFI_SYSTEM: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];
    const MS_RESERVED: [u8; 16] = [
        0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15,
        0xAE,
    ];
    const LINUX_FS: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    const APPLE_APFS: [u8; 16] = [
        0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ];
    const LDM_METADATA: [u8; 16] = [
        0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF,
        0xB3,
    ];
    const LDM_DATA: [u8; 16] = [
        0xA0, 0x60, 0x9B, 0xAF, 0x31, 0x14, 0x62, 0x4F, 0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69,
        0xAD,
    ];
    match *type_guid {
        BASIC_DATA => Some("Basic Data"),
        EFI_SYSTEM => Some("EFI System"),
        MS_RESERVED => Some("Microsoft Reserved"),
        LINUX_FS => Some("Linux Filesystem"),
        APPLE_APFS => Some("Apple APFS"),
        LDM_METADATA => Some("LDM Metadata"),
        LDM_DATA => Some("LDM Dynamic Data"),
        _ => None,
    }
}

fn is_gpt_ldm_guid(type_guid: &[u8; 16]) -> bool {
    const LDM_METADATA: [u8; 16] = [
        0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF,
        0xB3,
    ];
    const LDM_DATA: [u8; 16] = [
        0xA0, 0x60, 0x9B, 0xAF, 0x31, 0x14, 0x62, 0x4F, 0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69,
        0xAD,
    ];
    *type_guid == LDM_METADATA || *type_guid == LDM_DATA
}

fn known_mbr_type_label(part_type: u8) -> Option<&'static str> {
    match part_type {
        0x07 => Some("NTFS / exFAT"),
        0x0B | 0x0C => Some("FAT32"),
        0x06 | 0x0E => Some("FAT16"),
        0x42 => Some("LDM 动态磁盘"),
        0x83 => Some("Linux"),
        0x82 => Some("Linux Swap"),
        0xEF => Some("EFI System"),
        _ => None,
    }
}

/// Returns `true` when LBA 0 has a valid MBR signature (`0x55 0xAA`) containing BOTH a `0xEE`
/// protective entry and at least one other non-zero partition entry.
fn lba0_has_hybrid_mbr_entries(reader: &mut dyn VolumeReader, disk_size: u64) -> bool {
    if disk_size < 512 {
        return false;
    }
    let mut mbr = [0u8; 512];
    if read_exact_unaligned(reader, 0, &mut mbr).is_err() || mbr[510..512] != MBR_SIGNATURE {
        return false;
    }
    let mut has_ee = false;
    let mut has_other = false;
    for slot in 0..4usize {
        if let Some((part_type, _, _)) = parse_mbr_entry(&mbr, 446 + slot * 16) {
            if part_type == 0xEE {
                has_ee = true;
            } else if part_type != 0x00 {
                has_other = true;
            }
        }
    }
    has_ee && has_other
}

type RawPartitionTuple = (u64, u64, Option<String>, bool);

fn try_parse_gpt_with_lba(
    reader: &mut dyn VolumeReader,
    disk_size: u64,
    lba_size: u64,
) -> Option<Vec<RawPartitionTuple>> {
    if lba_size == 0 || !lba_size.is_power_of_two() || !(512..=4096).contains(&lba_size) {
        return None;
    }
    let hdr_len_usize = usize::try_from(lba_size).ok()?;
    let hdr_end = lba_size.checked_add(lba_size)?;
    if hdr_end > disk_size {
        return None;
    }

    let mut hdr = vec![0u8; hdr_len_usize];
    read_exact_unaligned(reader, lba_size, &mut hdr).ok()?;
    if &hdr[0..8] != GPT_SIGNATURE {
        return None;
    }

    let header_size = read_u32_le(&hdr, 12)? as usize;
    if !(92..=hdr_len_usize).contains(&header_size) {
        return None;
    }
    let stored_hdr_crc = read_u32_le(&hdr, 16)?;
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    if crc32_ieee(&crc_buf) != stored_hdr_crc {
        return None;
    }

    let current_lba = read_u64_le(&hdr, 24)?;
    if current_lba != 1 {
        return None;
    }

    let part_entry_lba = read_u64_le(&hdr, 72)?;
    let num_entries = read_u32_le(&hdr, 80)? as usize;
    let entry_size = read_u32_le(&hdr, 84)? as usize;
    let stored_array_crc = read_u32_le(&hdr, 88)?;

    if num_entries == 0
        || num_entries > GPT_MAX_ENTRIES
        || !(GPT_MIN_ENTRY_SIZE..=GPT_MAX_ENTRY_SIZE).contains(&entry_size)
    {
        return None;
    }

    let array_offset = part_entry_lba.checked_mul(lba_size)?;
    let array_len_usize = num_entries.checked_mul(entry_size)?;
    let array_len_u64 = u64::try_from(array_len_usize).ok()?;
    if array_offset.checked_add(array_len_u64)? > disk_size {
        return None;
    }

    let mut array_buf = vec![0u8; array_len_usize];
    read_exact_unaligned(reader, array_offset, &mut array_buf).ok()?;
    if crc32_ieee(&array_buf) != stored_array_crc {
        return None;
    }

    let mut results = Vec::new();
    for i in 0..num_entries {
        let base = i.checked_mul(entry_size)?;
        let entry = array_buf.get(base..base + entry_size)?;
        let type_guid: [u8; 16] = entry[0..16].try_into().ok()?;
        if type_guid == [0u8; 16] {
            continue;
        }
        let first_lba = read_u64_le(entry, 32)?;
        let last_lba = read_u64_le(entry, 40)?;
        if first_lba == 0 || first_lba > last_lba {
            continue;
        }
        let sectors = last_lba.checked_sub(first_lba)?.checked_add(1)?;
        let start_offset = first_lba.checked_mul(lba_size)?;
        let length = sectors.checked_mul(lba_size)?;
        let Some(end_offset) = start_offset.checked_add(length) else {
            continue;
        };
        if end_offset > disk_size {
            continue;
        }

        let is_ldm = is_gpt_ldm_guid(&type_guid);
        let name = entry
            .get(56..128)
            .and_then(decode_gpt_name_utf16le)
            .or_else(|| known_gpt_type_label(&type_guid).map(str::to_string));
        results.push((start_offset, length, name, is_ldm));
    }

    if results.is_empty() {
        None
    } else {
        Some(results)
    }
}

fn is_extended_mbr_type(part_type: u8) -> bool {
    matches!(part_type, 0x05 | 0x0F | 0x85)
}

fn parse_mbr_entry(sector: &[u8], off: usize) -> Option<(u8, u64, u64)> {
    let entry = sector.get(off..off + 16)?;
    let part_type = entry[4];
    let start_lba = u64::from(read_u32_le(entry, 8)?);
    let num_sectors = u64::from(read_u32_le(entry, 12)?);
    Some((part_type, start_lba, num_sectors))
}

/// Parses MBR + EBR chain using the caller-provided `logical_sector_size` (512 or 4096) with
/// strictly checked arithmetic and zero-sector protection.
fn try_parse_mbr(
    reader: &mut dyn VolumeReader,
    disk_size: u64,
    logical_sector_size: u64,
) -> Option<Vec<RawPartitionTuple>> {
    if logical_sector_size == 0
        || !logical_sector_size.is_power_of_two()
        || !(512..=4096).contains(&logical_sector_size)
    {
        return None;
    }
    if disk_size < logical_sector_size {
        return None;
    }
    let mut mbr = [0u8; 512];
    read_exact_unaligned(reader, 0, &mut mbr).ok()?;
    if mbr[510..512] != MBR_SIGNATURE {
        return None;
    }

    let mut results = Vec::new();
    let mut seen_ebrs = HashSet::new();

    for slot in 0..4usize {
        let Some((part_type, start_lba, num_sectors)) = parse_mbr_entry(&mbr, 446 + slot * 16) else {
            continue;
        };
        // Skip empty slots and GPT Protective MBR (0xEE).
        if part_type == 0x00 || part_type == 0xEE || start_lba == 0 || num_sectors == 0 {
            continue;
        }

        if is_extended_mbr_type(part_type) {
            let ext_base_lba = start_lba;
            let mut cur_ebr_lba = ext_base_lba;
            for _ in 0..MBR_MAX_EBR_HOPS {
                if !seen_ebrs.insert(cur_ebr_lba) {
                    break;
                }
                let Some(ebr_off) = cur_ebr_lba.checked_mul(logical_sector_size) else {
                    break;
                };
                if ebr_off
                    .checked_add(512)
                    .is_none_or(|end| end > disk_size)
                {
                    break;
                }
                let mut ebr = [0u8; 512];
                if read_exact_unaligned(reader, ebr_off, &mut ebr).is_err() {
                    break;
                }
                if ebr[510..512] != MBR_SIGNATURE {
                    break;
                }

                // Entry 0: logical partition relative to current EBR.
                if let Some((l_type, l_rel_lba, l_sectors)) = parse_mbr_entry(&ebr, 446) {
                    if l_type != 0x00
                        && l_type != 0xEE
                        && !is_extended_mbr_type(l_type)
                        && l_rel_lba > 0
                        && l_sectors > 0
                    {
                        if let (Some(abs_lba), Some(length)) = (
                            cur_ebr_lba.checked_add(l_rel_lba),
                            l_sectors.checked_mul(logical_sector_size),
                        ) {
                            if let Some(start_offset) = abs_lba.checked_mul(logical_sector_size) {
                                if start_offset
                                    .checked_add(length)
                                    .is_some_and(|end| end <= disk_size)
                                {
                                    results.push((
                                        start_offset,
                                        length,
                                        known_mbr_type_label(l_type)
                                            .map(|s| format!("{s}（逻辑分区）")),
                                        l_type == 0x42,
                                    ));
                                }
                            }
                        }
                    }
                }

                // Entry 1: pointer to next EBR relative to extended partition base.
                match parse_mbr_entry(&ebr, 462) {
                    Some((n_type, n_rel_lba, _)) if is_extended_mbr_type(n_type) && n_rel_lba > 0 => {
                        match ext_base_lba.checked_add(n_rel_lba) {
                            Some(next) => cur_ebr_lba = next,
                            None => break,
                        }
                    }
                    _ => break,
                }
            }
        } else if let (Some(start_offset), Some(length)) = (
            start_lba.checked_mul(logical_sector_size),
            num_sectors.checked_mul(logical_sector_size),
        ) {
            if start_offset
                .checked_add(length)
                .is_some_and(|end| end <= disk_size)
            {
                results.push((
                    start_offset,
                    length,
                    known_mbr_type_label(part_type).map(str::to_string),
                    part_type == 0x42,
                ));
            }
        }
    }

    if results.is_empty() {
        None
    } else {
        Some(results)
    }
}

/// Enumerates partitions in priority order:
/// 1. Direct filesystem BPB at offset 0 (`RAW_VOLUME`)
/// 2. GPT (512B LBA then 4Kn LBA, with explicit Hybrid MBR & LDM tagging)
/// 3. MBR + EBR chain (sector-size aware 512/4096, max 64 hops + cycle guard, LDM `0x42` tagging)
/// 4. Whole-disk `RAW` fallback (`RAW_DISK`) for Deep Scan signature carving
///
/// Returns `(partitions, detected_sector_size)`.
pub fn enumerate_partitions(reader: &mut dyn VolumeReader) -> (Vec<ImagePartitionInfo>, u32) {
    let disk_size = reader.volume_size();
    let raw_sector = reader.sector_size();
    let default_sector = if raw_sector.is_power_of_two() && (512..=4096).contains(&raw_sector) {
        raw_sector
    } else {
        512
    };
    if disk_size == 0 {
        return (Vec::new(), default_sector);
    }

    // 1. Direct BPB at offset 0 (bare volume image such as `.img` / `.dd` / volume VHD).
    if disk_size >= 512 {
        let mut boot = [0u8; 512];
        if read_exact_unaligned(reader, 0, &mut boot).is_ok() {
            if let Some((fs_name, bpb_sector)) = detect_filesystem_and_sector(&boot) {
                return (
                    vec![ImagePartitionInfo {
                        index: 0,
                        start_offset: 0,
                        length: disk_size,
                        filesystem: fs_name.to_string(),
                        label: Some("裸卷镜像".to_string()),
                        partition_scheme: "RAW_VOLUME".to_string(),
                        quick_scan_supported: true,
                        deep_scan_supported: true,
                        is_hybrid_mbr: false,
                        is_ldm_dynamic: false,
                    }],
                    bpb_sector.max(512),
                );
            }
        }
    }

    // 2. GPT (prefer reader's reported sector size first, then probe the other standard LBA size).
    let gpt_probe_order: [u64; 2] = if default_sector == 4096 {
        [4096, 512]
    } else {
        [512, 4096]
    };
    for lba_size in gpt_probe_order {
        if let Some(raw_parts) = try_parse_gpt_with_lba(reader, disk_size, lba_size) {
            let is_hybrid_mbr = lba0_has_hybrid_mbr_entries(reader, disk_size);
            let scheme = if is_hybrid_mbr { "HYBRID_MBR" } else { "GPT" };
            let mut parts = Vec::with_capacity(raw_parts.len());
            for (idx, (start_offset, length, label, is_ldm_dynamic)) in
                raw_parts.into_iter().enumerate()
            {
                let filesystem = probe_filesystem_at(reader, start_offset, length);
                let quick = filesystem != "RAW";
                parts.push(ImagePartitionInfo {
                    index: idx,
                    start_offset,
                    length,
                    filesystem,
                    label,
                    partition_scheme: scheme.to_string(),
                    quick_scan_supported: quick,
                    deep_scan_supported: length >= 512,
                    is_hybrid_mbr,
                    is_ldm_dynamic,
                });
            }
            return (parts, lba_size as u32);
        }
    }

    // 3. MBR + EBR (respect actual logical sector size; for 512-default raw images also probe 4Kn
    // if 512 yields no recognized filesystem while 4096 locates a valid BPB).
    let primary_lba = u64::from(default_sector);
    let primary_mbr = try_parse_mbr(reader, disk_size, primary_lba);
    let build_mbr_infos = |reader: &mut dyn VolumeReader,
                           raw_parts: Vec<RawPartitionTuple>|
     -> Vec<ImagePartitionInfo> {
        let mut parts = Vec::with_capacity(raw_parts.len());
        for (idx, (start_offset, length, label, is_ldm_dynamic)) in
            raw_parts.into_iter().enumerate()
        {
            let filesystem = probe_filesystem_at(reader, start_offset, length);
            let quick = filesystem != "RAW";
            parts.push(ImagePartitionInfo {
                index: idx,
                start_offset,
                length,
                filesystem,
                label,
                partition_scheme: "MBR".to_string(),
                quick_scan_supported: quick,
                deep_scan_supported: length >= 512,
                is_hybrid_mbr: false,
                is_ldm_dynamic,
            });
        }
        parts
    };

    if let Some(raw_parts) = primary_mbr {
        let primary_infos = build_mbr_infos(reader, raw_parts);
        let primary_has_known_fs = primary_infos.iter().any(|p| p.filesystem != "RAW");
        if !primary_has_known_fs && primary_lba == 512 {
            if let Some(alt_raw) = try_parse_mbr(reader, disk_size, 4096) {
                let alt_infos = build_mbr_infos(reader, alt_raw);
                if alt_infos.iter().any(|p| p.filesystem != "RAW") {
                    return (alt_infos, 4096);
                }
            }
        }
        return (primary_infos, default_sector);
    }

    if primary_lba != 4096 {
        if let Some(alt_raw) = try_parse_mbr(reader, disk_size, 4096) {
            let alt_infos = build_mbr_infos(reader, alt_raw);
            return (alt_infos, 4096);
        }
    }

    // 4. Whole-disk RAW fallback (enables Deep Scan signature carving).
    (
        vec![ImagePartitionInfo {
            index: 0,
            start_offset: 0,
            length: disk_size,
            filesystem: "RAW".to_string(),
            label: Some("整盘 RAW 镜像".to_string()),
            partition_scheme: "RAW_DISK".to_string(),
            quick_scan_supported: false,
            deep_scan_supported: disk_size >= 512,
            is_hybrid_mbr: false,
            is_ldm_dynamic: false,
        }],
        default_sector,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::reader::SliceVolumeReader;

    fn write_mbr_entry(buf: &mut [u8], slot: usize, part_type: u8, start_lba: u32, sectors: u32) {
        let base = 446 + slot * 16;
        buf[base + 4] = part_type;
        buf[base + 8..base + 12].copy_from_slice(&start_lba.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&sectors.to_le_bytes());
    }

    fn write_minimal_ntfs_bpb(buf: &mut [u8], offset: usize, bytes_per_sector: u16) {
        let b = &mut buf[offset..offset + 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&bytes_per_sector.to_le_bytes());
        b[13] = 1; // sectors per cluster
        b[40..48].copy_from_slice(&2048u64.to_le_bytes()); // total sectors
        b[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT LCN
        b[56..64].copy_from_slice(&8u64.to_le_bytes()); // MFTMirr LCN
        b[64] = 0xF6; // -10 => 1024 byte MFT record
        b[68] = 1; // index block clusters
        b[510] = 0x55;
        b[511] = 0xAA;
    }

    #[test]
    fn mbr_4kn_primary_and_ebr_use_4096_sector_size() {
        // 4Kn disk: 256 logical sectors * 4096 = 1 MiB.
        let sector_size = 4096usize;
        let mut disk = vec![0u8; 256 * sector_size];
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // Primary partition: LBA 8..40 (32 sectors * 4096 = 131072 bytes).
        write_mbr_entry(&mut disk, 0, 0x07, 8, 32);
        write_minimal_ntfs_bpb(&mut disk, 8 * sector_size, 4096);

        // Extended container at LBA 48 (size 100 sectors).
        write_mbr_entry(&mut disk, 1, 0x0F, 48, 100);
        // EBR at LBA 48 * 4096 with logical partition at relative LBA 4 (abs LBA 52), len 20.
        let ebr_off = 48 * sector_size;
        disk[ebr_off + 510] = 0x55;
        disk[ebr_off + 511] = 0xAA;
        write_mbr_entry(&mut disk[ebr_off..ebr_off + 512], 0, 0x42, 4, 20);

        let mut reader = SliceVolumeReader::new(&disk, 4096).expect("4Kn reader");
        let (parts, detected_sector) = enumerate_partitions(&mut reader);
        assert_eq!(detected_sector, 4096);
        assert_eq!(parts.len(), 2);

        assert_eq!(parts[0].partition_scheme, "MBR");
        assert_eq!(parts[0].start_offset, 8 * 4096);
        assert_eq!(parts[0].length, 32 * 4096);
        assert_eq!(parts[0].filesystem, "NTFS");
        assert!(!parts[0].is_ldm_dynamic);

        assert_eq!(parts[1].start_offset, 52 * 4096);
        assert_eq!(parts[1].length, 20 * 4096);
        assert!(parts[1].is_ldm_dynamic);
    }

    #[test]
    fn hybrid_mbr_and_gpt_ldm_are_explicitly_flagged() {
        let sector = 512usize;
        let mut disk = vec![0u8; 256 * sector];

        // Hybrid LBA 0: 0xEE protective + 0x07 extra MBR entry.
        disk[510] = 0x55;
        disk[511] = 0xAA;
        write_mbr_entry(&mut disk, 0, 0xEE, 1, 255);
        write_mbr_entry(&mut disk, 1, 0x07, 40, 100);

        // GPT partition entry array at LBA 2: 4 entries * 128 bytes = 512 bytes.
        let mut entries = vec![0u8; 4 * 128];
        // Entry 0: LDM Metadata GUID (5808C8AA-7E8F-42E0-85D2-E1E90434CFB3), LBA 40..=139
        let ldm_guid: [u8; 16] = [
            0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34,
            0xCF, 0xB3,
        ];
        entries[0..16].copy_from_slice(&ldm_guid);
        entries[32..40].copy_from_slice(&40u64.to_le_bytes());
        entries[40..48].copy_from_slice(&139u64.to_le_bytes());
        let array_crc = crc32_ieee(&entries);
        disk[2 * sector..2 * sector + entries.len()].copy_from_slice(&entries);

        // Primary GPT header at LBA 1.
        let hdr = &mut disk[sector..2 * sector];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes()); // current LBA = 1
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entry array LBA = 2
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes()); // num entries
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // entry size
        hdr[88..92].copy_from_slice(&array_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&hdr[..92]);
        hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

        let mut reader = SliceVolumeReader::new(&disk, 512).expect("512 reader");
        let (parts, detected_sector) = enumerate_partitions(&mut reader);
        assert_eq!(detected_sector, 512);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].partition_scheme, "HYBRID_MBR");
        assert!(parts[0].is_hybrid_mbr);
        assert!(parts[0].is_ldm_dynamic);
        assert_eq!(parts[0].label.as_deref(), Some("LDM Metadata"));
    }

    #[test]
    fn try_parse_mbr_rejects_zero_sector_size_and_overflow_lba() {
        let mut disk = vec![0u8; 4096];
        disk[510] = 0x55;
        disk[511] = 0xAA;
        write_mbr_entry(&mut disk, 0, 0x07, u32::MAX, u32::MAX);
        let mut reader = SliceVolumeReader::new(&disk, 512).expect("reader");
        assert!(try_parse_mbr(&mut reader, disk.len() as u64, 0).is_none());
        assert!(try_parse_mbr(&mut reader, disk.len() as u64, 512).is_none());
        assert!(try_parse_mbr(&mut reader, disk.len() as u64, 4096).is_none());
    }
}
