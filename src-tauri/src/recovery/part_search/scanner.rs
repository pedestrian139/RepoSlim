//! Three-stage lossless lost-partition scanner (`Tier 0 Backup GPT`, `Quick`, `Deep`),
//! strict bare-sector validators, BitLocker boundary guard, nesting downgrade, and conflict grouping.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use super::backup_gpt::probe_backup_gpt_and_ldm;
use super::live_browser::read_ntfs_volume_label;
use super::types::{
    ByteRange, CandidateConfidence, CandidateFsKind, DiskSearchGeometry, PartSearchError,
    PartSearchProgress, PartSearchResult, PartitionCandidate, SearchMode, WritebackEligibility,
};
use crate::recovery::exfat::bpb::{ExfatBpb, EXFAT_OEM_ID};
use crate::recovery::exfat::scanner::{EXFAT_DIR_ENTRY_SIZE, EXFAT_ENTRY_END_OF_DIR};
use crate::recovery::fat32::bpb::Fat32Bpb;
use crate::recovery::fat32::scanner::{FAT32_ATTR_VOLUME_ID, FAT32_DIR_ENTRY_SIZE, FAT32_ENTRY_FREE};
use crate::recovery::image::PartitionSliceReader;
use crate::recovery::ntfs::bpb::{NtfsBpb, NTFS_OEM_ID};
use crate::recovery::ntfs::mft::{
    apply_usa_fixup, map_runs_offset, parse_mft_record_raw, resolve_complete_record, MftTable,
    ResolvedData, FIRST_USER_MFT_RECORD, MFT_FLAG_DIRECTORY, MFT_FLAG_IN_USE, MFT_RECORD_MFT,
    MFT_RECORD_ROOT_DIR,
};
use crate::recovery::reader::{read_exact_unaligned, ReadFault, VolumeReader};

pub const ONE_MIB: u64 = 1_048_576;
const DEEP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const EXFAT_BOOT_SECTORS: usize = 24;
const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const BITLOCKER_OEM_ID: &[u8; 8] = b"-FVE-FS-";
/// Mixed-endian BitLocker To Go GUID (`4967D63B-2E29-4AD8-8399-F6A339E3D001`).
const BITLOCKER_TO_GO_GUID: [u8; 16] = [
    0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0, 0x01,
];

struct BorrowedVolumeReader<'a>(&'a mut dyn VolumeReader);

impl VolumeReader for BorrowedVolumeReader<'_> {
    fn volume_size(&self) -> u64 {
        self.0.volume_size()
    }

    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        self.0.read_at(offset, buf)
    }
}

/// Lightweight spot-check result reused by Tier 0 Backup GPT Gate 4.
pub(crate) struct VbrSpotCheckResult {
    pub fs_kind: CandidateFsKind,
    pub volume_label: Option<String>,
    pub writeback_eligibility: WritebackEligibility,
    pub warnings: Vec<String>,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let arr: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let arr: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

#[inline]
fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    if align == 0 {
        return None;
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

#[inline]
fn align_down_u64(val: u64, align: u64) -> u64 {
    if align == 0 {
        val
    } else {
        val - (val % align)
    }
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Computes the 32-bit rotate-right-1 exFAT Boot Checksum across sectors `0..=10`,
/// skipping bytes `106`, `107` (`VolumeFlags`), and `112` (`PercentInUse`).
pub fn compute_exfat_boot_checksum(sectors_0_to_10: &[u8]) -> u32 {
    let mut sum = 0u32;
    for (idx, &b) in sectors_0_to_10.iter().enumerate() {
        if idx == 106 || idx == 107 || idx == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

/// Computes unallocated scan gaps for `geometry`.
///
/// - State A (no live partitions or MBR extended containers): `[0, disk_size_bytes)`.
/// - State B: subtracts all `live_partitions` AND entire `mbr_extended_containers`,
///   dropping tiny alignment slivers `< 1 MiB`.
pub fn compute_unallocated_gaps(geometry: &DiskSearchGeometry) -> Vec<ByteRange> {
    if geometry.disk_size_bytes == 0 {
        return Vec::new();
    }
    if !geometry.is_state_b() {
        return vec![ByteRange::new(0, geometry.disk_size_bytes)];
    }

    let mut occupied: Vec<ByteRange> = geometry
        .live_partitions
        .iter()
        .chain(geometry.mbr_extended_containers.iter())
        .filter_map(|r| {
            let start = r.start.min(geometry.disk_size_bytes);
            let end = r.end.min(geometry.disk_size_bytes);
            if end > start {
                Some(ByteRange::new(start, end))
            } else {
                None
            }
        })
        .collect();

    if occupied.is_empty() {
        return vec![ByteRange::new(0, geometry.disk_size_bytes)];
    }
    occupied.sort_unstable();

    let mut merged: Vec<ByteRange> = Vec::with_capacity(occupied.len());
    for r in occupied {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        merged.push(r);
    }

    let mut gaps = Vec::new();
    let mut cursor = 0u64;
    for occ in merged {
        if occ.start > cursor {
            let gap = ByteRange::new(cursor, occ.start);
            if gap.len() >= ONE_MIB {
                gaps.push(gap);
            }
        }
        cursor = cursor.max(occ.end);
    }
    if cursor < geometry.disk_size_bytes {
        let gap = ByteRange::new(cursor, geometry.disk_size_bytes);
        if gap.len() >= ONE_MIB {
            gaps.push(gap);
        }
    }
    gaps
}

fn contains_bitlocker_to_go_guid(sec: &[u8]) -> bool {
    let first = BITLOCKER_TO_GO_GUID[0];
    let guid_len = BITLOCKER_TO_GO_GUID.len();
    if sec.len() < guid_len {
        return false;
    }
    let last_start = sec.len() - guid_len;
    let mut i = 0usize;
    while i <= last_start {
        if sec[i] == first && sec[i..i + guid_len] == BITLOCKER_TO_GO_GUID {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn sector_looks_interesting(sec: &[u8]) -> bool {
    if sec.len() < 512 {
        return false;
    }
    if &sec[3..11] == BITLOCKER_OEM_ID {
        return true;
    }
    if sec[510..512] == BOOT_SIGNATURE {
        return true;
    }
    contains_bitlocker_to_go_guid(sec)
}

fn estimate_bitlocker_length(sec: &[u8], start_off: u64, max_end: u64) -> u64 {
    let remaining = max_end.saturating_sub(start_off);
    // Try NTFS-style BPB total_sectors (offset 40, u64) with bps (offset 11, u16).
    if let (Some(bps), Some(tot)) = (read_u16_le(sec, 11), read_u64_le(sec, 40)) {
        if bps.is_power_of_two() && (512..=4096).contains(&bps) && tot > 0 {
            if let Some(bytes) = tot
                .checked_add(1)
                .and_then(|s| s.checked_mul(u64::from(bps)))
            {
                if bytes >= 512 && bytes <= remaining {
                    return bytes;
                }
            }
        }
    }
    // Try FAT32-style tot_sec_32 (offset 32, u32) with bps (offset 11, u16).
    if let (Some(bps), Some(tot32)) = (read_u16_le(sec, 11), read_u32_le(sec, 32)) {
        if bps.is_power_of_two() && (512..=4096).contains(&bps) && tot32 > 0 {
            if let Some(bytes) = u64::from(tot32).checked_mul(u64::from(bps)) {
                if bytes >= 512 && bytes <= remaining {
                    return bytes;
                }
            }
        }
    }
    // Fallback placeholder size capped to remaining gap.
    remaining.min(ONE_MIB)
}

fn probe_bitlocker_at(
    sec: &[u8],
    start_off: u64,
    max_end: u64,
    fixed_len: Option<u64>,
) -> Option<PartitionCandidate> {
    if sec.len() < 512 {
        return None;
    }
    let has_fve = &sec[3..11] == BITLOCKER_OEM_ID;
    let has_togo = contains_bitlocker_to_go_guid(sec);
    if !has_fve && !has_togo {
        return None;
    }
    let len = fixed_len.unwrap_or_else(|| estimate_bitlocker_length(sec, start_off, max_end));
    if len == 0 {
        return None;
    }
    let reason = if has_fve {
        "检测到 BitLocker (-FVE-FS-) 加密卷边界，仅保留保护边界，严禁覆盖写回"
    } else {
        "检测到 BitLocker To Go GUID 加密卷边界，仅保留保护边界，严禁覆盖写回"
    };
    Some(PartitionCandidate {
        id: String::new(),
        starting_offset: start_off,
        partition_length: len,
        fs_kind: CandidateFsKind::BitLockerProtectedBoundary,
        confidence: CandidateConfidence::High,
        writeback_eligibility: WritebackEligibility::ProtectedBoundaryOnly(reason.to_string()),
        volume_label: None,
        conflict_group_id: None,
        backup_gpt_meta: None,
        warnings: vec![reason.to_string()],
    })
}

fn cross_verify_ntfs_structures(
    reader: &mut dyn VolumeReader,
    start_off: u64,
    part_len: u64,
    disk_sector_size: u32,
    bpb: &NtfsBpb,
) -> Option<(Option<String>, u32, bool)> {
    let mut part_reader =
        PartitionSliceReader::new(BorrowedVolumeReader(reader), start_off, part_len, disk_sector_size)
            .ok()?;
    let mft_off = bpb.lcn_to_byte_offset(bpb.mft_start_lcn)?;
    let rec_len = usize::try_from(bpb.mft_record_size).ok()?;
    let mut mft0_raw = vec![0u8; rec_len];
    read_exact_unaligned(&mut part_reader, mft_off, &mut mft0_raw).ok()?;
    let mft0 = parse_mft_record_raw(&mft0_raw, MFT_RECORD_MFT).ok()?;
    if !mft0.is_in_use() {
        return None;
    }

    let mut checks_passed = 1u32; // $MFT rec 0 passed

    // Verify $MFTMirr record 0 when within partition bounds.
    if let Some(mirr_off) = bpb.lcn_to_byte_offset(bpb.mft_mirror_start_lcn) {
        let mut mirr_raw = vec![0u8; rec_len];
        if read_exact_unaligned(&mut part_reader, mirr_off, &mut mirr_raw).is_ok()
            && parse_mft_record_raw(&mirr_raw, MFT_RECORD_MFT).is_ok()
        {
            checks_passed += 1;
        }
    }

    let mut volume_label = None;
    let mut trim_suspected = false;
    if let Ok(mft) = MftTable::load(&mut part_reader, bpb) {
        // Verify FRN 3 ($Volume) and read $VOLUME_NAME.
        if let Ok(mut frn3_raw) = mft.read_record(&mut part_reader, 3) {
            if apply_usa_fixup(&mut frn3_raw).is_ok() {
                checks_passed += 1;
                volume_label = read_ntfs_volume_label(&mut part_reader, &mft);
            }
        }
        // Verify FRN 5 (Root Directory).
        if let Ok(frn5_raw) = mft.read_record(&mut part_reader, MFT_RECORD_ROOT_DIR) {
            if let Ok(frn5) = parse_mft_record_raw(&frn5_raw, MFT_RECORD_ROOT_DIR) {
                if (frn5.flags & MFT_FLAG_DIRECTORY) != 0 && (frn5.flags & MFT_FLAG_IN_USE) != 0 {
                    checks_passed += 1;
                }
            }
        }
        // Sample up to 4 non-resident user files for SSD TRIM zero-fill warning only.
        // Never reject empty or all-resident volumes.
        let mut sampled = 0usize;
        let mut all_zero = true;
        let max_frn = mft.total_records().min(128);
        let mut sample_buf = vec![0u8; 512];
        for frn in FIRST_USER_MFT_RECORD..max_frn {
            if sampled >= 4 {
                break;
            }
            let Ok(raw) = mft.read_record(&mut part_reader, frn) else {
                continue;
            };
            let Ok(parsed) = parse_mft_record_raw(&raw, frn) else {
                continue;
            };
            if !parsed.is_in_use() || parsed.is_directory() {
                continue;
            }
            let Ok(resolved) = resolve_complete_record(&mft, &mut part_reader, bpb, parsed) else {
                continue;
            };
            if let ResolvedData::NonResident {
                runs,
                initialized_size,
                ..
            } = resolved.data
            {
                if initialized_size == 0 {
                    continue;
                }
                if let Some((Some(phys_off), avail)) =
                    map_runs_offset(&runs, bpb.bytes_per_cluster, 0)
                {
                    let take = usize::try_from(avail.min(512).min(initialized_size)).unwrap_or(0);
                    if take > 0
                        && read_exact_unaligned(&mut part_reader, phys_off, &mut sample_buf[..take])
                            .is_ok()
                    {
                        sampled += 1;
                        if sample_buf[..take].iter().any(|&b| b != 0) {
                            all_zero = false;
                        }
                    }
                }
            }
        }
        if sampled > 0 && all_zero {
            trim_suspected = true;
        }
    }

    Some((volume_label, checks_passed, trim_suspected))
}

fn ntfs_backup_matches_primary(primary: &NtfsBpb, backup: &NtfsBpb) -> bool {
    backup.bytes_per_sector == primary.bytes_per_sector
        && backup.total_sectors == primary.total_sectors
        && backup.volume_serial == primary.volume_serial
        && backup.mft_start_lcn == primary.mft_start_lcn
}

/// Validates a primary NTFS `$Boot` at `start_off` within `gap`, including the clamped
/// 1 MiB forward probe for backup `$Boot` with strict `VolumeSerial` + `MftStartLcn` match.
fn probe_ntfs_primary_at(
    reader: &mut dyn VolumeReader,
    sec: &[u8],
    start_off: u64,
    gap: ByteRange,
    geometry: &DiskSearchGeometry,
) -> Option<PartitionCandidate> {
    if sec.len() < 512 || &sec[3..11] != NTFS_OEM_ID || sec[510..512] != BOOT_SIGNATURE {
        return None;
    }
    let bpb = NtfsBpb::parse(sec).ok()?;
    let bps = u64::from(bpb.bytes_per_sector);
    let n_min_sectors = bpb.total_sectors.checked_add(1)?;
    let n_min_bytes = n_min_sectors.checked_mul(bps)?;
    let disk_sector = u64::from(geometry.logical_sector_size);
    let disk_end = geometry.disk_size_bytes;

    let mut warnings = Vec::new();
    let sector_mismatch = bpb.bytes_per_sector != geometry.logical_sector_size;
    if sector_mismatch {
        warnings.push(format!(
            "NTFS BPB 扇区大小（{}B）与磁盘逻辑扇区大小（{}B）不匹配，禁止写回分区表",
            bpb.bytes_per_sector, geometry.logical_sector_size
        ));
    }

    // Check minimum required bytes exist on disk for metadata cross-verification.
    let min_end = start_off.checked_add(bpb.volume_size_bytes)?;
    if min_end > disk_end {
        return None;
    }

    let (volume_label, checks_passed, trim_suspected) =
        cross_verify_ntfs_structures(reader, start_off, bpb.volume_size_bytes, geometry.logical_sector_size, &bpb)?;
    if trim_suspected {
        warnings.push("非驻留文件抽样全零，疑似 SSD TRIM 已擦除数据".to_string());
    }

    // Locate backup $Boot: first at `start_off + total_sectors * bps`, then clamped forward probe.
    let mut final_length = n_min_bytes.min(disk_end.saturating_sub(start_off));
    let mut backup_verified = false;
    let exact_bk_off = start_off.checked_add(bpb.total_sectors.checked_mul(bps)?);
    let mut bk_buf = [0u8; 512];

    if let Some(bk_off) = exact_bk_off {
        if bk_off.checked_add(512).is_some_and(|e| e <= disk_end)
            && read_exact_unaligned(reader, bk_off, &mut bk_buf).is_ok()
            && &bk_buf[3..11] == NTFS_OEM_ID
            && bk_buf[510..512] == BOOT_SIGNATURE
        {
            if let Ok(bk_bpb) = NtfsBpb::parse(&bk_buf) {
                if ntfs_backup_matches_primary(&bpb, &bk_bpb) {
                    backup_verified = true;
                    final_length = n_min_bytes;
                }
            }
        }
    }

    if !backup_verified {
        let l_start_lba = start_off / disk_sector;
        let min_lba_span = n_min_bytes.div_ceil(disk_sector);
        let probe_start_lba = l_start_lba.saturating_add(min_lba_span);
        let mib_lbas = (ONE_MIB / disk_sector).max(1);
        let aligned_cap_lba = align_up_u64(probe_start_lba, mib_lbas).unwrap_or(probe_start_lba);
        let gap_end_lba = gap.end / disk_sector;
        let gpt_end_lba = geometry
            .effective_gpt_usable_lba_bounds()
            .map(|(_, last)| last.saturating_add(1))
            .unwrap_or(u64::MAX);
        let probe_end_lba = aligned_cap_lba.min(gap_end_lba).min(gpt_end_lba);

        let mut cur_lba = probe_start_lba;
        while cur_lba < probe_end_lba {
            let Some(off) = cur_lba.checked_mul(disk_sector) else {
                break;
            };
            if off.checked_add(512).is_none_or(|e| e > disk_end) {
                break;
            }
            if read_exact_unaligned(reader, off, &mut bk_buf).is_ok()
                && &bk_buf[3..11] == NTFS_OEM_ID
                && bk_buf[510..512] == BOOT_SIGNATURE
            {
                if let Ok(bk_bpb) = NtfsBpb::parse(&bk_buf) {
                    if ntfs_backup_matches_primary(&bpb, &bk_bpb) {
                        backup_verified = true;
                        final_length = off.saturating_sub(start_off).saturating_add(disk_sector);
                        break;
                    }
                }
            }
            cur_lba = cur_lba.saturating_add(1);
        }
    }

    if !backup_verified {
        warnings.push("未在预期边界或 1 MiB 钳制窗口内找到匹配的备份 $Boot".to_string());
    }

    let confidence = if backup_verified && checks_passed >= 3 {
        CandidateConfidence::High
    } else if checks_passed >= 2 || backup_verified {
        CandidateConfidence::Medium
    } else {
        CandidateConfidence::Low
    };

    let eligibility = if sector_mismatch {
        WritebackEligibility::ReadOnlyExportOnly(format!(
            "扇区大小错配（BPB {}B vs 磁盘 {}B）",
            bpb.bytes_per_sector, geometry.logical_sector_size
        ))
    } else {
        WritebackEligibility::Eligible
    };

    Some(PartitionCandidate {
        id: String::new(),
        starting_offset: start_off,
        partition_length: final_length,
        fs_kind: CandidateFsKind::Ntfs,
        confidence,
        writeback_eligibility: eligibility,
        volume_label,
        conflict_group_id: None,
        backup_gpt_meta: None,
        warnings,
    })
}

/// Reverse-locates an NTFS partition from a backup `$Boot` sector at `bk_off`.
/// If the primary `$Boot` is intact, delegates to [`probe_ntfs_primary_at`];
/// if the primary `$Boot` is dead, marks the recovered candidate `ReadOnlyExportOnly`.
fn probe_ntfs_backup_at(
    reader: &mut dyn VolumeReader,
    sec: &[u8],
    bk_off: u64,
    gap: ByteRange,
    geometry: &DiskSearchGeometry,
) -> Option<PartitionCandidate> {
    if sec.len() < 512 || &sec[3..11] != NTFS_OEM_ID || sec[510..512] != BOOT_SIGNATURE {
        return None;
    }
    let bk_bpb = NtfsBpb::parse(sec).ok()?;
    let bps = u64::from(bk_bpb.bytes_per_sector);
    let exact_start = bk_off.checked_sub(bk_bpb.total_sectors.checked_mul(bps)?)?;

    // Try exact start first, then 1 MiB aligned-down start within 1 MiB (for padded partitions).
    let mut start_candidates = vec![exact_start];
    let aligned_start = align_down_u64(exact_start, ONE_MIB);
    if aligned_start != exact_start
        && exact_start.saturating_sub(aligned_start) < ONE_MIB
        && aligned_start >= gap.start
    {
        start_candidates.push(aligned_start);
    }

    for start_off in start_candidates {
        if start_off < gap.start || start_off >= bk_off {
            continue;
        }
        // Check if primary $Boot at start_off is alive and matches.
        let mut pri_buf = [0u8; 512];
        let primary_alive = read_exact_unaligned(reader, start_off, &mut pri_buf).is_ok()
            && &pri_buf[3..11] == NTFS_OEM_ID
            && pri_buf[510..512] == BOOT_SIGNATURE
            && NtfsBpb::parse(&pri_buf)
                .ok()
                .is_some_and(|p| ntfs_backup_matches_primary(&p, &bk_bpb));
        if primary_alive {
            return probe_ntfs_primary_at(reader, &pri_buf, start_off, gap, geometry);
        }

        // Primary $Boot is dead/corrupt: cross-verify $MFT / $MFTMirr / FRN 3 / FRN 5.
        let part_len = bk_off
            .checked_sub(start_off)?
            .checked_add(u64::from(geometry.logical_sector_size))?;
        if part_len < bk_bpb.volume_size_bytes {
            continue;
        }
        let Some((volume_label, checks_passed, trim_suspected)) = cross_verify_ntfs_structures(
            reader,
            start_off,
            part_len,
            geometry.logical_sector_size,
            &bk_bpb,
        ) else {
            continue;
        };

        let mut warnings = vec![
            "主 $Boot 已损坏，通过盘尾备份 $Boot 反推重建边界；仅允许只读导出，禁止直接写回"
                .to_string(),
        ];
        if bk_bpb.bytes_per_sector != geometry.logical_sector_size {
            warnings.push(format!(
                "NTFS 备份 BPB 扇区大小（{}B）与磁盘逻辑扇区大小（{}B）不匹配",
                bk_bpb.bytes_per_sector, geometry.logical_sector_size
            ));
        }
        if trim_suspected {
            warnings.push("非驻留文件抽样全零，疑似 SSD TRIM 已擦除数据".to_string());
        }
        let confidence = if checks_passed >= 3 {
            CandidateConfidence::Medium
        } else {
            CandidateConfidence::Low
        };
        return Some(PartitionCandidate {
            id: String::new(),
            starting_offset: start_off,
            partition_length: part_len,
            fs_kind: CandidateFsKind::Ntfs,
            confidence,
            writeback_eligibility: WritebackEligibility::ReadOnlyExportOnly(
                "主 $Boot 已损坏，仅存备份 $Boot".to_string(),
            ),
            volume_label,
            conflict_group_id: None,
            backup_gpt_meta: None,
            warnings,
        });
    }
    None
}

fn verify_exfat_boot_region(
    reader: &mut dyn VolumeReader,
    region_off: u64,
    bps: u32,
) -> Option<(ExfatBpb, u32, u64)> {
    let bps_usize = usize::try_from(bps).ok()?;
    let len_11 = bps_usize.checked_mul(11)?;
    let len_12 = bps_usize.checked_mul(12)?;
    if region_off
        .checked_add(u64::try_from(len_12).ok()?)
        .is_none_or(|e| e > reader.volume_size())
    {
        return None;
    }
    let mut region = vec![0u8; len_12];
    read_exact_unaligned(reader, region_off, &mut region).ok()?;
    if &region[3..11] != EXFAT_OEM_ID || region[510..512] != BOOT_SIGNATURE {
        return None;
    }
    let bpb = ExfatBpb::parse(&region[..512]).ok()?;
    if bpb.bytes_per_sector != bps {
        return None;
    }
    let checksum = compute_exfat_boot_checksum(&region[..len_11]);
    let chk_sector = &region[len_11..len_12];
    for chunk in chk_sector.as_chunks::<4>().0 {
        if u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) != checksum {
            return None;
        }
    }
    let part_offset_field = read_u64_le(&region, 64).unwrap_or(0);
    Some((bpb, checksum, part_offset_field))
}

fn read_exfat_root_label(
    reader: &mut dyn VolumeReader,
    start_off: u64,
    bpb: &ExfatBpb,
) -> (bool, Option<String>) {
    let Some(root_rel) = bpb.cluster_to_byte_offset(bpb.first_cluster_of_root_dir) else {
        return (false, None);
    };
    let Some(root_abs) = start_off.checked_add(root_rel) else {
        return (false, None);
    };
    let read_len = usize::try_from(bpb.bytes_per_cluster.min(4096)).unwrap_or(512);
    if root_abs
        .checked_add(u64::try_from(read_len).unwrap_or(u64::MAX))
        .is_none_or(|e| e > reader.volume_size())
    {
        return (false, None);
    }
    let mut buf = vec![0u8; read_len];
    if read_exact_unaligned(reader, root_abs, &mut buf).is_err() {
        return (false, None);
    }
    let mut label = None;
    for slot in buf.as_chunks::<EXFAT_DIR_ENTRY_SIZE>().0 {
        if slot[0] == EXFAT_ENTRY_END_OF_DIR {
            break;
        }
        if slot[0] == 0x83 {
            let count = usize::from(slot[1]).min(11);
            let s = decode_utf16le(&slot[2..2 + count * 2]).trim().to_string();
            if !s.is_empty() {
                label = Some(s);
            }
            break;
        }
    }
    (true, label)
}

fn probe_exfat_at(
    reader: &mut dyn VolumeReader,
    sec: &[u8],
    start_off: u64,
    geometry: &DiskSearchGeometry,
) -> Option<PartitionCandidate> {
    if sec.len() < 512 || &sec[3..11] != EXFAT_OEM_ID || sec[510..512] != BOOT_SIGNATURE {
        return None;
    }
    let bpb = ExfatBpb::parse(sec).ok()?;
    let bps = bpb.bytes_per_sector;
    let bps_u64 = u64::from(bps);

    // Avoid reporting the 12-sector backup boot region as a standalone partition.
    if let Some(prev_primary_off) = start_off.checked_sub(bps_u64.saturating_mul(12)) {
        if let Some((prev_bpb, _, _)) = verify_exfat_boot_region(reader, prev_primary_off, bps) {
            if prev_bpb.volume_serial == bpb.volume_serial
                && prev_bpb.volume_length_sectors == bpb.volume_length_sectors
            {
                return None;
            }
        }
    }

    let (_, primary_checksum, part_offset_field) =
        verify_exfat_boot_region(reader, start_off, bps)?;

    let total_end = start_off.checked_add(bpb.volume_size_bytes)?;
    if total_end > geometry.disk_size_bytes {
        return None;
    }

    let mut warnings = Vec::new();
    let sector_mismatch = bpb.bytes_per_sector != geometry.logical_sector_size;
    if sector_mismatch {
        warnings.push(format!(
            "exFAT VBR 扇区大小（{}B）与磁盘逻辑扇区大小（{}B）不匹配，禁止写回分区表",
            bpb.bytes_per_sector, geometry.logical_sector_size
        ));
    }

    // Check backup boot region (sectors 12..24).
    let backup_ok = start_off
        .checked_add(bps_u64.saturating_mul(12))
        .and_then(|bk_off| verify_exfat_boot_region(reader, bk_off, bps))
        .is_some_and(|(bk_bpb, bk_chk, _)| {
            bk_chk == primary_checksum && bk_bpb.volume_serial == bpb.volume_serial
        });
    if !backup_ok {
        warnings.push("exFAT 备份引导区（12..23 扇区）缺失或校验不匹配".to_string());
    }

    let (root_ok, volume_label) = read_exfat_root_label(reader, start_off, &bpb);
    if !root_ok {
        return None;
    }

    // PartitionOffset is strictly a confidence bonus (supports cloned/shifted disks).
    let current_lba = start_off / u64::from(geometry.logical_sector_size);
    let offset_matches = part_offset_field == current_lba;
    if !offset_matches {
        warnings.push(format!(
            "exFAT PartitionOffset（{part_offset_field}）与当前 LBA（{current_lba}）不一致（可能是克隆或平移盘），未作为淘汰条件"
        ));
    }

    let confidence = if backup_ok && offset_matches {
        CandidateConfidence::High
    } else if backup_ok || offset_matches {
        CandidateConfidence::Medium
    } else {
        CandidateConfidence::Low
    };

    let eligibility = if sector_mismatch {
        WritebackEligibility::ReadOnlyExportOnly(format!(
            "扇区大小错配（VBR {}B vs 磁盘 {}B）",
            bpb.bytes_per_sector, geometry.logical_sector_size
        ))
    } else {
        WritebackEligibility::Eligible
    };

    Some(PartitionCandidate {
        id: String::new(),
        starting_offset: start_off,
        partition_length: bpb.volume_size_bytes,
        fs_kind: CandidateFsKind::Exfat,
        confidence,
        writeback_eligibility: eligibility,
        volume_label,
        conflict_group_id: None,
        backup_gpt_meta: None,
        warnings,
    })
}

fn read_fat32_root_label(
    reader: &mut dyn VolumeReader,
    start_off: u64,
    bpb: &Fat32Bpb,
    boot: &[u8],
) -> (bool, Option<String>) {
    let Some(root_rel) = bpb.cluster_to_byte_offset(bpb.root_cluster) else {
        return (false, None);
    };
    let Some(root_abs) = start_off.checked_add(root_rel) else {
        return (false, None);
    };
    let read_len = usize::try_from(bpb.bytes_per_cluster.min(4096)).unwrap_or(512);
    if root_abs
        .checked_add(u64::try_from(read_len).unwrap_or(u64::MAX))
        .is_none_or(|e| e > reader.volume_size())
    {
        return (false, None);
    }
    let mut buf = vec![0u8; read_len];
    if read_exact_unaligned(reader, root_abs, &mut buf).is_err() {
        return (false, None);
    }
    let mut label = None;
    for slot in buf.as_chunks::<FAT32_DIR_ENTRY_SIZE>().0 {
        if slot[0] == FAT32_ENTRY_FREE {
            break;
        }
        if (slot[11] & FAT32_ATTR_VOLUME_ID) != 0 && slot[11] != 0x0F {
            let s = String::from_utf8_lossy(&slot[0..11]).trim().to_string();
            if !s.is_empty() {
                label = Some(s);
            }
            break;
        }
    }
    if label.is_none() && boot.len() >= 82 && boot[66] == 0x29 {
        let s = String::from_utf8_lossy(&boot[71..82]).trim().to_string();
        if !s.is_empty() && !s.eq_ignore_ascii_case("NO NAME") {
            label = Some(s);
        }
    }
    (true, label)
}

fn probe_fat32_at(
    reader: &mut dyn VolumeReader,
    sec: &[u8],
    start_off: u64,
    geometry: &DiskSearchGeometry,
) -> Option<PartitionCandidate> {
    if sec.len() < 512 || sec[510..512] != BOOT_SIGNATURE {
        return None;
    }
    let bpb = Fat32Bpb::parse(sec).ok()?;
    let bps = u32::from(bpb.bytes_per_sector);
    let bps_u64 = u64::from(bps);
    let media = sec[21];
    if !(media == 0xF0 || media >= 0xF8) {
        return None;
    }

    let bk_boot_sec = read_u16_le(sec, 50).unwrap_or(0);
    let fs_info_sec = read_u16_le(sec, 48).unwrap_or(0);

    // Avoid reporting the backup boot sector (typically sector 6) as a duplicate partition.
    if bk_boot_sec > 0 && bk_boot_sec < bpb.reserved_sectors {
        if let Some(prev_off) = start_off.checked_sub(u64::from(bk_boot_sec).saturating_mul(bps_u64))
        {
            let mut prev_boot = [0u8; 512];
            if read_exact_unaligned(reader, prev_off, &mut prev_boot).is_ok()
                && prev_boot[510..512] == BOOT_SIGNATURE
                && Fat32Bpb::parse(&prev_boot).ok().is_some_and(|p| {
                    p.volume_serial == bpb.volume_serial
                        && p.total_sectors == bpb.total_sectors
                        && p.bytes_per_sector == bpb.bytes_per_sector
                })
            {
                return None;
            }
        }
    }

    let total_end = start_off.checked_add(bpb.volume_size_bytes)?;
    if total_end > geometry.disk_size_bytes {
        return None;
    }

    // Strict bare-scan gate: FAT1 first entry must match media descriptor + 0xFF + 0xFF.
    let fat1_off = start_off.checked_add(u64::from(bpb.reserved_sectors).checked_mul(bps_u64)?)?;
    let mut fat_head = [0u8; 4];
    if read_exact_unaligned(reader, fat1_off, &mut fat_head).is_err() {
        return None;
    }
    if fat_head[0] != media || fat_head[1] != 0xFF || fat_head[2] != 0xFF {
        return None;
    }

    let (root_ok, volume_label) = read_fat32_root_label(reader, start_off, &bpb, sec);
    if !root_ok {
        return None;
    }

    // BPB_FSInfo and BPB_BkBootSec are strictly confidence bonuses (0xFFFF / 0 are legal).
    let mut bonus = 0u8;
    if fs_info_sec != 0 && fs_info_sec != 0xFFFF && fs_info_sec < bpb.reserved_sectors {
        let mut fsi = [0u8; 512];
        if let Some(fsi_off) = start_off.checked_add(u64::from(fs_info_sec).saturating_mul(bps_u64))
        {
            if read_exact_unaligned(reader, fsi_off, &mut fsi).is_ok()
                && &fsi[0..4] == b"RRaA"
                && &fsi[484..488] == b"rrAa"
            {
                bonus += 1;
            }
        }
    }
    if bk_boot_sec != 0 && bk_boot_sec != 0xFFFF && bk_boot_sec < bpb.reserved_sectors {
        let mut bk = [0u8; 512];
        if let Some(bk_off) = start_off.checked_add(u64::from(bk_boot_sec).saturating_mul(bps_u64))
        {
            if read_exact_unaligned(reader, bk_off, &mut bk).is_ok()
                && bk[510..512] == BOOT_SIGNATURE
                && Fat32Bpb::parse(&bk).ok().is_some_and(|b| {
                    b.volume_serial == bpb.volume_serial
                        && b.total_sectors == bpb.total_sectors
                })
            {
                bonus += 1;
            }
        }
    }

    let mut warnings = Vec::new();
    let sector_mismatch = bps != geometry.logical_sector_size;
    if sector_mismatch {
        warnings.push(format!(
            "FAT32 VBR 扇区大小（{bps}B）与磁盘逻辑扇区大小（{}B）不匹配，禁止写回分区表",
            geometry.logical_sector_size
        ));
    }

    let confidence = match bonus {
        2 => CandidateConfidence::High,
        1 => CandidateConfidence::Medium,
        _ => CandidateConfidence::Medium,
    };

    let eligibility = if sector_mismatch {
        WritebackEligibility::ReadOnlyExportOnly(format!(
            "扇区大小错配（VBR {bps}B vs 磁盘 {}B）",
            geometry.logical_sector_size
        ))
    } else {
        WritebackEligibility::Eligible
    };

    Some(PartitionCandidate {
        id: String::new(),
        starting_offset: start_off,
        partition_length: bpb.volume_size_bytes,
        fs_kind: CandidateFsKind::Fat32,
        confidence,
        writeback_eligibility: eligibility,
        volume_label,
        conflict_group_id: None,
        backup_gpt_meta: None,
        warnings,
    })
}

/// Primary VBR spot-check helper used by Tier 0 Backup GPT Gate 4.
pub(crate) fn probe_vbr_spot_check(
    reader: &mut dyn VolumeReader,
    start_offset: u64,
    length: u64,
    disk_logical_sector_size: u32,
) -> Option<VbrSpotCheckResult> {
    if length < 512 {
        return None;
    }
    let mut sec = [0u8; 512];
    read_exact_unaligned(reader, start_offset, &mut sec).ok()?;
    let end = start_offset.checked_add(length)?;
    if let Some(bl) = probe_bitlocker_at(&sec, start_offset, end, Some(length)) {
        return Some(VbrSpotCheckResult {
            fs_kind: bl.fs_kind,
            volume_label: None,
            writeback_eligibility: bl.writeback_eligibility,
            warnings: bl.warnings,
        });
    }

    let geo = DiskSearchGeometry {
        disk_size_bytes: reader.volume_size(),
        logical_sector_size: disk_logical_sector_size,
        partition_style: diskops_proto::PartitionStyle::Unknown,
        live_partitions: Vec::new(),
        mbr_extended_containers: Vec::new(),
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let gap = ByteRange::new(start_offset, end);

    if let Some(c) = probe_ntfs_primary_at(reader, &sec, start_offset, gap, &geo)
        .or_else(|| probe_exfat_at(reader, &sec, start_offset, &geo))
        .or_else(|| probe_fat32_at(reader, &sec, start_offset, &geo))
    {
        return Some(VbrSpotCheckResult {
            fs_kind: c.fs_kind,
            volume_label: c.volume_label,
            writeback_eligibility: c.writeback_eligibility,
            warnings: c.warnings,
        });
    }
    None
}

fn probe_primary_at(
    reader: &mut dyn VolumeReader,
    sec: &[u8],
    start_off: u64,
    gap: ByteRange,
    geometry: &DiskSearchGeometry,
) -> Option<PartitionCandidate> {
    if !sector_looks_interesting(sec) {
        return None;
    }
    probe_bitlocker_at(sec, start_off, gap.end, None)
        .or_else(|| probe_ntfs_primary_at(reader, sec, start_off, gap, geometry))
        .or_else(|| probe_exfat_at(reader, sec, start_off, geometry))
        .or_else(|| probe_fat32_at(reader, sec, start_off, geometry))
}

fn collect_quick_boundaries(gap: ByteRange, sector_size: u64) -> Vec<u64> {
    let mut set = BTreeSet::new();
    set.insert(gap.start);
    let lba63 = 63u64.saturating_mul(sector_size);
    if lba63 >= gap.start && lba63 < gap.end {
        set.insert(lba63);
    }
    if let Some(mut pos) = align_up_u64(gap.start, ONE_MIB) {
        while pos < gap.end {
            set.insert(pos);
            match pos.checked_add(ONE_MIB) {
                Some(next) => pos = next,
                None => break,
            }
        }
    }
    set.insert(gap.end);
    set.into_iter().collect()
}

fn scan_quick<F: FnMut(PartSearchProgress)>(
    reader: &mut dyn VolumeReader,
    geometry: &DiskSearchGeometry,
    gaps: &[ByteRange],
    cancel: &AtomicBool,
    on_progress: &mut F,
    candidates: &mut Vec<PartitionCandidate>,
) -> bool {
    let sector = u64::from(geometry.logical_sector_size);
    let total_bytes: u64 = gaps.iter().map(ByteRange::len).sum();
    let mut done_bytes = 0u64;
    let mut sec = [0u8; 512];

    for &gap in gaps {
        let boundaries = collect_quick_boundaries(gap, sector);
        let mut cursor = gap.start;
        for b in boundaries {
            if cancel.load(Ordering::Relaxed) {
                return true;
            }
            if b < cursor {
                continue;
            }
            // Check B - S_d for the preceding NTFS backup $Boot.
            if b >= gap.start.saturating_add(sector) {
                let bk_off = b - sector;
                if bk_off.checked_add(512).is_some_and(|e| e <= geometry.disk_size_bytes)
                    && read_exact_unaligned(reader, bk_off, &mut sec).is_ok()
                    && sector_looks_interesting(&sec)
                {
                    if let Some(cand) = probe_ntfs_backup_at(reader, &sec, bk_off, gap, geometry) {
                        candidates.push(cand);
                    }
                }
            }
            // Check B for a primary VBR / BitLocker boundary.
            if b < gap.end
                && b.checked_add(512).is_some_and(|e| e <= geometry.disk_size_bytes)
                && read_exact_unaligned(reader, b, &mut sec).is_ok()
            {
                if let Some(cand) = probe_primary_at(reader, &sec, b, gap, geometry) {
                    let jump_end = cand
                        .starting_offset
                        .saturating_add(cand.partition_length)
                        .min(gap.end);
                    let should_jump = cand.confidence == CandidateConfidence::High
                        && cand.fs_kind != CandidateFsKind::BitLockerProtectedBoundary;
                    candidates.push(cand);
                    if should_jump && jump_end > cursor {
                        cursor = jump_end;
                    }
                }
            }
            let gap_progress = b.saturating_sub(gap.start);
            on_progress(PartSearchProgress {
                stage: "quick".to_string(),
                bytes_scanned: done_bytes.saturating_add(gap_progress),
                total_bytes,
                candidates_found: candidates.len(),
            });
        }
        done_bytes = done_bytes.saturating_add(gap.len());
    }
    false
}

/// Deep sequential scan using 4 MiB chunks with a 24-sector sliding overlap window.
/// Smart Jump is intentionally disabled so inner partitions inside stale shadows are always found.
fn scan_deep<F: FnMut(PartSearchProgress)>(
    reader: &mut dyn VolumeReader,
    geometry: &DiskSearchGeometry,
    gaps: &[ByteRange],
    cancel: &AtomicBool,
    on_progress: &mut F,
    candidates: &mut Vec<PartitionCandidate>,
) -> bool {
    let sector_usize = usize::try_from(geometry.logical_sector_size).unwrap_or(512);
    let sector_u64 = u64::from(geometry.logical_sector_size);
    let overlap_bytes = sector_usize.saturating_mul(EXFAT_BOOT_SECTORS);
    let total_bytes: u64 = gaps.iter().map(ByteRange::len).sum();
    let mut done_bytes = 0u64;

    for &gap in gaps {
        let mut chunk_pos = gap.start;
        while chunk_pos < gap.end {
            if cancel.load(Ordering::Relaxed) {
                return true;
            }
            let remaining = gap.end.saturating_sub(chunk_pos);
            let core_len = usize::try_from(remaining.min(DEEP_CHUNK_BYTES as u64))
                .unwrap_or(DEEP_CHUNK_BYTES);
            let read_len_u64 = (core_len as u64)
                .saturating_add(overlap_bytes as u64)
                .min(geometry.disk_size_bytes.saturating_sub(chunk_pos));
            let aligned_read_len = align_down_u64(read_len_u64, sector_u64);
            let Ok(read_usize) = usize::try_from(aligned_read_len) else {
                break;
            };
            if read_usize < 512 {
                break;
            }

            let mut buf = vec![0u8; read_usize];
            if read_exact_unaligned(reader, chunk_pos, &mut buf).is_err() {
                // Skip unreadable bad chunk and continue advancing.
                chunk_pos = chunk_pos.saturating_add(core_len as u64);
                done_bytes = done_bytes.saturating_add(core_len as u64);
                continue;
            }

            let scan_limit = core_len.min(buf.len());
            let mut rel = 0usize;
            while rel + 512 <= buf.len() && rel < scan_limit {
                if cancel.load(Ordering::Relaxed) {
                    return true;
                }
                let sec = &buf[rel..rel + 512];
                if sector_looks_interesting(sec) {
                    let abs_off = chunk_pos.saturating_add(rel as u64);
                    if let Some(cand) = probe_primary_at(reader, sec, abs_off, gap, geometry) {
                        candidates.push(cand);
                    } else if let Some(cand) =
                        probe_ntfs_backup_at(reader, sec, abs_off, gap, geometry)
                    {
                        candidates.push(cand);
                    }
                }
                rel = rel.saturating_add(sector_usize);
            }

            chunk_pos = chunk_pos.saturating_add(core_len as u64);
            done_bytes = done_bytes.saturating_add(core_len as u64);
            on_progress(PartSearchProgress {
                stage: "deep".to_string(),
                bytes_scanned: done_bytes.min(total_bytes),
                total_bytes,
                candidates_found: candidates.len(),
            });
        }
    }
    false
}

fn post_process_candidates(
    raw: Vec<PartitionCandidate>,
    geometry: &DiskSearchGeometry,
) -> Vec<PartitionCandidate> {
    // 1. Deduplicate identical `(starting_offset, partition_length, fs_kind)`.
    let mut deduped: Vec<PartitionCandidate> = Vec::with_capacity(raw.len());
    for mut cand in raw {
        if cand.partition_length == 0 {
            continue;
        }
        if let Some(existing) = deduped.iter_mut().find(|e| {
            e.starting_offset == cand.starting_offset
                && e.partition_length == cand.partition_length
                && e.fs_kind == cand.fs_kind
        }) {
            let new_better = (cand.confidence, cand.writeback_eligibility.is_eligible())
                > (
                    existing.confidence,
                    existing.writeback_eligibility.is_eligible(),
                );
            if new_better {
                *existing = cand;
            } else if existing.volume_label.is_none() {
                existing.volume_label = cand.volume_label.take();
            }
            continue;
        }
        deduped.push(cand);
    }

    // 2. GPT [FirstUsableLBA, LastUsableLBA] boundary validation.
    let sector = u64::from(geometry.logical_sector_size);
    let gpt_bounds_bytes = geometry.effective_gpt_usable_lba_bounds().and_then(|(f, l)| {
        let start = f.checked_mul(sector)?;
        let end = l.checked_add(1)?.checked_mul(sector)?;
        Some(ByteRange::new(start, end))
    });
    for cand in &mut deduped {
        cand.conflict_group_id = None;
        if let (Some(usable), Some(range)) = (gpt_bounds_bytes, cand.byte_range()) {
            if range.start < usable.start || range.end > usable.end {
                let msg = "候选分区超出 GPT 可用 LBA 范围 [FirstUsableLBA, LastUsableLBA]，禁止写回分区表"
                    .to_string();
                cand.warnings.push(msg.clone());
                if cand.writeback_eligibility.is_eligible() {
                    cand.writeback_eligibility = WritebackEligibility::ReadOnlyExportOnly(msg);
                }
            }
        }
    }

    // 3. Nested image downgrade (strictly contained inside a strictly higher-confidence candidate).
    let n = deduped.len();
    let mut is_nested = vec![false; n];
    for i in 0..n {
        if deduped[i].fs_kind == CandidateFsKind::BitLockerProtectedBoundary {
            continue;
        }
        let Some(inner_range) = deduped[i].byte_range() else {
            continue;
        };
        for j in 0..n {
            if i == j {
                continue;
            }
            let Some(outer_range) = deduped[j].byte_range() else {
                continue;
            };
            if deduped[j].confidence > deduped[i].confidence
                && outer_range.strictly_contains(&inner_range)
            {
                is_nested[i] = true;
                break;
            }
        }
    }
    for (idx, nested) in is_nested.iter().enumerate() {
        if *nested {
            deduped[idx].confidence = CandidateConfidence::SuspectedNestedImage;
            let msg = "疑似嵌套磁盘镜像或子卷残影（被更高置信度候选完整包覆）".to_string();
            if deduped[idx].writeback_eligibility.is_eligible() {
                deduped[idx].writeback_eligibility =
                    WritebackEligibility::ReadOnlyExportOnly(msg.clone());
            }
            deduped[idx].warnings.push(msg);
        }
    }

    // 4. Connected overlap conflict grouping across non-nested candidates + BitLocker interception.
    let mut non_nested_indices: Vec<usize> = (0..n).filter(|&i| !is_nested[i]).collect();
    non_nested_indices.sort_by_key(|&i| (deduped[i].starting_offset, deduped[i].partition_length));

    let mut group_id = 0u32;
    let mut pos = 0usize;
    while pos < non_nested_indices.len() {
        let first_idx = non_nested_indices[pos];
        let mut comp_end = deduped[first_idx]
            .byte_range()
            .map_or(deduped[first_idx].starting_offset, |r| r.end);
        let mut end_pos = pos + 1;
        while end_pos < non_nested_indices.len() {
            let next_idx = non_nested_indices[end_pos];
            let next_start = deduped[next_idx].starting_offset;
            if next_start < comp_end {
                let next_end = deduped[next_idx]
                    .byte_range()
                    .map_or(next_start, |r| r.end);
                comp_end = comp_end.max(next_end);
                end_pos += 1;
            } else {
                break;
            }
        }

        if end_pos - pos >= 2 {
            group_id = group_id.saturating_add(1);
            let touches_bitlocker = non_nested_indices[pos..end_pos]
                .iter()
                .any(|&i| deduped[i].fs_kind == CandidateFsKind::BitLockerProtectedBoundary);
            for &i in &non_nested_indices[pos..end_pos] {
                deduped[i].conflict_group_id = Some(group_id);
                if touches_bitlocker
                    && deduped[i].fs_kind != CandidateFsKind::BitLockerProtectedBoundary
                    && deduped[i].writeback_eligibility.is_eligible()
                {
                    let msg = "候选范围与 BitLocker 保护边界重叠，已拦截自动写回".to_string();
                    deduped[i].writeback_eligibility =
                        WritebackEligibility::ReadOnlyExportOnly(msg.clone());
                    deduped[i].warnings.push(msg);
                }
            }
        }
        pos = end_pos;
    }

    // 5. Deterministic sort and stable ID assignment.
    deduped.sort_by_key(|c| (c.starting_offset, c.partition_length, c.fs_kind));
    for (idx, cand) in deduped.iter_mut().enumerate() {
        if cand.id.is_empty() {
            cand.id = format!("cand-{idx}-{}", cand.starting_offset);
        }
    }
    deduped
}

/// Executes the three-stage lossless lost-partition search engine.
pub fn search_lost_partitions<F: FnMut(PartSearchProgress)>(
    reader: &mut dyn VolumeReader,
    geometry: &DiskSearchGeometry,
    mode: SearchMode,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PartSearchResult, PartSearchError> {
    geometry.validate()?;

    let tier0 = probe_backup_gpt_and_ldm(reader, geometry);
    let mut warnings = tier0.warnings;

    if tier0.tier0_available {
        let candidates = post_process_candidates(tier0.candidates, geometry);
        on_progress(PartSearchProgress {
            stage: "tier0_backup_gpt".to_string(),
            bytes_scanned: 0,
            total_bytes: 0,
            candidates_found: candidates.len(),
        });
        return Ok(PartSearchResult {
            mode,
            tier0_backup_gpt_hit: true,
            ldm_detected: tier0.ldm_detected,
            storage_spaces_detected: tier0.storage_spaces_detected,
            skipped_hit_ranges: false,
            cancelled: false,
            scanned_gaps: Vec::new(),
            candidates,
            warnings,
        });
    }

    let gaps = compute_unallocated_gaps(geometry);
    if gaps.is_empty() {
        warnings.push("未发现大于或等于 1 MiB 的未分配间隙可供扫描".to_string());
    }

    let mut raw_candidates = Vec::new();
    let cancelled = match mode {
        SearchMode::Quick => scan_quick(
            reader,
            geometry,
            &gaps,
            cancel,
            &mut on_progress,
            &mut raw_candidates,
        ),
        SearchMode::Deep => scan_deep(
            reader,
            geometry,
            &gaps,
            cancel,
            &mut on_progress,
            &mut raw_candidates,
        ),
    };

    let candidates = post_process_candidates(raw_candidates, geometry);
    Ok(PartSearchResult {
        mode,
        tier0_backup_gpt_hit: false,
        ldm_detected: tier0.ldm_detected,
        storage_spaces_detected: tier0.storage_spaces_detected,
        skipped_hit_ranges: mode == SearchMode::Quick,
        cancelled,
        scanned_gaps: gaps,
        candidates,
        warnings,
    })
}
