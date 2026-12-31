//! Read-only single-level live directory browser for unmounted partition candidates.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use super::types::{CandidateFsKind, LiveDirEntry, LiveDirListing, PartSearchError};
use crate::recovery::exfat::bpb::ExfatBpb;
use crate::recovery::exfat::scanner::{
    exfat_timestamp_to_unix_ms, EXFAT_ATTR_DIRECTORY, EXFAT_DIR_ENTRY_SIZE, EXFAT_ENTRY_END_OF_DIR,
    EXFAT_ENTRY_FILE_ACTIVE, EXFAT_ENTRY_NAME_ACTIVE, EXFAT_ENTRY_STREAM_ACTIVE, EXFAT_FAT_BAD,
    EXFAT_FAT_EOC_MIN, EXFAT_FAT_FREE, EXFAT_FLAG_NO_FAT_CHAIN,
};
use crate::recovery::fat32::bpb::Fat32Bpb;
use crate::recovery::fat32::scanner::{
    fat32_short_name_checksum, fat32_timestamp_to_unix_ms, Fat32FatCache, FAT32_ATTR_DIRECTORY,
    FAT32_ATTR_LFN, FAT32_ATTR_VOLUME_ID, FAT32_DIR_ENTRY_SIZE, FAT32_ENTRY_DELETED,
    FAT32_ENTRY_ESCAPE_05, FAT32_ENTRY_FREE, FAT32_FAT_BAD, FAT32_FAT_EOC_MIN, FAT32_FAT_FREE,
    FAT32_NTRES_LOWER_BASE, FAT32_NTRES_LOWER_EXT,
};
use crate::recovery::image::PartitionSliceReader;
use crate::recovery::ntfs::bpb::NtfsBpb;
use crate::recovery::ntfs::lznt1::{decompress_lznt1_unit, validate_compression_unit, Lznt1Error};
use crate::recovery::ntfs::mft::{
    apply_usa_fixup, decode_data_runs, map_runs_offset, ntfs_filetime_to_unix_ms,
    parse_attribute_list_entries, parse_mft_record_raw, read_runs_into_vec,
    resolve_complete_record, AttributeListSource, DataRun, DataRunCursor, MftParseError, MftTable,
    ResolvedData, ATTR_ATTRIBUTE_LIST, ATTR_END_MARKER, MAX_ATTR_LIST_BYTES,
    MAX_DATA_RUNS_PER_FILE, MAX_EXTENSION_RECORDS, MFT_FLAG_DIRECTORY, MFT_RECORD_ROOT_DIR,
    USA_STRIDE_BYTES,
};
use crate::recovery::ntfs::scanner::{
    write_phys_chunk_with_fallback, write_zeros, DataEncoding, ExtractError,
};
use crate::recovery::reader::{read_exact_unaligned, AlignedBuffer, ReadFault, VolumeReader};

pub const MAX_LIVE_DIR_ENTRIES: usize = 1000;
pub const MAX_NTFS_INDX_BLOCKS: usize = 64;
const MAX_FAT_DIR_CLUSTERS: usize = 256;
const FAT_CACHE_WINDOW_BYTES: usize = 64 * 1024;
const LIVE_STREAM_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const LIVE_CLUSTER_BATCH_CAP: usize = 1024;

const ATTR_VOLUME_NAME: u32 = 0x60;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const INDEX_ENTRY_END: u16 = 0x02;
const FILE_ATTR_DIRECTORY_FN: u32 = 0x1000_0000;
const NTFS_FIRST_USER_FRN: u64 = 16;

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

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[inline]
fn namespace_rank(ns: u8) -> u8 {
    match ns {
        3 => 3, // Win32 + DOS
        1 => 3, // Win32
        0 => 2, // POSIX
        2 => 1, // DOS 8.3
        _ => 0,
    }
}

/// Applies fixed 512-byte stride USA fixup to an NTFS `INDX` block.
/// Returns `false` if signature, USA bounds, or any trailing 2-byte USN check fails.
pub(crate) fn apply_indx_usa_fixup(block: &mut [u8]) -> bool {
    if block.len() < 42 || &block[0..4] != b"INDX" {
        return false;
    }
    let (Some(usa_offset), Some(usa_count)) = (
        read_u16_le(block, 4).map(usize::from),
        read_u16_le(block, 6).map(usize::from),
    ) else {
        return false;
    };
    if usa_count < 2 || usa_offset < 40 {
        return false;
    }
    let Some(usa_bytes) = usa_count.checked_mul(2) else {
        return false;
    };
    let Some(usa_end) = usa_offset.checked_add(usa_bytes) else {
        return false;
    };
    if usa_end > block.len() {
        return false;
    }
    let entries = usa_count - 1;
    let Some(required_len) = entries.checked_mul(USA_STRIDE_BYTES) else {
        return false;
    };
    if required_len > block.len() {
        return false;
    }
    let usn = [block[usa_offset], block[usa_offset + 1]];
    for i in 0..entries {
        let sector_end = (i + 1) * USA_STRIDE_BYTES;
        let fixup_pos = usa_offset + 2 + i * 2;
        if block[sector_end - 2..sector_end] != usn {
            return false;
        }
        let orig = [block[fixup_pos], block[fixup_pos + 1]];
        block[sector_end - 2] = orig[0];
        block[sector_end - 1] = orig[1];
    }
    true
}

/// Reads the NTFS volume label from FRN 3 (`$Volume`) `$VOLUME_NAME (0x60)`.
pub(crate) fn read_ntfs_volume_label(
    reader: &mut dyn VolumeReader,
    mft: &MftTable,
) -> Option<String> {
    let mut raw = mft.read_record(reader, 3).ok()?;
    let _ = apply_usa_fixup(&mut raw).ok()?;
    let first_attr = usize::from(read_u16_le(&raw, 20)?);
    let bytes_in_use = usize::try_from(read_u32_le(&raw, 24)?).unwrap_or(raw.len());
    let limit = if bytes_in_use >= 48 && bytes_in_use <= raw.len() {
        bytes_in_use
    } else {
        raw.len()
    };
    let mut pos = first_attr;
    while pos + 8 <= limit {
        let attr_type = read_u32_le(&raw, pos)?;
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = usize::try_from(read_u32_le(&raw, pos + 4)?).ok()?;
        if attr_len < 16 {
            break;
        }
        let end = pos.checked_add(attr_len)?;
        if end > limit {
            break;
        }
        let attr = &raw[pos..end];
        if attr_type == ATTR_VOLUME_NAME && attr[8] == 0 && attr.len() >= 24 {
            let val_len = usize::try_from(read_u32_le(attr, 16)?).ok()?;
            let val_off = usize::from(read_u16_le(attr, 20)?);
            let vend = val_off.checked_add(val_len)?;
            if vend <= attr.len() && val_len >= 2 {
                let label = decode_utf16le(&attr[val_off..vend]).trim().to_string();
                if !label.is_empty() {
                    return Some(label);
                }
            }
        }
        pos = end;
    }
    None
}

/// Parses an NTFS `$Boot` sector from partition offset 0, falling back to the trailing
/// backup `$Boot` sector so damaged-primary candidates remain browsable.
fn parse_ntfs_bpb_for_browse(
    part_reader: &mut dyn VolumeReader,
    part_len: u64,
    disk_sector_size: u32,
) -> Result<(NtfsBpb, Option<String>), PartSearchError> {
    let mut boot = [0u8; 512];
    if read_exact_unaligned(part_reader, 0, &mut boot).is_ok() {
        if let Ok(bpb) = NtfsBpb::parse(&boot) {
            return Ok((bpb, None));
        }
    }
    let step = u64::from(disk_sector_size);
    if part_len >= step {
        let bk_off = part_len - step;
        if read_exact_unaligned(part_reader, bk_off, &mut boot).is_ok() {
            if let Ok(bpb) = NtfsBpb::parse(&boot) {
                return Ok((
                    bpb,
                    Some("主 $Boot 已损坏，已自动回退使用备份 $Boot 浏览目录".to_string()),
                ));
            }
        }
    }
    Err(PartSearchError::InvalidBootRecord(
        "无法解析 NTFS 主或备份 $Boot".to_string(),
    ))
}

struct NtfsIndexCollector {
    index_roots: Vec<Vec<u8>>,
    index_alloc_runs: Vec<DataRun>,
    index_alloc_real_size: u64,
    attr_list: Option<AttributeListSource>,
}

fn collect_i30_from_record(raw: &mut [u8], out: &mut NtfsIndexCollector) -> bool {
    if apply_usa_fixup(raw).is_err() {
        return false;
    }
    let Some(first_attr) = read_u16_le(raw, 20).map(usize::from) else {
        return false;
    };
    let bytes_in_use = read_u32_le(raw, 24)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(raw.len());
    let limit = if bytes_in_use >= 48 && bytes_in_use <= raw.len() {
        bytes_in_use
    } else {
        raw.len()
    };

    let mut pos = first_attr;
    while pos + 8 <= limit {
        let Some(attr_type) = read_u32_le(raw, pos) else {
            break;
        };
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let Some(attr_len) = read_u32_le(raw, pos + 4).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        if attr_len < 16 {
            break;
        }
        let Some(end) = pos.checked_add(attr_len) else {
            break;
        };
        if end > limit {
            break;
        }
        let attr = &raw[pos..end];
        let non_res = attr[8];
        let name_len = usize::from(attr[9]);
        let Some(name_off) = read_u16_le(attr, 10).map(usize::from) else {
            break;
        };
        let is_i30 = name_len == 4
            && name_off
                .checked_add(8)
                .is_some_and(|nend| nend <= attr.len() && decode_utf16le(&attr[name_off..nend]) == "$I30");

        match attr_type {
            ATTR_INDEX_ROOT if is_i30 && non_res == 0 && attr.len() >= 24 => {
                if let (Some(val_len), Some(val_off)) = (
                    read_u32_le(attr, 16).and_then(|v| usize::try_from(v).ok()),
                    read_u16_le(attr, 20).map(usize::from),
                ) {
                    if let Some(vend) = val_off.checked_add(val_len) {
                        if vend <= attr.len() {
                            out.index_roots.push(attr[val_off..vend].to_vec());
                        }
                    }
                }
            }
            ATTR_INDEX_ALLOCATION if is_i30 && non_res != 0 && attr.len() >= 64 => {
                if let (Some(run_off), Some(real_size)) = (
                    read_u16_le(attr, 32).map(usize::from),
                    read_u64_le(attr, 48),
                ) {
                    if run_off < attr.len() {
                        if let Ok(runs) = decode_data_runs(&attr[run_off..], MAX_DATA_RUNS_PER_FILE)
                        {
                            out.index_alloc_runs.extend(runs);
                            out.index_alloc_real_size =
                                out.index_alloc_real_size.max(real_size);
                        }
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST if out.attr_list.is_none() => {
                if non_res == 0 && attr.len() >= 24 {
                    if let (Some(val_len), Some(val_off)) = (
                        read_u32_le(attr, 16).and_then(|v| usize::try_from(v).ok()),
                        read_u16_le(attr, 20).map(usize::from),
                    ) {
                        if let Some(vend) = val_off.checked_add(val_len) {
                            if vend <= attr.len() {
                                out.attr_list = Some(AttributeListSource::Resident(
                                    attr[val_off..vend].to_vec(),
                                ));
                            }
                        }
                    }
                } else if non_res != 0 && attr.len() >= 64 {
                    if let (Some(run_off), Some(real_size)) = (
                        read_u16_le(attr, 32).map(usize::from),
                        read_u64_le(attr, 48),
                    ) {
                        if run_off < attr.len() {
                            if let Ok(runs) =
                                decode_data_runs(&attr[run_off..], MAX_DATA_RUNS_PER_FILE)
                            {
                                out.attr_list =
                                    Some(AttributeListSource::NonResident { real_size, runs });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        pos = end;
    }
    true
}

/// Parses entries inside a single NTFS index node header (`node_buf` starting at the node header).
/// Enforces strict `entry_length >= 16` bounds, end-flag stop, cycle-safe `visited_frns`, and
/// the 1000-entry truncation cap.
fn parse_ntfs_index_node(
    node_buf: &[u8],
    target_frn: u64,
    visited_frns: &mut HashSet<u64>,
    best_by_frn: &mut BTreeMap<u64, (u8, LiveDirEntry)>,
    truncated: &mut bool,
    warnings: &mut Vec<String>,
) {
    if node_buf.len() < 16 {
        return;
    }
    let (Some(first_entry_off), Some(total_node_len)) = (
        read_u32_le(node_buf, 0).and_then(|v| usize::try_from(v).ok()),
        read_u32_le(node_buf, 4).and_then(|v| usize::try_from(v).ok()),
    ) else {
        return;
    };
    let node_end = total_node_len.min(node_buf.len());
    if first_entry_off < 16 || first_entry_off >= node_end {
        return;
    }

    let mut pos = first_entry_off;
    while pos + 16 <= node_end {
        let (Some(file_ref), Some(entry_len), Some(key_len), Some(flags)) = (
            read_u64_le(node_buf, pos),
            read_u16_le(node_buf, pos + 8).map(usize::from),
            read_u16_le(node_buf, pos + 10).map(usize::from),
            read_u16_le(node_buf, pos + 12),
        ) else {
            break;
        };
        if entry_len < 16 {
            warnings.push("检测到畸形 NTFS 索引项（entry_length < 16），已安全中止当前块".to_string());
            break;
        }
        let Some(entry_end) = pos.checked_add(entry_len) else {
            break;
        };
        if entry_end > node_end {
            warnings.push("检测到越界 NTFS 索引项，已安全中止当前块".to_string());
            break;
        }
        if (flags & INDEX_ENTRY_END) != 0 {
            break;
        }

        let frn = file_ref & 0x0000_FFFF_FFFF_FFFF;
        if frn >= NTFS_FIRST_USER_FRN && frn != target_frn && key_len >= 66 {
            let Some(key_end) = pos.checked_add(16).and_then(|s| s.checked_add(key_len)) else {
                break;
            };
            if key_end <= entry_end {
                let key = &node_buf[pos + 16..key_end];
                let fn_len = usize::from(key[64]);
                let namespace = key[65];
                if let Some(name_end) = fn_len.checked_mul(2).and_then(|n| 66usize.checked_add(n)) {
                    if name_end <= key.len() {
                        let name = decode_utf16le(&key[66..name_end]);
                        if !name.is_empty() && name != "." {
                            let rank = namespace_rank(namespace);
                            let is_existing = best_by_frn.contains_key(&frn);
                            if !is_existing && best_by_frn.len() >= MAX_LIVE_DIR_ENTRIES {
                                *truncated = true;
                                return;
                            }
                            if !is_existing {
                                visited_frns.insert(frn);
                            }
                            let should_replace = match best_by_frn.get(&frn) {
                                None => true,
                                Some((old_rank, old_entry)) => {
                                    (rank, name.len()) > (*old_rank, old_entry.name.len())
                                }
                            };
                            if should_replace {
                                let modified_ms =
                                    read_u64_le(key, 16).and_then(ntfs_filetime_to_unix_ms);
                                let size = read_u64_le(key, 48).unwrap_or(0);
                                let fn_flags = read_u32_le(key, 56).unwrap_or(0);
                                best_by_frn.insert(
                                    frn,
                                    (
                                        rank,
                                        LiveDirEntry {
                                            name,
                                            is_dir: (fn_flags & FILE_ATTR_DIRECTORY_FN) != 0,
                                            size,
                                            modified_ms,
                                            node_id: frn,
                                            no_fat_chain: false,
                                        },
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
        pos = entry_end;
    }
}

fn browse_ntfs(
    part_reader: &mut dyn VolumeReader,
    part_len: u64,
    disk_sector_size: u32,
    dir_node_id: Option<u64>,
) -> Result<LiveDirListing, PartSearchError> {
    let (bpb, boot_warn) = parse_ntfs_bpb_for_browse(part_reader, part_len, disk_sector_size)?;
    let mut warnings = Vec::new();
    if let Some(w) = boot_warn {
        warnings.push(w);
    }

    let mft = MftTable::load(part_reader, &bpb)
        .map_err(|e| PartSearchError::InvalidBootRecord(format!("NTFS $MFT 加载失败：{e}")))?;
    let volume_label = read_ntfs_volume_label(part_reader, &mft);

    let target_frn = dir_node_id.unwrap_or(MFT_RECORD_ROOT_DIR);
    let mut base_raw = mft.read_record(part_reader, target_frn)?;
    let base_parsed = parse_mft_record_raw(&base_raw, target_frn)
        .map_err(|e| PartSearchError::InvalidBootRecord(format!("目录 FRN {target_frn} 解析失败：{e}")))?;
    if (base_parsed.flags & MFT_FLAG_DIRECTORY) == 0 {
        return Err(PartSearchError::InvalidBootRecord(format!(
            "FRN {target_frn} 不是目录记录"
        )));
    }

    let mut collector = NtfsIndexCollector {
        index_roots: Vec::new(),
        index_alloc_runs: Vec::new(),
        index_alloc_real_size: 0,
        attr_list: None,
    };
    collect_i30_from_record(&mut base_raw, &mut collector);

    if let Some(list_src) = collector.attr_list.take() {
        let list_bytes = match list_src {
            AttributeListSource::Resident(b) => Ok(b),
            AttributeListSource::NonResident { real_size, runs } => {
                read_runs_into_vec(part_reader, &bpb, &runs, real_size, MAX_ATTR_LIST_BYTES)
            }
        };
        if let Ok(bytes) = list_bytes {
            let mut seen_ext = HashSet::new();
            for entry in parse_attribute_list_entries(&bytes) {
                if !matches!(entry.attr_type, ATTR_INDEX_ROOT | ATTR_INDEX_ALLOCATION) {
                    continue;
                }
                if entry.record_frn == target_frn
                    || !seen_ext.insert((entry.record_frn, entry.record_seq))
                {
                    continue;
                }
                if seen_ext.len() > MAX_EXTENSION_RECORDS {
                    break;
                }
                if let Ok(mut ext_raw) = mft.read_record(part_reader, entry.record_frn) {
                    if let Ok(ext_parsed) = parse_mft_record_raw(&ext_raw, entry.record_frn) {
                        if ext_parsed.sequence_number == entry.record_seq
                            && ext_parsed.base_record_frn == target_frn
                            && ext_parsed.base_record_seq == base_parsed.sequence_number
                        {
                            collect_i30_from_record(&mut ext_raw, &mut collector);
                        }
                    }
                }
            }
        }
    }

    let mut visited_frns = HashSet::new();
    visited_frns.insert(target_frn);
    let mut best_by_frn: BTreeMap<u64, (u8, LiveDirEntry)> = BTreeMap::new();
    let mut truncated = false;

    for root_val in &collector.index_roots {
        if root_val.len() >= 32 && !truncated {
            parse_ntfs_index_node(
                &root_val[16..],
                target_frn,
                &mut visited_frns,
                &mut best_by_frn,
                &mut truncated,
                &mut warnings,
            );
        }
    }

    let idx_block_size = usize::try_from(bpb.index_record_size).unwrap_or(4096);
    if !collector.index_alloc_runs.is_empty() && idx_block_size >= 48 && !truncated {
        let idx_block_u64 = u64::from(bpb.index_record_size);
        let total_blocks = if collector.index_alloc_real_size > 0 {
            collector.index_alloc_real_size / idx_block_u64
        } else {
            MAX_NTFS_INDX_BLOCKS as u64
        };
        let mut block_buf = vec![0u8; idx_block_size];
        let mut blocks_read = 0usize;
        let mut block_idx = 0u64;

        while block_idx < total_blocks && !truncated {
            if blocks_read >= MAX_NTFS_INDX_BLOCKS {
                truncated = true;
                warnings.push(format!(
                    "目录 INDX 块数超过单次浏览上限（{MAX_NTFS_INDX_BLOCKS}），结果已截断"
                ));
                break;
            }
            let Some(logical_start) = block_idx.checked_mul(idx_block_u64) else {
                break;
            };
            let mut read_ok = true;
            let mut copied = 0usize;
            while copied < idx_block_size {
                let cur_off = logical_start.saturating_add(copied as u64);
                let Some((phys_opt, avail)) =
                    map_runs_offset(&collector.index_alloc_runs, bpb.bytes_per_cluster, cur_off)
                else {
                    read_ok = false;
                    break;
                };
                let take = usize::try_from(((idx_block_size - copied) as u64).min(avail))
                    .unwrap_or(idx_block_size - copied);
                match phys_opt {
                    Some(phys_off) => {
                        if read_exact_unaligned(
                            part_reader,
                            phys_off,
                            &mut block_buf[copied..copied + take],
                        )
                        .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                    }
                    None => {
                        block_buf[copied..copied + take].fill(0);
                    }
                }
                copied += take;
            }
            block_idx += 1;
            blocks_read += 1;
            if !read_ok {
                continue;
            }
            if !apply_indx_usa_fixup(&mut block_buf) {
                warnings.push(format!(
                    "跳过校验失败的 NTFS INDX 块（索引 {}）",
                    block_idx - 1
                ));
                continue;
            }
            if block_buf.len() >= 40 {
                parse_ntfs_index_node(
                    &block_buf[24..],
                    target_frn,
                    &mut visited_frns,
                    &mut best_by_frn,
                    &mut truncated,
                    &mut warnings,
                );
            }
        }
    }

    let mut entries: Vec<LiveDirEntry> = best_by_frn.into_values().map(|(_, e)| e).collect();
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(LiveDirListing {
        fs_kind: CandidateFsKind::Ntfs,
        volume_label,
        parent_node_id: target_frn,
        entries,
        truncated,
        warnings,
    })
}

struct LocalExfatFatCache {
    window_start_byte: u64,
    window: Vec<u8>,
}

impl LocalExfatFatCache {
    fn new() -> Self {
        Self {
            window_start_byte: u64::MAX,
            window: Vec::new(),
        }
    }

    fn read_entry(
        &mut self,
        reader: &mut dyn VolumeReader,
        bpb: &ExfatBpb,
        cluster: u32,
    ) -> Result<u32, ReadFault> {
        let Some(entry_off) = bpb.fat_entry_byte_offset(cluster) else {
            return Ok(EXFAT_FAT_FREE);
        };
        let fat_base =
            u64::from(bpb.fat_offset_sectors).saturating_mul(u64::from(bpb.bytes_per_sector));
        let fat_bytes =
            u64::from(bpb.fat_length_sectors).saturating_mul(u64::from(bpb.bytes_per_sector));
        let fat_end = fat_base.saturating_add(fat_bytes);
        let cache_end = self
            .window_start_byte
            .saturating_add(self.window.len() as u64);
        if self.window_start_byte == u64::MAX
            || entry_off < self.window_start_byte
            || entry_off.saturating_add(4) > cache_end
        {
            let win_bytes = FAT_CACHE_WINDOW_BYTES as u64;
            let aligned_start = entry_off - ((entry_off - fat_base) % win_bytes);
            let read_len = fat_end.saturating_sub(aligned_start).min(win_bytes);
            let read_usize = usize::try_from(read_len).unwrap_or(4);
            let mut buf = vec![0u8; read_usize];
            read_exact_unaligned(reader, aligned_start, &mut buf)?;
            self.window_start_byte = aligned_start;
            self.window = buf;
        }
        let rel = usize::try_from(entry_off - self.window_start_byte).unwrap_or(0);
        Ok(read_u32_le(&self.window, rel).unwrap_or(EXFAT_FAT_FREE))
    }
}

fn read_exfat_cluster_chain(
    part_reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
    first_cluster: u32,
    no_fat_chain: bool,
    warnings: &mut Vec<String>,
) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = first_cluster;
    let mut fat = LocalExfatFatCache::new();

    while chain.len() < MAX_FAT_DIR_CLUSTERS {
        if !bpb.is_valid_cluster(cur) {
            break;
        }
        if !visited.insert(cur) {
            warnings.push("检测到 exFAT 目录簇链环路，已安全中止".to_string());
            break;
        }
        chain.push(cur);
        if no_fat_chain {
            let Some(next) = cur.checked_add(1) else {
                break;
            };
            cur = next;
            continue;
        }
        match fat.read_entry(part_reader, bpb, cur) {
            Ok(next) if next >= EXFAT_FAT_EOC_MIN => break,
            Ok(EXFAT_FAT_FREE) | Ok(EXFAT_FAT_BAD) | Err(_) => break,
            Ok(next) => cur = next,
        }
    }
    chain
}

fn parse_exfat_volume_label_only(
    part_reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
) -> Option<String> {
    let bpc = usize::try_from(bpb.bytes_per_cluster).ok()?;
    let read_len = bpc.min(64 * 1024);
    let off = bpb.cluster_to_byte_offset(bpb.first_cluster_of_root_dir)?;
    let mut buf = vec![0u8; read_len];
    read_exact_unaligned(part_reader, off, &mut buf).ok()?;
    for slot in buf.as_chunks::<EXFAT_DIR_ENTRY_SIZE>().0 {
        match slot[0] {
            EXFAT_ENTRY_END_OF_DIR => break,
            0x83 => {
                let char_count = usize::from(slot[1]).min(11);
                let byte_len = char_count * 2;
                let label = decode_utf16le(&slot[2..2 + byte_len]).trim().to_string();
                if !label.is_empty() {
                    return Some(label);
                }
            }
            _ => {}
        }
    }
    None
}

fn browse_exfat(
    part_reader: &mut dyn VolumeReader,
    dir_node_id: Option<u64>,
    dir_no_fat_chain: bool,
) -> Result<LiveDirListing, PartSearchError> {
    let mut boot = [0u8; 512];
    read_exact_unaligned(part_reader, 0, &mut boot)?;
    let bpb = ExfatBpb::parse(&boot)
        .map_err(|e| PartSearchError::InvalidBootRecord(format!("exFAT VBR 解析失败：{e}")))?;

    let is_root = dir_node_id.is_none();
    let target_cluster = match dir_node_id {
        Some(id) => u32::try_from(id).map_err(|_| {
            PartSearchError::InvalidBootRecord(format!("无效的 exFAT 目录首簇：{id}"))
        })?,
        None => bpb.first_cluster_of_root_dir,
    };

    let mut warnings = Vec::new();
    let mut volume_label = if is_root {
        None
    } else {
        parse_exfat_volume_label_only(part_reader, &bpb)
    };
    let chain = read_exfat_cluster_chain(
        part_reader,
        &bpb,
        target_cluster,
        !is_root && dir_no_fat_chain,
        &mut warnings,
    );

    let bpc = usize::try_from(bpb.bytes_per_cluster)
        .map_err(|_| PartSearchError::InvalidBootRecord("exFAT 簇大小溢出".to_string()))?;
    let mut cluster_buf = vec![0u8; bpc];
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut stop_dir = false;

    // Cross-cluster active entry-set accumulator.
    let mut in_set = false;
    let mut expected_sec = 0u8;
    let mut seen_sec = 0u8;
    let mut file_attr = 0u16;
    let mut modified_ms = None;
    let mut got_stream = false;
    let mut no_fat_chain = false;
    let mut name_len = 0usize;
    let mut first_cluster = 0u32;
    let mut data_len = 0u64;
    let mut name_units = Vec::with_capacity(64);

    for cluster in chain {
        if stop_dir || truncated {
            break;
        }
        let Some(off) = bpb.cluster_to_byte_offset(cluster) else {
            break;
        };
        if read_exact_unaligned(part_reader, off, &mut cluster_buf).is_err() {
            warnings.push(format!("读取 exFAT 目录簇 {cluster} 失败，已停止展开"));
            break;
        }

        for slot in cluster_buf.as_chunks::<EXFAT_DIR_ENTRY_SIZE>().0 {
            let entry_type = slot[0];
            if entry_type == EXFAT_ENTRY_END_OF_DIR {
                stop_dir = true;
                break;
            }
            if is_root && entry_type == 0x83 && volume_label.is_none() {
                let char_count = usize::from(slot[1]).min(11);
                let label = decode_utf16le(&slot[2..2 + char_count * 2])
                    .trim()
                    .to_string();
                if !label.is_empty() {
                    volume_label = Some(label);
                }
                in_set = false;
                continue;
            }
            if entry_type == EXFAT_ENTRY_FILE_ACTIVE {
                let sec_count = slot[1];
                if (2..=18).contains(&sec_count) {
                    in_set = true;
                    expected_sec = sec_count;
                    seen_sec = 0;
                    file_attr = read_u16_le(slot, 4).unwrap_or(0);
                    let mod_ts = read_u32_le(slot, 12).unwrap_or(0);
                    modified_ms = exfat_timestamp_to_unix_ms(mod_ts, slot[21], slot[23]);
                    got_stream = false;
                    no_fat_chain = false;
                    name_len = 0;
                    first_cluster = 0;
                    data_len = 0;
                    name_units.clear();
                } else {
                    in_set = false;
                }
                continue;
            }
            if in_set && entry_type == EXFAT_ENTRY_STREAM_ACTIVE && seen_sec == 0 {
                no_fat_chain = (slot[1] & EXFAT_FLAG_NO_FAT_CHAIN) != 0;
                name_len = usize::from(slot[3]);
                first_cluster = read_u32_le(slot, 20).unwrap_or(0);
                data_len = read_u64_le(slot, 24).unwrap_or(0);
                got_stream = true;
                seen_sec = 1;
                continue;
            }
            if in_set && got_stream && entry_type == EXFAT_ENTRY_NAME_ACTIVE {
                seen_sec = seen_sec.saturating_add(1);
                for ch in slot[2..32].as_chunks::<2>().0 {
                    if name_units.len() < name_len {
                        name_units.push(u16::from_le_bytes([ch[0], ch[1]]));
                    }
                }
                if seen_sec >= expected_sec {
                    let name = String::from_utf16_lossy(&name_units);
                    in_set = false;
                    if !name.is_empty() {
                        if entries.len() >= MAX_LIVE_DIR_ENTRIES {
                            truncated = true;
                            break;
                        }
                        entries.push(LiveDirEntry {
                            name,
                            is_dir: (file_attr & EXFAT_ATTR_DIRECTORY) != 0,
                            size: data_len,
                            modified_ms,
                            node_id: u64::from(first_cluster),
                            no_fat_chain,
                        });
                    }
                }
                continue;
            }
            in_set = false;
        }
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(LiveDirListing {
        fs_kind: CandidateFsKind::Exfat,
        volume_label,
        parent_node_id: u64::from(target_cluster),
        entries,
        truncated,
        warnings,
    })
}

fn decode_fat32_83_active(slot: &[u8]) -> String {
    let mut base = [0u8; 8];
    base.copy_from_slice(&slot[0..8]);
    let ext = &slot[8..11];
    let nt_res = slot[12];
    if base[0] == FAT32_ENTRY_ESCAPE_05 {
        base[0] = FAT32_ENTRY_DELETED;
    }
    let base_end = base.iter().rposition(|&b| b != 0x20).map_or(0, |i| i + 1);
    let ext_end = ext.iter().rposition(|&b| b != 0x20).map_or(0, |i| i + 1);
    let lower_base = (nt_res & FAT32_NTRES_LOWER_BASE) != 0;
    let lower_ext = (nt_res & FAT32_NTRES_LOWER_EXT) != 0;

    let mut out = String::with_capacity(base_end + 1 + ext_end);
    for &b in &base[..base_end] {
        let ch = if lower_base {
            b.to_ascii_lowercase()
        } else {
            b
        };
        out.push(if ch.is_ascii() && ch >= 0x20 { ch as char } else { '_' });
    }
    if ext_end > 0 {
        out.push('.');
        for &b in &ext[..ext_end] {
            let ch = if lower_ext {
                b.to_ascii_lowercase()
            } else {
                b
            };
            out.push(if ch.is_ascii() && ch >= 0x20 { ch as char } else { '_' });
        }
    }
    out
}

fn extract_lfn_chunk(slot: &[u8]) -> [u16; 13] {
    let mut out = [0u16; 13];
    for (idx, off) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].into_iter().enumerate() {
        out[idx] = read_u16_le(slot, off).unwrap_or(0);
    }
    out
}

fn read_fat32_cluster_chain(
    part_reader: &mut dyn VolumeReader,
    bpb: &Fat32Bpb,
    first_cluster: u32,
    warnings: &mut Vec<String>,
) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = first_cluster;
    let mut fat = Fat32FatCache::new();

    while chain.len() < MAX_FAT_DIR_CLUSTERS {
        if !bpb.is_valid_cluster(cur) {
            break;
        }
        if !visited.insert(cur) {
            warnings.push("检测到 FAT32 目录簇链环路，已安全中止".to_string());
            break;
        }
        chain.push(cur);
        match fat.read_entry(part_reader, bpb, cur) {
            Ok(next) if next >= FAT32_FAT_EOC_MIN => break,
            Ok(FAT32_FAT_FREE) | Ok(FAT32_FAT_BAD) | Err(_) => break,
            Ok(next) => cur = next,
        }
    }
    chain
}

fn decode_fat32_bpb_label(boot: &[u8]) -> Option<String> {
    if boot.len() >= 82 && boot[66] == 0x29 {
        let s = String::from_utf8_lossy(&boot[71..82]).trim().to_string();
        if !s.is_empty() && !s.eq_ignore_ascii_case("NO NAME") {
            return Some(s);
        }
    }
    None
}

fn browse_fat32(
    part_reader: &mut dyn VolumeReader,
    dir_node_id: Option<u64>,
) -> Result<LiveDirListing, PartSearchError> {
    let mut boot = [0u8; 512];
    read_exact_unaligned(part_reader, 0, &mut boot)?;
    let bpb = Fat32Bpb::parse(&boot)
        .map_err(|e| PartSearchError::InvalidBootRecord(format!("FAT32 VBR 解析失败：{e}")))?;
    let mut volume_label = decode_fat32_bpb_label(&boot);

    let is_root = dir_node_id.is_none();
    let target_cluster = match dir_node_id {
        Some(id) => u32::try_from(id).map_err(|_| {
            PartSearchError::InvalidBootRecord(format!("无效的 FAT32 目录首簇：{id}"))
        })?,
        None => bpb.root_cluster,
    };

    let mut warnings = Vec::new();
    let chain = read_fat32_cluster_chain(part_reader, &bpb, target_cluster, &mut warnings);
    let bpc = usize::try_from(bpb.bytes_per_cluster)
        .map_err(|_| PartSearchError::InvalidBootRecord("FAT32 簇大小溢出".to_string()))?;
    let mut cluster_buf = vec![0u8; bpc];
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut stop_dir = false;
    let mut lfn_parts: Vec<(u8, u8, [u16; 13])> = Vec::new();

    for cluster in chain {
        if stop_dir || truncated {
            break;
        }
        let Some(off) = bpb.cluster_to_byte_offset(cluster) else {
            break;
        };
        if read_exact_unaligned(part_reader, off, &mut cluster_buf).is_err() {
            warnings.push(format!("读取 FAT32 目录簇 {cluster} 失败，已停止展开"));
            break;
        }
        for slot in cluster_buf.as_chunks::<FAT32_DIR_ENTRY_SIZE>().0 {
            let first = slot[0];
            if first == FAT32_ENTRY_FREE {
                stop_dir = true;
                break;
            }
            if first == FAT32_ENTRY_DELETED {
                lfn_parts.clear();
                continue;
            }
            let attr = slot[11];
            if attr == FAT32_ATTR_LFN {
                let seq_raw = slot[0];
                let seq = seq_raw & 0x1F;
                if (seq_raw & 0x40) != 0 {
                    lfn_parts.clear();
                }
                if (1..=20).contains(&seq) {
                    lfn_parts.push((seq, slot[13], extract_lfn_chunk(slot)));
                }
                continue;
            }
            if (attr & FAT32_ATTR_VOLUME_ID) != 0 {
                if is_root {
                    let s = String::from_utf8_lossy(&slot[0..11]).trim().to_string();
                    if !s.is_empty() {
                        volume_label = Some(s);
                    }
                }
                lfn_parts.clear();
                continue;
            }

            let Ok(raw_83) = <[u8; 11]>::try_from(&slot[0..11]) else {
                lfn_parts.clear();
                continue;
            };
            let chk = fat32_short_name_checksum(&raw_83);
            let name = if !lfn_parts.is_empty() && lfn_parts.iter().all(|(_, c, _)| *c == chk) {
                lfn_parts.sort_by_key(|(seq, _, _)| *seq);
                let mut units = Vec::with_capacity(lfn_parts.len() * 13);
                'outer: for (_, _, chunk) in &lfn_parts {
                    for &u in chunk {
                        if u == 0x0000 || u == 0xFFFF {
                            break 'outer;
                        }
                        units.push(u);
                    }
                }
                let decoded = String::from_utf16_lossy(&units);
                if decoded.is_empty() {
                    decode_fat32_83_active(slot)
                } else {
                    decoded
                }
            } else {
                decode_fat32_83_active(slot)
            };
            lfn_parts.clear();

            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            if entries.len() >= MAX_LIVE_DIR_ENTRIES {
                truncated = true;
                break;
            }
            let hi = u32::from(read_u16_le(slot, 20).unwrap_or(0));
            let lo = u32::from(read_u16_le(slot, 26).unwrap_or(0));
            let first_cluster = (hi << 16) | lo;
            let file_size = u64::from(read_u32_le(slot, 28).unwrap_or(0));
            let wrt_time = read_u16_le(slot, 22).unwrap_or(0);
            let wrt_date = read_u16_le(slot, 24).unwrap_or(0);
            entries.push(LiveDirEntry {
                name,
                is_dir: (attr & FAT32_ATTR_DIRECTORY) != 0,
                size: file_size,
                modified_ms: fat32_timestamp_to_unix_ms(wrt_date, wrt_time, 0),
                node_id: u64::from(first_cluster),
                no_fat_chain: false,
            });
        }
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(LiveDirListing {
        fs_kind: CandidateFsKind::Fat32,
        volume_label,
        parent_node_id: u64::from(target_cluster),
        entries,
        truncated,
        warnings,
    })
}

/// Lists one level of active entries inside a candidate partition without mounting it.
pub fn browse_candidate_directory(
    reader: &mut dyn VolumeReader,
    starting_offset: u64,
    partition_length: u64,
    disk_sector_size: u32,
    fs_kind: CandidateFsKind,
    dir_node_id: Option<u64>,
    dir_no_fat_chain: bool,
) -> Result<LiveDirListing, PartSearchError> {
    if !matches!(
        fs_kind,
        CandidateFsKind::Ntfs | CandidateFsKind::Exfat | CandidateFsKind::Fat32
    ) {
        return Err(PartSearchError::UnsupportedFs(fs_kind));
    }
    let mut part_reader = PartitionSliceReader::new(
        BorrowedVolumeReader(reader),
        starting_offset,
        partition_length,
        disk_sector_size,
    )
    .map_err(PartSearchError::InvalidGeometry)?;

    match fs_kind {
        CandidateFsKind::Ntfs => {
            browse_ntfs(&mut part_reader, partition_length, disk_sector_size, dir_node_id)
        }
        CandidateFsKind::Exfat => browse_exfat(&mut part_reader, dir_node_id, dir_no_fat_chain),
        CandidateFsKind::Fat32 => browse_fat32(&mut part_reader, dir_node_id),
        _ => Err(PartSearchError::UnsupportedFs(fs_kind)),
    }
}

/// Target metadata identifying a single active file inside a partition candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveFileReadTarget {
    /// NTFS FRN, or exFAT / FAT32 starting cluster number.
    pub node_id: u64,
    /// Expected logical file length in bytes (ignored for NTFS, which reads `$DATA` directly).
    pub file_size: u64,
    /// exFAT stream flag indicating contiguous clusters without consulting the FAT table.
    pub no_fat_chain: bool,
}

/// Byte-accounting summary returned after streaming a single active file read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveFileReadReport {
    pub bytes_written: u64,
    pub bad_bytes: u64,
    pub fixup_degraded: bool,
}

fn read_allocated_runs_exact(
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
    runs: &[DataRun],
    out: &mut Vec<u8>,
) -> Result<(), ReadFault> {
    let bpc = u64::from(bpb.bytes_per_cluster);
    out.clear();
    for run in runs {
        let Some(lcn) = run.lcn else {
            continue;
        };
        let byte_len_u64 = run
            .cluster_count
            .checked_mul(bpc)
            .ok_or(ReadFault::OutOfBounds {
                offset: lcn,
                len: 0,
                volume_size: bpb.volume_size_bytes,
            })?;
        let byte_len = usize::try_from(byte_len_u64).map_err(|_| ReadFault::OutOfBounds {
            offset: lcn,
            len: 0,
            volume_size: bpb.volume_size_bytes,
        })?;
        let phys_off = bpb
            .lcn_to_byte_offset(lcn)
            .ok_or(ReadFault::OutOfBounds {
                offset: lcn,
                len: byte_len,
                volume_size: bpb.volume_size_bytes,
            })?;
        let start = out.len();
        out.resize(start + byte_len, 0);
        read_exact_unaligned(reader, phys_off, &mut out[start..start + byte_len])?;
    }
    Ok(())
}

fn stream_ntfs_live_file<W: Write, F: FnMut(u64)>(
    part_reader: &mut dyn VolumeReader,
    partition_length: u64,
    disk_sector_size: u32,
    frn: u64,
    writer: &mut W,
    cancel_flag: &AtomicBool,
    mut on_bytes_written: F,
) -> Result<LiveFileReadReport, ExtractError> {
    let (bpb, _) = parse_ntfs_bpb_for_browse(part_reader, partition_length, disk_sector_size)
        .map_err(|e| ExtractError::Parse(e.to_string()))?;
    let mft = MftTable::load(part_reader, &bpb)
        .map_err(|e| ExtractError::Parse(format!("NTFS $MFT 加载失败：{e}")))?;

    let raw = mft.read_record(part_reader, frn).map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    let base = parse_mft_record_raw(&raw, frn).map_err(|e| ExtractError::Parse(e.to_string()))?;
    if !base.is_in_use() {
        return Err(ExtractError::Parse(format!(
            "FRN {frn} 当前不是在用文件记录"
        )));
    }
    if base.is_directory() {
        return Err(ExtractError::Parse(format!(
            "FRN {frn} 是目录记录，不支持按文件导出"
        )));
    }

    let resolved =
        resolve_complete_record(&mft, part_reader, &bpb, base).map_err(|err| match err {
            MftParseError::ReadFailed(ReadFault::Disconnected { message }) => {
                ExtractError::Disconnected(message)
            }
            MftParseError::ReadFailed(ReadFault::Cancelled) => ExtractError::Cancelled,
            other => ExtractError::Parse(other.to_string()),
        })?;

    if resolved.is_encrypted {
        return Err(ExtractError::UnsupportedEncoding(DataEncoding::EncryptedEfs));
    }
    if resolved.is_wof {
        return Err(ExtractError::UnsupportedEncoding(
            DataEncoding::WofCompressed,
        ));
    }

    let target_size = resolved.real_size.min(partition_length);
    let mut bytes_written = 0u64;
    let mut bad_bytes = 0u64;

    match resolved.data {
        ResolvedData::MissingMapping => return Err(ExtractError::MissingDataMapping),
        ResolvedData::Empty => {
            if target_size > 0 {
                return Err(ExtractError::MissingDataMapping);
            }
            on_bytes_written(0);
        }
        ResolvedData::Resident(bytes) => {
            let take = usize::try_from(target_size)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            writer
                .write_all(&bytes[..take])
                .map_err(|e| ExtractError::Io(e.to_string()))?;
            bytes_written += take as u64;
            if bytes_written < target_size {
                bytes_written += write_zeros(writer, target_size - bytes_written)?;
            }
            on_bytes_written(bytes_written);
        }
        ResolvedData::NonResident {
            runs,
            initialized_size,
            compression_unit,
        } => {
            let valid_len = initialized_size.min(target_size);
            let cu_cfg = if resolved.is_compressed_lznt1 {
                validate_compression_unit(compression_unit, bpb.bytes_per_cluster)
                    .map_err(|e| ExtractError::Parse(e.to_string()))?
            } else {
                None
            };

            let sector = part_reader.sector_size().max(512);
            let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
            let sector_usize = usize::try_from(sector).unwrap_or(512);
            let chunk_cap =
                LIVE_STREAM_CHUNK_MAX_BYTES - (LIVE_STREAM_CHUNK_MAX_BYTES % sector_usize);
            let mut staging = AlignedBuffer::new(chunk_cap.max(sector_usize), align)
                .map_err(ExtractError::Io)?;

            if let Some((cu_clusters, cu_bytes)) = cu_cfg {
                let cu_bytes_u64 = cu_bytes as u64;
                let mut cu_vcn = 0u64;
                let mut file_pos = 0u64;
                let mut raw_cu = Vec::new();
                let mut run_cursor = DataRunCursor::new(&runs);
                let mut cu_runs = Vec::new();

                while file_pos < valid_len {
                    if cancel_flag.load(Ordering::SeqCst) {
                        return Err(ExtractError::Cancelled);
                    }
                    let cu_need = (valid_len - file_pos).min(cu_bytes_u64);
                    run_cursor.slice_vcn_window(cu_vcn, cu_clusters, &mut cu_runs);

                    if cu_runs.is_empty() || cu_runs.iter().all(|r| r.lcn.is_none()) {
                        bytes_written += write_zeros(writer, cu_need)?;
                    } else if cu_runs.iter().all(|r| r.lcn.is_some()) {
                        let mut cu_pos = 0u64;
                        let mut cu_cursor = DataRunCursor::new(&cu_runs);
                        while cu_pos < cu_need {
                            if cancel_flag.load(Ordering::SeqCst) {
                                return Err(ExtractError::Cancelled);
                            }
                            let Some((phys_opt, avail)) =
                                cu_cursor.map_offset(bpb.bytes_per_cluster, cu_pos)
                            else {
                                break;
                            };
                            let step = (cu_need - cu_pos).min(avail).min(chunk_cap as u64);
                            let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
                            if let Some(phys_off) = phys_opt {
                                let (w, bad) = write_phys_chunk_with_fallback(
                                    part_reader,
                                    phys_off,
                                    step_usize,
                                    &mut staging,
                                    writer,
                                )?;
                                bytes_written += w;
                                bad_bytes += bad;
                            } else {
                                bytes_written += write_zeros(writer, step)?;
                            }
                            cu_pos += step;
                        }
                        if cu_pos < cu_need {
                            bytes_written += write_zeros(writer, cu_need - cu_pos)?;
                        }
                    } else {
                        let mut seen_sparse = false;
                        let mut malformed_layout = false;
                        for r in &cu_runs {
                            if r.lcn.is_none() {
                                seen_sparse = true;
                            } else if seen_sparse {
                                malformed_layout = true;
                                break;
                            }
                        }
                        if malformed_layout {
                            bytes_written += write_zeros(writer, cu_need)?;
                            bad_bytes += cu_need;
                        } else {
                            let alloc_runs: Vec<DataRun> =
                                cu_runs.iter().copied().filter(|r| r.lcn.is_some()).collect();
                            match read_allocated_runs_exact(
                                part_reader,
                                &bpb,
                                &alloc_runs,
                                &mut raw_cu,
                            ) {
                                Ok(()) => match decompress_lznt1_unit(&raw_cu, cu_bytes) {
                                    Ok(decompressed) => {
                                        let need_usize = usize::try_from(cu_need)
                                            .unwrap_or(decompressed.len());
                                        let take = decompressed.len().min(need_usize);
                                        if take > 0 {
                                            writer
                                                .write_all(&decompressed[..take])
                                                .map_err(|e| ExtractError::Io(e.to_string()))?;
                                            bytes_written += take as u64;
                                        }
                                        if (take as u64) < cu_need {
                                            bytes_written +=
                                                write_zeros(writer, cu_need - take as u64)?;
                                        }
                                    }
                                    Err(Lznt1Error::CorruptedLznt1(_)) => {
                                        bytes_written += write_zeros(writer, cu_need)?;
                                        bad_bytes += cu_need;
                                    }
                                    Err(other) => {
                                        return Err(ExtractError::Parse(other.to_string()));
                                    }
                                },
                                Err(ReadFault::Disconnected { message }) => {
                                    return Err(ExtractError::Disconnected(message));
                                }
                                Err(ReadFault::Cancelled) => {
                                    return Err(ExtractError::Cancelled);
                                }
                                Err(_) => {
                                    bytes_written += write_zeros(writer, cu_need)?;
                                    bad_bytes += cu_need;
                                }
                            }
                        }
                    }

                    file_pos += cu_need;
                    cu_vcn = cu_vcn.saturating_add(cu_clusters);
                    on_bytes_written(bytes_written);
                }
            } else {
                let mut file_pos = 0u64;
                let mut run_cursor = DataRunCursor::new(&runs);
                while file_pos < valid_len {
                    if cancel_flag.load(Ordering::SeqCst) {
                        return Err(ExtractError::Cancelled);
                    }
                    let Some((phys_opt, avail)) =
                        run_cursor.map_offset(bpb.bytes_per_cluster, file_pos)
                    else {
                        break;
                    };
                    let step = (valid_len - file_pos).min(avail).min(chunk_cap as u64);
                    let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
                    if let Some(phys_off) = phys_opt {
                        let (w, bad) = write_phys_chunk_with_fallback(
                            part_reader,
                            phys_off,
                            step_usize,
                            &mut staging,
                            writer,
                        )?;
                        bytes_written += w;
                        bad_bytes += bad;
                    } else {
                        bytes_written += write_zeros(writer, step)?;
                    }
                    file_pos += step;
                    on_bytes_written(bytes_written);
                }
            }

            if bytes_written < target_size {
                bytes_written += write_zeros(writer, target_size - bytes_written)?;
                on_bytes_written(bytes_written);
            }
        }
    }

    Ok(LiveFileReadReport {
        bytes_written,
        bad_bytes,
        fixup_degraded: resolved.fixup_degraded,
    })
}

fn parse_exfat_bpb_with_backup(
    part_reader: &mut dyn VolumeReader,
    partition_length: u64,
    disk_sector_size: u32,
) -> Result<ExfatBpb, ExtractError> {
    let mut boot = [0u8; 512];
    if read_exact_unaligned(part_reader, 0, &mut boot).is_ok() {
        if let Ok(bpb) = ExfatBpb::parse(&boot) {
            return Ok(bpb);
        }
    }
    let backup_off = 12u64.saturating_mul(u64::from(disk_sector_size));
    if partition_length >= backup_off.saturating_add(512)
        && read_exact_unaligned(part_reader, backup_off, &mut boot).is_ok()
    {
        if let Ok(bpb) = ExfatBpb::parse(&boot) {
            return Ok(bpb);
        }
    }
    Err(ExtractError::Parse(
        "无法解析 exFAT 主或备份 VBR".to_string(),
    ))
}

fn parse_fat32_bpb_with_backup(
    part_reader: &mut dyn VolumeReader,
    partition_length: u64,
    disk_sector_size: u32,
) -> Result<Fat32Bpb, ExtractError> {
    let mut boot = [0u8; 512];
    if read_exact_unaligned(part_reader, 0, &mut boot).is_ok() {
        if let Ok(bpb) = Fat32Bpb::parse(&boot) {
            return Ok(bpb);
        }
    }
    let backup_off = 6u64.saturating_mul(u64::from(disk_sector_size));
    if partition_length >= backup_off.saturating_add(512)
        && read_exact_unaligned(part_reader, backup_off, &mut boot).is_ok()
    {
        if let Ok(bpb) = Fat32Bpb::parse(&boot) {
            return Ok(bpb);
        }
    }
    Err(ExtractError::Parse(
        "无法解析 FAT32 主或备份 VBR".to_string(),
    ))
}

struct ClusterStreamCtx<'a> {
    bpc_u64: u64,
    chunk_cap: usize,
    staging: &'a mut AlignedBuffer,
    target_size: u64,
    bytes_written: u64,
    bad_bytes: u64,
    cancel_flag: &'a AtomicBool,
}

fn stream_cluster_batch<W: Write, F: FnMut(u64)>(
    part_reader: &mut dyn VolumeReader,
    batch: &[u32],
    ctx: &mut ClusterStreamCtx<'_>,
    cluster_to_offset: impl Fn(u32) -> Option<u64>,
    writer: &mut W,
    on_bytes_written: &mut F,
) -> Result<bool, ExtractError> {
    let mut idx = 0usize;
    while idx < batch.len() && ctx.bytes_written < ctx.target_size {
        if ctx.cancel_flag.load(Ordering::SeqCst) {
            return Err(ExtractError::Cancelled);
        }
        let start_cluster = batch[idx];
        let Some(start_off) = cluster_to_offset(start_cluster) else {
            return Ok(false);
        };
        let mut run_clusters = 1u64;
        while idx + (run_clusters as usize) < batch.len()
            && batch[idx + (run_clusters as usize)]
                == start_cluster.saturating_add(run_clusters as u32)
            && run_clusters.saturating_add(1).saturating_mul(ctx.bpc_u64) <= ctx.chunk_cap as u64
        {
            run_clusters += 1;
        }
        let run_take =
            (ctx.target_size - ctx.bytes_written).min(run_clusters.saturating_mul(ctx.bpc_u64));
        let mut in_run = 0u64;
        while in_run < run_take {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                return Err(ExtractError::Cancelled);
            }
            let step = (run_take - in_run).min(ctx.chunk_cap as u64);
            let step_usize = usize::try_from(step).unwrap_or(ctx.chunk_cap);
            let (w, bad) = write_phys_chunk_with_fallback(
                part_reader,
                start_off.saturating_add(in_run),
                step_usize,
                ctx.staging,
                writer,
            )?;
            ctx.bytes_written += w;
            ctx.bad_bytes += bad;
            in_run += step;
            on_bytes_written(ctx.bytes_written);
        }
        idx += run_clusters as usize;
    }
    Ok(true)
}

fn stream_exfat_live_file<W: Write, F: FnMut(u64)>(
    part_reader: &mut dyn VolumeReader,
    partition_length: u64,
    disk_sector_size: u32,
    target: &LiveFileReadTarget,
    writer: &mut W,
    cancel_flag: &AtomicBool,
    mut on_bytes_written: F,
) -> Result<LiveFileReadReport, ExtractError> {
    if target.file_size > partition_length {
        return Err(ExtractError::Parse(format!(
            "exFAT 文件大小（{}）超出候选分区边界（{}）",
            target.file_size, partition_length
        )));
    }
    let bpb = parse_exfat_bpb_with_backup(part_reader, partition_length, disk_sector_size)?;
    if target.file_size == 0 {
        on_bytes_written(0);
        return Ok(LiveFileReadReport {
            bytes_written: 0,
            bad_bytes: 0,
            fixup_degraded: false,
        });
    }
    let first_cluster = u32::try_from(target.node_id)
        .map_err(|_| ExtractError::Parse(format!("无效的 exFAT 起始簇：{}", target.node_id)))?;
    if !bpb.is_valid_cluster(first_cluster) {
        return Err(ExtractError::MissingDataMapping);
    }

    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let needed_clusters = target.file_size.div_ceil(bpc_u64);
    if needed_clusters > u64::from(bpb.cluster_count) {
        return Err(ExtractError::Parse(
            "exFAT 文件所需簇数超出卷总簇数".to_string(),
        ));
    }

    let sector = part_reader.sector_size().max(512);
    let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
    let sector_usize = usize::try_from(sector).unwrap_or(512);
    let chunk_cap = LIVE_STREAM_CHUNK_MAX_BYTES - (LIVE_STREAM_CHUNK_MAX_BYTES % sector_usize);
    let mut staging =
        AlignedBuffer::new(chunk_cap.max(sector_usize), align).map_err(ExtractError::Io)?;

    let mut fat = LocalExfatFatCache::new();
    let mut batch = Vec::with_capacity(LIVE_CLUSTER_BATCH_CAP);
    let mut ctx = ClusterStreamCtx {
        bpc_u64,
        chunk_cap,
        staging: &mut staging,
        target_size: target.file_size,
        bytes_written: 0,
        bad_bytes: 0,
        cancel_flag,
    };
    let mut yielded = 0u64;
    let mut cur_opt = Some(first_cluster);
    // Brent's cycle detector (O(1) RAM) guards against malformed cyclic FAT chains.
    let mut tortoise = first_cluster;
    let mut power = 1u64;
    let mut lam = 0u64;

    while ctx.bytes_written < target.file_size && yielded < needed_clusters {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(ExtractError::Cancelled);
        }
        batch.clear();
        while batch.len() < LIVE_CLUSTER_BATCH_CAP && yielded < needed_clusters {
            let Some(cur) = cur_opt else {
                break;
            };
            if !bpb.is_valid_cluster(cur) {
                cur_opt = None;
                break;
            }
            batch.push(cur);
            yielded = yielded.saturating_add(1);
            if yielded >= needed_clusters {
                cur_opt = None;
                break;
            }
            let next = if target.no_fat_chain {
                match cur.checked_add(1) {
                    Some(n) if bpb.is_valid_cluster(n) => n,
                    _ => {
                        cur_opt = None;
                        break;
                    }
                }
            } else {
                match fat.read_entry(part_reader, &bpb, cur) {
                    Ok(n) if n >= EXFAT_FAT_EOC_MIN => {
                        cur_opt = None;
                        break;
                    }
                    Ok(EXFAT_FAT_FREE) | Ok(EXFAT_FAT_BAD) => {
                        cur_opt = None;
                        break;
                    }
                    Ok(n) => {
                        if n == cur || n == tortoise {
                            return Err(ExtractError::Parse(
                                "检测到 exFAT 文件簇链环路，已安全拦截读取".to_string(),
                            ));
                        }
                        if lam == power {
                            tortoise = n;
                            power = power.saturating_mul(2);
                            lam = 0;
                        }
                        lam = lam.saturating_add(1);
                        n
                    }
                    Err(ReadFault::Disconnected { message }) => {
                        return Err(ExtractError::Disconnected(message));
                    }
                    Err(ReadFault::Cancelled) => {
                        return Err(ExtractError::Cancelled);
                    }
                    Err(other) => return Err(ExtractError::Io(other.to_string())),
                }
            };
            cur_opt = Some(next);
        }
        if batch.is_empty() {
            break;
        }
        let ok = stream_cluster_batch(
            part_reader,
            &batch,
            &mut ctx,
            |c| bpb.cluster_to_byte_offset(c),
            writer,
            &mut on_bytes_written,
        )?;
        if !ok {
            break;
        }
    }

    if ctx.bytes_written < target.file_size {
        let missing = target.file_size - ctx.bytes_written;
        ctx.bytes_written += write_zeros(writer, missing)?;
        ctx.bad_bytes = ctx.bad_bytes.saturating_add(missing);
        on_bytes_written(ctx.bytes_written);
    }

    Ok(LiveFileReadReport {
        bytes_written: ctx.bytes_written,
        bad_bytes: ctx.bad_bytes,
        fixup_degraded: false,
    })
}

fn stream_fat32_live_file<W: Write, F: FnMut(u64)>(
    part_reader: &mut dyn VolumeReader,
    partition_length: u64,
    disk_sector_size: u32,
    target: &LiveFileReadTarget,
    writer: &mut W,
    cancel_flag: &AtomicBool,
    mut on_bytes_written: F,
) -> Result<LiveFileReadReport, ExtractError> {
    if target.file_size > partition_length || target.file_size > u64::from(u32::MAX) {
        return Err(ExtractError::Parse(format!(
            "FAT32 文件大小（{}）超出合法范围或候选分区边界（{}）",
            target.file_size, partition_length
        )));
    }
    let bpb = parse_fat32_bpb_with_backup(part_reader, partition_length, disk_sector_size)?;
    if target.file_size == 0 {
        on_bytes_written(0);
        return Ok(LiveFileReadReport {
            bytes_written: 0,
            bad_bytes: 0,
            fixup_degraded: false,
        });
    }
    let first_cluster = u32::try_from(target.node_id)
        .map_err(|_| ExtractError::Parse(format!("无效的 FAT32 起始簇：{}", target.node_id)))?;
    if !bpb.is_valid_cluster(first_cluster) {
        return Err(ExtractError::MissingDataMapping);
    }

    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let needed_clusters = target.file_size.div_ceil(bpc_u64);
    if needed_clusters > u64::from(bpb.count_of_clusters) {
        return Err(ExtractError::Parse(
            "FAT32 文件所需簇数超出卷总簇数".to_string(),
        ));
    }

    let sector = part_reader.sector_size().max(512);
    let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
    let sector_usize = usize::try_from(sector).unwrap_or(512);
    let chunk_cap = LIVE_STREAM_CHUNK_MAX_BYTES - (LIVE_STREAM_CHUNK_MAX_BYTES % sector_usize);
    let mut staging =
        AlignedBuffer::new(chunk_cap.max(sector_usize), align).map_err(ExtractError::Io)?;

    let mut fat = Fat32FatCache::new();
    let mut batch = Vec::with_capacity(LIVE_CLUSTER_BATCH_CAP);
    let mut ctx = ClusterStreamCtx {
        bpc_u64,
        chunk_cap,
        staging: &mut staging,
        target_size: target.file_size,
        bytes_written: 0,
        bad_bytes: 0,
        cancel_flag,
    };
    let mut yielded = 0u64;
    let mut cur_opt = Some(first_cluster);
    let mut tortoise = first_cluster;
    let mut power = 1u64;
    let mut lam = 0u64;

    while ctx.bytes_written < target.file_size && yielded < needed_clusters {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(ExtractError::Cancelled);
        }
        batch.clear();
        while batch.len() < LIVE_CLUSTER_BATCH_CAP && yielded < needed_clusters {
            let Some(cur) = cur_opt else {
                break;
            };
            if !bpb.is_valid_cluster(cur) {
                cur_opt = None;
                break;
            }
            batch.push(cur);
            yielded = yielded.saturating_add(1);
            if yielded >= needed_clusters {
                cur_opt = None;
                break;
            }
            let next = match fat.read_entry(part_reader, &bpb, cur) {
                Ok(n) if n >= FAT32_FAT_EOC_MIN => {
                    cur_opt = None;
                    break;
                }
                Ok(FAT32_FAT_FREE) | Ok(FAT32_FAT_BAD) => {
                    cur_opt = None;
                    break;
                }
                Ok(n) => {
                    if n == cur || n == tortoise {
                        return Err(ExtractError::Parse(
                            "检测到 FAT32 文件簇链环路，已安全拦截读取".to_string(),
                        ));
                    }
                    if lam == power {
                        tortoise = n;
                        power = power.saturating_mul(2);
                        lam = 0;
                    }
                    lam = lam.saturating_add(1);
                    n
                }
                Err(ReadFault::Disconnected { message }) => {
                    return Err(ExtractError::Disconnected(message));
                }
                Err(ReadFault::Cancelled) => {
                    return Err(ExtractError::Cancelled);
                }
                Err(other) => return Err(ExtractError::Io(other.to_string())),
            };
            cur_opt = Some(next);
        }
        if batch.is_empty() {
            break;
        }
        let ok = stream_cluster_batch(
            part_reader,
            &batch,
            &mut ctx,
            |c| bpb.cluster_to_byte_offset(c),
            writer,
            &mut on_bytes_written,
        )?;
        if !ok {
            break;
        }
    }

    if ctx.bytes_written < target.file_size {
        let missing = target.file_size - ctx.bytes_written;
        ctx.bytes_written += write_zeros(writer, missing)?;
        ctx.bad_bytes = ctx.bad_bytes.saturating_add(missing);
        on_bytes_written(ctx.bytes_written);
    }

    Ok(LiveFileReadReport {
        bytes_written: ctx.bytes_written,
        bad_bytes: ctx.bad_bytes,
        fixup_degraded: false,
    })
}

/// Streams a single active file from a candidate partition directly into `writer` without
/// mounting the volume. Hard-bounded to `[starting_offset, starting_offset + partition_length)`
/// via [`PartitionSliceReader`].
#[allow(clippy::too_many_arguments)]
pub fn stream_candidate_file_to_writer<W: Write, F: FnMut(u64)>(
    reader: &mut dyn VolumeReader,
    starting_offset: u64,
    partition_length: u64,
    disk_sector_size: u32,
    fs_kind: CandidateFsKind,
    target: &LiveFileReadTarget,
    writer: &mut W,
    cancel_flag: &AtomicBool,
    on_bytes_written: F,
) -> Result<LiveFileReadReport, ExtractError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(ExtractError::Cancelled);
    }
    if !matches!(
        fs_kind,
        CandidateFsKind::Ntfs | CandidateFsKind::Exfat | CandidateFsKind::Fat32
    ) {
        return Err(ExtractError::Parse(format!(
            "该候选类型不支持文件导出：{fs_kind:?}"
        )));
    }
    let mut part_reader = PartitionSliceReader::new(
        BorrowedVolumeReader(reader),
        starting_offset,
        partition_length,
        disk_sector_size,
    )
    .map_err(ExtractError::Parse)?;

    match fs_kind {
        CandidateFsKind::Ntfs => stream_ntfs_live_file(
            &mut part_reader,
            partition_length,
            disk_sector_size,
            target.node_id,
            writer,
            cancel_flag,
            on_bytes_written,
        ),
        CandidateFsKind::Exfat => stream_exfat_live_file(
            &mut part_reader,
            partition_length,
            disk_sector_size,
            target,
            writer,
            cancel_flag,
            on_bytes_written,
        ),
        CandidateFsKind::Fat32 => stream_fat32_live_file(
            &mut part_reader,
            partition_length,
            disk_sector_size,
            target,
            writer,
            cancel_flag,
            on_bytes_written,
        ),
        _ => Err(ExtractError::Parse(format!(
            "该候选类型不支持文件导出：{fs_kind:?}"
        ))),
    }
}
