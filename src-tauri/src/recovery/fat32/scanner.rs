//! Pure cross-platform FAT32 deleted-file scanner, 28-bit FAT cache, O(1)-RAM cycle-safe
//! cluster walker, two-phase directory traversal, LFN + 8.3 reconstruction (`0x05` escape,
//! cross-cluster LFN, `NTRes` case bits), `DIR_FstClusHI` honest downgrade, `$RECYCLE.BIN`
//! `$I`/`$R` restoration, anti-reuse re-read guard, and sector-fallback streaming extractor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::bpb::Fat32Bpb;
use crate::recovery::exfat::scanner::days_from_civil;
use crate::recovery::ntfs::scanner::{
    extract_extension, query_entries_with_cache, split_win_original_path,
    write_phys_chunk_with_fallback, write_zeros, DataEncoding, DeletedFileEntry, ExtractError,
    ExtractReport, FileHealth, NtfsScanOptions, NtfsScanProgressUpdate, NtfsScanStats,
    RecoveryPage, RecoveryQuery, RecoveryQueryCache, ScanError, MAX_DIR_DEPTH,
    RECOVERY_PROGRESS_THROTTLE_MS,
};
use crate::recovery::reader::{read_exact_unaligned, AlignedBuffer, ReadFault, VolumeReader};
use crate::recovery::recycle_bin::{
    classify_recycle_name, parse_dollar_i, RecycleBinMeta, RecycleEntryKind,
};

pub const FAT32_DIR_ENTRY_SIZE: usize = 32;
pub const FAT32_ENTRY_FREE: u8 = 0x00;
pub const FAT32_ENTRY_DELETED: u8 = 0xE5;
pub const FAT32_ENTRY_ESCAPE_05: u8 = 0x05;

pub const FAT32_ATTR_VOLUME_ID: u8 = 0x08;
pub const FAT32_ATTR_DIRECTORY: u8 = 0x10;
pub const FAT32_ATTR_LFN: u8 = 0x0F;

pub const FAT32_NTRES_LOWER_BASE: u8 = 0x08;
pub const FAT32_NTRES_LOWER_EXT: u8 = 0x10;

pub const FAT32_FAT_MASK: u32 = 0x0FFF_FFFF;
pub const FAT32_FAT_FREE: u32 = 0;
pub const FAT32_FAT_BAD: u32 = 0x0FFF_FFF7;
pub const FAT32_FAT_EOC_MIN: u32 = 0x0FFF_FFF8;

pub const MAX_DIR_CLUSTERS_BUDGET: usize = 65_536;
const FILE_FAT_CHAIN_BATCH_CLUSTERS: usize = 4_096;
const MAX_LFN_SLOTS: usize = 20;
const MAX_RECYCLE_DOLLAR_I_BYTES: u64 = 4096;
const FAT_CACHE_WINDOW_BYTES: usize = 64 * 1024;
const STREAM_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const TRIM_SAMPLE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FatChainStatus {
    Complete,
    BrokenOrCleared,
    LoopDetected,
}

/// Small bounded 64 KiB FAT window cache with 28-bit entry masking (`& 0x0FFF_FFFF`).
pub(crate) struct Fat32FatCache {
    window_start_byte: u64,
    window: Vec<u8>,
}

impl Fat32FatCache {
    pub(crate) fn new() -> Self {
        Self {
            window_start_byte: u64::MAX,
            window: Vec::new(),
        }
    }

    pub(crate) fn read_entry(
        &mut self,
        reader: &mut dyn VolumeReader,
        bpb: &Fat32Bpb,
        cluster: u32,
    ) -> Result<u32, ReadFault> {
        let Some(entry_off) = bpb.fat_entry_byte_offset(cluster) else {
            return Ok(FAT32_FAT_FREE);
        };
        let fat_base =
            u64::from(bpb.reserved_sectors).saturating_mul(u64::from(bpb.bytes_per_sector));
        let fat_bytes = u64::from(bpb.fat_sz_32).saturating_mul(u64::from(bpb.bytes_per_sector));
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
            let read_len = (fat_end.saturating_sub(aligned_start)).min(win_bytes);
            let read_usize = usize::try_from(read_len).unwrap_or(4);
            let mut buf = vec![0u8; read_usize];
            read_exact_unaligned(reader, aligned_start, &mut buf)?;
            self.window_start_byte = aligned_start;
            self.window = buf;
        }

        let rel = usize::try_from(entry_off - self.window_start_byte).unwrap_or(0);
        if rel + 4 > self.window.len() {
            return Ok(FAT32_FAT_FREE);
        }
        let raw = u32::from_le_bytes([
            self.window[rel],
            self.window[rel + 1],
            self.window[rel + 2],
            self.window[rel + 3],
        ]);
        Ok(raw & FAT32_FAT_MASK)
    }

    fn follow_chain(
        &mut self,
        reader: &mut dyn VolumeReader,
        bpb: &Fat32Bpb,
        first_cluster: u32,
        max_clusters: usize,
    ) -> Result<(Vec<u32>, FatChainStatus), ReadFault> {
        if !bpb.is_valid_cluster(first_cluster) || max_clusters == 0 {
            return Ok((Vec::new(), FatChainStatus::BrokenOrCleared));
        }
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut cur = first_cluster;

        while chain.len() < max_clusters {
            if !bpb.is_valid_cluster(cur) {
                return Ok((chain, FatChainStatus::BrokenOrCleared));
            }
            if !visited.insert(cur) {
                return Ok((chain, FatChainStatus::LoopDetected));
            }
            chain.push(cur);

            let next = match self.read_entry(reader, bpb, cur) {
                Ok(v) => v,
                Err(ReadFault::Disconnected { message }) => {
                    return Err(ReadFault::Disconnected { message });
                }
                Err(ReadFault::Cancelled) => {
                    return Err(ReadFault::Cancelled);
                }
                Err(_) => return Ok((chain, FatChainStatus::BrokenOrCleared)),
            };

            if next >= FAT32_FAT_EOC_MIN {
                return Ok((chain, FatChainStatus::Complete));
            }
            if next == FAT32_FAT_FREE || next == FAT32_FAT_BAD {
                return Ok((chain, FatChainStatus::BrokenOrCleared));
            }
            if chain.len() >= max_clusters {
                return Ok((chain, FatChainStatus::Complete));
            }
            cur = next;
        }

        Ok((chain, FatChainStatus::Complete))
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Converts DOS date (`u16`), DOS time (`u16`), and optional 10 ms tenth (`0..=199`)
/// to Unix epoch milliseconds. Reuses `days_from_civil` from exFAT scanner.
pub fn fat32_timestamp_to_unix_ms(date: u16, time: u16, tenth_10ms: u8) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let day = u32::from(date & 0x1F);
    let month = u32::from((date >> 5) & 0x0F);
    let year = 1980i64 + i64::from((date >> 9) & 0x7F);
    let second = u32::from((time & 0x1F) * 2).min(58);
    let minute = u32::from((time >> 5) & 0x3F);
    let hour = u32::from((time >> 11) & 0x1F);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    let extra_ms = if tenth_10ms < 200 {
        i64::from(tenth_10ms) * 10
    } else {
        0
    };
    secs.checked_mul(1_000)?.checked_add(extra_ms)
}

/// Computes the standard FAT 8.3 short-name checksum used in `LDIR_Chksum`.
pub fn fat32_short_name_checksum(raw_83: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in raw_83 {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn push_83_byte(out: &mut String, b: u8, lowercase_ascii: bool) {
    if b.is_ascii() && b >= 0x20 && b != 0x7F {
        let ch = if lowercase_ascii {
            b.to_ascii_lowercase() as char
        } else {
            b as char
        };
        out.push(ch);
    } else {
        use std::fmt::Write as _;
        let _ = write!(out, "_x{b:02X}");
    }
}

fn decode_83_name(raw_83: &[u8; 11], nt_res: u8, was_deleted: bool) -> String {
    let mut base = [0u8; 8];
    base.copy_from_slice(&raw_83[0..8]);
    let ext = &raw_83[8..11];

    if was_deleted {
        base[0] = b'_';
    } else if base[0] == FAT32_ENTRY_ESCAPE_05 {
        base[0] = FAT32_ENTRY_DELETED;
    }

    let base_end = base
        .iter()
        .rposition(|&b| b != 0x20)
        .map_or(0, |i| i + 1);
    let ext_end = ext
        .iter()
        .rposition(|&b| b != 0x20)
        .map_or(0, |i| i + 1);

    let lower_base = (nt_res & FAT32_NTRES_LOWER_BASE) != 0;
    let lower_ext = (nt_res & FAT32_NTRES_LOWER_EXT) != 0;

    let mut out = String::with_capacity(base_end + 1 + ext_end);
    for &b in &base[..base_end] {
        push_83_byte(&mut out, b, lower_base);
    }
    if ext_end > 0 {
        out.push('.');
        for &b in &ext[..ext_end] {
            push_83_byte(&mut out, b, lower_ext);
        }
    }
    out
}

fn is_invalid_83_char(b: u8) -> bool {
    if b < 0x20 || b == 0x7F {
        return true;
    }
    matches!(
        b,
        b'"' | b'*'
            | b'/'
            | b':'
            | b'<'
            | b'>'
            | b'?'
            | b'\\'
            | b'|'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'['
            | b']'
            | b'.'
    )
}

fn is_plausible_83_entry(slot: &[u8; FAT32_DIR_ENTRY_SIZE], max_cluster: u32) -> bool {
    let attr = slot[11];
    if attr == FAT32_ATTR_LFN || (attr & 0xC0) != 0 || (attr & FAT32_ATTR_VOLUME_ID) != 0 {
        return false;
    }
    let fst_clus_hi = read_u16_le(slot, 20);
    let fst_clus_lo = read_u16_le(slot, 26);
    let first_cluster = (u32::from(fst_clus_hi) << 16) | u32::from(fst_clus_lo);
    if first_cluster > max_cluster {
        return false;
    }
    let file_size = read_u32_le(slot, 28);
    if (attr & FAT32_ATTR_DIRECTORY) != 0 && file_size != 0 {
        return false;
    }

    let raw = &slot[0..11];
    let first = raw[0];
    if first == FAT32_ENTRY_FREE || first == 0x20 {
        return false;
    }

    // Permit exact `.` and `..` directory entries.
    let is_dot = raw[0] == b'.' && raw[1..11].iter().all(|&b| b == 0x20);
    let is_dotdot = raw[0] == b'.' && raw[1] == b'.' && raw[2..11].iter().all(|&b| b == 0x20);
    if is_dot || is_dotdot {
        return true;
    }

    let base_end = raw[0..8]
        .iter()
        .rposition(|&b| b != 0x20)
        .map_or(0, |i| i + 1);
    if base_end == 0 {
        return false;
    }
    let ext_end = raw[8..11]
        .iter()
        .rposition(|&b| b != 0x20)
        .map_or(0, |i| i + 1);

    for (idx, &raw_b) in raw[..base_end].iter().enumerate() {
        let b = if idx == 0 && (raw_b == FAT32_ENTRY_DELETED || raw_b == FAT32_ENTRY_ESCAPE_05) {
            b'_'
        } else {
            raw_b
        };
        if is_invalid_83_char(b) {
            return false;
        }
    }
    for &b in &raw[8..8 + ext_end] {
        if is_invalid_83_char(b) {
            return false;
        }
    }
    true
}

fn extract_lfn_chars(slot: &[u8; FAT32_DIR_ENTRY_SIZE]) -> [u16; 13] {
    let mut chars = [0u16; 13];
    let mut out = 0usize;
    for off in (1..11).step_by(2) {
        chars[out] = read_u16_le(slot, off);
        out += 1;
    }
    for off in (14..26).step_by(2) {
        chars[out] = read_u16_le(slot, off);
        out += 1;
    }
    for off in (28..32).step_by(2) {
        chars[out] = read_u16_le(slot, off);
        out += 1;
    }
    chars
}

/// Validates and decodes LFN chunks ordered from slot `1` (head of name) to `N` (tail of name).
fn decode_lfn_chunks(chunks_in_order: &[[u16; 13]]) -> Option<String> {
    if chunks_in_order.is_empty() || chunks_in_order.len() > MAX_LFN_SLOTS {
        return None;
    }
    let last_idx = chunks_in_order.len() - 1;
    let mut units = Vec::with_capacity(chunks_in_order.len() * 13);
    let mut terminated = false;

    for (idx, chunk) in chunks_in_order.iter().enumerate() {
        for &u in chunk {
            if terminated {
                if u != 0xFFFF && u != 0x0000 {
                    return None;
                }
                continue;
            }
            if u == 0x0000 {
                if idx != last_idx {
                    return None;
                }
                terminated = true;
                continue;
            }
            if u < 0x20 || u == 0xFFFF {
                return None;
            }
            units.push(u);
        }
    }

    if units.is_empty() || units.len() > 255 {
        return None;
    }
    let name = String::from_utf16_lossy(&units);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Decoded single FAT32 directory entry with full short/long name metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFat32DirEntry {
    pub dir_entry_disk_offset: u64,
    pub was_deleted_entry: bool,
    pub attr: u8,
    pub short_name_raw: [u8; 11],
    pub fst_clus_hi: u16,
    pub fst_clus_lo: u16,
    pub first_cluster: u32,
    pub file_size: u64,
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub name: String,
}

impl ParsedFat32DirEntry {
    pub fn is_directory(&self) -> bool {
        (self.attr & FAT32_ATTR_DIRECTORY) != 0
    }
}

/// Stateful per-directory accumulator spanning multiple clusters for cross-cluster LFNs.
struct Fat32DirAccumulator {
    max_cluster: u32,
    strict_deleted_phase: bool,
    active_lfn_valid: bool,
    active_lfn_expected_ord: u8,
    active_lfn_chksum: u8,
    active_lfn_parts: Vec<[u16; 13]>,
    deleted_lfn_tail: VecDeque<(u8, [u16; 13])>,
}

impl Fat32DirAccumulator {
    fn new(max_cluster: u32, strict_deleted_phase: bool) -> Self {
        Self {
            max_cluster,
            strict_deleted_phase,
            active_lfn_valid: false,
            active_lfn_expected_ord: 0,
            active_lfn_chksum: 0,
            active_lfn_parts: Vec::with_capacity(MAX_LFN_SLOTS),
            deleted_lfn_tail: VecDeque::with_capacity(MAX_LFN_SLOTS + 1),
        }
    }

    fn reset_active(&mut self) {
        self.active_lfn_valid = false;
        self.active_lfn_expected_ord = 0;
        self.active_lfn_chksum = 0;
        self.active_lfn_parts.clear();
    }

    fn reset_deleted(&mut self) {
        self.deleted_lfn_tail.clear();
    }

    fn reset_all(&mut self) {
        self.reset_active();
        self.reset_deleted();
    }

    fn reconstruct_deleted_lfn(&mut self) -> Option<String> {
        let last = self.deleted_lfn_tail.pop_back()?;
        let expected_chksum = last.0;
        let mut collected: Vec<[u16; 13]> = Vec::with_capacity(MAX_LFN_SLOTS);
        collected.push(last.1);

        // Seal naturally if the immediately preceding block already carries NUL termination.
        let mut sealed = last.1.contains(&0x0000);
        while !sealed {
            let Some((chksum, chars)) = self.deleted_lfn_tail.pop_back() else {
                break;
            };
            if chksum != expected_chksum {
                break;
            }
            if collected.len() >= MAX_LFN_SLOTS {
                self.reset_deleted();
                return None;
            }
            if chars.contains(&0x0000) {
                sealed = true;
            }
            collected.push(chars);
        }
        self.reset_deleted();

        // Physical order on disk is tail-to-head; `collected` is already in 1..=N order
        // because we popped backwards from the slot adjacent to the 8.3 entry.
        decode_lfn_chunks(&collected)
    }

    fn feed(
        &mut self,
        slot: &[u8; FAT32_DIR_ENTRY_SIZE],
        disk_offset: u64,
    ) -> Option<ParsedFat32DirEntry> {
        let first = slot[0];
        if first == FAT32_ENTRY_FREE {
            // Never stop scanning the whole cluster on 0x00; reset LFN state and continue.
            self.reset_all();
            return None;
        }

        let attr = slot[11];
        let is_lfn_shape = attr == FAT32_ATTR_LFN && slot[12] == 0 && read_u16_le(slot, 26) == 0;

        if first == FAT32_ENTRY_DELETED && is_lfn_shape {
            self.reset_active();
            if self.deleted_lfn_tail.len() > MAX_LFN_SLOTS {
                self.deleted_lfn_tail.pop_front();
            }
            self.deleted_lfn_tail
                .push_back((slot[13], extract_lfn_chars(slot)));
            return None;
        }

        if first != FAT32_ENTRY_DELETED && is_lfn_shape {
            self.reset_deleted();
            let ord = first & 0x3F;
            let is_last = (first & 0x40) != 0;
            let chksum = slot[13];
            let chars = extract_lfn_chars(slot);

            if is_last {
                self.reset_active();
                if (1..=MAX_LFN_SLOTS as u8).contains(&ord) {
                    self.active_lfn_valid = true;
                    self.active_lfn_expected_ord = ord.saturating_sub(1);
                    self.active_lfn_chksum = chksum;
                    self.active_lfn_parts.push(chars);
                }
            } else if self.active_lfn_valid
                && ord == self.active_lfn_expected_ord
                && ord >= 1
                && chksum == self.active_lfn_chksum
            {
                self.active_lfn_expected_ord = ord.saturating_sub(1);
                self.active_lfn_parts.push(chars);
            } else {
                self.reset_active();
            }
            return None;
        }

        // Skip volume labels and malformed LFN-typed slots.
        if attr == FAT32_ATTR_LFN || (attr & FAT32_ATTR_VOLUME_ID) != 0 {
            self.reset_all();
            return None;
        }

        let was_deleted_entry = first == FAT32_ENTRY_DELETED;
        if self.strict_deleted_phase && !is_plausible_83_entry(slot, self.max_cluster) {
            self.reset_all();
            return None;
        }

        let mut raw_83 = [0u8; 11];
        raw_83.copy_from_slice(&slot[0..11]);
        let nt_res = slot[12];
        let fst_clus_hi = read_u16_le(slot, 20);
        let fst_clus_lo = read_u16_le(slot, 26);
        let first_cluster = (u32::from(fst_clus_hi) << 16) | u32::from(fst_clus_lo);
        let file_size = u64::from(read_u32_le(slot, 28));

        let created_ms =
            fat32_timestamp_to_unix_ms(read_u16_le(slot, 16), read_u16_le(slot, 14), slot[13]);
        let modified_ms =
            fat32_timestamp_to_unix_ms(read_u16_le(slot, 24), read_u16_le(slot, 22), 0);

        let lfn_name = if was_deleted_entry {
            self.reset_active();
            self.reconstruct_deleted_lfn()
        } else {
            self.reset_deleted();
            let candidate = if self.active_lfn_valid && self.active_lfn_expected_ord == 0 {
                let raw_sum = fat32_short_name_checksum(&raw_83);
                let restored_match = if raw_83[0] == FAT32_ENTRY_ESCAPE_05 {
                    let mut restored = raw_83;
                    restored[0] = FAT32_ENTRY_DELETED;
                    fat32_short_name_checksum(&restored) == self.active_lfn_chksum
                } else {
                    false
                };
                if raw_sum == self.active_lfn_chksum || restored_match {
                    // Active LFNs are stored last-to-first on disk; reverse to 1..=N order.
                    let ordered: Vec<[u16; 13]> =
                        self.active_lfn_parts.iter().rev().copied().collect();
                    decode_lfn_chunks(&ordered)
                } else {
                    None
                }
            } else {
                None
            };
            self.reset_active();
            candidate
        };

        let name = lfn_name.unwrap_or_else(|| decode_83_name(&raw_83, nt_res, was_deleted_entry));
        if name.is_empty() {
            return None;
        }

        Some(ParsedFat32DirEntry {
            dir_entry_disk_offset: disk_offset,
            was_deleted_entry,
            attr,
            short_name_raw: raw_83,
            fst_clus_hi,
            fst_clus_lo,
            first_cluster,
            file_size,
            created_ms,
            modified_ms,
            name,
        })
    }
}

/// Pure slice parser exposed for unit tests and property-based fuzzing.
pub fn parse_fat32_dir_entries(
    data: &[u8],
    max_cluster: u32,
    strict_deleted_phase: bool,
) -> Vec<ParsedFat32DirEntry> {
    let mut acc = Fat32DirAccumulator::new(max_cluster, strict_deleted_phase);
    let mut out = Vec::new();
    for (idx, slot) in data.as_chunks::<FAT32_DIR_ENTRY_SIZE>().0.iter().enumerate() {
        let off = (idx as u64).saturating_mul(FAT32_DIR_ENTRY_SIZE as u64);
        if let Some(parsed) = acc.feed(slot, off) {
            out.push(parsed);
        }
    }
    out
}

/// Compact per-entry locator retained in [`Fat32ScanSession`] for anti-reuse checks and extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fat32EntryLocator {
    pub dir_entry_disk_offset: u64,
    pub short_name_tail: [u8; 10],
    pub first_cluster: u32,
    pub file_size: u64,
    pub was_deleted_entry: bool,
    pub high_cluster_cleared_suspected: bool,
}

/// Completed FAT32 read-only scan session.
#[derive(Debug, Clone)]
pub struct Fat32ScanSession {
    pub bpb: Fat32Bpb,
    pub locators: HashMap<u64, Fat32EntryLocator>,
    pub entries: Vec<DeletedFileEntry>,
    pub stats: NtfsScanStats,
    pub query_cache: RecoveryQueryCache,
}

impl Fat32ScanSession {
    /// Filters, sorts, and paginates deleted file entries using shared cached query logic.
    pub fn query_entries(&self, query: &RecoveryQuery) -> RecoveryPage {
        query_entries_with_cache(&self.entries, &self.query_cache, query)
    }

    /// Clones only the BPB and locator map entries for the requested FRNs.
    pub fn clone_minimal_for_frns(&self, frns: &[u64]) -> Self {
        let set: HashSet<u64> = frns.iter().copied().collect();
        let entries: Vec<DeletedFileEntry> = self
            .entries
            .iter()
            .filter(|e| set.contains(&e.frn))
            .cloned()
            .collect();
        let locators: HashMap<u64, Fat32EntryLocator> = set
            .into_iter()
            .filter_map(|frn| self.locators.get(&frn).map(|loc| (frn, loc.clone())))
            .collect();
        Self {
            bpb: self.bpb.clone(),
            locators,
            entries,
            stats: NtfsScanStats::default(),
            query_cache: RecoveryQueryCache::default(),
        }
    }
}

struct DirQueueItem {
    first_cluster: u32,
    was_deleted_entry: bool,
    path_prefix: String,
    depth: usize,
    recycle_override_prefix: Option<String>,
}

fn is_under_recycle_bin(path_prefix: &str) -> bool {
    path_prefix
        .trim_start_matches(['\\', '/'])
        .split(['\\', '/'])
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case("$RECYCLE.BIN"))
}

fn join_win_path(prefix: &str, name: &str) -> String {
    let trimmed = prefix.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        format!(r"\{name}")
    } else {
        format!(r"{trimmed}\{name}")
    }
}

/// Streaming, O(1)-RAM FAT32 file cluster walker with Brent cycle detection.
/// On deleted zeroed FAT chains (`FAT32_FAT_FREE`), steps contiguously ONLY across clusters
/// whose FAT entry is also `0` (free), stopping immediately upon collision with any allocated
/// or bad cluster or volume boundary.
struct Fat32FileClusterWalker {
    total_clusters_needed: u64,
    yielded: u64,
    next_cluster: Option<u32>,
    contiguous_free_mode: bool,
    fragmentation_uncertain: bool,
    truncated: bool,
    tortoise: u32,
    power: u64,
    lam: u64,
}

impl Fat32FileClusterWalker {
    fn new(bpb: &Fat32Bpb, first_cluster: u32, total_clusters_needed: u64) -> Self {
        if total_clusters_needed == 0 {
            return Self {
                total_clusters_needed: 0,
                yielded: 0,
                next_cluster: None,
                contiguous_free_mode: false,
                fragmentation_uncertain: false,
                truncated: false,
                tortoise: 0,
                power: 1,
                lam: 0,
            };
        }
        if !bpb.is_valid_cluster(first_cluster) {
            return Self {
                total_clusters_needed,
                yielded: 0,
                next_cluster: None,
                contiguous_free_mode: false,
                fragmentation_uncertain: false,
                truncated: true,
                tortoise: 0,
                power: 1,
                lam: 0,
            };
        }
        Self {
            total_clusters_needed,
            yielded: 0,
            next_cluster: Some(first_cluster),
            contiguous_free_mode: false,
            fragmentation_uncertain: false,
            truncated: false,
            tortoise: first_cluster,
            power: 1,
            lam: 0,
        }
    }

    fn next_batch(
        &mut self,
        fat: &mut Fat32FatCache,
        reader: &mut dyn VolumeReader,
        bpb: &Fat32Bpb,
        max_batch: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), ReadFault> {
        out.clear();
        while out.len() < max_batch && self.yielded < self.total_clusters_needed {
            let Some(cur) = self.next_cluster else {
                break;
            };
            if !bpb.is_valid_cluster(cur) {
                self.truncated = true;
                self.next_cluster = None;
                break;
            }
            out.push(cur);
            self.yielded = self.yielded.saturating_add(1);
            if self.yielded >= self.total_clusters_needed {
                self.next_cluster = None;
                break;
            }

            if self.contiguous_free_mode {
                let Some(next) = cur.checked_add(1).filter(|&c| bpb.is_valid_cluster(c)) else {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                };
                let next_fat = match fat.read_entry(reader, bpb, next) {
                    Ok(v) => v,
                    Err(ReadFault::Disconnected { message }) => {
                        return Err(ReadFault::Disconnected { message });
                    }
                    Err(ReadFault::Cancelled) => {
                        return Err(ReadFault::Cancelled);
                    }
                    Err(_) => {
                        self.truncated = true;
                        self.next_cluster = None;
                        break;
                    }
                };
                if next_fat != FAT32_FAT_FREE {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                }
                self.next_cluster = Some(next);
                continue;
            }

            let next_val = match fat.read_entry(reader, bpb, cur) {
                Ok(v) => v,
                Err(ReadFault::Disconnected { message }) => {
                    return Err(ReadFault::Disconnected { message });
                }
                Err(ReadFault::Cancelled) => {
                    return Err(ReadFault::Cancelled);
                }
                Err(_) => {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                }
            };

            if next_val == FAT32_FAT_FREE {
                // Multi-cluster FAT chain was wiped on delete: conservatively follow contiguous free tail.
                self.fragmentation_uncertain = true;
                self.contiguous_free_mode = true;
                let Some(next) = cur.checked_add(1).filter(|&c| bpb.is_valid_cluster(c)) else {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                };
                let next_fat = match fat.read_entry(reader, bpb, next) {
                    Ok(v) => v,
                    Err(ReadFault::Disconnected { message }) => {
                        return Err(ReadFault::Disconnected { message });
                    }
                    Err(ReadFault::Cancelled) => {
                        return Err(ReadFault::Cancelled);
                    }
                    Err(_) => {
                        self.truncated = true;
                        self.next_cluster = None;
                        break;
                    }
                };
                if next_fat != FAT32_FAT_FREE {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                }
                self.next_cluster = Some(next);
            } else if next_val >= FAT32_FAT_EOC_MIN
                || next_val == FAT32_FAT_BAD
                || !bpb.is_valid_cluster(next_val)
            {
                self.truncated = true;
                self.next_cluster = None;
                break;
            } else {
                // Standard Brent cycle detection in O(1) RAM.
                if next_val == cur || next_val == self.tortoise {
                    self.truncated = true;
                    self.next_cluster = None;
                    break;
                }
                if self.power == self.lam {
                    self.tortoise = next_val;
                    self.power = self.power.saturating_mul(2);
                    self.lam = 0;
                }
                self.lam = self.lam.saturating_add(1);
                self.next_cluster = Some(next_val);
            }
        }
        Ok(())
    }
}

struct Fat32ClusterInspection {
    overlap_ratio: Option<f32>,
    fragmentation_uncertain: bool,
    truncated: bool,
    mapped_clusters: u64,
    sample_clusters: [Option<u32>; 3],
}

fn inspect_fat32_file_clusters(
    fat: &mut Fat32FatCache,
    reader: &mut dyn VolumeReader,
    bpb: &Fat32Bpb,
    first_cluster: u32,
    file_size: u64,
    was_deleted_entry: bool,
) -> Result<Fat32ClusterInspection, ReadFault> {
    if file_size == 0 {
        return Ok(Fat32ClusterInspection {
            overlap_ratio: None,
            fragmentation_uncertain: false,
            truncated: false,
            mapped_clusters: 0,
            sample_clusters: [None; 3],
        });
    }
    if !bpb.is_valid_cluster(first_cluster) {
        return Ok(Fat32ClusterInspection {
            overlap_ratio: None,
            fragmentation_uncertain: false,
            truncated: true,
            mapped_clusters: 0,
            sample_clusters: [None; 3],
        });
    }

    let first_fat = fat.read_entry(reader, bpb, first_cluster)?;
    let check_free_overlap = was_deleted_entry || first_fat == FAT32_FAT_FREE;

    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let needed_total = file_size.div_ceil(bpc_u64);
    let mut walker = Fat32FileClusterWalker::new(bpb, first_cluster, needed_total);
    let mut batch = Vec::with_capacity(FILE_FAT_CHAIN_BATCH_CLUSTERS);
    let mut occupied = 0u64;
    let mut seen = 0u64;
    let mid_target = needed_total / 2;
    let mut first_sample = None;
    let mut mid_sample = None;
    let mut last_sample = None;

    loop {
        walker.next_batch(fat, reader, bpb, FILE_FAT_CHAIN_BATCH_CLUSTERS, &mut batch)?;
        if batch.is_empty() {
            break;
        }
        for &c in &batch {
            if seen == 0 {
                first_sample = Some(c);
            }
            if seen == mid_target {
                mid_sample = Some(c);
            }
            last_sample = Some(c);
            if check_free_overlap {
                let entry_val = if seen == 0 {
                    first_fat
                } else {
                    fat.read_entry(reader, bpb, c)?
                };
                if entry_val != FAT32_FAT_FREE {
                    occupied = occupied.saturating_add(1);
                }
            }
            seen = seen.saturating_add(1);
        }
    }

    let overlap_ratio = if check_free_overlap {
        let missing = needed_total.saturating_sub(seen);
        let total_occupied = occupied.saturating_add(missing);
        Some((total_occupied as f64 / needed_total as f64) as f32)
    } else {
        None
    };

    Ok(Fat32ClusterInspection {
        overlap_ratio,
        fragmentation_uncertain: walker.fragmentation_uncertain,
        truncated: walker.truncated && seen < needed_total,
        mapped_clusters: seen,
        sample_clusters: [first_sample, mid_sample.or(last_sample), last_sample],
    })
}

fn read_small_file_bytes(
    fat: &mut Fat32FatCache,
    reader: &mut dyn VolumeReader,
    bpb: &Fat32Bpb,
    entry: &ParsedFat32DirEntry,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    if entry.file_size == 0
        || entry.file_size > max_bytes
        || !bpb.is_valid_cluster(entry.first_cluster)
    {
        return None;
    }
    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let max_clusters = entry.file_size.div_ceil(bpc_u64);
    let mut walker = Fat32FileClusterWalker::new(bpb, entry.first_cluster, max_clusters);
    let mut batch = Vec::new();
    walker
        .next_batch(fat, reader, bpb, max_clusters.min(256) as usize, &mut batch)
        .ok()?;
    let total_len = usize::try_from(entry.file_size).ok()?;
    let mut out = vec![0u8; total_len];
    let mut written = 0usize;
    let bpc = bpb.bytes_per_cluster as usize;
    for c in batch {
        if written >= total_len {
            break;
        }
        let off = bpb.cluster_to_byte_offset(c)?;
        let take = (total_len - written).min(bpc);
        read_exact_unaligned(reader, off, &mut out[written..written + take]).ok()?;
        written += take;
    }
    Some(out)
}

fn probe_fat32_sample_clusters_trim(
    reader: &mut dyn VolumeReader,
    bpb: &Fat32Bpb,
    sample_clusters: [Option<u32>; 3],
    file_size: u64,
) -> bool {
    if file_size == 0 {
        return false;
    }
    let sample_len = usize::try_from(bpb.bytes_per_cluster.min(TRIM_SAMPLE_BYTES as u32))
        .unwrap_or(TRIM_SAMPLE_BYTES);
    let mut buf = vec![0u8; sample_len];
    let mut prev_cluster = None;
    let mut checked_any = false;

    for opt_c in sample_clusters {
        let Some(c) = opt_c else {
            continue;
        };
        if prev_cluster == Some(c) {
            continue;
        }
        prev_cluster = Some(c);
        let Some(off) = bpb.cluster_to_byte_offset(c) else {
            return false;
        };
        if off.saturating_add(sample_len as u64) > bpb.volume_size_bytes {
            return false;
        }
        if read_exact_unaligned(reader, off, &mut buf).is_err() {
            return false;
        }
        checked_any = true;
        if buf.iter().any(|&b| b != 0) {
            return false;
        }
    }

    checked_any
}

/// Scans a FAT32 volume read-only into a compact [`Fat32ScanSession`].
pub fn scan_fat32_volume(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
) -> Result<Fat32ScanSession, ScanError> {
    scan_fat32_volume_with_progress(reader, opts, cancel_flag, |_| {})
}

/// Scans a FAT32 volume read-only with cooperative cancellation and throttled progress.
pub fn scan_fat32_volume_with_progress<F: FnMut(NtfsScanProgressUpdate)>(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<Fat32ScanSession, ScanError> {
    let boot_len = usize::try_from(reader.sector_size().max(512)).unwrap_or(512);
    let mut boot = vec![0u8; boot_len];
    read_exact_unaligned(reader, 0, &mut boot).map_err(|err| match err {
        ReadFault::Disconnected { message } => ScanError::Disconnected(message),
        other => ScanError::Mft(crate::recovery::ntfs::mft::MftParseError::ReadFailed(other)),
    })?;
    let bpb = Fat32Bpb::parse(&boot).map_err(|_| {
        ScanError::Mft(crate::recovery::ntfs::mft::MftParseError::InvalidDataRun(
            "FAT32 BPB 引导参数非法",
        ))
    })?;

    let mut stats = NtfsScanStats {
        bitmap_used: true, // FAT table serves as allocation map on FAT32
        ..Default::default()
    };

    let mut fat = Fat32FatCache::new();
    let mut live_dir_clusters: HashSet<u32> = HashSet::new();
    let mut visited_deleted_dir_clusters: HashSet<u32> = HashSet::new();
    let mut live_queue: VecDeque<DirQueueItem> = VecDeque::new();
    let mut pending_deleted_dirs: VecDeque<DirQueueItem> = VecDeque::new();
    live_queue.push_back(DirQueueItem {
        first_cluster: bpb.root_cluster,
        was_deleted_entry: false,
        path_prefix: String::new(),
        depth: 0,
        recycle_override_prefix: None,
    });

    let mut locators: HashMap<u64, Fat32EntryLocator> = HashMap::new();
    let mut entries: Vec<DeletedFileEntry> = Vec::new();
    let mut dir_clusters_scanned = 0usize;
    let mut consecutive_errors = 0u32;
    let mut trim_probes_remaining = opts.trim_sample_budget;
    let scan_start = Instant::now();
    let mut last_emit_ms = 0u64;
    let bpc = bpb.bytes_per_cluster as usize;
    let mut cluster_buf = vec![0u8; bpc];

    for is_deleted_phase in [false, true] {
        if stats.cancelled {
            break;
        }
        while let Some(dir) = if is_deleted_phase {
            pending_deleted_dirs.pop_front()
        } else {
            live_queue.pop_front()
        } {
            if cancel_flag.load(Ordering::SeqCst) {
                stats.cancelled = true;
                break;
            }
            if dir.depth > MAX_DIR_DEPTH || dir_clusters_scanned >= MAX_DIR_CLUSTERS_BUDGET {
                continue;
            }
            if !bpb.is_valid_cluster(dir.first_cluster) {
                continue;
            }

            if is_deleted_phase {
                // Guard 1: never enter a cluster owned by a live directory.
                if live_dir_clusters.contains(&dir.first_cluster) {
                    continue;
                }
                // Guard 2: if this directory itself was deleted (`0xE5`), skip if its
                // starting cluster has been reallocated (`fat_entry != 0`).
                if dir.was_deleted_entry {
                    match fat.read_entry(reader, &bpb, dir.first_cluster) {
                        Ok(FAT32_FAT_FREE) => {}
                        Ok(_) => continue,
                        Err(ReadFault::Disconnected { message }) => {
                            return Err(ScanError::Disconnected(message));
                        }
                        Err(ReadFault::Cancelled) => {
                            stats.cancelled = true;
                            break;
                        }
                        Err(_) => {
                            stats.skipped_bad_chunks = stats.skipped_bad_chunks.saturating_add(1);
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            if consecutive_errors >= opts.max_consecutive_errors {
                                return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                            }
                            continue;
                        }
                    }
                }
            }

            let dir_budget = MAX_DIR_CLUSTERS_BUDGET.saturating_sub(dir_clusters_scanned);
            let max_c = dir_budget.min(4096);
            let dir_clusters = if is_deleted_phase && dir.was_deleted_entry {
                vec![dir.first_cluster]
            } else {
                match fat.follow_chain(reader, &bpb, dir.first_cluster, max_c) {
                    Ok((chain, _)) => chain,
                    Err(ReadFault::Disconnected { message }) => {
                        return Err(ScanError::Disconnected(message));
                    }
                    Err(ReadFault::Cancelled) => {
                        stats.cancelled = true;
                        break;
                    }
                    Err(_) => {
                        stats.skipped_bad_chunks = stats.skipped_bad_chunks.saturating_add(1);
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        if consecutive_errors >= opts.max_consecutive_errors {
                            return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                        }
                        continue;
                    }
                }
            };

            let mut acc = Fat32DirAccumulator::new(bpb.max_cluster(), is_deleted_phase);
            let mut dir_entries: Vec<ParsedFat32DirEntry> = Vec::new();

            for cluster in dir_clusters {
                if cancel_flag.load(Ordering::SeqCst) {
                    stats.cancelled = true;
                    break;
                }
                if dir_clusters_scanned >= MAX_DIR_CLUSTERS_BUDGET {
                    break;
                }
                if is_deleted_phase {
                    if live_dir_clusters.contains(&cluster)
                        || !visited_deleted_dir_clusters.insert(cluster)
                    {
                        acc.reset_all();
                        continue;
                    }
                } else if !live_dir_clusters.insert(cluster) {
                    acc.reset_all();
                    continue;
                }
                let Some(off) = bpb.cluster_to_byte_offset(cluster) else {
                    continue;
                };
                match read_exact_unaligned(reader, off, &mut cluster_buf) {
                    Ok(()) => {
                        consecutive_errors = 0;
                        dir_clusters_scanned = dir_clusters_scanned.saturating_add(1);
                        stats.scanned_records = stats.scanned_records.saturating_add(1);
                    }
                    Err(ReadFault::Disconnected { message }) => {
                        return Err(ScanError::Disconnected(message));
                    }
                    Err(ReadFault::Cancelled) => {
                        stats.cancelled = true;
                        break;
                    }
                    Err(_) => {
                        stats.skipped_bad_chunks = stats.skipped_bad_chunks.saturating_add(1);
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        if consecutive_errors >= opts.max_consecutive_errors {
                            return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                        }
                        acc.reset_all();
                        continue;
                    }
                }

                for (slot_idx, slot) in cluster_buf
                    .as_chunks::<FAT32_DIR_ENTRY_SIZE>()
                    .0
                    .iter()
                    .enumerate()
                {
                    let disk_off = off.saturating_add((slot_idx * FAT32_DIR_ENTRY_SIZE) as u64);
                    if let Some(parsed) = acc.feed(slot, disk_off) {
                        dir_entries.push(parsed);
                    }
                }
            }

            if stats.cancelled {
                break;
            }

            // Pre-pass: collect valid `$I` records inside `$RECYCLE.BIN`.
            let in_recycle =
                dir.recycle_override_prefix.is_some() || is_under_recycle_bin(&dir.path_prefix);
            let mut recycle_index_map: HashMap<String, RecycleBinMeta> = HashMap::new();
            let mut valid_dollar_i_offsets: HashSet<u64> = HashSet::new();
            if in_recycle {
                for item in &dir_entries {
                    if item.is_directory() {
                        continue;
                    }
                    if let Some((RecycleEntryKind::Index, key)) = classify_recycle_name(&item.name)
                    {
                        if let Some(bytes) = read_small_file_bytes(
                            &mut fat,
                            reader,
                            &bpb,
                            item,
                            MAX_RECYCLE_DOLLAR_I_BYTES,
                        ) {
                            if let Some(meta) = parse_dollar_i(&bytes) {
                                recycle_index_map.insert(key, meta);
                                valid_dollar_i_offsets.insert(item.dir_entry_disk_offset);
                            }
                        }
                    }
                }
            }

            let effective_dir_prefix = dir
                .recycle_override_prefix
                .as_deref()
                .unwrap_or(&dir.path_prefix);

            for item in dir_entries {
                if item.name == "." || item.name == ".." {
                    continue;
                }

                if item.is_directory() {
                    let child_in_deleted = is_deleted_phase || item.was_deleted_entry;
                    let mut child_override = None;
                    if in_recycle {
                        if let Some((RecycleEntryKind::Payload, key)) =
                            classify_recycle_name(&item.name)
                        {
                            if let Some(meta) = recycle_index_map.get(&key) {
                                child_override = Some(meta.original_path.clone());
                                stats.recycle_restored_dirs =
                                    stats.recycle_restored_dirs.saturating_add(1);
                            }
                        }
                    }
                    let child_prefix = join_win_path(effective_dir_prefix, &item.name);
                    if dir.depth < MAX_DIR_DEPTH && bpb.is_valid_cluster(item.first_cluster) {
                        let q_item = DirQueueItem {
                            first_cluster: item.first_cluster,
                            was_deleted_entry: item.was_deleted_entry,
                            path_prefix: child_prefix,
                            depth: dir.depth + 1,
                            recycle_override_prefix: child_override,
                        };
                        if child_in_deleted {
                            if !is_deleted_phase
                                || !live_dir_clusters.contains(&q_item.first_cluster)
                            {
                                pending_deleted_dirs.push_back(q_item);
                            }
                        } else {
                            live_queue.push_back(q_item);
                        }
                    }
                    continue;
                }

                if !is_deleted_phase && !item.was_deleted_entry {
                    continue;
                }

                let frn = item.dir_entry_disk_offset / (FAT32_DIR_ENTRY_SIZE as u64);
                if locators.contains_key(&frn) {
                    continue;
                }

                let mut display_name = item.name.clone();
                let mut full_path = join_win_path(effective_dir_prefix, &item.name);
                let mut from_recycle_bin = dir.recycle_override_prefix.is_some();
                let is_recycle_metadata =
                    valid_dollar_i_offsets.contains(&item.dir_entry_disk_offset);

                if in_recycle {
                    if let Some((RecycleEntryKind::Payload, key)) =
                        classify_recycle_name(&item.name)
                    {
                        if let Some(meta) = recycle_index_map.get(&key) {
                            let (orig_full, orig_name) =
                                split_win_original_path(&meta.original_path);
                            display_name = orig_name;
                            full_path = orig_full;
                            from_recycle_bin = true;
                            stats.recycle_restored_files =
                                stats.recycle_restored_files.saturating_add(1);
                        }
                    }
                } else if from_recycle_bin {
                    stats.recycle_restored_files = stats.recycle_restored_files.saturating_add(1);
                }

                let high_cluster_cleared_suspected = item.was_deleted_entry
                    && bpb.count_of_clusters > 65_535
                    && item.file_size > 0
                    && item.fst_clus_hi == 0
                    && item.fst_clus_lo >= 2;

                let mut fragmentation_uncertain = false;
                let mut sample_clusters = [None; 3];
                let mut has_mapped_clusters = false;

                let (overlap_ratio, mut health) = if item.file_size == 0 {
                    (None, FileHealth::Good)
                } else if !bpb.is_valid_cluster(item.first_cluster) {
                    // Non-empty file whose starting cluster was cleared (incl. multiples of 65536).
                    (None, FileHealth::Overwritten)
                } else {
                    match inspect_fat32_file_clusters(
                        &mut fat,
                        reader,
                        &bpb,
                        item.first_cluster,
                        item.file_size,
                        item.was_deleted_entry,
                    ) {
                        Ok(insp) => {
                            fragmentation_uncertain = insp.fragmentation_uncertain;
                            sample_clusters = insp.sample_clusters;
                            has_mapped_clusters = insp.mapped_clusters > 0;
                            let mut grade = match insp.overlap_ratio {
                                Some(r) if r <= 0.0 => FileHealth::Good,
                                Some(r) if r < 0.8 => FileHealth::Partial,
                                Some(_) => FileHealth::Overwritten,
                                None => FileHealth::Good,
                            };
                            if (fragmentation_uncertain || insp.truncated)
                                && grade == FileHealth::Good
                            {
                                grade = FileHealth::Partial;
                            }
                            (insp.overlap_ratio, grade)
                        }
                        Err(ReadFault::Disconnected { message }) => {
                            return Err(ScanError::Disconnected(message));
                        }
                        Err(ReadFault::Cancelled) => {
                            stats.cancelled = true;
                            break;
                        }
                        Err(_) => {
                            fragmentation_uncertain = item.file_size > u64::from(bpb.bytes_per_cluster);
                            (None, FileHealth::Partial)
                        }
                    }
                };

                if high_cluster_cleared_suspected {
                    fragmentation_uncertain = true;
                    if health == FileHealth::Good {
                        health = FileHealth::Partial;
                    }
                }

                if opts.probe_ssd_trim
                    && trim_probes_remaining > 0
                    && item.file_size > 0
                    && has_mapped_clusters
                {
                    trim_probes_remaining -= 1;
                    if probe_fat32_sample_clusters_trim(
                        reader,
                        &bpb,
                        sample_clusters,
                        item.file_size,
                    ) {
                        health = FileHealth::SuspectedTrimmed;
                    }
                }

                let mut short_name_tail = [0u8; 10];
                short_name_tail.copy_from_slice(&item.short_name_raw[1..11]);
                let sequence_number = u16::from(fat32_short_name_checksum(&item.short_name_raw));

                locators.insert(
                    frn,
                    Fat32EntryLocator {
                        dir_entry_disk_offset: item.dir_entry_disk_offset,
                        short_name_tail,
                        first_cluster: item.first_cluster,
                        file_size: item.file_size,
                        was_deleted_entry: item.was_deleted_entry,
                        high_cluster_cleared_suspected,
                    },
                );
                entries.push(DeletedFileEntry {
                    frn,
                    sequence_number,
                    file_size: item.file_size,
                    extension: extract_extension(&display_name),
                    name: display_name,
                    full_path,
                    created_ms: item.created_ms,
                    modified_ms: item.modified_ms,
                    is_resident: false,
                    is_sparse: false,
                    encoding: DataEncoding::Plain,
                    health,
                    overlap_ratio,
                    fixup_degraded: false,
                    orphaned: false,
                    from_recycle_bin,
                    is_recycle_metadata,
                    is_system_meta: false,
                    fragmentation_uncertain,
                });
            }

            let elapsed_ms = u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if elapsed_ms.saturating_sub(last_emit_ms) >= RECOVERY_PROGRESS_THROTTLE_MS {
                last_emit_ms = elapsed_ms;
                on_progress(NtfsScanProgressUpdate {
                    total_records: dir_clusters_scanned as u64
                        + live_queue.len() as u64
                        + pending_deleted_dirs.len() as u64,
                    scanned_records: stats.scanned_records,
                    deleted_files: entries.len(),
                    skipped_bad_chunks: stats.skipped_bad_chunks,
                });
            }
        }
    }

    stats.total_mft_records = dir_clusters_scanned as u64;
    stats.deleted_files = entries.len();
    on_progress(NtfsScanProgressUpdate {
        total_records: stats.total_mft_records,
        scanned_records: stats.scanned_records,
        deleted_files: stats.deleted_files,
        skipped_bad_chunks: stats.skipped_bad_chunks,
    });

    Ok(Fat32ScanSession {
        bpb,
        locators,
        entries,
        stats,
        query_cache: RecoveryQueryCache::default(),
    })
}

fn verify_fat32_slot_not_reused(
    reader: &mut dyn VolumeReader,
    entry_frn: u64,
    loc: &Fat32EntryLocator,
) -> Result<(), ExtractError> {
    let mut slot = [0u8; FAT32_DIR_ENTRY_SIZE];
    read_exact_unaligned(reader, loc.dir_entry_disk_offset, &mut slot).map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;

    let first = slot[0];
    let state_ok = if loc.was_deleted_entry {
        first == FAT32_ENTRY_DELETED
    } else {
        first != FAT32_ENTRY_FREE && first != FAT32_ENTRY_DELETED
    };
    let attr = slot[11];
    let is_regular_file =
        attr != FAT32_ATTR_LFN && (attr & FAT32_ATTR_VOLUME_ID) == 0 && (attr & FAT32_ATTR_DIRECTORY) == 0;
    let actual_first_cluster =
        (u32::from(read_u16_le(&slot, 20)) << 16) | u32::from(read_u16_le(&slot, 26));
    let actual_file_size = u64::from(read_u32_le(&slot, 28));
    let mut raw_83 = [0u8; 11];
    raw_83.copy_from_slice(&slot[0..11]);
    let actual_seq = u16::from(fat32_short_name_checksum(&raw_83));
    let expected_seq = {
        let mut expected_raw = [0u8; 11];
        expected_raw[0] = if loc.was_deleted_entry {
            FAT32_ENTRY_DELETED
        } else {
            first
        };
        expected_raw[1..11].copy_from_slice(&loc.short_name_tail);
        u16::from(fat32_short_name_checksum(&expected_raw))
    };
    let now_in_use = first != FAT32_ENTRY_FREE && first != FAT32_ENTRY_DELETED;

    if !state_ok
        || slot[1..11] != loc.short_name_tail
        || !is_regular_file
        || actual_first_cluster != loc.first_cluster
        || actual_file_size != loc.file_size
    {
        return Err(ExtractError::RecordReused {
            frn: entry_frn,
            expected_seq,
            actual_seq,
            now_in_use,
        });
    }
    Ok(())
}

/// Streams a FAT32 file to `writer` with anti-reuse slot verification, `MissingDataMapping`
/// protection for zeroed starting clusters, cancel support, and sector-level bad-sector fallback.
pub fn extract_fat32_file_to_writer_with_options<W: Write, F: FnMut(u64)>(
    session: &Fat32ScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
    writer: &mut W,
    cancel_flag: &AtomicBool,
    max_bytes: Option<u64>,
    mut on_bytes_written: F,
) -> Result<ExtractReport, ExtractError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(ExtractError::Cancelled);
    }
    let Some(loc) = session.locators.get(&entry.frn) else {
        return Err(ExtractError::Parse("未找到 FAT32 目录项定位元数据".to_string()));
    };

    verify_fat32_slot_not_reused(reader, entry.frn, loc)?;

    if loc.file_size > 0 && !session.bpb.is_valid_cluster(loc.first_cluster) {
        return Err(ExtractError::MissingDataMapping);
    }

    let target_size = match max_bytes {
        Some(cap) => loc.file_size.min(cap),
        None => loc.file_size,
    };

    let mut bytes_written = 0u64;
    let mut bad_bytes = 0u64;

    if target_size > 0 {
        let mut fat = Fat32FatCache::new();
        let bpc_u64 = u64::from(session.bpb.bytes_per_cluster);
        let needed_clusters = target_size.div_ceil(bpc_u64);
        let mut walker = Fat32FileClusterWalker::new(&session.bpb, loc.first_cluster, needed_clusters);
        let mut batch = Vec::with_capacity(FILE_FAT_CHAIN_BATCH_CLUSTERS);

        let sector = reader.sector_size().max(512);
        let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
        let sector_usize = usize::try_from(sector).unwrap_or(512);
        let chunk_cap = STREAM_CHUNK_MAX_BYTES - (STREAM_CHUNK_MAX_BYTES % sector_usize);
        let mut staging =
            AlignedBuffer::new(chunk_cap.max(sector_usize), align).map_err(ExtractError::Io)?;

        'stream: while bytes_written < target_size {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(ExtractError::Cancelled);
            }
            walker
                .next_batch(
                    &mut fat,
                    reader,
                    &session.bpb,
                    FILE_FAT_CHAIN_BATCH_CLUSTERS,
                    &mut batch,
                )
                .map_err(|err| match err {
                    ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
                    ReadFault::Cancelled => ExtractError::Cancelled,
                    other => ExtractError::Io(other.to_string()),
                })?;
            if batch.is_empty() {
                break;
            }

            let mut idx = 0usize;
            while idx < batch.len() && bytes_written < target_size {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(ExtractError::Cancelled);
                }
                let start_cluster = batch[idx];
                let Some(start_off) = session.bpb.cluster_to_byte_offset(start_cluster) else {
                    break 'stream;
                };
                let mut run_clusters = 1u64;
                while idx + (run_clusters as usize) < batch.len()
                    && batch[idx + (run_clusters as usize)]
                        == start_cluster.saturating_add(run_clusters as u32)
                    && (run_clusters.saturating_add(1)).saturating_mul(bpc_u64) <= chunk_cap as u64
                {
                    run_clusters += 1;
                }
                let run_take = (target_size - bytes_written).min(run_clusters.saturating_mul(bpc_u64));
                let mut in_run = 0u64;
                while in_run < run_take {
                    if cancel_flag.load(Ordering::SeqCst) {
                        return Err(ExtractError::Cancelled);
                    }
                    let step = (run_take - in_run).min(chunk_cap as u64);
                    let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
                    let (w, bad) = write_phys_chunk_with_fallback(
                        reader,
                        start_off.saturating_add(in_run),
                        step_usize,
                        &mut staging,
                        writer,
                    )?;
                    bytes_written += w;
                    bad_bytes += bad;
                    in_run += step;
                    on_bytes_written(bytes_written);
                }
                idx += run_clusters as usize;
            }
        }
    }

    if bytes_written < target_size {
        let missing = target_size - bytes_written;
        bytes_written += write_zeros(writer, missing)?;
        bad_bytes = bad_bytes.saturating_add(missing);
        on_bytes_written(bytes_written);
    }

    Ok(ExtractReport {
        bytes_written,
        bad_bytes,
        fixup_degraded: false,
    })
}

/// On-demand 3-point TRIM/all-zero probe for a FAT32 entry, enforcing anti-reuse validation.
pub fn probe_fat32_entry_trim_on_demand(
    session: &Fat32ScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
) -> Result<Option<bool>, ExtractError> {
    let Some(loc) = session.locators.get(&entry.frn) else {
        return Err(ExtractError::Parse("未找到 FAT32 目录项定位元数据".to_string()));
    };
    verify_fat32_slot_not_reused(reader, entry.frn, loc)?;
    if loc.file_size == 0 || !session.bpb.is_valid_cluster(loc.first_cluster) {
        return Ok(None);
    }
    let mut fat = Fat32FatCache::new();
    let insp = inspect_fat32_file_clusters(
        &mut fat,
        reader,
        &session.bpb,
        loc.first_cluster,
        loc.file_size,
        loc.was_deleted_entry,
    )
    .map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    Ok(Some(probe_fat32_sample_clusters_trim(
        reader,
        &session.bpb,
        insp.sample_clusters,
        loc.file_size,
    )))
}
