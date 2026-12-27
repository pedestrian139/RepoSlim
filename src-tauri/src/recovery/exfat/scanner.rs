//! Pure cross-platform exFAT deleted-file scanner, cycle-safe FAT chain walker,
//! deleted-subtree recursion, `$RECYCLE.BIN` `$I`/`$R` restoration, honest fragmentation
//! grading, anti-reuse re-read guard, and sector-fallback streaming file extractor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::bitmap::{load_exfat_bitmap, ExfatBitmapView};
use super::bpb::ExfatBpb;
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

pub const EXFAT_DIR_ENTRY_SIZE: usize = 32;
pub const EXFAT_ENTRY_END_OF_DIR: u8 = 0x00;
pub const EXFAT_ENTRY_FILE_ACTIVE: u8 = 0x85;
pub const EXFAT_ENTRY_STREAM_ACTIVE: u8 = 0xC0;
pub const EXFAT_ENTRY_NAME_ACTIVE: u8 = 0xC1;
pub const EXFAT_ENTRY_FILE_DELETED: u8 = 0x05;
pub const EXFAT_ENTRY_STREAM_DELETED: u8 = 0x40;
pub const EXFAT_ENTRY_NAME_DELETED: u8 = 0x41;

pub const EXFAT_ATTR_DIRECTORY: u16 = 0x0010;
pub const EXFAT_FLAG_NO_FAT_CHAIN: u8 = 0x02;

pub const EXFAT_FAT_FREE: u32 = 0;
pub const EXFAT_FAT_BAD: u32 = 0xFFFF_FFF7;
pub const EXFAT_FAT_EOC_MIN: u32 = 0xFFFF_FFF8;

pub const MAX_DIR_CLUSTERS_BUDGET: usize = 65_536;
const FILE_FAT_CHAIN_BATCH_CLUSTERS: usize = 4_096;
const MAX_DELETED_DIR_CONTIGUOUS_FALLBACK: usize = 256;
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

/// Small bounded 64 KiB FAT window cache preventing full-FAT RAM allocations.
struct ExfatFatCache {
    window_start_byte: u64,
    window: Vec<u8>,
}

impl ExfatFatCache {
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
        let fat_base = u64::from(bpb.fat_offset_sectors).saturating_mul(u64::from(bpb.bytes_per_sector));
        let fat_bytes = u64::from(bpb.fat_length_sectors).saturating_mul(u64::from(bpb.bytes_per_sector));
        let fat_end = fat_base.saturating_add(fat_bytes);

        let cache_end = self.window_start_byte.saturating_add(self.window.len() as u64);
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
            return Ok(EXFAT_FAT_FREE);
        }
        Ok(u32::from_le_bytes([
            self.window[rel],
            self.window[rel + 1],
            self.window[rel + 2],
            self.window[rel + 3],
        ]))
    }

    fn follow_chain(
        &mut self,
        reader: &mut dyn VolumeReader,
        bpb: &ExfatBpb,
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

            if next >= EXFAT_FAT_EOC_MIN {
                return Ok((chain, FatChainStatus::Complete));
            }
            if next == EXFAT_FAT_FREE || next == EXFAT_FAT_BAD {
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

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

/// Converts civil date (Gregorian calendar) to days since Unix epoch (1970-01-01).
/// Howard Hinnant's branch-free pure integer formula.
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let y = year - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Decodes exFAT timestamp (`u32` DOS date/time + `u8` 10ms increment + `u8` UTC offset)
/// into Unix epoch milliseconds.
pub fn exfat_timestamp_to_unix_ms(dos_ts: u32, inc_10ms: u8, utc_offset_raw: u8) -> Option<i64> {
    if dos_ts == 0 {
        return None;
    }
    let second = ((dos_ts & 0x1F) * 2).min(58);
    let minute = (dos_ts >> 5) & 0x3F;
    let hour = (dos_ts >> 11) & 0x1F;
    let day = (dos_ts >> 16) & 0x1F;
    let month = (dos_ts >> 21) & 0x0F;
    let year = 1980i64 + i64::from((dos_ts >> 25) & 0x7F);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    let extra_ms = if inc_10ms < 200 {
        i64::from(inc_10ms) * 10
    } else {
        0
    };
    let mut utc_ms = secs.checked_mul(1_000)?.checked_add(extra_ms)?;

    // Bit 7 indicates OffsetFromUtc is valid; lower 7 bits are signed 15-minute increments.
    if (utc_offset_raw & 0x80) != 0 {
        let raw_q = (utc_offset_raw & 0x7F) as i16;
        let q = if raw_q >= 64 { raw_q - 128 } else { raw_q };
        let offset_ms = i64::from(q) * 15 * 60 * 1_000;
        // UTC = local - offset
        utc_ms = utc_ms.checked_sub(offset_ms)?;
    }

    Some(utc_ms)
}

/// Decoded single exFAT File + Stream Extension + File Name directory entry set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExfatEntrySet {
    pub entry_disk_offset: u64,
    pub stream_ext_disk_offset: u64,
    pub was_deleted_entry: bool,
    pub set_checksum: u16,
    pub file_attributes: u16,
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub no_fat_chain: bool,
    pub first_cluster: u32,
    pub valid_data_length: u64,
    pub data_length: u64,
    pub name: String,
}

impl ParsedExfatEntrySet {
    pub fn is_directory(&self) -> bool {
        (self.file_attributes & EXFAT_ATTR_DIRECTORY) != 0
    }
}

/// Computes the exFAT entry-set checksum (spec §7.4.1.2) across all 32-byte slots,
/// skipping bytes `2..4` (`SetChecksum`) of the primary entry.
///
/// When `normalize_in_use` is `true`, bit 7 of each slot's `EntryType` byte is restored
/// (`0x05 -> 0x85`, `0x40 -> 0xC0`, `0x41 -> 0xC1`) because Windows clears bit 7 on delete
/// without recomputing `SetChecksum`.
pub fn compute_exfat_entry_set_checksum(slots: &[[u8; EXFAT_DIR_ENTRY_SIZE]], normalize_in_use: bool) -> u16 {
    let mut checksum = 0u16;
    for (slot_idx, slot) in slots.iter().enumerate() {
        for (byte_idx, &raw_byte) in slot.iter().enumerate() {
            if slot_idx == 0 && (byte_idx == 2 || byte_idx == 3) {
                continue;
            }
            let byte = if normalize_in_use && byte_idx == 0 {
                raw_byte | 0x80
            } else {
                raw_byte
            };
            checksum = checksum.rotate_right(1).wrapping_add(u16::from(byte));
        }
    }
    checksum
}

/// Stateless 32-byte slot parser handling cross-cluster entry sets seamlessly.
struct EntrySetAccumulator {
    in_set: bool,
    was_deleted: bool,
    entry_disk_offset: u64,
    stream_ext_disk_offset: u64,
    expected_secondary: u8,
    seen_secondary: u8,
    set_checksum: u16,
    file_attributes: u16,
    created_ms: Option<i64>,
    modified_ms: Option<i64>,
    got_stream: bool,
    no_fat_chain: bool,
    name_length: usize,
    first_cluster: u32,
    valid_data_length: u64,
    data_length: u64,
    name_units: Vec<u16>,
    raw_slots: Vec<[u8; EXFAT_DIR_ENTRY_SIZE]>,
}

impl EntrySetAccumulator {
    fn new() -> Self {
        Self {
            in_set: false,
            was_deleted: false,
            entry_disk_offset: 0,
            stream_ext_disk_offset: 0,
            expected_secondary: 0,
            seen_secondary: 0,
            set_checksum: 0,
            file_attributes: 0,
            created_ms: None,
            modified_ms: None,
            got_stream: false,
            no_fat_chain: false,
            name_length: 0,
            first_cluster: 0,
            valid_data_length: 0,
            data_length: 0,
            name_units: Vec::with_capacity(64),
            raw_slots: Vec::with_capacity(19),
        }
    }

    fn reset(&mut self) {
        self.in_set = false;
        self.got_stream = false;
        self.seen_secondary = 0;
        self.name_units.clear();
        self.raw_slots.clear();
    }

    fn start_primary(&mut self, slot: &[u8; EXFAT_DIR_ENTRY_SIZE], disk_offset: u64, deleted: bool) {
        self.reset();
        let secondary_count = slot[1];
        if !(2..=18).contains(&secondary_count) {
            return;
        }
        self.in_set = true;
        self.was_deleted = deleted;
        self.entry_disk_offset = disk_offset;
        self.expected_secondary = secondary_count;
        self.set_checksum = read_u16_le(slot, 2);
        self.file_attributes = read_u16_le(slot, 4);
        let create_ts = read_u32_le(slot, 8);
        let mod_ts = read_u32_le(slot, 12);
        let create_10ms = slot[20];
        let mod_10ms = slot[21];
        let create_tz = slot[22];
        let mod_tz = slot[23];
        self.created_ms = exfat_timestamp_to_unix_ms(create_ts, create_10ms, create_tz);
        self.modified_ms = exfat_timestamp_to_unix_ms(mod_ts, mod_10ms, mod_tz);
        self.raw_slots.push(*slot);
    }

    fn feed(&mut self, slot: &[u8; EXFAT_DIR_ENTRY_SIZE], disk_offset: u64) -> Option<ParsedExfatEntrySet> {
        let entry_type = slot[0];

        if entry_type == EXFAT_ENTRY_FILE_ACTIVE || entry_type == EXFAT_ENTRY_FILE_DELETED {
            let deleted = entry_type == EXFAT_ENTRY_FILE_DELETED;
            self.start_primary(slot, disk_offset, deleted);
            return None;
        }

        if !self.in_set {
            return None;
        }

        let expect_name = if self.was_deleted {
            EXFAT_ENTRY_NAME_DELETED
        } else {
            EXFAT_ENTRY_NAME_ACTIVE
        };

        if !self.got_stream {
            // Deleted sets normally use 0x40, but tolerate 0xC0 if only the primary byte had bit 7 cleared.
            let stream_ok = if self.was_deleted {
                (entry_type & 0x7F) == EXFAT_ENTRY_STREAM_DELETED
            } else {
                entry_type == EXFAT_ENTRY_STREAM_ACTIVE
            };
            if !stream_ok {
                self.reset();
                return None;
            }
            let flags = slot[1];
            let name_len = usize::from(slot[3]);
            let max_name_units = usize::from(self.expected_secondary.saturating_sub(1)) * 15;
            if name_len == 0 || name_len > max_name_units {
                self.reset();
                return None;
            }
            self.got_stream = true;
            self.stream_ext_disk_offset = disk_offset;
            self.no_fat_chain = (flags & EXFAT_FLAG_NO_FAT_CHAIN) != 0;
            self.name_length = name_len;
            let raw_valid_len = read_u64_le(slot, 8);
            self.first_cluster = read_u32_le(slot, 20);
            self.data_length = read_u64_le(slot, 24);
            self.valid_data_length = raw_valid_len.min(self.data_length);
            self.seen_secondary = self.seen_secondary.saturating_add(1);
            self.raw_slots.push(*slot);
            return None;
        }

        let name_ok = if self.was_deleted {
            (entry_type & 0x7F) == EXFAT_ENTRY_NAME_DELETED
        } else {
            entry_type == expect_name
        };
        let benign_trailing_secondary =
            self.name_units.len() >= self.name_length && (entry_type & 0x60) == 0x60;
        if !name_ok && !benign_trailing_secondary {
            self.reset();
            return None;
        }

        if name_ok {
            for chunk in slot[2..32].as_chunks::<2>().0 {
                if self.name_units.len() < self.name_length {
                    self.name_units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
            }
        }
        self.seen_secondary = self.seen_secondary.saturating_add(1);
        self.raw_slots.push(*slot);

        if self.seen_secondary < self.expected_secondary {
            return None;
        }

        // Enforce structural filename validity (exFAT §7.7.3 prohibits control chars < 0x20 / NUL).
        if self.name_units.len() != self.name_length || self.name_units.iter().any(|&u| u < 0x20) {
            self.reset();
            return None;
        }

        // Active entries require strict SetChecksum match (exFAT §7.4.1.2).
        // Deleted entries may have metadata adjusted during teardown without recomputing
        // SetChecksum, so accept structurally complete deleted sets instead of dropping subtrees.
        if !self.was_deleted {
            let expected_in_use = compute_exfat_entry_set_checksum(&self.raw_slots, true);
            if self.set_checksum != expected_in_use {
                self.reset();
                return None;
            }
        }

        let name = String::from_utf16_lossy(&self.name_units);
        let parsed = if name.is_empty() {
            None
        } else {
            Some(ParsedExfatEntrySet {
                entry_disk_offset: self.entry_disk_offset,
                stream_ext_disk_offset: self.stream_ext_disk_offset,
                was_deleted_entry: self.was_deleted,
                set_checksum: self.set_checksum,
                file_attributes: self.file_attributes,
                created_ms: self.created_ms,
                modified_ms: self.modified_ms,
                no_fat_chain: self.no_fat_chain,
                first_cluster: self.first_cluster,
                valid_data_length: self.valid_data_length,
                data_length: self.data_length,
                name,
            })
        };
        self.reset();
        parsed
    }
}

/// Pure slice parser exposed for unit tests and property-based fuzzing.
/// Zero panics and zero unbounded allocations on arbitrary input bytes.
pub fn parse_exfat_dir_entries(data: &[u8]) -> Vec<ParsedExfatEntrySet> {
    let mut acc = EntrySetAccumulator::new();
    let mut out = Vec::new();
    for (idx, slot) in data.as_chunks::<EXFAT_DIR_ENTRY_SIZE>().0.iter().enumerate() {
        let off = (idx as u64).saturating_mul(EXFAT_DIR_ENTRY_SIZE as u64);
        if slot[0] == EXFAT_ENTRY_END_OF_DIR {
            acc.reset();
            continue;
        }
        if let Some(parsed) = acc.feed(slot, off) {
            out.push(parsed);
        }
    }
    out
}

/// Compact per-entry locator retained in [`ExfatScanSession`] for anti-reuse validation
/// and lazy streaming extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfatEntryLocator {
    pub entry_disk_offset: u64,
    pub stream_ext_disk_offset: u64,
    pub set_checksum: u16,
    pub first_cluster: u32,
    pub data_length: u64,
    pub valid_data_length: u64,
    pub no_fat_chain: bool,
    pub was_deleted_entry: bool,
}

/// Completed exFAT scan session.
///
/// Invariant: holds NO `ExfatBitmapView` buffer (dropped explicitly before returning).
#[derive(Debug, Clone)]
pub struct ExfatScanSession {
    pub bpb: ExfatBpb,
    pub locators: HashMap<u64, ExfatEntryLocator>,
    pub entries: Vec<DeletedFileEntry>,
    pub stats: NtfsScanStats,
    pub query_cache: RecoveryQueryCache,
}

impl ExfatScanSession {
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
        let locators: HashMap<u64, ExfatEntryLocator> = set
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
    data_length: u64,
    no_fat_chain: bool,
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

/// Streaming, O(1)-RAM exFAT file cluster walker decoupled from directory traversal budgets.
/// Uses Brent's cycle detection for FAT chains and falls back to contiguous stepping only when
/// Windows zeroed a multi-cluster FAT chain on delete (`EXFAT_FAT_FREE`).
struct ExfatFileClusterWalker {
    total_clusters_needed: u64,
    yielded: u64,
    next_cluster: Option<u32>,
    contiguous_mode: bool,
    fragmentation_uncertain: bool,
    truncated: bool,
    tortoise: u32,
    power: u64,
    lam: u64,
}

impl ExfatFileClusterWalker {
    fn new(
        bpb: &ExfatBpb,
        first_cluster: u32,
        total_clusters_needed: u64,
        no_fat_chain: bool,
    ) -> Self {
        if total_clusters_needed == 0 {
            return Self {
                total_clusters_needed: 0,
                yielded: 0,
                next_cluster: None,
                contiguous_mode: true,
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
                contiguous_mode: no_fat_chain,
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
            contiguous_mode: no_fat_chain || total_clusters_needed == 1,
            fragmentation_uncertain: false,
            truncated: false,
            tortoise: first_cluster,
            power: 1,
            lam: 0,
        }
    }

    fn next_batch(
        &mut self,
        fat: &mut ExfatFatCache,
        reader: &mut dyn VolumeReader,
        bpb: &ExfatBpb,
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

            if self.contiguous_mode {
                let next = cur.checked_add(1).filter(|&c| bpb.is_valid_cluster(c));
                if next.is_none() {
                    self.truncated = true;
                }
                self.next_cluster = next;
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

            if next_val == EXFAT_FAT_FREE {
                // Multi-cluster FAT chain was wiped on delete: honestly estimate contiguous tail.
                self.fragmentation_uncertain = true;
                self.contiguous_mode = true;
                let next = cur.checked_add(1).filter(|&c| bpb.is_valid_cluster(c));
                if next.is_none() {
                    self.truncated = true;
                }
                self.next_cluster = next;
            } else if next_val >= EXFAT_FAT_EOC_MIN
                || next_val == EXFAT_FAT_BAD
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

struct ExfatClusterInspection {
    overlap_ratio: Option<f32>,
    fragmentation_uncertain: bool,
    truncated_valid_data: bool,
    mapped_clusters: u64,
    sample_clusters: [Option<u32>; 3],
}

#[allow(clippy::too_many_arguments)]
fn inspect_exfat_file_clusters(
    fat: &mut ExfatFatCache,
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
    bitmap: Option<&ExfatBitmapView>,
    first_cluster: u32,
    data_length: u64,
    valid_data_length: u64,
    no_fat_chain: bool,
) -> Result<ExfatClusterInspection, ReadFault> {
    if data_length == 0 {
        return Ok(ExfatClusterInspection {
            overlap_ratio: None,
            fragmentation_uncertain: false,
            truncated_valid_data: false,
            mapped_clusters: 0,
            sample_clusters: [None; 3],
        });
    }

    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let needed_total = data_length.div_ceil(bpc_u64);
    let valid_clamped = valid_data_length.min(data_length);
    let needed_valid = if valid_clamped == 0 {
        0
    } else {
        valid_clamped.div_ceil(bpc_u64)
    };

    if !bpb.is_valid_cluster(first_cluster) {
        return Ok(ExfatClusterInspection {
            overlap_ratio: None,
            fragmentation_uncertain: false,
            truncated_valid_data: needed_valid > 0,
            mapped_clusters: 0,
            sample_clusters: [None; 3],
        });
    }

    // O(1) RAM fast path for contiguous / single-cluster files.
    if no_fat_chain || needed_total <= 1 {
        let max_valid_cluster = bpb.cluster_count.saturating_add(1);
        let avail_u64 = u64::from(max_valid_cluster.saturating_sub(first_cluster)).saturating_add(1);
        let mapped = needed_total.min(avail_u64);
        let overlap_ratio = bitmap.and_then(|bm| bm.overlap_ratio_contiguous(first_cluster, mapped));
        let sample_clusters = if mapped > 0 {
            let first = first_cluster;
            let mid = first_cluster.saturating_add((mapped / 2) as u32);
            let last = first_cluster.saturating_add((mapped - 1) as u32);
            [Some(first), Some(mid), Some(last)]
        } else {
            [None; 3]
        };
        return Ok(ExfatClusterInspection {
            overlap_ratio,
            fragmentation_uncertain: false,
            truncated_valid_data: mapped < needed_valid,
            mapped_clusters: mapped,
            sample_clusters,
        });
    }

    // Streaming batched path for multi-cluster FAT chains.
    let mut walker = ExfatFileClusterWalker::new(bpb, first_cluster, needed_total, false);
    let mut batch = Vec::with_capacity(FILE_FAT_CHAIN_BATCH_CLUSTERS);
    let mut bm_total = 0u64;
    let mut bm_occupied = 0u64;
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
            if let Some(bm) = bitmap {
                if c >= super::bpb::EXFAT_MIN_CLUSTER
                    && c - super::bpb::EXFAT_MIN_CLUSTER < bpb.cluster_count
                {
                    bm_total = bm_total.saturating_add(1);
                    if bm.is_cluster_allocated(c) {
                        bm_occupied = bm_occupied.saturating_add(1);
                    }
                }
            }
            seen = seen.saturating_add(1);
        }
    }

    let overlap_ratio = if bm_total > 0 {
        Some((bm_occupied as f64 / bm_total as f64) as f32)
    } else {
        None
    };

    Ok(ExfatClusterInspection {
        overlap_ratio,
        fragmentation_uncertain: walker.fragmentation_uncertain,
        truncated_valid_data: walker.truncated && seen < needed_valid,
        mapped_clusters: seen,
        sample_clusters: [first_sample, mid_sample.or(last_sample), last_sample],
    })
}

fn read_small_file_bytes(
    fat: &mut ExfatFatCache,
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
    set: &ParsedExfatEntrySet,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    if set.data_length == 0 || set.data_length > max_bytes || !bpb.is_valid_cluster(set.first_cluster)
    {
        return None;
    }
    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let max_clusters = set.data_length.div_ceil(bpc_u64);
    let mut walker = ExfatFileClusterWalker::new(bpb, set.first_cluster, max_clusters, set.no_fat_chain);
    let mut batch = Vec::new();
    walker
        .next_batch(fat, reader, bpb, max_clusters.min(256) as usize, &mut batch)
        .ok()?;
    let valid_len = usize::try_from(set.valid_data_length.min(set.data_length)).ok()?;
    let total_len = usize::try_from(set.data_length).ok()?;
    let mut out = vec![0u8; total_len];
    let mut written = 0usize;
    let bpc = bpb.bytes_per_cluster as usize;
    for c in batch {
        if written >= valid_len {
            break;
        }
        let off = bpb.cluster_to_byte_offset(c)?;
        let take = (valid_len - written).min(bpc);
        read_exact_unaligned(reader, off, &mut out[written..written + take]).ok()?;
        written += take;
    }
    Some(out)
}

fn probe_exfat_sample_clusters_trim(
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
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

fn join_win_path(prefix: &str, name: &str) -> String {
    let trimmed = prefix.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        format!(r"\{name}")
    } else {
        format!(r"{trimmed}\{name}")
    }
}

/// Scans an exFAT volume read-only into a compact [`ExfatScanSession`].
///
/// Ephemeral `ExfatBitmapView` is explicitly dropped before constructing the returned session.
pub fn scan_exfat_volume(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
) -> Result<ExfatScanSession, ScanError> {
    scan_exfat_volume_with_progress(reader, opts, cancel_flag, |_| {})
}

/// Scans an exFAT volume read-only with cooperative cancellation and ~180ms throttled progress.
pub fn scan_exfat_volume_with_progress<F: FnMut(NtfsScanProgressUpdate)>(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<ExfatScanSession, ScanError> {
    let boot_len = usize::try_from(reader.sector_size().max(512)).unwrap_or(512);
    let mut boot = vec![0u8; boot_len];
    read_exact_unaligned(reader, 0, &mut boot).map_err(|err| match err {
        ReadFault::Disconnected { message } => ScanError::Disconnected(message),
        other => ScanError::Mft(crate::recovery::ntfs::mft::MftParseError::ReadFailed(other)),
    })?;
    let bpb = ExfatBpb::parse(&boot)
        .map_err(|e| ScanError::Mft(crate::recovery::ntfs::mft::MftParseError::InvalidDataRun(
            match e {
                super::bpb::ExfatBpbError::InvalidSignature => "未检测到 exFAT OEM 标识",
                _ => "exFAT VBR 引导参数非法",
            },
        )))?;

    let mut stats = NtfsScanStats::default();
    let (bitmap, too_large) = load_exfat_bitmap(reader, &bpb);
    stats.bitmap_used = bitmap.is_some();
    stats.bitmap_skipped_too_large = too_large;

    let mut fat = ExfatFatCache::new();
    // Strictly two-phase traversal prevents deleted directories whose freed clusters were
    // reused by live directories (e.g. `$RECYCLE.BIN`) from hijacking active files.
    let mut live_dir_clusters: HashSet<u32> = HashSet::new();
    let mut visited_deleted_dir_clusters: HashSet<u32> = HashSet::new();
    let mut live_queue: VecDeque<DirQueueItem> = VecDeque::new();
    let mut pending_deleted_dirs: VecDeque<DirQueueItem> = VecDeque::new();
    live_queue.push_back(DirQueueItem {
        first_cluster: bpb.first_cluster_of_root_dir,
        data_length: 0,
        no_fat_chain: false,
        path_prefix: String::new(),
        depth: 0,
        recycle_override_prefix: None,
    });

    let mut locators: HashMap<u64, ExfatEntryLocator> = HashMap::new();
    let mut entries: Vec<DeletedFileEntry> = Vec::new();
    let mut dir_clusters_scanned = 0usize;
    let mut consecutive_errors = 0u32;
    let mut trim_probes_remaining = opts.trim_sample_budget;
    let scan_start = Instant::now();
    let mut last_emit_ms = 0u64;
    let bpc = bpb.bytes_per_cluster as usize;
    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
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
            // Phase 2 guard: if a deleted directory's first cluster is now owned by a live
            // directory, skip immediately (do NOT follow its reused FAT chain either).
            if is_deleted_phase && live_dir_clusters.contains(&dir.first_cluster) {
                continue;
            }

            let dir_budget = MAX_DIR_CLUSTERS_BUDGET.saturating_sub(dir_clusters_scanned);
            let mut dir_clusters = if dir.no_fat_chain && dir.data_length > 0 {
                let need = usize::try_from(dir.data_length.div_ceil(bpc_u64))
                    .unwrap_or(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK)
                    .clamp(1, dir_budget.min(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK));
                (0..need)
                    .filter_map(|i| u32::try_from(i).ok().and_then(|d| dir.first_cluster.checked_add(d)))
                    .filter(|&c| bpb.is_valid_cluster(c))
                    .collect::<Vec<u32>>()
            } else {
                let max_c = if is_deleted_phase && dir.data_length > 0 {
                    usize::try_from(dir.data_length.div_ceil(bpc_u64))
                        .unwrap_or(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK)
                        .clamp(1, dir_budget.min(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK))
                } else {
                    dir_budget.min(4096)
                };
                match fat.follow_chain(reader, &bpb, dir.first_cluster, max_c) {
                    Ok((chain, FatChainStatus::Complete)) => chain,
                    Ok((mut chain, _)) if is_deleted_phase => {
                        if !chain.contains(&dir.first_cluster) {
                            chain.insert(0, dir.first_cluster);
                        }
                        if dir.data_length > 0 {
                            let target = usize::try_from(dir.data_length.div_ceil(bpc_u64))
                                .unwrap_or(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK)
                                .clamp(1, max_c);
                            let mut next_c = chain
                                .last()
                                .copied()
                                .unwrap_or(dir.first_cluster)
                                .saturating_add(1);
                            while chain.len() < target && bpb.is_valid_cluster(next_c) {
                                if !chain.contains(&next_c) {
                                    chain.push(next_c);
                                }
                                next_c = next_c.saturating_add(1);
                            }
                        }
                        chain
                    }
                    Ok((chain, _)) => chain,
                    Err(ReadFault::Disconnected { message }) => {
                        drop(bitmap);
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
                            drop(bitmap);
                            return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                        }
                        if !is_deleted_phase {
                            continue;
                        }
                        // Fallback for deleted directories when a FAT sector read fails:
                        // still attempt the first cluster (and contiguous tail up to data_length).
                        let target = if dir.data_length > 0 {
                            usize::try_from(dir.data_length.div_ceil(bpc_u64))
                                .unwrap_or(MAX_DELETED_DIR_CONTIGUOUS_FALLBACK)
                                .clamp(1, max_c)
                        } else {
                            1
                        };
                        (0..target)
                            .filter_map(|i| {
                                u32::try_from(i)
                                    .ok()
                                    .and_then(|d| dir.first_cluster.checked_add(d))
                            })
                            .filter(|&c| bpb.is_valid_cluster(c))
                            .collect::<Vec<u32>>()
                    }
                }
            };
            if is_deleted_phase && dir_clusters.is_empty() {
                dir_clusters.push(dir.first_cluster);
            }

            let mut acc = EntrySetAccumulator::new();
            let mut dir_sets: Vec<ParsedExfatEntrySet> = Vec::new();

            for cluster in dir_clusters {
                if cancel_flag.load(Ordering::SeqCst) {
                    stats.cancelled = true;
                    break;
                }
                if dir_clusters_scanned >= MAX_DIR_CLUSTERS_BUDGET {
                    break;
                }
                if is_deleted_phase {
                    // Never read or parse any cluster already occupied by an active directory.
                    if live_dir_clusters.contains(&cluster)
                        || !visited_deleted_dir_clusters.insert(cluster)
                    {
                        acc.reset();
                        continue;
                    }
                } else if !live_dir_clusters.insert(cluster) {
                    acc.reset();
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
                        drop(bitmap);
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
                            drop(bitmap);
                            return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                        }
                        acc.reset();
                        continue;
                    }
                }

                for (slot_idx, slot) in cluster_buf
                    .as_chunks::<EXFAT_DIR_ENTRY_SIZE>()
                    .0
                    .iter()
                    .enumerate()
                {
                    if slot[0] == EXFAT_ENTRY_END_OF_DIR {
                        acc.reset();
                        continue;
                    }
                    let disk_off = off.saturating_add((slot_idx * EXFAT_DIR_ENTRY_SIZE) as u64);
                    if let Some(parsed) = acc.feed(slot, disk_off) {
                        dir_sets.push(parsed);
                    }
                }
            }

            if stats.cancelled {
                break;
            }

            // Pre-pass: collect valid `$I` records inside `$RECYCLE.BIN` directories.
            let in_recycle = dir.recycle_override_prefix.is_some() || is_under_recycle_bin(&dir.path_prefix);
            let mut recycle_index_map: HashMap<String, RecycleBinMeta> = HashMap::new();
            let mut valid_dollar_i_offsets: HashSet<u64> = HashSet::new();
            if in_recycle {
                for set in &dir_sets {
                    if set.is_directory() {
                        continue;
                    }
                    if let Some((RecycleEntryKind::Index, key)) = classify_recycle_name(&set.name) {
                        if let Some(bytes) =
                            read_small_file_bytes(&mut fat, reader, &bpb, set, MAX_RECYCLE_DOLLAR_I_BYTES)
                        {
                            if let Some(meta) = parse_dollar_i(&bytes) {
                                recycle_index_map.insert(key, meta);
                                valid_dollar_i_offsets.insert(set.entry_disk_offset);
                            }
                        }
                    }
                }
            }

            let effective_dir_prefix = dir
                .recycle_override_prefix
                .as_deref()
                .unwrap_or(&dir.path_prefix);

            for set in dir_sets {
                if set.name == "." || set.name == ".." {
                    continue;
                }

                if set.is_directory() {
                    let child_in_deleted = is_deleted_phase || set.was_deleted_entry;
                    let mut child_override = None;
                    if in_recycle {
                        if let Some((RecycleEntryKind::Payload, key)) = classify_recycle_name(&set.name) {
                            if let Some(meta) = recycle_index_map.get(&key) {
                                child_override = Some(meta.original_path.clone());
                                stats.recycle_restored_dirs =
                                    stats.recycle_restored_dirs.saturating_add(1);
                            }
                        }
                    }
                    let child_prefix = join_win_path(effective_dir_prefix, &set.name);
                    if dir.depth < MAX_DIR_DEPTH && bpb.is_valid_cluster(set.first_cluster) {
                        let item = DirQueueItem {
                            first_cluster: set.first_cluster,
                            data_length: set.data_length,
                            no_fat_chain: set.no_fat_chain,
                            path_prefix: child_prefix,
                            depth: dir.depth + 1,
                            recycle_override_prefix: child_override,
                        };
                        if child_in_deleted {
                            // Defer deleted directories until Phase 2 (after all live dir clusters are known).
                            if !is_deleted_phase || !live_dir_clusters.contains(&item.first_cluster) {
                                pending_deleted_dirs.push_back(item);
                            }
                        } else {
                            live_queue.push_back(item);
                        }
                    }
                    continue;
                }

                // Inside a deleted subtree (Phase 2), collect BOTH 0x05 AND 0x85 "fake in-use" child files.
                if !is_deleted_phase && !set.was_deleted_entry {
                    continue;
                }

                let frn = set.entry_disk_offset / (EXFAT_DIR_ENTRY_SIZE as u64);
                if locators.contains_key(&frn) {
                    continue;
                }

                let mut display_name = set.name.clone();
                let mut full_path = join_win_path(effective_dir_prefix, &set.name);
                let mut from_recycle_bin = dir.recycle_override_prefix.is_some();
                let is_recycle_metadata = valid_dollar_i_offsets.contains(&set.entry_disk_offset);

                if in_recycle {
                    if let Some((RecycleEntryKind::Payload, key)) = classify_recycle_name(&set.name) {
                        if let Some(meta) = recycle_index_map.get(&key) {
                            let (orig_full, orig_name) = split_win_original_path(&meta.original_path);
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

                let mut fragmentation_uncertain = false;
                let mut sample_clusters = [None; 3];
                let mut has_mapped_clusters = false;
                let (overlap_ratio, mut health) = if set.data_length == 0 {
                    (None, FileHealth::Good)
                } else {
                    match inspect_exfat_file_clusters(
                        &mut fat,
                        reader,
                        &bpb,
                        bitmap.as_ref(),
                        set.first_cluster,
                        set.data_length,
                        set.valid_data_length,
                        set.no_fat_chain,
                    ) {
                        Ok(insp) => {
                            fragmentation_uncertain = insp.fragmentation_uncertain;
                            sample_clusters = insp.sample_clusters;
                            has_mapped_clusters = insp.mapped_clusters > 0;
                            let h = if set.valid_data_length.min(set.data_length) > 0
                                && insp.mapped_clusters == 0
                            {
                                FileHealth::Overwritten
                            } else {
                                let mut grade = match insp.overlap_ratio {
                                    Some(r) if r <= 0.0 => FileHealth::Good,
                                    Some(r) if r < 0.8 => FileHealth::Partial,
                                    Some(_) => FileHealth::Overwritten,
                                    None => FileHealth::Good,
                                };
                                // Honest cap: never report Good when multi-cluster FAT chain was
                                // wiped or valid data clusters are truncated/missing.
                                if (fragmentation_uncertain || insp.truncated_valid_data)
                                    && grade == FileHealth::Good
                                {
                                    grade = FileHealth::Partial;
                                }
                                grade
                            };
                            (insp.overlap_ratio, h)
                        }
                        Err(ReadFault::Disconnected { message }) => {
                            drop(bitmap);
                            return Err(ScanError::Disconnected(message));
                        }
                        Err(ReadFault::Cancelled) => {
                            stats.cancelled = true;
                            break;
                        }
                        Err(_) => {
                            fragmentation_uncertain = !set.no_fat_chain && set.data_length > bpc_u64;
                            (None, FileHealth::Partial)
                        }
                    }
                };

                if opts.probe_ssd_trim
                    && trim_probes_remaining > 0
                    && set.data_length > 0
                    && has_mapped_clusters
                {
                    trim_probes_remaining -= 1;
                    if probe_exfat_sample_clusters_trim(reader, &bpb, sample_clusters, set.data_length)
                    {
                        health = FileHealth::SuspectedTrimmed;
                    }
                }

                locators.insert(
                    frn,
                    ExfatEntryLocator {
                        entry_disk_offset: set.entry_disk_offset,
                        stream_ext_disk_offset: set.stream_ext_disk_offset,
                        set_checksum: set.set_checksum,
                        first_cluster: set.first_cluster,
                        data_length: set.data_length,
                        valid_data_length: set.valid_data_length,
                        no_fat_chain: set.no_fat_chain,
                        was_deleted_entry: set.was_deleted_entry,
                    },
                );
                entries.push(DeletedFileEntry {
                    frn,
                    sequence_number: set.set_checksum,
                    file_size: set.data_length,
                    extension: extract_extension(&display_name),
                    name: display_name,
                    full_path,
                    created_ms: set.created_ms,
                    modified_ms: set.modified_ms,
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

    // Explicitly drop ephemeral Allocation Bitmap BEFORE returning session.
    drop(bitmap);

    stats.total_mft_records = dir_clusters_scanned as u64;
    stats.deleted_files = entries.len();
    on_progress(NtfsScanProgressUpdate {
        total_records: stats.total_mft_records,
        scanned_records: stats.scanned_records,
        deleted_files: stats.deleted_files,
        skipped_bad_chunks: stats.skipped_bad_chunks,
    });

    Ok(ExfatScanSession {
        bpb,
        locators,
        entries,
        stats,
        query_cache: RecoveryQueryCache::default(),
    })
}

fn verify_exfat_slot_not_reused(
    reader: &mut dyn VolumeReader,
    entry_frn: u64,
    loc: &ExfatEntryLocator,
) -> Result<(), ExtractError> {
    let mut primary = [0u8; EXFAT_DIR_ENTRY_SIZE];
    read_exact_unaligned(reader, loc.entry_disk_offset, &mut primary).map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    let mut stream = [0u8; EXFAT_DIR_ENTRY_SIZE];
    read_exact_unaligned(reader, loc.stream_ext_disk_offset, &mut stream).map_err(|err| {
        match err {
            ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
            ReadFault::Cancelled => ExtractError::Cancelled,
            other => ExtractError::Io(other.to_string()),
        }
    })?;

    let expected_primary = if loc.was_deleted_entry {
        EXFAT_ENTRY_FILE_DELETED
    } else {
        EXFAT_ENTRY_FILE_ACTIVE
    };
    let stream_ok = if loc.was_deleted_entry {
        (stream[0] & 0x7F) == EXFAT_ENTRY_STREAM_DELETED
    } else {
        stream[0] == EXFAT_ENTRY_STREAM_ACTIVE
    };
    let actual_checksum = read_u16_le(&primary, 2);
    let actual_attrs = read_u16_le(&primary, 4);
    let actual_first_cluster = read_u32_le(&stream, 20);
    let actual_data_length = read_u64_le(&stream, 24);
    let now_in_use = primary[0] == EXFAT_ENTRY_FILE_ACTIVE;

    if primary[0] != expected_primary
        || actual_checksum != loc.set_checksum
        || (actual_attrs & EXFAT_ATTR_DIRECTORY) != 0
        || !stream_ok
        || actual_first_cluster != loc.first_cluster
        || actual_data_length != loc.data_length
    {
        return Err(ExtractError::RecordReused {
            frn: entry_frn,
            expected_seq: loc.set_checksum,
            actual_seq: actual_checksum,
            now_in_use,
        });
    }
    Ok(())
}

/// Streams an exFAT file to `writer` with anti-reuse slot validation, `max_bytes` preview
/// truncation, `valid_data_length` tail zero-fill, cancel support, and sector-level fallback.
pub fn extract_exfat_file_to_writer_with_options<W: Write, F: FnMut(u64)>(
    session: &ExfatScanSession,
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
        return Err(ExtractError::Parse("未找到 exFAT 目录项定位元数据".to_string()));
    };

    verify_exfat_slot_not_reused(reader, entry.frn, loc)?;

    let target_size = match max_bytes {
        Some(cap) => loc.data_length.min(cap),
        None => loc.data_length,
    };
    let valid_len = loc.valid_data_length.min(target_size);

    let mut bytes_written = 0u64;
    let mut bad_bytes = 0u64;

    if valid_len > 0 && session.bpb.is_valid_cluster(loc.first_cluster) {
        let mut fat = ExfatFatCache::new();
        let bpc_u64 = u64::from(session.bpb.bytes_per_cluster);
        let needed_valid_clusters = valid_len.div_ceil(bpc_u64);
        let mut walker = ExfatFileClusterWalker::new(
            &session.bpb,
            loc.first_cluster,
            needed_valid_clusters,
            loc.no_fat_chain,
        );
        let mut batch = Vec::with_capacity(FILE_FAT_CHAIN_BATCH_CLUSTERS);

        let sector = reader.sector_size().max(512);
        let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
        let sector_usize = usize::try_from(sector).unwrap_or(512);
        let chunk_cap = STREAM_CHUNK_MAX_BYTES - (STREAM_CHUNK_MAX_BYTES % sector_usize);
        let mut staging = AlignedBuffer::new(chunk_cap.max(sector_usize), align)
            .map_err(ExtractError::Io)?;

        'stream: while bytes_written < valid_len {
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
            while idx < batch.len() && bytes_written < valid_len {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(ExtractError::Cancelled);
                }
                let start_cluster = batch[idx];
                let Some(start_off) = session.bpb.cluster_to_byte_offset(start_cluster) else {
                    break 'stream;
                };
                // Coalesce adjacent contiguous clusters inside the batch up to chunk_cap.
                let mut run_clusters = 1u64;
                while idx + (run_clusters as usize) < batch.len()
                    && batch[idx + (run_clusters as usize)] == start_cluster.saturating_add(run_clusters as u32)
                    && (run_clusters.saturating_add(1)).saturating_mul(bpc_u64) <= chunk_cap as u64
                {
                    run_clusters += 1;
                }
                let run_take = (valid_len - bytes_written).min(run_clusters.saturating_mul(bpc_u64));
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

    // Any shortfall inside [0..valid_data_length] is real missing data (broken FAT chain,
    // invalid first_cluster, loop, or OOB cluster) and MUST be counted in bad_bytes.
    if bytes_written < valid_len {
        let missing_valid = valid_len - bytes_written;
        bytes_written += write_zeros(writer, missing_valid)?;
        bad_bytes = bad_bytes.saturating_add(missing_valid);
        on_bytes_written(bytes_written);
    }

    // Strictly zero-fill [valid_data_length..target_size] per exFAT spec (not bad data).
    if bytes_written < target_size {
        bytes_written += write_zeros(writer, target_size - bytes_written)?;
        on_bytes_written(bytes_written);
    }

    Ok(ExtractReport {
        bytes_written,
        bad_bytes,
        fixup_degraded: false,
    })
}

/// On-demand 3-point TRIM/all-zero probe for an exFAT entry, enforcing anti-reuse validation.
pub fn probe_exfat_entry_trim_on_demand(
    session: &ExfatScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
) -> Result<Option<bool>, ExtractError> {
    let Some(loc) = session.locators.get(&entry.frn) else {
        return Err(ExtractError::Parse("未找到 exFAT 目录项定位元数据".to_string()));
    };
    verify_exfat_slot_not_reused(reader, entry.frn, loc)?;
    if loc.data_length == 0 || !session.bpb.is_valid_cluster(loc.first_cluster) {
        return Ok(None);
    }
    let mut fat = ExfatFatCache::new();
    let insp = inspect_exfat_file_clusters(
        &mut fat,
        reader,
        &session.bpb,
        None,
        loc.first_cluster,
        loc.data_length,
        loc.valid_data_length,
        loc.no_fat_chain,
    )
    .map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    Ok(Some(probe_exfat_sample_clusters_trim(
        reader,
        &session.bpb,
        insp.sample_clusters,
        loc.data_length,
    )))
}
