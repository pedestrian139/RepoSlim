//! Pure cross-platform file-signature carving (Deep Scan) scanner with automatic
//! NTFS / exFAT / FAT32 free-space filtering (RAW fallback), 4 MiB chunked reads,
//! anti-nested-carving cursor advance, 100k entry cap, anti-reuse header verification,
//! and sector-fallback streaming extraction.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::signatures::{probe_signature_at, CarveWindowReader};
use crate::recovery::exfat::bitmap::{load_exfat_bitmap, ExfatBitmapView};
use crate::recovery::exfat::bpb::{ExfatBpb, EXFAT_OEM_ID};
use crate::recovery::fat32::bpb::Fat32Bpb;
use crate::recovery::fat32::scanner::{Fat32FatCache, FAT32_FAT_FREE};
use crate::recovery::ntfs::bpb::{NtfsBpb, NTFS_OEM_ID};
use crate::recovery::ntfs::mft::MftTable;
use crate::recovery::ntfs::scanner::{
    load_volume_bitmap_from_mft, query_entries_with_cache, write_phys_chunk_with_fallback,
    write_zeros, DataEncoding, DeletedFileEntry, ExtractError, ExtractReport, FileHealth,
    NtfsScanOptions, NtfsScanProgressUpdate, NtfsScanStats, RecoveryPage, RecoveryQuery,
    RecoveryQueryCache, ScanError, VolumeBitmapView, RECOVERY_PROGRESS_THROTTLE_MS,
};
use crate::recovery::reader::{read_exact_unaligned, AlignedBuffer, ReadFault, VolumeReader};

pub const CARVE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CARVED_ENTRIES: usize = 100_000;
const STREAM_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const TRIM_SAMPLE_BYTES: usize = 4096;
const CANCEL_CHECK_EVERY_SECTORS: u64 = 64;

/// Configuration for signature carving (Deep Scan).
#[derive(Debug, Clone)]
pub struct CarvingScanOptions {
    pub base: NtfsScanOptions,
    pub max_entries: usize,
}

impl Default for CarvingScanOptions {
    fn default() -> Self {
        Self {
            base: NtfsScanOptions::default(),
            max_entries: MAX_CARVED_ENTRIES,
        }
    }
}

/// Compact per-entry locator retained in [`CarvingScanSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedFileLocator {
    pub byte_offset: u64,
    pub byte_len: u64,
    pub header_sig: [u8; 16],
    pub header_sig_len: u8,
    pub truncated: bool,
}

/// Completed carving scan session. Holds NO volume allocation bitmap buffer.
#[derive(Debug, Clone)]
pub struct CarvingScanSession {
    pub source_fs_hint: &'static str,
    pub truncated_by_cap: bool,
    pub locators: HashMap<u64, CarvedFileLocator>,
    pub entries: Vec<DeletedFileEntry>,
    pub stats: NtfsScanStats,
    pub query_cache: RecoveryQueryCache,
}

impl CarvingScanSession {
    pub fn query_entries(&self, query: &RecoveryQuery) -> RecoveryPage {
        query_entries_with_cache(&self.entries, &self.query_cache, query)
    }

    pub fn clone_minimal_for_frns(&self, frns: &[u64]) -> Self {
        let set: HashSet<u64> = frns.iter().copied().collect();
        let entries: Vec<DeletedFileEntry> = self
            .entries
            .iter()
            .filter(|e| set.contains(&e.frn))
            .cloned()
            .collect();
        let locators: HashMap<u64, CarvedFileLocator> = set
            .into_iter()
            .filter_map(|frn| self.locators.get(&frn).map(|loc| (frn, loc.clone())))
            .collect();
        Self {
            source_fs_hint: self.source_fs_hint,
            truncated_by_cap: self.truncated_by_cap,
            locators,
            entries,
            stats: NtfsScanStats::default(),
            query_cache: RecoveryQueryCache::default(),
        }
    }
}

/// Ephemeral free-space filter masking live allocated clusters on NTFS / exFAT / FAT32.
enum FreeSpaceFilter<'a> {
    None,
    Ntfs {
        bpc: u64,
        total_clusters: u64,
        external: Option<&'a VolumeBitmapView>,
        owned: Option<VolumeBitmapView>,
    },
    Exfat {
        heap_byte_off: u64,
        bpc: u64,
        cluster_count: u32,
        bitmap: ExfatBitmapView,
    },
    Fat32 {
        bpb: Fat32Bpb,
        data_base: u64,
        bpc: u64,
        fat: Fat32FatCache,
        last_cluster: u32,
        last_allocated: bool,
    },
}

impl<'a> FreeSpaceFilter<'a> {
    fn load(
        reader: &mut dyn VolumeReader,
        external_ntfs_bitmap: Option<&'a VolumeBitmapView>,
    ) -> (Self, &'static str, bool, bool) {
        let boot_len = usize::try_from(reader.sector_size().max(512)).unwrap_or(512);
        let mut boot = vec![0u8; boot_len];
        if read_exact_unaligned(reader, 0, &mut boot).is_err() {
            return (Self::None, "RAW", false, false);
        }

        let oem = &boot[3..11];
        if oem == NTFS_OEM_ID {
            if let Ok(bpb) = NtfsBpb::parse(&boot) {
                if external_ntfs_bitmap.is_some() {
                    return (
                        Self::Ntfs {
                            bpc: u64::from(bpb.bytes_per_cluster),
                            total_clusters: bpb.total_clusters,
                            external: external_ntfs_bitmap,
                            owned: None,
                        },
                        "NTFS",
                        true,
                        false,
                    );
                }
                if let Ok(mft) = MftTable::load(reader, &bpb) {
                    let (bm, too_large) = load_volume_bitmap_from_mft(&mft, reader, &bpb);
                    if let Some(owned) = bm {
                        return (
                            Self::Ntfs {
                                bpc: u64::from(bpb.bytes_per_cluster),
                                total_clusters: bpb.total_clusters,
                                external: None,
                                owned: Some(owned),
                            },
                            "NTFS",
                            true,
                            too_large,
                        );
                    }
                    return (Self::None, "NTFS", false, too_large);
                }
            }
            return (Self::None, "NTFS", false, false);
        }

        if oem == EXFAT_OEM_ID {
            if let Ok(bpb) = ExfatBpb::parse(&boot) {
                let (bm, too_large) = load_exfat_bitmap(reader, &bpb);
                if let Some(bitmap) = bm {
                    let heap_byte_off = u64::from(bpb.cluster_heap_offset_sectors)
                        .saturating_mul(u64::from(bpb.bytes_per_sector));
                    return (
                        Self::Exfat {
                            heap_byte_off,
                            bpc: u64::from(bpb.bytes_per_cluster),
                            cluster_count: bpb.cluster_count,
                            bitmap,
                        },
                        "exFAT",
                        true,
                        too_large,
                    );
                }
                return (Self::None, "exFAT", false, too_large);
            }
            return (Self::None, "exFAT", false, false);
        }

        if let Ok(bpb) = Fat32Bpb::parse(&boot) {
            let data_base = bpb
                .first_data_sector
                .saturating_mul(u64::from(bpb.bytes_per_sector));
            let bpc = u64::from(bpb.bytes_per_cluster);
            return (
                Self::Fat32 {
                    bpb,
                    data_base,
                    bpc,
                    fat: Fat32FatCache::new(),
                    last_cluster: u32::MAX,
                    last_allocated: false,
                },
                "FAT32",
                true,
                false,
            );
        }

        (Self::None, "RAW", false, false)
    }

    /// Returns `Some(skip_until_byte_offset)` if `abs_off` lies inside an allocated cluster
    /// or metadata region preceding the cluster heap.
    fn allocated_skip_end(
        &mut self,
        reader: &mut dyn VolumeReader,
        abs_off: u64,
    ) -> Result<Option<u64>, ReadFault> {
        match self {
            Self::None => Ok(None),
            Self::Ntfs {
                bpc,
                total_clusters,
                external,
                owned,
            } => {
                if *bpc == 0 {
                    return Ok(None);
                }
                let lcn = abs_off / *bpc;
                if lcn >= *total_clusters {
                    return Ok(None);
                }
                let bm = (*external).or(owned.as_ref());
                if let Some(bm) = bm {
                    if bm.is_cluster_allocated(lcn) {
                        return Ok(Some((lcn.saturating_add(1)).saturating_mul(*bpc)));
                    }
                }
                Ok(None)
            }
            Self::Exfat {
                heap_byte_off,
                bpc,
                cluster_count,
                bitmap,
            } => {
                if *bpc == 0 {
                    return Ok(None);
                }
                if abs_off < *heap_byte_off {
                    return Ok(Some(*heap_byte_off));
                }
                let rel_cluster = (abs_off - *heap_byte_off) / *bpc;
                if rel_cluster >= u64::from(*cluster_count) {
                    return Ok(None);
                }
                let cluster = 2u32.saturating_add(rel_cluster as u32);
                if bitmap.is_cluster_allocated(cluster) {
                    let end = heap_byte_off
                        .saturating_add((rel_cluster.saturating_add(1)).saturating_mul(*bpc));
                    return Ok(Some(end));
                }
                Ok(None)
            }
            Self::Fat32 {
                bpb,
                data_base,
                bpc,
                fat,
                last_cluster,
                last_allocated,
            } => {
                if *bpc == 0 {
                    return Ok(None);
                }
                if abs_off < *data_base {
                    return Ok(Some(*data_base));
                }
                let rel_cluster = (abs_off - *data_base) / *bpc;
                if rel_cluster >= u64::from(bpb.count_of_clusters) {
                    return Ok(None);
                }
                let cluster = 2u32.saturating_add(rel_cluster as u32);
                let allocated = if *last_cluster == cluster {
                    *last_allocated
                } else {
                    let entry = match fat.read_entry(reader, bpb, cluster) {
                        Ok(v) => v,
                        Err(ReadFault::Disconnected { message }) => {
                            return Err(ReadFault::Disconnected { message });
                        }
                        Err(ReadFault::Cancelled) => return Err(ReadFault::Cancelled),
                        Err(_) => FAT32_FAT_FREE,
                    };
                    let is_alloc = entry != FAT32_FAT_FREE;
                    *last_cluster = cluster;
                    *last_allocated = is_alloc;
                    is_alloc
                };
                if allocated {
                    let end = data_base
                        .saturating_add((rel_cluster.saturating_add(1)).saturating_mul(*bpc));
                    return Ok(Some(end));
                }
                Ok(None)
            }
        }
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

fn read_chunk_with_sector_fallback(
    reader: &mut dyn VolumeReader,
    offset: u64,
    out: &mut [u8],
    sector_size: usize,
) -> Result<u64, ReadFault> {
    if out.is_empty() {
        return Ok(0);
    }
    match reader.read_at(offset, out) {
        Ok(n) if n == out.len() => return Ok(0),
        Ok(_) => {}
        Err(ReadFault::Disconnected { message }) => {
            return Err(ReadFault::Disconnected { message });
        }
        Err(ReadFault::Cancelled) => return Err(ReadFault::Cancelled),
        Err(_) => {}
    }
    // Per-sector fallback so one bad sector zero-fills only that sector.
    let mut bad_sectors = 0u64;
    let mut rel = 0usize;
    while rel < out.len() {
        let step = (out.len() - rel).min(sector_size);
        let abs = offset.saturating_add(rel as u64);
        match reader.read_at(abs, &mut out[rel..rel + step]) {
            Ok(n) if n == step => {}
            Err(ReadFault::Disconnected { message }) => {
                return Err(ReadFault::Disconnected { message });
            }
            Err(ReadFault::Cancelled) => return Err(ReadFault::Cancelled),
            _ => {
                out[rel..rel + step].fill(0);
                bad_sectors = bad_sectors.saturating_add(1);
            }
        }
        rel += step;
    }
    Ok(bad_sectors)
}

/// Runs file-signature carving (Deep Scan) across free space (or entire RAW volume).
pub fn scan_carving_volume(
    reader: &mut dyn VolumeReader,
    opts: &CarvingScanOptions,
    cancel_flag: &AtomicBool,
) -> Result<CarvingScanSession, ScanError> {
    scan_carving_volume_with_progress(reader, opts, cancel_flag, |_| {})
}

/// Runs file-signature carving with cooperative cancellation and ~180ms throttled progress.
pub fn scan_carving_volume_with_progress<F: FnMut(NtfsScanProgressUpdate)>(
    reader: &mut dyn VolumeReader,
    opts: &CarvingScanOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<CarvingScanSession, ScanError> {
    let volume_size = reader.volume_size();
    let sector_size_u32 = reader.sector_size().clamp(512, 4096);
    let sector_step = u64::from(sector_size_u32);
    let sector_usize = sector_size_u32 as usize;
    let max_entries = opts.max_entries.min(MAX_CARVED_ENTRIES);

    let (mut filter, source_fs_hint, bitmap_used, bitmap_too_large) =
        FreeSpaceFilter::load(reader, opts.base.external_bitmap.as_ref());

    let mut stats = NtfsScanStats {
        total_mft_records: volume_size / sector_step,
        bitmap_used,
        bitmap_skipped_too_large: bitmap_too_large,
        ..Default::default()
    };

    let mut locators: HashMap<u64, CarvedFileLocator> = HashMap::new();
    let mut entries: Vec<DeletedFileEntry> = Vec::new();
    let mut truncated_by_cap = false;
    let mut next_frn = 1u64;

    let chunk_cap_u64 = (CARVE_CHUNK_BYTES as u64)
        .min(align_up(volume_size, sector_step))
        .max(sector_step);
    let chunk_cap = usize::try_from(chunk_cap_u64).unwrap_or(CARVE_CHUNK_BYTES);
    let align = usize::try_from(sector_size_u32.max(4096)).unwrap_or(4096);
    let mut chunk_buf = AlignedBuffer::new(chunk_cap, align)
        .map_err(|e| ScanError::Mft(crate::recovery::ntfs::mft::MftParseError::ReadFailed(
            ReadFault::MediaError {
                offset: 0,
                len: chunk_cap,
                message: e,
            },
        )))?;

    let scan_start = Instant::now();
    let mut last_emit_ms = 0u64;
    let mut cursor = 0u64;
    let mut sectors_since_cancel = 0u64;

    'outer: while cursor < volume_size {
        if cancel_flag.load(Ordering::SeqCst) {
            stats.cancelled = true;
            break;
        }
        if entries.len() >= max_entries {
            truncated_by_cap = true;
            break;
        }

        // Fast-skip contiguous allocated regions BEFORE issuing a 4 MiB read!
        let aligned_cursor = cursor - (cursor % sector_step);
        match filter.allocated_skip_end(reader, aligned_cursor) {
            Ok(Some(skip_end)) => {
                let next = align_up(skip_end, sector_step);
                if next > aligned_cursor {
                    stats.scanned_records =
                        stats.scanned_records.saturating_add((next - aligned_cursor) / sector_step);
                    cursor = next;
                } else {
                    cursor = aligned_cursor.saturating_add(sector_step);
                }
                let elapsed_ms =
                    u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed_ms.saturating_sub(last_emit_ms) >= RECOVERY_PROGRESS_THROTTLE_MS {
                    last_emit_ms = elapsed_ms;
                    on_progress(NtfsScanProgressUpdate {
                        total_records: stats.total_mft_records,
                        scanned_records: stats.scanned_records.min(stats.total_mft_records),
                        deleted_files: entries.len(),
                        skipped_bad_chunks: stats.skipped_bad_chunks,
                    });
                }
                continue;
            }
            Ok(None) => {}
            Err(ReadFault::Disconnected { message }) => {
                drop(filter);
                return Err(ScanError::Disconnected(message));
            }
            Err(ReadFault::Cancelled) => {
                stats.cancelled = true;
                break;
            }
            Err(_) => {}
        }

        let read_len_u64 = (volume_size.saturating_sub(aligned_cursor))
            .min(chunk_cap as u64);
        // Round down to whole sector boundary; tail bytes < sector_size cannot fit any signature.
        let read_len = (read_len_u64 - (read_len_u64 % sector_step)) as usize;
        if read_len == 0 {
            break;
        }

        let bad_sectors = match read_chunk_with_sector_fallback(
            reader,
            aligned_cursor,
            &mut chunk_buf.as_mut_slice()[..read_len],
            sector_usize,
        ) {
            Ok(n) => n,
            Err(ReadFault::Disconnected { message }) => {
                drop(filter);
                return Err(ScanError::Disconnected(message));
            }
            Err(ReadFault::Cancelled) => {
                stats.cancelled = true;
                break;
            }
            Err(_) => 0,
        };
        if bad_sectors > 0 {
            stats.skipped_bad_chunks = stats.skipped_bad_chunks.saturating_add(bad_sectors);
        }

        let chunk_end = aligned_cursor.saturating_add(read_len as u64);
        let mut pos = aligned_cursor;
        let chunk_slice = &chunk_buf.as_slice()[..read_len];

        while pos < chunk_end {
            sectors_since_cancel = sectors_since_cancel.saturating_add(1);
            if sectors_since_cancel >= CANCEL_CHECK_EVERY_SECTORS {
                sectors_since_cancel = 0;
                if cancel_flag.load(Ordering::SeqCst) {
                    stats.cancelled = true;
                    break 'outer;
                }
            }

            if entries.len() >= max_entries {
                truncated_by_cap = true;
                break 'outer;
            }

            // Re-check free-space filter inside the 4 MiB chunk.
            match filter.allocated_skip_end(reader, pos) {
                Ok(Some(skip_end)) => {
                    let next = align_up(skip_end, sector_step);
                    let advance_to = next.max(pos.saturating_add(sector_step));
                    stats.scanned_records = stats
                        .scanned_records
                        .saturating_add((advance_to.min(chunk_end) - pos) / sector_step);
                    pos = advance_to;
                    continue;
                }
                Ok(None) => {}
                Err(ReadFault::Disconnected { message }) => {
                    drop(filter);
                    return Err(ScanError::Disconnected(message));
                }
                Err(ReadFault::Cancelled) => {
                    stats.cancelled = true;
                    break 'outer;
                }
                Err(_) => {}
            }

            let mut win = CarveWindowReader::new(aligned_cursor, chunk_slice, volume_size, reader);
            let hit = match probe_signature_at(&mut win, pos, sector_step) {
                Ok(h) => h,
                Err(ReadFault::Disconnected { message }) => {
                    drop(filter);
                    return Err(ScanError::Disconnected(message));
                }
                Err(ReadFault::Cancelled) => {
                    stats.cancelled = true;
                    break 'outer;
                }
                Err(_) => None,
            };
            drop(win);

            if let Some(hit) = hit {
                let frn = next_frn;
                next_frn = next_frn.saturating_add(1);
                let ext = hit.format.extension();
                let name = format!("carved_{frn:06}.{ext}");
                let full_path = format!(r"\Carved\{}\{name}", hit.format.folder_name());
                let health = if hit.truncated {
                    FileHealth::Degraded
                } else {
                    FileHealth::Partial
                };

                locators.insert(
                    frn,
                    CarvedFileLocator {
                        byte_offset: pos,
                        byte_len: hit.byte_len,
                        header_sig: hit.header_sig,
                        header_sig_len: hit.header_sig_len,
                        truncated: hit.truncated,
                    },
                );
                entries.push(DeletedFileEntry {
                    frn,
                    sequence_number: 1,
                    file_size: hit.byte_len,
                    name,
                    full_path,
                    extension: ext.to_string(),
                    created_ms: None,
                    modified_ms: None,
                    is_resident: false,
                    is_sparse: false,
                    encoding: DataEncoding::Plain,
                    health,
                    overlap_ratio: None,
                    fixup_degraded: hit.truncated,
                    orphaned: true,
                    from_recycle_bin: false,
                    is_recycle_metadata: false,
                    is_system_meta: false,
                    fragmentation_uncertain: true,
                });

                // Anti-nested-carving: complete hits skip past aligned end; truncated hits step by 1 sector.
                let next_pos = if !hit.truncated {
                    align_up(pos.saturating_add(hit.byte_len), sector_step)
                        .max(pos.saturating_add(sector_step))
                } else {
                    pos.saturating_add(sector_step)
                };
                stats.scanned_records = stats
                    .scanned_records
                    .saturating_add((next_pos.min(chunk_end) - pos) / sector_step);
                pos = next_pos;
                continue;
            }

            stats.scanned_records = stats.scanned_records.saturating_add(1);
            pos = pos.saturating_add(sector_step);
        }

        cursor = pos;

        let elapsed_ms = u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms.saturating_sub(last_emit_ms) >= RECOVERY_PROGRESS_THROTTLE_MS {
            last_emit_ms = elapsed_ms;
            on_progress(NtfsScanProgressUpdate {
                total_records: stats.total_mft_records,
                scanned_records: stats.scanned_records.min(stats.total_mft_records),
                deleted_files: entries.len(),
                skipped_bad_chunks: stats.skipped_bad_chunks,
            });
        }
    }

    // Explicitly drop ephemeral free-space bitmap/FAT cache BEFORE returning session.
    drop(filter);

    stats.deleted_files = entries.len();
    stats.orphaned_files = entries.len();
    on_progress(NtfsScanProgressUpdate {
        total_records: stats.total_mft_records,
        scanned_records: stats.scanned_records.min(stats.total_mft_records),
        deleted_files: stats.deleted_files,
        skipped_bad_chunks: stats.skipped_bad_chunks,
    });

    Ok(CarvingScanSession {
        source_fs_hint,
        truncated_by_cap,
        locators,
        entries,
        stats,
        query_cache: RecoveryQueryCache::default(),
    })
}

fn verify_carved_header_not_reused(
    reader: &mut dyn VolumeReader,
    entry_frn: u64,
    loc: &CarvedFileLocator,
) -> Result<(), ExtractError> {
    let sig_len = usize::from(loc.header_sig_len).min(16);
    if sig_len == 0 {
        return Ok(());
    }
    let mut actual = [0u8; 16];
    read_exact_unaligned(reader, loc.byte_offset, &mut actual[..sig_len]).map_err(|err| {
        match err {
            ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
            ReadFault::Cancelled => ExtractError::Cancelled,
            other => ExtractError::Io(other.to_string()),
        }
    })?;
    if actual[..sig_len] != loc.header_sig[..sig_len] {
        return Err(ExtractError::RecordReused {
            frn: entry_frn,
            expected_seq: 1,
            actual_seq: 0,
            now_in_use: true,
        });
    }
    Ok(())
}

/// Streams a carved file from its raw volume offset to `writer` with anti-reuse header check,
/// cancel support, `max_bytes` preview truncation, and sector-level bad-sector fallback.
pub fn extract_carved_file_to_writer_with_options<W: Write, F: FnMut(u64)>(
    session: &CarvingScanSession,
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
        return Err(ExtractError::Parse("未找到签名雕刻定位元数据".to_string()));
    };

    verify_carved_header_not_reused(reader, entry.frn, loc)?;

    let target_size = match max_bytes {
        Some(cap) => loc.byte_len.min(cap),
        None => loc.byte_len,
    };

    let mut bytes_written = 0u64;
    let mut bad_bytes = 0u64;

    if target_size > 0 {
        let sector = reader.sector_size().max(512);
        let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
        let sector_usize = usize::try_from(sector).unwrap_or(512);
        let chunk_cap = STREAM_CHUNK_MAX_BYTES - (STREAM_CHUNK_MAX_BYTES % sector_usize);
        let mut staging =
            AlignedBuffer::new(chunk_cap.max(sector_usize), align).map_err(ExtractError::Io)?;

        while bytes_written < target_size {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(ExtractError::Cancelled);
            }
            let step = (target_size - bytes_written).min(chunk_cap as u64);
            let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
            let (w, bad) = write_phys_chunk_with_fallback(
                reader,
                loc.byte_offset.saturating_add(bytes_written),
                step_usize,
                &mut staging,
                writer,
            )?;
            bytes_written += w;
            bad_bytes += bad;
            on_bytes_written(bytes_written);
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
        fixup_degraded: loc.truncated,
    })
}

/// On-demand 3-point all-zero/TRIM probe for a carved entry, enforcing header anti-reuse check.
pub fn probe_carved_entry_trim_on_demand(
    session: &CarvingScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
) -> Result<Option<bool>, ExtractError> {
    let Some(loc) = session.locators.get(&entry.frn) else {
        return Err(ExtractError::Parse("未找到签名雕刻定位元数据".to_string()));
    };
    verify_carved_header_not_reused(reader, entry.frn, loc)?;
    if loc.byte_len == 0 {
        return Ok(None);
    }
    let sample_len = usize::try_from(loc.byte_len.min(TRIM_SAMPLE_BYTES as u64))
        .unwrap_or(TRIM_SAMPLE_BYTES);
    let mut buf = vec![0u8; sample_len];
    let offsets = [
        loc.byte_offset,
        loc.byte_offset.saturating_add(loc.byte_len / 2),
        loc.byte_offset
            .saturating_add(loc.byte_len.saturating_sub(sample_len as u64)),
    ];
    let mut prev = None;
    let mut checked = false;
    for off in offsets {
        if prev == Some(off) {
            continue;
        }
        prev = Some(off);
        if read_exact_unaligned(reader, off, &mut buf).is_err() {
            return Ok(Some(false));
        }
        checked = true;
        if buf.iter().any(|&b| b != 0) {
            return Ok(Some(false));
        }
    }
    Ok(Some(checked))
}
