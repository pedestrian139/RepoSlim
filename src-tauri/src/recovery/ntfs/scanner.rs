//! Pure cross-platform NTFS deleted-file scanner, two-level compact directory arena,
//! ephemeral `$Bitmap` overlap evaluator, SSD 3-point TRIM probe, backend pagination/filter
//! engine, and sector-fallback streaming file extractor.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::bpb::{BpbError, NtfsBpb};
use super::lznt1::{decompress_lznt1_unit, validate_compression_unit, Lznt1Error};
use super::mft::{
    parse_mft_record_raw, read_runs_into_vec, resolve_complete_record, DataRun, DataRunCursor,
    MftParseError, MftTable, ResolvedData, FIRST_USER_MFT_RECORD, MFT_RECORD_BITMAP,
    MFT_RECORD_ROOT_DIR,
};
use crate::recovery::reader::{read_exact_unaligned, AlignedBuffer, ReadFault, VolumeReader};
use crate::recovery::recycle_bin::{
    classify_recycle_name, parse_dollar_i, RecycleBinMeta, RecycleEntryKind,
};

/// Hard memory ceiling for `$Bitmap` (128 MiB). Larger volumes gracefully skip overlap scoring.
pub const MAX_BITMAP_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_DIR_DEPTH: usize = 256;
pub const DEFAULT_MAX_CONSECUTIVE_ERRORS: u32 = 16;
pub const RECOVERY_PROGRESS_THROTTLE_MS: u64 = 180;
pub const ORPHAN_VIRTUAL_DIR: &str = "<丢失路径的孤立文件>";
const STREAM_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const TRIM_SAMPLE_BYTES: usize = 4096;

/// Throttled progress snapshot emitted during NTFS MFT scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtfsScanProgressUpdate {
    pub total_records: u64,
    pub scanned_records: u64,
    pub deleted_files: usize,
    pub skipped_bad_chunks: u64,
}

/// Estimated recoverability classification for a deleted file entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileHealth {
    Good,
    Partial,
    Overwritten,
    SuspectedTrimmed,
    Degraded,
}

/// Primary stream encoding classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataEncoding {
    Plain,
    CompressedLznt1,
    EncryptedEfs,
    WofCompressed,
}

/// Ephemeral cluster allocation bitmap view used strictly during scanning and dropped
/// before returning [`NtfsScanSession`].
#[derive(Debug, Clone)]
pub struct VolumeBitmapView {
    bytes: Vec<u8>,
    total_clusters: u64,
}

impl VolumeBitmapView {
    pub fn from_bytes(bytes: Vec<u8>, total_clusters: u64) -> Option<Self> {
        if bytes.len() > MAX_BITMAP_BYTES {
            return None;
        }
        Some(Self {
            bytes,
            total_clusters,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn total_clusters(&self) -> u64 {
        self.total_clusters
    }

    pub fn is_cluster_allocated(&self, lcn: u64) -> bool {
        if lcn >= self.total_clusters {
            return false;
        }
        let Ok(byte_idx) = usize::try_from(lcn / 8) else {
            return false;
        };
        let Some(&byte) = self.bytes.get(byte_idx) else {
            return false;
        };
        let bit = (lcn % 8) as u8;
        (byte & (1u8 << bit)) != 0
    }

    /// Computes allocated-cluster overlap ratio `[0.0, 1.0]` ignoring sparse runs.
    /// Returns `None` if there are no allocated data clusters to check.
    pub fn overlap_ratio(&self, runs: &[DataRun]) -> Option<f32> {
        let mut total_data_clusters = 0u64;
        let mut occupied_clusters = 0u64;
        for run in runs {
            let Some(start_lcn) = run.lcn else {
                continue;
            };
            // Bound per-run walk against malformed gigantic cluster counts.
            let max_count = self.total_clusters.saturating_sub(start_lcn);
            let count = run.cluster_count.min(max_count);
            for offset in 0..count {
                let lcn = start_lcn + offset;
                total_data_clusters = total_data_clusters.saturating_add(1);
                if self.is_cluster_allocated(lcn) {
                    occupied_clusters = occupied_clusters.saturating_add(1);
                }
            }
        }
        if total_data_clusters == 0 {
            return None;
        }
        Some((occupied_clusters as f64 / total_data_clusters as f64) as f32)
    }
}

/// Compact metadata entry retained in [`NtfsScanSession`].
///
/// Intentionally stores `(frn, sequence_number, file_size)` and NO `Vec<DataRun>` so scanning
/// millions of MFT records keeps resident RAM low while guarding lazy re-reads against slot reuse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedFileEntry {
    pub frn: u64,
    pub sequence_number: u16,
    pub file_size: u64,
    pub name: String,
    pub full_path: String,
    pub extension: String,
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub is_resident: bool,
    pub is_sparse: bool,
    pub encoding: DataEncoding,
    pub health: FileHealth,
    pub overlap_ratio: Option<f32>,
    pub fixup_degraded: bool,
    pub orphaned: bool,
    pub from_recycle_bin: bool,
    pub is_recycle_metadata: bool,
    pub is_system_meta: bool,
    #[serde(default)]
    pub fragmentation_uncertain: bool,
}

#[derive(Debug, Clone)]
pub struct NtfsScanOptions {
    pub external_bitmap: Option<VolumeBitmapView>,
    pub probe_ssd_trim: bool,
    pub trim_sample_budget: usize,
    pub max_consecutive_errors: u32,
}

impl Default for NtfsScanOptions {
    fn default() -> Self {
        Self {
            external_bitmap: None,
            probe_ssd_trim: false,
            trim_sample_budget: 2048,
            max_consecutive_errors: DEFAULT_MAX_CONSECUTIVE_ERRORS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtfsScanStats {
    pub total_mft_records: u64,
    pub scanned_records: u64,
    pub deleted_files: usize,
    pub recycle_restored_files: usize,
    pub recycle_restored_dirs: usize,
    pub orphaned_files: usize,
    pub skipped_bad_chunks: u64,
    pub bitmap_used: bool,
    pub bitmap_skipped_too_large: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueryCacheKey {
    entries_len: usize,
    keyword_lower: Option<String>,
    extensions: Option<Vec<String>>,
    health_mask: Option<u8>,
    hide_system_meta: bool,
    hide_recycle_metadata: bool,
    hide_suspected_trimmed: bool,
    orphaned_only: bool,
    recycle_bin_only: bool,
    min_size: Option<u64>,
    max_size: Option<u64>,
    sort_by: RecoverySortField,
    sort_order: RecoverySortOrder,
}

#[derive(Debug, Clone)]
struct CachedQuery {
    key: QueryCacheKey,
    sorted_indices: Vec<usize>,
}

/// Lightweight single-slot query cache + lazily initialized lowercase filename sort keys.
/// Cloning yields an empty cache so minimal per-FRN sessions stay tiny.
#[derive(Default)]
pub struct RecoveryQueryCache {
    name_lower: OnceLock<Vec<String>>,
    last_query: Mutex<Option<CachedQuery>>,
}

impl fmt::Debug for RecoveryQueryCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryQueryCache")
            .field("has_name_keys", &self.name_lower.get().is_some())
            .finish()
    }
}

impl Clone for RecoveryQueryCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Completed NTFS scan session.
///
/// Patch #2 invariant: holds NO `$Bitmap` buffer (ephemeral bitmap is dropped inside
/// [`scan_ntfs_volume`] before constructing this struct).
#[derive(Debug, Clone)]
pub struct NtfsScanSession {
    pub bpb: NtfsBpb,
    pub mft_runs: Vec<DataRun>,
    pub mft_real_size: u64,
    pub entries: Vec<DeletedFileEntry>,
    pub stats: NtfsScanStats,
    pub query_cache: RecoveryQueryCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySortField {
    Name,
    Size,
    Modified,
    Health,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySortOrder {
    Asc,
    Desc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryQuery {
    pub keyword: Option<String>,
    pub extensions: Option<Vec<String>>,
    pub health_filter: Option<Vec<FileHealth>>,
    pub hide_system_meta: bool,
    pub hide_recycle_metadata: bool,
    pub hide_suspected_trimmed: bool,
    pub orphaned_only: bool,
    #[serde(default)]
    pub recycle_bin_only: bool,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub sort_by: RecoverySortField,
    pub sort_order: RecoverySortOrder,
    pub offset: usize,
    pub limit: usize,
}

impl Default for RecoveryQuery {
    fn default() -> Self {
        Self {
            keyword: None,
            extensions: None,
            health_filter: None,
            hide_system_meta: true,
            hide_recycle_metadata: true,
            hide_suspected_trimmed: false,
            orphaned_only: false,
            recycle_bin_only: false,
            min_size: None,
            max_size: None,
            sort_by: RecoverySortField::Modified,
            sort_order: RecoverySortOrder::Desc,
            offset: 0,
            limit: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPage {
    pub total_matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<DeletedFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReport {
    pub bytes_written: u64,
    pub bad_bytes: u64,
    pub fixup_degraded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    Bpb(BpbError),
    Mft(MftParseError),
    Disconnected(String),
    AbortedTooManyErrors(u32),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bpb(e) => write!(f, "{e}"),
            Self::Mft(e) => write!(f, "{e}"),
            Self::Disconnected(msg) => write!(f, "扫描期间设备断开：{msg}"),
            Self::AbortedTooManyErrors(n) => write!(f, "连续读取错误达到上限（{n} 次），已中止"),
        }
    }
}

impl std::error::Error for ScanError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractError {
    RecordReused {
        frn: u64,
        expected_seq: u16,
        actual_seq: u16,
        now_in_use: bool,
    },
    MissingDataMapping,
    UnsupportedEncoding(DataEncoding),
    Cancelled,
    Disconnected(String),
    Io(String),
    Parse(String),
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecordReused {
                frn,
                expected_seq,
                actual_seq,
                now_in_use,
            } => write!(
                f,
                "MFT 记录 {frn} 已被复用（预期序列号 {expected_seq}，实际 {actual_seq}，在用={now_in_use}），已拒绝导出防串台"
            ),
            Self::MissingDataMapping => {
                write!(f, "MFT 记录缺少有效的 $DATA 数据映射或 Runlist 已损坏，无法恢复文件内容")
            }
            Self::UnsupportedEncoding(enc) => write!(f, "暂不支持直接导出该编码格式：{enc:?}"),
            Self::Cancelled => write!(f, "用户已取消导出"),
            Self::Disconnected(msg) => write!(f, "导出期间设备断开：{msg}"),
            Self::Io(msg) => write!(f, "导出 I/O 错误：{msg}"),
            Self::Parse(msg) => write!(f, "重读记录解析失败：{msg}"),
        }
    }
}

impl std::error::Error for ExtractError {}

pub(crate) fn extract_extension(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_lowercase(),
        _ => String::new(),
    }
}

pub(crate) fn split_win_original_path(path: &str) -> (String, String) {
    let trimmed = path.trim_end_matches(['\\', '/']);
    match trimmed.rsplit_once(['\\', '/']) {
        Some((_, name)) if !name.is_empty() => (trimmed.to_string(), name.to_string()),
        _ => (trimmed.to_string(), trimmed.to_string()),
    }
}

fn health_rank(h: FileHealth) -> u8 {
    match h {
        FileHealth::Good => 4,
        FileHealth::Degraded => 3,
        FileHealth::Partial => 2,
        FileHealth::SuspectedTrimmed => 1,
        FileHealth::Overwritten => 0,
    }
}

#[derive(Debug, Clone)]
struct DirNode {
    seq: u16,
    parent_frn: u64,
    parent_seq: u16,
    name_off: u32,
    name_len: u32,
    recycle_override_path: Option<String>,
}

/// Compact two-level directory arena storing directory names in a single contiguous `String`.
#[derive(Debug, Default)]
struct CompactDirArena {
    nodes: HashMap<u64, DirNode>,
    name_pool: String,
}

impl CompactDirArena {
    fn insert(
        &mut self,
        frn: u64,
        seq: u16,
        parent_frn: u64,
        parent_seq: u16,
        name: &str,
    ) {
        let Ok(name_off) = u32::try_from(self.name_pool.len()) else {
            return;
        };
        let Ok(name_len) = u32::try_from(name.len()) else {
            return;
        };
        self.name_pool.push_str(name);
        self.nodes.insert(
            frn,
            DirNode {
                seq,
                parent_frn,
                parent_seq,
                name_off,
                name_len,
                recycle_override_path: None,
            },
        );
    }

    fn name_of(&self, node: &DirNode) -> &str {
        let start = node.name_off as usize;
        let end = start.saturating_add(node.name_len as usize);
        self.name_pool.get(start..end).unwrap_or("")
    }

    fn set_recycle_override(&mut self, dir_frn: u64, original_path: String) {
        if let Some(node) = self.nodes.get_mut(&dir_frn) {
            node.recycle_override_path = Some(original_path);
        }
    }

    /// Walks parent pointers checking `parent_seq`, cycle detection, and depth limit.
    /// Honors `$Recycle.Bin` `$I` directory overrides so all nested children inherit original paths.
    /// Returns `(full_path, orphaned, inherited_recycle_bin)`.
    fn resolve_file_path(
        &self,
        parent_frn: u64,
        parent_seq: u16,
        file_name: &str,
    ) -> (String, bool, bool) {
        if parent_frn == MFT_RECORD_ROOT_DIR {
            return (format!(r"\{file_name}"), false, false);
        }

        let mut parts: Vec<&str> = Vec::new();
        let mut visited: HashSet<u64> = HashSet::new();
        let mut cur_frn = parent_frn;
        let mut expected_seq = parent_seq;
        let mut orphan = false;
        let mut override_prefix: Option<&str> = None;

        for _ in 0..MAX_DIR_DEPTH {
            if cur_frn == MFT_RECORD_ROOT_DIR {
                break;
            }
            if !visited.insert(cur_frn) {
                orphan = true;
                break;
            }
            let Some(node) = self.nodes.get(&cur_frn) else {
                orphan = true;
                break;
            };
            if expected_seq != 0 && node.seq != expected_seq {
                orphan = true;
                break;
            }
            if let Some(ref ov) = node.recycle_override_path {
                override_prefix = Some(ov.as_str());
                break;
            }
            let seg = self.name_of(node);
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
            if node.parent_frn == cur_frn {
                orphan = true;
                break;
            }
            expected_seq = node.parent_seq;
            cur_frn = node.parent_frn;
        }

        if visited.len() >= MAX_DIR_DEPTH && override_prefix.is_none() && cur_frn != MFT_RECORD_ROOT_DIR {
            orphan = true;
        }

        if let Some(prefix) = override_prefix {
            let clean_prefix = prefix.trim_end_matches(['\\', '/']);
            let mut full = String::from(clean_prefix);
            for seg in parts.iter().rev() {
                full.push('\\');
                full.push_str(seg);
            }
            full.push('\\');
            full.push_str(file_name);
            return (full, false, true);
        }

        if orphan {
            let mut full = String::from(ORPHAN_VIRTUAL_DIR);
            for seg in parts.iter().rev() {
                full.push('\\');
                full.push_str(seg);
            }
            full.push('\\');
            full.push_str(file_name);
            return (full, true, false);
        }

        let mut full = String::new();
        for seg in parts.iter().rev() {
            full.push('\\');
            full.push_str(seg);
        }
        full.push('\\');
        full.push_str(file_name);
        (full, false, false)
    }
}

/// Probes up to 3 allocated non-sparse cluster points (first, middle, last) to detect
/// suspected SSD TRIM / DZAT all-zero erasure.
///
/// Never flags 0-byte files or files with no allocated data runs.
pub fn probe_suspected_trim(
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
    runs: &[DataRun],
    file_size: u64,
) -> bool {
    if file_size == 0 {
        return false;
    }
    let mut total_alloc_clusters = 0u64;
    let mut alloc_runs: Vec<(u64, u64)> = Vec::new();
    for run in runs {
        if let Some(lcn) = run.lcn {
            if run.cluster_count > 0 && lcn < bpb.total_clusters {
                let bounded = run.cluster_count.min(bpb.total_clusters - lcn);
                alloc_runs.push((lcn, bounded));
                total_alloc_clusters = total_alloc_clusters.saturating_add(bounded);
            }
        }
    }
    if total_alloc_clusters == 0 {
        return false;
    }

    let targets = [0u64, total_alloc_clusters / 2, total_alloc_clusters - 1];
    let sample_len = usize::try_from(bpb.bytes_per_cluster.min(TRIM_SAMPLE_BYTES as u32))
        .unwrap_or(TRIM_SAMPLE_BYTES);
    let mut buf = vec![0u8; sample_len];
    let mut checked_any = false;
    let mut prev_lcn: Option<u64> = None;

    for target_idx in targets {
        let mut cursor = 0u64;
        let mut found_lcn = None;
        for &(start_lcn, count) in &alloc_runs {
            if target_idx < cursor + count {
                found_lcn = Some(start_lcn + (target_idx - cursor));
                break;
            }
            cursor += count;
        }
        let Some(lcn) = found_lcn else {
            continue;
        };
        if prev_lcn == Some(lcn) {
            continue;
        }
        prev_lcn = Some(lcn);

        let Some(byte_off) = bpb.lcn_to_byte_offset(lcn) else {
            return false;
        };
        if byte_off.saturating_add(sample_len as u64) > bpb.volume_size_bytes {
            return false;
        }
        if read_exact_unaligned(reader, byte_off, &mut buf).is_err() {
            return false;
        }
        checked_any = true;
        if buf.iter().any(|&b| b != 0) {
            return false;
        }
    }

    checked_any
}

fn load_volume_bitmap_from_mft(
    mft: &MftTable,
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
) -> (Option<VolumeBitmapView>, bool) {
    let Ok(raw) = mft.read_record(reader, MFT_RECORD_BITMAP) else {
        return (None, false);
    };
    let Ok(base) = parse_mft_record_raw(&raw, MFT_RECORD_BITMAP) else {
        return (None, false);
    };
    let Ok(resolved) = resolve_complete_record(mft, reader, bpb, base) else {
        return (None, false);
    };
    if resolved.real_size > MAX_BITMAP_BYTES as u64 {
        return (None, true);
    }
    if usize::try_from(resolved.real_size).is_err() {
        return (None, true);
    }
    match resolved.data {
        ResolvedData::Resident(bytes) => {
            (VolumeBitmapView::from_bytes(bytes, bpb.total_clusters), false)
        }
        ResolvedData::NonResident { runs, .. } => {
            match read_runs_into_vec(reader, bpb, &runs, resolved.real_size, MAX_BITMAP_BYTES) {
                Ok(bytes) => (VolumeBitmapView::from_bytes(bytes, bpb.total_clusters), false),
                Err(_) => (None, false),
            }
        }
        ResolvedData::Empty | ResolvedData::MissingMapping => (None, false),
    }
}

fn read_mft_chunk_safe(
    mft: &MftTable,
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
    start_frn: u64,
    count: u64,
) -> Result<Vec<u8>, ReadFault> {
    let rec_sz = u64::from(bpb.mft_record_size);
    let total_bytes = count.checked_mul(rec_sz).ok_or(ReadFault::OutOfBounds {
        offset: start_frn,
        len: 0,
        volume_size: mft.real_size(),
    })?;
    let total_usize = usize::try_from(total_bytes).map_err(|_| ReadFault::OutOfBounds {
        offset: start_frn,
        len: 0,
        volume_size: mft.real_size(),
    })?;
    let mut out = vec![0u8; total_usize];
    let mut copied = 0usize;
    let logical_base = start_frn.saturating_mul(rec_sz);

    while copied < total_usize {
        let cur_off = logical_base + copied as u64;
        let Some((phys_opt, avail)) =
            super::mft::map_runs_offset(mft.runs(), bpb.bytes_per_cluster, cur_off)
        else {
            break;
        };
        let take = usize::try_from(((total_usize - copied) as u64).min(avail))
            .unwrap_or(total_usize - copied);
        if let Some(phys_off) = phys_opt {
            read_exact_unaligned(reader, phys_off, &mut out[copied..copied + take])?;
        }
        copied += take;
    }
    Ok(out)
}

fn classify_encoding(
    is_encrypted: bool,
    is_compressed_lznt1: bool,
    is_wof: bool,
) -> DataEncoding {
    if is_encrypted {
        DataEncoding::EncryptedEfs
    } else if is_wof {
        DataEncoding::WofCompressed
    } else if is_compressed_lznt1 {
        DataEncoding::CompressedLznt1
    } else {
        DataEncoding::Plain
    }
}

struct PendingEntryMeta {
    entry_idx: usize,
    parent_frn: u64,
    parent_seq: u16,
    raw_name: String,
    recycle_suffix: Option<(RecycleEntryKind, String)>,
}

/// Scans an NTFS volume read-only into a compact [`NtfsScanSession`].
///
/// Patch #2: `$Bitmap` is strictly ephemeral and explicitly `drop()`-ped before returning.
pub fn scan_ntfs_volume(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
) -> Result<NtfsScanSession, ScanError> {
    scan_ntfs_volume_with_progress(reader, opts, cancel_flag, |_| {})
}

/// Scans an NTFS volume read-only with cooperative cancellation and ~180ms throttled progress.
pub fn scan_ntfs_volume_with_progress<F: FnMut(NtfsScanProgressUpdate)>(
    reader: &mut dyn VolumeReader,
    opts: &NtfsScanOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<NtfsScanSession, ScanError> {
    let boot_len = usize::try_from(reader.sector_size().max(512)).unwrap_or(512);
    let mut boot = vec![0u8; boot_len];
    read_exact_unaligned(reader, 0, &mut boot).map_err(|err| match err {
        ReadFault::Disconnected { message } => ScanError::Disconnected(message),
        other => ScanError::Mft(MftParseError::ReadFailed(other)),
    })?;

    let bpb = NtfsBpb::parse(&boot).map_err(ScanError::Bpb)?;
    let mft = MftTable::load(reader, &bpb).map_err(ScanError::Mft)?;

    let mut stats = NtfsScanStats {
        total_mft_records: mft.total_records(),
        ..Default::default()
    };

    // Ephemeral bitmap: borrow external bitmap directly (avoid cloning up to 128 MiB)
    // and only own a local bitmap loaded from $MFT when none was provided.
    let (owned_bitmap, too_large) = if opts.external_bitmap.is_some() {
        (None, false)
    } else {
        load_volume_bitmap_from_mft(&mft, reader, &bpb)
    };
    let bitmap: Option<&VolumeBitmapView> = opts.external_bitmap.as_ref().or(owned_bitmap.as_ref());
    stats.bitmap_used = bitmap.is_some();
    stats.bitmap_skipped_too_large = too_large;

    let mut dir_arena = CompactDirArena::default();
    // Strictly scope $I/$R pairing to exact (parent_frn, parent_seq, suffix_key) so multiple
    // SID folders or reused directory slots can never cross-pair.
    let mut recycle_index_map: HashMap<(u64, u16, String), RecycleBinMeta> = HashMap::new();
    let mut recycle_index_entry_map: HashMap<(u64, u16, String), usize> = HashMap::new();
    let mut recycle_dir_map: HashMap<(u64, u16, String), u64> = HashMap::new();
    let mut pending_meta: Vec<PendingEntryMeta> = Vec::new();
    let mut entries: Vec<DeletedFileEntry> = Vec::new();

    let rec_sz = usize::try_from(bpb.mft_record_size).unwrap_or(1024);
    let records_per_chunk = ((STREAM_CHUNK_MAX_BYTES / rec_sz).max(1)) as u64;
    let total_records = mft.total_records();
    let mut frn = 0u64;
    let mut consecutive_errors = 0u32;
    let mut trim_probes_remaining = opts.trim_sample_budget;
    let scan_start = Instant::now();
    let mut last_emit_ms = 0u64;

    on_progress(NtfsScanProgressUpdate {
        total_records,
        scanned_records: 0,
        deleted_files: 0,
        skipped_bad_chunks: 0,
    });

    while frn < total_records {
        if cancel_flag.load(Ordering::SeqCst) {
            stats.cancelled = true;
            break;
        }
        let count = (total_records - frn).min(records_per_chunk);
        let chunk_res = read_mft_chunk_safe(&mft, reader, &bpb, frn, count);
        let chunk = match chunk_res {
            Ok(data) => {
                consecutive_errors = 0;
                data
            }
            Err(ReadFault::Disconnected { message }) => {
                drop(owned_bitmap);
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
                    drop(owned_bitmap);
                    return Err(ScanError::AbortedTooManyErrors(consecutive_errors));
                }
                frn += count;
                continue;
            }
        };

        for idx in 0..count {
            if idx != 0 && idx.is_multiple_of(256) && cancel_flag.load(Ordering::SeqCst) {
                stats.cancelled = true;
                break;
            }
            let cur_frn = frn + idx;
            let start = (idx as usize) * rec_sz;
            let end = start + rec_sz;
            if end > chunk.len() {
                break;
            }
            stats.scanned_records = stats.scanned_records.saturating_add(1);

            let Ok(base) = parse_mft_record_raw(&chunk[start..end], cur_frn) else {
                continue;
            };
            // Skip extension records during linear scan to avoid duplicate/nameless ghost entries.
            if base.is_extension_record() {
                continue;
            }

            // Collect BOTH active and deleted directories for tree reconstruction.
            if base.is_directory() {
                let best_fn = super::mft::select_best_file_name(&base.file_names);
                let (parent_frn, parent_seq, dir_name) = match best_fn {
                    Some(f) => (f.parent_frn, f.parent_seq, f.name.as_str()),
                    None => (MFT_RECORD_ROOT_DIR, 0, ""),
                };
                dir_arena.insert(cur_frn, base.sequence_number, parent_frn, parent_seq, dir_name);
                if !base.is_in_use() {
                    if let Some((RecycleEntryKind::Payload, key)) = classify_recycle_name(dir_name)
                    {
                        recycle_dir_map.insert((parent_frn, parent_seq, key), cur_frn);
                    }
                }
                continue;
            }

            // Only deleted non-directory records enter the recovery list.
            if base.is_in_use() {
                continue;
            }

            let resolved = match resolve_complete_record(&mft, reader, &bpb, base) {
                Ok(r) => r,
                Err(MftParseError::ReadFailed(ReadFault::Disconnected { message })) => {
                    drop(owned_bitmap);
                    return Err(ScanError::Disconnected(message));
                }
                Err(MftParseError::ReadFailed(ReadFault::Cancelled)) => {
                    stats.cancelled = true;
                    break;
                }
                Err(_) => continue,
            };

            let Some(best_fn) = resolved.best_file_name.clone() else {
                continue;
            };

            let recycle_class = classify_recycle_name(&best_fn.name);

            let mut parsed_valid_dollar_i = false;
            // Capture `$I` metadata (almost always resident, so survives SSD TRIM).
            if let Some((RecycleEntryKind::Index, ref key)) = recycle_class {
                let i_bytes_opt = match &resolved.data {
                    ResolvedData::Resident(bytes) => Some(bytes.clone()),
                    ResolvedData::NonResident { runs, .. } if resolved.real_size <= 64 * 1024 => {
                        read_runs_into_vec(reader, &bpb, runs, resolved.real_size, 64 * 1024).ok()
                    }
                    _ => None,
                };
                if let Some(bytes) = i_bytes_opt {
                    if let Some(meta) = parse_dollar_i(&bytes) {
                        recycle_index_map.insert(
                            (best_fn.parent_frn, best_fn.parent_seq, key.clone()),
                            meta,
                        );
                        parsed_valid_dollar_i = true;
                    }
                }
            }

            let is_resident = matches!(resolved.data, ResolvedData::Resident(_));
            let encoding = classify_encoding(
                resolved.is_encrypted,
                resolved.is_compressed_lznt1,
                resolved.is_wof,
            );

            let (overlap_ratio, mut health) = match &resolved.data {
                ResolvedData::Empty | ResolvedData::Resident(_) => (None, FileHealth::Good),
                ResolvedData::MissingMapping => (None, FileHealth::Overwritten),
                ResolvedData::NonResident { runs, .. } => {
                    let ratio = bitmap.and_then(|bm| bm.overlap_ratio(runs));
                    let h = match ratio {
                        Some(r) if r <= 0.0 => FileHealth::Good,
                        Some(r) if r < 0.8 => FileHealth::Partial,
                        Some(_) => FileHealth::Overwritten,
                        None => FileHealth::Good,
                    };
                    (ratio, h)
                }
            };

            // SSD 3-point TRIM probe (only on non-resident non-empty files within budget).
            if opts.probe_ssd_trim
                && trim_probes_remaining > 0
                && !is_resident
                && resolved.real_size > 0
            {
                if let ResolvedData::NonResident { ref runs, .. } = resolved.data {
                    trim_probes_remaining -= 1;
                    if probe_suspected_trim(reader, &bpb, runs, resolved.real_size) {
                        health = FileHealth::SuspectedTrimmed;
                    }
                }
            }

            if resolved.fixup_degraded && health == FileHealth::Good {
                health = FileHealth::Degraded;
            }

            let entry_idx = entries.len();
            if let Some((RecycleEntryKind::Index, ref key)) = recycle_class {
                recycle_index_entry_map.insert(
                    (best_fn.parent_frn, best_fn.parent_seq, key.clone()),
                    entry_idx,
                );
            }

            entries.push(DeletedFileEntry {
                frn: resolved.frn,
                sequence_number: resolved.sequence_number,
                file_size: resolved.real_size,
                name: best_fn.name.clone(),
                full_path: String::new(),
                extension: extract_extension(&best_fn.name),
                created_ms: resolved.created_ms,
                modified_ms: resolved.modified_ms,
                is_resident,
                is_sparse: resolved.is_sparse,
                encoding,
                health,
                overlap_ratio,
                fixup_degraded: resolved.fixup_degraded,
                orphaned: false,
                from_recycle_bin: false,
                is_recycle_metadata: parsed_valid_dollar_i,
                is_system_meta: resolved.frn < FIRST_USER_MFT_RECORD,
                fragmentation_uncertain: false,
            });
            pending_meta.push(PendingEntryMeta {
                entry_idx,
                parent_frn: best_fn.parent_frn,
                parent_seq: best_fn.parent_seq,
                raw_name: best_fn.name,
                recycle_suffix: recycle_class,
            });
        }

        if stats.cancelled {
            break;
        }
        frn += count;
        let elapsed_ms = u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms.saturating_sub(last_emit_ms) >= RECOVERY_PROGRESS_THROTTLE_MS {
            last_emit_ms = elapsed_ms;
            on_progress(NtfsScanProgressUpdate {
                total_records,
                scanned_records: stats.scanned_records,
                deleted_files: entries.len(),
                skipped_bad_chunks: stats.skipped_bad_chunks,
            });
        }
    }

    // Patch #2: explicitly drop ephemeral $Bitmap BEFORE building/returning NtfsScanSession.
    drop(owned_bitmap);

    // Patch #4: pair $I/$R for BOTH deleted directories (override applies to all descendants)
    // and deleted individual files, strictly scoped to (parent_frn, parent_seq, key).
    for ((parent_frn, parent_seq, key), meta) in &recycle_index_map {
        let pair_key = (*parent_frn, *parent_seq, key.clone());
        let mut paired = false;
        if let Some(&dir_frn) = recycle_dir_map.get(&pair_key) {
            dir_arena.set_recycle_override(dir_frn, meta.original_path.clone());
            stats.recycle_restored_dirs = stats.recycle_restored_dirs.saturating_add(1);
            paired = true;
        }
        if paired {
            if let Some(&i_idx) = recycle_index_entry_map.get(&pair_key) {
                entries[i_idx].is_recycle_metadata = true;
            }
        }
    }

    for meta in pending_meta {
        let mut restored_direct = false;
        if let Some((RecycleEntryKind::Payload, ref key)) = meta.recycle_suffix {
            let pair_key = (meta.parent_frn, meta.parent_seq, key.clone());
            if let Some(r_meta) = recycle_index_map.get(&pair_key) {
                let (full_path, orig_name) = split_win_original_path(&r_meta.original_path);
                let entry = &mut entries[meta.entry_idx];
                entry.name = orig_name.clone();
                entry.extension = extract_extension(&orig_name);
                entry.full_path = full_path;
                entry.from_recycle_bin = true;
                entry.orphaned = false;
                stats.recycle_restored_files = stats.recycle_restored_files.saturating_add(1);
                if let Some(&i_idx) = recycle_index_entry_map.get(&pair_key) {
                    entries[i_idx].is_recycle_metadata = true;
                }
                restored_direct = true;
            }
        }
        if !restored_direct {
            let (full_path, orphaned, from_recycle_dir) =
                dir_arena.resolve_file_path(meta.parent_frn, meta.parent_seq, &meta.raw_name);
            let entry = &mut entries[meta.entry_idx];
            entry.full_path = full_path;
            entry.orphaned = orphaned;
            if from_recycle_dir {
                entry.from_recycle_bin = true;
                stats.recycle_restored_files = stats.recycle_restored_files.saturating_add(1);
            }
        }
        if entries[meta.entry_idx].orphaned {
            stats.orphaned_files = stats.orphaned_files.saturating_add(1);
        }
    }

    stats.deleted_files = entries.len();
    on_progress(NtfsScanProgressUpdate {
        total_records,
        scanned_records: stats.scanned_records,
        deleted_files: stats.deleted_files,
        skipped_bad_chunks: stats.skipped_bad_chunks,
    });

    Ok(NtfsScanSession {
        bpb,
        mft_runs: mft.runs().to_vec(),
        mft_real_size: mft.real_size(),
        entries,
        stats,
        query_cache: RecoveryQueryCache::default(),
    })
}

fn health_bit(h: FileHealth) -> u8 {
    match h {
        FileHealth::Good => 1 << 0,
        FileHealth::Partial => 1 << 1,
        FileHealth::Overwritten => 1 << 2,
        FileHealth::SuspectedTrimmed => 1 << 3,
        FileHealth::Degraded => 1 << 4,
    }
}

pub(crate) fn query_entries_with_cache(
    entries: &[DeletedFileEntry],
    cache: &RecoveryQueryCache,
    query: &RecoveryQuery,
) -> RecoveryPage {
    let keyword_lower = query
        .keyword
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let mut normalized_exts: Option<Vec<String>> = query.extensions.as_ref().map(|list| {
        let mut exts: Vec<String> = list
            .iter()
            .map(|s| s.trim().trim_start_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        exts.sort_unstable();
        exts.dedup();
        exts
    });
    if normalized_exts.as_ref().is_some_and(Vec::is_empty) {
        normalized_exts = None;
    }
    let health_mask: Option<u8> = query.health_filter.as_ref().and_then(|list| {
        if list.is_empty() {
            None
        } else {
            Some(list.iter().fold(0u8, |acc, &h| acc | health_bit(h)))
        }
    });

    let key = QueryCacheKey {
        entries_len: entries.len(),
        keyword_lower: keyword_lower.clone(),
        extensions: normalized_exts.clone(),
        health_mask,
        hide_system_meta: query.hide_system_meta,
        hide_recycle_metadata: query.hide_recycle_metadata,
        hide_suspected_trimmed: query.hide_suspected_trimmed,
        orphaned_only: query.orphaned_only,
        recycle_bin_only: query.recycle_bin_only,
        min_size: query.min_size,
        max_size: query.max_size,
        sort_by: query.sort_by,
        sort_order: query.sort_order,
    };

    let limit = query.limit.clamp(1, 500);
    let mut guard = cache.last_query.lock().unwrap_or_else(|e| e.into_inner());
    let cached_hit = guard.as_ref().is_some_and(|c| c.key == key);
    if !cached_hit {
        let ext_set: Option<HashSet<&str>> = normalized_exts
            .as_ref()
            .map(|list| list.iter().map(String::as_str).collect());
        let needs_name_lower =
            query.sort_by == RecoverySortField::Name || keyword_lower.is_some();
        let name_lower = if needs_name_lower {
            let keys = cache
                .name_lower
                .get_or_init(|| entries.iter().map(|e| e.name.to_lowercase()).collect());
            if keys.len() == entries.len() {
                Some(keys.as_slice())
            } else {
                None
            }
        } else {
            None
        };

        let mut matched: Vec<usize> = (0..entries.len())
            .filter(|&idx| {
                let e = &entries[idx];
                if query.hide_system_meta && e.is_system_meta {
                    return false;
                }
                if query.hide_recycle_metadata && e.is_recycle_metadata {
                    return false;
                }
                if query.hide_suspected_trimmed && e.health == FileHealth::SuspectedTrimmed {
                    return false;
                }
                if query.orphaned_only && !e.orphaned {
                    return false;
                }
                if query.recycle_bin_only && !e.from_recycle_bin {
                    return false;
                }
                if let Some(min_sz) = query.min_size {
                    if e.file_size < min_sz {
                        return false;
                    }
                }
                if let Some(max_sz) = query.max_size {
                    if e.file_size > max_sz {
                        return false;
                    }
                }
                if let Some(ref exts) = ext_set {
                    if !exts.contains(e.extension.as_str()) {
                        return false;
                    }
                }
                if let Some(mask) = health_mask {
                    if (mask & health_bit(e.health)) == 0 {
                        return false;
                    }
                }
                if let Some(ref kw) = keyword_lower {
                    let name_hit = match name_lower {
                        Some(keys) => keys[idx].contains(kw.as_str()),
                        None => e.name.to_lowercase().contains(kw.as_str()),
                    };
                    if !name_hit && !e.full_path.to_lowercase().contains(kw.as_str()) {
                        return false;
                    }
                }
                true
            })
            .collect();

        matched.sort_by(|&ia, &ib| {
            let a = &entries[ia];
            let b = &entries[ib];
            let ord = match query.sort_by {
                RecoverySortField::Name => match name_lower {
                    Some(keys) => keys[ia].cmp(&keys[ib]),
                    None => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                },
                RecoverySortField::Size => a.file_size.cmp(&b.file_size),
                RecoverySortField::Modified => {
                    a.modified_ms.unwrap_or(0).cmp(&b.modified_ms.unwrap_or(0))
                }
                RecoverySortField::Health => health_rank(a.health).cmp(&health_rank(b.health)),
            };
            let directed = match query.sort_order {
                RecoverySortOrder::Asc => ord,
                RecoverySortOrder::Desc => ord.reverse(),
            };
            directed.then_with(|| a.frn.cmp(&b.frn))
        });

        *guard = Some(CachedQuery {
            key,
            sorted_indices: matched,
        });
    }

    let sorted = &guard.as_ref().expect("cache populated").sorted_indices;
    let total_matched = sorted.len();
    let offset = query.offset.min(total_matched);
    let end = offset.saturating_add(limit).min(total_matched);
    let items = sorted[offset..end]
        .iter()
        .map(|&idx| entries[idx].clone())
        .collect();

    RecoveryPage {
        total_matched,
        offset,
        limit,
        items,
    }
}

impl NtfsScanSession {
    /// Filters, sorts, and paginates deleted file entries purely on the backend.
    /// Never applies RepoSlim's cleaning blacklist so `.env`, `.git`, and `.ssh` stay recoverable.
    pub fn query_entries(&self, query: &RecoveryQuery) -> RecoveryPage {
        query_entries_with_cache(&self.entries, &self.query_cache, query)
    }
}

pub(crate) fn write_zeros<W: Write>(writer: &mut W, mut remaining: u64) -> Result<u64, ExtractError> {
    static ZERO_BUF: [u8; 64 * 1024] = [0u8; 64 * 1024];
    let mut written = 0u64;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(ZERO_BUF.len() as u64)).unwrap_or(ZERO_BUF.len());
        writer
            .write_all(&ZERO_BUF[..take])
            .map_err(|e| ExtractError::Io(e.to_string()))?;
        written += take as u64;
        remaining -= take as u64;
    }
    Ok(written)
}

/// Reads an aligned slice from `reader`, falling back to individual `sector_size` reads
/// on `MediaError` so only genuinely damaged sectors are zero-filled.
pub(crate) fn write_phys_chunk_with_fallback<W: Write>(
    reader: &mut dyn VolumeReader,
    phys_offset: u64,
    byte_len: usize,
    staging: &mut AlignedBuffer,
    writer: &mut W,
) -> Result<(u64, u64), ExtractError> {
    let sector = reader.sector_size();
    let sector_usize = usize::try_from(sector.max(512)).unwrap_or(512);
    let sector_u64 = u64::from(sector.max(512));

    let aligned_start = phys_offset - (phys_offset % sector_u64);
    let end = phys_offset
        .checked_add(byte_len as u64)
        .ok_or_else(|| ExtractError::Io("物理读取偏移溢出".to_string()))?;
    let rem = end % sector_u64;
    let aligned_end = if rem == 0 {
        end
    } else {
        end.checked_add(sector_u64 - rem)
            .ok_or_else(|| ExtractError::Io("物理对齐结束偏移溢出".to_string()))?
    };

    let mut written = 0u64;
    let mut bad_bytes = 0u64;
    let mut cursor = aligned_start;

    while cursor < aligned_end {
        let remaining_aligned = aligned_end - cursor;
        let max_chunk = staging.len() - (staging.len() % sector_usize);
        let chunk_len = usize::try_from(remaining_aligned.min(max_chunk as u64))
            .unwrap_or(max_chunk);
        if chunk_len == 0 {
            return Err(ExtractError::Io("I/O 暂存缓冲小于扇区大小".to_string()));
        }

        match reader.read_at(cursor, &mut staging.as_mut_slice()[..chunk_len]) {
            Ok(n) if n >= chunk_len => {
                let copy_start = phys_offset.max(cursor);
                let copy_end = end.min(cursor + chunk_len as u64);
                if copy_end > copy_start {
                    let s = (copy_start - cursor) as usize;
                    let len = (copy_end - copy_start) as usize;
                    writer
                        .write_all(&staging.as_slice()[s..s + len])
                        .map_err(|e| ExtractError::Io(e.to_string()))?;
                    written += len as u64;
                }
            }
            Err(ReadFault::Disconnected { message }) => {
                return Err(ExtractError::Disconnected(message));
            }
            Err(ReadFault::Cancelled) => {
                return Err(ExtractError::Cancelled);
            }
            Err(ReadFault::MediaError { .. }) => {
                // Degrade to per-sector reads so good sectors are preserved intact.
                let mut sec_off = cursor;
                let chunk_end = cursor + chunk_len as u64;
                while sec_off < chunk_end {
                    let copy_start = phys_offset.max(sec_off);
                    let copy_end = end.min(sec_off + sector_u64);
                    if copy_end <= copy_start {
                        sec_off += sector_u64;
                        continue;
                    }
                    let s = (copy_start - sec_off) as usize;
                    let len = (copy_end - copy_start) as usize;
                    match reader.read_at(sec_off, &mut staging.as_mut_slice()[..sector_usize]) {
                        Ok(n) if n >= sector_usize => {
                            writer
                                .write_all(&staging.as_slice()[s..s + len])
                                .map_err(|e| ExtractError::Io(e.to_string()))?;
                            written += len as u64;
                        }
                        Err(ReadFault::Disconnected { message }) => {
                            return Err(ExtractError::Disconnected(message));
                        }
                        Err(ReadFault::Cancelled) => {
                            return Err(ExtractError::Cancelled);
                        }
                        Err(ReadFault::MediaError { .. }) | Ok(_) => {
                            written += write_zeros(writer, len as u64)?;
                            bad_bytes += len as u64;
                        }
                        Err(other) => return Err(ExtractError::Io(other.to_string())),
                    }
                    sec_off += sector_u64;
                }
            }
            Ok(_) => {
                return Err(ExtractError::Io("底层只读设备返回短读".to_string()));
            }
            Err(other) => return Err(ExtractError::Io(other.to_string())),
        }

        cursor += chunk_len as u64;
    }

    Ok((written, bad_bytes))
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
        let byte_len_u64 = run.cluster_count.checked_mul(bpc).ok_or(ReadFault::OutOfBounds {
            offset: lcn,
            len: 0,
            volume_size: bpb.volume_size_bytes,
        })?;
        let byte_len = usize::try_from(byte_len_u64).map_err(|_| ReadFault::OutOfBounds {
            offset: lcn,
            len: 0,
            volume_size: bpb.volume_size_bytes,
        })?;
        let phys_off = bpb.lcn_to_byte_offset(lcn).ok_or(ReadFault::OutOfBounds {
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

/// Streams a deleted file's primary unnamed `$DATA` stream into `writer`.
///
/// Enforces:
/// - Patch #1: hard `sequence_number` + `!in_use` + `!is_directory` re-read guard (`RecordReused`).
/// - Patch #3: rejects EFS and WOF encodings; transparently decompresses NTFS LZNT1 by CU boundary.
/// - `ValidDataLength` (`initialized_size`) zero-padding for `[initialized_size..real_size]`.
/// - Sector-level fallback zero-fill on `MediaError` with exact `bad_bytes` accounting.
pub fn extract_file_to_writer<W: Write>(
    session: &NtfsScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
    writer: &mut W,
    cancel_flag: &AtomicBool,
) -> Result<ExtractReport, ExtractError> {
    extract_file_to_writer_with_options(session, reader, entry, writer, cancel_flag, None, |_| {})
}

/// Streams a deleted file's primary unnamed `$DATA` stream into `writer` with optional
/// hard byte truncation (`max_bytes`, used by preview so a 64 KiB preview never reads a 4 GiB
/// file) and streaming progress reporting.
pub fn extract_file_to_writer_with_options<W: Write, F: FnMut(u64)>(
    session: &NtfsScanSession,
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

    let mft = MftTable::from_runs(session.mft_runs.clone(), session.mft_real_size, &session.bpb);
    let raw = mft.read_record(reader, entry.frn).map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    let base = parse_mft_record_raw(&raw, entry.frn).map_err(|e| ExtractError::Parse(e.to_string()))?;

    // Patch #1: hard slot-reuse guard before touching any data clusters.
    if base.sequence_number != entry.sequence_number
        || base.is_in_use()
        || base.is_directory()
    {
        return Err(ExtractError::RecordReused {
            frn: entry.frn,
            expected_seq: entry.sequence_number,
            actual_seq: base.sequence_number,
            now_in_use: base.is_in_use(),
        });
    }

    let resolved = resolve_complete_record(&mft, reader, &session.bpb, base).map_err(|err| match err {
        MftParseError::ReadFailed(ReadFault::Disconnected { message }) => {
            ExtractError::Disconnected(message)
        }
        MftParseError::ReadFailed(ReadFault::Cancelled) => ExtractError::Cancelled,
        other => ExtractError::Parse(other.to_string()),
    })?;

    let encoding = classify_encoding(
        resolved.is_encrypted,
        resolved.is_compressed_lznt1,
        resolved.is_wof,
    );
    if matches!(
        encoding,
        DataEncoding::EncryptedEfs | DataEncoding::WofCompressed
    ) {
        return Err(ExtractError::UnsupportedEncoding(encoding));
    }

    let target_size = match max_bytes {
        Some(cap) => resolved.real_size.min(cap),
        None => resolved.real_size,
    };
    let mut bytes_written = 0u64;
    let mut bad_bytes = 0u64;

    match resolved.data {
        ResolvedData::MissingMapping => {
            return Err(ExtractError::MissingDataMapping);
        }
        ResolvedData::Empty => {
            if target_size > 0 {
                return Err(ExtractError::MissingDataMapping);
            }
            on_bytes_written(0);
        }
        ResolvedData::Resident(bytes) => {
            // NTFS resident attributes are never LZNT1-compressed on disk.
            let take = usize::try_from(target_size).unwrap_or(bytes.len()).min(bytes.len());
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
            let cu_cfg = if encoding == DataEncoding::CompressedLznt1 {
                validate_compression_unit(compression_unit, session.bpb.bytes_per_cluster)
                    .map_err(|e| ExtractError::Parse(e.to_string()))?
            } else {
                None
            };

            let sector = reader.sector_size().max(512);
            let align = usize::try_from(sector.max(4096)).unwrap_or(4096);
            let sector_usize = usize::try_from(sector).unwrap_or(512);
            let chunk_cap = STREAM_CHUNK_MAX_BYTES - (STREAM_CHUNK_MAX_BYTES % sector_usize);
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
                        // All-sparse CU: emit zeros without touching disk.
                        bytes_written += write_zeros(writer, cu_need)?;
                    } else if cu_runs.iter().all(|r| r.lcn.is_some()) {
                        // Full-allocated CU with no trailing sparse run: stored uncompressed.
                        let mut cu_pos = 0u64;
                        let mut cu_cursor = DataRunCursor::new(&cu_runs);
                        while cu_pos < cu_need {
                            if cancel_flag.load(Ordering::SeqCst) {
                                return Err(ExtractError::Cancelled);
                            }
                            let Some((phys_opt, avail)) =
                                cu_cursor.map_offset(session.bpb.bytes_per_cluster, cu_pos)
                            else {
                                break;
                            };
                            let step = (cu_need - cu_pos).min(avail).min(chunk_cap as u64);
                            let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
                            if let Some(phys_off) = phys_opt {
                                let (w, bad) = write_phys_chunk_with_fallback(
                                    reader,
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
                        // Front-allocated + trailing-sparse CU: LZNT1-compressed.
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
                                reader,
                                &session.bpb,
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
                                        // Degrade only this corrupted CU without aborting the file.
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
                                    // Degrade only this unreadable CU without aborting the file.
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
                        run_cursor.map_offset(session.bpb.bytes_per_cluster, file_pos)
                    else {
                        break;
                    };
                    let step = (valid_len - file_pos).min(avail).min(chunk_cap as u64);
                    let step_usize = usize::try_from(step).unwrap_or(chunk_cap);
                    if let Some(phys_off) = phys_opt {
                        let (w, bad) = write_phys_chunk_with_fallback(
                            reader,
                            phys_off,
                            step_usize,
                            &mut staging,
                            writer,
                        )?;
                        bytes_written += w;
                        bad_bytes += bad;
                    } else {
                        // Sparse run: emit zeros directly without touching disk.
                        bytes_written += write_zeros(writer, step)?;
                    }
                    file_pos += step;
                    on_bytes_written(bytes_written);
                }
            }

            // Strictly zero-fill [valid_data_len..target_size] (and any short run tail).
            if bytes_written < target_size {
                bytes_written += write_zeros(writer, target_size - bytes_written)?;
                on_bytes_written(bytes_written);
            }
        }
    }

    Ok(ExtractReport {
        bytes_written,
        bad_bytes,
        fixup_degraded: resolved.fixup_degraded,
    })
}

/// On-demand 3-point SSD TRIM probe for a single entry, enforcing Patch #1 slot-reuse guard.
/// Returns `Ok(None)` for 0-byte or resident files.
pub fn probe_entry_trim_on_demand(
    session: &NtfsScanSession,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
) -> Result<Option<bool>, ExtractError> {
    let mft = MftTable::from_runs(session.mft_runs.clone(), session.mft_real_size, &session.bpb);
    let raw = mft.read_record(reader, entry.frn).map_err(|err| match err {
        ReadFault::Disconnected { message } => ExtractError::Disconnected(message),
        ReadFault::Cancelled => ExtractError::Cancelled,
        other => ExtractError::Io(other.to_string()),
    })?;
    let base = parse_mft_record_raw(&raw, entry.frn).map_err(|e| ExtractError::Parse(e.to_string()))?;
    if base.sequence_number != entry.sequence_number || base.is_in_use() || base.is_directory() {
        return Err(ExtractError::RecordReused {
            frn: entry.frn,
            expected_seq: entry.sequence_number,
            actual_seq: base.sequence_number,
            now_in_use: base.is_in_use(),
        });
    }
    let resolved = resolve_complete_record(&mft, reader, &session.bpb, base).map_err(|err| match err {
        MftParseError::ReadFailed(ReadFault::Disconnected { message }) => {
            ExtractError::Disconnected(message)
        }
        MftParseError::ReadFailed(ReadFault::Cancelled) => ExtractError::Cancelled,
        other => ExtractError::Parse(other.to_string()),
    })?;
    match resolved.data {
        ResolvedData::NonResident { ref runs, .. } if resolved.real_size > 0 => {
            Ok(Some(probe_suspected_trim(
                reader,
                &session.bpb,
                runs,
                resolved.real_size,
            )))
        }
        _ => Ok(None),
    }
}
