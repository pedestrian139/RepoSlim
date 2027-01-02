//! Pure Rust online NTFS right-shrink & right-grow engine with RAII freeze guard,
//! bounded O(1)-RAM tail evacuation, backup-VBR `+1` sector protection, and automatic
//! post-commit failure compensation.
//!
//! All Win32 IOCTLs are isolated behind [`VolumeResizeBackend`] so the entire state machine
//! and every fault-injection / compensation path runs 100% deterministically in memory.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use diskops_proto::{
    evaluate_rollback_policy, CompensationStatus, DiskOpKind, DiskOpPlan, DiskOpReceipt,
    HelperBitLockerStatus, PartitionShrinkPath, PartitionStyle, ProgressReporter, ResizeOpResult,
    ShrinkBlockerInfo, PLAN_VERSION,
};

use crate::block_device::{BlockDevice, LivePartitionInfo, LiveVolumeInfo, RollbackPathResolver};
use crate::guards::run_preflight_guards_with_snapshot;
use crate::snapshot_ops::{
    capture_metadata_snapshot, make_error_receipt, persist_snapshot_atomically,
};

/// Minimum safe NTFS partition length after online shrink (32 MiB).
pub const MIN_SAFE_NTFS_BYTES: u64 = 32 * 1024 * 1024;
/// Bounded single-window bitmap buffer size (2 MiB = 16,777,216 clusters = 64 GiB @ 4 KiB/cluster).
pub const BITMAP_WINDOW_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on bitmap window iterations (256 * 64 GiB = 16 TiB @ 4 KiB/cluster).
pub const MAX_BITMAP_WINDOWS: usize = 256;
/// Maximum distinct tail cluster LCNs sent per `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` call.
pub const MAX_LCN_LOOKUP_BATCH: usize = 64;
/// Maximum output buffer size for `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` (1 MiB).
pub const MAX_LOOKUP_OUTPUT_BYTES: usize = 1024 * 1024;
/// Maximum entries parsed from a single `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` linked list.
pub const MAX_LOOKUP_ENTRIES: usize = 256;
/// Maximum tail evacuation rounds before livelock circuit breaker aborts safely.
pub const MAX_EVACUATION_ROUNDS: u32 = 32;
/// Hard safety ceiling on evacuation rounds when each round makes forward progress.
pub const MAX_PROGRESSING_EVACUATION_ROUNDS: u32 = 4096;
/// Maximum consecutive rounds with zero tail-cluster reduction before stalling out.
pub const MAX_STALL_ROUNDS: u32 = 2;
/// Maximum clusters moved in a single `FSCTL_MOVE_FILE` call.
pub const MAX_MOVE_CLUSTERS_PER_CALL: u32 = 4096;
/// Win32 `ERROR_INVALID_PARAMETER` (87) — triggers optional `LegacyRawLayout` fallback.
pub const WIN32_ERROR_INVALID_PARAMETER: u32 = 87;

/// Win32 `LOOKUP_STREAM_FROM_CLUSTER_ENTRY_FLAG_*` bitmasks (from `winioctl.h`).
pub const LOOKUP_FLAG_PAGE_FILE: u32 = 0x0000_0001;
pub const LOOKUP_FLAG_DENY_DEFRAG_SET: u32 = 0x0000_0002;
pub const LOOKUP_FLAG_FS_SYSTEM_FILE: u32 = 0x0000_0004;
pub const LOOKUP_FLAG_TXF_SYSTEM_FILE: u32 = 0x0000_0008;
pub const LOOKUP_FLAG_SYSTEM_FILE: u32 = 0x0400_0000;

/// Structured backend error preserving exact Win32 error codes when available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendIoError {
    pub win32_code: Option<u32>,
    pub message: String,
}

impl BackendIoError {
    pub fn new(win32_code: Option<u32>, message: impl Into<String>) -> Self {
        Self {
            win32_code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for BackendIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.win32_code {
            Some(code) => write!(f, "{}（Win32 错误码 {code}）", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

/// Core NTFS volume geometry extracted from `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsVolumeGeometry {
    pub number_sectors: u64,
    pub total_clusters: u64,
    pub free_clusters: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
}

/// One bounded bitmap window returned by `FSCTL_GET_VOLUME_BITMAP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapWindow {
    pub starting_lcn: u64,
    /// Number of valid bits (clusters) covered inside `bytes`.
    pub valid_bits: u64,
    pub bytes: Vec<u8>,
}

/// One parsed entry from `FSCTL_LOOKUP_STREAM_FROM_CLUSTER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamClusterMatch {
    pub cluster: u64,
    pub flags: u32,
    pub file_name: String,
}

/// One non-sparse contiguous cluster extent from `FSCTL_GET_RETRIEVAL_POINTERS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileClusterExtent {
    pub vcn: u64,
    pub lcn: u64,
    pub cluster_count: u64,
}

/// RAII token representing an open online NTFS volume handle (no lock, no dismount).
pub trait OnlineVolumeHandle: Any + Send {
    fn volume_guid_path(&self) -> &str;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// Abstraction separating Stage 3A online shrink/grow state machines from Win32 IOCTLs.
pub trait VolumeResizeBackend {
    fn open_volume_online(
        &mut self,
        volume: &LiveVolumeInfo,
    ) -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError>;

    fn get_ntfs_volume_data(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
    ) -> Result<NtfsVolumeGeometry, BackendIoError>;

    fn get_volume_bitmap_window(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        start_lcn: u64,
        max_window_bytes: usize,
    ) -> Result<BitmapWindow, BackendIoError>;

    fn lookup_streams_from_clusters(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        lcns: &[u64],
    ) -> Result<Vec<StreamClusterMatch>, BackendIoError>;

    fn get_file_extents(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
    ) -> Result<Vec<FileClusterExtent>, BackendIoError>;

    fn move_file_clusters(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
        starting_vcn: u64,
        target_lcn: u64,
        cluster_count: u32,
    ) -> Result<(), BackendIoError>;

    fn shrink_prepare(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError>;

    fn shrink_commit(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError>;

    fn shrink_abort(&mut self, vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError>;

    fn extend_volume(
        &mut self,
        vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError>;

    fn grow_partition(
        &mut self,
        partition_number: u32,
        bytes_to_grow: i64,
    ) -> Result<(), BackendIoError>;

    fn set_partition_length_legacy_raw_layout(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_partition_length: u64,
    ) -> Result<(), BackendIoError>;

    fn query_partition_length(&mut self, partition_number: u32) -> Result<u64, BackendIoError>;
}

/// Stub backend used by Stage 2 `execute_plan` compatibility wrapper (never executes resizes).
pub struct UnsupportedResizeBackend;

impl VolumeResizeBackend for UnsupportedResizeBackend {
    fn open_volume_online(
        &mut self,
        _volume: &LiveVolumeInfo,
    ) -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用在线缩扩后端"))
    }
    fn get_ntfs_volume_data(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
    ) -> Result<NtfsVolumeGeometry, BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn get_volume_bitmap_window(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _start_lcn: u64,
        _max_window_bytes: usize,
    ) -> Result<BitmapWindow, BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn lookup_streams_from_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _lcns: &[u64],
    ) -> Result<Vec<StreamClusterMatch>, BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn get_file_extents(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _rel_path: &str,
    ) -> Result<Vec<FileClusterExtent>, BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn move_file_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _rel_path: &str,
        _starting_vcn: u64,
        _target_lcn: u64,
        _cluster_count: u32,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn shrink_prepare(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn shrink_commit(&mut self, _vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn shrink_abort(&mut self, _vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn extend_volume(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        _new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn grow_partition(
        &mut self,
        _partition_number: u32,
        _bytes_to_grow: i64,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn set_partition_length_legacy_raw_layout(
        &mut self,
        _partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        _new_partition_length: u64,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
    fn query_partition_length(&mut self, _partition_number: u32) -> Result<u64, BackendIoError> {
        Err(BackendIoError::new(None, "unsupported"))
    }
}

// ============================================================================
// Pure Stream Lookup & Bitmap Window Helpers (Bounded O(1) Memory)
// ============================================================================

/// Parses raw `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` output bytes with strict monotonic
/// `OffsetToNext` and `MAX_LOOKUP_ENTRIES` bounds.
pub fn parse_lookup_stream_output(buf: &[u8]) -> (Vec<StreamClusterMatch>, u32) {
    const OUTPUT_HEADER_LEN: usize = 12;
    const ENTRY_FILENAME_OFF: usize = 24;

    if buf.len() < OUTPUT_HEADER_LEN {
        return (Vec::new(), 0);
    }
    let first_offset = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let num_matches = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let buffer_size_required = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);

    if first_offset == 0 || num_matches == 0 || first_offset >= buf.len() {
        return (Vec::new(), buffer_size_required);
    }

    let mut entries = Vec::new();
    let mut cursor = first_offset;
    let max_walk = num_matches.min(MAX_LOOKUP_ENTRIES);

    for _ in 0..max_walk {
        let Some(entry_hdr_end) = cursor.checked_add(ENTRY_FILENAME_OFF) else {
            break;
        };
        if entry_hdr_end > buf.len() {
            break;
        }
        let offset_to_next = u32::from_le_bytes([
            buf[cursor],
            buf[cursor + 1],
            buf[cursor + 2],
            buf[cursor + 3],
        ]) as usize;
        let flags = u32::from_le_bytes([
            buf[cursor + 4],
            buf[cursor + 5],
            buf[cursor + 6],
            buf[cursor + 7],
        ]);
        let cluster_i64 = i64::from_le_bytes([
            buf[cursor + 16],
            buf[cursor + 17],
            buf[cursor + 18],
            buf[cursor + 19],
            buf[cursor + 20],
            buf[cursor + 21],
            buf[cursor + 22],
            buf[cursor + 23],
        ]);
        let cluster = u64::try_from(cluster_i64).unwrap_or(0);

        let name_end_limit = if offset_to_next > ENTRY_FILENAME_OFF {
            cursor
                .checked_add(offset_to_next)
                .map_or(buf.len(), |end| end.min(buf.len()))
        } else {
            buf.len()
        };

        let name_bytes = &buf[entry_hdr_end..name_end_limit];
        let mut units = Vec::with_capacity(name_bytes.len() / 2);
        for chunk in name_bytes.as_chunks::<2>().0 {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        let file_name = String::from_utf16_lossy(&units).trim().to_string();
        entries.push(StreamClusterMatch {
            cluster,
            flags,
            file_name,
        });

        if offset_to_next == 0 {
            break;
        }
        let Some(next_cursor) = cursor.checked_add(offset_to_next) else {
            break;
        };
        if next_cursor <= cursor || next_cursor >= buf.len() {
            break;
        }
        cursor = next_cursor;
    }

    (entries, buffer_size_required)
}

/// Normalizes a stream name returned by `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` into a volume-relative
/// path suitable for `CreateFileW` (`\\?\Volume{GUID}\<rel_path>`).
pub fn normalize_stream_open_path(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip trailing NTFS attribute suffixes such as `::$DATA`, `::$INDEX_ALLOCATION`, `::$BITMAP`.
    let base = if let Some(idx) = trimmed.find("::") {
        &trimmed[..idx]
    } else if let Some(stripped) = trimmed.strip_suffix(":$DATA") {
        stripped
    } else {
        trimmed
    };
    base.trim_start_matches(['\\', '/']).replace('/', "\\")
}

/// Splits a stream path into normalized lowercase volume-root path components,
/// stripping NTFS attribute suffixes (`::$DATA`, `:$J:$DATA`, etc.) from each component.
fn normalized_volume_root_components(raw_path: &str) -> Vec<String> {
    raw_path
        .trim()
        .replace('/', "\\")
        .to_ascii_lowercase()
        .trim_start_matches('\\')
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let no_double = seg.split("::").next().unwrap_or(seg);
            no_double.split(':').next().unwrap_or(no_double).to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// Returns `(is_immovable_system, reason)` for a stream returned by `FSCTL_LOOKUP_STREAM_FROM_CLUSTER`.
pub fn classify_tail_stream(raw_path: &str, flags: u32) -> (bool, String) {
    let comps = normalized_volume_root_components(raw_path);
    let is_root_page_or_swap = comps.len() == 1
        && matches!(comps[0].as_str(), "pagefile.sys" | "swapfile.sys");
    let is_root_hiber = comps.len() == 1 && comps[0] == "hiberfil.sys";
    let is_root_svi = comps.first().map(String::as_str) == Some("system volume information");
    let is_root_ntfs_meta = matches!(
        comps.as_slice(),
        [c] if matches!(
            c.as_str(),
            "$mft"
                | "$mftmirr"
                | "$logfile"
                | "$volume"
                | "$attrdef"
                | "$bitmap"
                | "$boot"
                | "$badclus"
                | "$secure"
                | "$upcase"
                | "$usnjrnl"
        )
    ) || comps.first().map(String::as_str) == Some("$extend");

    if (flags & LOOKUP_FLAG_PAGE_FILE) != 0 || is_root_page_or_swap {
        return (
            true,
            "Windows 虚拟内存分页/交换文件锁定在卷尾，不可在线搬移".to_string(),
        );
    }
    if is_root_hiber {
        return (
            true,
            "Windows 休眠镜像 hiberfil.sys 锁定在卷尾，不可在线搬移".to_string(),
        );
    }
    if (flags & (LOOKUP_FLAG_FS_SYSTEM_FILE | LOOKUP_FLAG_TXF_SYSTEM_FILE)) != 0
        || is_root_ntfs_meta
    {
        return (
            true,
            "NTFS 核心系统元数据（如 $MFT/$LogFile/$Bitmap/$Secure/$UsnJrnl）位于卷尾，不可移动"
                .to_string(),
        );
    }
    if is_root_svi {
        return (
            true,
            "System Volume Information（卷影副本/系统还原）锁定在卷尾，不可在线搬移".to_string(),
        );
    }
    if (flags & (LOOKUP_FLAG_DENY_DEFRAG_SET | LOOKUP_FLAG_SYSTEM_FILE)) != 0 {
        return (
            true,
            "系统已对该文件/流设置不可碎片整理标记（UNMOVABLE / SYSTEM_FILE）".to_string(),
        );
    }
    // Named NTFS alternate data streams (other than default `::$DATA`) cannot be reliably opened
    // via plain file path without ADS stream-type handling; treat conservatively as non-movable.
    let base_check = raw_path.split("::").next().unwrap_or(raw_path);
    if base_check.contains(':') {
        return (
            true,
            "检测到命名 NTFS 备用数据流（ADS），保守中止以避免破坏流元数据".to_string(),
        );
    }
    (false, "普通可移动文件/目录".to_string())
}

fn bit_is_allocated(window: &BitmapWindow, lcn: u64) -> bool {
    if lcn < window.starting_lcn {
        return false;
    }
    let rel = lcn - window.starting_lcn;
    if rel >= window.valid_bits {
        return false;
    }
    let byte_idx = (rel / 8) as usize;
    let bit_idx = (rel % 8) as u8;
    byte_idx < window.bytes.len() && (window.bytes[byte_idx] & (1u8 << bit_idx)) != 0
}

/// Summary returned by bounded tail bitmap scanning.
pub struct TailScanSummary {
    pub allocated_clusters: u64,
    pub highest_allocated_lcn: Option<u64>,
    pub sample_lcns: Vec<u64>,
    pub truncated: bool,
}

/// Scans `[cutoff_lcn, total_clusters)` in bounded `BITMAP_WINDOW_BYTES` windows.
pub fn scan_tail_bitmap_bounded(
    backend: &mut dyn VolumeResizeBackend,
    vol: &mut dyn OnlineVolumeHandle,
    cutoff_lcn: u64,
    total_clusters: u64,
    max_samples: usize,
) -> Result<TailScanSummary, BackendIoError> {
    let mut allocated_clusters = 0u64;
    let mut highest_allocated_lcn: Option<u64> = None;
    let mut sample_lcns = Vec::new();
    let mut cursor = cutoff_lcn;
    let window_span_clusters = (BITMAP_WINDOW_BYTES as u64).saturating_mul(8);
    let mut reached_end = cursor >= total_clusters;

    for _ in 0..MAX_BITMAP_WINDOWS {
        if cursor >= total_clusters {
            reached_end = true;
            break;
        }
        let aligned_start = (cursor / 8) * 8;
        let win = backend.get_volume_bitmap_window(vol, aligned_start, BITMAP_WINDOW_BYTES)?;
        if win.valid_bits == 0 || win.bytes.is_empty() {
            break;
        }
        let win_end = win
            .starting_lcn
            .saturating_add(win.valid_bits)
            .min(total_clusters);
        let range_start = cursor.max(win.starting_lcn);
        if range_start >= win_end {
            let next = cursor.saturating_add(window_span_clusters);
            if next <= cursor {
                break;
            }
            cursor = next;
            continue;
        }

        let mut in_run = false;
        let mut lcn = range_start;
        while lcn < win_end {
            if bit_is_allocated(&win, lcn) {
                allocated_clusters = allocated_clusters.saturating_add(1);
                highest_allocated_lcn = Some(lcn);
                if !in_run && sample_lcns.len() < max_samples {
                    sample_lcns.push(lcn);
                }
                in_run = true;
            } else {
                in_run = false;
            }
            lcn += 1;
        }

        if win_end >= total_clusters {
            reached_end = true;
            break;
        }
        cursor = win_end;
    }

    let truncated = !reached_end && cursor < total_clusters;
    Ok(TailScanSummary {
        allocated_clusters,
        highest_allocated_lcn,
        sample_lcns,
        truncated,
    })
}

fn collect_free_runs_below_bounded(
    backend: &mut dyn VolumeResizeBackend,
    vol: &mut dyn OnlineVolumeHandle,
    cutoff_lcn: u64,
    needed_clusters: u64,
) -> Result<(u64, Vec<(u64, u64)>), BackendIoError> {
    let mut total_free = 0u64;
    let mut runs = Vec::new();
    let mut cursor = 0u64;
    const MAX_FREE_RUNS: usize = 4096;

    for _ in 0..MAX_BITMAP_WINDOWS {
        if cursor >= cutoff_lcn {
            break;
        }
        let win = backend.get_volume_bitmap_window(vol, cursor, BITMAP_WINDOW_BYTES)?;
        if win.valid_bits == 0 || win.bytes.is_empty() {
            break;
        }
        let win_end = win
            .starting_lcn
            .saturating_add(win.valid_bits)
            .min(cutoff_lcn);
        let range_start = cursor.max(win.starting_lcn);
        if range_start >= win_end {
            break;
        }

        let mut run_start: Option<u64> = None;
        for lcn in range_start..win_end {
            if !bit_is_allocated(&win, lcn) {
                total_free = total_free.saturating_add(1);
                if run_start.is_none() {
                    run_start = Some(lcn);
                }
            } else if let Some(s) = run_start.take() {
                if runs.len() < MAX_FREE_RUNS {
                    runs.push((s, lcn - s));
                }
            }
        }
        if let Some(s) = run_start {
            if runs.len() < MAX_FREE_RUNS {
                runs.push((s, win_end - s));
            }
        }
        if win_end >= cutoff_lcn || (runs.len() >= MAX_FREE_RUNS && total_free >= needed_clusters) {
            break;
        }
        cursor = win_end;
    }

    Ok((total_free, runs))
}

/// Computes a conservative minimum partition length (bytes) strictly past `highest_lcn + 1`,
/// aligned up to `bytes_per_cluster`, plus 1 backup VBR sector where applicable.
fn compute_conservative_min_partition_len(
    highest_lcn: Option<u64>,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
) -> Option<u64> {
    let lcn = highest_lcn?;
    let bpc = u64::from(bytes_per_cluster);
    let bps = u64::from(bytes_per_sector);
    let data_bytes = lcn.checked_add(1)?.checked_mul(bpc)?;
    let with_backup_vbr = data_bytes.checked_add(bps)?;
    let rem = with_backup_vbr % bpc;
    if rem == 0 {
        Some(with_backup_vbr)
    } else {
        with_backup_vbr.checked_add(bpc - rem)
    }
}

// ============================================================================
// RAII ShrinkPrepareGuard (guarantees ShrinkAbort on every un-committed exit)
// ============================================================================

struct ShrinkPrepareGuard<'a> {
    backend: &'a mut dyn VolumeResizeBackend,
    vol: Box<dyn OnlineVolumeHandle>,
    armed: bool,
}

impl<'a> ShrinkPrepareGuard<'a> {
    fn prepare(
        backend: &'a mut dyn VolumeResizeBackend,
        mut vol: Box<dyn OnlineVolumeHandle>,
        new_number_of_sectors: u64,
    ) -> Result<Self, BackendIoError> {
        backend.shrink_prepare(vol.as_mut(), new_number_of_sectors)?;
        Ok(Self {
            backend,
            vol,
            armed: true,
        })
    }

    fn commit(&mut self) -> Result<(), BackendIoError> {
        self.backend.shrink_commit(self.vol.as_mut())?;
        self.armed = false;
        Ok(())
    }

    fn abort_now(&mut self) {
        if self.armed {
            let _ = self.backend.shrink_abort(self.vol.as_mut());
            self.armed = false;
        }
    }

    fn parts_mut(&mut self) -> (&mut dyn VolumeResizeBackend, &mut dyn OnlineVolumeHandle) {
        (self.backend, self.vol.as_mut())
    }
}

impl Drop for ShrinkPrepareGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.backend.shrink_abort(self.vol.as_mut());
            self.armed = false;
        }
    }
}

// ============================================================================
// Shared Snapshot + Error Receipt Helpers
// ============================================================================

fn capture_and_persist_auto_snapshot<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: &crate::block_device::LiveDiskInspection,
) -> Result<String, String> {
    let backup_path_str = plan
        .backup_path
        .as_deref()
        .ok_or_else(|| "在线扩缩操作缺少自动快照 backup_path".to_string())?;
    let (encoded, snapshot) = capture_metadata_snapshot(plan, device, live)?;
    persist_snapshot_atomically(Path::new(backup_path_str), &encoded, &snapshot.file_sha256)?;
    Ok(snapshot.file_sha256)
}

#[allow(clippy::too_many_arguments)]
fn make_resize_error_receipt(
    plan: &DiskOpPlan,
    stage: &str,
    error_code: &str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    diagnostics: Option<diskops_proto::DiskOpDiagnostics>,
    snapshot_sha256: Option<String>,
    resize_result: Option<ResizeOpResult>,
) -> DiskOpReceipt {
    let mut receipt = make_error_receipt(
        plan,
        stage,
        error_code,
        message,
        bitlocker_status,
        warnings,
        diagnostics,
    );
    receipt.snapshot_sha256 = snapshot_sha256;
    receipt.resize_result = resize_result;
    receipt
}

fn find_target_part_and_vol(
    live: &crate::block_device::LiveDiskInspection,
    partition_number: u32,
    expected_starting_offset: u64,
) -> Option<(&LivePartitionInfo, &LiveVolumeInfo)> {
    let part = live
        .partitions
        .iter()
        .find(|p| p.partition_number == partition_number)?;
    let vol = live
        .volumes
        .iter()
        .find(|v| v.starting_offset == expected_starting_offset)?;
    Some((part, vol))
}

fn build_blockers_from_matches(
    matches: &[StreamClusterMatch],
    fallback_lcn: Option<u64>,
) -> Vec<ShrinkBlockerInfo> {
    let mut seen: BTreeMap<String, ShrinkBlockerInfo> = BTreeMap::new();
    for m in matches {
        let name = if m.file_name.is_empty() {
            format!("<unknown cluster LCN {}>", m.cluster)
        } else {
            m.file_name.clone()
        };
        let (is_immovable, reason) = classify_tail_stream(&name, m.flags);
        seen.entry(name.to_ascii_lowercase())
            .and_modify(|e| {
                if m.cluster > e.highest_lcn {
                    e.highest_lcn = m.cluster;
                }
                e.flags |= m.flags;
                e.is_immovable_system |= is_immovable;
            })
            .or_insert(ShrinkBlockerInfo {
                path: name,
                highest_lcn: m.cluster,
                flags: m.flags,
                is_immovable_system: is_immovable,
                reason,
            });
    }
    if seen.is_empty() {
        if let Some(lcn) = fallback_lcn {
            seen.insert(
                "unknown".to_string(),
                ShrinkBlockerInfo {
                    path: format!("<未解析尾区簇 LCN {lcn}>"),
                    highest_lcn: lcn,
                    flags: 0,
                    is_immovable_system: true,
                    reason: "尾区存在已占用簇但无法通过 FSCTL_LOOKUP_STREAM_FROM_CLUSTER 解析文件名"
                        .to_string(),
                },
            );
        }
    }
    seen.into_values().collect()
}

// ============================================================================
// Online Right-Shrink Engine (Stage 0 EXP-1 / EXP-2 Contract)
// ============================================================================

pub fn execute_online_shrink<D, R, V>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &R,
    backend: &mut V,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
{
    execute_online_shrink_with_pre_snapshot(plan, device, resolver, backend, progress, None)
}

pub(crate) fn execute_online_shrink_with_pre_snapshot<D, R, V>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &R,
    backend: &mut V,
    progress: &ProgressReporter,
    pre_captured_snapshot_sha256: Option<&str>,
) -> DiskOpReceipt
where
    D: BlockDevice,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
{
    let DiskOpKind::OnlineShrinkPartition {
        partition_number,
        expected_starting_offset,
        expected_partition_length,
        target_partition_length,
        max_move_clusters_budget,
        allow_legacy_layout_fallback,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "内部调度错误：非 OnlineShrinkPartition 操作".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };
    let partition_number = *partition_number;
    let expected_starting_offset = *expected_starting_offset;
    let expected_partition_length = *expected_partition_length;
    let target_partition_length = *target_partition_length;
    let max_move_clusters_budget = *max_move_clusters_budget;
    let allow_legacy_layout_fallback = *allow_legacy_layout_fallback;

    progress.report("preflight", 2.0, 0, expected_partition_length, 0, "正在执行安全护栏预检…");
    let preflight = match run_preflight_guards_with_snapshot(plan, device, None) {
        Ok(outcome) => outcome,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };

    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let mut warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;
    let other_encrypted_or_unknown = preflight.disk_has_other_encrypted_or_unknown_volume;

    let Some((_target_part, target_vol)) =
        find_target_part_and_vol(&live, partition_number, expected_starting_offset)
    else {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            "未定位到目标分区或其对应的联机卷".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    let target_vol_cloned = target_vol.clone();

    // Enforce rollback path policy against ONLY the target volume (allows same-disk unaffected
    // online volumes and cross-disk volumes; strictly forbids self-backup & reparse/symlink).
    let Some(backup_path_str) = plan.backup_path.as_deref() else {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "MISSING_BACKUP_PATH",
            "OnlineShrinkPartition 必须提供自动快照 backup_path".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    let rb_ctx = match resolver.resolve_backup_path(
        Path::new(backup_path_str),
        plan.target_disk_number,
        std::slice::from_ref(&target_vol_cloned),
    ) {
        Ok(c) => c,
        Err(e) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                e,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &rb_ctx) {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "ROLLBACK_POLICY_REJECTED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Geometry validation using live NTFS metadata.
    let pre_ntfs = {
        let mut vh = match backend.open_volume_online(&target_vol_cloned) {
            Ok(h) => h,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "open_volume",
                    "OPEN_VOLUME_FAILED",
                    format!("打开目标卷失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        };
        match backend.get_ntfs_volume_data(vh.as_mut()) {
            Ok(g) => g,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "geometry",
                    "NTFS_GEOMETRY_FAILED",
                    format!("读取 FSCTL_GET_NTFS_VOLUME_DATA 失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    };

    let bps = u64::from(pre_ntfs.bytes_per_sector);
    let bpc = u64::from(pre_ntfs.bytes_per_cluster);
    if pre_ntfs.bytes_per_sector != live.logical_sector_size
        || bps == 0
        || bpc < bps
        || !bpc.is_multiple_of(bps)
    {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_NTFS_GEOMETRY",
            format!(
                "NTFS 扇区/簇几何异常（bps={}, logical_sector={}, bpc={}）",
                pre_ntfs.bytes_per_sector, live.logical_sector_size, pre_ntfs.bytes_per_cluster
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if target_partition_length >= expected_partition_length
        || target_partition_length < MIN_SAFE_NTFS_BYTES
        || !target_partition_length.is_multiple_of(bps)
        || !target_partition_length.is_multiple_of(bpc)
    {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_SHRINK_TARGET",
            format!(
                "目标收缩长度({target_partition_length})必须小于原长度({expected_partition_length})、>= {MIN_SAFE_NTFS_BYTES}B 且同时对齐扇区({bps}B)与簇({bpc}B)"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Reserve +1 trailing sector inside the partition for the NTFS backup boot sector (VBR).
    let target_part_sectors = target_partition_length / bps;
    let Some(prepare_sectors) = target_part_sectors.checked_sub(1) else {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_SHRINK_TARGET",
            "目标扇区数下溢".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    let spc = bpc / bps;
    let cutoff_lcn = prepare_sectors / spc;
    // Ensure NTFS commit never exceeds backup VBR boundary when rounded to cluster boundary.
    let aligned_prepare_sectors = cutoff_lcn.saturating_mul(spc);
    if aligned_prepare_sectors == 0 || aligned_prepare_sectors >= pre_ntfs.number_sectors {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_SHRINK_TARGET",
            format!(
                "目标 NTFS 扇区数({aligned_prepare_sectors})未小于当前扇区数({})",
                pre_ntfs.number_sectors
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    // Mandatory automatic metadata snapshot BEFORE any volume freeze or write (reused when
    // orchestrated by Stage 3B `ReclaimRightPartitionToLeft`).
    let snapshot_sha256 = if let Some(existing_sha) = pre_captured_snapshot_sha256 {
        existing_sha.to_string()
    } else {
        progress.report("creating_snapshot", 8.0, 0, expected_partition_length, 0, "正在自动捕获并核验 .rslim-diskbak 元数据快照…");
        match capture_and_persist_auto_snapshot(plan, device, &live) {
            Ok(sha) => sha,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "AUTO_SNAPSHOT_FAILED",
                    format!("自动元数据快照落盘失败，已中止（零磁盘写入）：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    };

    // Step 1: Open target volume online (NO lock, NO dismount) and enter ShrinkPrepareGuard.
    progress.report("preparing_shrink", 15.0, 0, expected_partition_length, 0, "正在调用 FSCTL_SHRINK_VOLUME(ShrinkPrepare) 冻结尾区…");
    let online_vh = match backend.open_volume_online(&target_vol_cloned) {
        Ok(h) => h,
        Err(e) => {
            return make_resize_error_receipt(
                plan,
                "shrink_prepare",
                "OPEN_VOLUME_FAILED",
                format!("打开目标卷失败：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                None,
            );
        }
    };

    let mut guard = match ShrinkPrepareGuard::prepare(backend, online_vh, aligned_prepare_sectors) {
        Ok(g) => g,
        Err(e) => {
            return make_resize_error_receipt(
                plan,
                "shrink_prepare",
                "SHRINK_PREPARE_FAILED",
                format!("FSCTL_SHRINK_VOLUME(ShrinkPrepare) 失败：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                None,
            );
        }
    };

    // Step 2: Bounded tail evacuation loop distinguishing steady progress from stalls.
    let mut total_moved_clusters = 0u64;
    let mut initial_tail_clusters = 0u64;
    let mut min_tail_clusters = u64::MAX;
    let mut stall_rounds = 0u32;
    let mut any_bitmap_truncated = false;

    for round in 0..MAX_PROGRESSING_EVACUATION_ROUNDS {
        let scan = {
            let (b, v) = guard.parts_mut();
            scan_tail_bitmap_bounded(
                b,
                v,
                cutoff_lcn,
                pre_ntfs.total_clusters,
                MAX_LCN_LOOKUP_BATCH,
            )
        };
        let scan = match scan {
            Ok(s) => s,
            Err(e) => {
                guard.abort_now();
                return make_resize_error_receipt(
                    plan,
                    "evacuating_tail",
                    "BITMAP_SCAN_FAILED",
                    format!("扫描尾区位图失败（已 ShrinkAbort 解冻）：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snapshot_sha256),
                    None,
                );
            }
        };

        if scan.truncated {
            any_bitmap_truncated = true;
        }
        if round == 0 {
            initial_tail_clusters = scan.allocated_clusters;
        }
        if scan.allocated_clusters == 0 {
            break;
        }

        let (free_below, mut free_runs) = {
            let (b, v) = guard.parts_mut();
            match collect_free_runs_below_bounded(b, v, cutoff_lcn, scan.allocated_clusters) {
                Ok(pair) => pair,
                Err(e) => {
                    guard.abort_now();
                    return make_resize_error_receipt(
                        plan,
                        "evacuating_tail",
                        "BITMAP_SCAN_FAILED",
                        format!("扫描前区空闲簇位图失败（已 ShrinkAbort 解冻）：{e}"),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                        Some(snapshot_sha256),
                        None,
                    );
                }
            }
        };

        if free_below < scan.allocated_clusters {
            let matches = {
                let (b, v) = guard.parts_mut();
                b.lookup_streams_from_clusters(v, &scan.sample_lcns)
                    .unwrap_or_default()
            };
            let blockers = build_blockers_from_matches(&matches, scan.highest_allocated_lcn);
            let min_len = compute_conservative_min_partition_len(
                scan.highest_allocated_lcn,
                pre_ntfs.bytes_per_sector,
                pre_ntfs.bytes_per_cluster,
            );
            guard.abort_now();
            return make_resize_error_receipt(
                plan,
                "evacuating_tail",
                "INSUFFICIENT_FREE_SPACE",
                format!(
                    "截断线前空闲簇({free_below})不足以容纳尾区已占用簇({})，已 ShrinkAbort 解冻",
                    scan.allocated_clusters
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: expected_partition_length,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: pre_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: total_moved_clusters,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                    blockers,
                    conservative_min_partition_length: min_len,
                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                }),
            );
        }

        let matches = {
            let (b, v) = guard.parts_mut();
            b.lookup_streams_from_clusters(v, &scan.sample_lcns)
        };
        let matches = match matches {
            Ok(m) => m,
            Err(e) => {
                let min_len = compute_conservative_min_partition_len(
                    scan.highest_allocated_lcn,
                    pre_ntfs.bytes_per_sector,
                    pre_ntfs.bytes_per_cluster,
                );
                let blockers = build_blockers_from_matches(&[], scan.highest_allocated_lcn);
                guard.abort_now();
                return make_resize_error_receipt(
                    plan,
                    "evacuating_tail",
                    "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL",
                    format!("FSCTL_LOOKUP_STREAM_FROM_CLUSTER 失败（已 ShrinkAbort 解冻）：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snapshot_sha256),
                    Some(ResizeOpResult {
                        partition_number,
                        starting_offset: expected_starting_offset,
                        partition_length_before: expected_partition_length,
                        partition_length_after: expected_partition_length,
                        ntfs_sectors_before: pre_ntfs.number_sectors,
                        ntfs_sectors_after: pre_ntfs.number_sectors,
                        bytes_per_sector: pre_ntfs.bytes_per_sector,
                        bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                        moved_clusters: total_moved_clusters,
                        shrink_path: PartitionShrinkPath::NotApplicable,
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                        blockers,
                        conservative_min_partition_length: min_len,
                        bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                    }),
                );
            }
        };

        let blockers = build_blockers_from_matches(&matches, scan.highest_allocated_lcn);
        let has_immovable = blockers.iter().any(|b| b.is_immovable_system);
        if has_immovable {
            let min_len = compute_conservative_min_partition_len(
                scan.highest_allocated_lcn,
                pre_ntfs.bytes_per_sector,
                pre_ntfs.bytes_per_cluster,
            );
            guard.abort_now();
            return make_resize_error_receipt(
                plan,
                "evacuating_tail",
                "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL",
                format!(
                    "检测到 {} 个不可移动系统元数据/钉子户位于截断线后，已 ShrinkAbort 安全解冻",
                    blockers.iter().filter(|b| b.is_immovable_system).count()
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: expected_partition_length,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: pre_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: total_moved_clusters,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: CompensationStatus::None,
                    compensation_detail: None,
                    blockers,
                    conservative_min_partition_length: min_len,
                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                }),
            );
        }

        // Stall / livelock check before starting another move pass.
        if scan.allocated_clusters >= min_tail_clusters {
            stall_rounds += 1;
            if stall_rounds >= MAX_STALL_ROUNDS {
                let min_len = compute_conservative_min_partition_len(
                    scan.highest_allocated_lcn,
                    pre_ntfs.bytes_per_sector,
                    pre_ntfs.bytes_per_cluster,
                );
                guard.abort_now();
                return make_resize_error_receipt(
                    plan,
                    "evacuating_tail",
                    "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL",
                    "尾区搬移连续多轮无进展（疑似活跃写入或锁定文件），已触发防活锁熔断并 ShrinkAbort 解冻"
                        .to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snapshot_sha256),
                    Some(ResizeOpResult {
                        partition_number,
                        starting_offset: expected_starting_offset,
                        partition_length_before: expected_partition_length,
                        partition_length_after: expected_partition_length,
                        ntfs_sectors_before: pre_ntfs.number_sectors,
                        ntfs_sectors_after: pre_ntfs.number_sectors,
                        bytes_per_sector: pre_ntfs.bytes_per_sector,
                        bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                        moved_clusters: total_moved_clusters,
                        shrink_path: PartitionShrinkPath::NotApplicable,
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                        blockers,
                        conservative_min_partition_length: min_len,
                        bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                    }),
                );
            }
        } else {
            min_tail_clusters = scan.allocated_clusters;
            stall_rounds = 0;
        }

        let mut unique_paths = BTreeSet::new();
        for m in &matches {
            let rel = normalize_stream_open_path(&m.file_name);
            if !rel.is_empty() {
                unique_paths.insert(rel);
            }
        }

        let mut round_moved = 0u64;
        for rel_path in unique_paths {
            let extents = {
                let (b, v) = guard.parts_mut();
                match b.get_file_extents(v, &rel_path) {
                    Ok(e) => e,
                    Err(_) => {
                        continue;
                    }
                }
            };
            for ext in extents {
                // Skip sparse/empty extents and extents completely below cutoff_lcn.
                let Some(ext_end) = ext.lcn.checked_add(ext.cluster_count) else {
                    continue;
                };
                if ext_end <= cutoff_lcn || ext.cluster_count == 0 {
                    continue;
                }
                // If an extent straddles cutoff_lcn, relocate ONLY the tail suffix `[cutoff_lcn, ext_end)`.
                let slice_offset = cutoff_lcn.saturating_sub(ext.lcn);
                let mut cur_vcn = ext.vcn.saturating_add(slice_offset);
                let mut remaining = ext.cluster_count.saturating_sub(slice_offset);

                while remaining > 0 {
                    if let Some(budget) = max_move_clusters_budget {
                        if total_moved_clusters >= budget {
                            let min_len = compute_conservative_min_partition_len(
                                scan.highest_allocated_lcn,
                                pre_ntfs.bytes_per_sector,
                                pre_ntfs.bytes_per_cluster,
                            );
                            guard.abort_now();
                            return make_resize_error_receipt(
                                plan,
                                "evacuating_tail",
                                "SHRINK_MOVE_BUDGET_EXCEEDED",
                                format!(
                                    "尾区搬移簇数已达预算上限（{budget}），已 ShrinkAbort 解冻"
                                ),
                                bitlocker_status,
                                warnings,
                                Some(diagnostics),
                                Some(snapshot_sha256),
                                Some(ResizeOpResult {
                                    partition_number,
                                    starting_offset: expected_starting_offset,
                                    partition_length_before: expected_partition_length,
                                    partition_length_after: expected_partition_length,
                                    ntfs_sectors_before: pre_ntfs.number_sectors,
                                    ntfs_sectors_after: pre_ntfs.number_sectors,
                                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                                    moved_clusters: total_moved_clusters,
                                    shrink_path: PartitionShrinkPath::NotApplicable,
                                    compensation: CompensationStatus::None,
                                    compensation_detail: None,
                                    blockers,
                                    conservative_min_partition_length: min_len,
                                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                                }),
                            );
                        }
                    }

                    let Some(run_idx) = free_runs.iter().position(|(_, len)| *len > 0) else {
                        break;
                    };
                    let (dest_lcn, avail) = free_runs[run_idx];
                    let mut take = remaining
                        .min(avail)
                        .min(u64::from(MAX_MOVE_CLUSTERS_PER_CALL));
                    if let Some(budget) = max_move_clusters_budget {
                        take = take.min(budget.saturating_sub(total_moved_clusters));
                    }
                    if take == 0 {
                        break;
                    }
                    let move_res = {
                        let (b, v) = guard.parts_mut();
                        b.move_file_clusters(v, &rel_path, cur_vcn, dest_lcn, take as u32)
                    };
                    if move_res.is_err() {
                        break;
                    }
                    free_runs[run_idx].0 = free_runs[run_idx].0.saturating_add(take);
                    free_runs[run_idx].1 = free_runs[run_idx].1.saturating_sub(take);
                    if free_runs[run_idx].1 == 0 {
                        free_runs.remove(run_idx);
                    }
                    cur_vcn = cur_vcn.saturating_add(take);
                    remaining = remaining.saturating_sub(take);
                    round_moved = round_moved.saturating_add(take);
                    total_moved_clusters = total_moved_clusters.saturating_add(take);

                    let pct = if initial_tail_clusters > 0 {
                        let ratio = (total_moved_clusters as f32 / initial_tail_clusters as f32)
                            .clamp(0.0, 1.0);
                        15.0 + ratio * 60.0
                    } else {
                        75.0
                    };
                    progress.report(
                        "evacuating_tail",
                        pct,
                        total_moved_clusters.saturating_mul(bpc),
                        initial_tail_clusters.saturating_mul(bpc),
                        total_moved_clusters,
                        format!("正在搬移尾区文件：{rel_path}"),
                    );
                }
            }
        }

        if round_moved == 0 {
            stall_rounds += 1;
            if stall_rounds >= MAX_STALL_ROUNDS {
                let min_len = compute_conservative_min_partition_len(
                    scan.highest_allocated_lcn,
                    pre_ntfs.bytes_per_sector,
                    pre_ntfs.bytes_per_cluster,
                );
                guard.abort_now();
                return make_resize_error_receipt(
                    plan,
                    "evacuating_tail",
                    "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL",
                    "无法搬移剩余尾区占用簇，已 ShrinkAbort 安全解冻".to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snapshot_sha256),
                    Some(ResizeOpResult {
                        partition_number,
                        starting_offset: expected_starting_offset,
                        partition_length_before: expected_partition_length,
                        partition_length_after: expected_partition_length,
                        ntfs_sectors_before: pre_ntfs.number_sectors,
                        ntfs_sectors_after: pre_ntfs.number_sectors,
                        bytes_per_sector: pre_ntfs.bytes_per_sector,
                        bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                        moved_clusters: total_moved_clusters,
                        shrink_path: PartitionShrinkPath::NotApplicable,
                        compensation: CompensationStatus::None,
                        compensation_detail: None,
                        blockers,
                        conservative_min_partition_length: min_len,
                        bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                    }),
                );
            }
        }
    }

    // Final verification that tail is completely empty before ShrinkCommit.
    let final_tail = {
        let (b, v) = guard.parts_mut();
        scan_tail_bitmap_bounded(
            b,
            v,
            cutoff_lcn,
            pre_ntfs.total_clusters,
            MAX_LCN_LOOKUP_BATCH,
        )
    };
    let final_tail = match final_tail {
        Ok(s) => s,
        Err(e) => {
            guard.abort_now();
            return make_resize_error_receipt(
                plan,
                "evacuating_tail",
                "BITMAP_SCAN_FAILED",
                format!("提交前复扫尾区位图失败（已 ShrinkAbort 解冻）：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                None,
            );
        }
    };
    if final_tail.truncated {
        any_bitmap_truncated = true;
    }
    if any_bitmap_truncated {
        warnings.push(format!(
            "尾区位图扫描触达窗口上限（MAX_BITMAP_WINDOWS={MAX_BITMAP_WINDOWS}，truncated=true），未覆盖全卷；最终安全性由 NTFS ShrinkCommit 兜底"
        ));
    }
    if final_tail.allocated_clusters > 0 {
        let matches = {
            let (b, v) = guard.parts_mut();
            b.lookup_streams_from_clusters(v, &final_tail.sample_lcns)
                .unwrap_or_default()
        };
        let blockers = build_blockers_from_matches(&matches, final_tail.highest_allocated_lcn);
        let min_len = compute_conservative_min_partition_len(
            final_tail.highest_allocated_lcn,
            pre_ntfs.bytes_per_sector,
            pre_ntfs.bytes_per_cluster,
        );
        guard.abort_now();
        return make_resize_error_receipt(
            plan,
            "evacuating_tail",
            "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL",
            format!(
                "达到最大搬移轮次（{MAX_PROGRESSING_EVACUATION_ROUNDS}），尾区仍余 {} 个已占用簇，已 ShrinkAbort 解冻",
                final_tail.allocated_clusters
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            Some(ResizeOpResult {
                partition_number,
                starting_offset: expected_starting_offset,
                partition_length_before: expected_partition_length,
                partition_length_after: expected_partition_length,
                ntfs_sectors_before: pre_ntfs.number_sectors,
                ntfs_sectors_after: pre_ntfs.number_sectors,
                bytes_per_sector: pre_ntfs.bytes_per_sector,
                bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                moved_clusters: total_moved_clusters,
                shrink_path: PartitionShrinkPath::NotApplicable,
                compensation: CompensationStatus::None,
                compensation_detail: None,
                blockers,
                conservative_min_partition_length: min_len,
                bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
            }),
        );
    }

    // Step 3: Commit filesystem shrink & enforce backup VBR `+1` sector guard.
    progress.report(
        "committing_shrink",
        80.0,
        total_moved_clusters.saturating_mul(bpc),
        initial_tail_clusters.saturating_mul(bpc),
        total_moved_clusters,
        "正在提交 FSCTL_SHRINK_VOLUME(ShrinkCommit)…",
    );
    if let Err(e) = guard.commit() {
        guard.abort_now();
        return make_resize_error_receipt(
            plan,
            "shrink_commit",
            "SHRINK_COMMIT_FAILED",
            format!("FSCTL_SHRINK_VOLUME(ShrinkCommit) 失败（已 ShrinkAbort 解冻）：{e}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            None,
        );
    }

    let after_ntfs = {
        let (b, v) = guard.parts_mut();
        b.get_ntfs_volume_data(v)
    };
    let after_ntfs = match after_ntfs {
        Ok(g) => g,
        Err(e) => {
            let comp = {
                let (b, v) = guard.parts_mut();
                b.extend_volume(v, pre_ntfs.number_sectors)
            };
            let (comp_status, comp_detail) = match comp {
                Ok(()) => (
                    CompensationStatus::Succeeded,
                    Some("已自动将 NTFS 扩回原始扇区数".to_string()),
                ),
                Err(ce) => (
                    CompensationStatus::Failed,
                    Some(format!("自动回扩 NTFS 失败：{ce}")),
                ),
            };
            drop(guard);
            return make_resize_error_receipt(
                plan,
                "shrink_commit",
                "NTFS_GEOMETRY_FAILED",
                format!("ShrinkCommit 后重查 NTFS 几何失败：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: expected_partition_length,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: pre_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: total_moved_clusters,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: comp_status,
                    compensation_detail: comp_detail,
                    blockers: Vec::new(),
                    conservative_min_partition_length: None,
                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                }),
            );
        }
    };

    // Backup VBR `+1` sector hard assertion.
    let Some(required_min_bytes) = after_ntfs
        .number_sectors
        .checked_add(1)
        .and_then(|s| s.checked_mul(bps))
    else {
        let comp = {
            let (b, v) = guard.parts_mut();
            b.extend_volume(v, pre_ntfs.number_sectors)
        };
        let (comp_status, comp_detail) = match comp {
            Ok(()) => (CompensationStatus::Succeeded, Some("已回扩 NTFS".to_string())),
            Err(ce) => (CompensationStatus::Failed, Some(format!("{ce}"))),
        };
        drop(guard);
        return make_resize_error_receipt(
            plan,
            "shrink_commit",
            "SHRINK_BACKUP_VBR_GUARD_ABORT",
            "计算 NTFS 备份引导扇区最小分区长度溢出".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            Some(ResizeOpResult {
                partition_number,
                starting_offset: expected_starting_offset,
                partition_length_before: expected_partition_length,
                partition_length_after: expected_partition_length,
                ntfs_sectors_before: pre_ntfs.number_sectors,
                ntfs_sectors_after: after_ntfs.number_sectors,
                bytes_per_sector: pre_ntfs.bytes_per_sector,
                bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                moved_clusters: total_moved_clusters,
                shrink_path: PartitionShrinkPath::NotApplicable,
                compensation: comp_status,
                compensation_detail: comp_detail,
                blockers: Vec::new(),
                conservative_min_partition_length: None,
                bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
            }),
        );
    };

    let final_partition_length = if required_min_bytes > target_partition_length {
        if required_min_bytes < expected_partition_length {
            warnings.push(format!(
                "NTFS 实际收缩后含备份 VBR 需至少 {required_min_bytes}B，已自动向上安全夹紧以防裁切备份引导扇区（原请求 {target_partition_length}B）"
            ));
            required_min_bytes
        } else {
            let comp = {
                let (b, v) = guard.parts_mut();
                b.extend_volume(v, pre_ntfs.number_sectors)
            };
            let (comp_status, comp_detail) = match comp {
                Ok(()) => (
                    CompensationStatus::Succeeded,
                    Some("已自动将 NTFS 回扩至原始扇区数".to_string()),
                ),
                Err(ce) => (
                    CompensationStatus::Failed,
                    Some(format!("自动回扩 NTFS 失败：{ce}")),
                ),
            };
            drop(guard);
            return make_resize_error_receipt(
                plan,
                "shrink_commit",
                "SHRINK_BACKUP_VBR_GUARD_ABORT",
                format!(
                    "NTFS 实际收缩后含备份 VBR 所需长度({required_min_bytes}B) >= 原分区长度({expected_partition_length}B)，已触发回扩补偿"
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: expected_partition_length,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: after_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: total_moved_clusters,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: comp_status,
                    compensation_detail: comp_detail,
                    blockers: Vec::new(),
                    conservative_min_partition_length: Some(required_min_bytes),
                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                }),
            );
        }
    } else {
        target_partition_length
    };

    // Close online volume handle cleanly BEFORE modifying the partition table.
    drop(guard);

    // Step 4: Shrink partition table slot (GrowPartitionNeg preferred; optional LegacyRawLayout).
    progress.report(
        "shrinking_partition_table",
        90.0,
        total_moved_clusters.saturating_mul(bpc),
        initial_tail_clusters.saturating_mul(bpc),
        total_moved_clusters,
        "正在收缩分区表槽位长度…",
    );
    let shrink_delta = expected_partition_length - final_partition_length;
    let Ok(delta_pos) = i64::try_from(shrink_delta) else {
        return make_resize_error_receipt(
            plan,
            "partition_table",
            "PARTITION_TABLE_SHRINK_FAILED",
            "收缩字节数超出 i64 表示范围".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            None,
        );
    };
    let neg_delta = -delta_pos;

    let mut shrink_path = PartitionShrinkPath::GrowPartitionNeg;
    let table_res = match backend.grow_partition(partition_number, neg_delta) {
        Ok(()) => Ok(()),
        Err(e)
            if e.win32_code == Some(WIN32_ERROR_INVALID_PARAMETER)
                && allow_legacy_layout_fallback
                && !other_encrypted_or_unknown =>
        {
            shrink_path = PartitionShrinkPath::LegacyRawLayout;
            warnings.push(
                "IOCTL_DISK_GROW_PARTITION 返回 87，已通过原样保留其余槽位的 SET_DRIVE_LAYOUT_EX 旧版兜底路径完成收缩"
                    .to_string(),
            );
            backend.set_partition_length_legacy_raw_layout(
                partition_number,
                expected_starting_offset,
                expected_partition_length,
                final_partition_length,
            )
        }
        Err(e) => {
            if e.win32_code == Some(WIN32_ERROR_INVALID_PARAMETER)
                && allow_legacy_layout_fallback
                && other_encrypted_or_unknown
            {
                warnings.push(
                    "同盘存在其他加密或未知状态的卷，已强制禁止回退 SET_DRIVE_LAYOUT_EX".to_string(),
                );
            }
            Err(e)
        }
    };

    if let Err(table_err) = table_res {
        // Automatic compensation: re-extend NTFS back to original sector count!
        let (comp_status, comp_detail, ntfs_after_comp) =
            match backend.open_volume_online(&target_vol_cloned) {
                Ok(mut vh) => match backend.extend_volume(vh.as_mut(), pre_ntfs.number_sectors) {
                    Ok(()) => (
                        CompensationStatus::Succeeded,
                        Some(format!(
                            "分区表收缩失败，已自动调用 FSCTL_EXTEND_VOLUME 将 NTFS 回扩至 {} 扇区",
                            pre_ntfs.number_sectors
                        )),
                        pre_ntfs.number_sectors,
                    ),
                    Err(ce) => (
                        CompensationStatus::Failed,
                        Some(format!(
                            "自动补偿 FSCTL_EXTEND_VOLUME 失败：{ce}（请使用快照 {snapshot_sha256} 人工核查）"
                        )),
                        after_ntfs.number_sectors,
                    ),
                },
                Err(oe) => (
                    CompensationStatus::Failed,
                    Some(format!("补偿重开卷失败：{oe}")),
                    after_ntfs.number_sectors,
                ),
            };
        return make_resize_error_receipt(
            plan,
            "partition_table",
            "PARTITION_TABLE_SHRINK_FAILED",
            format!("收缩分区表失败：{table_err}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            Some(ResizeOpResult {
                partition_number,
                starting_offset: expected_starting_offset,
                partition_length_before: expected_partition_length,
                partition_length_after: expected_partition_length,
                ntfs_sectors_before: pre_ntfs.number_sectors,
                ntfs_sectors_after: ntfs_after_comp,
                bytes_per_sector: pre_ntfs.bytes_per_sector,
                bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                moved_clusters: total_moved_clusters,
                shrink_path,
                compensation: comp_status,
                compensation_detail: comp_detail,
                blockers: Vec::new(),
                conservative_min_partition_length: None,
                bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
            }),
        );
    }

    if let Err(e) = device.update_properties() {
        warnings.push(format!("IOCTL_DISK_UPDATE_PROPERTIES 返回告警：{e}"));
    }
    let verified_part_len = match backend.query_partition_length(partition_number) {
        Ok(len) => len,
        Err(e) => {
            return make_resize_error_receipt(
                plan,
                "verify",
                "POST_SHRINK_LENGTH_QUERY_FAILED",
                format!("收缩后回读分区长度失败，拒绝假定为目标长度（{e}）"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: 0,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: after_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: total_moved_clusters,
                    shrink_path,
                    compensation: CompensationStatus::None,
                    compensation_detail: Some(
                        "分区表收缩已提交但回读长度失败，未执行反向补偿，已阻止后续阶段并请联机核验分区长度"
                            .to_string(),
                    ),
                    blockers: Vec::new(),
                    conservative_min_partition_length: None,
                    bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
                }),
            );
        }
    };
    if verified_part_len != final_partition_length {
        return make_resize_error_receipt(
            plan,
            "verify",
            "POST_SHRINK_LENGTH_MISMATCH",
            format!(
                "收缩后回读分区长度({verified_part_len}B)与目标({final_partition_length}B)不一致"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            Some(ResizeOpResult {
                partition_number,
                starting_offset: expected_starting_offset,
                partition_length_before: expected_partition_length,
                partition_length_after: verified_part_len,
                ntfs_sectors_before: pre_ntfs.number_sectors,
                ntfs_sectors_after: after_ntfs.number_sectors,
                bytes_per_sector: pre_ntfs.bytes_per_sector,
                bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                moved_clusters: total_moved_clusters,
                shrink_path,
                compensation: CompensationStatus::None,
                compensation_detail: None,
                blockers: Vec::new(),
                conservative_min_partition_length: None,
                bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
            }),
        );
    }

    progress.report(
        "completed",
        100.0,
        total_moved_clusters.saturating_mul(bpc),
        initial_tail_clusters.saturating_mul(bpc),
        total_moved_clusters,
        "在线右缩完成",
    );

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "在线右缩完成：分区 #{partition_number} 从 {expected_partition_length}B 收缩至 {verified_part_len}B（搬移 {total_moved_clusters} 簇，路径 {shrink_path:?}）"
        ),
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot_sha256),
        snapshot_matches_live_layout: Some(false),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: Some(ResizeOpResult {
            partition_number,
            starting_offset: expected_starting_offset,
            partition_length_before: expected_partition_length,
            partition_length_after: verified_part_len,
            ntfs_sectors_before: pre_ntfs.number_sectors,
            ntfs_sectors_after: after_ntfs.number_sectors,
            bytes_per_sector: pre_ntfs.bytes_per_sector,
            bytes_per_cluster: pre_ntfs.bytes_per_cluster,
            moved_clusters: total_moved_clusters,
            shrink_path,
            compensation: CompensationStatus::None,
            compensation_detail: None,
            blockers: Vec::new(),
            conservative_min_partition_length: None,
            bitmap_scan_truncated: any_bitmap_truncated.then_some(true),
        }),
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
    }
}

// ============================================================================
// Online Right-Grow Engine
// ============================================================================

pub fn execute_online_grow<D, R, V>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &R,
    backend: &mut V,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
{
    execute_online_grow_with_pre_snapshot(plan, device, resolver, backend, progress, None)
}

pub(crate) fn execute_online_grow_with_pre_snapshot<D, R, V>(
    plan: &DiskOpPlan,
    device: &mut D,
    resolver: &R,
    backend: &mut V,
    progress: &ProgressReporter,
    pre_captured_snapshot_sha256: Option<&str>,
) -> DiskOpReceipt
where
    D: BlockDevice,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
{
    let DiskOpKind::OnlineGrowPartition {
        partition_number,
        expected_starting_offset,
        expected_partition_length,
        target_partition_length,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "内部调度错误：非 OnlineGrowPartition 操作".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };
    let partition_number = *partition_number;
    let expected_starting_offset = *expected_starting_offset;
    let expected_partition_length = *expected_partition_length;
    let target_partition_length = *target_partition_length;

    progress.report("preflight", 2.0, 0, target_partition_length, 0, "正在执行安全护栏与右边界碰撞预检…");
    let preflight = match run_preflight_guards_with_snapshot(plan, device, None) {
        Ok(outcome) => outcome,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };

    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let mut warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let Some((target_part, target_vol)) =
        find_target_part_and_vol(&live, partition_number, expected_starting_offset)
    else {
        return make_error_receipt(
            plan,
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            "未定位到目标分区或其对应的联机卷".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    let target_part = target_part.clone();
    let target_vol_cloned = target_vol.clone();

    // Rollback path check:
    // - Standalone OnlineGrowPartition strictly blocks self-backup on target volume (`C:`).
    // - When orchestrated by `ReclaimRightPartitionToLeft` with an already-flushed initial
    //   snapshot (`pre_captured_snapshot_sha256`), skip only the duplicate affected-volume
    //   self-backup rejection while keeping UNC/reparse/symlink/disk-resolution and exact
    //   snapshot file integrity + SHA-256 verification active.
    let Some(backup_path_str) = plan.backup_path.as_deref() else {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "MISSING_BACKUP_PATH",
            "OnlineGrowPartition 必须提供自动快照 backup_path".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    let policy_affected_vols = if pre_captured_snapshot_sha256.is_some() {
        &[][..]
    } else {
        std::slice::from_ref(&target_vol_cloned)
    };
    let rb_ctx = match resolver.resolve_backup_path(
        Path::new(backup_path_str),
        plan.target_disk_number,
        policy_affected_vols,
    ) {
        Ok(c) => c,
        Err(e) => {
            return make_error_receipt(
                plan,
                "rollback_policy",
                "BACKUP_PATH_RESOLVE_FAILED",
                e,
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    };
    if let Err(err) = evaluate_rollback_policy(plan.rollback_scope, &rb_ctx) {
        return make_error_receipt(
            plan,
            "rollback_policy",
            "ROLLBACK_POLICY_REJECTED",
            err.to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    if let Some(existing_sha) = pre_captured_snapshot_sha256 {
        let verified_snap = match crate::snapshot_ops::load_and_verify_snapshot_file(Path::new(
            backup_path_str,
        )) {
            Ok(s) => s,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "SNAPSHOT_VERIFY_FAILED",
                    format!("复用父计划已落盘快照失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        };
        if !diskops_proto::constant_time_eq(
            verified_snap.file_sha256.as_bytes(),
            existing_sha.as_bytes(),
        ) {
            return make_error_receipt(
                plan,
                "snapshot",
                "SNAPSHOT_FILE_HASH_MISMATCH",
                "复用父计划已落盘快照的 SHA-256 与预期不一致，拒绝扩容".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }

    let sec = u64::from(live.logical_sector_size);
    if target_partition_length <= expected_partition_length
        || !target_partition_length.is_multiple_of(sec)
    {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_GROW_TARGET",
            format!(
                "在线右扩目标长度({target_partition_length})必须大于原长度({expected_partition_length})且对齐扇区({sec}B)"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    let Some(new_end) = expected_starting_offset.checked_add(target_partition_length) else {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_GROW_TARGET",
            "扩容后分区末尾偏移量溢出".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    // Strict right-boundary validation: GPT LastUsableLba, MBR extended container, and adjacent partitions.
    let mut ceiling_code = "GROW_BOUNDARY_COLLISION";
    let mut ceiling = live.fingerprint.disk_length_bytes;
    if target_part.style == PartitionStyle::Gpt {
        let Some(last_usable_lba) = live.gpt_last_usable_lba else {
            return make_error_receipt(
                plan,
                "geometry",
                "GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED",
                "无法确认 GPT LastUsableLba，Fail-Closed 拒绝在线右扩以防踩踏备份 GPT 表".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        };
        let Some(gpt_ceiling) = last_usable_lba
            .checked_add(1)
            .and_then(|lbas| lbas.checked_mul(sec))
        else {
            return make_error_receipt(
                plan,
                "geometry",
                "GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED",
                "GPT LastUsableLba 字节边界计算溢出".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        };
        ceiling = ceiling.min(gpt_ceiling);
        ceiling_code = "GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED";
    } else if target_part.is_mbr_logical {
        let Some(ext_container) = live.partitions.iter().find(|p| {
            p.is_mbr_extended_container
                && p.starting_offset <= expected_starting_offset
                && p.starting_offset
                    .checked_add(p.partition_length)
                    .is_some_and(|e| e >= expected_starting_offset.saturating_add(expected_partition_length))
        }) else {
            return make_error_receipt(
                plan,
                "geometry",
                "MBR_EXTENDED_BOUNDARY_EXCEEDED",
                "未找到包裹目标 MBR 逻辑分区的扩展分区容器，拒绝在线右扩".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        };
        let Some(ext_end) = ext_container
            .starting_offset
            .checked_add(ext_container.partition_length)
        else {
            return make_error_receipt(
                plan,
                "geometry",
                "MBR_EXTENDED_BOUNDARY_EXCEEDED",
                "MBR 扩展分区容器右边界计算溢出".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        };
        ceiling = ceiling.min(ext_end);
        ceiling_code = "MBR_EXTENDED_BOUNDARY_EXCEEDED";
    }

    if new_end > ceiling {
        return make_error_receipt(
            plan,
            "geometry",
            ceiling_code,
            format!(
                "扩容目标末尾(0x{new_end:X})超出安全上限(0x{ceiling:X})，已拦截以防踩踏备份 GPT 表或扩展分区边界"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let target_orig_end = expected_starting_offset.saturating_add(expected_partition_length);
    let mut right_bound = ceiling;
    for other in &live.partitions {
        if other.partition_number == partition_number
            && other.starting_offset == expected_starting_offset
        {
            continue;
        }
        // Skip the enclosing primary extended container when growing a logical partition inside it.
        if target_part.is_mbr_logical && other.is_mbr_extended_container {
            continue;
        }
        if other.starting_offset >= target_orig_end && other.starting_offset < right_bound {
            right_bound = other.starting_offset;
        } else if other.starting_offset > expected_starting_offset
            && other.starting_offset < target_orig_end
        {
            return make_error_receipt(
                plan,
                "geometry",
                "GROW_BOUNDARY_COLLISION",
                format!(
                    "检测到右侧分区(offset=0x{:X})与当前目标分区存在重叠，拒绝在线右扩",
                    other.starting_offset
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
            );
        }
    }
    if new_end > right_bound {
        return make_error_receipt(
            plan,
            "geometry",
            "GROW_BOUNDARY_COLLISION",
            format!(
                "扩容目标末尾(0x{new_end:X})将碰撞紧邻右侧分区/边界(0x{right_bound:X})，已硬拦截零写入"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }

    let pre_ntfs = {
        let mut vh = match backend.open_volume_online(&target_vol_cloned) {
            Ok(h) => h,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "open_volume",
                    "OPEN_VOLUME_FAILED",
                    format!("打开目标卷失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        };
        match backend.get_ntfs_volume_data(vh.as_mut()) {
            Ok(g) => g,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "geometry",
                    "NTFS_GEOMETRY_FAILED",
                    format!("读取 FSCTL_GET_NTFS_VOLUME_DATA 失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    };

    let bps = u64::from(pre_ntfs.bytes_per_sector);
    if pre_ntfs.bytes_per_sector != live.logical_sector_size || bps == 0 {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_NTFS_GEOMETRY",
            "NTFS 扇区大小与磁盘逻辑扇区不一致".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    let Some(new_ntfs_sectors) = (target_partition_length / bps).checked_sub(1) else {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_GROW_TARGET",
            "扩容后 NTFS 扇区数计算下溢".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };
    if new_ntfs_sectors <= pre_ntfs.number_sectors {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_GROW_TARGET",
            format!(
                "目标 NTFS 扇区数({new_ntfs_sectors})未大于当前值({})",
                pre_ntfs.number_sectors
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    }
    let grow_bytes = target_partition_length - expected_partition_length;
    let Ok(grow_bytes_i64) = i64::try_from(grow_bytes) else {
        return make_error_receipt(
            plan,
            "geometry",
            "INVALID_GROW_TARGET",
            "扩容增量超出 i64 表示范围".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
        );
    };

    // Step 1: Mandatory automatic metadata snapshot BEFORE modifying the partition table.
    let snapshot_sha256 = if let Some(existing_sha) = pre_captured_snapshot_sha256 {
        existing_sha.to_string()
    } else {
        progress.report("creating_snapshot", 10.0, 0, grow_bytes, 0, "正在自动捕获并核验 .rslim-diskbak 元数据快照…");
        match capture_and_persist_auto_snapshot(plan, device, &live) {
            Ok(sha) => sha,
            Err(e) => {
                return make_error_receipt(
                    plan,
                    "snapshot",
                    "AUTO_SNAPSHOT_FAILED",
                    format!("自动元数据快照落盘失败，已中止（零磁盘写入）：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                );
            }
        }
    };

    // Step 2: Grow partition table slot via IOCTL_DISK_GROW_PARTITION(+delta).
    progress.report("growing_partition_table", 40.0, 0, grow_bytes, 0, "正在向右侧扩展分区表槽位…");
    if let Err(e) = backend.grow_partition(partition_number, grow_bytes_i64) {
        return make_resize_error_receipt(
            plan,
            "partition_table",
            "PARTITION_TABLE_GROW_FAILED",
            format!("IOCTL_DISK_GROW_PARTITION(+{grow_bytes_i64}) 失败：{e}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            None,
        );
    }
    if let Err(e) = device.update_properties() {
        warnings.push(format!("IOCTL_DISK_UPDATE_PROPERTIES 返回告警：{e}"));
    }

    // Step 3a: Extend NTFS volume online via FSCTL_EXTEND_VOLUME.
    // Partition-table shrink compensation is ONLY safe if open_volume_online or extend_volume
    // failed (i.e. NTFS volume extension has NOT committed).
    progress.report("extending_filesystem", 70.0, grow_bytes / 2, grow_bytes, 0, "正在在线扩展 NTFS 文件系统…");
    let extend_committed = (|| -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError> {
        let mut vh = backend.open_volume_online(&target_vol_cloned)?;
        backend.extend_volume(vh.as_mut(), new_ntfs_sectors)?;
        Ok(vh)
    })();

    let mut vh = match extend_committed {
        Ok(h) => h,
        Err(ext_err) => {
            // Auto-compensation: shrink partition table slot back to original length!
            let (comp_status, comp_detail) =
                match backend.grow_partition(partition_number, -grow_bytes_i64) {
                    Ok(()) => {
                        let _ = device.update_properties();
                        (
                            CompensationStatus::Succeeded,
                            Some("FSCTL_EXTEND_VOLUME 失败，已自动回滚分区表至原始长度".to_string()),
                        )
                    }
                    Err(ce) => (
                        CompensationStatus::Failed,
                        Some(format!(
                            "自动回滚分区表失败：{ce}（请使用快照 {snapshot_sha256} 人工核查）"
                        )),
                    ),
                };
            return make_resize_error_receipt(
                plan,
                "extend_volume",
                "EXTEND_VOLUME_FAILED",
                format!("FSCTL_EXTEND_VOLUME({new_ntfs_sectors}) 失败：{ext_err}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: if comp_status == CompensationStatus::Succeeded {
                        expected_partition_length
                    } else {
                        target_partition_length
                    },
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: pre_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: 0,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: comp_status,
                    compensation_detail: comp_detail,
                    blockers: Vec::new(),
                    conservative_min_partition_length: None,
                    bitmap_scan_truncated: None,
                }),
            );
        }
    };

    // Step 3b: Post-extend readback. `extend_volume()` already returned Ok — NEVER call
    // negative `grow_partition` beyond this point to avoid truncating a live extended NTFS.
    let after_ntfs = match backend.get_ntfs_volume_data(vh.as_mut()) {
        Ok(g) => g,
        Err(readback_err) => {
            drop(vh);
            if let Err(e) = device.update_properties() {
                warnings.push(format!("IOCTL_DISK_UPDATE_PROPERTIES 返回告警：{e}"));
            }
            let (observed_part_len, len_query_note) =
                match backend.query_partition_length(partition_number) {
                    Ok(len) => (len, String::new()),
                    Err(qe) => {
                        warnings.push(format!("扩容后回读分区长度失败：{qe}"));
                        (
                            0,
                            format!("；且回读分区长度失败（{qe}），未能确认实际分区长度"),
                        )
                    }
                };
            return make_resize_error_receipt(
                plan,
                "verify",
                "POST_GROW_VERIFY_FAILED",
                format!(
                    "分区表与 NTFS 扩容（FSCTL_EXTEND_VOLUME）已提交，但扩容后回读 NTFS 几何信息失败（{readback_err}）{len_query_note}；为防止截断已扩容活体 NTFS，已保留扩大后的安全分区边界且未执行负增量回缩，请联机核验卷状态"
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: observed_part_len,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: new_ntfs_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: 0,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: CompensationStatus::None,
                    compensation_detail: Some(
                        "FSCTL_EXTEND_VOLUME 已提交成功，严禁执行负增量缩分区回滚，已保留扩大后的安全分区边界待核验"
                            .to_string(),
                    ),
                    blockers: Vec::new(),
                    conservative_min_partition_length: None,
                    bitmap_scan_truncated: None,
                }),
            );
        }
    };
    drop(vh);

    if let Err(e) = device.update_properties() {
        warnings.push(format!("IOCTL_DISK_UPDATE_PROPERTIES 返回告警：{e}"));
    }
    let verified_part_len = match backend.query_partition_length(partition_number) {
        Ok(len) => len,
        Err(e) => {
            return make_resize_error_receipt(
                plan,
                "verify",
                "POST_GROW_VERIFY_FAILED",
                format!(
                    "分区表与 NTFS 扩容已提交，但扩容后回读分区长度失败（{e}）；已保留扩大后的安全分区边界且未执行负增量回缩"
                ),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snapshot_sha256),
                Some(ResizeOpResult {
                    partition_number,
                    starting_offset: expected_starting_offset,
                    partition_length_before: expected_partition_length,
                    partition_length_after: 0,
                    ntfs_sectors_before: pre_ntfs.number_sectors,
                    ntfs_sectors_after: after_ntfs.number_sectors,
                    bytes_per_sector: pre_ntfs.bytes_per_sector,
                    bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                    moved_clusters: 0,
                    shrink_path: PartitionShrinkPath::NotApplicable,
                    compensation: CompensationStatus::None,
                    compensation_detail: Some(
                        "FSCTL_EXTEND_VOLUME 已提交成功，但回读分区长度失败；严禁执行负增量缩分区回滚，已保留扩大后的安全分区边界待核验"
                            .to_string(),
                    ),
                    blockers: Vec::new(),
                    conservative_min_partition_length: None,
                    bitmap_scan_truncated: None,
                }),
            );
        }
    };
    let min_needed = after_ntfs
        .number_sectors
        .checked_add(1)
        .and_then(|s| s.checked_mul(bps));
    if verified_part_len != target_partition_length
        || min_needed.is_none_or(|m| m > verified_part_len)
    {
        return make_resize_error_receipt(
            plan,
            "verify",
            "POST_GROW_VERIFY_FAILED",
            format!(
                "扩容后回读核验失败（part_len={verified_part_len}, expected={target_partition_length}, ntfs_sectors={}）",
                after_ntfs.number_sectors
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot_sha256),
            Some(ResizeOpResult {
                partition_number,
                starting_offset: expected_starting_offset,
                partition_length_before: expected_partition_length,
                partition_length_after: verified_part_len,
                ntfs_sectors_before: pre_ntfs.number_sectors,
                ntfs_sectors_after: after_ntfs.number_sectors,
                bytes_per_sector: pre_ntfs.bytes_per_sector,
                bytes_per_cluster: pre_ntfs.bytes_per_cluster,
                moved_clusters: 0,
                shrink_path: PartitionShrinkPath::NotApplicable,
                compensation: CompensationStatus::None,
                compensation_detail: None,
                blockers: Vec::new(),
                conservative_min_partition_length: None,
                bitmap_scan_truncated: None,
            }),
        );
    }

    progress.report("completed", 100.0, grow_bytes, grow_bytes, 0, "在线右扩完成");

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "在线右扩完成：分区 #{partition_number} 从 {expected_partition_length}B 扩展至 {verified_part_len}B（NTFS 扇区 {} -> {}）",
            pre_ntfs.number_sectors, after_ntfs.number_sectors
        ),
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snapshot_sha256),
        snapshot_matches_live_layout: Some(false),
        restored_segment_count: None,
        verified_virtual_disk: Some(live.is_virtual_disk),
        diagnostics: Some(diagnostics),
        resize_result: Some(ResizeOpResult {
            partition_number,
            starting_offset: expected_starting_offset,
            partition_length_before: expected_partition_length,
            partition_length_after: verified_part_len,
            ntfs_sectors_before: pre_ntfs.number_sectors,
            ntfs_sectors_after: after_ntfs.number_sectors,
            bytes_per_sector: pre_ntfs.bytes_per_sector,
            bytes_per_cluster: pre_ntfs.bytes_per_cluster,
            moved_clusters: 0,
            shrink_path: PartitionShrinkPath::NotApplicable,
            compensation: CompensationStatus::None,
            compensation_detail: None,
            blockers: Vec::new(),
            conservative_min_partition_length: None,
            bitmap_scan_truncated: None,
        }),
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
    }
}

// ============================================================================
// Pure In-Memory Mock Backend for Deterministic Unit/Integration Tests
// ============================================================================

#[derive(Debug, Clone)]
pub struct MockFileEntry {
    pub flags: u32,
    pub raw_stream_name: String,
    pub extents: Vec<FileClusterExtent>,
}

/// Pure in-memory [`VolumeResizeBackend`] simulating bitmap clusters, file extents,
/// `ShrinkPrepare`/`Commit`/`Abort`, legacy layout fallback, and fault-injection hooks.
pub struct MemoryVolumeResizeBackend {
    pub geometry: NtfsVolumeGeometry,
    pub partition_length: u64,
    pub allocated: Vec<bool>,
    pub files: BTreeMap<String, MockFileEntry>,
    pub frozen: bool,
    pub pending_shrink_sectors: Option<u64>,
    pub trace: Arc<Mutex<Vec<String>>>,
    // Fault-injection knobs:
    pub inject_post_commit_ntfs_sectors: Option<u64>,
    pub inject_grow_partition_err: Option<BackendIoError>,
    pub inject_grow_partition_err_on_call: Option<usize>,
    pub inject_legacy_layout_err: Option<BackendIoError>,
    pub inject_extend_volume_err: Option<BackendIoError>,
    pub inject_get_ntfs_volume_data_err: Option<BackendIoError>,
    pub inject_get_ntfs_volume_data_err_on_call: Option<usize>,
    pub inject_query_partition_length_err: Option<BackendIoError>,
    pub inject_move_file_always_fail: bool,
    pub grow_partition_deltas: Vec<i64>,
    grow_partition_calls: usize,
    get_ntfs_volume_data_calls: usize,
}

struct MockVolHandle(String);
impl OnlineVolumeHandle for MockVolHandle {
    fn volume_guid_path(&self) -> &str {
        &self.0
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl MemoryVolumeResizeBackend {
    pub fn new(
        geometry: NtfsVolumeGeometry,
        partition_length: u64,
        trace: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        let len = geometry.total_clusters as usize;
        Self {
            geometry,
            partition_length,
            allocated: vec![false; len],
            files: BTreeMap::new(),
            frozen: false,
            pending_shrink_sectors: None,
            trace,
            inject_post_commit_ntfs_sectors: None,
            inject_grow_partition_err: None,
            inject_grow_partition_err_on_call: None,
            inject_legacy_layout_err: None,
            inject_extend_volume_err: None,
            inject_get_ntfs_volume_data_err: None,
            inject_get_ntfs_volume_data_err_on_call: None,
            inject_query_partition_length_err: None,
            inject_move_file_always_fail: false,
            grow_partition_deltas: Vec::new(),
            grow_partition_calls: 0,
            get_ntfs_volume_data_calls: 0,
        }
    }

    pub fn add_file(&mut self, rel_path: &str, raw_stream_name: &str, flags: u32, extents: Vec<FileClusterExtent>) {
        for ext in &extents {
            for c in ext.lcn..ext.lcn.saturating_add(ext.cluster_count) {
                if let Some(slot) = self.allocated.get_mut(c as usize) {
                    *slot = true;
                }
            }
        }
        self.files.insert(
            rel_path.to_string(),
            MockFileEntry {
                flags,
                raw_stream_name: raw_stream_name.to_string(),
                extents,
            },
        );
    }

    fn log(&self, s: impl Into<String>) {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(s.into());
    }

    fn find_owner(&self, lcn: u64) -> Option<&MockFileEntry> {
        self.files.values().find(|f| {
            f.extents
                .iter()
                .any(|e| lcn >= e.lcn && lcn < e.lcn + e.cluster_count)
        })
    }
}

impl VolumeResizeBackend for MemoryVolumeResizeBackend {
    fn open_volume_online(
        &mut self,
        volume: &LiveVolumeInfo,
    ) -> Result<Box<dyn OnlineVolumeHandle>, BackendIoError> {
        self.log(format!("open_online:{}", volume.device_path));
        Ok(Box::new(MockVolHandle(volume.volume_guid_path.clone())))
    }

    fn get_ntfs_volume_data(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
    ) -> Result<NtfsVolumeGeometry, BackendIoError> {
        self.get_ntfs_volume_data_calls += 1;
        if self.inject_get_ntfs_volume_data_err_on_call == Some(self.get_ntfs_volume_data_calls)
            || (self.inject_get_ntfs_volume_data_err_on_call.is_none()
                && self.inject_get_ntfs_volume_data_err.is_some())
        {
            if let Some(ref e) = self.inject_get_ntfs_volume_data_err {
                self.log("get_ntfs_volume_data_err");
                return Err(e.clone());
            }
        }
        Ok(self.geometry)
    }

    fn get_volume_bitmap_window(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        start_lcn: u64,
        max_window_bytes: usize,
    ) -> Result<BitmapWindow, BackendIoError> {
        let total = self.allocated.len() as u64;
        if start_lcn >= total {
            return Ok(BitmapWindow {
                starting_lcn: start_lcn,
                valid_bits: 0,
                bytes: Vec::new(),
            });
        }
        let max_bits = (max_window_bytes as u64).saturating_mul(8);
        let valid_bits = (total - start_lcn).min(max_bits);
        let byte_len = (valid_bits as usize).div_ceil(8);
        let mut bytes = vec![0u8; byte_len];
        for i in 0..valid_bits as usize {
            if self.allocated[start_lcn as usize + i] {
                bytes[i / 8] |= 1u8 << (i % 8);
            }
        }
        Ok(BitmapWindow {
            starting_lcn: start_lcn,
            valid_bits,
            bytes,
        })
    }

    fn lookup_streams_from_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        lcns: &[u64],
    ) -> Result<Vec<StreamClusterMatch>, BackendIoError> {
        let mut out = Vec::new();
        for &lcn in lcns {
            if let Some(owner) = self.find_owner(lcn) {
                out.push(StreamClusterMatch {
                    cluster: lcn,
                    flags: owner.flags,
                    file_name: owner.raw_stream_name.clone(),
                });
            }
        }
        Ok(out)
    }

    fn get_file_extents(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
    ) -> Result<Vec<FileClusterExtent>, BackendIoError> {
        self.files
            .get(rel_path)
            .map(|f| f.extents.clone())
            .ok_or_else(|| BackendIoError::new(Some(2), format!("mock file not found: {rel_path}")))
    }

    fn move_file_clusters(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        rel_path: &str,
        starting_vcn: u64,
        target_lcn: u64,
        cluster_count: u32,
    ) -> Result<(), BackendIoError> {
        if self.inject_move_file_always_fail {
            return Err(BackendIoError::new(Some(5), "mock move denied"));
        }
        let cnt = u64::from(cluster_count);
        for c in target_lcn..target_lcn + cnt {
            if self.allocated.get(c as usize).copied().unwrap_or(true) {
                return Err(BackendIoError::new(Some(87), "target cluster not free"));
            }
        }
        let Some(entry) = self.files.get_mut(rel_path) else {
            return Err(BackendIoError::new(Some(2), "file missing"));
        };
        let mut new_extents = Vec::new();
        let mut moved = false;
        let move_end_vcn = starting_vcn + cnt;
        for ext in entry.extents.drain(..) {
            let ext_end_vcn = ext.vcn + ext.cluster_count;
            if move_end_vcn <= ext.vcn || starting_vcn >= ext_end_vcn {
                new_extents.push(ext);
                continue;
            }
            // Split prefix, moved slice, suffix cleanly.
            if starting_vcn > ext.vcn {
                let len = starting_vcn - ext.vcn;
                new_extents.push(FileClusterExtent {
                    vcn: ext.vcn,
                    lcn: ext.lcn,
                    cluster_count: len,
                });
            }
            let s_vcn = starting_vcn.max(ext.vcn);
            let e_vcn = move_end_vcn.min(ext_end_vcn);
            let old_lcn = ext.lcn + (s_vcn - ext.vcn);
            let slice_len = e_vcn - s_vcn;
            for c in old_lcn..old_lcn + slice_len {
                self.allocated[c as usize] = false;
            }
            let dst = target_lcn + (s_vcn - starting_vcn);
            for c in dst..dst + slice_len {
                self.allocated[c as usize] = true;
            }
            new_extents.push(FileClusterExtent {
                vcn: s_vcn,
                lcn: dst,
                cluster_count: slice_len,
            });
            if e_vcn < ext_end_vcn {
                let len = ext_end_vcn - e_vcn;
                new_extents.push(FileClusterExtent {
                    vcn: e_vcn,
                    lcn: ext.lcn + (e_vcn - ext.vcn),
                    cluster_count: len,
                });
            }
            moved = true;
        }
        new_extents.sort_by_key(|e| e.vcn);
        entry.extents = new_extents;
        if !moved {
            return Err(BackendIoError::new(Some(87), "vcn range not found"));
        }
        self.log(format!("move:{rel_path}:vcn={starting_vcn}->lcn={target_lcn}:cnt={cnt}"));
        Ok(())
    }

    fn shrink_prepare(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        self.frozen = true;
        self.pending_shrink_sectors = Some(new_number_of_sectors);
        self.log(format!("shrink_prepare:{new_number_of_sectors}"));
        Ok(())
    }

    fn shrink_commit(&mut self, _vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        self.frozen = false;
        let pending = self.pending_shrink_sectors.take();
        if let Some(injected) = self.inject_post_commit_ntfs_sectors {
            self.geometry.number_sectors = injected;
        } else if let Some(target_sec) = pending {
            self.geometry.number_sectors = target_sec;
        }
        self.log("shrink_commit");
        Ok(())
    }

    fn shrink_abort(&mut self, _vol: &mut dyn OnlineVolumeHandle) -> Result<(), BackendIoError> {
        self.frozen = false;
        self.pending_shrink_sectors = None;
        self.log("shrink_abort");
        Ok(())
    }

    fn extend_volume(
        &mut self,
        _vol: &mut dyn OnlineVolumeHandle,
        new_number_of_sectors: u64,
    ) -> Result<(), BackendIoError> {
        if let Some(ref e) = self.inject_extend_volume_err {
            self.log(format!("extend_volume_err:{new_number_of_sectors}"));
            return Err(e.clone());
        }
        self.geometry.number_sectors = new_number_of_sectors;
        self.log(format!("extend_volume:{new_number_of_sectors}"));
        Ok(())
    }

    fn grow_partition(
        &mut self,
        partition_number: u32,
        bytes_to_grow: i64,
    ) -> Result<(), BackendIoError> {
        self.grow_partition_calls += 1;
        self.grow_partition_deltas.push(bytes_to_grow);
        if self.inject_grow_partition_err_on_call == Some(self.grow_partition_calls)
            || (self.inject_grow_partition_err_on_call.is_none()
                && self.inject_grow_partition_err.is_some())
        {
            if let Some(ref e) = self.inject_grow_partition_err {
                self.log(format!("grow_partition_err:{partition_number}:{bytes_to_grow}"));
                return Err(e.clone());
            }
        }
        let next = if bytes_to_grow >= 0 {
            self.partition_length.checked_add(bytes_to_grow as u64)
        } else {
            self.partition_length.checked_sub(bytes_to_grow.unsigned_abs())
        }
        .ok_or_else(|| BackendIoError::new(Some(87), "length overflow"))?;
        self.partition_length = next;
        self.log(format!("grow_partition:{partition_number}:{bytes_to_grow}"));
        Ok(())
    }

    fn set_partition_length_legacy_raw_layout(
        &mut self,
        partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        new_partition_length: u64,
    ) -> Result<(), BackendIoError> {
        if let Some(ref e) = self.inject_legacy_layout_err {
            self.log(format!("legacy_layout_err:{partition_number}:{new_partition_length}"));
            return Err(e.clone());
        }
        self.partition_length = new_partition_length;
        self.log(format!("legacy_layout:{partition_number}:{new_partition_length}"));
        Ok(())
    }

    fn query_partition_length(&mut self, _partition_number: u32) -> Result<u64, BackendIoError> {
        if let Some(ref e) = self.inject_query_partition_length_err {
            self.log("query_partition_length_err");
            return Err(e.clone());
        }
        Ok(self.partition_length)
    }
}
