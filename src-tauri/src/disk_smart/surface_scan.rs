//! Read-only physical disk surface latency / bad-sector scan.
//!
//! Strictly read-only (`GENERIC_READ` only, zero writes, zero repair commands, zero `mmap`).
//! All pure scheduling, alignment, bucket aggregation, error classification, circuit-breaking,
//! and abstract reader logic lives outside `#[cfg(windows)]` so non-Windows targets compile
//! cleanly and run the full core unit and property-test suite.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::partition::sanitize_sector_size;

pub const DISK_SURFACE_SCAN_PROGRESS_EVENT: &str = "disk-surface-scan-progress";
pub const DEFAULT_BUCKET_COUNT: usize = 400;
pub const DEFAULT_CHUNK_SIZE_BYTES: u64 = 1_048_576; // 1 MiB
pub const DEFAULT_QUICK_SAMPLE_COUNT: usize = 400;
pub const MIN_ALIGNMENT_BYTES: usize = 4096;
pub const MAX_ALIGNMENT_BYTES: usize = 65_536;
pub const MAX_CONSECUTIVE_READ_ERRORS: u32 = 16;
pub const MAX_TOTAL_READ_ERRORS: u64 = 256;
pub const MAX_RECORDED_ERROR_SAMPLES: usize = 50;
pub const BLOCK_TIMEOUT_MS: u32 = 15_000;
pub const POLL_INTERVAL_MS: u32 = 100;
pub const SUSPEND_JUMP_THRESHOLD_MS: u64 = 5_000;
pub const PROGRESS_THROTTLE_MS: u64 = 180;
pub const MAX_PHYSICAL_DRIVE_INDEX: u32 = 64;

/// Global managed state enforcing at most one active surface scan at a time.
#[derive(Clone, Default)]
pub struct SurfaceScanState {
    pub running: Arc<AtomicBool>,
    pub cancel_flag: Arc<AtomicBool>,
    pub next_scan_id: Arc<AtomicU64>,
}

/// RAII guard that guarantees `running` is reset on return, cancel, error, or panic unwind.
/// When dropped without calling `disarm()` (i.e. unwinding from a panic), invokes `on_panic`.
pub struct ScanLifecycleGuard<F: FnOnce()> {
    running: Arc<AtomicBool>,
    on_panic: Option<F>,
}

impl<F: FnOnce()> ScanLifecycleGuard<F> {
    pub fn new(running: Arc<AtomicBool>, on_panic: F) -> Self {
        Self {
            running,
            on_panic: Some(on_panic),
        }
    }

    pub fn disarm(&mut self) {
        self.on_panic = None;
    }
}

impl<F: FnOnce()> Drop for ScanLifecycleGuard<F> {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(callback) = self.on_panic.take() {
            callback();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceScanMode {
    Quick,
    Full,
}

/// Latency severity ordered strictly from best to worst:
/// `Pending < Ok < Mild < Slow < Severe < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyGrade {
    Pending,
    Ok,
    Mild,
    Slow,
    Severe,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceScanPhase {
    Running,
    Completed,
    Cancelled,
    Disconnected,
    AbortedErrorLimit,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceBucket {
    pub grade: LatencyGrade,
    pub max_latency_ms: u32,
    pub sampled_blocks: u32,
    pub error_count: u32,
}

impl Default for SurfaceBucket {
    fn default() -> Self {
        Self {
            grade: LatencyGrade::Pending,
            max_latency_ms: 0,
            sampled_blocks: 0,
            error_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceErrorSample {
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub win32_code: Option<u32>,
    pub message: String,
    pub is_timeout: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceScanTierCounts {
    pub ok: u64,
    pub mild: u64,
    pub slow: u64,
    pub severe: u64,
    pub error: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceScanRequest {
    pub physical_index: u32,
    pub mode: SurfaceScanMode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceScanProgress {
    pub scan_id: u64,
    pub physical_index: u32,
    pub mode: SurfaceScanMode,
    pub phase: SurfaceScanPhase,
    pub disk_size_bytes: u64,
    pub scannable_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub io_unit_bytes: u32,
    pub buffer_align_bytes: u32,
    pub chunk_size_bytes: u64,
    pub bucket_count: usize,
    pub total_blocks: u64,
    pub scanned_blocks: u64,
    pub scanned_bytes: u64,
    pub planned_bytes: u64,
    pub speed_bytes_per_sec: u64,
    pub eta_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub max_latency_ms: u32,
    pub current_offset_bytes: u64,
    pub error_count: u64,
    pub consecutive_errors: u32,
    pub suspend_jumps_detected: u32,
    pub requires_elevation: bool,
    pub stop_reason: Option<String>,
    pub tiers: SurfaceScanTierCounts,
    pub buckets: Vec<SurfaceBucket>,
    pub error_samples: Vec<SurfaceErrorSample>,
}

/// Zero-`unsafe` aligned heap buffer backed by an over-allocated `Vec<u8>`.
pub struct AlignedBuffer {
    raw: Vec<u8>,
    start: usize,
    len: usize,
    align: usize,
}

impl AlignedBuffer {
    pub fn new(len: usize, align: usize) -> Result<Self, String> {
        if align == 0 || !align.is_power_of_two() || align > MAX_ALIGNMENT_BYTES {
            return Err(format!("无效的 I/O 缓冲区对齐粒度: {align}"));
        }
        let alloc_len = len
            .checked_add(align)
            .ok_or_else(|| "I/O 缓冲区尺寸溢出".to_string())?;
        let raw = vec![0u8; alloc_len];
        let start = raw.as_ptr().align_offset(align);
        let end = start
            .checked_add(len)
            .ok_or_else(|| "I/O 缓冲区偏移溢出".to_string())?;
        if start == usize::MAX || end > raw.len() {
            return Err("无法为只读 I/O 缓冲区计算对齐偏移".to_string());
        }
        Ok(Self {
            raw,
            start,
            len,
            align,
        })
    }

    pub fn align(&self) -> usize {
        self.align
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.raw[self.start..self.start + self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let end = self.start + self.len;
        &mut self.raw[self.start..end]
    }
}

/// Resolved disk geometry distinguishing buffer alignment from tail truncation unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanGeometry {
    pub disk_size_bytes: u64,
    pub scannable_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    /// Unit used to align-truncate offsets and the trailing disk tail (`logical_sector_size`, fallback 4096).
    pub io_unit_bytes: u32,
    /// Memory buffer alignment for `FILE_FLAG_NO_BUFFERING` (`max(4096, physical, logical)`).
    pub buffer_align_bytes: usize,
}

/// Validate and normalize raw disk capacity and sector sizes.
/// Returns `Err` for zero-capacity or sub-sector devices so division by zero is impossible.
pub fn resolve_scan_geometry(
    disk_size_bytes: u64,
    logical_sector: Option<u32>,
    physical_sector: Option<u32>,
) -> Result<ScanGeometry, String> {
    if disk_size_bytes == 0 {
        return Err("目标设备容量为 0（可能是无介质读卡器或离线设备），已跳过扫描".to_string());
    }
    let logical = logical_sector
        .and_then(sanitize_sector_size)
        .unwrap_or(MIN_ALIGNMENT_BYTES as u32);
    let physical = physical_sector
        .filter(|&b| (512..=MAX_ALIGNMENT_BYTES as u32).contains(&b) && b.is_power_of_two())
        .unwrap_or(logical.max(MIN_ALIGNMENT_BYTES as u32));
    let io_unit = logical;
    let buffer_align_u32 = (MIN_ALIGNMENT_BYTES as u32).max(physical).max(logical);
    let buffer_align_bytes = usize::try_from(buffer_align_u32)
        .unwrap_or(MIN_ALIGNMENT_BYTES)
        .min(MAX_ALIGNMENT_BYTES);

    let io_unit_u64 = u64::from(io_unit);
    let scannable_bytes = disk_size_bytes - (disk_size_bytes % io_unit_u64);
    if scannable_bytes == 0 {
        return Err("目标设备可用容量小于单个扇区对齐单位，无法执行只读扫描".to_string());
    }

    Ok(ScanGeometry {
        disk_size_bytes,
        scannable_bytes,
        logical_sector_size: logical,
        physical_sector_size: physical,
        io_unit_bytes: io_unit,
        buffer_align_bytes,
    })
}

/// Classify a single block read latency (ms).
/// Note: high latency may stem from active OS I/O, SSD FTL/thermal throttling, or retries.
pub fn classify_latency(latency_ms: u32) -> LatencyGrade {
    if latency_ms < 50 {
        LatencyGrade::Ok
    } else if latency_ms < 150 {
        LatencyGrade::Mild
    } else if latency_ms < 500 {
        LatencyGrade::Slow
    } else {
        LatencyGrade::Severe
    }
}

/// Map a byte offset onto `[0, bucket_count - 1]` using `u128` arithmetic (overflow-free past 4 TB).
pub fn offset_to_bucket(offset: u64, disk_size: u64, bucket_count: usize) -> usize {
    if bucket_count == 0 || disk_size == 0 {
        return 0;
    }
    let clamped_offset = offset.min(disk_size.saturating_sub(1));
    let idx = (u128::from(clamped_offset) * (bucket_count as u128)) / u128::from(disk_size);
    let max_idx = bucket_count - 1;
    usize::try_from(idx).unwrap_or(max_idx).min(max_idx)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanChunk {
    pub offset: u64,
    pub len: u64,
}

fn align_down_u64(value: u64, align: u64) -> u64 {
    if align == 0 {
        return value;
    }
    value - (value % align)
}

/// Resolve the effective chunk size aligned to `io_unit`, clamped down for tiny disks.
pub fn resolve_chunk_size(scannable_bytes: u64, preferred_chunk: u64, io_unit: u32) -> u64 {
    let unit = u64::from(io_unit.max(512));
    let aligned_pref = align_down_u64(preferred_chunk.max(unit), unit).max(unit);
    let aligned_disk = align_down_u64(scannable_bytes, unit);
    aligned_pref.min(aligned_disk)
}

/// Total number of chunks yielded by a full sequential scan.
pub fn full_scan_block_count(scannable_bytes: u64, chunk_size: u64) -> u64 {
    if scannable_bytes == 0 || chunk_size == 0 {
        return 0;
    }
    scannable_bytes.div_ceil(chunk_size)
}

/// O(1)-memory sequential scan iterator for arbitrarily large drives (16 TB+).
pub struct FullScanIter {
    scannable_bytes: u64,
    chunk_size: u64,
    next_offset: u64,
}

impl FullScanIter {
    pub fn new(scannable_bytes: u64, chunk_size: u64) -> Self {
        Self {
            scannable_bytes,
            chunk_size,
            next_offset: 0,
        }
    }
}

impl Iterator for FullScanIter {
    type Item = ScanChunk;

    fn next(&mut self) -> Option<Self::Item> {
        if self.chunk_size == 0 || self.next_offset >= self.scannable_bytes {
            return None;
        }
        let remaining = self.scannable_bytes - self.next_offset;
        let len = remaining.min(self.chunk_size);
        let chunk = ScanChunk {
            offset: self.next_offset,
            len,
        };
        self.next_offset = self.next_offset.saturating_add(len);
        Some(chunk)
    }
}

/// Build an aligned, strictly monotonic, non-overlapping quick-sample plan.
/// Automatically falls back to sequential full coverage when the disk is smaller than
/// `sample_count * chunk_size` so tiny drives never duplicate or overshoot offsets.
pub fn build_quick_sample_plan(
    scannable_bytes: u64,
    chunk_size: u64,
    io_unit: u32,
    sample_count: usize,
) -> Vec<ScanChunk> {
    if scannable_bytes == 0 || chunk_size == 0 || sample_count == 0 {
        return Vec::new();
    }
    let unit = u64::from(io_unit.max(512));
    let eff_chunk = resolve_chunk_size(scannable_bytes, chunk_size, io_unit);
    if eff_chunk == 0 {
        return Vec::new();
    }

    let capacity_for_samples = eff_chunk.saturating_mul(sample_count as u64);
    if scannable_bytes <= capacity_for_samples || sample_count == 1 {
        return FullScanIter::new(scannable_bytes, eff_chunk).collect();
    }

    let max_start = scannable_bytes.saturating_sub(eff_chunk);
    let max_start_aligned = align_down_u64(max_start, unit);
    let denom = (sample_count - 1) as u128;

    let mut chunks = Vec::with_capacity(sample_count);
    let mut prev_end: Option<u64> = None;

    for i in 0..sample_count {
        let raw_offset = ((i as u128) * u128::from(max_start_aligned)) / denom;
        let mut offset = align_down_u64(raw_offset as u64, unit).min(max_start_aligned);
        if let Some(end) = prev_end {
            if offset < end {
                offset = end;
            }
        }
        if offset.saturating_add(eff_chunk) > scannable_bytes {
            break;
        }
        chunks.push(ScanChunk {
            offset,
            len: eff_chunk,
        });
        prev_end = Some(offset.saturating_add(eff_chunk));
    }

    chunks
}

pub enum ScanPlanIter {
    Quick {
        chunks: std::vec::IntoIter<ScanChunk>,
    },
    Full {
        iter: FullScanIter,
    },
}

impl ScanPlanIter {
    pub fn build(
        mode: SurfaceScanMode,
        scannable_bytes: u64,
        chunk_size: u64,
        io_unit: u32,
        quick_sample_count: usize,
    ) -> (Self, u64, u64) {
        let eff_chunk = resolve_chunk_size(scannable_bytes, chunk_size, io_unit);
        match mode {
            SurfaceScanMode::Quick => {
                let plan = build_quick_sample_plan(
                    scannable_bytes,
                    eff_chunk,
                    io_unit,
                    quick_sample_count,
                );
                let total_blocks = plan.len() as u64;
                let planned_bytes = plan.iter().map(|c| c.len).sum();
                (
                    Self::Quick {
                        chunks: plan.into_iter(),
                    },
                    total_blocks,
                    planned_bytes,
                )
            }
            SurfaceScanMode::Full => {
                let total_blocks = full_scan_block_count(scannable_bytes, eff_chunk);
                (
                    Self::Full {
                        iter: FullScanIter::new(scannable_bytes, eff_chunk),
                    },
                    total_blocks,
                    scannable_bytes,
                )
            }
        }
    }
}

impl Iterator for ScanPlanIter {
    type Item = ScanChunk;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Quick { chunks } => chunks.next(),
            Self::Full { iter } => iter.next(),
        }
    }
}

/// Worst-case bucket aggregator (`Error > Severe > Slow > Mild > Ok > Pending`).
pub struct SurfaceAggregator {
    disk_size_bytes: u64,
    pub buckets: Vec<SurfaceBucket>,
    pub tiers: SurfaceScanTierCounts,
    pub max_latency_ms: u32,
    pub error_count: u64,
    pub consecutive_errors: u32,
    pub error_samples: Vec<SurfaceErrorSample>,
    pub scanned_blocks: u64,
    pub scanned_bytes: u64,
    pub current_offset_bytes: u64,
    max_error_samples: usize,
    max_consecutive_errors: u32,
    max_total_errors: u64,
}

impl SurfaceAggregator {
    pub fn new(
        disk_size_bytes: u64,
        bucket_count: usize,
        max_error_samples: usize,
        max_consecutive_errors: u32,
        max_total_errors: u64,
    ) -> Self {
        Self {
            disk_size_bytes,
            buckets: vec![SurfaceBucket::default(); bucket_count],
            tiers: SurfaceScanTierCounts::default(),
            max_latency_ms: 0,
            error_count: 0,
            consecutive_errors: 0,
            error_samples: Vec::new(),
            scanned_blocks: 0,
            scanned_bytes: 0,
            current_offset_bytes: 0,
            max_error_samples,
            max_consecutive_errors,
            max_total_errors,
        }
    }

    fn bucket_range(&self, chunk: ScanChunk) -> std::ops::Range<usize> {
        if self.buckets.is_empty() {
            return 0..0;
        }
        let start = offset_to_bucket(chunk.offset, self.disk_size_bytes, self.buckets.len());
        let end_offset = chunk
            .offset
            .saturating_add(chunk.len.saturating_sub(1));
        let end = offset_to_bucket(end_offset, self.disk_size_bytes, self.buckets.len());
        start..end.max(start).saturating_add(1)
    }

    pub fn record_ok(&mut self, chunk: ScanChunk, latency_ms: u32) {
        let grade = classify_latency(latency_ms);
        self.scanned_blocks = self.scanned_blocks.saturating_add(1);
        self.scanned_bytes = self.scanned_bytes.saturating_add(chunk.len);
        self.current_offset_bytes = chunk.offset.saturating_add(chunk.len);
        self.consecutive_errors = 0;
        if latency_ms > self.max_latency_ms {
            self.max_latency_ms = latency_ms;
        }
        match grade {
            LatencyGrade::Ok => self.tiers.ok = self.tiers.ok.saturating_add(1),
            LatencyGrade::Mild => self.tiers.mild = self.tiers.mild.saturating_add(1),
            LatencyGrade::Slow => self.tiers.slow = self.tiers.slow.saturating_add(1),
            LatencyGrade::Severe => self.tiers.severe = self.tiers.severe.saturating_add(1),
            LatencyGrade::Error => self.tiers.error = self.tiers.error.saturating_add(1),
            LatencyGrade::Pending => {}
        }

        for idx in self.bucket_range(chunk) {
            if let Some(bucket) = self.buckets.get_mut(idx) {
                bucket.sampled_blocks = bucket.sampled_blocks.saturating_add(1);
                if latency_ms > bucket.max_latency_ms {
                    bucket.max_latency_ms = latency_ms;
                }
                if grade > bucket.grade {
                    bucket.grade = grade;
                }
            }
        }
    }

    /// Record a media read failure or timeout. Returns `true` if the circuit breaker tripped.
    pub fn record_error(
        &mut self,
        chunk: ScanChunk,
        win32_code: Option<u32>,
        message: String,
        latency_ms: u32,
        is_timeout: bool,
    ) -> bool {
        self.scanned_blocks = self.scanned_blocks.saturating_add(1);
        self.scanned_bytes = self.scanned_bytes.saturating_add(chunk.len);
        self.current_offset_bytes = chunk.offset.saturating_add(chunk.len);
        self.error_count = self.error_count.saturating_add(1);
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        self.tiers.error = self.tiers.error.saturating_add(1);
        if latency_ms > self.max_latency_ms {
            self.max_latency_ms = latency_ms;
        }

        for idx in self.bucket_range(chunk) {
            if let Some(bucket) = self.buckets.get_mut(idx) {
                bucket.sampled_blocks = bucket.sampled_blocks.saturating_add(1);
                bucket.error_count = bucket.error_count.saturating_add(1);
                if latency_ms > bucket.max_latency_ms {
                    bucket.max_latency_ms = latency_ms;
                }
                bucket.grade = LatencyGrade::Error;
            }
        }

        if self.error_samples.len() < self.max_error_samples {
            self.error_samples.push(SurfaceErrorSample {
                offset_bytes: chunk.offset,
                length_bytes: chunk.len,
                win32_code,
                message,
                is_timeout,
            });
        }

        self.consecutive_errors >= self.max_consecutive_errors
            || self.error_count >= self.max_total_errors
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadErrorKind {
    Disconnect,
    AccessDenied,
    InvalidParameter,
    Eof,
    MediaError,
}

/// Distinguish device disconnect / permission / alignment bugs from genuine media read errors.
pub fn classify_win32_read_error(code: u32) -> ReadErrorKind {
    match code {
        // ERROR_DEVICE_NOT_CONNECTED, ERROR_NOT_READY, ERROR_NO_SUCH_DEVICE,
        // ERROR_DEV_NOT_EXIST, ERROR_BAD_UNIT, ERROR_MEDIA_CHANGED,
        // ERROR_NO_MEDIA_IN_DRIVE, ERROR_DEVICE_REMOVED,
        // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_INVALID_HANDLE
        1167 | 21 | 433 | 55 | 20 | 1110 | 1112 | 1617 | 2 | 3 | 6 => ReadErrorKind::Disconnect,
        // ERROR_ACCESS_DENIED
        5 => ReadErrorKind::AccessDenied,
        // ERROR_INVALID_PARAMETER
        87 => ReadErrorKind::InvalidParameter,
        // ERROR_HANDLE_EOF
        38 => ReadErrorKind::Eof,
        // ERROR_CRC (23), ERROR_SECTOR_NOT_FOUND (27), ERROR_READ_FAULT (30),
        // ERROR_GEN_FAILURE (31), ERROR_IO_DEVICE (1117), and any other read error
        _ => ReadErrorKind::MediaError,
    }
}

pub fn describe_win32_read_error(code: u32) -> String {
    match code {
        5 => "权限不足（Win32 错误码 5），请以管理员身份运行 RepoSlim".to_string(),
        20 => "找不到指定设备单元（Win32 错误码 20），设备可能已断开".to_string(),
        21 => "设备未就绪（Win32 错误码 21），可能已休眠或断开连接".to_string(),
        23 => "CRC 数据校验错误（Win32 错误码 23）".to_string(),
        27 => "找不到请求扇区（Win32 错误码 27）".to_string(),
        30 => "读取故障（Win32 错误码 30）".to_string(),
        31 => "连接到系统的设备没有发挥作用（Win32 错误码 31）".to_string(),
        38 => "已到达设备末尾（Win32 错误码 38）".to_string(),
        55 => "指定的网络或存储设备不再存在（Win32 错误码 55）".to_string(),
        87 => "底层只读 I/O 参数或扇区对齐不兼容（Win32 错误码 87）".to_string(),
        433 => "指定的设备不存在（Win32 错误码 433）".to_string(),
        1110 => "驱动器中的介质已更改（Win32 错误码 1110）".to_string(),
        1112 => "驱动器中没有介质（Win32 错误码 1112）".to_string(),
        1117 => "I/O 设备错误（Win32 错误码 1117）".to_string(),
        1167 => "设备未连接（Win32 错误码 1167）".to_string(),
        1617 => "设备已被移除（Win32 错误码 1617）".to_string(),
        other => format!("只读读取失败（Win32 错误码 {other}）"),
    }
}

/// Detect system sleep/hibernate clock jumps in the poll loop.
/// Returns `(counted_ms, suspended)` so sleep duration never inflates block latency or timeout.
pub fn adjust_poll_step_ms(step_elapsed_ms: u64, poll_interval_ms: u32) -> (u64, bool) {
    if step_elapsed_ms > SUSPEND_JUMP_THRESHOLD_MS {
        (u64::from(poll_interval_ms), true)
    } else {
        (step_elapsed_ms, false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReadOutcome {
    Ok {
        bytes_read: u64,
        latency_ms: u32,
        suspend_jumps: u32,
    },
    Cancelled {
        suspend_jumps: u32,
    },
    Timeout {
        latency_ms: u32,
        suspend_jumps: u32,
    },
    IoError {
        code: u32,
        latency_ms: u32,
        suspend_jumps: u32,
    },
}

pub trait RawBlockReader {
    fn geometry(&self) -> ScanGeometry;
    fn read_block(
        &mut self,
        offset: u64,
        len: u64,
        cancel_flag: &AtomicBool,
    ) -> BlockReadOutcome;
}

#[derive(Debug, Clone, Copy)]
pub struct SurfaceScanConfig {
    pub scan_id: u64,
    pub physical_index: u32,
    pub mode: SurfaceScanMode,
    pub chunk_size_bytes: u64,
    pub bucket_count: usize,
    pub quick_sample_count: usize,
    pub throttle_ms: u64,
    pub max_error_samples: usize,
    pub max_consecutive_errors: u32,
    pub max_total_errors: u64,
}

impl SurfaceScanConfig {
    pub fn default_for(scan_id: u64, physical_index: u32, mode: SurfaceScanMode) -> Self {
        Self {
            scan_id,
            physical_index,
            mode,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            bucket_count: DEFAULT_BUCKET_COUNT,
            quick_sample_count: DEFAULT_QUICK_SAMPLE_COUNT,
            throttle_ms: PROGRESS_THROTTLE_MS,
            max_error_samples: MAX_RECORDED_ERROR_SAMPLES,
            max_consecutive_errors: MAX_CONSECUTIVE_READ_ERRORS,
            max_total_errors: MAX_TOTAL_READ_ERRORS,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    cfg: &SurfaceScanConfig,
    geom: ScanGeometry,
    phase: SurfaceScanPhase,
    eff_chunk: u64,
    total_blocks: u64,
    planned_bytes: u64,
    elapsed_ms: u64,
    active_scan_ms: u64,
    suspend_jumps_detected: u32,
    requires_elevation: bool,
    stop_reason: Option<String>,
    agg: &SurfaceAggregator,
) -> SurfaceScanProgress {
    let speed_bytes_per_sec = if active_scan_ms > 0 {
        u64::try_from((u128::from(agg.scanned_bytes) * 1000) / u128::from(active_scan_ms))
            .unwrap_or(u64::MAX)
    } else {
        0
    };
    let eta_ms = if phase == SurfaceScanPhase::Running && speed_bytes_per_sec > 0 {
        let remaining = planned_bytes.saturating_sub(agg.scanned_bytes);
        Some(
            u64::try_from((u128::from(remaining) * 1000) / u128::from(speed_bytes_per_sec))
                .unwrap_or(u64::MAX),
        )
    } else if phase == SurfaceScanPhase::Completed {
        Some(0)
    } else {
        None
    };

    SurfaceScanProgress {
        scan_id: cfg.scan_id,
        physical_index: cfg.physical_index,
        mode: cfg.mode,
        phase,
        disk_size_bytes: geom.disk_size_bytes,
        scannable_bytes: geom.scannable_bytes,
        logical_sector_size: geom.logical_sector_size,
        physical_sector_size: geom.physical_sector_size,
        io_unit_bytes: geom.io_unit_bytes,
        buffer_align_bytes: geom.buffer_align_bytes as u32,
        chunk_size_bytes: eff_chunk,
        bucket_count: cfg.bucket_count,
        total_blocks,
        scanned_blocks: agg.scanned_blocks,
        scanned_bytes: agg.scanned_bytes,
        planned_bytes,
        speed_bytes_per_sec,
        eta_ms,
        elapsed_ms,
        max_latency_ms: agg.max_latency_ms,
        current_offset_bytes: agg.current_offset_bytes,
        error_count: agg.error_count,
        consecutive_errors: agg.consecutive_errors,
        suspend_jumps_detected,
        requires_elevation,
        stop_reason,
        tiers: agg.tiers.clone(),
        buckets: agg.buckets.clone(),
        error_samples: agg.error_samples.clone(),
    }
}

pub fn run_surface_scan_engine<R: RawBlockReader, F: FnMut(&SurfaceScanProgress)>(
    reader: &mut R,
    cfg: &SurfaceScanConfig,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> SurfaceScanProgress {
    let geom = reader.geometry();
    let eff_chunk = resolve_chunk_size(geom.scannable_bytes, cfg.chunk_size_bytes, geom.io_unit_bytes);
    let (plan, total_blocks, planned_bytes) = ScanPlanIter::build(
        cfg.mode,
        geom.scannable_bytes,
        eff_chunk,
        geom.io_unit_bytes,
        cfg.quick_sample_count,
    );

    let mut agg = SurfaceAggregator::new(
        geom.disk_size_bytes,
        cfg.bucket_count,
        cfg.max_error_samples,
        cfg.max_consecutive_errors,
        cfg.max_total_errors,
    );

    let start = Instant::now();
    let mut last_emit_ms = 0u64;
    let mut active_scan_ms = 0u64;
    let mut suspend_jumps_detected = 0u32;
    let mut final_phase = SurfaceScanPhase::Completed;
    let mut requires_elevation = false;
    let mut stop_reason: Option<String> = None;

    // Initial snapshot so the UI immediately renders disk geometry and empty grid.
    on_progress(&build_snapshot(
        cfg,
        geom,
        SurfaceScanPhase::Running,
        eff_chunk,
        total_blocks,
        planned_bytes,
        0,
        0,
        0,
        false,
        None,
        &agg,
    ));

    for chunk in plan {
        if cancel_flag.load(Ordering::SeqCst) {
            final_phase = SurfaceScanPhase::Cancelled;
            stop_reason = Some("已按用户请求取消扫描".to_string());
            break;
        }

        let outcome = reader.read_block(chunk.offset, chunk.len, cancel_flag);
        match outcome {
            BlockReadOutcome::Ok {
                bytes_read,
                latency_ms,
                suspend_jumps,
            } => {
                suspend_jumps_detected = suspend_jumps_detected.saturating_add(suspend_jumps);
                active_scan_ms = active_scan_ms.saturating_add(u64::from(latency_ms));
                if bytes_read == 0 {
                    // Clean end-of-media reached.
                    final_phase = SurfaceScanPhase::Completed;
                    break;
                }
                agg.record_ok(chunk, latency_ms);
            }
            BlockReadOutcome::Cancelled { suspend_jumps } => {
                suspend_jumps_detected = suspend_jumps_detected.saturating_add(suspend_jumps);
                final_phase = SurfaceScanPhase::Cancelled;
                stop_reason = Some("已按用户请求取消扫描".to_string());
                break;
            }
            BlockReadOutcome::Timeout {
                latency_ms,
                suspend_jumps,
            } => {
                suspend_jumps_detected = suspend_jumps_detected.saturating_add(suspend_jumps);
                active_scan_ms = active_scan_ms.saturating_add(u64::from(latency_ms));
                let tripped = agg.record_error(
                    chunk,
                    None,
                    format!("单块只读响应超时（>{} 秒），已取消该次读取并跳过", BLOCK_TIMEOUT_MS / 1000),
                    latency_ms,
                    true,
                );
                if tripped {
                    final_phase = SurfaceScanPhase::AbortedErrorLimit;
                    stop_reason = Some(format!(
                        "连续或累计读取错误/超时达到安全熔断阈值（连续 {} / 累计 {}），已自动停止以保护硬盘",
                        agg.consecutive_errors, agg.error_count
                    ));
                    break;
                }
            }
            BlockReadOutcome::IoError {
                code,
                latency_ms,
                suspend_jumps,
            } => {
                suspend_jumps_detected = suspend_jumps_detected.saturating_add(suspend_jumps);
                active_scan_ms = active_scan_ms.saturating_add(u64::from(latency_ms));
                let desc = describe_win32_read_error(code);
                match classify_win32_read_error(code) {
                    ReadErrorKind::Disconnect => {
                        final_phase = SurfaceScanPhase::Disconnected;
                        stop_reason = Some(format!("检测到设备断开或不可访问，已立即中止：{desc}"));
                        break;
                    }
                    ReadErrorKind::AccessDenied => {
                        final_phase = SurfaceScanPhase::Failed;
                        requires_elevation = true;
                        stop_reason = Some(desc);
                        break;
                    }
                    ReadErrorKind::InvalidParameter => {
                        final_phase = SurfaceScanPhase::Failed;
                        stop_reason = Some(format!("只读对齐/参数被系统拒绝，已中止避免误报坏道：{desc}"));
                        break;
                    }
                    ReadErrorKind::Eof => {
                        final_phase = SurfaceScanPhase::Completed;
                        break;
                    }
                    ReadErrorKind::MediaError => {
                        let tripped = agg.record_error(chunk, Some(code), desc, latency_ms, false);
                        if tripped {
                            final_phase = SurfaceScanPhase::AbortedErrorLimit;
                            stop_reason = Some(format!(
                                "连续或累计读取错误达到安全熔断阈值（连续 {} / 累计 {}），已自动停止以保护硬盘",
                                agg.consecutive_errors, agg.error_count
                            ));
                            break;
                        }
                    }
                }
            }
        }

        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if cfg.throttle_ms == 0 || elapsed_ms.saturating_sub(last_emit_ms) >= cfg.throttle_ms {
            last_emit_ms = elapsed_ms;
            on_progress(&build_snapshot(
                cfg,
                geom,
                SurfaceScanPhase::Running,
                eff_chunk,
                total_blocks,
                planned_bytes,
                elapsed_ms,
                active_scan_ms,
                suspend_jumps_detected,
                false,
                None,
                &agg,
            ));
        }
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let final_snap = build_snapshot(
        cfg,
        geom,
        final_phase,
        eff_chunk,
        total_blocks,
        planned_bytes,
        elapsed_ms,
        active_scan_ms,
        suspend_jumps_detected,
        requires_elevation,
        stop_reason,
        &agg,
    );
    on_progress(&final_snap);
    final_snap
}

#[cfg(windows)]
mod win_reader {
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use tauri::Emitter;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_IO_PENDING,
        GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentThread, ResetEvent, SetThreadPriority, WaitForSingleObject,
        THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
    };

    use super::super::win_ioctl::{
        query_access_alignment, query_disk_capacity, query_drive_geometry_fallback, to_wide_null,
        OwnedHandle,
    };
    use super::{
        adjust_poll_step_ms, describe_win32_read_error, resolve_scan_geometry,
        run_surface_scan_engine, AlignedBuffer, BlockReadOutcome, RawBlockReader,
        ScanLifecycleGuard, SurfaceScanConfig, SurfaceScanPhase, SurfaceScanProgress,
        SurfaceScanRequest, SurfaceScanState, SurfaceScanTierCounts, BLOCK_TIMEOUT_MS,
        DEFAULT_BUCKET_COUNT, DEFAULT_CHUNK_SIZE_BYTES, DISK_SURFACE_SCAN_PROGRESS_EVENT,
        MAX_PHYSICAL_DRIVE_INDEX, POLL_INTERVAL_MS,
    };

    struct SleepInhibitGuard(bool);

    impl SleepInhibitGuard {
        fn acquire() -> Self {
            // SAFETY: SetThreadExecutionState is a thread-local power-request API with no pointers.
            let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            Self(prev != 0)
        }
    }

    impl Drop for SleepInhibitGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: restores the calling thread's execution state to allow normal sleep.
                unsafe {
                    SetThreadExecutionState(ES_CONTINUOUS);
                }
            }
        }
    }

    struct ThreadPriorityGuard(bool);

    impl ThreadPriorityGuard {
        fn lower() -> Self {
            // SAFETY: GetCurrentThread returns a valid pseudo-handle for the current thread.
            let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
            Self(ok != 0)
        }
    }

    impl Drop for ThreadPriorityGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: restores the calling thread's priority back to normal before returning to pool.
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
                }
            }
        }
    }

    struct OwnedEvent(HANDLE);

    impl OwnedEvent {
        fn new_manual_reset() -> Result<Self, u32> {
            // SAFETY: all parameters are valid; returns null on failure.
            let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if h.is_null() {
                // SAFETY: immediate call after CreateEventW failure on the same thread.
                Err(unsafe { GetLastError() })
            } else {
                Ok(Self(h))
            }
        }
    }

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: OwnedEvent exclusively owns the valid event handle from CreateEventW.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct WinPhysicalDriveReader {
        handle: OwnedHandle,
        event: OwnedEvent,
        geometry: super::ScanGeometry,
        buffer: AlignedBuffer,
    }

    impl WinPhysicalDriveReader {
        fn open(physical_index: u32) -> Result<Self, String> {
            if physical_index > MAX_PHYSICAL_DRIVE_INDEX {
                return Err(format!("物理硬盘索引超出允许范围: {physical_index}"));
            }
            let path = format!(r"\\.\PhysicalDrive{physical_index}");
            let wide = to_wide_null(&path);
            // Strictly read-only: GENERIC_READ only, no write bits, no FILE_FLAG_SEQUENTIAL_SCAN
            // (ignored when FILE_FLAG_NO_BUFFERING is set).
            // SAFETY: wide is NUL-terminated; CreateFileW returns INVALID_HANDLE_VALUE on error.
            let raw_handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if raw_handle.is_null() || raw_handle == INVALID_HANDLE_VALUE {
                // SAFETY: immediate call after CreateFileW failure on same thread.
                let code = unsafe { GetLastError() };
                if code == ERROR_ACCESS_DENIED {
                    return Err(
                        "打开物理硬盘进行只读延迟扫描需要管理员权限，请退出后右键 RepoSlim 选择「以管理员身份运行」"
                            .to_string(),
                    );
                }
                return Err(format!("无法以只读方式打开 {path}：{}", describe_win32_read_error(code)));
            }
            let handle = OwnedHandle(raw_handle);

            let (mut logical_sector, physical_sector) = query_access_alignment(handle.0);
            let mut disk_size = query_disk_capacity(handle.0).unwrap_or(0);
            if disk_size == 0 || logical_sector.is_none() {
                if let Some((fb_size, fb_sector)) = query_drive_geometry_fallback(handle.0) {
                    if disk_size == 0 {
                        disk_size = fb_size;
                    }
                    if logical_sector.is_none() {
                        logical_sector = fb_sector;
                    }
                }
            }

            let geometry = resolve_scan_geometry(disk_size, logical_sector, physical_sector)?;
            let buf_len = usize::try_from(DEFAULT_CHUNK_SIZE_BYTES.min(geometry.scannable_bytes))
                .map_err(|_| "I/O 缓冲区长度超出平台 usize 范围".to_string())?;
            let buffer = AlignedBuffer::new(buf_len, geometry.buffer_align_bytes)?;
            let event = OwnedEvent::new_manual_reset()
                .map_err(|code| format!("创建异步 I/O 事件句柄失败（Win32 错误码 {code}）"))?;

            Ok(Self {
                handle,
                event,
                geometry,
                buffer,
            })
        }
    }

    impl RawBlockReader for WinPhysicalDriveReader {
        fn geometry(&self) -> super::ScanGeometry {
            self.geometry
        }

        fn read_block(
            &mut self,
            offset: u64,
            len: u64,
            cancel_flag: &AtomicBool,
        ) -> BlockReadOutcome {
            let Ok(read_len_usize) = usize::try_from(len) else {
                return BlockReadOutcome::IoError {
                    code: 87,
                    latency_ms: 0,
                    suspend_jumps: 0,
                };
            };
            if read_len_usize == 0 || read_len_usize > self.buffer.len() {
                return BlockReadOutcome::IoError {
                    code: 87,
                    latency_ms: 0,
                    suspend_jumps: 0,
                };
            }
            let Ok(read_len_u32) = u32::try_from(read_len_usize) else {
                return BlockReadOutcome::IoError {
                    code: 87,
                    latency_ms: 0,
                    suspend_jumps: 0,
                };
            };

            // SAFETY: self.event.0 is a valid manual-reset event exclusively owned by self.
            unsafe {
                ResetEvent(self.event.0);
            }

            // SAFETY: OVERLAPPED is a plain-old-data Win32 struct safely zero-initialized.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = offset as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
            ov.hEvent = self.event.0;

            let buf_slice = self.buffer.as_mut_slice();
            let mut sync_bytes_read: u32 = 0;
            let op_start = Instant::now();

            // SAFETY: handle is opened exclusively for this single-threaded reader with
            // FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING; buf_slice is aligned to
            // buffer_align_bytes and has at least read_len_u32 writable bytes; ov and buf_slice
            // stay pinned on this stack frame until either synchronous completion or a blocking
            // GetOverlappedResult drain completes after CancelIoEx.
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf_slice.as_mut_ptr(),
                    read_len_u32,
                    &mut sync_bytes_read,
                    &mut ov,
                )
            };

            if ok != 0 {
                let latency_ms = u32::try_from(op_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                return BlockReadOutcome::Ok {
                    bytes_read: u64::from(sync_bytes_read),
                    latency_ms,
                    suspend_jumps: 0,
                };
            }

            // SAFETY: immediate call after ReadFile returned 0 on the same thread.
            let err = unsafe { GetLastError() };
            if err == ERROR_HANDLE_EOF {
                let latency_ms = u32::try_from(op_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                return BlockReadOutcome::IoError {
                    code: err,
                    latency_ms,
                    suspend_jumps: 0,
                };
            }
            if err != ERROR_IO_PENDING {
                let latency_ms = u32::try_from(op_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                return BlockReadOutcome::IoError {
                    code: err,
                    latency_ms,
                    suspend_jumps: 0,
                };
            }

            let mut active_ms = 0u64;
            let mut suspend_jumps = 0u32;

            loop {
                let tick_start = Instant::now();
                // SAFETY: self.event.0 is a valid event handle owned by self.
                let wait = unsafe { WaitForSingleObject(self.event.0, POLL_INTERVAL_MS) };
                let tick_elapsed_ms = u64::try_from(tick_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let (counted_ms, jumped) = adjust_poll_step_ms(tick_elapsed_ms, POLL_INTERVAL_MS);
                active_ms = active_ms.saturating_add(counted_ms);
                if jumped {
                    suspend_jumps = suspend_jumps.saturating_add(1);
                }

                if wait == WAIT_OBJECT_0 {
                    let mut transferred: u32 = 0;
                    // SAFETY: event is signaled; handle and ov are still alive on this thread.
                    let res_ok = unsafe { GetOverlappedResult(self.handle.0, &ov, &mut transferred, 0) };
                    let latency_ms = u32::try_from(active_ms).unwrap_or(u32::MAX);
                    if res_ok != 0 {
                        return BlockReadOutcome::Ok {
                            bytes_read: u64::from(transferred),
                            latency_ms,
                            suspend_jumps,
                        };
                    }
                    // SAFETY: immediate call after GetOverlappedResult failure.
                    let io_err = unsafe { GetLastError() };
                    return BlockReadOutcome::IoError {
                        code: io_err,
                        latency_ms,
                        suspend_jumps,
                    };
                }

                let cancelled = cancel_flag.load(Ordering::SeqCst);
                let timed_out = active_ms >= u64::from(BLOCK_TIMEOUT_MS);
                let wait_failed = wait != WAIT_TIMEOUT;

                if cancelled || timed_out || wait_failed {
                    // Cancel the pending overlapped IRP and mandatorily block until the kernel
                    // finishes touching `ov` and `buf_slice` so dropping them cannot cause UAF.
                    // SAFETY: handle and ov are exclusively owned and valid on this thread.
                    unsafe {
                        CancelIoEx(self.handle.0, &ov);
                    }
                    let mut drained: u32 = 0;
                    // SAFETY: bWait = 1 guarantees the IRP completes before returning.
                    let drain_ok =
                        unsafe { GetOverlappedResult(self.handle.0, &ov, &mut drained, 1) };
                    let latency_ms = u32::try_from(active_ms).unwrap_or(u32::MAX);

                    if cancelled {
                        return BlockReadOutcome::Cancelled { suspend_jumps };
                    }
                    if timed_out {
                        return BlockReadOutcome::Timeout {
                            latency_ms,
                            suspend_jumps,
                        };
                    }
                    if drain_ok != 0 {
                        return BlockReadOutcome::Ok {
                            bytes_read: u64::from(drained),
                            latency_ms,
                            suspend_jumps,
                        };
                    }
                    // SAFETY: immediate call after GetOverlappedResult failure.
                    let drain_err = unsafe { GetLastError() };
                    return BlockReadOutcome::IoError {
                        code: drain_err,
                        latency_ms,
                        suspend_jumps,
                    };
                }
            }
        }
    }

    pub async fn start_disk_surface_scan_windows(
        request: SurfaceScanRequest,
        app: tauri::AppHandle,
        state: tauri::State<'_, SurfaceScanState>,
        disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
    ) -> Result<SurfaceScanProgress, String> {
        if request.physical_index > MAX_PHYSICAL_DRIVE_INDEX {
            return Err(format!("物理硬盘索引超出允许范围: {}", request.physical_index));
        }

        if state
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("已有硬盘只读延迟扫描正在进行中，请先等待完成或取消".to_string());
        }

        state.cancel_flag.store(false, Ordering::SeqCst);
        let scan_id = state.next_scan_id.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let running = Arc::clone(&state.running);
        let cancel_flag = Arc::clone(&state.cancel_flag);
        let disk_gate_handle = disk_gate.inner().clone();
        let emitter = app.clone();
        let panic_emitter = app.clone();
        let panic_phys_idx = request.physical_index;
        let panic_mode = request.mode;

        let join_res = tauri::async_runtime::spawn_blocking(move || {
            let mut guard = ScanLifecycleGuard::new(running, move || {
                let _ = panic_emitter.emit(
                    DISK_SURFACE_SCAN_PROGRESS_EVENT,
                    SurfaceScanProgress {
                        scan_id,
                        physical_index: panic_phys_idx,
                        mode: panic_mode,
                        phase: SurfaceScanPhase::Failed,
                        disk_size_bytes: 0,
                        scannable_bytes: 0,
                        logical_sector_size: 0,
                        physical_sector_size: 0,
                        io_unit_bytes: 0,
                        buffer_align_bytes: 0,
                        chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
                        bucket_count: DEFAULT_BUCKET_COUNT,
                        total_blocks: 0,
                        scanned_blocks: 0,
                        scanned_bytes: 0,
                        planned_bytes: 0,
                        speed_bytes_per_sec: 0,
                        eta_ms: None,
                        elapsed_ms: 0,
                        max_latency_ms: 0,
                        current_offset_bytes: 0,
                        error_count: 0,
                        consecutive_errors: 0,
                        suspend_jumps_detected: 0,
                        requires_elevation: false,
                        stop_reason: Some("扫描线程发生异常终止，已自动释放状态".to_string()),
                        tiers: SurfaceScanTierCounts::default(),
                        buckets: Vec::new(),
                        error_samples: Vec::new(),
                    },
                );
            });

            let _disk_gate_guard = match disk_gate_handle.try_acquire(
                [crate::disk_gate::key_for_physical_disk(request.physical_index)],
                crate::disk_gate::DiskTaskKind::SurfaceScan,
                format!("PhysicalDrive{}", request.physical_index),
            ) {
                Ok(g) => g,
                Err(conflict) => {
                    guard.disarm();
                    return Err(conflict.to_string());
                }
            };

            let _sleep_guard = SleepInhibitGuard::acquire();
            let _priority_guard = ThreadPriorityGuard::lower();

            let mut reader = match WinPhysicalDriveReader::open(request.physical_index) {
                Ok(r) => r,
                Err(msg) => {
                    guard.disarm();
                    return Err(msg);
                }
            };

            let cfg = SurfaceScanConfig::default_for(scan_id, request.physical_index, request.mode);
            let final_snap = run_surface_scan_engine(&mut reader, &cfg, &cancel_flag, |progress| {
                let _ = emitter.emit(DISK_SURFACE_SCAN_PROGRESS_EVENT, progress);
            });

            guard.disarm();
            Ok(final_snap)
        })
        .await;

        match join_res {
            Ok(res) => res,
            Err(join_err) => Err(format!("硬盘只读延迟扫描任务异常终止: {join_err}")),
        }
    }
}

#[tauri::command]
pub async fn start_disk_surface_scan(
    request: SurfaceScanRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, SurfaceScanState>,
    disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
) -> Result<SurfaceScanProgress, String> {
    #[cfg(windows)]
    {
        win_reader::start_disk_surface_scan_windows(request, app, state, disk_gate).await
    }
    #[cfg(not(windows))]
    {
        let _ = (request, app, state, disk_gate);
        Err("当前平台暂不支持原生只读物理盘延迟扫描".to_string())
    }
}

#[tauri::command]
pub fn cancel_disk_surface_scan(state: tauri::State<'_, SurfaceScanState>) -> Result<(), String> {
    state.cancel_flag.store(true, Ordering::SeqCst);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockReader {
        geom: ScanGeometry,
        outcomes: VecDeque<BlockReadOutcome>,
        cancel_after: Option<(usize, Arc<AtomicBool>)>,
        calls: Vec<(u64, u64)>,
    }

    impl MockReader {
        fn new(geom: ScanGeometry) -> Self {
            Self {
                geom,
                outcomes: VecDeque::new(),
                cancel_after: None,
                calls: Vec::new(),
            }
        }
    }

    impl RawBlockReader for MockReader {
        fn geometry(&self) -> ScanGeometry {
            self.geom
        }

        fn read_block(
            &mut self,
            offset: u64,
            len: u64,
            _cancel_flag: &AtomicBool,
        ) -> BlockReadOutcome {
            self.calls.push((offset, len));
            if let Some((trigger, ref flag)) = self.cancel_after {
                if self.calls.len() >= trigger {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            self.outcomes.pop_front().unwrap_or(BlockReadOutcome::Ok {
                bytes_read: len,
                latency_ms: 10,
                suspend_jumps: 0,
            })
        }
    }

    #[test]
    fn aligned_buffer_satisfies_power_of_two_alignments() {
        for align in [4096usize, 8192, 65_536] {
            let mut buf = AlignedBuffer::new(1_048_576, align).expect("valid aligned buffer");
            assert_eq!(buf.align(), align);
            assert_eq!(buf.len(), 1_048_576);
            assert_eq!((buf.as_slice().as_ptr() as usize) % align, 0);
            buf.as_mut_slice()[0] = 0xAA;
            assert_eq!(buf.as_slice()[0], 0xAA);
        }
        assert!(AlignedBuffer::new(4096, 0).is_err());
        assert!(AlignedBuffer::new(4096, 3000).is_err());
        assert!(AlignedBuffer::new(4096, 131_072).is_err());
    }

    #[test]
    fn resolve_geometry_handles_zero_tiny_512e_and_4kn() {
        assert!(resolve_scan_geometry(0, Some(512), Some(4096)).is_err());
        assert!(resolve_scan_geometry(1024, Some(4096), Some(4096)).is_err());

        let g512e = resolve_scan_geometry(10_000, Some(512), Some(4096)).expect("512e geometry");
        assert_eq!(g512e.io_unit_bytes, 512);
        assert_eq!(g512e.buffer_align_bytes, 4096);
        assert_eq!(g512e.scannable_bytes, 9728);

        let g8k = resolve_scan_geometry(16_384, Some(512), Some(8192)).expect("8K phys geometry");
        assert_eq!(g8k.io_unit_bytes, 512);
        assert_eq!(g8k.buffer_align_bytes, 8192);

        let g_missing = resolve_scan_geometry(20_000, Some(0), None).expect("fallback geometry");
        assert_eq!(g_missing.io_unit_bytes, 4096);
        assert_eq!(g_missing.buffer_align_bytes, 4096);
        assert_eq!(g_missing.scannable_bytes, 16_384);
    }

    #[test]
    fn offset_to_bucket_handles_16tb_and_u64_max_without_overflow() {
        let tb16: u64 = 16 * 1024 * 1024 * 1024 * 1024;
        assert_eq!(offset_to_bucket(0, tb16, 400), 0);
        assert_eq!(offset_to_bucket(tb16 - 1, tb16, 400), 399);
        assert_eq!(offset_to_bucket(tb16 / 2, tb16, 400), 200);
        assert_eq!(offset_to_bucket(u64::MAX, u64::MAX, 400), 399);
        assert_eq!(offset_to_bucket(100, 0, 400), 0);
    }

    #[test]
    fn quick_sample_plan_is_monotonic_non_overlapping_and_falls_back_on_small_disk() {
        let small = build_quick_sample_plan(4096 * 5, 1_048_576, 4096, 400);
        assert_eq!(small.len(), 1);
        assert_eq!(small[0], ScanChunk { offset: 0, len: 4096 * 5 });

        let tb16: u64 = 16 * 1024 * 1024 * 1024 * 1024;
        let large = build_quick_sample_plan(tb16, DEFAULT_CHUNK_SIZE_BYTES, 4096, 400);
        assert_eq!(large.len(), 400);
        let mut prev_end = 0u64;
        for (i, c) in large.iter().enumerate() {
            assert_eq!(c.offset % 4096, 0);
            assert_eq!(c.len, DEFAULT_CHUNK_SIZE_BYTES);
            if i > 0 {
                assert!(c.offset >= prev_end);
            }
            prev_end = c.offset + c.len;
            assert!(prev_end <= tb16);
        }
        assert_eq!(large.last().unwrap().offset + large.last().unwrap().len, tb16);
    }

    #[test]
    fn full_scan_iter_truncates_tail_and_matches_block_count() {
        let scannable = DEFAULT_CHUNK_SIZE_BYTES * 2 + 12_288;
        let expected_count = full_scan_block_count(scannable, DEFAULT_CHUNK_SIZE_BYTES);
        let chunks: Vec<_> = FullScanIter::new(scannable, DEFAULT_CHUNK_SIZE_BYTES).collect();
        assert_eq!(chunks.len() as u64, expected_count);
        assert_eq!(chunks.last().unwrap().len, 12_288);
        assert_eq!(chunks.iter().map(|c| c.len).sum::<u64>(), scannable);
    }

    #[test]
    fn aggregator_preserves_worst_grade_and_caps_error_samples() {
        let mut agg = SurfaceAggregator::new(1000, 10, 2, 16, 256);
        agg.record_ok(ScanChunk { offset: 0, len: 10 }, 5);
        assert_eq!(agg.buckets[0].grade, LatencyGrade::Ok);
        agg.record_ok(ScanChunk { offset: 10, len: 10 }, 200);
        assert_eq!(agg.buckets[0].grade, LatencyGrade::Slow);
        agg.record_ok(ScanChunk { offset: 20, len: 10 }, 2);
        assert_eq!(agg.buckets[0].grade, LatencyGrade::Slow);
        agg.record_error(ScanChunk { offset: 30, len: 10 }, Some(23), "CRC".into(), 900, false);
        assert_eq!(agg.buckets[0].grade, LatencyGrade::Error);
        assert_eq!(agg.buckets[0].error_count, 1);
        agg.record_error(ScanChunk { offset: 40, len: 10 }, Some(27), "SEC".into(), 800, false);
        agg.record_error(ScanChunk { offset: 50, len: 10 }, Some(1117), "IO".into(), 700, false);
        assert_eq!(agg.error_samples.len(), 2);
        assert_eq!(agg.buckets[0].error_count, 3);
    }

    #[test]
    fn win32_error_classification_and_suspend_jump_detection() {
        for code in [1167, 21, 433, 55, 20, 1110, 1112, 1617, 2, 3, 6] {
            assert_eq!(classify_win32_read_error(code), ReadErrorKind::Disconnect);
        }
        assert_eq!(classify_win32_read_error(5), ReadErrorKind::AccessDenied);
        assert_eq!(classify_win32_read_error(87), ReadErrorKind::InvalidParameter);
        assert_eq!(classify_win32_read_error(38), ReadErrorKind::Eof);
        for code in [23, 27, 30, 31, 1117] {
            assert_eq!(classify_win32_read_error(code), ReadErrorKind::MediaError);
        }

        assert_eq!(adjust_poll_step_ms(100, 100), (100, false));
        assert_eq!(adjust_poll_step_ms(60_000, 100), (100, true));
    }

    #[test]
    fn engine_completes_cancels_disconnects_and_trips_circuit_breaker() {
        let geom = resolve_scan_geometry(DEFAULT_CHUNK_SIZE_BYTES * 20, Some(512), Some(4096))
            .expect("valid mock geometry");
        let cfg = SurfaceScanConfig {
            throttle_ms: 0,
            ..SurfaceScanConfig::default_for(1, 0, SurfaceScanMode::Full)
        };

        // 1. Normal completion
        let mut r_ok = MockReader::new(geom);
        let cancel = AtomicBool::new(false);
        let mut emitted = 0usize;
        let res = run_surface_scan_engine(&mut r_ok, &cfg, &cancel, |_| emitted += 1);
        assert_eq!(res.phase, SurfaceScanPhase::Completed);
        assert_eq!(res.scanned_blocks, 20);
        assert!(emitted >= 2);

        // 2. Immediate abort on disconnect (never counted as bad sector)
        let mut r_disc = MockReader::new(geom);
        r_disc.outcomes.push_back(BlockReadOutcome::IoError {
            code: 1167,
            latency_ms: 5,
            suspend_jumps: 0,
        });
        let res = run_surface_scan_engine(&mut r_disc, &cfg, &cancel, |_| {});
        assert_eq!(res.phase, SurfaceScanPhase::Disconnected);
        assert_eq!(res.error_count, 0);
        assert_eq!(r_disc.calls.len(), 1);

        // 3. Circuit breaker at 16 consecutive CRC errors
        let mut r_cb = MockReader::new(geom);
        for _ in 0..20 {
            r_cb.outcomes.push_back(BlockReadOutcome::IoError {
                code: 23,
                latency_ms: 120,
                suspend_jumps: 0,
            });
        }
        let res = run_surface_scan_engine(&mut r_cb, &cfg, &cancel, |_| {});
        assert_eq!(res.phase, SurfaceScanPhase::AbortedErrorLimit);
        assert_eq!(res.consecutive_errors, 16);
        assert_eq!(r_cb.calls.len(), 16);

        // 4. Mid-scan cancellation
        let cancel_mid = Arc::new(AtomicBool::new(false));
        let mut r_cancel = MockReader::new(geom);
        r_cancel.cancel_after = Some((3, Arc::clone(&cancel_mid)));
        let res = run_surface_scan_engine(&mut r_cancel, &cfg, &cancel_mid, |_| {});
        assert_eq!(res.phase, SurfaceScanPhase::Cancelled);
        assert_eq!(r_cancel.calls.len(), 3);
    }

    #[test]
    fn lifecycle_guard_resets_running_and_fires_callback_on_panic() {
        let running = Arc::new(AtomicBool::new(true));
        let panicked = Arc::new(AtomicBool::new(false));

        let r_clone = Arc::clone(&running);
        let p_clone = Arc::clone(&panicked);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ScanLifecycleGuard::new(r_clone, move || {
                p_clone.store(true, Ordering::SeqCst);
            });
            panic!("simulated worker panic");
        }));

        assert!(res.is_err());
        assert!(!running.load(Ordering::SeqCst));
        assert!(panicked.load(Ordering::SeqCst));
    }
}
