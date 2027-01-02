//! High-throughput ShadowCopy volume bitmap reader and page-aligned direct copier.
//!
//! Safety invariants:
//! - Opens ShadowCopy `DeviceObject` strictly read-only (`GENERIC_READ`, shared read/write,
//!   never locks or dismounts the volume).
//! - Opens target device with `FILE_FLAG_NO_BUFFERING` and flushes once per batch via
//!   `FlushFileBuffers`.
//! - Never reads past `number_sectors * bytes_per_sector` (avoids backup `$Boot` sector EOF).
//! - All `windows-sys` calls are confined strictly inside `#[cfg(windows)]` with every Win32
//!   return value checked before proceeding.

use diskops_proto::{CancellationToken, ERR_USER_CANCELLED};

/// Default chunk size for extent splitting and double-buffered direct I/O (8 MiB).
pub const DEFAULT_CLONE_CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper bound for a single chunk transfer (16 MiB).
pub const MAX_CLONE_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Default micro-gap merge threshold (64 KiB) to coalesce tiny unallocated holes.
pub const DEFAULT_MAX_GAP_MERGE_BYTES: u64 = 64 * 1024;
/// Page alignment required for high-throughput unbuffered direct I/O (4096 bytes).
pub const DEFAULT_PAGE_ALIGN_BYTES: usize = 4096;

/// NTFS volume geometry extracted from `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsVolumeGeometry {
    pub number_sectors: u64,
    pub total_clusters: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
}

/// Byte-addressed contiguous extent relative to a volume start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloneByteExtent {
    pub offset: u64,
    pub length: u64,
}

/// Cumulative statistics emitted during streaming clone/copy/zero passes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloneCopyStats {
    pub bytes_copied: u64,
    pub bytes_skipped: u64,
    pub chunks_written: u64,
    pub elapsed_ms: u64,
}

/// Tuning parameters for bitmap extraction and unbuffered aligned copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloneIoConfig {
    pub chunk_bytes: usize,
    pub max_gap_merge_bytes: u64,
    pub sector_size: u32,
}

impl Default for CloneIoConfig {
    fn default() -> Self {
        Self {
            chunk_bytes: DEFAULT_CLONE_CHUNK_BYTES,
            max_gap_merge_bytes: DEFAULT_MAX_GAP_MERGE_BYTES,
            sector_size: 512,
        }
    }
}

/// Normalizes `max_chunk_bytes` into `[1, MAX_CLONE_CHUNK_BYTES]` with default fallback.
fn effective_chunk_limit(max_chunk_bytes: usize) -> usize {
    if max_chunk_bytes == 0 {
        DEFAULT_CLONE_CHUNK_BYTES
    } else {
        max_chunk_bytes.min(MAX_CLONE_CHUNK_BYTES)
    }
}

/// Merges adjacent byte extents separated by at most `max_gap_merge_bytes`, then splits any
/// extent longer than `max_chunk_bytes` into bounded chunks.
pub fn merge_and_split_extents(
    raw_extents: &[CloneByteExtent],
    max_chunk_bytes: usize,
    max_gap_merge_bytes: u64,
) -> Vec<CloneByteExtent> {
    if raw_extents.is_empty() {
        return Vec::new();
    }

    let chunk_limit = effective_chunk_limit(max_chunk_bytes) as u64;
    let mut merged: Vec<CloneByteExtent> = Vec::new();

    for &ext in raw_extents {
        if ext.length == 0 {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            let last_end = last.offset.saturating_add(last.length);
            if ext.offset <= last_end {
                let new_end = last_end.max(ext.offset.saturating_add(ext.length));
                last.length = new_end.saturating_sub(last.offset);
                continue;
            }
            let gap = ext.offset.saturating_sub(last_end);
            if gap <= max_gap_merge_bytes {
                let new_end = ext.offset.saturating_add(ext.length);
                last.length = new_end.saturating_sub(last.offset);
                continue;
            }
        }
        merged.push(ext);
    }

    let mut out = Vec::with_capacity(merged.len());
    for ext in merged {
        let mut cur = ext.offset;
        let mut rem = ext.length;
        while rem > 0 {
            let piece = rem.min(chunk_limit);
            out.push(CloneByteExtent {
                offset: cur,
                length: piece,
            });
            cur = cur.saturating_add(piece);
            rem -= piece;
        }
    }
    out
}

/// Extracts allocated cluster extents from an NTFS volume bitmap window, merges contiguous runs
/// and micro-gaps up to `max_gap_merge_bytes`, and slices runs to at most `max_chunk_bytes`
/// (default 8 MiB, hard cap 16 MiB).
pub fn extract_allocated_extents_from_bitmap(
    start_lcn: u64,
    bitmap_bytes: &[u8],
    bytes_per_cluster: u32,
    max_chunk_bytes: usize,
    max_gap_merge_bytes: u64,
) -> Vec<CloneByteExtent> {
    if bitmap_bytes.is_empty() || bytes_per_cluster == 0 {
        return Vec::new();
    }

    let bpc = u64::from(bytes_per_cluster);
    let mut raw_runs: Vec<CloneByteExtent> = Vec::new();
    let mut run_start_lcn: Option<u64> = None;

    for (byte_idx, &b) in bitmap_bytes.iter().enumerate() {
        // Fast path for completely empty or completely full bytes.
        if b == 0x00 {
            if let Some(start) = run_start_lcn.take() {
                let end_lcn = start_lcn.saturating_add((byte_idx as u64).saturating_mul(8));
                if let (Some(offset), Some(end)) = (start.checked_mul(bpc), end_lcn.checked_mul(bpc))
                {
                    if end > offset {
                        raw_runs.push(CloneByteExtent {
                            offset,
                            length: end - offset,
                        });
                    }
                }
            }
            continue;
        }
        if b == 0xFF {
            if run_start_lcn.is_none() {
                run_start_lcn = Some(start_lcn.saturating_add((byte_idx as u64).saturating_mul(8)));
            }
            continue;
        }

        let base_lcn = start_lcn.saturating_add((byte_idx as u64).saturating_mul(8));
        for bit in 0u8..8 {
            let lcn = base_lcn.saturating_add(u64::from(bit));
            let allocated = (b >> bit) & 1 != 0;
            match (allocated, run_start_lcn) {
                (true, None) => run_start_lcn = Some(lcn),
                (false, Some(start)) => {
                    if let (Some(offset), Some(end)) =
                        (start.checked_mul(bpc), lcn.checked_mul(bpc))
                    {
                        if end > offset {
                            raw_runs.push(CloneByteExtent {
                                offset,
                                length: end - offset,
                            });
                        }
                    }
                    run_start_lcn = None;
                }
                _ => {}
            }
        }
    }

    if let Some(start) = run_start_lcn {
        let total_bits = (bitmap_bytes.len() as u64).saturating_mul(8);
        let end_lcn = start_lcn.saturating_add(total_bits);
        if let (Some(offset), Some(end)) = (start.checked_mul(bpc), end_lcn.checked_mul(bpc)) {
            if end > offset {
                raw_runs.push(CloneByteExtent {
                    offset,
                    length: end - offset,
                });
            }
        }
    }

    merge_and_split_extents(&raw_runs, max_chunk_bytes, max_gap_merge_bytes)
}

/// Computes the unclustered NTFS tail remainder range:
/// `[total_clusters * bytes_per_cluster, number_sectors * bytes_per_sector)`.
///
/// Never overflows and strictly stops before the backup `$Boot` sector located past
/// `number_sectors * bytes_per_sector`.
pub fn compute_ntfs_tail_remainder_range(geom: &NtfsVolumeGeometry) -> Option<CloneByteExtent> {
    if geom.number_sectors == 0 || geom.bytes_per_sector == 0 {
        return None;
    }
    let cluster_area_end = geom
        .total_clusters
        .checked_mul(u64::from(geom.bytes_per_cluster))?;
    let volume_data_end = geom
        .number_sectors
        .checked_mul(u64::from(geom.bytes_per_sector))?;

    if volume_data_end <= cluster_area_end {
        return None;
    }

    Some(CloneByteExtent {
        offset: cluster_area_end,
        length: volume_data_end - cluster_area_end,
    })
}

/// Aligns a byte extent outward to sector boundaries (`offset` rounded down, `end` rounded up).
pub fn align_extent_to_sector(
    extent: CloneByteExtent,
    sector_size: u32,
) -> Result<CloneByteExtent, String> {
    if sector_size == 0 || !sector_size.is_power_of_two() {
        return Err(format!("非法扇区大小：{sector_size}（必须为非零 2 的幂）"));
    }
    let s = u64::from(sector_size);
    let mask = s - 1;
    let aligned_start = extent.offset & !mask;
    if extent.length == 0 {
        return Ok(CloneByteExtent {
            offset: aligned_start,
            length: 0,
        });
    }
    let end = extent
        .offset
        .checked_add(extent.length)
        .ok_or_else(|| "extent offset + length 溢出".to_string())?;
    let aligned_end = end
        .checked_add(mask)
        .ok_or_else(|| "extent 扇区向上对齐溢出".to_string())?
        & !mask;
    Ok(CloneByteExtent {
        offset: aligned_start,
        length: aligned_end - aligned_start,
    })
}

/// Helper used by both production copy loops and unit tests to check cooperative cancellation
/// before executing a chunk step.
fn check_cancel(cancel: &CancellationToken) -> Result<(), String> {
    if cancel.is_cancelled() {
        Err(ERR_USER_CANCELLED.to_string())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, SetFilePointerEx, WriteFile,
        FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use crate::block_device::AlignedSectorBuf;
    use diskops_proto::CancellationToken;

    use super::{
        align_extent_to_sector, check_cancel, compute_ntfs_tail_remainder_range,
        extract_allocated_extents_from_bitmap, merge_and_split_extents, CloneByteExtent,
        CloneCopyStats, CloneIoConfig, NtfsVolumeGeometry, DEFAULT_PAGE_ALIGN_BYTES,
        MAX_CLONE_CHUNK_BYTES,
    };

    const ES_CONTINUOUS: u32 = 0x8000_0000;
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;

    /// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 25, METHOD_BUFFERED, FILE_ANY_ACCESS)`
    const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;
    /// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 27, METHOD_NEITHER, FILE_ANY_ACCESS)`
    const FSCTL_GET_VOLUME_BITMAP: u32 = 0x0009_006F;

    /// Bitmap page buffer payload size (1 MiB = 8,388,608 clusters = 32 GiB per page @ 4 KiB).
    const BITMAP_PAGE_BYTES: usize = 1024 * 1024;
    const VOLUME_BITMAP_HEADER_BYTES: usize = 16;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadExecutionState(es_flags: u32) -> u32;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NtfsVolumeDataBuffer {
        volume_serial_number: i64,
        number_sectors: i64,
        total_clusters: i64,
        free_clusters: i64,
        total_reserved: i64,
        bytes_per_sector: u32,
        bytes_per_cluster: u32,
        bytes_per_file_record_segment: u32,
        clusters_per_file_record_segment: u32,
        mft_valid_data_length: i64,
        mft_start_lcn: i64,
        mft2_start_lcn: i64,
        mft_zone_start: i64,
        mft_zone_end: i64,
    }

    #[repr(C)]
    struct StartingLcnInputBuffer {
        starting_lcn: i64,
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn seek_handle(handle: HANDLE, offset: u64) -> Result<(), String> {
        let distance =
            i64::try_from(offset).map_err(|_| format!("文件偏移超出 i64 范围：{offset}"))?;
        let mut new_pos: i64 = 0;
        // SAFETY: `handle` is a valid open file/device handle and `new_pos` is valid for writes.
        let ok = unsafe { SetFilePointerEx(handle, distance, &mut new_pos, FILE_BEGIN) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("SetFilePointerEx(offset={offset}) 失败：Win32 错误 {err}"));
        }
        Ok(())
    }

    fn read_exact_handle(handle: HANDLE, offset: u64, dst: &mut [u8]) -> Result<usize, String> {
        seek_handle(handle, offset)?;
        let mut total_read = 0usize;
        while total_read < dst.len() {
            let remaining = dst.len() - total_read;
            let to_read = remaining.min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            // SAFETY: `handle` is valid for reading and slice pointer is valid for `to_read` bytes.
            let ok = unsafe {
                ReadFile(
                    handle,
                    dst[total_read..].as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "ReadFile(offset={offset}, len={}) 失败：Win32 错误 {err}",
                    dst.len()
                ));
            }
            if bytes_read == 0 {
                break;
            }
            total_read += bytes_read as usize;
        }
        Ok(total_read)
    }

    fn write_exact_handle(handle: HANDLE, offset: u64, src: &[u8]) -> Result<(), String> {
        seek_handle(handle, offset)?;
        let mut total_written = 0usize;
        while total_written < src.len() {
            let remaining = src.len() - total_written;
            let to_write = remaining.min(u32::MAX as usize) as u32;
            let mut bytes_written: u32 = 0;
            // SAFETY: `handle` is valid for writing and slice pointer is valid for `to_write` bytes.
            let ok = unsafe {
                WriteFile(
                    handle,
                    src[total_written..].as_ptr(),
                    to_write,
                    &mut bytes_written,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "WriteFile(offset={offset}, len={}) 失败：Win32 错误 {err}",
                    src.len()
                ));
            }
            if bytes_written == 0 {
                return Err(format!(
                    "WriteFile(offset={offset}) 返回 0 字节写入（目标可能已满）"
                ));
            }
            total_written += bytes_written as usize;
        }
        Ok(())
    }

    fn flush_handle(handle: HANDLE) -> Result<(), String> {
        // SAFETY: `handle` is a valid writable handle.
        let ok = unsafe { FlushFileBuffers(handle) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("FlushFileBuffers 失败：Win32 错误 {err}"));
        }
        Ok(())
    }

    /// RAII guard preventing system sleep while long-running clone I/O is active.
    pub struct ExecutionStateGuard {
        _prev_state: u32,
    }

    impl ExecutionStateGuard {
        pub fn acquire() -> Result<Self, String> {
            // SAFETY: `SetThreadExecutionState` is a thread-local power-management Win32 API.
            let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            if prev == 0 {
                return Err("SetThreadExecutionState 失败（返回 0）".to_string());
            }
            Ok(Self { _prev_state: prev })
        }
    }

    impl Drop for ExecutionStateGuard {
        fn drop(&mut self) {
            // SAFETY: Restores thread execution state to continuous default on scope exit.
            unsafe {
                let _ = SetThreadExecutionState(ES_CONTINUOUS);
            }
        }
    }

    /// Read-only ShadowCopy `DeviceObject` handle wrapper (never locks or dismounts).
    pub struct WinShadowVolumeReader {
        handle: HANDLE,
    }

    // SAFETY: The wrapped Win32 handle is exclusively owned and used via `&self`/`&mut self`
    // with explicit seeking inside synchronized callers.
    unsafe impl Send for WinShadowVolumeReader {}

    impl WinShadowVolumeReader {
        /// Opens a ShadowCopy `DeviceObject` strictly with `GENERIC_READ` and shared access.
        pub fn open(device_object_path: &str) -> Result<Self, String> {
            let trimmed = device_object_path.trim();
            if trimmed.is_empty() {
                return Err("ShadowCopy DeviceObject 路径不能为空".to_string());
            }
            let wide = to_wide_null(trimmed);
            // SAFETY: `wide` is null-terminated and all handle parameters are valid.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "打开 ShadowCopy 只读句柄失败 ({trimmed})：Win32 错误 {err}"
                ));
            }
            Ok(Self { handle })
        }

        /// Queries NTFS volume geometry via `FSCTL_GET_NTFS_VOLUME_DATA`.
        pub fn query_ntfs_geometry(&self) -> Result<NtfsVolumeGeometry, String> {
            // SAFETY: POD C struct is valid when zero-initialized.
            let mut out: NtfsVolumeDataBuffer = unsafe { zeroed() };
            let mut bytes_returned: u32 = 0;
            // SAFETY: Output buffer size matches `size_of::<NtfsVolumeDataBuffer>()`.
            let ok = unsafe {
                DeviceIoControl(
                    self.handle,
                    FSCTL_GET_NTFS_VOLUME_DATA,
                    null(),
                    0,
                    (&mut out as *mut NtfsVolumeDataBuffer).cast::<c_void>(),
                    size_of::<NtfsVolumeDataBuffer>() as u32,
                    &mut bytes_returned,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!("FSCTL_GET_NTFS_VOLUME_DATA 失败：Win32 错误 {err}"));
            }
            if (bytes_returned as usize) < 48 {
                return Err(format!(
                    "FSCTL_GET_NTFS_VOLUME_DATA 返回长度不足：{bytes_returned} 字节"
                ));
            }
            if out.number_sectors < 0 || out.total_clusters < 0 {
                return Err("FSCTL_GET_NTFS_VOLUME_DATA 返回负扇区/簇计数".to_string());
            }
            if out.bytes_per_sector == 0 || !out.bytes_per_sector.is_power_of_two() {
                return Err(format!("非法 NTFS 扇区大小：{}", out.bytes_per_sector));
            }
            if out.bytes_per_cluster == 0 || !out.bytes_per_cluster.is_power_of_two() {
                return Err(format!("非法 NTFS 簇大小：{}", out.bytes_per_cluster));
            }

            Ok(NtfsVolumeGeometry {
                number_sectors: out.number_sectors as u64,
                total_clusters: out.total_clusters as u64,
                bytes_per_sector: out.bytes_per_sector,
                bytes_per_cluster: out.bytes_per_cluster,
            })
        }

        /// Reads the entire allocated NTFS volume bitmap using paginated `FSCTL_GET_VOLUME_BITMAP`.
        ///
        /// Handles `ERROR_MORE_DATA` (234), advances strictly by the kernel-returned aligned
        /// `StartingLcn` plus valid returned bits, and checks `cancel` before every page.
        pub fn read_all_allocated_extents(
            &self,
            config: &CloneIoConfig,
            cancel: &CancellationToken,
        ) -> Result<Vec<CloneByteExtent>, String> {
            let geom = self.query_ntfs_geometry()?;
            let mut out_buf = vec![0u8; VOLUME_BITMAP_HEADER_BYTES + BITMAP_PAGE_BYTES];
            let mut all_extents: Vec<CloneByteExtent> = Vec::new();
            let mut requested_lcn: u64 = 0;

            loop {
                check_cancel(cancel)?;
                let in_buf = StartingLcnInputBuffer {
                    starting_lcn: i64::try_from(requested_lcn)
                        .map_err(|_| format!("StartingLcn 溢出：{requested_lcn}"))?,
                };
                let mut bytes_returned: u32 = 0;

                // SAFETY: `in_buf` and `out_buf` remain live and properly sized for the call.
                let ok = unsafe {
                    DeviceIoControl(
                        self.handle,
                        FSCTL_GET_VOLUME_BITMAP,
                        (&in_buf as *const StartingLcnInputBuffer).cast::<c_void>(),
                        size_of::<StartingLcnInputBuffer>() as u32,
                        out_buf.as_mut_ptr().cast::<c_void>(),
                        out_buf.len() as u32,
                        &mut bytes_returned,
                        null_mut(),
                    )
                };

                let more_data = if ok != 0 {
                    false
                } else {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_MORE_DATA {
                        true
                    } else {
                        return Err(format!(
                            "FSCTL_GET_VOLUME_BITMAP(starting_lcn={requested_lcn}) 失败：Win32 错误 {err}"
                        ));
                    }
                };

                if (bytes_returned as usize) < VOLUME_BITMAP_HEADER_BYTES {
                    return Err(format!(
                        "FSCTL_GET_VOLUME_BITMAP 返回头长度不足：{bytes_returned} 字节"
                    ));
                }

                let returned_start_raw =
                    i64::from_le_bytes(out_buf[0..8].try_into().expect("8-byte header"));
                let returned_size_raw =
                    i64::from_le_bytes(out_buf[8..16].try_into().expect("8-byte header"));
                if returned_start_raw < 0 || returned_size_raw < 0 {
                    return Err("FSCTL_GET_VOLUME_BITMAP 返回负 StartingLcn/BitmapSize".to_string());
                }

                let returned_start_lcn = returned_start_raw as u64;
                let remaining_clusters = returned_size_raw as u64;
                let data_len = (bytes_returned as usize - VOLUME_BITMAP_HEADER_BYTES)
                    .min(BITMAP_PAGE_BYTES);
                let max_bits = (data_len as u64).saturating_mul(8);
                let valid_bits = max_bits.min(remaining_clusters);

                if valid_bits == 0 {
                    if more_data {
                        return Err("FSCTL_GET_VOLUME_BITMAP 未返回任何有效位但报告 ERROR_MORE_DATA".to_string());
                    }
                    break;
                }

                let valid_bytes = valid_bits.div_ceil(8) as usize;
                let tail_bits = (valid_bits % 8) as u8;
                if tail_bits != 0 && valid_bytes > 0 {
                    // Mask unused trailing padding bits in the final bitmap byte.
                    let mask = (1u8 << tail_bits) - 1;
                    out_buf[VOLUME_BITMAP_HEADER_BYTES + valid_bytes - 1] &= mask;
                }

                let page_extents = extract_allocated_extents_from_bitmap(
                    returned_start_lcn,
                    &out_buf[VOLUME_BITMAP_HEADER_BYTES..VOLUME_BITMAP_HEADER_BYTES + valid_bytes],
                    geom.bytes_per_cluster,
                    config.chunk_bytes,
                    config.max_gap_merge_bytes,
                );
                all_extents.extend(page_extents);

                let next_lcn = returned_start_lcn
                    .checked_add(valid_bits)
                    .ok_or_else(|| "FSCTL_GET_VOLUME_BITMAP 推进 LCN 溢出".to_string())?;
                if !more_data || next_lcn >= geom.total_clusters {
                    break;
                }
                if next_lcn <= requested_lcn {
                    return Err(format!(
                        "FSCTL_GET_VOLUME_BITMAP 未前进（requested={requested_lcn}, next={next_lcn}）"
                    ));
                }
                requested_lcn = next_lcn;
            }

            Ok(merge_and_split_extents(
                &all_extents,
                config.chunk_bytes,
                config.max_gap_merge_bytes,
            ))
        }

        /// Reads an exact range from the ShadowCopy into `buf`.
        pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            read_exact_handle(self.handle, offset, buf)
        }

        /// Reads the primary `$Boot` sector (sector 0).
        pub fn read_primary_boot_sector(&self) -> Result<Vec<u8>, String> {
            let geom = self.query_ntfs_geometry()?;
            let bps = geom.bytes_per_sector as usize;
            let mut aligned = AlignedSectorBuf::new(bps, DEFAULT_PAGE_ALIGN_BYTES.max(bps))?;
            let read_len = read_exact_handle(self.handle, 0, aligned.as_mut_slice())?;
            if read_len != bps {
                return Err(format!(
                    "读取主引导扇区长度不足：期望 {bps} 字节，实际 {read_len} 字节"
                ));
            }
            Ok(aligned.as_slice().to_vec())
        }

        /// Reads the unclustered NTFS tail remainder `[clusters_end, number_sectors * bps)`
        /// without touching the backup `$Boot` sector beyond `number_sectors * bps`.
        pub fn read_tail_remainder(
            &self,
            geom: &NtfsVolumeGeometry,
        ) -> Result<Option<Vec<u8>>, String> {
            let Some(tail) = compute_ntfs_tail_remainder_range(geom) else {
                return Ok(None);
            };
            let len = usize::try_from(tail.length)
                .map_err(|_| format!("NTFS 尾部余数过大：{}", tail.length))?;
            let mut out = vec![0u8; len];
            let read_len = read_exact_handle(self.handle, tail.offset, &mut out)?;
            if read_len != len {
                return Err(format!(
                    "读取 NTFS 尾部余数长度不足（offset={}）：期望 {len} 字节，实际 {read_len} 字节",
                    tail.offset
                ));
            }
            Ok(Some(out))
        }
    }

    impl Drop for WinShadowVolumeReader {
        fn drop(&mut self) {
            if self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: Handle is exclusively owned and closed exactly once.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = INVALID_HANDLE_VALUE;
            }
        }
    }

    /// High-throughput unbuffered (`FILE_FLAG_NO_BUFFERING`) double-buffered direct copier.
    pub struct WinFastDirectCopier {
        dst_handle: HANDLE,
        config: CloneIoConfig,
        buf_a: AlignedSectorBuf,
        buf_b: AlignedSectorBuf,
    }

    // SAFETY: Exclusively owns the handle and page-aligned heap buffers.
    unsafe impl Send for WinFastDirectCopier {}

    impl WinFastDirectCopier {
        /// Opens target device/volume for unbuffered aligned writes (`FILE_FLAG_NO_BUFFERING`).
        pub fn open_target(device_path: &str, config: CloneIoConfig) -> Result<Self, String> {
            let trimmed = device_path.trim();
            if trimmed.is_empty() {
                return Err("目标设备路径不能为空".to_string());
            }
            if config.sector_size == 0 || !config.sector_size.is_power_of_two() {
                return Err(format!("非法目标扇区大小：{}", config.sector_size));
            }

            let align = DEFAULT_PAGE_ALIGN_BYTES.max(config.sector_size as usize);
            let raw_chunk = if config.chunk_bytes == 0 {
                super::DEFAULT_CLONE_CHUNK_BYTES
            } else {
                config.chunk_bytes.min(MAX_CLONE_CHUNK_BYTES)
            };
            let chunk_bytes = (raw_chunk.max(align) / align) * align;

            let buf_a = AlignedSectorBuf::new(chunk_bytes, align)?;
            let buf_b = AlignedSectorBuf::new(chunk_bytes, align)?;

            let wide = to_wide_null(trimmed);
            // SAFETY: `wide` is null-terminated; strictly uses `FILE_FLAG_NO_BUFFERING`.
            let dst_handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_NO_BUFFERING,
                    null_mut(),
                )
            };
            if dst_handle == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "打开目标无缓冲写入句柄失败 ({trimmed})：Win32 错误 {err}"
                ));
            }

            Ok(Self {
                dst_handle,
                config: CloneIoConfig {
                    chunk_bytes,
                    max_gap_merge_bytes: config.max_gap_merge_bytes,
                    sector_size: config.sector_size,
                },
                buf_a,
                buf_b,
            })
        }

        /// Streams allocated extents from `src` to `dst_base_offset + extent.offset` using
        /// page-aligned double buffers with zero extra `copy_from_slice` copies.
        ///
        /// Checks `cancel` before every chunk and invokes a single `FlushFileBuffers` at the end.
        pub fn copy_extents_streaming<F>(
            &mut self,
            src: &WinShadowVolumeReader,
            dst_base_offset: u64,
            extents: &[CloneByteExtent],
            cancel: &CancellationToken,
            mut on_progress: F,
        ) -> Result<CloneCopyStats, String>
        where
            F: FnMut(&CloneCopyStats),
        {
            let started = Instant::now();
            let mut stats = CloneCopyStats::default();
            let mut prev_end: u64 = 0;
            let mut use_a = true;
            let sector_size = self.config.sector_size;
            let max_buf = self.buf_a.capacity();

            for &raw_ext in extents {
                if raw_ext.length == 0 {
                    continue;
                }
                let aligned = align_extent_to_sector(raw_ext, sector_size)?;
                if aligned.offset > prev_end {
                    stats.bytes_skipped =
                        stats.bytes_skipped.saturating_add(aligned.offset - prev_end);
                }

                let mut cur = aligned.offset;
                let mut rem = aligned.length;
                while rem > 0 {
                    check_cancel(cancel)?;
                    let step = (rem as usize).min(max_buf);
                    let active_buf = if use_a {
                        &mut self.buf_a
                    } else {
                        &mut self.buf_b
                    };
                    use_a = !use_a;

                    let slice = &mut active_buf.as_mut_slice()[..step];
                    let read_len = src.read_at(cur, slice)?;
                    if read_len != step {
                        return Err(format!(
                            "读取源区段长度不足（offset={cur}）：期望 {step} 字节，实际 {read_len} 字节"
                        ));
                    }

                    let dst_off = dst_base_offset
                        .checked_add(cur)
                        .ok_or_else(|| format!("目标写入偏移溢出：{dst_base_offset} + {cur}"))?;
                    write_exact_handle(self.dst_handle, dst_off, slice)?;

                    stats.bytes_copied = stats.bytes_copied.saturating_add(step as u64);
                    stats.chunks_written = stats.chunks_written.saturating_add(1);
                    stats.elapsed_ms = started.elapsed().as_millis() as u64;
                    on_progress(&stats);

                    cur = cur.saturating_add(step as u64);
                    rem -= step as u64;
                }
                prev_end = prev_end.max(aligned.offset.saturating_add(aligned.length));
            }

            flush_handle(self.dst_handle)?;
            stats.elapsed_ms = started.elapsed().as_millis() as u64;
            Ok(stats)
        }

        /// Copies a contiguous byte range sequentially using aligned double buffers.
        pub fn copy_sequential_range<F>(
            &mut self,
            src: &WinShadowVolumeReader,
            src_offset: u64,
            dst_offset: u64,
            length: u64,
            cancel: &CancellationToken,
            mut on_progress: F,
        ) -> Result<CloneCopyStats, String>
        where
            F: FnMut(&CloneCopyStats),
        {
            let started = Instant::now();
            let mut stats = CloneCopyStats::default();
            let sector_mask = u64::from(self.config.sector_size) - 1;
            if (src_offset & sector_mask) != 0
                || (dst_offset & sector_mask) != 0
                || (length & sector_mask) != 0
            {
                return Err(format!(
                    "顺序拷贝参数未按扇区({})对齐：src={src_offset}, dst={dst_offset}, len={length}",
                    self.config.sector_size
                ));
            }

            let mut done: u64 = 0;
            let mut use_a = true;
            let max_buf = self.buf_a.capacity();

            while done < length {
                check_cancel(cancel)?;
                let step = ((length - done) as usize).min(max_buf);
                let active_buf = if use_a {
                    &mut self.buf_a
                } else {
                    &mut self.buf_b
                };
                use_a = !use_a;

                let slice = &mut active_buf.as_mut_slice()[..step];
                let cur_src = src_offset
                    .checked_add(done)
                    .ok_or_else(|| "源读取偏移溢出".to_string())?;
                let cur_dst = dst_offset
                    .checked_add(done)
                    .ok_or_else(|| "目标写入偏移溢出".to_string())?;

                let read_len = src.read_at(cur_src, slice)?;
                if read_len != step {
                    return Err(format!(
                        "顺序读取源范围长度不足（offset={cur_src}）：期望 {step} 字节，实际 {read_len} 字节"
                    ));
                }
                write_exact_handle(self.dst_handle, cur_dst, slice)?;

                done = done.saturating_add(step as u64);
                stats.bytes_copied = done;
                stats.chunks_written = stats.chunks_written.saturating_add(1);
                stats.elapsed_ms = started.elapsed().as_millis() as u64;
                on_progress(&stats);
            }

            flush_handle(self.dst_handle)?;
            stats.elapsed_ms = started.elapsed().as_millis() as u64;
            Ok(stats)
        }

        /// Zero-fills a sector-aligned target range using a pre-zeroed page-aligned buffer.
        pub fn zero_range_aligned(
            &mut self,
            dst_offset: u64,
            length: u64,
            cancel: &CancellationToken,
        ) -> Result<CloneCopyStats, String> {
            let started = Instant::now();
            let mut stats = CloneCopyStats::default();
            let sector_mask = u64::from(self.config.sector_size) - 1;
            if (dst_offset & sector_mask) != 0 || (length & sector_mask) != 0 {
                return Err(format!(
                    "清零范围未按扇区({})对齐：dst={dst_offset}, len={length}",
                    self.config.sector_size
                ));
            }

            self.buf_a.as_mut_slice().fill(0);
            let max_buf = self.buf_a.capacity();
            let mut done: u64 = 0;

            while done < length {
                check_cancel(cancel)?;
                let step = ((length - done) as usize).min(max_buf);
                let cur_dst = dst_offset
                    .checked_add(done)
                    .ok_or_else(|| "目标清零偏移溢出".to_string())?;
                write_exact_handle(self.dst_handle, cur_dst, &self.buf_a.as_slice()[..step])?;

                done = done.saturating_add(step as u64);
                stats.bytes_copied = done;
                stats.chunks_written = stats.chunks_written.saturating_add(1);
            }

            flush_handle(self.dst_handle)?;
            stats.elapsed_ms = started.elapsed().as_millis() as u64;
            Ok(stats)
        }
    }

    impl Drop for WinFastDirectCopier {
        fn drop(&mut self) {
            if self.dst_handle != INVALID_HANDLE_VALUE {
                // SAFETY: Handle is exclusively owned and closed exactly once.
                unsafe {
                    let _ = CloseHandle(self.dst_handle);
                }
                self.dst_handle = INVALID_HANDLE_VALUE;
            }
        }
    }
}

#[cfg(windows)]
pub use win_impl::{ExecutionStateGuard, WinFastDirectCopier, WinShadowVolumeReader};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_all_zero_and_all_one_boundaries() {
        let empty = extract_allocated_extents_from_bitmap(0, &[0x00, 0x00], 4096, 8 * 1024 * 1024, 0);
        assert!(empty.is_empty());

        let full = extract_allocated_extents_from_bitmap(10, &[0xFF, 0xFF], 4096, 8 * 1024 * 1024, 0);
        assert_eq!(
            full,
            vec![CloneByteExtent {
                offset: 10 * 4096,
                length: 16 * 4096,
            }]
        );
    }

    #[test]
    fn bitmap_merges_micro_gaps_and_respects_threshold() {
        // bit 0 allocated, bit 1 free (4 KiB gap), bit 2 allocated, bits 3..5 free (12 KiB gap), bit 6 allocated
        let bitmap = [0b0100_0101u8];
        let merged = extract_allocated_extents_from_bitmap(0, &bitmap, 4096, 8 * 1024 * 1024, 4096);
        assert_eq!(
            merged,
            vec![
                CloneByteExtent {
                    offset: 0,
                    length: 3 * 4096,
                },
                CloneByteExtent {
                    offset: 6 * 4096,
                    length: 4096,
                },
            ]
        );
    }

    #[test]
    fn bitmap_splits_long_runs_by_max_chunk_bytes() {
        // 16 contiguous allocated clusters = 64 KiB; chunk cap = 20 KiB -> [20K, 20K, 20K, 4K]
        let bitmap = [0xFFu8, 0xFFu8];
        let chunks = extract_allocated_extents_from_bitmap(0, &bitmap, 4096, 20 * 1024, 0);
        assert_eq!(
            chunks,
            vec![
                CloneByteExtent {
                    offset: 0,
                    length: 20 * 1024,
                },
                CloneByteExtent {
                    offset: 20 * 1024,
                    length: 20 * 1024,
                },
                CloneByteExtent {
                    offset: 40 * 1024,
                    length: 20 * 1024,
                },
                CloneByteExtent {
                    offset: 60 * 1024,
                    length: 4 * 1024,
                },
            ]
        );
    }

    #[test]
    fn bitmap_stitches_across_multiple_windows() {
        let win1 = extract_allocated_extents_from_bitmap(0, &[0b1000_0000u8], 4096, 64 * 1024, 0);
        let win2 = extract_allocated_extents_from_bitmap(8, &[0b0000_0011u8], 4096, 64 * 1024, 0);
        let mut combined = Vec::new();
        combined.extend(win1);
        combined.extend(win2);
        let stitched = merge_and_split_extents(&combined, 64 * 1024, 0);
        assert_eq!(
            stitched,
            vec![CloneByteExtent {
                offset: 7 * 4096,
                length: 3 * 4096,
            }]
        );
    }

    #[test]
    fn ntfs_tail_remainder_matches_step_a0_2_geometry_and_exact_divisibility() {
        let geom = NtfsVolumeGeometry {
            number_sectors: 2_867_199,
            total_clusters: 358_399,
            bytes_per_sector: 512,
            bytes_per_cluster: 4096,
        };
        assert_eq!(
            compute_ntfs_tail_remainder_range(&geom),
            Some(CloneByteExtent {
                offset: 1_468_002_304,
                length: 3_584,
            })
        );

        let exact = NtfsVolumeGeometry {
            number_sectors: 2_867_200,
            total_clusters: 358_400,
            bytes_per_sector: 512,
            bytes_per_cluster: 4096,
        };
        assert_eq!(compute_ntfs_tail_remainder_range(&exact), None);
    }

    #[test]
    fn align_extent_to_sector_rounds_outward() {
        let aligned = align_extent_to_sector(
            CloneByteExtent {
                offset: 100,
                length: 500,
            },
            512,
        )
        .expect("aligned");
        assert_eq!(
            aligned,
            CloneByteExtent {
                offset: 0,
                length: 1024,
            }
        );
    }

    #[test]
    fn cancellation_token_halts_loop_immediately_with_err_user_cancelled() {
        let cancel = CancellationToken::new();
        let mut processed = 0usize;

        let result: Result<(), String> = (0..10).try_for_each(|idx| {
            check_cancel(&cancel)?;
            processed += 1;
            if idx == 2 {
                cancel.trigger();
            }
            Ok(())
        });

        assert_eq!(result, Err(ERR_USER_CANCELLED.to_string()));
        assert_eq!(processed, 3);
    }
}
