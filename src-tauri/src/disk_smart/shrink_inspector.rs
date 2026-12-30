//! Strictly read-only NTFS tail immovable-file ("unshrinkable volume") inspector.
//!
//! Security & resource invariants:
//! - Strictly `GENERIC_READ` only — zero `GENERIC_WRITE`, zero `FSCTL_LOCK_VOLUME`,
//!   zero `FSCTL_MOVE_FILE`, zero `FSCTL_SHRINK_VOLUME`.
//! - O(1) bounded memory on multi-TB volumes: reuses a single 2 MiB bitmap window
//!   (`16,777,216` clusters = 64 GiB/window at 4 KiB clusters) scanning backward from
//!   `TotalClusters` with a hard cap of `MAX_TAIL_BITMAP_WINDOWS` iterations.
//! - Stream lookup buffer is hard-capped at 1 MiB with strict `OffsetToNext` monotonic
//!   advancement and entry-count guards to prevent infinite loops or OOB reads.
//! - Non-elevated callers receive a clean `ShrinkInspectStatus::RequiresElevation` payload
//!   instead of crashing or returning opaque errors.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::disk_smart::current_unix_ms;
#[cfg(windows)]
use crate::recovery::win_volume::normalize_drive_letter_input;
use crate::recovery::win_volume::parse_volume_bitmap_buffer;

/// Reusable single-window bitmap buffer size (2 MiB => 16,777,216 clusters = 64 GiB @ 4 KiB/cluster).
pub const TAIL_BITMAP_WINDOW_BYTES: usize = 2 * 1024 * 1024;
pub const TAIL_BITMAP_WINDOW_CLUSTERS: u64 = (TAIL_BITMAP_WINDOW_BYTES as u64) * 8;
/// Hard ceiling on backward bitmap windows (256 * 64 GiB = 16 TiB @ 4 KiB clusters) with O(1) RAM.
pub const MAX_TAIL_BITMAP_WINDOWS: usize = 256;
/// Maximum distinct tail cluster runs sampled per inspection.
pub const MAX_TAIL_SAMPLE_LCNS: usize = 48;
/// Hard ceiling for `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` output buffer (1 MiB).
pub const MAX_LOOKUP_OUTPUT_BYTES: usize = 1024 * 1024;
/// Hard ceiling on linked-list entries parsed from `FSCTL_LOOKUP_STREAM_FROM_CLUSTER`.
pub const MAX_LOOKUP_ENTRIES: usize = 256;

/// Win32 `LOOKUP_STREAM_FROM_CLUSTER_ENTRY_FLAG_*` bitmasks (from `winioctl.h`).
pub const LOOKUP_FLAG_PAGE_FILE: u32 = 0x0000_0001;
pub const LOOKUP_FLAG_DENY_DEFRAG_SET: u32 = 0x0000_0002;
pub const LOOKUP_FLAG_FS_SYSTEM_FILE: u32 = 0x0000_0004;
pub const LOOKUP_FLAG_TXF_SYSTEM_FILE: u32 = 0x0000_0008;
pub const LOOKUP_FLAG_SYSTEM_FILE: u32 = 0x0400_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShrinkInspectStatus {
    Available,
    RequiresElevation,
    UnsupportedFilesystem,
    UnsupportedPlatform,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShrinkBlockerKind {
    PageFile,
    HiberFile,
    MftOrNtfsMetadata,
    VssOrSystemRestore,
    UnmovableSystemFile,
    RegularFile,
    UnknownCluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShrinkBlockerEntry {
    pub path: String,
    pub kind: ShrinkBlockerKind,
    pub highest_lcn: u64,
    pub offset_bytes: u64,
    pub distance_from_end_bytes: u64,
    pub flags: u32,
    pub is_immovable_hint: bool,
    pub reason: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeShrinkInspectReport {
    pub target: String,
    pub status: ShrinkInspectStatus,
    pub filesystem: Option<String>,
    pub bytes_per_sector: Option<u32>,
    pub bytes_per_cluster: Option<u32>,
    pub total_clusters: Option<u64>,
    pub free_clusters: Option<u64>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    /// Highest allocated cluster found by backward bitmap scan (`None` if volume is completely empty
    /// or scan reached its bounded window ceiling without finding allocated clusters).
    pub last_allocated_lcn: Option<u64>,
    /// Conservative shrinkable tail space strictly past `last_allocated_lcn + 1` (0 if blocked at end).
    pub conservative_shrinkable_bytes: Option<u64>,
    /// True when a huge (>16 TiB tail-free) volume hit `MAX_TAIL_BITMAP_WINDOWS`; in that case
    /// `conservative_shrinkable_bytes` is a safe verified lower bound.
    pub scan_truncated: bool,
    /// True when `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` succeeded; false when degraded to MFT-zone/LCN hints.
    pub stream_lookup_supported: bool,
    pub status_note: Option<String>,
    pub blockers: Vec<ShrinkBlockerEntry>,
    pub inspected_at_ms: u64,
}

/// Extracted NTFS metadata from `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsGeometryInfo {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub total_clusters: u64,
    pub free_clusters: u64,
    pub mft_start_lcn: u64,
    pub mft2_start_lcn: u64,
    pub mft_zone_start: u64,
    pub mft_zone_end: u64,
}

/// One parsed record from `FSCTL_LOOKUP_STREAM_FROM_CLUSTER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStreamLookupEntry {
    pub cluster: u64,
    pub flags: u32,
    pub file_name: String,
}

/// Scans a single bitmap window (`[window_start_lcn, window_start_lcn + valid_bits)`) from the
/// highest LCN downward, returning up to `max_samples` representative allocated cluster LCNs
/// (prioritizing the highest cluster of each contiguous allocated run so we sample distinct files
/// rather than 48 adjacent clusters of the same file).
pub fn collect_tail_allocated_lcns_in_window(
    window_start_lcn: u64,
    valid_bits: u64,
    bitmap_bytes: &[u8],
    max_samples: usize,
) -> Vec<u64> {
    if valid_bits == 0 || bitmap_bytes.is_empty() || max_samples == 0 {
        return Vec::new();
    }
    let max_bits_in_slice = (bitmap_bytes.len() as u64).saturating_mul(8);
    let effective_bits = valid_bits.min(max_bits_in_slice);
    if effective_bits == 0 {
        return Vec::new();
    }

    let mut samples = Vec::new();
    let mut in_allocated_run = false;

    // Walk full/partial bytes from tail toward head for fast skipping of 0x00 free bytes.
    let last_bit_idx = effective_bits - 1;
    let last_byte_idx = (last_bit_idx / 8) as usize;
    let last_byte_top_bit = (last_bit_idx % 8) as u8;

    for byte_idx in (0..=last_byte_idx).rev() {
        let byte = bitmap_bytes[byte_idx];
        let top_bit = if byte_idx == last_byte_idx {
            last_byte_top_bit
        } else {
            7
        };

        if byte == 0 {
            in_allocated_run = false;
            continue;
        }
        if byte == 0xFF && in_allocated_run {
            // Still inside the same contiguous allocated run; skip straight over all 8 clusters.
            continue;
        }

        for bit in (0..=top_bit).rev() {
            let allocated = (byte & (1u8 << bit)) != 0;
            if allocated {
                if !in_allocated_run {
                    let rel_bit = (byte_idx as u64)
                        .saturating_mul(8)
                        .saturating_add(u64::from(bit));
                    if let Some(lcn) = window_start_lcn.checked_add(rel_bit) {
                        samples.push(lcn);
                        if samples.len() >= max_samples {
                            return samples;
                        }
                    }
                    in_allocated_run = true;
                }
            } else {
                in_allocated_run = false;
            }
        }
    }

    samples
}

/// Pure-Rust parser for `FSCTL_LOOKUP_STREAM_FROM_CLUSTER` raw output bytes.
///
/// Exact Windows ABI layout (verified by static `offset_of!`/`size_of` tests on Windows):
/// - `LOOKUP_STREAM_FROM_CLUSTER_OUTPUT`:
///   - `0..4`: `Offset: u32` (byte offset from start of buffer to first entry; 0 if none)
///   - `4..8`: `NumberOfMatches: u32`
///   - `8..12`: `BufferSizeRequired: u32`
/// - `LOOKUP_STREAM_FROM_CLUSTER_ENTRY` (24-byte fixed header + UTF-16LE NUL-terminated `FileName`):
///   - `0..4`: `OffsetToNext: u32` (relative byte offset to next entry; 0 if last)
///   - `4..8`: `Flags: u32`
///   - `8..16`: `Reserved: i64`
///   - `16..24`: `Cluster: i64`
///   - `24..`: `FileName: [u16; ...]`
pub fn parse_lookup_stream_output(buf: &[u8]) -> (Vec<ParsedStreamLookupEntry>, u32) {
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
        entries.push(ParsedStreamLookupEntry {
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

/// Classifies a resolved NTFS stream path + flags into a structured blocker kind and actionable
/// Chinese explanation.
pub fn classify_shrink_blocker(
    path: &str,
    flags: u32,
) -> (ShrinkBlockerKind, bool, &'static str, &'static str) {
    let comps = normalized_volume_root_components(path);
    let is_root_page_or_swap =
        comps.len() == 1 && matches!(comps[0].as_str(), "pagefile.sys" | "swapfile.sys");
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
            ShrinkBlockerKind::PageFile,
            true,
            "Windows 虚拟内存分页文件位于卷尾，系统运行期间锁定不可移动",
            "可在「系统属性 -> 高级 -> 性能设置 -> 虚拟内存」中临时设为无分页文件并重启，收缩完成后再恢复",
        );
    }

    if is_root_hiber {
        return (
            ShrinkBlockerKind::HiberFile,
            true,
            "休眠文件 hiberfil.sys 位于卷尾，属于不可移动系统文件",
            "可以管理员身份执行 `powercfg /h off` 临时关闭休眠，收缩完成后再执行 `powercfg /h on`",
        );
    }

    if is_root_svi {
        return (
            ShrinkBlockerKind::VssOrSystemRestore,
            true,
            "卷影副本 / 系统还原点（System Volume Information）占据了卷尾簇",
            "可在「系统保护」中清理旧还原点或适当调低系统保护占用上限后重试收缩",
        );
    }

    if (flags & LOOKUP_FLAG_FS_SYSTEM_FILE) != 0 || is_root_ntfs_meta {
        return (
            ShrinkBlockerKind::MftOrNtfsMetadata,
            true,
            "NTFS 核心元数据（如 $MFT / $Bitmap / $UsnJrnl）位于卷尾，在线收缩无法跨过该簇",
            "通常需在离线/重启整理后或使用专业只读评估确认可缩边界，切勿强制截断分区",
        );
    }

    if (flags
        & (LOOKUP_FLAG_DENY_DEFRAG_SET | LOOKUP_FLAG_TXF_SYSTEM_FILE | LOOKUP_FLAG_SYSTEM_FILE))
        != 0
    {
        return (
            ShrinkBlockerKind::UnmovableSystemFile,
            true,
            "该文件被标记为不可整理/不可移动的系统或受保护流，锁住了卷尾边界",
            "需先关闭持有该文件的系统功能或安全软件保护，或在离线环境下处理",
        );
    }

    (
        ShrinkBlockerKind::RegularFile,
        false,
        "普通文件位于卷尾附近，收缩前需先移走或等待 NTFS 碎片整理将其迁往低簇区域",
        "可手动移出该大文件/缓存目录（或执行常规卷优化）以释放更多卷尾连续空间",
    )
}

/// Computes conservative shrinkable bytes strictly past `last_allocated_lcn + 1`.
pub fn compute_conservative_shrinkable_bytes(
    total_clusters: u64,
    bytes_per_cluster: u32,
    last_allocated_lcn: Option<u64>,
) -> Option<u64> {
    if bytes_per_cluster == 0 {
        return None;
    }
    let tail_free_clusters = match last_allocated_lcn {
        Some(lcn) => total_clusters.saturating_sub(lcn.saturating_add(1)),
        None => total_clusters,
    };
    tail_free_clusters.checked_mul(u64::from(bytes_per_cluster))
}

/// Builds deduplicated, highest-LCN-first blocker summaries from resolved stream entries,
/// or falls back to MFT-zone/unknown-cluster diagnostics when stream lookup is unavailable.
pub fn build_shrink_blockers(
    geom: &NtfsGeometryInfo,
    sampled_lcns: &[u64],
    lookup_entries: &[ParsedStreamLookupEntry],
    stream_lookup_supported: bool,
) -> Vec<ShrinkBlockerEntry> {
    let bpc = u64::from(geom.bytes_per_cluster);
    let total_bytes = geom.total_clusters.saturating_mul(bpc);

    if stream_lookup_supported && !lookup_entries.is_empty() {
        let mut by_path: BTreeMap<String, (String, u64, u32)> = BTreeMap::new();
        for entry in lookup_entries {
            let display = if entry.file_name.is_empty() {
                format!("<未知流 @ LCN {}>", entry.cluster)
            } else {
                entry.file_name.clone()
            };
            let key = display.to_ascii_lowercase();
            by_path
                .entry(key)
                .and_modify(|existing| {
                    if entry.cluster > existing.1 {
                        existing.1 = entry.cluster;
                    }
                    existing.2 |= entry.flags;
                })
                .or_insert((display, entry.cluster, entry.flags));
        }

        let mut list: Vec<ShrinkBlockerEntry> = by_path
            .into_values()
            .map(|(path, highest_lcn, flags)| {
                let (kind, immovable, reason, rec) = classify_shrink_blocker(&path, flags);
                let offset_bytes = highest_lcn.saturating_mul(bpc);
                let distance_from_end_bytes =
                    total_bytes.saturating_sub(offset_bytes.saturating_add(bpc));
                ShrinkBlockerEntry {
                    path,
                    kind,
                    highest_lcn,
                    offset_bytes,
                    distance_from_end_bytes,
                    flags,
                    is_immovable_hint: immovable,
                    reason: reason.to_string(),
                    recommendation: rec.to_string(),
                }
            })
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.highest_lcn));
        list.truncate(20);
        return list;
    }

    // Fallback when FSCTL_LOOKUP_STREAM_FROM_CLUSTER is unavailable or returned no matches:
    // still report the highest sampled tail clusters and check overlap with MFT/MFTMirr/MFT Zone.
    let mut fallback = Vec::new();
    for &lcn in sampled_lcns.iter().take(8) {
        let in_mft_zone = (lcn >= geom.mft_zone_start && lcn < geom.mft_zone_end)
            || lcn == geom.mft_start_lcn
            || lcn == geom.mft2_start_lcn;
        let (path, kind, immovable, reason, rec) = if in_mft_zone {
            (
                "$MFT / MFT 保留区".to_string(),
                ShrinkBlockerKind::MftOrNtfsMetadata,
                true,
                "该卷尾已占用簇落入 NTFS MFT / MFT 保留区范围",
                "MFT 元数据不可随意在线迁移，建议先确认可缩空间上限",
            )
        } else {
            (
                format!("卷尾已占用簇 (LCN {lcn})"),
                ShrinkBlockerKind::UnknownCluster,
                false,
                "已定位到卷尾占用簇，但当前环境未能通过 FSCTL_LOOKUP_STREAM_FROM_CLUSTER 反查具体文件名",
                "可查看事件查看器 Application 日志中 Event ID 259（defrag）定位不可移动文件",
            )
        };
        let offset_bytes = lcn.saturating_mul(bpc);
        let distance_from_end_bytes = total_bytes.saturating_sub(offset_bytes.saturating_add(bpc));
        fallback.push(ShrinkBlockerEntry {
            path,
            kind,
            highest_lcn: lcn,
            offset_bytes,
            distance_from_end_bytes,
            flags: 0,
            is_immovable_hint: immovable,
            reason: reason.to_string(),
            recommendation: rec.to_string(),
        });
    }
    fallback
}

/// Strictly read-only tail bitmap walker driven by a zero-copy caller-supplied window fetcher
/// (`fetch_window(starting_lcn, reusable_buf) -> valid_len`).
///
/// Once the first allocated tail cluster is located, scans at most 1 additional adjacent window
/// so multi-TB volumes with a single large tail blocker (e.g. `pagefile.sys`) finish in <= 2
/// IOCTL calls instead of walking terabytes of free space backward.
pub fn scan_tail_bitmap_windows<F>(
    total_clusters: u64,
    window_clusters: u64,
    max_windows: usize,
    max_samples: usize,
    reusable_buf: &mut [u8],
    mut fetch_window: F,
) -> Result<(Option<u64>, Vec<u64>, bool), String>
where
    F: FnMut(u64, &mut [u8]) -> Result<usize, String>,
{
    if total_clusters == 0 || window_clusters == 0 || max_windows == 0 || reusable_buf.len() < 16 {
        return Ok((None, Vec::new(), false));
    }

    let mut cursor_end = total_clusters;
    let mut collected = Vec::new();
    let mut windows_scanned = 0usize;
    let mut windows_after_first_hit = 0usize;

    while cursor_end > 0 && windows_scanned < max_windows && collected.len() < max_samples {
        let raw_start = cursor_end.saturating_sub(window_clusters);
        // FSCTL_GET_VOLUME_BITMAP aligns StartingLcn down to an 8-cluster boundary.
        let aligned_start = raw_start & !7u64;
        let valid_len = fetch_window(aligned_start, reusable_buf)?.min(reusable_buf.len());
        let Some((actual_start, remaining_bits, bitmap_bytes)) =
            parse_volume_bitmap_buffer(&reusable_buf[..valid_len])
        else {
            return Err("解析卷位图响应头失败".to_string());
        };

        let upper_bound_bits = cursor_end.saturating_sub(actual_start);
        let valid_bits = remaining_bits.min(upper_bound_bits);
        let need = max_samples.saturating_sub(collected.len());
        let had_hits_before = !collected.is_empty();
        let found =
            collect_tail_allocated_lcns_in_window(actual_start, valid_bits, bitmap_bytes, need);
        collected.extend(found);

        windows_scanned += 1;
        if had_hits_before {
            windows_after_first_hit += 1;
            if windows_after_first_hit >= 1 {
                break;
            }
        }
        if actual_start == 0 {
            break;
        }
        // Guarantee strict backward progress even if kernel returned an unexpected alignment.
        if actual_start >= cursor_end {
            break;
        }
        cursor_end = actual_start;
    }

    collected.sort_unstable_by(|a, b| b.cmp(a));
    collected.dedup();
    collected.truncate(max_samples);

    let last_allocated = collected.first().copied();
    let truncated = last_allocated.is_none() && cursor_end > 0 && windows_scanned >= max_windows;
    Ok((last_allocated, collected, truncated))
}

#[cfg(windows)]
fn normalize_volume_device_target(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\?\Volume{") {
        let dev = trimmed.trim_end_matches('\\').to_string();
        return Ok((dev.clone(), dev));
    }
    let letter = normalize_drive_letter_input(trimmed)?;
    Ok((format!("{letter}:"), format!(r"\\.\{letter}:")))
}

#[cfg(windows)]
mod win_imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
        ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_VOLUME_BITMAP, FSCTL_LOOKUP_STREAM_FROM_CLUSTER,
        NTFS_VOLUME_DATA_BUFFER,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use super::*;
    use crate::disk_smart::win_ioctl::{to_wide_null, OwnedHandle};

    #[repr(C)]
    struct StartingLcnInput {
        starting_lcn: i64,
    }

    fn open_volume_readonly(device_path: &str) -> Result<OwnedHandle, u32> {
        let wide = to_wide_null(device_path);
        // SAFETY: Strictly GENERIC_READ with full sharing; zero write/lock/dismount flags.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            // SAFETY: immediate call after CreateFileW failure on same thread.
            Err(unsafe { GetLastError() })
        } else {
            Ok(OwnedHandle(handle))
        }
    }

    fn query_ntfs_volume_data(handle: HANDLE) -> Result<NtfsGeometryInfo, u32> {
        let mut data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
        let mut bytes_returned = 0u32;
        // SAFETY: data buffer matches exact NTFS_VOLUME_DATA_BUFFER size.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_NTFS_VOLUME_DATA,
                ptr::null(),
                0,
                (&mut data as *mut NTFS_VOLUME_DATA_BUFFER).cast::<c_void>(),
                size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: immediate call after DeviceIoControl failure.
            return Err(unsafe { GetLastError() });
        }
        if (bytes_returned as usize) < size_of::<NTFS_VOLUME_DATA_BUFFER>() {
            return Err(0);
        }
        let total_clusters = u64::try_from(data.TotalClusters).unwrap_or(0);
        let free_clusters = u64::try_from(data.FreeClusters).unwrap_or(0);
        if data.BytesPerCluster == 0 || total_clusters == 0 {
            return Err(ERROR_INVALID_FUNCTION);
        }
        Ok(NtfsGeometryInfo {
            bytes_per_sector: data.BytesPerSector,
            bytes_per_cluster: data.BytesPerCluster,
            total_clusters,
            free_clusters,
            mft_start_lcn: u64::try_from(data.MftStartLcn).unwrap_or(0),
            mft2_start_lcn: u64::try_from(data.Mft2StartLcn).unwrap_or(0),
            mft_zone_start: u64::try_from(data.MftZoneStart).unwrap_or(0),
            mft_zone_end: u64::try_from(data.MftZoneEnd).unwrap_or(0),
        })
    }

    fn query_lookup_streams_for_lcns(
        handle: HANDLE,
        lcns: &[u64],
    ) -> Result<Vec<ParsedStreamLookupEntry>, u32> {
        if lcns.is_empty() {
            return Ok(Vec::new());
        }
        let batch: Vec<i64> = lcns
            .iter()
            .take(MAX_TAIL_SAMPLE_LCNS)
            .filter_map(|&lcn| i64::try_from(lcn).ok())
            .collect();
        if batch.is_empty() {
            return Ok(Vec::new());
        }

        // LOOKUP_STREAM_FROM_CLUSTER_INPUT layout: Flags(u32), NumberOfClusters(u32), Cluster([i64; N]).
        let in_len = 8usize
            .checked_add(batch.len().checked_mul(8).ok_or(ERROR_INVALID_FUNCTION)?)
            .ok_or(ERROR_INVALID_FUNCTION)?;
        let mut in_buf = vec![0u8; in_len];
        in_buf[0..4].copy_from_slice(&0u32.to_le_bytes()); // Flags = 0
        in_buf[4..8].copy_from_slice(&(batch.len() as u32).to_le_bytes());
        for (i, &cluster) in batch.iter().enumerate() {
            let off = 8 + i * 8;
            in_buf[off..off + 8].copy_from_slice(&cluster.to_le_bytes());
        }

        let mut out_cap = 64 * 1024usize;
        loop {
            let mut out_buf = vec![0u8; out_cap];
            let mut bytes_returned = 0u32;
            // SAFETY: input and output buffers match exact provided lengths; strictly read-only FSCTL.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_LOOKUP_STREAM_FROM_CLUSTER,
                    in_buf.as_ptr().cast::<c_void>(),
                    in_buf.len() as u32,
                    out_buf.as_mut_ptr().cast::<c_void>(),
                    out_buf.len() as u32,
                    &mut bytes_returned,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                let valid = (bytes_returned as usize).min(out_buf.len());
                let (entries, _) = parse_lookup_stream_output(&out_buf[..valid]);
                return Ok(entries);
            }
            // SAFETY: immediate call after DeviceIoControl failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER {
                let (_, req) = parse_lookup_stream_output(&out_buf);
                let next_cap = (req as usize)
                    .max(out_cap.saturating_mul(2))
                    .min(MAX_LOOKUP_OUTPUT_BYTES);
                if next_cap > out_cap {
                    out_cap = next_cap;
                    continue;
                }
            }
            return Err(err);
        }
    }

    pub(super) fn inspect_volume_shrink_blockers_windows(
        raw_target: &str,
    ) -> Result<VolumeShrinkInspectReport, String> {
        let (display_target, device_path) = normalize_volume_device_target(raw_target)?;
        let handle = match open_volume_readonly(&device_path) {
            Ok(h) => h,
            Err(ERROR_ACCESS_DENIED) => {
                return Ok(VolumeShrinkInspectReport {
                    target: display_target,
                    status: ShrinkInspectStatus::RequiresElevation,
                    filesystem: None,
                    bytes_per_sector: None,
                    bytes_per_cluster: None,
                    total_clusters: None,
                    free_clusters: None,
                    total_bytes: None,
                    free_bytes: None,
                    last_allocated_lcn: None,
                    conservative_shrinkable_bytes: None,
                    scan_truncated: false,
                    stream_lookup_supported: false,
                    status_note: Some(
                        "需要以管理员身份运行 RepoSlim 才能读取卷集群位图并透视尾部不可移动文件"
                            .to_string(),
                    ),
                    blockers: Vec::new(),
                    inspected_at_ms: current_unix_ms(),
                });
            }
            Err(code) => {
                return Ok(VolumeShrinkInspectReport {
                    target: display_target,
                    status: ShrinkInspectStatus::Unavailable,
                    filesystem: None,
                    bytes_per_sector: None,
                    bytes_per_cluster: None,
                    total_clusters: None,
                    free_clusters: None,
                    total_bytes: None,
                    free_bytes: None,
                    last_allocated_lcn: None,
                    conservative_shrinkable_bytes: None,
                    scan_truncated: false,
                    stream_lookup_supported: false,
                    status_note: Some(format!("无法以只读方式打开目标卷（Win32 错误码 {code}）")),
                    blockers: Vec::new(),
                    inspected_at_ms: current_unix_ms(),
                });
            }
        };

        let geom = match query_ntfs_volume_data(handle.0) {
            Ok(g) => g,
            Err(ERROR_ACCESS_DENIED) => {
                return Ok(VolumeShrinkInspectReport {
                    target: display_target,
                    status: ShrinkInspectStatus::RequiresElevation,
                    filesystem: None,
                    bytes_per_sector: None,
                    bytes_per_cluster: None,
                    total_clusters: None,
                    free_clusters: None,
                    total_bytes: None,
                    free_bytes: None,
                    last_allocated_lcn: None,
                    conservative_shrinkable_bytes: None,
                    scan_truncated: false,
                    stream_lookup_supported: false,
                    status_note: Some("查询 NTFS 卷几何信息被拒绝，需要管理员权限".to_string()),
                    blockers: Vec::new(),
                    inspected_at_ms: current_unix_ms(),
                });
            }
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
                return Ok(VolumeShrinkInspectReport {
                    target: display_target,
                    status: ShrinkInspectStatus::UnsupportedFilesystem,
                    filesystem: Some("非 NTFS".to_string()),
                    bytes_per_sector: None,
                    bytes_per_cluster: None,
                    total_clusters: None,
                    free_clusters: None,
                    total_bytes: None,
                    free_bytes: None,
                    last_allocated_lcn: None,
                    conservative_shrinkable_bytes: None,
                    scan_truncated: false,
                    stream_lookup_supported: false,
                    status_note: Some(
                        "仅 NTFS 卷支持在线卷尾位图收缩诊断（FAT32 / exFAT / ReFS 不支持 NTFS 卷收缩透视）"
                            .to_string(),
                    ),
                    blockers: Vec::new(),
                    inspected_at_ms: current_unix_ms(),
                });
            }
            Err(code) => {
                return Ok(VolumeShrinkInspectReport {
                    target: display_target,
                    status: ShrinkInspectStatus::Unavailable,
                    filesystem: None,
                    bytes_per_sector: None,
                    bytes_per_cluster: None,
                    total_clusters: None,
                    free_clusters: None,
                    total_bytes: None,
                    free_bytes: None,
                    last_allocated_lcn: None,
                    conservative_shrinkable_bytes: None,
                    scan_truncated: false,
                    stream_lookup_supported: false,
                    status_note: Some(format!("无法读取 NTFS 卷元数据（Win32 错误码 {code}）")),
                    blockers: Vec::new(),
                    inspected_at_ms: current_unix_ms(),
                });
            }
        };

        // Single reusable 2 MiB + 8-byte alignment-padding buffer: strictly O(1) memory, zero
        // per-window allocation, and covers up to +64 extra clusters when `StartingLcn` aligns
        // down to an 8-cluster boundary so the very last 1..7 clusters of the volume are never
        // truncated by ERROR_MORE_DATA.
        let mut reusable_buf = vec![0u8; 16 + TAIL_BITMAP_WINDOW_BYTES + 8];
        let (last_allocated_lcn, sampled_lcns, scan_truncated) = scan_tail_bitmap_windows(
            geom.total_clusters,
            TAIL_BITMAP_WINDOW_CLUSTERS,
            MAX_TAIL_BITMAP_WINDOWS,
            MAX_TAIL_SAMPLE_LCNS,
            &mut reusable_buf,
            |starting_lcn, out_buf| {
                let start_i64 = i64::try_from(starting_lcn)
                    .map_err(|_| "起始集群编号超出 Win32 i64 范围".to_string())?;
                let input = StartingLcnInput {
                    starting_lcn: start_i64,
                };
                let mut bytes_returned = 0u32;
                // SAFETY: input/output pointers and sizes match exact allocations; strictly read-only FSCTL.
                let ok = unsafe {
                    DeviceIoControl(
                        handle.0,
                        FSCTL_GET_VOLUME_BITMAP,
                        (&input as *const StartingLcnInput).cast::<c_void>(),
                        size_of::<StartingLcnInput>() as u32,
                        out_buf.as_mut_ptr().cast::<c_void>(),
                        out_buf.len() as u32,
                        &mut bytes_returned,
                        ptr::null_mut(),
                    )
                };
                if ok != 0 {
                    Ok((bytes_returned as usize).min(out_buf.len()))
                } else {
                    // SAFETY: immediate call after DeviceIoControl failure.
                    let err = unsafe { GetLastError() };
                    if err == ERROR_MORE_DATA {
                        Ok(out_buf.len())
                    } else {
                        Err(format!(
                            "FSCTL_GET_VOLUME_BITMAP 读取失败（Win32 错误码 {err}）"
                        ))
                    }
                }
            },
        )?;

        let (lookup_entries, stream_lookup_supported, lookup_note) = match query_lookup_streams_for_lcns(
            handle.0,
            &sampled_lcns,
        ) {
            Ok(entries) => (entries, true, None),
            Err(ERROR_ACCESS_DENIED) => (
                Vec::new(),
                false,
                Some("集群反查文件名（FSCTL_LOOKUP_STREAM_FROM_CLUSTER）权限不足，已降级为 MFT 区域与簇号定位".to_string()),
            ),
            Err(code) => (
                Vec::new(),
                false,
                Some(format!(
                    "集群反查文件名不可用（Win32 错误码 {code}），已降级为 MFT 区域与簇号定位"
                )),
            ),
        };

        let blockers = build_shrink_blockers(
            &geom,
            &sampled_lcns,
            &lookup_entries,
            stream_lookup_supported,
        );
        let conservative_shrinkable_bytes = if scan_truncated {
            // Verified at least `MAX_TAIL_BITMAP_WINDOWS * TAIL_BITMAP_WINDOW_CLUSTERS` free tail clusters.
            let verified_tail_clusters =
                (MAX_TAIL_BITMAP_WINDOWS as u64).saturating_mul(TAIL_BITMAP_WINDOW_CLUSTERS);
            verified_tail_clusters
                .min(geom.total_clusters)
                .checked_mul(u64::from(geom.bytes_per_cluster))
        } else {
            compute_conservative_shrinkable_bytes(
                geom.total_clusters,
                geom.bytes_per_cluster,
                last_allocated_lcn,
            )
        };

        let total_bytes = geom
            .total_clusters
            .checked_mul(u64::from(geom.bytes_per_cluster));
        let free_bytes = geom
            .free_clusters
            .checked_mul(u64::from(geom.bytes_per_cluster));

        Ok(VolumeShrinkInspectReport {
            target: display_target,
            status: ShrinkInspectStatus::Available,
            filesystem: Some("NTFS".to_string()),
            bytes_per_sector: Some(geom.bytes_per_sector),
            bytes_per_cluster: Some(geom.bytes_per_cluster),
            total_clusters: Some(geom.total_clusters),
            free_clusters: Some(geom.free_clusters),
            total_bytes,
            free_bytes,
            last_allocated_lcn,
            conservative_shrinkable_bytes,
            scan_truncated,
            stream_lookup_supported,
            status_note: lookup_note,
            blockers,
            inspected_at_ms: current_unix_ms(),
        })
    }

    #[cfg(test)]
    mod win_layout_tests {
        use std::mem::{offset_of, size_of};
        use windows_sys::Win32::System::Ioctl::{
            LOOKUP_STREAM_FROM_CLUSTER_ENTRY, LOOKUP_STREAM_FROM_CLUSTER_INPUT,
            LOOKUP_STREAM_FROM_CLUSTER_OUTPUT,
        };

        #[test]
        fn lookup_stream_ffi_layouts_match_pure_rust_parser() {
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_INPUT, Flags), 0);
            assert_eq!(
                offset_of!(LOOKUP_STREAM_FROM_CLUSTER_INPUT, NumberOfClusters),
                4
            );
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_INPUT, Cluster), 8);

            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_OUTPUT, Offset), 0);
            assert_eq!(
                offset_of!(LOOKUP_STREAM_FROM_CLUSTER_OUTPUT, NumberOfMatches),
                4
            );
            assert_eq!(
                offset_of!(LOOKUP_STREAM_FROM_CLUSTER_OUTPUT, BufferSizeRequired),
                8
            );
            assert_eq!(size_of::<LOOKUP_STREAM_FROM_CLUSTER_OUTPUT>(), 12);

            assert_eq!(
                offset_of!(LOOKUP_STREAM_FROM_CLUSTER_ENTRY, OffsetToNext),
                0
            );
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_ENTRY, Flags), 4);
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_ENTRY, Reserved), 8);
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_ENTRY, Cluster), 16);
            assert_eq!(offset_of!(LOOKUP_STREAM_FROM_CLUSTER_ENTRY, FileName), 24);
        }
    }
}

/// Synchronous read-only wrapper for in-process callers (e.g. `disk_ops` preflight).
#[cfg(windows)]
pub(crate) fn inspect_volume_shrink_blockers_sync(
    volume_target: &str,
) -> Result<VolumeShrinkInspectReport, String> {
    win_imp::inspect_volume_shrink_blockers_windows(volume_target)
}

/// Strictly read-only Tauri command inspecting tail immovable files that block NTFS volume shrinking.
#[tauri::command]
pub async fn inspect_volume_shrink_blockers(
    volume_target: String,
) -> Result<VolumeShrinkInspectReport, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            win_imp::inspect_volume_shrink_blockers_windows(&volume_target)
        })
        .await
        .map_err(|e| format!("卷尾不可移动文件透视任务异常终止: {e}"))?
    }
    #[cfg(not(windows))]
    {
        Ok(VolumeShrinkInspectReport {
            target: volume_target,
            status: ShrinkInspectStatus::UnsupportedPlatform,
            filesystem: None,
            bytes_per_sector: None,
            bytes_per_cluster: None,
            total_clusters: None,
            free_clusters: None,
            total_bytes: None,
            free_bytes: None,
            last_allocated_lcn: None,
            conservative_shrinkable_bytes: None,
            scan_truncated: false,
            stream_lookup_supported: false,
            status_note: Some("当前平台不支持 Windows NTFS 卷收缩透视诊断".to_string()),
            blockers: Vec::new(),
            inspected_at_ms: current_unix_ms(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_bitmap_packet(starting_lcn: u64, remaining_bits: u64, bits: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + bits.len());
        buf.extend_from_slice(&(starting_lcn as i64).to_le_bytes());
        buf.extend_from_slice(&(remaining_bits as i64).to_le_bytes());
        buf.extend_from_slice(bits);
        buf
    }

    fn build_synthetic_lookup_output(records: &[(u64, u32, &str)]) -> Vec<u8> {
        let mut buf = vec![0u8; 16]; // 12-byte output header + 4-byte padding to 8-byte alignment
        let mut offsets = Vec::new();
        for &(cluster, flags, name) in records {
            let start = buf.len();
            offsets.push(start);
            buf.extend_from_slice(&0u32.to_le_bytes()); // OffsetToNext placeholder
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(&0i64.to_le_bytes()); // Reserved
            buf.extend_from_slice(&(cluster as i64).to_le_bytes());
            for u in name.encode_utf16() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            buf.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
            while !buf.len().is_multiple_of(8) {
                buf.push(0);
            }
        }
        for pair in offsets.windows(2) {
            let delta = (pair[1] - pair[0]) as u32;
            buf[pair[0]..pair[0] + 4].copy_from_slice(&delta.to_le_bytes());
        }
        let first_off = offsets.first().copied().unwrap_or(0) as u32;
        let total_len = buf.len() as u32;
        buf[0..4].copy_from_slice(&first_off.to_le_bytes());
        buf[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&total_len.to_le_bytes());
        buf
    }

    #[test]
    fn tail_bitmap_scanner_handles_16tb_volume_non_multiple_of_8_and_stops_early() {
        // 16 TiB + 5 clusters @ 4 KiB clusters (non-multiple of 8 so `aligned_start` shifts left
        // by 5 clusters!). Blocker is at the VERY LAST cluster `total_clusters - 1`.
        let total_clusters: u64 = 4_294_967_296 + 5;
        let blocker_lcn = total_clusters - 1;
        let mut calls = 0usize;
        // 4096 clusters = 512 bytes + 8 bytes alignment padding + 16-byte header.
        let mut scratch = vec![0u8; 16 + 512 + 8];

        let (last, samples, truncated) = scan_tail_bitmap_windows(
            total_clusters,
            4096,
            64,
            16,
            &mut scratch,
            |start_lcn, out_buf| {
                calls += 1;
                let rem = total_clusters.saturating_sub(start_lcn);
                let cap_bytes = out_buf.len() - 16;
                let win_bits = rem.min((cap_bytes as u64) * 8);
                let mut bytes = vec![0u8; win_bits.div_ceil(8) as usize];
                if blocker_lcn >= start_lcn && blocker_lcn < start_lcn + win_bits {
                    let rel = (blocker_lcn - start_lcn) as usize;
                    bytes[rel / 8] |= 1u8 << (rel % 8);
                }
                let pkt = make_bitmap_packet(start_lcn, rem, &bytes);
                let n = pkt.len().min(out_buf.len());
                out_buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            },
        )
        .expect("bounded scan must succeed");

        assert_eq!(last, Some(blocker_lcn));
        assert_eq!(samples, vec![blocker_lcn]);
        assert!(!truncated);
        // Must stop after first hit + at most 1 adjacent window (2 calls total, NOT 64!).
        assert_eq!(calls, 2);

        // Blocker at very last cluster => 0 conservative shrinkable bytes.
        assert_eq!(
            compute_conservative_shrinkable_bytes(total_clusters, 4096, last),
            Some(0)
        );
    }

    #[test]
    fn tail_bitmap_scanner_reports_truncation_when_empty_exceeds_window_budget() {
        let total_clusters: u64 = 1_000_000;
        let mut scratch = vec![0u8; 16 + 128 + 8];
        let (last, samples, truncated) = scan_tail_bitmap_windows(
            total_clusters,
            1024,
            4, // hard cap 4 windows = 4096 clusters
            8,
            &mut scratch,
            |start_lcn, out_buf| {
                let rem = total_clusters.saturating_sub(start_lcn);
                let bytes = vec![0u8; 128];
                let pkt = make_bitmap_packet(start_lcn, rem, &bytes);
                let n = pkt.len().min(out_buf.len());
                out_buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            },
        )
        .expect("bounded scan must not fail");

        assert_eq!(last, None);
        assert!(samples.is_empty());
        assert!(truncated);
    }

    #[test]
    fn lookup_stream_parser_and_blocker_classifier_cover_all_immovable_kinds() {
        let raw = build_synthetic_lookup_output(&[
            (999_990, LOOKUP_FLAG_PAGE_FILE, r"\pagefile.sys"),
            (999_900, 0, r"\hiberfil.sys"),
            (999_800, LOOKUP_FLAG_FS_SYSTEM_FILE, r"\$MFT::$DATA"),
            (
                999_700,
                0,
                r"\System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}",
            ),
            (999_600, LOOKUP_FLAG_DENY_DEFRAG_SET, r"\Windows\locked.dat"),
            (999_500, 0, r"\Users\dev\large.iso"),
        ]);

        let (entries, req) = parse_lookup_stream_output(&raw);
        assert_eq!(req as usize, raw.len());
        assert_eq!(entries.len(), 6);

        let geom = NtfsGeometryInfo {
            bytes_per_sector: 512,
            bytes_per_cluster: 4096,
            total_clusters: 1_000_000,
            free_clusters: 500_000,
            mft_start_lcn: 100,
            mft2_start_lcn: 500_000,
            mft_zone_start: 100,
            mft_zone_end: 20_000,
        };
        let blockers = build_shrink_blockers(&geom, &[999_990], &entries, true);
        assert_eq!(blockers.len(), 6);
        assert_eq!(blockers[0].kind, ShrinkBlockerKind::PageFile);
        assert!(blockers[0].is_immovable_hint);
        assert_eq!(blockers[1].kind, ShrinkBlockerKind::HiberFile);
        assert_eq!(blockers[2].kind, ShrinkBlockerKind::MftOrNtfsMetadata);
        assert_eq!(blockers[3].kind, ShrinkBlockerKind::VssOrSystemRestore);
        assert_eq!(blockers[4].kind, ShrinkBlockerKind::UnmovableSystemFile);
        assert_eq!(blockers[5].kind, ShrinkBlockerKind::RegularFile);
        assert!(!blockers[5].is_immovable_hint);
    }

    #[test]
    fn lookup_stream_parser_guards_against_corrupt_cycles_and_truncation() {
        // Corrupt entry whose OffsetToNext points past buffer or loops with 0.
        let mut corrupt = vec![0u8; 48];
        corrupt[0..4].copy_from_slice(&16u32.to_le_bytes()); // Offset = 16
        corrupt[4..8].copy_from_slice(&99u32.to_le_bytes()); // claims 99 matches
        corrupt[8..12].copy_from_slice(&48u32.to_le_bytes());
        // Entry at 16: OffsetToNext = u32::MAX (overflow/OOB guard)
        corrupt[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let (entries, _) = parse_lookup_stream_output(&corrupt);
        assert_eq!(entries.len(), 1);

        // Truncated header must return empty cleanly.
        assert!(parse_lookup_stream_output(&[1, 2, 3]).0.is_empty());
    }

    #[test]
    fn fallback_identifies_mft_zone_overlap_when_stream_lookup_unavailable() {
        let geom = NtfsGeometryInfo {
            bytes_per_sector: 512,
            bytes_per_cluster: 4096,
            total_clusters: 100_000,
            free_clusters: 10_000,
            mft_start_lcn: 500,
            mft2_start_lcn: 99_990,
            mft_zone_start: 99_000,
            mft_zone_end: 99_995,
        };
        let blockers = build_shrink_blockers(&geom, &[99_990, 95_000], &[], false);
        assert_eq!(blockers.len(), 2);
        assert_eq!(blockers[0].kind, ShrinkBlockerKind::MftOrNtfsMetadata);
        assert_eq!(blockers[1].kind, ShrinkBlockerKind::UnknownCluster);
    }

    #[test]
    fn b_p1_7_classify_shrink_blocker_exact_root_components() {
        for user_file in [
            r"\Projects\$mft_notes.txt",
            r"\Projects\$mft_notes.txt::$DATA",
            r"\Docs\System Volume Information Guide.txt",
            r"\$mft_notes.txt",
            r"\System Volume Information Guide.txt",
            r"\Backup\pagefile.sys",
            r"\Backup\hiberfil.sys",
            r"\Projects\$Extend\notes.txt",
        ] {
            let (kind, immovable, _, _) = classify_shrink_blocker(user_file, 0);
            assert_eq!(kind, ShrinkBlockerKind::RegularFile, "{user_file}");
            assert!(!immovable, "{user_file}");
        }

        for (meta_path, expected_kind) in [
            (r"\$Mft", ShrinkBlockerKind::MftOrNtfsMetadata),
            (r"\$Mft::$DATA", ShrinkBlockerKind::MftOrNtfsMetadata),
            (r"\$Extend\$UsnJrnl:$J:$DATA", ShrinkBlockerKind::MftOrNtfsMetadata),
            (r"\System Volume Information\{guid}", ShrinkBlockerKind::VssOrSystemRestore),
            (r"\pagefile.sys", ShrinkBlockerKind::PageFile),
            (r"\swapfile.sys", ShrinkBlockerKind::PageFile),
            (r"\hiberfil.sys", ShrinkBlockerKind::HiberFile),
        ] {
            let (kind, immovable, _, _) = classify_shrink_blocker(meta_path, 0);
            assert_eq!(kind, expected_kind, "{meta_path}");
            assert!(immovable, "{meta_path}");
        }

        // System/unmovable attribute flags must still classify as immovable.
        let (kind, immovable, _, _) =
            classify_shrink_blocker(r"\Projects\$mft_notes.txt", LOOKUP_FLAG_DENY_DEFRAG_SET);
        assert_eq!(kind, ShrinkBlockerKind::UnmovableSystemFile);
        assert!(immovable);
    }
}
