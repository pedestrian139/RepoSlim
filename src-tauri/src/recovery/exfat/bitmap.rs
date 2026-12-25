//! Ephemeral exFAT Allocation Bitmap parser (`0x81` root directory entry).
//!
//! Strictly bounded to [`MAX_BITMAP_BYTES`] (128 MiB) and dropped immediately after scanning.

use std::collections::HashSet;

use super::bpb::{ExfatBpb, EXFAT_MIN_CLUSTER};
use crate::recovery::ntfs::scanner::MAX_BITMAP_BYTES;
use crate::recovery::reader::{read_exact_unaligned, ReadFault, VolumeReader};

pub const EXFAT_ENTRY_ALLOC_BITMAP: u8 = 0x81;
const EXFAT_DIR_ENTRY_SIZE: usize = 32;
const MAX_ROOT_CLUSTERS_FOR_BITMAP: usize = 64;
const EXFAT_FAT_FREE: u32 = 0;
const EXFAT_FAT_EOC_MIN: u32 = 0xFFFF_FFF8;
const EXFAT_FAT_BAD: u32 = 0xFFFF_FFF7;

/// Ephemeral cluster allocation bitmap for exFAT.
/// Bit index `(cluster - 2)`, LSB-first within each byte.
#[derive(Debug, Clone)]
pub struct ExfatBitmapView {
    bytes: Vec<u8>,
    cluster_count: u32,
}

impl ExfatBitmapView {
    pub fn from_bytes(bytes: Vec<u8>, cluster_count: u32) -> Option<Self> {
        if bytes.len() > MAX_BITMAP_BYTES {
            return None;
        }
        Some(Self {
            bytes,
            cluster_count,
        })
    }

    #[inline]
    pub fn is_cluster_allocated(&self, cluster: u32) -> bool {
        if cluster < EXFAT_MIN_CLUSTER {
            return false;
        }
        let bit_idx = cluster - EXFAT_MIN_CLUSTER;
        if bit_idx >= self.cluster_count {
            return false;
        }
        let byte_idx = (bit_idx / 8) as usize;
        let Some(&byte) = self.bytes.get(byte_idx) else {
            return false;
        };
        let bit = (bit_idx % 8) as u8;
        (byte & (1u8 << bit)) != 0
    }

    /// Computes overlap ratio `[0.0, 1.0]` over an explicit cluster list.
    pub fn overlap_ratio_clusters(&self, clusters: &[u32]) -> Option<f32> {
        if clusters.is_empty() {
            return None;
        }
        let mut total = 0u64;
        let mut occupied = 0u64;
        for &c in clusters {
            if c < EXFAT_MIN_CLUSTER || c - EXFAT_MIN_CLUSTER >= self.cluster_count {
                continue;
            }
            total = total.saturating_add(1);
            if self.is_cluster_allocated(c) {
                occupied = occupied.saturating_add(1);
            }
        }
        if total == 0 {
            return None;
        }
        Some((occupied as f64 / total as f64) as f32)
    }

    /// Computes overlap ratio `[0.0, 1.0]` over a contiguous cluster range.
    pub fn overlap_ratio_contiguous(&self, first_cluster: u32, count: u64) -> Option<f32> {
        if first_cluster < EXFAT_MIN_CLUSTER || count == 0 {
            return None;
        }
        let start_idx = u64::from(first_cluster - EXFAT_MIN_CLUSTER);
        if start_idx >= u64::from(self.cluster_count) {
            return None;
        }
        let bounded = count.min(u64::from(self.cluster_count) - start_idx);
        let mut occupied = 0u64;
        for i in 0..bounded {
            let c = first_cluster.saturating_add(i as u32);
            if self.is_cluster_allocated(c) {
                occupied = occupied.saturating_add(1);
            }
        }
        Some((occupied as f64 / bounded as f64) as f32)
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

fn read_fat_next(
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
    cluster: u32,
) -> Result<u32, ReadFault> {
    let Some(off) = bpb.fat_entry_byte_offset(cluster) else {
        return Ok(EXFAT_FAT_FREE);
    };
    let mut buf = [0u8; 4];
    read_exact_unaligned(reader, off, &mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn follow_bounded_clusters(
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
    start: u32,
    needed_clusters: usize,
) -> Result<Vec<u32>, ReadFault> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = start;

    while chain.len() < needed_clusters && bpb.is_valid_cluster(cur) && visited.insert(cur) {
        chain.push(cur);
        if chain.len() >= needed_clusters {
            break;
        }
        let next = read_fat_next(reader, bpb, cur)?;
        if next >= EXFAT_FAT_EOC_MIN || next == EXFAT_FAT_BAD || next == EXFAT_FAT_FREE {
            // If FAT entry is 0 on a multi-cluster bitmap (rare), fall back to contiguous below.
            if next == EXFAT_FAT_FREE && chain.len() < needed_clusters {
                let mut c = cur.saturating_add(1);
                while chain.len() < needed_clusters && bpb.is_valid_cluster(c) && visited.insert(c)
                {
                    chain.push(c);
                    c = c.saturating_add(1);
                }
            }
            break;
        }
        cur = next;
    }

    Ok(chain)
}

/// Scans the root directory for the `0x81` Allocation Bitmap entry (preferring
/// `bitmap_flags & 1 == 0`) and loads it within [`MAX_BITMAP_BYTES`].
///
/// Returns `(bitmap_opt, skipped_too_large)`.
pub fn load_exfat_bitmap(
    reader: &mut dyn VolumeReader,
    bpb: &ExfatBpb,
) -> (Option<ExfatBitmapView>, bool) {
    let bpc = bpb.bytes_per_cluster as usize;
    if bpc < EXFAT_DIR_ENTRY_SIZE {
        return (None, false);
    }

    let root_clusters =
        match follow_bounded_clusters(reader, bpb, bpb.first_cluster_of_root_dir, MAX_ROOT_CLUSTERS_FOR_BITMAP) {
            Ok(c) => c,
            Err(_) => return (None, false),
        };

    let mut chosen: Option<(u8, u32, u64)> = None;
    let mut cluster_buf = vec![0u8; bpc];

    for cluster in root_clusters {
        let Some(off) = bpb.cluster_to_byte_offset(cluster) else {
            break;
        };
        if read_exact_unaligned(reader, off, &mut cluster_buf).is_err() {
            break;
        }
        for slot in cluster_buf.as_chunks::<EXFAT_DIR_ENTRY_SIZE>().0 {
            if slot[0] == EXFAT_ENTRY_ALLOC_BITMAP {
                let flags = slot[1];
                let first_cluster = read_u32_le(slot, 20);
                let data_length = read_u64_le(slot, 24);
                if bpb.is_valid_cluster(first_cluster) && data_length > 0 {
                    if (flags & 1) == 0 {
                        chosen = Some((flags, first_cluster, data_length));
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some((flags, first_cluster, data_length));
                    }
                }
            }
        }
        if chosen.is_some_and(|(flags, _, _)| (flags & 1) == 0) {
            break;
        }
    }

    let Some((_, first_cluster, data_length)) = chosen else {
        return (None, false);
    };
    if data_length > MAX_BITMAP_BYTES as u64 {
        return (None, true);
    }
    let Ok(len_usize) = usize::try_from(data_length) else {
        return (None, true);
    };

    let bpc_u64 = u64::from(bpb.bytes_per_cluster);
    let needed_clusters_u64 = data_length.div_ceil(bpc_u64);
    let Ok(needed_clusters) = usize::try_from(needed_clusters_u64) else {
        return (None, true);
    };
    let bitmap_clusters = match follow_bounded_clusters(reader, bpb, first_cluster, needed_clusters) {
        Ok(c) => c,
        Err(_) => return (None, false),
    };

    let mut bitmap_bytes = vec![0u8; len_usize];
    let mut written = 0usize;
    for c in bitmap_clusters {
        if written >= len_usize {
            break;
        }
        let Some(off) = bpb.cluster_to_byte_offset(c) else {
            break;
        };
        let take = (len_usize - written).min(bpc);
        if read_exact_unaligned(reader, off, &mut bitmap_bytes[written..written + take]).is_err() {
            return (None, false);
        }
        written += take;
    }

    (
        ExfatBitmapView::from_bytes(bitmap_bytes, bpb.cluster_count),
        false,
    )
}
