//! Pure cross-platform data contracts for lossless lost-partition search and live browsing.

use std::fmt;

use diskops_proto::PartitionStyle;
use serde::{Deserialize, Serialize};

use crate::recovery::reader::ReadFault;

/// Half-open byte interval `[start, end)` on a physical disk or offline image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    #[inline]
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    #[inline]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        !self.is_empty() && !other.is_empty() && self.start < other.end && other.start < self.end
    }

    /// Returns `true` when `inner` lies completely within `self` and is strictly smaller.
    #[inline]
    pub const fn strictly_contains(&self, inner: &Self) -> bool {
        !self.is_empty()
            && !inner.is_empty()
            && self.start <= inner.start
            && inner.end <= self.end
            && (self.start < inner.start || inner.end < self.end)
    }
}

/// Target disk geometry and live occupied layout supplied to the search engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSearchGeometry {
    pub disk_size_bytes: u64,
    pub logical_sector_size: u32,
    pub partition_style: PartitionStyle,
    /// Currently visible live partitions (excluded from State B gap scanning).
    pub live_partitions: Vec<ByteRange>,
    /// Whole MBR extended partition containers (`[ext_start, ext_end)`).
    /// Always subtracted in full under State B so EBR chains are never exposed.
    #[serde(default)]
    pub mbr_extended_containers: Vec<ByteRange>,
    /// Optional GPT `FirstUsableLBA` override (defaults to standard UEFI layout when omitted).
    #[serde(default)]
    pub gpt_first_usable_lba: Option<u64>,
    /// Optional GPT `LastUsableLBA` override (defaults to standard UEFI layout when omitted).
    #[serde(default)]
    pub gpt_last_usable_lba: Option<u64>,
}

impl DiskSearchGeometry {
    pub fn validate(&self) -> Result<(), PartSearchError> {
        if !self.logical_sector_size.is_power_of_two()
            || !(512..=4096).contains(&self.logical_sector_size)
        {
            return Err(PartSearchError::InvalidGeometry(format!(
                "无效的逻辑扇区大小：{}（仅支持 512..=4096 的 2 的幂）",
                self.logical_sector_size
            )));
        }
        if self.disk_size_bytes < u64::from(self.logical_sector_size) {
            return Err(PartSearchError::InvalidGeometry(format!(
                "磁盘容量过小（{} 字节），不足一个逻辑扇区（{} 字节）",
                self.disk_size_bytes, self.logical_sector_size
            )));
        }
        Ok(())
    }

    /// Returns `true` when the disk currently has live partitions or MBR extended containers.
    #[inline]
    pub fn is_state_b(&self) -> bool {
        !self.live_partitions.is_empty() || !self.mbr_extended_containers.is_empty()
    }

    /// Computes `[FirstUsableLBA, LastUsableLBA]` when targeting a GPT disk.
    pub fn effective_gpt_usable_lba_bounds(&self) -> Option<(u64, u64)> {
        if self.partition_style != PartitionStyle::Gpt {
            return None;
        }
        let sector = u64::from(self.logical_sector_size);
        if sector == 0 || !sector.is_power_of_two() {
            return None;
        }
        let total_lbas = self.disk_size_bytes / sector;
        // Standard UEFI reservation: 128 entries * 128 bytes = 16 KiB array on each end.
        let array_sectors = 16_384u64.div_ceil(sector);
        let default_first = 2u64.checked_add(array_sectors)?;
        let default_last = total_lbas.checked_sub(2)?.checked_sub(array_sectors)?;

        let first = self.gpt_first_usable_lba.unwrap_or(default_first);
        let last = self.gpt_last_usable_lba.unwrap_or(default_last);
        if first <= last && last < total_lbas {
            Some((first, last))
        } else {
            None
        }
    }
}

/// Filesystem or structural classification for a recovered partition candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateFsKind {
    Ntfs,
    Exfat,
    Fat32,
    BackupGptPreserved,
    BitLockerProtectedBoundary,
}

/// Confidence tier ordered ascending so `SuspectedNestedImage < Low < Medium < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateConfidence {
    SuspectedNestedImage,
    Low,
    Medium,
    High,
}

/// Whether a candidate may be written back into the partition table or restricted to export/boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum WritebackEligibility {
    Eligible,
    ReadOnlyExportOnly(String),
    ProtectedBoundaryOnly(String),
}

impl WritebackEligibility {
    #[inline]
    pub fn is_eligible(&self) -> bool {
        matches!(self, Self::Eligible)
    }

    #[inline]
    pub fn is_protected_boundary(&self) -> bool {
        matches!(self, Self::ProtectedBoundaryOnly(_))
    }
}

/// Raw entry metadata preserved from a verified Tier 0 Backup GPT entry array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupGptEntryMeta {
    pub partition_type_guid: [u8; 16],
    pub unique_partition_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    #[serde(with = "diskops_proto::u64_hex_serde")]
    pub attributes: u64,
    pub name: Option<String>,
}

/// Single candidate partition produced by Tier 0, Quick, or Deep scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionCandidate {
    pub id: String,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub fs_kind: CandidateFsKind,
    pub confidence: CandidateConfidence,
    pub writeback_eligibility: WritebackEligibility,
    pub volume_label: Option<String>,
    pub conflict_group_id: Option<u32>,
    pub backup_gpt_meta: Option<BackupGptEntryMeta>,
    pub warnings: Vec<String>,
}

impl PartitionCandidate {
    #[inline]
    pub fn byte_range(&self) -> Option<ByteRange> {
        let end = self.starting_offset.checked_add(self.partition_length)?;
        Some(ByteRange::new(self.starting_offset, end))
    }
}

/// Stage selector for unallocated-space partition scanning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    #[default]
    Quick,
    Deep,
}

/// Streaming progress update emitted during partition search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchProgress {
    pub stage: String,
    pub bytes_scanned: u64,
    pub total_bytes: u64,
    pub candidates_found: usize,
}

/// Result of Tier 0 Backup GPT verification and tail 1 MiB LDM `PRIVHEAD` probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupGptProbeResult {
    pub tier0_available: bool,
    pub disk_guid: Option<[u8; 16]>,
    pub first_usable_lba: Option<u64>,
    pub last_usable_lba: Option<u64>,
    pub candidates: Vec<PartitionCandidate>,
    pub ldm_detected: bool,
    pub storage_spaces_detected: bool,
    pub warnings: Vec<String>,
}

/// Full result returned by [`crate::recovery::part_search::scanner::search_lost_partitions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchResult {
    pub mode: SearchMode,
    pub tier0_backup_gpt_hit: bool,
    pub ldm_detected: bool,
    pub storage_spaces_detected: bool,
    pub skipped_hit_ranges: bool,
    pub cancelled: bool,
    pub scanned_gaps: Vec<ByteRange>,
    pub candidates: Vec<PartitionCandidate>,
    pub warnings: Vec<String>,
}

/// Single active entry returned by the read-only live directory tree previewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ms: Option<i64>,
    /// NTFS FRN, or exFAT/FAT32 starting cluster number.
    pub node_id: u64,
    #[serde(default)]
    pub no_fat_chain: bool,
}

/// Single-level active directory listing for previewing a candidate partition without mounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveDirListing {
    pub fs_kind: CandidateFsKind,
    pub volume_label: Option<String>,
    pub parent_node_id: u64,
    pub entries: Vec<LiveDirEntry>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Errors produced by partition search and live directory browsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartSearchError {
    InvalidGeometry(String),
    Cancelled,
    ReadFailed(ReadFault),
    UnsupportedFs(CandidateFsKind),
    InvalidBootRecord(String),
}

impl fmt::Display for PartSearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGeometry(msg) => write!(f, "磁盘几何参数无效：{msg}"),
            Self::Cancelled => write!(f, "分区搜索已取消"),
            Self::ReadFailed(err) => write!(f, "只读读取失败：{err}"),
            Self::UnsupportedFs(kind) => write!(f, "该候选类型不支持目录树预览：{kind:?}"),
            Self::InvalidBootRecord(msg) => write!(f, "引导记录解析失败：{msg}"),
        }
    }
}

impl std::error::Error for PartSearchError {}

impl From<ReadFault> for PartSearchError {
    fn from(err: ReadFault) -> Self {
        Self::ReadFailed(err)
    }
}
