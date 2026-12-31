//! Versioned `.rslim-diskbak` raw-sector metadata snapshot format, pure in-memory codec,
//! and strict integrity / target-hardware compatibility verifier.
//!
//! Binary container layout:
//! - `[0..8]`: `SNAPSHOT_MAGIC` (`b"RSLIMBAK"`)
//! - `[8..12]`: `format_version: u32` (little-endian, currently `1`)
//! - `[12..16]`: `manifest_len: u32` (little-endian, capped at `MAX_SNAPSHOT_MANIFEST_BYTES`)
//! - `[16..16 + manifest_len]`: UTF-8 JSON [`SnapshotManifest`]
//! - `[16 + manifest_len .. total_len - 32]`: concatenated raw sector segment payloads
//! - `[total_len - 32 .. total_len]`: raw 32-byte SHA-256 over `[0..total_len - 32]`

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::plan::{DiskFingerprint, FingerprintMismatch, PartitionStyle};
use crate::{constant_time_eq, is_valid_sha256_hex, sanitize_sector_size, sha256_bytes, sha256_hex};

pub const SNAPSHOT_MAGIC: [u8; 8] = *b"RSLIMBAK";
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
pub const SNAPSHOT_EXTENSION: &str = ".rslim-diskbak";
pub const SNAPSHOT_HEADER_LEN: usize = 16;
pub const SNAPSHOT_TRAILER_LEN: usize = 32;

/// Hard cap for JSON manifest section (1 MiB).
pub const MAX_SNAPSHOT_MANIFEST_BYTES: usize = 1024 * 1024;
/// Hard cap for complete `.rslim-diskbak` file (16 MiB — prevents OOM on malicious files).
pub const MAX_SNAPSHOT_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on segment count (LBA 0 + primary/backup GPT + EBR chain).
pub const MAX_SNAPSHOT_SEGMENTS: usize = 256;

/// Semantic classification of a captured raw-sector metadata segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    MbrLba0,
    GptPrimaryHeader,
    GptPrimaryEntries,
    GptBackupHeader,
    GptBackupEntries,
    MbrEbrSector,
}

impl SegmentKind {
    /// Crash-resilient restore ordering: secondary structures first, primary GPT next,
    /// MBR EBR chain next, and LBA 0 (MBR / Protective MBR) strictly LAST.
    pub const fn restore_priority(self) -> u8 {
        match self {
            Self::GptBackupEntries => 1,
            Self::GptBackupHeader => 2,
            Self::GptPrimaryEntries => 3,
            Self::GptPrimaryHeader => 4,
            Self::MbrEbrSector => 5,
            Self::MbrLba0 => 6,
        }
    }
}

/// Metadata descriptor for one raw sector range inside `.rslim-diskbak`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectorSegmentMeta {
    pub kind: SegmentKind,
    pub lba: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub payload_offset: u64,
    pub sha256: String,
}

/// Provenance operation recorded inside `.rslim-diskbak` so recovery tooling can distinguish
/// pre-grow / pre-shift snapshots from manual backups or pure table conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotSourceOp {
    ManualSnapshot,
    OnlineShrink,
    OnlineGrow,
    OnlineShift,
    ReclaimRightToLeft,
    ConvertMbrToGpt,
    ConvertGptToMbr,
    SetPartitionHidden,
    CreatePartition,
    DeletePartition,
    RebuildPartitionTable,
}

/// Captured `(starting_offset, partition_length)` byte range used to guard undo-restore of
/// `RebuildPartitionTable` snapshots against post-rebuild partition drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotPartitionRange {
    pub starting_offset: u64,
    pub partition_length: u64,
}

/// Captured partition geometry entry stored alongside raw sectors (backward-compatible optional metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotPartitionGeometry {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub partition_length: u64,
}

/// Live healthy online partition span checked before allowing a metadata snapshot restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOnlinePartitionSpan {
    pub partition_number: Option<u32>,
    pub starting_offset: u64,
    pub effective_length: u64,
    pub filesystem: Option<String>,
}

/// Conflict detected when restoring a stale `.rslim-diskbak` would truncate or displace a healthy
/// live online partition/filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRestoreConflict {
    TruncatesLivePartition {
        partition_number: Option<u32>,
        starting_offset: u64,
        live_length: u64,
        snapshot_length: u64,
        source_operation: Option<SnapshotSourceOp>,
    },
    DisplacesLivePartition {
        partition_number: Option<u32>,
        live_starting_offset: u64,
        live_length: u64,
        source_operation: Option<SnapshotSourceOp>,
    },
}

impl fmt::Display for SnapshotRestoreConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatesLivePartition {
                partition_number,
                starting_offset,
                live_length,
                snapshot_length,
                source_operation,
            } => {
                let part_desc = partition_number
                    .map(|n| format!("分区 #{n}"))
                    .unwrap_or_else(|| "分区".to_string());
                let src_hint = match source_operation {
                    Some(SnapshotSourceOp::OnlineShift | SnapshotSourceOp::ReclaimRightToLeft) => {
                        "；该快照来源于平移/空间划拨操作，若曾发生搬移中断请改用 .rslim-shiftjournal 断点续传"
                    }
                    _ => "",
                };
                write!(
                    f,
                    "拒绝覆盖恢复：旧快照将裁切当前健康在线的{part_desc}（偏移 0x{starting_offset:X}，实时有效长度 {live_length}B > 快照长度 {snapshot_length}B）{src_hint}"
                )
            }
            Self::DisplacesLivePartition {
                partition_number,
                live_starting_offset,
                live_length,
                source_operation,
            } => {
                let part_desc = partition_number
                    .map(|n| format!("分区 #{n}"))
                    .unwrap_or_else(|| "分区".to_string());
                let src_hint = match source_operation {
                    Some(SnapshotSourceOp::OnlineShift | SnapshotSourceOp::ReclaimRightToLeft) => {
                        "该快照来源于平移/空间划拨操作，"
                    }
                    Some(SnapshotSourceOp::CreatePartition) => {
                        "该快照来源于新建分区之前，恢复将导致已包含健康文件系统的新建分区被销毁，"
                    }
                    _ => "",
                };
                write!(
                    f,
                    "拒绝覆盖恢复：旧快照会导致当前健康在线的{part_desc}（偏移 0x{live_starting_offset:X}，长度 {live_length}B）起始偏移错位；{src_hint}如平移中途损坏请使用 .rslim-shiftjournal 断点续传，严禁仅凭旧表覆盖已发生数据搬移的磁盘"
                )
            }
        }
    }
}

/// Versioned JSON manifest embedded in every `.rslim-diskbak` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotManifest {
    pub format_version: u32,
    pub created_at_unix_ms: u64,
    pub op_id: String,
    pub target_disk_number: u32,
    pub disk_length_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub partition_style: PartitionStyle,
    pub fingerprint: DiskFingerprint,
    pub is_virtual_disk: bool,
    pub payload_total_bytes: u64,
    #[serde(default)]
    pub partition_offsets: Vec<u64>,
    #[serde(default)]
    pub source_operation: Option<SnapshotSourceOp>,
    #[serde(default)]
    pub partition_geometries: Vec<SnapshotPartitionGeometry>,
    pub segments: Vec<SectorSegmentMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_post_op_partitions: Option<Vec<SnapshotPartitionRange>>,
}

/// One verified raw sector segment paired with its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSegment {
    pub meta: SectorSegmentMeta,
    pub data: Vec<u8>,
}

/// Decoded and verified `.rslim-diskbak` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSnapshot {
    pub manifest: SnapshotManifest,
    pub segments: Vec<SnapshotSegment>,
    /// Hex SHA-256 of the complete binary container (excluding the 32-byte trailer, i.e. the
    /// exact trailer digest verified at decode time).
    pub package_sha256: String,
    /// Hex SHA-256 of the entire file bytes (including trailer) for external file pinning.
    pub file_sha256: String,
}

/// Input parameters for constructing a `.rslim-diskbak` archive in memory.
#[derive(Debug, Clone)]
pub struct SnapshotBuildInput {
    pub created_at_unix_ms: u64,
    pub op_id: String,
    pub target_disk_number: u32,
    pub disk_length_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub partition_style: PartitionStyle,
    pub fingerprint: DiskFingerprint,
    pub is_virtual_disk: bool,
    pub partition_offsets: Vec<u64>,
    pub source_operation: Option<SnapshotSourceOp>,
    pub partition_geometries: Vec<SnapshotPartitionGeometry>,
    pub expected_post_op_partitions: Option<Vec<SnapshotPartitionRange>>,
    pub raw_segments: Vec<(SegmentKind, u64, Vec<u8>)>,
}

/// Errors produced during snapshot encoding, decoding, integrity checking, or hardware matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    TooSmall,
    TooLarge { len: usize, max: usize },
    InvalidMagic,
    UnsupportedVersion(u32),
    PackageHashMismatch,
    ManifestLengthOutOfBounds,
    ManifestJsonInvalid(String),
    VersionMismatch { header: u32, manifest: u32 },
    InvalidSectorSize(u32),
    InvalidDiskLength(u64),
    EmptySegments,
    TooManySegments(usize),
    SegmentOutOfBounds { index: usize, lba: u64 },
    SegmentMisaligned { index: usize },
    InvalidPartitionOffset(u64),
    OverlappingSegments { lba_a: u64, lba_b: u64 },
    PayloadLayoutCorrupt(&'static str),
    SegmentHashMismatch { index: usize, lba: u64 },
    SectorSizeMismatch { snapshot: u32, target: u32 },
    DiskLengthMismatch { snapshot: u64, target: u64 },
    SerialNumberMismatch {
        snapshot: Option<String>,
        target: Option<String>,
    },
    FingerprintMismatch(FingerprintMismatch),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "快照文件被截断或长度不足"),
            Self::TooLarge { len, max } => write!(f, "快照文件过大（{len} > {max}）"),
            Self::InvalidMagic => write!(f, "快照文件魔数无效（非 .rslim-diskbak 格式）"),
            Self::UnsupportedVersion(v) => write!(f, "不支持的快照格式版本：{v}"),
            Self::PackageHashMismatch => {
                write!(f, "快照整包 SHA-256 校验失败（文件已损坏或被外部篡改）")
            }
            Self::ManifestLengthOutOfBounds => write!(f, "快照清单长度越界"),
            Self::ManifestJsonInvalid(e) => write!(f, "快照清单 JSON 解析失败：{e}"),
            Self::VersionMismatch { header, manifest } => {
                write!(f, "快照头版本({header})与清单版本({manifest})不一致")
            }
            Self::InvalidSectorSize(sz) => write!(f, "快照逻辑扇区大小非法：{sz}"),
            Self::InvalidDiskLength(len) => write!(f, "快照磁盘总长度非法：{len}"),
            Self::EmptySegments => write!(f, "快照不包含任何扇区段"),
            Self::TooManySegments(n) => write!(f, "快照扇区段数量超过上限：{n}"),
            Self::SegmentOutOfBounds { index, lba } => {
                write!(f, "快照第 {index} 段（LBA {lba}）超出目标磁盘容量边界")
            }
            Self::SegmentMisaligned { index } => {
                write!(f, "快照第 {index} 段未按逻辑扇区大小对齐")
            }
            Self::InvalidPartitionOffset(off) => {
                write!(f, "快照记录的原始分区偏移非法、未对齐或越界：0x{off:X}")
            }
            Self::OverlappingSegments { lba_a, lba_b } => {
                write!(f, "快照存在重叠扇区段（LBA {lba_a} 与 LBA {lba_b}）")
            }
            Self::PayloadLayoutCorrupt(msg) => write!(f, "快照载荷段偏移异常：{msg}"),
            Self::SegmentHashMismatch { index, lba } => {
                write!(f, "快照第 {index} 段（LBA {lba}）逐段 SHA-256 校验失败")
            }
            Self::SectorSizeMismatch { snapshot, target } => write!(
                f,
                "拒绝跨扇区规格还原：快照逻辑扇区为 {snapshot}B，目标盘为 {target}B"
            ),
            Self::DiskLengthMismatch { snapshot, target } => write!(
                f,
                "拒绝跨容量还原：快照记录磁盘容量 {snapshot}B，目标盘为 {target}B"
            ),
            Self::SerialNumberMismatch { snapshot, target } => write!(
                f,
                "拒绝跨盘还原：快照序列号({snapshot:?})与目标盘序列号({target:?})不匹配"
            ),
            Self::FingerprintMismatch(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Validates optional manifest `expected_post_op_partitions` (count cap, alignment, bounds).
fn validate_expected_post_op_partitions(
    ranges: Option<&[SnapshotPartitionRange]>,
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Result<(), SnapshotError> {
    let Some(list) = ranges else {
        return Ok(());
    };
    if list.len() > MAX_SNAPSHOT_SEGMENTS {
        return Err(SnapshotError::TooManySegments(list.len()));
    }
    let sec = u64::from(logical_sector_size);
    for r in list {
        if r.starting_offset == 0
            || r.partition_length == 0
            || !r.starting_offset.is_multiple_of(sec)
            || !r.partition_length.is_multiple_of(sec)
        {
            return Err(SnapshotError::InvalidPartitionOffset(r.starting_offset));
        }
        let Some(end) = r.starting_offset.checked_add(r.partition_length) else {
            return Err(SnapshotError::InvalidPartitionOffset(r.starting_offset));
        };
        if end > disk_length_bytes {
            return Err(SnapshotError::InvalidPartitionOffset(r.starting_offset));
        }
    }
    Ok(())
}

/// Validates optional manifest `partition_offsets` (count cap, alignment, overflow-safe bounds).
fn validate_partition_offsets(
    offsets: &[u64],
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Result<(), SnapshotError> {
    if offsets.len() > MAX_SNAPSHOT_SEGMENTS {
        return Err(SnapshotError::TooManySegments(offsets.len()));
    }
    let sec = u64::from(logical_sector_size);
    for &off in offsets {
        if !off.is_multiple_of(sec) {
            return Err(SnapshotError::InvalidPartitionOffset(off));
        }
        let Some(end) = off.checked_add(sec) else {
            return Err(SnapshotError::InvalidPartitionOffset(off));
        };
        if end > disk_length_bytes {
            return Err(SnapshotError::InvalidPartitionOffset(off));
        }
    }
    Ok(())
}

/// Validates segment geometry and checks for any overlapping byte ranges on the disk.
fn validate_segment_ranges(
    segments: &[SectorSegmentMeta],
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Result<(), SnapshotError> {
    if segments.is_empty() {
        return Err(SnapshotError::EmptySegments);
    }
    if segments.len() > MAX_SNAPSHOT_SEGMENTS {
        return Err(SnapshotError::TooManySegments(segments.len()));
    }
    let sec = u64::from(logical_sector_size);
    let mut intervals: Vec<(u64, u64, u64)> = Vec::with_capacity(segments.len());

    for (idx, seg) in segments.iter().enumerate() {
        if seg.byte_len == 0 || !seg.byte_len.is_multiple_of(sec) {
            return Err(SnapshotError::SegmentMisaligned { index: idx });
        }
        let Some(expected_off) = seg.lba.checked_mul(sec) else {
            return Err(SnapshotError::SegmentOutOfBounds {
                index: idx,
                lba: seg.lba,
            });
        };
        if seg.byte_offset != expected_off {
            return Err(SnapshotError::SegmentMisaligned { index: idx });
        }
        let Some(end_off) = seg.byte_offset.checked_add(seg.byte_len) else {
            return Err(SnapshotError::SegmentOutOfBounds {
                index: idx,
                lba: seg.lba,
            });
        };
        if end_off > disk_length_bytes {
            return Err(SnapshotError::SegmentOutOfBounds {
                index: idx,
                lba: seg.lba,
            });
        }
        intervals.push((seg.byte_offset, end_off, seg.lba));
    }

    intervals.sort_by_key(|&(start, _, _)| start);
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(SnapshotError::OverlappingSegments {
                lba_a: pair[0].2,
                lba_b: pair[1].2,
            });
        }
    }
    Ok(())
}

/// Builds a validated `.rslim-diskbak` binary package in memory and returns both the encoded bytes
/// and the verified [`MetadataSnapshot`] representation.
pub fn build_and_encode_snapshot(
    input: SnapshotBuildInput,
) -> Result<(Vec<u8>, MetadataSnapshot), SnapshotError> {
    let logical_sec = sanitize_sector_size(input.logical_sector_size)
        .ok_or(SnapshotError::InvalidSectorSize(input.logical_sector_size))?;
    let physical_sec = sanitize_sector_size(input.physical_sector_size).unwrap_or(logical_sec);
    if input.disk_length_bytes == 0 || !input.disk_length_bytes.is_multiple_of(u64::from(logical_sec))
    {
        return Err(SnapshotError::InvalidDiskLength(input.disk_length_bytes));
    }
    if input.raw_segments.is_empty() {
        return Err(SnapshotError::EmptySegments);
    }
    if input.raw_segments.len() > MAX_SNAPSHOT_SEGMENTS {
        return Err(SnapshotError::TooManySegments(input.raw_segments.len()));
    }

    let mut payload = Vec::new();
    let mut seg_metas = Vec::with_capacity(input.raw_segments.len());
    let mut seg_entries = Vec::with_capacity(input.raw_segments.len());
    let sec_u64 = u64::from(logical_sec);

    for (idx, (kind, lba, data)) in input.raw_segments.into_iter().enumerate() {
        let byte_len = data.len() as u64;
        if byte_len == 0 || !byte_len.is_multiple_of(sec_u64) {
            return Err(SnapshotError::SegmentMisaligned { index: idx });
        }
        let byte_offset = lba.checked_mul(sec_u64).ok_or(SnapshotError::SegmentOutOfBounds {
            index: idx,
            lba,
        })?;
        let payload_offset = payload.len() as u64;
        let seg_hash = sha256_hex(&data);
        payload.extend_from_slice(&data);

        let meta = SectorSegmentMeta {
            kind,
            lba,
            byte_offset,
            byte_len,
            payload_offset,
            sha256: seg_hash,
        };
        seg_metas.push(meta.clone());
        seg_entries.push(SnapshotSegment { meta, data });
    }

    validate_segment_ranges(&seg_metas, logical_sec, input.disk_length_bytes)?;
    let dedup_offsets: Vec<u64> = input
        .partition_offsets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    validate_partition_offsets(&dedup_offsets, logical_sec, input.disk_length_bytes)?;
    validate_expected_post_op_partitions(
        input.expected_post_op_partitions.as_deref(),
        logical_sec,
        input.disk_length_bytes,
    )?;

    let manifest = SnapshotManifest {
        format_version: SNAPSHOT_FORMAT_VERSION,
        created_at_unix_ms: input.created_at_unix_ms,
        op_id: input.op_id,
        target_disk_number: input.target_disk_number,
        disk_length_bytes: input.disk_length_bytes,
        logical_sector_size: logical_sec,
        physical_sector_size: physical_sec,
        partition_style: input.partition_style,
        fingerprint: input.fingerprint,
        is_virtual_disk: input.is_virtual_disk,
        payload_total_bytes: payload.len() as u64,
        partition_offsets: dedup_offsets,
        source_operation: input.source_operation,
        partition_geometries: input.partition_geometries,
        segments: seg_metas,
        expected_post_op_partitions: input.expected_post_op_partitions,
    };

    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| SnapshotError::ManifestJsonInvalid(e.to_string()))?;
    if manifest_bytes.len() > MAX_SNAPSHOT_MANIFEST_BYTES {
        return Err(SnapshotError::ManifestLengthOutOfBounds);
    }

    let total_len = SNAPSHOT_HEADER_LEN
        .checked_add(manifest_bytes.len())
        .and_then(|v| v.checked_add(payload.len()))
        .and_then(|v| v.checked_add(SNAPSHOT_TRAILER_LEN))
        .ok_or(SnapshotError::TooLarge {
            len: usize::MAX,
            max: MAX_SNAPSHOT_TOTAL_BYTES,
        })?;
    if total_len > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(SnapshotError::TooLarge {
            len: total_len,
            max: MAX_SNAPSHOT_TOTAL_BYTES,
        });
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(&payload);

    let pkg_digest = sha256_bytes(&out);
    let package_sha256 = sha256_hex(&out);
    out.extend_from_slice(&pkg_digest);
    let file_sha256 = sha256_hex(&out);

    let snapshot = MetadataSnapshot {
        manifest,
        segments: seg_entries,
        package_sha256,
        file_sha256,
    };
    Ok((out, snapshot))
}

/// Decodes and cryptographically verifies a `.rslim-diskbak` byte buffer strictly in memory.
pub fn decode_and_verify_snapshot(bytes: &[u8]) -> Result<MetadataSnapshot, SnapshotError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN + SNAPSHOT_TRAILER_LEN {
        return Err(SnapshotError::TooSmall);
    }
    if bytes.len() > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(SnapshotError::TooLarge {
            len: bytes.len(),
            max: MAX_SNAPSHOT_TOTAL_BYTES,
        });
    }
    if bytes[0..8] != SNAPSHOT_MAGIC {
        return Err(SnapshotError::InvalidMagic);
    }
    let header_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if header_version != SNAPSHOT_FORMAT_VERSION {
        return Err(SnapshotError::UnsupportedVersion(header_version));
    }

    // Verify whole-package SHA-256 BEFORE parsing JSON or allocating segments.
    let body_end = bytes.len() - SNAPSHOT_TRAILER_LEN;
    let body = &bytes[..body_end];
    let trailer = &bytes[body_end..];
    let computed_pkg = sha256_bytes(body);
    if !constant_time_eq(&computed_pkg, trailer) {
        return Err(SnapshotError::PackageHashMismatch);
    }

    let manifest_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if manifest_len == 0 || manifest_len > MAX_SNAPSHOT_MANIFEST_BYTES {
        return Err(SnapshotError::ManifestLengthOutOfBounds);
    }
    let Some(manifest_end) = SNAPSHOT_HEADER_LEN.checked_add(manifest_len) else {
        return Err(SnapshotError::ManifestLengthOutOfBounds);
    };
    if manifest_end > body_end {
        return Err(SnapshotError::ManifestLengthOutOfBounds);
    }

    let manifest: SnapshotManifest = serde_json::from_slice(&bytes[SNAPSHOT_HEADER_LEN..manifest_end])
        .map_err(|e| SnapshotError::ManifestJsonInvalid(e.to_string()))?;
    if manifest.format_version != header_version {
        return Err(SnapshotError::VersionMismatch {
            header: header_version,
            manifest: manifest.format_version,
        });
    }

    let logical_sec = sanitize_sector_size(manifest.logical_sector_size)
        .ok_or(SnapshotError::InvalidSectorSize(manifest.logical_sector_size))?;
    if manifest.disk_length_bytes == 0
        || !manifest
            .disk_length_bytes
            .is_multiple_of(u64::from(logical_sec))
    {
        return Err(SnapshotError::InvalidDiskLength(manifest.disk_length_bytes));
    }

    validate_segment_ranges(&manifest.segments, logical_sec, manifest.disk_length_bytes)?;
    validate_partition_offsets(&manifest.partition_offsets, logical_sec, manifest.disk_length_bytes)?;
    validate_expected_post_op_partitions(
        manifest.expected_post_op_partitions.as_deref(),
        logical_sec,
        manifest.disk_length_bytes,
    )?;

    let payload = &bytes[manifest_end..body_end];
    if manifest.payload_total_bytes != payload.len() as u64 {
        return Err(SnapshotError::PayloadLayoutCorrupt(
            "清单 payload_total_bytes 与实际载荷长度不符",
        ));
    }

    let mut expected_cursor: u64 = 0;
    let mut segments = Vec::with_capacity(manifest.segments.len());

    for (idx, meta) in manifest.segments.iter().enumerate() {
        if !is_valid_sha256_hex(&meta.sha256) {
            return Err(SnapshotError::SegmentHashMismatch {
                index: idx,
                lba: meta.lba,
            });
        }
        if meta.payload_offset != expected_cursor {
            return Err(SnapshotError::PayloadLayoutCorrupt(
                "扇区段 payload_offset 不连续或存在重叠",
            ));
        }
        let Some(end_u64) = meta.payload_offset.checked_add(meta.byte_len) else {
            return Err(SnapshotError::PayloadLayoutCorrupt("扇区段长度溢出"));
        };
        let Ok(start_usize) = usize::try_from(meta.payload_offset) else {
            return Err(SnapshotError::PayloadLayoutCorrupt("偏移超出 usize"));
        };
        let Ok(end_usize) = usize::try_from(end_u64) else {
            return Err(SnapshotError::PayloadLayoutCorrupt("结束偏移超出 usize"));
        };
        if end_usize > payload.len() {
            return Err(SnapshotError::PayloadLayoutCorrupt("扇区段越出载荷边界"));
        }

        let seg_slice = &payload[start_usize..end_usize];
        let actual_hash = sha256_hex(seg_slice);
        if !constant_time_eq(actual_hash.as_bytes(), meta.sha256.as_bytes()) {
            return Err(SnapshotError::SegmentHashMismatch {
                index: idx,
                lba: meta.lba,
            });
        }

        segments.push(SnapshotSegment {
            meta: meta.clone(),
            data: seg_slice.to_vec(),
        });
        expected_cursor = end_u64;
    }

    if expected_cursor != payload.len() as u64 {
        return Err(SnapshotError::PayloadLayoutCorrupt(
            "载荷尾部存在未声明的多余字节",
        ));
    }

    Ok(MetadataSnapshot {
        manifest,
        segments,
        package_sha256: sha256_hex(body),
        file_sha256: sha256_hex(bytes),
    })
}

/// Checks whether a verified snapshot is hardware-compatible with a target disk before restore
/// (blocks 512e<->4Kn sector mismatch, disk capacity mismatch, and cross-serial disk swaps).
pub fn verify_snapshot_hardware_compat(
    snapshot: &MetadataSnapshot,
    target_logical_sector_size: u32,
    target_disk_length_bytes: u64,
    target_serial_number: Option<&str>,
) -> Result<(), SnapshotError> {
    if snapshot.manifest.logical_sector_size != target_logical_sector_size {
        return Err(SnapshotError::SectorSizeMismatch {
            snapshot: snapshot.manifest.logical_sector_size,
            target: target_logical_sector_size,
        });
    }
    if snapshot.manifest.disk_length_bytes != target_disk_length_bytes {
        return Err(SnapshotError::DiskLengthMismatch {
            snapshot: snapshot.manifest.disk_length_bytes,
            target: target_disk_length_bytes,
        });
    }
    if snapshot.manifest.fingerprint.serial_number.as_deref() != target_serial_number {
        return Err(SnapshotError::SerialNumberMismatch {
            snapshot: snapshot.manifest.fingerprint.serial_number.clone(),
            target: target_serial_number.map(ToString::to_string),
        });
    }
    Ok(())
}

/// Verifies that the snapshot's embedded 5-tuple fingerprint matches `expected` identically.
pub fn verify_snapshot_fingerprint_exact(
    snapshot: &MetadataSnapshot,
    expected: &DiskFingerprint,
) -> Result<(), SnapshotError> {
    snapshot
        .manifest
        .fingerprint
        .verify_against(expected)
        .map_err(SnapshotError::FingerprintMismatch)
}

/// Extracts `(starting_offset, partition_length)` byte spans directly from a verified snapshot's
/// raw MBR / EBR / GPT sector payloads (falling back to manifest `partition_geometries` only when
/// raw payloads yield no entries).
pub fn extract_snapshot_partition_spans(snapshot: &MetadataSnapshot) -> Vec<(u64, u64)> {
    let sec_u64 = u64::from(snapshot.manifest.logical_sector_size);
    if sec_u64 == 0 {
        return Vec::new();
    }
    let mut spans: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut entry_size: usize = 128;

    for seg in &snapshot.segments {
        if seg.meta.kind == SegmentKind::GptPrimaryHeader
            && seg.meta.lba == 1
            && seg.data.len() >= 88
        {
            let es = u32::from_le_bytes([
                seg.data[84],
                seg.data[85],
                seg.data[86],
                seg.data[87],
            ]) as usize;
            if es >= 128 {
                entry_size = es;
            }
        }
    }

    for seg in &snapshot.segments {
        match seg.meta.kind {
            SegmentKind::MbrLba0
                if seg.meta.lba == 0
                    && seg.data.len() >= 512
                    && seg.data[510..512] == [0x55, 0xAA] =>
            {
                for slot in 0..4usize {
                    let base = 446 + slot * 16;
                    let pty = seg.data[base + 4];
                    if pty == 0 || matches!(pty, 0x05 | 0x0F | 0x85 | 0xEE) {
                        continue;
                    }
                    let first_lba = u32::from_le_bytes([
                        seg.data[base + 8],
                        seg.data[base + 9],
                        seg.data[base + 10],
                        seg.data[base + 11],
                    ]) as u64;
                    let num_sec = u32::from_le_bytes([
                        seg.data[base + 12],
                        seg.data[base + 13],
                        seg.data[base + 14],
                        seg.data[base + 15],
                    ]) as u64;
                    if first_lba > 0 && num_sec > 0 {
                        if let (Some(off), Some(len)) =
                            (first_lba.checked_mul(sec_u64), num_sec.checked_mul(sec_u64))
                        {
                            spans.insert((off, len));
                        }
                    }
                }
            }
            SegmentKind::MbrEbrSector
                if seg.data.len() >= 512 && seg.data[510..512] == [0x55, 0xAA] =>
            {
                let l_type = seg.data[446 + 4];
                if l_type != 0 && !matches!(l_type, 0x05 | 0x0F | 0x85) {
                    let l_rel = u32::from_le_bytes([
                        seg.data[446 + 8],
                        seg.data[446 + 9],
                        seg.data[446 + 10],
                        seg.data[446 + 11],
                    ]) as u64;
                    let l_len = u32::from_le_bytes([
                        seg.data[446 + 12],
                        seg.data[446 + 13],
                        seg.data[446 + 14],
                        seg.data[446 + 15],
                    ]) as u64;
                    if l_len > 0 {
                        if let (Some(off), Some(len)) = (
                            seg.meta.lba.checked_add(l_rel).and_then(|l| l.checked_mul(sec_u64)),
                            l_len.checked_mul(sec_u64),
                        ) {
                            spans.insert((off, len));
                        }
                    }
                }
            }
            SegmentKind::GptPrimaryEntries if entry_size >= 128 => {
                for chunk in seg.data.chunks_exact(entry_size) {
                    if chunk[0..16].iter().all(|&b| b == 0) {
                        continue;
                    }
                    let first_lba = u64::from_le_bytes(chunk[32..40].try_into().unwrap());
                    let last_lba = u64::from_le_bytes(chunk[40..48].try_into().unwrap());
                    if first_lba > 0 && last_lba >= first_lba {
                        let count = last_lba.saturating_sub(first_lba).saturating_add(1);
                        if let (Some(off), Some(len)) =
                            (first_lba.checked_mul(sec_u64), count.checked_mul(sec_u64))
                        {
                            spans.insert((off, len));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if spans.is_empty() {
        for g in &snapshot.manifest.partition_geometries {
            if g.starting_offset > 0 && g.partition_length > 0 {
                spans.insert((g.starting_offset, g.partition_length));
            }
        }
    }

    spans.into_iter().collect()
}

/// Blocks restoring a stale `.rslim-diskbak` when the target disk currently carries healthy
/// online partitions/filesystems that would be truncated or displaced by the snapshot table.
///
/// Damaged rescue paths (`RAW`, `Unknown`, pseudo-/Hybrid MBR, or zero healthy online partitions)
/// and pure MBR<->GPT rollbacks preserving exact `(starting_offset, length)` remain allowed.
pub fn check_snapshot_restore_against_live_partitions(
    snapshot: &MetadataSnapshot,
    live_partition_style: PartitionStyle,
    live_is_hybrid_or_corrupt: bool,
    live_online_partitions: &[LiveOnlinePartitionSpan],
) -> Result<(), SnapshotRestoreConflict> {
    if live_is_hybrid_or_corrupt
        || matches!(
            live_partition_style,
            PartitionStyle::Raw | PartitionStyle::Unknown
        )
        || live_online_partitions.is_empty()
    {
        return Ok(());
    }

    let snap_spans = extract_snapshot_partition_spans(snapshot);
    let source_operation = snapshot.manifest.source_operation;

    for live_p in live_online_partitions {
        if live_p.starting_offset == 0 || live_p.effective_length == 0 {
            continue;
        }
        let max_snap_len_at_offset = snap_spans
            .iter()
            .filter(|&&(start, _)| start == live_p.starting_offset)
            .map(|&(_, len)| len)
            .max();
        match max_snap_len_at_offset {
            Some(snap_len) if snap_len < live_p.effective_length => {
                return Err(SnapshotRestoreConflict::TruncatesLivePartition {
                    partition_number: live_p.partition_number,
                    starting_offset: live_p.starting_offset,
                    live_length: live_p.effective_length,
                    snapshot_length: snap_len,
                    source_operation,
                });
            }
            Some(_) => {}
            None => {
                return Err(SnapshotRestoreConflict::DisplacesLivePartition {
                    partition_number: live_p.partition_number,
                    live_starting_offset: live_p.starting_offset,
                    live_length: live_p.effective_length,
                    source_operation,
                });
            }
        }
    }
    Ok(())
}

/// Validates whether a non-system `DeletePartition` `.rslim-diskbak` snapshot can be safely
/// restored in place: the deleted slot's interval must still be unallocated and every surviving
/// partition must retain its exact original geometry.
pub fn check_delete_partition_snapshot_restore_eligibility(
    snapshot: &MetadataSnapshot,
    live_all_partition_spans: &[(u64, u64)],
    live_matches_snapshot_exact: bool,
) -> Result<(), String> {
    let snap_spans: BTreeSet<(u64, u64)> = extract_snapshot_partition_spans(snapshot)
        .into_iter()
        .filter(|&(s, l)| s > 0 && l > 0)
        .collect();
    let live_spans: BTreeSet<(u64, u64)> = live_all_partition_spans
        .iter()
        .copied()
        .filter(|&(s, l)| s > 0 && l > 0)
        .collect();

    for &(ls, ll) in &live_spans {
        if !snap_spans.contains(&(ls, ll)) {
            return Err(format!(
                "拒绝原地恢复 DeletePartition 快照：当前磁盘存在与快照不一致的分区区间（偏移 0x{ls:X}，长度 {ll}B），疑似存活分区几何已变更或空隙已被新分区占用"
            ));
        }
    }

    let missing_spans: Vec<(u64, u64)> = snap_spans
        .difference(&live_spans)
        .copied()
        .collect();
    if !live_matches_snapshot_exact && missing_spans.is_empty() {
        return Err(
            "被删分区区间已被新分区重新占用，禁止原地恢复 DeletePartition 快照".to_string(),
        );
    }

    for &(ls, ll) in &live_spans {
        let l_end = ls.saturating_add(ll);
        for &(ms, ml) in &missing_spans {
            let m_end = ms.saturating_add(ml);
            if ls < m_end && ms < l_end {
                return Err(format!(
                    "拒绝原地恢复 DeletePartition 快照：存活分区（0x{ls:X}+{ll}B）与待恢复槽位区间（0x{ms:X}+{ml}B）发生重叠"
                ));
            }
        }
    }

    Ok(())
}

/// Validates whether a `RebuildPartitionTable` `.rslim-diskbak` snapshot can be safely undone:
/// - System/boot disks are ALWAYS hard-rejected.
/// - `manifest.expected_post_op_partitions` MUST be present and non-empty.
/// - The live disk's `(starting_offset, partition_length)` set MUST match
///   `expected_post_op_partitions` identically (zero post-rebuild resize, shift, delete, or add).
pub fn check_rebuild_snapshot_restore_eligibility(
    manifest: &SnapshotManifest,
    is_system_disk: bool,
    live_partitions: &[(u64, u64)],
) -> Result<(), String> {
    if is_system_disk {
        return Err("系统盘禁止撤销 RebuildPartitionTable 快照恢复".to_string());
    }
    if manifest.source_operation != Some(SnapshotSourceOp::RebuildPartitionTable) {
        return Err("快照来源操作不是 RebuildPartitionTable，无法按重建撤销规则放行".to_string());
    }
    let Some(ref expected) = manifest.expected_post_op_partitions else {
        return Err(
            "拒绝撤销重建快照：清单缺少 expectedPostOpPartitions 字段，无法确认重建后分区未被修改"
                .to_string(),
        );
    };
    if expected.is_empty() {
        return Err(
            "拒绝撤销重建快照：expectedPostOpPartitions 为空，无法安全校验实盘一致性".to_string(),
        );
    }

    let mut expected_set = BTreeSet::new();
    for r in expected {
        if r.starting_offset == 0 || r.partition_length == 0 {
            return Err(
                "拒绝撤销重建快照：expectedPostOpPartitions 包含非法零偏移或零长度区间".to_string(),
            );
        }
        expected_set.insert((r.starting_offset, r.partition_length));
    }

    let live_vec: Vec<(u64, u64)> = live_partitions
        .iter()
        .copied()
        .filter(|&(s, l)| s > 0 && l > 0)
        .collect();
    let live_set: BTreeSet<(u64, u64)> = live_vec.iter().copied().collect();

    if live_vec.len() != live_set.len() || live_set != expected_set {
        return Err(format!(
            "拒绝撤销 RebuildPartitionTable 快照：当前实盘分区集合（{} 个）与重建后预期集合（{} 个）不完全一致，疑似重建后发生过扩容、缩容、平移、新增或删除操作",
            live_vec.len(),
            expected_set.len()
        ));
    }

    Ok(())
}
