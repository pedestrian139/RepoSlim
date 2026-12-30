//! Versioned `.rslim-shiftjournal` double-barrier crash-resume journal container for Stage 3B
//! online locked partition right-shift operations.
//!
//! Binary container layout (matching `.rslim-diskbak` framing conventions):
//! - `[0..8]`: `SHIFT_JOURNAL_MAGIC` (`b"RSLIMJRN"`)
//! - `[8..12]`: `format_version: u32` (little-endian, currently `1`)
//! - `[12..16]`: `json_len: u32` (little-endian, exact UTF-8 JSON payload length)
//! - `[16..16 + json_len]`: UTF-8 JSON [`ShiftJournalRecord`]
//! - `[16 + json_len .. total_len - 32]`: raw 32-byte SHA-256 over `[0..total_len - 32]`

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::plan::{validate_backup_path_syntax, PartitionStyle, MAX_OP_ID_LEN};
use crate::{constant_time_eq, is_valid_sha256_hex, sanitize_sector_size, sha256_bytes, sha256_hex};

pub const SHIFT_JOURNAL_MAGIC: [u8; 8] = *b"RSLIMJRN";
pub const SHIFT_JOURNAL_FORMAT_VERSION: u32 = 1;
pub const SHIFT_JOURNAL_EXTENSION: &str = ".rslim-shiftjournal";
pub const SHIFT_JOURNAL_HEADER_LEN: usize = 16;
pub const SHIFT_JOURNAL_TRAILER_LEN: usize = 32;

/// Hard cap for serialized `.rslim-shiftjournal` files (1 MiB).
pub const MAX_SHIFT_JOURNAL_BYTES: usize = 1024 * 1024;
/// Minimum allowed right-shift distance `D` (1 MiB — prevents tiny-chunk thrashing).
pub const MIN_SHIFT_DISTANCE_BYTES: u64 = 1024 * 1024;
/// Maximum allowed reverse-copy chunk size `B` (16 MiB).
pub const MAX_SHIFT_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

/// State machine phase recorded in a `.rslim-shiftjournal` checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum ShiftJournalPhase {
    /// Reverse chunk copying (`B <= D`) in progress.
    /// Invariant: `remaining_bytes == partition_length - chunks_completed * chunk_size_bytes`
    /// (clamped to 0 when `chunks_completed == total_chunks`).
    #[serde(rename_all = "camelCase")]
    CopyingData {
        remaining_bytes: u64,
        chunks_completed: u64,
        total_chunks: u64,
    },
    /// All data chunks flushed (Barrier 1 + 2 complete); patching NTFS primary & backup VBR.
    PatchingVbr,
    /// Primary/backup VBR flushed; updating partition table `StartingOffset` (and MBR `HiddenSectors`).
    UpdatingPartitionTable,
    /// Partition table updated and properties refreshed; verifying/restoring mount points.
    RestoringMountPoints,
    /// Shift, table update, and mount-point restoration finished cleanly.
    Completed,
}

/// Persisted JSON record inside `.rslim-shiftjournal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftJournalRecord {
    pub format_version: u32,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub op_id: String,
    pub target_disk_number: u32,
    pub serial_number: Option<String>,
    pub disk_length_bytes: u64,
    pub logical_sector_size: u32,
    pub partition_style: PartitionStyle,
    pub partition_number: u32,
    pub old_starting_offset: u64,
    pub new_starting_offset: u64,
    pub partition_length: u64,
    pub shift_distance_bytes: u64,
    pub chunk_size_bytes: u64,
    pub phase: ShiftJournalPhase,
    pub backup_path: String,
    pub snapshot_sha256: String,
    #[serde(default)]
    pub original_volume_guid_path: Option<String>,
    #[serde(default)]
    pub original_drive_letter: Option<String>,
    #[serde(default)]
    pub original_mount_points: Vec<String>,
    #[serde(default)]
    pub was_winre_partition: bool,
    #[serde(default)]
    pub winre_disabled_by_us: bool,
}

/// Decoded and cryptographically verified `.rslim-shiftjournal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedShiftJournal {
    pub record: ShiftJournalRecord,
    /// Lowercase hex SHA-256 of the binary container excluding the 32-byte trailer.
    pub package_sha256: String,
    /// Lowercase hex SHA-256 of the complete file bytes (including trailer) for external pinning.
    pub journal_sha256: String,
}

/// Errors produced during journal encoding, decoding, validation, or hardware matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShiftJournalError {
    TooSmall,
    TooLarge { len: usize, max: usize },
    InvalidMagic,
    UnsupportedVersion(u32),
    HashMismatch,
    PayloadLengthOutOfBounds,
    JsonInvalid(String),
    VersionMismatch { header: u32, record: u32 },
    InvalidField(&'static str),
    ChunkExceedsShiftDistance,
    Misaligned(&'static str),
    InvalidPhaseState(&'static str),
    SectorSizeMismatch { journal: u32, target: u32 },
    DiskLengthMismatch { journal: u64, target: u64 },
    PartitionStyleMismatch {
        journal: PartitionStyle,
        target: PartitionStyle,
    },
    SerialNumberMismatch {
        journal: Option<String>,
        target: Option<String>,
    },
    MissingSerialOnPhysicalDisk,
}

impl fmt::Display for ShiftJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "续传日志文件被截断或长度不足"),
            Self::TooLarge { len, max } => write!(f, "续传日志文件过大（{len} > {max}）"),
            Self::InvalidMagic => write!(f, "续传日志文件魔数无效（非 .rslim-shiftjournal 格式）"),
            Self::UnsupportedVersion(v) => write!(f, "不支持的续传日志格式版本：{v}"),
            Self::HashMismatch => write!(f, "续传日志 SHA-256 校验失败（文件已损坏或被篡改）"),
            Self::PayloadLengthOutOfBounds => write!(f, "续传日志载荷长度越界或不匹配"),
            Self::JsonInvalid(e) => write!(f, "续传日志 JSON 解析失败：{e}"),
            Self::VersionMismatch { header, record } => {
                write!(f, "续传日志头版本({header})与记录版本({record})不一致")
            }
            Self::InvalidField(msg) => write!(f, "续传日志字段非法：{msg}"),
            Self::ChunkExceedsShiftDistance => {
                write!(f, "续传日志 chunk_size_bytes 大于 shift_distance_bytes（违反 B <= D 不变量）")
            }
            Self::Misaligned(msg) => write!(f, "续传日志参数未按逻辑扇区对齐：{msg}"),
            Self::InvalidPhaseState(msg) => write!(f, "续传日志状态机字段不一致：{msg}"),
            Self::SectorSizeMismatch { journal, target } => {
                write!(f, "续传日志逻辑扇区大小({journal})与目标盘({target})不匹配")
            }
            Self::DiskLengthMismatch { journal, target } => {
                write!(f, "续传日志磁盘总容量({journal})与目标盘({target})不匹配")
            }
            Self::PartitionStyleMismatch { journal, target } => {
                write!(f, "续传日志分区表类型({journal:?})与目标盘({target:?})不匹配")
            }
            Self::SerialNumberMismatch { journal, target } => {
                write!(f, "续传日志磁盘序列号({journal:?})与目标盘({target:?})不匹配")
            }
            Self::MissingSerialOnPhysicalDisk => {
                write!(f, "非虚拟物理盘缺少序列号，拒绝执行断点续传以防误写其他磁盘")
            }
        }
    }
}

impl std::error::Error for ShiftJournalError {}

/// Computes the largest sector-aligned copy chunk size `B` satisfying
/// `logical_sector_size <= B <= min(shift_distance_bytes, MAX_SHIFT_CHUNK_BYTES)`.
pub fn compute_shift_chunk_size(
    shift_distance_bytes: u64,
    logical_sector_size: u32,
) -> Option<u64> {
    let sec = u64::from(sanitize_sector_size(logical_sector_size)?);
    if shift_distance_bytes < MIN_SHIFT_DISTANCE_BYTES {
        return None;
    }
    let raw = shift_distance_bytes.min(MAX_SHIFT_CHUNK_BYTES);
    let aligned = (raw / sec) * sec;
    (aligned >= sec && aligned <= shift_distance_bytes).then_some(aligned)
}

/// Validates all structural, alignment, snapshot-pinning, and state-machine invariants of `rec`.
pub fn validate_shift_journal_record(rec: &ShiftJournalRecord) -> Result<(), ShiftJournalError> {
    if rec.format_version != SHIFT_JOURNAL_FORMAT_VERSION {
        return Err(ShiftJournalError::UnsupportedVersion(rec.format_version));
    }
    if rec.op_id.is_empty()
        || rec.op_id.len() > MAX_OP_ID_LEN
        || !rec
            .op_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ShiftJournalError::InvalidField("op_id 非法"));
    }
    let sec = u64::from(
        sanitize_sector_size(rec.logical_sector_size)
            .ok_or(ShiftJournalError::InvalidField("logical_sector_size 非法"))?,
    );
    if rec.disk_length_bytes == 0 {
        return Err(ShiftJournalError::InvalidField("disk_length_bytes 不能为 0"));
    }
    if !rec.disk_length_bytes.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("disk_length_bytes"));
    }
    if !matches!(rec.partition_style, PartitionStyle::Gpt | PartitionStyle::Mbr) {
        return Err(ShiftJournalError::InvalidField(
            "partition_style 仅支持 GPT 或 MBR",
        ));
    }
    if rec.partition_number == 0 {
        return Err(ShiftJournalError::InvalidField("partition_number 不能为 0"));
    }
    if rec.old_starting_offset == 0 {
        return Err(ShiftJournalError::InvalidField("old_starting_offset 不能为 0"));
    }
    if rec.partition_length == 0 {
        return Err(ShiftJournalError::InvalidField("partition_length 不能为 0"));
    }
    if rec.new_starting_offset <= rec.old_starting_offset {
        return Err(ShiftJournalError::InvalidField(
            "new_starting_offset 必须严格大于 old_starting_offset",
        ));
    }
    let expected_shift = rec.new_starting_offset - rec.old_starting_offset;
    if rec.shift_distance_bytes != expected_shift {
        return Err(ShiftJournalError::InvalidField(
            "shift_distance_bytes 与新旧偏移差值不一致",
        ));
    }
    if rec.shift_distance_bytes < MIN_SHIFT_DISTANCE_BYTES {
        return Err(ShiftJournalError::InvalidField(
            "shift_distance_bytes 小于最小右移距离 1 MiB",
        ));
    }
    if !rec.old_starting_offset.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("old_starting_offset"));
    }
    if !rec.new_starting_offset.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("new_starting_offset"));
    }
    if !rec.partition_length.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("partition_length"));
    }
    if !rec.shift_distance_bytes.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("shift_distance_bytes"));
    }
    if rec.chunk_size_bytes < sec {
        return Err(ShiftJournalError::InvalidField(
            "chunk_size_bytes 小于逻辑扇区大小",
        ));
    }
    if rec.chunk_size_bytes > rec.shift_distance_bytes {
        return Err(ShiftJournalError::ChunkExceedsShiftDistance);
    }
    if rec.chunk_size_bytes > MAX_SHIFT_CHUNK_BYTES {
        return Err(ShiftJournalError::InvalidField(
            "chunk_size_bytes 超过最大块上限 16 MiB",
        ));
    }
    if !rec.chunk_size_bytes.is_multiple_of(sec) {
        return Err(ShiftJournalError::Misaligned("chunk_size_bytes"));
    }
    let Some(new_end) = rec.new_starting_offset.checked_add(rec.partition_length) else {
        return Err(ShiftJournalError::InvalidField("new_starting_offset + partition_length 溢出"));
    };
    if new_end > rec.disk_length_bytes {
        return Err(ShiftJournalError::InvalidField("目标区间超出磁盘容量"));
    }
    validate_backup_path_syntax(&rec.backup_path)
        .map_err(|_| ShiftJournalError::InvalidField("backup_path 格式非法"))?;
    if !is_valid_sha256_hex(&rec.snapshot_sha256) {
        return Err(ShiftJournalError::InvalidField(
            "snapshot_sha256 不是合法的 64 位小写 SHA-256",
        ));
    }

    if let ShiftJournalPhase::CopyingData {
        remaining_bytes,
        chunks_completed,
        total_chunks,
    } = rec.phase
    {
        let expected_total = rec.partition_length.div_ceil(rec.chunk_size_bytes);
        if total_chunks != expected_total {
            return Err(ShiftJournalError::InvalidPhaseState(
                "total_chunks 与 partition_length / chunk_size_bytes 不匹配",
            ));
        }
        if remaining_bytes > rec.partition_length {
            return Err(ShiftJournalError::InvalidPhaseState(
                "remaining_bytes 大于 partition_length",
            ));
        }
        if !remaining_bytes.is_multiple_of(sec) {
            return Err(ShiftJournalError::Misaligned("remaining_bytes"));
        }
        if chunks_completed > total_chunks {
            return Err(ShiftJournalError::InvalidPhaseState(
                "chunks_completed 大于 total_chunks",
            ));
        }
        if chunks_completed == total_chunks {
            if remaining_bytes != 0 {
                return Err(ShiftJournalError::InvalidPhaseState(
                    "chunks_completed == total_chunks 时 remaining_bytes 必须为 0",
                ));
            }
        } else {
            let Some(copied) = chunks_completed.checked_mul(rec.chunk_size_bytes) else {
                return Err(ShiftJournalError::InvalidPhaseState("已搬字节计算溢出"));
            };
            if copied >= rec.partition_length {
                return Err(ShiftJournalError::InvalidPhaseState(
                    "未完成状态下已搬字节不应大于等于 partition_length",
                ));
            }
            if remaining_bytes != rec.partition_length - copied {
                return Err(ShiftJournalError::InvalidPhaseState(
                    "remaining_bytes 与 chunks_completed * chunk_size_bytes 逆序不变量不符",
                ));
            }
        }
    }

    Ok(())
}

/// Validates, frames, and signs a [`ShiftJournalRecord`] into binary `.rslim-shiftjournal` bytes.
/// Returns `(encoded_bytes, journal_sha256_hex)`.
pub fn encode_shift_journal(rec: &ShiftJournalRecord) -> Result<(Vec<u8>, String), ShiftJournalError> {
    validate_shift_journal_record(rec)?;
    let json_bytes =
        serde_json::to_vec(rec).map_err(|e| ShiftJournalError::JsonInvalid(e.to_string()))?;
    let total_len = SHIFT_JOURNAL_HEADER_LEN
        .checked_add(json_bytes.len())
        .and_then(|n| n.checked_add(SHIFT_JOURNAL_TRAILER_LEN))
        .ok_or(ShiftJournalError::TooLarge {
            len: usize::MAX,
            max: MAX_SHIFT_JOURNAL_BYTES,
        })?;
    if total_len > MAX_SHIFT_JOURNAL_BYTES {
        return Err(ShiftJournalError::TooLarge {
            len: total_len,
            max: MAX_SHIFT_JOURNAL_BYTES,
        });
    }
    let json_len_u32 = u32::try_from(json_bytes.len()).map_err(|_| ShiftJournalError::TooLarge {
        len: json_bytes.len(),
        max: MAX_SHIFT_JOURNAL_BYTES,
    })?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&SHIFT_JOURNAL_MAGIC);
    out.extend_from_slice(&SHIFT_JOURNAL_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&json_len_u32.to_le_bytes());
    out.extend_from_slice(&json_bytes);
    let pkg_hash = sha256_bytes(&out);
    out.extend_from_slice(&pkg_hash);
    let file_hash = sha256_hex(&out);
    Ok((out, file_hash))
}

/// Decodes and cryptographically verifies a `.rslim-shiftjournal` byte buffer strictly in memory.
pub fn decode_and_verify_shift_journal(bytes: &[u8]) -> Result<VerifiedShiftJournal, ShiftJournalError> {
    if bytes.len() < SHIFT_JOURNAL_HEADER_LEN + SHIFT_JOURNAL_TRAILER_LEN {
        return Err(ShiftJournalError::TooSmall);
    }
    if bytes.len() > MAX_SHIFT_JOURNAL_BYTES {
        return Err(ShiftJournalError::TooLarge {
            len: bytes.len(),
            max: MAX_SHIFT_JOURNAL_BYTES,
        });
    }
    if bytes[0..8] != SHIFT_JOURNAL_MAGIC {
        return Err(ShiftJournalError::InvalidMagic);
    }
    let header_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if header_version != SHIFT_JOURNAL_FORMAT_VERSION {
        return Err(ShiftJournalError::UnsupportedVersion(header_version));
    }

    // Verify whole-package SHA-256 BEFORE JSON parsing or allocation.
    let body_end = bytes.len() - SHIFT_JOURNAL_TRAILER_LEN;
    let body = &bytes[..body_end];
    let trailer = &bytes[body_end..];
    let computed_pkg = sha256_bytes(body);
    if !constant_time_eq(&computed_pkg, trailer) {
        return Err(ShiftJournalError::HashMismatch);
    }

    let json_len_u32 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let json_len = usize::try_from(json_len_u32)
        .map_err(|_| ShiftJournalError::PayloadLengthOutOfBounds)?;
    if json_len == 0
        || SHIFT_JOURNAL_HEADER_LEN
            .checked_add(json_len)
            .is_none_or(|end| end != body_end)
    {
        return Err(ShiftJournalError::PayloadLengthOutOfBounds);
    }

    let record: ShiftJournalRecord =
        serde_json::from_slice(&bytes[SHIFT_JOURNAL_HEADER_LEN..body_end])
            .map_err(|e| ShiftJournalError::JsonInvalid(e.to_string()))?;
    if record.format_version != header_version {
        return Err(ShiftJournalError::VersionMismatch {
            header: header_version,
            record: record.format_version,
        });
    }
    validate_shift_journal_record(&record)?;

    Ok(VerifiedShiftJournal {
        record,
        package_sha256: sha256_hex(body),
        journal_sha256: sha256_hex(bytes),
    })
}

/// Enforces the hardware serial-number requirement for journaled partition shift operations:
/// non-virtual physical disks MUST expose a non-empty hardware serial number so crash-resume
/// can unambiguously bind the `.rslim-shiftjournal` to the exact physical disk.
/// Virtual disks (`is_virtual_disk == true`, e.g. VHD/VHDX) are exempted.
pub fn validate_shift_disk_serial_requirement(
    serial_number: Option<&str>,
    is_virtual_disk: bool,
) -> Result<(), ShiftJournalError> {
    let has_serial = serial_number.is_some_and(|s| !s.trim().is_empty());
    if !is_virtual_disk && !has_serial {
        return Err(ShiftJournalError::MissingSerialOnPhysicalDisk);
    }
    Ok(())
}

/// Verifies that a verified journal's disk hardware invariants match the live target disk.
/// On non-virtual physical disks, a missing serial number is hard-rejected to prevent cross-disk resume.
pub fn verify_journal_hardware_compat(
    journal: &VerifiedShiftJournal,
    target_logical_sector_size: u32,
    target_disk_length_bytes: u64,
    target_serial_number: Option<&str>,
    target_style: PartitionStyle,
    is_virtual_disk: bool,
) -> Result<(), ShiftJournalError> {
    let rec = &journal.record;
    validate_shift_disk_serial_requirement(target_serial_number, is_virtual_disk)?;
    if rec.logical_sector_size != target_logical_sector_size {
        return Err(ShiftJournalError::SectorSizeMismatch {
            journal: rec.logical_sector_size,
            target: target_logical_sector_size,
        });
    }
    if rec.disk_length_bytes != target_disk_length_bytes {
        return Err(ShiftJournalError::DiskLengthMismatch {
            journal: rec.disk_length_bytes,
            target: target_disk_length_bytes,
        });
    }
    if rec.partition_style != target_style {
        return Err(ShiftJournalError::PartitionStyleMismatch {
            journal: rec.partition_style,
            target: target_style,
        });
    }
    if rec.serial_number.as_deref() != target_serial_number {
        return Err(ShiftJournalError::SerialNumberMismatch {
            journal: rec.serial_number.clone(),
            target: target_serial_number.map(ToString::to_string),
        });
    }
    Ok(())
}
