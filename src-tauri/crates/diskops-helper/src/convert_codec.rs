//! Pure Rust, zero-OS-dependency UEFI GPT / MBR binary synthesizer and independent self-verifier.
//!
//! Security & correctness invariants:
//! - Reuses `diskops_proto::crc32_ieee` (IEEE 802.3 CRC-32).
//! - Uses Windows / UEFI Mixed-Endian GUID encoding (first 3 groups LE, last 2 groups BE).
//! - Strict Fail-Closed partition type whitelists for both MBR -> GPT and GPT -> MBR.
//! - Exact geometry gap checks supporting both 512e (512B logical) and 4Kn (4096B logical).
//! - Independent in-memory GPT self-verification before returning any write plan.
//! - Hard zero-overlap assertion proving GPT wipe ranges never intersect any data partition.

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::{crc32_ieee, sanitize_sector_size, sha256_hex};

use crate::block_device::BlockDevice;
use crate::guards::boot_sector_has_any_bitlocker_signature;
use crate::snapshot_ops::MAX_EBR_CHAIN_DEPTH;

/// Fixed GPT entry array layout emitted by MBR -> GPT synthesis (UEFI minimum 128 x 128 = 16 KiB).
pub const GPT_STANDARD_NUM_ENTRIES: usize = 128;
pub const GPT_STANDARD_ENTRY_SIZE: usize = 128;
pub const GPT_STANDARD_ARRAY_BYTES: usize = GPT_STANDARD_NUM_ENTRIES * GPT_STANDARD_ENTRY_SIZE;
pub const GPT_HEADER_SIZE_BYTES: usize = 92;
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
/// Maximum allowed GPT entry array span per side when reading existing GPT tables (4 MiB).
const MAX_READ_GPT_ARRAY_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum logical sector count representable by MBR 32-bit LBA fields (2 TiB - 512B).
pub const MBR_MAX_U32_LBA: u64 = u32::MAX as u64;

/// Microsoft Basic Data `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7` (Mixed-Endian).
pub const GPT_TYPE_BASIC_DATA: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
    0xC7,
];
/// Linux Filesystem Data `0FC63DAF-8483-4772-8E79-3D69D8477DE4` (Mixed-Endian).
pub const GPT_TYPE_LINUX_DATA: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
    0xE4,
];
/// EFI System Partition `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (Mixed-Endian).
pub const GPT_TYPE_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
    0x3B,
];
/// Microsoft Reserved Partition `E3C9E316-0B5C-4DB8-817D-F92DF00215AE` (Mixed-Endian).
pub const GPT_TYPE_MSR: [u8; 16] = [
    0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15,
    0xAE,
];
/// Windows Recovery Environment `DE94BBA4-06D1-4D40-A16A-BFD50179D6AC` (Mixed-Endian).
pub const GPT_TYPE_WINRE: [u8; 16] = [
    0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6,
    0xAC,
];
/// LDM Metadata `5808C8AA-7E8F-42E0-85D2-E1E90434CFB3` (Mixed-Endian).
pub const GPT_TYPE_LDM_META: [u8; 16] = [
    0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF,
    0xB3,
];
/// LDM Data `AF9B60A0-1431-4F62-BC68-3311714A69AD` (Mixed-Endian).
pub const GPT_TYPE_LDM_DATA: [u8; 16] = [
    0xA0, 0x60, 0x9B, 0xAF, 0x31, 0x14, 0x62, 0x4F, 0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69,
    0xAD,
];
/// Windows Storage Spaces `E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D` (Mixed-Endian).
pub const GPT_TYPE_STORAGE_SPACES: [u8; 16] = [
    0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC,
    0x2D,
];

/// Formats a 16-byte Windows/UEFI Mixed-Endian GUID as lowercase RFC 4122 text.
pub fn format_mixed_endian_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Converts 16 random bytes into a compliant RFC 4122 v4 GUID stored in UEFI Mixed-Endian order.
pub fn guid_v4_from_random_bytes(mut raw: [u8; 16]) -> [u8; 16] {
    // High byte of LE Data3 is raw[7] -> version 0b0100xxxx.
    raw[7] = (raw[7] & 0x0F) | 0x40;
    // First byte of BE Data4 is raw[8] -> variant 0b10xxxxxx.
    raw[8] = (raw[8] & 0x3F) | 0x80;
    if raw[0..7].iter().all(|&b| b == 0) && raw[9..16].iter().all(|&b| b == 0) {
        raw[0] = 0x01;
    }
    raw
}

/// Encodes an LBA into standard 255-head x 63-sector MBR CHS triplet, clamping >= 1024 cylinders
/// to `[0xFE, 0xFF, 0xFF]` (standard Windows/fdisk ceiling).
pub fn lba_to_mbr_chs(lba: u64) -> [u8; 3] {
    const HEADS: u64 = 255;
    const SECTORS_PER_TRACK: u64 = 63;
    const MAX_CHS_LBA: u64 = 1024 * HEADS * SECTORS_PER_TRACK;
    if lba >= MAX_CHS_LBA {
        return [0xFE, 0xFF, 0xFF];
    }
    let cyl = lba / (HEADS * SECTORS_PER_TRACK);
    let rem = lba % (HEADS * SECTORS_PER_TRACK);
    let head = rem / SECTORS_PER_TRACK;
    let sector = (rem % SECTORS_PER_TRACK) + 1;
    let c_low = (cyl & 0xFF) as u8;
    let c_high = ((cyl >> 8) & 0x03) as u8;
    let s_byte = ((sector & 0x3F) as u8) | (c_high << 6);
    [head as u8, s_byte, c_low]
}

/// Structured codec failure with stable machine-readable error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvertCodecError {
    SystemOrBootDiskBlocked(String),
    LdmDynamicDiskBlocked(String),
    StorageSpacesBlocked(String),
    UnsupportedPartitionType(String),
    InsufficientHeadGap {
        part_start_lba: u64,
        required_first_usable_lba: u64,
        logical_sector_size: u32,
    },
    InsufficientTailGap {
        part_end_lba_inclusive: u64,
        last_usable_lba: u64,
        required_tail_sectors: u64,
        actual_tail_sectors: u64,
        logical_sector_size: u32,
    },
    Mbr4knUnsupported {
        logical_sector_size: u32,
    },
    GptTooManyPartitions {
        count: usize,
    },
    GptExceedsMbr2TbLimit(String),
    CorruptPartitionTable(String),
    WipeRangeOverlapsData(String),
    GptSelfVerifyFailed(String),
    BitLockerActiveBlocked(String),
    IoReadFailed(String),
}

impl ConvertCodecError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::SystemOrBootDiskBlocked(_) => "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
            Self::LdmDynamicDiskBlocked(_) => "LDM_DYNAMIC_DISK_BLOCKED",
            Self::StorageSpacesBlocked(_) => "STORAGE_SPACES_BLOCKED",
            Self::UnsupportedPartitionType(_) => "UNSUPPORTED_PARTITION_TYPE_FOR_CONVERT",
            Self::InsufficientHeadGap { .. } => "MBR_TO_GPT_INSUFFICIENT_HEAD_GAP",
            Self::InsufficientTailGap { .. } => "MBR_TO_GPT_INSUFFICIENT_TAIL_GAP",
            Self::Mbr4knUnsupported { .. } => "MBR_4KN_UNSUPPORTED",
            Self::GptTooManyPartitions { .. } => "GPT_TOO_MANY_PARTITIONS_FOR_MBR",
            Self::GptExceedsMbr2TbLimit(_) => "GPT_EXCEEDS_MBR_2TB_LIMIT",
            Self::CorruptPartitionTable(_) => "CORRUPT_PARTITION_TABLE",
            Self::WipeRangeOverlapsData(_) => "WIPE_RANGE_OVERLAPS_DATA",
            Self::GptSelfVerifyFailed(_) => "GPT_SELF_VERIFY_FAILED",
            Self::BitLockerActiveBlocked(_) => "BITLOCKER_ACTIVE_BLOCKED",
            Self::IoReadFailed(_) => "IO_READ_FAILED",
        }
    }
}

impl fmt::Display for ConvertCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SystemOrBootDiskBlocked(m)
            | Self::LdmDynamicDiskBlocked(m)
            | Self::StorageSpacesBlocked(m)
            | Self::UnsupportedPartitionType(m)
            | Self::GptExceedsMbr2TbLimit(m)
            | Self::CorruptPartitionTable(m)
            | Self::WipeRangeOverlapsData(m)
            | Self::GptSelfVerifyFailed(m)
            | Self::BitLockerActiveBlocked(m)
            | Self::IoReadFailed(m) => f.write_str(m),
            Self::InsufficientHeadGap {
                part_start_lba,
                required_first_usable_lba,
                logical_sector_size,
            } => write!(
                f,
                "MBR 转 GPT 盘首间隙不足：首个分区起始于 LBA {part_start_lba}，但在 {logical_sector_size}B 扇区规格下至少需要从 LBA {required_first_usable_lba} 开始（盘首至少预留 {required_first_usable_lba} 扇区）"
            ),
            Self::InsufficientTailGap {
                part_end_lba_inclusive,
                last_usable_lba,
                required_tail_sectors,
                actual_tail_sectors,
                logical_sector_size,
            } => write!(
                f,
                "MBR 转 GPT 盘尾间隙不足：末分区结束于 LBA {part_end_lba_inclusive}（超出 LastUsableLBA={last_usable_lba}），{logical_sector_size}B 扇区规格下盘尾至少需要 {required_tail_sectors} 扇区，实际仅剩 {actual_tail_sectors} 扇区"
            ),
            Self::Mbr4knUnsupported {
                logical_sector_size,
            } => write!(
                f,
                "拒绝将 {logical_sector_size}B 逻辑扇区（4Kn）GPT 磁盘转为 MBR：Windows 存储栈不支持 4Kn MBR 分区表"
            ),
            Self::GptTooManyPartitions { count } => write!(
                f,
                "GPT 分区数为 {count}，超过 MBR 主分区硬上限 4（严禁自动构造脆弱 EBR 扩展链）"
            ),
        }
    }
}

impl std::error::Error for ConvertCodecError {}

/// Single ordered disk write/wipe operation emitted by the pure codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorWriteStep {
    pub label: &'static str,
    pub byte_offset: u64,
    pub data: Vec<u8>,
    pub sha256: String,
    pub flush_after: bool,
}

impl SectorWriteStep {
    pub fn new(label: &'static str, byte_offset: u64, data: Vec<u8>, flush_after: bool) -> Self {
        let sha256 = sha256_hex(&data);
        Self {
            label,
            byte_offset,
            data,
            sha256,
            flush_after,
        }
    }
}

/// Parsed MBR primary or flattened logical partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMbrPartition {
    pub mbr_type: u8,
    pub boot_indicator: u8,
    pub start_lba: u64,
    pub sector_count: u64,
    pub is_logical: bool,
}

impl ParsedMbrPartition {
    pub fn end_lba_inclusive(&self) -> Result<u64, ConvertCodecError> {
        if self.sector_count == 0 {
            return Err(ConvertCodecError::CorruptPartitionTable(
                "MBR 分区扇区数为 0".to_string(),
            ));
        }
        self.start_lba
            .checked_add(self.sector_count - 1)
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("MBR 分区结束 LBA 溢出".to_string()))
    }
}

/// Parsed GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGptPartition {
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub start_lba: u64,
    pub end_lba_inclusive: u64,
    pub attributes: u64,
    pub name_utf16le: [u8; 72],
}

impl ParsedGptPartition {
    pub fn sector_count(&self) -> Result<u64, ConvertCodecError> {
        if self.end_lba_inclusive < self.start_lba {
            return Err(ConvertCodecError::CorruptPartitionTable(
                "GPT 分区结束 LBA 小于起始 LBA".to_string(),
            ));
        }
        self.end_lba_inclusive
            .checked_sub(self.start_lba)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("GPT 分区长度溢出".to_string()))
    }
}

/// Verified GPT image plan synthesized from an MBR(+EBR) disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptConversionImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub new_disk_id: String,
    pub converted_partition_count: u32,
    pub flattened_logical_count: u32,
    /// Expected `(starting_offset_bytes, partition_length_bytes)` for post-write kernel check.
    pub expected_partitions: Vec<(u64, u64)>,
    /// Crash-safe ordered writes: Backup Array -> Backup Header [flush] -> Primary Array ->
    /// Primary Header [flush] -> Protective MBR (LBA 0) [flush].
    pub write_steps: Vec<SectorWriteStep>,
}

/// Verified MBR image plan synthesized from a GPT disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbrConversionImage {
    pub logical_sector_size: u32,
    pub total_lbas: u64,
    pub new_disk_id: String,
    pub converted_partition_count: u32,
    /// Expected `(starting_offset_bytes, partition_length_bytes)` for post-write kernel check.
    pub expected_partitions: Vec<(u64, u64)>,
    /// Ordered write/wipe plan: Wipe Backup GPT -> Wipe Primary GPT [flush] -> New MBR [flush].
    pub write_steps: Vec<SectorWriteStep>,
}

/// Computes GPT usable LBA bounds for a given disk length and logical sector size.
pub fn compute_gpt_bounds(
    total_lbas: u64,
    logical_sector_size: u32,
) -> Result<(u64, u64, u64), ConvertCodecError> {
    let sec = sanitize_sector_size(logical_sector_size).ok_or_else(|| {
        ConvertCodecError::CorruptPartitionTable(format!("不支持的逻辑扇区大小：{logical_sector_size}"))
    })?;
    let array_sectors = (GPT_STANDARD_ARRAY_BYTES as u64) / u64::from(sec);
    let min_lbas = 2u64
        .saturating_add(array_sectors)
        .saturating_mul(2)
        .saturating_add(1);
    if total_lbas < min_lbas {
        return Err(ConvertCodecError::CorruptPartitionTable(format!(
            "磁盘总扇区数({total_lbas})过小，无法容纳主备 GPT 头与分区数组（至少需 {min_lbas} 扇区）"
        )));
    }
    let first_usable_lba = 2 + array_sectors;
    let last_usable_lba = total_lbas - 2 - array_sectors;
    Ok((array_sectors, first_usable_lba, last_usable_lba))
}

fn map_mbr_type_to_gpt_guid(mbr_type: u8) -> Result<[u8; 16], ConvertCodecError> {
    match mbr_type {
        0x06 | 0x07 | 0x0B | 0x0C | 0x0E => Ok(GPT_TYPE_BASIC_DATA),
        0x83 => Ok(GPT_TYPE_LINUX_DATA),
        0x27 => Err(ConvertCodecError::SystemOrBootDiskBlocked(
            "检测到 MBR 恢复分区（0x27），禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe"
                .to_string(),
        )),
        0x42 => Err(ConvertCodecError::LdmDynamicDiskBlocked(
            "检测到 MBR LDM 动态磁盘分区（0x42），禁止互转".to_string(),
        )),
        0xEE | 0xEF => Err(ConvertCodecError::UnsupportedPartitionType(format!(
            "拒绝转换受保护或 EFI 分区类型 MBR 0x{mbr_type:02X}"
        ))),
        other => Err(ConvertCodecError::UnsupportedPartitionType(format!(
            "未知或未列入白名单的 MBR 分区类型 0x{other:02X}（Fail-Closed 拒绝转换）"
        ))),
    }
}

pub(crate) fn encode_utf16le_name(name: &str) -> [u8; 72] {
    let mut out = [0u8; 72];
    for (idx, code_unit) in name.encode_utf16().take(36).enumerate() {
        out[idx * 2..idx * 2 + 2].copy_from_slice(&code_unit.to_le_bytes());
    }
    out
}

/// Reads and parses LBA 0 MBR + full EBR extended partition chain from `device`.
///
/// Extended container slots (`0x05`/`0x0F`) themselves are skipped while all logical partitions
/// are flattened with exact absolute LBAs (`cur_ebr_lba + slot0_rel`).
pub fn read_mbr_and_ebr_chain<D: BlockDevice>(
    device: &mut D,
) -> Result<Vec<ParsedMbrPartition>, ConvertCodecError> {
    let sec = sanitize_sector_size(device.logical_sector_size()).ok_or_else(|| {
        ConvertCodecError::CorruptPartitionTable(format!(
            "非法逻辑扇区大小：{}",
            device.logical_sector_size()
        ))
    })?;
    let sec_u64 = u64::from(sec);
    let total_lbas = device.disk_length_bytes() / sec_u64;
    if total_lbas < 2 {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "磁盘总扇区数不足 2".to_string(),
        ));
    }

    let mut lba0 = vec![0u8; sec as usize];
    device
        .read_exact_at(0, &mut lba0)
        .map_err(ConvertCodecError::IoReadFailed)?;
    if lba0.len() < 512 || lba0[510..512] != [0x55, 0xAA] {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "LBA 0 缺少合法 MBR 签名 0x55AA".to_string(),
        ));
    }

    let mut partitions = Vec::new();
    let mut extended_container: Option<(u64, u64)> = None;

    for slot in 0..4usize {
        let base = 446 + slot * 16;
        let boot_ind = lba0[base];
        let pty = lba0[base + 4];
        let start_lba = u32::from_le_bytes(lba0[base + 8..base + 12].try_into().unwrap()) as u64;
        let sector_count =
            u32::from_le_bytes(lba0[base + 12..base + 16].try_into().unwrap()) as u64;

        if pty == 0x00 && sector_count == 0 {
            continue;
        }
        if pty == 0x00 || sector_count == 0 || start_lba == 0 {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "MBR 主槽位 #{slot} 存在非法半空记录（type=0x{pty:02X}, start={start_lba}, len={sector_count}）"
            )));
        }
        if boot_ind == 0x80 {
            return Err(ConvertCodecError::SystemOrBootDiskBlocked(
                "检测到活动引导分区（BootIndicator=0x80），禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe"
                    .to_string(),
            ));
        }
        if boot_ind != 0x00 {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "MBR 主槽位 #{slot} 存在非法 BootIndicator 0x{boot_ind:02X}"
            )));
        }
        let end_incl = start_lba
            .checked_add(sector_count - 1)
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("MBR 分区结束 LBA 溢出".to_string()))?;
        if end_incl >= total_lbas {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "MBR 主槽位 #{slot} 越界（end={end_incl} >= total_lbas={total_lbas}）"
            )));
        }

        if matches!(pty, 0x05 | 0x0F) {
            if extended_container.is_some() {
                return Err(ConvertCodecError::CorruptPartitionTable(
                    "检测到多个 MBR 扩展分区容器，拒绝解析".to_string(),
                ));
            }
            extended_container = Some((start_lba, end_incl));
            continue;
        }
        if pty == 0x85 {
            return Err(ConvertCodecError::UnsupportedPartitionType(
                "不支持 Linux 扩展分区容器 0x85".to_string(),
            ));
        }

        partitions.push(ParsedMbrPartition {
            mbr_type: pty,
            boot_indicator: boot_ind,
            start_lba,
            sector_count,
            is_logical: false,
        });
    }

    if let Some((ext_base_lba, ext_end_incl)) = extended_container {
        let mut cur_ebr_lba = ext_base_lba;
        let mut visited = BTreeSet::new();
        let mut depth = 0usize;

        loop {
            if depth >= MAX_EBR_CHAIN_DEPTH {
                return Err(ConvertCodecError::CorruptPartitionTable(format!(
                    "EBR 链表深度超过安全上限（{MAX_EBR_CHAIN_DEPTH}）"
                )));
            }
            if !visited.insert(cur_ebr_lba) {
                return Err(ConvertCodecError::CorruptPartitionTable(format!(
                    "检测到 EBR 链表成环（重复 LBA {cur_ebr_lba}）"
                )));
            }
            if cur_ebr_lba < ext_base_lba || cur_ebr_lba > ext_end_incl || cur_ebr_lba >= total_lbas
            {
                return Err(ConvertCodecError::CorruptPartitionTable(format!(
                    "EBR 扇区 LBA {cur_ebr_lba} 超出扩展分区边界 [{ext_base_lba}, {ext_end_incl}]"
                )));
            }
            depth += 1;

            let byte_off = cur_ebr_lba
                .checked_mul(sec_u64)
                .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("EBR 字节偏移溢出".to_string()))?;
            let mut ebr = vec![0u8; sec as usize];
            device
                .read_exact_at(byte_off, &mut ebr)
                .map_err(ConvertCodecError::IoReadFailed)?;
            if ebr.len() < 512 || ebr[510..512] != [0x55, 0xAA] {
                return Err(ConvertCodecError::CorruptPartitionTable(format!(
                    "EBR 扇区 LBA {cur_ebr_lba} 缺少合法签名 0x55AA"
                )));
            }

            // Slots 2 and 3 must be empty in standard EBR records.
            for extra in 2..4usize {
                let eb = 446 + extra * 16;
                if ebr[eb + 4] != 0 || ebr[eb + 12..eb + 16] != [0, 0, 0, 0] {
                    return Err(ConvertCodecError::CorruptPartitionTable(format!(
                        "EBR 扇区 LBA {cur_ebr_lba} 异常占用了槽位 #{extra}"
                    )));
                }
            }

            // Slot 0: logical partition (relative to current EBR LBA).
            let l_boot = ebr[446];
            let l_type = ebr[446 + 4];
            let l_rel = u32::from_le_bytes(ebr[446 + 8..446 + 12].try_into().unwrap()) as u64;
            let l_len = u32::from_le_bytes(ebr[446 + 12..446 + 16].try_into().unwrap()) as u64;
            if l_type != 0 || l_len != 0 {
                if l_type == 0 || l_rel == 0 || l_len == 0 {
                    return Err(ConvertCodecError::CorruptPartitionTable(format!(
                        "EBR LBA {cur_ebr_lba} 的逻辑分区槽位非法（type=0x{l_type:02X}, rel={l_rel}, len={l_len}）"
                    )));
                }
                if l_boot == 0x80 {
                    return Err(ConvertCodecError::SystemOrBootDiskBlocked(
                        "检测到逻辑分区含活动引导标志（BootIndicator=0x80），禁止互转"
                            .to_string(),
                    ));
                }
                let abs_start = cur_ebr_lba
                    .checked_add(l_rel)
                    .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("逻辑分区起始 LBA 溢出".to_string()))?;
                let abs_end = abs_start
                    .checked_add(l_len - 1)
                    .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("逻辑分区结束 LBA 溢出".to_string()))?;
                if abs_end > ext_end_incl || abs_end >= total_lbas {
                    return Err(ConvertCodecError::CorruptPartitionTable(format!(
                        "逻辑分区 [{abs_start}, {abs_end}] 超出扩展容器边界 [{ext_base_lba}, {ext_end_incl}]"
                    )));
                }
                partitions.push(ParsedMbrPartition {
                    mbr_type: l_type,
                    boot_indicator: l_boot,
                    start_lba: abs_start,
                    sector_count: l_len,
                    is_logical: true,
                });
            }

            // Slot 1: next EBR pointer (relative to extended container BASE LBA, NOT cur_ebr_lba!).
            let n_type = ebr[462 + 4];
            let n_rel = u32::from_le_bytes(ebr[462 + 8..462 + 12].try_into().unwrap()) as u64;
            let n_len = u32::from_le_bytes(ebr[462 + 12..462 + 16].try_into().unwrap()) as u64;
            if n_type == 0 && n_len == 0 {
                break;
            }
            if !matches!(n_type, 0x05 | 0x0F) || n_rel == 0 {
                return Err(ConvertCodecError::CorruptPartitionTable(format!(
                    "EBR LBA {cur_ebr_lba} 下一级链接槽位非法（type=0x{n_type:02X}, rel={n_rel}）"
                )));
            }
            cur_ebr_lba = ext_base_lba
                .checked_add(n_rel)
                .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("下一级 EBR LBA 溢出".to_string()))?;
        }
    }

    Ok(partitions)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_gpt_header_sector(
    sec: usize,
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
    partition_entry_lba: u64,
    entry_array_crc32: u32,
) -> Vec<u8> {
    let mut hdr = vec![0u8; sec];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
    hdr[12..16].copy_from_slice(&(GPT_HEADER_SIZE_BYTES as u32).to_le_bytes());
    // [16..20] HeaderCRC32 filled after computing over [0..92].
    // [20..24] Reserved = 0.
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&(GPT_STANDARD_NUM_ENTRIES as u32).to_le_bytes());
    hdr[84..88].copy_from_slice(&(GPT_STANDARD_ENTRY_SIZE as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&entry_array_crc32.to_le_bytes());
    let header_crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE_BYTES]);
    hdr[16..20].copy_from_slice(&header_crc.to_le_bytes());
    hdr
}

pub(crate) fn build_protective_mbr_sector(sec: usize, total_lbas: u64) -> Vec<u8> {
    let mut mbr = vec![0u8; sec];
    let protective_len = (total_lbas.saturating_sub(1)).min(MBR_MAX_U32_LBA) as u32;
    let base = 446;
    mbr[base] = 0x00; // BootIndicator = non-bootable
    // UEFI Spec Table 5.4 Protective MBR CHS fields.
    mbr[base + 1..base + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[base + 4] = 0xEE;
    mbr[base + 5..base + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[base + 8..base + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[base + 12..base + 16].copy_from_slice(&protective_len.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn verify_header_crc_and_fields(
    hdr: &[u8],
    expected_my_lba: u64,
    expected_alt_lba: u64,
    expected_entry_lba: u64,
    expected_array_crc: u32,
) -> Result<(u64, u64, [u8; 16]), ConvertCodecError> {
    if hdr.len() < GPT_HEADER_SIZE_BYTES || &hdr[0..8] != b"EFI PART" {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "GPT 头签名不是 \"EFI PART\"".to_string(),
        ));
    }
    let rev = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let hsz = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if rev != GPT_REVISION_1_0 || hsz != GPT_HEADER_SIZE_BYTES {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "GPT 头版本号或长度不符合 UEFI 规范".to_string(),
        ));
    }
    let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let mut tmp = hdr[..hsz].to_vec();
    tmp[16..20].fill(0);
    if crc32_ieee(&tmp) != stored_crc {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "GPT HeaderCRC32 校验失败".to_string(),
        ));
    }
    let my_lba = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let alt_lba = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let first_usable = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let last_usable = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let disk_guid: [u8; 16] = hdr[56..72].try_into().unwrap();
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let arr_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());

    if my_lba != expected_my_lba
        || alt_lba != expected_alt_lba
        || entry_lba != expected_entry_lba
        || num_entries != GPT_STANDARD_NUM_ENTRIES
        || entry_sz != GPT_STANDARD_ENTRY_SIZE
        || arr_crc != expected_array_crc
        || first_usable > last_usable
    {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "GPT 头镜像字段与预期几何不一致".to_string(),
        ));
    }
    Ok((first_usable, last_usable, disk_guid))
}

/// Independent in-memory validator for a synthesized GPT layout before any disk write.
pub fn verify_gpt_image_in_memory(
    protective_mbr: &[u8],
    primary_header: &[u8],
    primary_array: &[u8],
    backup_array: &[u8],
    backup_header: &[u8],
    total_lbas: u64,
    logical_sector_size: u32,
) -> Result<(), ConvertCodecError> {
    if protective_mbr.len() < 512
        || protective_mbr[510..512] != [0x55, 0xAA]
        || protective_mbr[446 + 4] != 0xEE
    {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "Protective MBR 自检失败（缺少 0xEE 或 0x55AA）".to_string(),
        ));
    }
    for slot in 1..4usize {
        let base = 446 + slot * 16;
        if protective_mbr[base + 4] != 0 {
            return Err(ConvertCodecError::GptSelfVerifyFailed(
                "Protective MBR 存在多余非零分区槽（疑似 Hybrid MBR）".to_string(),
            ));
        }
    }
    let pmbr_start = u32::from_le_bytes(protective_mbr[446 + 8..446 + 12].try_into().unwrap());
    let pmbr_len = u32::from_le_bytes(protective_mbr[446 + 12..446 + 16].try_into().unwrap());
    let expected_pmbr_len = (total_lbas.saturating_sub(1)).min(MBR_MAX_U32_LBA) as u32;
    if pmbr_start != 1 || pmbr_len != expected_pmbr_len {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "Protective MBR LBA 起点或长度不正确".to_string(),
        ));
    }

    if primary_array != backup_array || primary_array.len() != GPT_STANDARD_ARRAY_BYTES {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "主备 GPT 分区数组字节不一致或长度异常".to_string(),
        ));
    }
    let (array_sectors, expected_first, expected_last) =
        compute_gpt_bounds(total_lbas, logical_sector_size)?;
    let arr_crc = crc32_ieee(primary_array);
    let backup_hdr_lba = total_lbas - 1;
    let backup_arr_lba = backup_hdr_lba - array_sectors;

    let (p_first, p_last, p_guid) =
        verify_header_crc_and_fields(primary_header, 1, backup_hdr_lba, 2, arr_crc)?;
    let (b_first, b_last, b_guid) =
        verify_header_crc_and_fields(backup_header, backup_hdr_lba, 1, backup_arr_lba, arr_crc)?;
    if p_first != expected_first
        || p_last != expected_last
        || b_first != expected_first
        || b_last != expected_last
        || p_guid != b_guid
    {
        return Err(ConvertCodecError::GptSelfVerifyFailed(
            "主备 GPT 头可用区间或 Disk GUID 不一致".to_string(),
        ));
    }

    let mut ranges = Vec::new();
    let mut seen_guids = BTreeSet::new();
    for entry in primary_array.as_chunks::<GPT_STANDARD_ENTRY_SIZE>().0 {
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let unique: [u8; 16] = entry[16..32].try_into().unwrap();
        if unique.iter().all(|&b| b == 0) || !seen_guids.insert(unique) {
            return Err(ConvertCodecError::GptSelfVerifyFailed(
                "GPT 分区唯一 GUID 为空或重复".to_string(),
            ));
        }
        let start = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let end = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        if start < expected_first || end > expected_last || end < start {
            return Err(ConvertCodecError::GptSelfVerifyFailed(format!(
                "GPT 分区区间 [{start}, {end}] 超出可用边界 [{expected_first}, {expected_last}]"
            )));
        }
        ranges.push((start, end));
    }
    ranges.sort_by_key(|&(s, _)| s);
    for w in ranges.windows(2) {
        if w[0].1 >= w[1].0 {
            return Err(ConvertCodecError::GptSelfVerifyFailed(format!(
                "GPT 分区区间存在重叠：[{}, {}] 与 [{}, {}]",
                w[0].0, w[0].1, w[1].0, w[1].1
            )));
        }
    }
    Ok(())
}

/// Pure synthesizer: converts parsed MBR/EBR partitions into a self-verified UEFI GPT write plan.
///
/// `rng` supplies 16 fresh random bytes per call (CSPRNG in production, deterministic in tests).
pub fn build_gpt_from_mbr<F>(
    raw_partitions: &[ParsedMbrPartition],
    total_lbas: u64,
    logical_sector_size: u32,
    mut rng: F,
) -> Result<GptConversionImage, ConvertCodecError>
where
    F: FnMut() -> Result<[u8; 16], String>,
{
    let sec = sanitize_sector_size(logical_sector_size).ok_or_else(|| {
        ConvertCodecError::CorruptPartitionTable(format!("不支持的逻辑扇区大小：{logical_sector_size}"))
    })?;
    let sec_u64 = u64::from(sec);
    let (array_sectors, first_usable_lba, last_usable_lba) =
        compute_gpt_bounds(total_lbas, logical_sector_size)?;

    if raw_partitions.len() > GPT_STANDARD_NUM_ENTRIES {
        return Err(ConvertCodecError::CorruptPartitionTable(format!(
            "分区总数({})超过 GPT 128 槽上限",
            raw_partitions.len()
        )));
    }

    let mut sorted = raw_partitions.to_vec();
    sorted.sort_by_key(|p| p.start_lba);

    // Validate types, geometry gaps, and non-overlap before allocating or generating entries.
    let required_tail_sectors = 1 + array_sectors;
    for part in &sorted {
        if part.boot_indicator == 0x80 {
            return Err(ConvertCodecError::SystemOrBootDiskBlocked(
                "检测到活动引导分区（BootIndicator=0x80），禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe"
                    .to_string(),
            ));
        }
        let _ = map_mbr_type_to_gpt_guid(part.mbr_type)?;
        let end_incl = part.end_lba_inclusive()?;
        if part.start_lba < first_usable_lba {
            return Err(ConvertCodecError::InsufficientHeadGap {
                part_start_lba: part.start_lba,
                required_first_usable_lba: first_usable_lba,
                logical_sector_size,
            });
        }
        if end_incl > last_usable_lba {
            let actual_tail = total_lbas.saturating_sub(end_incl.saturating_add(1));
            return Err(ConvertCodecError::InsufficientTailGap {
                part_end_lba_inclusive: end_incl,
                last_usable_lba,
                required_tail_sectors,
                actual_tail_sectors: actual_tail,
                logical_sector_size,
            });
        }
    }
    for w in sorted.windows(2) {
        let prev_end = w[0].end_lba_inclusive()?;
        if prev_end >= w[1].start_lba {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "MBR/EBR 分区存在重叠：[{}, {prev_end}] 与 [{}, ...]",
                w[0].start_lba, w[1].start_lba
            )));
        }
    }

    let disk_guid = guid_v4_from_random_bytes(rng().map_err(ConvertCodecError::IoReadFailed)?);
    let mut entry_array = vec![0u8; GPT_STANDARD_ARRAY_BYTES];
    let mut expected_partitions = Vec::with_capacity(sorted.len());
    let mut flattened_logical_count = 0u32;
    let mut used_unique_guids = BTreeSet::new();
    used_unique_guids.insert(disk_guid);

    for (idx, part) in sorted.iter().enumerate() {
        let type_guid = map_mbr_type_to_gpt_guid(part.mbr_type)?;
        let mut unique_guid =
            guid_v4_from_random_bytes(rng().map_err(ConvertCodecError::IoReadFailed)?);
        while !used_unique_guids.insert(unique_guid) {
            unique_guid =
                guid_v4_from_random_bytes(rng().map_err(ConvertCodecError::IoReadFailed)?);
        }
        let end_incl = part.end_lba_inclusive()?;
        let name = if type_guid == GPT_TYPE_LINUX_DATA {
            "Linux filesystem data"
        } else {
            "Basic data partition"
        };
        let off = idx * GPT_STANDARD_ENTRY_SIZE;
        entry_array[off..off + 16].copy_from_slice(&type_guid);
        entry_array[off + 16..off + 32].copy_from_slice(&unique_guid);
        entry_array[off + 32..off + 40].copy_from_slice(&part.start_lba.to_le_bytes());
        entry_array[off + 40..off + 48].copy_from_slice(&end_incl.to_le_bytes());
        // [48..56] Attributes = 0
        entry_array[off + 56..off + 128].copy_from_slice(&encode_utf16le_name(name));

        if part.is_logical {
            flattened_logical_count += 1;
        }
        let byte_off = part
            .start_lba
            .checked_mul(sec_u64)
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("分区字节偏移溢出".to_string()))?;
        let byte_len = part
            .sector_count
            .checked_mul(sec_u64)
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("分区字节长度溢出".to_string()))?;
        expected_partitions.push((byte_off, byte_len));
    }

    let entry_array_crc = crc32_ieee(&entry_array);
    let backup_hdr_lba = total_lbas - 1;
    let backup_arr_lba = backup_hdr_lba - array_sectors;

    let primary_hdr = build_gpt_header_sector(
        sec as usize,
        1,
        backup_hdr_lba,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        2,
        entry_array_crc,
    );
    let backup_hdr = build_gpt_header_sector(
        sec as usize,
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_arr_lba,
        entry_array_crc,
    );
    let protective_mbr = build_protective_mbr_sector(sec as usize, total_lbas);

    // Mandatory independent in-memory verification before returning any write plan.
    verify_gpt_image_in_memory(
        &protective_mbr,
        &primary_hdr,
        &entry_array,
        &entry_array,
        &backup_hdr,
        total_lbas,
        logical_sector_size,
    )?;

    // Crash-safe commit order: Backup -> flush -> Primary -> flush -> Protective MBR (LBA 0) -> flush.
    let write_steps = vec![
        SectorWriteStep::new(
            "gpt_backup_array",
            backup_arr_lba * sec_u64,
            entry_array.clone(),
            false,
        ),
        SectorWriteStep::new("gpt_backup_header", backup_hdr_lba * sec_u64, backup_hdr, true),
        SectorWriteStep::new("gpt_primary_array", 2 * sec_u64, entry_array, false),
        SectorWriteStep::new("gpt_primary_header", sec_u64, primary_hdr, true),
        SectorWriteStep::new("protective_mbr_lba0", 0, protective_mbr, true),
    ];

    Ok(GptConversionImage {
        logical_sector_size,
        total_lbas,
        first_usable_lba,
        last_usable_lba,
        new_disk_id: format_mixed_endian_guid(&disk_guid),
        converted_partition_count: sorted.len() as u32,
        flattened_logical_count,
        expected_partitions,
        write_steps,
    })
}

/// Metadata extracted from an existing GPT disk prior to GPT -> MBR synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGptTable {
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub primary_entry_lba: u64,
    pub primary_array_sectors: u64,
    pub backup_header_lba: u64,
    pub backup_entry_lba: u64,
    pub backup_array_sectors: u64,
    pub partitions: Vec<ParsedGptPartition>,
}

/// Reads and strictly validates primary (and optional backup) GPT structures from `device`.
pub fn read_and_parse_gpt_table<D: BlockDevice>(
    device: &mut D,
) -> Result<ParsedGptTable, ConvertCodecError> {
    let sec = sanitize_sector_size(device.logical_sector_size()).ok_or_else(|| {
        ConvertCodecError::CorruptPartitionTable(format!(
            "非法逻辑扇区大小：{}",
            device.logical_sector_size()
        ))
    })?;
    let sec_u64 = u64::from(sec);
    let total_lbas = device.disk_length_bytes() / sec_u64;
    if total_lbas < 3 {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "磁盘总扇区数不足以容纳 GPT 头".to_string(),
        ));
    }

    let mut pri_hdr = vec![0u8; sec as usize];
    device
        .read_exact_at(sec_u64, &mut pri_hdr)
        .map_err(ConvertCodecError::IoReadFailed)?;
    if pri_hdr.len() < GPT_HEADER_SIZE_BYTES || &pri_hdr[0..8] != b"EFI PART" {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "LBA 1 缺少合法 EFI PART 签名".to_string(),
        ));
    }
    let hsz = u32::from_le_bytes(pri_hdr[12..16].try_into().unwrap()) as usize;
    if !(GPT_HEADER_SIZE_BYTES..=pri_hdr.len()).contains(&hsz) {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "主 GPT 头长度字段非法".to_string(),
        ));
    }
    let stored_crc = u32::from_le_bytes(pri_hdr[16..20].try_into().unwrap());
    let mut crc_tmp = pri_hdr[..hsz].to_vec();
    crc_tmp[16..20].fill(0);
    if crc32_ieee(&crc_tmp) != stored_crc {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "主 GPT HeaderCRC32 校验失败".to_string(),
        ));
    }

    let alt_lba = u64::from_le_bytes(pri_hdr[32..40].try_into().unwrap());
    let first_usable_lba = u64::from_le_bytes(pri_hdr[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(pri_hdr[48..56].try_into().unwrap());
    let entry_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(pri_hdr[80..84].try_into().unwrap()) as u64;
    let entry_size = u32::from_le_bytes(pri_hdr[84..88].try_into().unwrap()) as u64;
    let expected_arr_crc = u32::from_le_bytes(pri_hdr[88..92].try_into().unwrap());

    if num_entries == 0 || entry_size < 128 || entry_lba < 2 || entry_lba >= total_lbas {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "主 GPT 分区数组元数据非法".to_string(),
        ));
    }
    let raw_arr_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("GPT 分区数组大小溢出".to_string()))?;
    if raw_arr_bytes > MAX_READ_GPT_ARRAY_BYTES {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "GPT 分区数组超出读取上限（4 MiB）".to_string(),
        ));
    }
    let pri_arr_sectors = raw_arr_bytes.div_ceil(sec_u64);
    let arr_read_bytes = pri_arr_sectors
        .checked_mul(sec_u64)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("GPT 分区数组对齐溢出".to_string()))?;
    let arr_byte_off = entry_lba
        .checked_mul(sec_u64)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("GPT 分区数组偏移溢出".to_string()))?;
    if arr_byte_off.saturating_add(arr_read_bytes) > device.disk_length_bytes() {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "GPT 分区数组超出磁盘容量".to_string(),
        ));
    }

    let mut arr_buf = vec![0u8; arr_read_bytes as usize];
    device
        .read_exact_at(arr_byte_off, &mut arr_buf)
        .map_err(ConvertCodecError::IoReadFailed)?;
    let actual_arr_crc = crc32_ieee(&arr_buf[..raw_arr_bytes as usize]);
    if actual_arr_crc != expected_arr_crc {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "主 GPT PartitionEntryArrayCRC32 校验失败".to_string(),
        ));
    }

    let mut partitions = Vec::new();
    for i in 0..(num_entries as usize) {
        let base = i * (entry_size as usize);
        let e = &arr_buf[base..base + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_guid: [u8; 16] = e[0..16].try_into().unwrap();
        let unique_guid: [u8; 16] = e[16..32].try_into().unwrap();
        let start_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let end_lba_inclusive = u64::from_le_bytes(e[40..48].try_into().unwrap());
        let attributes = u64::from_le_bytes(e[48..56].try_into().unwrap());
        let name_utf16le: [u8; 72] = e[56..128].try_into().unwrap();
        if start_lba == 0 || end_lba_inclusive < start_lba {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "GPT 分区槽位 #{i} LBA 区间非法（[{start_lba}, {end_lba_inclusive}]）"
            )));
        }
        partitions.push(ParsedGptPartition {
            type_guid,
            unique_guid,
            start_lba,
            end_lba_inclusive,
            attributes,
            name_utf16le,
        });
    }

    // Strictly validate backup GPT header and backup partition entry array CRC/consistency
    // before permitting GPT -> MBR conversion.
    let backup_header_lba = if alt_lba > 1 && alt_lba < total_lbas {
        alt_lba
    } else {
        return Err(ConvertCodecError::CorruptPartitionTable(format!(
            "主 GPT 备份头指针 AlternateLBA 非法（{alt_lba}）"
        )));
    };
    let bh_off = backup_header_lba
        .checked_mul(sec_u64)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("备份 GPT 头偏移溢出".to_string()))?;
    if bh_off.saturating_add(sec_u64) > device.disk_length_bytes() {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 头超出磁盘容量".to_string(),
        ));
    }
    let mut bh = vec![0u8; sec as usize];
    device
        .read_exact_at(bh_off, &mut bh)
        .map_err(ConvertCodecError::IoReadFailed)?;
    if bh.len() < GPT_HEADER_SIZE_BYTES || &bh[0..8] != b"EFI PART" {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 头缺少合法 EFI PART 签名".to_string(),
        ));
    }
    let b_hsz = u32::from_le_bytes(bh[12..16].try_into().unwrap()) as usize;
    if !(GPT_HEADER_SIZE_BYTES..=bh.len()).contains(&b_hsz) {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 头长度字段非法".to_string(),
        ));
    }
    let b_stored = u32::from_le_bytes(bh[16..20].try_into().unwrap());
    let mut b_tmp = bh[..b_hsz].to_vec();
    b_tmp[16..20].fill(0);
    if crc32_ieee(&b_tmp) != b_stored {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT HeaderCRC32 校验失败".to_string(),
        ));
    }
    let b_my_lba = u64::from_le_bytes(bh[24..32].try_into().unwrap());
    let b_alt_lba = u64::from_le_bytes(bh[32..40].try_into().unwrap());
    let b_first_usable = u64::from_le_bytes(bh[40..48].try_into().unwrap());
    let b_last_usable = u64::from_le_bytes(bh[48..56].try_into().unwrap());
    let b_elba = u64::from_le_bytes(bh[72..80].try_into().unwrap());
    let b_num = u32::from_le_bytes(bh[80..84].try_into().unwrap()) as u64;
    let b_esz = u32::from_le_bytes(bh[84..88].try_into().unwrap()) as u64;
    let b_arr_crc = u32::from_le_bytes(bh[88..92].try_into().unwrap());
    if b_my_lba != backup_header_lba
        || b_alt_lba != 1
        || b_first_usable != first_usable_lba
        || b_last_usable != last_usable_lba
        || bh[56..72] != pri_hdr[56..72]
        || b_num != num_entries
        || b_esz != entry_size
        || b_arr_crc != expected_arr_crc
    {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 头关键字段与主 GPT 头不一致".to_string(),
        ));
    }
    if b_elba < 2 || b_elba >= total_lbas {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 分区项数组起始 LBA 非法".to_string(),
        ));
    }
    let raw_b_bytes = b_num
        .checked_mul(b_esz)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("备份 GPT 分区数组大小溢出".to_string()))?;
    if raw_b_bytes > MAX_READ_GPT_ARRAY_BYTES {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 分区数组超出读取上限（4 MiB）".to_string(),
        ));
    }
    let backup_array_sectors = raw_b_bytes.div_ceil(sec_u64);
    let b_read_bytes = backup_array_sectors
        .checked_mul(sec_u64)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("备份 GPT 分区数组对齐溢出".to_string()))?;
    let b_arr_off = b_elba
        .checked_mul(sec_u64)
        .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("备份 GPT 分区数组偏移溢出".to_string()))?;
    if b_arr_off.saturating_add(b_read_bytes) > device.disk_length_bytes() {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 分区数组超出磁盘容量".to_string(),
        ));
    }
    let mut b_arr_buf = vec![0u8; b_read_bytes as usize];
    device
        .read_exact_at(b_arr_off, &mut b_arr_buf)
        .map_err(ConvertCodecError::IoReadFailed)?;
    let actual_b_arr_crc = crc32_ieee(&b_arr_buf[..raw_b_bytes as usize]);
    if actual_b_arr_crc != b_arr_crc {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT PartitionEntryArrayCRC32 校验失败".to_string(),
        ));
    }
    if b_arr_buf[..raw_b_bytes as usize] != arr_buf[..raw_arr_bytes as usize] {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "备份 GPT 分区项数组内容与主 GPT 不一致".to_string(),
        ));
    }
    let backup_entry_lba = b_elba;

    Ok(ParsedGptTable {
        first_usable_lba,
        last_usable_lba,
        primary_entry_lba: entry_lba,
        primary_array_sectors: pri_arr_sectors,
        backup_header_lba,
        backup_entry_lba,
        backup_array_sectors,
        partitions,
    })
}

/// Identifies the exact MBR partition type code for a Microsoft Basic Data partition directly
/// from its first boot sector (VBR). Fail-Closed on unrecognized non-empty filesystems.
pub fn detect_mbr_type_from_vbr(vbr: &[u8]) -> Result<u8, ConvertCodecError> {
    if let Some(sig) = boot_sector_has_any_bitlocker_signature(vbr) {
        return Err(ConvertCodecError::BitLockerActiveBlocked(format!(
            "检测到 Basic Data 分区首扇区存在 BitLocker 签名（{sig}），已硬拦截"
        )));
    }
    if vbr.iter().all(|&b| b == 0) {
        // Truly unformatted empty partition (all-zero VBR).
        return Ok(0x07);
    }
    if vbr.len() >= 512 && vbr[510..512] == [0x55, 0xAA] {
        if vbr.get(3..11) == Some(b"NTFS    ") || vbr.get(3..11) == Some(b"EXFAT   ") {
            return Ok(0x07);
        }
        if vbr.get(82..90) == Some(b"FAT32   ") {
            return Ok(0x0C);
        }
        if vbr.get(54..62) == Some(b"FAT16   ") {
            return Ok(0x0E);
        }
        if vbr.get(54..62) == Some(b"FAT     ") {
            let bytes_per_sec = u16::from_le_bytes([vbr[11], vbr[12]]) as u32;
            let spc = vbr[13] as u32;
            let reserved = u16::from_le_bytes([vbr[14], vbr[15]]) as u32;
            let fats = vbr[16] as u32;
            let root_entries = u16::from_le_bytes([vbr[17], vbr[18]]) as u32;
            let tot16 = u16::from_le_bytes([vbr[19], vbr[20]]) as u32;
            let spf16 = u16::from_le_bytes([vbr[22], vbr[23]]) as u32;
            let tot32 = u32::from_le_bytes([vbr[32], vbr[33], vbr[34], vbr[35]]);
            let tot_sec = if tot16 != 0 { tot16 } else { tot32 };
            if bytes_per_sec >= 512 && spc > 0 && fats > 0 && spf16 > 0 && root_entries > 0 {
                let root_dir_secs = (root_entries * 32).div_ceil(bytes_per_sec);
                let overhead = reserved + fats * spf16 + root_dir_secs;
                if let Some(data_secs) = tot_sec.checked_sub(overhead) {
                    let clusters = data_secs / spc;
                    if (4085..65525).contains(&clusters) {
                        return Ok(0x0E);
                    }
                }
            }
        }
    }
    Err(ConvertCodecError::UnsupportedPartitionType(
        "Basic Data 分区非空且无法从 VBR 确认其真实文件系统（NTFS/exFAT/FAT32/FAT16），Fail-Closed 拒绝错标为 0x07"
            .to_string(),
    ))
}

fn coalesce_lba_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(s, e)| e > s);
    ranges.sort_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Computes deduplicated, crash-safe wipe steps (`backup` before `primary`) for stale GPT
/// headers and entry arrays while enforcing:
/// 1. Slack cap (`MAX_WIPE_SLACK_SECTORS = 1024`) preventing OOM on corrupt multi-GiB headers.
/// 2. Hard zero-overlap assertion against every protected `[start_lba, end_lba_excl)` range.
pub fn compute_gpt_wipe_steps(
    gpt: &ParsedGptTable,
    total_lbas: u64,
    logical_sector_size: u32,
    protected_lba_ranges: &[(u64, u64)],
) -> Result<Vec<SectorWriteStep>, ConvertCodecError> {
    const MAX_WIPE_SLACK_SECTORS: u64 = 1024;
    let sec_u64 = u64::from(logical_sector_size);
    let (_, std_first_usable, std_last_usable) =
        compute_gpt_bounds(total_lbas, logical_sector_size)?;

    let mut primary_ranges = Vec::new();
    let pri_wipe_end = if gpt.first_usable_lba > 1
        && gpt.first_usable_lba <= std_first_usable.saturating_add(MAX_WIPE_SLACK_SECTORS)
        && gpt.first_usable_lba <= total_lbas
    {
        gpt.first_usable_lba
    } else {
        std_first_usable.min(total_lbas)
    };
    primary_ranges.push((1, pri_wipe_end));
    let pri_arr_end = gpt
        .primary_entry_lba
        .saturating_add(gpt.primary_array_sectors)
        .min(total_lbas);
    primary_ranges.push((gpt.primary_entry_lba.min(total_lbas), pri_arr_end));

    let mut backup_ranges = Vec::new();
    let std_backup_start = std_last_usable.saturating_add(1).min(total_lbas);
    let std_backup_sectors = total_lbas.saturating_sub(std_backup_start);
    let header_backup_start = gpt.last_usable_lba.saturating_add(1).min(total_lbas);
    let header_backup_sectors = total_lbas.saturating_sub(header_backup_start);
    let bak_wipe_start = if header_backup_sectors
        <= std_backup_sectors.saturating_add(MAX_WIPE_SLACK_SECTORS)
    {
        header_backup_start.min(std_backup_start)
    } else {
        std_backup_start
    };
    backup_ranges.push((bak_wipe_start, total_lbas));
    backup_ranges.push((
        gpt.backup_header_lba.min(total_lbas),
        gpt.backup_header_lba.saturating_add(1).min(total_lbas),
    ));
    let bak_arr_end = gpt
        .backup_entry_lba
        .saturating_add(gpt.backup_array_sectors)
        .min(total_lbas);
    backup_ranges.push((gpt.backup_entry_lba.min(total_lbas), bak_arr_end));

    let primary_merged = coalesce_lba_ranges(primary_ranges);
    let backup_merged = coalesce_lba_ranges(backup_ranges);

    // HARD ZERO-OVERLAP PROOF ASSERTION: reject if ANY wipe range intersects ANY protected range.
    for &(w_start, w_end) in primary_merged.iter().chain(backup_merged.iter()) {
        if w_start == 0 || w_end > total_lbas {
            return Err(ConvertCodecError::WipeRangeOverlapsData(format!(
                "清零区段 [{w_start}, {w_end}) 超出磁盘合法元数据边界 [1, {total_lbas})"
            )));
        }
        for &(p_start, p_end_excl) in protected_lba_ranges {
            if w_start < p_end_excl && w_end > p_start {
                return Err(ConvertCodecError::WipeRangeOverlapsData(format!(
                    "旧 GPT 清零区段 [{w_start}, {w_end}) 与受保护数据/分区区间 [{p_start}, {p_end_excl}) 发生交集，已零写入中止"
                )));
            }
        }
    }

    let mut write_steps = Vec::new();
    let mut emitted_ranges: Vec<(u64, u64)> = Vec::new();
    let mut push_wipe = |label: &'static str, s: u64, e: u64| {
        if e <= s {
            return;
        }
        let mut cursor = s;
        for &(es, ee) in &emitted_ranges {
            if ee <= cursor || es >= e {
                continue;
            }
            if es > cursor {
                let bytes = ((es - cursor) * sec_u64) as usize;
                write_steps.push(SectorWriteStep::new(label, cursor * sec_u64, vec![0u8; bytes], false));
            }
            cursor = cursor.max(ee);
        }
        if cursor < e {
            let bytes = ((e - cursor) * sec_u64) as usize;
            write_steps.push(SectorWriteStep::new(label, cursor * sec_u64, vec![0u8; bytes], false));
        }
        emitted_ranges.push((s, e));
        emitted_ranges = coalesce_lba_ranges(emitted_ranges.clone());
    };

    for (s, e) in backup_merged {
        push_wipe("wipe_gpt_backup", s, e);
    }
    for (s, e) in primary_merged {
        push_wipe("wipe_gpt_primary", s, e);
    }
    if let Some(last_wipe) = write_steps.last_mut() {
        last_wipe.flush_after = true;
    }
    Ok(write_steps)
}

/// Pure synthesizer: converts a parsed GPT table (+ per-partition MBR type codes resolved from
/// VBRs) into a non-Hybrid MBR image plus zero-wipe ranges for old primary & backup GPT metadata.
pub fn build_mbr_from_gpt(
    gpt: &ParsedGptTable,
    resolved_mbr_types: &[u8],
    total_lbas: u64,
    logical_sector_size: u32,
    disk_signature_bytes: [u8; 4],
) -> Result<MbrConversionImage, ConvertCodecError> {
    // Hard gate 1: reject 4Kn MBR.
    if logical_sector_size != 512 {
        return Err(ConvertCodecError::Mbr4knUnsupported {
            logical_sector_size,
        });
    }
    let sec_u64 = 512u64;

    // Hard gate 2: reject >4 partitions (never auto-synthesize fragile EBR chains).
    if gpt.partitions.len() > 4 {
        return Err(ConvertCodecError::GptTooManyPartitions {
            count: gpt.partitions.len(),
        });
    }
    if resolved_mbr_types.len() != gpt.partitions.len() {
        return Err(ConvertCodecError::CorruptPartitionTable(
            "解析后的 MBR 类型列表与 GPT 分区数不一致".to_string(),
        ));
    }

    // Hard gate 3 & 4: strict type check + 2 TiB / overflow bounds.
    let mut sorted_items: Vec<(&ParsedGptPartition, u8)> = gpt
        .partitions
        .iter()
        .zip(resolved_mbr_types.iter().copied())
        .collect();
    sorted_items.sort_by_key(|(p, _)| p.start_lba);

    for (part, mbr_type) in &sorted_items {
        if part.type_guid == GPT_TYPE_ESP
            || part.type_guid == GPT_TYPE_MSR
            || part.type_guid == GPT_TYPE_WINRE
        {
            return Err(ConvertCodecError::SystemOrBootDiskBlocked(
                "检测到 ESP / MSR / WinRE 系统分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid == GPT_TYPE_LDM_META || part.type_guid == GPT_TYPE_LDM_DATA {
            return Err(ConvertCodecError::LdmDynamicDiskBlocked(
                "检测到 LDM 动态卷分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid == GPT_TYPE_STORAGE_SPACES {
            return Err(ConvertCodecError::StorageSpacesBlocked(
                "检测到 Storage Spaces 分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid != GPT_TYPE_BASIC_DATA && part.type_guid != GPT_TYPE_LINUX_DATA {
            return Err(ConvertCodecError::UnsupportedPartitionType(format!(
                "未知或未列入白名单的 GPT Type GUID：{}",
                format_mixed_endian_guid(&part.type_guid)
            )));
        }
        if !matches!(*mbr_type, 0x06 | 0x07 | 0x0B | 0x0C | 0x0E | 0x83) {
            return Err(ConvertCodecError::UnsupportedPartitionType(format!(
                "非白名单目标 MBR 类型码：0x{mbr_type:02X}"
            )));
        }

        let sector_count = part.sector_count()?;
        if part.start_lba < 1
            || part.start_lba > MBR_MAX_U32_LBA
            || sector_count > MBR_MAX_U32_LBA
            || part.end_lba_inclusive > MBR_MAX_U32_LBA
            || part.start_lba.checked_add(sector_count).is_none()
        {
            return Err(ConvertCodecError::GptExceedsMbr2TbLimit(format!(
                "GPT 分区 [{}, {}]（{} 扇区）超出 MBR 32 位 LBA 2 TiB 上限（u32::MAX={}）",
                part.start_lba, part.end_lba_inclusive, sector_count, MBR_MAX_U32_LBA
            )));
        }
    }
    for w in sorted_items.windows(2) {
        if w[0].0.end_lba_inclusive >= w[1].0.start_lba {
            return Err(ConvertCodecError::CorruptPartitionTable(format!(
                "GPT 分区存在重叠：[{}, {}] 与 [{}, {}]",
                w[0].0.start_lba, w[0].0.end_lba_inclusive, w[1].0.start_lba, w[1].0.end_lba_inclusive
            )));
        }
    }

    // Build non-zero CSPRNG 4-byte MBR Disk Signature.
    let mut sig = u32::from_le_bytes(disk_signature_bytes);
    if sig == 0 {
        sig = 0x5253_4C4D; // Fallback non-zero marker if CSPRNG returned all zeros.
    }

    let mut mbr = vec![0u8; 512];
    mbr[440..444].copy_from_slice(&sig.to_le_bytes());
    let mut expected_partitions = Vec::with_capacity(sorted_items.len());
    let mut protected_ranges = Vec::with_capacity(sorted_items.len());
    for (slot, (part, mbr_type)) in sorted_items.iter().enumerate() {
        let count = part.sector_count()?;
        let base = 446 + slot * 16;
        mbr[base] = 0x00; // Non-bootable data disk
        mbr[base + 1..base + 4].copy_from_slice(&lba_to_mbr_chs(part.start_lba));
        mbr[base + 4] = *mbr_type;
        mbr[base + 5..base + 8].copy_from_slice(&lba_to_mbr_chs(part.end_lba_inclusive));
        mbr[base + 8..base + 12].copy_from_slice(&(part.start_lba as u32).to_le_bytes());
        mbr[base + 12..base + 16].copy_from_slice(&(count as u32).to_le_bytes());

        expected_partitions.push((part.start_lba * sec_u64, count * sec_u64));
        protected_ranges.push((part.start_lba, part.end_lba_inclusive.saturating_add(1)));
    }
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let mut write_steps =
        compute_gpt_wipe_steps(gpt, total_lbas, logical_sector_size, &protected_ranges)?;
    write_steps.push(SectorWriteStep::new("mbr_lba0", 0, mbr, true));

    Ok(MbrConversionImage {
        logical_sector_size,
        total_lbas,
        new_disk_id: format!("0x{sig:08X}"),
        converted_partition_count: sorted_items.len() as u32,
        expected_partitions,
        write_steps,
    })
}

/// High-level helper: reads GPT table from `device`, probes VBRs of all Basic Data partitions
/// (Fail-Closed), and synthesizes a verified non-Hybrid MBR conversion plan.
pub fn prepare_gpt_to_mbr_from_device<D: BlockDevice, F>(
    device: &mut D,
    mut rng4: F,
) -> Result<MbrConversionImage, ConvertCodecError>
where
    F: FnMut() -> Result<[u8; 4], String>,
{
    let logical_sector_size = device.logical_sector_size();
    if logical_sector_size != 512 {
        return Err(ConvertCodecError::Mbr4knUnsupported {
            logical_sector_size,
        });
    }
    let total_lbas = device.disk_length_bytes() / u64::from(logical_sector_size);
    let gpt = read_and_parse_gpt_table(device)?;

    if gpt.partitions.len() > 4 {
        return Err(ConvertCodecError::GptTooManyPartitions {
            count: gpt.partitions.len(),
        });
    }

    let mut mbr_types = Vec::with_capacity(gpt.partitions.len());
    for part in &gpt.partitions {
        if part.type_guid == GPT_TYPE_ESP
            || part.type_guid == GPT_TYPE_MSR
            || part.type_guid == GPT_TYPE_WINRE
        {
            return Err(ConvertCodecError::SystemOrBootDiskBlocked(
                "检测到 ESP / MSR / WinRE 系统分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid == GPT_TYPE_LDM_META || part.type_guid == GPT_TYPE_LDM_DATA {
            return Err(ConvertCodecError::LdmDynamicDiskBlocked(
                "检测到 LDM 动态卷分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid == GPT_TYPE_STORAGE_SPACES {
            return Err(ConvertCodecError::StorageSpacesBlocked(
                "检测到 Storage Spaces 分区，禁止 GPT 转 MBR".to_string(),
            ));
        }
        if part.type_guid == GPT_TYPE_LINUX_DATA {
            mbr_types.push(0x83);
            continue;
        }
        if part.type_guid != GPT_TYPE_BASIC_DATA {
            return Err(ConvertCodecError::UnsupportedPartitionType(format!(
                "未知或未列入白名单的 GPT Type GUID：{}",
                format_mixed_endian_guid(&part.type_guid)
            )));
        }

        // Check 2 TiB bound BEFORE issuing a VBR read at potentially huge offsets.
        let count = part.sector_count()?;
        if part.start_lba < 1
            || part.start_lba > MBR_MAX_U32_LBA
            || count > MBR_MAX_U32_LBA
            || part.end_lba_inclusive > MBR_MAX_U32_LBA
            || part.start_lba.checked_add(count).is_none()
        {
            return Err(ConvertCodecError::GptExceedsMbr2TbLimit(format!(
                "GPT 分区 [{}, {}]（{} 扇区）超出 MBR 32 位 LBA 2 TiB 上限（u32::MAX={}）",
                part.start_lba, part.end_lba_inclusive, count, MBR_MAX_U32_LBA
            )));
        }

        let vbr_off = part
            .start_lba
            .checked_mul(u64::from(logical_sector_size))
            .ok_or_else(|| ConvertCodecError::CorruptPartitionTable("VBR 字节偏移溢出".to_string()))?;
        let mut vbr = vec![0u8; logical_sector_size as usize];
        device
            .read_exact_at(vbr_off, &mut vbr)
            .map_err(ConvertCodecError::IoReadFailed)?;
        mbr_types.push(detect_mbr_type_from_vbr(&vbr)?);
    }

    let sig = rng4().map_err(ConvertCodecError::IoReadFailed)?;
    build_mbr_from_gpt(&gpt, &mbr_types, total_lbas, logical_sector_size, sig)
}

/// High-level helper: reads MBR/EBR chain from `device` and synthesizes a self-verified GPT plan.
pub fn prepare_mbr_to_gpt_from_device<D: BlockDevice, F>(
    device: &mut D,
    rng16: F,
) -> Result<GptConversionImage, ConvertCodecError>
where
    F: FnMut() -> Result<[u8; 16], String>,
{
    let logical_sector_size = device.logical_sector_size();
    let total_lbas = device.disk_length_bytes() / u64::from(logical_sector_size);
    let parsed = read_mbr_and_ebr_chain(device)?;
    build_gpt_from_mbr(&parsed, total_lbas, logical_sector_size, rng16)
}
