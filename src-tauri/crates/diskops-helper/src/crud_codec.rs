//! Pure cross-platform GPT attribute codec and protected system volume registry parsers
//! for RepoSlim DiskOps Batch 2 (zero Win32 FFI, zero filesystem/disk I/O).

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::{
    validate_new_partition_geometry, NewPartitionGeometryInput, PartitionLocator, PartitionStyle,
    QuickFormatSpec, TargetFileSystem, ONE_MIB,
};

use crate::block_device::{LiveDiskInspection, LivePartitionInfo};
use crate::convert_codec::{guid_v4_from_random_bytes, GPT_TYPE_BASIC_DATA};

/// GPT Partition Entry Attribute bit 0: firmware/OS-required partition (`PLATFORM_REQUIRED`).
pub const GPT_ATTRIBUTE_PLATFORM_REQUIRED: u64 = 1;
/// GPT Partition Entry Attribute bit 63: Microsoft `NO_DRIVE_LETTER` (hidden from mount manager).
pub const GPT_ATTRIBUTE_NO_DRIVE_LETTER: u64 = 1u64 << 63;

/// Standard GPT partition type GUIDs (lowercase RFC 4122).
pub const GPT_BASIC_DATA_GUID_LOWER: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
pub const GPT_ESP_GUID_LOWER: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
pub const GPT_MSR_GUID_LOWER: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
pub const GPT_WINRE_GUID_LOWER: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
pub const GPT_LDM_META_GUID_LOWER: &str = "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3";
pub const GPT_LDM_DATA_GUID_LOWER: &str = "af9b60a0-1431-4f62-bc68-3311714a69ad";
pub const GPT_STORAGE_SPACES_GUID_LOWER: &str = "e75caf8f-f680-4cee-afa3-b001e56efc2d";

/// Errors returned by pure GPT hidden-attribute validation and toggling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrudCodecError {
    MbrHideUnsupported,
    UnsupportedPartitionStyle(PartitionStyle),
    PlatformRequiredBlocked,
    ForbiddenPartitionType(String),
    UnsupportedPartitionType(String),
    GeometryInvalid(String),
    OverlapDetected { existing_start: u64, existing_len: u64 },
    Mbr4KnUnsupported(u32),
    MbrPrimarySlotsFull,
    MbrExtendedOverlap { ext_start: u64, ext_len: u64 },
    MbrActiveBootDeleteBlocked,
    MbrExtendedOrLogicalDeleteBlocked,
    TargetSlotNotFound(u32),
    NoFreeGptSlot,
    LayoutBufferInvalid(String),
}

impl CrudCodecError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MbrHideUnsupported => "MBR_HIDE_UNSUPPORTED",
            Self::UnsupportedPartitionStyle(_) => "UNSUPPORTED_PARTITION_STYLE",
            Self::PlatformRequiredBlocked => "GPT_PLATFORM_REQUIRED_BLOCKED",
            Self::ForbiddenPartitionType(_) => "FORBIDDEN_PARTITION_TYPE",
            Self::UnsupportedPartitionType(_) => "UNSUPPORTED_PARTITION_TYPE",
            Self::GeometryInvalid(_) => "CREATE_PARTITION_GEOMETRY_INVALID",
            Self::OverlapDetected { .. } => "PARTITION_OVERLAP_BLOCKED",
            Self::Mbr4KnUnsupported(_) => "MBR_4KN_UNSUPPORTED",
            Self::MbrPrimarySlotsFull => "MBR_PRIMARY_SLOTS_FULL",
            Self::MbrExtendedOverlap { .. } => "MBR_EXTENDED_CONTAINER_OVERLAP",
            Self::MbrActiveBootDeleteBlocked => "MBR_ACTIVE_BOOT_DELETE_BLOCKED",
            Self::MbrExtendedOrLogicalDeleteBlocked => "MBR_EXTENDED_OR_LOGICAL_DELETE_BLOCKED",
            Self::TargetSlotNotFound(_) => "TARGET_PARTITION_MISMATCH",
            Self::NoFreeGptSlot => "GPT_SLOTS_FULL",
            Self::LayoutBufferInvalid(_) => "DRIVE_LAYOUT_BUFFER_INVALID",
        }
    }
}

impl fmt::Display for CrudCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MbrHideUnsupported => {
                write!(f, "MBR 分区表不支持 GPT NO_DRIVE_LETTER 隐藏属性位切换")
            }
            Self::UnsupportedPartitionStyle(style) => {
                write!(f, "不支持在 {style:?} 分区表上执行该操作")
            }
            Self::PlatformRequiredBlocked => {
                write!(
                    f,
                    "目标 GPT 分区带有 PLATFORM_REQUIRED（bit 0）受保护标志，严禁执行该操作"
                )
            }
            Self::ForbiddenPartitionType(guid) => {
                write!(f, "目标分区类型（{guid}）属于受保护系统/动态盘分区，严禁执行该操作")
            }
            Self::UnsupportedPartitionType(guid) => {
                write!(f, "仅允许对受支持的数据分区执行该操作，当前类型标识为 {guid}")
            }
            Self::GeometryInvalid(msg) => write!(f, "新建分区几何校验未通过：{msg}"),
            Self::OverlapDetected {
                existing_start,
                existing_len,
            } => write!(
                f,
                "新建分区区间与现存分区/卷（偏移 0x{existing_start:X}，长度 {existing_len}B）重叠"
            ),
            Self::Mbr4KnUnsupported(sec) => {
                write!(f, "MBR 分区表仅支持 512B 逻辑扇区，禁止在 {sec}B（4Kn）MBR 盘新建分区")
            }
            Self::MbrPrimarySlotsFull => {
                write!(f, "MBR 主分区槽位已满（已有 4 个），禁止新建主分区")
            }
            Self::MbrExtendedOverlap { ext_start, ext_len } => write!(
                f,
                "新建分区区间与 MBR 扩展分区容器整体区间（偏移 0x{ext_start:X}，长度 {ext_len}B）重叠"
            ),
            Self::MbrActiveBootDeleteBlocked => {
                write!(f, "目标 MBR 主分区带有活动引导标志（BootIndicator == 0x80），严禁删除")
            }
            Self::MbrExtendedOrLogicalDeleteBlocked => {
                write!(f, "严禁通过该操作删除 MBR 扩展分区容器或逻辑分区")
            }
            Self::TargetSlotNotFound(num) => {
                write!(f, "DRIVE_LAYOUT_INFORMATION_EX 中未找到匹配的目标分区槽位 #{num}")
            }
            Self::NoFreeGptSlot => {
                write!(f, "GPT 分区表槽位已满（MaxPartitionCount），无法新建分区")
            }
            Self::LayoutBufferInvalid(msg) => {
                write!(f, "DRIVE_LAYOUT_INFORMATION_EX 缓冲区格式非法：{msg}")
            }
        }
    }
}

impl std::error::Error for CrudCodecError {}

/// Returns `true` when GPT attribute bit 63 (`NO_DRIVE_LETTER`) is set.
pub const fn is_gpt_partition_hidden(gpt_attributes: u64) -> bool {
    (gpt_attributes & GPT_ATTRIBUTE_NO_DRIVE_LETTER) != 0
}

/// Returns `true` when GPT attribute bit 0 (`PLATFORM_REQUIRED`) is set.
pub const fn is_gpt_platform_required(gpt_attributes: u64) -> bool {
    (gpt_attributes & GPT_ATTRIBUTE_PLATFORM_REQUIRED) != 0
}

/// Computes the new GPT `Attributes` qword after toggling bit 63 (`NO_DRIVE_LETTER`),
/// rejecting MBR partitions, `PLATFORM_REQUIRED` (bit 0), protected system types, and
/// non-Basic-Data GPT partitions.
pub fn compute_gpt_hidden_attributes(
    part: &LivePartitionInfo,
    hidden: bool,
) -> Result<u64, CrudCodecError> {
    match part.style {
        PartitionStyle::Mbr => return Err(CrudCodecError::MbrHideUnsupported),
        PartitionStyle::Gpt => {}
        other => return Err(CrudCodecError::UnsupportedPartitionStyle(other)),
    }

    if is_gpt_platform_required(part.gpt_attributes) {
        return Err(CrudCodecError::PlatformRequiredBlocked);
    }

    let guid = part
        .gpt_type_guid
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        guid.as_str(),
        GPT_ESP_GUID_LOWER
            | GPT_MSR_GUID_LOWER
            | GPT_WINRE_GUID_LOWER
            | GPT_LDM_META_GUID_LOWER
            | GPT_LDM_DATA_GUID_LOWER
            | GPT_STORAGE_SPACES_GUID_LOWER
    ) {
        return Err(CrudCodecError::ForbiddenPartitionType(guid));
    }
    if guid != GPT_BASIC_DATA_GUID_LOWER {
        return Err(CrudCodecError::UnsupportedPartitionType(guid));
    }

    if hidden {
        Ok(part.gpt_attributes | GPT_ATTRIBUTE_NO_DRIVE_LETTER)
    } else {
        Ok(part.gpt_attributes & !GPT_ATTRIBUTE_NO_DRIVE_LETTER)
    }
}

/// Returns `true` if a partition table entry itself represents a protected system/boot/firmware
/// partition (MBR active boot, MBR `0x27`/`0xEF`, GPT ESP/MSR/WinRE, or `PLATFORM_REQUIRED`).
pub fn is_protected_partition_entry(part: &LivePartitionInfo) -> bool {
    match part.style {
        PartitionStyle::Gpt => {
            if is_gpt_platform_required(part.gpt_attributes) {
                return true;
            }
            part.gpt_type_guid.as_deref().is_some_and(|g| {
                let lower = g.trim().to_ascii_lowercase();
                matches!(
                    lower.as_str(),
                    GPT_ESP_GUID_LOWER | GPT_MSR_GUID_LOWER | GPT_WINRE_GUID_LOWER
                )
            })
        }
        PartitionStyle::Mbr => {
            part.is_mbr_boot_active || matches!(part.mbr_type, Some(0x27 | 0xEF))
        }
        _ => false,
    }
}

/// Normalized volume references extracted from Windows pagefile / dedicated dump registry values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedRegistryVolumeRefs {
    /// Uppercase local drive roots with trailing backslash, e.g. `["C:\\", "D:\\"]`.
    pub drive_roots: Vec<String>,
    /// Case-preservable NT device path prefixes, e.g. `["\\Device\\HarddiskVolume3"]`.
    pub nt_device_prefixes: Vec<String>,
}

fn parse_one_registry_volume_ref(
    raw: &str,
    drive_roots: &mut BTreeSet<String>,
    nt_prefixes_lower_dedup: &mut BTreeSet<String>,
    nt_prefixes: &mut Vec<String>,
) {
    let entry = raw.trim();
    if entry.is_empty() {
        return;
    }
    // `PagingFiles` entries look like `C:\pagefile.sys 0 0` or `?\pagefile.sys`.
    let path_token = entry.split_whitespace().next().unwrap_or(entry);
    if path_token.starts_with("?:") || path_token.starts_with("?\\") || path_token == "?" {
        return;
    }

    // Strip Win32/NT DOS object prefix `\??\` or `\\?\` when present (e.g. ExistingPageFiles).
    let stripped = path_token
        .strip_prefix(r"\??\")
        .or_else(|| path_token.strip_prefix(r"\\?\"))
        .unwrap_or(path_token);

    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        drive_roots.insert(format!("{drive}:\\"));
        return;
    }

    // Match `\Device\HarddiskVolumeN\...` or `\Device\HarddiskN\PartitionM\...`.
    let normalized = stripped.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    if let Some(after_device) = lower.strip_prefix(r"\device\") {
        let parts: Vec<&str> = after_device.split('\\').collect();
        let prefix_len = if parts.first().is_some_and(|p| p.starts_with("harddiskvolume")) {
            r"\device\".len() + parts[0].len()
        } else if parts.len() >= 2
            && parts[0].starts_with("harddisk")
            && parts[1].starts_with("partition")
        {
            r"\device\".len() + parts[0].len() + 1 + parts[1].len()
        } else {
            return;
        };
        if prefix_len <= normalized.len() {
            let prefix = &normalized[..prefix_len];
            let key = prefix.to_ascii_lowercase();
            if nt_prefixes_lower_dedup.insert(key) {
                nt_prefixes.push(prefix.to_string());
            }
        }
    }
}

/// Parses Windows `ExistingPageFiles` (priority), `PagingFiles` (auxiliary), and
/// `CrashControl\DedicatedDumpFile` registry entries into normalized drive roots and NT device
/// prefixes so active swap/crash-dump volumes are reliably protected.
pub fn parse_protected_volume_registry_refs(
    existing_pagefiles: &[String],
    paging_files: &[String],
    dedicated_dump_file: Option<&str>,
) -> ProtectedRegistryVolumeRefs {
    let mut drive_roots = BTreeSet::new();
    let mut nt_dedup = BTreeSet::new();
    let mut nt_device_prefixes = Vec::new();

    for entry in existing_pagefiles {
        parse_one_registry_volume_ref(entry, &mut drive_roots, &mut nt_dedup, &mut nt_device_prefixes);
    }
    for entry in paging_files {
        parse_one_registry_volume_ref(entry, &mut drive_roots, &mut nt_dedup, &mut nt_device_prefixes);
    }
    if let Some(dump) = dedicated_dump_file {
        parse_one_registry_volume_ref(dump, &mut drive_roots, &mut nt_dedup, &mut nt_device_prefixes);
    }

    nt_device_prefixes.sort_by_key(|s| s.to_ascii_lowercase());
    ProtectedRegistryVolumeRefs {
        drive_roots: drive_roots.into_iter().collect(),
        nt_device_prefixes,
    }
}

/// Validated pure-memory descriptor for a new GPT/MBR partition table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedNewPartitionSlot {
    pub style: PartitionStyle,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub gpt_type_guid: Option<[u8; 16]>,
    pub gpt_partition_id: Option<[u8; 16]>,
    pub gpt_attributes: u64,
    pub mbr_partition_type: Option<u8>,
    pub temp_no_drive_letter_applied: bool,
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

/// Validates geometry, alignment, slot capacity, and zero-overlap invariants against live
/// disk inspection and produces a [`PlannedNewPartitionSlot`] ready for table encoding.
pub fn plan_new_partition_slot(
    live: &LiveDiskInspection,
    starting_offset: u64,
    partition_length: u64,
    format: Option<&QuickFormatSpec>,
    random_guid_bytes: [u8; 16],
) -> Result<PlannedNewPartitionSlot, CrudCodecError> {
    let style = live.fingerprint.partition_style;
    match style {
        PartitionStyle::Gpt | PartitionStyle::Mbr => {}
        other => return Err(CrudCodecError::UnsupportedPartitionStyle(other)),
    }

    let existing_mbr_slot_count = if style == PartitionStyle::Mbr {
        if live.logical_sector_size != 512 {
            return Err(CrudCodecError::Mbr4KnUnsupported(live.logical_sector_size));
        }
        let primary_count = live
            .partitions
            .iter()
            .filter(|p| !p.is_mbr_logical && !p.is_mbr_ebr_link)
            .count();
        if primary_count >= 4 {
            return Err(CrudCodecError::MbrPrimarySlotsFull);
        }
        primary_count
    } else {
        0
    };

    let geom = NewPartitionGeometryInput {
        partition_style: style,
        logical_sector_size: live.logical_sector_size,
        disk_length_bytes: live.fingerprint.disk_length_bytes,
        starting_offset,
        partition_length,
        filesystem: format.map(|f| f.filesystem),
        gpt_first_usable_lba: live.gpt_first_usable_lba,
        gpt_last_usable_lba: live.gpt_last_usable_lba,
        existing_mbr_slot_count,
    };
    validate_new_partition_geometry(&geom).map_err(CrudCodecError::GeometryInvalid)?;

    // Hard zero-overlap check against every partition (including full MBR extended containers).
    for part in &live.partitions {
        if part.partition_length == 0 {
            continue;
        }
        if ranges_overlap(
            starting_offset,
            partition_length,
            part.starting_offset,
            part.partition_length,
        ) {
            if part.is_mbr_extended_container
                || matches!(part.mbr_type, Some(0x05 | 0x0F | 0x85))
            {
                return Err(CrudCodecError::MbrExtendedOverlap {
                    ext_start: part.starting_offset,
                    ext_len: part.partition_length,
                });
            }
            return Err(CrudCodecError::OverlapDetected {
                existing_start: part.starting_offset,
                existing_len: part.partition_length,
            });
        }
    }

    // Defense-in-depth zero-overlap check against every mounted volume extent on this disk.
    for vol in &live.volumes {
        if vol.extent_length == 0 {
            continue;
        }
        if ranges_overlap(
            starting_offset,
            partition_length,
            vol.starting_offset,
            vol.extent_length,
        ) {
            return Err(CrudCodecError::OverlapDetected {
                existing_start: vol.starting_offset,
                existing_len: vol.extent_length,
            });
        }
    }

    match style {
        PartitionStyle::Gpt => {
            let temp_hide = format.is_some();
            Ok(PlannedNewPartitionSlot {
                style,
                starting_offset,
                partition_length,
                gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                gpt_partition_id: Some(guid_v4_from_random_bytes(random_guid_bytes)),
                gpt_attributes: if temp_hide {
                    GPT_ATTRIBUTE_NO_DRIVE_LETTER
                } else {
                    0
                },
                mbr_partition_type: None,
                temp_no_drive_letter_applied: temp_hide,
            })
        }
        PartitionStyle::Mbr => {
            let mbr_type = match format.map(|f| f.filesystem) {
                Some(TargetFileSystem::Fat32) => 0x0C,
                _ => 0x07,
            };
            Ok(PlannedNewPartitionSlot {
                style,
                starting_offset,
                partition_length,
                gpt_type_guid: None,
                gpt_partition_id: None,
                gpt_attributes: 0,
                mbr_partition_type: Some(mbr_type),
                temp_no_drive_letter_applied: false,
            })
        }
        _ => unreachable!(),
    }
}

/// Validates that a partition table entry is strictly eligible for safe slot deletion:
/// - GPT: Basic Data only (blocks ESP/MSR/WinRE/LDM/Storage Spaces and `PLATFORM_REQUIRED`).
/// - MBR: non-active primary data partition only (blocks boot-active, extended, logical,
///   WinRE/EFI/protective/LDM).
pub fn validate_partition_deletable(part: &LivePartitionInfo) -> Result<(), CrudCodecError> {
    match part.style {
        PartitionStyle::Gpt => {
            if is_gpt_platform_required(part.gpt_attributes) {
                return Err(CrudCodecError::PlatformRequiredBlocked);
            }
            let guid = part
                .gpt_type_guid
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(
                guid.as_str(),
                GPT_ESP_GUID_LOWER
                    | GPT_MSR_GUID_LOWER
                    | GPT_WINRE_GUID_LOWER
                    | GPT_LDM_META_GUID_LOWER
                    | GPT_LDM_DATA_GUID_LOWER
                    | GPT_STORAGE_SPACES_GUID_LOWER
            ) {
                return Err(CrudCodecError::ForbiddenPartitionType(guid));
            }
            if guid != GPT_BASIC_DATA_GUID_LOWER {
                return Err(CrudCodecError::UnsupportedPartitionType(guid));
            }
            Ok(())
        }
        PartitionStyle::Mbr => {
            if part.is_mbr_boot_active {
                return Err(CrudCodecError::MbrActiveBootDeleteBlocked);
            }
            let pty = part.mbr_type.unwrap_or(0);
            if part.is_mbr_extended_container
                || part.is_mbr_ebr_link
                || part.is_mbr_logical
                || matches!(pty, 0x05 | 0x0F | 0x85)
            {
                return Err(CrudCodecError::MbrExtendedOrLogicalDeleteBlocked);
            }
            if matches!(pty, 0x27 | 0xEF | 0xEE | 0x42) {
                return Err(CrudCodecError::ForbiddenPartitionType(format!("0x{pty:02X}")));
            }
            if matches!(pty, 0x01 | 0x04 | 0x06 | 0x07 | 0x0B | 0x0C | 0x0E | 0x83) {
                Ok(())
            } else {
                Err(CrudCodecError::UnsupportedPartitionType(format!("0x{pty:02X}")))
            }
        }
        other => Err(CrudCodecError::UnsupportedPartitionStyle(other)),
    }
}

/// Computes strictly clamped head & tail pre-zero byte ranges (`min(1 MiB, len)` each) inside
/// both `[starting_offset, starting_offset + partition_length)` and `[usable_start, usable_end]`.
pub fn compute_pre_zero_ranges(
    starting_offset: u64,
    partition_length: u64,
    logical_sector_size: u32,
    usable_start_bytes: u64,
    usable_end_bytes: u64,
) -> Result<Vec<(u64, u64)>, CrudCodecError> {
    let sec = u64::from(logical_sector_size);
    if sec == 0 || !sec.is_power_of_two() {
        return Err(CrudCodecError::GeometryInvalid(format!(
            "非法逻辑扇区大小：{logical_sector_size}"
        )));
    }
    let part_end = starting_offset
        .checked_add(partition_length)
        .ok_or_else(|| CrudCodecError::GeometryInvalid("新建分区末尾溢出".to_string()))?;
    if partition_length == 0
        || !starting_offset.is_multiple_of(sec)
        || !partition_length.is_multiple_of(sec)
    {
        return Err(CrudCodecError::GeometryInvalid(
            "预清零区间必须非空且按逻辑扇区对齐".to_string(),
        ));
    }
    if starting_offset < usable_start_bytes || part_end > usable_end_bytes {
        return Err(CrudCodecError::GeometryInvalid(format!(
            "预清零区间 [0x{starting_offset:X}, 0x{part_end:X}) 超出可用边界 [0x{usable_start_bytes:X}, 0x{usable_end_bytes:X}]"
        )));
    }

    let edge = ONE_MIB.min(partition_length);
    let head_len = (edge / sec) * sec;
    if head_len == 0 {
        return Ok(Vec::new());
    }
    let mut ranges = vec![(starting_offset, head_len)];
    if partition_length > head_len {
        let tail_start = part_end - head_len;
        if tail_start > starting_offset + head_len {
            ranges.push((tail_start, head_len));
        } else {
            let clamped_tail = part_end - (starting_offset + head_len);
            if clamped_tail > 0 {
                ranges.push((starting_offset + head_len, clamped_tail));
            }
        }
    }
    Ok(ranges)
}

const DRIVE_LAYOUT_HEADER_SIZE: usize = 48;
const DRIVE_LAYOUT_ENTRY_SIZE: usize = 144;

fn format_mixed_endian_guid_lower(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Pure x64 `DRIVE_LAYOUT_INFORMATION_EX` encoder for inserting a new GPT or MBR partition slot.
/// Zeroes `RewritePartition` on every untouched slot.
pub fn encode_create_partition_in_drive_layout_ex(
    raw_layout: &[u8],
    planned: &PlannedNewPartitionSlot,
    logical_sector_size: u32,
) -> Result<Vec<u8>, CrudCodecError> {
    if raw_layout.len() < DRIVE_LAYOUT_HEADER_SIZE {
        return Err(CrudCodecError::LayoutBufferInvalid(
            "缓冲区小于 48 字节头部".to_string(),
        ));
    }
    let layout_style = u32::from_le_bytes(raw_layout[0..4].try_into().unwrap());
    let part_count = u32::from_le_bytes(raw_layout[4..8].try_into().unwrap()) as usize;
    let max_fit = (raw_layout.len() - DRIVE_LAYOUT_HEADER_SIZE) / DRIVE_LAYOUT_ENTRY_SIZE;
    if part_count > max_fit {
        return Err(CrudCodecError::LayoutBufferInvalid(
            "PartitionCount 超出缓冲区容量".to_string(),
        ));
    }

    match (layout_style, planned.style) {
        (1, PartitionStyle::Gpt) => {
            let max_part_count = u32::from_le_bytes(raw_layout[40..44].try_into().unwrap()) as usize;
            if max_part_count > 0 && part_count >= max_part_count {
                return Err(CrudCodecError::NoFreeGptSlot);
            }
            let type_guid = planned.gpt_type_guid.unwrap_or(GPT_TYPE_BASIC_DATA);
            let part_id = planned.gpt_partition_id.ok_or_else(|| {
                CrudCodecError::LayoutBufferInvalid("GPT 新建分区缺少 PartitionId".to_string())
            })?;
            let new_count = part_count + 1;
            let mut out =
                vec![0u8; DRIVE_LAYOUT_HEADER_SIZE + new_count * DRIVE_LAYOUT_ENTRY_SIZE];
            out[0..DRIVE_LAYOUT_HEADER_SIZE]
                .copy_from_slice(&raw_layout[0..DRIVE_LAYOUT_HEADER_SIZE]);
            out[4..8].copy_from_slice(&(new_count as u32).to_le_bytes());

            let existing_bytes = part_count * DRIVE_LAYOUT_ENTRY_SIZE;
            out[DRIVE_LAYOUT_HEADER_SIZE..DRIVE_LAYOUT_HEADER_SIZE + existing_bytes]
                .copy_from_slice(
                    &raw_layout[DRIVE_LAYOUT_HEADER_SIZE..DRIVE_LAYOUT_HEADER_SIZE + existing_bytes],
                );
            for i in 0..part_count {
                let base = DRIVE_LAYOUT_HEADER_SIZE + i * DRIVE_LAYOUT_ENTRY_SIZE;
                out[base + 28] = 0; // RewritePartition = FALSE on untouched slots
            }

            let base = DRIVE_LAYOUT_HEADER_SIZE + part_count * DRIVE_LAYOUT_ENTRY_SIZE;
            out[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // PARTITION_STYLE_GPT
            out[base + 8..base + 16]
                .copy_from_slice(&(planned.starting_offset as i64).to_le_bytes());
            out[base + 16..base + 24]
                .copy_from_slice(&(planned.partition_length as i64).to_le_bytes());
            out[base + 24..base + 28].copy_from_slice(&0u32.to_le_bytes()); // PartitionNumber = 0
            out[base + 28] = 1; // RewritePartition = TRUE
            out[base + 32..base + 48].copy_from_slice(&type_guid);
            out[base + 48..base + 64].copy_from_slice(&part_id);
            out[base + 64..base + 72].copy_from_slice(&planned.gpt_attributes.to_le_bytes());
            // UTF-16LE "Basic data partition" (max 36 u16 code units at offset 72..144)
            let name_units: Vec<u16> = "Basic data partition".encode_utf16().collect();
            for (idx, unit) in name_units.iter().take(35).enumerate() {
                let off = base + 72 + idx * 2;
                out[off..off + 2].copy_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        (0, PartitionStyle::Mbr) => {
            if logical_sector_size != 512 {
                return Err(CrudCodecError::Mbr4KnUnsupported(logical_sector_size));
            }
            let out_count = part_count.max(4);
            let mut out =
                vec![0u8; DRIVE_LAYOUT_HEADER_SIZE + out_count * DRIVE_LAYOUT_ENTRY_SIZE];
            out[0..DRIVE_LAYOUT_HEADER_SIZE]
                .copy_from_slice(&raw_layout[0..DRIVE_LAYOUT_HEADER_SIZE]);
            out[4..8].copy_from_slice(&(out_count as u32).to_le_bytes());

            let existing_bytes = part_count * DRIVE_LAYOUT_ENTRY_SIZE;
            out[DRIVE_LAYOUT_HEADER_SIZE..DRIVE_LAYOUT_HEADER_SIZE + existing_bytes]
                .copy_from_slice(
                    &raw_layout[DRIVE_LAYOUT_HEADER_SIZE..DRIVE_LAYOUT_HEADER_SIZE + existing_bytes],
                );
            for i in 0..out_count {
                let base = DRIVE_LAYOUT_HEADER_SIZE + i * DRIVE_LAYOUT_ENTRY_SIZE;
                out[base + 28] = 0; // RewritePartition = FALSE on untouched slots
            }

            let mut free_slot = None;
            for slot in 0..4usize {
                let base = DRIVE_LAYOUT_HEADER_SIZE + slot * DRIVE_LAYOUT_ENTRY_SIZE;
                let p_len = i64::from_le_bytes(out[base + 16..base + 24].try_into().unwrap());
                let p_type = out[base + 32];
                if p_type == 0 && p_len == 0 {
                    free_slot = Some(slot);
                    break;
                }
            }
            let Some(slot) = free_slot else {
                return Err(CrudCodecError::MbrPrimarySlotsFull);
            };
            let hidden_sectors = u32::try_from(planned.starting_offset / u64::from(logical_sector_size))
                .map_err(|_| CrudCodecError::GeometryInvalid("MBR HiddenSectors 超出 u32 范围".to_string()))?;
            let mbr_type = planned.mbr_partition_type.unwrap_or(0x07);
            let base = DRIVE_LAYOUT_HEADER_SIZE + slot * DRIVE_LAYOUT_ENTRY_SIZE;
            out[base..base + DRIVE_LAYOUT_ENTRY_SIZE].fill(0);
            out[base..base + 4].copy_from_slice(&0u32.to_le_bytes()); // PARTITION_STYLE_MBR
            out[base + 8..base + 16]
                .copy_from_slice(&(planned.starting_offset as i64).to_le_bytes());
            out[base + 16..base + 24]
                .copy_from_slice(&(planned.partition_length as i64).to_le_bytes());
            out[base + 24..base + 28].copy_from_slice(&0u32.to_le_bytes());
            out[base + 28] = 1; // RewritePartition = TRUE on new slot ONLY
            out[base + 32] = mbr_type;
            out[base + 33] = 0; // BootIndicator = FALSE
            out[base + 34] = 1; // RecognizedPartition = TRUE
            out[base + 36..base + 40].copy_from_slice(&hidden_sectors.to_le_bytes());
            Ok(out)
        }
        _ => Err(CrudCodecError::LayoutBufferInvalid(format!(
            "分区表风格不一致：layout_style={layout_style}, planned={:?}",
            planned.style
        ))),
    }
}

/// Pure x64 `DRIVE_LAYOUT_INFORMATION_EX` encoder that removes ONLY the target slot while
/// preserving every surviving slot verbatim (`RewritePartition = 0` on untouched entries).
pub fn encode_delete_partition_in_drive_layout_ex(
    raw_layout: &[u8],
    target: &PartitionLocator,
) -> Result<Vec<u8>, CrudCodecError> {
    if raw_layout.len() < DRIVE_LAYOUT_HEADER_SIZE {
        return Err(CrudCodecError::LayoutBufferInvalid(
            "缓冲区小于 48 字节头部".to_string(),
        ));
    }
    let layout_style = u32::from_le_bytes(raw_layout[0..4].try_into().unwrap());
    let part_count = u32::from_le_bytes(raw_layout[4..8].try_into().unwrap()) as usize;
    let max_fit = (raw_layout.len() - DRIVE_LAYOUT_HEADER_SIZE) / DRIVE_LAYOUT_ENTRY_SIZE;
    if part_count > max_fit {
        return Err(CrudCodecError::LayoutBufferInvalid(
            "PartitionCount 超出缓冲区容量".to_string(),
        ));
    }

    let mut match_idx: Option<usize> = None;
    for i in 0..part_count {
        let base = DRIVE_LAYOUT_HEADER_SIZE + i * DRIVE_LAYOUT_ENTRY_SIZE;
        let entry_style = u32::from_le_bytes(raw_layout[base..base + 4].try_into().unwrap());
        let start_off = i64::from_le_bytes(raw_layout[base + 8..base + 16].try_into().unwrap());
        let part_len = i64::from_le_bytes(raw_layout[base + 16..base + 24].try_into().unwrap());
        let part_num = u32::from_le_bytes(raw_layout[base + 24..base + 28].try_into().unwrap());
        if entry_style == layout_style
            && part_num == target.partition_number
            && start_off >= 0
            && part_len >= 0
            && (start_off as u64) == target.expected_starting_offset
            && (part_len as u64) == target.expected_partition_length
        {
            match_idx = Some(i);
            break;
        }
    }

    let Some(idx) = match_idx else {
        return Err(CrudCodecError::TargetSlotNotFound(target.partition_number));
    };

    let tbase = DRIVE_LAYOUT_HEADER_SIZE + idx * DRIVE_LAYOUT_ENTRY_SIZE;
    match layout_style {
        1 => {
            let type_guid_bytes: [u8; 16] = raw_layout[tbase + 32..tbase + 48].try_into().unwrap();
            let attrs = u64::from_le_bytes(raw_layout[tbase + 64..tbase + 72].try_into().unwrap());
            let info = LivePartitionInfo {
                partition_number: target.partition_number,
                starting_offset: target.expected_starting_offset,
                partition_length: target.expected_partition_length,
                style: PartitionStyle::Gpt,
                mbr_type: None,
                gpt_type_guid: Some(format_mixed_endian_guid_lower(&type_guid_bytes)),
                is_mbr_logical: false,
                is_mbr_extended_container: false,
                is_mbr_ebr_link: false,
                is_mbr_boot_active: false,
                gpt_attributes: attrs,
            };
            validate_partition_deletable(&info)?;

            let new_count = part_count - 1;
            let buf_slots = new_count.max(1);
            let mut out =
                vec![0u8; DRIVE_LAYOUT_HEADER_SIZE + buf_slots * DRIVE_LAYOUT_ENTRY_SIZE];
            out[0..DRIVE_LAYOUT_HEADER_SIZE]
                .copy_from_slice(&raw_layout[0..DRIVE_LAYOUT_HEADER_SIZE]);
            out[4..8].copy_from_slice(&(new_count as u32).to_le_bytes());

            let mut dst_slot = 0usize;
            for i in 0..part_count {
                if i == idx {
                    continue;
                }
                let src = DRIVE_LAYOUT_HEADER_SIZE + i * DRIVE_LAYOUT_ENTRY_SIZE;
                let dst = DRIVE_LAYOUT_HEADER_SIZE + dst_slot * DRIVE_LAYOUT_ENTRY_SIZE;
                out[dst..dst + DRIVE_LAYOUT_ENTRY_SIZE]
                    .copy_from_slice(&raw_layout[src..src + DRIVE_LAYOUT_ENTRY_SIZE]);
                out[dst + 28] = 0; // RewritePartition = FALSE on surviving slots
                dst_slot += 1;
            }
            Ok(out)
        }
        0 => {
            if idx >= 4 {
                return Err(CrudCodecError::MbrExtendedOrLogicalDeleteBlocked);
            }
            let pty = raw_layout[tbase + 32];
            let boot_ind = raw_layout[tbase + 33] != 0;
            let info = LivePartitionInfo {
                partition_number: target.partition_number,
                starting_offset: target.expected_starting_offset,
                partition_length: target.expected_partition_length,
                style: PartitionStyle::Mbr,
                mbr_type: Some(pty),
                gpt_type_guid: None,
                is_mbr_logical: false,
                is_mbr_extended_container: matches!(pty, 0x05 | 0x0F | 0x85),
                is_mbr_ebr_link: false,
                is_mbr_boot_active: boot_ind,
                gpt_attributes: 0,
            };
            validate_partition_deletable(&info)?;

            let mut out = raw_layout[0..DRIVE_LAYOUT_HEADER_SIZE + part_count * DRIVE_LAYOUT_ENTRY_SIZE].to_vec();
            for i in 0..part_count {
                let base = DRIVE_LAYOUT_HEADER_SIZE + i * DRIVE_LAYOUT_ENTRY_SIZE;
                out[base + 28] = 0; // RewritePartition = FALSE on untouched slots
            }
            out[tbase..tbase + DRIVE_LAYOUT_ENTRY_SIZE].fill(0);
            out[tbase + 28] = 1; // RewritePartition = TRUE on cleared slot ONLY
            Ok(out)
        }
        other => Err(CrudCodecError::LayoutBufferInvalid(format!(
            "不支持的分区表样式码：{other}"
        ))),
    }
}
