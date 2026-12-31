//! Pure cross-platform GPT attribute codec and protected system volume registry parsers
//! for RepoSlim DiskOps Batch 2 (zero Win32 FFI, zero filesystem/disk I/O).

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::PartitionStyle;

use crate::block_device::LivePartitionInfo;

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
}

impl CrudCodecError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MbrHideUnsupported => "MBR_HIDE_UNSUPPORTED",
            Self::UnsupportedPartitionStyle(_) => "UNSUPPORTED_PARTITION_STYLE",
            Self::PlatformRequiredBlocked => "GPT_PLATFORM_REQUIRED_BLOCKED",
            Self::ForbiddenPartitionType(_) => "FORBIDDEN_PARTITION_TYPE",
            Self::UnsupportedPartitionType(_) => "UNSUPPORTED_PARTITION_TYPE",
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
                write!(f, "不支持在 {style:?} 分区表上切换隐藏属性")
            }
            Self::PlatformRequiredBlocked => {
                write!(
                    f,
                    "目标 GPT 分区带有 PLATFORM_REQUIRED（bit 0）受保护标志，严禁切换隐藏属性"
                )
            }
            Self::ForbiddenPartitionType(guid) => {
                write!(f, "目标 GPT 分区类型（{guid}）属于受保护系统/动态盘分区，严禁隐藏或取消隐藏")
            }
            Self::UnsupportedPartitionType(guid) => {
                write!(f, "仅允许对 GPT 基本数据分区切换隐藏属性，当前类型 GUID 为 {guid}")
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
