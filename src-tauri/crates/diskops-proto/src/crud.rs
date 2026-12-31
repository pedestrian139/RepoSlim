//! Pure cross-platform CRUD parameter types, label/drive-letter/geometry validators
//! for RepoSlim DiskOps (zero Win32 FFI, zero filesystem/disk I/O).

use serde::{Deserialize, Serialize};

use crate::plan::{PartitionLocator, PartitionStyle};
pub use crate::plan::CompensationStatus;
use crate::sanitize_sector_size;

/// Standard 1 MiB partition alignment unit in bytes.
pub const ONE_MIB: u64 = 1024 * 1024;
/// Minimum NTFS / exFAT partition size (16 MiB).
pub const MIN_NTFS_EXFAT_PARTITION_BYTES: u64 = 16 * ONE_MIB;
/// Minimum FAT32 partition size on 512-byte logical sector disks (32 MiB).
pub const MIN_FAT32_512B_PARTITION_BYTES: u64 = 32 * ONE_MIB;
/// Minimum FAT32 partition size on 4Kn (4096-byte logical sector) disks (260 MiB).
pub const MIN_FAT32_4KN_PARTITION_BYTES: u64 = 260 * ONE_MIB;
/// Maximum FAT32 partition size enforced by Windows formatting tools (32 GiB).
pub const MAX_FAT32_PARTITION_BYTES: u64 = 32 * 1024 * ONE_MIB;
/// Maximum number of primary partition table slots in an MBR.
pub const MAX_MBR_PRIMARY_SLOTS: usize = 4;

/// Target filesystem supported by quick-format and create-partition operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetFileSystem {
    Ntfs,
    ExFat,
    Fat32,
}

impl TargetFileSystem {
    /// Parses an OS-reported filesystem name (case-insensitive) into a [`TargetFileSystem`].
    pub fn parse_os_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "NTFS" => Some(Self::Ntfs),
            "EXFAT" => Some(Self::ExFat),
            "FAT32" => Some(Self::Fat32),
            _ => None,
        }
    }
}

/// Structured execution result details for CRUD / lightweight volume operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrudOpResult {
    pub operation_tag: String,
    #[serde(default)]
    pub affected_partition: Option<PartitionLocator>,
    #[serde(default)]
    pub volume_guid: Option<String>,
    #[serde(default)]
    pub effective_drive_letter: Option<String>,
    #[serde(default)]
    pub applied_label: Option<String>,
    #[serde(default)]
    pub hidden_state: Option<bool>,
    #[serde(default)]
    pub formatted_filesystem: Option<String>,
    #[serde(default)]
    pub format_backend_used: Option<String>,
    #[serde(default)]
    pub partial_state: Option<String>,
    pub compensation: CompensationStatus,
    #[serde(default)]
    pub compensation_detail: Option<String>,
}

/// Parameters describing a quick format operation on a target partition/volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFormatSpec {
    pub filesystem: TargetFileSystem,
    #[serde(default)]
    pub volume_label: String,
    #[serde(default)]
    pub allocation_unit_size: Option<u32>,
}

/// Geometry and table-boundary input for validating a new partition allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewPartitionGeometryInput {
    pub partition_style: PartitionStyle,
    pub logical_sector_size: u32,
    pub disk_length_bytes: u64,
    pub starting_offset: u64,
    pub partition_length: u64,
    #[serde(default)]
    pub filesystem: Option<TargetFileSystem>,
    #[serde(default)]
    pub gpt_first_usable_lba: Option<u64>,
    #[serde(default)]
    pub gpt_last_usable_lba: Option<u64>,
    #[serde(default)]
    pub existing_mbr_slot_count: usize,
}

/// Validates and canonicalizes a volume label for the target filesystem.
///
/// Rules:
/// - NTFS: `<= 32` UTF-16 code units, no control characters.
/// - exFAT: `<= 11` UTF-16 code units, no control characters and none of `* ? / \ | < > : "`.
/// - FAT32: strict ASCII `<= 11` bytes (auto-uppercased), no control characters and none of
///   `* ? / \ | . , ; : + = [ ] < > "`.
pub fn validate_volume_label(fs: TargetFileSystem, label: &str) -> Result<String, String> {
    match fs {
        TargetFileSystem::Ntfs => {
            if let Some(ch) = label.chars().find(|c| c.is_control()) {
                return Err(format!("NTFS 卷标包含非法控制字符（U+{:04X}）", ch as u32));
            }
            let units = label.encode_utf16().count();
            if units > 32 {
                return Err(format!(
                    "NTFS 卷标长度超出限制（当前 {units} 个 UTF-16 码元，最多允许 32 个）"
                ));
            }
            Ok(label.to_string())
        }
        TargetFileSystem::ExFat => {
            if let Some(ch) = label.chars().find(|c| c.is_control()) {
                return Err(format!("exFAT 卷标包含非法控制字符（U+{:04X}）", ch as u32));
            }
            if let Some(ch) = label
                .chars()
                .find(|&c| matches!(c, '*' | '?' | '/' | '\\' | '|' | '<' | '>' | ':' | '"'))
            {
                return Err(format!("exFAT 卷标包含非法字符 `{ch}`"));
            }
            let units = label.encode_utf16().count();
            if units > 11 {
                return Err(format!(
                    "exFAT 卷标长度超出限制（当前 {units} 个 UTF-16 码元，最多允许 11 个）"
                ));
            }
            Ok(label.to_string())
        }
        TargetFileSystem::Fat32 => {
            if !label.is_ascii() {
                return Err("FAT32 卷标仅允许纯 ASCII 字符，不支持中文、Emoji 或扩展字符".to_string());
            }
            if let Some(ch) = label.chars().find(|c| c.is_ascii_control()) {
                return Err(format!("FAT32 卷标包含非法控制字符（U+{:04X}）", ch as u32));
            }
            if let Some(ch) = label.chars().find(|&c| {
                matches!(
                    c,
                    '*' | '?'
                        | '/'
                        | '\\'
                        | '|'
                        | '.'
                        | ','
                        | ';'
                        | ':'
                        | '+'
                        | '='
                        | '['
                        | ']'
                        | '<'
                        | '>'
                        | '"'
                )
            }) {
                return Err(format!("FAT32 卷标包含非法字符 `{ch}`"));
            }
            if label.len() > 11 {
                return Err(format!(
                    "FAT32 卷标长度超出限制（当前 {} 字节，最多允许 11 个 ASCII 字符）",
                    label.len()
                ));
            }
            Ok(label.to_ascii_uppercase())
        }
    }
}

fn parse_drive_letter_char(raw: &str, allow_device_prefix: bool) -> Option<char> {
    let mut s = raw.trim();
    if allow_device_prefix {
        s = s
            .strip_prefix(r"\\?\")
            .or_else(|| s.strip_prefix(r"\\.\"))
            .or_else(|| s.strip_prefix("//?/"))
            .or_else(|| s.strip_prefix("//./"))
            .unwrap_or(s);
    }
    s = s
        .strip_suffix('\\')
        .or_else(|| s.strip_suffix('/'))
        .unwrap_or(s);
    s = s.strip_suffix(':').unwrap_or(s);
    let bytes = s.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Canonicalizes a drive letter (`"d"`, `"D:"`, `"d:\\"`) into `"D:"`.
pub fn canonicalize_drive_letter(raw: &str) -> Option<String> {
    parse_drive_letter_char(raw, false).map(|ch| format!("{ch}:"))
}

/// Validates that `letter` is a safe assignable Windows drive letter in `D:`..=`Z:`,
/// permanently rejecting `A:`/`B:`/`C:` and any letter occupied in either the standard user
/// session or the elevated admin session (Split-Token awareness).
pub fn validate_assignable_drive_letter(
    letter: &str,
    user_occupied: &[String],
    admin_occupied: &[String],
) -> Result<String, String> {
    let ch = parse_drive_letter_char(letter, false)
        .ok_or_else(|| format!("盘符格式非法：{letter:?}（仅支持单个英文字母如 D 或 D:）"))?;
    if matches!(ch, 'A'..='C') {
        return Err(format!("盘符 {ch}: 属于系统保留盘符，永久禁止分配或改写"));
    }
    let canonical = format!("{ch}:");
    if user_occupied
        .iter()
        .filter_map(|s| parse_drive_letter_char(s, true))
        .any(|occ| occ == ch)
    {
        return Err(format!("盘符 {canonical} 已被当前用户会话占用"));
    }
    if admin_occupied
        .iter()
        .filter_map(|s| parse_drive_letter_char(s, true))
        .any(|occ| occ == ch)
    {
        return Err(format!("盘符 {canonical} 已被管理员会话占用（Split-Token 冲突）"));
    }
    Ok(canonical)
}

/// Validates alignment, filesystem minimum/maximum sizes, and GPT/MBR boundary invariants
/// for a proposed new partition before any disk-write plan is constructed.
pub fn validate_new_partition_geometry(input: &NewPartitionGeometryInput) -> Result<(), String> {
    let sec = u64::from(
        sanitize_sector_size(input.logical_sector_size)
            .ok_or_else(|| format!("不支持的逻辑扇区大小：{} 字节", input.logical_sector_size))?,
    );
    if input.partition_length == 0 {
        return Err("新建分区长度必须大于 0".to_string());
    }
    if input.starting_offset < ONE_MIB || !input.starting_offset.is_multiple_of(ONE_MIB) {
        return Err(format!(
            "新建分区起始偏移（{} 字节）必须 >= 1 MiB 且按 1 MiB 对齐",
            input.starting_offset
        ));
    }
    if !input.partition_length.is_multiple_of(ONE_MIB) {
        return Err(format!(
            "新建分区长度（{} 字节）必须按 1 MiB 对齐",
            input.partition_length
        ));
    }
    let end = input
        .starting_offset
        .checked_add(input.partition_length)
        .ok_or_else(|| "新建分区结束偏移溢出".to_string())?;
    if end > input.disk_length_bytes {
        return Err(format!(
            "新建分区超出物理磁盘总长度（分区末尾 {end} > 磁盘长度 {}）",
            input.disk_length_bytes
        ));
    }

    if let Some(fs) = input.filesystem {
        match fs {
            TargetFileSystem::Ntfs | TargetFileSystem::ExFat => {
                if input.partition_length < MIN_NTFS_EXFAT_PARTITION_BYTES {
                    return Err(format!(
                        "{fs:?} 分区最小长度需为 16 MiB（当前 {} 字节）",
                        input.partition_length
                    ));
                }
            }
            TargetFileSystem::Fat32 => {
                let min_bytes = if input.logical_sector_size == 4096 {
                    MIN_FAT32_4KN_PARTITION_BYTES
                } else {
                    MIN_FAT32_512B_PARTITION_BYTES
                };
                if input.partition_length < min_bytes {
                    return Err(format!(
                        "在 {}B 逻辑扇区下，FAT32 分区最小长度需为 {} MiB（当前 {} 字节）",
                        input.logical_sector_size,
                        min_bytes / ONE_MIB,
                        input.partition_length
                    ));
                }
                if input.partition_length > MAX_FAT32_PARTITION_BYTES {
                    return Err(format!(
                        "FAT32 分区最大长度不得超过 32 GiB（当前 {} 字节）",
                        input.partition_length
                    ));
                }
            }
        }
    }

    let start_lba = input.starting_offset / sec;
    let sector_count = input.partition_length / sec;
    let end_lba = start_lba
        .checked_add(
            sector_count
                .checked_sub(1)
                .ok_or_else(|| "新建分区扇区数必须大于 0".to_string())?,
        )
        .ok_or_else(|| "新建分区结束 LBA 溢出".to_string())?;

    match input.partition_style {
        PartitionStyle::Gpt => {
            let first = input
                .gpt_first_usable_lba
                .ok_or_else(|| "GPT 新建分区缺少 first_usable_lba 元数据".to_string())?;
            let last = input
                .gpt_last_usable_lba
                .ok_or_else(|| "GPT 新建分区缺少 last_usable_lba 元数据".to_string())?;
            if first > last {
                return Err(format!(
                    "GPT 可用 LBA 范围非法：first_usable_lba ({first}) > last_usable_lba ({last})"
                ));
            }
            if start_lba < first || end_lba > last {
                return Err(format!(
                    "GPT 新建分区 LBA 区间 [{start_lba}, {end_lba}] 超出可用范围 [{first}, {last}]"
                ));
            }
        }
        PartitionStyle::Mbr => {
            if input.logical_sector_size != 512 {
                return Err(format!(
                    "MBR 分区表仅支持 512B 逻辑扇区（当前 {}B）",
                    input.logical_sector_size
                ));
            }
            if input.existing_mbr_slot_count >= MAX_MBR_PRIMARY_SLOTS {
                return Err(format!(
                    "MBR 主分区槽位已满（已有 {} 个，最多 4 个）",
                    input.existing_mbr_slot_count
                ));
            }
            let max_lba = u64::from(u32::MAX);
            if start_lba > max_lba || sector_count > max_lba || end_lba > max_lba {
                return Err(format!(
                    "MBR 分区 LBA/扇区数超出 32 位上限 u32::MAX（start={start_lba}, count={sector_count}, end={end_lba}）"
                ));
            }
        }
        PartitionStyle::Raw | PartitionStyle::Unknown => {
            return Err("目标磁盘尚未初始化为 GPT 或 MBR 分区表，禁止直接新建分区".to_string());
        }
    }

    Ok(())
}
