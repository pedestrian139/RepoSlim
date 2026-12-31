use serde::{Deserialize, Serialize};

use crate::recovery::image::partition::crc32_ieee;

mod gpt_attributes_serde {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("0x{value:016x}"))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GptAttributesVisitor;

        impl<'de> Visitor<'de> for GptAttributesVisitor {
            type Value = u64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a u64 integer or hex/decimal string for gptAttributes")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let trimmed = v.trim();
                if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                        .map_err(|_| E::custom(format!("invalid hex gptAttributes: {v}")))
                } else {
                    trimmed
                        .parse::<u64>()
                        .map_err(|_| E::custom(format!("invalid decimal gptAttributes: {v}")))
                }
            }
        }

        deserializer.deserialize_any(GptAttributesVisitor)
    }
}

pub const DEFAULT_ALIGNMENT_UNIT_BYTES: u32 = 4096;
pub const VOLUME_IS_DIRTY_FLAG: u32 = 0x0000_0001;
pub const BITLOCKER_OEM_ID: &[u8; 8] = b"-FVE-FS-";
pub const DISK_ATTR_OFFLINE: u64 = 0x0000_0000_0000_0001;
pub const DISK_ATTR_READ_ONLY: u64 = 0x0000_0000_0000_0002;
pub const FVE_E_LOCKED_VOLUME_ERR: u32 = 0x8031_0000;

/// BitLocker / Windows Device Encryption detection state for a volume or partition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitLockerStatus {
    /// Raw on-disk boot sector was readable and did not carry `-FVE-FS-`.
    NotEncrypted,
    /// On-disk boot sector carries `-FVE-FS-` while the mounted volume exposes a readable
    /// filesystem (e.g. Win11 Auto Device Encryption unlocked in-flight by `fvevol.sys`).
    Unlocked,
    /// Volume is BitLocker-encrypted and currently locked.
    Locked,
    /// Unable to confirm encryption state (e.g. non-elevated raw-disk access denied).
    #[default]
    Unknown,
}

/// Read-only disk attributes queried from `IOCTL_DISK_GET_DISK_ATTRIBUTES` and bus descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskAttributesInfo {
    #[serde(default)]
    pub is_read_only: bool,
    #[serde(default)]
    pub is_offline: bool,
    #[serde(default)]
    pub is_storage_spaces: bool,
    #[serde(default)]
    pub is_virtual_disk: bool,
    #[serde(default)]
    pub raw_attributes: Option<u64>,
}

/// 5-tuple hardware identity fingerprint for a physical disk (reusable by Stage 2/3 pre-commit
/// verification to detect disk swaps or external partition-table mutations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskHardwareFingerprint {
    pub serial_number: Option<String>,
    pub disk_length_bytes: u64,
    pub partition_style: PartitionTableStyle,
    /// MBR 32-bit signature (`"0xAABBCCDD"`) or GPT Disk GUID (`"xxxxxxxx-xxxx-..."`).
    pub disk_id: Option<String>,
    /// Lowercase hex SHA-256 of the raw unfiltered `DRIVE_LAYOUT_INFORMATION_EX` bytes.
    pub raw_layout_sha256: String,
}

/// Single unfiltered entry extracted from raw `DRIVE_LAYOUT_INFORMATION_EX` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPartitionEntryInfo {
    pub partition_style: PartitionTableStyle,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub partition_number: u32,
    pub mbr_type: Option<u8>,
    pub mbr_boot_indicator: bool,
    pub gpt_type_guid: Option<(u32, u16, u16, [u8; 8])>,
    pub gpt_partition_id: Option<(u32, u16, u16, [u8; 8])>,
    pub gpt_attributes: u64,
}

/// Unfiltered parsed view of raw `DRIVE_LAYOUT_INFORMATION_EX` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRawDriveLayout {
    pub table_style: PartitionTableStyle,
    pub partition_count: u32,
    pub disk_id: Option<String>,
    pub raw_layout_sha256: String,
    pub entries: Vec<RawPartitionEntryInfo>,
    pub has_ldm_partition: bool,
    pub gpt_usable_start_bytes: Option<u64>,
    pub gpt_usable_end_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionTableStyle {
    #[serde(rename = "GPT")]
    Gpt,
    #[serde(rename = "MBR")]
    Mbr,
    #[serde(rename = "RAW")]
    Raw,
    #[serde(rename = "Unknown")]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionLayoutStatus {
    Available,
    RequiresElevation,
    Unsupported,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlignmentStatus {
    Aligned,
    Misaligned,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyBitStatus {
    Clean,
    Dirty,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirtyQueryFailure {
    AccessDenied,
    Unsupported,
    ShortRead,
    IoError(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountedVolumeInfo {
    pub drive_letter: String,
    pub volume_label: Option<String>,
    pub filesystem: Option<String>,
    pub dirty_bit: DirtyBitStatus,
    pub dirty_note: Option<String>,
    pub chkdsk_command: Option<String>,
    #[serde(default)]
    pub volume_guid: Option<String>,
    #[serde(default)]
    pub mount_points: Vec<String>,
    #[serde(default)]
    pub has_drive_letter: bool,
    #[serde(default)]
    pub is_spanned: bool,
    #[serde(default)]
    pub extent_count: u32,
    #[serde(default)]
    pub bitlocker_status: BitLockerStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPartitionEntry {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub size_bytes: u64,
    pub type_label: String,
    pub drive_letter: Option<String>,
    pub volume_label: Option<String>,
    pub filesystem: Option<String>,
    pub alignment_status: AlignmentStatus,
    pub alignment_unit_bytes: u32,
    pub dirty_bit: DirtyBitStatus,
    pub dirty_note: Option<String>,
    pub chkdsk_command: Option<String>,
    #[serde(default)]
    pub volume_guid: Option<String>,
    #[serde(default)]
    pub mount_points: Vec<String>,
    #[serde(default)]
    pub is_spanned: bool,
    #[serde(default)]
    pub bitlocker_status: BitLockerStatus,
    #[serde(default)]
    pub is_ldm_dynamic: bool,
    #[serde(default)]
    pub mbr_type: Option<u8>,
    #[serde(default)]
    pub mbr_boot_indicator: bool,
    #[serde(default)]
    pub gpt_type_guid: Option<String>,
    #[serde(default, with = "gpt_attributes_serde")]
    pub gpt_attributes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPartitionLayout {
    pub status: PartitionLayoutStatus,
    pub table_style: PartitionTableStyle,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub alignment_unit_bytes: u32,
    pub status_note: Option<String>,
    pub partitions: Vec<DiskPartitionEntry>,
    pub volumes: Vec<MountedVolumeInfo>,
    #[serde(default)]
    pub is_hybrid_mbr: bool,
    #[serde(default)]
    pub is_ldm_dynamic: bool,
    #[serde(default)]
    pub has_spanned_volume: bool,
    #[serde(default)]
    pub disk_attributes: DiskAttributesInfo,
    #[serde(default)]
    pub hardware_fingerprint: Option<DiskHardwareFingerprint>,
    #[serde(default)]
    pub usable_start_bytes: Option<u64>,
    #[serde(default)]
    pub usable_end_bytes: Option<u64>,
}

impl DiskPartitionLayout {
    pub fn unsupported() -> Self {
        Self {
            status: PartitionLayoutStatus::Unsupported,
            table_style: PartitionTableStyle::Unknown,
            logical_sector_size: None,
            physical_sector_size: None,
            alignment_unit_bytes: DEFAULT_ALIGNMENT_UNIT_BYTES,
            status_note: Some("当前平台暂不支持原生分区布局与卷脏位只读检查".to_string()),
            partitions: Vec::new(),
            volumes: Vec::new(),
            is_hybrid_mbr: false,
            is_ldm_dynamic: false,
            has_spanned_volume: false,
            disk_attributes: DiskAttributesInfo::default(),
            hardware_fingerprint: None,
            usable_start_bytes: None,
            usable_end_bytes: None,
        }
    }

    pub fn requires_elevation(
        logical_sector_size: Option<u32>,
        physical_sector_size: Option<u32>,
        volumes: Vec<MountedVolumeInfo>,
    ) -> Self {
        let has_spanned_volume = volumes.iter().any(|v| v.is_spanned);
        Self {
            status: PartitionLayoutStatus::RequiresElevation,
            table_style: PartitionTableStyle::Unknown,
            logical_sector_size,
            physical_sector_size,
            alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
            status_note: Some("需管理员权限查看分区布局".to_string()),
            partitions: Vec::new(),
            volumes,
            is_hybrid_mbr: false,
            is_ldm_dynamic: false,
            has_spanned_volume,
            disk_attributes: DiskAttributesInfo::default(),
            hardware_fingerprint: None,
            usable_start_bytes: None,
            usable_end_bytes: None,
        }
    }

    pub fn unavailable(
        note: impl Into<String>,
        logical_sector_size: Option<u32>,
        physical_sector_size: Option<u32>,
        volumes: Vec<MountedVolumeInfo>,
    ) -> Self {
        let has_spanned_volume = volumes.iter().any(|v| v.is_spanned);
        Self {
            status: PartitionLayoutStatus::Unavailable,
            table_style: PartitionTableStyle::Unknown,
            logical_sector_size,
            physical_sector_size,
            alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
            status_note: Some(note.into()),
            partitions: Vec::new(),
            volumes,
            is_hybrid_mbr: false,
            is_ldm_dynamic: false,
            has_spanned_volume,
            disk_attributes: DiskAttributesInfo::default(),
            hardware_fingerprint: None,
            usable_start_bytes: None,
            usable_end_bytes: None,
        }
    }
}

/// Accept only power-of-two sector sizes in `[512, 4096]` bytes (matching `diskops-proto`).
pub fn sanitize_sector_size(bytes: u32) -> Option<u32> {
    if (512..=4096).contains(&bytes) && bytes.is_power_of_two() {
        Some(bytes)
    } else {
        None
    }
}

fn parse_validated_gpt_usable_lbas(lba1: &[u8], logical_sector_size: u32) -> Option<(u64, u64, u64)> {
    let sec = u64::from(sanitize_sector_size(logical_sector_size)?);
    if lba1.len() < 92 || &lba1[0..8] != b"EFI PART" {
        return None;
    }
    let header_size = u32::from_le_bytes(lba1[12..16].try_into().ok()?) as usize;
    if !(92..=lba1.len()).contains(&header_size) {
        return None;
    }
    let stored_crc = u32::from_le_bytes(lba1[16..20].try_into().ok()?);
    let mut crc_buf = lba1[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    if crc32_ieee(&crc_buf) != stored_crc {
        return None;
    }
    let first_usable_lba = u64::from_le_bytes(lba1[40..48].try_into().ok()?);
    let last_usable_lba = u64::from_le_bytes(lba1[48..56].try_into().ok()?);
    Some((sec, first_usable_lba, last_usable_lba))
}

/// Computes the inclusive GPT usable byte floor `first_usable_lba * logical_sector_size`
/// from a validated primary GPT header (LBA 1). Returns `None` on invalid signature/CRC/bounds.
pub fn parse_gpt_usable_start_bytes(
    lba1: &[u8],
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Option<u64> {
    let (sec, first_usable_lba, last_usable_lba) =
        parse_validated_gpt_usable_lbas(lba1, logical_sector_size)?;
    if first_usable_lba == 0 || first_usable_lba > last_usable_lba {
        return None;
    }
    let start = first_usable_lba.checked_mul(sec)?;
    (start > 0 && start <= disk_length_bytes).then_some(start)
}

/// Computes the exclusive GPT usable byte ceiling `(last_usable_lba + 1) * logical_sector_size`
/// from a validated primary GPT header (LBA 1). Returns `None` on invalid signature/CRC/bounds.
pub fn parse_gpt_usable_end_bytes(
    lba1: &[u8],
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Option<u64> {
    let (sec, _, last_usable_lba) = parse_validated_gpt_usable_lbas(lba1, logical_sector_size)?;
    let end = last_usable_lba.checked_add(1)?.checked_mul(sec)?;
    (end > 0 && end <= disk_length_bytes).then_some(end)
}

/// Effective alignment unit: `max(4096, sanitized physical sector size up to 64 KiB)`.
pub fn resolve_alignment_unit(physical_sector_size: Option<u32>) -> u32 {
    physical_sector_size
        .filter(|&sz| (DEFAULT_ALIGNMENT_UNIT_BYTES..=65_536).contains(&sz) && sz.is_power_of_two())
        .unwrap_or(DEFAULT_ALIGNMENT_UNIT_BYTES)
}

/// Evaluate 4K / physical-sector alignment strictly from partition byte offset.
pub fn evaluate_partition_alignment(
    starting_offset: u64,
    physical_sector_size: Option<u32>,
) -> (AlignmentStatus, u32) {
    let align_unit = resolve_alignment_unit(physical_sector_size);
    if starting_offset == 0 {
        return (AlignmentStatus::Unknown, align_unit);
    }
    if starting_offset.is_multiple_of(u64::from(align_unit)) {
        (AlignmentStatus::Aligned, align_unit)
    } else {
        (AlignmentStatus::Misaligned, align_unit)
    }
}

/// Parse `FSCTL_IS_VOLUME_DIRTY` output flags into strict 3-state status.
/// Failures always yield `DirtyBitStatus::Unknown` and never default to `Clean`.
pub fn parse_dirty_bit_flags(
    result: Result<u32, DirtyQueryFailure>,
) -> (DirtyBitStatus, Option<String>) {
    match result {
        Ok(flags) if (flags & VOLUME_IS_DIRTY_FLAG) != 0 => (
            DirtyBitStatus::Dirty,
            Some("文件系统脏位（Dirty Bit）已置位，建议手动使用只读 chkdsk 命令排查".to_string()),
        ),
        Ok(_) => (DirtyBitStatus::Clean, None),
        Err(DirtyQueryFailure::AccessDenied) => (
            DirtyBitStatus::Unknown,
            Some("需管理员权限读取文件系统脏位".to_string()),
        ),
        Err(DirtyQueryFailure::Unsupported) => (
            DirtyBitStatus::Unknown,
            Some("当前文件系统或卷不支持脏位查询".to_string()),
        ),
        Err(DirtyQueryFailure::ShortRead | DirtyQueryFailure::IoError(_)) => (
            DirtyBitStatus::Unknown,
            Some("无法读取文件系统脏位状态".to_string()),
        ),
    }
}

/// Build a strictly read-only `chkdsk X:` command (never `/f`, `/r`, or `/x`).
pub fn build_readonly_chkdsk_command(drive_letter: &str) -> Option<String> {
    let trimmed = drive_letter.trim();
    let trimmed = trimmed.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    let letter = match bytes {
        [ch] if ch.is_ascii_alphabetic() => (*ch as char).to_ascii_uppercase(),
        [ch, b':'] if ch.is_ascii_alphabetic() => (*ch as char).to_ascii_uppercase(),
        _ => return None,
    };
    Some(format!("chkdsk {letter}:"))
}

pub fn map_partition_style(style_raw: u32) -> PartitionTableStyle {
    match style_raw {
        0 => PartitionTableStyle::Mbr,
        1 => PartitionTableStyle::Gpt,
        2 => PartitionTableStyle::Raw,
        _ => PartitionTableStyle::Unknown,
    }
}

pub fn classify_gpt_partition_type(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> &'static str {
    match (data1, data2, data3, data4) {
        (0xC12A_7328, 0xF81F, 0x11D2, [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]) => {
            "EFI 系统分区"
        }
        (0xE3C9_E316, 0x0B5C, 0x4DB8, [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE]) => {
            "MSR 保留分区"
        }
        (0xEBD0_A0A2, 0xB9E5, 0x4433, [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]) => {
            "基本数据分区"
        }
        (0xDE94_BBA4, 0x06D1, 0x4D40, [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC]) => {
            "恢复分区"
        }
        (0x5808_C8AA, 0x7E8F, 0x42E0, [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]) => {
            "LDM 元数据"
        }
        (0xAF9B_60A0, 0x1431, 0x4F62, [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD]) => {
            "动态数据分区"
        }
        (0x0FC6_3DAF, 0x8483, 0x4772, [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]) => {
            "Linux 文件系统"
        }
        (0x0657_FD6D, 0xA4AB, 0x43C4, [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F]) => {
            "Linux Swap"
        }
        (0x7C34_57EF, 0x0000, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]) => {
            "Apple APFS"
        }
        _ => "其他 GPT 分区",
    }
}

pub fn is_mbr_extended_container(partition_type: u8) -> bool {
    matches!(partition_type, 0x05 | 0x0F | 0x85)
}

pub fn is_mbr_ldm_type(partition_type: u8) -> bool {
    partition_type == 0x42
}

pub fn is_gpt_ldm_type(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> bool {
    matches!(
        (data1, data2, data3, data4),
        (
            0x5808_C8AA,
            0x7E8F,
            0x42E0,
            [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]
        ) | (
            0xAF9B_60A0,
            0x1431,
            0x4F62,
            [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD]
        )
    )
}

pub fn classify_mbr_partition_type(partition_type: u8) -> String {
    match partition_type {
        0x07 => "基本数据 (NTFS/exFAT)".to_string(),
        0x0B | 0x0C => "FAT32".to_string(),
        0x01 | 0x04 | 0x06 | 0x0E => "FAT16/FAT12".to_string(),
        0x27 => "恢复分区".to_string(),
        0x42 => "LDM 动态磁盘 (0x42)".to_string(),
        0x83 => "Linux 文件系统".to_string(),
        0x82 => "Linux Swap".to_string(),
        0xEF => "EFI 系统分区".to_string(),
        0xEE => "GPT 保护分区".to_string(),
        other => format!("MBR 分区 (0x{other:02X})"),
    }
}

/// Checks whether a partition/volume first sector begins with the BitLocker `-FVE-FS-` OEM ID
/// at bytes `3..11`.
pub fn boot_sector_has_bitlocker_signature(boot_sector: &[u8]) -> bool {
    boot_sector
        .get(3..11)
        .is_some_and(|oem| oem == BITLOCKER_OEM_ID)
}

/// Pure-Rust classifier combining raw on-disk partition sector 0, `GetVolumeInformationW`
/// filesystem string, and Win32 volume error code to distinguish Unlocked BitLocker (Win11
/// Auto Device Encryption where `GetVolumeInformationW` still reports `NTFS`), Locked BitLocker,
/// NotEncrypted, and Unknown (never falsely reports `NotEncrypted` on access denied).
pub fn classify_bitlocker_status(
    raw_partition_boot_sector: Option<&[u8]>,
    mounted_filesystem: Option<&str>,
    volume_error: Option<u32>,
    raw_read_access_denied: bool,
) -> BitLockerStatus {
    if volume_error == Some(FVE_E_LOCKED_VOLUME_ERR) {
        return BitLockerStatus::Locked;
    }

    if let Some(sector) = raw_partition_boot_sector {
        if boot_sector_has_bitlocker_signature(sector) {
            let has_mounted_fs = mounted_filesystem.is_some_and(|fs| !fs.trim().is_empty());
            return if has_mounted_fs {
                BitLockerStatus::Unlocked
            } else {
                BitLockerStatus::Locked
            };
        }
        return BitLockerStatus::NotEncrypted;
    }

    if raw_read_access_denied {
        return BitLockerStatus::Unknown;
    }
    BitLockerStatus::Unknown
}

/// Parses a Windows `MULTI_SZ` UTF-16 buffer (double-NUL terminated list of mount paths from
/// `GetVolumePathNamesForVolumeNameW`) strictly within slice bounds.
pub fn parse_multi_sz_wide(buf: &[u16]) -> Vec<String> {
    let mut results = Vec::new();
    let mut cursor = 0usize;
    while cursor < buf.len() {
        let Some(rel_nul) = buf[cursor..].iter().position(|&c| c == 0) else {
            let tail = String::from_utf16_lossy(&buf[cursor..]).trim().to_string();
            if !tail.is_empty() {
                results.push(tail);
            }
            break;
        };
        if rel_nul == 0 {
            break;
        }
        let item = String::from_utf16_lossy(&buf[cursor..cursor + rel_nul])
            .trim()
            .to_string();
        if !item.is_empty() {
            results.push(item);
        }
        cursor = cursor.saturating_add(rel_nul).saturating_add(1);
    }
    results
}

/// Formats a stable, globally unique display label for a letterless, unmounted volume
/// (`\\?\Volume{11223344-...}\` -> `"无盘符卷 (11223344)"`) so UI tables keyed by
/// `driveLetter` never suffer duplicate-key collisions when multiple hidden volumes exist.
pub fn format_letterless_volume_display(volume_guid: &str) -> String {
    if let Some(open) = volume_guid.find('{') {
        let rest = &volume_guid[open + 1..];
        let short: String = rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .take(8)
            .collect();
        if !short.is_empty() {
            return format!("无盘符卷 ({short})");
        }
    }
    "无盘符卷".to_string()
}

/// Extracts `"X:"` if `mount_point` is a drive-letter root (`"C:\\"` or `"C:"`), otherwise `None`
/// (e.g. folder mount point `"C:\\mnt\\vol\\"` returns `None`).
pub fn extract_root_drive_letter(mount_point: &str) -> Option<String> {
    let trimmed = mount_point.trim();
    let bytes = trimmed.as_bytes();
    match bytes {
        [ch, b':'] | [ch, b':', b'\\'] | [ch, b':', b'/'] if ch.is_ascii_alphabetic() => {
            Some(format!("{}:", (*ch as char).to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// Detects a Hybrid MBR: LBA 0 carries `[0x55, 0xAA]`, contains BOTH a `0xEE` protective slot
/// AND at least one other non-zero partition type slot, AND LBA 1 carries a valid `EFI PART`
/// GPT header passing IEEE CRC-32 validation.
pub fn detect_hybrid_mbr(mbr_lba0: &[u8], gpt_lba1: Option<&[u8]>) -> bool {
    if mbr_lba0.len() < 512 || mbr_lba0[510..512] != [0x55, 0xAA] {
        return false;
    }
    let mut has_ee = false;
    let mut has_other_nonzero = false;
    for slot in 0..4usize {
        let base = 446 + slot * 16;
        let part_type = mbr_lba0[base + 4];
        if part_type == 0xEE {
            has_ee = true;
        } else if part_type != 0x00 {
            has_other_nonzero = true;
        }
    }
    if !(has_ee && has_other_nonzero) {
        return false;
    }

    let Some(hdr) = gpt_lba1 else {
        return false;
    };
    if hdr.len() < 92 || &hdr[0..8] != b"EFI PART" {
        return false;
    }
    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if !(92..=hdr.len()).contains(&header_size) {
        return false;
    }
    let stored_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    crc32_ieee(&crc_buf) == stored_crc
}

/// Formats a Windows mixed-endian GUID into canonical lowercase RFC 4122 hyphenated form.
pub fn format_guid_rfc4122(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> String {
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        data4[0], data4[1], data4[2], data4[3], data4[4], data4[5], data4[6], data4[7]
    )
}

/// Computes lowercase hex SHA-256 digest of arbitrary bytes (delegated to `diskops-proto`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    diskops_proto::compute_raw_layout_sha256(bytes)
}

/// Normalizes a hardware serial string identically to `diskops-proto::normalize_disk_serial`:
/// trims surrounding whitespace and converts empty strings to `None`.
pub fn normalize_serial_number(raw: Option<String>) -> Option<String> {
    diskops_proto::normalize_disk_serial(raw.as_deref())
}

/// Builds the 5-tuple hardware fingerprint for a physical disk.
pub fn build_hardware_fingerprint(
    serial_number: Option<String>,
    disk_length_bytes: u64,
    parsed_layout: &ParsedRawDriveLayout,
) -> DiskHardwareFingerprint {
    DiskHardwareFingerprint {
        serial_number: normalize_serial_number(serial_number),
        disk_length_bytes,
        partition_style: parsed_layout.table_style,
        disk_id: parsed_layout.disk_id.clone(),
        raw_layout_sha256: parsed_layout.raw_layout_sha256.clone(),
    }
}

/// Builds a 5-tuple `DiskHardwareFingerprint` ONLY when `exact_disk_length_bytes` comes from an
/// authoritative exact-length Win32 IOCTL (`Some(len)` with `len > 0`) AND covers every parsed
/// partition (`starting_offset + partition_length <= len`).
/// Refuses to mint a guaranteed-mismatch fingerprint from volume-sum or CHS fallbacks.
pub fn try_build_verified_hardware_fingerprint(
    serial_number: Option<String>,
    exact_disk_length_bytes: Option<u64>,
    parsed_layout: &ParsedRawDriveLayout,
) -> Option<DiskHardwareFingerprint> {
    let exact_len = exact_disk_length_bytes.filter(|&len| len > 0)?;
    let max_partition_end = parsed_layout
        .entries
        .iter()
        .filter(|e| e.partition_length > 0)
        .filter_map(|e| e.starting_offset.checked_add(e.partition_length))
        .max()
        .unwrap_or(0);
    if exact_len < max_partition_end {
        return None;
    }
    Some(build_hardware_fingerprint(
        serial_number,
        exact_len,
        parsed_layout,
    ))
}

/// Parses raw unfiltered Windows `DRIVE_LAYOUT_INFORMATION_EX` bytes in pure Rust (safe on all
/// platforms, zero `unsafe` pointer arithmetic).
///
/// Exact x64/x86/arm64 Windows ABI layout (verified by static `offset_of!`/`size_of` assertions
/// in `win_ioctl::tests`):
/// - `0..4`: `PartitionStyle: u32`
/// - `4..8`: `PartitionCount: u32`
/// - `8..48`: `DRIVE_LAYOUT_INFORMATION_MBR` (`Signature: u32` at 8..12) or
///   `DRIVE_LAYOUT_INFORMATION_GPT` (`DiskId: GUID` at 8..24)
/// - `48..`: `PartitionEntry[PartitionCount]`, each 144 bytes (`PARTITION_INFORMATION_EX`).
pub fn parse_raw_drive_layout_ex_bytes(raw: &[u8]) -> Option<ParsedRawDriveLayout> {
    const HEADER_SIZE: usize = 48;
    const ENTRY_SIZE: usize = 144;
    if raw.len() < HEADER_SIZE {
        return None;
    }

    let style_raw = u32::from_le_bytes(raw[0..4].try_into().ok()?);
    let partition_count = u32::from_le_bytes(raw[4..8].try_into().ok()?);
    let table_style = map_partition_style(style_raw);

    let disk_id = match table_style {
        PartitionTableStyle::Mbr => {
            let sig = u32::from_le_bytes(raw[8..12].try_into().ok()?);
            Some(format!("0x{sig:08X}"))
        }
        PartitionTableStyle::Gpt => {
            let d1 = u32::from_le_bytes(raw[8..12].try_into().ok()?);
            let d2 = u16::from_le_bytes(raw[12..14].try_into().ok()?);
            let d3 = u16::from_le_bytes(raw[14..16].try_into().ok()?);
            let d4: [u8; 8] = raw[16..24].try_into().ok()?;
            Some(format_guid_rfc4122(d1, d2, d3, d4))
        }
        _ => None,
    };

    let (gpt_usable_start_bytes, gpt_usable_end_bytes) = if table_style == PartitionTableStyle::Gpt {
        let start_usable = i64::from_le_bytes(raw[24..32].try_into().ok()?);
        let usable_len = i64::from_le_bytes(raw[32..40].try_into().ok()?);
        let start = (start_usable > 0)
            .then(|| u64::try_from(start_usable).ok())
            .flatten();
        let end = if start_usable > 0 && usable_len > 0 {
            start
                .zip(u64::try_from(usable_len).ok())
                .and_then(|(s, l)| s.checked_add(l))
        } else {
            None
        };
        (start, end)
    } else {
        (None, None)
    };

    let max_fit = raw.len().saturating_sub(HEADER_SIZE) / ENTRY_SIZE;
    let count = usize::try_from(partition_count).ok()?;
    if count > max_fit {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut has_ldm_partition = false;

    for i in 0..count {
        let base = HEADER_SIZE.checked_add(i.checked_mul(ENTRY_SIZE)?)?;
        let slice = raw.get(base..base.checked_add(ENTRY_SIZE)?)?;

        let entry_style_raw = u32::from_le_bytes(slice[0..4].try_into().ok()?);
        let entry_style = map_partition_style(entry_style_raw);
        let starting_offset_i64 = i64::from_le_bytes(slice[8..16].try_into().ok()?);
        let partition_length_i64 = i64::from_le_bytes(slice[16..24].try_into().ok()?);
        let partition_number = u32::from_le_bytes(slice[24..28].try_into().ok()?);

        let starting_offset = u64::try_from(starting_offset_i64).unwrap_or(0);
        let partition_length = u64::try_from(partition_length_i64).unwrap_or(0);

        let mut mbr_type = None;
        let mut mbr_boot_indicator = false;
        let mut gpt_type_guid = None;
        let mut gpt_partition_id = None;
        let mut gpt_attributes = 0u64;

        match entry_style {
            PartitionTableStyle::Mbr => {
                let pty = slice[32];
                mbr_type = Some(pty);
                mbr_boot_indicator = slice[33] != 0;
                if is_mbr_ldm_type(pty) && partition_length > 0 {
                    has_ldm_partition = true;
                }
            }
            PartitionTableStyle::Gpt => {
                let t1 = u32::from_le_bytes(slice[32..36].try_into().ok()?);
                let t2 = u16::from_le_bytes(slice[36..38].try_into().ok()?);
                let t3 = u16::from_le_bytes(slice[38..40].try_into().ok()?);
                let t4: [u8; 8] = slice[40..48].try_into().ok()?;
                let id1 = u32::from_le_bytes(slice[48..52].try_into().ok()?);
                let id2 = u16::from_le_bytes(slice[52..54].try_into().ok()?);
                let id3 = u16::from_le_bytes(slice[54..56].try_into().ok()?);
                let id4: [u8; 8] = slice[56..64].try_into().ok()?;
                gpt_attributes = u64::from_le_bytes(slice[64..72].try_into().ok()?);
                gpt_type_guid = Some((t1, t2, t3, t4));
                gpt_partition_id = Some((id1, id2, id3, id4));
                if is_gpt_ldm_type(t1, t2, t3, t4) && partition_length > 0 {
                    has_ldm_partition = true;
                }
            }
            _ => {}
        }

        entries.push(RawPartitionEntryInfo {
            partition_style: entry_style,
            starting_offset,
            partition_length,
            partition_number,
            mbr_type,
            mbr_boot_indicator,
            gpt_type_guid,
            gpt_partition_id,
            gpt_attributes,
        });
    }

    Some(ParsedRawDriveLayout {
        table_style,
        partition_count,
        disk_id,
        raw_layout_sha256: diskops_proto::compute_raw_layout_sha256(raw),
        entries,
        has_ldm_partition,
        gpt_usable_start_bytes,
        gpt_usable_end_bytes,
    })
}

pub fn classify_layout_error(
    err_code: u32,
    logical_sector_size: Option<u32>,
    physical_sector_size: Option<u32>,
    volumes: Vec<MountedVolumeInfo>,
) -> DiskPartitionLayout {
    match err_code {
        5 => DiskPartitionLayout::requires_elevation(
            logical_sector_size,
            physical_sector_size,
            volumes,
        ),
        1 | 50 => DiskPartitionLayout::unavailable(
            "当前设备不支持读取分区布局",
            logical_sector_size,
            physical_sector_size,
            volumes,
        ),
        code => DiskPartitionLayout::unavailable(
            format!("未能读取分区布局（Win32 错误码 {code}）"),
            logical_sector_size,
            physical_sector_size,
            volumes,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_boundaries_and_sector_sizes() {
        assert_eq!(
            evaluate_partition_alignment(0, None),
            (AlignmentStatus::Unknown, 4096)
        );
        assert_eq!(
            evaluate_partition_alignment(512, None),
            (AlignmentStatus::Misaligned, 4096)
        );
        assert_eq!(
            evaluate_partition_alignment(2048, None),
            (AlignmentStatus::Misaligned, 4096)
        );
        assert_eq!(
            evaluate_partition_alignment(32_256, None),
            (AlignmentStatus::Misaligned, 4096)
        );
        assert_eq!(
            evaluate_partition_alignment(4096, None),
            (AlignmentStatus::Aligned, 4096)
        );
        assert_eq!(
            evaluate_partition_alignment(1_048_576, Some(4096)),
            (AlignmentStatus::Aligned, 4096)
        );
        // 8K physical sector forces 8192 alignment unit
        assert_eq!(
            evaluate_partition_alignment(4096, Some(8192)),
            (AlignmentStatus::Misaligned, 8192)
        );
        assert_eq!(
            evaluate_partition_alignment(8192, Some(8192)),
            (AlignmentStatus::Aligned, 8192)
        );
        // Invalid sector sizes fall back to 4096
        assert_eq!(resolve_alignment_unit(Some(0)), 4096);
        assert_eq!(resolve_alignment_unit(Some(1234)), 4096);
        assert_eq!(resolve_alignment_unit(Some(512)), 4096);
    }

    #[test]
    fn dirty_bit_mask_and_unknown_degradation() {
        assert_eq!(parse_dirty_bit_flags(Ok(0x00)), (DirtyBitStatus::Clean, None));
        assert_eq!(parse_dirty_bit_flags(Ok(0x02)), (DirtyBitStatus::Clean, None));
        assert_eq!(parse_dirty_bit_flags(Ok(0x01)).0, DirtyBitStatus::Dirty);
        assert_eq!(parse_dirty_bit_flags(Ok(0x03)).0, DirtyBitStatus::Dirty);

        for failure in [
            DirtyQueryFailure::AccessDenied,
            DirtyQueryFailure::Unsupported,
            DirtyQueryFailure::ShortRead,
            DirtyQueryFailure::IoError(50),
        ] {
            let (status, note) = parse_dirty_bit_flags(Err(failure));
            assert_eq!(status, DirtyBitStatus::Unknown);
            assert!(note.is_some());
        }
    }

    #[test]
    fn readonly_chkdsk_command_validation() {
        assert_eq!(build_readonly_chkdsk_command("C:"), Some("chkdsk C:".to_string()));
        assert_eq!(build_readonly_chkdsk_command("d"), Some("chkdsk D:".to_string()));
        assert_eq!(build_readonly_chkdsk_command("e:\\"), Some("chkdsk E:".to_string()));
        assert_eq!(build_readonly_chkdsk_command("C: /f"), None);
        assert_eq!(build_readonly_chkdsk_command("C: && calc"), None);
        assert_eq!(build_readonly_chkdsk_command(""), None);
    }

    #[test]
    fn gpt_mbr_classification_and_access_denied_layout() {
        assert_eq!(map_partition_style(0), PartitionTableStyle::Mbr);
        assert_eq!(map_partition_style(1), PartitionTableStyle::Gpt);
        assert_eq!(map_partition_style(2), PartitionTableStyle::Raw);
        assert_eq!(map_partition_style(99), PartitionTableStyle::Unknown);

        assert_eq!(
            classify_gpt_partition_type(
                0xC12A_7328,
                0xF81F,
                0x11D2,
                [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]
            ),
            "EFI 系统分区"
        );
        assert_eq!(
            classify_gpt_partition_type(
                0xE3C9_E316,
                0x0B5C,
                0x4DB8,
                [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE]
            ),
            "MSR 保留分区"
        );
        assert_eq!(
            classify_gpt_partition_type(
                0xEBD0_A0A2,
                0xB9E5,
                0x4433,
                [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]
            ),
            "基本数据分区"
        );
        assert_eq!(
            classify_gpt_partition_type(
                0xDE94_BBA4,
                0x06D1,
                0x4D40,
                [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC]
            ),
            "恢复分区"
        );
        assert_eq!(classify_mbr_partition_type(0x07), "基本数据 (NTFS/exFAT)");
        assert_eq!(classify_mbr_partition_type(0x0C), "FAT32");
        assert_eq!(classify_mbr_partition_type(0x27), "恢复分区");
        assert!(is_mbr_extended_container(0x0F));

        let denied = classify_layout_error(5, Some(512), Some(4096), Vec::new());
        assert_eq!(denied.status, PartitionLayoutStatus::RequiresElevation);
        assert_eq!(
            denied.status_note.as_deref(),
            Some("需管理员权限查看分区布局")
        );
        assert!(denied.partitions.is_empty());
        assert_eq!(classify_mbr_partition_type(0x42), "LDM 动态磁盘 (0x42)");
        assert!(is_mbr_ldm_type(0x42));
        assert!(is_gpt_ldm_type(
            0x5808_C8AA,
            0x7E8F,
            0x42E0,
            [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]
        ));
        assert!(is_gpt_ldm_type(
            0xAF9B_60A0,
            0x1431,
            0x4F62,
            [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD]
        ));
    }

    #[test]
    fn bitlocker_unlocked_locked_plain_and_denied_detection() {
        let mut fve_boot = [0u8; 512];
        fve_boot[3..11].copy_from_slice(b"-FVE-FS-");
        assert!(boot_sector_has_bitlocker_signature(&fve_boot));

        // Unlocked Win11 Auto Device Encryption: GetVolumeInformationW reports "NTFS",
        // while raw disk sector 0 still carries "-FVE-FS-".
        assert_eq!(
            classify_bitlocker_status(Some(&fve_boot), Some("NTFS"), None, false),
            BitLockerStatus::Unlocked
        );
        // Locked BitLocker: "-FVE-FS-" without readable filesystem.
        assert_eq!(
            classify_bitlocker_status(Some(&fve_boot), None, None, false),
            BitLockerStatus::Locked
        );
        // Locked BitLocker reported via FVE_E_LOCKED_VOLUME without raw sector.
        assert_eq!(
            classify_bitlocker_status(None, None, Some(FVE_E_LOCKED_VOLUME_ERR), true),
            BitLockerStatus::Locked
        );
        // Plain NTFS boot sector.
        let mut ntfs_boot = [0u8; 512];
        ntfs_boot[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(
            classify_bitlocker_status(Some(&ntfs_boot), Some("NTFS"), None, false),
            BitLockerStatus::NotEncrypted
        );
        // Non-elevated access denied must degrade to Unknown, never NotEncrypted.
        assert_eq!(
            classify_bitlocker_status(None, Some("NTFS"), None, true),
            BitLockerStatus::Unknown
        );
    }

    #[test]
    fn multi_sz_and_drive_letter_extraction_boundaries() {
        let mut wide: Vec<u16> = Vec::new();
        wide.extend("C:\\".encode_utf16());
        wide.push(0);
        wide.extend("D:\\mnt\\vol1\\".encode_utf16());
        wide.push(0);
        wide.push(0);
        // Trailing garbage after double-NUL must be ignored.
        wide.extend("Z:\\garbage\\".encode_utf16());
        wide.push(0);

        let parsed = parse_multi_sz_wide(&wide);
        assert_eq!(parsed, vec!["C:\\".to_string(), "D:\\mnt\\vol1\\".to_string()]);
        assert_eq!(extract_root_drive_letter("C:\\"), Some("C:".to_string()));
        assert_eq!(extract_root_drive_letter("d:"), Some("D:".to_string()));
        assert_eq!(extract_root_drive_letter("D:\\mnt\\vol1\\"), None);
        assert!(parse_multi_sz_wide(&[0, 0]).is_empty());
        assert!(parse_multi_sz_wide(&[]).is_empty());
        assert_eq!(
            format_letterless_volume_display(
                r"\\?\Volume{a1b2c3d4-1111-2222-3333-444455556666}\"
            ),
            "无盘符卷 (a1b2c3d4)"
        );
    }

    #[test]
    fn hybrid_mbr_detection_requires_ee_plus_other_and_valid_gpt_crc() {
        let mut lba0 = [0u8; 512];
        lba0[510] = 0x55;
        lba0[511] = 0xAA;
        lba0[446 + 4] = 0xEE; // Protective slot
        lba0[446 + 16 + 4] = 0x07; // Hybrid extra NTFS slot

        let mut gpt_hdr = [0u8; 512];
        gpt_hdr[0..8].copy_from_slice(b"EFI PART");
        gpt_hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        let crc = crc32_ieee(&gpt_hdr[..92]);
        gpt_hdr[16..20].copy_from_slice(&crc.to_le_bytes());

        assert!(detect_hybrid_mbr(&lba0, Some(&gpt_hdr)));

        // Pure protective MBR (only 0xEE) is NOT hybrid.
        let mut pure_protective = lba0;
        pure_protective[446 + 16 + 4] = 0x00;
        assert!(!detect_hybrid_mbr(&pure_protective, Some(&gpt_hdr)));

        // Corrupt GPT CRC must NOT trigger false positive.
        let mut bad_gpt = gpt_hdr;
        bad_gpt[16] ^= 0xFF;
        assert!(!detect_hybrid_mbr(&lba0, Some(&bad_gpt)));
    }

    #[test]
    fn raw_drive_layout_parser_and_fingerprint_extraction() {
        // Synthetic GPT layout with 1 LDM metadata entry.
        let mut raw = vec![0u8; 48 + 144];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        raw[4..8].copy_from_slice(&1u32.to_le_bytes()); // 1 entry
        // DiskId GUID
        raw[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        raw[12..14].copy_from_slice(&0x5566u16.to_le_bytes());
        raw[14..16].copy_from_slice(&0x7788u16.to_le_bytes());
        raw[16..24].copy_from_slice(&[0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01]);

        let e = &mut raw[48..48 + 144];
        e[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT entry
        e[8..16].copy_from_slice(&1_048_576i64.to_le_bytes());
        e[16..24].copy_from_slice(&10_485_760i64.to_le_bytes());
        e[24..28].copy_from_slice(&1u32.to_le_bytes());
        // LDM Metadata GUID: 5808C8AA-7E8F-42E0-85D2-E1E90434CFB3
        e[32..36].copy_from_slice(&0x5808_C8AAu32.to_le_bytes());
        e[36..38].copy_from_slice(&0x7E8Fu16.to_le_bytes());
        e[38..40].copy_from_slice(&0x42E0u16.to_le_bytes());
        e[40..48].copy_from_slice(&[0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3]);

        let parsed = parse_raw_drive_layout_ex_bytes(&raw).expect("valid raw layout");
        assert_eq!(parsed.table_style, PartitionTableStyle::Gpt);
        assert_eq!(
            parsed.disk_id.as_deref(),
            Some("11223344-5566-7788-99aa-bbccddeeff01")
        );
        assert!(parsed.has_ldm_partition);
        assert_eq!(parsed.raw_layout_sha256.len(), 64);

        let fp = build_hardware_fingerprint(Some("SN-123".to_string()), 512_000_000_000, &parsed);
        assert_eq!(fp.serial_number.as_deref(), Some("SN-123"));
        assert_eq!(fp.disk_length_bytes, 512_000_000_000);
        assert_eq!(fp.partition_style, PartitionTableStyle::Gpt);
        assert_eq!(fp.raw_layout_sha256, parsed.raw_layout_sha256);

        // Truncated buffer must return None cleanly.
        assert!(parse_raw_drive_layout_ex_bytes(&raw[..20]).is_none());
    }

    #[test]
    fn verified_fingerprint_accepts_4gib_gpt_last_usable_lba_and_rejects_truncated_length() {
        const DISK_4GIB: u64 = 4_294_967_296;
        // Backup GPT header (1 LBA) + backup entry array (32 LBAs) = 33 * 512 = 16,896 bytes.
        const LAST_USABLE_END: u64 = DISK_4GIB - 16_896;
        const MSR_START: u64 = 17_408;
        const MSR_LEN: u64 = 16_759_808; // ~15.98 MB
        const E_START: u64 = 16 * 1024 * 1024;
        const E_LEN: u64 = 1_536 * 1024 * 1024; // 1.50 GiB
        const F_START: u64 = E_START + E_LEN;
        const F_LEN: u64 = LAST_USABLE_END - F_START;
        // Simulated approximate volume-sum fallback (~3.98 GB).
        const TRUNCATED_VOLUME_SUM: u64 = 4_273_492_480;

        let mut raw = vec![0u8; 48 + 3 * 144];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        raw[4..8].copy_from_slice(&3u32.to_le_bytes()); // 3 entries
        raw[8..12].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        raw[12..14].copy_from_slice(&0x1122u16.to_le_bytes());
        raw[14..16].copy_from_slice(&0x3344u16.to_le_bytes());
        raw[16..24].copy_from_slice(&[0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC]);

        let write_gpt = |buf: &mut [u8], idx: usize, num: u32, start: u64, len: u64| {
            let e = &mut buf[48 + idx * 144..48 + (idx + 1) * 144];
            e[0..4].copy_from_slice(&1u32.to_le_bytes());
            e[8..16].copy_from_slice(&(start as i64).to_le_bytes());
            e[16..24].copy_from_slice(&(len as i64).to_le_bytes());
            e[24..28].copy_from_slice(&num.to_le_bytes());
        };
        write_gpt(&mut raw, 0, 1, MSR_START, MSR_LEN);
        write_gpt(&mut raw, 1, 2, E_START, E_LEN);
        write_gpt(&mut raw, 2, 3, F_START, F_LEN);

        let parsed = parse_raw_drive_layout_ex_bytes(&raw).expect("valid 4GiB GPT layout");
        let fp = try_build_verified_hardware_fingerprint(
            Some("  VHDX-SN-01  ".to_string()),
            Some(DISK_4GIB),
            &parsed,
        )
        .expect("exact 4GiB length must verify");
        assert_eq!(fp.serial_number.as_deref(), Some("VHDX-SN-01"));
        assert_eq!(fp.disk_length_bytes, DISK_4GIB);
        assert_eq!(
            fp.disk_id.as_deref(),
            Some("aabbccdd-1122-3344-5566-778899aabbcc")
        );
        assert_eq!(fp.raw_layout_sha256, sha256_hex(&raw));

        // Blank serial normalizes to None identically to helper `read_ascii_at`.
        assert_eq!(normalize_serial_number(Some("   ".to_string())), None);

        // Missing or truncated volume-sum length MUST refuse to mint a fingerprint.
        assert!(try_build_verified_hardware_fingerprint(None, None, &parsed).is_none());
        assert!(
            try_build_verified_hardware_fingerprint(None, Some(TRUNCATED_VOLUME_SUM), &parsed)
                .is_none()
        );
    }

    #[test]
    fn p1_04_rejects_truncated_drive_layout_and_sector_sizes_above_4096() {
        let mut raw = vec![0u8; 48 + 144];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        raw[4..8].copy_from_slice(&2u32.to_le_bytes()); // claims 2 entries, buffer only fits 1
        assert!(
            parse_raw_drive_layout_ex_bytes(&raw).is_none(),
            "truncated DRIVE_LAYOUT_INFORMATION_EX must return None instead of clamping"
        );

        assert_eq!(sanitize_sector_size(512), Some(512));
        assert_eq!(sanitize_sector_size(4096), Some(4096));
        assert_eq!(sanitize_sector_size(8192), None);
        assert_eq!(sanitize_sector_size(65_536), None);
        assert_eq!(sanitize_sector_size(1000), None);
    }

    #[test]
    fn b_p1_6_parse_gpt_usable_end_bytes_validates_crc_and_deducts_33_sectors() {
        const DISK_4GIB: u64 = 4_294_967_296;
        let total_lbas = DISK_4GIB / 512;
        let last_usable_lba = total_lbas - 34; // 33 trailing backup GPT sectors + 0-indexed last
        let mut lba1 = [0u8; 512];
        lba1[0..8].copy_from_slice(b"EFI PART");
        lba1[12..16].copy_from_slice(&92u32.to_le_bytes());
        lba1[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        let crc = crc32_ieee(&lba1[..92]);
        lba1[16..20].copy_from_slice(&crc.to_le_bytes());

        assert_eq!(
            parse_gpt_usable_end_bytes(&lba1, 512, DISK_4GIB),
            Some(DISK_4GIB - 33 * 512)
        );

        let mut bad = lba1;
        bad[16] ^= 0xFF;
        assert_eq!(parse_gpt_usable_end_bytes(&bad, 512, DISK_4GIB), None);
    }

    #[test]
    fn batch1_extracts_gpt_type_guid_attributes_and_usable_start_bytes() {
        const DISK_4GIB: u64 = 4_294_967_296;
        let first_usable_lba: u64 = 34;
        let last_usable_lba: u64 = (DISK_4GIB / 512) - 34;
        let mut lba1 = [0u8; 512];
        lba1[0..8].copy_from_slice(b"EFI PART");
        lba1[12..16].copy_from_slice(&92u32.to_le_bytes());
        lba1[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
        lba1[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        let crc = crc32_ieee(&lba1[..92]);
        lba1[16..20].copy_from_slice(&crc.to_le_bytes());

        assert_eq!(
            parse_gpt_usable_start_bytes(&lba1, 512, DISK_4GIB),
            Some(34 * 512)
        );
        // Invalid ordering (first > last) must return None.
        let mut bad_order = lba1;
        bad_order[40..48].copy_from_slice(&(last_usable_lba + 1).to_le_bytes());
        bad_order[16..20].fill(0);
        let bad_crc = crc32_ieee(&bad_order[..92]);
        bad_order[16..20].copy_from_slice(&bad_crc.to_le_bytes());
        assert_eq!(parse_gpt_usable_start_bytes(&bad_order, 512, DISK_4GIB), None);

        // DRIVE_LAYOUT_INFORMATION_EX GPT header + 1 entry with attributes at entry offset 64..72.
        let mut raw = vec![0u8; 48 + 144];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        raw[4..8].copy_from_slice(&1u32.to_le_bytes()); // 1 entry
        raw[24..32].copy_from_slice(&(17_408i64).to_le_bytes()); // StartingUsableOffset
        raw[32..40].copy_from_slice(&((DISK_4GIB - 34_304) as i64).to_le_bytes()); // UsableLength
        let e = &mut raw[48..48 + 144];
        e[0..4].copy_from_slice(&1u32.to_le_bytes());
        e[8..16].copy_from_slice(&(1_048_576i64).to_le_bytes());
        e[16..24].copy_from_slice(&(16_777_216i64).to_le_bytes());
        e[24..28].copy_from_slice(&1u32.to_le_bytes());
        e[64..72].copy_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());

        let parsed = parse_raw_drive_layout_ex_bytes(&raw).expect("valid raw layout");
        assert_eq!(parsed.gpt_usable_start_bytes, Some(17_408));
        assert_eq!(parsed.entries[0].gpt_attributes, 0x8000_0000_0000_0001);
        assert_eq!(
            parsed.raw_layout_sha256,
            diskops_proto::compute_raw_layout_sha256(&raw)
        );
    }

    #[test]
    fn gpt_attributes_serde_preserves_full_64bit_precision() {
        let entry = DiskPartitionEntry {
            partition_number: 4,
            starting_offset: 1_048_576,
            size_bytes: 512 * 1024 * 1024,
            type_label: "WinRE".to_string(),
            drive_letter: None,
            volume_label: None,
            filesystem: Some("NTFS".to_string()),
            alignment_status: AlignmentStatus::Aligned,
            alignment_unit_bytes: 4096,
            dirty_bit: DirtyBitStatus::Clean,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: None,
            mount_points: Vec::new(),
            is_spanned: false,
            bitlocker_status: BitLockerStatus::NotEncrypted,
            is_ldm_dynamic: false,
            mbr_type: None,
            mbr_boot_indicator: false,
            gpt_type_guid: Some("de94bba4-06d1-4d40-a16a-bfd50179d6ac".to_string()),
            gpt_attributes: 0x8000_0000_0000_0001,
        };

        let json_val = serde_json::to_value(&entry).expect("serialize DiskPartitionEntry");
        assert_eq!(
            json_val["gptAttributes"],
            serde_json::Value::String("0x8000000000000001".to_string())
        );

        let from_hex: DiskPartitionEntry =
            serde_json::from_value(json_val).expect("deserialize from hex string");
        assert_eq!(from_hex.gpt_attributes, 0x8000_0000_0000_0001);

        let mut int_val = serde_json::to_value(&from_hex).expect("serialize again");
        int_val["gptAttributes"] = serde_json::json!(0x8000_0000_0000_0001u64);
        let from_int: DiskPartitionEntry =
            serde_json::from_value(int_val).expect("deserialize from integer");
        assert_eq!(from_int.gpt_attributes, 0x8000_0000_0000_0001);

        let mut dec_val = serde_json::to_value(&from_hex).expect("serialize again");
        dec_val["gptAttributes"] = serde_json::json!("9223372036854775809");
        let from_dec: DiskPartitionEntry =
            serde_json::from_value(dec_val).expect("deserialize from decimal string");
        assert_eq!(from_dec.gpt_attributes, 0x8000_0000_0000_0001);
    }
}
