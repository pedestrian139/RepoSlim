use serde::{Deserialize, Serialize};

pub const DEFAULT_ALIGNMENT_UNIT_BYTES: u32 = 4096;
pub const VOLUME_IS_DIRTY_FLAG: u32 = 0x0000_0001;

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
        }
    }

    pub fn requires_elevation(
        logical_sector_size: Option<u32>,
        physical_sector_size: Option<u32>,
        volumes: Vec<MountedVolumeInfo>,
    ) -> Self {
        Self {
            status: PartitionLayoutStatus::RequiresElevation,
            table_style: PartitionTableStyle::Unknown,
            logical_sector_size,
            physical_sector_size,
            alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
            status_note: Some("需管理员权限查看分区布局".to_string()),
            partitions: Vec::new(),
            volumes,
        }
    }

    pub fn unavailable(
        note: impl Into<String>,
        logical_sector_size: Option<u32>,
        physical_sector_size: Option<u32>,
        volumes: Vec<MountedVolumeInfo>,
    ) -> Self {
        Self {
            status: PartitionLayoutStatus::Unavailable,
            table_style: PartitionTableStyle::Unknown,
            logical_sector_size,
            physical_sector_size,
            alignment_unit_bytes: resolve_alignment_unit(physical_sector_size),
            status_note: Some(note.into()),
            partitions: Vec::new(),
            volumes,
        }
    }
}

/// Accept only power-of-two sector sizes in the realistic `[512, 65536]` byte range.
pub fn sanitize_sector_size(bytes: u32) -> Option<u32> {
    if (512..=65_536).contains(&bytes) && bytes.is_power_of_two() {
        Some(bytes)
    } else {
        None
    }
}

/// Effective alignment unit: `max(4096, sanitized physical sector size)`.
pub fn resolve_alignment_unit(physical_sector_size: Option<u32>) -> u32 {
    physical_sector_size
        .and_then(sanitize_sector_size)
        .filter(|&sz| sz >= DEFAULT_ALIGNMENT_UNIT_BYTES)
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

pub fn classify_mbr_partition_type(partition_type: u8) -> String {
    match partition_type {
        0x07 => "基本数据 (NTFS/exFAT)".to_string(),
        0x0B | 0x0C => "FAT32".to_string(),
        0x01 | 0x04 | 0x06 | 0x0E => "FAT16/FAT12".to_string(),
        0x27 => "恢复分区".to_string(),
        0x83 => "Linux 文件系统".to_string(),
        0x82 => "Linux Swap".to_string(),
        0xEF => "EFI 系统分区".to_string(),
        0xEE => "GPT 保护分区".to_string(),
        other => format!("MBR 分区 (0x{other:02X})"),
    }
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
    }
}
