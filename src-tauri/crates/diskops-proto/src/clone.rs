//! Pure cross-platform disk-cloning protocol contracts and field validators for RepoSlim DiskOps.
//!
//! Compile-time isolation invariant:
//! ZERO Win32 FFI, ZERO physical disk handles, ZERO filesystem/device I/O.

use serde::{Deserialize, Serialize};

use crate::crud::ONE_MIB;
use crate::is_valid_sha256_hex;
use crate::plan::{
    parse_rfc4122_guid_mixed_endian, DiskFingerprint, PartitionStyle, PlanValidationError,
};

/// Current format version of [`VssCleanupJournalRecord`].
pub const VSS_CLEANUP_JOURNAL_VERSION: u32 = 1;

/// High-level disk cloning intent determining whether offline OS boot repair is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneMode {
    /// Non-system data disk clone (no ESP rebuild or offline BCD/registry repair).
    DataDisk,
    /// Bootable Windows OS migration (fresh ESP + offline BCD/MountedDevices/WinRE/Hiberboot repair).
    OsMigration,
}

/// Per-partition cloning strategy enforcing hybrid filesystem dispatch (Step A0-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClonePartitionStrategy {
    /// NTFS volume: VSS shadow copy + coalesced `$Bitmap` cluster runs + tail remainder +
    /// patched Primary `$Boot` mirrored to Backup `$Boot` (Step A0-1).
    NtfsBitmapVss,
    /// Non-system FAT32/exFAT data partition: read-only volume lock + sequential full copy (NO VSS).
    FullPartitionSequential,
    /// UEFI System Partition: create clean FAT32 filesystem and rebuild boot files offline.
    RebuildFreshEsp,
    /// Microsoft Reserved Partition (MSR): reserve partition entry and zero its sectors.
    ReserveZeroedMsr,
    /// Unallocated gap placeholder explicitly skipped during cloning.
    SkipUnallocated,
}

/// Planned source-to-target mapping for a single partition in [`CloneDiskSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClonePartitionPlan {
    pub source_partition_number: u32,
    pub source_offset: u64,
    pub source_length: u64,
    pub target_offset: u64,
    pub target_length: u64,
    pub strategy: ClonePartitionStrategy,
    #[serde(default)]
    pub filesystem_hint: Option<String>,
    #[serde(default)]
    pub gpt_type_guid: Option<String>,
    #[serde(default, with = "crate::option_u64_hex_serde")]
    pub gpt_attributes: Option<u64>,
    #[serde(default)]
    pub gpt_name: Option<String>,
    #[serde(default)]
    pub mbr_type: Option<u8>,
    #[serde(default)]
    pub mbr_bootable: bool,
    #[serde(default)]
    pub grow_to_fill_tail: bool,
}

/// Sealed specification for `DiskOpKind::CloneDisk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneDiskSpec {
    pub source_disk_number: u32,
    pub source_expected_fingerprint: DiskFingerprint,
    pub mode: CloneMode,
    pub target_style: PartitionStyle,
    pub partitions: Vec<ClonePartitionPlan>,
    #[serde(default)]
    pub preserve_mbr_bootstrap: bool,
    #[serde(default)]
    pub disable_target_hiberboot: bool,
    #[serde(default)]
    pub reset_target_winre_xml: bool,
}

/// Persistent journal tracking live VSS shadow copy IDs created during a clone session so that
/// crash recovery or cancellation can always reap orphaned shadows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VssCleanupJournalRecord {
    pub version: u32,
    pub op_id: String,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub shadow_ids: Vec<String>,
    #[serde(default)]
    pub volume_paths: Vec<String>,
}

/// Structured execution result details for `DiskOpKind::CloneDisk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneOpResult {
    pub source_disk_number: u32,
    pub target_disk_number: u32,
    pub bytes_copied: u64,
    pub bytes_skipped_by_bitmap: u64,
    pub partitions_cloned: u32,
    pub tail_grown_bytes: u64,
    pub new_disk_guid_or_signature: String,
    pub os_repair_applied: bool,
    pub winre_reset_required_reenable: bool,
    pub vss_shadows_cleaned: u32,
    pub cancelled_cleanly: bool,
}

fn is_forbidden_clone_gpt_type(guid_str: &str) -> bool {
    let lower = guid_str.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3"
            | "af9b60a0-1431-4f62-bc68-3311714a69ad"
            | "e75caf8f-f680-4cee-afa3-b001e56efc2d"
    )
}

/// Validates static protocol invariants of a [`CloneDiskSpec`] during `DiskOpPlan::validate_fields`.
pub(crate) fn validate_clone_disk_spec(
    spec: &CloneDiskSpec,
    target_disk_number: u32,
    target_disk_length: u64,
) -> Result<(), PlanValidationError> {
    if spec.source_disk_number == target_disk_number {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk 严禁将源物理磁盘克隆到自身（source_disk_number == target_disk_number）",
        ));
    }
    if spec.source_expected_fingerprint.disk_length_bytes == 0 {
        return Err(PlanValidationError::InvalidFingerprint(
            "source_expected_fingerprint.disk_length_bytes 不能为 0",
        ));
    }
    if !is_valid_sha256_hex(&spec.source_expected_fingerprint.raw_layout_sha256) {
        return Err(PlanValidationError::InvalidFingerprint(
            "source_expected_fingerprint.raw_layout_sha256 必须为 64 位小写十六进制串",
        ));
    }
    if !matches!(spec.target_style, PartitionStyle::Gpt | PartitionStyle::Mbr) {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk 的 target_style 仅允许 GPT 或 MBR",
        ));
    }
    if !matches!(
        spec.source_expected_fingerprint.partition_style,
        PartitionStyle::Gpt | PartitionStyle::Mbr
    ) {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk 源磁盘分区表样式必须为 GPT 或 MBR",
        ));
    }
    if spec.source_expected_fingerprint.partition_style != spec.target_style {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk v1 禁止跨固件/跨分区表样式转换（MBR <-> GPT）",
        ));
    }
    if spec.partitions.is_empty() {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk 的 partitions 不能为空",
        ));
    }

    let mut active_intervals: Vec<(u64, u64)> = Vec::with_capacity(spec.partitions.len());
    let mut active_count: usize = 0;
    let mut grow_tail_count: usize = 0;
    let mut grow_tail_offset: Option<u64> = None;
    let mut max_active_target_offset: u64 = 0;
    let mut has_rebuild_esp = false;
    let mut has_ntfs_partition = false;

    for part in &spec.partitions {
        if part.strategy == ClonePartitionStrategy::SkipUnallocated {
            if part.grow_to_fill_tail {
                return Err(PlanValidationError::InvalidOperationParams(
                    "SkipUnallocated 分区项不允许开启 grow_to_fill_tail",
                ));
            }
            continue;
        }

        active_count += 1;
        if part.target_offset < ONE_MIB || !part.target_offset.is_multiple_of(ONE_MIB) {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 目标分区起始偏移必须 >= 1 MiB 且严格按 1 MiB 对齐",
            ));
        }
        if part.target_length == 0 || !part.target_length.is_multiple_of(ONE_MIB) {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 目标分区长度必须大于 0 且严格按 1 MiB 对齐",
            ));
        }
        let Some(target_end) = part.target_offset.checked_add(part.target_length) else {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 目标分区末尾偏移量整数溢出",
            ));
        };
        if target_end > target_disk_length {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 目标分区末尾超出目标磁盘容量（大克小或越界）",
            ));
        }

        match part.strategy {
            ClonePartitionStrategy::NtfsBitmapVss => {
                has_ntfs_partition = true;
                if part.source_offset == 0 || part.source_length == 0 {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "NtfsBitmapVss 分区的源起始偏移与源长度必须大于 0",
                    ));
                }
                let Some(src_end) = part.source_offset.checked_add(part.source_length) else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk 源分区末尾偏移量整数溢出",
                    ));
                };
                if src_end > spec.source_expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk 源分区末尾超出源磁盘容量",
                    ));
                }
                if part.target_length < part.source_length {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk v1 不允许大克小（目标分区长度小于源分区长度）",
                    ));
                }
                if let Some(ref fs) = part.filesystem_hint {
                    if !fs.trim().eq_ignore_ascii_case("ntfs") {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "NtfsBitmapVss 分区的 filesystem_hint 必须为 NTFS",
                        ));
                    }
                }
            }
            ClonePartitionStrategy::FullPartitionSequential => {
                if part.source_offset == 0 || part.source_length == 0 {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "FullPartitionSequential 分区的源起始偏移与源长度必须大于 0",
                    ));
                }
                let Some(src_end) = part.source_offset.checked_add(part.source_length) else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk 源分区末尾偏移量整数溢出",
                    ));
                };
                if src_end > spec.source_expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk 源分区末尾超出源磁盘容量",
                    ));
                }
                if part.target_length < part.source_length {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk v1 不允许大克小（目标分区长度小于源分区长度）",
                    ));
                }
            }
            ClonePartitionStrategy::RebuildFreshEsp => {
                has_rebuild_esp = true;
                if spec.target_style != PartitionStyle::Gpt {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "RebuildFreshEsp 仅允许用于 GPT 目标磁盘",
                    ));
                }
            }
            ClonePartitionStrategy::ReserveZeroedMsr => {
                if spec.target_style != PartitionStyle::Gpt {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "ReserveZeroedMsr 仅允许用于 GPT 目标磁盘",
                    ));
                }
            }
            ClonePartitionStrategy::SkipUnallocated => unreachable!(),
        }

        if spec.target_style == PartitionStyle::Mbr {
            if target_end > (u32::MAX as u64) * 512 {
                return Err(PlanValidationError::InvalidOperationParams(
                    "MBR 目标分区末尾超出 2 TiB（u32 LBA）上限",
                ));
            }
            if let Some(mbr_ty) = part.mbr_type {
                if matches!(mbr_ty, 0x00 | 0x05 | 0x0F | 0x42 | 0x85 | 0xEE | 0xEF) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk MBR 目标分区类型包含受禁类型（扩展容器/LDM/GPT 保护槽）",
                    ));
                }
            }
        } else {
            if let Some(ref tg) = part.gpt_type_guid {
                if parse_rfc4122_guid_mixed_endian(tg).is_none() {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk gpt_type_guid 不是合法的非零 RFC 4122 GUID",
                    ));
                }
                if is_forbidden_clone_gpt_type(tg) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk 禁止写入 LDM 或 Storage Spaces 类型 GUID",
                    ));
                }
            }
            if let Some(ref name) = part.gpt_name {
                if name.contains('\0') || name.encode_utf16().count() > 36 {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CloneDisk gpt_name 包含 NUL 或超过 UTF-16 36 字符上限",
                    ));
                }
            }
        }

        if part.grow_to_fill_tail {
            grow_tail_count += 1;
            if grow_tail_count > 1 {
                return Err(PlanValidationError::InvalidOperationParams(
                    "CloneDisk 至多允许 1 个分区开启 grow_to_fill_tail",
                ));
            }
            if part.strategy != ClonePartitionStrategy::NtfsBitmapVss {
                return Err(PlanValidationError::InvalidOperationParams(
                    "CloneDisk 的 grow_to_fill_tail 仅允许开启在 NTFS（NtfsBitmapVss）分区上",
                ));
            }
            grow_tail_offset = Some(part.target_offset);
        }

        if part.target_offset > max_active_target_offset {
            max_active_target_offset = part.target_offset;
        }
        active_intervals.push((part.target_offset, target_end));
    }

    if active_count == 0 {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk 至少必须包含 1 个有效克隆分区",
        ));
    }
    if spec.target_style == PartitionStyle::Gpt && active_count > 128 {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk GPT 目标分区数量超过 128 槽上限",
        ));
    }
    if spec.target_style == PartitionStyle::Mbr && active_count > 4 {
        return Err(PlanValidationError::InvalidOperationParams(
            "CloneDisk MBR 目标主分区数量不得超过 4 个",
        ));
    }

    active_intervals.sort_by_key(|&(s, _)| s);
    for w in active_intervals.windows(2) {
        if w[0].1 > w[1].0 {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 目标分区区间之间存在重叠",
            ));
        }
    }

    if let Some(grow_off) = grow_tail_offset {
        if grow_off != max_active_target_offset {
            return Err(PlanValidationError::InvalidOperationParams(
                "CloneDisk 的 grow_to_fill_tail 必须位于目标布局的最后一个有效分区",
            ));
        }
    }

    if spec.mode == CloneMode::OsMigration {
        if !has_ntfs_partition {
            return Err(PlanValidationError::InvalidOperationParams(
                "OsMigration 模式必须包含至少一个 NTFS 系统分区",
            ));
        }
        if spec.target_style == PartitionStyle::Gpt && !has_rebuild_esp {
            return Err(PlanValidationError::InvalidOperationParams(
                "GPT 样式的 OsMigration 模式必须包含 RebuildFreshEsp 策略的 ESP 分区",
            ));
        }
    }

    Ok(())
}
