//! Immutable `DiskOpPlan`, 5-tuple `DiskFingerprint`, and structured `DiskOpReceipt` contracts.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::clone::{validate_clone_disk_spec, CloneDiskSpec, CloneOpResult};
use crate::crud::{
    canonicalize_drive_letter, validate_assignable_drive_letter, validate_new_partition_geometry,
    validate_volume_label, CrudOpResult, NewPartitionGeometryInput, QuickFormatSpec,
    TargetFileSystem, MAX_FAT32_PARTITION_BYTES,
};
use crate::journal::{MIN_SHIFT_DISTANCE_BYTES, SHIFT_JOURNAL_EXTENSION};
use crate::rollback::RollbackScope;
use crate::snapshot::SNAPSHOT_EXTENSION;
use crate::{constant_time_eq, is_valid_sha256_hex, sha256_hex};

/// Current protocol version for `DiskOpPlan` and `DiskOpReceipt`.
pub const PLAN_VERSION: u32 = 1;

/// Maximum length for `op_id` identifiers.
pub const MAX_OP_ID_LEN: usize = 128;

/// Partition table style matching `disk_smart::partition::PartitionTableStyle` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionStyle {
    #[serde(rename = "GPT")]
    Gpt,
    #[serde(rename = "MBR")]
    Mbr,
    #[serde(rename = "RAW")]
    Raw,
    #[serde(rename = "Unknown")]
    Unknown,
}

/// 5-tuple physical disk identity fingerprint used to prevent TOCTOU disk swaps or external
/// partition-table mutations between inspection and elevated execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskFingerprint {
    pub serial_number: Option<String>,
    pub disk_length_bytes: u64,
    pub partition_style: PartitionStyle,
    /// MBR 32-bit signature (`"0xAABBCCDD"`) or GPT lowercase RFC 4122 GUID.
    pub disk_id: Option<String>,
    /// Lowercase hex SHA-256 of unfiltered `DRIVE_LAYOUT_INFORMATION_EX` bytes.
    pub raw_layout_sha256: String,
}

/// Detailed description of which 5-tuple field(s) drifted during pre-flight verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintMismatch {
    pub mismatched_fields: Vec<&'static str>,
}

impl fmt::Display for FingerprintMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "目标物理磁盘 5 元组指纹漂移（不匹配字段：{}），已触发防 TOCTOU 熔断中止",
            self.mismatched_fields.join(", ")
        )
    }
}

impl std::error::Error for FingerprintMismatch {}

/// Normalizes a physical disk serial number by trimming surrounding whitespace and mapping
/// blank strings to `None`. Shared across `disk_smart`, `diskops-helper`, and recovery paths
/// to prevent 5-tuple fingerprint drift and false TOCTOU rejections.
pub fn normalize_disk_serial(raw: Option<&str>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

/// Computes the canonical lowercase 64-char hex SHA-256 of unfiltered raw partition layout bytes.
pub fn compute_raw_layout_sha256(raw_bytes: &[u8]) -> String {
    sha256_hex(raw_bytes)
}

impl DiskFingerprint {
    /// Constructs a canonical 5-tuple [`DiskFingerprint`] using the shared serial normalization
    /// and raw-layout SHA-256 helpers.
    pub fn from_raw_layout(
        serial_number: Option<&str>,
        disk_length_bytes: u64,
        partition_style: PartitionStyle,
        disk_id: Option<String>,
        raw_layout_bytes: &[u8],
    ) -> Self {
        Self {
            serial_number: normalize_disk_serial(serial_number),
            disk_length_bytes,
            partition_style,
            disk_id,
            raw_layout_sha256: compute_raw_layout_sha256(raw_layout_bytes),
        }
    }

    /// Compares all 5 hardware identity fields strictly against `actual`.
    pub fn verify_against(&self, actual: &Self) -> Result<(), FingerprintMismatch> {
        let mut mismatched = Vec::new();
        if self.serial_number != actual.serial_number {
            mismatched.push("serial_number");
        }
        if self.disk_length_bytes != actual.disk_length_bytes {
            mismatched.push("disk_length_bytes");
        }
        if self.partition_style != actual.partition_style {
            mismatched.push("partition_style");
        }
        if self.disk_id != actual.disk_id {
            mismatched.push("disk_id");
        }
        if !constant_time_eq(
            self.raw_layout_sha256.as_bytes(),
            actual.raw_layout_sha256.as_bytes(),
        ) {
            mismatched.push("raw_layout_sha256");
        }
        if mismatched.is_empty() {
            Ok(())
        } else {
            Err(FingerprintMismatch {
                mismatched_fields: mismatched,
            })
        }
    }
}

/// Filesystem or structural hint attached to a candidate partition in `RebuildPartitionTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebuildPartitionFsHint {
    Ntfs,
    Exfat,
    Fat32,
    BackupGptPreserved,
}

/// Candidate partition slot descriptor submitted to `RebuildPartitionTable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebuildPartitionSpec {
    pub starting_offset: u64,
    pub partition_length: u64,
    pub fs_hint: RebuildPartitionFsHint,
    #[serde(default)]
    pub gpt_type_guid: Option<String>,
    #[serde(default)]
    pub gpt_unique_guid: Option<String>,
    #[serde(default, with = "crate::option_u64_hex_serde")]
    pub gpt_attributes: Option<u64>,
    #[serde(default)]
    pub gpt_name: Option<String>,
    #[serde(default)]
    pub mbr_type: Option<u8>,
}

/// Parses a strict canonical RFC 4122 GUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
/// into Windows/UEFI Mixed-Endian 16-byte representation (rejecting all-zero GUIDs).
pub fn parse_rfc4122_guid_mixed_endian(s: &str) -> Option<[u8; 16]> {
    let t = s.trim();
    let bytes = t.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return None;
    }
    let d1 = u32::from_str_radix(&t[0..8], 16).ok()?;
    let d2 = u16::from_str_radix(&t[9..13], 16).ok()?;
    let d3 = u16::from_str_radix(&t[14..18], 16).ok()?;
    let b0 = u8::from_str_radix(&t[19..21], 16).ok()?;
    let b1 = u8::from_str_radix(&t[21..23], 16).ok()?;
    let b2 = u8::from_str_radix(&t[24..26], 16).ok()?;
    let b3 = u8::from_str_radix(&t[26..28], 16).ok()?;
    let b4 = u8::from_str_radix(&t[28..30], 16).ok()?;
    let b5 = u8::from_str_radix(&t[30..32], 16).ok()?;
    let b6 = u8::from_str_radix(&t[32..34], 16).ok()?;
    let b7 = u8::from_str_radix(&t[34..36], 16).ok()?;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..16].copy_from_slice(&[b0, b1, b2, b3, b4, b5, b6, b7]);
    if out.iter().all(|&b| b == 0) {
        None
    } else {
        Some(out)
    }
}

/// Partition locator pinned by number, starting byte offset, and byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionLocator {
    pub partition_number: u32,
    pub expected_starting_offset: u64,
    pub expected_partition_length: u64,
}

/// DiskOps operation primitives (Stage 2 + Stage 3A online resize + Stage 3B online shift/reclaim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskOpKind {
    /// Elevated read-only dry-run: verifies 5-tuple fingerprint, BitLocker, and topology guards.
    VerifyPlanDryRun,
    /// Read-only raw sector capture into an atomic `.rslim-diskbak` snapshot file.
    CreateMetadataSnapshot,
    /// Offline integrity & hardware compatibility verification of a `.rslim-diskbak` snapshot.
    VerifyMetadataSnapshot,
    /// Metadata restore strictly gated by fingerprint, BitLocker, topology, online volume lock,
    /// and optional `require_virtual_disk_only` sandbox lock.
    RestoreMetadataSnapshot,
    /// Stage 3A: Online NTFS tail evacuation + shrink + partition table shrink with auto-snapshot.
    #[serde(rename_all = "camelCase")]
    OnlineShrinkPartition {
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        target_partition_length: u64,
        #[serde(default)]
        max_move_clusters_budget: Option<u64>,
        #[serde(default)]
        allow_legacy_layout_fallback: bool,
    },
    /// Stage 3A: Online partition table right-grow + `FSCTL_EXTEND_VOLUME` with auto-snapshot.
    #[serde(rename_all = "camelCase")]
    OnlineGrowPartition {
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        target_partition_length: u64,
    },
    /// Stage 3B: Online locked single-partition right-shift with double-barrier resume journal.
    #[serde(rename_all = "camelCase")]
    OnlineShiftPartitionRight {
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_starting_offset: u64,
        journal_path: String,
        backup_path: String,
        #[serde(default)]
        allow_inactive_winre: bool,
        /// Test-only fault injection: strictly rejected when `require_virtual_disk_only == false`.
        #[serde(default)]
        fault_inject_abort_after_chunks: Option<u64>,
    },
    /// Stage 3B: Crash-resume a half-shifted partition from a verified `.rslim-shiftjournal`.
    #[serde(rename_all = "camelCase")]
    ResumePartitionShift {
        journal_path: String,
        #[serde(default)]
        expected_journal_sha256: Option<String>,
        backup_path: String,
    },
    /// Stage 3B: End-to-end rebootless `C <- D` orchestration (shrink right -> shift right ->
    /// optional sandwiched WinRE shift -> grow left online -> optional host WinRE re-enable).
    #[serde(rename_all = "camelCase")]
    ReclaimRightPartitionToLeft {
        left_partition: PartitionLocator,
        right_partition: PartitionLocator,
        transfer_bytes: u64,
        #[serde(default)]
        sandwiched_winre_partition: Option<PartitionLocator>,
        backup_path: String,
        journal_path: String,
        #[serde(default)]
        winre_journal_path: Option<String>,
    },
    /// Stage 3C-1: Non-system data disk lossless MBR -> GPT conversion (online volume-locked).
    #[serde(rename_all = "camelCase")]
    ConvertMbrToGpt { backup_path: String },
    /// Stage 3C-1: Non-system data disk lossless GPT -> MBR conversion (online volume-locked).
    #[serde(rename_all = "camelCase")]
    ConvertGptToMbr { backup_path: String },
    /// Batch 2: Lightweight volume label update via `SetVolumeLabelW` (no partition table write).
    #[serde(rename_all = "camelCase")]
    ChangeVolumeLabel {
        target: PartitionLocator,
        expected_filesystem: String,
        new_label: String,
    },
    /// Batch 2: Lightweight drive letter change/removal/assignment (no partition table write).
    #[serde(rename_all = "camelCase")]
    ChangeDriveLetter {
        target: PartitionLocator,
        #[serde(default)]
        expected_old_drive_letter: Option<String>,
        #[serde(default)]
        new_drive_letter: Option<String>,
        #[serde(default)]
        user_session_occupied_letters: Vec<String>,
    },
    /// Batch 2: Toggle GPT `NO_DRIVE_LETTER` (bit 63) attribute with mandatory `.rslim-diskbak`.
    #[serde(rename_all = "camelCase")]
    SetPartitionHidden {
        target: PartitionLocator,
        hidden: bool,
        #[serde(default)]
        assign_drive_letter_on_unhide: Option<String>,
        #[serde(default)]
        user_session_occupied_letters: Vec<String>,
        backup_path: String,
    },
    /// Batch 3A: Create a new aligned GPT/MBR partition with optional quick format and drive letter.
    #[serde(rename_all = "camelCase")]
    CreatePartition {
        starting_offset: u64,
        partition_length: u64,
        #[serde(default)]
        format: Option<QuickFormatSpec>,
        #[serde(default)]
        drive_letter: Option<String>,
        #[serde(default)]
        user_session_occupied_letters: Vec<String>,
        backup_path: String,
    },
    /// Batch 3A: Quick-format an existing volume via Storage WMI (or `format.com /V:` + `SetVolumeLabelW` fallback).
    #[serde(rename_all = "camelCase")]
    FormatPartition {
        target: PartitionLocator,
        format: QuickFormatSpec,
    },
    /// Batch 3A: Safely remove a partition table slot (retaining data-area VBR) with mandatory `.rslim-diskbak`.
    #[serde(rename_all = "camelCase")]
    DeletePartition {
        target: PartitionLocator,
        backup_path: String,
    },
    /// Batch 3B: Lossless partition-table writeback rebuilding lost partitions (RAW/State A or State B slot append).
    #[serde(rename_all = "camelCase")]
    RebuildPartitionTable {
        target_style: PartitionStyle,
        preserve_existing_partitions: bool,
        #[serde(default)]
        preserved_gpt_disk_guid: Option<String>,
        partitions_to_add: Vec<RebuildPartitionSpec>,
        backup_path: String,
    },
    /// Batch C1: Whole-disk clone (data disk or bootable Windows OS migration).
    CloneDisk(CloneDiskSpec),
}

impl DiskOpKind {
    /// Returns `true` if this operation writes to any physical disk sector or partition table.
    pub const fn is_disk_write(&self) -> bool {
        matches!(
            self,
            Self::RestoreMetadataSnapshot
                | Self::OnlineShrinkPartition { .. }
                | Self::OnlineGrowPartition { .. }
                | Self::OnlineShiftPartitionRight { .. }
                | Self::ResumePartitionShift { .. }
                | Self::ReclaimRightPartitionToLeft { .. }
                | Self::ConvertMbrToGpt { .. }
                | Self::ConvertGptToMbr { .. }
                | Self::SetPartitionHidden { .. }
                | Self::CreatePartition { .. }
                | Self::FormatPartition { .. }
                | Self::DeletePartition { .. }
                | Self::RebuildPartitionTable { .. }
                | Self::CloneDisk(_)
        )
    }

    /// Returns `true` if this operation must hold the cross-process DiskOps mutex.
    pub const fn requires_cross_process_mutex(&self) -> bool {
        self.is_disk_write() || self.is_lightweight_volume_property_op()
    }

    /// Returns `true` if this operation opens the target `PhysicalDriveN` handle writable.
    pub const fn opens_physical_disk_writable(&self) -> bool {
        self.mutates_partition_table()
    }

    /// Returns `true` if this operation modifies the disk's partition table (MBR/GPT).
    pub const fn mutates_partition_table(&self) -> bool {
        self.is_disk_write() && !matches!(self, Self::FormatPartition { .. })
    }

    /// Returns `true` for snapshot-exempt lightweight volume property operations
    /// (`ChangeVolumeLabel`, `ChangeDriveLetter`) that do NOT open the physical disk writable.
    pub const fn is_lightweight_volume_property_op(&self) -> bool {
        matches!(
            self,
            Self::ChangeVolumeLabel { .. } | Self::ChangeDriveLetter { .. }
        )
    }

    /// Returns `true` if this operation destroys existing volume filesystem data.
    pub const fn is_destructive_to_volume_data(&self) -> bool {
        matches!(
            self,
            Self::FormatPartition { .. } | Self::DeletePartition { .. } | Self::CloneDisk(_)
        )
    }

    /// Returns `true` for whole-disk clone operations (`CloneDisk`).
    pub const fn is_clone_disk(&self) -> bool {
        matches!(self, Self::CloneDisk(_))
    }

    /// Returns `true` for Stage 3A online single-partition shrink/grow operations.
    pub const fn is_online_partition_resize(&self) -> bool {
        matches!(
            self,
            Self::OnlineShrinkPartition { .. } | Self::OnlineGrowPartition { .. }
        )
    }

    /// Returns `true` for Stage 3B online shift, resume, or reclaim operations.
    pub const fn is_partition_shift_op(&self) -> bool {
        matches!(
            self,
            Self::OnlineShiftPartitionRight { .. }
                | Self::ResumePartitionShift { .. }
                | Self::ReclaimRightPartitionToLeft { .. }
        )
    }

    /// Returns `true` for Stage 3C-1 whole-disk MBR <-> GPT conversion operations.
    pub const fn is_partition_style_convert(&self) -> bool {
        matches!(
            self,
            Self::ConvertMbrToGpt { .. } | Self::ConvertGptToMbr { .. }
        )
    }

    /// Returns `true` for Batch 3B `RebuildPartitionTable` writeback operations.
    pub const fn is_rebuild_partition_table(&self) -> bool {
        matches!(self, Self::RebuildPartitionTable { .. })
    }

    /// Returns `true` if this operation requires a `.rslim-diskbak` backup path (either top-level
    /// `DiskOpPlan.backup_path` or embedded in the Stage 3B/3C-1 variant).
    pub const fn requires_backup_path(&self) -> bool {
        matches!(
            self,
            Self::CreateMetadataSnapshot
                | Self::VerifyMetadataSnapshot
                | Self::RestoreMetadataSnapshot
                | Self::OnlineShrinkPartition { .. }
                | Self::OnlineGrowPartition { .. }
                | Self::OnlineShiftPartitionRight { .. }
                | Self::ResumePartitionShift { .. }
                | Self::ReclaimRightPartitionToLeft { .. }
                | Self::ConvertMbrToGpt { .. }
                | Self::ConvertGptToMbr { .. }
                | Self::SetPartitionHidden { .. }
                | Self::CreatePartition { .. }
                | Self::DeletePartition { .. }
                | Self::RebuildPartitionTable { .. }
        )
    }

    /// Returns the embedded backup path for Stage 3B/3C-1/Batch-2/Batch-3A/Batch-3B operations, if any.
    pub fn embedded_backup_path(&self) -> Option<&str> {
        match self {
            Self::OnlineShiftPartitionRight { backup_path, .. }
            | Self::ResumePartitionShift { backup_path, .. }
            | Self::ReclaimRightPartitionToLeft { backup_path, .. }
            | Self::ConvertMbrToGpt { backup_path }
            | Self::ConvertGptToMbr { backup_path }
            | Self::SetPartitionHidden { backup_path, .. }
            | Self::CreatePartition { backup_path, .. }
            | Self::DeletePartition { backup_path, .. }
            | Self::RebuildPartitionTable { backup_path, .. } => Some(backup_path.as_str()),
            _ => None,
        }
    }
}

/// Unsigned input draft used to construct a sealed immutable [`DiskOpPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpPlanDraft {
    pub op_id: String,
    pub target_disk_number: u32,
    pub expected_fingerprint: DiskFingerprint,
    pub operation: DiskOpKind,
    pub backup_path: Option<String>,
    /// Optional SHA-256 of the expected `.rslim-diskbak` file (binds snapshot file to plan).
    #[serde(default)]
    pub expected_snapshot_sha256: Option<String>,
    pub rollback_scope: RollbackScope,
    /// Sandbox safety switch: when `true`, the helper refuses any non-virtual physical disk.
    pub require_virtual_disk_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalPlanPayload<'a> {
    plan_version: u32,
    op_id: &'a str,
    target_disk_number: u32,
    expected_fingerprint: &'a DiskFingerprint,
    operation: &'a DiskOpKind,
    backup_path: Option<&'a str>,
    expected_snapshot_sha256: Option<&'a str>,
    rollback_scope: RollbackScope,
    require_virtual_disk_only: bool,
}

/// Sealed, tamper-evident disk operation plan transmitted from the main app to `reposlim-diskops.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpPlan {
    pub plan_version: u32,
    pub op_id: String,
    pub target_disk_number: u32,
    pub expected_fingerprint: DiskFingerprint,
    pub operation: DiskOpKind,
    pub backup_path: Option<String>,
    #[serde(default)]
    pub expected_snapshot_sha256: Option<String>,
    pub rollback_scope: RollbackScope,
    pub require_virtual_disk_only: bool,
    /// Lowercase hex SHA-256 over the canonical JSON encoding of all fields above.
    pub plan_sha256: String,
}

/// Validation failure reasons for [`DiskOpPlan::verify_integrity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanValidationError {
    UnsupportedVersion(u32),
    InvalidOpId,
    InvalidFingerprint(&'static str),
    InvalidBackupPath(&'static str),
    InvalidExpectedSnapshotSha256,
    InvalidOperationParams(&'static str),
    PlanHashMismatch,
    SerializationFailed(String),
}

impl fmt::Display for PlanValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "不支持的计划协议版本：{v}"),
            Self::InvalidOpId => write!(f, "计划 op_id 为空、过长或包含非法字符"),
            Self::InvalidFingerprint(msg) => write!(f, "预期磁盘指纹格式非法：{msg}"),
            Self::InvalidBackupPath(msg) => write!(f, "快照备份路径非法：{msg}"),
            Self::InvalidExpectedSnapshotSha256 => {
                write!(f, "expected_snapshot_sha256 不是合法的 64 位小写 SHA-256 十六进制串")
            }
            Self::InvalidOperationParams(msg) => write!(f, "操作参数非法：{msg}"),
            Self::PlanHashMismatch => {
                write!(f, "DiskOpPlan 的 plan_sha256 完整性校验失败（疑似计划被篡改）")
            }
            Self::SerializationFailed(e) => write!(f, "计划规范化序列化失败：{e}"),
        }
    }
}

impl std::error::Error for PlanValidationError {}

impl DiskOpPlan {
    /// Builds and seals a validated [`DiskOpPlan`] with its canonical `plan_sha256`.
    pub fn seal(draft: DiskOpPlanDraft) -> Result<Self, PlanValidationError> {
        let mut plan = Self {
            plan_version: PLAN_VERSION,
            op_id: draft.op_id,
            target_disk_number: draft.target_disk_number,
            expected_fingerprint: draft.expected_fingerprint,
            operation: draft.operation,
            backup_path: draft.backup_path,
            expected_snapshot_sha256: draft.expected_snapshot_sha256,
            rollback_scope: draft.rollback_scope,
            require_virtual_disk_only: draft.require_virtual_disk_only,
            plan_sha256: String::new(),
        };
        plan.validate_fields()?;
        plan.plan_sha256 = plan.compute_canonical_sha256()?;
        Ok(plan)
    }

    /// Recomputes the canonical SHA-256 digest of all fields excluding `plan_sha256`.
    pub fn compute_canonical_sha256(&self) -> Result<String, PlanValidationError> {
        let payload = CanonicalPlanPayload {
            plan_version: self.plan_version,
            op_id: &self.op_id,
            target_disk_number: self.target_disk_number,
            expected_fingerprint: &self.expected_fingerprint,
            operation: &self.operation,
            backup_path: self.backup_path.as_deref(),
            expected_snapshot_sha256: self.expected_snapshot_sha256.as_deref(),
            rollback_scope: self.rollback_scope,
            require_virtual_disk_only: self.require_virtual_disk_only,
        };
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| PlanValidationError::SerializationFailed(e.to_string()))?;
        Ok(sha256_hex(&bytes))
    }

    fn validate_fields(&self) -> Result<(), PlanValidationError> {
        if self.plan_version != PLAN_VERSION {
            return Err(PlanValidationError::UnsupportedVersion(self.plan_version));
        }
        if self.op_id.is_empty()
            || self.op_id.len() > MAX_OP_ID_LEN
            || !self
                .op_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(PlanValidationError::InvalidOpId);
        }
        if self.expected_fingerprint.disk_length_bytes == 0 {
            return Err(PlanValidationError::InvalidFingerprint(
                "disk_length_bytes 不能为 0",
            ));
        }
        if !is_valid_sha256_hex(&self.expected_fingerprint.raw_layout_sha256) {
            return Err(PlanValidationError::InvalidFingerprint(
                "raw_layout_sha256 必须为 64 位小写十六进制串",
            ));
        }
        if let Some(ref snap_hash) = self.expected_snapshot_sha256 {
            if !is_valid_sha256_hex(snap_hash) {
                return Err(PlanValidationError::InvalidExpectedSnapshotSha256);
            }
        }

        // Prevent non-resize ops from downgrading to the OnlinePartitionResize rollback policy.
        // `VerifyPlanDryRun` is strictly read-only and inherits the caller's target rollback scope
        // so system-disk online resize preflight is not misclassified as whole-disk table change.
        if self.rollback_scope == RollbackScope::OnlinePartitionResize
            && !self.operation.is_online_partition_resize()
            && self.operation != DiskOpKind::VerifyPlanDryRun
        {
            return Err(PlanValidationError::InvalidOperationParams(
                "OnlinePartitionResize 回滚策略仅允许用于在线右缩/右扩操作",
            ));
        }

        // Prevent table-mutating or backup-requiring operations from downgrading to NoSnapshotRequired
        // (except CloneDisk, which overwrites a target disk cleanly without a `.rslim-diskbak` file).
        if self.rollback_scope == RollbackScope::NoSnapshotRequired
            && (self.operation.mutates_partition_table() || self.operation.requires_backup_path())
            && !self.operation.is_clone_disk()
        {
            return Err(PlanValidationError::InvalidOperationParams(
                "分区表变更或需要快照的操作严禁降级为 NoSnapshotRequired 回滚策略",
            ));
        }

        // Restrict SinglePartitionTableChange strictly to single-partition table mutations.
        if self.rollback_scope == RollbackScope::SinglePartitionTableChange
            && !matches!(
                self.operation,
                DiskOpKind::SetPartitionHidden { .. }
                    | DiskOpKind::CreatePartition { .. }
                    | DiskOpKind::DeletePartition { .. }
                    | DiskOpKind::VerifyPlanDryRun
            )
        {
            return Err(PlanValidationError::InvalidOperationParams(
                "SinglePartitionTableChange 回滚策略仅允许用于单分区表变更操作（隐藏属性切换 / 新建 / 删除）",
            ));
        }

        match &self.operation {
            DiskOpKind::OnlineShrinkPartition {
                partition_number,
                expected_starting_offset,
                expected_partition_length,
                target_partition_length,
                ..
            } => {
                if *partition_number == 0
                    || *expected_starting_offset == 0
                    || *expected_partition_length == 0
                    || *target_partition_length == 0
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "在线右缩的分区号、偏移量与长度必须大于 0",
                    ));
                }
                if target_partition_length >= expected_partition_length {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "在线右缩目标长度必须严格小于当前预期分区长度",
                    ));
                }
                let Some(end) = expected_starting_offset.checked_add(*expected_partition_length)
                else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "预期分区末尾偏移量整数溢出",
                    ));
                };
                if end > self.expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "预期分区末尾超出目标磁盘容量",
                    ));
                }
            }
            DiskOpKind::OnlineGrowPartition {
                partition_number,
                expected_starting_offset,
                expected_partition_length,
                target_partition_length,
            } => {
                if *partition_number == 0
                    || *expected_starting_offset == 0
                    || *expected_partition_length == 0
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "在线右扩的分区号、偏移量与预期长度必须大于 0",
                    ));
                }
                if target_partition_length <= expected_partition_length {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "在线右扩目标长度必须严格大于当前预期分区长度",
                    ));
                }
                let Some(end) = expected_starting_offset.checked_add(*target_partition_length)
                else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "目标扩容末尾偏移量整数溢出",
                    ));
                };
                if end > self.expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "目标扩容末尾超出目标磁盘容量",
                    ));
                }
            }
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number,
                expected_starting_offset,
                expected_partition_length,
                new_starting_offset,
                journal_path,
                backup_path,
                fault_inject_abort_after_chunks,
                ..
            } => {
                if let Some(abort_after) = *fault_inject_abort_after_chunks {
                    if !self.require_virtual_disk_only {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "fault_inject_abort_after_chunks 仅允许在 require_virtual_disk_only == true 虚拟盘验收模式下使用",
                        ));
                    }
                    if abort_after == 0 {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "fault_inject_abort_after_chunks 必须大于 0",
                        ));
                    }
                }
                if *partition_number == 0
                    || *expected_starting_offset == 0
                    || *expected_partition_length == 0
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "联机右移的分区号、偏移量与长度必须大于 0",
                    ));
                }
                if *new_starting_offset <= *expected_starting_offset {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "联机右移 new_starting_offset 必须严格大于 expected_starting_offset",
                    ));
                }
                let shift_dist = new_starting_offset - expected_starting_offset;
                if shift_dist < MIN_SHIFT_DISTANCE_BYTES {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "联机右移距离 D 必须至少为 1 MiB",
                    ));
                }
                let Some(new_end) = new_starting_offset.checked_add(*expected_partition_length)
                else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "联机右移目标末尾偏移量整数溢出",
                    ));
                };
                if new_end > self.expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "联机右移目标末尾超出目标磁盘容量",
                    ));
                }
                validate_journal_path_syntax(journal_path)?;
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 OnlineShiftPartitionRight.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::ResumePartitionShift {
                journal_path,
                expected_journal_sha256,
                backup_path,
            } => {
                validate_journal_path_syntax(journal_path)?;
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref jsha) = expected_journal_sha256 {
                    if !is_valid_sha256_hex(jsha) {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "expected_journal_sha256 不是合法的 64 位小写 SHA-256 十六进制串",
                        ));
                    }
                }
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 ResumePartitionShift.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition,
                right_partition,
                transfer_bytes,
                sandwiched_winre_partition,
                backup_path,
                journal_path,
                winre_journal_path,
            } => {
                if left_partition.partition_number == 0
                    || left_partition.expected_starting_offset == 0
                    || left_partition.expected_partition_length == 0
                    || right_partition.partition_number == 0
                    || right_partition.expected_starting_offset == 0
                    || right_partition.expected_partition_length == 0
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "左右分区的分区号、偏移量与长度必须大于 0",
                    ));
                }
                if left_partition.partition_number == right_partition.partition_number {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "左侧接收分区与右侧让出分区不能为同一分区",
                    ));
                }
                if *transfer_bytes < MIN_SHIFT_DISTANCE_BYTES {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "transfer_bytes 必须至少为 1 MiB",
                    ));
                }
                if *transfer_bytes >= right_partition.expected_partition_length {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "transfer_bytes 必须严格小于右侧分区当前长度",
                    ));
                }
                let Some(left_end) = left_partition
                    .expected_starting_offset
                    .checked_add(left_partition.expected_partition_length)
                else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "左侧分区末尾溢出",
                    ));
                };
                let Some(right_end) = right_partition
                    .expected_starting_offset
                    .checked_add(right_partition.expected_partition_length)
                else {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "右侧分区末尾溢出",
                    ));
                };
                if right_end > self.expected_fingerprint.disk_length_bytes {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "右侧分区末尾超出目标磁盘容量",
                    ));
                }
                if let Some(winre) = sandwiched_winre_partition {
                    if winre.partition_number == 0
                        || winre.expected_starting_offset == 0
                        || winre.expected_partition_length == 0
                    {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "夹心 WinRE 分区的分区号、偏移量与长度必须大于 0",
                        ));
                    }
                    if winre.partition_number == left_partition.partition_number
                        || winre.partition_number == right_partition.partition_number
                    {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "夹心 WinRE 分区号不能与左右分区重复",
                        ));
                    }
                    let Some(winre_end) = winre
                        .expected_starting_offset
                        .checked_add(winre.expected_partition_length)
                    else {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "夹心 WinRE 分区末尾溢出",
                        ));
                    };
                    if left_end > winre.expected_starting_offset
                        || winre_end > right_partition.expected_starting_offset
                    {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "分区顺序必须满足 左侧分区 <= 夹心 WinRE <= 右侧分区 且无重叠",
                        ));
                    }
                    let Some(ref wj) = winre_journal_path else {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "存在夹心 WinRE 分区时必须提供 winre_journal_path",
                        ));
                    };
                    validate_journal_path_syntax(wj)?;
                    if wj.trim().eq_ignore_ascii_case(journal_path.trim()) {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "winre_journal_path 不能与右分区 journal_path 相同",
                        ));
                    }
                } else {
                    if winre_journal_path.is_some() {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "未指定夹心 WinRE 分区时不应提供 winre_journal_path",
                        ));
                    }
                    if left_end > right_partition.expected_starting_offset {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "左侧分区与右侧分区顺序非法或存在重叠",
                        ));
                    }
                }
                validate_journal_path_syntax(journal_path)?;
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 ReclaimRightPartitionToLeft.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::ConvertMbrToGpt { backup_path }
            | DiskOpKind::ConvertGptToMbr { backup_path } => {
                if self.rollback_scope != RollbackScope::WholeDiskTableChange {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "MBR ↔ GPT 整盘互转强制要求 RollbackScope::WholeDiskTableChange 异盘回滚策略",
                    ));
                }
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与分区表互转操作的 backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::ChangeVolumeLabel {
                target,
                expected_filesystem,
                new_label,
            } => {
                if self.rollback_scope != RollbackScope::NoSnapshotRequired {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "ChangeVolumeLabel 必须使用 RollbackScope::NoSnapshotRequired",
                    ));
                }
                validate_partition_locator_bounds(target, self.expected_fingerprint.disk_length_bytes)?;
                let fs = TargetFileSystem::parse_os_name(expected_filesystem).ok_or(
                    PlanValidationError::InvalidOperationParams(
                        "ChangeVolumeLabel 仅支持 NTFS / exFAT / FAT32 文件系统",
                    ),
                )?;
                if validate_volume_label(fs, new_label).is_err() {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "新卷标不符合目标文件系统命名规则或长度限制",
                    ));
                }
            }
            DiskOpKind::ChangeDriveLetter {
                target,
                expected_old_drive_letter,
                new_drive_letter,
                user_session_occupied_letters,
            } => {
                if self.rollback_scope != RollbackScope::NoSnapshotRequired {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "ChangeDriveLetter 必须使用 RollbackScope::NoSnapshotRequired",
                    ));
                }
                validate_partition_locator_bounds(target, self.expected_fingerprint.disk_length_bytes)?;
                if expected_old_drive_letter.is_none() && new_drive_letter.is_none() {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "ChangeDriveLetter 的 expected_old_drive_letter 与 new_drive_letter 不能同时为空",
                    ));
                }
                let canonical_old = match expected_old_drive_letter {
                    Some(ref raw_old) => {
                        let c = canonicalize_drive_letter(raw_old).ok_or(
                            PlanValidationError::InvalidOperationParams(
                                "expected_old_drive_letter 盘符格式非法",
                            ),
                        )?;
                        if matches!(c.as_str(), "A:" | "B:" | "C:") {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "禁止修改或卸载系统保留盘符 A:/B:/C:",
                            ));
                        }
                        Some(c)
                    }
                    None => None,
                };
                let canonical_new = match new_drive_letter {
                    Some(ref raw_new) => {
                        let c = validate_assignable_drive_letter(
                            raw_new,
                            user_session_occupied_letters,
                            &[],
                        )
                        .map_err(|_| {
                            PlanValidationError::InvalidOperationParams(
                                "new_drive_letter 非法、属于保留盘符或已被当前会话占用",
                            )
                        })?;
                        Some(c)
                    }
                    None => None,
                };
                if canonical_old.is_some() && canonical_old == canonical_new {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "新旧盘符相同，无需变更",
                    ));
                }
            }
            DiskOpKind::SetPartitionHidden {
                target,
                hidden,
                assign_drive_letter_on_unhide,
                user_session_occupied_letters,
                backup_path,
            } => {
                if !matches!(
                    self.rollback_scope,
                    RollbackScope::SinglePartitionTableChange | RollbackScope::WholeDiskTableChange
                ) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "SetPartitionHidden 必须使用 SinglePartitionTableChange 或 WholeDiskTableChange 回滚策略",
                    ));
                }
                validate_partition_locator_bounds(target, self.expected_fingerprint.disk_length_bytes)?;
                if *hidden && assign_drive_letter_on_unhide.is_some() {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "隐藏分区时不允许同时指定 assign_drive_letter_on_unhide",
                    ));
                }
                if !*hidden {
                    if let Some(ref raw_letter) = assign_drive_letter_on_unhide {
                        if validate_assignable_drive_letter(
                            raw_letter,
                            user_session_occupied_letters,
                            &[],
                        )
                        .is_err()
                        {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "assign_drive_letter_on_unhide 非法、属于保留盘符或已被当前会话占用",
                            ));
                        }
                    }
                }
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 SetPartitionHidden.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::CreatePartition {
                starting_offset,
                partition_length,
                format,
                drive_letter,
                user_session_occupied_letters,
                backup_path,
            } => {
                if !matches!(
                    self.rollback_scope,
                    RollbackScope::SinglePartitionTableChange | RollbackScope::WholeDiskTableChange
                ) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "CreatePartition 必须使用 SinglePartitionTableChange 或 WholeDiskTableChange 回滚策略",
                    ));
                }
                if let Some(ref spec) = format {
                    validate_quick_format_spec(spec)?;
                }
                let style = self.expected_fingerprint.partition_style;
                let disk_len = self.expected_fingerprint.disk_length_bytes;
                let geom = NewPartitionGeometryInput {
                    partition_style: style,
                    logical_sector_size: 512,
                    disk_length_bytes: disk_len,
                    starting_offset: *starting_offset,
                    partition_length: *partition_length,
                    filesystem: format.as_ref().map(|f| f.filesystem),
                    gpt_first_usable_lba: (style == PartitionStyle::Gpt).then_some(34),
                    gpt_last_usable_lba: (style == PartitionStyle::Gpt)
                        .then(|| (disk_len / 512).saturating_sub(34)),
                    existing_mbr_slot_count: 0,
                };
                validate_new_partition_geometry(&geom).map_err(|_| {
                    PlanValidationError::InvalidOperationParams(
                        "新建分区几何参数未通过 1 MiB 对齐、文件系统容量或 GPT/MBR 边界校验",
                    )
                })?;
                if let Some(ref raw_letter) = drive_letter {
                    validate_assignable_drive_letter(
                        raw_letter,
                        user_session_occupied_letters,
                        &[],
                    )
                    .map_err(|_| {
                        PlanValidationError::InvalidOperationParams(
                            "drive_letter 非法、属于保留盘符或已被当前会话占用",
                        )
                    })?;
                }
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 CreatePartition.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::FormatPartition { target, format } => {
                if self.rollback_scope != RollbackScope::NoSnapshotRequired {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "FormatPartition 必须使用 RollbackScope::NoSnapshotRequired",
                    ));
                }
                validate_partition_locator_bounds(target, self.expected_fingerprint.disk_length_bytes)?;
                validate_quick_format_spec(format)?;
                if format.filesystem == TargetFileSystem::Fat32
                    && target.expected_partition_length > MAX_FAT32_PARTITION_BYTES
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "FAT32 快速格式化目标分区大小不得超过 32 GiB",
                    ));
                }
            }
            DiskOpKind::DeletePartition {
                target,
                backup_path,
            } => {
                if !matches!(
                    self.rollback_scope,
                    RollbackScope::SinglePartitionTableChange | RollbackScope::WholeDiskTableChange
                ) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "DeletePartition 必须使用 SinglePartitionTableChange 或 WholeDiskTableChange 回滚策略",
                    ));
                }
                validate_partition_locator_bounds(target, self.expected_fingerprint.disk_length_bytes)?;
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 DeletePartition.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::RebuildPartitionTable {
                target_style,
                preserve_existing_partitions,
                preserved_gpt_disk_guid,
                partitions_to_add,
                backup_path,
            } => {
                if self.rollback_scope != RollbackScope::WholeDiskTableChange {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "RebuildPartitionTable 强制要求 RollbackScope::WholeDiskTableChange 异盘回滚策略",
                    ));
                }
                if !matches!(target_style, PartitionStyle::Gpt | PartitionStyle::Mbr) {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "RebuildPartitionTable 的 target_style 仅允许为 GPT 或 MBR",
                    ));
                }
                if *preserve_existing_partitions
                    && self.expected_fingerprint.partition_style != *target_style
                {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "preserve_existing_partitions == true 时 target_style 必须与当前磁盘分区表样式一致",
                    ));
                }
                if let Some(ref dg) = preserved_gpt_disk_guid {
                    if *target_style != PartitionStyle::Gpt {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "preserved_gpt_disk_guid 仅允许在 target_style == GPT 时指定",
                        ));
                    }
                    if parse_rfc4122_guid_mixed_endian(dg).is_none() {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "preserved_gpt_disk_guid 不是合法的非零 RFC 4122 GUID",
                        ));
                    }
                }
                if partitions_to_add.is_empty() {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "RebuildPartitionTable 的 partitions_to_add 不能为空",
                    ));
                }
                if partitions_to_add.len() > 128 {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "RebuildPartitionTable 待写入分区数量超过 GPT 128 槽上限",
                    ));
                }
                if *target_style == PartitionStyle::Mbr && partitions_to_add.len() > 4 {
                    return Err(PlanValidationError::InvalidOperationParams(
                        "MBR 目标表待写入主分区数量不得超过 4 个",
                    ));
                }

                let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(partitions_to_add.len());
                let mut seen_unique_guids = std::collections::BTreeSet::new();
                for spec in partitions_to_add {
                    if spec.starting_offset == 0
                        || spec.partition_length == 0
                        || !spec.starting_offset.is_multiple_of(512)
                        || !spec.partition_length.is_multiple_of(512)
                    {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "RebuildPartitionTable 候选分区起止与长度必须大于 0 且按 512B 对齐",
                        ));
                    }
                    let Some(end) = spec.starting_offset.checked_add(spec.partition_length) else {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "RebuildPartitionTable 候选分区末尾偏移量整数溢出",
                        ));
                    };
                    if end > self.expected_fingerprint.disk_length_bytes {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "RebuildPartitionTable 候选分区末尾超出目标磁盘容量",
                        ));
                    }
                    if *target_style == PartitionStyle::Mbr {
                        if spec.fs_hint == RebuildPartitionFsHint::BackupGptPreserved {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "MBR 目标表不允许写入 BackupGptPreserved 类型候选",
                            ));
                        }
                        if end > (u32::MAX as u64) * 512 {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "MBR 目标表候选分区末尾超出 2 TiB（u32 LBA）上限",
                            ));
                        }
                    } else if spec.fs_hint == RebuildPartitionFsHint::BackupGptPreserved
                        && spec.gpt_type_guid.is_none()
                    {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "BackupGptPreserved 候选必须携带 gpt_type_guid",
                        ));
                    }
                    if let Some(ref tg) = spec.gpt_type_guid {
                        if parse_rfc4122_guid_mixed_endian(tg).is_none() {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "gpt_type_guid 不是合法的非零 RFC 4122 GUID",
                            ));
                        }
                        let lower = tg.trim().to_ascii_lowercase();
                        if matches!(
                            lower.as_str(),
                            "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3"
                                | "af9b60a0-1431-4f62-bc68-3311714a69ad"
                                | "e75caf8f-f680-4cee-afa3-b001e56efc2d"
                        ) {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "禁止在 RebuildPartitionTable 中写入 LDM 或 Storage Spaces 类型 GUID",
                            ));
                        }
                    }
                    if let Some(ref ug) = spec.gpt_unique_guid {
                        let Some(raw) = parse_rfc4122_guid_mixed_endian(ug) else {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "gpt_unique_guid 不是合法的非零 RFC 4122 GUID",
                            ));
                        };
                        if !seen_unique_guids.insert(raw) {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "partitions_to_add 中存在重复的 gpt_unique_guid",
                            ));
                        }
                    }
                    if let Some(ref name) = spec.gpt_name {
                        if name.contains('\0') || name.encode_utf16().count() > 36 {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "gpt_name 包含 NUL 或超过 UTF-16 36 字符上限",
                            ));
                        }
                    }
                    if let Some(mbr_ty) = spec.mbr_type {
                        if !matches!(mbr_ty, 0x06 | 0x07 | 0x0B | 0x0C | 0x0E | 0x83) {
                            return Err(PlanValidationError::InvalidOperationParams(
                                "mbr_type 不在允许的数据分区类型白名单内（0x06/0x07/0x0B/0x0C/0x0E/0x83）",
                            ));
                        }
                    }
                    intervals.push((spec.starting_offset, end));
                }
                intervals.sort_by_key(|&(s, _)| s);
                for w in intervals.windows(2) {
                    if w[0].1 > w[1].0 {
                        return Err(PlanValidationError::InvalidOperationParams(
                            "RebuildPartitionTable 的 partitions_to_add 之间存在重叠区间",
                        ));
                    }
                }
                validate_backup_path_syntax(backup_path)?;
                if let Some(ref top) = self.backup_path {
                    if top != backup_path {
                        return Err(PlanValidationError::InvalidBackupPath(
                            "顶层 backup_path 与 RebuildPartitionTable.backup_path 不一致",
                        ));
                    }
                }
            }
            DiskOpKind::CloneDisk(spec) => {
                validate_clone_disk_spec(
                    spec,
                    self.target_disk_number,
                    self.expected_fingerprint.disk_length_bytes,
                )?;
            }
            _ => {}
        }

        if self.operation.requires_backup_path() {
            if let Some(embedded) = self.operation.embedded_backup_path() {
                validate_backup_path_syntax(embedded)?;
            } else {
                let Some(ref raw_path) = self.backup_path else {
                    return Err(PlanValidationError::InvalidBackupPath(
                        "快照或在线扩缩操作必须提供 backup_path",
                    ));
                };
                validate_backup_path_syntax(raw_path)?;
            }
        } else if self.backup_path.is_some() {
            return Err(PlanValidationError::InvalidBackupPath(
                "VerifyPlanDryRun 或免快照轻量操作不允许携带 backup_path",
            ));
        }
        Ok(())
    }

    /// Performs full field validation + constant-time `plan_sha256` verification.
    pub fn verify_integrity(&self) -> Result<(), PlanValidationError> {
        self.validate_fields()?;
        if !is_valid_sha256_hex(&self.plan_sha256) {
            return Err(PlanValidationError::PlanHashMismatch);
        }
        let expected = self.compute_canonical_sha256()?;
        if !constant_time_eq(self.plan_sha256.as_bytes(), expected.as_bytes()) {
            return Err(PlanValidationError::PlanHashMismatch);
        }
        Ok(())
    }
}

fn validate_quick_format_spec(spec: &QuickFormatSpec) -> Result<(), PlanValidationError> {
    validate_volume_label(spec.filesystem, &spec.volume_label).map_err(|_| {
        PlanValidationError::InvalidOperationParams("快速格式化卷标不符合目标文件系统规则或长度限制")
    })?;
    if let Some(aus) = spec.allocation_unit_size {
        if !(512..=33_554_432).contains(&aus) || !aus.is_power_of_two() {
            return Err(PlanValidationError::InvalidOperationParams(
                "allocation_unit_size 必须为 512B 至 32MiB 之间的 2 的整数次幂",
            ));
        }
    }
    Ok(())
}

fn validate_partition_locator_bounds(
    target: &PartitionLocator,
    disk_length_bytes: u64,
) -> Result<(), PlanValidationError> {
    if target.partition_number == 0
        || target.expected_starting_offset == 0
        || target.expected_partition_length == 0
    {
        return Err(PlanValidationError::InvalidOperationParams(
            "目标分区号、起始偏移量与分区长度必须大于 0",
        ));
    }
    let Some(end) = target
        .expected_starting_offset
        .checked_add(target.expected_partition_length)
    else {
        return Err(PlanValidationError::InvalidOperationParams(
            "目标分区末尾偏移量整数溢出",
        ));
    };
    if end > disk_length_bytes {
        return Err(PlanValidationError::InvalidOperationParams(
            "目标分区末尾超出目标磁盘容量",
        ));
    }
    Ok(())
}

fn validate_absolute_local_path_with_ext(
    raw: &str,
    required_ext: &str,
    label: &str,
    err_ext: &'static str,
) -> Result<(), PlanValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PlanValidationError::InvalidBackupPath("路径为空"));
    }
    if trimmed.len() > 4096 {
        return Err(PlanValidationError::InvalidBackupPath("路径长度超出上限"));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(PlanValidationError::InvalidBackupPath("路径包含控制字符或 NUL"));
    }
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with("//./") {
        return Err(PlanValidationError::InvalidBackupPath(
            "禁止将设备命名空间路径作为元数据文件",
        ));
    }
    // Reject relative paths (prevents UAC CWD=System32 hijack) and `..` traversal segments.
    let bytes = trimmed.as_bytes();
    let is_win_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let is_win_verbatim_drive = trimmed.strip_prefix(r"\\?\").is_some_and(|rest| {
        let b = rest.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    });
    let is_unix_abs = trimmed.starts_with('/') && !trimmed.starts_with("//");
    if !(is_win_drive_abs || is_win_verbatim_drive || is_unix_abs) {
        return Err(PlanValidationError::InvalidBackupPath(
            "路径必须为绝对路径（禁止相对路径与 UNC 共享路径）",
        ));
    }
    if trimmed.split(['\\', '/']).any(|seg| seg == "..") {
        return Err(PlanValidationError::InvalidBackupPath(
            "路径禁止包含 `..` 上级目录跳转段",
        ));
    }
    let _ = label;
    let lower = trimmed.to_ascii_lowercase();
    if !lower.ends_with(required_ext) {
        return Err(PlanValidationError::InvalidBackupPath(err_ext));
    }
    Ok(())
}

pub(crate) fn validate_backup_path_syntax(raw: &str) -> Result<(), PlanValidationError> {
    validate_absolute_local_path_with_ext(
        raw,
        SNAPSHOT_EXTENSION,
        "backup_path",
        "快照文件必须以 .rslim-diskbak 结尾",
    )
}

/// Validates syntax of a `.rslim-shiftjournal` absolute local path.
pub fn validate_journal_path_syntax(raw: &str) -> Result<(), PlanValidationError> {
    validate_absolute_local_path_with_ext(
        raw,
        SHIFT_JOURNAL_EXTENSION,
        "journal_path",
        "续传日志文件必须以 .rslim-shiftjournal 结尾",
    )
}

/// Dual-layer BitLocker detection outcome reported by `reposlim-diskops.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperBitLockerStatus {
    /// Both raw sector checks and WMI `Win32_EncryptableVolume` confirmed no BitLocker encryption on any volume.
    NotEncrypted,
    /// BitLocker metadata/signature or active encryption/decryption/unlocked protection detected.
    EncryptedOrUnlocked,
    /// Volume is BitLocker-encrypted and currently locked.
    Locked,
    /// Unable to conclusively prove volume is unencrypted (Fail-Closed for writes).
    Unknown,
}

/// Per-volume WMI `Win32_EncryptableVolume` + Layer 1 probe diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitLockerVolumeDiag {
    pub device_id: String,
    #[serde(default)]
    pub drive_letter: Option<String>,
    #[serde(default)]
    pub mount_points: Vec<String>,
    pub wmi_listed: bool,
    #[serde(default)]
    pub protection_status: Option<u32>,
    #[serde(default)]
    pub conversion_status: Option<u32>,
    #[serde(default)]
    pub encryption_method: Option<u32>,
    #[serde(default)]
    pub persistent_volume_id_present: bool,
    #[serde(default)]
    pub detail: Option<String>,
    pub classified_status: String,
}

/// Aggregate Layer 1 (raw boot sector) + Layer 2 (WMI `Win32_EncryptableVolume`) diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitLockerDiagnostics {
    pub provider: String,
    pub wmi_available: bool,
    #[serde(default)]
    pub wmi_connect_hr: Option<String>,
    #[serde(default)]
    pub wmi_query_hr: Option<String>,
    #[serde(default)]
    pub wmi_error: Option<String>,
    #[serde(default)]
    pub wmi_total_volumes: u32,
    #[serde(default)]
    pub volume_probes: Vec<BitLockerVolumeDiag>,
    #[serde(default)]
    pub zero_volume_layer1_fallback_used: bool,
    #[serde(default)]
    pub layer1_checked_offsets: Vec<u64>,
}

/// Read-only execution diagnostics attached to `DiskOpReceipt` (backwards-compatible optional).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpDiagnostics {
    pub bitlocker: BitLockerDiagnostics,
    #[serde(default)]
    pub rescue_whitelist_used: bool,
    #[serde(default)]
    pub rescue_whitelist_reason: Option<String>,
}

/// Partition table shrink path taken during Stage 3A `OnlineShrinkPartition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionShrinkPath {
    GrowPartitionNeg,
    LegacyRawLayout,
    NotApplicable,
}

/// Auto-compensation status when a post-commit partition-table or filesystem step fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompensationStatus {
    None,
    Succeeded,
    Failed,
}

/// Detailed immovable or un-evacuated file/stream blocking an online NTFS shrink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShrinkBlockerInfo {
    pub path: String,
    pub highest_lcn: u64,
    pub flags: u32,
    pub is_immovable_system: bool,
    pub reason: String,
}

/// Structured execution details for Stage 3A online shrink/grow operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResizeOpResult {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub partition_length_before: u64,
    pub partition_length_after: u64,
    pub ntfs_sectors_before: u64,
    pub ntfs_sectors_after: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub moved_clusters: u64,
    pub shrink_path: PartitionShrinkPath,
    pub compensation: CompensationStatus,
    #[serde(default)]
    pub compensation_detail: Option<String>,
    #[serde(default)]
    pub blockers: Vec<ShrinkBlockerInfo>,
    #[serde(default)]
    pub conservative_min_partition_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitmap_scan_truncated: Option<bool>,
}

/// Structured execution details for Stage 3B online right-shift, resume, and reclaim ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftOpResult {
    pub partition_number: u32,
    pub old_starting_offset: u64,
    pub new_starting_offset: u64,
    pub partition_length: u64,
    pub shift_distance_bytes: u64,
    pub chunk_size_bytes: u64,
    pub chunks_moved: u64,
    pub total_chunks: u64,
    pub bytes_moved: u64,
    pub primary_vbr_patched: bool,
    pub backup_vbr_patched: bool,
    pub mount_point_restored: bool,
    pub restored_drive_letter: Option<String>,
    pub winre_status: Option<String>,
    pub journal_path: String,
    pub final_phase: String,
    #[serde(default)]
    pub right_shrink_result: Option<ResizeOpResult>,
    #[serde(default)]
    pub left_grow_result: Option<ResizeOpResult>,
    #[serde(default)]
    pub winre_shift_result: Option<Box<ShiftOpResult>>,
}

/// Structured execution details for Stage 3C-1 MBR <-> GPT partition-table conversion ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertOpResult {
    pub source_style: PartitionStyle,
    pub target_style: PartitionStyle,
    pub converted_partition_count: u32,
    pub flattened_logical_count: u32,
    pub new_disk_id: String,
    pub old_gpt_wiped: bool,
    #[serde(default)]
    pub restored_mount_points: Vec<String>,
    pub verified_live_style: PartitionStyle,
}

/// Post-rebuild status of one newly written-back partition (drive letter auto-assign probe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebuiltPartitionStatus {
    pub partition_number: u32,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub fs_hint: RebuildPartitionFsHint,
    #[serde(default)]
    pub volume_guid_path: Option<String>,
    #[serde(default)]
    pub assigned_drive_letter: Option<String>,
    pub needs_drive_letter: bool,
}

/// Structured execution details for Batch 3B `RebuildPartitionTable` operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebuildOpResult {
    pub source_style: PartitionStyle,
    pub target_style: PartitionStyle,
    pub preserve_existing_partitions: bool,
    pub preserved_existing_count: u32,
    pub added_partition_count: u32,
    pub disk_id: String,
    pub old_gpt_wiped: bool,
    #[serde(default)]
    pub restored_existing_mount_points: Vec<String>,
    #[serde(default)]
    pub added_partitions: Vec<RebuiltPartitionStatus>,
    pub verified_live_style: PartitionStyle,
}

/// Structured execution receipt returned by `reposlim-diskops.exe` over the One-Shot IPC pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpReceipt {
    pub plan_version: u32,
    pub op_id: String,
    pub plan_sha256: String,
    pub ok: bool,
    pub stage: String,
    pub error_code: Option<String>,
    pub message: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub bitlocker_status: HelperBitLockerStatus,
    #[serde(default)]
    pub snapshot_sha256: Option<String>,
    #[serde(default)]
    pub snapshot_matches_live_layout: Option<bool>,
    #[serde(default)]
    pub restored_segment_count: Option<u32>,
    #[serde(default)]
    pub verified_virtual_disk: Option<bool>,
    #[serde(default)]
    pub diagnostics: Option<DiskOpDiagnostics>,
    #[serde(default)]
    pub resize_result: Option<ResizeOpResult>,
    #[serde(default)]
    pub shift_result: Option<ShiftOpResult>,
    #[serde(default)]
    pub convert_result: Option<ConvertOpResult>,
    #[serde(default)]
    pub crud_result: Option<CrudOpResult>,
    #[serde(default)]
    pub rebuild_result: Option<RebuildOpResult>,
    #[serde(default)]
    pub clone_result: Option<CloneOpResult>,
}
