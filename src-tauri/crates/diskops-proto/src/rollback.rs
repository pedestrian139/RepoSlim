//! Pure, deterministic single-disk vs cross-disk rollback path policy engine.
//!
//! Enforces strict safety rules for where `.rslim-diskbak` snapshots may be stored:
//! - `WholeDiskTableChange`: MUST reside on a different physical disk (`backup_disk != target_disk`)
//!   and MUST NOT traverse any symlink, NTFS junction, or reparse point.
//! - `NonSystemPartitionShift`: allows cross-disk backup OR same-disk backup strictly on an
//!   unaffected, online system volume (e.g. `C:\`) with zero symlinks/reparse points.
//! - `OnlinePartitionResize`: allows cross-disk backup OR same-disk backup on ANY other
//!   unaffected online volume, strictly blocking the target partition itself and reparse points.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Scope of disk modification governing rollback snapshot placement rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackScope {
    /// Whole-disk partition table change or full metadata restore (requires strictly cross-disk backup).
    WholeDiskTableChange,
    /// Non-system partition shift (allows same-disk backup on an unaffected online system volume).
    NonSystemPartitionShift,
    /// Online single-partition right-shrink/right-grow (allows cross-disk or same-disk unaffected online volume).
    OnlinePartitionResize,
    /// Single-partition table attribute change (e.g. GPT hidden bit): allows cross-disk or same-disk
    /// unaffected online volume, strictly forbidding target partition, network, and reparse paths.
    SinglePartitionTableChange,
    /// Snapshot-exempt lightweight volume property operations (label / drive letter only).
    /// Partition-table-mutating operations are strictly forbidden from downgrading to this scope.
    NoSnapshotRequired,
}

/// Platform-resolved facts about the backup path and target disk fed into [`evaluate_rollback_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackPathContext {
    pub target_disk_number: u32,
    /// All physical disk numbers backing the backup path (may have >1 entry for spanned volumes).
    pub backup_disk_numbers: Vec<u32>,
    /// True if the backup file or ANY ancestor directory along its path is a symlink / NTFS junction / reparse point.
    pub backup_path_has_reparse_or_symlink: bool,
    /// True if the backup path resolves to an active online system volume (e.g. `C:\`).
    pub backup_is_on_online_system_volume: bool,
    /// True if the backup path resides on a volume that will be locked/dismounted/modified by the operation.
    pub backup_volume_affected_by_op: bool,
    /// True if the backup path is a UNC / network / non-local path.
    pub backup_is_remote_or_unc: bool,
}

/// Approved rollback storage classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackPolicyDecision {
    /// Backup resides strictly on a different physical disk from the target disk.
    CrossDiskBackup,
    /// Allowed ONLY for `NonSystemPartitionShift`: backup resides on an unaffected online system volume.
    SameDiskOnlineSystemVolume,
    /// Allowed ONLY for `OnlinePartitionResize`: backup resides on another unaffected online volume on the same disk.
    SameDiskOnlineOtherVolume,
}

/// Fail-Closed rejection reasons from [`evaluate_rollback_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackPolicyError {
    RemoteOrUncPathForbidden,
    ReparseOrSymlinkSpoofingDetected,
    UnresolvedBackupPhysicalDisk,
    BackupVolumeAffectedByOperation,
    SameDiskForbiddenForWholeDiskOp { target_disk: u32 },
    SameDiskRequiresUnaffectedOnlineSystemVolume { target_disk: u32 },
    NoSnapshotScopeForbiddenForSnapshot,
}

impl fmt::Display for RollbackPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteOrUncPathForbidden => {
                write!(f, "回滚快照禁止写入网络/UNC 共享路径，必须落盘至本地物理卷")
            }
            Self::ReparseOrSymlinkSpoofingDetected => write!(
                f,
                "检测到回滚快照路径包含符号链接或 NTFS Junction 重解析点，已触发防跨盘绕过拦截"
            ),
            Self::UnresolvedBackupPhysicalDisk => {
                write!(f, "无法解析回滚快照路径对应的真实物理磁盘号，Fail-Closed 拒绝执行")
            }
            Self::BackupVolumeAffectedByOperation => {
                write!(f, "回滚快照路径位于本次操作受影响/将被锁定的目标卷上，已拒绝执行")
            }
            Self::SameDiskForbiddenForWholeDiskOp { target_disk } => write!(
                f,
                "整盘分区表变更/元数据恢复强制要求异盘备份：快照不能存放在目标物理磁盘 {target_disk} 上"
            ),
            Self::SameDiskRequiresUnaffectedOnlineSystemVolume { target_disk } => write!(
                f,
                "单盘非系统分区平移仅允许将快照存放在同盘({target_disk})未受影响的联机系统卷目录，或独立异盘"
            ),
            Self::NoSnapshotScopeForbiddenForSnapshot => write!(
                f,
                "RollbackScope::NoSnapshotRequired 仅用于免快照轻量卷操作，禁止用于分区表变更或快照落盘"
            ),
        }
    }
}

impl std::error::Error for RollbackPolicyError {}

/// Pure rollback placement policy evaluator (zero OS side-effects, 100% deterministic).
pub fn evaluate_rollback_policy(
    scope: RollbackScope,
    ctx: &RollbackPathContext,
) -> Result<RollbackPolicyDecision, RollbackPolicyError> {
    if ctx.backup_is_remote_or_unc {
        return Err(RollbackPolicyError::RemoteOrUncPathForbidden);
    }
    if ctx.backup_path_has_reparse_or_symlink {
        return Err(RollbackPolicyError::ReparseOrSymlinkSpoofingDetected);
    }
    if ctx.backup_disk_numbers.is_empty() {
        return Err(RollbackPolicyError::UnresolvedBackupPhysicalDisk);
    }
    if ctx.backup_volume_affected_by_op {
        return Err(RollbackPolicyError::BackupVolumeAffectedByOperation);
    }

    let touches_target_disk = ctx.backup_disk_numbers.contains(&ctx.target_disk_number);
    match scope {
        RollbackScope::WholeDiskTableChange => {
            if touches_target_disk {
                Err(RollbackPolicyError::SameDiskForbiddenForWholeDiskOp {
                    target_disk: ctx.target_disk_number,
                })
            } else {
                Ok(RollbackPolicyDecision::CrossDiskBackup)
            }
        }
        RollbackScope::NonSystemPartitionShift => {
            if !touches_target_disk {
                Ok(RollbackPolicyDecision::CrossDiskBackup)
            } else if ctx.backup_is_on_online_system_volume {
                Ok(RollbackPolicyDecision::SameDiskOnlineSystemVolume)
            } else {
                Err(
                    RollbackPolicyError::SameDiskRequiresUnaffectedOnlineSystemVolume {
                        target_disk: ctx.target_disk_number,
                    },
                )
            }
        }
        RollbackScope::OnlinePartitionResize | RollbackScope::SinglePartitionTableChange => {
            if !touches_target_disk {
                Ok(RollbackPolicyDecision::CrossDiskBackup)
            } else {
                // Target volume itself and reparse/symlink paths are already hard-blocked above.
                Ok(RollbackPolicyDecision::SameDiskOnlineOtherVolume)
            }
        }
        RollbackScope::NoSnapshotRequired => {
            Err(RollbackPolicyError::NoSnapshotScopeForbiddenForSnapshot)
        }
    }
}
