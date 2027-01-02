//! Pure cross-platform whole-disk clone orchestration state machine and mockable backend traits.
//!
//! Architecture & invariants:
//! - Zero Win32 FFI; executes identically against dual `MemoryBlockDevice` + mock backends in
//!   tests and Windows VSS / volsnap / BCD backends in Wave 2.
//! - Step A0-1: NTFS Backup `$Boot` is NEVER read from the volsnap shadow tail (which returns
//!   silent EOF at `NumberSectors * BytesPerSector`). Instead, allocated bitmap clusters + tail
//!   unaligned sectors `[TotalClusters*BPC, NumberSectors*BPS)` are copied from the shadow, and
//!   Primary `$Boot` (sector 0, with `HiddenSectors` patched for target offset) is mirrored to
//!   BOTH target sector 0 and target `NumberSectors * BPS`.
//! - Step A0-2: MBR system disk cloning preserves source LBA 0 `0..440` bootstrap code verbatim.
//! - Step A0-3: Hybrid filesystem dispatch — NTFS uses VSS + `$Bitmap`, FAT32/exFAT uses read-only
//!   sequential copy (NEVER VSS), ESP uses fresh FAT32 + offline rebuild, MSR is zeroed.
//! - Step A0-4: Strict v1 fail-closed preflight blocks BitLocker (any non-plaintext state),
//!   large-to-small, 512e <-> 4Kn, MBR <-> GPT, dual-boot source, LDM/Storage Spaces/Hybrid MBR,
//!   source == target, and target == system/protected/migration/RepoSlim disk.
//! - Cooperative cancellation (`CancellationToken`) stops at safe chunk boundaries, wipes target
//!   partition table headers to prevent stale auto-mount, cleans all VSS shadows & journal, and
//!   emits `ERR_USER_CANCELLED` with `cancelled_cleanly: true`.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use diskops_proto::{
    sanitize_sector_size, CancellationToken, CloneDiskSpec, CloneMode, CloneOpResult,
    ClonePartitionPlan, ClonePartitionStrategy, DiskOpKind, DiskOpPlan, DiskOpReceipt,
    HelperBitLockerStatus, PartitionStyle, ProgressReporter, VssCleanupJournalRecord,
    ERR_USER_CANCELLED, ONE_MIB, PLAN_VERSION, VSS_CLEANUP_JOURNAL_VERSION,
};

use crate::block_device::{BitLockerProbeStatus, BlockDevice, LiveDiskInspection, VolumeLocker};
use crate::clone_codec::{
    build_cloned_gpt_layout, build_cloned_mbr_layout, collect_source_gpt_guids,
    patch_ntfs_boot_sector_hidden_sectors, ByteExtent,
};
use crate::convert_codec::{
    compute_gpt_bounds, SectorWriteStep, GPT_STANDARD_ARRAY_BYTES, GPT_TYPE_LDM_DATA,
    GPT_TYPE_LDM_META, GPT_TYPE_STORAGE_SPACES, MBR_MAX_U32_LBA,
};
use crate::guards::{
    boot_sector_has_any_bitlocker_signature, detect_hybrid_mbr_kind, detect_ldm_privhead_in_tail,
    HybridMbrKind,
};

/// Default maximum chunk size (16 MiB) for bitmap extent coalescing and sequential copy.
pub const DEFAULT_CLONE_MAX_CHUNK_BYTES: u64 = 16 * ONE_MIB;

/// Chunk size (1 MiB) used when zeroing MSR / ESP head regions cooperatively.
const ZERO_FILL_CHUNK_BYTES: usize = 1024 * 1024;

/// Active VSS shadow copy lease created for a single NTFS source partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssShadowLease {
    pub shadow_id: String,
    pub volume_root: String,
    pub shadow_device_path: String,
}

/// Platform-agnostic VSS lifecycle & orphan-cleanup journal backend.
pub trait CloneVssBackend {
    fn create_ntfs_shadow(
        &mut self,
        volume_root: &str,
        op_id: &str,
    ) -> Result<VssShadowLease, String>;

    fn delete_shadow(&mut self, shadow_id: &str) -> Result<(), String>;

    fn persist_cleanup_journal(&mut self, record: &VssCleanupJournalRecord) -> Result<(), String>;

    fn clear_cleanup_journal(&mut self, op_id: &str) -> Result<(), String>;
}

/// Descriptor identifying a source partition to read during block copying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneSourcePartitionRef {
    pub source_disk_number: u32,
    pub source_partition_number: u32,
    pub source_offset: u64,
    pub source_length: u64,
    pub logical_sector_size: u32,
    /// Present for `NtfsBitmapVss` (active VSS shadow path); `None` for non-VSS partitions.
    pub shadow_device_path: Option<String>,
    /// Optional OS volume path (used for read-only lock on FAT32/exFAT).
    pub volume_device_path: Option<String>,
}

/// Coalesced NTFS `$Bitmap` query output for a single NTFS source partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsBitmapQueryResult {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u64,
    pub total_clusters: u64,
    pub allocated_clusters: u64,
    pub extents: Vec<ByteExtent>,
}

/// Source NTFS sector 0 (Primary `$Boot`) and tail unaligned sectors `[TotalClusters*BPC, NumberSectors*BPS)`
/// read from the VSS shadow while bypassing the silent-EOF Backup `$Boot` sector (Step A0-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSector0AndTail {
    pub sector0: Vec<u8>,
    pub tail_remainder_offset: u64,
    pub tail_remainder_bytes: Vec<u8>,
    pub backup_boot_sector_offset: u64,
}

/// Outcome returned by extent or sequential partition copy operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtentCopyStats {
    pub bytes_copied: u64,
    pub cancelled: bool,
}

/// Platform-agnostic block copy backend supporting NTFS VSS bitmap copy, non-VSS sequential copy,
/// tail-remainder extraction, and target partition-table header wiping.
pub trait CloneBlockCopyBackend {
    fn query_ntfs_bitmap_extents(
        &mut self,
        source: &CloneSourcePartitionRef,
        max_chunk_bytes: u64,
    ) -> Result<NtfsBitmapQueryResult, String>;

    fn copy_extents<D: BlockDevice>(
        &mut self,
        source: &CloneSourcePartitionRef,
        dst_disk: &mut D,
        dst_partition_offset: u64,
        extents: &[ByteExtent],
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<ExtentCopyStats, String>;

    fn read_source_sector0_and_tail_remainder(
        &mut self,
        source: &CloneSourcePartitionRef,
    ) -> Result<SourceSector0AndTail, String>;

    fn copy_sequential_partition<D: BlockDevice>(
        &mut self,
        source: &CloneSourcePartitionRef,
        dst_disk: &mut D,
        dst_partition_offset: u64,
        max_chunk_bytes: u64,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<ExtentCopyStats, String>;

    fn wipe_target_table_headers<D: BlockDevice>(&mut self, dst_disk: &mut D)
        -> Result<(), String>;
}

/// Context passed into offline OS repair and post-clone verification gates for `OsMigration`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneOsRepairContext {
    pub op_id: String,
    pub source_disk_number: u32,
    pub target_disk_number: u32,
    pub target_style: PartitionStyle,
    pub target_disk_id: String,
    pub logical_sector_size: u32,
    pub esp_offset: Option<u64>,
    pub esp_length: Option<u64>,
    pub os_partition_offset: u64,
    pub os_partition_length: u64,
    pub disable_target_hiberboot: bool,
    pub reset_target_winre_xml: bool,
}

/// Result returned by [`CloneOsRepairBackend::repair_cloned_os`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloneOsRepairOutcome {
    pub os_repair_applied: bool,
    pub winre_reset_required_reenable: bool,
    pub warnings: Vec<String>,
}

/// Platform-agnostic backend for fresh ESP formatting, offline OS boot repair, offline gate
/// verification, and small-to-large tail NTFS partition expansion.
pub trait CloneOsRepairBackend {
    fn format_fresh_esp<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        esp_offset: u64,
        esp_length: u64,
    ) -> Result<(), String>;

    fn repair_cloned_os<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        ctx: &CloneOsRepairContext,
    ) -> Result<CloneOsRepairOutcome, String>;

    fn verify_cloned_target_offline<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        ctx: &CloneOsRepairContext,
    ) -> Result<(), String>;

    fn grow_tail_ntfs_partition<D: BlockDevice>(
        &mut self,
        target_disk: &mut D,
        part_offset: u64,
        new_length: u64,
    ) -> Result<u64, String>;
}

/// Host-level safety facts evaluated alongside live source/target disk inspections during preflight.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloneHostEnvironment {
    /// True if multi-OS / dual-boot bootloader entries were detected on the source disk.
    pub source_is_dual_boot: bool,
    /// True if the target disk is protected or hosts an active RepoSlim migration ledger/target.
    pub target_is_protected_or_migration_disk: bool,
    /// True if the target disk hosts the currently running RepoSlim executable itself.
    pub target_is_reposlim_self_disk: bool,
}

/// Default pure-`BlockDevice` target header wiper: zeroes LBA 0 + primary GPT header/array +
/// backup GPT header/array and flushes (NEVER calls `SET_DISK_ATTRIBUTES`).
pub fn default_wipe_target_table_headers<D: BlockDevice>(dst_disk: &mut D) -> Result<(), String> {
    let sec = sanitize_sector_size(dst_disk.logical_sector_size()).ok_or_else(|| {
        format!(
            "目标磁盘逻辑扇区大小非法：{}",
            dst_disk.logical_sector_size()
        )
    })?;
    let sec_u64 = u64::from(sec);
    let total_lbas = dst_disk.disk_length_bytes() / sec_u64;
    if total_lbas == 0 {
        return Err("目标磁盘容量为 0，无法擦除分区表头".to_string());
    }
    let array_sectors = (GPT_STANDARD_ARRAY_BYTES as u64) / sec_u64;
    let head_sectors = (2 + array_sectors).min(total_lbas);
    let head_zeros = vec![0u8; (head_sectors * sec_u64) as usize];
    dst_disk.write_exact_at(0, &head_zeros)?;

    let tail_sectors = (1 + array_sectors).min(total_lbas.saturating_sub(head_sectors));
    if tail_sectors > 0 {
        let tail_start_lba = total_lbas - tail_sectors;
        let tail_zeros = vec![0u8; (tail_sectors * sec_u64) as usize];
        dst_disk.write_exact_at(tail_start_lba * sec_u64, &tail_zeros)?;
    }
    dst_disk.flush()?;
    Ok(())
}

/// Anti-split-brain ESP cleanup: zeroes the boot/FAT header region of the target ESP and flushes
/// so UEFI firmware cannot accidentally boot a half-repaired OS clone.
pub fn wipe_target_esp_boot_artifacts<D: BlockDevice>(
    dst_disk: &mut D,
    esp_offset: u64,
    esp_length: u64,
) -> Result<(), String> {
    let sec = u64::from(dst_disk.logical_sector_size().max(512));
    let wipe_len = esp_length.min(ONE_MIB).max(sec).min(esp_length);
    if wipe_len == 0 {
        return Ok(());
    }
    let aligned_len = (wipe_len / sec) * sec;
    if aligned_len == 0 {
        return Ok(());
    }
    let zeros = vec![0u8; aligned_len as usize];
    dst_disk.write_exact_at(esp_offset, &zeros)?;
    dst_disk.flush()?;
    Ok(())
}

/// Anti-split-brain MBR cleanup: zeroes LBA 0 bootstrap `0..440` and clears all partition active
/// flags (`0x80 -> 0x00`) so BIOS firmware cannot accidentally boot a half-repaired MBR OS clone.
fn neutralize_target_mbr_bootability<D: BlockDevice>(dst_disk: &mut D) -> Result<(), String> {
    let sec = dst_disk.logical_sector_size().max(512) as usize;
    let mut lba0 = vec![0u8; sec];
    if dst_disk.read_exact_at(0, &mut lba0).is_ok() {
        lba0[0..440].fill(0);
        for slot in 0..4usize {
            lba0[446 + slot * 16] = 0x00;
        }
        dst_disk.write_exact_at(0, &lba0)?;
        dst_disk.flush()?;
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn csprng_16() -> Result<[u8; 16], String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|e| format!("CSPRNG 生成 16 字节失败：{e}"))?;
    Ok(buf)
}

fn csprng_4() -> Result<[u8; 4], String> {
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf).map_err(|e| format!("CSPRNG 生成 4 字节失败：{e}"))?;
    Ok(buf)
}

/// RAII guard guaranteeing that all created VSS shadow copies and cleanup journal entries are
/// torn down on EVERY exit path (normal completion, error, cancellation, or panic drop).
struct VssSessionGuard<'a, V: CloneVssBackend> {
    backend: &'a mut V,
    op_id: String,
    leases: Vec<VssShadowLease>,
    journal_written: bool,
    cleaned_count: u32,
    cleaned_up: bool,
}

impl<'a, V: CloneVssBackend> VssSessionGuard<'a, V> {
    fn new(backend: &'a mut V, op_id: String) -> Self {
        Self {
            backend,
            op_id,
            leases: Vec::new(),
            journal_written: false,
            cleaned_count: 0,
            cleaned_up: false,
        }
    }

    fn create_and_journal_shadow(&mut self, volume_root: &str) -> Result<VssShadowLease, String> {
        let lease = self.backend.create_ntfs_shadow(volume_root, &self.op_id)?;
        self.leases.push(lease.clone());
        let record = VssCleanupJournalRecord {
            version: VSS_CLEANUP_JOURNAL_VERSION,
            op_id: self.op_id.clone(),
            created_at_unix_ms: now_unix_ms(),
            shadow_ids: self.leases.iter().map(|l| l.shadow_id.clone()).collect(),
            volume_paths: self.leases.iter().map(|l| l.volume_root.clone()).collect(),
        };
        self.backend.persist_cleanup_journal(&record)?;
        self.journal_written = true;
        Ok(lease)
    }

    fn cleanup_now(&mut self, warnings: &mut Vec<String>) -> u32 {
        if self.cleaned_up {
            return self.cleaned_count;
        }
        self.cleaned_up = true;
        let mut all_deleted = true;
        let leases = std::mem::take(&mut self.leases);
        for lease in leases {
            match self.backend.delete_shadow(&lease.shadow_id) {
                Ok(()) => {
                    self.cleaned_count += 1;
                }
                Err(e) => {
                    all_deleted = false;
                    warnings.push(format!(
                        "清理 VSS 快照 {}（卷 {}）失败：{e}",
                        lease.shadow_id, lease.volume_root
                    ));
                }
            }
        }
        if self.journal_written && all_deleted {
            if let Err(e) = self.backend.clear_cleanup_journal(&self.op_id) {
                warnings.push(format!("清理 VSS 恢复日志（op_id={}）失败：{e}", self.op_id));
            }
        }
        self.cleaned_count
    }
}

impl<V: CloneVssBackend> Drop for VssSessionGuard<'_, V> {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let mut ignored = Vec::new();
            let _ = self.cleanup_now(&mut ignored);
        }
    }
}

struct ClonePreflightRejection {
    stage: &'static str,
    error_code: &'static str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
}

fn check_disk_topology_hazards<D: BlockDevice>(
    role_label: &str,
    disk: &mut D,
    live: &LiveDiskInspection,
) -> Result<(), ClonePreflightRejection> {
    if live.is_non_local_disk {
        return Err(ClonePreflightRejection {
            stage: "preflight",
            error_code: "NON_LOCAL_DISK_BLOCKED",
            message: format!("{role_label}磁盘属于非本地磁盘（网络/光驱/RAM 盘），已硬拦截"),
            bitlocker_status: HelperBitLockerStatus::Unknown,
        });
    }
    if live.is_offline {
        return Err(ClonePreflightRejection {
            stage: "preflight",
            error_code: "DISK_OFFLINE_BLOCKED",
            message: format!("{role_label}磁盘当前处于脱机状态，请先联机后再操作"),
            bitlocker_status: HelperBitLockerStatus::Unknown,
        });
    }
    if live.is_storage_spaces {
        return Err(ClonePreflightRejection {
            stage: "preflight",
            error_code: "STORAGE_SPACES_BLOCKED",
            message: format!("{role_label}磁盘属于 Windows Storage Spaces 存储池，v1 禁止克隆"),
            bitlocker_status: HelperBitLockerStatus::Unknown,
        });
    }
    if live.is_ldm_dynamic {
        return Err(ClonePreflightRejection {
            stage: "preflight",
            error_code: "LDM_DYNAMIC_DISK_BLOCKED",
            message: format!("{role_label}磁盘属于 LDM 动态磁盘，v1 禁止克隆"),
            bitlocker_status: HelperBitLockerStatus::Unknown,
        });
    }

    let ldm_meta_str = crate::convert_codec::format_mixed_endian_guid(&GPT_TYPE_LDM_META);
    let ldm_data_str = crate::convert_codec::format_mixed_endian_guid(&GPT_TYPE_LDM_DATA);
    let ss_str = crate::convert_codec::format_mixed_endian_guid(&GPT_TYPE_STORAGE_SPACES);

    for part in &live.partitions {
        if part.mbr_type == Some(0x42) {
            return Err(ClonePreflightRejection {
                stage: "preflight",
                error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                message: format!("{role_label}磁盘包含 MBR LDM 动态分区（0x42），v1 禁止克隆"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
            });
        }
        if let Some(ref tg) = part.gpt_type_guid {
            let lower = tg.trim().to_ascii_lowercase();
            if lower == ldm_meta_str || lower == ldm_data_str {
                return Err(ClonePreflightRejection {
                    stage: "preflight",
                    error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                    message: format!("{role_label}磁盘包含 GPT LDM 动态分区，v1 禁止克隆"),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                });
            }
            if lower == ss_str {
                return Err(ClonePreflightRejection {
                    stage: "preflight",
                    error_code: "STORAGE_SPACES_BLOCKED",
                    message: format!("{role_label}磁盘包含 Storage Spaces 分区，v1 禁止克隆"),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                });
            }
        }
    }

    match detect_ldm_privhead_in_tail(disk) {
        Ok(true) => {
            return Err(ClonePreflightRejection {
                stage: "preflight",
                error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                message: format!("{role_label}磁盘尾部检测到 LDM PRIVHEAD 动态盘签名，v1 禁止克隆"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
            });
        }
        Err(e) => {
            return Err(ClonePreflightRejection {
                stage: "preflight",
                error_code: "IO_READ_FAILED",
                message: format!("读取{role_label}磁盘尾部 LDM 检测扇区失败：{e}"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
            });
        }
        Ok(false) => {}
    }

    let sec = usize::try_from(live.logical_sector_size).unwrap_or(512).max(512);
    let sec_u64 = sec as u64;
    if disk.disk_length_bytes() >= sec_u64 {
        let mut lba0 = vec![0u8; sec];
        disk.read_exact_at(0, &mut lba0)
            .map_err(|e| ClonePreflightRejection {
                stage: "preflight",
                error_code: "IO_READ_FAILED",
                message: format!("读取{role_label}磁盘 LBA 0 失败：{e}"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
            })?;
        let lba1 = if disk.disk_length_bytes() >= sec_u64 * 2 {
            let mut b1 = vec![0u8; sec];
            disk.read_exact_at(sec_u64, &mut b1).ok().map(|()| b1)
        } else {
            None
        };
        if detect_hybrid_mbr_kind(&lba0, lba1.as_deref()) != HybridMbrKind::None {
            return Err(ClonePreflightRejection {
                stage: "preflight",
                error_code: "HYBRID_MBR_BLOCKED",
                message: format!("{role_label}磁盘检测到 Hybrid MBR 混合分区表，v1 禁止克隆"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
            });
        }
    }

    Ok(())
}

/// Strictly verifies that every volume and boot sector on a disk is 100% plaintext (zero BitLocker:
/// rejects locked, unlocked, suspended, encrypting/decrypting, unknown, or raw FVE boot signatures).
fn check_disk_bitlocker_plaintext_only<D: BlockDevice>(
    role_label: &str,
    disk: &mut D,
    live: &LiveDiskInspection,
    extra_offsets: &[u64],
    error_code_active: &'static str,
) -> Result<(), ClonePreflightRejection> {
    if !live.wmi_available && !live.volumes.is_empty() {
        return Err(ClonePreflightRejection {
            stage: "bitlocker",
            error_code: "BITLOCKER_UNKNOWN_FAIL_CLOSED",
            message: format!(
                "{role_label}磁盘 WMI BitLocker 探测不可用，Fail-Closed 拒绝克隆"
            ),
            bitlocker_status: HelperBitLockerStatus::Unknown,
        });
    }

    for vol in &live.volumes {
        match vol.bitlocker_probe {
            BitLockerProbeStatus::NotEncrypted | BitLockerProbeStatus::UnlistedInWmi => {}
            BitLockerProbeStatus::Locked => {
                return Err(ClonePreflightRejection {
                    stage: "bitlocker",
                    error_code: error_code_active,
                    message: format!(
                        "{role_label}磁盘卷 {} 处于 BitLocker 锁定状态，v1 仅支持纯明文卷克隆",
                        vol.device_path
                    ),
                    bitlocker_status: HelperBitLockerStatus::Locked,
                });
            }
            BitLockerProbeStatus::EncryptedOrActive => {
                return Err(ClonePreflightRejection {
                    stage: "bitlocker",
                    error_code: error_code_active,
                    message: format!(
                        "{role_label}磁盘卷 {} 处于 BitLocker 已加密/已解锁/挂起/加密中状态，v1 严禁克隆非纯明文卷",
                        vol.device_path
                    ),
                    bitlocker_status: HelperBitLockerStatus::EncryptedOrUnlocked,
                });
            }
            BitLockerProbeStatus::Unknown => {
                return Err(ClonePreflightRejection {
                    stage: "bitlocker",
                    error_code: "BITLOCKER_UNKNOWN_FAIL_CLOSED",
                    message: format!(
                        "{role_label}磁盘卷 {} BitLocker 状态未知，Fail-Closed 拒绝克隆",
                        vol.device_path
                    ),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                });
            }
        }

        // Defense-in-depth on raw WMI diagnostics (catches suspended protection where
        // ProtectionStatus == 0 while ConversionStatus != 0 or EncryptionMethod != 0).
        if let Some(ref diag) = vol.bitlocker_diag {
            let non_plain = diag.protection_status.is_some_and(|p| p != 0)
                || diag.conversion_status.is_some_and(|c| c != 0)
                || diag.encryption_method.is_some_and(|m| m != 0);
            if non_plain {
                return Err(ClonePreflightRejection {
                    stage: "bitlocker",
                    error_code: error_code_active,
                    message: format!(
                        "{role_label}磁盘卷 {} WMI 诊断显示非纯明文态（protection={:?}, conversion={:?}, method={:?}），已硬拦截",
                        vol.device_path,
                        diag.protection_status,
                        diag.conversion_status,
                        diag.encryption_method
                    ),
                    bitlocker_status: HelperBitLockerStatus::EncryptedOrUnlocked,
                });
            }
        }
    }

    // Layer 1 raw boot-sector FVE signature probe.
    let sec = usize::try_from(live.logical_sector_size).unwrap_or(512).max(512);
    let sec_u64 = sec as u64;
    let mut offsets: Vec<u64> = live.partition_offsets.clone();
    offsets.extend(live.volumes.iter().map(|v| v.starting_offset));
    offsets.extend_from_slice(extra_offsets);
    offsets.sort_unstable();
    offsets.dedup();

    let mut sector_buf = vec![0u8; sec];
    for off in offsets {
        if off == 0 || off.saturating_add(sec_u64) > disk.disk_length_bytes() {
            continue;
        }
        if !off.is_multiple_of(sec_u64) {
            continue;
        }
        if disk.read_exact_at(off, &mut sector_buf).is_ok() {
            if let Some(sig) = boot_sector_has_any_bitlocker_signature(&sector_buf) {
                return Err(ClonePreflightRejection {
                    stage: "bitlocker",
                    error_code: error_code_active,
                    message: format!(
                        "{role_label}磁盘偏移 0x{off:X} 引导扇区检测到 BitLocker 签名（{sig}），已硬拦截"
                    ),
                    bitlocker_status: HelperBitLockerStatus::EncryptedOrUnlocked,
                });
            }
        }
    }

    Ok(())
}

fn make_clone_error_receipt(
    plan: &DiskOpPlan,
    stage: &str,
    error_code: &str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    clone_result: Option<CloneOpResult>,
) -> DiskOpReceipt {
    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: false,
        stage: stage.to_string(),
        error_code: Some(error_code.to_string()),
        message,
        warnings,
        bitlocker_status,
        snapshot_sha256: None,
        snapshot_matches_live_layout: None,
        restored_segment_count: None,
        verified_virtual_disk: None,
        diagnostics: None,
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result,
    }
}

fn apply_write_steps<D: BlockDevice>(
    dst_disk: &mut D,
    steps: &[SectorWriteStep],
) -> Result<(), String> {
    for step in steps {
        dst_disk
            .write_exact_at(step.byte_offset, &step.data)
            .map_err(|e| format!("写入分区表步骤 `{}` 失败：{e}", step.label))?;
        if step.flush_after {
            dst_disk
                .flush()
                .map_err(|e| format!("落盘刷新 `{}` 失败：{e}", step.label))?;
        }
    }
    Ok(())
}

fn zero_fill_range_cooperative<D: BlockDevice>(
    dst_disk: &mut D,
    start_offset: u64,
    length: u64,
    cancel: &CancellationToken,
) -> Result<bool, String> {
    let chunk_buf = vec![0u8; ZERO_FILL_CHUNK_BYTES];
    let mut written = 0u64;
    while written < length {
        if cancel.is_cancelled() {
            return Ok(true);
        }
        let step = ((length - written) as usize).min(chunk_buf.len());
        dst_disk.write_exact_at(start_offset + written, &chunk_buf[..step])?;
        written += step as u64;
    }
    Ok(false)
}

/// Executes `DiskOpKind::CloneDisk` with production CSPRNG ID generation.
#[allow(clippy::too_many_arguments)]
pub fn execute_clone_disk<S, D, L, V, B, O>(
    plan: &DiskOpPlan,
    src_disk: &mut S,
    dst_disk: &mut D,
    dst_locker: &mut L,
    vss_backend: &mut V,
    copy_backend: &mut B,
    os_repair_backend: &mut O,
    env: &CloneHostEnvironment,
    cancel: &CancellationToken,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    S: BlockDevice,
    D: BlockDevice,
    L: VolumeLocker,
    V: CloneVssBackend,
    B: CloneBlockCopyBackend,
    O: CloneOsRepairBackend,
{
    execute_clone_disk_with_rng(
        plan,
        src_disk,
        dst_disk,
        dst_locker,
        vss_backend,
        copy_backend,
        os_repair_backend,
        env,
        cancel,
        progress,
        csprng_16,
        csprng_4,
    )
}

/// Executes `DiskOpKind::CloneDisk` with injectable RNG closures (used by deterministic tests).
#[allow(clippy::too_many_arguments)]
pub fn execute_clone_disk_with_rng<S, D, L, V, B, O, F16, F4>(
    plan: &DiskOpPlan,
    src_disk: &mut S,
    dst_disk: &mut D,
    dst_locker: &mut L,
    vss_backend: &mut V,
    copy_backend: &mut B,
    os_repair_backend: &mut O,
    env: &CloneHostEnvironment,
    cancel: &CancellationToken,
    progress: &ProgressReporter,
    rng16: F16,
    rng4: F4,
) -> DiskOpReceipt
where
    S: BlockDevice,
    D: BlockDevice,
    L: VolumeLocker,
    V: CloneVssBackend,
    B: CloneBlockCopyBackend,
    O: CloneOsRepairBackend,
    F16: FnMut() -> Result<[u8; 16], String>,
    F4: FnMut() -> Result<[u8; 4], String>,
{
    let mut warnings: Vec<String> = Vec::new();

    // ------------------------------------------------------------------------
    // Stage 1: Dual-Side Preflight Hard Blockers
    // ------------------------------------------------------------------------
    progress.report("preflight", 2.0, 0, 1, 0, "正在校验克隆计划与源/目标双盘身份…");

    if let Err(e) = plan.verify_integrity() {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "INVALID_PLAN",
            format!("CloneDisk 计划完整性或字段校验失败：{e}"),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    let DiskOpKind::CloneDisk(spec) = &plan.operation else {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "UNSUPPORTED_OPERATION",
            "非 CloneDisk 操作调用了 execute_clone_disk".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    };

    if spec.source_disk_number == plan.target_disk_number
        || src_disk.disk_number() == dst_disk.disk_number()
    {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "SOURCE_EQUALS_TARGET_DISK",
            format!(
                "源盘（Disk {}）与目标盘（Disk {}）为同一物理磁盘，已硬拦截",
                spec.source_disk_number, plan.target_disk_number
            ),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if src_disk.disk_number() != spec.source_disk_number
        || dst_disk.disk_number() != plan.target_disk_number
    {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "DISK_NUMBER_MISMATCH",
            format!(
                "打开的磁盘句柄号（src={}, dst={}）与计划声明（src={}, dst={}）不一致",
                src_disk.disk_number(),
                dst_disk.disk_number(),
                spec.source_disk_number,
                plan.target_disk_number
            ),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if plan.require_virtual_disk_only && !dst_disk.is_virtual_disk() {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "NON_VIRTUAL_DISK_BLOCKED",
            "已开启 require_virtual_disk_only 虚拟盘沙盒锁，拒绝写入非虚拟物理目标盘".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    let src_live = match src_disk.query_live_inspection() {
        Ok(live) => live,
        Err(e) => {
            return make_clone_error_receipt(
                plan,
                "preflight",
                "SOURCE_INSPECTION_FAILED",
                format!("读取源磁盘实时拓扑失败：{e}"),
                HelperBitLockerStatus::Unknown,
                warnings,
                None,
            );
        }
    };
    let dst_live = match dst_disk.query_live_inspection() {
        Ok(live) => live,
        Err(e) => {
            return make_clone_error_receipt(
                plan,
                "preflight",
                "TARGET_INSPECTION_FAILED",
                format!("读取目标磁盘实时拓扑失败：{e}"),
                HelperBitLockerStatus::Unknown,
                warnings,
                None,
            );
        }
    };

    if let Err(mismatch) = spec
        .source_expected_fingerprint
        .verify_against(&src_live.fingerprint)
    {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "SOURCE_DISK_FINGERPRINT_MISMATCH",
            format!("源磁盘 5 元组指纹不匹配：{mismatch}"),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }
    if let Err(mismatch) = plan
        .expected_fingerprint
        .verify_against(&dst_live.fingerprint)
    {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "TARGET_DISK_FINGERPRINT_MISMATCH",
            format!("目标磁盘 5 元组指纹不匹配：{mismatch}"),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    let Some(src_sec) = sanitize_sector_size(src_live.logical_sector_size) else {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "UNSUPPORTED_SECTOR_SIZE",
            format!("源磁盘逻辑扇区大小不受支持：{}", src_live.logical_sector_size),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    };
    let Some(dst_sec) = sanitize_sector_size(dst_live.logical_sector_size) else {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "UNSUPPORTED_SECTOR_SIZE",
            format!("目标磁盘逻辑扇区大小不受支持：{}", dst_live.logical_sector_size),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    };
    if src_sec != dst_sec {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "LOGICAL_SECTOR_SIZE_MISMATCH",
            format!(
                "源盘（{src_sec}B）与目标盘（{dst_sec}B）逻辑扇区尺寸不一致，v1 禁止 512e <-> 4Kn 跨扇区克隆"
            ),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    let src_style = src_live.fingerprint.partition_style;
    if !matches!(src_style, PartitionStyle::Gpt | PartitionStyle::Mbr) {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "UNSUPPORTED_SOURCE_PARTITION_STYLE",
            format!("源磁盘分区表样式（{src_style:?}）不受支持，仅支持 GPT 或 MBR"),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }
    if src_style != spec.target_style {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "CROSS_FIRMWARE_STYLE_MISMATCH",
            format!(
                "源盘样式（{src_style:?}）与目标计划样式（{:?}）不一致，v1 禁止混做 MBR <-> GPT 跨固件转换",
                spec.target_style
            ),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if let Err(rej) = check_disk_topology_hazards("源", src_disk, &src_live) {
        return make_clone_error_receipt(
            plan,
            rej.stage,
            rej.error_code,
            rej.message,
            rej.bitlocker_status,
            warnings,
            None,
        );
    }
    if let Err(rej) = check_disk_topology_hazards("目标", dst_disk, &dst_live) {
        return make_clone_error_receipt(
            plan,
            rej.stage,
            rej.error_code,
            rej.message,
            rej.bitlocker_status,
            warnings,
            None,
        );
    }

    if dst_live.is_read_only {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "TARGET_DISK_READ_ONLY",
            "目标磁盘处于只读（Read-Only）状态，无法写入克隆数据".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if src_live.volumes.iter().any(|v| v.extent_count > 1) {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "SPANNED_VOLUME_BLOCKED",
            "源磁盘包含跨区/带区多物理段卷（extent_count > 1），v1 禁止克隆".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if dst_live.is_system_or_boot_disk
        || !dst_live.protected_system_offsets.is_empty()
        || dst_live.volumes.iter().any(|v| v.is_system_volume)
    {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "TARGET_IS_SYSTEM_OR_PROTECTED_DISK",
            "目标磁盘为当前系统/引导盘或包含受保护系统卷，永久禁止作为克隆覆盖目标".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if env.target_is_protected_or_migration_disk || env.target_is_reposlim_self_disk {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "TARGET_IS_PROTECTED_OR_MIGRATION_DISK",
            "目标磁盘为受保护盘、RepoSlim 自身所在盘或活跃搬家目标盘，已硬拦截".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    if env.source_is_dual_boot {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "DUAL_BOOT_SOURCE_BLOCKED",
            "检测到源磁盘包含多系统双引导配置，v1 诚实拦截以防误破坏多引导菜单".to_string(),
            HelperBitLockerStatus::Unknown,
            warnings,
            None,
        );
    }

    // Strict plaintext-only BitLocker verification on source (and fail-closed on target).
    let planned_src_offsets: Vec<u64> = spec
        .partitions
        .iter()
        .filter(|p| {
            matches!(
                p.strategy,
                ClonePartitionStrategy::NtfsBitmapVss
                    | ClonePartitionStrategy::FullPartitionSequential
            )
        })
        .map(|p| p.source_offset)
        .collect();
    if let Err(rej) = check_disk_bitlocker_plaintext_only(
        "源",
        src_disk,
        &src_live,
        &planned_src_offsets,
        "BITLOCKER_ACTIVE_BLOCKED",
    ) {
        return make_clone_error_receipt(
            plan,
            rej.stage,
            rej.error_code,
            rej.message,
            rej.bitlocker_status,
            warnings,
            None,
        );
    }
    if let Err(rej) = check_disk_bitlocker_plaintext_only(
        "目标",
        dst_disk,
        &dst_live,
        &[],
        "TARGET_BITLOCKER_ACTIVE_BLOCKED",
    ) {
        return make_clone_error_receipt(
            plan,
            rej.stage,
            rej.error_code,
            rej.message,
            rej.bitlocker_status,
            warnings,
            None,
        );
    }

    // Capacity / Large-to-Small hard blocker (never shrink or mutate source disk).
    let sec_u64 = u64::from(dst_sec);
    let dst_total_lbas = dst_disk.disk_length_bytes() / sec_u64;
    let (usable_start_bytes, usable_end_bytes) = match spec.target_style {
        PartitionStyle::Gpt => match compute_gpt_bounds(dst_total_lbas, dst_sec) {
            Ok((_, first_lba, last_lba)) => (first_lba * sec_u64, (last_lba + 1) * sec_u64),
            Err(e) => {
                return make_clone_error_receipt(
                    plan,
                    "preflight",
                    "TARGET_DISK_TOO_SMALL",
                    format!("目标磁盘容量不足以容纳 GPT 头与分区数组：{e}"),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    None,
                );
            }
        },
        PartitionStyle::Mbr => {
            let mbr_cap = dst_disk
                .disk_length_bytes()
                .min(MBR_MAX_U32_LBA.saturating_mul(512));
            (ONE_MIB, mbr_cap)
        }
        _ => unreachable!(),
    };
    let usable_capacity = usable_end_bytes.saturating_sub(usable_start_bytes);

    let total_live_src_bytes: u64 = src_live
        .partitions
        .iter()
        .filter(|p| !p.is_mbr_extended_container && !p.is_mbr_ebr_link)
        .fold(0u64, |acc, p| acc.saturating_add(p.partition_length));
    if total_live_src_bytes > usable_capacity {
        return make_clone_error_receipt(
            plan,
            "preflight",
            "TARGET_DISK_TOO_SMALL",
            format!(
                "大克小拦截：源盘实测分区总容量（{total_live_src_bytes} 字节）大于目标盘可用空间（{usable_capacity} 字节），v1 不改源盘"
            ),
            HelperBitLockerStatus::NotEncrypted,
            warnings,
            None,
        );
    }

    for part in &spec.partitions {
        if part.strategy == ClonePartitionStrategy::SkipUnallocated {
            continue;
        }
        let target_end = part.target_offset.saturating_add(part.target_length);
        if part.target_offset < usable_start_bytes || target_end > usable_end_bytes {
            return make_clone_error_receipt(
                plan,
                "preflight",
                "TARGET_DISK_TOO_SMALL",
                format!(
                    "大克小拦截：目标分区区间 [{}, {target_end}) 超出目标盘可用边界 [{usable_start_bytes}, {usable_end_bytes})",
                    part.target_offset
                ),
                HelperBitLockerStatus::NotEncrypted,
                warnings,
                None,
            );
        }
        if matches!(
            part.strategy,
            ClonePartitionStrategy::NtfsBitmapVss | ClonePartitionStrategy::FullPartitionSequential
        ) {
            if part.target_length < part.source_length {
                return make_clone_error_receipt(
                    plan,
                    "preflight",
                    "TARGET_DISK_TOO_SMALL",
                    format!(
                        "大克小拦截：目标分区长度（{}）小于源分区长度（{}）",
                        part.target_length, part.source_length
                    ),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    None,
                );
            }
            if let Some(live_src) = src_live
                .partitions
                .iter()
                .find(|p| p.starting_offset == part.source_offset)
            {
                if part.target_length < live_src.partition_length {
                    return make_clone_error_receipt(
                        plan,
                        "preflight",
                        "TARGET_DISK_TOO_SMALL",
                        format!(
                            "大克小拦截：目标分区长度（{}）小于源盘实测分区长度（{}）",
                            part.target_length, live_src.partition_length
                        ),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        None,
                    );
                }
            }
        }
    }

    // Prepare effective partition plans (computing final tail-grow length if requested).
    let effective_partitions = compute_effective_target_partitions(spec, usable_end_bytes);

    // Pre-synthesize the target GPT or MBR table in memory BEFORE modifying disk or creating VSS
    // so GUID non-collision, 4Kn ESP >= 260 MiB, and MBR bootstrap checks fail fast with zero writes.
    let (table_write_steps, new_disk_id) = match synthesize_target_table(
        spec,
        &effective_partitions,
        src_disk,
        dst_total_lbas,
        dst_sec,
        rng16,
        rng4,
    ) {
        Ok(res) => res,
        Err((code, msg)) => {
            return make_clone_error_receipt(
                plan,
                "preflight",
                code,
                msg,
                HelperBitLockerStatus::NotEncrypted,
                warnings,
                None,
            );
        }
    };

    if cancel.is_cancelled() {
        return make_clone_error_receipt(
            plan,
            "cancelled",
            ERR_USER_CANCELLED,
            "克隆任务在开始写入前已按用户请求取消".to_string(),
            HelperBitLockerStatus::NotEncrypted,
            warnings,
            Some(CloneOpResult {
                source_disk_number: spec.source_disk_number,
                target_disk_number: plan.target_disk_number,
                bytes_copied: 0,
                bytes_skipped_by_bitmap: 0,
                partitions_cloned: 0,
                tail_grown_bytes: 0,
                new_disk_guid_or_signature: new_disk_id,
                os_repair_applied: false,
                winre_reset_required_reenable: false,
                vss_shadows_cleaned: 0,
                cancelled_cleanly: true,
            }),
        );
    }

    // ------------------------------------------------------------------------
    // Stage 2: Create VSS Shadows for NTFS Partitions & Persist Cleanup Journal
    // ------------------------------------------------------------------------
    progress.report("creating_vss", 6.0, 0, 1, 0, "正在为 NTFS 源分区创建 VSS 快照并落盘清理日志…");
    let mut vss_guard = VssSessionGuard::new(vss_backend, plan.op_id.clone());
    let mut shadow_by_src_offset: BTreeMap<u64, VssShadowLease> = BTreeMap::new();

    for part in &effective_partitions {
        if part.strategy != ClonePartitionStrategy::NtfsBitmapVss {
            continue;
        }
        let volume_root = src_live
            .volumes
            .iter()
            .find(|v| v.starting_offset == part.source_offset)
            .map(|v| v.volume_guid_path.clone())
            .unwrap_or_else(|| {
                format!(
                    r"\\?\Disk{}Partition{}\",
                    spec.source_disk_number, part.source_partition_number
                )
            });
        match vss_guard.create_and_journal_shadow(&volume_root) {
            Ok(lease) => {
                shadow_by_src_offset.insert(part.source_offset, lease);
            }
            Err(e) => {
                let cleaned = vss_guard.cleanup_now(&mut warnings);
                return make_clone_error_receipt(
                    plan,
                    "creating_vss",
                    "VSS_SHADOW_CREATE_FAILED",
                    format!("为源 NTFS 分区（offset=0x{:X}）创建 VSS 快照失败：{e}", part.source_offset),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    Some(CloneOpResult {
                        source_disk_number: spec.source_disk_number,
                        target_disk_number: plan.target_disk_number,
                        bytes_copied: 0,
                        bytes_skipped_by_bitmap: 0,
                        partitions_cloned: 0,
                        tail_grown_bytes: 0,
                        new_disk_guid_or_signature: new_disk_id,
                        os_repair_applied: false,
                        winre_reset_required_reenable: false,
                        vss_shadows_cleaned: cleaned,
                        cancelled_cleanly: false,
                    }),
                );
            }
        }
    }

    // ------------------------------------------------------------------------
    // Stage 3: Lock & Dismount Target Volumes + Wipe Target Old Table Headers
    // ------------------------------------------------------------------------
    progress.report(
        "locking_target",
        10.0,
        0,
        1,
        0,
        "正在锁定卸载目标盘现有卷并擦除旧分区表头尾签名…",
    );
    let locked_target = match dst_locker.lock_and_dismount_all(&dst_live.volumes) {
        Ok(tok) => tok,
        Err(e) => {
            let cleaned = vss_guard.cleanup_now(&mut warnings);
            return make_clone_error_receipt(
                plan,
                "locking_target",
                "TARGET_VOLUME_LOCK_FAILED",
                format!("锁定并卸载目标盘现有卷失败：{e}"),
                HelperBitLockerStatus::NotEncrypted,
                warnings,
                Some(CloneOpResult {
                    source_disk_number: spec.source_disk_number,
                    target_disk_number: plan.target_disk_number,
                    bytes_copied: 0,
                    bytes_skipped_by_bitmap: 0,
                    partitions_cloned: 0,
                    tail_grown_bytes: 0,
                    new_disk_guid_or_signature: new_disk_id,
                    os_repair_applied: false,
                    winre_reset_required_reenable: false,
                    vss_shadows_cleaned: cleaned,
                    cancelled_cleanly: false,
                }),
            );
        }
    };

    if let Err(e) = copy_backend.wipe_target_table_headers(dst_disk) {
        drop(locked_target);
        let cleaned = vss_guard.cleanup_now(&mut warnings);
        return make_clone_error_receipt(
            plan,
            "wiping_target_headers",
            "WIPE_TARGET_HEADERS_FAILED",
            format!("擦除目标盘旧分区表头尾签名失败：{e}"),
            HelperBitLockerStatus::NotEncrypted,
            warnings,
            Some(CloneOpResult {
                source_disk_number: spec.source_disk_number,
                target_disk_number: plan.target_disk_number,
                bytes_copied: 0,
                bytes_skipped_by_bitmap: 0,
                partitions_cloned: 0,
                tail_grown_bytes: 0,
                new_disk_guid_or_signature: new_disk_id,
                os_repair_applied: false,
                winre_reset_required_reenable: false,
                vss_shadows_cleaned: cleaned,
                cancelled_cleanly: false,
            }),
        );
    }

    // ------------------------------------------------------------------------
    // Stage 4: Per-Partition Hybrid Copy Loop with Cooperative Cancellation
    // ------------------------------------------------------------------------
    let mut bytes_copied: u64 = 0;
    let mut bytes_skipped_by_bitmap: u64 = 0;
    let mut partitions_cloned: u32 = 0;
    let total_planned_bytes: u64 = effective_partitions
        .iter()
        .filter(|p| p.strategy != ClonePartitionStrategy::SkipUnallocated)
        .fold(0u64, |acc, p| acc.saturating_add(p.source_length.max(p.target_length)))
        .max(1);

    let abort_cancelled = |dst_disk: &mut D,
                           copy_backend: &mut B,
                           vss_guard: &mut VssSessionGuard<'_, V>,
                           warnings: &mut Vec<String>,
                           bytes_copied: u64,
                           bytes_skipped_by_bitmap: u64,
                           partitions_cloned: u32,
                           new_disk_id: String|
     -> DiskOpReceipt {
        if let Err(e) = copy_backend.wipe_target_table_headers(dst_disk) {
            warnings.push(format!("取消时清理目标盘分区表签名失败：{e}"));
        }
        let cleaned = vss_guard.cleanup_now(warnings);
        make_clone_error_receipt(
            plan,
            "cancelled",
            ERR_USER_CANCELLED,
            "克隆任务已在安全块边界中止，目标残留签名与 VSS 快照已全部清理".to_string(),
            HelperBitLockerStatus::NotEncrypted,
            std::mem::take(warnings),
            Some(CloneOpResult {
                source_disk_number: spec.source_disk_number,
                target_disk_number: plan.target_disk_number,
                bytes_copied,
                bytes_skipped_by_bitmap,
                partitions_cloned,
                tail_grown_bytes: 0,
                new_disk_guid_or_signature: new_disk_id,
                os_repair_applied: false,
                winre_reset_required_reenable: false,
                vss_shadows_cleaned: cleaned,
                cancelled_cleanly: true,
            }),
        )
    };

    for part in &effective_partitions {
        if part.strategy == ClonePartitionStrategy::SkipUnallocated {
            continue;
        }
        if cancel.is_cancelled() {
            drop(locked_target);
            return abort_cancelled(
                dst_disk,
                copy_backend,
                &mut vss_guard,
                &mut warnings,
                bytes_copied,
                bytes_skipped_by_bitmap,
                partitions_cloned,
                new_disk_id,
            );
        }

        let vol_device = src_live
            .volumes
            .iter()
            .find(|v| v.starting_offset == part.source_offset)
            .map(|v| v.device_path.clone());

        match part.strategy {
            ClonePartitionStrategy::NtfsBitmapVss => {
                let Some(lease) = shadow_by_src_offset.get(&part.source_offset) else {
                    drop(locked_target);
                    let cleaned = vss_guard.cleanup_now(&mut warnings);
                    return make_clone_error_receipt(
                        plan,
                        "copying_partitions",
                        "VSS_LEASE_MISSING",
                        format!("找不到源 NTFS 分区（offset=0x{:X}）对应的 VSS 快照租约", part.source_offset),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        Some(CloneOpResult {
                            source_disk_number: spec.source_disk_number,
                            target_disk_number: plan.target_disk_number,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            tail_grown_bytes: 0,
                            new_disk_guid_or_signature: new_disk_id,
                            os_repair_applied: false,
                            winre_reset_required_reenable: false,
                            vss_shadows_cleaned: cleaned,
                            cancelled_cleanly: false,
                        }),
                    );
                };

                let src_ref = CloneSourcePartitionRef {
                    source_disk_number: spec.source_disk_number,
                    source_partition_number: part.source_partition_number,
                    source_offset: part.source_offset,
                    source_length: part.source_length,
                    logical_sector_size: dst_sec,
                    shadow_device_path: Some(lease.shadow_device_path.clone()),
                    volume_device_path: vol_device,
                };

                let bitmap_res = match copy_backend
                    .query_ntfs_bitmap_extents(&src_ref, DEFAULT_CLONE_MAX_CHUNK_BYTES)
                {
                    Ok(res) => res,
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "NTFS_BITMAP_QUERY_FAILED",
                            format!("查询源 NTFS 分区位图失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                };

                let unallocated = bitmap_res
                    .total_clusters
                    .saturating_sub(bitmap_res.allocated_clusters);
                bytes_skipped_by_bitmap = bytes_skipped_by_bitmap
                    .saturating_add(unallocated.saturating_mul(bitmap_res.bytes_per_cluster));

                let base_copied = bytes_copied;
                let mut part_progress_bytes = 0u64;
                let mut on_progress = |delta: u64| {
                    part_progress_bytes = part_progress_bytes.saturating_add(delta);
                    let cur = base_copied.saturating_add(part_progress_bytes);
                    let pct = (12.0 + (cur as f64 / total_planned_bytes as f64) * 68.0).min(80.0);
                    progress.report(
                        "copying_partitions",
                        pct as f32,
                        cur,
                        total_planned_bytes,
                        0,
                        "正在按位图区段拷贝 NTFS 分区…",
                    );
                };

                let stats = match copy_backend.copy_extents(
                    &src_ref,
                    dst_disk,
                    part.target_offset,
                    &bitmap_res.extents,
                    cancel,
                    &mut on_progress,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "NTFS_EXTENT_COPY_FAILED",
                            format!("拷贝 NTFS 位图区段失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                };
                bytes_copied = bytes_copied.saturating_add(stats.bytes_copied);
                if stats.cancelled || cancel.is_cancelled() {
                    drop(locked_target);
                    return abort_cancelled(
                        dst_disk,
                        copy_backend,
                        &mut vss_guard,
                        &mut warnings,
                        bytes_copied,
                        bytes_skipped_by_bitmap,
                        partitions_cloned,
                        new_disk_id,
                    );
                }

                // Step A0-1: Copy tail unaligned sectors `[TotalClusters*BPC, NumberSectors*BPS)`
                // and synthesize BOTH Primary `$Boot` and Backup `$Boot` from patched sector 0.
                let tail_info = match copy_backend.read_source_sector0_and_tail_remainder(&src_ref)
                {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "NTFS_BOOT_TAIL_READ_FAILED",
                            format!("读取源 NTFS 扇区 0 与尾余未满簇扇区失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                };

                if !tail_info.tail_remainder_bytes.is_empty() {
                    let tail_end = tail_info
                        .tail_remainder_offset
                        .saturating_add(tail_info.tail_remainder_bytes.len() as u64);
                    if tail_end > part.target_length {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "NTFS_TAIL_OUT_OF_BOUNDS",
                            "NTFS 尾余未满簇扇区超出目标分区长度".to_string(),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                    if let Err(e) = dst_disk.write_exact_at(
                        part.target_offset + tail_info.tail_remainder_offset,
                        &tail_info.tail_remainder_bytes,
                    ) {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "NTFS_TAIL_WRITE_FAILED",
                            format!("写入 NTFS 尾余未满簇扇区失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                    bytes_copied =
                        bytes_copied.saturating_add(tail_info.tail_remainder_bytes.len() as u64);
                }

                let mut patched_boot = tail_info.sector0;
                let target_start_lba = part.target_offset / sec_u64;
                if let Err(e) = patch_ntfs_boot_sector_hidden_sectors(&mut patched_boot, target_start_lba)
                {
                    let _ = copy_backend.wipe_target_table_headers(dst_disk);
                    drop(locked_target);
                    let cleaned = vss_guard.cleanup_now(&mut warnings);
                    return make_clone_error_receipt(
                        plan,
                        "copying_partitions",
                        e.error_code(),
                        format!("校验或修补 NTFS Primary $Boot HiddenSectors 失败：{e}"),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        Some(CloneOpResult {
                            source_disk_number: spec.source_disk_number,
                            target_disk_number: plan.target_disk_number,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            tail_grown_bytes: 0,
                            new_disk_guid_or_signature: new_disk_id,
                            os_repair_applied: false,
                            winre_reset_required_reenable: false,
                            vss_shadows_cleaned: cleaned,
                            cancelled_cleanly: false,
                        }),
                    );
                }

                let backup_end = tail_info
                    .backup_boot_sector_offset
                    .saturating_add(patched_boot.len() as u64);
                if backup_end > part.target_length {
                    let _ = copy_backend.wipe_target_table_headers(dst_disk);
                    drop(locked_target);
                    let cleaned = vss_guard.cleanup_now(&mut warnings);
                    return make_clone_error_receipt(
                        plan,
                        "copying_partitions",
                        "NTFS_BACKUP_BOOT_OUT_OF_BOUNDS",
                        "NTFS Backup $Boot 偏移超出目标分区长度".to_string(),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        Some(CloneOpResult {
                            source_disk_number: spec.source_disk_number,
                            target_disk_number: plan.target_disk_number,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            tail_grown_bytes: 0,
                            new_disk_guid_or_signature: new_disk_id,
                            os_repair_applied: false,
                            winre_reset_required_reenable: false,
                            vss_shadows_cleaned: cleaned,
                            cancelled_cleanly: false,
                        }),
                    );
                }

                // Mirror patched sector 0 to BOTH Primary $Boot (offset 0) and Backup $Boot (NumberSectors * BPS).
                if let Err(e) = dst_disk
                    .write_exact_at(part.target_offset, &patched_boot)
                    .and_then(|()| {
                        dst_disk.write_exact_at(
                            part.target_offset + tail_info.backup_boot_sector_offset,
                            &patched_boot,
                        )
                    })
                {
                    let _ = copy_backend.wipe_target_table_headers(dst_disk);
                    drop(locked_target);
                    let cleaned = vss_guard.cleanup_now(&mut warnings);
                    return make_clone_error_receipt(
                        plan,
                        "copying_partitions",
                        "NTFS_BOOT_MIRROR_WRITE_FAILED",
                        format!("同步写入目标 NTFS Primary/Backup $Boot 失败：{e}"),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        Some(CloneOpResult {
                            source_disk_number: spec.source_disk_number,
                            target_disk_number: plan.target_disk_number,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            tail_grown_bytes: 0,
                            new_disk_guid_or_signature: new_disk_id,
                            os_repair_applied: false,
                            winre_reset_required_reenable: false,
                            vss_shadows_cleaned: cleaned,
                            cancelled_cleanly: false,
                        }),
                    );
                }
                bytes_copied = bytes_copied.saturating_add(patched_boot.len() as u64);
                partitions_cloned += 1;
            }
            ClonePartitionStrategy::FullPartitionSequential => {
                // Step A0-3: Non-system FAT32/exFAT data partition uses read-only sequential copy, NEVER VSS.
                let src_ref = CloneSourcePartitionRef {
                    source_disk_number: spec.source_disk_number,
                    source_partition_number: part.source_partition_number,
                    source_offset: part.source_offset,
                    source_length: part.source_length,
                    logical_sector_size: dst_sec,
                    shadow_device_path: None,
                    volume_device_path: vol_device,
                };
                let base_copied = bytes_copied;
                let mut part_progress_bytes = 0u64;
                let mut on_progress = |delta: u64| {
                    part_progress_bytes = part_progress_bytes.saturating_add(delta);
                    let cur = base_copied.saturating_add(part_progress_bytes);
                    let pct = (12.0 + (cur as f64 / total_planned_bytes as f64) * 68.0).min(80.0);
                    progress.report(
                        "copying_partitions",
                        pct as f32,
                        cur,
                        total_planned_bytes,
                        0,
                        "正在顺序拷贝非 NTFS 数据分区…",
                    );
                };
                let stats = match copy_backend.copy_sequential_partition(
                    &src_ref,
                    dst_disk,
                    part.target_offset,
                    DEFAULT_CLONE_MAX_CHUNK_BYTES,
                    cancel,
                    &mut on_progress,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "SEQUENTIAL_PARTITION_COPY_FAILED",
                            format!("顺序拷贝数据分区失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                };
                bytes_copied = bytes_copied.saturating_add(stats.bytes_copied);
                if stats.cancelled || cancel.is_cancelled() {
                    drop(locked_target);
                    return abort_cancelled(
                        dst_disk,
                        copy_backend,
                        &mut vss_guard,
                        &mut warnings,
                        bytes_copied,
                        bytes_skipped_by_bitmap,
                        partitions_cloned,
                        new_disk_id,
                    );
                }
                partitions_cloned += 1;
            }
            ClonePartitionStrategy::ReserveZeroedMsr => {
                match zero_fill_range_cooperative(
                    dst_disk,
                    part.target_offset,
                    part.target_length,
                    cancel,
                ) {
                    Ok(true) => {
                        drop(locked_target);
                        return abort_cancelled(
                            dst_disk,
                            copy_backend,
                            &mut vss_guard,
                            &mut warnings,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            new_disk_id,
                        );
                    }
                    Ok(false) => {
                        bytes_copied = bytes_copied.saturating_add(part.target_length);
                        partitions_cloned += 1;
                    }
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "MSR_ZERO_WRITE_FAILED",
                            format!("清零目标 MSR 分区失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                }
            }
            ClonePartitionStrategy::RebuildFreshEsp => {
                // Zero initial ESP header area now; clean FAT32 formatting happens in Stage 6 after table commit.
                let wipe_len = part.target_length.min(ONE_MIB);
                match zero_fill_range_cooperative(dst_disk, part.target_offset, wipe_len, cancel) {
                    Ok(true) => {
                        drop(locked_target);
                        return abort_cancelled(
                            dst_disk,
                            copy_backend,
                            &mut vss_guard,
                            &mut warnings,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            new_disk_id,
                        );
                    }
                    Ok(false) => {
                        partitions_cloned += 1;
                    }
                    Err(e) => {
                        let _ = copy_backend.wipe_target_table_headers(dst_disk);
                        drop(locked_target);
                        let cleaned = vss_guard.cleanup_now(&mut warnings);
                        return make_clone_error_receipt(
                            plan,
                            "copying_partitions",
                            "ESP_PREWIPE_FAILED",
                            format!("预清零目标 ESP 头部失败：{e}"),
                            HelperBitLockerStatus::NotEncrypted,
                            warnings,
                            Some(CloneOpResult {
                                source_disk_number: spec.source_disk_number,
                                target_disk_number: plan.target_disk_number,
                                bytes_copied,
                                bytes_skipped_by_bitmap,
                                partitions_cloned,
                                tail_grown_bytes: 0,
                                new_disk_guid_or_signature: new_disk_id,
                                os_repair_applied: false,
                                winre_reset_required_reenable: false,
                                vss_shadows_cleaned: cleaned,
                                cancelled_cleanly: false,
                            }),
                        );
                    }
                }
            }
            ClonePartitionStrategy::SkipUnallocated => {}
        }
    }

    // Check cancellation right before committing the new partition table.
    if cancel.is_cancelled() {
        drop(locked_target);
        return abort_cancelled(
            dst_disk,
            copy_backend,
            &mut vss_guard,
            &mut warnings,
            bytes_copied,
            bytes_skipped_by_bitmap,
            partitions_cloned,
            new_disk_id,
        );
    }

    // ------------------------------------------------------------------------
    // Stage 5: Crash-Safe Partition Table Commit (LBA 0 Strictly Last) + Refresh + Tail Grow
    // ------------------------------------------------------------------------
    progress.report(
        "committing_table",
        82.0,
        bytes_copied,
        total_planned_bytes,
        0,
        "正在按崩溃安全顺序落盘新分区表（LBA 0 最后）并刷新内核布局…",
    );

    if let Err(e) = apply_write_steps(dst_disk, &table_write_steps) {
        let _ = copy_backend.wipe_target_table_headers(dst_disk);
        drop(locked_target);
        let cleaned = vss_guard.cleanup_now(&mut warnings);
        return make_clone_error_receipt(
            plan,
            "committing_table",
            "PARTITION_TABLE_COMMIT_FAILED",
            e,
            HelperBitLockerStatus::NotEncrypted,
            warnings,
            Some(CloneOpResult {
                source_disk_number: spec.source_disk_number,
                target_disk_number: plan.target_disk_number,
                bytes_copied,
                bytes_skipped_by_bitmap,
                partitions_cloned,
                tail_grown_bytes: 0,
                new_disk_guid_or_signature: new_disk_id,
                os_repair_applied: false,
                winre_reset_required_reenable: false,
                vss_shadows_cleaned: cleaned,
                cancelled_cleanly: false,
            }),
        );
    }

    drop(locked_target);
    if let Err(e) = dst_disk.update_properties() {
        let cleaned = vss_guard.cleanup_now(&mut warnings);
        return make_clone_error_receipt(
            plan,
            "refreshing_layout",
            "UPDATE_PROPERTIES_FAILED",
            format!("IOCTL_DISK_UPDATE_PROPERTIES 刷新目标磁盘布局失败：{e}"),
            HelperBitLockerStatus::NotEncrypted,
            warnings,
            Some(CloneOpResult {
                source_disk_number: spec.source_disk_number,
                target_disk_number: plan.target_disk_number,
                bytes_copied,
                bytes_skipped_by_bitmap,
                partitions_cloned,
                tail_grown_bytes: 0,
                new_disk_guid_or_signature: new_disk_id,
                os_repair_applied: false,
                winre_reset_required_reenable: false,
                vss_shadows_cleaned: cleaned,
                cancelled_cleanly: false,
            }),
        );
    }

    let mut tail_grown_bytes: u64 = 0;
    if let Some(tail_part) = effective_partitions.iter().find(|p| p.grow_to_fill_tail) {
        if tail_part.target_length > tail_part.source_length {
            progress.report(
                "growing_tail_ntfs",
                86.0,
                bytes_copied,
                total_planned_bytes,
                0,
                "正在自动扩容尾部 NTFS 文件系统以占满目标剩余空间…",
            );
            match os_repair_backend.grow_tail_ntfs_partition(
                dst_disk,
                tail_part.target_offset,
                tail_part.target_length,
            ) {
                Ok(grown) => {
                    tail_grown_bytes = grown;
                }
                Err(e) => {
                    let cleaned = vss_guard.cleanup_now(&mut warnings);
                    return make_clone_error_receipt(
                        plan,
                        "growing_tail_ntfs",
                        "TAIL_NTFS_GROW_FAILED",
                        format!("尾部 NTFS 自动扩容失败：{e}"),
                        HelperBitLockerStatus::NotEncrypted,
                        warnings,
                        Some(CloneOpResult {
                            source_disk_number: spec.source_disk_number,
                            target_disk_number: plan.target_disk_number,
                            bytes_copied,
                            bytes_skipped_by_bitmap,
                            partitions_cloned,
                            tail_grown_bytes: 0,
                            new_disk_guid_or_signature: new_disk_id,
                            os_repair_applied: false,
                            winre_reset_required_reenable: false,
                            vss_shadows_cleaned: cleaned,
                            cancelled_cleanly: false,
                        }),
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Stage 6: OsMigration Fresh ESP Format + Offline Repair + Offline Verification Gate
    // ------------------------------------------------------------------------
    let mut os_repair_applied = false;
    let mut winre_reset_required_reenable = false;

    if spec.mode == CloneMode::OsMigration {
        let esp_part = effective_partitions
            .iter()
            .find(|p| p.strategy == ClonePartitionStrategy::RebuildFreshEsp);
        let os_part = effective_partitions
            .iter()
            .find(|p| p.strategy == ClonePartitionStrategy::NtfsBitmapVss);

        if let Some(esp) = esp_part {
            progress.report(
                "formatting_esp",
                90.0,
                bytes_copied,
                total_planned_bytes,
                0,
                "正在格式化全新干净 FAT32 ESP 分区…",
            );
            if let Err(e) =
                os_repair_backend.format_fresh_esp(dst_disk, esp.target_offset, esp.target_length)
            {
                let _ = wipe_target_esp_boot_artifacts(dst_disk, esp.target_offset, esp.target_length);
                let cleaned = vss_guard.cleanup_now(&mut warnings);
                return make_clone_error_receipt(
                    plan,
                    "formatting_esp",
                    "ESP_FORMAT_FAILED",
                    format!("格式化全新目标 ESP 分区失败（已清理 ESP 引导区防误启）：{e}"),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    Some(CloneOpResult {
                        source_disk_number: spec.source_disk_number,
                        target_disk_number: plan.target_disk_number,
                        bytes_copied,
                        bytes_skipped_by_bitmap,
                        partitions_cloned,
                        tail_grown_bytes,
                        new_disk_guid_or_signature: new_disk_id,
                        os_repair_applied: false,
                        winre_reset_required_reenable: false,
                        vss_shadows_cleaned: cleaned,
                        cancelled_cleanly: false,
                    }),
                );
            }
        }

        let Some(os_p) = os_part else {
            let cleaned = vss_guard.cleanup_now(&mut warnings);
            return make_clone_error_receipt(
                plan,
                "repairing_os",
                "OS_PARTITION_MISSING",
                "OsMigration 缺少目标 NTFS 系统分区".to_string(),
                HelperBitLockerStatus::NotEncrypted,
                warnings,
                Some(CloneOpResult {
                    source_disk_number: spec.source_disk_number,
                    target_disk_number: plan.target_disk_number,
                    bytes_copied,
                    bytes_skipped_by_bitmap,
                    partitions_cloned,
                    tail_grown_bytes,
                    new_disk_guid_or_signature: new_disk_id,
                    os_repair_applied: false,
                    winre_reset_required_reenable: false,
                    vss_shadows_cleaned: cleaned,
                    cancelled_cleanly: false,
                }),
            );
        };

        let repair_ctx = CloneOsRepairContext {
            op_id: plan.op_id.clone(),
            source_disk_number: spec.source_disk_number,
            target_disk_number: plan.target_disk_number,
            target_style: spec.target_style,
            target_disk_id: new_disk_id.clone(),
            logical_sector_size: dst_sec,
            esp_offset: esp_part.map(|p| p.target_offset),
            esp_length: esp_part.map(|p| p.target_length),
            os_partition_offset: os_p.target_offset,
            os_partition_length: os_p.target_length,
            disable_target_hiberboot: spec.disable_target_hiberboot,
            reset_target_winre_xml: spec.reset_target_winre_xml,
        };

        progress.report(
            "repairing_os",
            93.0,
            bytes_copied,
            total_planned_bytes,
            0,
            "正在执行目标系统离线引导与注册表修复（BCD / MountedDevices / WinRE / Hiberboot）…",
        );

        let repair_outcome = match os_repair_backend.repair_cloned_os(dst_disk, &repair_ctx) {
            Ok(outcome) => outcome,
            Err(e) => {
                // Anti-split-brain cleanup: immediately wipe target ESP boot artifacts (or MBR
                // bootability) so firmware can NEVER accidentally boot a half-repaired clone.
                if let Some(esp) = esp_part {
                    if let Err(we) =
                        wipe_target_esp_boot_artifacts(dst_disk, esp.target_offset, esp.target_length)
                    {
                        warnings.push(format!("防裂脑擦除目标 ESP 失败：{we}"));
                    }
                } else if spec.target_style == PartitionStyle::Mbr {
                    if let Err(we) = neutralize_target_mbr_bootability(dst_disk) {
                        warnings.push(format!("防裂脑清除目标 MBR 引导标记失败：{we}"));
                    }
                }
                let cleaned = vss_guard.cleanup_now(&mut warnings);
                return make_clone_error_receipt(
                    plan,
                    "repairing_os",
                    "OS_REPAIR_FAILED",
                    format!("目标系统离线引导修复失败，已执行防裂脑清理（清除半残目标引导区）：{e}"),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    Some(CloneOpResult {
                        source_disk_number: spec.source_disk_number,
                        target_disk_number: plan.target_disk_number,
                        bytes_copied,
                        bytes_skipped_by_bitmap,
                        partitions_cloned,
                        tail_grown_bytes,
                        new_disk_guid_or_signature: new_disk_id,
                        os_repair_applied: false,
                        winre_reset_required_reenable: false,
                        vss_shadows_cleaned: cleaned,
                        cancelled_cleanly: false,
                    }),
                );
            }
        };

        os_repair_applied = repair_outcome.os_repair_applied;
        winre_reset_required_reenable = repair_outcome.winre_reset_required_reenable;
        warnings.extend(repair_outcome.warnings);

        progress.report(
            "verifying_offline",
            96.0,
            bytes_copied,
            total_planned_bytes,
            0,
            "正在执行目标系统离线可启动性自检闸门…",
        );

        if let Err(e) = os_repair_backend.verify_cloned_target_offline(dst_disk, &repair_ctx) {
            if let Some(esp) = esp_part {
                if let Err(we) =
                    wipe_target_esp_boot_artifacts(dst_disk, esp.target_offset, esp.target_length)
                {
                    warnings.push(format!("自检失败后防裂脑擦除目标 ESP 失败：{we}"));
                }
            } else if spec.target_style == PartitionStyle::Mbr {
                if let Err(we) = neutralize_target_mbr_bootability(dst_disk) {
                    warnings.push(format!("自检失败后防裂脑清除目标 MBR 引导标记失败：{we}"));
                }
            }
            let cleaned = vss_guard.cleanup_now(&mut warnings);
            return make_clone_error_receipt(
                plan,
                "verifying_offline",
                "OFFLINE_VERIFY_FAILED",
                format!("目标系统离线自检闸门未通过，已阻断并清理目标引导区：{e}"),
                HelperBitLockerStatus::NotEncrypted,
                warnings,
                Some(CloneOpResult {
                    source_disk_number: spec.source_disk_number,
                    target_disk_number: plan.target_disk_number,
                    bytes_copied,
                    bytes_skipped_by_bitmap,
                    partitions_cloned,
                    tail_grown_bytes,
                    new_disk_guid_or_signature: new_disk_id,
                    os_repair_applied,
                    winre_reset_required_reenable,
                    vss_shadows_cleaned: cleaned,
                    cancelled_cleanly: false,
                }),
            );
        }
    } else {
        // In DataDisk mode, if a RebuildFreshEsp partition was explicitly requested, format it cleanly.
        for esp in effective_partitions
            .iter()
            .filter(|p| p.strategy == ClonePartitionStrategy::RebuildFreshEsp)
        {
            if let Err(e) =
                os_repair_backend.format_fresh_esp(dst_disk, esp.target_offset, esp.target_length)
            {
                let cleaned = vss_guard.cleanup_now(&mut warnings);
                return make_clone_error_receipt(
                    plan,
                    "formatting_esp",
                    "ESP_FORMAT_FAILED",
                    format!("格式化目标 ESP 分区失败：{e}"),
                    HelperBitLockerStatus::NotEncrypted,
                    warnings,
                    Some(CloneOpResult {
                        source_disk_number: spec.source_disk_number,
                        target_disk_number: plan.target_disk_number,
                        bytes_copied,
                        bytes_skipped_by_bitmap,
                        partitions_cloned,
                        tail_grown_bytes,
                        new_disk_guid_or_signature: new_disk_id,
                        os_repair_applied: false,
                        winre_reset_required_reenable: false,
                        vss_shadows_cleaned: cleaned,
                        cancelled_cleanly: false,
                    }),
                );
            }
        }
    }

    // ------------------------------------------------------------------------
    // Stage 7: Cleanup VSS Shadows & Journal -> Completed Receipt
    // ------------------------------------------------------------------------
    progress.report(
        "cleaning_vss",
        98.0,
        bytes_copied,
        total_planned_bytes,
        0,
        "正在清理 VSS 快照与恢复日志…",
    );
    let vss_shadows_cleaned = vss_guard.cleanup_now(&mut warnings);

    progress.report(
        "completed",
        100.0,
        bytes_copied,
        total_planned_bytes,
        0,
        "整盘克隆已完成并通过校验",
    );

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "整盘克隆成功（源盘 Disk {} -> 目标盘 Disk {}，克隆 {} 个分区）",
            spec.source_disk_number, plan.target_disk_number, partitions_cloned
        ),
        warnings,
        bitlocker_status: HelperBitLockerStatus::NotEncrypted,
        snapshot_sha256: None,
        snapshot_matches_live_layout: None,
        restored_segment_count: None,
        verified_virtual_disk: Some(dst_disk.is_virtual_disk()),
        diagnostics: None,
        resize_result: None,
        shift_result: None,
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: Some(CloneOpResult {
            source_disk_number: spec.source_disk_number,
            target_disk_number: plan.target_disk_number,
            bytes_copied,
            bytes_skipped_by_bitmap,
            partitions_cloned,
            tail_grown_bytes,
            new_disk_guid_or_signature: new_disk_id,
            os_repair_applied,
            winre_reset_required_reenable,
            vss_shadows_cleaned,
            cancelled_cleanly: false,
        }),
    }
}

fn compute_effective_target_partitions(
    spec: &CloneDiskSpec,
    usable_end_bytes: u64,
) -> Vec<ClonePartitionPlan> {
    let mut parts = spec.partitions.clone();
    for part in &mut parts {
        if part.grow_to_fill_tail && part.strategy == ClonePartitionStrategy::NtfsBitmapVss {
            let max_aligned_len =
                (usable_end_bytes.saturating_sub(part.target_offset) / ONE_MIB) * ONE_MIB;
            if part.target_length == part.source_length && max_aligned_len > part.target_length {
                part.target_length = max_aligned_len;
            }
        }
    }
    parts
}

fn synthesize_target_table<S, F16, F4>(
    spec: &CloneDiskSpec,
    effective_partitions: &[ClonePartitionPlan],
    src_disk: &mut S,
    dst_total_lbas: u64,
    logical_sector_size: u32,
    rng16: F16,
    rng4: F4,
) -> Result<(Vec<SectorWriteStep>, String), (&'static str, String)>
where
    S: BlockDevice,
    F16: FnMut() -> Result<[u8; 16], String>,
    F4: FnMut() -> Result<[u8; 4], String>,
{
    match spec.target_style {
        PartitionStyle::Gpt => {
            let src_guids = collect_source_gpt_guids(src_disk)
                .map_err(|e| (e.error_code(), format!("读取源盘 GPT GUID 集合失败：{e}")))?;
            let gpt_img = build_cloned_gpt_layout(
                effective_partitions,
                &src_guids,
                dst_total_lbas,
                logical_sector_size,
                rng16,
            )
            .map_err(|e| (e.error_code(), format!("合成目标 GPT 布局失败：{e}")))?;
            Ok((gpt_img.write_steps, gpt_img.new_disk_id))
        }
        PartitionStyle::Mbr => {
            let mut src_lba0 = vec![0u8; 512];
            src_disk
                .read_exact_at(0, &mut src_lba0)
                .map_err(|e| ("IO_READ_FAILED", format!("读取源盘 LBA 0 失败：{e}")))?;
            let src_sig = u32::from_le_bytes(src_lba0[440..444].try_into().unwrap());
            let mbr_img = build_cloned_mbr_layout(
                effective_partitions,
                Some(&src_lba0),
                Some(src_sig),
                spec.preserve_mbr_bootstrap,
                dst_total_lbas,
                logical_sector_size,
                rng4,
            )
            .map_err(|e| (e.error_code(), format!("合成目标 MBR 布局失败：{e}")))?;
            Ok((mbr_img.write_steps, mbr_img.new_disk_id))
        }
        _ => Err((
            "UNSUPPORTED_TARGET_PARTITION_STYLE",
            "仅支持合成 GPT 或 MBR 目标分区表".to_string(),
        )),
    }
}
