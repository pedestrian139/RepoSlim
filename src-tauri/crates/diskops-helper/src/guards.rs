//! Fail-Closed dual-layer pre-flight security guards executed before ANY disk operation.
//!
//! Mandatory guard sequence:
//! Phase 1 (identity & unconditional hard blockers):
//! 1. Sealed `DiskOpPlan` integrity (`plan_sha256` & field invariants).
//! 2. Same-handle 5-tuple anti-TOCTOU fingerprint verification (binds live state even if damaged).
//! 3. `require_virtual_disk_only` sandbox safety switch.
//! 4. Unconditional storage topology hard blockers: Storage Spaces, live LDM dynamic disk,
//!    Offline, Read-Only, and System / Boot / `C:` disk.
//!
//! Phase 2 (topology rescue whitelist & dual-layer BitLocker + full diagnostics):
//! 5. Controlled `RestoreMetadataSnapshot` / `VerifyMetadataSnapshot` rescue whitelist:
//!    - Permits damaged `RAW` / corrupted GPT / pseudo-Hybrid MBR live states ONLY when the
//!      verified snapshot passes hardware compatibility checks, `expected_snapshot_sha256`
//!      pinning (mandatory on restore), and direct raw-sector inspection confirms the snapshot
//!      source was NOT Hybrid MBR and NOT LDM dynamic disk.
//!    - Ordinary writes and `VerifyPlanDryRun` keep full strict blocking.
//! 6. Dual-layer BitLocker detection:
//!    - Layer 1: raw partition boot sector `-FVE-FS-` OEM ID AND BitLocker To Go (FAT32/exFAT)
//!      FVE metadata GUIDs across `live.partition_offsets` (and snapshot original offsets in
//!      rescue mode, with strict alignment/overflow/bounds verification).
//!    - Layer 2: official WMI `Win32_EncryptableVolume` read-only query (`PKT_PRIVACY`).
//!      When a damaged disk being rescued has 0 mounted volumes, Layer 2 gracefully falls back
//!      to Layer 1 over snapshot original partition offsets instead of false Fail-Closed.

use std::collections::BTreeSet;
use std::fmt;

use diskops_proto::{
    check_delete_partition_snapshot_restore_eligibility,
    check_snapshot_restore_against_live_partitions, crc32_ieee, extract_snapshot_partition_spans,
    validate_shift_disk_serial_requirement, verify_journal_hardware_compat, BitLockerDiagnostics,
    BitLockerVolumeDiag, DiskOpDiagnostics, DiskOpKind, DiskOpPlan, HelperBitLockerStatus,
    LiveOnlinePartitionSpan, MetadataSnapshot, PartitionStyle, RollbackScope, SegmentKind,
    ShiftJournalPhase, SnapshotRestoreConflict, SnapshotSourceOp, VerifiedShiftJournal,
    MIN_SHIFT_DISTANCE_BYTES,
};

use crate::block_device::{BitLockerProbeStatus, BlockDevice, LiveDiskInspection};

/// Standard NTFS / BitLocker OEM ID at boot-sector bytes `3..11`.
pub const BITLOCKER_OEM_ID: &[u8; 8] = b"-FVE-FS-";

/// BitLocker To Go (FAT32 / removable media) FVE GUID `4967D63B-2E29-4AD8-8399-F6A339E3D001`
/// in Windows mixed-endian on-disk byte representation.
pub const BITLOCKER_TO_GO_GUID_FAT: [u8; 16] = [
    0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0,
    0x01,
];

/// BitLocker To Go (exFAT) FVE GUID `92A84D3B-DD80-4D08-9E4C-E4BA07D47178`
/// in Windows mixed-endian on-disk byte representation.
pub const BITLOCKER_TO_GO_GUID_EXFAT: [u8; 16] = [
    0x3B, 0x4D, 0xA8, 0x92, 0x80, 0xDD, 0x08, 0x4D, 0x9E, 0x4C, 0xE4, 0xBA, 0x07, 0xD4, 0x71,
    0x78,
];

const LDM_METADATA_GPT_GUID: (u32, u16, u16, [u8; 8]) = (
    0x5808_C8AA,
    0x7E8F,
    0x42E0,
    [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3],
);
const LDM_DATA_GPT_GUID: (u32, u16, u16, [u8; 8]) = (
    0xAF9B_60A0,
    0x1431,
    0x4F62,
    [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD],
);

/// Classification of live LBA 0 + LBA 1 hybrid/split-brain layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridMbrKind {
    None,
    /// True/standard Hybrid MBR: both `0xEE` and another non-zero MBR entry + valid `EFI PART`.
    StandardHybrid,
    /// Pseudo-Hybrid split-brain (e.g. GPT->MBR half-write): non-`0xEE` MBR entry + valid `EFI PART`.
    PseudoHybridSplitBrain,
}

/// Verified topology facts derived directly from a snapshot's raw sector payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSourceTopology {
    pub is_hybrid_mbr: bool,
    pub is_ldm_dynamic: bool,
    pub partition_offsets: Vec<u64>,
}

/// Context passed into Phase 2 guards strictly for `RestoreMetadataSnapshot` /
/// `VerifyMetadataSnapshot` after file integrity, hash pinning, and hardware compat checks pass.
#[derive(Debug, Clone, Copy)]
pub struct RescueSnapshotContext<'a> {
    pub snapshot: &'a MetadataSnapshot,
}

/// Context passed into Stage 3B Phase 2 guards strictly for `ResumePartitionShift` after
/// journal and linked snapshot integrity/hash pinning have passed.
#[derive(Debug, Clone, Copy)]
pub struct ResumeJournalContext<'a> {
    pub journal: &'a VerifiedShiftJournal,
    pub snapshot: &'a MetadataSnapshot,
}

/// Structured guard refusal with explicit stage, machine-readable error code, and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRejection {
    pub stage: &'static str,
    pub error_code: &'static str,
    pub message: String,
    pub bitlocker_status: HelperBitLockerStatus,
    pub diagnostics: Option<Box<DiskOpDiagnostics>>,
}

impl fmt::Display for GuardRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}:{}] {}", self.stage, self.error_code, self.message)
    }
}

impl std::error::Error for GuardRejection {}

/// Result of passing all pre-flight guards.
#[derive(Debug, Clone)]
pub struct PreflightOutcome {
    pub live: LiveDiskInspection,
    pub bitlocker_status: HelperBitLockerStatus,
    pub warnings: Vec<String>,
    pub diagnostics: DiskOpDiagnostics,
    /// True during `OnlinePartitionResize` when another (non-target) volume on the same disk is
    /// BitLocker-encrypted or unknown, which forces disabling legacy `SET_DRIVE_LAYOUT_EX` fallback.
    pub disk_has_other_encrypted_or_unknown_volume: bool,
}

const GPT_BASIC_DATA_GUID_LOWER: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
const GPT_ESP_GUID_LOWER: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
const GPT_MSR_GUID_LOWER: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
const GPT_WINRE_GUID_LOWER: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
const GPT_LDM_META_GUID_LOWER: &str = "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3";
const GPT_LDM_DATA_GUID_LOWER: &str = "af9b60a0-1431-4f62-bc68-3311714a69ad";
const GPT_STORAGE_SPACES_GUID_LOWER: &str = "e75caf8f-f680-4cee-afa3-b001e56efc2d";

fn extract_resize_target_locator(plan: &DiskOpPlan) -> Option<(u32, u64, u64)> {
    match &plan.operation {
        DiskOpKind::OnlineShrinkPartition {
            partition_number,
            expected_starting_offset,
            expected_partition_length,
            ..
        }
        | DiskOpKind::OnlineGrowPartition {
            partition_number,
            expected_starting_offset,
            expected_partition_length,
            ..
        } => Some((
            *partition_number,
            *expected_starting_offset,
            *expected_partition_length,
        )),
        _ => None,
    }
}

fn extract_lightweight_target_offset(plan: &DiskOpPlan) -> Option<u64> {
    match &plan.operation {
        DiskOpKind::ChangeVolumeLabel { target, .. }
        | DiskOpKind::ChangeDriveLetter { target, .. } => Some(target.expected_starting_offset),
        _ => None,
    }
}

fn extract_format_target_offset(plan: &DiskOpPlan) -> Option<u64> {
    match &plan.operation {
        DiskOpKind::FormatPartition { target, .. } => Some(target.expected_starting_offset),
        _ => None,
    }
}

/// Checks whether a raw partition first sector carries `-FVE-FS-` OEM ID OR a BitLocker To Go
/// (FAT32 / exFAT) FVE boot-sector GUID.
pub fn boot_sector_has_any_bitlocker_signature(boot_sector: &[u8]) -> Option<&'static str> {
    if boot_sector
        .get(3..11)
        .is_some_and(|oem| oem == BITLOCKER_OEM_ID)
    {
        return Some("-FVE-FS-");
    }
    let scan_window = boot_sector.get(..512).unwrap_or(boot_sector);
    if scan_window
        .windows(16)
        .any(|w| w == BITLOCKER_TO_GO_GUID_FAT)
    {
        return Some("BitLocker-To-Go-GUID(4967D63B)");
    }
    if scan_window
        .windows(16)
        .any(|w| w == BITLOCKER_TO_GO_GUID_EXFAT)
    {
        return Some("BitLocker-To-Go-GUID(92A84D3B)");
    }
    None
}

fn is_valid_efi_part_header(hdr: &[u8]) -> bool {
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

/// Classifies LBA 0 + optional LBA 1 as `None`, `StandardHybrid`, or `PseudoHybridSplitBrain`.
pub fn detect_hybrid_mbr_kind(lba0: &[u8], lba1: Option<&[u8]>) -> HybridMbrKind {
    if lba0.len() < 512 || lba0[510..512] != [0x55, 0xAA] {
        return HybridMbrKind::None;
    }
    let mut has_ee = false;
    let mut has_other_nonzero = false;
    for slot in 0..4usize {
        let base = 446 + slot * 16;
        let part_type = lba0[base + 4];
        if part_type == 0xEE {
            has_ee = true;
        } else if part_type != 0x00 {
            has_other_nonzero = true;
        }
    }
    if !has_other_nonzero {
        return HybridMbrKind::None;
    }
    let Some(hdr) = lba1 else {
        return HybridMbrKind::None;
    };
    if !is_valid_efi_part_header(hdr) {
        return HybridMbrKind::None;
    }
    if has_ee {
        HybridMbrKind::StandardHybrid
    } else {
        HybridMbrKind::PseudoHybridSplitBrain
    }
}

/// Verifies from raw sectors that a 0-partition, 0-volume disk holds a clean, empty GPT or MBR
/// partition table with zero BitLocker signatures and zero leftover partition entries.
fn verify_clean_empty_partition_table<D: BlockDevice>(
    device: &mut D,
    live: &LiveDiskInspection,
    hybrid_kind: HybridMbrKind,
    lba0: &[u8],
    lba1: Option<&[u8]>,
) -> bool {
    if !live.partitions.is_empty()
        || !live.partition_offsets.is_empty()
        || !live.volumes.is_empty()
        || live.is_ldm_dynamic
        || hybrid_kind != HybridMbrKind::None
    {
        return false;
    }
    if boot_sector_has_any_bitlocker_signature(lba0).is_some()
        || lba1.is_some_and(|b| boot_sector_has_any_bitlocker_signature(b).is_some())
    {
        return false;
    }
    if lba0.len() < 512 || lba0[510..512] != [0x55, 0xAA] {
        return false;
    }
    match live.fingerprint.partition_style {
        PartitionStyle::Gpt => {
            let mut ee_count = 0usize;
            for slot in 0..4usize {
                let entry = &lba0[446 + slot * 16..446 + (slot + 1) * 16];
                if entry[4] == 0xEE {
                    ee_count += 1;
                } else if entry.iter().any(|&b| b != 0) {
                    return false;
                }
            }
            if ee_count != 1 {
                return false;
            }
            let Some(hdr) = lba1 else {
                return false;
            };
            if !is_valid_efi_part_header(hdr) {
                return false;
            }
            let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
            let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
            let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());
            if entry_sz < 128 || !(1..=1024).contains(&num_entries) || entries_lba < 2 {
                return false;
            }
            let sec = u64::from(live.logical_sector_size);
            if sec == 0 {
                return false;
            }
            let Some(arr_len) = num_entries.checked_mul(entry_sz) else {
                return false;
            };
            let arr_len_u64 = arr_len as u64;
            let rem = arr_len_u64 % sec;
            let Some(aligned_len_u64) = arr_len_u64.checked_add(if rem == 0 { 0 } else { sec - rem })
            else {
                return false;
            };
            let Some(entries_off) = entries_lba.checked_mul(sec) else {
                return false;
            };
            let Some(entries_end) = entries_off.checked_add(aligned_len_u64) else {
                return false;
            };
            if entries_end > live.fingerprint.disk_length_bytes {
                return false;
            }
            let Ok(aligned_len) = usize::try_from(aligned_len_u64) else {
                return false;
            };
            let mut arr_buf = vec![0u8; aligned_len];
            if device.read_exact_at(entries_off, &mut arr_buf).is_err() {
                return false;
            }
            let arr = &arr_buf[..arr_len];
            if crc32_ieee(arr) != expected_crc {
                return false;
            }
            for i in 0..num_entries {
                let e = &arr[i * entry_sz..(i + 1) * entry_sz];
                if e[0..16].iter().any(|&b| b != 0) || e[32..48].iter().any(|&b| b != 0) {
                    return false;
                }
            }
            true
        }
        PartitionStyle::Mbr => {
            lba0[446..510].iter().all(|&b| b == 0) && !lba1.is_some_and(is_valid_efi_part_header)
        }
        PartitionStyle::Raw | PartitionStyle::Unknown => false,
    }
}

/// Detects standard Hybrid MBR or GPT/MBR pseudo-Hybrid split-brain directly from raw sectors.
pub fn detect_hybrid_mbr(lba0: &[u8], lba1: Option<&[u8]>) -> bool {
    detect_hybrid_mbr_kind(lba0, lba1) != HybridMbrKind::None
}

fn is_ldm_gpt_type_guid(entry: &[u8]) -> bool {
    if entry.len() < 16 {
        return false;
    }
    let t1 = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
    let t2 = u16::from_le_bytes([entry[4], entry[5]]);
    let t3 = u16::from_le_bytes([entry[6], entry[7]]);
    let t4: [u8; 8] = entry[8..16].try_into().unwrap();
    let guid = (t1, t2, t3, t4);
    guid == LDM_METADATA_GPT_GUID || guid == LDM_DATA_GPT_GUID
}

/// Inspects a verified snapshot's raw sector payloads directly (never trusting manifest claims
/// alone) to detect Hybrid MBR / LDM dynamic disks and gather all original partition byte offsets.
pub fn inspect_snapshot_source_topology(snapshot: &MetadataSnapshot) -> SnapshotSourceTopology {
    let sec_u64 = u64::from(snapshot.manifest.logical_sector_size);
    let mut lba0: Option<&[u8]> = None;
    let mut lba1: Option<&[u8]> = None;
    let mut entry_size: usize = 128;
    let mut is_ldm_dynamic = false;
    let mut offsets: BTreeSet<u64> = snapshot.manifest.partition_offsets.iter().copied().collect();

    for seg in &snapshot.segments {
        match seg.meta.kind {
            SegmentKind::MbrLba0 if seg.meta.lba == 0 => {
                lba0 = Some(seg.data.as_slice());
            }
            SegmentKind::GptPrimaryHeader if seg.meta.lba == 1 => {
                lba1 = Some(seg.data.as_slice());
                if seg.data.len() >= 88 {
                    let es = u32::from_le_bytes([
                        seg.data[84],
                        seg.data[85],
                        seg.data[86],
                        seg.data[87],
                    ]) as usize;
                    if es >= 128 {
                        entry_size = es;
                    }
                }
            }
            _ => {}
        }
    }

    let is_hybrid_mbr = lba0.is_some_and(|b0| detect_hybrid_mbr_kind(b0, lba1) != HybridMbrKind::None);

    // Parse MBR primary partition slots.
    if let Some(b0) = lba0 {
        if b0.len() >= 512 && b0[510..512] == [0x55, 0xAA] {
            for slot in 0..4usize {
                let base = 446 + slot * 16;
                let pty = b0[base + 4];
                let first_lba = u32::from_le_bytes([
                    b0[base + 8],
                    b0[base + 9],
                    b0[base + 10],
                    b0[base + 11],
                ]) as u64;
                let num_sec = u32::from_le_bytes([
                    b0[base + 12],
                    b0[base + 13],
                    b0[base + 14],
                    b0[base + 15],
                ]) as u64;
                if pty == 0x42 && num_sec > 0 {
                    is_ldm_dynamic = true;
                }
                if pty != 0
                    && !matches!(pty, 0x05 | 0x0F | 0x85 | 0xEE)
                    && num_sec > 0
                    && first_lba > 0
                {
                    if let Some(off) = first_lba.checked_mul(sec_u64) {
                        offsets.insert(off);
                    }
                }
            }
        }
    }

    // Parse GPT entry arrays and MBR EBR chains from verified segment payloads.
    for seg in &snapshot.segments {
        match seg.meta.kind {
            SegmentKind::GptPrimaryEntries | SegmentKind::GptBackupEntries => {
                if entry_size >= 128 {
                    for chunk in seg.data.chunks_exact(entry_size) {
                        if chunk[0..16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        if is_ldm_gpt_type_guid(chunk) {
                            is_ldm_dynamic = true;
                        }
                        if seg.meta.kind == SegmentKind::GptPrimaryEntries {
                            let first_lba = u64::from_le_bytes(chunk[32..40].try_into().unwrap());
                            if first_lba > 0 {
                                if let Some(off) = first_lba.checked_mul(sec_u64) {
                                    offsets.insert(off);
                                }
                            }
                        }
                    }
                }
            }
            SegmentKind::MbrEbrSector
                if seg.data.len() >= 512 && seg.data[510..512] == [0x55, 0xAA] =>
            {
                let l_type = seg.data[446 + 4];
                let l_rel = u32::from_le_bytes([
                    seg.data[446 + 8],
                    seg.data[446 + 9],
                    seg.data[446 + 10],
                    seg.data[446 + 11],
                ]) as u64;
                let l_len = u32::from_le_bytes([
                    seg.data[446 + 12],
                    seg.data[446 + 13],
                    seg.data[446 + 14],
                    seg.data[446 + 15],
                ]) as u64;
                if l_type == 0x42 && l_len > 0 {
                    is_ldm_dynamic = true;
                }
                if l_type != 0 && !matches!(l_type, 0x05 | 0x0F | 0x85) && l_len > 0 {
                    if let Some(off) = seg
                        .meta
                        .lba
                        .checked_add(l_rel)
                        .and_then(|l| l.checked_mul(sec_u64))
                    {
                        offsets.insert(off);
                    }
                }
            }
            _ => {}
        }
    }

    SnapshotSourceTopology {
        is_hybrid_mbr,
        is_ldm_dynamic,
        partition_offsets: offsets.into_iter().collect(),
    }
}

fn format_unknown_bitlocker_detail(
    live: &LiveDiskInspection,
    layer1_read_error: bool,
    volume_probes: &[BitLockerVolumeDiag],
) -> String {
    if !live.wmi_available {
        let connect_hr = live.wmi_connect_hr.as_deref().unwrap_or("-");
        let query_hr = live.wmi_query_hr.as_deref().unwrap_or("-");
        let err = live
            .wmi_error
            .as_deref()
            .unwrap_or("WMI Win32_EncryptableVolume 查询不可用");
        return format!(
            "WMI Win32_EncryptableVolume 查询失败（connect_hr={connect_hr}, query_hr={query_hr}: {err}），Fail-Closed 拒绝执行"
        );
    }
    if layer1_read_error {
        return "部分分区引导扇区无法读取或越界未对齐，无法完成第一层 BitLocker 特征核验（Fail-Closed）"
            .to_string();
    }
    let mut parts = Vec::new();
    for d in volume_probes {
        if !d.classified_status.starts_with("unknown") {
            continue;
        }
        parts.push(format!(
            "{} (wmi_listed={}, ProtectionStatus={:?}, ConversionStatus={:?}, EncryptionMethod={:?}, detail={})",
            d.device_id,
            d.wmi_listed,
            d.protection_status,
            d.conversion_status,
            d.encryption_method,
            d.detail.as_deref().unwrap_or("-")
        ));
    }
    if parts.is_empty() {
        "WMI Win32_EncryptableVolume 返回未知加密状态，无法明确证明目标卷未加密（Fail-Closed）"
            .to_string()
    } else {
        format!(
            "WMI Win32_EncryptableVolume 返回未知加密状态，Fail-Closed 拒绝执行：{}",
            parts.join(" | ")
        )
    }
}

/// Phase 1: Plan integrity, same-handle live 5-tuple anti-TOCTOU check, virtual-disk gate,
/// and unconditional hard blockers (NEVER waived by rescue whitelist).
pub fn run_preflight_phase1_identity_and_hard_blockers<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
) -> Result<LiveDiskInspection, GuardRejection> {
    plan.verify_integrity().map_err(|e| GuardRejection {
        stage: "preflight",
        error_code: "INVALID_PLAN",
        message: e.to_string(),
        bitlocker_status: HelperBitLockerStatus::Unknown,
        diagnostics: None,
    })?;

    if plan.target_disk_number != device.disk_number() {
        return Err(GuardRejection {
            stage: "preflight",
            error_code: "DISK_NUMBER_MISMATCH",
            message: format!(
                "已打开句柄的磁盘号({})与计划目标({})不一致",
                device.disk_number(),
                plan.target_disk_number
            ),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }

    let live = device.query_live_inspection().map_err(|e| GuardRejection {
        stage: "fingerprint",
        error_code: "INSPECTION_FAILED",
        message: format!("无法在同句柄上采集实时磁盘拓扑与指纹：{e}"),
        bitlocker_status: HelperBitLockerStatus::Unknown,
        diagnostics: None,
    })?;

    plan.expected_fingerprint
        .verify_against(&live.fingerprint)
        .map_err(|mismatch| GuardRejection {
            stage: "fingerprint",
            error_code: "FINGERPRINT_DRIFT_TOCTOU",
            message: mismatch.to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        })?;

    if plan.require_virtual_disk_only && !live.is_virtual_disk {
        return Err(GuardRejection {
            stage: "sandbox_gate",
            error_code: "NON_VIRTUAL_DISK_REJECTED",
            message: "已启用 require_virtual_disk_only 沙盒锁，拒绝操作非虚拟物理磁盘".to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }

    if live.is_storage_spaces {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "STORAGE_SPACES_BLOCKED",
            message: "目标盘属于 Windows Storage Spaces（存储空间），处于硬禁区，已拒绝执行"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_ldm_dynamic {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "LDM_DYNAMIC_DISK_BLOCKED",
            message: "检测到 LDM 动态磁盘（MBR 0x42 或 GPT 5808C8AA/AF9B60A0），处于硬禁区，已拒绝执行"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_offline {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "DISK_OFFLINE_BLOCKED",
            message: "目标磁盘处于脱机状态（DISK_ATTRIBUTE_OFFLINE），禁止执行底层操作"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_non_local_disk {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "NON_LOCAL_DISK_BLOCKED",
            message: "目标盘/卷属于非本地介质（网络/光驱/RAM 盘），处于硬禁区，已拒绝执行"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_read_only
        && (plan.operation.is_disk_write() || plan.operation.requires_cross_process_mutex())
    {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "DISK_READ_ONLY_BLOCKED",
            message: "目标磁盘处于只读保护状态（DISK_ATTRIBUTE_READ_ONLY），禁止写入".to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_read_only && plan.operation == DiskOpKind::VerifyPlanDryRun {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "DISK_READ_ONLY_BLOCKED",
            message: "目标磁盘处于只读保护状态（DISK_ATTRIBUTE_READ_ONLY），预检未通过".to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }

    if live.is_system_or_boot_disk && plan.operation.is_partition_style_convert() {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
            message: "禁止对系统盘/引导盘/包含页文件、休眠或活动引导分区的磁盘执行分区表互转；系统盘 MBR 转 GPT 请使用微软官方 mbr2gpt.exe"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_system_or_boot_disk && plan.operation.is_rebuild_partition_table() {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED",
            message: "禁止对系统盘/引导盘/包含页文件、休眠或活动引导分区的磁盘执行无快照分区表重建写回"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }

    let system_disk_forbidden = plan.rollback_scope != RollbackScope::NoSnapshotRequired
        && !plan.operation.is_online_partition_resize()
        && !plan.operation.is_partition_shift_op()
        && !matches!(plan.operation, DiskOpKind::SetPartitionHidden { .. })
        && (plan.operation == DiskOpKind::RestoreMetadataSnapshot
            || (plan.rollback_scope == RollbackScope::WholeDiskTableChange
                && matches!(
                    plan.operation,
                    DiskOpKind::VerifyPlanDryRun | DiskOpKind::RestoreMetadataSnapshot
                )));
    if live.is_system_or_boot_disk && system_disk_forbidden {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "SYSTEM_OR_BOOT_DISK_BLOCKED",
            message: "目标盘为系统盘 / 活动引导盘 / 包含 C: 卷，禁止执行整盘改表或元数据覆盖恢复"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }
    if live.is_system_or_boot_disk
        && plan.operation.is_partition_shift_op()
        && plan.rollback_scope == RollbackScope::WholeDiskTableChange
    {
        return Err(GuardRejection {
            stage: "topology",
            error_code: "SYSTEM_OR_BOOT_DISK_BLOCKED",
            message: "系统盘分区平移必须使用 NonSystemPartitionShift 回滚策略，禁止按整盘改表策略执行"
                .to_string(),
            bitlocker_status: HelperBitLockerStatus::Unknown,
            diagnostics: None,
        });
    }

    Ok(live)
}

/// Phase 2: Snapshot source topology check, live Hybrid/pseudo-Hybrid MBR check (with controlled
/// rescue whitelist for `RestoreMetadataSnapshot` / `VerifyMetadataSnapshot`), and dual-layer
/// BitLocker guard (with 0-mounted-volume Layer 1 fallback for damaged rescue targets).
pub fn run_preflight_phase2_topology_and_bitlocker<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: LiveDiskInspection,
    rescue_ctx: Option<RescueSnapshotContext<'_>>,
) -> Result<PreflightOutcome, GuardRejection> {
    let mut warnings = Vec::new();
    let mut rescue_whitelist_used = false;
    let mut rescue_whitelist_reason: Option<String> = None;

    let is_rescue_op = matches!(
        &plan.operation,
        DiskOpKind::RestoreMetadataSnapshot | DiskOpKind::VerifyMetadataSnapshot
    );
    let snapshot_topo = rescue_ctx.map(|ctx| inspect_snapshot_source_topology(ctx.snapshot));

    let live_matches_snapshot = rescue_ctx
        .is_some_and(|ctx| ctx.snapshot.manifest.fingerprint.verify_against(&live.fingerprint).is_ok());

    if let (Some(_ctx), Some(ref topo)) = (rescue_ctx, &snapshot_topo) {
        if topo.is_hybrid_mbr {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "HYBRID_MBR_BLOCKED",
                message: "快照记录的源盘布局本身为 Hybrid MBR，禁止经救盘白名单恢复".to_string(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
        if topo.is_ldm_dynamic {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                message: "快照记录的源盘布局包含 LDM 动态盘分区，禁止经救盘白名单恢复"
                    .to_string(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
        // On non-virtual physical disks with a damaged/mismatched layout, require a real serial
        // number so two serial-less identical-size RAW disks can never be cross-restored.
        if !live.is_virtual_disk && live.fingerprint.serial_number.is_none() && !live_matches_snapshot
        {
            return Err(GuardRejection {
                stage: "restore",
                error_code: "SNAPSHOT_HARDWARE_MISMATCH",
                message: "非虚拟物理盘缺少序列号且当前布局与快照不同，为防跨盘误覆盖已 Fail-Closed 拦截"
                    .to_string(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
    }

    // Read LBA 0 & LBA 1 directly from raw sectors on the same handle.
    let sec = live.logical_sector_size as usize;
    let sec_u64 = u64::from(live.logical_sector_size);
    let mut lba0 = vec![0u8; sec];
    device.read_exact_at(0, &mut lba0).map_err(|e| GuardRejection {
        stage: "topology",
        error_code: "LBA0_READ_FAILED",
        message: format!("无法读取目标盘 LBA 0 扇区：{e}"),
        bitlocker_status: HelperBitLockerStatus::Unknown,
        diagnostics: None,
    })?;
    let lba1 = if live.fingerprint.disk_length_bytes >= sec_u64.saturating_mul(2) {
        let mut buf = vec![0u8; sec];
        if device.read_exact_at(sec_u64, &mut buf).is_ok() {
            Some(buf)
        } else {
            None
        }
    } else {
        None
    };

    let hybrid_kind = detect_hybrid_mbr_kind(&lba0, lba1.as_deref());
    if hybrid_kind != HybridMbrKind::None {
        if rescue_ctx.is_some() && is_rescue_op {
            rescue_whitelist_used = true;
            let reason = match hybrid_kind {
                HybridMbrKind::PseudoHybridSplitBrain => "pseudo_hybrid_split_brain_rescue",
                HybridMbrKind::StandardHybrid => "damaged_hybrid_mbr_rescue",
                HybridMbrKind::None => unreachable!(),
            };
            rescue_whitelist_reason = Some(reason.to_string());
            warnings.push(format!(
                "已通过受控救盘白名单放行损坏/伪 Hybrid MBR 态恢复（原因：{reason}；快照源盘已验证非 Hybrid/LDM 且硬件不变量全匹配）"
            ));
        } else {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "HYBRID_MBR_BLOCKED",
                message: "检测到 Hybrid MBR 或 GPT/MBR 半写伪 Hybrid 态（存在非零分区槽及有效 GPT 头），处于硬禁区，已拒绝执行"
                    .to_string(),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
    } else if rescue_ctx.is_some()
        && is_rescue_op
        && (live.fingerprint.partition_style == PartitionStyle::Raw || !live_matches_snapshot)
    {
        rescue_whitelist_used = true;
        rescue_whitelist_reason = Some("raw_or_corrupted_layout_rescue".to_string());
    }

    let is_corrupted_rescue_state = rescue_ctx.is_some()
        && is_rescue_op
        && (live.fingerprint.partition_style == PartitionStyle::Raw
            || hybrid_kind != HybridMbrKind::None
            || !live_matches_snapshot);

    // P0-02: Hard-block restoring a stale `.rslim-diskbak` over healthy online partitions whose
    // live boundary grew past the snapshot length or whose starting offset shifted.
    // Exception: `SnapshotSourceOp::SetPartitionHidden` on non-system disks may restore original
    // hidden attribute bits when live partition start/length geometry matches the snapshot exactly.
    if plan.operation == DiskOpKind::RestoreMetadataSnapshot {
        if let Some(ctx) = rescue_ctx {
            if hybrid_kind == HybridMbrKind::None
                && !matches!(
                    live.fingerprint.partition_style,
                    PartitionStyle::Raw | PartitionStyle::Unknown
                )
            {
                if ctx.snapshot.manifest.source_operation
                    == Some(SnapshotSourceOp::SetPartitionHidden)
                {
                    let mut live_spans: Vec<(u64, u64)> = live
                        .partitions
                        .iter()
                        .filter(|p| {
                            !p.is_mbr_extended_container
                                && !p.is_mbr_ebr_link
                                && p.starting_offset > 0
                                && p.partition_length > 0
                        })
                        .map(|p| (p.starting_offset, p.partition_length))
                        .collect();
                    live_spans.sort_unstable();
                    let mut snap_spans = extract_snapshot_partition_spans(ctx.snapshot);
                    snap_spans.sort_unstable();
                    if live_spans == snap_spans {
                        if !live_matches_snapshot {
                            rescue_whitelist_used = true;
                            rescue_whitelist_reason =
                                Some("set_partition_hidden_geometry_verified_restore".to_string());
                        }
                    } else {
                        let live_online_partitions =
                            collect_live_online_partition_spans(device, &live);
                        if let Err(conflict) = check_snapshot_restore_against_live_partitions(
                            ctx.snapshot,
                            live.fingerprint.partition_style,
                            false,
                            &live_online_partitions,
                        ) {
                            let error_code = match conflict {
                                SnapshotRestoreConflict::TruncatesLivePartition { .. } => {
                                    "SNAPSHOT_RESTORE_TRUNCATION_BLOCKED"
                                }
                                SnapshotRestoreConflict::DisplacesLivePartition { .. } => {
                                    "SNAPSHOT_RESTORE_SHIFT_CONFLICT_BLOCKED"
                                }
                            };
                            return Err(GuardRejection {
                                stage: "restore",
                                error_code,
                                message: conflict.to_string(),
                                bitlocker_status: HelperBitLockerStatus::Unknown,
                                diagnostics: None,
                            });
                        }
                        return Err(GuardRejection {
                            stage: "restore",
                            error_code: "SNAPSHOT_RESTORE_GEOMETRY_MISMATCH_BLOCKED",
                            message: "拒绝恢复 SetPartitionHidden 快照：实时分区起止几何与快照不一致"
                                .to_string(),
                            bitlocker_status: HelperBitLockerStatus::Unknown,
                            diagnostics: None,
                        });
                    }
                } else if ctx.snapshot.manifest.source_operation
                    == Some(SnapshotSourceOp::DeletePartition)
                {
                    let live_all_spans: Vec<(u64, u64)> = live
                        .partitions
                        .iter()
                        .filter(|p| {
                            !p.is_mbr_extended_container
                                && !p.is_mbr_ebr_link
                                && p.starting_offset > 0
                                && p.partition_length > 0
                        })
                        .map(|p| (p.starting_offset, p.partition_length))
                        .collect();
                    if let Err(msg) = check_delete_partition_snapshot_restore_eligibility(
                        ctx.snapshot,
                        &live_all_spans,
                        live_matches_snapshot,
                    ) {
                        return Err(GuardRejection {
                            stage: "restore",
                            error_code: "SNAPSHOT_RESTORE_GAP_OCCUPIED_BLOCKED",
                            message: msg,
                            bitlocker_status: HelperBitLockerStatus::Unknown,
                            diagnostics: None,
                        });
                    }
                    let live_online_partitions =
                        collect_live_online_partition_spans(device, &live);
                    if let Err(conflict) = check_snapshot_restore_against_live_partitions(
                        ctx.snapshot,
                        live.fingerprint.partition_style,
                        false,
                        &live_online_partitions,
                    ) {
                        let error_code = match conflict {
                            SnapshotRestoreConflict::TruncatesLivePartition { .. } => {
                                "SNAPSHOT_RESTORE_TRUNCATION_BLOCKED"
                            }
                            SnapshotRestoreConflict::DisplacesLivePartition { .. } => {
                                "SNAPSHOT_RESTORE_SHIFT_CONFLICT_BLOCKED"
                            }
                        };
                        return Err(GuardRejection {
                            stage: "restore",
                            error_code,
                            message: conflict.to_string(),
                            bitlocker_status: HelperBitLockerStatus::Unknown,
                            diagnostics: None,
                        });
                    }
                    if !live_matches_snapshot {
                        rescue_whitelist_used = true;
                        rescue_whitelist_reason =
                            Some("delete_partition_free_gap_verified_restore".to_string());
                    }
                } else if ctx.snapshot.manifest.source_operation
                    == Some(SnapshotSourceOp::RebuildPartitionTable)
                {
                    let live_all_spans: Vec<(u64, u64)> = live
                        .partitions
                        .iter()
                        .filter(|p| {
                            !p.is_mbr_extended_container
                                && !p.is_mbr_ebr_link
                                && p.starting_offset > 0
                                && p.partition_length > 0
                        })
                        .map(|p| (p.starting_offset, p.partition_length))
                        .collect();
                    if let Err(msg) = diskops_proto::check_rebuild_snapshot_restore_eligibility(
                        &ctx.snapshot.manifest,
                        live.is_system_or_boot_disk,
                        &live_all_spans,
                    ) {
                        return Err(GuardRejection {
                            stage: "restore",
                            error_code: "SNAPSHOT_RESTORE_REBUILD_DRIFT_BLOCKED",
                            message: msg,
                            bitlocker_status: HelperBitLockerStatus::Unknown,
                            diagnostics: None,
                        });
                    }
                    if !live_matches_snapshot {
                        rescue_whitelist_used = true;
                        rescue_whitelist_reason =
                            Some("rebuild_partition_table_verified_undo".to_string());
                    }
                } else {
                    let live_online_partitions =
                        collect_live_online_partition_spans(device, &live);
                    if let Err(conflict) = check_snapshot_restore_against_live_partitions(
                        ctx.snapshot,
                        live.fingerprint.partition_style,
                        false,
                        &live_online_partitions,
                    ) {
                        let error_code = match conflict {
                            SnapshotRestoreConflict::TruncatesLivePartition { .. } => {
                                "SNAPSHOT_RESTORE_TRUNCATION_BLOCKED"
                            }
                            SnapshotRestoreConflict::DisplacesLivePartition { .. } => {
                                "SNAPSHOT_RESTORE_SHIFT_CONFLICT_BLOCKED"
                            }
                        };
                        return Err(GuardRejection {
                            stage: "restore",
                            error_code,
                            message: conflict.to_string(),
                            bitlocker_status: HelperBitLockerStatus::Unknown,
                            diagnostics: None,
                        });
                    }
                }
            }
        }
    }

    // Dual-layer BitLocker guard (Layer 1 raw boot sectors + Layer 2 WMI Win32_EncryptableVolume).
    let mut check_offsets: BTreeSet<u64> = live.partition_offsets.iter().copied().collect();
    for vol in &live.volumes {
        check_offsets.insert(vol.starting_offset);
    }
    if let Some(ref topo) = snapshot_topo {
        for &off in &topo.partition_offsets {
            check_offsets.insert(off);
        }
    }
    if let DiskOpKind::RebuildPartitionTable {
        partitions_to_add, ..
    } = &plan.operation
    {
        for spec in partitions_to_add {
            check_offsets.insert(spec.starting_offset);
        }
    }

    let mut layer1_hit: Option<(u64, &'static str)> = None;
    let mut layer1_read_error = false;
    let mut layer1_checked_offsets = Vec::with_capacity(check_offsets.len());
    let mut layer1_verified_clean_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut layer1_hits_by_offset: Vec<(u64, &'static str)> = Vec::new();
    let mut sector_buf = vec![0u8; sec];
    let mut target_boot_sector_is_ntfs = false;

    let resize_target = extract_resize_target_locator(plan);
    let lightweight_target_off = extract_lightweight_target_offset(plan);
    let format_target_off = extract_format_target_offset(plan);
    if let Some(off) = lightweight_target_off.or(format_target_off) {
        check_offsets.insert(off);
    }
    if let Some((part_num, expected_off, expected_len)) = resize_target {
        let Some(target_part) = live
            .partitions
            .iter()
            .find(|p| p.partition_number == part_num)
        else {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "TARGET_PARTITION_MISMATCH",
                message: format!("目标磁盘上未找到分区号 #{part_num}，疑似发生分区号漂移 TOCTOU"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        };
        if target_part.starting_offset != expected_off
            || target_part.partition_length != expected_len
        {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "TARGET_PARTITION_MISMATCH",
                message: format!(
                    "目标分区 #{part_num} 偏移/长度与计划不一致（实时 offset={}, len={}；预期 offset={expected_off}, len={expected_len}）",
                    target_part.starting_offset, target_part.partition_length
                ),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }

        // Strict target partition type validation: forbid ESP, MSR, WinRE, LDM, Storage Spaces,
        // MBR extended containers, EFI, protective MBR; require Basic Data (GPT) or 0x07 (MBR).
        match target_part.style {
            PartitionStyle::Gpt => {
                let guid = target_part
                    .gpt_type_guid
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if matches!(guid.as_str(), GPT_LDM_META_GUID_LOWER | GPT_LDM_DATA_GUID_LOWER) {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                        message: "目标分区属于 LDM 动态卷，严禁在线缩扩".to_string(),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
                if matches!(
                    guid.as_str(),
                    GPT_ESP_GUID_LOWER
                        | GPT_MSR_GUID_LOWER
                        | GPT_WINRE_GUID_LOWER
                        | GPT_STORAGE_SPACES_GUID_LOWER
                ) {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "FORBIDDEN_PARTITION_TYPE",
                        message: format!(
                            "目标 GPT 分区类型为受保护系统分区（{guid}），严禁在线缩扩"
                        ),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
                if guid != GPT_BASIC_DATA_GUID_LOWER {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "UNSUPPORTED_PARTITION_TYPE",
                        message: format!(
                            "在线缩扩仅支持 GPT 基本数据分区，当前类型 GUID 为 {guid}"
                        ),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
            }
            PartitionStyle::Mbr => {
                let pty = target_part.mbr_type.unwrap_or(0);
                if pty == 0x42 {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "LDM_DYNAMIC_DISK_BLOCKED",
                        message: "目标分区属于 MBR LDM 动态卷（0x42），严禁在线缩扩".to_string(),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
                if target_part.is_mbr_extended_container
                    || target_part.is_mbr_ebr_link
                    || matches!(pty, 0x05 | 0x0F | 0x85 | 0x27 | 0xEF | 0xEE)
                {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "FORBIDDEN_PARTITION_TYPE",
                        message: format!(
                            "目标 MBR 分区类型（0x{pty:02X}）属于 WinRE/扩展容器/EFI/保护分区，严禁在线缩扩"
                        ),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
                if pty != 0x07 {
                    return Err(GuardRejection {
                        stage: "topology",
                        error_code: "UNSUPPORTED_PARTITION_TYPE",
                        message: format!(
                            "在线缩扩仅支持 MBR NTFS/IFS 分区（0x07），当前为 0x{pty:02X}"
                        ),
                        bitlocker_status: HelperBitLockerStatus::Unknown,
                        diagnostics: None,
                    });
                }
            }
            other => {
                return Err(GuardRejection {
                    stage: "topology",
                    error_code: "UNSUPPORTED_PARTITION_TYPE",
                    message: format!("不支持的分区表风格：{other:?}"),
                    bitlocker_status: HelperBitLockerStatus::Unknown,
                    diagnostics: None,
                });
            }
        }

        let Some(target_vol) = live
            .volumes
            .iter()
            .find(|v| v.starting_offset == expected_off)
        else {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "TARGET_VOLUME_NOT_FOUND",
                message: format!("未找到偏移 0x{expected_off:X} 对应的联机目标卷"),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        };
        if target_vol.extent_count != 1 {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "MULTI_EXTENT_VOLUME_BLOCKED",
                message: format!(
                    "目标卷跨越 {} 个物理区间（跨盘/跨区卷），严禁在线缩扩",
                    target_vol.extent_count
                ),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
        if !target_vol
            .filesystem
            .as_deref()
            .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
        {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "UNSUPPORTED_FILESYSTEM",
                message: format!(
                    "在线缩扩仅支持 NTFS 文件系统，当前卷报告为 {:?}",
                    target_vol.filesystem
                ),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
        check_offsets.insert(expected_off);
    }

    for &part_off in &check_offsets {
        layer1_checked_offsets.push(part_off);
        if !part_off.is_multiple_of(sec_u64) {
            layer1_read_error = true;
            continue;
        }
        let Some(end_off) = part_off.checked_add(sec_u64) else {
            layer1_read_error = true;
            continue;
        };
        if end_off > live.fingerprint.disk_length_bytes {
            layer1_read_error = true;
            continue;
        }
        match device.read_exact_at(part_off, &mut sector_buf) {
            Ok(()) => {
                if let Some(sig) = boot_sector_has_any_bitlocker_signature(&sector_buf) {
                    if layer1_hit.is_none() {
                        layer1_hit = Some((part_off, sig));
                    }
                    layer1_hits_by_offset.push((part_off, sig));
                    if resize_target.is_none()
                        && lightweight_target_off.is_none()
                        && format_target_off.is_none()
                    {
                        break;
                    }
                } else {
                    if resize_target.is_some_and(|(_, off, _)| off == part_off)
                        && sector_buf.get(3..11) == Some(b"NTFS    ")
                    {
                        target_boot_sector_is_ntfs = true;
                    }
                    layer1_verified_clean_offsets.insert(part_off);
                }
            }
            Err(_) => {
                layer1_read_error = true;
            }
        }
    }

    if let Some((_, expected_off, _)) = resize_target {
        if !layer1_hits_by_offset.iter().any(|(off, _)| *off == expected_off)
            && !target_boot_sector_is_ntfs
        {
            return Err(GuardRejection {
                stage: "topology",
                error_code: "UNSUPPORTED_FILESYSTEM",
                message: format!(
                    "目标分区偏移 0x{expected_off:X} 引导扇区 OEM ID 不是 \"NTFS    \"（或读取失败），拒绝在线缩扩"
                ),
                bitlocker_status: HelperBitLockerStatus::Unknown,
                diagnostics: None,
            });
        }
    }

    let mut layer2_locked = false;
    let mut layer2_encrypted = false;
    let mut layer2_unknown;
    let mut zero_volume_layer1_fallback_used = false;
    let mut volume_probes: Vec<BitLockerVolumeDiag> = Vec::with_capacity(live.volumes.len());

    if live.volumes.is_empty() && is_corrupted_rescue_state {
        // Damaged disk with 0 mounted volumes: rely on verified Layer 1 sector scan over both
        // live offsets and original snapshot partition offsets instead of false Fail-Closed.
        zero_volume_layer1_fallback_used = true;
        layer2_unknown = false;
        warnings.push(format!(
            "目标盘当前枚举到 0 个已挂载卷（分区表损坏救盘态），已改用第一层实盘首扇区 BitLocker/To-Go 双特征核验（共核查 {} 个原始分区偏移）",
            layer1_checked_offsets.len()
        ));
    } else if plan.operation.is_rebuild_partition_table()
        && live.volumes.is_empty()
        && !live.wmi_available
        && hybrid_kind == HybridMbrKind::None
        && matches!(
            live.fingerprint.partition_style,
            PartitionStyle::Raw | PartitionStyle::Unknown
        )
    {
        // RAW disk rebuild with 0 mounted volumes when WMI is unavailable: rely on Layer 1
        // raw boot-sector BitLocker/To-Go scan over every candidate starting_offset.
        zero_volume_layer1_fallback_used = true;
        layer2_unknown = false;
        warnings.push(format!(
            "目标 RAW 盘当前枚举到 0 个已挂载卷且 WMI 不可用，已改用第一层候选首扇区 BitLocker/To-Go 双特征核验（共核查 {} 个偏移）",
            layer1_checked_offsets.len()
        ));
    } else if !live.wmi_available
        && verify_clean_empty_partition_table(device, &live, hybrid_kind, &lba0, lba1.as_deref())
    {
        // Verified clean empty GPT/MBR disk (0 partitions, 0 volumes, no BitLocker signatures or
        // leftover entries): do not falsely fail-closed when WMI is disabled on minimal Windows.
        zero_volume_layer1_fallback_used = true;
        layer2_unknown = false;
        warnings.push(
            "目标盘为已核验的干净空 GPT/MBR 磁盘（0 分区、0 挂载卷，LBA 0/LBA 1 无 -FVE-FS- 或残余分区）；尽管 WMI 不可用，仍判定为 NotEncrypted".to_string(),
        );
    } else {
        layer2_unknown = !live.wmi_available;
        for vol in &live.volumes {
            let mut diag = vol.bitlocker_diag.clone().unwrap_or_else(|| BitLockerVolumeDiag {
                device_id: vol.volume_guid_path.clone(),
                drive_letter: None,
                mount_points: vol.mount_points.clone(),
                wmi_listed: false,
                protection_status: None,
                conversion_status: None,
                encryption_method: None,
                persistent_volume_id_present: false,
                detail: None,
                classified_status: "unknown".to_string(),
            });
            match vol.bitlocker_probe {
                BitLockerProbeStatus::NotEncrypted => {}
                BitLockerProbeStatus::Locked => layer2_locked = true,
                BitLockerProbeStatus::EncryptedOrActive => layer2_encrypted = true,
                BitLockerProbeStatus::Unknown => layer2_unknown = true,
                BitLockerProbeStatus::UnlistedInWmi => {
                    if live.wmi_available && layer1_verified_clean_offsets.contains(&vol.starting_offset)
                    {
                        diag.classified_status = "not_encrypted_via_layer1_unlisted".to_string();
                        diag.detail = Some(
                            "未列入 WMI Win32_EncryptableVolume，已由 Layer 1 原始首扇区核验无加密特征"
                                .to_string(),
                        );
                    } else {
                        layer2_unknown = true;
                        diag.classified_status = "unknown_unlisted_layer1_unverified".to_string();
                        diag.detail = Some(
                            "未列入 WMI Win32_EncryptableVolume，且 Layer 1 首扇区未能成功核验，Fail-Closed"
                                .to_string(),
                        );
                    }
                }
            }
            volume_probes.push(diag);
        }
    }

    let diagnostics = DiskOpDiagnostics {
        bitlocker: BitLockerDiagnostics {
            provider: "wmi_encryptable_volume".to_string(),
            wmi_available: live.wmi_available,
            wmi_connect_hr: live.wmi_connect_hr.clone(),
            wmi_query_hr: live.wmi_query_hr.clone(),
            wmi_error: live.wmi_error.clone(),
            wmi_total_volumes: live.wmi_total_volumes,
            volume_probes,
            zero_volume_layer1_fallback_used,
            layer1_checked_offsets,
        },
        rescue_whitelist_used,
        rescue_whitelist_reason,
    };

    let mut disk_has_other_encrypted_or_unknown_volume = false;
    let bitlocker_status = if let Some(target_off) = lightweight_target_off.or(format_target_off) {
        let target_layer1_hit = layer1_hits_by_offset.iter().any(|(off, _)| *off == target_off);
        let target_layer1_clean = layer1_verified_clean_offsets.contains(&target_off);
        let target_vol = live.volumes.iter().find(|v| v.starting_offset == target_off);
        match target_vol {
            Some(v)
                if v.bitlocker_probe == BitLockerProbeStatus::Locked
                    || (v.bitlocker_probe == BitLockerProbeStatus::Unknown
                        && v.bitlocker_diag
                            .as_ref()
                            .is_some_and(|d| d.protection_status == Some(2))
                        && v.filesystem.is_none()) =>
            {
                HelperBitLockerStatus::Locked
            }
            Some(v)
                if target_layer1_hit
                    || v.bitlocker_probe == BitLockerProbeStatus::EncryptedOrActive =>
            {
                HelperBitLockerStatus::EncryptedOrUnlocked
            }
            Some(v)
                if (v.bitlocker_probe == BitLockerProbeStatus::NotEncrypted && live.wmi_available)
                    || (v.bitlocker_probe == BitLockerProbeStatus::UnlistedInWmi
                        && live.wmi_available
                        && target_layer1_clean) =>
            {
                HelperBitLockerStatus::NotEncrypted
            }
            None if target_layer1_hit => HelperBitLockerStatus::EncryptedOrUnlocked,
            _ => HelperBitLockerStatus::Unknown,
        }
    } else if let Some((_, expected_off, _)) = resize_target {
        let target_layer1_hit = layer1_hits_by_offset
            .iter()
            .find(|(off, _)| *off == expected_off)
            .copied();
        let target_layer1_clean = layer1_verified_clean_offsets.contains(&expected_off);
        let mut target_status = HelperBitLockerStatus::Unknown;
        let mut other_risky = false;

        for (vol, diag) in live
            .volumes
            .iter()
            .zip(diagnostics.bitlocker.volume_probes.iter())
        {
            let is_target = vol.starting_offset == expected_off;
            let st = match vol.bitlocker_probe {
                BitLockerProbeStatus::NotEncrypted if live.wmi_available => {
                    HelperBitLockerStatus::NotEncrypted
                }
                BitLockerProbeStatus::Locked => HelperBitLockerStatus::Locked,
                BitLockerProbeStatus::EncryptedOrActive => {
                    HelperBitLockerStatus::EncryptedOrUnlocked
                }
                BitLockerProbeStatus::UnlistedInWmi
                    if diag.classified_status == "not_encrypted_via_layer1_unlisted" =>
                {
                    HelperBitLockerStatus::NotEncrypted
                }
                _ => HelperBitLockerStatus::Unknown,
            };
            if is_target {
                target_status = if target_layer1_hit.is_some() {
                    HelperBitLockerStatus::EncryptedOrUnlocked
                } else if !target_layer1_clean {
                    HelperBitLockerStatus::Unknown
                } else {
                    st
                };
            } else if st != HelperBitLockerStatus::NotEncrypted {
                other_risky = true;
            }
        }
        if layer1_hits_by_offset
            .iter()
            .any(|(off, _)| *off != expected_off)
        {
            other_risky = true;
        }
        disk_has_other_encrypted_or_unknown_volume = other_risky;
        if other_risky && target_status == HelperBitLockerStatus::NotEncrypted {
            warnings.push(
                "同盘存在其他加密或未知状态的卷：已放行目标 NTFS 分区在线缩扩，但强制禁用 SET_DRIVE_LAYOUT_EX 旧版兜底路径"
                    .to_string(),
            );
        }
        target_status
    } else if layer2_locked {
        HelperBitLockerStatus::Locked
    } else if layer1_hit.is_some() || layer2_encrypted {
        HelperBitLockerStatus::EncryptedOrUnlocked
    } else if layer1_read_error || layer2_unknown {
        HelperBitLockerStatus::Unknown
    } else {
        HelperBitLockerStatus::NotEncrypted
    };

    match bitlocker_status {
        HelperBitLockerStatus::NotEncrypted => {}
        HelperBitLockerStatus::Locked => {
            if plan.operation.is_disk_write()
                || plan.operation.is_lightweight_volume_property_op()
                || plan.operation == DiskOpKind::VerifyPlanDryRun
            {
                return Err(GuardRejection {
                    stage: "bitlocker",
                    error_code: "BITLOCKER_LOCKED_BLOCKED",
                    message: "检测到目标卷/目标盘存在已锁定的 BitLocker 加密卷，已硬拦截；请先在 Windows 中关闭/解密 BitLocker 后再执行操作".to_string(),
                    bitlocker_status,
                    diagnostics: Some(Box::new(diagnostics)),
                });
            }
            warnings.push("目标盘存在已锁定的 BitLocker 卷，仅允许只读快照捕获".to_string());
        }
        HelperBitLockerStatus::EncryptedOrUnlocked => {
            if plan.operation.is_lightweight_volume_property_op() {
                warnings.push(
                    "目标卷已启用 BitLocker 且处于已解锁态；轻量卷属性操作仅以只读方式校验物理盘，已放行"
                        .to_string(),
                );
            } else {
                let detail = if let Some((off, sig)) = layer1_hit {
                    format!(
                        "在偏移 0x{off:X} 分区引导扇区检测到 BitLocker 签名（{sig}），已硬拦截；请先在 Windows 中关闭/解密 BitLocker 后再执行写盘"
                    )
                } else {
                    "WMI Win32_EncryptableVolume 检测到目标卷存在 BitLocker 加密/挂起/等待激活/转换中/硬件加密状态，已硬拦截；请先在 Windows 中关闭/解密 BitLocker 后再执行写盘"
                        .to_string()
                };
                if plan.operation.is_disk_write() || plan.operation == DiskOpKind::VerifyPlanDryRun
                {
                    return Err(GuardRejection {
                        stage: "bitlocker",
                        error_code: "BITLOCKER_ACTIVE_BLOCKED",
                        message: detail,
                        bitlocker_status,
                        diagnostics: Some(Box::new(diagnostics)),
                    });
                }
                warnings.push(detail);
            }
        }
        HelperBitLockerStatus::Unknown => {
            if plan.operation.is_lightweight_volume_property_op() {
                warnings.push(
                    "未完全确认目标卷 BitLocker 状态；轻量卷属性操作不写入物理盘表，将由后续卷句柄操作核验"
                        .to_string(),
                );
            } else {
                let detail = format_unknown_bitlocker_detail(
                    &live,
                    layer1_read_error,
                    &diagnostics.bitlocker.volume_probes,
                );
                if plan.operation.is_disk_write() || plan.operation == DiskOpKind::VerifyPlanDryRun
                {
                    return Err(GuardRejection {
                        stage: "bitlocker",
                        error_code: "BITLOCKER_UNKNOWN_FAIL_CLOSED",
                        message: detail,
                        bitlocker_status,
                        diagnostics: Some(Box::new(diagnostics)),
                    });
                }
                warnings.push(format!("只读快照告警：{detail}"));
            }
        }
    }

    Ok(PreflightOutcome {
        live,
        bitlocker_status,
        warnings,
        diagnostics,
        disk_has_other_encrypted_or_unknown_volume,
    })
}

/// Runs both Phase 1 and Phase 2 guards with an optional verified rescue snapshot context.
pub fn run_preflight_guards_with_snapshot<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    rescue_ctx: Option<RescueSnapshotContext<'_>>,
) -> Result<PreflightOutcome, GuardRejection> {
    let live = run_preflight_phase1_identity_and_hard_blockers(plan, device)?;
    run_preflight_phase2_topology_and_bitlocker(plan, device, live, rescue_ctx)
}

/// Runs the strict Fail-Closed pre-flight guard pipeline without any rescue whitelist waivers.
pub fn run_preflight_guards<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
) -> Result<PreflightOutcome, GuardRejection> {
    run_preflight_guards_with_snapshot(plan, device, None)
}

fn read_ntfs_effective_length_at<D: BlockDevice>(
    device: &mut D,
    starting_offset: u64,
    logical_sector_size: u32,
    disk_length_bytes: u64,
) -> Option<u64> {
    let sec_u64 = u64::from(logical_sector_size);
    if sec_u64 < 512 || !starting_offset.is_multiple_of(sec_u64) {
        return None;
    }
    let end_off = starting_offset.checked_add(sec_u64)?;
    if end_off > disk_length_bytes {
        return None;
    }
    let mut sector = vec![0u8; sec_u64 as usize];
    device.read_exact_at(starting_offset, &mut sector).ok()?;
    if sector.len() < 512 || &sector[3..11] != b"NTFS    " || sector[510..512] != [0x55, 0xAA] {
        return None;
    }
    let bps = u64::from(u16::from_le_bytes([sector[11], sector[12]]));
    let total_sectors = u64::from_le_bytes(sector[0x28..0x30].try_into().ok()?);
    if bps < 512 || total_sectors == 0 {
        return None;
    }
    total_sectors.checked_add(1)?.checked_mul(bps)
}

fn collect_live_online_partition_spans<D: BlockDevice>(
    device: &mut D,
    live: &LiveDiskInspection,
) -> Vec<LiveOnlinePartitionSpan> {
    let mut by_offset: std::collections::BTreeMap<u64, LiveOnlinePartitionSpan> =
        std::collections::BTreeMap::new();

    for vol in &live.volumes {
        if vol.starting_offset == 0 {
            continue;
        }
        let has_fs = vol
            .filesystem
            .as_deref()
            .is_some_and(|fs| !fs.trim().is_empty());
        if !has_fs {
            continue;
        }
        let matching_part = live.partitions.iter().find(|p| {
            !p.is_mbr_extended_container
                && !p.is_mbr_ebr_link
                && p.starting_offset == vol.starting_offset
        });
        let mut eff_len = vol
            .extent_length
            .max(matching_part.map_or(0, |p| p.partition_length));
        if let Some(ntfs_len) = read_ntfs_effective_length_at(
            device,
            vol.starting_offset,
            live.logical_sector_size,
            live.fingerprint.disk_length_bytes,
        ) {
            eff_len = eff_len.max(ntfs_len);
        }
        if eff_len > 0 {
            let entry = by_offset
                .entry(vol.starting_offset)
                .or_insert_with(|| LiveOnlinePartitionSpan {
                    partition_number: matching_part.map(|p| p.partition_number),
                    starting_offset: vol.starting_offset,
                    effective_length: eff_len,
                    filesystem: vol.filesystem.clone(),
                });
            entry.effective_length = entry.effective_length.max(eff_len);
        }
    }

    for part in &live.partitions {
        if part.is_mbr_extended_container
            || part.is_mbr_ebr_link
            || part.starting_offset == 0
            || part.partition_length == 0
            || by_offset.contains_key(&part.starting_offset)
        {
            continue;
        }
        if let Some(ntfs_len) = read_ntfs_effective_length_at(
            device,
            part.starting_offset,
            live.logical_sector_size,
            live.fingerprint.disk_length_bytes,
        ) {
            by_offset.insert(
                part.starting_offset,
                LiveOnlinePartitionSpan {
                    partition_number: Some(part.partition_number),
                    starting_offset: part.starting_offset,
                    effective_length: part.partition_length.max(ntfs_len),
                    filesystem: Some("NTFS".to_string()),
                },
            );
        }
    }

    by_offset.into_values().collect()
}

fn is_winre_partition(part: &crate::block_device::LivePartitionInfo) -> bool {
    match part.style {
        PartitionStyle::Gpt => part
            .gpt_type_guid
            .as_deref()
            .is_some_and(|g| g.trim().eq_ignore_ascii_case(GPT_WINRE_GUID_LOWER)),
        PartitionStyle::Mbr => part.mbr_type == Some(0x27),
        _ => false,
    }
}

fn is_mount_point_system_root(mp: &str) -> bool {
    let up = mp.trim().to_ascii_uppercase();
    up == "C:\\" || up == "C:"
}

fn reject_stage3b(
    stage: &'static str,
    error_code: &'static str,
    message: impl Into<String>,
    bitlocker_status: HelperBitLockerStatus,
    diagnostics: Option<DiskOpDiagnostics>,
) -> GuardRejection {
    GuardRejection {
        stage,
        error_code,
        message: message.into(),
        bitlocker_status,
        diagnostics: diagnostics.map(Box::new),
    }
}

fn validate_shift_target_partition_rules(
    part: &crate::block_device::LivePartitionInfo,
    vol: Option<&crate::block_device::LiveVolumeInfo>,
    allow_inactive_winre: bool,
    allow_raw_resume_target: bool,
) -> Result<(), GuardRejection> {
    if part.is_mbr_boot_active {
        return Err(reject_stage3b(
            "topology",
            "ACTIVE_BOOT_PARTITION_BLOCKED",
            format!("目标分区 #{} 为活动引导分区（BootIndicator=0x80），严禁右移", part.partition_number),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if part.is_mbr_logical {
        return Err(reject_stage3b(
            "topology",
            "MBR_LOGICAL_SHIFT_UNSUPPORTED",
            format!("目标分区 #{} 为 MBR 逻辑分区，暂不支持直接联机右移", part.partition_number),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if part.is_mbr_extended_container || part.is_mbr_ebr_link {
        return Err(reject_stage3b(
            "topology",
            "FORBIDDEN_PARTITION_TYPE",
            format!("目标分区 #{} 为 MBR 扩展容器/EBR 链表项，严禁右移", part.partition_number),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    match part.style {
        PartitionStyle::Gpt => {
            let guid = part
                .gpt_type_guid
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(guid.as_str(), GPT_LDM_META_GUID_LOWER | GPT_LDM_DATA_GUID_LOWER) {
                return Err(reject_stage3b(
                    "topology",
                    "LDM_DYNAMIC_DISK_BLOCKED",
                    "目标分区属于 LDM 动态卷，严禁右移",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            if matches!(
                guid.as_str(),
                GPT_ESP_GUID_LOWER | GPT_MSR_GUID_LOWER | GPT_STORAGE_SPACES_GUID_LOWER
            ) {
                return Err(reject_stage3b(
                    "topology",
                    "FORBIDDEN_PARTITION_TYPE",
                    format!("目标 GPT 分区类型（{guid}）属于受保护系统分区，严禁右移"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            if guid == GPT_WINRE_GUID_LOWER {
                if !allow_inactive_winre {
                    return Err(reject_stage3b(
                        "topology",
                        "FORBIDDEN_PARTITION_TYPE",
                        "目标为 WinRE 恢复分区，未显式允许且确认非活动态前严禁右移",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
            } else if guid != GPT_BASIC_DATA_GUID_LOWER {
                return Err(reject_stage3b(
                    "topology",
                    "UNSUPPORTED_PARTITION_TYPE",
                    format!("右移仅支持 GPT 基本数据分区或已确认非活动的 WinRE，当前类型 GUID 为 {guid}"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
        }
        PartitionStyle::Mbr => {
            let pty = part.mbr_type.unwrap_or(0);
            if pty == 0x42 {
                return Err(reject_stage3b(
                    "topology",
                    "LDM_DYNAMIC_DISK_BLOCKED",
                    "目标分区属于 MBR LDM 动态卷（0x42），严禁右移",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            if matches!(pty, 0x05 | 0x0F | 0x85 | 0xEF | 0xEE) {
                return Err(reject_stage3b(
                    "topology",
                    "FORBIDDEN_PARTITION_TYPE",
                    format!("目标 MBR 分区类型（0x{pty:02X}）属于受保护系统/扩展/保护分区，严禁右移"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            if pty == 0x27 {
                if !allow_inactive_winre {
                    return Err(reject_stage3b(
                        "topology",
                        "FORBIDDEN_PARTITION_TYPE",
                        "目标为 MBR WinRE 恢复分区（0x27），未显式允许且确认非活动态前严禁右移",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
            } else if pty != 0x07 {
                return Err(reject_stage3b(
                    "topology",
                    "UNSUPPORTED_PARTITION_TYPE",
                    format!("右移仅支持 MBR 0x07 或已确认非活动的 0x27 分区，当前为 0x{pty:02X}"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
        }
        other => {
            return Err(reject_stage3b(
                "topology",
                "UNSUPPORTED_PARTITION_TYPE",
                format!("不支持的分区表风格：{other:?}"),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    }

    if let Some(v) = vol {
        if v.is_system_volume || v.mount_points.iter().any(|mp| is_mount_point_system_root(mp)) {
            return Err(reject_stage3b(
                "topology",
                "ACTIVE_BOOT_PARTITION_BLOCKED",
                format!("目标分区 #{} 属于系统卷（含 C: 盘），严禁右移", part.partition_number),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
        if v.extent_count != 1 {
            return Err(reject_stage3b(
                "topology",
                "MULTI_EXTENT_VOLUME_BLOCKED",
                format!(
                    "目标卷跨越 {} 个物理区间（跨盘/跨区卷），严禁右移",
                    v.extent_count
                ),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    } else if !allow_raw_resume_target && !allow_inactive_winre {
        return Err(reject_stage3b(
            "topology",
            "TARGET_VOLUME_NOT_FOUND",
            format!(
                "未找到偏移 0x{:X} 对应的联机目标卷（仅断点续传或 WinRE 分区允许无挂载卷）",
                part.starting_offset
            ),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    Ok(())
}

fn validate_left_grow_partition_rules(
    part: &crate::block_device::LivePartitionInfo,
    vol: &crate::block_device::LiveVolumeInfo,
) -> Result<(), GuardRejection> {
    if part.is_mbr_logical || part.is_mbr_extended_container || part.is_mbr_ebr_link {
        return Err(reject_stage3b(
            "topology",
            "UNSUPPORTED_PARTITION_TYPE",
            "左侧接收分区不支持 MBR 逻辑/扩展分区",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    match part.style {
        PartitionStyle::Gpt => {
            let guid = part
                .gpt_type_guid
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if guid != GPT_BASIC_DATA_GUID_LOWER {
                return Err(reject_stage3b(
                    "topology",
                    "UNSUPPORTED_PARTITION_TYPE",
                    format!("左侧接收分区必须为 GPT 基本数据分区，当前类型 GUID 为 {guid}"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
        }
        PartitionStyle::Mbr => {
            if part.mbr_type != Some(0x07) {
                return Err(reject_stage3b(
                    "topology",
                    "UNSUPPORTED_PARTITION_TYPE",
                    format!("左侧接收分区必须为 MBR NTFS(0x07)，当前为 {:?}", part.mbr_type),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
        }
        other => {
            return Err(reject_stage3b(
                "topology",
                "UNSUPPORTED_PARTITION_TYPE",
                format!("不支持的分区表风格：{other:?}"),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    }
    if vol.extent_count != 1 {
        return Err(reject_stage3b(
            "topology",
            "MULTI_EXTENT_VOLUME_BLOCKED",
            "左侧接收卷为跨盘/跨区卷，严禁在线扩容",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if !vol
        .filesystem
        .as_deref()
        .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
    {
        return Err(reject_stage3b(
            "topology",
            "UNSUPPORTED_FILESYSTEM",
            format!("左侧接收卷必须为 NTFS 文件系统，当前为 {:?}", vol.filesystem),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    Ok(())
}

/// Validates Stage 3B geometry bounds against adjacent right partitions and GPT `LastUsableLba`.
pub fn validate_shift_geometry_bounds(
    live: &LiveDiskInspection,
    partition_number: u32,
    old_starting_offset: u64,
    new_starting_offset: u64,
    partition_length: u64,
) -> Result<(), GuardRejection> {
    let sec = u64::from(live.logical_sector_size);
    if !old_starting_offset.is_multiple_of(sec)
        || !new_starting_offset.is_multiple_of(sec)
        || !partition_length.is_multiple_of(sec)
    {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_MISALIGNED",
            format!("右移偏移量或分区长度未按逻辑扇区（{sec}B）对齐"),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if new_starting_offset <= old_starting_offset {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_INVALID_RANGE",
            "new_starting_offset 必须严格大于 old_starting_offset",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    let shift_dist = new_starting_offset - old_starting_offset;
    if shift_dist < MIN_SHIFT_DISTANCE_BYTES {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_DISTANCE_TOO_SMALL",
            format!("右移距离 {shift_dist}B 小于最小允许值 {MIN_SHIFT_DISTANCE_BYTES}B (1 MiB)"),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    let Some(old_end) = old_starting_offset.checked_add(partition_length) else {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_OUT_OF_BOUNDS",
            "右移源分区末尾偏移溢出",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    };
    let Some(new_end) = new_starting_offset.checked_add(partition_length) else {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_OUT_OF_BOUNDS",
            "右移目标末尾偏移溢出",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    };

    let mut right_bound = live.fingerprint.disk_length_bytes;
    if live.fingerprint.partition_style == PartitionStyle::Gpt {
        let Some(last_usable) = live.gpt_last_usable_lba else {
            return Err(reject_stage3b(
                "geometry",
                "SHIFT_OUT_OF_BOUNDS",
                "无法确认 GPT LastUsableLba，Fail-Closed 拒绝右移以防踩踏备份 GPT 表",
                HelperBitLockerStatus::Unknown,
                None,
            ));
        };
        let Some(gpt_ceiling) = last_usable.checked_add(1).and_then(|l| l.checked_mul(sec)) else {
            return Err(reject_stage3b(
                "geometry",
                "SHIFT_OUT_OF_BOUNDS",
                "GPT LastUsableLba 字节边界溢出",
                HelperBitLockerStatus::Unknown,
                None,
            ));
        };
        right_bound = right_bound.min(gpt_ceiling);
    }

    for other in &live.partitions {
        // Skip ONLY the target partition itself (extended containers & EBR links are never valid
        // shift targets and often share partition_number == 0, so never skip them).
        if !other.is_mbr_extended_container
            && !other.is_mbr_ebr_link
            && other.partition_number == partition_number
            && (other.starting_offset == old_starting_offset
                || other.starting_offset == new_starting_offset)
        {
            continue;
        }
        let other_start = other.starting_offset;
        // Protect at least one sector (e.g., EBR sector) even if partition_length were minimal.
        let other_end = other_start.saturating_add(other.partition_length.max(sec));

        if other_start >= old_end && other_start < right_bound {
            right_bound = other_start;
        }
        if other_start < new_end && other_end > new_starting_offset {
            return Err(reject_stage3b(
                "geometry",
                "SHIFT_OUT_OF_BOUNDS",
                format!(
                    "右移目标区间 [0x{new_starting_offset:X}, 0x{new_end:X}) 与受保护分区/MBR扩展容器/EBR区间 [0x{other_start:X}, 0x{other_end:X}) 存在重叠，已硬拦截零写入"
                ),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    }

    if new_end > right_bound {
        return Err(reject_stage3b(
            "geometry",
            "SHIFT_OUT_OF_BOUNDS",
            format!(
                "右移目标末尾(0x{new_end:X})超出安全右边界(0x{right_bound:X})，可能碰撞右侧分区或 GPT 备份表"
            ),
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    Ok(())
}

/// Dedicated Stage 3B Phase 2 preflight guard covering `OnlineShiftPartitionRight`,
/// `ResumePartitionShift` (with RAW half-shifted target rescue whitelist), and
/// `ReclaimRightPartitionToLeft`.
///
/// Strictly enforces **whole-disk** BitLocker `NotEncrypted` (`DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED`)
/// because updating `StartingOffset` via `IOCTL_DISK_SET_DRIVE_LAYOUT_EX` affects TPM PCR 5.
pub fn run_preflight_guards_stage3b<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    resume_ctx: Option<ResumeJournalContext<'_>>,
) -> Result<PreflightOutcome, GuardRejection> {
    let live = run_preflight_phase1_identity_and_hard_blockers(plan, device)?;
    let sec = live.logical_sector_size as usize;
    let sec_u64 = u64::from(live.logical_sector_size);

    // Hybrid MBR / pseudo-Hybrid split-brain is unconditionally blocked for Stage 3B.
    let mut lba0 = vec![0u8; sec];
    device.read_exact_at(0, &mut lba0).map_err(|e| {
        reject_stage3b(
            "topology",
            "LBA0_READ_FAILED",
            format!("无法读取目标盘 LBA 0 扇区：{e}"),
            HelperBitLockerStatus::Unknown,
            None,
        )
    })?;
    let lba1 = if live.fingerprint.disk_length_bytes >= sec_u64.saturating_mul(2) {
        let mut buf = vec![0u8; sec];
        device.read_exact_at(sec_u64, &mut buf).ok().map(|_| buf)
    } else {
        None
    };
    if detect_hybrid_mbr_kind(&lba0, lba1.as_deref()) != HybridMbrKind::None {
        return Err(reject_stage3b(
            "topology",
            "HYBRID_MBR_BLOCKED",
            "检测到 Hybrid MBR 或 GPT/MBR 半写伪 Hybrid 态，Stage 3B 拒绝执行",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    let mut warnings = Vec::new();
    let mut rescue_whitelist_used = false;
    let mut rescue_whitelist_reason = None;
    let mut resume_target_offset: Option<u64> = None;
    let mut check_offsets: BTreeSet<u64> = live.partition_offsets.iter().copied().collect();
    for v in &live.volumes {
        check_offsets.insert(v.starting_offset);
    }

    match &plan.operation {
        DiskOpKind::OnlineShiftPartitionRight {
            partition_number,
            expected_starting_offset,
            expected_partition_length,
            new_starting_offset,
            allow_inactive_winre,
            fault_inject_abort_after_chunks,
            ..
        } => {
            if fault_inject_abort_after_chunks.is_some() && !live.is_virtual_disk {
                return Err(reject_stage3b(
                    "sandbox_gate",
                    "FAULT_INJECT_NON_VIRTUAL_REJECTED",
                    "非虚拟磁盘严禁启用 fault_inject_abort_after_chunks 故障注入",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            validate_shift_disk_serial_requirement(
                live.fingerprint.serial_number.as_deref(),
                live.is_virtual_disk,
            )
            .map_err(|_| {
                reject_stage3b(
                    "identity",
                    "MISSING_SERIAL_ON_PHYSICAL_DISK",
                    "非虚拟物理盘缺少硬件序列号，断电后无法安全绑定续传日志，已拒绝启动分区右移（零写入）",
                    HelperBitLockerStatus::Unknown,
                    None,
                )
            })?;
            let Some(part) = live.partitions.iter().find(|p| {
                p.partition_number == *partition_number
                    && p.starting_offset == *expected_starting_offset
                    && p.partition_length == *expected_partition_length
            }) else {
                return Err(reject_stage3b(
                    "topology",
                    "TARGET_PARTITION_MISMATCH",
                    format!(
                        "未找到匹配的分区 #{partition_number}（预期 offset=0x{expected_starting_offset:X}, len={expected_partition_length}）"
                    ),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            let vol = live
                .volumes
                .iter()
                .find(|v| v.starting_offset == *expected_starting_offset);
            validate_shift_target_partition_rules(part, vol, *allow_inactive_winre, false)?;
            validate_shift_geometry_bounds(
                &live,
                *partition_number,
                *expected_starting_offset,
                *new_starting_offset,
                *expected_partition_length,
            )?;
            check_offsets.insert(*expected_starting_offset);
        }

        DiskOpKind::ResumePartitionShift { .. } => {
            let Some(ctx) = resume_ctx else {
                return Err(reject_stage3b(
                    "resume",
                    "MISSING_RESUME_JOURNAL_CONTEXT",
                    "ResumePartitionShift 缺少已校验的续传日志与快照上下文",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            let rec = &ctx.journal.record;
            verify_journal_hardware_compat(
                ctx.journal,
                live.logical_sector_size,
                live.fingerprint.disk_length_bytes,
                live.fingerprint.serial_number.as_deref(),
                live.fingerprint.partition_style,
                live.is_virtual_disk,
            )
            .map_err(|e| {
                reject_stage3b(
                    "resume",
                    "JOURNAL_HARDWARE_MISMATCH",
                    e.to_string(),
                    HelperBitLockerStatus::Unknown,
                    None,
                )
            })?;
            let snap_topo = inspect_snapshot_source_topology(ctx.snapshot);
            if snap_topo.is_hybrid_mbr {
                return Err(reject_stage3b(
                    "topology",
                    "HYBRID_MBR_BLOCKED",
                    "关联快照源盘为 Hybrid MBR，拒绝续传",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            if snap_topo.is_ldm_dynamic {
                return Err(reject_stage3b(
                    "topology",
                    "LDM_DYNAMIC_DISK_BLOCKED",
                    "关联快照源盘包含 LDM 动态盘分区，拒绝续传",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }
            for &off in &snap_topo.partition_offsets {
                check_offsets.insert(off);
            }

            let allow_new_offset = matches!(
                rec.phase,
                ShiftJournalPhase::UpdatingPartitionTable
                    | ShiftJournalPhase::RestoringMountPoints
                    | ShiftJournalPhase::Completed
            );
            let Some(part) = live.partitions.iter().find(|p| {
                p.partition_number == rec.partition_number
                    && p.partition_length == rec.partition_length
                    && (p.starting_offset == rec.old_starting_offset
                        || (allow_new_offset && p.starting_offset == rec.new_starting_offset))
            }) else {
                return Err(reject_stage3b(
                    "resume",
                    "TARGET_PARTITION_MISMATCH",
                    format!(
                        "分区表中未找到与续传日志匹配的槽位 #{}（old=0x{:X}, new=0x{:X}, len={}）",
                        rec.partition_number,
                        rec.old_starting_offset,
                        rec.new_starting_offset,
                        rec.partition_length
                    ),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            let vol = live
                .volumes
                .iter()
                .find(|v| v.starting_offset == part.starting_offset);
            validate_shift_target_partition_rules(part, vol, rec.was_winre_partition, true)?;
            validate_shift_geometry_bounds(
                &live,
                rec.partition_number,
                rec.old_starting_offset,
                rec.new_starting_offset,
                rec.partition_length,
            )?;
            resume_target_offset = Some(part.starting_offset);
            check_offsets.insert(rec.old_starting_offset);
            check_offsets.insert(rec.new_starting_offset);
            rescue_whitelist_used = true;
            rescue_whitelist_reason = Some("resume_half_shifted_partition".to_string());
            warnings.push(
                "已启用 ResumePartitionShift 专属救盘白名单：允许半移中断卷处于 RAW/未挂载状态并直接接续断点".to_string(),
            );
        }

        DiskOpKind::ReclaimRightPartitionToLeft {
            left_partition,
            right_partition,
            transfer_bytes,
            sandwiched_winre_partition,
            ..
        } => {
            validate_shift_disk_serial_requirement(
                live.fingerprint.serial_number.as_deref(),
                live.is_virtual_disk,
            )
            .map_err(|_| {
                reject_stage3b(
                    "identity",
                    "MISSING_SERIAL_ON_PHYSICAL_DISK",
                    "非虚拟物理盘缺少硬件序列号，断电后无法安全绑定续传日志，已拒绝启动 C ← D 空间回收（零写入）",
                    HelperBitLockerStatus::Unknown,
                    None,
                )
            })?;
            let Some(left_part) = live.partitions.iter().find(|p| {
                p.partition_number == left_partition.partition_number
                    && p.starting_offset == left_partition.expected_starting_offset
                    && p.partition_length == left_partition.expected_partition_length
            }) else {
                return Err(reject_stage3b(
                    "topology",
                    "TARGET_PARTITION_MISMATCH",
                    format!("未找到匹配的左侧接收分区 #{}", left_partition.partition_number),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            let Some(left_vol) = live
                .volumes
                .iter()
                .find(|v| v.starting_offset == left_partition.expected_starting_offset)
            else {
                return Err(reject_stage3b(
                    "topology",
                    "TARGET_VOLUME_NOT_FOUND",
                    "未找到左侧接收分区对应的联机卷",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            validate_left_grow_partition_rules(left_part, left_vol)?;

            let Some(right_part) = live.partitions.iter().find(|p| {
                p.partition_number == right_partition.partition_number
                    && p.starting_offset == right_partition.expected_starting_offset
                    && p.partition_length == right_partition.expected_partition_length
            }) else {
                return Err(reject_stage3b(
                    "topology",
                    "TARGET_PARTITION_MISMATCH",
                    format!("未找到匹配的右侧让出分区 #{}", right_partition.partition_number),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            let Some(right_vol) = live
                .volumes
                .iter()
                .find(|v| v.starting_offset == right_partition.expected_starting_offset)
            else {
                return Err(reject_stage3b(
                    "topology",
                    "TARGET_VOLUME_NOT_FOUND",
                    "未找到右侧让出分区对应的联机卷",
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            };
            validate_shift_target_partition_rules(right_part, Some(right_vol), false, false)?;
            if !right_vol
                .filesystem
                .as_deref()
                .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
            {
                return Err(reject_stage3b(
                    "topology",
                    "UNSUPPORTED_FILESYSTEM",
                    format!("右侧让出分区必须为 NTFS 文件系统，当前为 {:?}", right_vol.filesystem),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }

            if !transfer_bytes.is_multiple_of(sec_u64) {
                return Err(reject_stage3b(
                    "geometry",
                    "SHIFT_MISALIGNED",
                    format!("transfer_bytes ({transfer_bytes}) 未按逻辑扇区（{sec_u64}B）对齐"),
                    HelperBitLockerStatus::Unknown,
                    None,
                ));
            }

            let left_end = left_partition.expected_starting_offset
                + left_partition.expected_partition_length;
            let right_start = right_partition.expected_starting_offset;
            let right_end = right_start + right_partition.expected_partition_length;

            if live.fingerprint.partition_style == PartitionStyle::Gpt {
                let Some(last_usable) = live.gpt_last_usable_lba else {
                    return Err(reject_stage3b(
                        "geometry",
                        "SHIFT_OUT_OF_BOUNDS",
                        "无法确认 GPT LastUsableLba，拒绝执行 C <- D 回收",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                };
                let gpt_ceiling = last_usable.saturating_add(1).saturating_mul(sec_u64);
                if right_end > gpt_ceiling {
                    return Err(reject_stage3b(
                        "geometry",
                        "SHIFT_OUT_OF_BOUNDS",
                        "右侧分区末尾超出 GPT LastUsableLba",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
            }

            let overlaps_gap = |p: &crate::block_device::LivePartitionInfo, allowed_ids: &[u32]| -> bool {
                if !p.is_mbr_extended_container
                    && !p.is_mbr_ebr_link
                    && allowed_ids.contains(&p.partition_number)
                {
                    return false;
                }
                let p_start = p.starting_offset;
                let p_end = p_start.saturating_add(p.partition_length.max(sec_u64));
                p_start < right_start && p_end > left_end
            };

            if let Some(winre_loc) = sandwiched_winre_partition {
                let Some(winre_part) = live.partitions.iter().find(|p| {
                    p.partition_number == winre_loc.partition_number
                        && p.starting_offset == winre_loc.expected_starting_offset
                        && p.partition_length == winre_loc.expected_partition_length
                }) else {
                    return Err(reject_stage3b(
                        "topology",
                        "TARGET_PARTITION_MISMATCH",
                        format!("未找到匹配的夹心 WinRE 分区 #{}", winre_loc.partition_number),
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                };
                if !is_winre_partition(winre_part) {
                    return Err(reject_stage3b(
                        "topology",
                        "FORBIDDEN_PARTITION_TYPE",
                        format!(
                            "指定的夹心分区 #{} 不是 WinRE 恢复分区（GPT DE94BBA4 / MBR 0x27）",
                            winre_loc.partition_number
                        ),
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
                let winre_vol = live
                    .volumes
                    .iter()
                    .find(|v| v.starting_offset == winre_loc.expected_starting_offset);
                validate_shift_target_partition_rules(winre_part, winre_vol, true, false)?;

                let winre_end =
                    winre_loc.expected_starting_offset + winre_loc.expected_partition_length;
                let allowed_ids = [
                    left_partition.partition_number,
                    winre_loc.partition_number,
                    right_partition.partition_number,
                ];
                let has_obstacle = live.partitions.iter().any(|p| overlaps_gap(p, &allowed_ids));
                if has_obstacle
                    || winre_loc.expected_starting_offset < left_end
                    || right_start < winre_end
                {
                    return Err(reject_stage3b(
                        "topology",
                        "ADJACENCY_OBSTACLE_BLOCKED",
                        "左侧分区、夹心 WinRE 与右侧分区之间存在障碍分区或顺序重叠",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
            } else {
                let allowed_ids = [
                    left_partition.partition_number,
                    right_partition.partition_number,
                ];
                let has_obstacle = live.partitions.iter().any(|p| overlaps_gap(p, &allowed_ids));
                if has_obstacle || right_start < left_end {
                    return Err(reject_stage3b(
                        "topology",
                        "ADJACENCY_OBSTACLE_BLOCKED",
                        "左侧分区与右侧分区之间存在障碍分区或顺序重叠",
                        HelperBitLockerStatus::Unknown,
                        None,
                    ));
                }
            }
        }
        _ => {
            return Err(reject_stage3b(
                "dispatch",
                "INVALID_OPERATION",
                "非 Stage 3B 平移/回收操作调用了 run_preflight_guards_stage3b",
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    }

    // Strict whole-disk BitLocker dual-layer guard (TPM PCR 5 protection).
    let mut layer1_hit: Option<(u64, &'static str)> = None;
    let mut layer1_read_error = false;
    let mut layer1_checked_offsets = Vec::with_capacity(check_offsets.len());
    let mut layer1_verified_clean_offsets = BTreeSet::new();
    let mut sector_buf = vec![0u8; sec];

    for &off in &check_offsets {
        layer1_checked_offsets.push(off);
        if !off.is_multiple_of(sec_u64) {
            layer1_read_error = true;
            continue;
        }
        let Some(end_off) = off.checked_add(sec_u64) else {
            layer1_read_error = true;
            continue;
        };
        if end_off > live.fingerprint.disk_length_bytes {
            layer1_read_error = true;
            continue;
        }
        match device.read_exact_at(off, &mut sector_buf) {
            Ok(()) => {
                if let Some(sig) = boot_sector_has_any_bitlocker_signature(&sector_buf) {
                    layer1_hit = Some((off, sig));
                    break;
                }
                layer1_verified_clean_offsets.insert(off);
            }
            Err(_) => layer1_read_error = true,
        }
    }

    let mut any_locked = false;
    let mut any_encrypted = false;
    let mut any_unknown = !live.wmi_available;
    let mut volume_probes = Vec::with_capacity(live.volumes.len());

    for vol in &live.volumes {
        let mut diag = vol.bitlocker_diag.clone().unwrap_or_else(|| BitLockerVolumeDiag {
            device_id: vol.volume_guid_path.clone(),
            drive_letter: None,
            mount_points: vol.mount_points.clone(),
            wmi_listed: false,
            protection_status: None,
            conversion_status: None,
            encryption_method: None,
            persistent_volume_id_present: false,
            detail: None,
            classified_status: "unknown".to_string(),
        });
        let is_resume_target = resume_target_offset == Some(vol.starting_offset);
        match vol.bitlocker_probe {
            BitLockerProbeStatus::NotEncrypted => {}
            BitLockerProbeStatus::Locked => any_locked = true,
            BitLockerProbeStatus::EncryptedOrActive => any_encrypted = true,
            BitLockerProbeStatus::Unknown => {
                if is_resume_target
                    && live.wmi_available
                    && layer1_verified_clean_offsets.contains(&vol.starting_offset)
                {
                    diag.classified_status = "resume_raw_layer1_clean".to_string();
                } else {
                    any_unknown = true;
                }
            }
            BitLockerProbeStatus::UnlistedInWmi => {
                if live.wmi_available && layer1_verified_clean_offsets.contains(&vol.starting_offset)
                {
                    diag.classified_status = "not_encrypted_via_layer1_unlisted".to_string();
                } else {
                    any_unknown = true;
                }
            }
        }
        volume_probes.push(diag);
    }

    let diagnostics = DiskOpDiagnostics {
        bitlocker: BitLockerDiagnostics {
            provider: "wmi_encryptable_volume".to_string(),
            wmi_available: live.wmi_available,
            wmi_connect_hr: live.wmi_connect_hr.clone(),
            wmi_query_hr: live.wmi_query_hr.clone(),
            wmi_error: live.wmi_error.clone(),
            wmi_total_volumes: live.wmi_total_volumes,
            volume_probes,
            zero_volume_layer1_fallback_used: false,
            layer1_checked_offsets,
        },
        rescue_whitelist_used,
        rescue_whitelist_reason,
    };

    if layer1_hit.is_some() || any_locked || any_encrypted || layer1_read_error || any_unknown {
        let status = if any_locked {
            HelperBitLockerStatus::Locked
        } else if layer1_hit.is_some() || any_encrypted {
            HelperBitLockerStatus::EncryptedOrUnlocked
        } else {
            HelperBitLockerStatus::Unknown
        };
        let detail = if let Some((off, sig)) = layer1_hit {
            format!(
                "同盘偏移 0x{off:X} 引导扇区检测到 BitLocker 签名（{sig}）；右移需更新分区表并影响 UEFI TPM PCR 5，请先在 Windows 中关闭/解密 BitLocker 后再执行写盘"
            )
        } else if any_locked || any_encrypted {
            "同盘存在 BitLocker 加密/已解锁/挂起待核实卷；右移需更新分区表并影响 UEFI TPM PCR 5，请先在 Windows 中关闭/解密 BitLocker 后再执行写盘".to_string()
        } else {
            format!(
                "{}（右移需更新分区表并影响 TPM PCR 5，请确认同盘 BitLocker 状态后重试）",
                format_unknown_bitlocker_detail(
                    &live,
                    layer1_read_error,
                    &diagnostics.bitlocker.volume_probes
                )
            )
        };
        return Err(reject_stage3b(
            "bitlocker",
            "DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED",
            detail,
            status,
            Some(diagnostics),
        ));
    }

    Ok(PreflightOutcome {
        live,
        bitlocker_status: HelperBitLockerStatus::NotEncrypted,
        warnings,
        diagnostics,
        disk_has_other_encrypted_or_unknown_volume: false,
    })
}

fn is_esp_msr_or_winre_partition(part: &crate::block_device::LivePartitionInfo) -> bool {
    match part.style {
        PartitionStyle::Gpt => part
            .gpt_type_guid
            .as_deref()
            .is_some_and(|g| {
                let lower = g.trim().to_ascii_lowercase();
                matches!(
                    lower.as_str(),
                    GPT_ESP_GUID_LOWER | GPT_MSR_GUID_LOWER | GPT_WINRE_GUID_LOWER
                )
            }),
        PartitionStyle::Mbr => part.mbr_type == Some(0x27),
        _ => false,
    }
}

/// Strict Fail-Closed Stage 3C-1 preflight guard for non-system data disk MBR <-> GPT conversion.
///
/// Enforces:
/// 1. Phase 1 identity, 5-tuple anti-TOCTOU, virtual-disk gate, Storage Spaces / LDM / Offline /
///    Read-Only / system-or-boot blockers (`SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED`).
/// 2. Zero active MBR boot slots (`BootIndicator == 0x80`), zero ESP/MSR/WinRE partitions
///    (`SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED`, hinting Microsoft `mbr2gpt.exe`).
/// 3. Zero multi-extent/spanned volumes (`MULTI_EXTENT_VOLUME_BLOCKED`).
/// 4. Phase 2 Hybrid/Pseudo-Hybrid MBR block and strict whole-disk dual-layer BitLocker
///    `NotEncrypted` verification.
/// 5. Exact source partition table style match (`SOURCE_PARTITION_STYLE_MISMATCH`) plus raw LBA 0
///    `BootIndicator == 0x80` re-check for `ConvertMbrToGpt`.
pub fn run_preflight_guards_stage3c1<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
) -> Result<PreflightOutcome, GuardRejection> {
    if !plan.operation.is_partition_style_convert() {
        return Err(reject_stage3b(
            "dispatch",
            "INVALID_OPERATION",
            "非 Stage 3C-1 MBR ↔ GPT 互转操作调用了 run_preflight_guards_stage3c1",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    let live = run_preflight_phase1_identity_and_hard_blockers(plan, device)?;

    if live.is_system_or_boot_disk || live.volumes.iter().any(|v| v.is_system_volume) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
            "禁止对系统盘/引导盘或包含系统卷的磁盘执行 MBR ↔ GPT 互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.partitions.iter().any(|p| p.is_mbr_boot_active) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
            "检测到目标磁盘存在活动引导分区（BootIndicator=0x80），禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.partitions.iter().any(is_esp_msr_or_winre_partition) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
            "检测到目标磁盘存在 ESP / MSR / WinRE 恢复分区，禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.volumes.iter().any(|v| v.extent_count != 1) {
        return Err(reject_stage3b(
            "topology",
            "MULTI_EXTENT_VOLUME_BLOCKED",
            "目标磁盘存在跨盘/跨区卷（extent_count > 1），禁止执行整盘 MBR ↔ GPT 互转",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    let preflight = run_preflight_phase2_topology_and_bitlocker(plan, device, live, None)?;

    let expected_source = match &plan.operation {
        DiskOpKind::ConvertMbrToGpt { .. } => PartitionStyle::Mbr,
        DiskOpKind::ConvertGptToMbr { .. } => PartitionStyle::Gpt,
        _ => unreachable!(),
    };
    if preflight.live.fingerprint.partition_style != expected_source {
        return Err(reject_stage3b(
            "topology",
            "SOURCE_PARTITION_STYLE_MISMATCH",
            format!(
                "目标磁盘当前分区表样式为 {:?}，与操作要求 {:?} 不符",
                preflight.live.fingerprint.partition_style, expected_source
            ),
            preflight.bitlocker_status,
            Some(preflight.diagnostics),
        ));
    }

    // Extra raw LBA 0 check for active boot indicator on MBR -> GPT.
    if expected_source == PartitionStyle::Mbr {
        let sec = preflight.live.logical_sector_size as usize;
        let mut lba0 = vec![0u8; sec];
        device.read_exact_at(0, &mut lba0).map_err(|e| {
            reject_stage3b(
                "topology",
                "LBA0_READ_FAILED",
                format!("无法读取目标盘 LBA 0 扇区：{e}"),
                preflight.bitlocker_status,
                Some(preflight.diagnostics.clone()),
            )
        })?;
        if lba0.len() >= 512 && lba0[510..512] == [0x55, 0xAA] {
            for slot in 0..4usize {
                let base = 446 + slot * 16;
                let boot_ind = lba0[base];
                let pty = lba0[base + 4];
                if pty != 0 && boot_ind == 0x80 {
                    return Err(reject_stage3b(
                        "topology",
                        "SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED",
                        "原始 LBA 0 检测到活动引导标志（BootIndicator=0x80），禁止互转；系统盘转 GPT 请使用微软官方 mbr2gpt.exe",
                        preflight.bitlocker_status,
                        Some(preflight.diagnostics),
                    ));
                }
            }
        }
    }

    Ok(preflight)
}

/// Scans the trailing 1 MiB of `device` on 512-byte boundaries for an LDM `PRIVHEAD` signature.
pub fn detect_ldm_privhead_in_tail<D: BlockDevice>(device: &mut D) -> Result<bool, String> {
    const TAIL_SCAN_BYTES: u64 = 1_048_576;
    const LDM_PRIVHEAD_SIG: &[u8; 8] = b"PRIVHEAD";
    let disk_len = device.disk_length_bytes();
    let sec_u64 = u64::from(device.logical_sector_size());
    if sec_u64 == 0 || !sec_u64.is_power_of_two() || disk_len < 512 {
        return Ok(false);
    }
    let scan_len = disk_len.min(TAIL_SCAN_BYTES);
    let raw_start = disk_len - scan_len;
    let aligned_start = raw_start - (raw_start % sec_u64);
    let read_len = disk_len.saturating_sub(aligned_start);
    let aligned_len = read_len - (read_len % sec_u64);
    let Ok(read_usize) = usize::try_from(aligned_len) else {
        return Ok(false);
    };
    if read_usize < 512 {
        return Ok(false);
    }
    let mut buf = vec![0u8; read_usize];
    device.read_exact_at(aligned_start, &mut buf)?;
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        if &buf[off..off + 8] == LDM_PRIVHEAD_SIG {
            return Ok(true);
        }
        off += 512;
    }
    Ok(false)
}

/// Strict Batch 3B preflight guard pipeline for `RebuildPartitionTable`:
/// - Phase 1 identity/hard-blockers (5-tuple anti-TOCTOU, non-system, non-LDM/Storage Spaces/RO/offline).
/// - Explicit blocks for active MBR boot partitions, ESP/WinRE partitions, and multi-extent volumes.
/// - Tail 1 MiB LDM `PRIVHEAD` raw-sector scan (Fail-Closed on read error or hit).
/// - Phase 2 Hybrid MBR block + dual-layer BitLocker check (with all candidate offsets injected into Layer 1).
pub fn run_preflight_guards_rebuild<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
) -> Result<PreflightOutcome, GuardRejection> {
    if !plan.operation.is_rebuild_partition_table() {
        return Err(reject_stage3b(
            "dispatch",
            "INVALID_OPERATION",
            "非 Batch 3B RebuildPartitionTable 操作调用了 run_preflight_guards_rebuild",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    let live = run_preflight_phase1_identity_and_hard_blockers(plan, device)?;

    if live.is_system_or_boot_disk || live.volumes.iter().any(|v| v.is_system_volume) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED",
            "禁止对系统盘/引导盘或包含系统卷的磁盘执行无快照分区表重建写回",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.partitions.iter().any(|p| p.is_mbr_boot_active) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED",
            "检测到目标磁盘存在活动引导分区（BootIndicator=0x80），禁止执行分区表重建写回",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.partitions.iter().any(|p| {
        let is_esp_or_winre_gpt = p.gpt_type_guid.as_deref().is_some_and(|g| {
            let low = g.trim().to_ascii_lowercase();
            matches!(low.as_str(), GPT_ESP_GUID_LOWER | GPT_WINRE_GUID_LOWER)
        });
        is_esp_or_winre_gpt || p.mbr_type == Some(0x27)
    }) {
        return Err(reject_stage3b(
            "topology",
            "SYSTEM_OR_BOOT_DISK_REBUILD_BLOCKED",
            "检测到目标磁盘存在 ESP / WinRE 恢复分区，禁止执行分区表重建写回",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }
    if live.volumes.iter().any(|v| v.extent_count != 1) {
        return Err(reject_stage3b(
            "topology",
            "MULTI_EXTENT_VOLUME_BLOCKED",
            "目标磁盘存在跨盘/跨区卷（extent_count > 1），禁止执行分区表重建写回",
            HelperBitLockerStatus::Unknown,
            None,
        ));
    }

    match detect_ldm_privhead_in_tail(device) {
        Ok(true) => {
            return Err(reject_stage3b(
                "topology",
                "LDM_DYNAMIC_DISK_BLOCKED",
                "盘尾 1 MiB 检测到 LDM PRIVHEAD 动态磁盘签名，禁止执行分区表重建写回",
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
        Ok(false) => {}
        Err(e) => {
            return Err(reject_stage3b(
                "topology",
                "LDM_PROBE_FAILED",
                format!("盘尾 1 MiB LDM PRIVHEAD 探查失败（Fail-Closed）：{e}"),
                HelperBitLockerStatus::Unknown,
                None,
            ));
        }
    }

    run_preflight_phase2_topology_and_bitlocker(plan, device, live, None)
}
