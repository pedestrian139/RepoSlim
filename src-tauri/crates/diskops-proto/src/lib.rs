//! Pure cross-platform protocol, `.rslim-diskbak` snapshot codec, rollback policy engine,
//! and hardened One-Shot / streaming IPC framing for RepoSlim DiskOps.
//!
//! Compile-time isolation invariant:
//! This crate contains ZERO Win32 FFI, ZERO physical disk handles, and ZERO write-to-disk IOCTLs.

pub mod crud;
pub mod ipc;
pub mod journal;
pub mod plan;
pub mod rollback;
pub mod snapshot;

use sha2::{Digest, Sha256};

pub use crud::{
    canonicalize_drive_letter, validate_assignable_drive_letter, validate_new_partition_geometry,
    validate_volume_label, CrudOpResult, NewPartitionGeometryInput, QuickFormatSpec,
    TargetFileSystem, MAX_FAT32_PARTITION_BYTES, MAX_MBR_PRIMARY_SLOTS,
    MIN_FAT32_4KN_PARTITION_BYTES, MIN_FAT32_512B_PARTITION_BYTES, MIN_NTFS_EXFAT_PARTITION_BYTES,
    ONE_MIB,
};

pub use ipc::{
    is_valid_diskops_pipe_name, is_valid_session_nonce, read_helper_pipe_message, read_ipc_frame,
    read_ipc_frame_any, run_client_oneshot, run_client_streaming, run_helper_oneshot,
    run_helper_streaming, run_helper_streaming_with_interval, write_helper_pipe_message,
    write_ipc_frame, DiskOpProgress, HandshakeInit, HelperPipeMessage, IpcError, PlanExecMessage,
    ProgressMessage, ProgressReporter, ReceiptMessage, DISKOPS_IPC_MAGIC, DISKOPS_IPC_VERSION,
    FRAME_KIND_HANDSHAKE_INIT, FRAME_KIND_PLAN_EXEC, FRAME_KIND_PROGRESS, FRAME_KIND_RECEIPT,
    IPC_EXECUTION_TIMEOUT_MS, IPC_HANDSHAKE_TIMEOUT_MS, IPC_HEARTBEAT_INTERVAL_MS,
    IPC_HEARTBEAT_TIMEOUT_MS, MAX_DISKOPS_FRAME_BYTES, PIPE_NAME_PREFIX,
};
pub use journal::{
    compute_shift_chunk_size, decode_and_verify_shift_journal, encode_shift_journal,
    validate_shift_disk_serial_requirement, validate_shift_journal_record,
    verify_journal_hardware_compat, ShiftJournalError,
    ShiftJournalPhase, ShiftJournalRecord, VerifiedShiftJournal, MAX_SHIFT_CHUNK_BYTES,
    MAX_SHIFT_JOURNAL_BYTES, MIN_SHIFT_DISTANCE_BYTES, SHIFT_JOURNAL_EXTENSION,
    SHIFT_JOURNAL_FORMAT_VERSION, SHIFT_JOURNAL_HEADER_LEN, SHIFT_JOURNAL_MAGIC,
    SHIFT_JOURNAL_TRAILER_LEN,
};
pub use plan::{
    compute_raw_layout_sha256, normalize_disk_serial, parse_rfc4122_guid_mixed_endian,
    validate_journal_path_syntax, BitLockerDiagnostics, BitLockerVolumeDiag, CompensationStatus,
    ConvertOpResult, DiskFingerprint, DiskOpDiagnostics, DiskOpKind, DiskOpPlan, DiskOpPlanDraft,
    DiskOpReceipt, FingerprintMismatch, HelperBitLockerStatus, PartitionLocator,
    PartitionShrinkPath, PartitionStyle, PlanValidationError, RebuildOpResult,
    RebuildPartitionFsHint, RebuildPartitionSpec, RebuiltPartitionStatus, ResizeOpResult,
    ShiftOpResult, ShrinkBlockerInfo, PLAN_VERSION,
};
pub use rollback::{
    evaluate_rollback_policy, RollbackPathContext, RollbackPolicyDecision, RollbackPolicyError,
    RollbackScope,
};
pub use snapshot::{
    build_and_encode_snapshot, check_delete_partition_snapshot_restore_eligibility,
    check_rebuild_snapshot_restore_eligibility, check_snapshot_restore_against_live_partitions,
    decode_and_verify_snapshot, extract_snapshot_partition_spans,
    verify_snapshot_fingerprint_exact, verify_snapshot_hardware_compat, LiveOnlinePartitionSpan,
    MetadataSnapshot, SectorSegmentMeta, SegmentKind, SnapshotError, SnapshotManifest,
    SnapshotPartitionGeometry, SnapshotPartitionRange, SnapshotRestoreConflict, SnapshotSegment,
    SnapshotSourceOp, MAX_SNAPSHOT_MANIFEST_BYTES, MAX_SNAPSHOT_SEGMENTS, MAX_SNAPSHOT_TOTAL_BYTES,
    SNAPSHOT_EXTENSION, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_MAGIC,
};

/// Computes lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Validates that `s` is a canonical 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Constant-time equality check over byte slices (prevents timing leaks on nonces/hashes).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Accepts only power-of-two logical/physical sector sizes in `[512, 4096]`.
pub fn sanitize_sector_size(bytes: u32) -> Option<u32> {
    if (512..=4096).contains(&bytes) && bytes.is_power_of_two() {
        Some(bytes)
    } else {
        None
    }
}

/// Standard IEEE 802.3 CRC-32 (used for GPT header and partition entry array validation).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
