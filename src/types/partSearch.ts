/**
 * Read-only lost-partition search TypeScript contracts mirroring
 * `src-tauri/src/recovery/part_search/{types.rs, commands.rs}` 1:1.
 */

import type { RecoveryOpPhase } from '../lib/recovery';
import type { DiskFingerprint } from './diskOps';

export interface ByteRange {
  start: number;
  end: number;
}

/** Matches `part_search::types::CandidateFsKind` (`serde(rename_all = "snake_case")`). */
export type CandidateFsKind =
  | 'ntfs'
  | 'exfat'
  | 'fat32'
  | 'backup_gpt_preserved'
  | 'bit_locker_protected_boundary';

export type CandidateConfidence = 'suspected_nested_image' | 'low' | 'medium' | 'high';

export type WritebackEligibility =
  | { status: 'eligible' }
  | { status: 'read_only_export_only'; reason: string }
  | { status: 'protected_boundary_only'; reason: string };

export interface BackupGptEntryMeta {
  partitionTypeGuid: number[];
  uniquePartitionGuid: number[];
  firstLba: number;
  lastLba: number;
  /** Lossless 64-bit hex string (`"0x{:016x}"`) from `diskops_proto::u64_hex_serde`. */
  attributes: string;
  name: string | null;
}

export interface PartitionCandidate {
  id: string;
  startingOffset: number;
  partitionLength: number;
  fsKind: CandidateFsKind;
  confidence: CandidateConfidence;
  writebackEligibility: WritebackEligibility;
  volumeLabel: string | null;
  conflictGroupId: number | null;
  backupGptMeta: BackupGptEntryMeta | null;
  warnings: string[];
}

export type SearchMode = 'quick' | 'deep';

export interface PartSearchProgressEvent {
  opId: number;
  diskNumber: number;
  stage: string;
  bytesScanned: number;
  totalBytes: number;
  candidatesFound: number;
}

export interface PartSearchScanResponse {
  diskNumber: number;
  mode: SearchMode;
  fingerprint: DiskFingerprint;
  diskSizeBytes: number;
  logicalSectorSize: number;
  physicalSectorSize: number;
  isSystemDisk: boolean;
  isReadOnly: boolean;
  isOffline: boolean;
  isVirtualDisk: boolean;
  isLdmDynamic: boolean;
  isStorageSpaces: boolean;
  tier0BackupGptHit: boolean;
  ldmDetected: boolean;
  storageSpacesDetected: boolean;
  skippedHitRanges: boolean;
  cancelled: boolean;
  scannedGaps: ByteRange[];
  candidates: PartitionCandidate[];
  conflictGroupIds: number[];
  warnings: string[];
  scannedAtUnixMs: number;
}

export interface LiveDirEntry {
  name: string;
  isDir: boolean;
  size: number;
  modifiedMs: number | null;
  nodeId: number;
  noFatChain?: boolean;
}

export interface LiveDirListing {
  fsKind: CandidateFsKind;
  volumeLabel: string | null;
  parentNodeId: number;
  entries: LiveDirEntry[];
  truncated: boolean;
  warnings: string[];
}

export interface LiveExportRequest {
  nodeId: number;
  relativePath: string;
  size: number;
  noFatChain?: boolean;
}

export interface PartSearchExportProgressEvent {
  opId: number;
  diskNumber: number;
  candidateId: string;
  phase: RecoveryOpPhase;
  currentIndex: number;
  totalFiles: number;
  currentFileName: string;
  bytesWritten: number;
  totalBytes: number;
  succeededCount: number;
  failedCount: number;
  message: string | null;
}

export interface LiveExportItemReceipt {
  nodeId: number;
  requestedPath: string;
  succeeded: boolean;
  savedPath: string | null;
  bytesWritten: number;
  partialBadBytes: number;
  fixupDegraded: boolean;
  error: string | null;
}

export interface PartSearchExportResult {
  opId: number;
  diskNumber: number;
  candidateId: string;
  destDir: string;
  phase: RecoveryOpPhase;
  totalRequested: number;
  succeededCount: number;
  partialCount: number;
  failedCount: number;
  cancelled: boolean;
  totalBytesWritten: number;
  totalBadBytes: number;
  items: LiveExportItemReceipt[];
  stopReason: string | null;
}
