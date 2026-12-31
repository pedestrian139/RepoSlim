/**
 * DiskOps TypeScript contracts mirroring `diskops-proto`,
 * `src-tauri/src/disk_ops/artifacts.rs`, and `src-tauri/src/disk_ops/commands.rs` 1:1.
 */

import type { MigrationRecord } from './contract';

export type PartitionStyle = 'GPT' | 'MBR' | 'RAW' | 'Unknown';

export interface DiskFingerprint {
  serialNumber: string | null;
  diskLengthBytes: number;
  partitionStyle: PartitionStyle;
  diskId: string | null;
  rawLayoutSha256: string;
}

export interface PartitionLocator {
  partitionNumber: number;
  expectedStartingOffset: number;
  expectedPartitionLength: number;
}

export type RollbackScope =
  | 'whole_disk_table_change'
  | 'non_system_partition_shift'
  | 'online_partition_resize'
  | 'single_partition_table_change'
  | 'no_snapshot_required';

/** Target filesystem matching `diskops_proto::TargetFileSystem` (`serde(rename_all = "snake_case")`). */
export type TargetFileSystem = 'ntfs' | 'ex_fat' | 'fat32';

export interface QuickFormatSpec {
  filesystem: TargetFileSystem;
  volumeLabel: string;
  allocationUnitSize?: number | null;
}

/** Filesystem hint matching `diskops_proto::RebuildPartitionFsHint` (`serde(rename_all = "snake_case")`). */
export type RebuildPartitionFsHint = 'ntfs' | 'exfat' | 'fat32' | 'backup_gpt_preserved';

export interface RebuildPartitionSpec {
  startingOffset: number;
  partitionLength: number;
  fsHint: RebuildPartitionFsHint;
  gptTypeGuid?: string | null;
  gptUniqueGuid?: string | null;
  /** Lossless 64-bit hex string (`"0x{:016x}"`) from `diskops_proto::option_u64_hex_serde`. */
  gptAttributes?: string | null;
  gptName?: string | null;
  mbrType?: number | null;
}

export type DiskOpKind =
  | 'verify_plan_dry_run'
  | 'create_metadata_snapshot'
  | 'verify_metadata_snapshot'
  | 'restore_metadata_snapshot'
  | {
      online_shrink_partition: {
        partitionNumber: number;
        expectedStartingOffset: number;
        expectedPartitionLength: number;
        targetPartitionLength: number;
        maxMoveClustersBudget?: number | null;
        allowLegacyLayoutFallback?: boolean;
      };
    }
  | {
      online_grow_partition: {
        partitionNumber: number;
        expectedStartingOffset: number;
        expectedPartitionLength: number;
        targetPartitionLength: number;
      };
    }
  | {
      online_shift_partition_right: {
        partitionNumber: number;
        expectedStartingOffset: number;
        expectedPartitionLength: number;
        newStartingOffset: number;
        journalPath: string;
        backupPath: string;
        allowInactiveWinre?: boolean;
        faultInjectAbortAfterChunks?: number | null;
      };
    }
  | {
      resume_partition_shift: {
        journalPath: string;
        expectedJournalSha256?: string | null;
        backupPath: string;
      };
    }
  | {
      reclaim_right_partition_to_left: {
        leftPartition: PartitionLocator;
        rightPartition: PartitionLocator;
        transferBytes: number;
        sandwichedWinrePartition?: PartitionLocator | null;
        backupPath: string;
        journalPath: string;
        winreJournalPath?: string | null;
      };
    }
  | {
      convert_mbr_to_gpt: {
        backupPath: string;
      };
    }
  | {
      convert_gpt_to_mbr: {
        backupPath: string;
      };
    }
  | {
      change_volume_label: {
        target: PartitionLocator;
        expectedFilesystem: string;
        newLabel: string;
      };
    }
  | {
      change_drive_letter: {
        target: PartitionLocator;
        expectedOldDriveLetter?: string | null;
        newDriveLetter?: string | null;
        userSessionOccupiedLetters?: string[];
      };
    }
  | {
      set_partition_hidden: {
        target: PartitionLocator;
        hidden: boolean;
        assignDriveLetterOnUnhide?: string | null;
        userSessionOccupiedLetters?: string[];
        backupPath: string;
      };
    }
  | {
      create_partition: {
        startingOffset: number;
        partitionLength: number;
        format?: QuickFormatSpec | null;
        driveLetter?: string | null;
        userSessionOccupiedLetters?: string[];
        backupPath: string;
      };
    }
  | {
      format_partition: {
        target: PartitionLocator;
        format: QuickFormatSpec;
      };
    }
  | {
      delete_partition: {
        target: PartitionLocator;
        backupPath: string;
      };
    }
  | {
      rebuild_partition_table: {
        targetStyle: PartitionStyle;
        preserveExistingPartitions: boolean;
        preservedGptDiskGuid?: string | null;
        partitionsToAdd: RebuildPartitionSpec[];
        backupPath: string;
      };
    };

export interface DiskOpPlanDraft {
  opId: string;
  targetDiskNumber: number;
  expectedFingerprint: DiskFingerprint;
  operation: DiskOpKind;
  backupPath: string | null;
  expectedSnapshotSha256?: string | null;
  rollbackScope: RollbackScope;
  requireVirtualDiskOnly: boolean;
}

export interface DiskOpProgress {
  opId: string;
  stage: string;
  percent: number;
  processedBytes: number;
  totalBytes: number;
  movedClusters: number;
  movedChunks?: number | null;
  message: string;
  heartbeatSeq: number;
  isHeartbeatOnly: boolean;
}

export interface DiskOpsProgressEvent extends DiskOpProgress {
  requestId: string;
  emittedAtMs: number;
}

export type HelperBitLockerStatus =
  | 'not_encrypted'
  | 'encrypted_or_unlocked'
  | 'locked'
  | 'unknown';

export interface BitLockerVolumeDiag {
  deviceId: string;
  driveLetter?: string | null;
  mountPoints?: string[];
  wmiListed: boolean;
  protectionStatus?: number | null;
  conversionStatus?: number | null;
  encryptionMethod?: number | null;
  persistentVolumeIdPresent?: boolean;
  detail?: string | null;
  classifiedStatus: string;
}

export interface BitLockerDiagnostics {
  provider: string;
  wmiAvailable: boolean;
  wmiConnectHr?: string | null;
  wmiQueryHr?: string | null;
  wmiError?: string | null;
  wmiTotalVolumes?: number;
  volumeProbes?: BitLockerVolumeDiag[];
  zeroVolumeLayer1FallbackUsed?: boolean;
  layer1CheckedOffsets?: number[];
}

export interface DiskOpDiagnostics {
  bitlocker: BitLockerDiagnostics;
  rescueWhitelistUsed?: boolean;
  rescueWhitelistReason?: string | null;
}

export type PartitionShrinkPath =
  | 'grow_partition_neg'
  | 'legacy_raw_layout'
  | 'not_applicable';

export type CompensationStatus = 'none' | 'succeeded' | 'failed';

export interface ShrinkBlockerInfo {
  path: string;
  highestLcn: number;
  flags: number;
  isImmovableSystem: boolean;
  reason: string;
}

export interface ResizeOpResult {
  partitionNumber: number;
  startingOffset: number;
  partitionLengthBefore: number;
  partitionLengthAfter: number;
  ntfsSectorsBefore: number;
  ntfsSectorsAfter: number;
  bytesPerSector: number;
  bytesPerCluster: number;
  movedClusters: number;
  shrinkPath: PartitionShrinkPath;
  compensation: CompensationStatus;
  compensationDetail?: string | null;
  blockers?: ShrinkBlockerInfo[];
  conservativeMinPartitionLength?: number | null;
  bitmapScanTruncated?: boolean | null;
}

export interface ShiftOpResult {
  partitionNumber: number;
  oldStartingOffset: number;
  newStartingOffset: number;
  partitionLength: number;
  shiftDistanceBytes: number;
  chunkSizeBytes: number;
  chunksMoved: number;
  totalChunks: number;
  bytesMoved: number;
  primaryVbrPatched: boolean;
  backupVbrPatched: boolean;
  mountPointRestored: boolean;
  restoredDriveLetter: string | null;
  winreStatus: string | null;
  journalPath: string;
  finalPhase: string;
  rightShrinkResult?: ResizeOpResult | null;
  leftGrowResult?: ResizeOpResult | null;
  winreShiftResult?: ShiftOpResult | null;
}

export interface ConvertOpResult {
  sourceStyle: PartitionStyle;
  targetStyle: PartitionStyle;
  convertedPartitionCount: number;
  flattenedLogicalCount: number;
  newDiskId: string;
  oldGptWiped: boolean;
  restoredMountPoints?: string[];
  verifiedLiveStyle: PartitionStyle;
}

export interface CrudOpResult {
  operationTag: string;
  affectedPartition?: PartitionLocator | null;
  volumeGuid?: string | null;
  effectiveDriveLetter?: string | null;
  appliedLabel?: string | null;
  hiddenState?: boolean | null;
  formattedFilesystem?: string | null;
  formatBackendUsed?: string | null;
  partialState?: string | null;
  compensation: CompensationStatus;
  compensationDetail?: string | null;
}

export interface RebuiltPartitionStatus {
  partitionNumber: number;
  startingOffset: number;
  partitionLength: number;
  fsHint: RebuildPartitionFsHint;
  volumeGuidPath?: string | null;
  assignedDriveLetter?: string | null;
  needsDriveLetter: boolean;
}

export interface RebuildOpResult {
  sourceStyle: PartitionStyle;
  targetStyle: PartitionStyle;
  preserveExistingPartitions: boolean;
  preservedExistingCount: number;
  addedPartitionCount: number;
  diskId: string;
  oldGptWiped: boolean;
  restoredExistingMountPoints?: string[];
  addedPartitions?: RebuiltPartitionStatus[];
  verifiedLiveStyle: PartitionStyle;
}

export interface DiskOpReceipt {
  planVersion: number;
  opId: string;
  planSha256: string;
  ok: boolean;
  stage: string;
  errorCode: string | null;
  message: string;
  warnings?: string[];
  bitlockerStatus: HelperBitLockerStatus;
  snapshotSha256?: string | null;
  snapshotMatchesLiveLayout?: boolean | null;
  restoredSegmentCount?: number | null;
  verifiedVirtualDisk?: boolean | null;
  diagnostics?: DiskOpDiagnostics | null;
  resizeResult?: ResizeOpResult | null;
  shiftResult?: ShiftOpResult | null;
  convertResult?: ConvertOpResult | null;
  crudResult?: CrudOpResult | null;
  rebuildResult?: RebuildOpResult | null;
}

export type DiskOpsRiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface DiskOpsPreflightIssue {
  code: string;
  title: string;
  detail: string;
  blocking: boolean;
}

export interface WinRePreflightInfo {
  detected: boolean;
  sandwiched: boolean;
  partitionNumber: number | null;
  startingOffset: number | null;
  sizeBytes: number | null;
  summary: string;
}

export interface DiskOpsPreflightRequest {
  draft: DiskOpPlanDraft;
  runElevatedDryRun: boolean;
  inspectDriveLetter?: string | null;
}

export interface DiskOpsPreflightReport {
  opId: string;
  planSha256: string;
  targetDiskNumber: number;
  riskLevel: DiskOpsRiskLevel;
  canProceed: boolean;
  isSystemDisk: boolean;
  recommendOfficialMbr2Gpt: boolean;
  officialMbr2GptGuidance: string[];
  bitlockerStatus: HelperBitLockerStatus;
  bitlockerDiagnostics?: BitLockerDiagnostics | null;
  winre: WinRePreflightInfo;
  blockers: DiskOpsPreflightIssue[];
  warnings: DiskOpsPreflightIssue[];
  shrinkBlockers: ShrinkBlockerInfo[];
  conservativeShrinkableBytes?: number | null;
  elevatedDryRunExecuted: boolean;
  dryRunReceipt?: DiskOpReceipt | null;
  helperAvailable: boolean;
  helperStatusNote?: string | null;
  userSessionOccupiedLetters?: string[];
  checkedAtMs: number;
}

export interface DiskOpsExecuteRequest {
  requestId: string;
  draft: DiskOpPlanDraft;
  expectedPlanSha256: string;
  confirmedDiskNumber: number;
}

export type ArtifactHardwareMatch =
  | 'matched'
  | 'mismatched'
  | 'disk_not_found'
  | 'unchecked';

export type SnapshotSourceOp =
  | 'manual_snapshot'
  | 'online_shrink'
  | 'online_grow'
  | 'online_shift'
  | 'reclaim_right_to_left'
  | 'convert_mbr_to_gpt'
  | 'convert_gpt_to_mbr'
  | 'set_partition_hidden'
  | 'create_partition'
  | 'delete_partition'
  | 'rebuild_partition_table';

export interface SnapshotArtifactSummary {
  filePath: string;
  fileName: string;
  fileSizeBytes: number;
  modifiedAtMs: number;
  valid: boolean;
  validationError: string | null;
  snapshotSha256: string | null;
  packageSha256: string | null;
  opId: string | null;
  createdAtUnixMs: number | null;
  targetDiskNumber: number | null;
  diskLengthBytes: number | null;
  logicalSectorSize: number | null;
  partitionStyle: PartitionStyle | null;
  segmentCount: number;
  isVirtualDisk: boolean | null;
  fingerprint: DiskFingerprint | null;
  hardwareMatch: ArtifactHardwareMatch;
  hardwareMatchReason: string | null;
  canExecute: boolean;
  sourceOperation?: SnapshotSourceOp | null;
}

export type MigrationAffectedSide = 'source' | 'target' | 'both';

export interface MigrationDriveDependencyItem {
  record: MigrationRecord;
  sourceDrive: string | null;
  targetDrive: string | null;
  affectedSide: MigrationAffectedSide;
  impactSummary: string;
}

export interface MigrationDriveAuditReport {
  physicalDiskIndex: number | null;
  affectedDriveLetters: string[];
  totalRecordsChecked: number;
  affectedItems: MigrationDriveDependencyItem[];
}

export interface ShiftJournalArtifactSummary {
  filePath: string;
  fileName: string;
  fileSizeBytes: number;
  modifiedAtMs: number;
  valid: boolean;
  validationError: string | null;
  journalSha256: string | null;
  opId: string | null;
  createdAtUnixMs: number | null;
  updatedAtUnixMs: number | null;
  targetDiskNumber: number | null;
  partitionNumber: number | null;
  partitionStyle: PartitionStyle | null;
  diskLengthBytes: number | null;
  logicalSectorSize: number | null;
  serialNumber: string | null;
  oldStartingOffset: number | null;
  newStartingOffset: number | null;
  partitionLength: number | null;
  phaseName: string | null;
  chunksCompleted: number | null;
  totalChunks: number | null;
  remainingBytes: number | null;
  isCompleted: boolean;
  backupPath: string | null;
  snapshotSha256: string | null;
  backupExists: boolean;
  backupValidPath: boolean;
  wasWinrePartition: boolean;
  hardwareMatch: ArtifactHardwareMatch;
  hardwareMatchReason: string | null;
  canExecute: boolean;
}

export interface RecoveryArtifactsScanResult {
  scannedDirectory: string;
  defaultRecoveryDir: string;
  directoryExists: boolean;
  snapshots: SnapshotArtifactSummary[];
  journals: ShiftJournalArtifactSummary[];
  skippedEntries: string[];
  scannedAtMs: number;
}

export interface ScanRecoveryArtifactsRequest {
  directory?: string | null;
  targetDiskNumber?: number | null;
}

export interface ResumeShiftJournalRequest {
  requestId: string;
  journalPath: string;
  expectedJournalSha256?: string | null;
  targetDiskNumber: number;
  expectedFingerprint: DiskFingerprint;
  rollbackScope: RollbackScope;
  requireVirtualDiskOnly: boolean;
  confirmedDiskNumber: number;
}

export interface RestoreDiskSnapshotRequest {
  requestId: string;
  backupPath: string;
  expectedSnapshotSha256?: string | null;
  targetDiskNumber: number;
  expectedFingerprint: DiskFingerprint;
  requireVirtualDiskOnly: boolean;
  confirmedDiskNumber: number;
}

export type DiskOpsWizardMode =
  | 'shrink_right'
  | 'grow_right'
  | 'reclaim_c_from_d'
  | 'convert_style';
