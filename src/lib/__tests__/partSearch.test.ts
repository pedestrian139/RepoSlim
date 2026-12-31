import { describe, expect, it } from 'vitest';
import { ONE_MIB } from '../diskCrud';
import {
  buildRebuildPartitionTableDraft,
  clearConflictGroupSelection,
  detectRebuildDiskModeState,
  evaluateDiskWritebackBoundary,
  evaluateMbrTargetEligibility,
  expectedRebuildConfirmToken,
  formatMixedEndianGuid,
  getCandidateSelectionBlockReason,
  isDiskFingerprintChangedError,
  isExportDirOnSamePhysicalDisk,
  isPartSearchUnsupportedPlatformError,
  isWorkerIdleDisconnectedError,
  MAX_MBR_END_BYTES,
  reconcileRebuiltPartitionsAfterRefresh,
  toggleCandidateSelection,
  validateSelectedCandidatesNoOverlap,
} from '../partSearch';
import type { DiskPartitionEntry, DiskSmartEntry } from '../diskSmart';
import type { RebuiltPartitionStatus } from '../../types/diskOps';
import type { PartitionCandidate, PartSearchScanResponse } from '../../types/partSearch';

const GPT_BASIC_DATA_GUID_BYTES = [
  0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

function makeCandidate(overrides: Partial<PartitionCandidate> = {}): PartitionCandidate {
  return {
    id: 'cand-1',
    startingOffset: ONE_MIB,
    partitionLength: 64 * ONE_MIB,
    fsKind: 'ntfs',
    confidence: 'high',
    writebackEligibility: { status: 'eligible' },
    volumeLabel: 'DATA',
    conflictGroupId: null,
    backupGptMeta: null,
    warnings: [],
    ...overrides,
  };
}

function makeScanResp(overrides: Partial<PartSearchScanResponse> = {}): PartSearchScanResponse {
  return {
    diskNumber: 2,
    mode: 'quick',
    fingerprint: {
      serialNumber: 'SN-RAW-01',
      diskLengthBytes: 512 * ONE_MIB,
      partitionStyle: 'RAW',
      diskId: null,
      rawLayoutSha256: 'b'.repeat(64),
    },
    diskSizeBytes: 512 * ONE_MIB,
    logicalSectorSize: 512,
    physicalSectorSize: 4096,
    isSystemDisk: false,
    isReadOnly: false,
    isOffline: false,
    isVirtualDisk: true,
    isLdmDynamic: false,
    isStorageSpaces: false,
    tier0BackupGptHit: false,
    ldmDetected: false,
    storageSpacesDetected: false,
    skippedHitRanges: false,
    cancelled: false,
    scannedGaps: [{ start: ONE_MIB, end: 511 * ONE_MIB }],
    candidates: [],
    conflictGroupIds: [],
    warnings: [],
    scannedAtUnixMs: 1_700_000_000_000,
    ...overrides,
  };
}

function makeDisk(overrides: Partial<DiskSmartEntry> = {}): DiskSmartEntry {
  return {
    id: 'disk-2',
    devicePath: '\\\\.\\PhysicalDrive2',
    physicalIndex: 2,
    model: 'Test Disk',
    serialNumber: 'SN-RAW-01',
    firmwareVersion: null,
    busType: 'Virtual',
    protocol: 'Virtual',
    capacityBytes: 512 * ONE_MIB,
    driveLetters: [],
    status: 'Healthy',
    healthPercent: 100,
    temperatureCelsius: null,
    powerOnHours: null,
    powerCycles: null,
    totalBytesRead: null,
    totalBytesWritten: null,
    mediaErrors: null,
    unsafeShutdowns: null,
    badSectors: null,
    warnings: [],
    statusNote: null,
    nvmeData: null,
    ataData: null,
    partitionLayout: null,
    ...overrides,
  };
}

function makeLivePart(overrides: Partial<DiskPartitionEntry> = {}): DiskPartitionEntry {
  return {
    partitionNumber: 1,
    startingOffset: ONE_MIB,
    sizeBytes: 64 * ONE_MIB,
    typeLabel: 'Basic Data',
    driveLetter: 'F:',
    volumeLabel: 'RECOVERED',
    filesystem: 'NTFS',
    alignmentStatus: 'aligned',
    alignmentUnitBytes: 4096,
    dirtyBit: 'clean',
    dirtyNote: null,
    chkdskCommand: null,
    bitlockerStatus: 'not_encrypted',
    gptAttributes: '0x0',
    ...overrides,
  };
}

describe('partSearch pure helpers', () => {
  it('classifies canonical backend error codes with or without ERR_ prefix', () => {
    expect(isWorkerIdleDisconnectedError('WORKER_IDLE_DISCONNECTED: idle')).toBe(true);
    expect(isWorkerIdleDisconnectedError('ERR_WORKER_IDLE_DISCONNECTED: pipe closed')).toBe(true);
    expect(isWorkerIdleDisconnectedError('IO error')).toBe(false);

    expect(isDiskFingerprintChangedError('DISK_FINGERPRINT_CHANGED: mismatch')).toBe(true);
    expect(isDiskFingerprintChangedError('ERR_DISK_FINGERPRINT_CHANGED: changed')).toBe(true);
    expect(isDiskFingerprintChangedError('timeout')).toBe(false);

    expect(isPartSearchUnsupportedPlatformError('UNSUPPORTED_PLATFORM: macOS')).toBe(true);
  });

  it('evaluates disk writeback boundary accurately', () => {
    expect(evaluateDiskWritebackBoundary(makeDisk(), makeScanResp()).canWriteback).toBe(true);

    const sysBoundary = evaluateDiskWritebackBoundary(
      makeDisk({ driveLetters: ['C:'] }),
      makeScanResp({ isSystemDisk: false }),
    );
    expect(sysBoundary.canWriteback).toBe(false);
    expect(sysBoundary.blockReasons.some((r) => r.includes('系统盘'))).toBe(true);

    const ldmBoundary = evaluateDiskWritebackBoundary(
      makeDisk(),
      makeScanResp({ ldmDetected: true }),
    );
    expect(ldmBoundary.canWriteback).toBe(false);
    expect(ldmBoundary.blockReasons.some((r) => r.includes('LDM'))).toBe(true);

    const roBoundary = evaluateDiskWritebackBoundary(
      makeDisk(),
      makeScanResp({ isReadOnly: true, storageSpacesDetected: true, isOffline: true }),
    );
    expect(roBoundary.canWriteback).toBe(false);
    expect(roBoundary.blockReasons.length).toBeGreaterThanOrEqual(3);
  });

  it('enforces mutual exclusion inside conflict groups and defaults to unselected', () => {
    const c1 = makeCandidate({ id: 'g1-a', conflictGroupId: 1, startingOffset: ONE_MIB, partitionLength: 100 * ONE_MIB });
    const c2 = makeCandidate({ id: 'g1-b', conflictGroupId: 1, startingOffset: 10 * ONE_MIB, partitionLength: 100 * ONE_MIB });
    const c3 = makeCandidate({ id: 'solo', conflictGroupId: null, startingOffset: 200 * ONE_MIB, partitionLength: 50 * ONE_MIB });
    const all = [c1, c2, c3];

    const r1 = toggleCandidateSelection([], 'g1-a', all, true);
    expect(r1).toEqual({ nextSelectedIds: ['g1-a'], error: null });

    const r2 = toggleCandidateSelection(r1.nextSelectedIds, 'solo', all, true);
    expect(r2).toEqual({ nextSelectedIds: ['g1-a', 'solo'], error: null });

    // Selecting g1-b must atomically deselect g1-a.
    const r3 = toggleCandidateSelection(r2.nextSelectedIds, 'g1-b', all, true);
    expect(r3.error).toBeNull();
    expect(r3.nextSelectedIds).toContain('g1-b');
    expect(r3.nextSelectedIds).toContain('solo');
    expect(r3.nextSelectedIds).not.toContain('g1-a');

    // Clear group resets only group 1.
    expect(clearConflictGroupSelection(r3.nextSelectedIds, 1, all)).toEqual(['solo']);

    // Direct toggle off works.
    expect(toggleCandidateSelection(['g1-b'], 'g1-b', all, true).nextSelectedIds).toEqual([]);
  });

  it('blocks selecting suspected nested images alongside parent and blocks read-only/protected candidates', () => {
    const parent = makeCandidate({
      id: 'parent',
      startingOffset: ONE_MIB,
      partitionLength: 200 * ONE_MIB,
      confidence: 'high',
      writebackEligibility: { status: 'eligible' },
    });
    const nested = makeCandidate({
      id: 'nested',
      startingOffset: 10 * ONE_MIB,
      partitionLength: 20 * ONE_MIB,
      confidence: 'suspected_nested_image',
      writebackEligibility: { status: 'eligible' },
    });
    const ro = makeCandidate({
      id: 'ro',
      startingOffset: 300 * ONE_MIB,
      partitionLength: 20 * ONE_MIB,
      writebackEligibility: { status: 'read_only_export_only', reason: '主 $Boot 损毁' },
    });
    const bl = makeCandidate({
      id: 'bl',
      startingOffset: 350 * ONE_MIB,
      partitionLength: 20 * ONE_MIB,
      fsKind: 'bit_locker_protected_boundary',
      writebackEligibility: { status: 'protected_boundary_only', reason: 'BitLocker 受保护边界' },
    });
    const all = [parent, nested, ro, bl];

    expect(getCandidateSelectionBlockReason(nested, ['parent'], all, true)).toContain('嵌套镜像');
    expect(toggleCandidateSelection(['parent'], 'nested', all, true).error).toContain('嵌套镜像');

    expect(getCandidateSelectionBlockReason(parent, ['nested'], all, true)).toContain('嵌套镜像');
    expect(toggleCandidateSelection(['nested'], 'parent', all, true).error).toContain('嵌套镜像');

    expect(toggleCandidateSelection([], 'ro', all, true).error).toBe('主 $Boot 损毁');
    expect(toggleCandidateSelection([], 'bl', all, true).error).toBe('BitLocker 受保护边界');
    expect(validateSelectedCandidatesNoOverlap([parent, nested]).ok).toBe(false);
  });

  it('detects same-disk export destination paths', () => {
    const disk = makeDisk({ driveLetters: ['D:', 'E:'] });
    expect(isExportDirOnSamePhysicalDisk('d:\\rescue', disk)).toEqual({
      sameDisk: true,
      matchedDrive: 'D:',
    });
    expect(isExportDirOnSamePhysicalDisk('\\\\?\\E:\\backup\\disk.rslim-diskbak', disk)).toEqual({
      sameDisk: true,
      matchedDrive: 'E:',
    });
    expect(isExportDirOnSamePhysicalDisk('F:\\safe_export', disk)).toEqual({
      sameDisk: false,
      matchedDrive: null,
    });
    expect(isExportDirOnSamePhysicalDisk('F:\\safe_export', makeDisk({ driveLetters: [] }))).toEqual({
      sameDisk: false,
      matchedDrive: null,
    });
  });

  it('encodes UEFI mixed-endian GUIDs identically to diskops-proto', () => {
    expect(formatMixedEndianGuid(GPT_BASIC_DATA_GUID_BYTES)).toBe(
      'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7',
    );
    expect(formatMixedEndianGuid(new Array(16).fill(0))).toBeNull();
    expect(formatMixedEndianGuid([1, 2, 3])).toBeNull();
  });

  it('detects State A vs State B and gates MBR target switching', () => {
    const rawResp = makeScanResp();
    const stateA = detectRebuildDiskModeState(makeDisk(), rawResp);
    expect(stateA.mode).toBe('state_a');
    expect(stateA.preserveExistingPartitions).toBe(false);

    const gptResp = makeScanResp({
      fingerprint: { ...rawResp.fingerprint, partitionStyle: 'GPT', diskId: '11111111-2222-4333-8444-555555555555' },
    });
    const diskWithLive = makeDisk({
      partitionLayout: {
        status: 'available',
        tableStyle: 'GPT',
        logicalSectorSize: 512,
        physicalSectorSize: 4096,
        alignmentUnitBytes: 4096,
        statusNote: null,
        partitions: [makeLivePart()],
        volumes: [],
      },
    });
    const stateB = detectRebuildDiskModeState(diskWithLive, gptResp);
    expect(stateB.mode).toBe('state_b');
    expect(stateB.preserveExistingPartitions).toBe(true);
    expect(stateB.lockedStyle).toBe('GPT');
    expect(evaluateMbrTargetEligibility(stateB, [makeCandidate()], 512).allowed).toBe(false);

    expect(evaluateMbrTargetEligibility(stateA, [makeCandidate()], 512).allowed).toBe(true);
    expect(evaluateMbrTargetEligibility(stateA, [makeCandidate()], 4096).allowed).toBe(false);
    expect(
      evaluateMbrTargetEligibility(
        stateA,
        Array.from({ length: 5 }, (_, i) => makeCandidate({ id: `c${i}` })),
        512,
      ).allowed,
    ).toBe(false);
    expect(
      evaluateMbrTargetEligibility(
        stateA,
        [makeCandidate({ startingOffset: MAX_MBR_END_BYTES - ONE_MIB, partitionLength: 2 * ONE_MIB })],
        512,
      ).allowed,
    ).toBe(false);
    expect(
      evaluateMbrTargetEligibility(
        stateA,
        [makeCandidate({ fsKind: 'backup_gpt_preserved' })],
        512,
      ).allowed,
    ).toBe(false);
  });

  it('builds RebuildPartitionTable draft preserving Tier 0 Backup GPT metadata', () => {
    const tier0 = makeCandidate({
      id: 't0',
      fsKind: 'backup_gpt_preserved',
      backupGptMeta: {
        partitionTypeGuid: GPT_BASIC_DATA_GUID_BYTES,
        uniquePartitionGuid: GPT_BASIC_DATA_GUID_BYTES,
        firstLba: 2048,
        lastLba: 133119,
        attributes: '0x0000000000000000',
        name: 'MyData',
      },
    });
    const scanResp = makeScanResp({ candidates: [tier0] });
    const modeState = detectRebuildDiskModeState(makeDisk(), scanResp);
    const { draft, error } = buildRebuildPartitionTableDraft({
      scanResp,
      sourceDisk: makeDisk(),
      selectedCandidates: [tier0],
      targetStyle: 'GPT',
      modeState,
      backupPath: 'E:\\RepoSlimBackup\\disk2.rslim-diskbak',
    });
    expect(error).toBeNull();
    expect(draft).not.toBeNull();
    expect(draft?.rollbackScope).toBe('whole_disk_table_change');
    expect(draft?.backupPath).toBe('E:\\RepoSlimBackup\\disk2.rslim-diskbak');
    expect(draft?.expectedFingerprint).toEqual(scanResp.fingerprint);
    expect(draft?.operation).toEqual({
      rebuild_partition_table: {
        targetStyle: 'GPT',
        preserveExistingPartitions: false,
        preservedGptDiskGuid: null,
        partitionsToAdd: [
          {
            startingOffset: ONE_MIB,
            partitionLength: 64 * ONE_MIB,
            fsHint: 'backup_gpt_preserved',
            gptTypeGuid: 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7',
            gptUniqueGuid: 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7',
            gptAttributes: '0x0000000000000000',
            gptName: 'MyData',
            mbrType: null,
          },
        ],
        backupPath: 'E:\\RepoSlimBackup\\disk2.rslim-diskbak',
      },
    });
    expect(expectedRebuildConfirmToken(2)).toBe('REBUILD DISK 2');

    // Verify full 64-bit attributes pass through verbatim without JS number precision loss.
    for (const attrsHex of ['0x8000000000000001', '0xffffffffffffffff']) {
      const hiTier0 = makeCandidate({
        id: `t0-${attrsHex}`,
        fsKind: 'backup_gpt_preserved',
        backupGptMeta: {
          partitionTypeGuid: GPT_BASIC_DATA_GUID_BYTES,
          uniquePartitionGuid: GPT_BASIC_DATA_GUID_BYTES,
          firstLba: 2048,
          lastLba: 133119,
          attributes: attrsHex,
          name: 'WinRE',
        },
      });
      const hiScan = makeScanResp({ candidates: [hiTier0] });
      const hiRes = buildRebuildPartitionTableDraft({
        scanResp: hiScan,
        sourceDisk: makeDisk(),
        selectedCandidates: [hiTier0],
        targetStyle: 'GPT',
        modeState: detectRebuildDiskModeState(makeDisk(), hiScan),
        backupPath: 'E:\\RepoSlimBackup\\disk2.rslim-diskbak',
      });
      expect(hiRes.error).toBeNull();
      const op = hiRes.draft?.operation;
      expect(
        op && typeof op === 'object' && 'rebuild_partition_table' in op
          ? op.rebuild_partition_table.partitionsToAdd[0].gptAttributes
          : null,
      ).toBe(attrsHex);
    }
  });

  it('reconciles post-rebuild drive letters using refreshed live disk state', () => {
    const added: RebuiltPartitionStatus[] = [
      {
        partitionNumber: 1,
        startingOffset: ONE_MIB,
        partitionLength: 64 * ONE_MIB,
        fsHint: 'ntfs',
        assignedDriveLetter: null,
        needsDriveLetter: true,
      },
      {
        partitionNumber: 2,
        startingOffset: 100 * ONE_MIB,
        partitionLength: 64 * ONE_MIB,
        fsHint: 'exfat',
        assignedDriveLetter: null,
        needsDriveLetter: true,
      },
    ];
    const refreshedDisk = makeDisk({
      driveLetters: ['F:'],
      partitionLayout: {
        status: 'available',
        tableStyle: 'GPT',
        logicalSectorSize: 512,
        physicalSectorSize: 4096,
        alignmentUnitBytes: 4096,
        statusNote: null,
        partitions: [
          makeLivePart({ partitionNumber: 1, startingOffset: ONE_MIB, sizeBytes: 64 * ONE_MIB, driveLetter: 'F:' }),
          makeLivePart({ partitionNumber: 2, startingOffset: 100 * ONE_MIB, sizeBytes: 64 * ONE_MIB, driveLetter: null }),
        ],
        volumes: [],
      },
    });

    const reconciled = reconcileRebuiltPartitionsAfterRefresh(added, refreshedDisk);
    expect(reconciled[0].effectiveDriveLetter).toBe('F:');
    expect(reconciled[0].stillNeedsDriveLetter).toBe(false);
    expect(reconciled[1].effectiveDriveLetter).toBeNull();
    expect(reconciled[1].stillNeedsDriveLetter).toBe(true);
    expect(reconciled[1].livePartition?.partitionNumber).toBe(2);
  });
});
