import { describe, expect, it } from 'vitest';
import {
  alignBytesDownToBoundary,
  buildDiskOpPlanDraft,
  classifyDiskOpReceiptOutcome,
  computePartitionRightGapBytes,
  detectSandwichedWinRe,
  formatProgressWorkCounter,
  isDiskOpsGateBusyError,
  isDiskOpsUnsupportedPlatformError,
  reduceDiskOpsProgress,
  validateLocalArtifactPath,
  verifySecondaryConfirmation,
} from '../diskOps';
import type { DiskPartitionEntry, DiskSmartEntry } from '../diskSmart';
import type { DiskFingerprint, DiskOpsProgressEvent } from '../../types/diskOps';

const MIB = 1024 * 1024;

function makePart(
  partitionNumber: number,
  startingOffset: number,
  sizeBytes: number,
  typeLabel = 'Basic Data',
  driveLetter: string | null = null,
  mbrType: number | null = 0x07,
): DiskPartitionEntry {
  return {
    partitionNumber,
    startingOffset,
    sizeBytes,
    typeLabel,
    driveLetter,
    volumeLabel: null,
    filesystem: 'NTFS',
    alignmentStatus: 'aligned',
    alignmentUnitBytes: 4096,
    dirtyBit: 'clean',
    dirtyNote: null,
    chkdskCommand: null,
    mbrType,
  };
}

const SAMPLE_FP: DiskFingerprint = {
  serialNumber: 'VHD-001',
  diskLengthBytes: 200 * MIB,
  partitionStyle: 'MBR',
  diskId: '0xAABBCCDD',
  rawLayoutSha256: 'a'.repeat(64),
};

function makeDisk(partitions: DiskPartitionEntry[]): DiskSmartEntry {
  return {
    id: 'disk-2',
    devicePath: '\\\\.\\PhysicalDrive2',
    physicalIndex: 2,
    model: 'Virtual Test Disk',
    serialNumber: 'VHD-001',
    firmwareVersion: null,
    busType: 'Virtual',
    protocol: 'Virtual',
    capacityBytes: 200 * MIB,
    driveLetters: ['F:', 'G:'],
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
    partitionLayout: {
      status: 'available',
      tableStyle: 'MBR',
      logicalSectorSize: 512,
      physicalSectorSize: 4096,
      alignmentUnitBytes: 4096,
      statusNote: null,
      partitions,
      volumes: [],
      hardwareFingerprint: SAMPLE_FP,
    },
  };
}

describe('diskOps pure helpers', () => {
  it('validates artifact paths strictly', () => {
    expect(validateLocalArtifactPath('E:\\bak\\d1.rslim-diskbak', '.rslim-diskbak').valid).toBe(true);
    expect(validateLocalArtifactPath('E:\\bak\\d1.rslim-shiftjournal', '.rslim-shiftjournal').valid).toBe(true);

    for (const bad of [
      '',
      'relative.rslim-diskbak',
      '\\\\server\\share\\d1.rslim-diskbak',
      '\\\\.\\PhysicalDrive0',
      'E:\\safe\\..\\evil.rslim-diskbak',
      'C:\\Windows\\System32\\d1.rslim-diskbak',
      'E:\\repo\\.git\\d1.rslim-diskbak',
      'E:\\bak\\wrong.txt',
      'E:\\bak\\bad\u0000.rslim-diskbak',
    ]) {
      expect(validateLocalArtifactPath(bad, '.rslim-diskbak').valid, bad).toBe(false);
    }
  });

  it('detects sandwiched WinRE and computes right gap bytes', () => {
    const p1 = makePart(1, 1 * MIB, 40 * MIB, 'Basic Data', 'F:');
    const winre = makePart(2, 42 * MIB, 10 * MIB, 'Windows Recovery Environment', null, 0x27);
    const p3 = makePart(3, 60 * MIB, 80 * MIB, 'Basic Data', 'G:');
    const disk = makeDisk([p1, winre, p3]);

    expect(detectSandwichedWinRe([p1, winre, p3], p1, p3)?.partitionNumber).toBe(2);
    expect(computePartitionRightGapBytes(disk, p1)).toBe(1 * MIB);
    expect(computePartitionRightGapBytes(disk, winre)).toBe(8 * MIB);
    expect(computePartitionRightGapBytes(disk, p3)).toBe(60 * MIB);
  });

  it('builds drafts for all 4 wizard modes and enforces WinRE journal path', () => {
    const p1 = makePart(1, 1 * MIB, 40 * MIB, 'Basic Data', 'F:');
    const winre = makePart(2, 42 * MIB, 10 * MIB, 'WinRE', null, 0x27);
    const p3 = makePart(3, 60 * MIB, 80 * MIB, 'Basic Data', 'G:');
    const disk = makeDisk([p1, winre, p3]);

    const shrink = buildDiskOpPlanDraft({
      mode: 'shrink_right',
      disk,
      fingerprint: SAMPLE_FP,
      targetPart: p3,
      deltaBytes: 10 * MIB,
      backupPath: 'E:\\bak\\d2.rslim-diskbak',
      requireVirtualDiskOnly: true,
    });
    expect(shrink.error).toBeNull();
    expect(shrink.draft?.rollbackScope).toBe('online_partition_resize');

    const grow = buildDiskOpPlanDraft({
      mode: 'grow_right',
      disk,
      fingerprint: SAMPLE_FP,
      targetPart: p3,
      deltaBytes: 10 * MIB,
      backupPath: 'E:\\bak\\d2.rslim-diskbak',
      requireVirtualDiskOnly: true,
    });
    expect(grow.error).toBeNull();

    const reclaimMissingWinreJournal = buildDiskOpPlanDraft({
      mode: 'reclaim_c_from_d',
      disk,
      fingerprint: SAMPLE_FP,
      leftPart: p1,
      rightPart: p3,
      sandwichedWinRe: winre,
      deltaBytes: 16 * MIB,
      backupPath: 'E:\\bak\\d2.rslim-diskbak',
      journalPath: 'E:\\bak\\d2.rslim-shiftjournal',
      winreJournalPath: '',
      requireVirtualDiskOnly: true,
    });
    expect(reclaimMissingWinreJournal.draft).toBeNull();
    expect(reclaimMissingWinreJournal.error).toContain('WinRE');

    const reclaimOk = buildDiskOpPlanDraft({
      mode: 'reclaim_c_from_d',
      disk,
      fingerprint: SAMPLE_FP,
      leftPart: p1,
      rightPart: p3,
      sandwichedWinRe: winre,
      deltaBytes: 16 * MIB,
      backupPath: 'E:\\bak\\d2.rslim-diskbak',
      journalPath: 'E:\\bak\\d2.rslim-shiftjournal',
      winreJournalPath: 'E:\\bak\\d2-winre.rslim-shiftjournal',
      requireVirtualDiskOnly: true,
    });
    expect(reclaimOk.error).toBeNull();
    expect(reclaimOk.draft?.rollbackScope).toBe('non_system_partition_shift');

    const convert = buildDiskOpPlanDraft({
      mode: 'convert_style',
      disk,
      fingerprint: SAMPLE_FP,
      deltaBytes: 0,
      backupPath: 'E:\\bak\\d2.rslim-diskbak',
      requireVirtualDiskOnly: false,
    });
    expect(convert.error).toBeNull();
    expect(convert.draft?.rollbackScope).toBe('whole_disk_table_change');
    expect(convert.draft?.operation).toEqual({
      convert_mbr_to_gpt: { backupPath: 'E:\\bak\\d2.rslim-diskbak' },
    });
  });

  it('requires exact secondary confirmation and filters progress by requestId & heartbeatSeq', () => {
    expect(
      verifySecondaryConfirmation({
        typedDiskNumber: '1',
        expectedDiskNumber: 2,
        checkedFingerprint: true,
        checkedBackupPath: true,
        backupPathValid: true,
      }).ready,
    ).toBe(false);

    expect(
      verifySecondaryConfirmation({
        typedDiskNumber: '2',
        expectedDiskNumber: 2,
        checkedFingerprint: true,
        checkedBackupPath: true,
        backupPathValid: true,
      }).ready,
    ).toBe(true);

    const e1: DiskOpsProgressEvent = {
      requestId: 'req-a',
      opId: 'op-1',
      stage: 'shifting',
      percent: 25,
      processedBytes: 100,
      totalBytes: 400,
      movedClusters: 1,
      message: 'step 1',
      heartbeatSeq: 5,
      isHeartbeatOnly: false,
      emittedAtMs: 1,
    };
    const otherReq: DiskOpsProgressEvent = { ...e1, requestId: 'req-b', heartbeatSeq: 99 };
    const stale: DiskOpsProgressEvent = { ...e1, heartbeatSeq: 3, percent: 10 };
    const nextHeartbeat: DiskOpsProgressEvent = { ...e1, heartbeatSeq: 6, isHeartbeatOnly: true };

    expect(reduceDiskOpsProgress(null, otherReq, 'req-a')).toBeNull();
    expect(reduceDiskOpsProgress(e1, stale, 'req-a')).toBe(e1);
    expect(reduceDiskOpsProgress(e1, nextHeartbeat, 'req-a')).toBe(nextHeartbeat);

    expect(isDiskOpsGateBusyError('DISK_TASK_GATE_BUSY: busy')).toBe(true);
    expect(isDiskOpsUnsupportedPlatformError('UNSUPPORTED_PLATFORM: macos')).toBe(true);
  });

  it('builds shrink_right drafts on a 4 GiB GPT last partition at LastUsableLba', () => {
    const DISK_4GIB = 4_294_967_296;
    const LAST_USABLE_END = DISK_4GIB - 16_896;
    const msr = makePart(1, 17_408, 16_759_808, 'MSR', null, null);
    const ePart = makePart(2, 16 * MIB, 1536 * MIB, 'Basic Data', 'E:', null);
    const fStart = ePart.startingOffset + ePart.sizeBytes;
    const fLen = LAST_USABLE_END - fStart;
    const fPart = makePart(3, fStart, fLen, 'Basic Data', 'F:', null);

    const fp: DiskFingerprint = {
      serialNumber: 'VHDX-4G-01',
      diskLengthBytes: DISK_4GIB,
      partitionStyle: 'GPT',
      diskId: 'aabbccdd-1122-3344-5566-778899aabbcc',
      rawLayoutSha256: 'c'.repeat(64),
    };
    const disk = makeDisk([msr, ePart, fPart]);
    // Simulate stale/truncated summary capacity while authoritative fingerprint holds exact 4 GiB.
    disk.capacityBytes = 4_273_492_480;
    disk.partitionLayout = {
      ...disk.partitionLayout!,
      tableStyle: 'GPT',
      hardwareFingerprint: fp,
    };

    for (const delta of [1024 * MIB, 512 * MIB, MIB]) {
      const res = buildDiskOpPlanDraft({
        mode: 'shrink_right',
        disk,
        fingerprint: fp,
        targetPart: fPart,
        deltaBytes: delta,
        backupPath: 'D:\\bak\\vhdx3.rslim-diskbak',
        requireVirtualDiskOnly: true,
      });
      expect(res.error).toBeNull();
      expect(res.draft?.expectedFingerprint.diskLengthBytes).toBe(DISK_4GIB);
    }

    // Right gap calculation must deduct the 33-sector (16,896B) backup GPT reserve, leaving 0 gap at LastUsableLba.
    expect(computePartitionRightGapBytes(disk, fPart)).toBe(0);

    // Growing past LastUsableLba into backup GPT reserve must be rejected cleanly.
    const overGrow = buildDiskOpPlanDraft({
      mode: 'grow_right',
      disk,
      fingerprint: fp,
      targetPart: fPart,
      deltaBytes: MIB,
      backupPath: 'D:\\bak\\vhdx3.rslim-diskbak',
      requireVirtualDiskOnly: true,
    });
    expect(overGrow.draft).toBeNull();
    expect(overGrow.error).toContain('GPT');
  });

  it('aligns grow delta to sector boundary and deducts 33-sector backup GPT reserve', () => {
    const DISK_256MIB = 256 * MIB;
    const BACKUP_GPT = 33 * 512; // 16,896 bytes
    const USABLE_END = DISK_256MIB - BACKUP_GPT;
    const pStart = MIB;
    const pLen = 128 * MIB;
    const p1 = makePart(1, pStart, pLen, 'Basic Data', 'F:', null);
    const fp: DiskFingerprint = {
      serialNumber: 'VHDX-GPT-ALIGN',
      diskLengthBytes: DISK_256MIB,
      partitionStyle: 'GPT',
      diskId: 'aabbccdd-1122-3344-5566-778899aabbcc',
      rawLayoutSha256: 'd'.repeat(64),
    };
    const disk = makeDisk([p1]);
    disk.capacityBytes = DISK_256MIB;
    disk.partitionLayout = {
      ...disk.partitionLayout!,
      tableStyle: 'GPT',
      logicalSectorSize: 512,
      usableEndBytes: USABLE_END,
      hardwareFingerprint: fp,
    };

    expect(computePartitionRightGapBytes(disk, p1)).toBe(USABLE_END - (pStart + pLen));
    expect(alignBytesDownToBoundary(MIB + 333, 512)).toBe(MIB);

    const grow = buildDiskOpPlanDraft({
      mode: 'grow_right',
      disk,
      fingerprint: fp,
      targetPart: p1,
      deltaBytes: MIB + 333,
      backupPath: 'E:\\bak\\g.rslim-diskbak',
      requireVirtualDiskOnly: true,
    });
    expect(grow.error).toBeNull();
    expect(grow.draft?.operation).toEqual({
      online_grow_partition: {
        partitionNumber: 1,
        expectedStartingOffset: pStart,
        expectedPartitionLength: pLen,
        targetPartitionLength: pLen + MIB,
      },
    });
  });

  it('distinguishes shift chunks from shrink clusters and layers receipt failure messages', () => {
    const baseEvt: DiskOpsProgressEvent = {
      requestId: 'req-1',
      opId: 'op-1',
      stage: 'copying_data',
      percent: 40,
      processedBytes: 1024,
      totalBytes: 2048,
      movedClusters: 4,
      movedChunks: 4,
      message: 'moving',
      heartbeatSeq: 2,
      isHeartbeatOnly: false,
      emittedAtMs: 1,
    };
    expect(formatProgressWorkCounter(baseEvt)).toContain('已搬移数据块');
    expect(
      formatProgressWorkCounter({ ...baseEvt, stage: 'evacuating_tail', movedChunks: undefined }),
    ).toContain('已迁移 NTFS 簇');

    const zeroWrite = classifyDiskOpReceiptOutcome({
      planVersion: 1,
      opId: 'op-1',
      planSha256: 'a'.repeat(64),
      ok: false,
      stage: 'bitlocker',
      errorCode: 'BITLOCKER_ACTIVE_BLOCKED',
      message: 'blocked',
      bitlockerStatus: 'encrypted_or_unlocked',
    });
    expect(zeroWrite.kind).toBe('blocked_zero_write');
    expect(zeroWrite.title).toContain('未发生任何写入');

    const midWrite = classifyDiskOpReceiptOutcome({
      planVersion: 1,
      opId: 'op-1',
      planSha256: 'a'.repeat(64),
      ok: false,
      stage: 'copying_data',
      errorCode: 'DISK_WRITE_FAILED',
      message: 'write failed',
      bitlockerStatus: 'not_encrypted',
    });
    expect(midWrite.kind).toBe('failed_after_write');
    expect(midWrite.title).toContain('请勿盲目重复写盘');

    const winreWarn = classifyDiskOpReceiptOutcome({
      planVersion: 1,
      opId: 'op-1',
      planSha256: 'a'.repeat(64),
      ok: true,
      stage: 'completed',
      errorCode: null,
      message: 'done with winre warn',
      bitlockerStatus: 'not_encrypted',
      shiftResult: {
        partitionNumber: 3,
        oldStartingOffset: 1024,
        newStartingOffset: 2048,
        partitionLength: 4096,
        shiftDistanceBytes: 1024,
        chunkSizeBytes: 1024,
        chunksMoved: 4,
        totalChunks: 4,
        bytesMoved: 4096,
        primaryVbrPatched: true,
        backupVbrPatched: true,
        mountPointRestored: true,
        restoredDriveLetter: 'D:\\',
        winreStatus: 'disabled_shifted_reenable_failed',
        journalPath: 'E:\\j.rslim-shiftjournal',
        finalPhase: 'completed',
      },
    });
    expect(winreWarn.kind).toBe('success_with_warning');
  });
});
