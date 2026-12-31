import { describe, expect, it } from 'vitest';
import {
  buildCreatePartitionDraft,
  buildSetPartitionHiddenDraft,
  canDeletePartition,
  canFormatPartition,
  canTogglePartitionHidden,
  computeUnallocatedGaps,
  expectedDeleteConfirmToken,
  expectedFormatConfirmToken,
  formatSnapshotSourceOpMeta,
  isGptPartitionHidden,
  isGptPlatformRequired,
  isProtectedPartition,
  listAvailableDriveLetters,
  ONE_MIB,
  parseGptAttributesBigInt,
  validateAssignableDriveLetter,
  validateNewPartitionGeometry,
  validateVolumeLabel,
} from '../diskCrud';
import type { DiskPartitionEntry, DiskSmartEntry } from '../diskSmart';
import type { DiskFingerprint } from '../../types/diskOps';

const SAMPLE_GPT_FP: DiskFingerprint = {
  serialNumber: 'VHDX-CRUD-1',
  diskLengthBytes: 512 * ONE_MIB,
  partitionStyle: 'GPT',
  diskId: '11111111-2222-4333-8444-555555555555',
  rawLayoutSha256: 'a'.repeat(64),
};

function makePart(overrides: Partial<DiskPartitionEntry> = {}): DiskPartitionEntry {
  return {
    partitionNumber: 1,
    startingOffset: ONE_MIB,
    sizeBytes: 64 * ONE_MIB,
    typeLabel: 'Basic Data',
    driveLetter: 'E:',
    volumeLabel: 'DATA',
    filesystem: 'NTFS',
    alignmentStatus: 'aligned',
    alignmentUnitBytes: 4096,
    dirtyBit: 'clean',
    dirtyNote: null,
    chkdskCommand: null,
    bitlockerStatus: 'not_encrypted',
    gptAttributes: '0x0000000000000000',
    ...overrides,
  };
}

function makeDisk(partitions: DiskPartitionEntry[], style: 'GPT' | 'MBR' = 'GPT'): DiskSmartEntry {
  const fp: DiskFingerprint = {
    ...SAMPLE_GPT_FP,
    partitionStyle: style,
    diskId: style === 'MBR' ? '0x12345678' : SAMPLE_GPT_FP.diskId,
  };
  return {
    id: 'disk-2',
    devicePath: '\\\\.\\PhysicalDrive2',
    physicalIndex: 2,
    model: 'Test VHDX',
    serialNumber: 'VHDX-CRUD-1',
    firmwareVersion: null,
    busType: 'Virtual',
    protocol: 'Virtual',
    capacityBytes: 512 * ONE_MIB,
    driveLetters: partitions.map((p) => p.driveLetter).filter((x): x is string => Boolean(x)),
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
      tableStyle: style,
      logicalSectorSize: 512,
      physicalSectorSize: 4096,
      alignmentUnitBytes: 4096,
      statusNote: null,
      partitions,
      volumes: [],
      hardwareFingerprint: fp,
      usableStartBytes: style === 'GPT' ? 34 * 512 : ONE_MIB,
      usableEndBytes: style === 'GPT' ? 512 * ONE_MIB - 33 * 512 : 512 * ONE_MIB,
    },
  };
}

describe('diskCrud pure helpers', () => {
  it('validates volume labels across NTFS, exFAT, and FAT32', () => {
    expect(validateVolumeLabel('ntfs', '')).toEqual({ ok: true, canonical: '' });
    expect(validateVolumeLabel('ntfs', '数据盘_01')).toEqual({ ok: true, canonical: '数据盘_01' });
    // Emoji counts as 2 UTF-16 code units: 16 emojis == 32 units (OK), 17 == 34 (err).
    expect(validateVolumeLabel('ntfs', '😀'.repeat(16)).ok).toBe(true);
    expect(validateVolumeLabel('ntfs', '😀'.repeat(17)).ok).toBe(false);
    expect(validateVolumeLabel('ntfs', 'bad\u0007name').ok).toBe(false);

    expect(validateVolumeLabel('ex_fat', '备份盘01').ok).toBe(true);
    expect(validateVolumeLabel('ex_fat', 'bad:label').ok).toBe(false);
    expect(validateVolumeLabel('ex_fat', '😀'.repeat(6)).ok).toBe(false);

    expect(validateVolumeLabel('fat32', 'usb_data')).toEqual({ ok: true, canonical: 'USB_DATA' });
    expect(validateVolumeLabel('fat32', '中文').ok).toBe(false);
    expect(validateVolumeLabel('fat32', 'A.B').ok).toBe(false);
    expect(validateVolumeLabel('fat32', 'A'.repeat(12)).ok).toBe(false);
  });

  it('validates assignable drive letters and filters occupied ones', () => {
    expect(validateAssignableDriveLetter('A:', []).ok).toBe(false);
    expect(validateAssignableDriveLetter('b', []).ok).toBe(false);
    expect(validateAssignableDriveLetter('C:\\', []).ok).toBe(false);
    expect(validateAssignableDriveLetter('D:', ['d:\\']).ok).toBe(false);
    expect(validateAssignableDriveLetter('E:', [], ['e:']).ok).toBe(false);
    expect(validateAssignableDriveLetter('f', ['D:'])).toEqual({ ok: true, canonical: 'F:' });

    const free = listAvailableDriveLetters(['C:', 'D:', 'E:'], ['Z:']);
    expect(free).not.toContain('A:');
    expect(free).not.toContain('C:');
    expect(free).not.toContain('D:');
    expect(free).not.toContain('Z:');
    expect(free[0]).toBe('F:');
  });

  it('validates new partition geometry for 1 MiB alignment, FS limits, GPT bounds, and MBR slots', () => {
    const gptBase = {
      partitionStyle: 'GPT' as const,
      logicalSectorSize: 512,
      diskLengthBytes: 40 * 1024 * ONE_MIB,
      startingOffset: ONE_MIB,
      partitionLength: 32 * ONE_MIB,
      gptFirstUsableLba: 34,
      gptLastUsableLba: (40 * 1024 * ONE_MIB) / 512 - 34,
    };
    expect(validateNewPartitionGeometry({ ...gptBase, filesystem: 'ntfs' }).ok).toBe(true);
    expect(
      validateNewPartitionGeometry({ ...gptBase, startingOffset: ONE_MIB + 512 }).ok,
    ).toBe(false);
    expect(
      validateNewPartitionGeometry({ ...gptBase, partitionLength: 8 * ONE_MIB, filesystem: 'ntfs' })
        .ok,
    ).toBe(false);
    expect(
      validateNewPartitionGeometry({
        ...gptBase,
        partitionLength: 16 * ONE_MIB,
        filesystem: 'fat32',
      }).ok,
    ).toBe(false);
    expect(
      validateNewPartitionGeometry({
        ...gptBase,
        logicalSectorSize: 4096,
        partitionLength: 200 * ONE_MIB,
        filesystem: 'fat32',
        gptLastUsableLba: (40 * 1024 * ONE_MIB) / 4096 - 6,
      }).ok,
    ).toBe(false);
    expect(
      validateNewPartitionGeometry({
        ...gptBase,
        logicalSectorSize: 4096,
        partitionLength: 260 * ONE_MIB,
        filesystem: 'fat32',
        gptLastUsableLba: (40 * 1024 * ONE_MIB) / 4096 - 6,
      }).ok,
    ).toBe(true);
    expect(
      validateNewPartitionGeometry({
        ...gptBase,
        partitionLength: 33 * 1024 * ONE_MIB,
        filesystem: 'fat32',
      }).ok,
    ).toBe(false);

    expect(
      validateNewPartitionGeometry({
        partitionStyle: 'MBR',
        logicalSectorSize: 512,
        diskLengthBytes: 512 * ONE_MIB,
        startingOffset: ONE_MIB,
        partitionLength: 32 * ONE_MIB,
        existingMbrSlotCount: 4,
      }).ok,
    ).toBe(false);
    expect(
      validateNewPartitionGeometry({
        partitionStyle: 'MBR',
        logicalSectorSize: 4096,
        diskLengthBytes: 512 * ONE_MIB,
        startingOffset: ONE_MIB,
        partitionLength: 32 * ONE_MIB,
        existingMbrSlotCount: 0,
      }).ok,
    ).toBe(false);
  });

  it('checks 64-bit gptAttributes bit 63 and bit 0 safely via BigInt', () => {
    expect(isGptPartitionHidden('0x8000000000000000')).toBe(true);
    expect(isGptPlatformRequired('0x8000000000000000')).toBe(false);

    // Crucial: both bit 63 and bit 0 set simultaneously (would lose bit 0 in JS number!).
    expect(isGptPartitionHidden('0x8000000000000001')).toBe(true);
    expect(isGptPlatformRequired('0x8000000000000001')).toBe(true);
    expect(parseGptAttributesBigInt('0x8000000000000001')).toBe(0x8000000000000001n);

    expect(isGptPartitionHidden('0x4000000000000000')).toBe(false);
    expect(isGptPlatformRequired('0x0000000000000001')).toBe(true);
    expect(isGptPartitionHidden(0)).toBe(false);
    expect(isGptPartitionHidden(9223372036854775808)).toBe(true);
    expect(isGptPartitionHidden(null)).toBe(false);
  });

  it('computes 1 MiB aligned unallocated gaps using usableStartBytes and usableEndBytes', () => {
    const p1 = makePart({ partitionNumber: 1, startingOffset: 10 * ONE_MIB, sizeBytes: 100 * ONE_MIB });
    const p2 = makePart({ partitionNumber: 2, startingOffset: 200 * ONE_MIB, sizeBytes: 100 * ONE_MIB });
    const disk = makeDisk([p1, p2], 'GPT');
    const gaps = computeUnallocatedGaps(disk);
    expect(gaps).toHaveLength(3);
    expect(gaps[0].alignedStartBytes).toBe(ONE_MIB);
    expect(gaps[0].alignedEndBytes).toBe(10 * ONE_MIB);
    expect(gaps[1].alignedStartBytes).toBe(110 * ONE_MIB);
    expect(gaps[1].alignedEndBytes).toBe(200 * ONE_MIB);
    expect(gaps[2].alignedStartBytes).toBe(300 * ONE_MIB);
    expect(gaps[2].alignedEndBytes).toBe(511 * ONE_MIB);
  });

  it('guards protected partitions, builds drafts, and formats confirmation tokens & snapshot tags', () => {
    const winre = makePart({
      partitionNumber: 4,
      driveLetter: null,
      typeLabel: 'Basic Data',
      gptAttributes: '0x8000000000000001',
    });
    const data = makePart({ partitionNumber: 2, driveLetter: 'F:', sizeBytes: 64 * ONE_MIB });
    const disk = makeDisk([winre, data], 'GPT');

    expect(isProtectedPartition(winre)).toBe(true);
    expect(canFormatPartition(disk, winre).allowed).toBe(false);
    expect(canDeletePartition(disk, winre).allowed).toBe(false);
    expect(canTogglePartitionHidden(disk, winre).allowed).toBe(false);
    expect(canFormatPartition(disk, data).allowed).toBe(true);
    expect(expectedFormatConfirmToken(data)).toBe('FORMAT F:');
    expect(expectedDeleteConfirmToken(makePart({ partitionNumber: 3, driveLetter: null }))).toBe(
      'DELETE #3',
    );

    const createRes = buildCreatePartitionDraft({
      disk,
      fingerprint: disk.partitionLayout!.hardwareFingerprint!,
      startingOffset: 300 * ONE_MIB,
      partitionLength: 64 * ONE_MIB,
      format: { filesystem: 'fat32', volumeLabel: 'my_fat' },
      driveLetter: 'G:',
      userSessionOccupiedLetters: ['C:', 'D:'],
      backupPath: 'E:\\bak\\c.rslim-diskbak',
    });
    expect(createRes.error).toBeNull();
    expect(createRes.draft?.operation).toEqual({
      create_partition: {
        startingOffset: 300 * ONE_MIB,
        partitionLength: 64 * ONE_MIB,
        format: { filesystem: 'fat32', volumeLabel: 'MY_FAT', allocationUnitSize: null },
        driveLetter: 'G:',
        userSessionOccupiedLetters: ['C:', 'D:'],
        backupPath: 'E:\\bak\\c.rslim-diskbak',
      },
    });

    const hideRes = buildSetPartitionHiddenDraft({
      disk,
      fingerprint: disk.partitionLayout!.hardwareFingerprint!,
      part: data,
      hidden: true,
      assignDriveLetterOnUnhide: null,
      userSessionOccupiedLetters: ['C:', 'D:'],
      backupPath: 'E:\\bak\\h.rslim-diskbak',
    });
    expect(hideRes.error).toBeNull();
    expect(hideRes.draft?.rollbackScope).toBe('single_partition_table_change');

    expect(formatSnapshotSourceOpMeta('delete_partition').label).toBe('DeletePartition');
    expect(formatSnapshotSourceOpMeta('create_partition').label).toBe('CreatePartition');
    expect(formatSnapshotSourceOpMeta('set_partition_hidden').label).toBe('SetPartitionHidden');
    expect(formatSnapshotSourceOpMeta('rebuild_partition_table').label).toBe(
      'RebuildPartitionTable',
    );
  });
});
