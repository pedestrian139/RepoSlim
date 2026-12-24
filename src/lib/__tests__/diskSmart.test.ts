import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { DiskSmartView } from '../../components/DiskSmartView';
import {
  findDiskForDrive,
  formatPowerOnHours,
  formatTbwBytes,
  getAlignmentStatusMeta,
  getDirtyBitStatusMeta,
  getMigrationTargetHealthWarning,
  maskSerialNumber,
  normalizeDriveLetterKey,
  shouldShowElevationBanner,
  summarizeDiskPartitionSignals,
  summarizeDiskSmartReport,
  type DiskPartitionLayout,
  type DiskSmartEntry,
  type DiskSmartReport,
} from '../diskSmart';

function makeDisk(
  overrides: Partial<DiskSmartEntry> & Pick<DiskSmartEntry, 'id' | 'status'>,
): DiskSmartEntry {
  return {
    id: overrides.id,
    devicePath: overrides.devicePath ?? `\\\\.\\PhysicalDrive${overrides.physicalIndex ?? 0}`,
    physicalIndex: overrides.physicalIndex ?? 0,
    model: overrides.model ?? 'Mock SSD',
    serialNumber: overrides.serialNumber ?? 'S4EN1234567890',
    firmwareVersion: overrides.firmwareVersion ?? '1B2QEXM7',
    busType: overrides.busType ?? 'NVMe',
    protocol: overrides.protocol ?? 'Nvme',
    capacityBytes: overrides.capacityBytes ?? 1_000_000_000_000,
    driveLetters: overrides.driveLetters ?? ['C:'],
    status: overrides.status,
    healthPercent: overrides.healthPercent ?? 96,
    temperatureCelsius: overrides.temperatureCelsius ?? 38,
    powerOnHours: overrides.powerOnHours ?? 1200,
    powerCycles: overrides.powerCycles ?? 300,
    totalBytesRead: overrides.totalBytesRead ?? 5_000_000_000_000,
    totalBytesWritten: overrides.totalBytesWritten ?? 3_000_000_000_000,
    mediaErrors: overrides.mediaErrors ?? 0,
    unsafeShutdowns: overrides.unsafeShutdowns ?? 5,
    badSectors: overrides.badSectors ?? null,
    warnings: overrides.warnings ?? [],
    statusNote: overrides.statusNote ?? null,
    nvmeData: overrides.nvmeData ?? null,
    ataData: overrides.ataData ?? null,
    partitionLayout: overrides.partitionLayout ?? null,
  };
}

function makeReport(
  disks: DiskSmartEntry[],
  overrides: Partial<DiskSmartReport> = {},
): DiskSmartReport {
  return {
    supported: overrides.supported ?? true,
    disks,
    requiresElevationHint: overrides.requiresElevationHint ?? false,
    scannedAtMs: overrides.scannedAtMs ?? 1_700_000_000_000,
  };
}

describe('diskSmart helpers', () => {
  it('summarizes null and mixed health statuses accurately', () => {
    expect(summarizeDiskSmartReport(null)).toEqual({
      total: 0,
      healthyCount: 0,
      warningCount: 0,
      criticalCount: 0,
      requiresElevationCount: 0,
      unsupportedCount: 0,
      shouldShowElevationHint: false,
    });

    const report = makeReport([
      makeDisk({ id: 'd0', physicalIndex: 0, status: 'Healthy' }),
      makeDisk({ id: 'd1', physicalIndex: 1, status: 'Warning', warnings: ['温度偏高'] }),
      makeDisk({ id: 'd2', physicalIndex: 2, status: 'Critical', warnings: ['媒体错误'] }),
      makeDisk({ id: 'd3', physicalIndex: 3, status: 'RequiresElevation' }),
      makeDisk({ id: 'd4', physicalIndex: 4, status: 'Unsupported' }),
    ]);

    expect(summarizeDiskSmartReport(report)).toEqual({
      total: 5,
      healthyCount: 1,
      warningCount: 1,
      criticalCount: 1,
      requiresElevationCount: 1,
      unsupportedCount: 1,
      shouldShowElevationHint: true,
    });
    expect(shouldShowElevationBanner(report)).toBe(true);
    expect(shouldShowElevationBanner(makeReport([makeDisk({ id: 'ok', status: 'Healthy' })]))).toBe(
      false,
    );
  });

  it('maps drive letters and paths and only warns on Warning or Critical disks', () => {
    expect(normalizeDriveLetterKey('d')).toBe('D:');
    expect(normalizeDriveLetterKey('d:\\Apps')).toBe('D:');
    expect(normalizeDriveLetterKey('\\\\?\\e:\\Games')).toBe('E:');
    expect(normalizeDriveLetterKey('')).toBeNull();
    expect(normalizeDriveLetterKey('/Users/dev')).toBeNull();

    const report = makeReport([
      makeDisk({
        id: 'ok',
        physicalIndex: 0,
        model: 'Samsung 980 Pro',
        driveLetters: ['C:'],
        status: 'Healthy',
      }),
      makeDisk({
        id: 'warn',
        physicalIndex: 1,
        model: 'WD Blue SN570',
        driveLetters: ['D:', 'F:'],
        status: 'Warning',
        warnings: ['当前温度 ≥ 70°C（当前 72°C）'],
      }),
      makeDisk({
        id: 'crit',
        physicalIndex: 2,
        model: 'Old SATA SSD',
        driveLetters: ['E:'],
        status: 'Critical',
        warnings: ['存在 2 个待映射坏扇区'],
      }),
      makeDisk({
        id: 'unsup',
        physicalIndex: 3,
        model: 'USB Drive',
        driveLetters: ['G:'],
        status: 'Unsupported',
      }),
      makeDisk({
        id: 'elev',
        physicalIndex: 4,
        model: 'Locked Drive',
        driveLetters: ['H:'],
        status: 'RequiresElevation',
      }),
    ]);

    expect(findDiskForDrive(report, 'd:\\Apps')?.id).toBe('warn');
    expect(findDiskForDrive(report, '\\\\?\\E:\\Games')?.id).toBe('crit');
    expect(findDiskForDrive(report, 'Z:')).toBeNull();

    expect(getMigrationTargetHealthWarning(report, 'C:\\Moved')).toBeNull();
    expect(getMigrationTargetHealthWarning(report, 'G:\\Moved')).toBeNull();
    expect(getMigrationTargetHealthWarning(report, 'H:\\Moved')).toBeNull();
    expect(getMigrationTargetHealthWarning(report, 'Z:\\Moved')).toBeNull();

    const warn = getMigrationTargetHealthWarning(report, 'd:\\Apps');
    expect(warn?.status).toBe('Warning');
    expect(warn?.driveLetter).toBe('D:');
    expect(warn?.message).toContain('WD Blue SN570');
    expect(warn?.message).toContain('72°C');

    const crit = getMigrationTargetHealthWarning(report, '\\\\?\\e:\\Games');
    expect(crit?.status).toBe('Critical');
    expect(crit?.driveLetter).toBe('E:');
    expect(crit?.message).toContain('待映射坏扇区');
  });

  it('masks serial numbers and formats hours and TBW safely', () => {
    expect(maskSerialNumber('')).toBe('—');
    expect(maskSerialNumber('1234')).toBe('••••');
    expect(maskSerialNumber('AB1234YZ')).toBe('AB••••YZ');
    expect(maskSerialNumber('S4ENNX0T123456')).toBe('S4EN••••3456');

    expect(formatPowerOnHours(null)).toBe('—');
    expect(formatPowerOnHours(10)).toBe('10 小时');
    expect(formatPowerOnHours(48)).toContain('约 2 天');

    expect(formatTbwBytes(null)).toBe('—');
    expect(formatTbwBytes(1024 * 1024 * 1024)).toBe('1.00 GB');
  });
});

describe('DiskSmartView rendering', () => {
  it('renders elevation degradation banner when requiresElevationHint is true', () => {
    const html = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: makeReport(
          [
            makeDisk({
              id: 'locked',
              model: 'Protected NVMe',
              driveLetters: ['C:', 'D:'],
              status: 'RequiresElevation',
              healthPercent: null,
              temperatureCelsius: null,
              powerOnHours: null,
              powerCycles: null,
              totalBytesWritten: null,
              mediaErrors: null,
              unsafeShutdowns: null,
              statusNote: '需以管理员身份运行 RepoSlim 读取该硬盘底层 S.M.A.R.T. 数据',
            }),
          ],
          { requiresElevationHint: true },
        ),
      }),
    );

    expect(html).toContain('当前为非管理员运行');
    expect(html).toContain('以管理员身份运行');
    expect(html).toContain('Protected NVMe');
    expect(html).toContain('C:');
    expect(html).toContain('D:');
  });

  it('hides elevation banner when all disks are readable and masks raw serial by default', () => {
    const html = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: makeReport([
          makeDisk({
            id: 'ok',
            model: 'Healthy NVMe 990',
            serialNumber: 'SECRET99887766',
            status: 'Healthy',
          }),
        ]),
      }),
    );

    expect(html).not.toContain('当前为非管理员运行');
    expect(html).toContain('Healthy NVMe 990');
    expect(html).not.toContain('SECRET99887766');
  });

  it('treats high unsafeShutdowns on a healthy NVMe disk as neutral info without danger highlight', () => {
    const disk = makeDisk({
      id: 'nvme-fast-startup',
      model: 'WD_BLACK SN850X',
      driveLetters: ['D:'],
      status: 'Healthy',
      mediaErrors: 0,
      unsafeShutdowns: 180,
      warnings: [],
    });
    const report = makeReport([disk]);
    expect(getMigrationTargetHealthWarning(report, 'D:\\Apps')).toBeNull();

    const html = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: report,
      }),
    );
    expect(html).toContain('异常断电 180');
    expect(html).not.toContain('font-medium tabular-nums text-danger');
  });

  it('renders unsupported notice on non-Windows platforms', () => {
    const html = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'macos',
        onNotify: () => {},
        initialReport: makeReport([], { supported: false }),
      }),
    );

    expect(html).toContain('当前平台暂不支持原生 S.M.A.R.T. 体检');
  });

  it('summarizes partition signals and only shows misaligned/dirty badges when confirmed', () => {
    const cleanLayout: DiskPartitionLayout = {
      status: 'available',
      tableStyle: 'GPT',
      logicalSectorSize: 512,
      physicalSectorSize: 4096,
      alignmentUnitBytes: 4096,
      statusNote: null,
      partitions: [
        {
          partitionNumber: 1,
          startingOffset: 1_048_576,
          sizeBytes: 100 * 1024 * 1024 * 1024,
          typeLabel: '基本数据分区',
          driveLetter: 'C:',
          volumeLabel: 'OS',
          filesystem: 'NTFS',
          alignmentStatus: 'aligned',
          alignmentUnitBytes: 4096,
          dirtyBit: 'clean',
          dirtyNote: null,
          chkdskCommand: null,
        },
      ],
      volumes: [],
    };
    const elevLayout: DiskPartitionLayout = {
      status: 'requires_elevation',
      tableStyle: 'Unknown',
      logicalSectorSize: null,
      physicalSectorSize: null,
      alignmentUnitBytes: 4096,
      statusNote: '需管理员权限查看分区布局',
      partitions: [],
      volumes: [
        {
          driveLetter: 'C:',
          volumeLabel: 'OS',
          filesystem: 'NTFS',
          dirtyBit: 'unknown',
          dirtyNote: '需管理员权限读取文件系统脏位',
          chkdskCommand: null,
        },
      ],
    };
    const flaggedLayout: DiskPartitionLayout = {
      status: 'available',
      tableStyle: 'MBR',
      logicalSectorSize: 512,
      physicalSectorSize: 4096,
      alignmentUnitBytes: 4096,
      statusNote: null,
      partitions: [
        {
          partitionNumber: 1,
          startingOffset: 32_256,
          sizeBytes: 50 * 1024 * 1024 * 1024,
          typeLabel: '基本数据 (NTFS/exFAT)',
          driveLetter: 'D:',
          volumeLabel: 'Data',
          filesystem: 'NTFS',
          alignmentStatus: 'misaligned',
          alignmentUnitBytes: 4096,
          dirtyBit: 'dirty',
          dirtyNote: '文件系统脏位已置位',
          chkdskCommand: 'chkdsk D:',
        },
      ],
      volumes: [],
    };

    expect(getAlignmentStatusMeta('aligned').label).toBe('已对齐');
    expect(getAlignmentStatusMeta('misaligned').label).toBe('未对齐');
    expect(getAlignmentStatusMeta('unknown').label).toBe('未知');
    expect(getDirtyBitStatusMeta('clean').label).toBe('正常');
    expect(getDirtyBitStatusMeta('dirty').label).toBe('Dirty 待排查');
    expect(getDirtyBitStatusMeta('unknown').label).toBe('未知');

    expect(summarizeDiskPartitionSignals(cleanLayout).hasMisaligned).toBe(false);
    expect(summarizeDiskPartitionSignals(cleanLayout).hasDirtyVolume).toBe(false);
    expect(summarizeDiskPartitionSignals(elevLayout).requiresElevation).toBe(true);
    expect(summarizeDiskPartitionSignals(elevLayout).hasMisaligned).toBe(false);
    expect(summarizeDiskPartitionSignals(elevLayout).hasDirtyVolume).toBe(false);

    const flaggedSignals = summarizeDiskPartitionSignals(flaggedLayout);
    expect(flaggedSignals.hasMisaligned).toBe(true);
    expect(flaggedSignals.hasDirtyVolume).toBe(true);
    expect(flaggedSignals.dirtyDriveLetters).toEqual(['D:']);
    expect(flaggedSignals.dirtyCommands).toEqual([{ driveLetter: 'D:', command: 'chkdsk D:' }]);

    const elevHtml = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: makeReport([
          makeDisk({ id: 'd-elev', status: 'Healthy', partitionLayout: elevLayout }),
        ]),
      }),
    );
    expect(elevHtml).toContain('需管理员权限查看分区布局');
    expect(elevHtml).not.toContain('存在未 4K 对齐分区');
    expect(elevHtml).not.toContain('卷脏位待排查');

    const flaggedHtml = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: makeReport([
          makeDisk({ id: 'd-flag', status: 'Healthy', partitionLayout: flaggedLayout }),
        ]),
      }),
    );
    expect(flaggedHtml).toContain('存在未 4K 对齐分区');
    expect(flaggedHtml).toContain('卷脏位待排查 (D:)');
    // Default collapsed: full partition table not rendered initially
    expect(flaggedHtml).not.toContain('chkdsk D:');
  });
});
