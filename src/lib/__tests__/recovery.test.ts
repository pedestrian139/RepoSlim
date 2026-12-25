import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { DataRecoveryView } from '../../components/DataRecoveryView';
import {
  RECOVERY_CATEGORIES,
  base64ToUint8Array,
  buildRecoveryQuery,
  buildVolumeHints,
  calcScanProgressPercent,
  canConfirmRecoveryExport,
  formatHexDump,
  formatRecoveryTimestamp,
  getDataEncodingMeta,
  getFileHealthMeta,
  summarizeExportPreflight,
  type ExportPreflightReport,
  type RecoveryPage,
  type RecoveryVolumeInfo,
  type RecoveryVolumeListResponse,
} from '../recovery';

const sampleNtfsSsd: RecoveryVolumeInfo = {
  driveLetter: 'C:',
  volumeRoot: 'C:\\',
  label: 'Windows',
  filesystem: 'NTFS',
  totalBytes: 512 * 1024 * 1024 * 1024,
  freeBytes: 120 * 1024 * 1024 * 1024,
  mediaKind: 'ssd_nvme',
  isRemovable: false,
  isSystemDrive: true,
  dirtyBit: 'dirty',
  dirtyNote: '检测到脏标记',
  supported: true,
  unsupportedReason: null,
  volumeGuid: '\\\\?\\Volume{AAAA}\\',
};

const sampleExfatUsb: RecoveryVolumeInfo = {
  driveLetter: 'E:',
  volumeRoot: 'E:\\',
  label: 'USB',
  filesystem: 'exFAT',
  totalBytes: 64 * 1024 * 1024 * 1024,
  freeBytes: 32 * 1024 * 1024 * 1024,
  mediaKind: 'unknown',
  isRemovable: true,
  isSystemDrive: false,
  dirtyBit: 'clean',
  dirtyNote: null,
  supported: true,
  unsupportedReason: null,
  volumeGuid: '\\\\?\\Volume{BBBB}\\',
};

const sampleFat32Usb: RecoveryVolumeInfo = {
  driveLetter: 'F:',
  volumeRoot: 'F:\\',
  label: 'OLD_USB',
  filesystem: 'FAT32',
  totalBytes: 16 * 1024 * 1024 * 1024,
  freeBytes: 8 * 1024 * 1024 * 1024,
  mediaKind: 'unknown',
  isRemovable: true,
  isSystemDrive: false,
  dirtyBit: 'clean',
  dirtyNote: null,
  supported: false,
  unsupportedReason: '当前支持 NTFS 与 exFAT 纯只读恢复引擎，FAT32 将在后续版本开放',
  volumeGuid: '\\\\?\\Volume{CCCC}\\',
};

describe('recovery pure helpers', () => {
  it('maps health badges and encoding notes accurately', () => {
    expect(getFileHealthMeta('good').label).toBe('完好');
    expect(getFileHealthMeta('partial').tone).toBe('warning');
    expect(getFileHealthMeta('overwritten').tone).toBe('danger');
    expect(getFileHealthMeta('suspected_trimmed').label).toBe('疑似 TRIM');
    expect(getFileHealthMeta('degraded').label).toBe('校验降级');

    expect(getDataEncodingMeta('plain').exportable).toBe(true);
    expect(getDataEncodingMeta('compressed_lznt1').exportable).toBe(true);
    expect(getDataEncodingMeta('compressed_lznt1').label).toContain('自动解压');
    expect(getDataEncodingMeta('encrypted_efs').exportable).toBe(false);
    expect(getDataEncodingMeta('wof_compressed').exportable).toBe(false);
  });

  it('builds honest SSD TRIM, dirty-bit, and unsupported FS volume hints', () => {
    const hints = buildVolumeHints(sampleNtfsSsd);
    expect(hints.some((h) => h.title.includes('SSD TRIM') && h.message.includes('700 B'))).toBe(true);
    expect(hints.some((h) => h.title.includes('脏卷'))).toBe(true);

    const exfatHints = buildVolumeHints(sampleExfatUsb);
    expect(exfatHints.some((h) => h.title.includes('暂未开放'))).toBe(false);

    const exfatSsdHints = buildVolumeHints({ ...sampleExfatUsb, mediaKind: 'ssd_nvme' });
    expect(exfatSsdHints.some((h) => h.title.includes('SSD TRIM') && h.message.includes('exFAT'))).toBe(
      true,
    );

    const fatHints = buildVolumeHints(sampleFat32Usb);
    expect(fatHints.some((h) => h.title.includes('暂未开放') && h.message.includes('FAT32'))).toBe(true);
  });

  it('distinguishes same-volume resident vs non-resident risk and enforces export gates', () => {
    const baseReport: ExportPreflightReport = {
      canProceed: true,
      targetDir: 'C:\\Recovered',
      targetFilesystem: 'NTFS',
      targetFreeBytes: 10 * 1024 * 1024 * 1024,
      selectedCount: 1,
      totalLogicalBytes: 512,
      requiredBytesWithReserve: 64 * 1024 * 1024 + 512,
      allResident: true,
      isSameVolume: true,
      requiresSameVolumeConfirm: true,
      sameVolumeWarning: null,
      fat32OversizedItems: [],
      blockingReasons: [],
      warnings: [],
    };

    const lowRisk = summarizeExportPreflight(baseReport);
    expect(lowRisk.sameVolumeLevel).toBe('low');
    expect(lowRisk.headline).toContain('驻留小文件');

    const highRisk = summarizeExportPreflight({ ...baseReport, allResident: false });
    expect(highRisk.sameVolumeLevel).toBe('high');
    expect(highRisk.headline).toContain('高风险');

    expect(
      canConfirmRecoveryExport({ preflight: baseReport, allowSameVolume: false, exporting: false }),
    ).toBe(false);
    expect(
      canConfirmRecoveryExport({ preflight: baseReport, allowSameVolume: true, exporting: false }),
    ).toBe(true);
    expect(
      canConfirmRecoveryExport({
        preflight: { ...baseReport, canProceed: false },
        allowSameVolume: true,
        exporting: false,
      }),
    ).toBe(false);

    const fatReport = summarizeExportPreflight({
      ...baseReport,
      canProceed: false,
      isSameVolume: false,
      targetFilesystem: 'FAT32',
      fat32OversizedItems: [{ frn: 1, name: 'big.iso', fileSize: 5 * 1024 * 1024 * 1024 }],
      targetFreeBytes: 1024,
    });
    expect(fatReport.riskLines.some((l) => l.includes('FAT32') && l.includes('big.iso'))).toBe(true);
    expect(fatReport.riskLines.some((l) => l.includes('空间不足'))).toBe(true);
  });

  it('builds backend queries, formats timestamps/hex, decodes base64, and clamps progress', () => {
    const rbQuery = buildRecoveryQuery({
      keyword: '  .env ',
      category: 'recycle_bin',
      healthFilter: 'all',
      hideSystemMeta: true,
      sortBy: 'modified',
      sortOrder: 'desc',
      pageIndex: 2,
      pageSize: 50,
    });
    expect(rbQuery.keyword).toBe('.env');
    expect(rbQuery.recycleBinOnly).toBe(true);
    expect(rbQuery.orphanedOnly).toBe(false);
    expect(rbQuery.offset).toBe(100);
    expect(rbQuery.limit).toBe(50);

    expect(RECOVERY_CATEGORIES.some((c) => c.key === 'code_config')).toBe(true);
    expect(formatRecoveryTimestamp(null)).toBe('—');
    expect(formatHexDump([0x41, 0x42, 0x00, 0x7f])).toContain('41 42 00 7F');
    expect(formatHexDump([0x41, 0x42, 0x00, 0x7f])).toContain('|AB..|');
    expect(Array.from(base64ToUint8Array('AQID'))).toEqual([1, 2, 3]);
    expect(calcScanProgressPercent(null)).toBe(0);
    expect(
      calcScanProgressPercent({
        opId: 1,
        driveLetter: 'C:',
        phase: 'completed',
        totalRecords: 10,
        scannedRecords: 8,
        deletedFiles: 1,
        skippedBadChunks: 0,
        message: null,
      }),
    ).toBe(100);
  });
});

describe('DataRecoveryView rendering & XSS hygiene', () => {
  it('shows clear Chinese elevation banner and renders volumes and entries safely', () => {
    const volumeList: RecoveryVolumeListResponse = {
      volumes: [sampleNtfsSsd, sampleExfatUsb],
      isElevated: false,
      platformSupported: true,
      workerConnected: false,
    };
    const page: RecoveryPage = {
      totalMatched: 2,
      offset: 0,
      limit: 50,
      items: [
        {
          frn: 24,
          sequenceNumber: 2,
          fileSize: 128,
          name: '.env',
          fullPath: 'C:\\app\\.env',
          extension: 'env',
          createdMs: 1_700_000_000_000,
          modifiedMs: 1_700_000_000_000,
          isResident: true,
          isSparse: false,
          encoding: 'plain',
          health: 'good',
          overlapRatio: null,
          fixupDegraded: false,
          orphaned: false,
          fromRecycleBin: true,
          isRecycleMetadata: false,
          isSystemMeta: false,
          fragmentationUncertain: false,
        },
        {
          frn: 48,
          sequenceNumber: 9,
          fileSize: 32_768,
          name: 'big.bin',
          fullPath: '\\big.bin',
          extension: 'bin',
          createdMs: 1_700_000_000_000,
          modifiedMs: 1_700_000_000_000,
          isResident: false,
          isSparse: false,
          encoding: 'compressed_lznt1',
          health: 'partial',
          overlapRatio: 0,
          fixupDegraded: false,
          orphaned: false,
          fromRecycleBin: false,
          isRecycleMetadata: false,
          isSystemMeta: false,
          fragmentationUncertain: true,
        },
      ],
    };

    const html = renderToStaticMarkup(
      createElement(DataRecoveryView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialVolumeList: volumeList,
        initialPage: page,
      }),
    );

    expect(html).toContain('首次扫描将请求一次 UAC 只读授权');
    expect(html).toContain('无需重启 RepoSlim');
    expect(html).toContain('开始只读扫描');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*>[^<]*<svg[\s\S]{0,400}开始只读扫描/);
    expect(html).toContain('SSD TRIM 说明');
    expect(html).toContain('.env');
    expect(html).toContain('回收站还原');
    expect(html).toContain('驻留');
    expect(html).toContain('完好');
    expect(html).toContain('NTFS 压缩（自动解压）');
    expect(html).toContain('连续估算 / 碎片不确定');
    expect(html).not.toContain('<iframe');
    expect(html).not.toContain('<object');
    expect(html).not.toContain('<embed');
    expect(html).not.toContain('dangerouslySetInnerHTML');
  });

  it('renders ready badge and release button when read-only elevated worker is connected', () => {
    const volumeList: RecoveryVolumeListResponse = {
      volumes: [sampleNtfsSsd],
      isElevated: false,
      platformSupported: true,
      workerConnected: true,
    };
    const html = renderToStaticMarkup(
      createElement(DataRecoveryView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialVolumeList: volumeList,
      }),
    );
    expect(html).toContain('只读提权助手已就绪');
    expect(html).toContain('释放提权助手');
    expect(html).not.toContain('首次扫描将请求一次 UAC 只读授权');
  });

  it('renders graceful unsupported state on macOS', () => {
    const html = renderToStaticMarkup(
      createElement(DataRecoveryView, {
        active: true,
        os: 'macos',
        onNotify: () => {},
      }),
    );
    expect(html).toContain('当前平台暂不支持');
  });
});
