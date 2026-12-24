import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ShredderView } from '../../components/ShredderView';
import {
  buildSsdHonestNotice,
  calcShredProgressPercent,
  canConfirmFreeSpaceWipe,
  canConfirmIrreversibleShred,
  formatBlockReasonTag,
  getMediaKindMeta,
  getPassModeMeta,
  type FreeSpaceWipePreflightResult,
  type ShredFilesPreflightResult,
} from '../shredder';

describe('shredder helpers', () => {
  it('provides honest SSD/APFS notices without misleading claims', () => {
    const winSsd = buildSsdHonestNotice(true, false, false)!;
    expect(winSsd).toContain('FTL');
    expect(winSsd).toContain('TBW');
    expect(winSsd).toContain('TRIM');
    expect(winSsd).not.toContain('军工级');
    expect(winSsd).not.toContain('100% 不可恢复');

    const macNotice = buildSsdHonestNotice(false, true, true)!;
    expect(macNotice).toContain('APFS');
    expect(macNotice).toContain('FileVault');
    expect(macNotice).not.toContain('军工级');

    expect(buildSsdHonestNotice(false, false, false)).toBeNull();
  });

  it('maps pass modes, media badges, and block reason tags cleanly', () => {
    expect(getPassModeMeta('random1_pass').shortLabel).toBe('1 遍随机');
    expect(getPassModeMeta('zero1_pass').shortLabel).toBe('1 遍全零');
    expect(getPassModeMeta('three_pass').shortLabel).toBe('3 遍覆写');
    expect(getMediaKindMeta('ssd_nvme').isSsd).toBe(true);
    expect(getMediaKindMeta('hdd').isSsd).toBe(false);
    expect(formatBlockReasonTag('hardlink_detected')).toBe('硬链接');
    expect(formatBlockReasonTag('cloud_placeholder')).toBe('云占位文件');
    expect(formatBlockReasonTag('sparse_file')).toBe('稀疏文件');
  });

  it('enforces confirmation gates strictly', () => {
    expect(
      canConfirmIrreversibleShred({ acknowledged: false, allowedCount: 2, busy: false }),
    ).toBe(false);
    expect(
      canConfirmIrreversibleShred({ acknowledged: true, allowedCount: 0, busy: false }),
    ).toBe(false);
    expect(
      canConfirmIrreversibleShred({ acknowledged: true, allowedCount: 2, busy: true }),
    ).toBe(false);
    expect(
      canConfirmIrreversibleShred({ acknowledged: true, allowedCount: 2, busy: false }),
    ).toBe(true);

    const validVol: FreeSpaceWipePreflightResult['volumes'][number] = {
      volumeRoot: 'D:\\',
      label: 'Data',
      filesystem: 'NTFS',
      totalBytes: 100,
      freeBytes: 80,
      reserveBytes: 10,
      plannedWriteBytes: 70,
      chunkSizeBytes: 10,
      estimatedChunks: 7,
      isSystemDrive: false,
      mediaKind: 'hdd',
      eligible: true,
      ineligibleReason: null,
      warnings: [],
      supportsRootWrite: true,
    };
    expect(canConfirmFreeSpaceWipe({ acknowledged: true, volume: validVol, busy: false })).toBe(
      true,
    );
    expect(canConfirmFreeSpaceWipe({ acknowledged: false, volume: validVol, busy: false })).toBe(
      false,
    );
    expect(
      canConfirmFreeSpaceWipe({
        acknowledged: true,
        volume: { ...validVol, plannedWriteBytes: 0 },
        busy: false,
      }),
    ).toBe(false);
  });

  it('clamps progress percentages safely', () => {
    expect(calcShredProgressPercent(null)).toBe(0);
    expect(
      calcShredProgressPercent({
        jobId: 1,
        kind: 'file_shred',
        phase: 'completed',
        currentIndex: 1,
        totalItems: 1,
        currentPass: 1,
        totalPasses: 1,
        bytesDone: 5,
        bytesTotal: 10,
        speedBytesPerSec: 1,
        elapsedMs: 1,
        message: null,
      }),
    ).toBe(100);
  });
});

describe('ShredderView rendering', () => {
  it('renders blocked hardlink items as disabled and displays honest SSD warning', () => {
    const preflight: ShredFilesPreflightResult = {
      items: [
        {
          path: 'D:\\safe\\note.txt',
          displayPath: 'D:\\safe\\note.txt',
          sizeBytes: 4096,
          volumeLabel: 'D:',
          driveLetter: 'D:',
          mediaKind: 'ssd_nvme',
          isSystemDrive: false,
          allowed: true,
          blockReason: null,
          blockMessage: null,
          warnings: ['只读文件：粉碎时将临时解除只读属性'],
          linkCount: 1,
          isReadOnly: true,
          isCompressedOrEncrypted: false,
        },
        {
          path: 'D:\\store\\shared.bin',
          displayPath: 'D:\\store\\shared.bin',
          sizeBytes: 8192,
          volumeLabel: 'D:',
          driveLetter: 'D:',
          mediaKind: 'hdd',
          isSystemDrive: false,
          allowed: false,
          blockReason: 'hardlink_detected',
          blockMessage: '检测到 2 个硬链接，已拒绝',
          warnings: [],
          linkCount: 2,
          isReadOnly: false,
          isCompressedOrEncrypted: false,
        },
      ],
      allowedCount: 1,
      blockedCount: 1,
      totalAllowedBytes: 4096,
      hasSsdTargets: true,
      hasSystemDriveTargets: false,
      hasUnknownMediaTargets: false,
    };

    const html = renderToStaticMarkup(
      createElement(ShredderView, {
        active: true,
        os: 'windows',
        onCompleted: () => {},
        onNotify: () => {},
        initialFilePreflight: preflight,
      }),
    );

    expect(html).toContain('NVMe SSD');
    expect(html).toContain('已阻断 · 硬链接');
    expect(html).toContain('检测到 2 个硬链接，已拒绝');
    expect(html).toContain('只读文件');
    expect(html).toContain('FTL');
    expect(html).toContain('disabled=""');
    expect(html).not.toContain('军工级');
  });
});
