import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { DiskSmartView } from '../../components/DiskSmartView';
import {
  buildDiskSurfaceContextHints,
  calcScanPercent,
  computeBucketByteRange,
  formatBucketTooltip,
  formatEtaMs,
  formatScanSpeed,
  formatSurfaceScanError,
  getLatencyGradeMeta,
  getSurfacePhaseMeta,
} from '../diskSurfaceScan';
import type { DiskSmartReport } from '../diskSmart';

describe('diskSurfaceScan helpers', () => {
  it('computes overflow-free bucket byte ranges for 16 TB drives', () => {
    const tb16 = 16 * 1024 * 1024 * 1024 * 1024;
    expect(computeBucketByteRange(0, 400, tb16).startBytes).toBe(0);
    expect(computeBucketByteRange(399, 400, tb16).endBytes).toBe(tb16);
    const mid = computeBucketByteRange(200, 400, tb16);
    expect(mid.startBytes).toBe(tb16 / 2);
    expect(mid.endBytes).toBeGreaterThan(mid.startBytes);
    expect(computeBucketByteRange(0, 0, tb16)).toEqual({ startBytes: 0, endBytes: 0 });
    expect(computeBucketByteRange(0, 400, 0)).toEqual({ startBytes: 0, endBytes: 0 });
  });

  it('calculates progress percentages, speed, and ETA accurately', () => {
    expect(calcScanPercent(0, 1000, 'running')).toBe(0);
    expect(calcScanPercent(500, 1000, 'running')).toBe(50);
    expect(calcScanPercent(500, 1000, 'completed')).toBe(100);
    expect(calcScanPercent(2000, 1000, 'running')).toBe(100);

    expect(formatScanSpeed(0)).toBe('—');
    expect(formatScanSpeed(100 * 1024 * 1024)).toContain('MB/s');

    expect(formatEtaMs(null)).toBe('—');
    expect(formatEtaMs(0)).toBe('即将完成');
    expect(formatEtaMs(12_000)).toBe('约 12 秒');
    expect(formatEtaMs(125_000)).toBe('约 2 分 5 秒');
    expect(formatEtaMs(3_720_000)).toBe('约 1 小时 2 分');
  });

  it('maps latency grades and phases cleanly without misleading repair terms', () => {
    expect(getLatencyGradeMeta('ok').label).toBe('正常');
    expect(getLatencyGradeMeta('mild').label).toBe('轻度波动');
    expect(getLatencyGradeMeta('slow').label).toBe('偏慢');
    expect(getLatencyGradeMeta('severe').label).toBe('高延迟');
    expect(getLatencyGradeMeta('error').label).toBe('读取错误');
    expect(getLatencyGradeMeta('pending').label).toBe('未采样');

    expect(getSurfacePhaseMeta('disconnected').label).toBe('设备已断开');
    expect(getSurfacePhaseMeta('aborted_error_limit').label).toBe('已熔断中止');
  });

  it('builds honest context hints tailored to system drive and NVMe/SSD', () => {
    const hints = buildDiskSurfaceContextHints({
      busType: 'NVMe',
      protocol: 'Nvme',
      driveLetters: ['C:', 'D:'],
    });
    const joined = hints.join('\n');
    expect(joined).toContain('FILE_FLAG_NO_BUFFERING');
    expect(joined).toContain('DRAM/SLC');
    expect(joined).toContain('高延迟不等于物理坏道');
    expect(joined).toContain('系统盘（C:）');
    expect(joined).toContain('Thermal Throttling');
    expect(joined).not.toContain('修复坏道');

    const hddHints = buildDiskSurfaceContextHints({
      busType: 'SATA',
      protocol: 'Sata',
      driveLetters: ['E:'],
    }).join('\n');
    expect(hddHints).not.toContain('系统盘（C:）');
    expect(hddHints).not.toContain('Thermal Throttling');
  });

  it('classifies elevation errors and formats bucket tooltips', () => {
    expect(formatSurfaceScanError('需要管理员权限').needsElevation).toBe(true);
    expect(formatSurfaceScanError('Win32 错误码 5').needsElevation).toBe(true);
    expect(formatSurfaceScanError('Access is denied').needsElevation).toBe(true);
    expect(formatSurfaceScanError('设备已断开').needsElevation).toBe(false);

    const tip = formatBucketTooltip(
      9,
      { grade: 'slow', maxLatencyMs: 245, sampledBlocks: 3, errorCount: 0 },
      400,
      400 * 1024 * 1024,
    );
    expect(tip).toContain('#10/400');
    expect(tip).toContain('245 ms');
    expect(tip).toContain('偏慢');
  });
});

describe('DiskSmartView surface scan panel', () => {
  it('keeps the surface scan panel collapsed by default and offers honest trigger copy', () => {
    const report: DiskSmartReport = {
      supported: true,
      requiresElevationHint: false,
      scannedAtMs: 1_700_000_000_000,
      disks: [
        {
          id: 'physical-drive-0',
          devicePath: '\\\\.\\PhysicalDrive0',
          physicalIndex: 0,
          model: 'Samsung SSD 980 PRO',
          serialNumber: 'S5GX123456',
          firmwareVersion: '5B2QGXA7',
          busType: 'NVMe',
          protocol: 'Nvme',
          capacityBytes: 1_000_000_000_000,
          driveLetters: ['C:'],
          status: 'Healthy',
          healthPercent: 98,
          temperatureCelsius: 40,
          powerOnHours: 100,
          powerCycles: 20,
          totalBytesRead: 1000,
          totalBytesWritten: 2000,
          mediaErrors: 0,
          unsafeShutdowns: 1,
          badSectors: null,
          warnings: [],
          statusNote: null,
          nvmeData: null,
          ataData: null,
          partitionLayout: null,
        },
      ],
    };

    const html = renderToStaticMarkup(
      createElement(DiskSmartView, {
        active: true,
        os: 'windows',
        onNotify: () => {},
        initialReport: report,
      }),
    );

    expect(html).toContain('只读延迟扫描');
    expect(html).toContain('延迟扫描');
    expect(html).not.toContain('硬盘区间延迟热力图');
    expect(html).not.toContain('修复坏道');
  });
});
