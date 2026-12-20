import { describe, expect, it } from 'vitest';
import {
  BASIC_CLEANUP_ALL_DRIVES,
  buildBasicCleanupExecutionPlan,
  calcBasicCleanupSelectedBytes,
  formatBasicCleanupResultSummary,
  formatRecycleBinDriveBreakdown,
  getDefaultBasicCleanupCheckedIds,
  projectBasicCleanupItemsForFilter,
  reconcileBasicCleanupCheckedIds,
  type BasicCleanupRunResult,
  type BasicCleanupScanResult,
} from '../tauri';

const MB = 1024 * 1024;

function makeFullScan(): BasicCleanupScanResult {
  return {
    drives: ['C:\\', 'D:\\'],
    recycleBinByDrive: [
      { drive: 'C:\\', sizeBytes: 12 * MB, itemCount: 2 },
      { drive: 'D:\\', sizeBytes: 593 * MB, itemCount: 7 },
    ],
    items: [
      {
        id: 'temp',
        label: '用户临时文件',
        description: '超过 24 小时的临时文件',
        defaultChecked: true,
        riskNote: null,
        availableOnDrive: true,
        resolvedDrive: 'C:\\',
        bytes: 10 * MB,
        fileCount: 12,
        runningProcesses: [],
        note: null,
      },
      {
        id: 'browser_cache',
        label: '浏览器页面缓存',
        description: 'Edge/Chrome/Firefox 缓存',
        defaultChecked: true,
        riskNote: null,
        availableOnDrive: true,
        resolvedDrive: 'C:\\',
        bytes: 25 * MB,
        fileCount: 40,
        runningProcesses: [],
        note: null,
      },
      {
        id: 'thumbnails',
        label: '缩略图缓存',
        description: '资源管理器缩略图缓存',
        defaultChecked: true,
        riskNote: null,
        availableOnDrive: true,
        resolvedDrive: 'C:\\',
        bytes: 5 * MB,
        fileCount: 4,
        runningProcesses: [],
        note: null,
      },
      {
        id: 'dx_shader',
        label: 'DirectX 着色器缓存',
        description: 'DirectX 着色器预编译缓存',
        defaultChecked: false,
        riskNote: '清理后游戏首次进入可能会重新编译着色器，短暂轻微卡顿。',
        availableOnDrive: true,
        resolvedDrive: 'C:\\',
        bytes: 50 * MB,
        fileCount: 10,
        runningProcesses: [],
        note: null,
      },
      {
        id: 'recycle_bin',
        label: '回收站',
        description: '清空全部盘符的 Windows 回收站',
        defaultChecked: false,
        riskNote: '清空回收站后其中的文件通常难以恢复。',
        availableOnDrive: true,
        resolvedDrive: null,
        bytes: 605 * MB,
        fileCount: 9,
        runningProcesses: [],
        note: null,
      },
    ],
  };
}

describe('basicCleanup helpers', () => {
  it('checks the first 3 items by default and leaves dx_shader & recycle_bin unchecked', () => {
    const scan = makeFullScan();
    const defaults = getDefaultBasicCleanupCheckedIds(scan.items);

    expect(defaults).toEqual(['temp', 'browser_cache', 'thumbnails']);
    expect(defaults).not.toContain('dx_shader');
    expect(defaults).not.toContain('recycle_bin');
    expect(calcBasicCleanupSelectedBytes(scan.items, defaults)).toBe(40 * MB);
  });

  it('ALL filter shows all 5 items and aggregates recycle bin across all drives with breakdown', () => {
    const scan = makeFullScan();
    const projected = projectBasicCleanupItemsForFilter(scan, BASIC_CLEANUP_ALL_DRIVES);

    expect(projected).toHaveLength(5);
    const rb = projected.find((item) => item.id === 'recycle_bin')!;
    expect(rb.bytes).toBe(605 * MB);
    expect(rb.fileCount).toBe(9);
    expect(rb.description).toBe('清空全部盘符的 Windows 回收站');
    expect(rb.note).toBe('C:\\ 12.0 MB · D:\\ 593 MB');

    expect(
      formatRecycleBinDriveBreakdown([
        { drive: 'C:\\', sizeBytes: 0, itemCount: 0 },
        { drive: 'D:\\', sizeBytes: 0, itemCount: 0 },
      ]),
    ).toBeNull();
  });

  it('single-drive filter hides other drives cache cards and shows only target recycle bin', () => {
    const scan = makeFullScan();
    const projectedD = projectBasicCleanupItemsForFilter(scan, 'D:\\');

    expect(projectedD.map((item) => item.id)).toEqual(['recycle_bin']);
    const rb = projectedD[0];
    expect(rb.bytes).toBe(593 * MB);
    expect(rb.fileCount).toBe(7);
    expect(rb.resolvedDrive).toBe('D:\\');
    expect(rb.description).toBe('清空 D:\\ 的 Windows 回收站');
    expect(rb.note).toBeNull();
  });

  it('enforces WYSIWYG ("所见即所清") plan so hidden C-drive checked items are never included on D:\\', () => {
    const scan = makeFullScan();
    const checkedWithC = ['temp', 'browser_cache', 'thumbnails'];

    const planOnDWithoutRb = buildBasicCleanupExecutionPlan(scan, 'D:\\', checkedWithC);
    expect(planOnDWithoutRb.visibleCheckedIds).toEqual([]);
    expect(planOnDWithoutRb.selectedBytes).toBe(0);
    expect(planOnDWithoutRb.recycleBinDrive).toBe('D:\\');
    expect(planOnDWithoutRb.recycleBinSelected).toBe(false);

    const planOnDWithRb = buildBasicCleanupExecutionPlan(scan, 'D:\\', [
      ...checkedWithC,
      'recycle_bin',
    ]);
    expect(planOnDWithRb.visibleCheckedIds).toEqual(['recycle_bin']);
    expect(planOnDWithRb.selectedBytes).toBe(593 * MB);
    expect(planOnDWithRb.recycleBinDrive).toBe('D:\\');
    expect(planOnDWithRb.recycleBinSelected).toBe(true);
    expect(planOnDWithRb.recycleBinFileCount).toBe(7);

    const planOnAll = buildBasicCleanupExecutionPlan(scan, BASIC_CLEANUP_ALL_DRIVES, [
      ...checkedWithC,
      'recycle_bin',
    ]);
    expect(planOnAll.visibleCheckedIds).toEqual([
      'temp',
      'browser_cache',
      'thumbnails',
      'recycle_bin',
    ]);
    expect(planOnAll.selectedBytes).toBe((40 + 605) * MB);
    expect(planOnAll.recycleBinDrive).toBeNull();
    expect(planOnAll.recycleBinBytes).toBe(605 * MB);
  });

  it('reconciles checked IDs cleanly after rescan', () => {
    const scan = makeFullScan();
    scan.items[0].availableOnDrive = false;
    expect(
      reconcileBasicCleanupCheckedIds(['temp', 'browser_cache', 'recycle_bin'], scan.items, false),
    ).toEqual(['browser_cache', 'recycle_bin']);
  });

  it('formats cleanup result summary including skipped in-use file counts', () => {
    const withSkipped: BasicCleanupRunResult = {
      recycleBinDrive: null,
      freedBytes: Math.round(128.5 * MB),
      deletedFiles: 42,
      skippedFiles: 3,
      items: [],
    };
    expect(formatBasicCleanupResultSummary(withSkipped)).toBe(
      '已释放 129 MB，跳过 3 个正在使用的文件',
    );

    const withoutSkipped: BasicCleanupRunResult = {
      recycleBinDrive: 'D:\\',
      freedBytes: 2 * MB,
      deletedFiles: 5,
      skippedFiles: 0,
      items: [],
    };
    expect(formatBasicCleanupResultSummary(withoutSkipped)).toBe(
      '已释放 2.00 MB，跳过 0 个正在使用的文件',
    );
  });
});
