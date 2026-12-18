import { describe, expect, it } from 'vitest';
import {
  calcBasicCleanupSelectedBytes,
  formatBasicCleanupResultSummary,
  getDefaultBasicCleanupCheckedIds,
  reconcileBasicCleanupCheckedIds,
  type BasicCleanupItem,
  type BasicCleanupRunResult,
} from '../tauri';

function makeItems(drive: string): BasicCleanupItem[] {
  const onC = drive.toUpperCase() === 'C:\\';
  return [
    {
      id: 'temp',
      label: '用户临时文件',
      description: '超过 24 小时的临时文件',
      default_checked: true,
      risk_note: null,
      available_on_drive: onC,
      resolved_drive: 'C:\\',
      bytes: onC ? 10 * 1024 * 1024 : 0,
      file_count: onC ? 12 : 0,
      running_processes: [],
      note: onC ? null : '当前位于 C:\\',
    },
    {
      id: 'browser_cache',
      label: '浏览器页面缓存',
      description: 'Edge/Chrome/Firefox 缓存',
      default_checked: true,
      risk_note: null,
      available_on_drive: onC,
      resolved_drive: 'C:\\',
      bytes: onC ? 25 * 1024 * 1024 : 0,
      file_count: onC ? 40 : 0,
      running_processes: [],
      note: onC ? null : '当前位于 C:\\',
    },
    {
      id: 'thumbnails',
      label: '缩略图缓存',
      description: '资源管理器缩略图缓存',
      default_checked: true,
      risk_note: null,
      available_on_drive: onC,
      resolved_drive: 'C:\\',
      bytes: onC ? 5 * 1024 * 1024 : 0,
      file_count: onC ? 4 : 0,
      running_processes: [],
      note: onC ? null : '当前位于 C:\\',
    },
    {
      id: 'dx_shader',
      label: 'DirectX 着色器缓存',
      description: 'DirectX 着色器预编译缓存',
      default_checked: false,
      risk_note: '清理后游戏首次进入可能会重新编译着色器，短暂轻微卡顿。',
      available_on_drive: onC,
      resolved_drive: 'C:\\',
      bytes: onC ? 50 * 1024 * 1024 : 0,
      file_count: onC ? 10 : 0,
      running_processes: [],
      note: onC ? null : '当前位于 C:\\',
    },
    {
      id: 'recycle_bin',
      label: '回收站',
      description: '当前所选盘符的回收站',
      default_checked: false,
      risk_note: '清空当前所选盘符的回收站后通常难以恢复。',
      available_on_drive: true,
      resolved_drive: drive,
      bytes: 100 * 1024 * 1024,
      file_count: 8,
      running_processes: [],
      note: null,
    },
  ];
}

describe('basicCleanup helpers', () => {
  it('checks the first 3 items by default and leaves dx_shader & recycle_bin unchecked', () => {
    const itemsOnC = makeItems('C:\\');
    const defaults = getDefaultBasicCleanupCheckedIds(itemsOnC);

    expect(defaults).toEqual(['temp', 'browser_cache', 'thumbnails']);
    expect(defaults).not.toContain('dx_shader');
    expect(defaults).not.toContain('recycle_bin');
    expect(calcBasicCleanupSelectedBytes(itemsOnC, defaults)).toBe(40 * 1024 * 1024);
  });

  it('auto-unchecks unavailable items on drive switch and excludes them from total bytes', () => {
    const prevCheckedOnC = ['temp', 'browser_cache', 'thumbnails', 'dx_shader'];
    const itemsOnD = makeItems('D:\\');
    // Simulate an unavailable item still having non-zero stale bytes to verify strict exclusion.
    itemsOnD[0].bytes = 12 * 1024 * 1024;

    const reconciled = reconcileBasicCleanupCheckedIds(prevCheckedOnC, itemsOnD, false);
    expect(reconciled).toEqual([]);
    expect(calcBasicCleanupSelectedBytes(itemsOnD, prevCheckedOnC)).toBe(0);
    expect(calcBasicCleanupSelectedBytes(itemsOnD, [...prevCheckedOnC, 'recycle_bin'])).toBe(
      100 * 1024 * 1024,
    );
  });

  it('formats cleanup result summary including skipped in-use file counts', () => {
    const withSkipped: BasicCleanupRunResult = {
      drive: 'C:\\',
      freed_bytes: Math.round(128.5 * 1024 * 1024),
      deleted_files: 42,
      skipped_files: 3,
      items: [],
    };
    expect(formatBasicCleanupResultSummary(withSkipped)).toBe(
      '已释放 129 MB，跳过 3 个正在使用的文件',
    );

    const withoutSkipped: BasicCleanupRunResult = {
      drive: 'C:\\',
      freed_bytes: 2 * 1024 * 1024,
      deleted_files: 5,
      skipped_files: 0,
      items: [],
    };
    expect(formatBasicCleanupResultSummary(withoutSkipped)).toBe(
      '已释放 2.00 MB，跳过 0 个正在使用的文件',
    );
  });
});
