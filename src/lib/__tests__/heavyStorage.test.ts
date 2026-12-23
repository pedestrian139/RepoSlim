import { describe, expect, it } from 'vitest';
import {
  buildCustomWslCommands,
  evaluateWslTargetSpace,
  filterHeavyStorageItems,
  groupHeavyStorageItems,
  quoteWslArg,
  summarizeHeavyStorage,
  toggleExpandedItemId,
  type HeavyStorageItem,
  type StorageDriveFreeSpace,
} from '../heavyStorage';

const GB = 1024 * 1024 * 1024;

function makeItem(overrides: Partial<HeavyStorageItem> = {}): HeavyStorageItem {
  return {
    id: 'item-1',
    name: 'Test Item',
    category: 'chat_office',
    kind: 'we_chat',
    path: 'C:\\Users\\Alice\\Documents\\WeChat Files',
    openDir: 'C:\\Users\\Alice\\Documents\\WeChat Files',
    driveLetter: 'C:',
    onSystemDrive: true,
    sizeBytes: 5 * GB,
    detectionSource: '3ebffe94.ini',
    governanceMode: 'official_in_app',
    riskLevel: 'safe_guide',
    guideTitle: 'Guide',
    guideSteps: ['Step 1'],
    warningNote: null,
    canPrefillMigrator: false,
    wslPlan: null,
    ...overrides,
  };
}

describe('heavyStorage helpers', () => {
  it('summarizes totals and system drive breakdown by category', () => {
    const empty = summarizeHeavyStorage([]);
    expect(empty.totalBytes).toBe(0);
    expect(empty.systemDriveTotalBytes).toBe(0);
    expect(empty.systemDriveCount).toBe(0);

    const items: HeavyStorageItem[] = [
      makeItem({ id: 'wsl-1', category: 'wsl_docker', kind: 'wsl_distro', sizeBytes: 20 * GB, onSystemDrive: true }),
      makeItem({ id: 'docker', category: 'wsl_docker', kind: 'docker_desktop', sizeBytes: 12 * GB, onSystemDrive: false, driveLetter: 'D:' }),
      makeItem({ id: 'wechat', category: 'chat_office', kind: 'we_chat', sizeBytes: 8 * GB, onSystemDrive: true }),
      makeItem({ id: 'qq', category: 'chat_office', kind: 'qq', sizeBytes: 4 * GB, onSystemDrive: false, driveLetter: 'E:' }),
    ];

    const summary = summarizeHeavyStorage(items);
    expect(summary.totalBytes).toBe(44 * GB);
    expect(summary.systemDriveTotalBytes).toBe(28 * GB);
    expect(summary.systemDriveCount).toBe(2);
    expect(summary.wslDockerBytes).toBe(32 * GB);
    expect(summary.wslDockerSystemBytes).toBe(20 * GB);
    expect(summary.wslDockerCount).toBe(2);
    expect(summary.chatOfficeBytes).toBe(12 * GB);
    expect(summary.chatOfficeSystemBytes).toBe(8 * GB);
    expect(summary.chatOfficeCount).toBe(2);
  });

  it('filters by category and C-drive-only, sorting C-drive items first by size desc', () => {
    const items: HeavyStorageItem[] = [
      makeItem({ id: 'big-d', category: 'wsl_docker', sizeBytes: 50 * GB, onSystemDrive: false, driveLetter: 'D:' }),
      makeItem({ id: 'small-c', category: 'chat_office', sizeBytes: 2 * GB, onSystemDrive: true }),
      makeItem({ id: 'big-c', category: 'wsl_docker', sizeBytes: 18 * GB, onSystemDrive: true }),
    ];

    const cOnly = filterHeavyStorageItems(items, { category: 'all', onlySystemDrive: true });
    expect(cOnly.map((i) => i.id)).toEqual(['big-c', 'small-c']);

    const wslAll = filterHeavyStorageItems(items, { category: 'wsl_docker', onlySystemDrive: false });
    expect(wslAll.map((i) => i.id)).toEqual(['big-c', 'big-d']);

    const grouped = groupHeavyStorageItems(items);
    expect(grouped.wslDocker.map((i) => i.id)).toEqual(['big-d', 'big-c']);
    expect(grouped.chatOffice.map((i) => i.id)).toEqual(['small-c']);
  });

  it('quotes WSL args and builds safe migration commands', () => {
    expect(quoteWslArg('Ubuntu-22.04')).toBe('Ubuntu-22.04');
    expect(quoteWslArg('D:\\WSL\\My Distro\\')).toBe('"D:\\WSL\\My Distro"');
    expect(quoteWslArg('Work (2026)')).toBe('"Work (2026)"');
    expect(quoteWslArg('a$b\r\n--evil')).toBe('"a`$b--evil"');

    const cmds = buildCustomWslCommands('Ubuntu (Work)', 'D:\\WSL\\My Ubuntu\\');
    expect(cmds).toHaveLength(4);
    expect(cmds[0]).toBe('wsl --shutdown');
    expect(cmds[1]).toBe('wsl --export "Ubuntu (Work)" "D:\\WSL\\My Ubuntu-backup.tar"');
    expect(cmds[2]).toBe('wsl --unregister "Ubuntu (Work)"');
    expect(cmds[3]).toBe(
      'wsl --import "Ubuntu (Work)" "D:\\WSL\\My Ubuntu" "D:\\WSL\\My Ubuntu-backup.tar" --version 2',
    );
  });

  it('evaluates 2x vhdx target space warning accurately', () => {
    const drives: StorageDriveFreeSpace[] = [
      { drive: 'C:', isSystemDrive: true, freeBytes: 80 * GB, totalBytes: 256 * GB },
      { drive: 'D:', isSystemDrive: false, freeBytes: 15 * GB, totalBytes: 200 * GB },
      { drive: 'E:', isSystemDrive: false, freeBytes: 50 * GB, totalBytes: 500 * GB },
    ];

    const onSys = evaluateWslTargetSpace(10 * GB, 'C:\\WSL\\Ubuntu', drives);
    expect(onSys.insufficient).toBe(true);
    expect(onSys.message).toContain('系统盘');

    const lowD = evaluateWslTargetSpace(10 * GB, 'D:\\WSL\\Ubuntu', drives);
    expect(lowD.insufficient).toBe(true);
    expect(lowD.requiredBytes).toBe(20 * GB);
    expect(lowD.message).toContain('不足');

    const okE = evaluateWslTargetSpace(10 * GB, 'E:\\WSL\\Ubuntu', drives);
    expect(okE.insufficient).toBe(false);
    expect(okE.message).toBeNull();

    const unknownF = evaluateWslTargetSpace(10 * GB, 'F:\\WSL\\Ubuntu', drives);
    expect(unknownF.insufficient).toBe(false);
    expect(unknownF.freeBytes).toBeNull();
  });

  it('toggles expanded item ids immutably', () => {
    const initial = new Set(['wsl-1']);
    const afterAdd = toggleExpandedItemId(initial, 'wechat-3x');
    expect(initial.has('wechat-3x')).toBe(false);
    expect(afterAdd.has('wsl-1')).toBe(true);
    expect(afterAdd.has('wechat-3x')).toBe(true);

    const afterRemove = toggleExpandedItemId(afterAdd, 'wsl-1');
    expect(afterRemove.has('wsl-1')).toBe(false);
    expect(afterRemove.has('wechat-3x')).toBe(true);
  });
});
