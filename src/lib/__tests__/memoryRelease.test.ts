import { describe, expect, it } from 'vitest';
import {
  MEMORY_PROTECTED_STORAGE_KEY,
  MEMORY_TRIM_MEANINGFUL_BYTES,
  MEMORY_TRIM_PROGRESS_EVENT,
  addProtectedProcess,
  formatMemoryTrimFeedback,
  loadProtectedProcesses,
  normalizeProtectedProcessInput,
  onMemoryTrimProgress,
  removeProtectedProcess,
  sanitizeProtectedProcessList,
  saveProtectedProcesses,
  type MemoryTrimResult,
} from '../tauri';

function makeMockStorage(initial?: Record<string, string>) {
  const map = new Map<string, string>(Object.entries(initial ?? {}));
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
    dump: (key: string) => map.get(key),
  };
}

function makeTrimResult(overrides: Partial<MemoryTrimResult> = {}): MemoryTrimResult {
  const totalBytes = overrides.totalBytes ?? 16 * 1024 * 1024 * 1024;
  const afterUsedBytes = overrides.afterUsedBytes ?? 7.5 * 1024 * 1024 * 1024;
  const afterAvailableBytes = overrides.afterAvailableBytes ?? 8.5 * 1024 * 1024 * 1024;
  return {
    beforeUsedBytes: 8 * 1024 * 1024 * 1024,
    afterUsedBytes,
    beforeAvailableBytes: 8 * 1024 * 1024 * 1024,
    afterAvailableBytes,
    totalBytes,
    freedBytes: 512 * 1024 * 1024,
    trimmedProcessCount: 18,
    skippedProcessCount: 4,
    protectedProcessCount: 15,
    afterSnapshot: {
      totalBytes,
      usedBytes: afterUsedBytes,
      availableBytes: afterAvailableBytes,
      systemCacheBytes: 1024 * 1024 * 1024,
      usagePercent: totalBytes > 0 ? (afterUsedBytes / totalBytes) * 100 : 0,
      supported: true,
    },
    ...overrides,
  };
}

describe('memory release protected process helpers', () => {
  it('normalizes whitespace, casing, and optional .exe suffix', () => {
    expect(normalizeProtectedProcessInput('  JavaW.EXE ')).toBe('javaw.exe');
    expect(normalizeProtectedProcessInput('javaw')).toBe('javaw.exe');
    expect(normalizeProtectedProcessInput('   ')).toBeNull();
    expect(normalizeProtectedProcessInput('.exe')).toBeNull();
    expect(normalizeProtectedProcessInput('  .EXE  ')).toBeNull();
  });

  it('sanitizes, deduplicates, adds, and removes protected entries', () => {
    expect(
      sanitizeProtectedProcessList(['JavaW', ' javaw.exe ', '', 'OBS64.EXE', 'obs64']),
    ).toEqual(['javaw.exe', 'obs64.exe']);

    const added = addProtectedProcess(['javaw.exe'], '  OBS64 ');
    expect(added.added).toBe('obs64.exe');
    expect(added.list).toEqual(['javaw.exe', 'obs64.exe']);

    const dup = addProtectedProcess(added.list, 'JAVAW.EXE');
    expect(dup.added).toBeNull();
    expect(dup.reason).toBe('duplicate');
    expect(dup.list).toEqual(['javaw.exe', 'obs64.exe']);

    const empty = addProtectedProcess(added.list, '   ');
    expect(empty.added).toBeNull();
    expect(empty.reason).toBe('empty');

    expect(removeProtectedProcess(added.list, 'JAVAW')).toEqual(['obs64.exe']);
  });

  it('persists and recovers protected lists safely from storage', () => {
    const storage = makeMockStorage();
    const saved = saveProtectedProcesses(['JavaW', 'javaw.exe', 'obs64'], storage);
    expect(saved).toEqual(['javaw.exe', 'obs64.exe']);
    expect(loadProtectedProcesses(storage)).toEqual(['javaw.exe', 'obs64.exe']);

    const broken = makeMockStorage({ [MEMORY_PROTECTED_STORAGE_KEY]: '{not-json' });
    expect(loadProtectedProcesses(broken)).toEqual([]);

    const mixed = makeMockStorage({
      [MEMORY_PROTECTED_STORAGE_KEY]: JSON.stringify([' SteamWebHelper ', 42, '', 'steamwebhelper.exe']),
    });
    expect(loadProtectedProcesses(mixed)).toEqual(['steamwebhelper.exe']);
  });
});

describe('memory release feedback formatting', () => {
  it('shows before/after summary when freedBytes reaches or exceeds 10 MB', () => {
    const large = formatMemoryTrimFeedback(makeTrimResult());
    expect(large.meaningful).toBe(true);
    expect(large.message).toBe('已用 8.00 GB → 7.50 GB，本次腾出约 512 MB（已整理 18 个后台进程）');

    const exact = formatMemoryTrimFeedback(
      makeTrimResult({
        beforeUsedBytes: 5 * 1024 * 1024 * 1024,
        afterUsedBytes: 5 * 1024 * 1024 * 1024 - MEMORY_TRIM_MEANINGFUL_BYTES,
        freedBytes: MEMORY_TRIM_MEANINGFUL_BYTES,
        trimmedProcessCount: 7,
      }),
    );
    expect(exact.meaningful).toBe(true);
    expect(exact.message).toContain('本次腾出约 10.0 MB（已整理 7 个后台进程）');
  });

  it('reports idle memory honestly when freedBytes is below 10 MB', () => {
    const justBelow = formatMemoryTrimFeedback(
      makeTrimResult({
        freedBytes: MEMORY_TRIM_MEANINGFUL_BYTES - 1,
        trimmedProcessCount: 9,
      }),
    );
    expect(justBelow.meaningful).toBe(false);
    expect(justBelow.message).toBe('当前内存已较空闲，暂无明显可回收空间（已整理 9 个后台进程）');

    const zero = formatMemoryTrimFeedback(
      makeTrimResult({ freedBytes: 0, trimmedProcessCount: 0 }),
    );
    expect(zero.meaningful).toBe(false);
    expect(zero.message).toBe('当前内存已较空闲，暂无明显可回收空间（已整理 0 个后台进程）');
  });

  it('exposes the memory-trim-progress event listener safely outside Tauri', async () => {
    expect(MEMORY_TRIM_PROGRESS_EVENT).toBe('memory-trim-progress');
    const unlisten = await onMemoryTrimProgress(() => {});
    expect(typeof unlisten).toBe('function');
    expect(() => unlisten()).not.toThrow();
  });

  it('keeps feedback numbers consistent with afterSnapshot fields', () => {
    const res = makeTrimResult({
      beforeUsedBytes: 12 * 1024 * 1024 * 1024,
      afterUsedBytes: 10.5 * 1024 * 1024 * 1024,
      beforeAvailableBytes: 4 * 1024 * 1024 * 1024,
      afterAvailableBytes: 5.5 * 1024 * 1024 * 1024,
      freedBytes: 1.5 * 1024 * 1024 * 1024,
      trimmedProcessCount: 24,
    });
    expect(res.afterSnapshot.usedBytes).toBe(res.afterUsedBytes);
    expect(res.afterSnapshot.availableBytes).toBe(res.afterAvailableBytes);
    const fb = formatMemoryTrimFeedback(res);
    expect(fb.meaningful).toBe(true);
    expect(fb.message).toBe('已用 12.0 GB → 10.5 GB，本次腾出约 1.50 GB（已整理 24 个后台进程）');
  });
});
