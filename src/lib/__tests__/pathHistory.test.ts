import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  loadPathHistory,
  normalizeHistoryPath,
  PATH_HISTORY_MAX,
  PATH_HISTORY_STORAGE_KEY,
  pushHistoryItem,
  removeHistoryItem,
} from '../pathHistory';

function createMemoryStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('pathHistory', () => {
  it('preserves Windows and Unix root paths while cleaning slashes and whitespace', () => {
    expect(normalizeHistoryPath('  C:\\  ')).toBe('C:\\');
    expect(normalizeHistoryPath('c:/')).toBe('C:\\');
    expect(normalizeHistoryPath('d:')).toBe('D:\\');
    expect(normalizeHistoryPath('\\\\?\\E:\\')).toBe('E:\\');
    expect(normalizeHistoryPath('  /  ')).toBe('/');
    expect(normalizeHistoryPath('///')).toBe('/');
    expect(normalizeHistoryPath('  D:\\work\\repos///  ')).toBe('D:\\work\\repos');
    expect(normalizeHistoryPath('  /Users/dev/code/  ')).toBe('/Users/dev/code');
    expect(normalizeHistoryPath('   ')).toBe('');
  });

  it('deduplicates Windows case/slash variants and moves the latest entry to the top', () => {
    const existing = ['D:\\Work\\RepoSlim', 'E:\\Projects\\Demo', 'C:\\'];
    const next = pushHistoryItem(existing, '  d:/work/reposlim/// ');

    expect(next).toEqual(['d:/work/reposlim', 'E:\\Projects\\Demo', 'C:\\']);
  });

  it('caps history length at PATH_HISTORY_MAX (15)', () => {
    const initial = Array.from({ length: 18 }, (_, i) => `D:\\ws\\proj-${i}`);
    const next = pushHistoryItem(initial, 'D:\\ws\\newest');

    expect(next).toHaveLength(PATH_HISTORY_MAX);
    expect(next[0]).toBe('D:\\ws\\newest');
    expect(next[PATH_HISTORY_MAX - 1]).toBe('D:\\ws\\proj-13');
  });

  it('removes a single entry matching across slash and case variants', () => {
    const list = ['D:\\Work\\App', 'D:\\Work\\Other', '/'];
    expect(removeHistoryItem(list, 'd:/work/app/')).toEqual(['D:\\Work\\Other', '/']);
    expect(removeHistoryItem(list, '   ')).toEqual(list);
  });

  it('falls back safely on corrupted or non-array localStorage JSON', () => {
    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({ [PATH_HISTORY_STORAGE_KEY]: '{broken-json' }),
    );
    expect(loadPathHistory()).toEqual([]);

    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({ [PATH_HISTORY_STORAGE_KEY]: '{"not":"array"}' }),
    );
    expect(loadPathHistory()).toEqual([]);

    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({
        [PATH_HISTORY_STORAGE_KEY]: JSON.stringify([
          'D:\\Work\\App\\',
          'd:/work/app',
          42,
          '   ',
          '/',
        ]),
      }),
    );
    expect(loadPathHistory()).toEqual(['D:\\Work\\App', '/']);
  });
});
