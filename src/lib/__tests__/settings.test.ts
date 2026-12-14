import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_SETTINGS,
  loadSettings,
  MAX_INACTIVE_DAYS,
  MIN_INACTIVE_DAYS,
  resolveEffectiveTheme,
  sanitizeSettings,
  SETTINGS_STORAGE_KEY,
  type ThemeMode,
} from '../settings';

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

describe('settings', () => {
  it('fills missing fields and handles non-record inputs with DEFAULT_SETTINGS', () => {
    expect(sanitizeSettings(null)).toEqual(DEFAULT_SETTINGS);
    expect(sanitizeSettings(undefined)).toEqual(DEFAULT_SETTINGS);
    expect(sanitizeSettings('invalid')).toEqual(DEFAULT_SETTINGS);
    expect(sanitizeSettings([])).toEqual(DEFAULT_SETTINGS);

    expect(sanitizeSettings({ themeMode: 'dark' })).toEqual({
      ...DEFAULT_SETTINGS,
      themeMode: 'dark',
    });
  });

  it('falls back invalid enum values while preserving valid fields', () => {
    const sanitized = sanitizeSettings({
      themeMode: 'solarized',
      startupPathBehavior: 'workspace',
      defaultViewMode: 'tree',
      defaultCleanMode: 'shred',
      keepRustRelease: 'false',
      inactiveDaysThreshold: 14,
    });

    expect(sanitized).toEqual({
      ...DEFAULT_SETTINGS,
      inactiveDaysThreshold: 14,
    });
  });

  it('rejects out-of-range, fractional, or NaN inactiveDaysThreshold and accepts valid bounds', () => {
    for (const invalid of [0, -7, 366, 9999, 14.5, Number.NaN, Number.POSITIVE_INFINITY, '30']) {
      expect(sanitizeSettings({ inactiveDaysThreshold: invalid }).inactiveDaysThreshold).toBe(
        DEFAULT_SETTINGS.inactiveDaysThreshold,
      );
    }

    expect(sanitizeSettings({ inactiveDaysThreshold: MIN_INACTIVE_DAYS }).inactiveDaysThreshold).toBe(1);
    expect(sanitizeSettings({ inactiveDaysThreshold: MAX_INACTIVE_DAYS }).inactiveDaysThreshold).toBe(365);
  });

  it('supports defaultCleanMode values and migrates legacy keepRustRelease cleanly', () => {
    expect(sanitizeSettings({ defaultCleanMode: 'trash' }).defaultCleanMode).toBe('trash');
    expect(sanitizeSettings({ defaultCleanMode: 'permanent' }).defaultCleanMode).toBe('permanent');

    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({ 'reposlim.keepRustRelease': 'false' }),
    );
    expect(loadSettings()).toEqual({ ...DEFAULT_SETTINGS, keepRustRelease: false });

    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({ [SETTINGS_STORAGE_KEY]: '{corrupted' }),
    );
    expect(loadSettings()).toEqual(DEFAULT_SETTINGS);
  });

  it('resolves all 3x2 combinations of resolveEffectiveTheme', () => {
    const cases: Array<[ThemeMode, boolean, 'light' | 'dark']> = [
      ['system', false, 'light'],
      ['system', true, 'dark'],
      ['light', false, 'light'],
      ['light', true, 'light'],
      ['dark', false, 'dark'],
      ['dark', true, 'dark'],
    ];

    for (const [mode, prefersDark, expected] of cases) {
      expect(resolveEffectiveTheme(mode, prefersDark)).toBe(expected);
    }
  });

  it('sanitizes migration settings and stays backward compatible with legacy configs', () => {
    expect(
      sanitizeSettings({
        advancedMigrationAccepted: true,
        defaultMigrationRoot: '  D:\\RepoSlim-Moved  ',
      }),
    ).toEqual({
      ...DEFAULT_SETTINGS,
      advancedMigrationAccepted: true,
      defaultMigrationRoot: 'D:\\RepoSlim-Moved',
    });

    expect(
      sanitizeSettings({
        advancedMigrationAccepted: 'true',
        defaultMigrationRoot: 123,
      }),
    ).toEqual(DEFAULT_SETTINGS);

    expect(
      sanitizeSettings({
        advancedMigrationAccepted: null,
        defaultMigrationRoot: {},
      }),
    ).toEqual(DEFAULT_SETTINGS);

    vi.stubGlobal(
      'localStorage',
      createMemoryStorage({
        [SETTINGS_STORAGE_KEY]: JSON.stringify({
          themeMode: 'dark',
          inactiveDaysThreshold: 14,
          startupPathBehavior: 'empty',
          defaultViewMode: 'size',
          defaultCleanMode: 'permanent',
          keepRustRelease: false,
        }),
      }),
    );

    expect(loadSettings()).toEqual({
      themeMode: 'dark',
      inactiveDaysThreshold: 14,
      startupPathBehavior: 'empty',
      defaultViewMode: 'size',
      defaultCleanMode: 'permanent',
      keepRustRelease: false,
      advancedMigrationAccepted: false,
      defaultMigrationRoot: '',
    });
  });
});
