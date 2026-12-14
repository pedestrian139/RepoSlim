export const SETTINGS_STORAGE_KEY = 'reposlim.settings.v1';
const LEGACY_KEEP_RELEASE_KEY = 'reposlim.keepRustRelease';

export const MIN_INACTIVE_DAYS = 1;
export const MAX_INACTIVE_DAYS = 365;

export type ThemeMode = 'system' | 'light' | 'dark';
export type StartupPathBehavior = 'last' | 'empty';
export type DefaultViewMode = 'project' | 'size';
export type DefaultCleanMode = 'trash' | 'permanent';

export interface AppSettings {
  themeMode: ThemeMode;
  inactiveDaysThreshold: number;
  startupPathBehavior: StartupPathBehavior;
  defaultViewMode: DefaultViewMode;
  defaultCleanMode: DefaultCleanMode;
  keepRustRelease: boolean;
  advancedMigrationAccepted: boolean;
  defaultMigrationRoot: string;
}

export const DEFAULT_SETTINGS: AppSettings = {
  themeMode: 'system',
  inactiveDaysThreshold: 30,
  startupPathBehavior: 'last',
  defaultViewMode: 'project',
  defaultCleanMode: 'trash',
  keepRustRelease: true,
  advancedMigrationAccepted: false,
  defaultMigrationRoot: '',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Validates untrusted persisted settings and falls back field-by-field to `DEFAULT_SETTINGS`.
 */
export function sanitizeSettings(raw: unknown): AppSettings {
  if (!isRecord(raw)) {
    return { ...DEFAULT_SETTINGS };
  }

  const themeMode: ThemeMode =
    raw.themeMode === 'system' || raw.themeMode === 'light' || raw.themeMode === 'dark'
      ? raw.themeMode
      : DEFAULT_SETTINGS.themeMode;

  const inactiveDaysThreshold =
    typeof raw.inactiveDaysThreshold === 'number' &&
    Number.isInteger(raw.inactiveDaysThreshold) &&
    raw.inactiveDaysThreshold >= MIN_INACTIVE_DAYS &&
    raw.inactiveDaysThreshold <= MAX_INACTIVE_DAYS
      ? raw.inactiveDaysThreshold
      : DEFAULT_SETTINGS.inactiveDaysThreshold;

  const startupPathBehavior: StartupPathBehavior =
    raw.startupPathBehavior === 'last' || raw.startupPathBehavior === 'empty'
      ? raw.startupPathBehavior
      : DEFAULT_SETTINGS.startupPathBehavior;

  const defaultViewMode: DefaultViewMode =
    raw.defaultViewMode === 'project' || raw.defaultViewMode === 'size'
      ? raw.defaultViewMode
      : DEFAULT_SETTINGS.defaultViewMode;

  const defaultCleanMode: DefaultCleanMode =
    raw.defaultCleanMode === 'trash' || raw.defaultCleanMode === 'permanent'
      ? raw.defaultCleanMode
      : DEFAULT_SETTINGS.defaultCleanMode;

  const keepRustRelease =
    typeof raw.keepRustRelease === 'boolean'
      ? raw.keepRustRelease
      : DEFAULT_SETTINGS.keepRustRelease;

  const advancedMigrationAccepted =
    typeof raw.advancedMigrationAccepted === 'boolean'
      ? raw.advancedMigrationAccepted
      : DEFAULT_SETTINGS.advancedMigrationAccepted;

  const defaultMigrationRoot =
    typeof raw.defaultMigrationRoot === 'string'
      ? raw.defaultMigrationRoot.trim()
      : DEFAULT_SETTINGS.defaultMigrationRoot;

  return {
    themeMode,
    inactiveDaysThreshold,
    startupPathBehavior,
    defaultViewMode,
    defaultCleanMode,
    keepRustRelease,
    advancedMigrationAccepted,
    defaultMigrationRoot,
  };
}

/**
 * Loads settings from `localStorage`, migrating legacy `reposlim.keepRustRelease` if present.
 */
export function loadSettings(): AppSettings {
  try {
    if (typeof localStorage === 'undefined') {
      return { ...DEFAULT_SETTINGS };
    }
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) {
      return sanitizeSettings(JSON.parse(raw));
    }

    const legacyKeepRelease = localStorage.getItem(LEGACY_KEEP_RELEASE_KEY);
    if (legacyKeepRelease === 'false' || legacyKeepRelease === 'true') {
      return {
        ...DEFAULT_SETTINGS,
        keepRustRelease: legacyKeepRelease !== 'false',
      };
    }

    return { ...DEFAULT_SETTINGS };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

/** Persists sanitized settings to `localStorage`. */
export function saveSettings(next: AppSettings): void {
  try {
    if (typeof localStorage === 'undefined') return;
    const clean = sanitizeSettings(next);
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(clean));
  } catch {
    /* ignore storage quota / private mode failures */
  }
}

/** Resets settings to `DEFAULT_SETTINGS`, persists them, and returns the defaults. */
export function resetSettings(): AppSettings {
  const defaults = { ...DEFAULT_SETTINGS };
  saveSettings(defaults);
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(LEGACY_KEEP_RELEASE_KEY);
    }
  } catch {
    /* ignore storage unavailable */
  }
  return defaults;
}

/** Resolves effective `'light' | 'dark'` theme given user mode and OS dark preference. */
export function resolveEffectiveTheme(
  mode: AppSettings['themeMode'],
  prefersDark: boolean,
): 'light' | 'dark' {
  if (mode === 'light' || mode === 'dark') {
    return mode;
  }
  return prefersDark ? 'dark' : 'light';
}
