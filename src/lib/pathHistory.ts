import { pathKey, stripExtendedPrefix } from './format';

export const PATH_HISTORY_STORAGE_KEY = 'reposlim.pathHistory.v1';
export const PATH_HISTORY_MAX = 15;

function historyKey(normalizedPath: string): string {
  return normalizedPath === '/' ? '/' : pathKey(normalizedPath);
}

/**
 * Normalizes a user/scanned workspace path for history storage:
 * trims whitespace, strips Windows `\\?\` prefixes, preserves `/` and `X:\` roots,
 * and strips trailing slashes from non-root paths.
 */
export function normalizeHistoryPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';

  const clean = stripExtendedPrefix(trimmed);
  if (/^\/+$/.test(clean)) return '/';

  if (/^[A-Za-z]:[\\/]*$/.test(clean)) {
    return `${clean[0].toUpperCase()}:\\`;
  }

  return clean.replace(/[\\/]+$/, '');
}

/**
 * Prepends `rawPath` to `list` (most-recent first), deduplicating via cross-platform `pathKey`
 * and capping at `max` entries.
 */
export function pushHistoryItem(
  list: string[],
  rawPath: string,
  max: number = PATH_HISTORY_MAX,
): string[] {
  const limit = Math.max(1, max);
  const normalized = normalizeHistoryPath(rawPath);
  if (!normalized) return list.slice(0, limit);

  const targetKey = historyKey(normalized);
  const seen = new Set<string>([targetKey]);
  const next = [normalized];

  for (const item of list) {
    const clean = normalizeHistoryPath(item);
    if (!clean) continue;
    const key = historyKey(clean);
    if (seen.has(key)) continue;
    seen.add(key);
    next.push(clean);
    if (next.length >= limit) break;
  }

  return next;
}

/** Removes all entries matching `targetPath` by normalized `pathKey`. */
export function removeHistoryItem(list: string[], targetPath: string): string[] {
  const normalized = normalizeHistoryPath(targetPath);
  if (!normalized) return list;
  const targetKey = historyKey(normalized);
  return list.filter((item) => historyKey(normalizeHistoryPath(item)) !== targetKey);
}

/** Loads persisted path history from `localStorage`, silently returning `[]` on error/corruption. */
export function loadPathHistory(): string[] {
  try {
    if (typeof localStorage === 'undefined') return [];
    const raw = localStorage.getItem(PATH_HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];

    const seen = new Set<string>();
    const result: string[] = [];
    for (const entry of parsed) {
      if (typeof entry !== 'string') continue;
      const clean = normalizeHistoryPath(entry);
      if (!clean) continue;
      const key = historyKey(clean);
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(clean);
      if (result.length >= PATH_HISTORY_MAX) break;
    }
    return result;
  } catch {
    return [];
  }
}

/** Persists path history to `localStorage` (silently ignored when storage is unavailable). */
export function savePathHistory(list: string[]): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(PATH_HISTORY_STORAGE_KEY, JSON.stringify(list.slice(0, PATH_HISTORY_MAX)));
  } catch {
    /* ignore storage quota / private mode failures */
  }
}

/** Clears persisted path history from `localStorage`. */
export function clearPathHistory(): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.removeItem(PATH_HISTORY_STORAGE_KEY);
  } catch {
    /* ignore storage unavailable */
  }
}
