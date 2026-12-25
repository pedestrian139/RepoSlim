import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { pathKey, stripExtendedPrefix } from './format';

export const DUPLICATE_SCAN_PROGRESS_EVENT = 'duplicate-scan-progress';
export const DEFAULT_MIN_SIZE_BYTES = 1024 * 1024; // 1 MB

export const MIN_SIZE_PRESETS = [
  { label: '100 KB', bytes: 100 * 1024 },
  { label: '1 MB', bytes: 1024 * 1024 },
  { label: '10 MB', bytes: 10 * 1024 * 1024 },
  { label: '100 MB', bytes: 100 * 1024 * 1024 },
] as const;

export type DuplicateScanPhase = 'traversing' | 'partialHashing' | 'fullHashing' | 'done';

export type DuplicateSafetyTier = 'safe' | 'caution' | 'protected';

export interface DuplicateScanRequest {
  roots: string[];
  minSizeBytes?: number;
  skipDevDirs?: boolean;
  skipSoftwareDirs?: boolean;
  ignoreExtensions?: string[];
  ignoreDirs?: string[];
}

export interface DuplicateScanProgress {
  phase: DuplicateScanPhase;
  scannedFiles: number;
  candidateFiles: number;
  matchedGroups: number;
  skippedCount: number;
  currentPath: string;
}

export interface DuplicateFileEntry {
  path: string;
  name: string;
  parentDir: string;
  extension: string;
  sizeBytes: number;
  modifiedMs: number;
  safetyTier?: DuplicateSafetyTier;
  safetyReason?: string | null;
}

export interface DuplicateGroup {
  id: string;
  fullHash: string;
  sizeBytes: number;
  reclaimableBytes: number;
  safetyTier?: DuplicateSafetyTier;
  files: DuplicateFileEntry[];
}

export interface DuplicateScanResult {
  roots: string[];
  groups: DuplicateGroup[];
  totalGroups: number;
  totalDuplicateFiles: number;
  totalReclaimableBytes: number;
  scannedFiles: number;
  skippedCount: number;
  hardlinkDedupedCount: number;
  hiddenProtectedGroups?: number;
  cancelled: boolean;
  elapsedMs: number;
}

export interface TrashDuplicateGroupPayload {
  groupId: string;
  expectedSizeBytes: number;
  expectedHash: string;
  keepPaths: string[];
  deletePaths: string[];
  allowDeleteAll?: boolean;
}

export interface TrashDuplicateFailure {
  groupId: string;
  path: string;
  reason: string;
}

export interface TrashDuplicateGroupOutcome {
  groupId: string;
  trashedPaths: string[];
  keptBaselinePath: string | null;
  freedBytes: number;
  failedItems: TrashDuplicateFailure[];
}

export interface TrashDuplicateResult {
  freedBytes: number;
  succeededCount: number;
  trashedPaths: string[];
  failedItems: TrashDuplicateFailure[];
  groupOutcomes: TrashDuplicateGroupOutcome[];
  auditLogId: string | null;
}

export type DuplicateCategory =
  | 'video'
  | 'image'
  | 'archive'
  | 'installer'
  | 'document'
  | 'other';

export const DUPLICATE_CATEGORY_LABELS: Record<'all' | DuplicateCategory, string> = {
  all: '全部',
  video: '视频',
  image: '图片',
  archive: '压缩包',
  installer: '安装包',
  document: '文档',
  other: '其他',
};

export type SelectionStrategy =
  | 'keep_oldest'
  | 'keep_newest'
  | 'keep_shortest_path'
  | 'clear';

const VIDEO_EXTS = new Set(['mp4', 'mkv', 'mov', 'avi', 'wmv', 'flv', 'webm', 'm4v', 'mpg', 'mpeg', 'ts']);
const IMAGE_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'tiff', 'tif', 'heic', 'heif', 'svg', 'raw', 'cr2', 'nef', 'psd']);
const ARCHIVE_EXTS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'zst', 'iso', 'cab']);
const INSTALLER_EXTS = new Set(['exe', 'msi', 'msix', 'appx', 'dmg', 'pkg', 'deb', 'rpm', 'apk', 'appimage']);
const DOCUMENT_EXTS = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'md', 'csv', 'rtf', 'epub', 'odt', 'ods']);

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export const scanDuplicateFiles = (request: DuplicateScanRequest) =>
  isTauriRuntime()
    ? invoke<DuplicateScanResult>('scan_duplicate_files', { request })
    : Promise.reject(new Error('当前为浏览器预览模式，无法扫描本地重复文件'));

export const cancelDuplicateScan = () =>
  isTauriRuntime()
    ? invoke<void>('cancel_duplicate_scan')
    : Promise.resolve();

export const trashDuplicateFiles = (groups: TrashDuplicateGroupPayload[]) =>
  isTauriRuntime()
    ? invoke<TrashDuplicateResult>('trash_duplicate_files', { groups })
    : Promise.reject(new Error('当前为浏览器预览模式，无法移入回收站'));

export const onDuplicateScanProgress = (
  handler: (progress: DuplicateScanProgress) => void,
): Promise<UnlistenFn> =>
  isTauriRuntime()
    ? listen<DuplicateScanProgress>(DUPLICATE_SCAN_PROGRESS_EVENT, (e) => handler(e.payload))
    : Promise.resolve(() => {});

function extractExt(extOrPath: string): string {
  const clean = extOrPath.trim().toLowerCase();
  if (!clean) return '';
  if (!clean.includes('.') && !clean.includes('/') && !clean.includes('\\')) {
    return clean;
  }
  const base = clean.split(/[\\/]/).pop() ?? clean;
  const dot = base.lastIndexOf('.');
  if (dot <= 0 || dot === base.length - 1) return '';
  return base.slice(dot + 1);
}

export function classifyDuplicateCategory(extOrPath: string): DuplicateCategory {
  const ext = extractExt(extOrPath);
  if (VIDEO_EXTS.has(ext)) return 'video';
  if (IMAGE_EXTS.has(ext)) return 'image';
  if (ARCHIVE_EXTS.has(ext)) return 'archive';
  if (INSTALLER_EXTS.has(ext)) return 'installer';
  if (DOCUMENT_EXTS.has(ext)) return 'document';
  return 'other';
}

export function getGroupCategory(group: DuplicateGroup): DuplicateCategory {
  const sample = group.files[0];
  if (!sample) return 'other';
  return classifyDuplicateCategory(sample.extension || sample.name || sample.path);
}

export function filterDuplicateGroups(
  groups: readonly DuplicateGroup[],
  category: 'all' | DuplicateCategory,
): DuplicateGroup[] {
  if (category === 'all') return [...groups];
  return groups.filter((g) => getGroupCategory(g) === category);
}

export function countGroupsByCategory(
  groups: readonly DuplicateGroup[],
): Record<'all' | DuplicateCategory, number> {
  const counts: Record<'all' | DuplicateCategory, number> = {
    all: groups.length,
    video: 0,
    image: 0,
    archive: 0,
    installer: 0,
    document: 0,
    other: 0,
  };
  for (const group of groups) {
    counts[getGroupCategory(group)] += 1;
  }
  return counts;
}

function normalizedDisplayLength(filePath: string): number {
  return stripExtendedPrefix(filePath).length;
}

function compareByPathTieBreaker(a: DuplicateFileEntry, b: DuplicateFileEntry): number {
  const lenDiff = normalizedDisplayLength(a.path) - normalizedDisplayLength(b.path);
  if (lenDiff !== 0) return lenDiff;
  return stripExtendedPrefix(a.path).localeCompare(stripExtendedPrefix(b.path));
}

function pickKeeper(
  files: readonly DuplicateFileEntry[],
  strategy: Exclude<SelectionStrategy, 'clear'>,
): DuplicateFileEntry {
  const sorted = [...files].sort((a, b) => {
    if (strategy === 'keep_oldest') {
      const timeDiff = a.modifiedMs - b.modifiedMs;
      if (timeDiff !== 0) return timeDiff;
      return compareByPathTieBreaker(a, b);
    }
    if (strategy === 'keep_newest') {
      const timeDiff = b.modifiedMs - a.modifiedMs;
      if (timeDiff !== 0) return timeDiff;
      return compareByPathTieBreaker(a, b);
    }
    const lenDiff = compareByPathTieBreaker(a, b);
    if (lenDiff !== 0) return lenDiff;
    return a.modifiedMs - b.modifiedMs;
  });
  return sorted[0];
}

export function getFileSafetyTier(file: DuplicateFileEntry): DuplicateSafetyTier {
  return file.safetyTier ?? 'safe';
}

export function getGroupSafetyTier(group: DuplicateGroup): DuplicateSafetyTier {
  if (group.safetyTier) return group.safetyTier;
  let tier: DuplicateSafetyTier = 'safe';
  for (const file of group.files) {
    const fTier = getFileSafetyTier(file);
    if (fTier === 'protected') return 'protected';
    if (fTier === 'caution') tier = 'caution';
  }
  return tier;
}

export function applySelectionStrategy(
  groups: readonly DuplicateGroup[],
  strategy: SelectionStrategy,
): Set<string> {
  const selected = new Set<string>();
  if (strategy === 'clear') return selected;

  for (const group of groups) {
    // Only auto-select files explicitly verified as `safe`, and require >= 2 safe copies
    // so Smart Select never touches program/caution files and always keeps >= 1 safe personal copy.
    const safeFiles = group.files.filter((f) => getFileSafetyTier(f) === 'safe');
    if (safeFiles.length < 2) continue;
    const keeper = pickKeeper(safeFiles, strategy);
    for (const file of safeFiles) {
      if (file.path !== keeper.path) {
        selected.add(file.path);
      }
    }
  }
  return selected;
}

export function countSmartSkippedGroups(groups: readonly DuplicateGroup[]): number {
  let skipped = 0;
  for (const group of groups) {
    const safeCount = group.files.filter((f) => getFileSafetyTier(f) === 'safe').length;
    if (safeCount < 2) {
      skipped += 1;
    }
  }
  return skipped;
}

export function isAllSelectedInGroup(
  group: DuplicateGroup,
  selectedPaths: ReadonlySet<string>,
): boolean {
  if (group.files.length === 0) return false;
  return group.files.every((file) => selectedPaths.has(file.path));
}

export function isLastUnselectedInGroup(
  group: DuplicateGroup,
  filePath: string,
  selectedPaths: ReadonlySet<string>,
): boolean {
  if (selectedPaths.has(filePath)) return false;
  let unselectedCount = 0;
  for (const file of group.files) {
    if (!selectedPaths.has(file.path)) {
      unselectedCount += 1;
    }
  }
  return unselectedCount <= 1;
}

export function isFileSelectionLocked(
  file: DuplicateFileEntry,
  lockProtected: boolean,
): boolean {
  return lockProtected && getFileSafetyTier(file) === 'protected';
}

export function canToggleFileSelection(
  group: DuplicateGroup,
  filePath: string,
  selectedPaths: ReadonlySet<string>,
  lockProtected = true,
): boolean {
  if (selectedPaths.has(filePath)) return true;
  const target = group.files.find((f) => f.path === filePath);
  if (target && isFileSelectionLocked(target, lockProtected)) {
    return false;
  }
  return true;
}

export function toggleFileSelection(
  group: DuplicateGroup,
  filePath: string,
  selectedPaths: ReadonlySet<string>,
  lockProtected = true,
): Set<string> {
  const next = new Set(selectedPaths);
  if (next.has(filePath)) {
    next.delete(filePath);
    return next;
  }
  const target = group.files.find((f) => f.path === filePath);
  if (target && isFileSelectionLocked(target, lockProtected)) {
    return next;
  }
  next.add(filePath);
  return next;
}

export interface DuplicateSelectionRiskSummary {
  deleteAllGroupCount: number;
  protectedFileCount: number;
  cautionFileCount: number;
}

export function summarizeSelectionRisk(
  groups: readonly DuplicateGroup[],
  selectedPaths: ReadonlySet<string>,
): DuplicateSelectionRiskSummary {
  let deleteAllGroupCount = 0;
  let protectedFileCount = 0;
  let cautionFileCount = 0;

  for (const group of groups) {
    let selectedInGroup = 0;
    for (const file of group.files) {
      if (!selectedPaths.has(file.path)) continue;
      selectedInGroup += 1;
      const tier = getFileSafetyTier(file);
      if (tier === 'protected') protectedFileCount += 1;
      else if (tier === 'caution') cautionFileCount += 1;
    }
    if (group.files.length > 0 && selectedInGroup === group.files.length) {
      deleteAllGroupCount += 1;
    }
  }

  return {
    deleteAllGroupCount,
    protectedFileCount,
    cautionFileCount,
  };
}

export interface DuplicateSummary {
  groupCount: number;
  redundantFileCount: number;
  reclaimableBytes: number;
  selectedFileCount: number;
  selectedBytes: number;
}

export function summarizeDuplicates(
  groups: readonly DuplicateGroup[],
  selectedPaths: ReadonlySet<string>,
  lockProtected = false,
): DuplicateSummary {
  let redundantFileCount = 0;
  let reclaimableBytes = 0;
  let selectedFileCount = 0;
  let selectedBytes = 0;

  for (const group of groups) {
    const maxRedundant = Math.max(0, group.files.length - 1);
    const redundant = lockProtected
      ? Math.min(
          maxRedundant,
          group.files.filter((f) => getFileSafetyTier(f) !== 'protected').length,
        )
      : maxRedundant;
    redundantFileCount += redundant;
    reclaimableBytes += group.sizeBytes * redundant;
    for (const file of group.files) {
      if (selectedPaths.has(file.path)) {
        selectedFileCount += 1;
        selectedBytes += file.sizeBytes;
      }
    }
  }

  return {
    groupCount: groups.length,
    redundantFileCount,
    reclaimableBytes,
    selectedFileCount,
    selectedBytes,
  };
}

export function buildTrashPayload(
  groups: readonly DuplicateGroup[],
  selectedPaths: ReadonlySet<string>,
): TrashDuplicateGroupPayload[] {
  const payloads: TrashDuplicateGroupPayload[] = [];
  for (const group of groups) {
    const deletePaths: string[] = [];
    const keepPaths: string[] = [];
    for (const file of group.files) {
      if (selectedPaths.has(file.path)) {
        deletePaths.push(file.path);
      } else {
        keepPaths.push(file.path);
      }
    }
    if (deletePaths.length === 0) continue;
    const allowDeleteAll = keepPaths.length === 0 && deletePaths.length === group.files.length;
    if (keepPaths.length === 0 && !allowDeleteAll) continue;
    payloads.push({
      groupId: group.id,
      expectedSizeBytes: group.sizeBytes,
      expectedHash: group.fullHash,
      keepPaths,
      deletePaths,
      allowDeleteAll,
    });
  }
  return payloads;
}

export function pruneTrashedFromGroups(
  groups: readonly DuplicateGroup[],
  trashedPaths: readonly string[],
  lockProtected = false,
): DuplicateGroup[] {
  if (trashedPaths.length === 0) return [...groups];
  const trashedKeys = new Set(trashedPaths.map((p) => pathKey(p)));
  const updated: DuplicateGroup[] = [];

  for (const group of groups) {
    const remaining = group.files.filter((f) => !trashedKeys.has(pathKey(f.path)));
    if (remaining.length < 2) continue;
    const nonProtected = remaining.filter((f) => getFileSafetyTier(f) !== 'protected').length;
    if (lockProtected && nonProtected === 0) continue;
    const reclaimableCopies = lockProtected
      ? Math.min(remaining.length - 1, nonProtected)
      : remaining.length - 1;
    updated.push({
      ...group,
      files: remaining,
      reclaimableBytes: group.sizeBytes * reclaimableCopies,
    });
  }

  updated.sort((a, b) => b.reclaimableBytes - a.reclaimableBytes || b.sizeBytes - a.sizeBytes);
  return updated;
}

export function summarizeTrashFailures(
  failedItems: readonly TrashDuplicateFailure[],
): string {
  const counts = new Map<string, number>();
  for (const item of failedItems) {
    const reason = item.reason.trim() || '部分文件未能移入回收站';
    counts.set(reason, (counts.get(reason) ?? 0) + 1);
  }
  let topReason = '部分文件未能移入回收站';
  let topCount = 0;
  for (const [reason, count] of counts) {
    if (count > topCount) {
      topReason = reason;
      topCount = count;
    }
  }
  if (failedItems.length <= 1) {
    return `有 1 项未能移入回收站：${topReason}`;
  }
  if (counts.size === 1) {
    return `有 ${failedItems.length} 项未能移入回收站，主要原因：${topReason}`;
  }
  const others = failedItems.length - topCount;
  return `有 ${failedItems.length} 项未能移入回收站，主要原因：${topReason}（另有 ${others} 项因其他原因失败）`;
}

export function formatPhaseLabel(phase: DuplicateScanPhase): string {
  switch (phase) {
    case 'traversing':
      return '遍历文件中…';
    case 'partialHashing':
      return '首中尾指纹快速比对…';
    case 'fullHashing':
      return '全量 SHA-256 校验…';
    case 'done':
      return '扫描完成';
  }
}
