import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { getCurrentWindow, type CloseRequestedEvent } from '@tauri-apps/api/window';
import { open } from '@tauri-apps/plugin-dialog';
import type { CleanRule } from '../types';
import type {
  AuditLogEntry,
  CleanReport,
  CleanRequest,
  CloseProcessReport,
  DirBrowseResult,
  DriveInfo,
  IgnoreProjectInput,
  IgnoredProjectEntry,
  JournalRecoveryReport,
  LockingProcess,
  MigrationCandidate,
  MigrationHealthEntry,
  MigrationProgress,
  MigrationRecord,
  MigrationRequest,
  RuntimeOS,
  ScanResult,
} from '../types/contract';

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

const tauriOr = <T,>(fallback: T, cmd: string, args?: Record<string, unknown>): Promise<T> =>
  isTauriRuntime() ? invoke<T>(cmd, args) : Promise.resolve(fallback);

const tauriStrict = <T,>(previewErr: string, cmd: string, args?: Record<string, unknown>): Promise<T> =>
  isTauriRuntime() ? invoke<T>(cmd, args) : Promise.reject(new Error(previewErr));

const tauriListen = <T,>(event: string, handler: (payload: T) => void): Promise<UnlistenFn> =>
  isTauriRuntime() ? listen<T>(event, (e) => handler(e.payload)) : Promise.resolve(() => {});

export const getRuntimeOS = () => invoke<RuntimeOS>('get_runtime_os');
export const scanWorkspace = (path: string) => invoke<ScanResult>('scan_workspace', { path });
export const cleanItems = (request: CleanRequest) => invoke<CleanReport>('clean_items', { request });
export const getAuditLogs = (limit?: number) => invoke<AuditLogEntry[]>('get_audit_logs', { limit });

export const listSubdirectories = (path?: string) =>
  tauriOr<DirBrowseResult>(
    { resolvedPath: path?.trim() ?? '', homeDir: null, entries: [], truncated: false },
    'list_subdirectories',
    { path: path?.trim() || null },
  );

export const resolveExistingDir = (path?: string) => {
  const normalized = path?.trim() || null;
  return tauriOr<string | null>(normalized, 'resolve_existing_dir', { path: normalized });
};

export const openInFileManager = (path?: string) =>
  tauriStrict<void>('当前为浏览器预览模式，无法在系统文件管理器中打开目录', 'open_in_file_manager', {
    path: path?.trim() || null,
  });

export const getIgnoredProjects = () => tauriOr<IgnoredProjectEntry[]>([], 'get_ignored_projects');
export const ignoreProjects = (projects: IgnoreProjectInput[]) =>
  tauriOr<IgnoredProjectEntry[]>([], 'ignore_projects', { projects });
export const restoreIgnoredProjects = (paths: string[]) =>
  tauriOr<IgnoredProjectEntry[]>([], 'restore_ignored_projects', { paths });
export const openAppDataDir = () =>
  tauriStrict<void>('当前为浏览器预览模式，无法打开本地数据目录', 'open_app_data_dir');
export const clearAuditLogs = () => tauriOr<void>(undefined, 'clear_audit_logs');

/** Legacy v0.1 rules command; callers must fall back to a static list if unavailable. */
export const getRules = () => invoke<CleanRule[]>('get_rules');

// ---------------------------------------------------------------------------
// Software Migration (M2) IPC Wrappers
// ---------------------------------------------------------------------------

export const MIGRATION_PROGRESS_EVENT = 'migration://progress';
export const USER_CANCELLED_UAC_CODE = 'USER_CANCELLED_UAC';

export const isUserCancelledUacError = (message: string) => message.includes(USER_CANCELLED_UAC_CODE);

export const listMigrationDrives = () => tauriOr<DriveInfo[]>([], 'list_migration_drives');
export const scanCommonMigrationTargets = () =>
  tauriOr<MigrationCandidate[]>([], 'scan_common_migration_targets');
export const scanAdvancedMigrationTargets = () =>
  tauriOr<MigrationCandidate[]>([], 'scan_advanced_migration_targets');
export const inspectCustomMigrationTarget = (path: string) =>
  tauriStrict<MigrationCandidate>('当前为浏览器预览模式，无法体检本地目录', 'inspect_custom_migration_target', { path });
export const checkMigrationLocks = (sourcePath: string) =>
  tauriOr<LockingProcess[]>([], 'check_migration_locks', { sourcePath });
export const closeMigrationLocks = (pids: number[], force: boolean) =>
  tauriStrict<CloseProcessReport>('当前为浏览器预览模式，无法关闭本地占用进程', 'close_migration_locks', { pids, force });
export const runDirectoryMigration = (req: MigrationRequest) =>
  tauriStrict<MigrationRecord>('当前为浏览器预览模式，无法执行软件搬家', 'run_directory_migration', { req });
export const cancelActiveMigration = () => tauriOr<void>(undefined, 'cancel_active_migration');
export const listMigratedRecords = () => tauriOr<MigrationHealthEntry[]>([], 'list_migrated_records');
export const restoreMigratedRecord = (recordId: string) =>
  tauriStrict<void>('当前为浏览器预览模式，无法还原已搬家软件', 'restore_migrated_record', { recordId });
export const removeOrphanMigrationRecord = (recordId: string, removeDanglingJunction: boolean) =>
  tauriOr<void>(undefined, 'remove_orphan_migration_record', { recordId, removeDanglingJunction });
export const checkAndRecoverMigrationJournal = () =>
  tauriOr<JournalRecoveryReport | null>(null, 'check_and_recover_migration_journal');
export const recoverAdminMigrationJournal = () =>
  tauriStrict<JournalRecoveryReport>('当前为浏览器预览模式，无法执行管理员权限恢复', 'recover_admin_migration_journal');

export const onMigrationProgress = (handler: (progress: MigrationProgress) => void) =>
  tauriListen<MigrationProgress>(MIGRATION_PROGRESS_EVENT, handler);

export function onWindowCloseRequested(
  handler: (event: CloseRequestedEvent) => void | Promise<void>,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return Promise.resolve(() => {});
  }
  try {
    return getCurrentWindow().onCloseRequested(handler);
  } catch {
    return Promise.resolve(() => {});
  }
}

export async function pickDirectory(options?: {
  title?: string;
  defaultPath?: string;
}): Promise<string | null> {
  if (!isTauriRuntime()) {
    throw new Error('当前为浏览器预览模式，无法打开系统目录选择器');
  }
  const selected = await open({
    directory: true,
    multiple: false,
    title: options?.title,
    defaultPath: options?.defaultPath?.trim() || undefined,
  });
  return typeof selected === 'string' && selected.trim() ? selected : null;
}

// ---------------------------------------------------------------------------
// Windows Basic Cleanup ("一键清理") IPC Wrappers & Pure Helpers
// ---------------------------------------------------------------------------

export interface FixedDrivesInfo {
  drives: string[];
  defaultDrive: string | null;
}

export interface BasicCleanupItem {
  id: string;
  label: string;
  description: string;
  defaultChecked: boolean;
  riskNote: string | null;
  availableOnDrive: boolean;
  resolvedDrive: string | null;
  bytes: number;
  fileCount: number;
  runningProcesses: string[];
  note: string | null;
}

export const BASIC_CLEANUP_ALL_DRIVES = 'ALL';

export interface DriveRecycleBinInfo {
  drive: string;
  sizeBytes: number;
  itemCount: number;
}

export interface BasicCleanupScanResult {
  drives: string[];
  items: BasicCleanupItem[];
  recycleBinByDrive: DriveRecycleBinInfo[];
}

export interface BasicCleanupItemRunResult {
  id: string;
  label: string;
  freedBytes: number;
  deletedFiles: number;
  skippedFiles: number;
  skippedReason: string | null;
}

export interface BasicCleanupRunResult {
  recycleBinDrive: string | null;
  freedBytes: number;
  deletedFiles: number;
  skippedFiles: number;
  items: BasicCleanupItemRunResult[];
}

export const listFixedDrives = () =>
  tauriOr<FixedDrivesInfo>({ drives: [], defaultDrive: null }, 'list_fixed_drives');
export const scanBasicCleanup = () =>
  tauriOr<BasicCleanupScanResult>({ drives: [], items: [], recycleBinByDrive: [] }, 'scan_basic_cleanup');
export const runBasicCleanup = (itemIds: string[], recycleBinDrive: string | null) =>
  tauriStrict<BasicCleanupRunResult>('当前为浏览器预览模式，无法执行一键清理', 'run_basic_cleanup', {
    itemIds,
    recycleBinDrive,
  });

function normalizeDriveKey(drive: string | null | undefined): string {
  return (drive ?? '').trim().toUpperCase();
}

/** Formats non-empty per-drive Recycle Bin entries (e.g. `C:\ 12 MB · D:\ 593 MB`). */
export function formatRecycleBinDriveBreakdown(
  recycleBinByDrive: ReadonlyArray<DriveRecycleBinInfo>,
): string | null {
  const nonEmpty = recycleBinByDrive.filter((entry) => entry.sizeBytes > 0 || entry.itemCount > 0);
  if (nonEmpty.length === 0) return null;
  return nonEmpty
    .map((entry) => `${entry.drive} ${formatBasicCleanupBytes(entry.sizeBytes)}`)
    .join(' · ');
}

/** Projects full-machine scan items for the selected drive filter without re-scanning. */
export function projectBasicCleanupItemsForFilter(
  scan: BasicCleanupScanResult,
  driveFilter: string,
): BasicCleanupItem[] {
  const isAll = !driveFilter || driveFilter.toUpperCase() === BASIC_CLEANUP_ALL_DRIVES;
  const targetKey = normalizeDriveKey(driveFilter);

  if (isAll) {
    const hasPerDrive = scan.recycleBinByDrive.length > 0;
    const totalRbBytes = scan.recycleBinByDrive.reduce(
      (sum, entry) => sum + Math.max(0, entry.sizeBytes),
      0,
    );
    const totalRbItems = scan.recycleBinByDrive.reduce(
      (sum, entry) => sum + Math.max(0, entry.itemCount),
      0,
    );
    const breakdown = formatRecycleBinDriveBreakdown(scan.recycleBinByDrive);

    return scan.items.map((item) => {
      if (item.id !== 'recycle_bin') return item;
      return {
        ...item,
        description: '清空全部盘符的 Windows 回收站',
        riskNote: '清空全部盘符的回收站后通常难以恢复。',
        bytes: hasPerDrive ? totalRbBytes : item.bytes,
        fileCount: hasPerDrive ? totalRbItems : item.fileCount,
        note: breakdown ?? item.note,
      };
    });
  }

  return scan.items.flatMap((item) => {
    if (item.id === 'recycle_bin') {
      const matched = scan.recycleBinByDrive.find(
        (entry) => normalizeDriveKey(entry.drive) === targetKey,
      );
      return [
        {
          ...item,
          availableOnDrive: true,
          resolvedDrive: driveFilter,
          description: `清空 ${driveFilter} 的 Windows 回收站`,
          riskNote: `清空 ${driveFilter} 的回收站后通常难以恢复。`,
          bytes: matched ? Math.max(0, matched.sizeBytes) : 0,
          fileCount: matched ? Math.max(0, matched.itemCount) : 0,
          note: null,
        },
      ];
    }

    if (normalizeDriveKey(item.resolvedDrive) !== targetKey) {
      return [];
    }
    return [item];
  });
}

export interface BasicCleanupExecutionPlan {
  visibleItems: BasicCleanupItem[];
  visibleCheckedIds: string[];
  selectedBytes: number;
  recycleBinDrive: string | null;
  recycleBinSelected: boolean;
  recycleBinBytes: number;
  recycleBinFileCount: number;
}

/** Builds the WYSIWYG ("所见即所清") execution plan for the active drive filter. */
export function buildBasicCleanupExecutionPlan(
  scan: BasicCleanupScanResult,
  driveFilter: string,
  checkedIds: ReadonlyArray<string>,
): BasicCleanupExecutionPlan {
  const isAll = !driveFilter || driveFilter.toUpperCase() === BASIC_CLEANUP_ALL_DRIVES;
  const visibleItems = projectBasicCleanupItemsForFilter(scan, driveFilter);
  const checkedSet = new Set(checkedIds);

  const visibleCheckedIds = visibleItems
    .filter((item) => item.availableOnDrive && checkedSet.has(item.id))
    .map((item) => item.id);
  const visibleCheckedSet = new Set(visibleCheckedIds);

  const selectedBytes = visibleItems.reduce((sum, item) => {
    if (!item.availableOnDrive || !visibleCheckedSet.has(item.id)) return sum;
    return sum + Math.max(0, item.bytes);
  }, 0);

  const rbItem = visibleItems.find((item) => item.id === 'recycle_bin');
  return {
    visibleItems,
    visibleCheckedIds,
    selectedBytes,
    recycleBinDrive: isAll ? null : driveFilter,
    recycleBinSelected: visibleCheckedSet.has('recycle_bin'),
    recycleBinBytes: rbItem ? Math.max(0, rbItem.bytes) : 0,
    recycleBinFileCount: rbItem ? Math.max(0, rbItem.fileCount) : 0,
  };
}

/** Returns default checked IDs for a scan result (only items available on the selected drive). */
export function getDefaultBasicCleanupCheckedIds(
  items: ReadonlyArray<BasicCleanupItem>,
): string[] {
  return items
    .filter((item) => item.availableOnDrive && item.defaultChecked)
    .map((item) => item.id);
}

/** Filters existing checked IDs after a drive switch or rescan, auto-unchecking unavailable items. */
export function reconcileBasicCleanupCheckedIds(
  prevChecked: ReadonlyArray<string>,
  items: ReadonlyArray<BasicCleanupItem>,
  applyDefaults = false,
): string[] {
  if (applyDefaults) {
    return getDefaultBasicCleanupCheckedIds(items);
  }
  const prevSet = new Set(prevChecked);
  return items
    .filter((item) => item.availableOnDrive && prevSet.has(item.id))
    .map((item) => item.id);
}

/** Computes total reclaimable bytes across items that are both available on drive and checked. */
export function calcBasicCleanupSelectedBytes(
  items: ReadonlyArray<BasicCleanupItem>,
  checkedIds: ReadonlyArray<string>,
): number {
  const checkedSet = new Set(checkedIds);
  return items.reduce((sum, item) => {
    if (!item.availableOnDrive || !checkedSet.has(item.id)) return sum;
    return sum + Math.max(0, item.bytes);
  }, 0);
}

export function formatBasicCleanupBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  if (unitIndex === 0) return `${Math.round(value)} B`;
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[unitIndex]}`;
}

/** Formats the cleanup completion summary including skipped in-use file count. */
export function formatBasicCleanupResultSummary(result: BasicCleanupRunResult): string {
  const freed = formatBasicCleanupBytes(result.freedBytes);
  if (result.skippedFiles > 0) {
    return `已释放 ${freed}，跳过 ${result.skippedFiles} 个正在使用的文件`;
  }
  if (result.deletedFiles > 0 || result.freedBytes > 0) {
    return `已释放 ${freed}，跳过 0 个正在使用的文件`;
  }
  return `已释放 0 B，跳过 0 个正在使用的文件`;
}

// ---------------------------------------------------------------------------
// Windows Memory Release ("内存释放") IPC Wrappers & Pure Helpers
// ---------------------------------------------------------------------------

export interface MemorySnapshot {
  totalBytes: number;
  usedBytes: number;
  availableBytes: number;
  systemCacheBytes: number;
  usagePercent: number;
  supported: boolean;
}

export interface MemoryTrimResult {
  beforeUsedBytes: number;
  afterUsedBytes: number;
  beforeAvailableBytes: number;
  afterAvailableBytes: number;
  totalBytes: number;
  freedBytes: number;
  trimmedProcessCount: number;
  skippedProcessCount: number;
  protectedProcessCount: number;
  afterSnapshot: MemorySnapshot;
}

export const MEMORY_TRIM_PROGRESS_EVENT = 'memory-trim-progress';
export const MEMORY_TRIM_MEANINGFUL_BYTES = 10 * 1024 * 1024;
export const MEMORY_PROTECTED_STORAGE_KEY = 'reposlim.memoryProtectedProcesses';
export const QUICK_PROTECT_PROCESS_PRESETS = [
  'javaw.exe',
  'obs64.exe',
  'steamwebhelper.exe',
] as const;

export const getMemorySnapshot = () =>
  tauriOr<MemorySnapshot>(
    { totalBytes: 0, usedBytes: 0, availableBytes: 0, systemCacheBytes: 0, usagePercent: 0, supported: false },
    'get_memory_snapshot',
  );
export const trimMemory = (protectedProcesses: string[]) =>
  tauriStrict<MemoryTrimResult>('当前为浏览器预览模式，无法执行内存释放', 'trim_memory', { protectedProcesses });
export const onMemoryTrimProgress = (handler: (snapshot: MemorySnapshot) => void) =>
  tauriListen<MemorySnapshot>(MEMORY_TRIM_PROGRESS_EVENT, handler);

/** Normalizes a process name input to lowercase `<name>.exe`, returning null if empty. */
export function normalizeProtectedProcessInput(raw: string): string | null {
  const lower = raw.trim().toLowerCase();
  const stem = (lower.endsWith('.exe') ? lower.slice(0, -4) : lower).trim();
  if (!stem) return null;
  return `${stem}.exe`;
}

/** Normalizes and deduplicates a protected process list while preserving order. */
export function sanitizeProtectedProcessList(list: ReadonlyArray<string>): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of list) {
    const normalized = normalizeProtectedProcessInput(item);
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    result.push(normalized);
  }
  return result;
}

export function addProtectedProcess(
  list: ReadonlyArray<string>,
  rawInput: string,
): { list: string[]; added: string | null; reason?: 'empty' | 'duplicate' } {
  const sanitized = sanitizeProtectedProcessList(list);
  const normalized = normalizeProtectedProcessInput(rawInput);
  if (!normalized) {
    return { list: sanitized, added: null, reason: 'empty' };
  }
  if (sanitized.includes(normalized)) {
    return { list: sanitized, added: null, reason: 'duplicate' };
  }
  return { list: [...sanitized, normalized], added: normalized };
}

export function removeProtectedProcess(
  list: ReadonlyArray<string>,
  target: string,
): string[] {
  const normalizedTarget = normalizeProtectedProcessInput(target);
  if (!normalizedTarget) return sanitizeProtectedProcessList(list);
  return sanitizeProtectedProcessList(list).filter((item) => item !== normalizedTarget);
}

export function loadProtectedProcesses(
  storage?: Pick<Storage, 'getItem'> | null,
): string[] {
  const store =
    storage !== undefined ? storage : typeof window !== 'undefined' ? window.localStorage : null;
  if (!store) return [];
  try {
    const raw = store.getItem(MEMORY_PROTECTED_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return sanitizeProtectedProcessList(
      parsed.filter((entry): entry is string => typeof entry === 'string'),
    );
  } catch {
    return [];
  }
}

export function saveProtectedProcesses(
  list: ReadonlyArray<string>,
  storage?: Pick<Storage, 'setItem'> | null,
): string[] {
  const sanitized = sanitizeProtectedProcessList(list);
  const store =
    storage !== undefined ? storage : typeof window !== 'undefined' ? window.localStorage : null;
  if (!store) return sanitized;
  try {
    store.setItem(MEMORY_PROTECTED_STORAGE_KEY, JSON.stringify(sanitized));
  } catch {
    /* ignore storage quota or privacy-mode errors */
  }
  return sanitized;
}

export function formatMemoryBytes(bytes: number): string {
  return formatBasicCleanupBytes(bytes);
}

/** Formats honest before/after feedback for a working-set trim result. */
export function formatMemoryTrimFeedback(result: MemoryTrimResult): {
  meaningful: boolean;
  message: string;
} {
  if (result.freedBytes >= MEMORY_TRIM_MEANINGFUL_BYTES) {
    return {
      meaningful: true,
      message: `已用 ${formatMemoryBytes(result.beforeUsedBytes)} → ${formatMemoryBytes(result.afterUsedBytes)}，本次腾出约 ${formatMemoryBytes(result.freedBytes)}（已整理 ${result.trimmedProcessCount} 个后台进程）`,
    };
  }
  return {
    meaningful: false,
    message: `当前内存已较空闲，暂无明显可回收空间（已整理 ${result.trimmedProcessCount} 个后台进程）`,
  };
}

// ---------------------------------------------------------------------------
// Cross-Platform Space Analyzer ("空间分析") IPC Wrappers & Pure Helpers
// ---------------------------------------------------------------------------

const SPACE_SCAN_PROGRESS_EVENT = 'space-scan-progress';

export type SpaceCleanupSubTab = 'basic' | 'devCache' | 'analyzer';

export interface SpaceScanProgress {
  scannedFiles: number;
  scannedBytes: number;
  skippedCount: number;
  currentPath: string;
}

export interface SpaceScanSummary {
  rootPath: string;
  totalSize: number;
  totalFiles: number;
  skippedCount: number;
  elapsedMs: number;
  cancelled: boolean;
}

export interface SpaceBreadcrumb {
  name: string;
  path: string;
}

export interface SpaceItemEntry {
  path: string;
  name: string;
  size: number;
  fileCount: number;
  isDir: boolean;
  isLink: boolean;
  isProtected: boolean;
  canTrash: boolean;
  canMigrate: boolean;
}

export interface SpaceChildrenView {
  rootPath: string;
  currentPath: string;
  currentSize: number;
  currentFileCount: number;
  breadcrumbs: SpaceBreadcrumb[];
  items: SpaceItemEntry[];
}

export interface TopFileEntry {
  path: string;
  name: string;
  parentPath: string;
  size: number;
  canTrash: boolean;
}

export interface SpaceTrashResult {
  trashedPath: string;
  freedBytes: number;
  removedFiles: number;
  view: SpaceChildrenView;
}

export const startSpaceScan = (targetPath: string) =>
  tauriStrict<SpaceScanSummary>('当前为浏览器预览模式，无法执行空间扫描', 'start_space_scan', { targetPath });
export const cancelSpaceScan = () => tauriOr<void>(undefined, 'cancel_space_scan');
export const getSpaceChildren = (dirPath?: string | null) =>
  tauriStrict<SpaceChildrenView>('当前为浏览器预览模式，无法读取空间分析目录', 'get_space_children', {
    dirPath: dirPath?.trim() || null,
  });
export const getSpaceTopFiles = () => tauriOr<TopFileEntry[]>([], 'get_space_top_files');
export const trashSpaceItem = (path: string) =>
  tauriStrict<SpaceTrashResult>('当前为浏览器预览模式，无法移入回收站', 'trash_space_item', { path });
export const onSpaceScanProgress = (handler: (progress: SpaceScanProgress) => void) =>
  tauriListen<SpaceScanProgress>(SPACE_SCAN_PROGRESS_EVENT, handler);

/** Returns the default sub-tab inside SpaceCleanupHub for the current OS. */
export function getDefaultSpaceCleanupTab(os: RuntimeOS): SpaceCleanupSubTab {
  return os === 'windows' ? 'basic' : 'devCache';
}

/** Calculates a clamped 0..100 percentage of `itemBytes` relative to `parentBytes`. */
export function calcSpaceSharePercent(itemBytes: number, parentBytes: number): number {
  if (!Number.isFinite(itemBytes) || !Number.isFinite(parentBytes) || parentBytes <= 0 || itemBytes <= 0) {
    return 0;
  }
  const pct = (itemBytes / parentBytes) * 100;
  return Math.max(0, Math.min(100, pct));
}

function normalizeBreadcrumbPath(raw: string): { display: string; isWindows: boolean } {
  let clean = raw.trim();
  if (clean.startsWith('\\\\?\\UNC\\')) {
    clean = `\\\\${clean.slice(8)}`;
  } else if (clean.startsWith('\\\\?\\')) {
    clean = clean.slice(4);
  }
  const isWindows = /^[a-zA-Z]:/.test(clean) || clean.includes('\\');
  if (isWindows) {
    clean = clean.replace(/\//g, '\\');
    if (/^[a-zA-Z]:$/.test(clean)) {
      return { display: `${clean}\\`, isWindows: true };
    }
    const trimmed = clean.replace(/\\+$/, '');
    if (/^[a-zA-Z]:$/.test(trimmed)) {
      return { display: `${trimmed}\\`, isWindows: true };
    }
    return { display: trimmed, isWindows: true };
  }
  if (clean === '/') return { display: '/', isWindows: false };
  const trimmed = clean.replace(/\/+$/, '');
  return { display: trimmed || '/', isWindows: false };
}

/** Splits `currentPath` relative to `rootPath` into clickable breadcrumb entries. */
export function buildSpaceBreadcrumbs(rootPath: string, currentPath: string): SpaceBreadcrumb[] {
  const root = normalizeBreadcrumbPath(rootPath);
  const curr = normalizeBreadcrumbPath(currentPath);
  if (!root.display) return [];

  const sep = root.isWindows ? '\\' : '/';
  const rootLabel =
    root.display === '/' || /^[a-zA-Z]:\\$/.test(root.display)
      ? root.display
      : root.display.split(sep).filter(Boolean).pop() || root.display;

  const rootNorm = root.isWindows ? root.display.toLowerCase() : root.display;
  const currNorm = curr.isWindows ? curr.display.toLowerCase() : curr.display;

  const crumbs: SpaceBreadcrumb[] = [{ name: rootLabel, path: root.display }];
  if (!curr.display || currNorm === rootNorm) {
    return crumbs;
  }

  const prefix = rootNorm.endsWith(sep) ? rootNorm : `${rootNorm}${sep}`;
  if (!currNorm.startsWith(prefix)) {
    return crumbs;
  }

  const relative = curr.display.slice(prefix.length);
  const segments = relative.split(sep).filter(Boolean);
  let acc = root.display.endsWith(sep) ? root.display.slice(0, -1) : root.display;
  for (const seg of segments) {
    acc = `${acc}${sep}${seg}`;
    crumbs.push({ name: seg, path: acc });
  }
  return crumbs;
}

export interface SpaceItemActionState {
  showTrash: boolean;
  trashDisabled: boolean;
  showMigrate: boolean;
  migrateDisabled: boolean;
  showLinkedBadge: boolean;
}

/** Resolves row action button visibility and disabled state for SpaceAnalyzerView. */
export function getSpaceItemActionState(
  item: Pick<SpaceItemEntry, 'isDir' | 'isLink' | 'canTrash' | 'canMigrate'>,
  os: RuntimeOS,
): SpaceItemActionState {
  const isWin = os === 'windows';
  const isLinkedDir = item.isDir && item.isLink;
  return {
    showTrash: true,
    trashDisabled: !item.canTrash,
    showMigrate: isWin && (item.canMigrate || isLinkedDir),
    migrateDisabled: !isWin || !item.canMigrate,
    showLinkedBadge: item.isLink,
  };
}

/** Returns the containing parent directory of a file path for opening in Explorer / Finder. */
export function getParentDirPath(path: string): string {
  const { display, isWindows } = normalizeBreadcrumbPath(path);
  const sep = isWindows ? '\\' : '/';
  if (display === '/' || /^[a-zA-Z]:\\$/.test(display)) return display;
  const idx = display.lastIndexOf(sep);
  if (idx <= 0) return isWindows ? display : '/';
  const parent = display.slice(0, idx);
  return /^[a-zA-Z]:$/.test(parent) ? `${parent}\\` : parent;
}
