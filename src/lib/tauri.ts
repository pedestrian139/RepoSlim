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

export function getRuntimeOS(): Promise<RuntimeOS> {
  return invoke<RuntimeOS>('get_runtime_os');
}

export function scanWorkspace(path: string): Promise<ScanResult> {
  return invoke<ScanResult>('scan_workspace', { path });
}

export function cleanItems(request: CleanRequest): Promise<CleanReport> {
  return invoke<CleanReport>('clean_items', { request });
}

export function getAuditLogs(limit?: number): Promise<AuditLogEntry[]> {
  return invoke<AuditLogEntry[]>('get_audit_logs', { limit });
}

export function listSubdirectories(path?: string): Promise<DirBrowseResult> {
  if (!isTauriRuntime()) {
    return Promise.resolve({
      resolvedPath: path?.trim() ?? '',
      homeDir: null,
      entries: [],
      truncated: false,
    });
  }
  const normalized = path?.trim();
  return invoke<DirBrowseResult>('list_subdirectories', {
    path: normalized ? normalized : null,
  });
}

export function resolveExistingDir(path?: string): Promise<string | null> {
  const normalized = path?.trim();
  if (!isTauriRuntime()) {
    return Promise.resolve(normalized || null);
  }
  return invoke<string | null>('resolve_existing_dir', {
    path: normalized ? normalized : null,
  });
}

export function openInFileManager(path?: string): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法在系统文件管理器中打开目录'));
  }
  const normalized = path?.trim();
  return invoke<void>('open_in_file_manager', {
    path: normalized ? normalized : null,
  });
}

export function getIgnoredProjects(): Promise<IgnoredProjectEntry[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<IgnoredProjectEntry[]>('get_ignored_projects');
}

export function ignoreProjects(projects: IgnoreProjectInput[]): Promise<IgnoredProjectEntry[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<IgnoredProjectEntry[]>('ignore_projects', { projects });
}

export function restoreIgnoredProjects(paths: string[]): Promise<IgnoredProjectEntry[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<IgnoredProjectEntry[]>('restore_ignored_projects', { paths });
}

export function openAppDataDir(): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法打开本地数据目录'));
  }
  return invoke<void>('open_app_data_dir');
}

export function clearAuditLogs(): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.resolve();
  }
  return invoke<void>('clear_audit_logs');
}

/** Legacy v0.1 rules command; callers must fall back to a static list if unavailable. */
export function getRules(): Promise<CleanRule[]> {
  return invoke<CleanRule[]>('get_rules');
}

// ---------------------------------------------------------------------------
// Software Migration (M2) IPC Wrappers
// ---------------------------------------------------------------------------

export const MIGRATION_PROGRESS_EVENT = 'migration://progress';
export const USER_CANCELLED_UAC_CODE = 'USER_CANCELLED_UAC';

export function isUserCancelledUacError(message: string): boolean {
  return message.includes(USER_CANCELLED_UAC_CODE);
}

export function listMigrationDrives(): Promise<DriveInfo[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<DriveInfo[]>('list_migration_drives');
}

export function scanCommonMigrationTargets(): Promise<MigrationCandidate[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<MigrationCandidate[]>('scan_common_migration_targets');
}

export function scanAdvancedMigrationTargets(): Promise<MigrationCandidate[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<MigrationCandidate[]>('scan_advanced_migration_targets');
}

export function inspectCustomMigrationTarget(path: string): Promise<MigrationCandidate> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法体检本地目录'));
  }
  return invoke<MigrationCandidate>('inspect_custom_migration_target', { path });
}

export function checkMigrationLocks(sourcePath: string): Promise<LockingProcess[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<LockingProcess[]>('check_migration_locks', { sourcePath });
}

export function closeMigrationLocks(pids: number[], force: boolean): Promise<CloseProcessReport> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法关闭本地占用进程'));
  }
  return invoke<CloseProcessReport>('close_migration_locks', { pids, force });
}

export function runDirectoryMigration(req: MigrationRequest): Promise<MigrationRecord> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法执行软件搬家'));
  }
  return invoke<MigrationRecord>('run_directory_migration', { req });
}

export function cancelActiveMigration(): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.resolve();
  }
  return invoke<void>('cancel_active_migration');
}

export function listMigratedRecords(): Promise<MigrationHealthEntry[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<MigrationHealthEntry[]>('list_migrated_records');
}

export function restoreMigratedRecord(recordId: string): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法还原已搬家软件'));
  }
  return invoke<void>('restore_migrated_record', { recordId });
}

export function removeOrphanMigrationRecord(
  recordId: string,
  removeDanglingJunction: boolean,
): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.resolve();
  }
  return invoke<void>('remove_orphan_migration_record', {
    recordId,
    removeDanglingJunction,
  });
}

export function checkAndRecoverMigrationJournal(): Promise<JournalRecoveryReport | null> {
  if (!isTauriRuntime()) {
    return Promise.resolve(null);
  }
  return invoke<JournalRecoveryReport | null>('check_and_recover_migration_journal');
}

export function recoverAdminMigrationJournal(): Promise<JournalRecoveryReport> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法执行管理员权限恢复'));
  }
  return invoke<JournalRecoveryReport>('recover_admin_migration_journal');
}

export function onMigrationProgress(
  handler: (progress: MigrationProgress) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return Promise.resolve(() => {});
  }
  return listen<MigrationProgress>(MIGRATION_PROGRESS_EVENT, (event) => {
    handler(event.payload);
  });
}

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

export interface BasicCleanupScanResult {
  drive: string;
  items: BasicCleanupItem[];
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
  drive: string;
  freedBytes: number;
  deletedFiles: number;
  skippedFiles: number;
  items: BasicCleanupItemRunResult[];
}

export function listFixedDrives(): Promise<FixedDrivesInfo> {
  if (!isTauriRuntime()) {
    return Promise.resolve({ drives: [], defaultDrive: null });
  }
  return invoke<FixedDrivesInfo>('list_fixed_drives');
}

export function scanBasicCleanup(drive: string): Promise<BasicCleanupScanResult> {
  if (!isTauriRuntime()) {
    return Promise.resolve({ drive, items: [] });
  }
  return invoke<BasicCleanupScanResult>('scan_basic_cleanup', { drive });
}

export function runBasicCleanup(
  drive: string,
  itemIds: string[],
): Promise<BasicCleanupRunResult> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法执行一键清理'));
  }
  return invoke<BasicCleanupRunResult>('run_basic_cleanup', { drive, itemIds });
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

export function getMemorySnapshot(): Promise<MemorySnapshot> {
  if (!isTauriRuntime()) {
    return Promise.resolve({
      totalBytes: 0,
      usedBytes: 0,
      availableBytes: 0,
      systemCacheBytes: 0,
      usagePercent: 0,
      supported: false,
    });
  }
  return invoke<MemorySnapshot>('get_memory_snapshot');
}

export function trimMemory(protectedProcesses: string[]): Promise<MemoryTrimResult> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法执行内存释放'));
  }
  return invoke<MemoryTrimResult>('trim_memory', { protectedProcesses });
}

export function onMemoryTrimProgress(
  handler: (snapshot: MemorySnapshot) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return Promise.resolve(() => {});
  }
  return listen<MemorySnapshot>(MEMORY_TRIM_PROGRESS_EVENT, (event) => {
    handler(event.payload);
  });
}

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
