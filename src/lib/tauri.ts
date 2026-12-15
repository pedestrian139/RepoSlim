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
