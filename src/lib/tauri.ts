import { invoke } from '@tauri-apps/api/core';
import type { CleanRule } from '../types';
import type {
  AuditLogEntry,
  CleanReport,
  CleanRequest,
  DirBrowseResult,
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

/** Legacy v0.1 rules command; callers must fall back to a static list if unavailable. */
export function getRules(): Promise<CleanRule[]> {
  return invoke<CleanRule[]>('get_rules');
}
