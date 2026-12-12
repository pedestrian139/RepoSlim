import { invoke } from '@tauri-apps/api/core';
import type { CleanRule } from '../types';
import type {
  AuditLogEntry,
  CleanReport,
  CleanRequest,
  RuntimeOS,
  ScanResult,
} from '../types/contract';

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

/** Legacy v0.1 rules command; callers must fall back to a static list if unavailable. */
export function getRules(): Promise<CleanRule[]> {
  return invoke<CleanRule[]>('get_rules');
}
