import { invoke } from '@tauri-apps/api/core';
import type {
  CleanMode,
  CleanRequestItem,
  CleanResult,
  CleanRule,
  ScanResult,
} from '../types';

export function getRules(): Promise<CleanRule[]> {
  return invoke<CleanRule[]>('get_rules');
}

export function scanDirectory(rootPath: string): Promise<ScanResult> {
  return invoke<ScanResult>('scan_directory', { rootPath });
}

export function cleanItems(
  items: CleanRequestItem[],
  mode: CleanMode = 'trash',
): Promise<CleanResult> {
  return invoke<CleanResult>('clean_items', { items, mode });
}
