/**
 * 1:1 TypeScript contracts mirroring Rust DTOs in `rules`, `scanner`, and `cleaner`.
 * All field names match Rust `#[serde(rename_all = "camelCase")]` serialization.
 */

export type Ecosystem = 'node' | 'rust' | 'python' | 'java-gradle';

export type AnchorSpec =
  | { kind: 'siblingFile'; value: string }
  | { kind: 'internalFile'; value: string }
  | { kind: 'siblingExtension'; value: string }
  | { kind: 'internalExtension'; value: string };

export interface CleanRule {
  id: string;
  name: string;
  ecosystem: Ecosystem;
  targetDir: string;
  anchors: AnchorSpec[];
  description: string;
}

export interface ScanItem {
  path: string;
  ruleId: string;
  ruleName: string;
  ecosystem: Ecosystem;
  anchorPath: string;
  sizeBytes: number;
  fileCount: number;
}

export interface ScanResult {
  rootPath: string;
  items: ScanItem[];
  totalReclaimableBytes: number;
  durationMs: number;
  skippedCount: number;
  permissionDeniedCount: number;
}

export type CleanMode = 'trash' | 'permanent';

export interface CleanRequestItem {
  path: string;
  ruleId?: string;
}

export interface CleanItemResult {
  path: string;
  ruleId: string | null;
  success: boolean;
  freedBytes: number;
  error: string | null;
}

export interface CleanResult {
  mode: CleanMode;
  items: CleanItemResult[];
  succeededCount: number;
  failedCount: number;
  totalFreedBytes: number;
  durationMs: number;
}
