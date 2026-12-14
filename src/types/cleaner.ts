/**
 * 1:1 TypeScript contracts mirroring Rust DTOs in `rules` (used by `get_rules`).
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
