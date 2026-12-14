/**
 * 1:1 TypeScript contracts mirroring Rust DTOs in `rules` (used by `get_rules`).
 * All field names match Rust `#[serde(rename_all = "camelCase")]` serialization.
 */

export type Ecosystem =
  | 'node'
  | 'rust'
  | 'python'
  | 'java-gradle'
  | 'java-maven'
  | 'cpp-cmake'
  | 'dotnet'
  | 'swift'
  | 'zig'
  | 'scala'
  | 'elixir'
  | 'flutter'
  | 'unity'
  | 'godot'
  | 'unreal';

export type TargetMatch = 'exact' | 'prefix';

export type AnchorSpec =
  | { kind: 'siblingFile'; value: string }
  | { kind: 'siblingDir'; value: string }
  | { kind: 'internalFile'; value: string }
  | { kind: 'siblingExtension'; value: string }
  | { kind: 'internalExtension'; value: string };

export interface CleanRule {
  id: string;
  name: string;
  ecosystem: Ecosystem;
  targetDir: string;
  targetMatch?: TargetMatch;
  anchors: AnchorSpec[];
  requiredAnchors?: AnchorSpec[];
  excludeAnchors?: AnchorSpec[];
  anchorSummary?: string;
  description: string;
}
