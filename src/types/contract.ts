/**
 * Frozen RepoSlim v0.5 Beta frontend/backend contract & visual theme tokens.
 * Mirrors `src-tauri/src/models.rs` (`#[serde(rename_all = "camelCase")]`) 1:1.
 */

export type RuntimeOS = 'windows' | 'macos' | 'linux';

/**
 * Dual-OS native blue accent tokens (primary UI controls & selection).
 */
export const OS_ACCENT_COLORS = {
  windows: {
    accent: '#0067C0',
    accentHover: '#005A9E',
    accentDark: '#60CDFF',
  },
  macos: {
    accent: '#007AFF',
    accentHover: '#0063D1',
    accentDark: '#0A84FF',
  },
  linux: {
    accent: '#0067C0',
    accentHover: '#005A9E',
    accentDark: '#60CDFF',
  },
} as const;

/**
 * RepoSlim Coral Orange tokens — strictly scoped to Logo branding and Rust tags only.
 */
export const BRAND_COLORS = {
  coral: '#F05232',
  coralHover: '#D94224',
  coralDark: '#FF6B4A',
} as const;

/**
 * CSS custom property keys shared across Windows (Fluent 2) and macOS (Apple HIG) themes.
 */
export const THEME_CSS_VARS = {
  osAttr: 'data-os',
  accent: '--rs-accent',
  accentHover: '--rs-accent-hover',
  accentDark: '--rs-accent-dark',
  brandCoral: '--rs-brand-coral',
  brandCoralHover: '--rs-brand-coral-hover',
  brandCoralDark: '--rs-brand-coral-dark',
  fontSans: '--rs-font-sans',
  sidebarMaterial: '--rs-sidebar-material',
  titlebarSafeTop: '--rs-titlebar-safe-top',
  navIndicatorStyle: '--rs-nav-indicator',
} as const;

/**
 * Platform-specific 10% native UI differentiation constants (paired with `html[data-os]`).
 */
export const OS_THEME_PRESETS = {
  windows: {
    os: 'windows' as const,
    designSystem: 'fluent-2',
    colors: OS_ACCENT_COLORS.windows,
    allowAcrylicBlur: false,
    navIndicator: 'left-bar-3px',
    titlebarSafeTopPx: 0,
    fontFamily: '"Segoe UI Variable", "Segoe UI", system-ui, sans-serif',
  },
  macos: {
    os: 'macos' as const,
    designSystem: 'apple-hig',
    colors: OS_ACCENT_COLORS.macos,
    allowAcrylicBlur: true,
    navIndicator: 'pill',
    titlebarSafeTopPx: 38,
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", sans-serif',
  },
  linux: {
    os: 'linux' as const,
    designSystem: 'neutral',
    colors: OS_ACCENT_COLORS.linux,
    allowAcrylicBlur: false,
    navIndicator: 'left-bar-3px',
    titlebarSafeTopPx: 0,
    fontFamily: 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
  },
} as const;

export interface SlimItem {
  id: string;
  path: string;
  relativePath: string;
  category: string;
  sizeBytes: number;
  anchorFile: string;
  hasRustRelease: boolean;
}

export interface ProjectGroup {
  id: string;
  name: string;
  rootPath: string;
  /** Days since latest non-build, non-hidden source file mtime; `null` if no source files exist. */
  sourceActiveDays: number | null;
  /** Latest source file mtime in Unix epoch milliseconds; `null` if no source files exist. */
  lastModifiedTs: number | null;
  techTags: string[];
  totalBloatBytes: number;
  items: SlimItem[];
  recommendedToClean: boolean;
}

export interface ScanResult {
  workspacePath: string;
  projects: ProjectGroup[];
  totalBloatBytes: number;
  totalItems: number;
  elapsedMs: number;
  ignoredProjectCount?: number;
}

export interface IgnoredProjectEntry {
  projectName: string;
  projectPath: string;
  ignoredAt: number;
}

export interface IgnoreProjectInput {
  projectName: string;
  projectPath: string;
}

export type CleanMode = 'recycle' | 'permanent';

export interface CleanRequest {
  /** Selected item IDs (or verified target paths) to clean; re-verified server-side before deletion. */
  itemIds: string[];
  mode: CleanMode;
  keepRustRelease: boolean;
}

export interface CleanFailure {
  path: string;
  reason: string;
}

export interface CleanReport {
  freedBytes: number;
  succeededCount: number;
  failedItems: CleanFailure[];
  auditLogId: string | null;
}

export type AuditStatus = 'success' | 'partial' | 'failed';

export interface AuditLogEntry {
  id: string;
  /** Creation timestamp in Unix epoch milliseconds. */
  timestamp: number;
  projectName: string;
  projectRoot: string;
  cleanedItems: string[];
  freedBytes: number;
  mode: CleanMode;
  status: AuditStatus;
  errorMsg: string | null;
}

export interface DirEntryInfo {
  name: string;
  path: string;
}

export interface DirBrowseResult {
  resolvedPath: string;
  homeDir: string | null;
  entries: DirEntryInfo[];
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Software Migration (M2) Contracts
// ---------------------------------------------------------------------------

export type MigrationCategory = 'social' | 'userApp' | 'devCache' | 'systemApp' | 'custom';

export type MigrationSource =
  | 'registryHklm64'
  | 'registryHklm32'
  | 'registryHkcu'
  | 'uwpPackage'
  | 'devCacheSeed'
  | 'manual';

export type MigrationStatus =
  | 'ready'
  | 'otherDrive'
  | 'linked'
  | 'externalLink'
  | 'unlocated'
  | 'uwpReadOnly'
  | 'hardBlocked';

export type MigrationRiskLevel = 'safe' | 'caution' | 'highRisk';

export interface MigrationCandidate {
  id: string;
  name: string;
  category: MigrationCategory;
  source: MigrationSource;
  status: MigrationStatus;
  sourcePath: string;
  sizeBytes: number;
  estimatedSizeBytes: number;
  riskLevel: MigrationRiskLevel;
  riskReason: string | null;
  publisher: string | null;
  displayVersion: string | null;
  driveLetter: string | null;
  isSystemComponent: boolean;
  requiresAdmin: boolean;
  alreadyMigrated: boolean;
  blockReason: string | null;
  warningNote: string | null;
  suggestedTargetSubpath: string;
}

export interface DriveInfo {
  driveLetter: string;
  rootPath: string;
  label: string;
  filesystem: string;
  totalBytes: number;
  freeBytes: number;
}

export interface LockingProcess {
  pid: number;
  name: string;
  exePath: string | null;
  canClose: boolean;
  blockReason: string | null;
}

export interface CloseProcessReport {
  closedPids: number[];
  stillRunning: LockingProcess[];
  blocked: LockingProcess[];
}

export type MigrationPhase =
  | 'preflight'
  | 'copying'
  | 'verifying'
  | 'swapping'
  | 'cleaning'
  | 'restoring';

export interface MigrationProgress {
  phase: MigrationPhase;
  copiedBytes: number;
  totalBytes: number;
  copiedFiles: number;
  totalFiles: number;
  currentFile: string;
}

export interface MigrationRequest {
  appName: string;
  sourcePath: string;
  targetPath: string;
  requiresAdmin?: boolean;
  allowHighRisk?: boolean;
  category?: MigrationCategory;
}

export interface MigrationRecord {
  id: string;
  appName: string;
  sourcePath: string;
  targetPath: string;
  totalBytes: number;
  totalFiles: number;
  migratedAt: number;
  requiresAdmin?: boolean;
}

export type MigrationHealthStatus =
  | 'healthy'
  | 'sourceJunctionMissing'
  | 'targetMissing'
  | 'targetMismatch';

export interface MigrationHealthEntry {
  record: MigrationRecord;
  status: MigrationHealthStatus;
  actualJunctionTarget: string | null;
  detail: string;
}

export type JournalStage = 'copying' | 'verifying' | 'swapping' | 'cleaning';

export type RecoveryAction =
  | 'cleanedStaging'
  | 'rolledBackSourceFromBackup'
  | 'completedCleaningFromValidJunction'
  | 'clearedStaleJournal';

export interface JournalRecoveryReport {
  txId: string;
  foundStage: JournalStage;
  action: RecoveryAction;
  detail: string;
  needsAdminRecovery?: boolean;
  pendingSourcePath?: string | null;
}

/**
 * Frozen v0.5 Beta Tauri command contract map.
 */
export interface TauriCommandsV05 {
  scan_workspace: {
    args: { path: string };
    returns: ScanResult;
  };
  clean_items: {
    args: { request: CleanRequest };
    returns: CleanReport;
  };
  get_audit_logs: {
    args: { limit?: number };
    returns: AuditLogEntry[];
  };
  get_runtime_os: {
    args: Record<string, never>;
    returns: RuntimeOS;
  };
  list_subdirectories: {
    args: { path?: string | null };
    returns: DirBrowseResult;
  };
  open_in_file_manager: {
    args: { path: string };
    returns: void;
  };
  get_ignored_projects: {
    args: Record<string, never>;
    returns: IgnoredProjectEntry[];
  };
  ignore_projects: {
    args: { projects: IgnoreProjectInput[] };
    returns: IgnoredProjectEntry[];
  };
  restore_ignored_projects: {
    args: { paths: string[] };
    returns: IgnoredProjectEntry[];
  };
  open_app_data_dir: {
    args: Record<string, never>;
    returns: void;
  };
  clear_audit_logs: {
    args: Record<string, never>;
    returns: void;
  };
  list_migration_drives: {
    args: Record<string, never>;
    returns: DriveInfo[];
  };
  scan_common_migration_targets: {
    args: Record<string, never>;
    returns: MigrationCandidate[];
  };
  scan_advanced_migration_targets: {
    args: Record<string, never>;
    returns: MigrationCandidate[];
  };
  inspect_custom_migration_target: {
    args: { path: string };
    returns: MigrationCandidate;
  };
  check_migration_locks: {
    args: { sourcePath: string };
    returns: LockingProcess[];
  };
  close_migration_locks: {
    args: { pids: number[]; force: boolean };
    returns: CloseProcessReport;
  };
  run_directory_migration: {
    args: { req: MigrationRequest };
    returns: MigrationRecord;
  };
  cancel_active_migration: {
    args: Record<string, never>;
    returns: void;
  };
  list_migrated_records: {
    args: Record<string, never>;
    returns: MigrationHealthEntry[];
  };
  restore_migrated_record: {
    args: { recordId: string };
    returns: void;
  };
  remove_orphan_migration_record: {
    args: { recordId: string; removeDanglingJunction: boolean };
    returns: void;
  };
  check_and_recover_migration_journal: {
    args: Record<string, never>;
    returns: JournalRecoveryReport | null;
  };
  recover_admin_migration_journal: {
    args: Record<string, never>;
    returns: JournalRecoveryReport;
  };
}
