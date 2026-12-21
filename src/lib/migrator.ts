import type {
  DriveInfo,
  JournalRecoveryReport,
  MigrationCandidate,
  MigrationPhase,
  MigrationSource,
} from '../types/contract';
import { stripExtendedPrefix } from './format';

export const MIN_SAFETY_BUFFER_BYTES = 512 * 1024 * 1024;
export const SPACE_SAFETY_MULTIPLIER = 1.15;
export const LAST_MIGRATION_TARGET_DIR_KEY = 'reposlim:migrator:lastTargetDir';
export const EXTERNAL_LINK_REASON = '该目录已是外部符号链接或 NTFS Junction，禁止重复迁移';

export function calcRequiredMigrationBytes(sourceBytes: number): number {
  return Math.ceil(Math.max(0, sourceBytes) * SPACE_SAFETY_MULTIPLIER) + MIN_SAFETY_BUFFER_BYTES;
}

export function extractDriveLetter(path: string): string | null {
  const clean = stripExtendedPrefix(path).trim();
  const match = /^([A-Za-z]):/.exec(clean);
  return match ? match[1].toUpperCase() : null;
}

export function normalizeWinPath(path: string): string {
  const clean = stripExtendedPrefix(path).trim().replace(/\//g, '\\');
  if (/^[A-Za-z]:\\*$/.test(clean)) {
    return `${clean[0].toUpperCase()}:\\`;
  }
  return clean.replace(/\\+$/, '');
}

export function isBareDriveRoot(path: string): boolean {
  const clean = stripExtendedPrefix(path).trim().replace(/\//g, '\\');
  return /^[A-Za-z]:\\?$/.test(clean);
}

export function buildDefaultRootForDrive(driveLetter: string): string {
  const letter = driveLetter.trim().replace(/:$/, '').toUpperCase();
  return `${letter}:\\`;
}

export function loadLastMigrationTargetDir(
  storage?: Pick<Storage, 'getItem'> | null,
): string | null {
  const store =
    storage !== undefined ? storage : typeof localStorage !== 'undefined' ? localStorage : null;
  if (!store) return null;
  try {
    const raw = store.getItem(LAST_MIGRATION_TARGET_DIR_KEY);
    if (!raw || !raw.trim()) return null;
    if (!extractDriveLetter(raw)) return null;
    return normalizeWinPath(raw);
  } catch {
    return null;
  }
}

export function saveLastMigrationTargetDir(
  dir: string,
  storage?: Pick<Storage, 'setItem'> | null,
): string | null {
  const trimmed = dir.trim();
  if (!trimmed || !extractDriveLetter(trimmed)) return null;
  const normalized = normalizeWinPath(trimmed);
  const store =
    storage !== undefined ? storage : typeof localStorage !== 'undefined' ? localStorage : null;
  if (!store) return normalized;
  try {
    store.setItem(LAST_MIGRATION_TARGET_DIR_KEY, normalized);
  } catch {
    /* ignore storage quota / privacy-mode failures */
  }
  return normalized;
}

export async function resolveInitialMigrationTarget(options: {
  drives: DriveInfo[];
  sourcePath: string;
  defaultMigrationRoot: string;
  rememberedTargetDir?: string | null;
  dirExists?: (path: string) => Promise<boolean>;
}): Promise<{
  eligibleDrives: DriveInfo[];
  selectedDrive: DriveInfo | null;
  targetRoot: string;
  usedRemembered: boolean;
}> {
  const sourceDrive = extractDriveLetter(options.sourcePath);
  const eligibleDrives = options.drives.filter(
    (d) => normalizeDriveLetter(d.driveLetter) !== sourceDrive,
  );
  if (eligibleDrives.length === 0) {
    return { eligibleDrives: [], selectedDrive: null, targetRoot: '', usedRemembered: false };
  }

  const rememberedRaw = options.rememberedTargetDir?.trim() ?? '';
  const rememberedDrive = rememberedRaw ? extractDriveLetter(rememberedRaw) : null;
  if (rememberedDrive) {
    const matched = eligibleDrives.find(
      (d) => normalizeDriveLetter(d.driveLetter) === rememberedDrive,
    );
    if (matched) {
      const normalized = normalizeWinPath(rememberedRaw);
      let exists = true;
      if (options.dirExists) {
        try {
          exists = await options.dirExists(normalized);
        } catch {
          exists = false;
        }
      }
      if (exists) {
        return {
          eligibleDrives,
          selectedDrive: matched,
          targetRoot: normalized,
          usedRemembered: true,
        };
      }
    }
  }

  const fallback = pickInitialDriveAndRoot(
    options.drives,
    options.sourcePath,
    options.defaultMigrationRoot,
  );
  return { ...fallback, usedRemembered: false };
}

export function resolveTargetPath(targetRoot: string, suggestedTargetSubpath: string): string {
  const root = normalizeWinPath(targetRoot);
  const sub = suggestedTargetSubpath
    .trim()
    .replace(/\//g, '\\')
    .replace(/^\\+|\\+$/g, '');
  if (!root) return sub;
  if (!sub) return root;
  return root.endsWith('\\') ? `${root}${sub}` : `${root}\\${sub}`;
}

export function normalizeDriveLetter(driveLetter: string): string {
  return driveLetter.trim().replace(/:$/, '').toUpperCase();
}

export function pickInitialDriveAndRoot(
  drives: DriveInfo[],
  sourcePath: string,
  defaultMigrationRoot: string,
): { eligibleDrives: DriveInfo[]; selectedDrive: DriveInfo | null; targetRoot: string } {
  const sourceDrive = extractDriveLetter(sourcePath);
  const eligibleDrives = drives.filter(
    (d) => normalizeDriveLetter(d.driveLetter) !== sourceDrive,
  );

  if (eligibleDrives.length === 0) {
    return { eligibleDrives: [], selectedDrive: null, targetRoot: '' };
  }

  const trimmedDefault = defaultMigrationRoot.trim();
  const defaultDrive = trimmedDefault ? extractDriveLetter(trimmedDefault) : null;
  if (defaultDrive) {
    const matched = eligibleDrives.find(
      (d) => normalizeDriveLetter(d.driveLetter) === defaultDrive,
    );
    if (matched) {
      return {
        eligibleDrives,
        selectedDrive: matched,
        targetRoot: normalizeWinPath(trimmedDefault),
      };
    }
  }

  const firstEligible = eligibleDrives[0];

  return {
    eligibleDrives,
    selectedDrive: firstEligible,
    targetRoot: buildDefaultRootForDrive(firstEligible.driveLetter),
  };
}

export function getMigrationPhaseLabel(phase: MigrationPhase): string {
  switch (phase) {
    case 'preflight':
      return '正在进行迁移前检查';
    case 'copying':
      return '正在拷贝文件';
    case 'verifying':
      return '正在校验完整性';
    case 'swapping':
      return '正在原子切换目录联接';
    case 'cleaning':
      return '正在清理临时备份';
    case 'restoring':
      return '正在回迁至原路径';
  }
}

export function isAtomicCriticalPhase(phase: MigrationPhase): boolean {
  return phase === 'verifying' || phase === 'swapping' || phase === 'cleaning';
}

export function formatJournalRecoveryMessage(report: JournalRecoveryReport): string {
  const detail = report.detail.trim();
  const suffix = detail ? `（${detail}）` : '';
  switch (report.action) {
    case 'rolledBackSourceFromBackup':
      return `已自动回滚上次未完成的迁移事务，原目录完好无损${suffix}`;
    case 'cleanedStaging':
      return `已自动清理上次中断迁移残留的临时文件，原目录完好无损${suffix}`;
    case 'completedCleaningFromValidJunction':
      return `已自动完成上次迁移的收尾清理，目录联接已生效${suffix}`;
    case 'clearedStaleJournal':
      return `已清理过期的迁移事务日志${suffix}`;
  }
}

export type MigrationFilterTab =
  | 'all'
  | 'ready'
  | 'risky'
  | 'otherDrive'
  | 'linked'
  | 'uwpOrUnlocated';

export interface MigrationListSummary {
  total: number;
  readyCount: number;
  cautionCount: number;
  highRiskCount: number;
  otherOrUwpCount: number;
  hiddenSystemComponentCount: number;
}

export interface RiskGateState {
  requiresConfirmation: boolean;
  isHighRiskForce: boolean;
  canProceed: boolean;
  allowHighRiskPayload: boolean;
}

export function getCandidateEffectiveSize(item: MigrationCandidate): number {
  return Math.max(item.sizeBytes, item.estimatedSizeBytes);
}

export interface CandidateBadgeInfo {
  label: string;
  className: string;
  muted: boolean;
  canMigrate: boolean;
}

export function getCandidateBadgeInfo(item: MigrationCandidate): CandidateBadgeInfo {
  switch (item.status) {
    case 'linked':
      return {
        label: '已搬家',
        className: 'bg-accent/15 text-accent',
        muted: false,
        canMigrate: false,
      };
    case 'externalLink':
      return {
        label: '外部链接',
        className: 'bg-hover text-muted',
        muted: true,
        canMigrate: false,
      };
    case 'otherDrive':
      return {
        label: `位于 ${item.driveLetter ?? '?'}:\\`,
        className: 'bg-hover text-muted',
        muted: true,
        canMigrate: false,
      };
    case 'uwpReadOnly':
      return {
        label: '商店应用（仅查看）',
        className: 'bg-hover text-muted',
        muted: true,
        canMigrate: false,
      };
    case 'unlocated':
      return {
        label: '未定位目录',
        className: 'bg-hover text-muted',
        muted: true,
        canMigrate: false,
      };
    case 'hardBlocked':
      return {
        label: '系统禁区',
        className: 'bg-danger/15 text-danger',
        muted: true,
        canMigrate: false,
      };
    case 'ready':
      if (item.riskLevel === 'highRisk') {
        return {
          label: '不建议迁移',
          className: 'bg-danger/15 text-danger',
          muted: false,
          canMigrate: true,
        };
      }
      if (item.riskLevel === 'caution') {
        return {
          label: '谨慎迁移',
          className: 'bg-warn/15 text-warn',
          muted: false,
          canMigrate: true,
        };
      }
      return {
        label: '可迁移',
        className: 'bg-success/15 text-success',
        muted: false,
        canMigrate: true,
      };
  }
}

function getCandidateSortRank(item: MigrationCandidate): number {
  if (item.status === 'ready') {
    if (item.riskLevel === 'safe') return 0;
    if (item.riskLevel === 'caution') return 1;
    return 2;
  }
  switch (item.status) {
    case 'linked':
      return 3;
    case 'otherDrive':
      return 4;
    case 'externalLink':
      return 5;
    case 'uwpReadOnly':
      return 6;
    case 'unlocated':
      return 7;
    case 'hardBlocked':
      return 8;
  }
}

export function sortMigrationCandidates(items: MigrationCandidate[]): MigrationCandidate[] {
  return [...items].sort((a, b) => {
    const rankDiff = getCandidateSortRank(a) - getCandidateSortRank(b);
    if (rankDiff !== 0) return rankDiff;
    const sizeDiff = getCandidateEffectiveSize(b) - getCandidateEffectiveSize(a);
    if (sizeDiff !== 0) return sizeDiff;
    return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
  });
}

export function summarizeMigrationCandidates(
  items: MigrationCandidate[],
  showSystemComponents: boolean,
): MigrationListSummary {
  let hiddenSystemComponentCount = 0;
  let total = 0;
  let readyCount = 0;
  let cautionCount = 0;
  let highRiskCount = 0;
  let otherOrUwpCount = 0;

  for (const item of items) {
    if (item.isSystemComponent && !showSystemComponents) {
      hiddenSystemComponentCount += 1;
      continue;
    }
    total += 1;
    if (item.status === 'ready') {
      if (item.riskLevel === 'safe') readyCount += 1;
      else if (item.riskLevel === 'caution') cautionCount += 1;
      else highRiskCount += 1;
    } else if (
      item.status === 'externalLink' ||
      item.status === 'uwpReadOnly' ||
      item.status === 'otherDrive' ||
      item.status === 'unlocated' ||
      item.status === 'hardBlocked'
    ) {
      otherOrUwpCount += 1;
    }
  }

  return {
    total,
    readyCount,
    cautionCount,
    highRiskCount,
    otherOrUwpCount,
    hiddenSystemComponentCount,
  };
}

export function filterAndSortMigrationCandidates(
  items: MigrationCandidate[],
  options: {
    filter: MigrationFilterTab;
    query: string;
    showSystemComponents: boolean;
  },
): MigrationCandidate[] {
  const q = options.query.trim().toLowerCase();
  const filtered = items.filter((item) => {
    if (item.isSystemComponent && !options.showSystemComponents) {
      return false;
    }
    if (q) {
      const nameMatch = item.name.toLowerCase().includes(q);
      const publisherMatch = (item.publisher ?? '').toLowerCase().includes(q);
      const pathMatch = stripExtendedPrefix(item.sourcePath).toLowerCase().includes(q);
      if (!nameMatch && !publisherMatch && !pathMatch) {
        return false;
      }
    }
    switch (options.filter) {
      case 'all':
        return true;
      case 'ready':
        return item.status === 'ready' && item.riskLevel === 'safe';
      case 'risky':
        return (
          item.status === 'ready' &&
          (item.riskLevel === 'caution' || item.riskLevel === 'highRisk')
        );
      case 'otherDrive':
        return item.status === 'otherDrive';
      case 'linked':
        return item.status === 'linked';
      case 'uwpOrUnlocated':
        return (
          item.status === 'externalLink' ||
          item.status === 'uwpReadOnly' ||
          item.status === 'unlocated' ||
          item.status === 'hardBlocked'
        );
    }
  });

  return sortMigrationCandidates(filtered);
}

export function evaluateRiskConfirmationGate(
  candidate: MigrationCandidate,
  acknowledged: boolean,
): RiskGateState {
  if (candidate.status !== 'ready') {
    return {
      requiresConfirmation: false,
      isHighRiskForce: false,
      canProceed: false,
      allowHighRiskPayload: false,
    };
  }
  if (candidate.riskLevel === 'highRisk') {
    return {
      requiresConfirmation: true,
      isHighRiskForce: true,
      canProceed: acknowledged,
      allowHighRiskPayload: acknowledged,
    };
  }
  if (candidate.riskLevel === 'caution') {
    return {
      requiresConfirmation: true,
      isHighRiskForce: false,
      canProceed: acknowledged,
      allowHighRiskPayload: false,
    };
  }
  return {
    requiresConfirmation: false,
    isHighRiskForce: false,
    canProceed: true,
    allowHighRiskPayload: false,
  };
}

export function getMigrationSourceLabel(source: MigrationSource): string {
  switch (source) {
    case 'registryHklm64':
      return '系统 64 位';
    case 'registryHklm32':
      return '系统 32 位';
    case 'registryHkcu':
      return '当前用户';
    case 'uwpPackage':
      return '微软商店';
    case 'devCacheSeed':
      return '开发缓存/常见目录';
    case 'manual':
      return '手动选择';
  }
}
