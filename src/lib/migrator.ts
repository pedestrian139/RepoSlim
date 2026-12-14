import type { DriveInfo, JournalRecoveryReport, MigrationPhase } from '../types/contract';
import { stripExtendedPrefix } from './format';

export const MIN_SAFETY_BUFFER_BYTES = 512 * 1024 * 1024;
export const SPACE_SAFETY_MULTIPLIER = 1.15;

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

export function buildDefaultRootForDrive(driveLetter: string): string {
  const letter = driveLetter.trim().replace(/:$/, '').toUpperCase();
  return `${letter}:\\RepoSlim-Moved`;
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

  let best = eligibleDrives[0];
  for (const drive of eligibleDrives) {
    if (drive.freeBytes > best.freeBytes) {
      best = drive;
    }
  }

  return {
    eligibleDrives,
    selectedDrive: best,
    targetRoot: buildDefaultRootForDrive(best.driveLetter),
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
