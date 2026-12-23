import { invoke } from '@tauri-apps/api/core';
import { formatBytes, stripExtendedPrefix } from './format';

export type HeavyStorageCategory = 'wsl_docker' | 'chat_office';

export type HeavyStorageKind =
  | 'wsl_distro'
  | 'docker_desktop'
  | 'we_chat'
  | 'qq'
  | 'we_com'
  | 'ding_talk'
  | 'feishu'
  | 'telegram';

export type GovernanceMode =
  | 'wsl_export_import'
  | 'docker_settings'
  | 'official_in_app'
  | 'migrator_or_cache';

export type RiskLevel = 'safe_guide' | 'caution' | 'high';

export interface WslMigrationPlan {
  distroName: string;
  wslVersion: number;
  vhdxPath: string | null;
  vhdxBytes: number;
  recommendedMinFreeBytes: number;
  defaultTargetDir: string;
  defaultTarPath: string;
  commands: string[];
  defaultUserHint: string;
  spaceWarning: string | null;
}

export interface HeavyStorageItem {
  id: string;
  name: string;
  category: HeavyStorageCategory;
  kind: HeavyStorageKind;
  path: string;
  openDir: string;
  driveLetter: string | null;
  onSystemDrive: boolean;
  sizeBytes: number;
  detectionSource: string;
  governanceMode: GovernanceMode;
  riskLevel: RiskLevel;
  guideTitle: string;
  guideSteps: string[];
  warningNote: string | null;
  canPrefillMigrator: boolean;
  wslPlan: WslMigrationPlan | null;
}

export interface StorageDriveFreeSpace {
  drive: string;
  isSystemDrive: boolean;
  freeBytes: number;
  totalBytes: number;
}

export interface HeavyStorageReport {
  supported: boolean;
  systemDrive: string | null;
  drives: StorageDriveFreeSpace[];
  items: HeavyStorageItem[];
  scannedAtMs: number;
  durationMs: number;
}

export interface HeavyStorageSummary {
  totalBytes: number;
  systemDriveTotalBytes: number;
  systemDriveCount: number;
  wslDockerBytes: number;
  wslDockerSystemBytes: number;
  wslDockerCount: number;
  chatOfficeBytes: number;
  chatOfficeSystemBytes: number;
  chatOfficeCount: number;
}

export interface HeavyStorageFilter {
  category: 'all' | HeavyStorageCategory;
  onlySystemDrive: boolean;
}

export interface WslSpaceCheck {
  requiredBytes: number;
  targetDrive: string | null;
  freeBytes: number | null;
  insufficient: boolean;
  message: string | null;
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function scanHeavyStorage(isWindows = true): Promise<HeavyStorageReport> {
  if (!isTauriRuntime()) {
    return Promise.resolve({
      supported: isWindows,
      systemDrive: isWindows ? 'C:' : null,
      drives: [],
      items: [],
      scannedAtMs: Date.now(),
      durationMs: 0,
    });
  }
  return invoke<HeavyStorageReport>('scan_heavy_storage');
}

export function summarizeHeavyStorage(items: HeavyStorageItem[]): HeavyStorageSummary {
  const summary: HeavyStorageSummary = {
    totalBytes: 0,
    systemDriveTotalBytes: 0,
    systemDriveCount: 0,
    wslDockerBytes: 0,
    wslDockerSystemBytes: 0,
    wslDockerCount: 0,
    chatOfficeBytes: 0,
    chatOfficeSystemBytes: 0,
    chatOfficeCount: 0,
  };

  for (const item of items) {
    const size = Math.max(0, Number.isFinite(item.sizeBytes) ? item.sizeBytes : 0);
    summary.totalBytes += size;
    if (item.onSystemDrive) {
      summary.systemDriveTotalBytes += size;
      summary.systemDriveCount += 1;
    }
    if (item.category === 'wsl_docker') {
      summary.wslDockerBytes += size;
      summary.wslDockerCount += 1;
      if (item.onSystemDrive) {
        summary.wslDockerSystemBytes += size;
      }
    } else {
      summary.chatOfficeBytes += size;
      summary.chatOfficeCount += 1;
      if (item.onSystemDrive) {
        summary.chatOfficeSystemBytes += size;
      }
    }
  }

  return summary;
}

export function filterHeavyStorageItems(
  items: HeavyStorageItem[],
  filter: HeavyStorageFilter,
): HeavyStorageItem[] {
  return items
    .filter((item) => {
      if (filter.category !== 'all' && item.category !== filter.category) return false;
      if (filter.onlySystemDrive && !item.onSystemDrive) return false;
      return true;
    })
    .slice()
    .sort((a, b) => {
      if (a.onSystemDrive !== b.onSystemDrive) return a.onSystemDrive ? -1 : 1;
      if (b.sizeBytes !== a.sizeBytes) return b.sizeBytes - a.sizeBytes;
      return a.name.localeCompare(b.name);
    });
}

export function groupHeavyStorageItems(items: HeavyStorageItem[]): {
  wslDocker: HeavyStorageItem[];
  chatOffice: HeavyStorageItem[];
} {
  const wslDocker: HeavyStorageItem[] = [];
  const chatOffice: HeavyStorageItem[] = [];
  for (const item of items) {
    if (item.category === 'wsl_docker') {
      wslDocker.push(item);
    } else {
      chatOffice.push(item);
    }
  }
  return { wslDocker, chatOffice };
}

export function quoteWslArg(raw: string): string {
  let cleaned = raw.replace(/[\r\n\0]/g, '').trim();
  while (cleaned.length > 3 && cleaned.endsWith('\\')) {
    cleaned = cleaned.slice(0, -1);
  }
  if (!cleaned) return '""';
  const needsQuote = /[\s"'`$&|;()<>%^!,]/.test(cleaned);
  if (!needsQuote) return cleaned;
  const escaped = cleaned.replace(/`/g, '``').replace(/\$/g, '`$').replace(/"/g, '\\"');
  return `"${escaped}"`;
}

export function extractWindowsDrive(path: string): string | null {
  const clean = stripExtendedPrefix(path).trim();
  const match = /^([A-Za-z]):/.exec(clean);
  return match ? `${match[1].toUpperCase()}:` : null;
}

export function sanitizeWslSlug(distroName: string): string {
  const slug = distroName
    .replace(/[\r\n\0\t]/g, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .trim()
    .replace(/^\.+|\.+$/g, '');
  return slug || 'distro';
}

export function buildDefaultTarPath(targetDir: string, distroName: string): string {
  const clean = stripExtendedPrefix(targetDir).trim().replace(/[\\/]+$/, '');
  const slug = sanitizeWslSlug(distroName);
  const drive = extractWindowsDrive(clean);
  if (!clean) {
    return `D:\\WSL\\${slug}-backup.tar`;
  }
  if (drive && clean.length === 2) {
    return `${drive}\\${slug}-backup.tar`;
  }
  return `${clean}-backup.tar`;
}

export function buildCustomWslCommands(
  distroName: string,
  targetDir: string,
  tarPath?: string,
): string[] {
  const normalizedTarget = stripExtendedPrefix(targetDir).trim().replace(/\//g, '\\');
  const resolvedTar = tarPath?.trim() || buildDefaultTarPath(normalizedTarget, distroName);
  const qDistro = quoteWslArg(distroName);
  const qTarget = quoteWslArg(normalizedTarget);
  const qTar = quoteWslArg(resolvedTar);
  return [
    'wsl --shutdown',
    `wsl --export ${qDistro} ${qTar}`,
    `wsl --unregister ${qDistro}`,
    `wsl --import ${qDistro} ${qTarget} ${qTar} --version 2`,
  ];
}

export function evaluateWslTargetSpace(
  vhdxBytes: number,
  targetDir: string,
  drives: StorageDriveFreeSpace[],
): WslSpaceCheck {
  const requiredBytes = Math.max(0, vhdxBytes) * 2;
  const targetDrive = extractWindowsDrive(targetDir);
  if (!targetDrive) {
    return {
      requiredBytes,
      targetDrive: null,
      freeBytes: null,
      insufficient: true,
      message: '请输入包含盘符的完整 Windows 目标目录（例如 D:\\WSL\\Ubuntu）。',
    };
  }

  const matched = drives.find((d) => d.drive.toUpperCase() === targetDrive.toUpperCase());
  if (!matched) {
    return {
      requiredBytes,
      targetDrive,
      freeBytes: null,
      insufficient: false,
      message: `无法获取 ${targetDrive} 的实时剩余空间，执行前请手动确认可用空间 ≥ ${formatBytes(requiredBytes)}。`,
    };
  }

  if (matched.isSystemDrive) {
    return {
      requiredBytes,
      targetDrive,
      freeBytes: matched.freeBytes,
      insufficient: true,
      message: `目标目录仍在系统盘 ${targetDrive}，建议改选非系统盘以真正释放 C 盘空间。`,
    };
  }

  if (matched.freeBytes < requiredBytes) {
    return {
      requiredBytes,
      targetDrive,
      freeBytes: matched.freeBytes,
      insufficient: true,
      message: `目标盘 ${targetDrive} 剩余空间不足：建议至少预留 2 倍 vhdx 空间（需要 ${formatBytes(requiredBytes)}，当前可用 ${formatBytes(matched.freeBytes)}）。`,
    };
  }

  return {
    requiredBytes,
    targetDrive,
    freeBytes: matched.freeBytes,
    insufficient: false,
    message: null,
  };
}

export function toggleExpandedItemId(
  expandedIds: ReadonlySet<string>,
  id: string,
): Set<string> {
  const next = new Set(expandedIds);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  return next;
}
