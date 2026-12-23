import { invoke } from '@tauri-apps/api/core';
import { formatBytes, stripExtendedPrefix } from './format';

export type DiskHealthStatus =
  | 'Healthy'
  | 'Warning'
  | 'Critical'
  | 'RequiresElevation'
  | 'Unsupported';

export type DiskProtocol = 'Nvme' | 'Sata' | 'Usb' | 'Virtual' | 'Unknown';

export interface NvmeCriticalWarningFlags {
  raw: number;
  spareBelowThreshold: boolean;
  temperatureExceeded: boolean;
  reliabilityDegraded: boolean;
  readOnlyMode: boolean;
  volatileBackupFailed: boolean;
}

export interface NvmeSmartData {
  criticalWarning: NvmeCriticalWarningFlags;
  temperatureCelsius: number | null;
  availableSpare: number;
  availableSpareThreshold: number;
  percentageUsed: number;
  healthPercent: number;
  dataUnitsRead: number;
  dataUnitsWritten: number;
  totalBytesRead: number;
  totalBytesWritten: number;
  powerCycles: number;
  powerOnHours: number;
  unsafeShutdowns: number;
  mediaErrors: number;
}

export interface AtaSmartAttribute {
  id: number;
  name: string;
  flags: number;
  current: number;
  worst: number;
  rawValue: number;
}

export interface AtaSmartData {
  reallocatedSectors: number | null;
  powerOnHours: number | null;
  powerCycles: number | null;
  temperatureCelsius: number | null;
  reallocationEvents: number | null;
  currentPendingSectors: number | null;
  uncorrectableSectors: number | null;
  remainingLifePercent: number | null;
  totalLbasWritten: number | null;
  estimatedBytesWritten: number | null;
  attributes: AtaSmartAttribute[];
}

export interface DiskSmartEntry {
  id: string;
  devicePath: string;
  physicalIndex: number;
  model: string;
  serialNumber: string | null;
  firmwareVersion: string | null;
  busType: string;
  protocol: DiskProtocol;
  capacityBytes: number;
  driveLetters: string[];
  status: DiskHealthStatus;
  healthPercent: number | null;
  temperatureCelsius: number | null;
  powerOnHours: number | null;
  powerCycles: number | null;
  totalBytesRead: number | null;
  totalBytesWritten: number | null;
  mediaErrors: number | null;
  unsafeShutdowns: number | null;
  badSectors: number | null;
  warnings: string[];
  statusNote: string | null;
  nvmeData: NvmeSmartData | null;
  ataData: AtaSmartData | null;
}

export interface DiskSmartReport {
  supported: boolean;
  disks: DiskSmartEntry[];
  requiresElevationHint: boolean;
  scannedAtMs: number;
}

export interface DiskSmartSummary {
  total: number;
  healthyCount: number;
  warningCount: number;
  criticalCount: number;
  requiresElevationCount: number;
  unsupportedCount: number;
  shouldShowElevationHint: boolean;
}

export interface MigrationTargetHealthWarning {
  driveLetter: string;
  diskModel: string;
  status: 'Warning' | 'Critical';
  warnings: string[];
  message: string;
}

const CACHE_TTL_MS = 60_000;
let cachedReport: DiskSmartReport | null = null;
let cachedAtMs = 0;
let inFlightPromise: Promise<DiskSmartReport> | null = null;

export function getCachedDiskSmartReport(): DiskSmartReport | null {
  if (!cachedReport) return null;
  if (Date.now() - cachedAtMs > CACHE_TTL_MS) return null;
  return cachedReport;
}

export function clearDiskSmartCache(): void {
  cachedReport = null;
  cachedAtMs = 0;
}

export async function scanDiskSmartHealth(options?: {
  forceRefresh?: boolean;
}): Promise<DiskSmartReport> {
  const forceRefresh = options?.forceRefresh ?? false;
  if (!forceRefresh) {
    const fresh = getCachedDiskSmartReport();
    if (fresh) return fresh;
    if (inFlightPromise) return inFlightPromise;
  }

  const request = invoke<DiskSmartReport>('scan_disk_smart_health')
    .then((report) => {
      cachedReport = report;
      cachedAtMs = Date.now();
      return report;
    })
    .finally(() => {
      if (inFlightPromise === request) {
        inFlightPromise = null;
      }
    });

  inFlightPromise = request;
  return request;
}

export function shouldShowElevationBanner(report: DiskSmartReport | null): boolean {
  if (!report || !report.supported) return false;
  return (
    report.requiresElevationHint ||
    report.disks.some((disk) => disk.status === 'RequiresElevation')
  );
}

export function summarizeDiskSmartReport(report: DiskSmartReport | null): DiskSmartSummary {
  if (!report) {
    return {
      total: 0,
      healthyCount: 0,
      warningCount: 0,
      criticalCount: 0,
      requiresElevationCount: 0,
      unsupportedCount: 0,
      shouldShowElevationHint: false,
    };
  }

  let healthyCount = 0;
  let warningCount = 0;
  let criticalCount = 0;
  let requiresElevationCount = 0;
  let unsupportedCount = 0;

  for (const disk of report.disks) {
    switch (disk.status) {
      case 'Healthy':
        healthyCount += 1;
        break;
      case 'Warning':
        warningCount += 1;
        break;
      case 'Critical':
        criticalCount += 1;
        break;
      case 'RequiresElevation':
        requiresElevationCount += 1;
        break;
      case 'Unsupported':
        unsupportedCount += 1;
        break;
    }
  }

  return {
    total: report.disks.length,
    healthyCount,
    warningCount,
    criticalCount,
    requiresElevationCount,
    unsupportedCount,
    shouldShowElevationHint: shouldShowElevationBanner(report),
  };
}

export function normalizeDriveLetterKey(input: string): string | null {
  const cleaned = stripExtendedPrefix(input).trim();
  const match = /^([A-Za-z])(?::|\\|\/|$)/.exec(cleaned);
  if (!match) return null;
  return `${match[1].toUpperCase()}:`;
}

export function findDiskForDrive(
  report: DiskSmartReport | null,
  driveOrPath: string,
): DiskSmartEntry | null {
  if (!report || !report.supported) return null;
  const key = normalizeDriveLetterKey(driveOrPath);
  if (!key) return null;
  return (
    report.disks.find((disk) =>
      disk.driveLetters.some((letter) => normalizeDriveLetterKey(letter) === key),
    ) ?? null
  );
}

export function getMigrationTargetHealthWarning(
  report: DiskSmartReport | null,
  driveOrPath: string,
): MigrationTargetHealthWarning | null {
  const driveLetter = normalizeDriveLetterKey(driveOrPath);
  if (!driveLetter) return null;
  const disk = findDiskForDrive(report, driveLetter);
  if (!disk || (disk.status !== 'Warning' && disk.status !== 'Critical')) {
    return null;
  }
  const statusText = disk.status === 'Critical' ? '高危告警' : '需关注';
  const summaryReason =
    disk.warnings.length > 0 ? disk.warnings.join('；') : '检测到底层 S.M.A.R.T. 健康异常';
  return {
    driveLetter,
    diskModel: disk.model,
    status: disk.status,
    warnings: disk.warnings,
    message: `目标盘 ${driveLetter} 所属物理硬盘「${disk.model}」当前处于${statusText}状态：${summaryReason}。建议先前往「硬盘体检」查看详情后再决定是否迁入重要软件。`,
  };
}

export function maskSerialNumber(serial: string): string {
  const trimmed = serial.trim();
  if (!trimmed) return '—';
  if (trimmed.length <= 4) return '••••';
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}••••${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
}

export function formatPowerOnHours(hours: number | null): string {
  if (hours === null || !Number.isFinite(hours) || hours < 0) return '—';
  if (hours >= 24) {
    const days = Math.floor(hours / 24);
    return `${hours.toLocaleString('zh-CN')} 小时（约 ${days.toLocaleString('zh-CN')} 天）`;
  }
  return `${hours.toLocaleString('zh-CN')} 小时`;
}

export function formatTbwBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return '—';
  return formatBytes(bytes);
}

export function getHealthStatusMeta(status: DiskHealthStatus): {
  label: string;
  badgeClass: string;
  barClass: string;
} {
  switch (status) {
    case 'Healthy':
      return {
        label: '健康',
        badgeClass: 'bg-success/15 text-success',
        barClass: 'bg-success',
      };
    case 'Warning':
      return {
        label: '需关注',
        badgeClass: 'bg-warn/15 text-warn',
        barClass: 'bg-warn',
      };
    case 'Critical':
      return {
        label: '高危告警',
        badgeClass: 'bg-danger/15 text-danger',
        barClass: 'bg-danger',
      };
    case 'RequiresElevation':
      return {
        label: '需管理员权限',
        badgeClass: 'bg-warn/15 text-warn',
        barClass: 'bg-muted',
      };
    case 'Unsupported':
      return {
        label: '不支持',
        badgeClass: 'bg-hover text-muted',
        barClass: 'bg-muted',
      };
  }
}
