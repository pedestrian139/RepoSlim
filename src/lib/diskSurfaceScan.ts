import { formatBytes } from './format';
import type { DiskSmartEntry } from './diskSmart';

export type SurfaceScanMode = 'quick' | 'full';

export type LatencyGrade = 'pending' | 'ok' | 'mild' | 'slow' | 'severe' | 'error';

export type SurfaceScanPhase =
  | 'running'
  | 'completed'
  | 'cancelled'
  | 'disconnected'
  | 'aborted_error_limit'
  | 'failed';

export interface SurfaceBucket {
  grade: LatencyGrade;
  maxLatencyMs: number;
  sampledBlocks: number;
  errorCount: number;
}

export interface SurfaceErrorSample {
  offsetBytes: number;
  lengthBytes: number;
  win32Code: number | null;
  message: string;
  isTimeout: boolean;
}

export interface SurfaceScanTierCounts {
  ok: number;
  mild: number;
  slow: number;
  severe: number;
  error: number;
}

export interface SurfaceScanRequest {
  physicalIndex: number;
  mode: SurfaceScanMode;
}

export interface SurfaceScanProgress {
  scanId: number;
  physicalIndex: number;
  mode: SurfaceScanMode;
  phase: SurfaceScanPhase;
  diskSizeBytes: number;
  scannableBytes: number;
  logicalSectorSize: number;
  physicalSectorSize: number;
  ioUnitBytes: number;
  bufferAlignBytes: number;
  chunkSizeBytes: number;
  bucketCount: number;
  totalBlocks: number;
  scannedBlocks: number;
  scannedBytes: number;
  plannedBytes: number;
  speedBytesPerSec: number;
  etaMs: number | null;
  elapsedMs: number;
  maxLatencyMs: number;
  currentOffsetBytes: number;
  errorCount: number;
  consecutiveErrors: number;
  suspendJumpsDetected: number;
  requiresElevation: boolean;
  stopReason: string | null;
  tiers: SurfaceScanTierCounts;
  buckets: SurfaceBucket[];
  errorSamples: SurfaceErrorSample[];
}

export interface BucketByteRange {
  startBytes: number;
  endBytes: number;
}

export const DEFAULT_SURFACE_BUCKET_COUNT = 400;

/** Deterministically derive a heatmap bucket's byte offset range using BigInt (overflow-free). */
export function computeBucketByteRange(
  index: number,
  bucketCount: number,
  diskSizeBytes: number,
): BucketByteRange {
  if (bucketCount <= 0 || diskSizeBytes <= 0 || index < 0) {
    return { startBytes: 0, endBytes: 0 };
  }
  const safeIndex = Math.min(index, bucketCount - 1);
  const total = BigInt(Math.floor(diskSizeBytes));
  const count = BigInt(bucketCount);
  const start = (total * BigInt(safeIndex)) / count;
  const end =
    safeIndex === bucketCount - 1
      ? total
      : (total * BigInt(safeIndex + 1)) / count;
  return {
    startBytes: Number(start),
    endBytes: Number(end),
  };
}

export function calcScanPercent(
  scannedBytes: number,
  plannedBytes: number,
  phase: SurfaceScanPhase,
): number {
  if (phase === 'completed') return 100;
  if (plannedBytes <= 0 || scannedBytes <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((scannedBytes / plannedBytes) * 100)));
}

export function formatScanSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '—';
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatEtaMs(etaMs: number | null): string {
  if (etaMs === null || !Number.isFinite(etaMs) || etaMs < 0) return '—';
  const totalSec = Math.ceil(etaMs / 1000);
  if (totalSec <= 0) return '即将完成';
  if (totalSec < 60) return `约 ${totalSec} 秒`;
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) {
    return `约 ${hours} 小时 ${mins} 分`;
  }
  return secs > 0 ? `约 ${mins} 分 ${secs} 秒` : `约 ${mins} 分钟`;
}

export function getLatencyGradeMeta(grade: LatencyGrade): {
  label: string;
  rangeLabel: string;
  cellClass: string;
  textClass: string;
} {
  switch (grade) {
    case 'pending':
      return {
        label: '未采样',
        rangeLabel: '待读取',
        cellClass: 'bg-hover/70',
        textClass: 'text-muted',
      };
    case 'ok':
      return {
        label: '正常',
        rangeLabel: '< 50 ms',
        cellClass: 'bg-success/80',
        textClass: 'text-success',
      };
    case 'mild':
      return {
        label: '轻度波动',
        rangeLabel: '50–150 ms',
        cellClass: 'bg-emerald-500/45',
        textClass: 'text-fg',
      };
    case 'slow':
      return {
        label: '偏慢',
        rangeLabel: '150–500 ms',
        cellClass: 'bg-warn/85',
        textClass: 'text-warn',
      };
    case 'severe':
      return {
        label: '高延迟',
        rangeLabel: '≥ 500 ms',
        cellClass: 'bg-orange-500/90',
        textClass: 'text-warn',
      };
    case 'error':
      return {
        label: '读取错误',
        rangeLabel: 'I/O 报错或超时',
        cellClass: 'bg-danger',
        textClass: 'text-danger',
      };
  }
}

export function getSurfacePhaseMeta(phase: SurfaceScanPhase): {
  label: string;
  badgeClass: string;
} {
  switch (phase) {
    case 'running':
      return { label: '扫描中', badgeClass: 'bg-accent/15 text-accent' };
    case 'completed':
      return { label: '已完成', badgeClass: 'bg-success/15 text-success' };
    case 'cancelled':
      return { label: '已取消', badgeClass: 'bg-hover text-muted' };
    case 'disconnected':
      return { label: '设备已断开', badgeClass: 'bg-warn/15 text-warn' };
    case 'aborted_error_limit':
      return { label: '已熔断中止', badgeClass: 'bg-danger/15 text-danger' };
    case 'failed':
      return { label: '扫描未完成', badgeClass: 'bg-danger/15 text-danger' };
  }
}

/** Honest diagnostic caveats tailored to the selected disk's protocol and mounted volumes. */
export function buildDiskSurfaceContextHints(
  disk: Pick<DiskSmartEntry, 'busType' | 'protocol' | 'driveLetters'> | null,
): string[] {
  const hints: string[] = [
    '严格只读：仅以 GENERIC_READ + FILE_FLAG_NO_BUFFERING 顺序测速，跳过操作系统文件缓存，但仍可能受硬盘自身 DRAM/SLC 缓存影响；绝不执行任何写入或扇区修改。',
    '高延迟不等于物理坏道：50–150 ms 属正常波动；持续读取报错/超时，或配合 S.M.A.R.T. 媒体错误/待映射扇区计数上升，才具较强诊断意义。',
  ];

  if (disk) {
    const hasSystemDrive = disk.driveLetters.some((l) => l.trim().toUpperCase().startsWith('C'));
    if (hasSystemDrive) {
      hints.push(
        '当前硬盘包含系统盘（C:）：后台更新、杀毒或应用读写会显著抬高读取延迟，可能出现偶发偏慢区间，建议空闲时复测。',
      );
    }
    const isSsdLike =
      disk.protocol === 'Nvme' ||
      disk.busType.toUpperCase().includes('NVME') ||
      disk.busType.toUpperCase().includes('SSD');
    if (isSsdLike) {
      hints.push(
        'NVMe / 固态硬盘提示：主控温控降频（Thermal Throttling）、FTL 垃圾回收及静默重映射会使后半程耗时波动，只读扫描对 SSD 诊断参考意义弱于机械硬盘，请优先结合上方 S.M.A.R.T. 指标判断。',
      );
    }
  }

  return hints;
}

export function formatSurfaceScanError(rawError: string): {
  message: string;
  needsElevation: boolean;
} {
  const needsElevation =
    rawError.includes('管理员权限') ||
    rawError.includes('错误码 5') ||
    /access is denied/i.test(rawError);
  return {
    message: rawError,
    needsElevation,
  };
}

export function formatBucketTooltip(
  index: number,
  bucket: SurfaceBucket,
  bucketCount: number,
  diskSizeBytes: number,
): string {
  const range = computeBucketByteRange(index, bucketCount, diskSizeBytes);
  const meta = getLatencyGradeMeta(bucket.grade);
  const parts = [
    `区间 #${index + 1}/${bucketCount}`,
    `${formatBytes(range.startBytes)} – ${formatBytes(range.endBytes)}`,
    `状态：${meta.label}`,
  ];
  if (bucket.sampledBlocks > 0) {
    parts.push(`最大耗时：${bucket.maxLatencyMs} ms`);
    parts.push(`已采样块：${bucket.sampledBlocks}`);
  }
  if (bucket.errorCount > 0) {
    parts.push(`错误/超时：${bucket.errorCount}`);
  }
  return parts.join(' · ');
}
