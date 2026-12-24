export type ShredPassMode = 'zero1_pass' | 'random1_pass' | 'three_pass';

export type DiskMediaKind = 'ssd_nvme' | 'ssd_sata' | 'hdd' | 'unknown';

export type ShredTaskKind = 'file_shred' | 'free_space_wipe';

export type ShredPhase =
  | 'running'
  | 'completed'
  | 'stopped_low_space'
  | 'cancelled'
  | 'failed';

export type ShredFileBlockReason =
  | 'empty_path'
  | 'not_found'
  | 'not_regular_file'
  | 'blacklisted_path'
  | 'protected_system_path'
  | 'repo_slim_self_path'
  | 'migrated_app_path'
  | 'reparse_or_symlink'
  | 'hardlink_detected'
  | 'cloud_placeholder'
  | 'sparse_file'
  | 'system_attribute'
  | 'alternate_data_stream'
  | 'inspect_error';

export interface ShredFilePreflightItem {
  path: string;
  displayPath: string;
  sizeBytes: number;
  volumeLabel: string | null;
  driveLetter: string | null;
  mediaKind: DiskMediaKind;
  isSystemDrive: boolean;
  allowed: boolean;
  blockReason: ShredFileBlockReason | null;
  blockMessage: string | null;
  warnings: string[];
  linkCount: number | null;
  isReadOnly: boolean;
  isCompressedOrEncrypted: boolean;
}

export interface ShredFilesPreflightResult {
  items: ShredFilePreflightItem[];
  allowedCount: number;
  blockedCount: number;
  totalAllowedBytes: number;
  hasSsdTargets: boolean;
  hasSystemDriveTargets: boolean;
  hasUnknownMediaTargets: boolean;
}

export interface ShredFilesRequest {
  paths: string[];
  mode: ShredPassMode;
}

export interface ShredFileOutcome {
  path: string;
  sizeBytes: number;
  succeeded: boolean;
  partiallyOverwritten: boolean;
  skippedCancelled: boolean;
  message: string;
}

export interface ShredFilesReport {
  jobId: number;
  mode: ShredPassMode;
  phase: ShredPhase;
  totalFiles: number;
  succeededCount: number;
  failedCount: number;
  cancelledCount: number;
  shreddedBytes: number;
  elapsedMs: number;
  auditLogId: string | null;
  outcomes: ShredFileOutcome[];
}

export interface WipeVolumeInfo {
  volumeRoot: string;
  label: string | null;
  filesystem: string | null;
  totalBytes: number;
  freeBytes: number;
  reserveBytes: number;
  plannedWriteBytes: number;
  chunkSizeBytes: number;
  estimatedChunks: number;
  isSystemDrive: boolean;
  mediaKind: DiskMediaKind;
  eligible: boolean;
  ineligibleReason: string | null;
  warnings: string[];
  supportsRootWrite: boolean;
}

export interface WipeLeftoverEntry {
  dirPath: string;
  volumeRoot: string;
  runId: string;
  createdAtMs: number;
  chunkCount: number;
  totalBytes: number;
}

export interface FreeSpaceWipePreflightResult {
  volumes: WipeVolumeInfo[];
  leftovers: WipeLeftoverEntry[];
}

export interface FreeSpaceWipeRequest {
  volumeRoot: string;
  mode: ShredPassMode;
}

export interface FreeSpaceWipeReport {
  jobId: number;
  volumeRoot: string;
  mode: ShredPassMode;
  phase: ShredPhase;
  plannedBytes: number;
  writtenBytes: number;
  chunksCreated: number;
  chunksRemoved: number;
  finalFreeBytes: number | null;
  elapsedMs: number;
  stopReason: string | null;
  leftoverWarning: string | null;
  auditLogId: string | null;
}

export interface WipeLeftoverCleanupResult {
  cleanedDirs: number;
  cleanedFiles: number;
  reclaimedBytes: number;
  skippedEntries: string[];
  errors: string[];
}

export interface ShredderProgressEvent {
  jobId: number;
  kind: ShredTaskKind;
  phase: ShredPhase;
  currentIndex: number;
  totalItems: number;
  currentPass: number;
  totalPasses: number;
  bytesDone: number;
  bytesTotal: number;
  speedBytesPerSec: number;
  elapsedMs: number;
  message: string | null;
}

export const SHREDDER_PROGRESS_EVENT = 'shredder-progress';

export function getPassModeMeta(mode: ShredPassMode): {
  label: string;
  shortLabel: string;
  description: string;
} {
  switch (mode) {
    case 'zero1_pass':
      return {
        label: '1 遍全零（推荐用于空闲空间）',
        shortLabel: '1 遍全零',
        description: '以全 0x00 单遍覆写并同步落盘，写入最快、SSD 损耗较低。',
      };
    case 'random1_pass':
      return {
        label: '1 遍随机（推荐用于单文件）',
        shortLabel: '1 遍随机',
        description: '使用系统熵源驱动 ChaCha20 流单遍覆写后截断、短名重命名并移除。',
      };
    case 'three_pass':
      return {
        label: '3 遍覆写（0x00 / 0xFF / 随机）',
        shortLabel: '3 遍覆写',
        description: '依次写入全零、全 0xFF 与随机流，耗时与 SSD 写入量约为单遍的 3 倍。',
      };
  }
}

export function getMediaKindMeta(kind: DiskMediaKind): {
  label: string;
  className: string;
  isSsd: boolean;
} {
  switch (kind) {
    case 'ssd_nvme':
      return { label: 'NVMe SSD', className: 'bg-warn/15 text-warn', isSsd: true };
    case 'ssd_sata':
      return { label: 'SATA SSD', className: 'bg-warn/15 text-warn', isSsd: true };
    case 'hdd':
      return { label: 'HDD 机械盘', className: 'bg-hover text-muted', isSsd: false };
    case 'unknown':
      return { label: '未知介质', className: 'bg-hover text-muted', isSsd: false };
  }
}

/**
 * Returns an honest, non-exaggerated SSD / APFS physical limitation notice.
 * Never claims guaranteed forensic erasure on flash storage.
 */
export function buildSsdHonestNotice(
  hasSsd: boolean,
  hasUnknown: boolean,
  isMac: boolean,
): string | null {
  if (!hasSsd && !hasUnknown && !isMac) return null;
  if (isMac) {
    return 'macOS / APFS 与 SSD 受磨损均衡（FTL）、写时复制（CoW）及预留空间影响，软件覆写无法保证清除全部旧闪存页，且大范围擦除会消耗写入寿命（TBW）。如需更高隐私保障，请优先开启 FileVault 全盘加密并依赖系统 TRIM。';
  }
  if (hasSsd) {
    return '检测到 SSD 目标：受磨损均衡（FTL）与预留空间影响，软件覆写无法保证清除全部旧 NAND 数据页，多次覆写与大范围擦除还会消耗写入寿命（TBW）。建议默认使用 1 遍模式；高敏感场景请优先使用系统 TRIM 或 BitLocker 全盘加密。';
  }
  return '目标盘介质未能确定：若该盘为 SSD 或 CoW 文件系统，软件覆写可能写入新物理块而非覆盖旧数据页，请谨慎使用多遍覆写。';
}

export function formatBlockReasonTag(reason: ShredFileBlockReason | null): string {
  switch (reason) {
    case 'hardlink_detected':
      return '硬链接';
    case 'reparse_or_symlink':
      return '符号链接/联接';
    case 'cloud_placeholder':
      return '云占位文件';
    case 'sparse_file':
      return '稀疏文件';
    case 'system_attribute':
      return '系统属性';
    case 'alternate_data_stream':
      return 'ADS 流';
    case 'blacklisted_path':
      return 'C1–C7 黑名单';
    case 'protected_system_path':
      return '系统保护路径';
    case 'repo_slim_self_path':
      return '程序/数据目录';
    case 'migrated_app_path':
      return '已迁移目录';
    case 'not_regular_file':
      return '非普通文件';
    case 'not_found':
      return '不存在';
    case 'empty_path':
      return '空路径';
    case 'inspect_error':
      return '校验失败';
    case null:
      return '可粉碎';
  }
}

export function formatShredPhaseMeta(phase: ShredPhase): {
  label: string;
  className: string;
} {
  switch (phase) {
    case 'running':
      return { label: '执行中', className: 'bg-accent/15 text-accent' };
    case 'completed':
      return { label: '已完成', className: 'bg-success/15 text-success' };
    case 'stopped_low_space':
      return { label: '已按安全余量收尾', className: 'bg-warn/15 text-warn' };
    case 'cancelled':
      return { label: '已取消', className: 'bg-hover text-muted' };
    case 'failed':
      return { label: '未完成', className: 'bg-danger/15 text-danger' };
  }
}

export function calcShredProgressPercent(progress: ShredderProgressEvent | null): number {
  if (!progress) return 0;
  if (progress.phase === 'completed') return 100;
  if (progress.bytesTotal <= 0 || progress.bytesDone <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((progress.bytesDone / progress.bytesTotal) * 100)));
}

export function canConfirmIrreversibleShred(params: {
  acknowledged: boolean;
  allowedCount: number;
  busy: boolean;
}): boolean {
  return params.acknowledged && params.allowedCount > 0 && !params.busy;
}

export function canConfirmFreeSpaceWipe(params: {
  acknowledged: boolean;
  volume: WipeVolumeInfo | null;
  busy: boolean;
}): boolean {
  return (
    params.acknowledged &&
    !params.busy &&
    params.volume !== null &&
    params.volume.eligible &&
    params.volume.plannedWriteBytes > 0
  );
}
