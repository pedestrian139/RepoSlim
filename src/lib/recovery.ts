/**
 * 1:1 TypeScript mirrors for RepoSlim's pure read-only data recovery Rust DTOs,
 * plus pure formatting, category filter, risk summary, and binary decoding helpers.
 */

import { formatBytes, formatTimestamp } from './format';
import type { DirtyBitStatus } from './diskSmart';
import type { DiskMediaKind } from './shredder';

export const RECOVERY_SCAN_PROGRESS_EVENT = 'recovery-scan-progress';
export const RECOVERY_EXPORT_PROGRESS_EVENT = 'recovery-export-progress';
export const RECOVERY_PAGE_SIZE = 50;

export type RecoveryOpPhase = 'running' | 'completed' | 'cancelled' | 'disconnected' | 'failed';
export type FileHealth = 'good' | 'partial' | 'overwritten' | 'suspected_trimmed' | 'degraded';
export type DataEncoding = 'plain' | 'compressed_lznt1' | 'encrypted_efs' | 'wof_compressed';
export type RecoverySortField = 'name' | 'size' | 'modified' | 'health';
export type RecoverySortOrder = 'asc' | 'desc';
export type PreviewMode = 'auto' | 'text' | 'hex' | 'image';
export type ExportPathMode = 'preserve_structure' | 'flatten';
export type RecoveryScanMode = 'quick' | 'deep';
export type RecoverySourceKind = 'live_volume' | 'disk_image';
export type ImageFormat = 'raw' | 'vhd' | 'vhdx';

export interface ImagePartitionInfo {
  index: number;
  startOffset: number;
  length: number;
  filesystem: string;
  label: string | null;
  partitionScheme: string;
  quickScanSupported: boolean;
  deepScanSupported: boolean;
}

export interface RecoveryImageInfo {
  imagePath: string;
  format: ImageFormat;
  fileSizeBytes: number;
  virtualDiskSize: number;
  sectorSize: number;
  partitions: ImagePartitionInfo[];
}

export interface ImageScanSource {
  imagePath: string;
  partitionIndex: number;
  partitionOffset: number;
  partitionLength: number;
  sectorSize?: number;
  format?: ImageFormat;
}

export type RecoveryCategoryKey =
  | 'all'
  | 'documents'
  | 'images'
  | 'archives'
  | 'code_config'
  | 'recycle_bin'
  | 'orphaned';

export interface RecoveryVolumeInfo {
  driveLetter: string;
  volumeRoot: string;
  label: string | null;
  filesystem: string | null;
  totalBytes: number;
  freeBytes: number;
  mediaKind: DiskMediaKind;
  isRemovable: boolean;
  isSystemDrive: boolean;
  dirtyBit: DirtyBitStatus;
  dirtyNote: string | null;
  supported: boolean;
  deepScanSupported?: boolean;
  unsupportedReason: string | null;
  volumeGuid: string | null;
}

export interface RecoveryVolumeListResponse {
  volumes: RecoveryVolumeInfo[];
  isElevated: boolean;
  platformSupported: boolean;
  workerConnected: boolean;
}

export interface StartRecoveryScanRequest {
  driveLetter?: string;
  imageSource?: ImageScanSource;
  probeSsdTrim?: boolean | null;
  scanMode?: RecoveryScanMode;
}

export interface RecoveryScanProgress {
  opId: number;
  driveLetter: string;
  phase: RecoveryOpPhase;
  totalRecords: number;
  scannedRecords: number;
  deletedFiles: number;
  skippedBadChunks: number;
  message: string | null;
}

export interface NtfsScanStats {
  totalMftRecords: number;
  scannedRecords: number;
  deletedFiles: number;
  recycleRestoredFiles: number;
  recycleRestoredDirs: number;
  orphanedFiles: number;
  skippedBadChunks: number;
  bitmapUsed: boolean;
  bitmapSkippedTooLarge: boolean;
  cancelled: boolean;
}

export interface RecoveryScanSummary {
  opId: number;
  driveLetter: string;
  fileSystem: string;
  phase: RecoveryOpPhase;
  mediaKind: DiskMediaKind;
  stats: NtfsScanStats;
  message: string | null;
}

export interface RecoveryQuery {
  keyword: string | null;
  extensions: string[] | null;
  healthFilter: FileHealth[] | null;
  hideSystemMeta: boolean;
  hideRecycleMetadata: boolean;
  hideSuspectedTrimmed: boolean;
  orphanedOnly: boolean;
  recycleBinOnly: boolean;
  minSize: number | null;
  maxSize: number | null;
  sortBy: RecoverySortField;
  sortOrder: RecoverySortOrder;
  offset: number;
  limit: number;
}

export interface DeletedFileEntry {
  frn: number;
  sequenceNumber: number;
  fileSize: number;
  name: string;
  fullPath: string;
  extension: string;
  createdMs: number | null;
  modifiedMs: number | null;
  isResident: boolean;
  isSparse: boolean;
  encoding: DataEncoding;
  health: FileHealth;
  overlapRatio: number | null;
  fixupDegraded: boolean;
  orphaned: boolean;
  fromRecycleBin: boolean;
  isRecycleMetadata: boolean;
  isSystemMeta: boolean;
  fragmentationUncertain?: boolean;
}

export interface RecoveryPage {
  totalMatched: number;
  offset: number;
  limit: number;
  items: DeletedFileEntry[];
}

export interface PreviewRecoveryFileRequest {
  frn: number;
  mode: PreviewMode;
}

/**
 * Matches Rust `#[serde(tag = "kind", rename_all = "snake_case")]`.
 * Note: serde does NOT camelCase struct fields inside tagged enum variants,
 * so `data_base64` stays snake_case on the wire.
 */
export type PreviewPayloadDto =
  | { kind: 'text'; text: string; truncated: boolean }
  | { kind: 'hex'; bytes: number[]; truncated: boolean }
  | { kind: 'raster_image'; mime: string; data_base64: string }
  | { kind: 'blocked'; reason: string };

export interface RecoveryPreviewResponse {
  frn: number;
  name: string;
  fileSize: number;
  bytesRead: number;
  suspectedTrim: boolean | null;
  fixupDegraded: boolean;
  payload: PreviewPayloadDto;
}

export interface ExportPreflightRequest {
  targetDir: string;
  frns: number[];
}

export interface Fat32OversizedItem {
  frn: number;
  name: string;
  fileSize: number;
}

export interface ExportPreflightReport {
  canProceed: boolean;
  targetDir: string;
  targetFilesystem: string | null;
  targetFreeBytes: number | null;
  selectedCount: number;
  totalLogicalBytes: number;
  requiredBytesWithReserve: number;
  allResident: boolean;
  isSameVolume: boolean;
  requiresSameVolumeConfirm: boolean;
  sameVolumeWarning: string | null;
  fat32OversizedItems: Fat32OversizedItem[];
  blockingReasons: string[];
  warnings: string[];
}

export interface ExportFilesRequest {
  targetDir: string;
  frns: number[];
  pathMode: ExportPathMode;
  allowSameVolume: boolean;
}

export interface ExportedItemRecord {
  frn: number;
  name: string;
  savedPath: string;
  bytesWritten: number;
  partialBadBytes: number;
  fixupDegraded: boolean;
}

export interface ExportItemFailure {
  frn: number;
  name: string;
  reason: string;
}

export interface ExportFilesResult {
  phase: RecoveryOpPhase;
  targetDir: string;
  totalRequested: number;
  succeededCount: number;
  partialCount: number;
  failedCount: number;
  cancelled: boolean;
  totalBytesWritten: number;
  totalBadBytes: number;
  exportedItems: ExportedItemRecord[];
  failedItems: ExportItemFailure[];
  stopReason: string | null;
}

export interface RecoveryExportProgress {
  opId: number;
  phase: RecoveryOpPhase;
  currentIndex: number;
  totalFiles: number;
  currentFileName: string;
  bytesWritten: number;
  totalBytes: number;
  succeededCount: number;
  failedCount: number;
  message: string | null;
}

export interface RecoveryCategoryMeta {
  key: RecoveryCategoryKey;
  label: string;
  extensions: string[] | null;
}

export const RECOVERY_CATEGORIES: ReadonlyArray<RecoveryCategoryMeta> = [
  { key: 'all', label: '全部', extensions: null },
  {
    key: 'documents',
    label: '文档',
    extensions: ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'md', 'csv', 'rtf', 'wps'],
  },
  {
    key: 'images',
    label: '图片',
    extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'tiff', 'raw', 'heic', 'psd'],
  },
  {
    key: 'archives',
    label: '压缩包',
    extensions: ['zip', '7z', 'rar', 'tar', 'gz', 'bz2', 'xz', 'tgz', 'iso'],
  },
  {
    key: 'code_config',
    label: '代码配置',
    extensions: [
      'env', 'json', 'yaml', 'yml', 'toml', 'ini', 'conf', 'cfg',
      'rs', 'ts', 'tsx', 'js', 'jsx', 'py', 'go', 'java', 'c', 'cpp', 'h',
      'sql', 'sh', 'ps1', 'pem', 'key', 'pub',
    ],
  },
  { key: 'recycle_bin', label: '回收站还原', extensions: null },
  { key: 'orphaned', label: '孤立文件', extensions: null },
];

export interface HealthBadgeMeta {
  label: string;
  tone: 'success' | 'warning' | 'danger' | 'neutral';
  description: string;
}

export function getFileHealthMeta(health: FileHealth): HealthBadgeMeta {
  switch (health) {
    case 'good':
      return {
        label: '完好',
        tone: 'success',
        description: '未检测到数据簇冲突，恢复成功率较高',
      };
    case 'partial':
      return {
        label: '部分覆盖',
        tone: 'warning',
        description: '部分数据簇已被新文件占用，仍可尝试抢救导出',
      };
    case 'overwritten':
      return {
        label: '已覆盖',
        tone: 'danger',
        description: '绝大多数数据簇已被占用，恢复内容可能损坏',
      };
    case 'suspected_trimmed':
      return {
        label: '疑似 TRIM',
        tone: 'warning',
        description: '抽样数据簇全为零，可能已被 SSD TRIM 擦除（仍可手动尝试导出）',
      };
    case 'degraded':
      return {
        label: '校验降级',
        tone: 'warning',
        description: 'MFT USA 校验存在轻微软损，已尽力保留原记录供预览和导出',
      };
  }
}

export interface EncodingMeta {
  exportable: boolean;
  label: string;
  note: string;
}

export function getDataEncodingMeta(encoding: DataEncoding): EncodingMeta {
  switch (encoding) {
    case 'plain':
      return { exportable: true, label: '标准', note: '可直接只读提取导出' };
    case 'compressed_lznt1':
      return {
        exportable: true,
        label: 'NTFS 压缩（自动解压）',
        note: 'NTFS LZNT1 压缩文件，预览和导出时将自动只读解压还原',
      };
    case 'encrypted_efs':
      return {
        exportable: false,
        label: 'EFS 加密',
        note: '文件受 Windows EFS 加密保护，纯只读恢复无法还原为明文，导出时将跳过',
      };
    case 'wof_compressed':
      return {
        exportable: false,
        label: 'WOF 压缩',
        note: '检测到 Windows 叠加压缩（WOF）重解析流，当前暂不支持直接解码，导出时将跳过',
      };
  }
}

export interface VolumeHint {
  tone: 'info' | 'warn' | 'danger';
  title: string;
  message: string;
}

export function isDeepScanAvailable(volume: RecoveryVolumeInfo | null): boolean {
  if (!volume) return false;
  return Boolean(volume.deepScanSupported || volume.supported);
}

export function resolveEffectiveScanMode(
  volume: RecoveryVolumeInfo | null,
  requested: RecoveryScanMode,
): RecoveryScanMode {
  if (!volume) return requested;
  if (!volume.supported && volume.deepScanSupported) return 'deep';
  return requested;
}

export function formatImageFormatLabel(format: ImageFormat): string {
  switch (format) {
    case 'raw':
      return 'RAW / IMG';
    case 'vhd':
      return 'VHD';
    case 'vhdx':
      return 'VHDX';
  }
}

export function resolveEffectiveImageScanMode(
  partition: ImagePartitionInfo | null,
  requested: RecoveryScanMode,
): RecoveryScanMode {
  if (!partition) return requested;
  if (!partition.quickScanSupported && partition.deepScanSupported) return 'deep';
  return requested;
}

export function shouldMarkWorkerConnectedAfterOp(
  sourceKind: RecoverySourceKind,
  volumeList: RecoveryVolumeListResponse | null,
): boolean {
  if (sourceKind !== 'live_volume' || !volumeList) return false;
  return !volumeList.isElevated && !volumeList.workerConnected;
}

export function buildImagePartitionHints(
  image: RecoveryImageInfo | null,
  partition: ImagePartitionInfo | null,
  scanMode: RecoveryScanMode = 'quick',
): VolumeHint[] {
  if (!image || !partition) return [];
  const hints: VolumeHint[] = [];
  const effectiveMode = resolveEffectiveImageScanMode(partition, scanMode);

  if (!partition.quickScanSupported && partition.deepScanSupported) {
    hints.push({
      tone: 'warn',
      title: 'RAW / 未识别文件系统分区',
      message:
        '该分区未识别出标准文件系统，已自动切换为「深度签名扫描（按文件头尾签名盲扫，无原文件名）」。',
    });
  } else if (effectiveMode === 'deep') {
    hints.push({
      tone: 'info',
      title: '深度签名扫描模式',
      message:
        '按文件头尾签名盲扫（支持 JPG/PNG/GIF/WebP/PDF/ZIP/Office/7z/MP4/MOV/SQLite），无原文件名与目录结构；NTFS/exFAT/FAT32 自动跳过活文件簇。',
    });
  }
  return hints;
}

export function buildVolumeHints(
  volume: RecoveryVolumeInfo | null,
  scanMode: RecoveryScanMode = 'quick',
): VolumeHint[] {
  if (!volume) return [];
  const hints: VolumeHint[] = [];
  const effectiveMode = resolveEffectiveScanMode(volume, scanMode);

  if (!volume.supported && volume.deepScanSupported) {
    hints.push({
      tone: 'warn',
      title: 'RAW / 未识别文件系统',
      message:
        '该卷未识别出标准文件系统，已自动切换为「深度签名扫描（适用于格式化/RAW 卷，无原文件名）」。',
    });
  } else if (!volume.supported) {
    hints.push({
      tone: 'warn',
      title: '当前文件系统暂未开放',
      message:
        volume.unsupportedReason ??
        '当前支持 NTFS、exFAT 与 FAT32 纯只读恢复引擎，该卷文件系统暂不支持。',
    });
  } else if (effectiveMode === 'deep') {
    hints.push({
      tone: 'info',
      title: '深度签名扫描模式',
      message:
        '按文件头尾签名盲扫（支持 JPG/PNG/GIF/WebP/PDF/ZIP/Office/7z/MP4/MOV/SQLite），无原文件名与目录结构，速度较慢且随时可取消；支持 NTFS/exFAT/FAT32 自动跳过活文件簇。',
    });
  }

  if (volume.mediaKind === 'ssd_nvme' || volume.mediaKind === 'ssd_sata') {
    const fsUpper = volume.filesystem?.toUpperCase();
    const isNonResidentFs = fsUpper === 'EXFAT' || fsUpper === 'FAT32';
    hints.push({
      tone: 'info',
      title: 'SSD TRIM 说明',
      message: isNonResidentFs
        ? `固态硬盘删除文件后若已触发 TRIM / Deallocate，对应数据簇会被主控清零且无法通过纯软件恢复；${volume.filesystem} 无 MFT 驻留小文件机制。`
        : '固态硬盘删除非驻留文件后若已触发 TRIM / Deallocate，对应数据簇会被主控清零且无法通过纯软件恢复；但小于约 700 B 的 MFT 驻留小文件（如 .env、密钥或短配置）通常不受 TRIM 影响。',
    });
  }

  if (volume.dirtyBit === 'dirty') {
    hints.push({
      tone: 'warn',
      title: '检测到脏卷标记',
      message:
        volume.dirtyNote ??
        '该卷存在未正常卸载或文件系统脏标记，恢复结果可能不完整（不会修改源盘，可继续只读扫描）。',
    });
  }

  return hints;
}

export function formatRecoveryTimestamp(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms <= 0) return '—';
  return formatTimestamp(ms);
}

export function summarizeExportPreflight(report: ExportPreflightReport): {
  headline: string;
  riskLines: string[];
  sameVolumeLevel: 'none' | 'low' | 'high';
} {
  const riskLines: string[] = [];
  let sameVolumeLevel: 'none' | 'low' | 'high' = 'none';

  if (report.isSameVolume) {
    sameVolumeLevel = report.allResident ? 'low' : 'high';
    riskLines.push(
      report.sameVolumeWarning ??
        (report.allResident
          ? '目标目录与源卷相同；所选均为 MFT 驻留小文件，覆盖风险相对较低，仍建议尽量改存其他盘。'
          : '目标目录与源卷相同，且含非驻留文件！向同卷写入极可能永久覆盖其他待救数据。'),
    );
  }

  if (report.fat32OversizedItems.length > 0) {
    const names = report.fat32OversizedItems
      .slice(0, 3)
      .map((i) => `${i.name}（${formatBytes(i.fileSize)}）`)
      .join('、');
    riskLines.push(
      `目标卷为 FAT32，不支持超过 4 GiB 的单文件：${names}${
        report.fat32OversizedItems.length > 3 ? ` 等共 ${report.fat32OversizedItems.length} 项` : ''
      }`,
    );
  }

  if (
    report.targetFreeBytes !== null &&
    report.requiredBytesWithReserve > report.targetFreeBytes
  ) {
    riskLines.push(
      `目标卷空间不足：需要 ${formatBytes(report.requiredBytesWithReserve)}（含 64 MiB 安全缓冲），当前可用 ${formatBytes(report.targetFreeBytes)}。`,
    );
  }

  for (const warn of report.warnings) {
    riskLines.push(warn);
  }

  const headline = report.canProceed
    ? report.isSameVolume
      ? sameVolumeLevel === 'low'
        ? '可继续导出（同卷驻留小文件，需确认风险）'
        : '高风险：同卷导出（强烈建议改存其他盘或 U 盘）'
      : '预检通过，可安全导出'
    : '预检未通过，请先调整目标目录或选中项';

  return { headline, riskLines, sameVolumeLevel };
}

export function canConfirmRecoveryExport(params: {
  preflight: ExportPreflightReport | null;
  allowSameVolume: boolean;
  exporting: boolean;
}): boolean {
  const { preflight, allowSameVolume, exporting } = params;
  if (!preflight || !preflight.canProceed || exporting) return false;
  if (preflight.isSameVolume && !allowSameVolume) return false;
  return true;
}

export function calcScanProgressPercent(progress: RecoveryScanProgress | null): number {
  if (!progress) return 0;
  if (progress.phase === 'completed') return 100;
  if (progress.totalRecords <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((progress.scannedRecords / progress.totalRecords) * 100)));
}

export function formatHexDump(bytes: ReadonlyArray<number>): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const offset = i.toString(16).padStart(8, '0').toUpperCase();
    const hexPart = slice.map((b) => (b & 0xff).toString(16).padStart(2, '0').toUpperCase()).join(' ');
    const paddedHex = hexPart.padEnd(16 * 3 - 1, ' ');
    const asciiPart = slice
      .map((b) => {
        const v = b & 0xff;
        return v >= 0x20 && v <= 0x7e ? String.fromCharCode(v) : '.';
      })
      .join('');
    lines.push(`${offset}  ${paddedHex}  |${asciiPart}|`);
  }
  return lines.join('\n');
}

export function base64ToUint8Array(b64: string): Uint8Array<ArrayBuffer> {
  const clean = b64.replace(/\s+/g, '');
  const binary = atob(clean);
  const buffer = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    view[i] = binary.charCodeAt(i);
  }
  return view;
}

export function buildRecoveryQuery(params: {
  keyword: string;
  category: RecoveryCategoryKey;
  healthFilter: FileHealth | 'all';
  hideSystemMeta: boolean;
  sortBy: RecoverySortField;
  sortOrder: RecoverySortOrder;
  pageIndex: number;
  pageSize?: number;
}): RecoveryQuery {
  const cat = RECOVERY_CATEGORIES.find((c) => c.key === params.category);
  const limit = Math.min(500, Math.max(1, params.pageSize ?? RECOVERY_PAGE_SIZE));
  const kw = params.keyword.trim();
  return {
    keyword: kw.length > 0 ? kw : null,
    extensions: cat?.extensions ? [...cat.extensions] : null,
    healthFilter: params.healthFilter === 'all' ? null : [params.healthFilter],
    hideSystemMeta: params.hideSystemMeta,
    hideRecycleMetadata: true,
    hideSuspectedTrimmed: false,
    orphanedOnly: params.category === 'orphaned',
    recycleBinOnly: params.category === 'recycle_bin',
    minSize: null,
    maxSize: null,
    sortBy: params.sortBy,
    sortOrder: params.sortOrder,
    offset: Math.max(0, params.pageIndex) * limit,
    limit,
  };
}
