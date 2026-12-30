import type { DiskPartitionEntry, DiskSmartEntry } from './diskSmart';
import type {
  ArtifactHardwareMatch,
  CompensationStatus,
  DiskFingerprint,
  DiskOpPlanDraft,
  DiskOpReceipt,
  DiskOpsProgressEvent,
  DiskOpsRiskLevel,
  DiskOpsWizardMode,
  HelperBitLockerStatus,
  PartitionLocator,
} from '../types/diskOps';

export const DISKOPS_PROGRESS_EVENT = 'diskops://progress';
export const DISKOPS_SNAPSHOT_EXT = '.rslim-diskbak';
export const DISKOPS_JOURNAL_EXT = '.rslim-shiftjournal';
export const MIN_SHIFT_TRANSFER_BYTES = 1024 * 1024;
export const ERR_DISKOPS_GATE_BUSY = 'DISK_TASK_GATE_BUSY';
export const ERR_DISKOPS_UNSUPPORTED = 'UNSUPPORTED_PLATFORM';

const WINDOWS_SYSTEM_DIRS = [
  'windows',
  'program files',
  'program files (x86)',
  'programdata',
  'system volume information',
  '$recycle.bin',
  'recovery',
];

function randomHex8(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return buf[0].toString(16).padStart(8, '0');
  }
  return Math.floor(Math.random() * 0xffffffff)
    .toString(16)
    .padStart(8, '0');
}

function sanitizeIdPart(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 32);
}

export function generateDiskOpsRequestId(prefix = 'req'): string {
  const safe = sanitizeIdPart(prefix) || 'req';
  return `${safe}-${Date.now().toString(36)}-${randomHex8()}`.slice(0, 128);
}

export function generateDiskOpsOpId(mode: DiskOpsWizardMode): string {
  const safe = sanitizeIdPart(mode) || 'op';
  return `ui-${safe}-${Date.now().toString(36)}-${randomHex8()}`.slice(0, 128);
}

export function isDiskOpsGateBusyError(message: string): boolean {
  return message.includes(ERR_DISKOPS_GATE_BUSY);
}

export function isDiskOpsUnsupportedPlatformError(message: string): boolean {
  return message.includes(ERR_DISKOPS_UNSUPPORTED);
}

export function validateLocalArtifactPath(
  rawPath: string,
  requiredExt: '.rslim-diskbak' | '.rslim-shiftjournal',
): { valid: boolean; reason: string | null } {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return { valid: false, reason: `请填写 ${requiredExt} 文件的本地绝对路径` };
  }
  if (trimmed.length > 4096) {
    return { valid: false, reason: '路径长度超出安全上限' };
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return { valid: false, reason: '路径包含非法控制字符' };
    }
  }
  if (/^(\\\\.|\/\/\.)[\\/]/.test(trimmed)) {
    return { valid: false, reason: '禁止使用设备命名空间路径（\\\\.\\）' };
  }
  if (/^(\\\\|\/\/)/.test(trimmed)) {
    const isVerbatimDrive = /^\\\\\?\\[A-Za-z]:\\/.test(trimmed);
    if (!isVerbatimDrive) {
      return { valid: false, reason: '禁止使用网络/UNC 共享路径，请指定本地物理盘路径' };
    }
  }
  const normalized = trimmed.replace(/^\\\\\?\\/, '');
  const isWinDriveAbs = /^[A-Za-z]:[\\/]/.test(normalized);
  const isUnixAbs = normalized.startsWith('/') && !normalized.startsWith('//');
  if (!isWinDriveAbs && !isUnixAbs) {
    return { valid: false, reason: '路径必须为本地绝对路径（如 E:\\RepoSlimBackup\\disk.rslim-diskbak）' };
  }
  const segments = normalized.split(/[\\/]/);
  if (segments.some((seg) => seg === '..')) {
    return { valid: false, reason: '路径禁止包含 .. 上级目录跳转' };
  }
  if (segments.some((seg) => ['.git', '.env', '.ssh'].includes(seg.toLowerCase()))) {
    return { valid: false, reason: '禁止将灾备文件存放在 .git/.env/.ssh 等敏感目录中' };
  }
  if (isWinDriveAbs) {
    const firstDir = (segments[1] ?? '').trim().toLowerCase();
    if (WINDOWS_SYSTEM_DIRS.includes(firstDir)) {
      return { valid: false, reason: `禁止将灾备文件存放在系统受保护目录（${segments[1]}）` };
    }
  }
  if (!trimmed.toLowerCase().endsWith(requiredExt)) {
    return { valid: false, reason: `文件扩展名必须为 ${requiredExt}` };
  }
  return { valid: true, reason: null };
}

export function isWinRePartitionEntry(part: DiskPartitionEntry): boolean {
  if (part.mbrType === 0x27) return true;
  const label = part.typeLabel.toLowerCase();
  return label.includes('winre') || label.includes('recovery') || part.typeLabel.includes('恢复');
}

export function isSystemDiskEntry(disk: DiskSmartEntry): boolean {
  if (disk.driveLetters.some((l) => l.trim().toUpperCase().startsWith('C:'))) {
    return true;
  }
  const layout = disk.partitionLayout;
  if (!layout) return false;
  return layout.partitions.some((p) => {
    const lower = p.typeLabel.toLowerCase();
    return lower.includes('efi') || lower.includes('esp') || p.mbrType === 0xef;
  });
}

export function detectSandwichedWinRe(
  partitions: ReadonlyArray<DiskPartitionEntry>,
  leftPart: DiskPartitionEntry,
  rightPart: DiskPartitionEntry,
): DiskPartitionEntry | null {
  const leftEnd = leftPart.startingOffset + leftPart.sizeBytes;
  const rightStart = rightPart.startingOffset;
  if (rightStart <= leftEnd) return null;
  return (
    partitions.find(
      (p) =>
        p.partitionNumber !== leftPart.partitionNumber &&
        p.partitionNumber !== rightPart.partitionNumber &&
        isWinRePartitionEntry(p) &&
        p.startingOffset >= leftEnd &&
        p.startingOffset + p.sizeBytes <= rightStart,
    ) ?? null
  );
}

export function alignBytesDownToBoundary(bytes: number, boundaryBytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  const boundary =
    Number.isFinite(boundaryBytes) && boundaryBytes >= 512 ? Math.floor(boundaryBytes) : 512;
  return Math.floor(bytes / boundary) * boundary;
}

export function resolveDiskUsableEndBytes(disk: DiskSmartEntry): number {
  const layout = disk.partitionLayout;
  const effectiveDiskLength =
    layout?.hardwareFingerprint?.diskLengthBytes || disk.capacityBytes;
  if (layout?.tableStyle === 'GPT') {
    if (typeof layout.usableEndBytes === 'number' && layout.usableEndBytes > 0) {
      return Math.min(layout.usableEndBytes, effectiveDiskLength);
    }
    const sec =
      layout.logicalSectorSize && layout.logicalSectorSize >= 512
        ? layout.logicalSectorSize
        : 512;
    const backupSectors = 1 + Math.ceil(16_384 / sec);
    return Math.max(0, effectiveDiskLength - backupSectors * sec);
  }
  return effectiveDiskLength;
}

export function computePartitionRightGapBytes(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): number {
  const layout = disk.partitionLayout;
  const usableEnd = resolveDiskUsableEndBytes(disk);
  const partEnd = part.startingOffset + part.sizeBytes;
  if (!layout || usableEnd <= partEnd) return 0;
  let nextStart = usableEnd;
  for (const other of layout.partitions) {
    if (other.startingOffset > part.startingOffset && other.startingOffset < nextStart) {
      nextStart = other.startingOffset;
    }
  }
  const sec =
    layout.logicalSectorSize && layout.logicalSectorSize >= 512
      ? layout.logicalSectorSize
      : 512;
  return alignBytesDownToBoundary(Math.max(0, nextStart - partEnd), sec);
}

export function toPartitionLocator(part: DiskPartitionEntry): PartitionLocator {
  return {
    partitionNumber: part.partitionNumber,
    expectedStartingOffset: part.startingOffset,
    expectedPartitionLength: part.sizeBytes,
  };
}

export interface BuildDraftInput {
  mode: DiskOpsWizardMode;
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  opId?: string;
  targetPart?: DiskPartitionEntry | null;
  leftPart?: DiskPartitionEntry | null;
  rightPart?: DiskPartitionEntry | null;
  sandwichedWinRe?: DiskPartitionEntry | null;
  deltaBytes: number;
  backupPath: string;
  journalPath?: string;
  winreJournalPath?: string;
  requireVirtualDiskOnly: boolean;
}

export function buildDiskOpPlanDraft(
  input: BuildDraftInput,
): { draft: DiskOpPlanDraft | null; error: string | null } {
  const opId = input.opId ?? generateDiskOpsOpId(input.mode);
  const backupPath = input.backupPath.trim();
  const bakCheck = validateLocalArtifactPath(backupPath, DISKOPS_SNAPSHOT_EXT);
  if (!bakCheck.valid) {
    return { draft: null, error: bakCheck.reason };
  }

  switch (input.mode) {
    case 'shrink_right': {
      const p = input.targetPart;
      if (!p) return { draft: null, error: '请选择要在线右缩的分区' };
      const clusterAlign = Math.max(4096, input.disk.partitionLayout?.logicalSectorSize ?? 512);
      const alignedDelta = alignBytesDownToBoundary(input.deltaBytes, clusterAlign);
      if (!Number.isFinite(input.deltaBytes) || alignedDelta < MIN_SHIFT_TRANSFER_BYTES) {
        return { draft: null, error: '收缩容量必须至少为 1 MiB' };
      }
      const targetLen = p.sizeBytes - alignedDelta;
      if (targetLen <= 0) {
        return { draft: null, error: '收缩容量必须严格小于当前分区容量' };
      }
      return {
        draft: {
          opId,
          targetDiskNumber: input.disk.physicalIndex,
          expectedFingerprint: input.fingerprint,
          operation: {
            online_shrink_partition: {
              partitionNumber: p.partitionNumber,
              expectedStartingOffset: p.startingOffset,
              expectedPartitionLength: p.sizeBytes,
              targetPartitionLength: targetLen,
            },
          },
          backupPath,
          rollbackScope: 'online_partition_resize',
          requireVirtualDiskOnly: input.requireVirtualDiskOnly,
        },
        error: null,
      };
    }

    case 'grow_right': {
      const p = input.targetPart;
      if (!p) return { draft: null, error: '请选择要在线右扩的分区' };
      const sectorAlign = input.disk.partitionLayout?.logicalSectorSize || 512;
      const alignedDelta = alignBytesDownToBoundary(input.deltaBytes, sectorAlign);
      if (!Number.isFinite(input.deltaBytes) || alignedDelta < MIN_SHIFT_TRANSFER_BYTES) {
        return { draft: null, error: '扩容容量必须至少为 1 MiB' };
      }
      const targetLen = p.sizeBytes + alignedDelta;
      const maxEnd = p.startingOffset + targetLen;
      const usableEnd = resolveDiskUsableEndBytes(input.disk);
      if (maxEnd > usableEnd) {
        return {
          draft: null,
          error:
            input.disk.partitionLayout?.tableStyle === 'GPT'
              ? '扩容后分区末尾超出 GPT 可用空间上限（已扣除末尾备份 GPT 分区表保留区）'
              : '扩容后分区末尾超出目标磁盘容量',
        };
      }
      return {
        draft: {
          opId,
          targetDiskNumber: input.disk.physicalIndex,
          expectedFingerprint: input.fingerprint,
          operation: {
            online_grow_partition: {
              partitionNumber: p.partitionNumber,
              expectedStartingOffset: p.startingOffset,
              expectedPartitionLength: p.sizeBytes,
              targetPartitionLength: targetLen,
            },
          },
          backupPath,
          rollbackScope: 'online_partition_resize',
          requireVirtualDiskOnly: input.requireVirtualDiskOnly,
        },
        error: null,
      };
    }

    case 'reclaim_c_from_d': {
      const left = input.leftPart;
      const right = input.rightPart;
      if (!left || !right) {
        return { draft: null, error: '请选择左侧接收分区与右侧让出分区' };
      }
      if (left.partitionNumber === right.partitionNumber) {
        return { draft: null, error: '左右分区不能为同一分区' };
      }
      if (left.startingOffset >= right.startingOffset) {
        return { draft: null, error: '左侧分区必须位于右侧分区之前' };
      }
      const clusterAlign = Math.max(4096, input.disk.partitionLayout?.logicalSectorSize ?? 512);
      const transferBytes = alignBytesDownToBoundary(input.deltaBytes, clusterAlign);
      if (!Number.isFinite(input.deltaBytes) || transferBytes < MIN_SHIFT_TRANSFER_BYTES) {
        return { draft: null, error: '转移容量必须至少为 1 MiB' };
      }
      if (transferBytes >= right.sizeBytes) {
        return { draft: null, error: '转移容量必须严格小于右侧分区当前容量' };
      }
      const journalPath = (input.journalPath ?? '').trim();
      const jCheck = validateLocalArtifactPath(journalPath, DISKOPS_JOURNAL_EXT);
      if (!jCheck.valid) {
        return { draft: null, error: jCheck.reason };
      }
      let winreJournalPath: string | null = null;
      if (input.sandwichedWinRe) {
        const wj = (input.winreJournalPath ?? '').trim();
        const wjCheck = validateLocalArtifactPath(wj, DISKOPS_JOURNAL_EXT);
        if (!wjCheck.valid) {
          return {
            draft: null,
            error: `检测到夹心 WinRE 分区：${wjCheck.reason}`,
          };
        }
        if (wj.toLowerCase() === journalPath.toLowerCase()) {
          return {
            draft: null,
            error: '夹心 WinRE 的日志路径不能与右分区日志路径相同',
          };
        }
        winreJournalPath = wj;
      }
      return {
        draft: {
          opId,
          targetDiskNumber: input.disk.physicalIndex,
          expectedFingerprint: input.fingerprint,
          operation: {
            reclaim_right_partition_to_left: {
              leftPartition: toPartitionLocator(left),
              rightPartition: toPartitionLocator(right),
              transferBytes,
              sandwichedWinrePartition: input.sandwichedWinRe
                ? toPartitionLocator(input.sandwichedWinRe)
                : null,
              backupPath,
              journalPath,
              winreJournalPath,
            },
          },
          backupPath,
          rollbackScope: 'non_system_partition_shift',
          requireVirtualDiskOnly: input.requireVirtualDiskOnly,
        },
        error: null,
      };
    }

    case 'convert_style': {
      const style = input.fingerprint.partitionStyle;
      if (style !== 'MBR' && style !== 'GPT') {
        return {
          draft: null,
          error: `当前分区表类型（${style}）不支持 MBR ↔ GPT 互转`,
        };
      }
      return {
        draft: {
          opId,
          targetDiskNumber: input.disk.physicalIndex,
          expectedFingerprint: input.fingerprint,
          operation:
            style === 'MBR'
              ? { convert_mbr_to_gpt: { backupPath } }
              : { convert_gpt_to_mbr: { backupPath } },
          backupPath,
          rollbackScope: 'whole_disk_table_change',
          requireVirtualDiskOnly: input.requireVirtualDiskOnly,
        },
        error: null,
      };
    }
  }
}

export interface SecondaryConfirmationInput {
  typedDiskNumber: string;
  expectedDiskNumber: number;
  checkedFingerprint: boolean;
  checkedBackupPath: boolean;
  backupPathValid: boolean;
}

export function verifySecondaryConfirmation(input: SecondaryConfirmationInput): {
  ready: boolean;
  reasons: string[];
} {
  const reasons: string[] = [];
  const trimmed = input.typedDiskNumber.trim();
  const expectedStr = String(input.expectedDiskNumber);
  if (trimmed !== expectedStr) {
    reasons.push(`请准确输入目标物理磁盘序号「${expectedStr}」`);
  }
  if (!input.checkedFingerprint) {
    reasons.push('请勾选确认已核对磁盘 5 元组指纹摘要');
  }
  if (!input.checkedBackupPath) {
    reasons.push('请勾选确认快照/日志落盘路径与写盘风险');
  }
  if (!input.backupPathValid) {
    reasons.push('快照/日志路径尚未通过安全校验');
  }
  return { ready: reasons.length === 0, reasons };
}

/** Pure progress reducer ignoring mismatched requestId and stale heartbeatSeq regressions. */
export function reduceDiskOpsProgress(
  current: DiskOpsProgressEvent | null,
  incoming: DiskOpsProgressEvent,
  expectedRequestId: string,
): DiskOpsProgressEvent | null {
  if (incoming.requestId !== expectedRequestId) return current;
  if (current && incoming.heartbeatSeq < current.heartbeatSeq) return current;
  return incoming;
}

export function formatRiskLevelMeta(level: DiskOpsRiskLevel): {
  label: string;
  badgeClass: string;
} {
  switch (level) {
    case 'low':
      return { label: '低风险（只读/快照）', badgeClass: 'bg-success/15 text-success' };
    case 'medium':
      return { label: '中风险（在线右扩）', badgeClass: 'bg-accent/15 text-accent' };
    case 'high':
      return { label: '高风险（在线右缩）', badgeClass: 'bg-warn/15 text-warn' };
    case 'critical':
      return { label: '极高风险（结构写盘）', badgeClass: 'bg-danger/15 text-danger' };
  }
}

export function formatBitLockerStatusMeta(status: HelperBitLockerStatus): {
  label: string;
  badgeClass: string;
} {
  switch (status) {
    case 'not_encrypted':
      return { label: '未启用加密', badgeClass: 'bg-success/15 text-success' };
    case 'encrypted_or_unlocked':
      return { label: '已启用/已解锁加密', badgeClass: 'bg-danger/15 text-danger' };
    case 'locked':
      return { label: '已锁定加密', badgeClass: 'bg-danger/15 text-danger' };
    case 'unknown':
      return { label: '待提权确认', badgeClass: 'bg-warn/15 text-warn' };
  }
}

export function formatCompensationStatusMeta(status: CompensationStatus): {
  label: string;
  badgeClass: string;
} {
  switch (status) {
    case 'none':
      return { label: '无需补偿', badgeClass: 'bg-hover text-muted' };
    case 'succeeded':
      return { label: '已自动补偿回滚', badgeClass: 'bg-warn/15 text-warn' };
    case 'failed':
      return { label: '自动补偿失败（请立即救盘）', badgeClass: 'bg-danger/15 text-danger' };
  }
}

export function formatHardwareMatchMeta(match: ArtifactHardwareMatch): {
  label: string;
  badgeClass: string;
} {
  switch (match) {
    case 'matched':
      return { label: '硬件指纹匹配', badgeClass: 'bg-success/15 text-success' };
    case 'mismatched':
      return { label: '硬件指纹不匹配', badgeClass: 'bg-danger/15 text-danger' };
    case 'disk_not_found':
      return { label: '未检测到目标盘', badgeClass: 'bg-warn/15 text-warn' };
    case 'unchecked':
      return { label: '未核验', badgeClass: 'bg-hover text-muted' };
  }
}

export function formatShiftPhaseLabel(phase: string | null): string {
  switch (phase) {
    case 'copying_data':
      return '逆序搬移数据块中';
    case 'patching_vbr':
      return '修补主/备 VBR 引导扇区';
    case 'updating_partition_table':
      return '更新分区表起始偏移';
    case 'restoring_mount_points':
      return '恢复盘符与挂载点';
    case 'completed':
      return '已完成';
    default:
      return phase || '未知阶段';
  }
}

const SHIFT_PROGRESS_STAGES = new Set([
  'copying_data',
  'patching_vbr',
  'updating_partition_table',
  'restoring_mount_points',
  'shifting_right',
  'shifting_winre',
]);

const SHRINK_PROGRESS_STAGES = new Set([
  'evacuating_tail',
  'committing_shrink',
  'shrinking_right',
]);

/** Formats the work-unit counter without confusing shift chunks with NTFS clusters. */
export function formatProgressWorkCounter(progress: DiskOpsProgressEvent): string {
  if (typeof progress.movedChunks === 'number' || SHIFT_PROGRESS_STAGES.has(progress.stage)) {
    const chunks = progress.movedChunks ?? progress.movedClusters;
    return `已搬移数据块 ${chunks.toLocaleString('zh-CN')} 块`;
  }
  if (SHRINK_PROGRESS_STAGES.has(progress.stage)) {
    return `已迁移 NTFS 簇 ${progress.movedClusters.toLocaleString('zh-CN')}`;
  }
  if (
    (progress.stage === 'writing_partition_table' || progress.stage === 'verifying_sectors') &&
    progress.movedClusters > 0
  ) {
    return `已处理区段 ${progress.movedClusters.toLocaleString('zh-CN')}`;
  }
  return '';
}

export type ReceiptOutcomeKind =
  | 'success'
  | 'success_with_warning'
  | 'blocked_zero_write'
  | 'failed_after_write';

const ZERO_WRITE_FAILURE_STAGES = new Set([
  'dispatch',
  'preflight',
  'topology',
  'bitlocker',
  'rollback_policy',
  'geometry',
  'open_volume',
  'probe_lock',
  'lock_volume',
  'locking_volumes',
  'verify_layout',
  'snapshot',
  'creating_snapshot',
  'journal',
  'winre',
  'resume',
]);

/** Classifies a terminal receipt accurately so post-write failures are never labeled "safely blocked". */
export function classifyDiskOpReceiptOutcome(receipt: DiskOpReceipt): {
  kind: ReceiptOutcomeKind;
  title: string;
  guidance: string | null;
} {
  if (receipt.ok) {
    if (receipt.shiftResult?.winreStatus === 'disabled_shifted_reenable_failed') {
      return {
        kind: 'success_with_warning',
        title: '执行已完成（WinRE 重启用失败，请按警告处理）',
        guidance: '分区调整已全部完成且未执行回滚；请在管理员终端手动执行 reagentc /enable 并核查恢复环境状态。',
      };
    }
    return {
      kind: 'success',
      title: '执行成功（终态回执）',
      guidance: null,
    };
  }

  const hasShiftWrite = Boolean(receipt.shiftResult && receipt.shiftResult.bytesMoved > 0);
  const hasResizeComp = Boolean(
    receipt.resizeResult && receipt.resizeResult.compensation !== 'none',
  );
  if (ZERO_WRITE_FAILURE_STAGES.has(receipt.stage) && !hasShiftWrite && !hasResizeComp) {
    return {
      kind: 'blocked_zero_write',
      title: '已安全拦截（磁盘未发生任何写入）',
      guidance: '本次操作在写盘前已被安全护栏拦截，目标磁盘未发生任何写入。',
    };
  }

  return {
    kind: 'failed_after_write',
    title: '写入阶段中途终止或待核验（请勿盲目重复写盘）',
    guidance:
      '操作在写入阶段中途终止或处于回读待核验状态，请勿盲目重复写盘；请先刷新硬盘拓扑核对状态，或前往「断点续传与救盘」使用已落盘快照/日志处理。',
  };
}
