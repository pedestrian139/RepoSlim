import type { DiskPartitionEntry, DiskSmartEntry } from './diskSmart';
import type {
  ArtifactHardwareMatch,
  CompensationStatus,
  DiskFingerprint,
  DiskOpPlanDraft,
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

export function computePartitionRightGapBytes(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): number {
  const layout = disk.partitionLayout;
  const effectiveDiskLength =
    layout?.hardwareFingerprint?.diskLengthBytes || disk.capacityBytes;
  const partEnd = part.startingOffset + part.sizeBytes;
  if (!layout || effectiveDiskLength <= partEnd) return 0;
  let nextStart = effectiveDiskLength;
  for (const other of layout.partitions) {
    if (other.startingOffset > part.startingOffset && other.startingOffset < nextStart) {
      nextStart = other.startingOffset;
    }
  }
  return Math.max(0, nextStart - partEnd);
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
      if (!Number.isFinite(input.deltaBytes) || input.deltaBytes < MIN_SHIFT_TRANSFER_BYTES) {
        return { draft: null, error: '收缩容量必须至少为 1 MiB' };
      }
      const targetLen = p.sizeBytes - Math.floor(input.deltaBytes);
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
      if (!Number.isFinite(input.deltaBytes) || input.deltaBytes < MIN_SHIFT_TRANSFER_BYTES) {
        return { draft: null, error: '扩容容量必须至少为 1 MiB' };
      }
      const targetLen = p.sizeBytes + Math.floor(input.deltaBytes);
      const maxEnd = p.startingOffset + targetLen;
      const effectiveDiskLength =
        input.fingerprint.diskLengthBytes || input.disk.capacityBytes;
      if (maxEnd > effectiveDiskLength) {
        return { draft: null, error: '扩容后分区末尾超出目标磁盘容量' };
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
      const transferBytes = Math.floor(input.deltaBytes);
      if (!Number.isFinite(transferBytes) || transferBytes < MIN_SHIFT_TRANSFER_BYTES) {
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
