import { canonicalizeDriveLetter, generateCrudOpId, ONE_MIB } from './diskCrud';
import {
  DISKOPS_SNAPSHOT_EXT,
  isSystemDiskEntry,
  validateLocalArtifactPath,
} from './diskOps';
import type { DiskPartitionEntry, DiskSmartEntry } from './diskSmart';
import type {
  DiskOpPlanDraft,
  PartitionStyle,
  RebuildPartitionFsHint,
  RebuildPartitionSpec,
  RebuiltPartitionStatus,
} from '../types/diskOps';
import type {
  CandidateConfidence,
  CandidateFsKind,
  PartitionCandidate,
  PartSearchScanResponse,
} from '../types/partSearch';

/** Canonical Rust error codes (note: Rust constants omit the `ERR_` prefix). */
export const ERR_WORKER_IDLE_DISCONNECTED = 'WORKER_IDLE_DISCONNECTED';
export const ERR_DISK_FINGERPRINT_CHANGED = 'DISK_FINGERPRINT_CHANGED';
export const ERR_PART_SEARCH_UNSUPPORTED = 'UNSUPPORTED_PLATFORM';

/** Maximum byte end representable by a 32-bit MBR LBA (512B sectors, ~2 TiB). */
export const MAX_MBR_END_BYTES = 0xffff_ffff * 512;
export const MAX_MBR_REBUILD_PARTITIONS = 4;
export const MAX_GPT_REBUILD_PARTITIONS = 128;

export const REBUILD_SEVEN_STAGES: ReadonlyArray<{ key: string; label: string }> = [
  { key: 'preflight', label: '双层预检与引导扇区复核' },
  { key: 'creating_snapshot', label: '捕获写前整盘快照' },
  { key: 'locking_volumes', label: '锁定存活卷并反 TOCTOU 核验' },
  { key: 'writing_partition_table', label: '按崩溃安全顺序写回（LBA 0 最后）' },
  { key: 'verifying_sectors', label: 'SHA-256 逐区段回读校验' },
  { key: 'refreshing_kernel', label: '等待内核确认新分区布局' },
  { key: 'restoring_mount_points', label: '恢复原盘符与探测挂载态' },
];

export function isWorkerIdleDisconnectedError(message: string): boolean {
  return message.includes(ERR_WORKER_IDLE_DISCONNECTED);
}

export function isDiskFingerprintChangedError(message: string): boolean {
  return message.includes(ERR_DISK_FINGERPRINT_CHANGED);
}

export function isPartSearchUnsupportedPlatformError(message: string): boolean {
  return message.includes(ERR_PART_SEARCH_UNSUPPORTED);
}

export function getRebuildStageIndex(stage: string): number {
  return REBUILD_SEVEN_STAGES.findIndex((s) => s.key === stage);
}

export interface DiskPartSearchBoundary {
  canWriteback: boolean;
  modeLabel: string;
  summary: string;
  blockReasons: string[];
}

export function evaluateDiskWritebackBoundary(
  disk: DiskSmartEntry | null,
  scanResp: PartSearchScanResponse | null,
): DiskPartSearchBoundary {
  const blockReasons: string[] = [];
  if ((disk && isSystemDiskEntry(disk)) || Boolean(scanResp?.isSystemDisk)) {
    blockReasons.push('系统盘 / 引导盘');
  }
  if (
    Boolean(disk?.partitionLayout?.isLdmDynamic) ||
    Boolean(scanResp?.isLdmDynamic) ||
    Boolean(scanResp?.ldmDetected)
  ) {
    blockReasons.push('LDM 动态磁盘（检测到动态元数据 / 盘尾 PRIVHEAD）');
  }
  if (
    Boolean(disk?.partitionLayout?.diskAttributes?.isStorageSpaces) ||
    Boolean(scanResp?.isStorageSpaces) ||
    Boolean(scanResp?.storageSpacesDetected)
  ) {
    blockReasons.push('Windows Storage Spaces 存储空间虚拟卷');
  }
  if (Boolean(disk?.partitionLayout?.diskAttributes?.isReadOnly) || Boolean(scanResp?.isReadOnly)) {
    blockReasons.push('只读磁盘');
  }
  if (Boolean(disk?.partitionLayout?.diskAttributes?.isOffline) || Boolean(scanResp?.isOffline)) {
    blockReasons.push('脱机磁盘');
  }
  if (Boolean(disk?.partitionLayout?.isHybridMbr)) {
    blockReasons.push('Hybrid MBR 混合分区表');
  }
  if (Boolean(disk?.partitionLayout?.hasSpannedVolume)) {
    blockReasons.push('跨区 / 跨盘卷');
  }

  if (blockReasons.length > 0) {
    return {
      canWriteback: false,
      modeLabel: '仅限只读预览与异盘导出',
      summary: '仅限只读预览与异盘导出，禁止直接写回分区表',
      blockReasons,
    };
  }

  return {
    canWriteback: true,
    modeLabel: '非系统数据盘（可写回）',
    summary: '支持「只读扫描 + 目录预览 + 应急导出 + 安全写回分区表」',
    blockReasons: [],
  };
}

export function rangesOverlap(
  aStart: number,
  aLen: number,
  bStart: number,
  bLen: number,
): boolean {
  if (aLen <= 0 || bLen <= 0) return false;
  const aEnd = aStart + aLen;
  const bEnd = bStart + bLen;
  return aStart < bEnd && bStart < aEnd;
}

export function rangeStrictlyContains(
  outerStart: number,
  outerLen: number,
  innerStart: number,
  innerLen: number,
): boolean {
  if (outerLen <= 0 || innerLen <= 0) return false;
  const outerEnd = outerStart + outerLen;
  const innerEnd = innerStart + innerLen;
  return (
    outerStart <= innerStart &&
    innerEnd <= outerEnd &&
    (outerStart < innerStart || innerEnd < outerEnd)
  );
}

export function isTier0BackupGptCandidate(c: PartitionCandidate): boolean {
  return c.backupGptMeta !== null || c.fsKind === 'backup_gpt_preserved';
}

export function isSuspectedNestedCandidate(c: PartitionCandidate): boolean {
  return c.confidence === 'suspected_nested_image';
}

export function canBrowseCandidate(c: PartitionCandidate): boolean {
  return (
    c.writebackEligibility.status !== 'protected_boundary_only' &&
    c.fsKind !== 'bit_locker_protected_boundary' &&
    c.fsKind !== 'backup_gpt_preserved'
  );
}

export function formatCandidateFsLabel(kind: CandidateFsKind): string {
  switch (kind) {
    case 'ntfs':
      return 'NTFS';
    case 'exfat':
      return 'exFAT';
    case 'fat32':
      return 'FAT32';
    case 'backup_gpt_preserved':
      return 'Backup GPT 原生表项';
    case 'bit_locker_protected_boundary':
      return 'BitLocker 受保护边界';
  }
}

export function formatCandidateConfidenceMeta(confidence: CandidateConfidence): {
  label: string;
  badgeClass: string;
} {
  switch (confidence) {
    case 'high':
      return { label: '高置信度', badgeClass: 'bg-success/15 text-success' };
    case 'medium':
      return { label: '中置信度', badgeClass: 'bg-accent/15 text-accent' };
    case 'low':
      return { label: '低置信度', badgeClass: 'bg-warn/15 text-warn' };
    case 'suspected_nested_image':
      return { label: '疑似嵌套镜像', badgeClass: 'bg-hover text-muted' };
  }
}

export function formatPartSearchStageLabel(stage: string): string {
  switch (stage) {
    case 'tier0_backup_gpt':
      return 'Tier 0 · 盘尾 Backup GPT 与 LDM 检测';
    case 'quick':
      return '快速扫描（1 MiB 边界探测）';
    case 'deep':
      return '深度全扫（逐扇区引导特征检索）';
    default:
      return stage || '扫描中';
  }
}

export interface GroupedCandidates {
  tier0Candidates: PartitionCandidate[];
  conflictGroups: Array<{ groupId: number; candidates: PartitionCandidate[] }>;
  standaloneCandidates: PartitionCandidate[];
  nestedCandidates: PartitionCandidate[];
}

export function partitionCandidatesForDisplay(
  candidates: ReadonlyArray<PartitionCandidate>,
): GroupedCandidates {
  const tier0Candidates: PartitionCandidate[] = [];
  const conflictMap = new Map<number, PartitionCandidate[]>();
  const standaloneCandidates: PartitionCandidate[] = [];
  const nestedCandidates: PartitionCandidate[] = [];

  for (const c of candidates) {
    if (isSuspectedNestedCandidate(c)) {
      nestedCandidates.push(c);
      continue;
    }
    if (c.conflictGroupId !== null) {
      const bucket = conflictMap.get(c.conflictGroupId);
      if (bucket) {
        bucket.push(c);
      } else {
        conflictMap.set(c.conflictGroupId, [c]);
      }
      continue;
    }
    if (isTier0BackupGptCandidate(c)) {
      tier0Candidates.push(c);
    } else {
      standaloneCandidates.push(c);
    }
  }

  const conflictGroups = Array.from(conflictMap.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([groupId, items]) => ({ groupId, candidates: items }));

  return {
    tier0Candidates,
    conflictGroups,
    standaloneCandidates,
    nestedCandidates,
  };
}

export function getCandidateSelectionBlockReason(
  candidate: PartitionCandidate,
  selectedIds: ReadonlyArray<string>,
  allCandidates: ReadonlyArray<PartitionCandidate>,
  diskWritable: boolean,
): string | null {
  if (selectedIds.includes(candidate.id)) {
    return null;
  }
  if (!diskWritable) {
    return '当前目标盘为只读 / 系统 / 受限磁盘，禁止勾选写回';
  }
  if (candidate.writebackEligibility.status !== 'eligible') {
    return candidate.writebackEligibility.reason;
  }

  const byId = new Map(allCandidates.map((c) => [c.id, c]));
  for (const id of selectedIds) {
    if (id === candidate.id) continue;
    const other = byId.get(id);
    if (!other) continue;
    if (
      candidate.conflictGroupId !== null &&
      other.conflictGroupId !== null &&
      candidate.conflictGroupId === other.conflictGroupId
    ) {
      // Mutual exclusion within the same conflict group allows switching selection directly.
      continue;
    }
    if (
      rangesOverlap(
        candidate.startingOffset,
        candidate.partitionLength,
        other.startingOffset,
        other.partitionLength,
      )
    ) {
      if (
        isSuspectedNestedCandidate(candidate) &&
        rangeStrictlyContains(
          other.startingOffset,
          other.partitionLength,
          candidate.startingOffset,
          candidate.partitionLength,
        )
      ) {
        return '已勾选包含此区间的父候选，禁止与疑似嵌套镜像同时勾选';
      }
      if (
        isSuspectedNestedCandidate(other) &&
        rangeStrictlyContains(
          candidate.startingOffset,
          candidate.partitionLength,
          other.startingOffset,
          other.partitionLength,
        )
      ) {
        return '已勾选内部疑似嵌套镜像，禁止与父候选同时勾选';
      }
      return '与当前已选候选分区区间重叠，禁止同时勾选';
    }
  }

  return null;
}

export function toggleCandidateSelection(
  selectedIds: ReadonlyArray<string>,
  candidateId: string,
  allCandidates: ReadonlyArray<PartitionCandidate>,
  diskWritable: boolean,
): { nextSelectedIds: string[]; error: string | null } {
  const uniqueSelected = Array.from(new Set(selectedIds));
  if (uniqueSelected.includes(candidateId)) {
    return {
      nextSelectedIds: uniqueSelected.filter((id) => id !== candidateId),
      error: null,
    };
  }

  const target = allCandidates.find((c) => c.id === candidateId);
  if (!target) {
    return { nextSelectedIds: uniqueSelected, error: '未找到对应的候选分区' };
  }
  if (!diskWritable) {
    return {
      nextSelectedIds: uniqueSelected,
      error: '当前目标盘为只读 / 系统 / 受限磁盘，禁止勾选写回',
    };
  }
  if (target.writebackEligibility.status !== 'eligible') {
    return {
      nextSelectedIds: uniqueSelected,
      error: target.writebackEligibility.reason,
    };
  }

  const byId = new Map(allCandidates.map((c) => [c.id, c]));
  const remainingIds =
    target.conflictGroupId === null
      ? uniqueSelected
      : uniqueSelected.filter((id) => byId.get(id)?.conflictGroupId !== target.conflictGroupId);

  const blockReason = getCandidateSelectionBlockReason(
    target,
    remainingIds,
    allCandidates,
    diskWritable,
  );
  if (blockReason) {
    return { nextSelectedIds: uniqueSelected, error: blockReason };
  }

  return {
    nextSelectedIds: [...remainingIds, target.id],
    error: null,
  };
}

export function clearConflictGroupSelection(
  selectedIds: ReadonlyArray<string>,
  groupId: number,
  allCandidates: ReadonlyArray<PartitionCandidate>,
): string[] {
  const groupIds = new Set(
    allCandidates.filter((c) => c.conflictGroupId === groupId).map((c) => c.id),
  );
  return selectedIds.filter((id) => !groupIds.has(id));
}

export function validateSelectedCandidatesNoOverlap(
  selected: ReadonlyArray<PartitionCandidate>,
): { ok: true } | { ok: false; error: string } {
  const sorted = [...selected].sort((a, b) => a.startingOffset - b.startingOffset);
  for (let i = 0; i < sorted.length; i += 1) {
    const a = sorted[i];
    for (let j = i + 1; j < sorted.length; j += 1) {
      const b = sorted[j];
      if (b.startingOffset >= a.startingOffset + a.partitionLength) {
        break;
      }
      if (
        rangesOverlap(
          a.startingOffset,
          a.partitionLength,
          b.startingOffset,
          b.partitionLength,
        )
      ) {
        return {
          ok: false,
          error: `所选候选区间存在重叠（0x${a.startingOffset.toString(16).toUpperCase()} 与 0x${b.startingOffset.toString(16).toUpperCase()}），已阻止写回`,
        };
      }
    }
  }
  return { ok: true };
}

function extractDriveLetterFromPath(rawPath: string): string | null {
  const cleaned = rawPath.trim().replace(/^\\\\\?\\/, '');
  const match = /^([A-Za-z]):(?:[\\/]|$)/.exec(cleaned);
  return match ? `${match[1].toUpperCase()}:` : null;
}

export function isExportDirOnSamePhysicalDisk(
  destDir: string,
  sourceDisk: DiskSmartEntry | null,
): { sameDisk: boolean; matchedDrive: string | null } {
  const targetDrive = extractDriveLetterFromPath(destDir);
  if (!targetDrive || !sourceDisk || sourceDisk.driveLetters.length === 0) {
    return { sameDisk: false, matchedDrive: null };
  }
  const sourceDrives = new Set(
    sourceDisk.driveLetters
      .map((l) => canonicalizeDriveLetter(l))
      .filter((x): x is string => x !== null),
  );
  if (sourceDrives.has(targetDrive)) {
    return { sameDisk: true, matchedDrive: targetDrive };
  }
  return { sameDisk: false, matchedDrive: null };
}

function hex2(b: number): string {
  return (b & 0xff).toString(16).padStart(2, '0');
}

/**
 * Formats a 16-byte UEFI/Windows Mixed-Endian GUID array into RFC 4122 canonical string,
 * matching `diskops_proto::plan::parse_rfc4122_guid_mixed_endian` 1:1.
 */
export function formatMixedEndianGuid(bytes: ReadonlyArray<number>): string | null {
  if (bytes.length !== 16) return null;
  if (bytes.every((b) => (b & 0xff) === 0)) return null;
  const d1 = `${hex2(bytes[3])}${hex2(bytes[2])}${hex2(bytes[1])}${hex2(bytes[0])}`;
  const d2 = `${hex2(bytes[5])}${hex2(bytes[4])}`;
  const d3 = `${hex2(bytes[7])}${hex2(bytes[6])}`;
  const d4 = `${hex2(bytes[8])}${hex2(bytes[9])}`;
  const d5 = `${hex2(bytes[10])}${hex2(bytes[11])}${hex2(bytes[12])}${hex2(bytes[13])}${hex2(bytes[14])}${hex2(bytes[15])}`;
  return `${d1}-${d2}-${d3}-${d4}-${d5}`;
}

export interface RebuildDiskModeState {
  mode: 'state_a' | 'state_b';
  preserveExistingPartitions: boolean;
  livePartitionCount: number;
  lockedStyle: 'GPT' | 'MBR' | null;
  reason: string;
}

export function detectRebuildDiskModeState(
  disk: DiskSmartEntry | null,
  scanResp: PartSearchScanResponse,
): RebuildDiskModeState {
  const style = scanResp.fingerprint.partitionStyle;
  if (style === 'RAW' || style === 'Unknown') {
    return {
      mode: 'state_a',
      preserveExistingPartitions: false,
      livePartitionCount: 0,
      lockedStyle: null,
      reason: '当前磁盘为 RAW 或无有效分区表（态 A）：默认重建为 GPT，满足条件时可切换 MBR',
    };
  }

  if (disk?.partitionLayout?.status === 'available') {
    const liveCount = disk.partitionLayout.partitions.length;
    if (liveCount > 0) {
      return {
        mode: 'state_b',
        preserveExistingPartitions: true,
        livePartitionCount: liveCount,
        lockedStyle: style,
        reason: `检测到 ${liveCount} 个存活分区（态 B）：锁定沿用 ${style} 并逐字节保留原 GUID / 盘符`,
      };
    }
    return {
      mode: 'state_a',
      preserveExistingPartitions: false,
      livePartitionCount: 0,
      lockedStyle: null,
      reason: `当前 ${style} 分区表不含存活分区（态 A）：默认重建为 GPT，满足条件时可切换 MBR`,
    };
  }

  // Non-elevated fallback heuristic when `disk_smart` cannot read full partition layout.
  if (disk && disk.driveLetters.length > 0) {
    return {
      mode: 'state_b',
      preserveExistingPartitions: true,
      livePartitionCount: disk.driveLetters.length,
      lockedStyle: style,
      reason: `检测到活跃盘符（态 B）：锁定沿用 ${style} 并逐字节保留现存分区`,
    };
  }
  if (scanResp.scannedGaps.length === 0 || scanResp.scannedGaps.length > 1) {
    return {
      mode: 'state_b',
      preserveExistingPartitions: true,
      livePartitionCount: 0,
      lockedStyle: style,
      reason: `未分配间隙分段特征表明可能存在现存分区（态 B）：锁定沿用 ${style}`,
    };
  }
  const onlyGap = scanResp.scannedGaps[0];
  const gapLen = Math.max(0, onlyGap.end - onlyGap.start);
  if (onlyGap.start > 2 * ONE_MIB || gapLen < scanResp.diskSizeBytes - 4 * ONE_MIB) {
    return {
      mode: 'state_b',
      preserveExistingPartitions: true,
      livePartitionCount: 0,
      lockedStyle: style,
      reason: `扫描间隙未覆盖全盘（态 B）：锁定沿用 ${style} 以保护现存分区`,
    };
  }
  return {
    mode: 'state_a',
    preserveExistingPartitions: false,
    livePartitionCount: 0,
    lockedStyle: null,
    reason: `当前 ${style} 磁盘无活跃存活分区（态 A）：默认重建为 GPT，满足条件时可切换 MBR`,
  };
}

export function evaluateMbrTargetEligibility(
  state: RebuildDiskModeState,
  selected: ReadonlyArray<PartitionCandidate>,
  logicalSectorSize: number,
): { allowed: boolean; reason: string | null } {
  if (state.mode === 'state_b') {
    return {
      allowed: false,
      reason: `态 B 存在存活分区，必须沿用原表样式（${state.lockedStyle ?? '原样式'}）`,
    };
  }
  if (logicalSectorSize !== 512) {
    return {
      allowed: false,
      reason: `MBR 仅支持 512B 逻辑扇区（当前磁盘为 ${logicalSectorSize}B）`,
    };
  }
  if (selected.length > MAX_MBR_REBUILD_PARTITIONS) {
    return {
      allowed: false,
      reason: `MBR 最多支持 ${MAX_MBR_REBUILD_PARTITIONS} 个主分区（当前已选 ${selected.length} 个）`,
    };
  }
  if (selected.some((c) => c.fsKind === 'backup_gpt_preserved')) {
    return {
      allowed: false,
      reason: '选中项包含 Backup GPT 原生表项，仅支持写入 GPT 分区表',
    };
  }
  const over2Tib = selected.find(
    (c) => c.startingOffset + c.partitionLength > MAX_MBR_END_BYTES,
  );
  if (over2Tib) {
    return {
      allowed: false,
      reason: '选中分区末尾超出 MBR 2 TiB（32 位 LBA）上限，请使用 GPT',
    };
  }
  return { allowed: true, reason: null };
}

export function expectedRebuildConfirmToken(diskNumber: number): string {
  return `REBUILD DISK ${diskNumber}`;
}

function sanitizeGptName(name: string | null | undefined): string | null {
  if (!name) return null;
  const cleaned = name.replace(/\0/g, '').trim();
  if (!cleaned) return null;
  if (cleaned.length <= 36) return cleaned;
  // Slice carefully without splitting a UTF-16 surrogate pair.
  let out = cleaned.slice(0, 36);
  const last = out.charCodeAt(out.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    out = out.slice(0, -1);
  }
  return out || null;
}

function toRebuildFsHint(kind: CandidateFsKind): RebuildPartitionFsHint | null {
  switch (kind) {
    case 'ntfs':
    case 'exfat':
    case 'fat32':
    case 'backup_gpt_preserved':
      return kind;
    default:
      return null;
  }
}

export function buildRebuildPartitionTableDraft(params: {
  scanResp: PartSearchScanResponse;
  sourceDisk: DiskSmartEntry | null;
  selectedCandidates: ReadonlyArray<PartitionCandidate>;
  targetStyle: PartitionStyle;
  modeState: RebuildDiskModeState;
  backupPath: string;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const { scanResp, sourceDisk, selectedCandidates, targetStyle, modeState } = params;
  const boundary = evaluateDiskWritebackBoundary(sourceDisk, scanResp);
  if (!boundary.canWriteback) {
    return {
      draft: null,
      error: `目标磁盘禁止写回分区表：${boundary.blockReasons.join('；')}`,
    };
  }
  if (selectedCandidates.length === 0) {
    return { draft: null, error: '请至少勾选 1 个可写回的候选分区' };
  }
  if (selectedCandidates.length > MAX_GPT_REBUILD_PARTITIONS) {
    return { draft: null, error: `待写回分区数超出 GPT ${MAX_GPT_REBUILD_PARTITIONS} 槽上限` };
  }
  if (targetStyle !== 'GPT' && targetStyle !== 'MBR') {
    return { draft: null, error: `无效的目标分区表样式：${targetStyle}` };
  }
  if (modeState.mode === 'state_b' && modeState.lockedStyle && targetStyle !== modeState.lockedStyle) {
    return {
      draft: null,
      error: `态 B 存在存活分区，目标样式必须与原表一致（${modeState.lockedStyle}）`,
    };
  }
  if (targetStyle === 'MBR') {
    const mbrCheck = evaluateMbrTargetEligibility(
      modeState,
      selectedCandidates,
      scanResp.logicalSectorSize,
    );
    if (!mbrCheck.allowed) {
      return { draft: null, error: mbrCheck.reason ?? '当前条件不支持重建为 MBR' };
    }
  }

  for (const c of selectedCandidates) {
    if (c.writebackEligibility.status !== 'eligible') {
      return {
        draft: null,
        error: `候选分区 0x${c.startingOffset.toString(16).toUpperCase()} 不允许写回：${c.writebackEligibility.reason}`,
      };
    }
  }
  const overlapRes = validateSelectedCandidatesNoOverlap(selectedCandidates);
  if (!overlapRes.ok) {
    return { draft: null, error: overlapRes.error };
  }

  const backupPath = params.backupPath.trim();
  const bakCheck = validateLocalArtifactPath(backupPath, DISKOPS_SNAPSHOT_EXT);
  if (!bakCheck.valid) {
    return { draft: null, error: bakCheck.reason ?? '快照路径无效' };
  }
  const sameDiskBak = isExportDirOnSamePhysicalDisk(backupPath, sourceDisk);
  if (sameDiskBak.sameDisk) {
    return {
      draft: null,
      error: `快照必须跨盘保存，检测到 ${sameDiskBak.matchedDrive} 位于目标物理盘上`,
    };
  }

  const specs: RebuildPartitionSpec[] = [];
  for (const c of selectedCandidates) {
    const fsHint = toRebuildFsHint(c.fsKind);
    if (!fsHint) {
      return {
        draft: null,
        error: `候选分区 0x${c.startingOffset.toString(16).toUpperCase()} 类型（${formatCandidateFsLabel(c.fsKind)}）禁止写回`,
      };
    }
    const meta = targetStyle === 'GPT' ? c.backupGptMeta : null;
    if (fsHint === 'backup_gpt_preserved' && (!meta || !formatMixedEndianGuid(meta.partitionTypeGuid))) {
      return {
        draft: null,
        error: 'Backup GPT 原生表项缺少有效的 partitionTypeGuid，无法安全写回',
      };
    }
    specs.push({
      startingOffset: c.startingOffset,
      partitionLength: c.partitionLength,
      fsHint,
      gptTypeGuid: meta ? formatMixedEndianGuid(meta.partitionTypeGuid) : null,
      gptUniqueGuid: meta ? formatMixedEndianGuid(meta.uniquePartitionGuid) : null,
      gptAttributes: meta ? meta.attributes : null,
      gptName: meta ? sanitizeGptName(meta.name) : null,
      mbrType: null,
    });
  }

  return {
    draft: {
      opId: generateCrudOpId(`rebuild-d${scanResp.diskNumber}`),
      targetDiskNumber: scanResp.diskNumber,
      expectedFingerprint: scanResp.fingerprint,
      operation: {
        rebuild_partition_table: {
          targetStyle,
          preserveExistingPartitions: modeState.preserveExistingPartitions,
          preservedGptDiskGuid: null,
          partitionsToAdd: specs,
          backupPath,
        },
      },
      backupPath,
      rollbackScope: 'whole_disk_table_change',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export interface ReconciledRebuiltPartition {
  status: RebuiltPartitionStatus;
  effectiveDriveLetter: string | null;
  stillNeedsDriveLetter: boolean;
  livePartition: DiskPartitionEntry | null;
}

export function reconcileRebuiltPartitionsAfterRefresh(
  addedPartitions: ReadonlyArray<RebuiltPartitionStatus>,
  refreshedDisk: DiskSmartEntry | null,
): ReconciledRebuiltPartition[] {
  const layoutAvailable = refreshedDisk?.partitionLayout?.status === 'available';
  const liveParts = layoutAvailable ? refreshedDisk!.partitionLayout!.partitions : [];

  return addedPartitions.map((ap) => {
    const matched =
      liveParts.find(
        (p) =>
          p.startingOffset === ap.startingOffset && p.sizeBytes === ap.partitionLength,
      ) ??
      liveParts.find(
        (p) =>
          ap.partitionNumber > 0 &&
          p.partitionNumber === ap.partitionNumber &&
          p.startingOffset === ap.startingOffset,
      ) ??
      null;

    const liveLetter = matched?.driveLetter
      ? canonicalizeDriveLetter(matched.driveLetter)
      : null;
    const receiptLetter = ap.assignedDriveLetter
      ? canonicalizeDriveLetter(ap.assignedDriveLetter)
      : null;
    const effectiveDriveLetter = matched ? liveLetter : liveLetter ?? receiptLetter;

    return {
      status: ap,
      effectiveDriveLetter,
      stillNeedsDriveLetter: effectiveDriveLetter === null,
      livePartition: matched,
    };
  });
}
