import {
  DISKOPS_SNAPSHOT_EXT,
  generateDiskOpsOpId,
  isSystemDiskEntry,
  isWinRePartitionEntry,
  resolveDiskUsableEndBytes,
  toPartitionLocator,
  validateLocalArtifactPath,
} from './diskOps';
import type { DiskPartitionEntry, DiskSmartEntry } from './diskSmart';
import type {
  DiskFingerprint,
  DiskOpPlanDraft,
  QuickFormatSpec,
  SnapshotSourceOp,
  TargetFileSystem,
} from '../types/diskOps';

/** Standard 1 MiB partition alignment unit in bytes. */
export const ONE_MIB = 1024 * 1024;
/** Minimum NTFS / exFAT partition size (16 MiB). */
export const MIN_NTFS_EXFAT_PARTITION_BYTES = 16 * ONE_MIB;
/** Minimum FAT32 partition size on 512-byte logical sector disks (32 MiB). */
export const MIN_FAT32_512B_PARTITION_BYTES = 32 * ONE_MIB;
/** Minimum FAT32 partition size on 4Kn (4096-byte logical sector) disks (260 MiB). */
export const MIN_FAT32_4KN_PARTITION_BYTES = 260 * ONE_MIB;
/** Maximum FAT32 partition size enforced by Windows formatting tools (32 GiB). */
export const MAX_FAT32_PARTITION_BYTES = 32 * 1024 * ONE_MIB;
/** Maximum number of primary partition table slots in an MBR. */
export const MAX_MBR_PRIMARY_SLOTS = 4;

/** GPT attribute bit 0: PLATFORM_REQUIRED (system/firmware protected). */
export const GPT_ATTRIBUTE_PLATFORM_REQUIRED = 1n;
/** GPT attribute bit 63: NO_DRIVE_LETTER (hidden partition). */
export const GPT_ATTRIBUTE_NO_DRIVE_LETTER = 1n << 63n;

const GPT_EFI_TYPE_GUID = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b';
const GPT_MSR_TYPE_GUID = 'e3c9e316-0b5c-4db8-817d-f92df00215ae';
const GPT_RECOVERY_TYPE_GUID = 'de94bba4-06d1-4d40-a16a-bfd50179d6ac';
const MAX_MBR_U32_LBA = 0xffff_ffff;

/** Safely parses a 64-bit GPT attribute mask without truncating to 32 bits. */
export function parseGptAttributesBigInt(
  raw: string | number | bigint | null | undefined,
): bigint {
  if (typeof raw === 'bigint') {
    return raw >= 0n ? raw : BigInt.asUintN(64, raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return 0n;
    try {
      if (/^0[xX][0-9a-fA-F]+$/.test(trimmed)) {
        return BigInt(trimmed);
      }
      if (/^\d+$/.test(trimmed)) {
        return BigInt(trimmed);
      }
    } catch {
      return 0n;
    }
    return 0n;
  }
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    try {
      return BigInt(Math.trunc(raw));
    } catch {
      return 0n;
    }
  }
  return 0n;
}

/** Returns `true` when GPT `NO_DRIVE_LETTER` (bit 63) is set using 64-bit BigInt math. */
export function isGptPartitionHidden(
  raw: string | number | bigint | null | undefined,
): boolean {
  return (parseGptAttributesBigInt(raw) & GPT_ATTRIBUTE_NO_DRIVE_LETTER) !== 0n;
}

/** Returns `true` when GPT `PLATFORM_REQUIRED` (bit 0) is set using 64-bit BigInt math. */
export function isGptPlatformRequired(
  raw: string | number | bigint | null | undefined,
): boolean {
  return (parseGptAttributesBigInt(raw) & GPT_ATTRIBUTE_PLATFORM_REQUIRED) !== 0n;
}

export function parseTargetFileSystemFromOs(raw: string | null | undefined): TargetFileSystem | null {
  if (!raw) return null;
  switch (raw.trim().toUpperCase()) {
    case 'NTFS':
      return 'ntfs';
    case 'EXFAT':
      return 'ex_fat';
    case 'FAT32':
      return 'fat32';
    default:
      return null;
  }
}

export function formatTargetFileSystemLabel(fs: TargetFileSystem): string {
  switch (fs) {
    case 'ntfs':
      return 'NTFS';
    case 'ex_fat':
      return 'exFAT';
    case 'fat32':
      return 'FAT32';
  }
}

export function countUtf16CodeUnits(value: string): number {
  return value.length;
}

function isControlChar(codePoint: number): boolean {
  return codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f);
}

/**
 * Validates and canonicalizes a volume label for the target filesystem,
 * mirroring `diskops-proto/src/crud.rs::validate_volume_label` 1:1.
 */
export function validateVolumeLabel(
  fs: TargetFileSystem,
  label: string,
): { ok: true; canonical: string } | { ok: false; error: string } {
  switch (fs) {
    case 'ntfs': {
      for (const ch of label) {
        const cp = ch.codePointAt(0) ?? 0;
        if (isControlChar(cp)) {
          return {
            ok: false,
            error: `NTFS 卷标包含非法控制字符（U+${cp.toString(16).toUpperCase().padStart(4, '0')}）`,
          };
        }
      }
      const units = countUtf16CodeUnits(label);
      if (units > 32) {
        return {
          ok: false,
          error: `NTFS 卷标长度超出限制（当前 ${units} 个 UTF-16 码元，最多允许 32 个）`,
        };
      }
      return { ok: true, canonical: label };
    }
    case 'ex_fat': {
      for (const ch of label) {
        const cp = ch.codePointAt(0) ?? 0;
        if (isControlChar(cp)) {
          return {
            ok: false,
            error: `exFAT 卷标包含非法控制字符（U+${cp.toString(16).toUpperCase().padStart(4, '0')}）`,
          };
        }
        if ('*?/\\|<>:"'.includes(ch)) {
          return { ok: false, error: `exFAT 卷标包含非法字符 \`${ch}\`` };
        }
      }
      const units = countUtf16CodeUnits(label);
      if (units > 11) {
        return {
          ok: false,
          error: `exFAT 卷标长度超出限制（当前 ${units} 个 UTF-16 码元，最多允许 11 个）`,
        };
      }
      return { ok: true, canonical: label };
    }
    case 'fat32': {
      for (let i = 0; i < label.length; i += 1) {
        const code = label.charCodeAt(i);
        if (code > 0x7f) {
          return {
            ok: false,
            error: 'FAT32 卷标仅允许纯 ASCII 字符，不支持中文、Emoji 或扩展字符',
          };
        }
        if (code < 0x20 || code === 0x7f) {
          return {
            ok: false,
            error: `FAT32 卷标包含非法控制字符（U+${code.toString(16).toUpperCase().padStart(4, '0')}）`,
          };
        }
        const ch = label[i];
        if ('*?/\\|.,;:+=[]<>"'.includes(ch)) {
          return { ok: false, error: `FAT32 卷标包含非法字符 \`${ch}\`` };
        }
      }
      if (label.length > 11) {
        return {
          ok: false,
          error: `FAT32 卷标长度超出限制（当前 ${label.length} 字节，最多允许 11 个 ASCII 字符）`,
        };
      }
      return { ok: true, canonical: label.toUpperCase() };
    }
  }
}

function parseDriveLetterChar(raw: string, allowDevicePrefix: boolean): string | null {
  let s = raw.trim();
  if (allowDevicePrefix) {
    s = s.replace(/^(\\\\\?\\|\\\\\.\\|\/\/\?\/|\/\/\.\/)/, '');
  }
  s = s.replace(/[\\/]$/, '');
  s = s.replace(/:$/, '');
  if (/^[A-Za-z]$/.test(s)) {
    return s.toUpperCase();
  }
  return null;
}

/** Canonicalizes `"d"`, `"D:"`, `"d:\\"` into `"D:"`. */
export function canonicalizeDriveLetter(raw: string): string | null {
  const ch = parseDriveLetterChar(raw, false);
  return ch ? `${ch}:` : null;
}

/** Validates an assignable Windows drive letter (`D:`..=`Z:`), blocking `A:`/`B:`/`C:` and conflicts. */
export function validateAssignableDriveLetter(
  letter: string,
  userOccupied: ReadonlyArray<string>,
  adminOccupied: ReadonlyArray<string> = [],
): { ok: true; canonical: string } | { ok: false; error: string } {
  const ch = parseDriveLetterChar(letter, false);
  if (!ch) {
    return {
      ok: false,
      error: `盘符格式非法：${JSON.stringify(letter)}（仅支持单个英文字母如 D 或 D:）`,
    };
  }
  if (ch === 'A' || ch === 'B' || ch === 'C') {
    return { ok: false, error: `盘符 ${ch}: 属于系统保留盘符，永久禁止分配或改写` };
  }
  const canonical = `${ch}:`;
  const userSet = new Set(
    userOccupied
      .map((s) => parseDriveLetterChar(s, true))
      .filter((x): x is string => x !== null),
  );
  if (userSet.has(ch)) {
    return { ok: false, error: `盘符 ${canonical} 已被当前用户会话占用` };
  }
  const adminSet = new Set(
    adminOccupied
      .map((s) => parseDriveLetterChar(s, true))
      .filter((x): x is string => x !== null),
  );
  if (adminSet.has(ch)) {
    return { ok: false, error: `盘符 ${canonical} 已被管理员会话占用（Split-Token 冲突）` };
  }
  return { ok: true, canonical };
}

/** Lists assignable drive letters (`D:`..=`Z:`) excluding occupied letters in either session. */
export function listAvailableDriveLetters(
  userOccupied: ReadonlyArray<string>,
  adminOccupied: ReadonlyArray<string> = [],
): string[] {
  const blocked = new Set(['A', 'B', 'C']);
  for (const s of [...userOccupied, ...adminOccupied]) {
    const ch = parseDriveLetterChar(s, true);
    if (ch) blocked.add(ch);
  }
  const result: string[] = [];
  for (let code = 'D'.charCodeAt(0); code <= 'Z'.charCodeAt(0); code += 1) {
    const ch = String.fromCharCode(code);
    if (!blocked.has(ch)) {
      result.push(`${ch}:`);
    }
  }
  return result;
}

export interface NewPartitionGeometryInput {
  partitionStyle: 'GPT' | 'MBR' | 'RAW' | 'Unknown';
  logicalSectorSize: number;
  diskLengthBytes: number;
  startingOffset: number;
  partitionLength: number;
  filesystem?: TargetFileSystem | null;
  gptFirstUsableLba?: number | null;
  gptLastUsableLba?: number | null;
  existingMbrSlotCount?: number;
}

function isSupportedSectorSize(sec: number): boolean {
  return sec === 512 || sec === 1024 || sec === 2048 || sec === 4096;
}

/** Mirrors `diskops-proto/src/crud.rs::validate_new_partition_geometry` 1:1. */
export function validateNewPartitionGeometry(
  input: NewPartitionGeometryInput,
): { ok: true } | { ok: false; error: string } {
  if (!isSupportedSectorSize(input.logicalSectorSize)) {
    return { ok: false, error: `不支持的逻辑扇区大小：${input.logicalSectorSize} 字节` };
  }
  const sec = input.logicalSectorSize;
  if (!Number.isFinite(input.partitionLength) || input.partitionLength <= 0) {
    return { ok: false, error: '新建分区长度必须大于 0' };
  }
  if (input.startingOffset < ONE_MIB || input.startingOffset % ONE_MIB !== 0) {
    return {
      ok: false,
      error: `新建分区起始偏移（${input.startingOffset} 字节）必须 >= 1 MiB 且按 1 MiB 对齐`,
    };
  }
  if (input.partitionLength % ONE_MIB !== 0) {
    return {
      ok: false,
      error: `新建分区长度（${input.partitionLength} 字节）必须按 1 MiB 对齐`,
    };
  }
  const end = input.startingOffset + input.partitionLength;
  if (!Number.isSafeInteger(end) || end > input.diskLengthBytes) {
    return {
      ok: false,
      error: `新建分区超出物理磁盘总长度（分区末尾 ${end} > 磁盘长度 ${input.diskLengthBytes}）`,
    };
  }

  if (input.filesystem) {
    if (input.filesystem === 'ntfs' || input.filesystem === 'ex_fat') {
      if (input.partitionLength < MIN_NTFS_EXFAT_PARTITION_BYTES) {
        return {
          ok: false,
          error: `${formatTargetFileSystemLabel(input.filesystem)} 分区最小长度需为 16 MiB（当前 ${input.partitionLength} 字节）`,
        };
      }
    } else if (input.filesystem === 'fat32') {
      const minBytes =
        input.logicalSectorSize === 4096
          ? MIN_FAT32_4KN_PARTITION_BYTES
          : MIN_FAT32_512B_PARTITION_BYTES;
      if (input.partitionLength < minBytes) {
        return {
          ok: false,
          error: `在 ${input.logicalSectorSize}B 逻辑扇区下，FAT32 分区最小长度需为 ${minBytes / ONE_MIB} MiB（当前 ${input.partitionLength} 字节）`,
        };
      }
      if (input.partitionLength > MAX_FAT32_PARTITION_BYTES) {
        return {
          ok: false,
          error: `FAT32 分区最大长度不得超过 32 GiB（当前 ${input.partitionLength} 字节）`,
        };
      }
    }
  }

  const startLba = Math.floor(input.startingOffset / sec);
  const sectorCount = Math.floor(input.partitionLength / sec);
  if (sectorCount <= 0) {
    return { ok: false, error: '新建分区扇区数必须大于 0' };
  }
  const endLba = startLba + sectorCount - 1;

  if (input.partitionStyle === 'GPT') {
    const first = input.gptFirstUsableLba;
    const last = input.gptLastUsableLba;
    if (first === null || first === undefined) {
      return { ok: false, error: 'GPT 新建分区缺少 first_usable_lba 元数据' };
    }
    if (last === null || last === undefined) {
      return { ok: false, error: 'GPT 新建分区缺少 last_usable_lba 元数据' };
    }
    if (first > last) {
      return {
        ok: false,
        error: `GPT 可用 LBA 范围非法：first_usable_lba (${first}) > last_usable_lba (${last})`,
      };
    }
    if (startLba < first || endLba > last) {
      return {
        ok: false,
        error: `GPT 新建分区 LBA 区间 [${startLba}, ${endLba}] 超出可用范围 [${first}, ${last}]`,
      };
    }
  } else if (input.partitionStyle === 'MBR') {
    if (input.logicalSectorSize !== 512) {
      return {
        ok: false,
        error: `MBR 分区表仅支持 512B 逻辑扇区（当前 ${input.logicalSectorSize}B）`,
      };
    }
    const existingSlots = input.existingMbrSlotCount ?? 0;
    if (existingSlots >= MAX_MBR_PRIMARY_SLOTS) {
      return {
        ok: false,
        error: `MBR 主分区槽位已满（已有 ${existingSlots} 个，最多 4 个）`,
      };
    }
    if (startLba > MAX_MBR_U32_LBA || sectorCount > MAX_MBR_U32_LBA || endLba > MAX_MBR_U32_LBA) {
      return {
        ok: false,
        error: `MBR 分区 LBA/扇区数超出 32 位上限 u32::MAX（start=${startLba}, count=${sectorCount}, end=${endLba}）`,
      };
    }
  } else {
    return { ok: false, error: '目标磁盘尚未初始化为 GPT 或 MBR 分区表，禁止直接新建分区' };
  }

  return { ok: true };
}

export interface UnallocatedGap {
  rawStartBytes: number;
  rawEndBytes: number;
  alignedStartBytes: number;
  alignedEndBytes: number;
  alignedLengthBytes: number;
}

/** Counts primary MBR partition slots (excluding logical drives inside extended containers). */
export function countMbrPrimarySlots(partitions: ReadonlyArray<DiskPartitionEntry>): number {
  return partitions.filter((p) => {
    const lower = p.typeLabel.toLowerCase();
    return !lower.includes('logical') && !p.typeLabel.includes('逻辑');
  }).length;
}

/** Resolves effective GPT usable start/end bytes using `usableStartBytes` and `resolveDiskUsableEndBytes`. */
export function resolveDiskUsableBoundsBytes(disk: DiskSmartEntry): {
  startBytes: number;
  endBytes: number;
  logicalSectorSize: number;
} {
  const layout = disk.partitionLayout;
  const logicalSectorSize =
    layout?.logicalSectorSize && layout.logicalSectorSize >= 512 ? layout.logicalSectorSize : 512;
  const endBytes = resolveDiskUsableEndBytes(disk);
  let startBytes = ONE_MIB;
  if (layout?.tableStyle === 'GPT') {
    if (typeof layout.usableStartBytes === 'number' && layout.usableStartBytes > 0) {
      startBytes = layout.usableStartBytes;
    } else {
      startBytes = (2 + Math.ceil(16_384 / logicalSectorSize)) * logicalSectorSize;
    }
  }
  return { startBytes, endBytes, logicalSectorSize };
}

/** Computes 1 MiB-aligned unallocated gaps (>= 1 MiB) on an initialized GPT/MBR disk. */
export function computeUnallocatedGaps(disk: DiskSmartEntry): UnallocatedGap[] {
  const layout = disk.partitionLayout;
  if (!layout || layout.status !== 'available') return [];
  if (layout.tableStyle !== 'GPT' && layout.tableStyle !== 'MBR') return [];

  const { startBytes: usableStart, endBytes: usableEnd } = resolveDiskUsableBoundsBytes(disk);
  if (usableEnd <= usableStart) return [];

  const occupied = layout.partitions
    .filter((p) => p.sizeBytes > 0)
    .map((p) => ({
      start: Math.max(usableStart, p.startingOffset),
      end: Math.min(usableEnd, p.startingOffset + p.sizeBytes),
    }))
    .filter((r) => r.end > r.start)
    .sort((a, b) => a.start - b.start);

  const merged: Array<{ start: number; end: number }> = [];
  for (const r of occupied) {
    const prev = merged[merged.length - 1];
    if (prev && r.start <= prev.end) {
      prev.end = Math.max(prev.end, r.end);
    } else {
      merged.push({ start: r.start, end: r.end });
    }
  }

  const gaps: UnallocatedGap[] = [];
  let cursor = usableStart;
  const pushGap = (rawStart: number, rawEnd: number) => {
    if (rawEnd <= rawStart) return;
    const alignedStart = Math.max(ONE_MIB, Math.ceil(rawStart / ONE_MIB) * ONE_MIB);
    const alignedEnd = Math.floor(rawEnd / ONE_MIB) * ONE_MIB;
    if (alignedEnd - alignedStart >= ONE_MIB) {
      gaps.push({
        rawStartBytes: rawStart,
        rawEndBytes: rawEnd,
        alignedStartBytes: alignedStart,
        alignedEndBytes: alignedEnd,
        alignedLengthBytes: alignedEnd - alignedStart,
      });
    }
  };

  for (const span of merged) {
    pushGap(cursor, span.start);
    cursor = Math.max(cursor, span.end);
  }
  pushGap(cursor, usableEnd);
  return gaps;
}

export interface ActionEligibility {
  allowed: boolean;
  reason: string | null;
}

function isProtectedTypeLabelOrGuid(part: DiskPartitionEntry): boolean {
  const lower = part.typeLabel.toLowerCase();
  const guid = part.gptTypeGuid?.trim().toLowerCase() ?? '';
  if (
    guid === GPT_EFI_TYPE_GUID ||
    guid === GPT_MSR_TYPE_GUID ||
    guid === GPT_RECOVERY_TYPE_GUID
  ) {
    return true;
  }
  if (
    lower.includes('efi') ||
    lower.includes('esp') ||
    lower.includes('msr') ||
    lower.includes('reserved') ||
    lower.includes('microsoft reserved') ||
    part.typeLabel.includes('保留')
  ) {
    return true;
  }
  return false;
}

/** Returns `true` for system/boot/ESP/MSR/WinRE/PLATFORM_REQUIRED/MBR-extended partitions. */
export function isProtectedPartition(part: DiskPartitionEntry): boolean {
  if (part.driveLetter && part.driveLetter.trim().toUpperCase().startsWith('C:')) {
    return true;
  }
  if (isWinRePartitionEntry(part)) return true;
  if (isGptPlatformRequired(part.gptAttributes)) return true;
  if (part.mbrBootIndicator) return true;
  if (
    part.mbrType !== null &&
    part.mbrType !== undefined &&
    [0x05, 0x0f, 0x85, 0x27, 0xef, 0xee].includes(part.mbrType)
  ) {
    return true;
  }
  return isProtectedTypeLabelOrGuid(part);
}

function checkDiskLayoutReady(disk: DiskSmartEntry, requireWritableTable: boolean): ActionEligibility {
  const layout = disk.partitionLayout;
  if (!layout || layout.status !== 'available') {
    return { allowed: false, reason: '需管理员权限读取完整分区布局' };
  }
  if (!layout.hardwareFingerprint) {
    return { allowed: false, reason: '缺少目标盘精确 5 元组指纹，请以管理员身份重新体检' };
  }
  if (layout.tableStyle !== 'GPT' && layout.tableStyle !== 'MBR') {
    return { allowed: false, reason: `当前分区表类型（${layout.tableStyle}）不支持此操作` };
  }
  if (layout.isHybridMbr) {
    return { allowed: false, reason: '检测到 Hybrid MBR 混合分区表，已拦截写盘' };
  }
  if (layout.isLdmDynamic) {
    return { allowed: false, reason: '检测到动态磁盘（LDM），已拦截写盘' };
  }
  if (layout.diskAttributes?.isStorageSpaces) {
    return { allowed: false, reason: '检测到存储空间虚拟卷，已拦截写盘' };
  }
  if (layout.hasSpannedVolume) {
    return { allowed: false, reason: '检测到跨区/跨盘卷，已拦截写盘' };
  }
  if (requireWritableTable) {
    if (layout.diskAttributes?.isReadOnly) {
      return { allowed: false, reason: '目标磁盘处于只读状态' };
    }
    if (layout.diskAttributes?.isOffline) {
      return { allowed: false, reason: '目标磁盘处于脱机状态' };
    }
  }
  return { allowed: true, reason: null };
}

export function canCreatePartitionOnDisk(disk: DiskSmartEntry): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, true);
  if (!ready.allowed) return ready;
  const layout = disk.partitionLayout!;
  if (layout.tableStyle === 'MBR') {
    if (layout.logicalSectorSize && layout.logicalSectorSize !== 512) {
      return { allowed: false, reason: '4Kn MBR 磁盘不支持新建分区' };
    }
    if (countMbrPrimarySlots(layout.partitions) >= MAX_MBR_PRIMARY_SLOTS) {
      return { allowed: false, reason: 'MBR 主分区槽位已满（4/4）' };
    }
  }
  return { allowed: true, reason: null };
}

export function canFormatPartition(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, false);
  if (!ready.allowed) return ready;
  if (isProtectedPartition(part)) {
    return { allowed: false, reason: '受保护的系统/引导/ESP/MSR/WinRE 分区禁止格式化' };
  }
  if (part.bitlockerStatus === 'locked' || part.bitlockerStatus === 'unlocked') {
    return { allowed: false, reason: '请先关闭/解密 BitLocker 后再执行格式化' };
  }
  return { allowed: true, reason: null };
}

export function canDeletePartition(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, true);
  if (!ready.allowed) return ready;
  if (isProtectedPartition(part)) {
    return { allowed: false, reason: '受保护的系统/引导/ESP/MSR/WinRE/扩展容器分区禁止删除' };
  }
  return { allowed: true, reason: null };
}

export function canChangeVolumeLabel(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, false);
  if (!ready.allowed) return ready;
  if (part.bitlockerStatus === 'locked') {
    return { allowed: false, reason: 'BitLocker 卷处于锁定状态，请先解锁' };
  }
  const fs = parseTargetFileSystemFromOs(part.filesystem);
  if (!fs) {
    return { allowed: false, reason: '仅支持 NTFS / exFAT / FAT32 文件系统修改卷标' };
  }
  return { allowed: true, reason: null };
}

export function canChangeDriveLetter(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, false);
  if (!ready.allowed) return ready;
  if (part.driveLetter && ['A:', 'B:', 'C:'].includes(canonicalizeDriveLetter(part.driveLetter) ?? '')) {
    return { allowed: false, reason: '禁止修改或移除系统保留盘符 A:/B:/C:' };
  }
  if (isProtectedPartition(part)) {
    return { allowed: false, reason: '受保护的系统/引导/恢复分区禁止修改盘符' };
  }
  if (part.bitlockerStatus === 'locked') {
    return { allowed: false, reason: 'BitLocker 卷处于锁定状态，请先解锁' };
  }
  return { allowed: true, reason: null };
}

export function canTogglePartitionHidden(
  disk: DiskSmartEntry,
  part: DiskPartitionEntry,
): ActionEligibility {
  const ready = checkDiskLayoutReady(disk, disk.partitionLayout?.tableStyle === 'GPT');
  if (!ready.allowed) return ready;
  if (part.driveLetter && ['A:', 'B:', 'C:'].includes(canonicalizeDriveLetter(part.driveLetter) ?? '')) {
    return { allowed: false, reason: '禁止隐藏系统盘符 A:/B:/C:' };
  }
  if (isGptPlatformRequired(part.gptAttributes)) {
    return { allowed: false, reason: '带有 PLATFORM_REQUIRED (bit 0) 标志，严禁切换隐藏属性' };
  }
  if (isProtectedPartition(part)) {
    return { allowed: false, reason: '受保护的系统/引导/ESP/MSR/WinRE 分区禁止隐藏' };
  }
  return { allowed: true, reason: null };
}

export function expectedFormatConfirmToken(part: DiskPartitionEntry): string {
  const drv = part.driveLetter ? canonicalizeDriveLetter(part.driveLetter) : null;
  return drv ? `FORMAT ${drv}` : `FORMAT #${part.partitionNumber}`;
}

export function expectedDeleteConfirmToken(part: DiskPartitionEntry): string {
  const drv = part.driveLetter ? canonicalizeDriveLetter(part.driveLetter) : null;
  return drv ? `DELETE ${drv}` : `DELETE #${part.partitionNumber}`;
}

export function formatSnapshotSourceOpMeta(
  sourceOp: SnapshotSourceOp | null | undefined,
): { label: string; badgeClass: string } {
  switch (sourceOp) {
    case 'manual_snapshot':
      return { label: '手动快照', badgeClass: 'bg-hover text-muted' };
    case 'online_shrink':
      return { label: '在线右缩前', badgeClass: 'bg-accent/15 text-accent' };
    case 'online_grow':
      return { label: '在线右扩前', badgeClass: 'bg-accent/15 text-accent' };
    case 'online_shift':
      return { label: '分区右移前', badgeClass: 'bg-warn/15 text-warn' };
    case 'reclaim_right_to_left':
      return { label: 'C ← D 回收前', badgeClass: 'bg-warn/15 text-warn' };
    case 'convert_mbr_to_gpt':
      return { label: 'MBR → GPT 前', badgeClass: 'bg-warn/15 text-warn' };
    case 'convert_gpt_to_mbr':
      return { label: 'GPT → MBR 前', badgeClass: 'bg-warn/15 text-warn' };
    case 'set_partition_hidden':
      return { label: 'SetPartitionHidden', badgeClass: 'bg-accent/15 text-accent' };
    case 'create_partition':
      return { label: 'CreatePartition', badgeClass: 'bg-accent/15 text-accent' };
    case 'delete_partition':
      return { label: 'DeletePartition', badgeClass: 'bg-danger/15 text-danger' };
    case 'rebuild_partition_table':
      return { label: 'RebuildPartitionTable', badgeClass: 'bg-warn/15 text-warn' };
    default:
      return { label: '历史快照', badgeClass: 'bg-hover text-muted' };
  }
}

export function generateCrudOpId(tag: string): string {
  const safe = tag.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 24) || 'crud';
  const rand =
    typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function'
      ? Array.from(crypto.getRandomValues(new Uint32Array(1)))[0]
          .toString(16)
          .padStart(8, '0')
      : Math.floor(Math.random() * 0xffffffff)
          .toString(16)
          .padStart(8, '0');
  return `crud-${safe}-${Date.now().toString(36)}-${rand}`.slice(0, 128);
}

/** Ensures caller supplies a non-empty artifact path passing local safety checks. */
function checkCrudBackupPath(raw: string): string | null {
  const check = validateLocalArtifactPath(raw, DISKOPS_SNAPSHOT_EXT);
  return check.valid ? null : check.reason ?? '快照路径无效';
}

export function buildCreatePartitionDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  startingOffset: number;
  partitionLength: number;
  format: QuickFormatSpec | null;
  driveLetter: string | null;
  userSessionOccupiedLetters: string[];
  backupPath: string;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const { disk, fingerprint } = params;
  const { startBytes, endBytes, logicalSectorSize } = resolveDiskUsableBoundsBytes(disk);
  const geomRes = validateNewPartitionGeometry({
    partitionStyle: fingerprint.partitionStyle,
    logicalSectorSize,
    diskLengthBytes: fingerprint.diskLengthBytes,
    startingOffset: params.startingOffset,
    partitionLength: params.partitionLength,
    filesystem: params.format?.filesystem ?? null,
    gptFirstUsableLba:
      fingerprint.partitionStyle === 'GPT' ? Math.ceil(startBytes / logicalSectorSize) : null,
    gptLastUsableLba:
      fingerprint.partitionStyle === 'GPT' ? Math.floor(endBytes / logicalSectorSize) - 1 : null,
    existingMbrSlotCount: countMbrPrimarySlots(disk.partitionLayout?.partitions ?? []),
  });
  if (!geomRes.ok) return { draft: null, error: geomRes.error };

  let canonicalFormat: QuickFormatSpec | null = null;
  if (params.format) {
    const lblRes = validateVolumeLabel(params.format.filesystem, params.format.volumeLabel);
    if (!lblRes.ok) return { draft: null, error: lblRes.error };
    canonicalFormat = {
      filesystem: params.format.filesystem,
      volumeLabel: lblRes.canonical,
      allocationUnitSize: params.format.allocationUnitSize ?? null,
    };
  }

  let canonicalLetter: string | null = null;
  if (params.driveLetter && params.driveLetter.trim()) {
    const ltrRes = validateAssignableDriveLetter(
      params.driveLetter,
      params.userSessionOccupiedLetters,
    );
    if (!ltrRes.ok) return { draft: null, error: ltrRes.error };
    canonicalLetter = ltrRes.canonical;
  }

  const backupPath = params.backupPath.trim();
  const bakErr = checkCrudBackupPath(backupPath);
  if (bakErr) return { draft: null, error: bakErr };

  return {
    draft: {
      opId: generateCrudOpId('create'),
      targetDiskNumber: disk.physicalIndex,
      expectedFingerprint: fingerprint,
      operation: {
        create_partition: {
          startingOffset: params.startingOffset,
          partitionLength: params.partitionLength,
          format: canonicalFormat,
          driveLetter: canonicalLetter,
          userSessionOccupiedLetters: params.userSessionOccupiedLetters,
          backupPath,
        },
      },
      backupPath,
      rollbackScope: isSystemDiskEntry(disk)
        ? 'single_partition_table_change'
        : 'single_partition_table_change',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export function buildFormatPartitionDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  format: QuickFormatSpec;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const lblRes = validateVolumeLabel(params.format.filesystem, params.format.volumeLabel);
  if (!lblRes.ok) return { draft: null, error: lblRes.error };
  if (
    params.format.filesystem === 'fat32' &&
    params.part.sizeBytes > MAX_FAT32_PARTITION_BYTES
  ) {
    return { draft: null, error: 'FAT32 快速格式化目标分区大小不得超过 32 GiB' };
  }
  return {
    draft: {
      opId: generateCrudOpId('format'),
      targetDiskNumber: params.disk.physicalIndex,
      expectedFingerprint: params.fingerprint,
      operation: {
        format_partition: {
          target: toPartitionLocator(params.part),
          format: {
            filesystem: params.format.filesystem,
            volumeLabel: lblRes.canonical,
            allocationUnitSize: params.format.allocationUnitSize ?? null,
          },
        },
      },
      backupPath: null,
      rollbackScope: 'no_snapshot_required',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export function buildDeletePartitionDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  backupPath: string;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const backupPath = params.backupPath.trim();
  const bakErr = checkCrudBackupPath(backupPath);
  if (bakErr) return { draft: null, error: bakErr };
  return {
    draft: {
      opId: generateCrudOpId('delete'),
      targetDiskNumber: params.disk.physicalIndex,
      expectedFingerprint: params.fingerprint,
      operation: {
        delete_partition: {
          target: toPartitionLocator(params.part),
          backupPath,
        },
      },
      backupPath,
      rollbackScope: 'single_partition_table_change',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export function buildChangeVolumeLabelDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  newLabel: string;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const fs = parseTargetFileSystemFromOs(params.part.filesystem);
  if (!fs) {
    return { draft: null, error: '仅支持 NTFS / exFAT / FAT32 文件系统修改卷标' };
  }
  const lblRes = validateVolumeLabel(fs, params.newLabel);
  if (!lblRes.ok) return { draft: null, error: lblRes.error };
  return {
    draft: {
      opId: generateCrudOpId('label'),
      targetDiskNumber: params.disk.physicalIndex,
      expectedFingerprint: params.fingerprint,
      operation: {
        change_volume_label: {
          target: toPartitionLocator(params.part),
          expectedFilesystem: formatTargetFileSystemLabel(fs),
          newLabel: lblRes.canonical,
        },
      },
      backupPath: null,
      rollbackScope: 'no_snapshot_required',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export function buildChangeDriveLetterDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  newDriveLetter: string | null;
  userSessionOccupiedLetters: string[];
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const oldCanonical = params.part.driveLetter
    ? canonicalizeDriveLetter(params.part.driveLetter)
    : null;
  let newCanonical: string | null = null;
  if (params.newDriveLetter && params.newDriveLetter.trim()) {
    const res = validateAssignableDriveLetter(
      params.newDriveLetter,
      params.userSessionOccupiedLetters,
    );
    if (!res.ok) return { draft: null, error: res.error };
    newCanonical = res.canonical;
  }
  if (!oldCanonical && !newCanonical) {
    return { draft: null, error: '当前分区无盘符，请选择要分配的新盘符' };
  }
  if (oldCanonical && oldCanonical === newCanonical) {
    return { draft: null, error: '新旧盘符相同，无需变更' };
  }
  return {
    draft: {
      opId: generateCrudOpId('letter'),
      targetDiskNumber: params.disk.physicalIndex,
      expectedFingerprint: params.fingerprint,
      operation: {
        change_drive_letter: {
          target: toPartitionLocator(params.part),
          expectedOldDriveLetter: oldCanonical,
          newDriveLetter: newCanonical,
          userSessionOccupiedLetters: params.userSessionOccupiedLetters,
        },
      },
      backupPath: null,
      rollbackScope: 'no_snapshot_required',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

export function buildSetPartitionHiddenDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  hidden: boolean;
  assignDriveLetterOnUnhide: string | null;
  userSessionOccupiedLetters: string[];
  backupPath: string;
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  const backupPath = params.backupPath.trim();
  const bakErr = checkCrudBackupPath(backupPath);
  if (bakErr) return { draft: null, error: bakErr };

  let unhideLetter: string | null = null;
  if (!params.hidden && params.assignDriveLetterOnUnhide && params.assignDriveLetterOnUnhide.trim()) {
    const res = validateAssignableDriveLetter(
      params.assignDriveLetterOnUnhide,
      params.userSessionOccupiedLetters,
    );
    if (!res.ok) return { draft: null, error: res.error };
    unhideLetter = res.canonical;
  }

  return {
    draft: {
      opId: generateDiskOpsOpId('convert_style').replace('convert_style', params.hidden ? 'hide' : 'unhide'),
      targetDiskNumber: params.disk.physicalIndex,
      expectedFingerprint: params.fingerprint,
      operation: {
        set_partition_hidden: {
          target: toPartitionLocator(params.part),
          hidden: params.hidden,
          assignDriveLetterOnUnhide: params.hidden ? null : unhideLetter,
          userSessionOccupiedLetters: params.userSessionOccupiedLetters,
          backupPath,
        },
      },
      backupPath,
      rollbackScope: 'single_partition_table_change',
      requireVirtualDiskOnly: params.requireVirtualDiskOnly ?? false,
    },
    error: null,
  };
}

/** Keeps MBR hide/unhide routed cleanly through `ChangeDriveLetter` (no GPT attribute bit). */
export function buildMbrToggleHiddenDraft(params: {
  disk: DiskSmartEntry;
  fingerprint: DiskFingerprint;
  part: DiskPartitionEntry;
  hide: boolean;
  assignDriveLetterOnUnhide: string | null;
  userSessionOccupiedLetters: string[];
  requireVirtualDiskOnly?: boolean;
}): { draft: DiskOpPlanDraft | null; error: string | null } {
  return buildChangeDriveLetterDraft({
    disk: params.disk,
    fingerprint: params.fingerprint,
    part: params.part,
    newDriveLetter: params.hide ? null : params.assignDriveLetterOnUnhide,
    userSessionOccupiedLetters: params.userSessionOccupiedLetters,
    requireVirtualDiskOnly: params.requireVirtualDiskOnly,
  });
}
