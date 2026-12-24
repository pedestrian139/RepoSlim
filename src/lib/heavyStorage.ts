import { invoke } from '@tauri-apps/api/core';
import { formatBytes, stripExtendedPrefix } from './format';

export type HeavyStorageCategory = 'wsl_docker' | 'chat_office';

export type HeavyStorageKind =
  | 'wsl_distro'
  | 'docker_desktop'
  | 'vhdx_disk'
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

export type VhdxMetadataStatus = 'parsed' | 'locked' | 'invalid_format' | 'read_error';

export interface VhdxMetadataInfo {
  vhdxPath: string;
  actualSizeBytes: number;
  virtualSizeBytes: number | null;
  status: VhdxMetadataStatus;
  statusNote: string | null;
}

export interface VhdxReclaimGuide {
  title: string;
  steps: string[];
  commands: string[];
  optionalCommand: string | null;
  optionalNote: string | null;
  disclaimer: string;
}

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

export interface StorageDriveFreeSpace {
  drive: string;
  isSystemDrive: boolean;
  freeBytes: number;
  totalBytes: number;
}

export interface HeavyStorageAdvice {
  id: string;
  name: string;
  category: HeavyStorageCategory;
  kind: HeavyStorageKind;
  matchedPath: string;
  openDir: string;
  driveLetter: string | null;
  onSystemDrive: boolean;
  governanceMode: GovernanceMode;
  riskLevel: RiskLevel;
  badgeLabel: string;
  summary: string;
  migratorHint: string;
  guideTitle: string;
  guideSteps: string[];
  warningNote: string | null;
  canPrefillMigrator: boolean;
  vhdx: VhdxMetadataInfo | null;
  reclaimGuide: VhdxReclaimGuide | null;
  wslPlan: WslMigrationPlan | null;
  drives: StorageDriveFreeSpace[];
}

export interface HeavyStoragePathMatch {
  id: string;
  kind: HeavyStorageKind;
  category: HeavyStorageCategory;
  badgeLabel: string;
  shortHint: string;
  migratorHint: string;
  isVhdxFile: boolean;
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

export function inspectHeavyStoragePath(path: string): Promise<HeavyStorageAdvice | null> {
  const trimmed = path.trim();
  if (!trimmed || !isTauriRuntime()) {
    return Promise.resolve(null);
  }
  return invoke<HeavyStorageAdvice | null>('inspect_heavy_storage_path', { path: trimmed });
}

/**
 * Pure cross-platform path normalizer converting all `\` to `/`, stripping quotes and
 * `\\?\` / `//?/` extended-length prefixes, collapsing repeated `/`, and trimming trailing `/`.
 */
export function normalizePathSlashes(raw: string): string {
  let s = raw.replace(/\0/g, '').trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    s = s.slice(1, -1).trim();
  }
  if (s.startsWith('\\\\?\\UNC\\') || s.startsWith('\\\\?\\unc\\')) {
    s = `//${s.slice(8)}`;
  } else if (s.startsWith('\\\\?\\') || s.startsWith('//?/')) {
    s = s.slice(4);
  }
  s = s.replace(/\\/g, '/');
  const isUnc = s.startsWith('//') && !s.startsWith('///');
  s = s.replace(/\/+/g, '/');
  if (isUnc) {
    s = `/${s}`;
  }
  const driveMatch = /^([A-Za-z]):/.exec(s);
  if (driveMatch) {
    s = `${driveMatch[1].toUpperCase()}:${s.slice(2)}`;
    while (s.length > 3 && s.endsWith('/')) {
      s = s.slice(0, -1);
    }
    return s;
  }
  while (s.length > 1 && !(isUnc && s.length === 2) && s.endsWith('/')) {
    s = s.slice(0, -1);
  }
  return s;
}

function isKnownWslPackageName(lowerPkg: string): boolean {
  return (
    lowerPkg.includes('ubuntu') ||
    lowerPkg.includes('debian') ||
    lowerPkg.includes('kali') ||
    lowerPkg.includes('opensuse') ||
    lowerPkg.includes('sles') ||
    lowerPkg.includes('arch') ||
    lowerPkg.includes('fedora') ||
    lowerPkg.includes('alpine') ||
    lowerPkg.includes('pengwin') ||
    lowerPkg.includes('nix') ||
    lowerPkg.startsWith('canonicalgrouplimited.') ||
    lowerPkg.startsWith('thedebianproject.')
  );
}

/**
 * Instant, read-only path-segment matcher mirroring `src-tauri/src/heavy_storage/mod.rs`.
 * Returns `null` for ordinary software/project paths so UI stays silent when unmatched.
 */
export function matchHeavyStoragePath(
  rawPath: string,
  isDir?: boolean,
): HeavyStoragePathMatch | null {
  const norm = normalizePathSlashes(rawPath);
  if (!norm) return null;

  const segments = norm.split('/').filter((s) => s.length > 0 && !/^[A-Za-z]:$/.test(s));
  if (segments.length === 0) return null;
  const lower = segments.map((s) => s.toLowerCase());
  const last = lower[lower.length - 1];
  const ancestors = lower.slice(0, -1);

  const hasWindow2 = (fn: (a: string, b: string) => boolean) => {
    for (let i = 0; i + 1 < lower.length; i += 1) {
      if (fn(lower[i], lower[i + 1])) return true;
    }
    return false;
  };
  const hasWslPkgLocalState = () => {
    for (let i = 0; i + 2 < lower.length; i += 1) {
      if (lower[i] === 'packages' && isKnownWslPackageName(lower[i + 1]) && lower[i + 2] === 'localstate') {
        return true;
      }
    }
    return false;
  };

  // 1. Virtual disk images (.vhdx)
  if (isDir !== true && last.endsWith('.vhdx')) {
    const isDockerVhdx =
      last === 'docker_data.vhdx' ||
      hasWindow2((a, b) => a === 'docker' && b === 'wsl') ||
      ancestors.some(
        (s) => s === 'docker-desktop' || s === 'docker-desktop-data' || s === 'dockerdesktop',
      );
    if (isDockerVhdx) {
      return {
        id: 'docker-desktop',
        kind: 'docker_desktop',
        category: 'wsl_docker',
        badgeLabel: 'Docker 虚拟盘',
        shortHint: '检测到 Docker Desktop 虚拟磁盘，可查看只读体积解析、prune 与 diskpart 压缩引导。',
        migratorHint:
          '检测到 Docker Desktop 虚拟磁盘，不建议使用 NTFS 联接搬家；请在 Docker Settings → Resources → Advanced → Disk image location 修改路径。',
        isVhdxFile: true,
      };
    }

    const isWslVhdx =
      last === 'ext4.vhdx' ||
      hasWslPkgLocalState() ||
      ancestors.some((s) => s === 'wsl' || s === 'wsl2' || s === 'lxss');
    if (isWslVhdx) {
      return {
        id: 'wsl-distro',
        kind: 'wsl_distro',
        category: 'wsl_docker',
        badgeLabel: 'WSL2 虚拟盘',
        shortHint: '检测到 WSL2 ext4.vhdx，可查看只读回收引导与 wsl --export/--import 迁盘命令。',
        migratorHint:
          '检测到 WSL2 虚拟磁盘，严禁直接用 NTFS 联接搬家；建议优先使用 wsl --export/--import 迁移或执行 compact vdisk 回收空间。',
        isVhdxFile: true,
      };
    }

    return {
      id: 'vhdx-disk',
      kind: 'vhdx_disk',
      category: 'wsl_docker',
      badgeLabel: 'VHDX 磁盘',
      shortHint: '检测到 VHDX 虚拟磁盘镜像，可查看只读逻辑容量与 diskpart 压缩引导。',
      migratorHint:
        '检测到 .vhdx 虚拟磁盘，直接做 NTFS 联接迁移存在锁定与损坏风险；建议先停止相关服务并通过官方设置迁移。',
      isVhdxFile: true,
    };
  }

  // 2. Docker Desktop WSL dir
  const lastWslIdx = lower.lastIndexOf('wsl');
  const isDockerDir =
    hasWindow2((a, b) => a === 'docker' && b === 'wsl') &&
    lastWslIdx !== -1 &&
    (lastWslIdx + 1 >= lower.length ||
      (lastWslIdx + 2 === lower.length &&
        (lower[lastWslIdx + 1] === 'disk' ||
          lower[lastWslIdx + 1] === 'data' ||
          lower[lastWslIdx + 1] === 'main')));
  if (isDockerDir) {
    return {
      id: 'docker-desktop',
      kind: 'docker_desktop',
      category: 'wsl_docker',
      badgeLabel: 'Docker 虚拟盘',
      shortHint: '检测到 Docker Desktop 数据目录，可查看空间回收与官方改路径引导。',
      migratorHint:
        '检测到 Docker Desktop 虚拟磁盘目录，不建议使用 NTFS 联接搬家；请在 Docker Desktop 设置内修改 Disk image location。',
      isVhdxFile: false,
    };
  }

  // 3. WSL distribution dir
  if (hasWslPkgLocalState() || lower.includes('lxss')) {
    return {
      id: 'wsl-distro',
      kind: 'wsl_distro',
      category: 'wsl_docker',
      badgeLabel: 'WSL2 虚拟盘',
      shortHint: '检测到 WSL 发行版数据目录，建议查看只读回收引导或导出/导入迁盘命令。',
      migratorHint:
        '检测到 WSL 发行版目录，严禁直接使用 NTFS 联接搬家；建议优先走 wsl --export / wsl --import 安全迁移。',
      isVhdxFile: false,
    };
  }

  // 4. Chat / Office directories
  if (lower.includes('wechat files') || hasWindow2((a, b) => a === 'tencent' && b === 'wechat')) {
    return {
      id: 'wechat-3x',
      kind: 'we_chat',
      category: 'chat_office',
      badgeLabel: '微信数据',
      shortHint: '检测到微信数据目录，建议优先在微信「设置 → 文件管理」中修改存储路径。',
      migratorHint:
        '检测到微信数据目录（WeChat Files），建议优先通过微信「设置 → 文件管理」官方改路径，避免直接搬运损坏记录。',
      isVhdxFile: false,
    };
  }
  if (lower.includes('xwechat_files') || hasWindow2((a, b) => a === 'tencent' && b === 'xwechat')) {
    return {
      id: 'wechat-4x',
      kind: 'we_chat',
      category: 'chat_office',
      badgeLabel: '微信 4.x 数据',
      shortHint: '检测到微信 4.x 数据目录，建议优先在微信「设置 → 账号与存储」中修改位置。',
      migratorHint:
        '检测到微信 4.x 数据目录（xwechat_files），建议优先通过微信官方设置更改存储位置。',
      isVhdxFile: false,
    };
  }
  if (
    lower.includes('tencent files') ||
    hasWindow2((a, b) => a === 'tencent' && (b === 'qq' || b === 'qqnt'))
  ) {
    return {
      id: 'qq-tencent-files',
      kind: 'qq',
      category: 'chat_office',
      badgeLabel: 'QQ 数据',
      shortHint: '检测到 QQ 数据目录，建议优先在 QQ「设置 → 存储管理」中更改路径。',
      migratorHint:
        '检测到 QQ 数据目录（Tencent Files），建议优先使用 QQ 内置更改文件目录功能。',
      isVhdxFile: false,
    };
  }
  if (lower.includes('wxwork')) {
    return {
      id: 'wecom-wxwork',
      kind: 'we_com',
      category: 'chat_office',
      badgeLabel: '企业微信数据',
      shortHint: '检测到企业微信数据目录，建议优先在客户端「设置 → 文档/文件管理」中更改。',
      migratorHint:
        '检测到企业微信数据目录（WXWork），建议优先通过官方设置修改存储位置。',
      isVhdxFile: false,
    };
  }
  const isDingTalk =
    hasWindow2(
      (a, b) =>
        (a === 'roaming' ||
          a === 'local' ||
          a === 'documents' ||
          a === 'appdata' ||
          a === 'application support' ||
          a === 'alibaba') &&
        b === 'dingtalk',
    ) ||
    lower.some((s) => s === 'dingtalkfiles' || s === 'dingtalk files' || s === 'dingtalk_files');
  if (isDingTalk) {
    return {
      id: 'dingtalk',
      kind: 'ding_talk',
      category: 'chat_office',
      badgeLabel: '钉钉数据',
      shortHint: '检测到钉钉数据目录，建议先在客户端清理缓存并修改默认文件接收目录。',
      migratorHint:
        '检测到钉钉数据目录，建议优先在钉钉设置内修改保存路径；如需搬家请先完全退出钉钉。',
      isVhdxFile: false,
    };
  }
  if (lower.includes('larkshell')) {
    return {
      id: 'feishu-larkshell',
      kind: 'feishu',
      category: 'chat_office',
      badgeLabel: '飞书数据',
      shortHint: '检测到飞书数据目录，建议优先在飞书「设置 → 通用 → 存储空间」中清理缓存。',
      migratorHint:
        '检测到飞书数据目录（LarkShell），建议优先在飞书设置内清理缓存并调整下载目录。',
      isVhdxFile: false,
    };
  }
  const isTelegram =
    hasWindow2((a, b) => a === 'telegram desktop' && b === 'tdata') ||
    hasWindow2(
      (a, b) =>
        (a === 'roaming' || a === 'local' || a === 'appdata' || a === 'application support') &&
        b === 'telegram desktop',
    ) ||
    (lower.includes('tdata') && lower.some((s) => s.includes('telegram')));
  if (isTelegram) {
    return {
      id: 'telegram-tdata',
      kind: 'telegram',
      category: 'chat_office',
      badgeLabel: 'Telegram 数据',
      shortHint: '检测到 Telegram tdata 目录，建议先清理本地媒体缓存再评估迁移。',
      migratorHint:
        '检测到 Telegram tdata 目录，内含登录会话密钥；建议先在客户端清理缓存，搬家前务必完全退出。',
      isVhdxFile: false,
    };
  }

  return null;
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
