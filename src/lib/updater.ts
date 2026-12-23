import { Channel, invoke } from '@tauri-apps/api/core';
import { check, type DownloadEvent, type Update } from '@tauri-apps/plugin-updater';
import { relaunch } from '@tauri-apps/plugin-process';

export const GITHUB_RELEASES_URL = 'https://github.com/pedestrian139/RepoSlim/releases/latest';

export type UpdateRuntimeMode = 'installed_nsis' | 'portable' | 'non_windows';

export interface UpdateRuntimeInfo {
  mode: UpdateRuntimeMode;
  exePath: string;
  exeDir: string;
  exeName: string;
  writable: boolean;
  writableError?: string | null;
}

export interface PortableUpdatePayload {
  currentVersion: string;
  version: string;
  date?: string | null;
  body?: string | null;
  url: string;
  signature: string;
}

export interface UpdateTargetSummary {
  modeLabel: string;
  targetLabel: string;
  writableWarning: string | null;
}

export type AppUpdate =
  | {
      kind: 'plugin';
      version: string;
      body?: string | null;
      runtime: UpdateRuntimeInfo | null;
      pluginUpdate: Update;
      close: () => Promise<void>;
    }
  | {
      kind: 'portable';
      version: string;
      body?: string | null;
      runtime: UpdateRuntimeInfo;
      portable: PortableUpdatePayload;
      close: () => Promise<void>;
    };

export interface DownloadProgress {
  downloaded: number;
  total: number | null;
  percent: number | null;
}

export interface ProgressTrackerState {
  downloaded: number;
  total: number | null;
}

export interface ClassifiedUpdateError {
  code: 'pubkey-missing' | 'timeout' | 'network' | 'github' | 'signature' | 'permission' | 'unknown';
  message: string;
  detail?: string;
  canOpenReleaseFallback: true;
}

export function createProgressTracker(): ProgressTrackerState {
  return { downloaded: 0, total: null };
}

export function applyDownloadEvent(
  state: ProgressTrackerState,
  event: DownloadEvent,
): { state: ProgressTrackerState; progress: DownloadProgress } {
  if (event.event === 'Started') {
    const rawTotal = event.data.contentLength;
    const total =
      typeof rawTotal === 'number' && Number.isFinite(rawTotal) && rawTotal > 0 ? rawTotal : null;
    const nextState: ProgressTrackerState = { downloaded: 0, total };
    return {
      state: nextState,
      progress: {
        downloaded: 0,
        total,
        percent: total ? 0 : null,
      },
    };
  }

  if (event.event === 'Progress') {
    const chunk =
      Number.isFinite(event.data.chunkLength) && event.data.chunkLength > 0
        ? event.data.chunkLength
        : 0;
    const downloaded = state.downloaded + chunk;
    const total = state.total;
    const percent =
      total && total > 0 ? Math.min(100, Math.round((downloaded / total) * 100)) : null;
    const nextState: ProgressTrackerState = { downloaded, total };
    return {
      state: nextState,
      progress: { downloaded, total, percent },
    };
  }

  const total = state.total;
  const downloaded = total && total > 0 ? Math.max(state.downloaded, total) : state.downloaded;
  const nextState: ProgressTrackerState = { downloaded, total };
  return {
    state: nextState,
    progress: {
      downloaded,
      total,
      percent: 100,
    },
  };
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export function classifyUpdateError(err: unknown): ClassifiedUpdateError {
  const raw = (
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : err && typeof err === 'object' && 'message' in err
          ? String((err as { message: unknown }).message)
          : String(err ?? '')
  )
    .replace(/\r\n?/g, '\n')
    .trim();
  const detail = raw || undefined;
  const lower = raw.toLowerCase();
  const detailField = detail ? { detail } : {};
  const isTlsOrCertError =
    lower.includes('tls') ||
    lower.includes('ssl') ||
    lower.includes('certificate') ||
    lower.includes('cert_');

  if (
    lower.includes('replace_with_tauri_updater_pubkey') ||
    (lower.includes('minisign') && lower.includes('decode')) ||
    lower.includes('invalid base64') ||
    ((lower.includes('pubkey') || lower.includes('public key')) &&
      (lower.includes('missing') ||
        lower.includes('empty') ||
        lower.includes('not configured') ||
        lower.includes('decode')))
  ) {
    return {
      code: 'pubkey-missing',
      message: '更新签名公钥尚未配置，请前往 GitHub 手动下载最新版本。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  if (
    lower.includes('signature') ||
    lower.includes('minisign') ||
    lower.includes('pubkey') ||
    lower.includes('public key') ||
    (lower.includes('verify') && !isTlsOrCertError)
  ) {
    return {
      code: 'signature',
      message: '更新包签名校验失败，已中止安装。请前往 GitHub 手动下载。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  if (lower.includes('timeout') || lower.includes('timed out') || lower.includes('etimedout')) {
    return {
      code: 'timeout',
      message: '检查或下载超时，当前网络访问 GitHub 较慢，请重试或前往 GitHub 手动下载。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  if (
    lower.includes('network') ||
    lower.includes('offline') ||
    lower.includes('failed to fetch') ||
    lower.includes('dns') ||
    lower.includes('connection refused') ||
    lower.includes('connection reset') ||
    lower.includes('enotfound') ||
    lower.includes('econnreset') ||
    lower.includes('error sending request') ||
    lower.includes('tls') ||
    lower.includes('certificate') ||
    lower.includes('ssl') ||
    lower.includes('proxy')
  ) {
    return {
      code: 'network',
      message: '网络连接失败，请检查网络、代理或 TLS 证书设置后重试。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  if (
    lower.includes('portable_dir_not_writable') ||
    lower.includes('permission denied') ||
    lower.includes('access is denied') ||
    raw.includes('不可写') ||
    raw.includes('受保护目录')
  ) {
    return {
      code: 'permission',
      message: '当前程序所在目录不可写，请将便携版移出受保护目录（如 Program Files）或以管理员身份运行后重试。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  if (
    /\b(?:403|404|429|500|502|503|504)\b/.test(lower) ||
    lower.includes('status code') ||
    lower.includes('http status') ||
    lower.includes('rate limit') ||
    lower.includes('could not fetch a valid release json') ||
    lower.includes('invalid updater')
  ) {
    return {
      code: 'github',
      message: '无法访问 GitHub 更新源，请稍后重试或手动下载安装包。',
      ...detailField,
      canOpenReleaseFallback: true,
    };
  }

  return {
    code: 'unknown',
    message: raw ? `检查更新失败：${raw}` : '检查更新失败，请稍后重试或前往 GitHub 手动下载。',
    ...detailField,
    canOpenReleaseFallback: true,
  };
}

export function isWindowsRuntime(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /Win/i.test(navigator.platform) || /Windows/i.test(navigator.userAgent);
}

export function formatUpdateTargetSummary(
  runtime: UpdateRuntimeInfo | null,
): UpdateTargetSummary | null {
  if (!runtime || runtime.mode === 'non_windows') return null;

  if (runtime.mode === 'portable') {
    return {
      modeLabel: 'Windows 便携版（原地热替换）',
      targetLabel: `将直接原地更新至：${runtime.exePath}`,
      writableWarning: runtime.writable
        ? null
        : '当前目录不可写，请将便携版移出受保护目录（如 Program Files）或以管理员身份运行。',
    };
  }

  return {
    modeLabel: 'Windows 安装版（原目录覆盖）',
    targetLabel: `将直接原地更新至：${runtime.exeDir}`,
    writableWarning: null,
  };
}

export async function getUpdateRuntimeInfo(): Promise<UpdateRuntimeInfo | null> {
  try {
    return await invoke<UpdateRuntimeInfo>('get_update_runtime_info');
  } catch {
    return null;
  }
}

export async function checkForAppUpdate(): Promise<AppUpdate | null> {
  const runtime = await getUpdateRuntimeInfo();
  if (runtime?.mode === 'portable') {
    const portable = await invoke<PortableUpdatePayload | null>('check_portable_update');
    if (!portable) return null;
    return {
      kind: 'portable',
      version: portable.version,
      body: portable.body,
      runtime,
      portable,
      close: async () => {},
    };
  }

  const pluginUpdate = await check();
  if (!pluginUpdate) return null;
  return {
    kind: 'plugin',
    version: pluginUpdate.version,
    body: pluginUpdate.body,
    runtime,
    pluginUpdate,
    close: () => pluginUpdate.close(),
  };
}

export async function downloadAndInstallUpdate(
  update: AppUpdate,
  onProgress?: (progress: DownloadProgress) => void,
): Promise<void> {
  let state = createProgressTracker();
  const handleEvent = (event: DownloadEvent) => {
    const next = applyDownloadEvent(state, event);
    state = next.state;
    onProgress?.(next.progress);
  };

  if (update.kind === 'portable') {
    const channel = new Channel<DownloadEvent>();
    channel.onmessage = handleEvent;
    await invoke('install_portable_update', {
      update: update.portable,
      onEvent: channel,
    });
    return;
  }

  await update.pluginUpdate.downloadAndInstall(handleEvent);
  // macOS/Linux require an explicit relaunch after installing; Windows NSIS exits automatically.
  if (!isWindowsRuntime()) {
    await relaunch();
  }
}

export function openGitHubReleases(): void {
  if (typeof window !== 'undefined') {
    window.open(GITHUB_RELEASES_URL, '_blank', 'noopener,noreferrer');
  }
}
