import { check, type DownloadEvent, type Update } from '@tauri-apps/plugin-updater';
import { relaunch } from '@tauri-apps/plugin-process';

export const GITHUB_RELEASES_URL = 'https://github.com/pedestrian139/RepoSlim/releases/latest';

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
  code: 'pubkey-missing' | 'timeout' | 'network' | 'github' | 'signature' | 'unknown';
  message: string;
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
  const raw =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : err && typeof err === 'object' && 'message' in err
          ? String((err as { message: unknown }).message)
          : String(err ?? '');
  const lower = raw.toLowerCase();

  if (
    lower.includes('replace_with_tauri_updater_pubkey') ||
    lower.includes('pubkey') ||
    lower.includes('public key') ||
    (lower.includes('minisign') && lower.includes('decode')) ||
    lower.includes('invalid base64')
  ) {
    return {
      code: 'pubkey-missing',
      message: '更新签名公钥尚未配置，请前往 GitHub 手动下载最新版本。',
      canOpenReleaseFallback: true,
    };
  }

  if (lower.includes('timeout') || lower.includes('timed out') || lower.includes('etimedout')) {
    return {
      code: 'timeout',
      message: '检查或下载超时，当前网络访问 GitHub 较慢，请重试或前往 GitHub 手动下载。',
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
    lower.includes('error sending request')
  ) {
    return {
      code: 'network',
      message: '网络连接失败，请检查网络或代理设置后重试。',
      canOpenReleaseFallback: true,
    };
  }

  if (
    lower.includes('github') ||
    lower.includes('404') ||
    lower.includes('403') ||
    lower.includes('429') ||
    lower.includes('502') ||
    lower.includes('503') ||
    lower.includes('status') ||
    lower.includes('latest.json') ||
    lower.includes('release')
  ) {
    return {
      code: 'github',
      message: '无法访问 GitHub 更新源，请稍后重试或手动下载安装包。',
      canOpenReleaseFallback: true,
    };
  }

  if (lower.includes('signature') || lower.includes('verify')) {
    return {
      code: 'signature',
      message: '更新包签名校验失败，已中止安装。请前往 GitHub 手动下载。',
      canOpenReleaseFallback: true,
    };
  }

  return {
    code: 'unknown',
    message: raw ? `检查更新失败：${raw}` : '检查更新失败，请稍后重试或前往 GitHub 手动下载。',
    canOpenReleaseFallback: true,
  };
}

export function isWindowsRuntime(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /Win/i.test(navigator.platform) || /Windows/i.test(navigator.userAgent);
}

export async function checkForAppUpdate(): Promise<Update | null> {
  return check();
}

export async function downloadAndInstallUpdate(
  update: Update,
  onProgress?: (progress: DownloadProgress) => void,
): Promise<void> {
  let state = createProgressTracker();
  await update.downloadAndInstall((event) => {
    const next = applyDownloadEvent(state, event);
    state = next.state;
    onProgress?.(next.progress);
  });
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
