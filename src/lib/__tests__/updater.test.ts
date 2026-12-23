import { describe, expect, it } from 'vitest';
import {
  applyDownloadEvent,
  classifyUpdateError,
  createProgressTracker,
  formatByteSize,
  formatUpdateTargetSummary,
  GITHUB_RELEASES_URL,
  type UpdateRuntimeInfo,
} from '../updater';

describe('updater progress tracking', () => {
  it('computes percentages and byte counts when total size is known', () => {
    let state = createProgressTracker();

    const started = applyDownloadEvent(state, { event: 'Started', data: { contentLength: 1000 } });
    state = started.state;
    expect(started.progress).toEqual({ downloaded: 0, total: 1000, percent: 0 });

    const mid = applyDownloadEvent(state, { event: 'Progress', data: { chunkLength: 250 } });
    state = mid.state;
    expect(mid.progress).toEqual({ downloaded: 250, total: 1000, percent: 25 });

    const nearEnd = applyDownloadEvent(state, { event: 'Progress', data: { chunkLength: 800 } });
    state = nearEnd.state;
    expect(nearEnd.progress).toEqual({ downloaded: 1050, total: 1000, percent: 100 });

    const done = applyDownloadEvent(state, { event: 'Finished' });
    expect(done.progress).toEqual({ downloaded: 1050, total: 1000, percent: 100 });
  });

  it('tracks downloaded bytes with null percent when total size is unknown and snaps to 100% on finish', () => {
    let state = createProgressTracker();

    const started = applyDownloadEvent(state, { event: 'Started', data: {} });
    state = started.state;
    expect(started.progress).toEqual({ downloaded: 0, total: null, percent: null });

    const chunk1 = applyDownloadEvent(state, { event: 'Progress', data: { chunkLength: 2048 } });
    state = chunk1.state;
    expect(chunk1.progress).toEqual({ downloaded: 2048, total: null, percent: null });

    const done = applyDownloadEvent(state, { event: 'Finished' });
    expect(done.progress).toEqual({ downloaded: 2048, total: null, percent: 100 });
  });

  it('clamps progress to 100% on Finished even if chunks stopped short of contentLength', () => {
    let state = createProgressTracker();
    state = applyDownloadEvent(state, { event: 'Started', data: { contentLength: 500 } }).state;
    state = applyDownloadEvent(state, { event: 'Progress', data: { chunkLength: 480 } }).state;

    const done = applyDownloadEvent(state, { event: 'Finished' });
    expect(done.progress).toEqual({ downloaded: 500, total: 500, percent: 100 });
  });

  it('formats byte sizes cleanly', () => {
    expect(formatByteSize(0)).toBe('0 B');
    expect(formatByteSize(512)).toBe('512 B');
    expect(formatByteSize(2048)).toBe('2.0 KB');
    expect(formatByteSize(5 * 1024 * 1024)).toBe('5.0 MB');
  });
});

describe('classifyUpdateError', () => {
  it('exposes the GitHub Releases fallback URL', () => {
    expect(GITHUB_RELEASES_URL).toBe(
      'https://github.com/pedestrian139/RepoSlim/releases/latest',
    );
  });

  it('classifies missing or placeholder pubkey errors', () => {
    const msg = 'invalid pubkey: REPLACE_WITH_TAURI_UPDATER_PUBKEY';
    const res = classifyUpdateError(new Error(msg));
    expect(res.code).toBe('pubkey-missing');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('公钥');
    expect(res.detail).toBe(msg);
  });

  it('classifies timeout errors', () => {
    const msg = 'request timed out while fetching latest.json';
    const res = classifyUpdateError(new Error(msg));
    expect(res.code).toBe('timeout');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('超时');
    expect(res.detail).toBe(msg);
  });

  it('classifies network errors', () => {
    const msg = 'error sending request for url: dns error';
    const res = classifyUpdateError(new Error(msg));
    expect(res.code).toBe('network');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('网络');
    expect(res.detail).toBe(msg);
  });

  it('classifies TLS, certificate, and proxy errors with GitHub URLs as network', () => {
    const cases = [
      'error sending request for url (https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json): tls handshake eof',
      'https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json: certificate verify failed',
      'https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json: SSL error',
      'https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json: proxy connection failed',
    ];
    for (const msg of cases) {
      const res = classifyUpdateError(new Error(msg));
      expect(res.code).toBe('network');
      expect(res.detail).toBe(msg);
      expect(res.message).toMatch(/网络|代理|证书/);
    }
  });

  it('prioritizes signature errors even when the message contains a GitHub URL', () => {
    const cases = [
      'failed to verify signature for https://github.com/pedestrian139/RepoSlim/releases/download/v1.1.0/RepoSlim.exe',
      'minisign verification failed for https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json',
      'pubkey mismatch while validating https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json',
    ];
    for (const msg of cases) {
      const res = classifyUpdateError(new Error(msg));
      expect(res.code).toBe('signature');
      expect(res.detail).toBe(msg);
      expect(res.message).toContain('签名');
    }
  });

  it('classifies GitHub HTTP and updater feed errors precisely', () => {
    const cases = [
      'Could not fetch a valid release JSON from the remote',
      'GitHub release latest.json returned status 403',
      'GitHub release latest.json returned status 404',
    ];
    for (const msg of cases) {
      const res = classifyUpdateError(msg);
      expect(res.code).toBe('github');
      expect(res.canOpenReleaseFallback).toBe(true);
      expect(res.message).toContain('GitHub');
      expect(res.detail).toBe(msg);
    }
  });

  it('does not misclassify generic parse errors containing a GitHub URL as github', () => {
    const msg =
      'failed to parse JSON from https://github.com/pedestrian139/RepoSlim/releases/latest/download/latest.json: expected value at line 1';
    const res = classifyUpdateError(new Error(msg));
    expect(res.code).toBe('unknown');
    expect(res.detail).toBe(msg);
    expect(res.message).toContain(msg);
  });

  it('falls back to friendly unknown error with GitHub link enabled', () => {
    const res = classifyUpdateError(new Error('unexpected failure'));
    expect(res.code).toBe('unknown');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('unexpected failure');
    expect(res.detail).toBe('unexpected failure');
  });

  it('omits detail when error message is empty', () => {
    const res = classifyUpdateError('   ');
    expect(res.code).toBe('unknown');
    expect(res.detail).toBeUndefined();
    expect(res.canOpenReleaseFallback).toBe(true);
  });

  it('classifies unwritable portable directory and permission errors while preserving detail', () => {
    const cases = [
      'PORTABLE_DIR_NOT_WRITABLE: 当前目录不可写（C:\\Program Files\\RepoSlim）',
      'Access is denied (os error 5)',
      'permission denied while creating update temp file',
    ];
    for (const msg of cases) {
      const res = classifyUpdateError(new Error(msg));
      expect(res.code).toBe('permission');
      expect(res.canOpenReleaseFallback).toBe(true);
      expect(res.detail).toBe(msg);
      expect(res.message).toMatch(/不可写|受保护目录|管理员/);
    }
  });
});

describe('formatUpdateTargetSummary', () => {
  it('returns null for null runtime or non-Windows platforms', () => {
    expect(formatUpdateTargetSummary(null)).toBeNull();
    const macRuntime: UpdateRuntimeInfo = {
      mode: 'non_windows',
      exePath: '/Applications/RepoSlim.app/Contents/MacOS/RepoSlim',
      exeDir: '/Applications/RepoSlim.app/Contents/MacOS',
      exeName: 'RepoSlim',
      writable: true,
    };
    expect(formatUpdateTargetSummary(macRuntime)).toBeNull();
  });

  it('formats writable Windows portable target summary', () => {
    const runtime: UpdateRuntimeInfo = {
      mode: 'portable',
      exePath: 'D:\\Tools\\RepoSlim\\RepoSlim.exe',
      exeDir: 'D:\\Tools\\RepoSlim',
      exeName: 'RepoSlim.exe',
      writable: true,
    };
    expect(formatUpdateTargetSummary(runtime)).toEqual({
      modeLabel: 'Windows 便携版（原地热替换）',
      targetLabel: '将直接原地更新至：D:\\Tools\\RepoSlim\\RepoSlim.exe',
      writableWarning: null,
    });
  });

  it('includes a warning for unwritable Windows portable directory', () => {
    const runtime: UpdateRuntimeInfo = {
      mode: 'portable',
      exePath: 'C:\\Program Files\\RepoSlim\\RepoSlim.exe',
      exeDir: 'C:\\Program Files\\RepoSlim',
      exeName: 'RepoSlim.exe',
      writable: false,
      writableError: 'Access is denied',
    };
    const summary = formatUpdateTargetSummary(runtime);
    expect(summary?.modeLabel).toBe('Windows 便携版（原地热替换）');
    expect(summary?.targetLabel).toBe('将直接原地更新至：C:\\Program Files\\RepoSlim\\RepoSlim.exe');
    expect(summary?.writableWarning).toMatch(/不可写|Program Files|管理员/);
  });

  it('formats Windows NSIS target summary with exeDir', () => {
    const runtime: UpdateRuntimeInfo = {
      mode: 'installed_nsis',
      exePath: 'D:\\Apps\\RepoSlim\\RepoSlim.exe',
      exeDir: 'D:\\Apps\\RepoSlim',
      exeName: 'RepoSlim.exe',
      writable: true,
    };
    expect(formatUpdateTargetSummary(runtime)).toEqual({
      modeLabel: 'Windows 安装版（原目录覆盖）',
      targetLabel: '将直接原地更新至：D:\\Apps\\RepoSlim',
      writableWarning: null,
    });
  });
});
