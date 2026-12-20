import { describe, expect, it } from 'vitest';
import {
  applyDownloadEvent,
  classifyUpdateError,
  createProgressTracker,
  formatByteSize,
  GITHUB_RELEASES_URL,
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
    const res = classifyUpdateError(new Error('invalid pubkey: REPLACE_WITH_TAURI_UPDATER_PUBKEY'));
    expect(res.code).toBe('pubkey-missing');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('公钥');
  });

  it('classifies timeout errors', () => {
    const res = classifyUpdateError(new Error('request timed out while fetching latest.json'));
    expect(res.code).toBe('timeout');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('超时');
  });

  it('classifies network errors', () => {
    const res = classifyUpdateError(new Error('error sending request for url: dns error'));
    expect(res.code).toBe('network');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('网络');
  });

  it('classifies GitHub HTTP errors', () => {
    const res = classifyUpdateError('GitHub release latest.json returned status 404');
    expect(res.code).toBe('github');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('GitHub');
  });

  it('falls back to friendly unknown error with GitHub link enabled', () => {
    const res = classifyUpdateError(new Error('unexpected failure'));
    expect(res.code).toBe('unknown');
    expect(res.canOpenReleaseFallback).toBe(true);
    expect(res.message).toContain('unexpected failure');
  });
});
