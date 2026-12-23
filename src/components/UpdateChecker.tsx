import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Download,
  ExternalLink,
  LoaderCircle,
  RefreshCw,
  X,
} from 'lucide-react';
import {
  checkForAppUpdate,
  classifyUpdateError,
  downloadAndInstallUpdate,
  formatByteSize,
  formatUpdateTargetSummary,
  getUpdateRuntimeInfo,
  openGitHubReleases,
  type AppUpdate,
  type ClassifiedUpdateError,
  type DownloadProgress,
  type UpdateRuntimeInfo,
} from '../lib/updater';

type UpdateState =
  | { kind: 'idle' }
  | { kind: 'checking' }
  | { kind: 'up-to-date'; runtime: UpdateRuntimeInfo | null }
  | { kind: 'available'; update: AppUpdate }
  | { kind: 'downloading'; update: AppUpdate; progress: DownloadProgress }
  | { kind: 'error'; error: ClassifiedUpdateError };

export function UpdateChecker({ currentVersion }: { currentVersion: string }) {
  const [state, setState] = useState<UpdateState>({ kind: 'idle' });
  const [showErrorDetail, setShowErrorDetail] = useState(false);
  const [panelTop, setPanelTop] = useState(46);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const mountedRef = useRef(true);
  const pendingUpdateRef = useRef<AppUpdate | null>(null);

  const releasePendingUpdate = useCallback(() => {
    const current = pendingUpdateRef.current;
    pendingUpdateRef.current = null;
    if (current) {
      current.close().catch(() => {});
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      releasePendingUpdate();
    };
  }, [releasePendingUpdate]);

  const measurePanelTop = useCallback(() => {
    const rect = triggerRef.current?.getBoundingClientRect();
    if (rect) {
      setPanelTop(Math.round(rect.bottom + 8));
    }
  }, []);

  const handleCheck = useCallback(async () => {
    if (state.kind === 'checking' || state.kind === 'downloading') return;
    measurePanelTop();
    releasePendingUpdate();
    setShowErrorDetail(false);
    setState({ kind: 'checking' });

    try {
      const update = await checkForAppUpdate();
      if (!mountedRef.current) {
        update?.close().catch(() => {});
        return;
      }
      if (!update) {
        const runtime = await getUpdateRuntimeInfo();
        if (!mountedRef.current) return;
        setState({ kind: 'up-to-date', runtime });
        return;
      }
      pendingUpdateRef.current = update;
      setState({ kind: 'available', update });
    } catch (err) {
      if (!mountedRef.current) return;
      setShowErrorDetail(false);
      setState({ kind: 'error', error: classifyUpdateError(err) });
    }
  }, [measurePanelTop, releasePendingUpdate, state.kind]);

  const handleInstall = useCallback(async () => {
    if (state.kind !== 'available') return;
    const { update } = state;
    setShowErrorDetail(false);
    setState({
      kind: 'downloading',
      update,
      progress: { downloaded: 0, total: null, percent: null },
    });

    try {
      await downloadAndInstallUpdate(update, (progress) => {
        if (!mountedRef.current) return;
        setState({ kind: 'downloading', update, progress });
      });
      if (!mountedRef.current) return;
      releasePendingUpdate();
      setState({ kind: 'idle' });
    } catch (err) {
      if (!mountedRef.current) return;
      releasePendingUpdate();
      setShowErrorDetail(false);
      setState({ kind: 'error', error: classifyUpdateError(err) });
    }
  }, [releasePendingUpdate, state]);

  const handleDismiss = useCallback(() => {
    if (state.kind === 'downloading') return;
    releasePendingUpdate();
    setShowErrorDetail(false);
    setState({ kind: 'idle' });
  }, [releasePendingUpdate, state.kind]);

  const isBusy = state.kind === 'checking' || state.kind === 'downloading';
  const showPanel =
    state.kind === 'up-to-date' ||
    state.kind === 'available' ||
    state.kind === 'downloading' ||
    state.kind === 'error';

  const normalizedCurrent = currentVersion.startsWith('v')
    ? currentVersion
    : `v${currentVersion}`;

  const upToDateSummary =
    state.kind === 'up-to-date' ? formatUpdateTargetSummary(state.runtime) : null;
  const activeTargetSummary =
    state.kind === 'available' || state.kind === 'downloading'
      ? formatUpdateTargetSummary(state.update.runtime)
      : null;

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        data-tauri-drag-region="false"
        onMouseDown={(e) => e.stopPropagation()}
        onClick={handleCheck}
        disabled={isBusy}
        title="手动检查新版本，平时不联网"
        aria-label="检查更新"
        className="pointer-events-auto inline-flex size-5 items-center justify-center rounded-ctl text-muted transition-colors hover:bg-hover hover:text-fg disabled:cursor-wait disabled:opacity-60"
      >
        {state.kind === 'checking' ? (
          <LoaderCircle size={12} strokeWidth={2} className="animate-spin" />
        ) : (
          <RefreshCw size={12} strokeWidth={2} />
        )}
      </button>

      {showPanel && (
        <div
          data-tauri-drag-region="false"
          role="dialog"
          aria-label="应用更新"
          onMouseDown={(e) => e.stopPropagation()}
          style={{ top: panelTop }}
          className="pointer-events-auto fixed left-3 z-50 w-[300px] rounded-card border border-line bg-card p-3.5 text-fg shadow-[0_8px_28px_rgba(0,0,0,0.18)]"
        >
          {state.kind === 'up-to-date' && (
            <div className="flex items-start gap-2.5">
              <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-success" />
              <div className="min-w-0 flex-1">
                <p className="text-[13px] font-medium">已是最新版本</p>
                <p className="mt-0.5 text-[12px] text-muted">当前版本 {normalizedCurrent}</p>
                {upToDateSummary && (
                  <p className="mt-1 break-all text-[11px] text-muted">
                    {upToDateSummary.modeLabel}
                  </p>
                )}
              </div>
              <button
                type="button"
                aria-label="关闭"
                onClick={handleDismiss}
                className="rounded-ctl p-0.5 text-muted hover:bg-hover hover:text-fg"
              >
                <X size={14} />
              </button>
            </div>
          )}

          {state.kind === 'available' && (
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="text-[13px] font-semibold">发现新版本</p>
                  <p className="mt-0.5 flex items-center gap-1.5 text-[12px] text-muted">
                    <span>{normalizedCurrent}</span>
                    <ArrowRight size={12} />
                    <span className="font-medium text-accent">
                      {state.update.version.startsWith('v')
                        ? state.update.version
                        : `v${state.update.version}`}
                    </span>
                  </p>
                </div>
                <button
                  type="button"
                  aria-label="关闭"
                  onClick={handleDismiss}
                  className="rounded-ctl p-0.5 text-muted hover:bg-hover hover:text-fg"
                >
                  <X size={14} />
                </button>
              </div>

              {activeTargetSummary && (
                <div className="space-y-1 rounded-ctl border border-line bg-hover px-2.5 py-2 text-[11px] leading-snug">
                  <p className="font-medium text-fg">{activeTargetSummary.modeLabel}</p>
                  <p className="select-text break-all font-mono text-muted">
                    {activeTargetSummary.targetLabel}
                  </p>
                  {activeTargetSummary.writableWarning && (
                    <p className="text-danger">{activeTargetSummary.writableWarning}</p>
                  )}
                </div>
              )}

              {state.update.body && (
                <div className="max-h-32 overflow-y-auto whitespace-pre-wrap rounded-ctl border border-line bg-hover px-2.5 py-2 text-[12px] leading-relaxed text-fg">
                  {state.update.body}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-0.5">
                <button
                  type="button"
                  onClick={handleDismiss}
                  className="rounded-ctl border border-line px-2.5 py-1 text-[12px] text-muted transition-colors hover:bg-hover hover:text-fg"
                >
                  暂不更新
                </button>
                <button
                  type="button"
                  onClick={handleInstall}
                  disabled={Boolean(activeTargetSummary?.writableWarning)}
                  className="inline-flex items-center gap-1.5 rounded-ctl bg-accent px-2.5 py-1 text-[12px] font-medium text-on-accent transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Download size={12} />
                  立即更新
                </button>
              </div>
            </div>
          )}

          {state.kind === 'downloading' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-medium">正在下载更新…</span>
                <span className="tabular-nums text-muted">
                  {state.progress.percent !== null ? `${state.progress.percent}%` : '下载中'}
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-hover">
                <div
                  className="h-full rounded-full bg-accent transition-[width] duration-150"
                  style={{
                    width:
                      state.progress.percent !== null ? `${state.progress.percent}%` : '35%',
                  }}
                />
              </div>
              <p className="text-[11px] tabular-nums text-muted">
                {state.progress.total !== null
                  ? `${formatByteSize(state.progress.downloaded)} / ${formatByteSize(state.progress.total)}`
                  : `已下载 ${formatByteSize(state.progress.downloaded)}`}
              </p>
              {activeTargetSummary && (
                <p className="select-text break-all font-mono text-[10.5px] leading-snug text-muted">
                  {activeTargetSummary.targetLabel}
                </p>
              )}
            </div>
          )}

          {state.kind === 'error' && (
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <p className="text-[12px] leading-relaxed text-danger">{state.error.message}</p>
                <button
                  type="button"
                  aria-label="关闭"
                  onClick={handleDismiss}
                  className="shrink-0 rounded-ctl p-0.5 text-muted hover:bg-hover hover:text-fg"
                >
                  <X size={14} />
                </button>
              </div>
              {state.error.detail && (
                <div className="space-y-1.5">
                  <button
                    type="button"
                    aria-expanded={showErrorDetail}
                    onClick={() => setShowErrorDetail((prev) => !prev)}
                    className="inline-flex items-center gap-1 text-[11px] text-muted transition-colors hover:text-fg"
                  >
                    <ChevronDown
                      size={12}
                      className={`transition-transform ${showErrorDetail ? 'rotate-180' : ''}`}
                    />
                    {showErrorDetail ? '收起详情' : '查看详情'}
                  </button>
                  {showErrorDetail && (
                    <pre className="max-h-28 select-text overflow-auto whitespace-pre-wrap break-all rounded-ctl border border-line bg-hover px-2 py-1.5 font-mono text-[11px] leading-snug text-muted">
                      {state.error.detail}
                    </pre>
                  )}
                </div>
              )}
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={handleCheck}
                  className="rounded-ctl border border-line px-2.5 py-1 text-[12px] text-fg transition-colors hover:bg-hover"
                >
                  重试
                </button>
                {state.error.canOpenReleaseFallback && (
                  <button
                    type="button"
                    onClick={openGitHubReleases}
                    className="inline-flex items-center gap-1 rounded-ctl bg-accent px-2.5 py-1 text-[12px] font-medium text-on-accent transition-opacity hover:opacity-90"
                  >
                    <ExternalLink size={12} />
                    去 GitHub 手动下载
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}
