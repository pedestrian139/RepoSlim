import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import { Cpu, Info, LoaderCircle, Plus, RefreshCw, Shield, X, Zap } from 'lucide-react';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { toErrorMessage } from '../lib/format';
import {
  QUICK_PROTECT_PROCESS_PRESETS,
  addProtectedProcess,
  formatMemoryBytes,
  formatMemoryTrimFeedback,
  getMemorySnapshot,
  loadProtectedProcesses,
  onMemoryTrimProgress,
  removeProtectedProcess,
  saveProtectedProcesses,
  trimMemory,
  type MemorySnapshot,
  type MemoryTrimResult,
} from '../lib/tauri';

type Props = {
  active: boolean;
  onNotify: (toast: ToastInput) => void;
};

const POLL_INTERVAL_MS = 2000;
const COOLDOWN_SECONDS = 3;

export function MemoryReleaseView({ active, onNotify }: Props) {
  const [snapshot, setSnapshot] = useState<MemorySnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [snapshotError, setSnapshotError] = useState<string | null>(null);
  const [trimming, setTrimming] = useState(false);
  const [trimError, setTrimError] = useState<string | null>(null);
  const [lastTrimResult, setLastTrimResult] = useState<MemoryTrimResult | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [protectedProcesses, setProtectedProcesses] = useState<string[]>(() =>
    loadProtectedProcesses(),
  );
  const [processInput, setProcessInput] = useState('');
  const [inputHint, setInputHint] = useState<string | null>(null);

  const trimmingRef = useRef(false);
  const pollInFlightRef = useRef(false);
  const snapshotEpochRef = useRef(0);
  const skipImmediatePollRef = useRef(false);
  const trimUnlistenRef = useRef<UnlistenFn | null>(null);
  const aliveRef = useRef(true);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
      if (trimUnlistenRef.current) {
        trimUnlistenRef.current();
        trimUnlistenRef.current = null;
      }
    };
  }, []);

  const fetchSnapshot = useCallback(async (isManualRetry = false) => {
    if (trimmingRef.current) return;
    if (pollInFlightRef.current && !isManualRetry) return;
    const reqEpoch = ++snapshotEpochRef.current;
    pollInFlightRef.current = true;
    if (isManualRetry) {
      setSnapshotError(null);
      setLoading(true);
    }
    try {
      const next = await getMemorySnapshot();
      if (!aliveRef.current || trimmingRef.current || reqEpoch !== snapshotEpochRef.current) {
        return;
      }
      setSnapshot(next);
      setSnapshotError(null);
    } catch (e) {
      if (!aliveRef.current || trimmingRef.current || reqEpoch !== snapshotEpochRef.current) {
        return;
      }
      setSnapshotError(toErrorMessage(e));
    } finally {
      if (reqEpoch === snapshotEpochRef.current) {
        pollInFlightRef.current = false;
      }
      if (aliveRef.current && !trimmingRef.current && reqEpoch === snapshotEpochRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!active || trimming) return;

    let cancelled = false;
    let timerId: number | null = null;

    const clearPoll = () => {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    };

    const runPoll = async () => {
      if (cancelled || trimmingRef.current || document.visibilityState !== 'visible') return;
      await fetchSnapshot(false);
    };

    const syncPolling = () => {
      clearPoll();
      if (cancelled || trimmingRef.current || document.visibilityState !== 'visible') return;
      if (skipImmediatePollRef.current) {
        skipImmediatePollRef.current = false;
      } else {
        void runPoll();
      }
      timerId = window.setInterval(() => {
        void runPoll();
      }, POLL_INTERVAL_MS);
    };

    syncPolling();
    document.addEventListener('visibilitychange', syncPolling);

    return () => {
      cancelled = true;
      clearPoll();
      document.removeEventListener('visibilitychange', syncPolling);
    };
  }, [active, trimming, fetchSnapshot]);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const id = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [cooldownSec]);

  const handleTrim = useCallback(async () => {
    if (trimmingRef.current || cooldownSec > 0) return;
    trimmingRef.current = true;
    const trimEpoch = ++snapshotEpochRef.current;
    pollInFlightRef.current = false;
    setTrimming(true);
    setTrimError(null);
    setLastTrimResult(null);

    let finished = false;
    let unlisten: UnlistenFn | null = null;
    try {
      try {
        const fn = await onMemoryTrimProgress((progressSnapshot) => {
          if (!aliveRef.current || finished || trimEpoch !== snapshotEpochRef.current) return;
          setSnapshot(progressSnapshot);
          setSnapshotError(null);
          setLoading(false);
        });
        if (!aliveRef.current || finished) {
          fn();
        } else {
          unlisten = fn;
          trimUnlistenRef.current = fn;
        }
      } catch {
        /* non-fatal: keep trim flow running even if live progress listener cannot attach */
      }

      const result = await trimMemory(protectedProcesses);
      finished = true;
      if (!aliveRef.current) return;
      snapshotEpochRef.current += 1;
      skipImmediatePollRef.current = true;
      setSnapshot(result.afterSnapshot);
      setSnapshotError(null);
      setLoading(false);
      setLastTrimResult(result);
      setCooldownSec(COOLDOWN_SECONDS);
      const feedback = formatMemoryTrimFeedback(result);
      onNotify({
        type: feedback.meaningful ? 'success' : 'info',
        message: feedback.message,
      });
    } catch (e) {
      finished = true;
      if (!aliveRef.current) return;
      const msg = toErrorMessage(e);
      setTrimError(msg);
      onNotify({ type: 'warning', message: msg });
    } finally {
      finished = true;
      if (unlisten) {
        unlisten();
        if (trimUnlistenRef.current === unlisten) {
          trimUnlistenRef.current = null;
        }
      }
      trimmingRef.current = false;
      if (aliveRef.current) {
        setTrimming(false);
      }
    }
  }, [cooldownSec, protectedProcesses, onNotify]);

  const handleAddProcess = useCallback(
    (rawValue: string, clearInput: boolean) => {
      const outcome = addProtectedProcess(protectedProcesses, rawValue);
      if (!outcome.added) {
        setInputHint(
          outcome.reason === 'duplicate'
            ? '该进程已在保护名单中'
            : '请输入有效的进程名（例如 javaw.exe 或 javaw）',
        );
        return;
      }
      const saved = saveProtectedProcesses(outcome.list);
      setProtectedProcesses(saved);
      setInputHint(null);
      if (clearInput) {
        setProcessInput('');
      }
    },
    [protectedProcesses],
  );

  const handleSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    handleAddProcess(processInput, true);
  };

  const handleRemoveProcess = (target: string) => {
    const next = removeProtectedProcess(protectedProcesses, target);
    setProtectedProcesses(saveProtectedProcesses(next));
    setInputHint(null);
  };

  const usagePercent = snapshot
    ? Math.max(0, Math.min(100, snapshot.usagePercent))
    : 0;
  const highUsage = usagePercent >= 85;
  const trimFeedback = lastTrimResult ? formatMemoryTrimFeedback(lastTrimResult) : null;
  const availablePresets = QUICK_PROTECT_PROCESS_PRESETS.filter(
    (preset) => !protectedProcesses.includes(preset),
  );
  const trimDisabled = trimming || cooldownSec > 0 || (snapshot !== null && !snapshot.supported);

  return (
    <div className="flex h-full flex-col overflow-y-auto px-6 py-5">
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-4">
        <header className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="flex items-center gap-2 text-lg font-semibold text-fg">
              <Cpu size={19} className="text-accent" />
              内存释放
            </h1>
            <p className="mt-1 text-xs text-muted">
              安全整理闲置后台进程的工作集，缓解多任务或启动大型游戏前的内存压力。
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm shrink-0"
            disabled={loading || trimming}
            onClick={() => void fetchSnapshot(true)}
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            刷新
          </button>
        </header>

        {snapshotError && (
          <Notice tone="danger" title="读取内存状态失败">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>{snapshotError}</span>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => void fetchSnapshot(true)}
              >
                重试
              </button>
            </div>
          </Notice>
        )}

        <section className="rs-card flex flex-col gap-4 p-5">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="text-xs text-muted">当前物理内存占用</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-3xl font-semibold tabular-nums text-fg">
                  {snapshot ? `${usagePercent.toFixed(1)}%` : loading ? '--' : '0.0%'}
                </span>
                <span className="text-xs text-muted tabular-nums">
                  {snapshot && snapshot.totalBytes > 0
                    ? `${formatMemoryBytes(snapshot.usedBytes)} / ${formatMemoryBytes(snapshot.totalBytes)}`
                    : '等待采样'}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="rs-pill bg-hover text-muted">免管理员权限</span>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={trimDisabled}
                onClick={() => void handleTrim()}
              >
                {trimming ? (
                  <LoaderCircle size={15} className="animate-spin" />
                ) : (
                  <Zap size={15} />
                )}
                {trimming
                  ? '正在释放…'
                  : cooldownSec > 0
                    ? `请稍候 (${cooldownSec}s)`
                    : '快速释放内存'}
              </button>
            </div>
          </div>

          <div
            className="h-2.5 w-full overflow-hidden rounded-full bg-hover"
            role="progressbar"
            aria-label="物理内存占用率"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(usagePercent)}
          >
            <div
              className={`h-full rounded-full transition-[width] duration-100 ${
                highUsage ? 'bg-coral' : 'bg-accent'
              }`}
              style={{ width: `${usagePercent}%` }}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-card border border-line px-3.5 py-2.5">
              <div className="text-xs text-muted">已用 / 总计</div>
              <div className="mt-1 text-sm font-medium tabular-nums text-fg">
                {snapshot && snapshot.totalBytes > 0
                  ? `${formatMemoryBytes(snapshot.usedBytes)} / ${formatMemoryBytes(snapshot.totalBytes)}`
                  : '--'}
              </div>
            </div>
            <div className="rounded-card border border-line px-3.5 py-2.5">
              <div className="text-xs text-muted">当前可用</div>
              <div className="mt-1 text-sm font-medium tabular-nums text-fg">
                {snapshot ? formatMemoryBytes(snapshot.availableBytes) : '--'}
              </div>
            </div>
            <div className="rounded-card border border-line px-3.5 py-2.5">
              <div className="text-xs text-muted">系统缓存估算</div>
              <div className="mt-1 text-sm font-medium tabular-nums text-fg">
                {snapshot ? formatMemoryBytes(snapshot.systemCacheBytes) : '--'}
              </div>
            </div>
          </div>

          {trimError && (
            <Notice tone="danger" title="内存释放失败">
              {trimError}
            </Notice>
          )}

          {trimFeedback && lastTrimResult && (
            <div
              className={`rounded-card border px-4 py-3 text-xs ${
                trimFeedback.meaningful
                  ? 'border-accent/30 bg-accent/5 text-fg'
                  : 'border-line bg-hover/40 text-fg'
              }`}
              role="status"
            >
              <div className="font-medium">{trimFeedback.message}</div>
              <div className="mt-1 text-muted tabular-nums">
                已保护 {lastTrimResult.protectedProcessCount} 个进程 · 跳过{' '}
                {lastTrimResult.skippedProcessCount} 个受限进程
              </div>
            </div>
          )}

          {snapshot && !snapshot.supported && (
            <div className="rounded-card border border-line bg-hover/40 px-4 py-2.5 text-xs text-muted">
              当前环境不支持 Windows 原生内存工作集修剪。
            </div>
          )}
        </section>

        <section className="rs-card flex flex-col gap-3.5 p-5">
          <div className="flex items-start gap-2.5">
            <Shield size={16} className="mt-0.5 shrink-0 text-accent" />
            <div>
              <h2 className="text-sm font-semibold text-fg">游戏 / 应用保护名单</h2>
              <p className="mt-0.5 text-xs text-muted">
                已自动保护：RepoSlim 自身、系统核心进程、当前前台活动窗口。下方可添加需要避免热数据被换出的游戏或应用。
              </p>
            </div>
          </div>

          <form className="flex flex-wrap items-center gap-2" onSubmit={handleSubmit}>
            <input
              type="text"
              value={processInput}
              onChange={(e) => {
                setProcessInput(e.target.value);
                if (inputHint) setInputHint(null);
              }}
              placeholder="输入进程名，如 javaw.exe 或 javaw"
              aria-label="保护进程名"
              className="h-9 min-w-[220px] flex-1 rounded-md border border-line bg-app px-3 text-xs text-fg outline-none focus:border-accent"
            />
            <button type="submit" className="rs-btn rs-btn-sm h-9 px-3">
              <Plus size={14} />
              添加
            </button>
          </form>

          {inputHint && <p className="text-xs text-coral">{inputHint}</p>}

          {availablePresets.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-muted">快捷添加：</span>
              {availablePresets.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  className="rs-pill bg-hover text-fg hover:bg-hover/80"
                  onClick={() => handleAddProcess(preset, false)}
                >
                  + {preset}
                </button>
              ))}
            </div>
          )}

          {protectedProcesses.length === 0 ? (
            <div className="rounded-card border border-dashed border-line px-4 py-3 text-xs text-muted">
              暂未添加自定义保护进程。输入进程名或点击上方快捷芯片即可加入。
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              {protectedProcesses.map((proc) => (
                <span
                  key={proc}
                  className="inline-flex items-center gap-1.5 rounded-full border border-line bg-hover/50 px-3 py-1 text-xs font-mono text-fg"
                >
                  {proc}
                  <button
                    type="button"
                    className="text-muted hover:text-fg"
                    aria-label={`移除 ${proc}`}
                    onClick={() => handleRemoveProcess(proc)}
                  >
                    <X size={12} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </section>

        <footer className="flex items-start gap-2 px-1 text-xs text-muted">
          <Info size={14} className="mt-0.5 shrink-0" />
          <span>仅整理闲置后台进程的工作集，不会关闭任何软件；建议在启动大型游戏前点击使用。</span>
        </footer>
      </div>
    </div>
  );
}
