import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Cpu,
  FolderSync,
  Globe,
  HardDrive,
  Image,
  LoaderCircle,
  RefreshCw,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { toErrorMessage } from '../lib/format';
import {
  BASIC_CLEANUP_ALL_DRIVES,
  buildBasicCleanupExecutionPlan,
  formatBasicCleanupBytes,
  formatBasicCleanupResultSummary,
  getDefaultBasicCleanupCheckedIds,
  reconcileBasicCleanupCheckedIds,
  runBasicCleanup,
  scanBasicCleanup,
  type BasicCleanupItem,
  type BasicCleanupRunResult,
  type BasicCleanupScanResult,
} from '../lib/tauri';

type Props = {
  active: boolean;
  onOpenMigrator: () => void;
  onNotify: (toast: ToastInput) => void;
};

const EMPTY_SCAN: BasicCleanupScanResult = {
  drives: [],
  items: [],
  recycleBinByDrive: [],
};

function getItemIcon(id: string) {
  switch (id) {
    case 'temp':
      return Clock;
    case 'browser_cache':
      return Globe;
    case 'thumbnails':
      return Image;
    case 'dx_shader':
      return Cpu;
    case 'recycle_bin':
      return Trash2;
    default:
      return Sparkles;
  }
}

export function BasicCleanupView({ active, onOpenMigrator, onNotify }: Props) {
  const [scanData, setScanData] = useState<BasicCleanupScanResult | null>(null);
  const [driveFilter, setDriveFilter] = useState<string>(BASIC_CLEANUP_ALL_DRIVES);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<BasicCleanupRunResult | null>(null);
  const [confirmRecycleBin, setConfirmRecycleBin] = useState(false);

  const scanSeqRef = useRef(0);
  const initialScanTriggeredRef = useRef(false);
  const initialScanCompletedRef = useRef(false);

  const performScan = useCallback(
    async (options?: { applyDefaults?: boolean; keepResultBanner?: boolean }) => {
      const seq = ++scanSeqRef.current;
      setScanning(true);
      setError(null);
      if (!options?.keepResultBanner) {
        setLastResult(null);
      }
      try {
        const res = await scanBasicCleanup();
        if (seq !== scanSeqRef.current) return;
        initialScanCompletedRef.current = true;
        setScanData(res);
        setCheckedIds((prev) =>
          options?.applyDefaults
            ? getDefaultBasicCleanupCheckedIds(res.items)
            : reconcileBasicCleanupCheckedIds(prev, res.items, false),
        );
      } catch (e) {
        if (seq !== scanSeqRef.current) return;
        setError(toErrorMessage(e));
      } finally {
        if (seq === scanSeqRef.current) {
          setScanning(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    if (!active || initialScanTriggeredRef.current) return;
    initialScanTriggeredRef.current = true;
    void performScan({ applyDefaults: true });
    return () => {
      // Allow React StrictMode double-mount (or unmount before completion) to cleanly re-issue.
      if (!initialScanCompletedRef.current) {
        scanSeqRef.current += 1;
        initialScanTriggeredRef.current = false;
      }
    };
  }, [active, performScan]);

  useEffect(() => {
    if (!confirmRecycleBin) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !cleaning) {
        setConfirmRecycleBin(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmRecycleBin, cleaning]);

  const drives = scanData?.drives ?? [];
  const isAllDrives = driveFilter === BASIC_CLEANUP_ALL_DRIVES;

  const checkedSet = useMemo(() => new Set(checkedIds), [checkedIds]);

  const plan = useMemo(
    () => buildBasicCleanupExecutionPlan(scanData ?? EMPTY_SCAN, driveFilter, checkedIds),
    [scanData, driveFilter, checkedIds],
  );

  // Instant pure-frontend filter switch: never triggers a backend rescan.
  const handleFilterChange = useCallback((nextFilter: string) => {
    setDriveFilter(nextFilter || BASIC_CLEANUP_ALL_DRIVES);
  }, []);

  const handleToggleItem = useCallback((item: BasicCleanupItem) => {
    if (!item.availableOnDrive) return;
    setCheckedIds((prev) =>
      prev.includes(item.id) ? prev.filter((id) => id !== item.id) : [...prev, item.id],
    );
  }, []);

  const executeCleanup = useCallback(async () => {
    if (plan.visibleCheckedIds.length === 0 || cleaning) return;
    setConfirmRecycleBin(false);
    setCleaning(true);
    setError(null);
    try {
      // WYSIWYG: submit strictly the items visible and checked under the current filter.
      const result = await runBasicCleanup(plan.visibleCheckedIds, plan.recycleBinDrive);
      setLastResult(result);
      onNotify({
        type: 'success',
        message: formatBasicCleanupResultSummary(result),
      });
      await performScan({ applyDefaults: false, keepResultBanner: true });
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({ type: 'error', message: msg });
    } finally {
      setCleaning(false);
    }
  }, [plan.visibleCheckedIds, plan.recycleBinDrive, cleaning, onNotify, performScan]);

  const handleCleanClick = useCallback(() => {
    if (plan.visibleCheckedIds.length === 0 || cleaning || scanning) return;
    if (plan.recycleBinSelected) {
      setConfirmRecycleBin(true);
      return;
    }
    void executeCleanup();
  }, [plan.visibleCheckedIds.length, plan.recycleBinSelected, cleaning, scanning, executeCleanup]);

  const busy = scanning || cleaning;

  return (
    <div className="flex h-full flex-col overflow-y-auto px-6 py-5">
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-4">
        {/* 1. 顶部控制与汇总栏 */}
        <section className="rs-card flex flex-wrap items-center justify-between gap-4 px-5 py-4">
          <div className="flex items-center gap-3">
            <label
              htmlFor="basic-cleanup-drive"
              className="flex items-center gap-1.5 text-xs font-medium text-muted"
            >
              <HardDrive size={14} />
              筛选
            </label>
            <select
              id="basic-cleanup-drive"
              className="rounded-md border border-line bg-app px-3 py-1.5 text-sm font-medium text-fg focus:border-accent focus:outline-none disabled:opacity-50"
              value={driveFilter}
              disabled={cleaning}
              onChange={(e) => handleFilterChange(e.target.value)}
            >
              <option value={BASIC_CLEANUP_ALL_DRIVES}>全部盘符</option>
              {drives.map((drive) => (
                <option key={drive} value={drive}>
                  仅 {drive}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-col items-start sm:items-center">
            <span className="text-[11px] text-muted">
              {isAllDrives ? '全部盘符预计可释放' : `${driveFilter} 预计可释放`}
            </span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-semibold tracking-tight text-fg">
                {scanning && !scanData ? '计算中…' : formatBasicCleanupBytes(plan.selectedBytes)}
              </span>
              <span className="text-xs text-muted">已选 {plan.visibleCheckedIds.length} 项</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              className="rs-btn"
              disabled={busy}
              onClick={() => void performScan({ applyDefaults: false })}
            >
              <RefreshCw size={14} className={scanning ? 'animate-spin' : ''} />
              {scanning ? '扫描中…' : '扫描'}
            </button>
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={busy || plan.visibleCheckedIds.length === 0}
              onClick={handleCleanClick}
            >
              {cleaning ? (
                <LoaderCircle size={14} className="animate-spin" />
              ) : (
                <Sparkles size={14} />
              )}
              {cleaning ? '正在清理…' : '一键清理'}
            </button>
          </div>
        </section>

        {error && (
          <Notice tone="danger" title="操作未完成">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{error}</span>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                disabled={busy}
                onClick={() => void performScan({ applyDefaults: !scanData })}
              >
                <RefreshCw size={12} />
                重试
              </button>
            </div>
          </Notice>
        )}

        {lastResult && (
          <div className="flex items-center justify-between gap-3 rounded-card border border-line bg-hover/40 px-4 py-3 text-sm">
            <div className="flex items-center gap-2.5 text-fg">
              <CheckCircle2 size={16} className="shrink-0 text-accent" />
              <span>{formatBasicCleanupResultSummary(lastResult)}</span>
            </div>
            <button
              type="button"
              className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
              aria-label="关闭结果提示"
              onClick={() => setLastResult(null)}
            >
              <X size={14} />
            </button>
          </div>
        )}

        {/* 2. 可见分类卡片（单盘视图自动隐藏非当前盘缓存项） */}
        <section className="flex flex-col gap-2.5" aria-label="基础清理分类">
          {plan.visibleItems.length === 0 && !scanning ? (
            <div className="rs-card flex flex-col items-center gap-3 px-5 py-8 text-center text-sm text-muted">
              <span>
                {scanData === null
                  ? '点击「扫描」查看本机可清理空间。'
                  : '当前筛选盘符下暂无可清理分类。'}
              </span>
              {scanData === null && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={busy}
                  onClick={() => void performScan({ applyDefaults: true })}
                >
                  <RefreshCw size={13} />
                  立即扫描
                </button>
              )}
            </div>
          ) : (
            plan.visibleItems.map((item) => {
              const Icon = getItemIcon(item.id);
              const disabled = !item.availableOnDrive || cleaning;
              const checked = item.availableOnDrive && checkedSet.has(item.id);
              const showDriveBadge = item.id !== 'recycle_bin' && Boolean(item.resolvedDrive);

              return (
                <label
                  key={item.id}
                  className={`rs-card flex items-start gap-3.5 px-4 py-3.5 transition-colors ${
                    item.availableOnDrive
                      ? 'cursor-pointer hover:bg-hover/30'
                      : 'cursor-not-allowed opacity-60'
                  }`}
                >
                  <input
                    type="checkbox"
                    className="mt-1 size-4 shrink-0 accent-accent"
                    checked={checked}
                    disabled={disabled}
                    onChange={() => handleToggleItem(item)}
                  />

                  <div className="mt-0.5 grid size-8 shrink-0 place-items-center rounded-md bg-hover text-muted">
                    <Icon size={16} strokeWidth={1.75} />
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-fg">{item.label}</span>
                      {showDriveBadge && (
                        <span className="rounded bg-hover px-1.5 py-0.5 font-mono text-[11px] text-muted">
                          {item.resolvedDrive}
                        </span>
                      )}
                      {!item.defaultChecked && item.availableOnDrive && (
                        <span className="rounded bg-hover px-1.5 py-0.5 text-[11px] text-muted">
                          按需勾选
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-muted">{item.description}</p>

                    {item.note && (
                      <p className="mt-1.5 font-mono text-[11px] text-muted">{item.note}</p>
                    )}

                    {item.availableOnDrive && item.runningProcesses.length > 0 && (
                      <p className="mt-1.5 flex items-center gap-1.5 text-[11px] text-muted">
                        <AlertTriangle size={12} className="shrink-0 text-accent" />
                        <span>
                          检测到 {item.runningProcesses.join('、')} 正在运行，建议先关闭浏览器以清理更彻底（正在占用的文件会自动跳过）
                        </span>
                      </p>
                    )}

                    {item.availableOnDrive && item.riskNote && (
                      <p className="mt-1.5 text-[11px] text-muted">提示：{item.riskNote}</p>
                    )}
                  </div>

                  <div className="shrink-0 text-right">
                    <div className="text-sm font-semibold tabular-nums text-fg">
                      {item.availableOnDrive ? formatBasicCleanupBytes(item.bytes) : '—'}
                    </div>
                    <div className="mt-0.5 text-[11px] text-muted">
                      {item.availableOnDrive
                        ? item.fileCount > 0
                          ? `${item.fileCount} 项`
                          : '0 项'
                        : '暂不可用'}
                    </div>
                  </div>
                </label>
              );
            })
          )}
        </section>

        {/* 3. 底部引导条 */}
        <button
          type="button"
          className="flex items-center justify-between gap-3 rounded-card border border-line bg-hover/40 px-4 py-3 text-left text-xs text-muted transition-colors hover:bg-hover/70 hover:text-fg"
          onClick={onOpenMigrator}
        >
          <span className="flex items-center gap-2">
            <FolderSync size={15} className="shrink-0 text-accent" />
            <span>微信、QQ、软件本体占空间？去『软件搬家』迁到其他盘</span>
          </span>
          <ArrowRight size={14} className="shrink-0" />
        </button>
      </div>

      {confirmRecycleBin && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!cleaning) setConfirmRecycleBin(false);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="basic-cleanup-rb-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 id="basic-cleanup-rb-title" className="text-base font-semibold text-fg">
                  {plan.recycleBinDrive
                    ? `仅清空 ${plan.recycleBinDrive} 回收站`
                    : '清空全部盘符回收站'}
                </h2>
                <p className="mt-1 text-xs text-muted">
                  {plan.recycleBinDrive
                    ? `您已勾选仅清空 ${plan.recycleBinDrive} 的回收站（共 ${plan.recycleBinFileCount} 项，约 ${formatBasicCleanupBytes(plan.recycleBinBytes)}），清空后通常难以恢复。是否继续执行本次一键清理？`
                    : `您已勾选清空全部盘符的回收站（共 ${plan.recycleBinFileCount} 项，约 ${formatBasicCleanupBytes(plan.recycleBinBytes)}），清空后通常难以恢复。是否继续执行本次一键清理？`}
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={cleaning}
                onClick={() => setConfirmRecycleBin(false)}
              >
                <X size={15} />
              </button>
            </header>

            <footer className="flex justify-end gap-2 px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={cleaning}
                onClick={() => setConfirmRecycleBin(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={cleaning}
                onClick={() => void executeCleanup()}
              >
                确认清理
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
