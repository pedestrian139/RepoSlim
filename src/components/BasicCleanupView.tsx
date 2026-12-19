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
  calcBasicCleanupSelectedBytes,
  formatBasicCleanupBytes,
  formatBasicCleanupResultSummary,
  getDefaultBasicCleanupCheckedIds,
  listFixedDrives,
  reconcileBasicCleanupCheckedIds,
  runBasicCleanup,
  scanBasicCleanup,
  type BasicCleanupItem,
  type BasicCleanupRunResult,
} from '../lib/tauri';

type Props = {
  active: boolean;
  onOpenMigrator: () => void;
  onNotify: (toast: ToastInput) => void;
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
  const [drives, setDrives] = useState<string[]>([]);
  const [selectedDrive, setSelectedDrive] = useState<string>('');
  const [items, setItems] = useState<BasicCleanupItem[]>([]);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [loadingDrives, setLoadingDrives] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<BasicCleanupRunResult | null>(null);
  const [confirmRecycleBin, setConfirmRecycleBin] = useState(false);

  const scanSeqRef = useRef(0);
  const driveSeqRef = useRef(0);
  const loadedDrivesRef = useRef(false);

  const performScan = useCallback(
    async (drive: string, options?: { applyDefaults?: boolean; keepResultBanner?: boolean }) => {
      if (!drive) return;
      const seq = ++scanSeqRef.current;
      setScanning(true);
      setError(null);
      if (!options?.keepResultBanner) {
        setLastResult(null);
      }
      try {
        const res = await scanBasicCleanup(drive);
        if (seq !== scanSeqRef.current) return;
        setItems(res.items);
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

  const loadDrivesAndScan = useCallback(async () => {
    const seq = ++driveSeqRef.current;
    setLoadingDrives(true);
    setError(null);
    let initialDrive = '';
    try {
      const info = await listFixedDrives();
      if (seq !== driveSeqRef.current) return;
      const nextDrives = Array.isArray(info?.drives) ? info.drives : [];
      loadedDrivesRef.current = true;
      setDrives(nextDrives);
      initialDrive = info?.defaultDrive ?? nextDrives[0] ?? '';
      setSelectedDrive(initialDrive);
    } catch (e) {
      if (seq !== driveSeqRef.current) return;
      setDrives([]);
      setSelectedDrive('');
      setError(toErrorMessage(e));
    } finally {
      if (seq === driveSeqRef.current) {
        setLoadingDrives(false);
      }
    }
    if (initialDrive && seq === driveSeqRef.current) {
      await performScan(initialDrive, { applyDefaults: true });
    }
  }, [performScan]);

  useEffect(() => {
    if (!active || loadedDrivesRef.current) return;
    void loadDrivesAndScan();
    return () => {
      // Invalidate any in-flight request so React StrictMode double-mount cleanly retries.
      driveSeqRef.current += 1;
    };
  }, [active, loadDrivesAndScan]);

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

  const checkedSet = useMemo(() => new Set(checkedIds), [checkedIds]);

  const selectedBytes = useMemo(
    () => calcBasicCleanupSelectedBytes(items, checkedIds),
    [items, checkedIds],
  );

  const selectedAvailableIds = useMemo(
    () => items.filter((i) => i.availableOnDrive && checkedSet.has(i.id)).map((i) => i.id),
    [items, checkedSet],
  );

  const handleDriveChange = useCallback(
    (nextDrive: string) => {
      if (!nextDrive || nextDrive === selectedDrive) return;
      setSelectedDrive(nextDrive);
      void performScan(nextDrive, { applyDefaults: true });
    },
    [selectedDrive, performScan],
  );

  const handleToggleItem = useCallback((item: BasicCleanupItem) => {
    if (!item.availableOnDrive) return;
    setCheckedIds((prev) =>
      prev.includes(item.id) ? prev.filter((id) => id !== item.id) : [...prev, item.id],
    );
  }, []);

  const executeCleanup = useCallback(async () => {
    if (!selectedDrive || selectedAvailableIds.length === 0 || cleaning) return;
    setConfirmRecycleBin(false);
    setCleaning(true);
    setError(null);
    try {
      const result = await runBasicCleanup(selectedDrive, selectedAvailableIds);
      setLastResult(result);
      onNotify({
        type: 'success',
        message: formatBasicCleanupResultSummary(result),
      });
      await performScan(selectedDrive, { applyDefaults: false, keepResultBanner: true });
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({ type: 'error', message: msg });
    } finally {
      setCleaning(false);
    }
  }, [selectedDrive, selectedAvailableIds, cleaning, onNotify, performScan]);

  const handleCleanClick = useCallback(() => {
    if (selectedAvailableIds.length === 0 || cleaning || scanning) return;
    if (selectedAvailableIds.includes('recycle_bin')) {
      setConfirmRecycleBin(true);
      return;
    }
    void executeCleanup();
  }, [selectedAvailableIds, cleaning, scanning, executeCleanup]);

  const busy = loadingDrives || scanning || cleaning;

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
              目标盘符
            </label>
            <select
              id="basic-cleanup-drive"
              className="rounded-md border border-line bg-app px-3 py-1.5 text-sm font-medium text-fg focus:border-accent focus:outline-none disabled:opacity-50"
              value={selectedDrive}
              disabled={busy || drives.length === 0}
              onChange={(e) => handleDriveChange(e.target.value)}
            >
              {drives.length === 0 ? (
                <option value="">{loadingDrives ? '正在读取盘符…' : '未检测到本地磁盘'}</option>
              ) : (
                drives.map((drive) => (
                  <option key={drive} value={drive}>
                    本地磁盘 ({drive.replace(/\\$/, '')})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="flex flex-col items-start sm:items-center">
            <span className="text-[11px] text-muted">
              {selectedDrive ? `${selectedDrive} 预计可释放` : '预计可释放'}
            </span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-semibold tracking-tight text-fg">
                {scanning ? '计算中…' : formatBasicCleanupBytes(selectedBytes)}
              </span>
              <span className="text-xs text-muted">已选 {selectedAvailableIds.length} 项</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              className="rs-btn"
              disabled={busy || !selectedDrive}
              onClick={() => void performScan(selectedDrive, { applyDefaults: false })}
            >
              <RefreshCw size={14} className={scanning ? 'animate-spin' : ''} />
              {scanning ? '扫描中…' : '扫描'}
            </button>
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={busy || selectedAvailableIds.length === 0}
              onClick={handleCleanClick}
            >
              {cleaning ? <LoaderCircle size={14} className="animate-spin" /> : <Sparkles size={14} />}
              {cleaning ? '正在清理…' : '一键清理'}
            </button>
          </div>
        </section>

        {error && (
          <Notice tone="danger" title="操作未完成">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{error}</span>
              {drives.length === 0 && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={busy}
                  onClick={() => void loadDrivesAndScan()}
                >
                  <RefreshCw size={12} />
                  重试
                </button>
              )}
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

        {/* 2. 5 张简洁分类卡片 */}
        <section className="flex flex-col gap-2.5" aria-label="基础清理分类">
          {items.length === 0 && !loadingDrives && !scanning ? (
            <div className="rs-card flex flex-col items-center gap-3 px-5 py-8 text-center text-sm text-muted">
              <span>
                {drives.length === 0
                  ? '未检测到可用的本地固定磁盘，请确认运行环境后重试。'
                  : '请选择本地磁盘并点击「扫描」查看可清理空间。'}
              </span>
              {drives.length === 0 && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={busy}
                  onClick={() => void loadDrivesAndScan()}
                >
                  <RefreshCw size={13} />
                  重试读取盘符
                </button>
              )}
            </div>
          ) : (
            items.map((item) => {
              const Icon = getItemIcon(item.id);
              const disabled = !item.availableOnDrive || cleaning;
              const checked = item.availableOnDrive && checkedSet.has(item.id);

              return (
                <label
                  key={item.id}
                  className={`rs-card flex items-start gap-3.5 px-4 py-3.5 transition-opacity ${
                    item.availableOnDrive
                      ? 'cursor-pointer hover:bg-hover/30'
                      : 'cursor-not-allowed opacity-55'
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
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium text-fg">{item.label}</span>
                      {!item.defaultChecked && item.availableOnDrive && (
                        <span className="rounded bg-hover px-1.5 py-0.5 text-[11px] text-muted">
                          按需勾选
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-muted">{item.description}</p>

                    {!item.availableOnDrive && item.note && (
                      <p className="mt-1.5 text-[11px] text-muted">{item.note}</p>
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
                          : '暂无可清理'
                        : '不在当前盘'}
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
                  确认清空回收站
                </h2>
                <p className="mt-1 text-xs text-muted">
                  您已勾选清空 {selectedDrive} 盘回收站，清空后其中的文件通常难以恢复。是否继续执行本次一键清理？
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
