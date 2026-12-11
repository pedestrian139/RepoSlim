import { useMemo, useRef, useEffect, useState } from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import {
  CircleAlert,
  CircleCheck,
  CircleX,
  Clock,
  Files,
  Flame,
  FolderOpen,
  FolderSearch,
  HardDrive,
  LoaderCircle,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { cleanItems, scanDirectory } from './lib/tauri';
import {
  ECOSYSTEM_META,
  formatBytes,
  formatDuration,
  getAnchorLabel,
  stripExtendedPrefix,
} from './lib/format';
import { ConfirmCleanModal } from './components/ConfirmCleanModal';
import type { CleanMode, CleanResult, ScanItem, ScanResult } from './types';

function formatError(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

export default function App() {
  const [targetPath, setTargetPath] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [isCleaning, setIsCleaning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [items, setItems] = useState<ScanItem[]>([]);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [cleanMode, setCleanMode] = useState<CleanMode>('trash');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cleanResult, setCleanResult] = useState<CleanResult | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const selectAllRef = useRef<HTMLInputElement>(null);
  const isBusy = isScanning || isCleaning;

  const sortedItems = useMemo(
    () => [...items].sort((a, b) => b.sizeBytes - a.sizeBytes),
    [items],
  );

  const selectedItems = useMemo(
    () => sortedItems.filter((item) => selectedPaths.has(item.path)),
    [sortedItems, selectedPaths],
  );

  const totalReclaimableBytes = useMemo(
    () => items.reduce((sum, item) => sum + item.sizeBytes, 0),
    [items],
  );

  const selectedBytes = useMemo(
    () => selectedItems.reduce((sum, item) => sum + item.sizeBytes, 0),
    [selectedItems],
  );

  const allSelected = items.length > 0 && selectedPaths.size === items.length;
  const someSelected = selectedPaths.size > 0 && !allSelected;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someSelected;
    }
  }, [someSelected]);

  async function handlePickDirectory() {
    if (isBusy) return;
    setErrorMessage(null);
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        title: '选择要扫描的项目根目录',
      });
      if (typeof selected === 'string' && selected.length > 0) {
        setTargetPath(selected);
      }
    } catch (err) {
      setErrorMessage(`打开目录选择器失败：${formatError(err)}`);
    }
  }

  async function handleScan(e?: React.FormEvent) {
    e?.preventDefault();
    const trimmed = targetPath.trim();
    if (!trimmed || isBusy) return;

    setIsScanning(true);
    setErrorMessage(null);
    setCleanResult(null);
    try {
      const result = await scanDirectory(trimmed);
      setScanResult(result);
      setItems(result.items);
      setSelectedPaths(new Set());
    } catch (err) {
      setErrorMessage(`扫描失败：${formatError(err)}`);
    } finally {
      setIsScanning(false);
    }
  }

  function toggleSelectAll() {
    if (isBusy) return;
    if (allSelected) {
      setSelectedPaths(new Set());
    } else {
      setSelectedPaths(new Set(items.map((item) => item.path)));
    }
  }

  function toggleItem(path: string) {
    if (isBusy) return;
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
      }
      return next;
    });
  }

  async function handleConfirmClean() {
    if (isBusy || selectedItems.length === 0) return;

    setIsCleaning(true);
    setErrorMessage(null);
    try {
      const payload = selectedItems.map((item) => ({
        path: item.path,
        ruleId: item.ruleId,
      }));
      const result = await cleanItems(payload, cleanMode);
      setCleanResult(result);

      const succeededSet = new Set(
        result.items.filter((item) => item.success).map((item) => item.path),
      );
      if (succeededSet.size > 0) {
        setItems((prev) => prev.filter((item) => !succeededSet.has(item.path)));
        setSelectedPaths((prev) => {
          const next = new Set(prev);
          succeededSet.forEach((p) => next.delete(p));
          return next;
        });
      }
      setConfirmOpen(false);
    } catch (err) {
      setErrorMessage(`清理请求失败：${formatError(err)}`);
      setConfirmOpen(false);
    } finally {
      setIsCleaning(false);
    }
  }

  const failedCleanItems = cleanResult
    ? cleanResult.items.filter((item) => !item.success)
    : [];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div
        className={`mx-auto max-w-5xl px-5 py-6 ${
          items.length > 0 ? 'pb-28' : 'pb-12'
        }`}
      >
        {/* Header */}
        <header className="mb-6 flex items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-tight text-white">
                RepoSlim
              </h1>
              <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                v0.1 Alpha
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              跨平台开发者磁盘清理工具 · 强制锚点校验 · 回收站优先 · 不穿透软链接
            </p>
          </div>
        </header>

        {/* 1. Directory Picker & Scan Bar */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <form
            onSubmit={handleScan}
            className="flex flex-col gap-3 sm:flex-row sm:items-center"
          >
            <button
              type="button"
              onClick={handlePickDirectory}
              disabled={isBusy}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2.5 text-sm font-medium text-slate-200 transition hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FolderOpen className="h-4 w-4 text-sky-400" />
              选择文件夹
            </button>

            <input
              type="text"
              value={targetPath}
              onChange={(e) => setTargetPath(e.target.value)}
              disabled={isBusy}
              placeholder="选择或粘贴要扫描的工作区路径（建议先用 sandbox-mock 测试）"
              className="min-w-0 flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-sky-500 focus:outline-none disabled:opacity-50"
            />

            <button
              type="submit"
              disabled={isBusy || targetPath.trim().length === 0}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isScanning ? (
                <>
                  <LoaderCircle className="h-4 w-4 animate-spin" />
                  扫描中...
                </>
              ) : (
                <>
                  <Search className="h-4 w-4" />
                  开始扫描
                </>
              )}
            </button>
          </form>
        </section>

        {/* Error Alert */}
        {errorMessage && (
          <div className="mt-4 flex items-start justify-between gap-3 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">
            <div className="flex items-start gap-2.5">
              <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              <span className="break-all">{errorMessage}</span>
            </div>
            <button
              type="button"
              onClick={() => setErrorMessage(null)}
              aria-label="关闭错误提示"
              className="rounded p-0.5 text-red-300/80 hover:bg-red-500/20 hover:text-red-100"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* 2. Scan Overview Bar */}
        {scanResult && (
          <section className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <HardDrive className="h-3.5 w-3.5 text-sky-400" />
                可释放总体积
              </div>
              <div className="mt-1.5 text-lg font-semibold text-white tabular-nums">
                {formatBytes(totalReclaimableBytes)}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <Files className="h-3.5 w-3.5 text-emerald-400" />
                命中项目数
              </div>
              <div className="mt-1.5 text-lg font-semibold text-white tabular-nums">
                {items.length}
                {items.length !== scanResult.items.length && (
                  <span className="ml-1.5 text-xs font-normal text-slate-400">
                    / 原 {scanResult.items.length}
                  </span>
                )}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5 text-amber-400" />
                扫描耗时
              </div>
              <div className="mt-1.5 text-lg font-semibold text-white tabular-nums">
                {formatDuration(scanResult.durationMs)}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <ShieldCheck className="h-3.5 w-3.5 text-slate-400" />
                跳过 / 无权限
              </div>
              <div className="mt-1.5 text-lg font-semibold text-white tabular-nums">
                {scanResult.skippedCount}
                <span className="mx-1 text-sm font-normal text-slate-500">/</span>
                <span
                  className={
                    scanResult.permissionDeniedCount > 0
                      ? 'text-amber-300'
                      : 'text-slate-300'
                  }
                >
                  {scanResult.permissionDeniedCount}
                </span>
              </div>
            </div>
          </section>
        )}

        {/* 5. Clean Result Feedback Banner */}
        {cleanResult && (
          <section
            className={`mt-4 rounded-xl border px-4 py-3.5 ${
              cleanResult.failedCount > 0
                ? 'border-amber-500/40 bg-amber-500/10'
                : 'border-emerald-500/40 bg-emerald-500/10'
            }`}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                {cleanResult.failedCount > 0 ? (
                  <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                ) : (
                  <CircleCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                )}
                <div className="text-sm">
                  <div className="font-medium text-slate-100">
                    {cleanResult.mode === 'permanent'
                      ? '彻底删除完成'
                      : '移入回收站完成'}
                    ：实际释放{' '}
                    <span className="font-semibold text-white tabular-nums">
                      {formatBytes(cleanResult.totalFreedBytes)}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs text-slate-300">
                    成功 {cleanResult.succeededCount} 项 · 失败{' '}
                    {cleanResult.failedCount} 项 · 耗时{' '}
                    {formatDuration(cleanResult.durationMs)}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setCleanResult(null)}
                aria-label="关闭清理结果提示"
                className="rounded p-0.5 text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {failedCleanItems.length > 0 && (
              <div className="mt-3 rounded-lg border border-red-500/30 bg-slate-950/70 p-3">
                <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-red-300">
                  <CircleX className="h-3.5 w-3.5" />
                  以下 {failedCleanItems.length} 项清理失败（已保留在列表中）：
                </div>
                <ul className="space-y-1.5 text-xs">
                  {failedCleanItems.map((failed) => (
                    <li
                      key={failed.path}
                      className="rounded bg-slate-900/80 px-2.5 py-1.5"
                    >
                      <div className="break-all font-mono text-slate-200">
                        {stripExtendedPrefix(failed.path)}
                      </div>
                      <div className="mt-0.5 text-red-300">
                        原因：{failed.error || '未知错误'}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        )}

        {/* 3. Results List & Empty States */}
        <section className="mt-4">
          {!scanResult ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 px-6 py-16 text-center">
              <FolderSearch className="h-10 w-10 text-slate-600" />
              <h2 className="mt-3 text-sm font-medium text-slate-300">
                选择项目目录开始只读扫描
              </h2>
              <p className="mt-1.5 max-w-md text-xs text-slate-500">
                仅扫描命中强制锚点的构建产物（如带 package.json 的 node_modules、带
                Cargo.toml 的 target），扫描阶段严格只读且自动跳过软链接与敏感目录。
              </p>
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/40 px-6 py-14 text-center">
              <CircleCheck className="h-9 w-9 text-emerald-500/80" />
              <h2 className="mt-3 text-sm font-medium text-slate-200">
                {scanResult.items.length > 0
                  ? '本次扫描命中的构建产物已全部清理完毕'
                  : '未发现可清理的 T1 构建产物'}
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                已扫描：{stripExtendedPrefix(scanResult.rootPath)}
              </p>
            </div>
          ) : (
            <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
              {/* List Header */}
              <div className="flex items-center justify-between gap-3 border-b border-slate-800 bg-slate-900 px-4 py-2.5 text-xs">
                <label className="inline-flex cursor-pointer items-center gap-2.5 select-none text-slate-300">
                  <input
                    ref={selectAllRef}
                    type="checkbox"
                    checked={allSelected}
                    onChange={toggleSelectAll}
                    disabled={isBusy}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-950 accent-sky-500"
                  />
                  <span>{allSelected ? '取消全选' : '全选'}</span>
                  <span className="text-slate-500">
                    （已选 {selectedPaths.size} / {items.length}）
                  </span>
                </label>
                <span className="text-slate-500">按占用体积降序排列</span>
              </div>

              {/* Rows */}
              <ul className="divide-y divide-slate-800/80">
                {sortedItems.map((item) => {
                  const checked = selectedPaths.has(item.path);
                  const eco = ECOSYSTEM_META[item.ecosystem];
                  const displayPath = stripExtendedPrefix(item.path);
                  const anchorFile = getAnchorLabel(item.anchorPath);

                  return (
                    <li
                      key={item.path}
                      onClick={() => toggleItem(item.path)}
                      className={`flex cursor-pointer items-start gap-3.5 px-4 py-3 transition ${
                        checked
                          ? 'bg-sky-500/10 hover:bg-sky-500/15'
                          : 'hover:bg-slate-800/50'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleItem(item.path)}
                        onClick={(e) => e.stopPropagation()}
                        disabled={isBusy}
                        aria-label={`选择 ${displayPath}`}
                        className="mt-1 h-4 w-4 shrink-0 rounded border-slate-600 bg-slate-950 accent-sky-500"
                      />

                      <div className="min-w-0 flex-1">
                        <div
                          className="truncate font-mono text-sm text-slate-100"
                          title={displayPath}
                        >
                          {displayPath}
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs">
                          <span
                            className={`inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset ${eco.badgeClass}`}
                          >
                            {eco.label}
                          </span>

                          <span className="text-slate-400">{item.ruleName}</span>

                          <span
                            title={`锚点文件：${stripExtendedPrefix(item.anchorPath)}`}
                            className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-2 py-0.5 text-[11px] text-slate-300"
                          >
                            <ShieldCheck className="h-3 w-3 text-emerald-400" />
                            依据: {anchorFile}
                          </span>
                        </div>
                      </div>

                      <div className="shrink-0 text-right">
                        <div className="font-mono text-sm font-semibold text-white tabular-nums">
                          {formatBytes(item.sizeBytes)}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-500 tabular-nums">
                          {item.fileCount.toLocaleString()} 文件
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </section>
      </div>

      {/* 4. Fixed Bottom Action Bar */}
      {items.length > 0 && (
        <footer className="fixed inset-x-0 bottom-0 z-30 border-t border-slate-800 bg-slate-900/95 backdrop-blur-md">
          <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-5 py-3">
            <div className="text-sm">
              <span className="text-slate-400">已选 </span>
              <span className="font-semibold text-white tabular-nums">
                {selectedItems.length}
              </span>
              <span className="text-slate-400"> 项，预计释放 </span>
              <span className="font-semibold text-sky-300 tabular-nums">
                {formatBytes(selectedBytes)}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              {/* Clean Mode Switch */}
              <div
                className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs"
                role="radiogroup"
                aria-label="清理模式"
              >
                <button
                  type="button"
                  role="radio"
                  aria-checked={cleanMode === 'trash'}
                  disabled={isBusy}
                  onClick={() => setCleanMode('trash')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                    cleanMode === 'trash'
                      ? 'bg-slate-800 text-sky-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  移入回收站
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={cleanMode === 'permanent'}
                  disabled={isBusy}
                  onClick={() => setCleanMode('permanent')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                    cleanMode === 'permanent'
                      ? 'bg-red-600/25 text-red-300 ring-1 ring-inset ring-red-500/50'
                      : 'text-slate-400 hover:text-red-300'
                  }`}
                >
                  <Flame className="h-3.5 w-3.5" />
                  彻底删除
                </button>
              </div>

              <button
                type="button"
                disabled={isBusy || selectedItems.length === 0}
                onClick={() => setConfirmOpen(true)}
                className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  cleanMode === 'permanent'
                    ? 'bg-red-600 hover:bg-red-500'
                    : 'bg-sky-600 hover:bg-sky-500'
                }`}
              >
                {cleanMode === 'permanent' ? (
                  <Flame className="h-4 w-4" />
                ) : (
                  <Trash2 className="h-4 w-4" />
                )}
                清理选中项
              </button>
            </div>
          </div>
        </footer>
      )}

      {/* Dry-Run Confirmation Modal */}
      <ConfirmCleanModal
        open={confirmOpen}
        items={selectedItems}
        mode={cleanMode}
        isCleaning={isCleaning}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={handleConfirmClean}
      />
    </div>
  );
}
