import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  ArrowLeft,
  ChevronRight,
  File as FileIcon,
  Folder,
  FolderOpen,
  FolderSync,
  HardDrive,
  Info,
  Link2,
  LoaderCircle,
  Search,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { formatBytes, formatDuration, pathKey, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { matchHeavyStoragePath } from '../lib/heavyStorage';
import {
  calcSpaceSharePercent,
  cancelSpaceScan,
  clearSpaceScan,
  getParentDirPath,
  getSpaceChildren,
  getSpaceItemActionState,
  getSpaceTopFiles,
  listFixedDrives,
  onSpaceScanProgress,
  openInFileManager,
  pickDirectory,
  startSpaceScan,
  trashSpaceItem,
  type SpaceChildrenView,
  type SpaceItemEntry,
  type SpaceScanProgress,
  type SpaceScanSummary,
  type TopFileEntry,
} from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';
import type { ToastInput } from './DynamicIslandToast';
import { HeavyStorageGuideModal } from './HeavyStorageGuideModal';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

type AnalyzerSubView = 'dirs' | 'topFiles';

type TrashConfirmTarget = {
  name: string;
  path: string;
  size: number;
  isDir: boolean;
};

type Props = {
  os: RuntimeOS;
  active: boolean;
  onRequestMigrate?: (sourcePath: string) => void;
  onNotify: (input: ToastInput) => void;
};

const DIR_ITEMS_PAGE_SIZE = 100;

function formatPercent(pct: number): string {
  if (pct <= 0) return '0%';
  if (pct < 0.1) return '<0.1%';
  if (pct >= 10) return `${pct.toFixed(1)}%`;
  return `${pct.toFixed(1)}%`;
}

export function SpaceAnalyzerView({ os, active, onRequestMigrate, onNotify }: Props) {
  const isWindows = os === 'windows';

  const [drives, setDrives] = useState<string[]>([]);
  const [targetPath, setTargetPath] = useState('');
  const [subView, setSubView] = useState<AnalyzerSubView>('dirs');

  const [scanning, setScanning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<SpaceScanProgress | null>(null);
  const [summary, setSummary] = useState<SpaceScanSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [dirView, setDirView] = useState<SpaceChildrenView | null>(null);
  const [visibleItemLimit, setVisibleItemLimit] = useState(DIR_ITEMS_PAGE_SIZE);
  const [loadingDir, setLoadingDir] = useState(false);
  const [topFiles, setTopFiles] = useState<TopFileEntry[]>([]);

  const [trashTarget, setTrashTarget] = useState<TrashConfirmTarget | null>(null);
  const [trashing, setTrashing] = useState(false);
  const [guideTargetPath, setGuideTargetPath] = useState<string | null>(null);

  const drivesLoadedRef = useRef(false);
  const scanningRef = useRef(false);
  const trashingRef = useRef(false);

  // Load Windows fixed drives lazily on first active visit.
  useEffect(() => {
    if (!active || !isWindows || drivesLoadedRef.current) return;
    drivesLoadedRef.current = true;
    let alive = true;
    listFixedDrives()
      .then((info) => {
        if (!alive) return;
        setDrives(info.drives);
        setTargetPath((prev) => prev || info.defaultDrive || info.drives[0] || '');
      })
      .catch(() => {
        /* ignore drive list failure outside Tauri */
      });
    return () => {
      alive = false;
    };
  }, [active, isWindows]);

  // StrictMode-safe progress event listener; automatically cleaned up on unmount.
  useEffect(() => {
    let alive = true;
    let unlisten: UnlistenFn | null = null;
    onSpaceScanProgress((payload) => {
      if (alive && scanningRef.current) {
        setProgress(payload);
      }
    })
      .then((fn) => {
        if (alive) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* ignore listener registration failure outside Tauri */
      });
    return () => {
      alive = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, []);

  // Escape closes confirmation modal when not mid-trash and no guide modal is open above it.
  useEffect(() => {
    if (!trashTarget || guideTargetPath) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !trashingRef.current) {
        setTrashTarget(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [trashTarget, guideTargetPath]);

  const currentDirHeavyMatch = useMemo(
    () => (dirView ? matchHeavyStoragePath(dirView.currentPath, true) : null),
    [dirView],
  );

  const selectedDriveValue = useMemo(() => {
    if (!isWindows || drives.length === 0) return '';
    const currKey = pathKey(targetPath);
    const matched = drives.find((d) => pathKey(d) === currKey);
    return matched ?? '';
  }, [isWindows, drives, targetPath]);

  const handlePickDir = useCallback(async () => {
    if (scanningRef.current) return;
    try {
      const picked = await pickDirectory({
        title: '选择要进行空间分析的目录',
        defaultPath: targetPath || undefined,
      });
      if (picked) {
        setTargetPath(stripExtendedPrefix(picked));
      }
    } catch (e) {
      onNotify({ type: 'error', message: `选择目录失败：${toErrorMessage(e)}` });
    }
  }, [targetPath, onNotify]);

  const handleStartScan = useCallback(async () => {
    const cleanTarget = targetPath.trim();
    if (!cleanTarget) {
      onNotify({ type: 'warning', message: '请先选择要扫描的盘符或目录' });
      return;
    }
    if (scanningRef.current) return;

    scanningRef.current = true;
    setScanning(true);
    setCancelling(false);
    setError(null);
    setDirView(null);
    setSummary(null);
    setTopFiles([]);
    setVisibleItemLimit(DIR_ITEMS_PAGE_SIZE);
    setProgress({
      scannedFiles: 0,
      scannedBytes: 0,
      skippedCount: 0,
      currentPath: cleanTarget,
    });

    try {
      const res = await startSpaceScan(cleanTarget);
      if (res.cancelled) {
        onNotify({ type: 'info', message: '已取消空间扫描' });
        return;
      }
      setSummary(res);
      const [rootView, files] = await Promise.all([getSpaceChildren(null), getSpaceTopFiles()]);
      setDirView(rootView);
      setVisibleItemLimit(DIR_ITEMS_PAGE_SIZE);
      setTopFiles(files);
      setSubView('dirs');
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      scanningRef.current = false;
      setScanning(false);
      setCancelling(false);
    }
  }, [targetPath, onNotify]);

  const handleCancelScan = useCallback(async () => {
    if (!scanningRef.current || cancelling) return;
    setCancelling(true);
    try {
      await cancelSpaceScan();
    } catch (e) {
      onNotify({ type: 'error', message: `取消扫描失败：${toErrorMessage(e)}` });
    }
  }, [cancelling, onNotify]);

  const handleClearResults = useCallback(async () => {
    if (scanningRef.current || trashingRef.current) return;
    try {
      await clearSpaceScan();
      setDirView(null);
      setSummary(null);
      setTopFiles([]);
      setProgress(null);
      setVisibleItemLimit(DIR_ITEMS_PAGE_SIZE);
      onNotify({ type: 'info', message: '已清空空间扫描结果并释放内存缓存' });
    } catch (e) {
      onNotify({ type: 'error', message: `清空结果失败：${toErrorMessage(e)}` });
    }
  }, [onNotify]);

  const handleDrillInto = useCallback(
    async (nextDirPath: string) => {
      if (loadingDir || scanningRef.current) return;
      setLoadingDir(true);
      try {
        const nextView = await getSpaceChildren(nextDirPath);
        setDirView(nextView);
        setVisibleItemLimit(DIR_ITEMS_PAGE_SIZE);
      } catch (e) {
        onNotify({ type: 'error', message: `读取目录失败：${toErrorMessage(e)}` });
      } finally {
        setLoadingDir(false);
      }
    },
    [loadingDir, onNotify],
  );

  const handleOpenLocation = useCallback(
    async (path: string, isDir: boolean) => {
      try {
        await openInFileManager(isDir ? path : getParentDirPath(path));
      } catch (e) {
        onNotify({ type: 'error', message: `打开位置失败：${toErrorMessage(e)}` });
      }
    },
    [onNotify],
  );

  const handleConfirmTrash = useCallback(async () => {
    if (!trashTarget || trashingRef.current) return;
    trashingRef.current = true;
    setTrashing(true);
    try {
      const res = await trashSpaceItem(trashTarget.path);
      setTrashTarget(null);

      // Update directory view & Top 100 immediately without rescanning disk.
      if (dirView) {
        if (pathKey(res.view.currentPath) === pathKey(dirView.currentPath)) {
          setDirView(res.view);
        } else {
          try {
            const refreshed = await getSpaceChildren(dirView.currentPath);
            setDirView(refreshed);
          } catch {
            setDirView(res.view);
          }
        }
      } else {
        setDirView(res.view);
      }

      const refreshedTop = await getSpaceTopFiles().catch(() => null);
      if (refreshedTop) {
        setTopFiles(refreshedTop);
      }

      setSummary((prev) =>
        prev
          ? {
              ...prev,
              totalSize: Math.max(0, prev.totalSize - res.freedBytes),
              totalFiles: Math.max(0, prev.totalFiles - res.removedFiles),
            }
          : prev,
      );

      onNotify({
        type: 'success',
        message: `已移入回收站，释放 ${formatBytes(res.freedBytes)}`,
      });
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    } finally {
      trashingRef.current = false;
      setTrashing(false);
    }
  }, [trashTarget, dirView, onNotify]);

  const handleGoUp = useCallback(() => {
    if (!dirView || dirView.breadcrumbs.length < 2) return;
    const parentCrumb = dirView.breadcrumbs[dirView.breadcrumbs.length - 2];
    void handleDrillInto(parentCrumb.path);
  }, [dirView, handleDrillInto]);

  const renderDirRow = (item: SpaceItemEntry) => {
    const share = calcSpaceSharePercent(item.size, dirView?.currentSize ?? 0);
    const actionState = getSpaceItemActionState(item, os);
    const heavyMatch = matchHeavyStoragePath(item.path, item.isDir);
    const canDrill = item.isDir && !item.isLink;
    const trashTitle = item.isProtected
      ? '受保护的系统或用户关键路径，禁止移入回收站'
      : item.isLink
        ? '符号链接或目录联接，禁止移入回收站'
        : '移入系统回收站';

    return (
      <div
        key={item.path}
        className="group flex items-center gap-3 border-b border-line/70 px-4 py-2.5 text-xs transition-colors last:border-b-0 hover:bg-hover/50"
      >
        {/* Name & badges */}
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          {item.isLink ? (
            <Link2 size={15} className="shrink-0 text-muted" />
          ) : item.isDir ? (
            <Folder size={15} className="shrink-0 text-accent" />
          ) : (
            <FileIcon size={15} className="shrink-0 text-muted" />
          )}

          {canDrill ? (
            <button
              type="button"
              className="min-w-0 truncate text-left font-medium text-fg hover:text-accent hover:underline"
              title={stripExtendedPrefix(item.path)}
              onClick={() => void handleDrillInto(item.path)}
            >
              {item.name}
            </button>
          ) : (
            <span
              className="min-w-0 truncate font-medium text-fg"
              title={stripExtendedPrefix(item.path)}
            >
              {item.name}
            </span>
          )}

          {actionState.showLinkedBadge && (
            <span
              className="rs-pill shrink-0 bg-hover text-muted"
              title="符号链接或 NTFS 目录联接，不重复计入体积"
            >
              已链接
            </span>
          )}
          {item.isProtected && (
            <span className="rs-pill shrink-0 bg-warn/15 text-warn">受保护</span>
          )}
          {heavyMatch && (
            <span className="rs-pill shrink-0 bg-warn/15 text-warn" title={heavyMatch.shortHint}>
              {heavyMatch.badgeLabel}
            </span>
          )}
        </div>

        {/* Share bar */}
        <div className="hidden w-32 shrink-0 items-center gap-2 sm:flex">
          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-hover">
            <div
              className="h-full rounded-full bg-accent transition-[width] duration-200"
              style={{ width: `${share > 0 ? Math.max(share, 1.5) : 0}%` }}
            />
          </div>
          <span className="w-11 text-right text-[11px] tabular-nums text-muted">
            {formatPercent(share)}
          </span>
        </div>

        {/* Size & file count */}
        <div className="w-24 shrink-0 text-right font-medium tabular-nums text-fg">
          {formatBytes(item.size)}
        </div>
        <div className="hidden w-20 shrink-0 text-right text-[11px] tabular-nums text-muted md:block">
          {item.isDir ? `${item.fileCount.toLocaleString()} 文件` : '文件'}
        </div>

        {/* Row actions */}
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            className="rs-icon-btn"
            title="打开位置"
            aria-label={`打开 ${item.name} 所在位置`}
            onClick={() => void handleOpenLocation(item.path, item.isDir)}
          >
            <FolderOpen size={14} />
          </button>

          {heavyMatch && (
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              title={heavyMatch.shortHint}
              onClick={() => setGuideTargetPath(item.path)}
            >
              <Info size={12} />
              回收/迁移方案
            </button>
          )}

          {actionState.showMigrate && (
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              disabled={actionState.migrateDisabled}
              title={
                actionState.migrateDisabled
                  ? '已链接目录不可重复搬家'
                  : '前往软件搬家并预填此目录（不会自动开始迁移）'
              }
              onClick={() => onRequestMigrate?.(item.path)}
            >
              <FolderSync size={12} />
              去搬家
            </button>
          )}

          {actionState.showTrash && (
            <button
              type="button"
              className="rs-btn rs-btn-sm text-danger disabled:text-muted"
              disabled={actionState.trashDisabled}
              title={trashTitle}
              onClick={() =>
                setTrashTarget({
                  name: item.name,
                  path: item.path,
                  size: item.size,
                  isDir: item.isDir,
                })
              }
            >
              <Trash2 size={12} />
              移入回收站
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <div className="rs-page flex h-full flex-col overflow-hidden">
      <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">空间分析</h1>
          <p className="mt-1 text-sm text-muted">
            按目录占比与大文件 Top 100 定位磁盘占用大户；自动跳过符号链接与目录联接，不重复计体积
          </p>
        </div>
      </header>

      {/* Toolbar */}
      <section className="rs-card mb-4 flex flex-wrap items-center gap-2.5 px-4 py-3">
        {isWindows && drives.length > 0 && (
          <select
            aria-label="选择本地固定盘符"
            className="rs-input w-24 shrink-0 text-xs"
            disabled={scanning}
            value={selectedDriveValue}
            onChange={(e) => {
              if (e.target.value) setTargetPath(e.target.value);
            }}
          >
            {!selectedDriveValue && <option value="">自定义</option>}
            {drives.map((drive) => (
              <option key={drive} value={drive}>
                {drive}
              </option>
            ))}
          </select>
        )}

        <input
          type="text"
          value={targetPath}
          disabled={scanning}
          onChange={(e) => setTargetPath(e.target.value)}
          placeholder={isWindows ? '选择盘符或任意本地目录，如 C:\\ 或 D:\\Projects' : '选择要分析的目录路径'}
          aria-label="空间分析目标目录"
          className="rs-input min-w-[200px] flex-1 font-mono text-xs"
        />

        <button
          type="button"
          className="rs-btn shrink-0"
          disabled={scanning}
          onClick={() => void handlePickDir()}
        >
          <FolderOpen size={14} />
          选择目录
        </button>

        {scanning ? (
          <button
            type="button"
            className="rs-btn rs-btn-danger shrink-0"
            disabled={cancelling}
            onClick={() => void handleCancelScan()}
          >
            {cancelling ? (
              <LoaderCircle size={14} className="animate-spin" />
            ) : (
              <Square size={12} />
            )}
            {cancelling ? '正在取消…' : '取消扫描'}
          </button>
        ) : (
          <button
            type="button"
            className="rs-btn rs-btn-primary shrink-0"
            disabled={!targetPath.trim()}
            onClick={() => void handleStartScan()}
          >
            <Search size={14} />
            开始扫描
          </button>
        )}
      </section>

      {/* Progress banner */}
      {scanning && progress && (
        <section className="rs-card mb-4 flex flex-col gap-2 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-medium text-fg">
              <LoaderCircle size={14} className="animate-spin text-accent" />
              <span>正在并发扫描目录体积…</span>
            </div>
            <div className="flex flex-wrap items-center gap-4 tabular-nums text-muted">
              <span>
                已扫文件：<strong className="text-fg">{progress.scannedFiles.toLocaleString()}</strong>
              </span>
              <span>
                累计体积：<strong className="text-fg">{formatBytes(progress.scannedBytes)}</strong>
              </span>
              <span>
                跳过无权限：<strong className="text-fg">{progress.skippedCount.toLocaleString()}</strong>
              </span>
            </div>
          </div>
          <div
            className="truncate font-mono text-[11px] text-muted"
            title={stripExtendedPrefix(progress.currentPath)}
          >
            {stripExtendedPrefix(progress.currentPath)}
          </div>
        </section>
      )}

      {error && (
        <div className="mb-4">
          <Notice tone="danger" title="空间扫描失败">
            {error}
          </Notice>
        </div>
      )}

      {/* Results area */}
      {dirView ? (
        <>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <Segmented<AnalyzerSubView>
              label="空间分析视图"
              value={subView}
              onChange={setSubView}
              options={[
                { value: 'dirs', label: '目录占比' },
                { value: 'topFiles', label: '大文件 Top 100', badge: topFiles.length },
              ]}
            />

            {summary && (
              <div className="flex flex-wrap items-center gap-3 text-xs tabular-nums text-muted">
                <span>
                  总计 <strong className="text-fg">{formatBytes(summary.totalSize)}</strong>
                </span>
                <span>{summary.totalFiles.toLocaleString()} 个文件</span>
                <span>耗时 {formatDuration(summary.elapsedMs)}</span>
                {summary.skippedCount > 0 && (
                  <span>已跳过 {summary.skippedCount.toLocaleString()} 项</span>
                )}
                {!scanning && (
                  <button
                    type="button"
                    className="rs-btn rs-btn-ghost rs-btn-sm"
                    title="清空扫描结果并释放内存"
                    onClick={() => void handleClearResults()}
                  >
                    <X size={12} />
                    清空结果
                  </button>
                )}
              </div>
            )}
          </div>

          {subView === 'dirs' ? (
            <div className="rs-card flex min-h-0 flex-1 flex-col overflow-hidden">
              {/* Breadcrumbs header */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5 text-xs">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
                  {dirView.breadcrumbs.length > 1 && (
                    <button
                      type="button"
                      className="rs-icon-btn mr-1"
                      title="返回上级目录"
                      aria-label="返回上级目录"
                      disabled={loadingDir}
                      onClick={handleGoUp}
                    >
                      <ArrowLeft size={14} />
                    </button>
                  )}
                  {dirView.breadcrumbs.map((crumb, idx) => {
                    const isLast = idx === dirView.breadcrumbs.length - 1;
                    return (
                      <span key={crumb.path} className="inline-flex items-center gap-1">
                        {idx > 0 && <ChevronRight size={12} className="text-muted" />}
                        {isLast ? (
                          <span
                            className="font-semibold text-fg"
                            title={stripExtendedPrefix(crumb.path)}
                          >
                            {crumb.name}
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="rounded px-1 py-0.5 text-muted hover:bg-hover hover:text-fg"
                            title={stripExtendedPrefix(crumb.path)}
                            disabled={loadingDir}
                            onClick={() => void handleDrillInto(crumb.path)}
                          >
                            {crumb.name}
                          </button>
                        )}
                      </span>
                    );
                  })}
                </div>
                <span className="shrink-0 text-[11px] tabular-nums text-muted">
                  当前目录 {formatBytes(dirView.currentSize)} · {dirView.items.length} 项
                </span>
              </div>

              {currentDirHeavyMatch && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-warn/10 px-4 py-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2 text-fg">
                    <Info size={14} className="shrink-0 text-warn" />
                    <span className="rs-pill shrink-0 bg-warn/20 text-warn">
                      {currentDirHeavyMatch.badgeLabel}
                    </span>
                    <span className="truncate text-muted">{currentDirHeavyMatch.shortHint}</span>
                  </div>
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm shrink-0"
                    onClick={() => setGuideTargetPath(dirView.currentPath)}
                  >
                    查看回收/安全迁移方案
                  </button>
                </div>
              )}

              {/* Directory items list */}
              <div className="min-h-0 flex-1 overflow-y-auto">
                {loadingDir ? (
                  <div className="flex items-center justify-center gap-2 py-12 text-xs text-muted">
                    <LoaderCircle size={15} className="animate-spin" />
                    正在加载目录…
                  </div>
                ) : dirView.items.length === 0 ? (
                  <div className="py-12 text-center text-xs text-muted">当前目录为空</div>
                ) : (
                  <>
                    {dirView.items.slice(0, visibleItemLimit).map(renderDirRow)}
                    {visibleItemLimit < dirView.items.length && (
                      <div className="flex items-center justify-center border-t border-line py-3">
                        <button
                          type="button"
                          className="rs-btn rs-btn-sm"
                          onClick={() => setVisibleItemLimit((prev) => prev + DIR_ITEMS_PAGE_SIZE)}
                        >
                          加载更多（已显示 {Math.min(visibleItemLimit, dirView.items.length)} /{' '}
                          {dirView.items.length} 项）
                        </button>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          ) : (
            <div className="rs-card flex min-h-0 flex-1 flex-col overflow-hidden">
              <div className="flex items-center justify-between border-b border-line px-4 py-2.5 text-xs text-muted">
                <span>按体积降序排列（自动排除符号链接与目录联接）</span>
                <span className="tabular-nums">{topFiles.length} 个文件</span>
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto">
                {topFiles.length === 0 ? (
                  <div className="py-12 text-center text-xs text-muted">未检测到普通文件</div>
                ) : (
                  topFiles.map((file, idx) => {
                    const heavyMatch = matchHeavyStoragePath(file.path, false);
                    return (
                    <div
                      key={file.path}
                      className="flex items-center gap-3 border-b border-line/70 px-4 py-2.5 text-xs transition-colors last:border-b-0 hover:bg-hover/50"
                    >
                      <span className="w-7 shrink-0 text-right font-mono text-[11px] tabular-nums text-muted">
                        #{idx + 1}
                      </span>
                      <FileIcon size={14} className="shrink-0 text-muted" />
                      <div className="min-w-0 flex-1">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="truncate font-medium text-fg" title={file.name}>
                            {file.name}
                          </span>
                          {heavyMatch && (
                            <span
                              className="rs-pill shrink-0 bg-warn/15 text-warn"
                              title={heavyMatch.shortHint}
                            >
                              {heavyMatch.badgeLabel}
                            </span>
                          )}
                        </div>
                        <div
                          className="mt-0.5 truncate font-mono text-[11px] text-muted"
                          title={stripExtendedPrefix(file.parentPath)}
                        >
                          {stripExtendedPrefix(file.parentPath)}
                        </div>
                      </div>
                      <div className="w-24 shrink-0 text-right font-medium tabular-nums text-fg">
                        {formatBytes(file.size)}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {heavyMatch && (
                          <button
                            type="button"
                            className="rs-btn rs-btn-sm"
                            title={heavyMatch.shortHint}
                            onClick={() => setGuideTargetPath(file.path)}
                          >
                            <Info size={12} />
                            回收/迁移方案
                          </button>
                        )}
                        <button
                          type="button"
                          className="rs-icon-btn"
                          title="打开所在位置"
                          aria-label={`打开 ${file.name} 所在位置`}
                          onClick={() => void handleOpenLocation(file.path, false)}
                        >
                          <FolderOpen size={14} />
                        </button>
                        <button
                          type="button"
                          className="rs-btn rs-btn-sm text-danger disabled:text-muted"
                          disabled={!file.canTrash}
                          title={
                            file.canTrash
                              ? '移入系统回收站'
                              : '受保护的系统或用户关键路径，禁止移入回收站'
                          }
                          onClick={() =>
                            setTrashTarget({
                              name: file.name,
                              path: file.path,
                              size: file.size,
                              isDir: false,
                            })
                          }
                        >
                          <Trash2 size={12} />
                          移入回收站
                        </button>
                      </div>
                    </div>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </>
      ) : (
        !scanning && (
          <section className="rs-card flex flex-1 flex-col items-center justify-center gap-2.5 p-10 text-center">
            <HardDrive size={28} strokeWidth={1.5} className="text-muted" />
            <div className="text-sm font-medium">选择盘符或目录开始空间分析</div>
            <p className="max-w-md text-xs text-muted">
              扫描结果保留在内存中，支持逐层下钻查看目录占比、定位 Top 100 大文件、安全移入回收站
              {isWindows ? '，或一键跳转至「软件搬家」迁移大体积目录。' : '。'}
            </p>
          </section>
        )
      )}

      {/* Two-step Trash confirmation modal */}
      {trashTarget && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!trashing) setTrashTarget(null);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="space-trash-confirm-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="space-trash-confirm-title" className="text-base font-semibold">
                  确认移入回收站
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  将把以下{trashTarget.isDir ? '目录' : '文件'}移入系统回收站（可从回收站还原）。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={trashing}
                onClick={() => setTrashTarget(null)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              <div className="rounded-card border border-line px-4 py-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium text-fg">{trashTarget.name}</span>
                  <span className="shrink-0 font-semibold tabular-nums text-danger">
                    {formatBytes(trashTarget.size)}
                  </span>
                </div>
                <div
                  className="mt-1.5 break-all font-mono text-[11px] text-muted"
                  title={stripExtendedPrefix(trashTarget.path)}
                >
                  {stripExtendedPrefix(trashTarget.path)}
                </div>
              </div>
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={trashing}
                onClick={() => setTrashTarget(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={trashing}
                onClick={() => void handleConfirmTrash()}
              >
                {trashing ? (
                  <LoaderCircle size={13} className="animate-spin" />
                ) : (
                  <Trash2 size={13} />
                )}
                {trashing ? '正在移入…' : '确认移入回收站'}
              </button>
            </footer>
          </div>
        </div>
      )}

      {guideTargetPath && (
        <HeavyStorageGuideModal
          targetPath={guideTargetPath}
          onClose={() => setGuideTargetPath(null)}
          onRequestMigrate={onRequestMigrate}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}
