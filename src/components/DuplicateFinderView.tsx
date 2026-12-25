import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  CheckSquare,
  Files,
  FolderOpen,
  FolderPlus,
  HardDrive,
  LoaderCircle,
  Lock,
  Plus,
  Search,
  Shield,
  Square,
  SquareX,
  Trash2,
  X,
} from 'lucide-react';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import {
  DEFAULT_MIN_SIZE_BYTES,
  DUPLICATE_CATEGORY_LABELS,
  MIN_SIZE_PRESETS,
  applySelectionStrategy,
  buildTrashPayload,
  cancelDuplicateScan,
  countGroupsByCategory,
  countSmartSkippedGroups,
  filterDuplicateGroups,
  formatPhaseLabel,
  getFileSafetyTier,
  getGroupSafetyTier,
  isAllSelectedInGroup,
  isFileSelectionLocked,
  onDuplicateScanProgress,
  pruneTrashedFromGroups,
  scanDuplicateFiles,
  summarizeDuplicates,
  summarizeSelectionRisk,
  summarizeTrashFailures,
  toggleFileSelection,
  trashDuplicateFiles,
  type DuplicateCategory,
  type DuplicateGroup,
  type DuplicateScanProgress,
  type DuplicateScanResult,
  type SelectionStrategy,
} from '../lib/duplicateFinder';
import { formatBytes, formatDuration, formatTimestamp, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { listFixedDrives, openInFileManager, pickDirectory } from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';

type Props = {
  active: boolean;
  os: RuntimeOS;
  onCleaned: () => void;
  onNotify: (toast: ToastInput) => void;
};

const GROUPS_PAGE_SIZE = 50;

type DuplicateScanMeta = Omit<DuplicateScanResult, 'groups'>;

const CATEGORY_TABS: ReadonlyArray<'all' | DuplicateCategory> = [
  'all',
  'video',
  'image',
  'archive',
  'installer',
  'document',
];

export function DuplicateFinderView({ active, os, onCleaned, onNotify }: Props) {
  const isWindows = os === 'windows';
  const [roots, setRoots] = useState<string[]>([]);
  const [manualRoot, setManualRoot] = useState('');
  const [drives, setDrives] = useState<string[]>([]);
  const [minSizeBytes, setMinSizeBytes] = useState<number>(DEFAULT_MIN_SIZE_BYTES);
  const [skipDevDirs, setSkipDevDirs] = useState<boolean>(true);
  const [skipSoftwareDirs, setSkipSoftwareDirs] = useState<boolean>(true);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<DuplicateScanProgress | null>(null);
  const [scanMeta, setScanMeta] = useState<DuplicateScanMeta | null>(null);
  const [groups, setGroups] = useState<DuplicateGroup[]>([]);
  const [visibleGroupLimit, setVisibleGroupLimit] = useState(GROUPS_PAGE_SIZE);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set());
  const [categoryFilter, setCategoryFilter] = useState<'all' | DuplicateCategory>('all');
  const [error, setError] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const drivesLoadedRef = useRef(false);

  useEffect(() => {
    if (!active || !isWindows || drivesLoadedRef.current) return;
    drivesLoadedRef.current = true;
    listFixedDrives()
      .then((info) => {
        setDrives(info.drives ?? []);
      })
      .catch(() => {
        /* ignore outside Tauri */
      });
  }, [active, isWindows]);

  useEffect(() => {
    if (!scanning) return;
    let alive = true;
    let unlisten: UnlistenFn | null = null;
    onDuplicateScanProgress((p) => {
      if (alive) setProgress(p);
    })
      .then((fn) => {
        if (alive) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* ignore listener errors outside Tauri */
      });
    return () => {
      alive = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, [scanning]);

  const addRoot = useCallback((raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    setRoots((prev) => {
      const normalized = stripExtendedPrefix(trimmed).toLowerCase();
      if (prev.some((item) => stripExtendedPrefix(item).toLowerCase() === normalized)) {
        return prev;
      }
      return [...prev, trimmed];
    });
  }, []);

  const removeRoot = useCallback((target: string) => {
    setRoots((prev) => prev.filter((r) => r !== target));
  }, []);

  const handlePickDirectory = useCallback(async () => {
    try {
      const picked = await pickDirectory({ title: '选择要扫描重复文件的目录' });
      if (picked) addRoot(picked);
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  }, [addRoot, onNotify]);

  const handleAddManualRoot = useCallback(() => {
    if (!manualRoot.trim()) return;
    addRoot(manualRoot);
    setManualRoot('');
  }, [addRoot, manualRoot]);

  const handleStartScan = useCallback(async () => {
    if (roots.length === 0) {
      setError('请先添加至少一个扫描目录或盘符');
      return;
    }
    setError(null);
    setScanning(true);
    setProgress({
      phase: 'traversing',
      scannedFiles: 0,
      candidateFiles: 0,
      matchedGroups: 0,
      skippedCount: 0,
      currentPath: '',
    });
    try {
      const res = await scanDuplicateFiles({
        roots,
        minSizeBytes,
        skipDevDirs,
        skipSoftwareDirs,
      });
      const { groups: nextGroups, ...meta } = res;
      setScanMeta(meta);
      if (res.cancelled) {
        onNotify({ type: 'info', message: '已取消重复文件扫描' });
        return;
      }
      setGroups(nextGroups);
      setVisibleGroupLimit(GROUPS_PAGE_SIZE);
      setSelectedPaths(new Set());
      setCategoryFilter('all');
      if (res.totalGroups === 0) {
        onNotify({ type: 'success', message: '未发现符合条件的重复文件' });
      } else {
        onNotify({
          type: 'success',
          message: `发现 ${res.totalGroups} 组重复文件，可释放 ${formatBytes(res.totalReclaimableBytes)}`,
        });
      }
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setScanning(false);
    }
  }, [roots, minSizeBytes, skipDevDirs, skipSoftwareDirs, onNotify]);

  const handleStopScan = useCallback(async () => {
    try {
      await cancelDuplicateScan();
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  }, [onNotify]);

  const handleStrategy = useCallback(
    (strategy: SelectionStrategy) => {
      const next = applySelectionStrategy(groups, strategy);
      setSelectedPaths(next);
      if (strategy !== 'clear') {
        const skipped = countSmartSkippedGroups(groups);
        if (skipped > 0) {
          onNotify({
            type: 'info',
            message:
              next.size > 0
                ? `已智能勾选 ${next.size} 个安全冗余文件，自动跳过 ${skipped} 组程序组件或需确认文件`
                : `未发现可自动勾选的安全个人冗余，已跳过 ${skipped} 组程序组件或需确认文件（可按需手动勾选）`,
          });
        }
      }
    },
    [groups, onNotify],
  );

  const handleToggleFile = useCallback(
    (group: DuplicateGroup, filePath: string) => {
      setSelectedPaths((prev) => toggleFileSelection(group, filePath, prev, skipSoftwareDirs));
    },
    [skipSoftwareDirs],
  );

  const handleOpenParent = useCallback(
    async (parentDir: string) => {
      try {
        await openInFileManager(parentDir);
      } catch (e) {
        onNotify({ type: 'error', message: toErrorMessage(e) });
      }
    },
    [onNotify],
  );

  const summary = useMemo(
    () => summarizeDuplicates(groups, selectedPaths, skipSoftwareDirs),
    [groups, selectedPaths, skipSoftwareDirs],
  );

  const categoryCounts = useMemo(() => countGroupsByCategory(groups), [groups]);

  const filteredGroups = useMemo(
    () => filterDuplicateGroups(groups, categoryFilter),
    [groups, categoryFilter],
  );

  const visibleGroups = useMemo(
    () => filteredGroups.slice(0, visibleGroupLimit),
    [filteredGroups, visibleGroupLimit],
  );

  const pendingPayload = useMemo(
    () => buildTrashPayload(groups, selectedPaths),
    [groups, selectedPaths],
  );

  const selectionRisk = useMemo(
    () => summarizeSelectionRisk(groups, selectedPaths),
    [groups, selectedPaths],
  );
  const riskySelectedCount = selectionRisk.protectedFileCount + selectionRisk.cautionFileCount;

  const handleConfirmTrash = useCallback(async () => {
    if (pendingPayload.length === 0) {
      setConfirmOpen(false);
      return;
    }
    setCleaning(true);
    setError(null);
    try {
      const result = await trashDuplicateFiles(pendingPayload);
      setConfirmOpen(false);
      if (result.trashedPaths.length > 0) {
        setGroups((prev) => pruneTrashedFromGroups(prev, result.trashedPaths, skipSoftwareDirs));
        setSelectedPaths((prev) => {
          const next = new Set(prev);
          for (const p of result.trashedPaths) {
            next.delete(p);
          }
          return next;
        });
        onCleaned();
      }
      if (result.failedItems.length === 0) {
        onNotify({
          type: 'success',
          message: `已将 ${result.succeededCount} 个重复文件移入回收站，释放 ${formatBytes(result.freedBytes)}`,
        });
      } else {
        const failureSummary = summarizeTrashFailures(result.failedItems);
        setError(failureSummary);
        onNotify({
          type: 'warning',
          message:
            result.succeededCount > 0
              ? `已移入回收站 ${result.succeededCount} 项；${failureSummary}`
              : failureSummary,
        });
      }
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setCleaning(false);
    }
  }, [pendingPayload, skipSoftwareDirs, onCleaned, onNotify]);

  useEffect(() => {
    if (!confirmOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !cleaning) setConfirmOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmOpen, cleaning]);

  return (
    <div className="rs-page flex h-full flex-col gap-4 overflow-y-auto">
      <header className="flex flex-wrap items-start justify-between gap-3 pt-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">重复文件查找与安全清理</h1>
          <p className="mt-1 text-sm text-muted">
            3 级漏斗精准哈希引擎（体积分桶 → 首中尾三点采样 → 全量 SHA-256），自动跳过硬链接与联接，仅移入回收站。
          </p>
        </div>
      </header>

      <section className="rs-card flex flex-col gap-3 p-4" aria-label="重复文件扫描配置">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="rs-btn"
            disabled={scanning}
            onClick={() => void handlePickDirectory()}
          >
            <FolderPlus size={15} />
            添加目录
          </button>

          <div className="flex min-w-[220px] flex-1 items-center gap-1.5">
            <input
              type="text"
              className="rs-input flex-1 text-xs"
              placeholder={isWindows ? '输入目录或盘符路径，例如 D:\\Downloads' : '输入目录路径，例如 ~/Downloads'}
              value={manualRoot}
              disabled={scanning}
              onChange={(e) => setManualRoot(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleAddManualRoot();
                }
              }}
            />
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              disabled={scanning || !manualRoot.trim()}
              onClick={handleAddManualRoot}
            >
              <Plus size={14} />
              添加
            </button>
          </div>
        </div>

        {isWindows && drives.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-muted">快捷添加盘符：</span>
            {drives.map((drive) => {
              const driveRoot = drive.endsWith('\\') ? drive : `${drive}\\`;
              return (
                <button
                  key={drive}
                  type="button"
                  className="rs-btn rs-btn-sm rs-btn-ghost"
                  disabled={scanning}
                  onClick={() => addRoot(driveRoot)}
                >
                  <HardDrive size={12} />
                  {drive}
                </button>
              );
            })}
          </div>
        )}

        {roots.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {roots.map((root) => (
              <span
                key={root}
                className="rs-pill inline-flex items-center gap-1.5 bg-hover text-xs text-fg"
              >
                <span className="max-w-[320px] truncate font-mono" title={stripExtendedPrefix(root)}>
                  {stripExtendedPrefix(root)}
                </span>
                <button
                  type="button"
                  className="text-muted hover:text-fg"
                  aria-label={`移除目录 ${root}`}
                  disabled={scanning}
                  onClick={() => removeRoot(root)}
                >
                  <X size={12} />
                </button>
              </span>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="flex items-center gap-2">
              <span className="text-muted">最小文件体积</span>
              <select
                className="rs-input py-1 text-xs"
                value={minSizeBytes}
                disabled={scanning}
                onChange={(e) => setMinSizeBytes(Number(e.target.value))}
              >
                {MIN_SIZE_PRESETS.map((preset) => (
                  <option key={preset.bytes} value={preset.bytes}>
                    {preset.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex cursor-pointer items-center gap-2 select-none">
              <input
                type="checkbox"
                className="rs-check"
                checked={skipDevDirs}
                disabled={scanning}
                onChange={(e) => setSkipDevDirs(e.target.checked)}
              />
              <span>跳过开发依赖目录（.git / node_modules / target）</span>
            </label>

            <label
              className="flex cursor-pointer items-center gap-2 select-none"
              title="自动跳过 Program Files、Steam/游戏库、RepoSlim 已搬家软件目录及 .dll/.asar 等运行库"
            >
              <input
                type="checkbox"
                className="rs-check"
                checked={skipSoftwareDirs}
                disabled={scanning}
                onChange={(e) => {
                  const enabled = e.target.checked;
                  setSkipSoftwareDirs(enabled);
                  if (enabled) {
                    setSelectedPaths((prev) => {
                      const next = new Set(prev);
                      for (const g of groups) {
                        for (const f of g.files) {
                          if (getFileSafetyTier(f) === 'protected') {
                            next.delete(f.path);
                          }
                        }
                      }
                      return next;
                    });
                  }
                }}
              />
              <span>跳过已安装软件与运行库</span>
            </label>
          </div>

          <div className="flex items-center gap-2">
            {scanning ? (
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                onClick={() => void handleStopScan()}
              >
                <Square size={14} />
                停止扫描
              </button>
            ) : (
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={roots.length === 0}
                onClick={() => void handleStartScan()}
              >
                <Search size={15} />
                开始扫描
              </button>
            )}
          </div>
        </div>

        {scanning && progress && (
          <div className="flex flex-col gap-1.5 rounded-card border border-line bg-hover/40 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-medium text-fg">
                <LoaderCircle size={13} className="animate-spin text-accent" />
                {formatPhaseLabel(progress.phase)}
              </span>
              <span className="tabular-nums text-muted">
                已扫描 {progress.scannedFiles.toLocaleString()} 文件
                {progress.candidateFiles > 0 ? ` · 候选 ${progress.candidateFiles.toLocaleString()}` : ''}
                {progress.skippedCount > 0 ? ` · 跳过 ${progress.skippedCount.toLocaleString()}` : ''}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-line">
              <div
                className="h-full rounded-full bg-accent transition-all duration-300"
                style={{
                  width:
                    progress.phase === 'traversing'
                      ? '33%'
                      : progress.phase === 'partialHashing'
                        ? '66%'
                        : '92%',
                }}
              />
            </div>
            {progress.currentPath && (
              <div className="truncate font-mono text-[11px] text-muted" title={progress.currentPath}>
                {progress.currentPath}
              </div>
            )}
          </div>
        )}
      </section>

      {error && (
        <Notice tone="danger" title="操作提示" onDismiss={() => setError(null)}>
          {error}
        </Notice>
      )}

      <section className="grid grid-cols-2 gap-3 sm:grid-cols-4" aria-label="重复文件汇总">
        <div className="rs-card p-3.5">
          <div className="text-xs text-muted">重复组数</div>
          <div className="mt-1.5 text-xl font-semibold tabular-nums">{summary.groupCount}</div>
          {scanMeta && (scanMeta.hardlinkDedupedCount > 0 || (scanMeta.hiddenProtectedGroups ?? 0) > 0) && (
            <div className="mt-0.5 text-[11px] text-muted">
              {[
                scanMeta.hardlinkDedupedCount > 0
                  ? `已排除硬链接 ${scanMeta.hardlinkDedupedCount} 个`
                  : null,
                (scanMeta.hiddenProtectedGroups ?? 0) > 0
                  ? `已隐藏软件组 ${scanMeta.hiddenProtectedGroups} 组`
                  : null,
              ]
                .filter(Boolean)
                .join(' · ')}
            </div>
          )}
        </div>
        <div className="rs-card p-3.5">
          <div className="text-xs text-muted">冗余文件数</div>
          <div className="mt-1.5 text-xl font-semibold tabular-nums">
            {summary.redundantFileCount}
          </div>
          {scanMeta && (
            <div className="mt-0.5 text-[11px] text-muted">
              耗时 {formatDuration(scanMeta.elapsedMs)}
            </div>
          )}
        </div>
        <div className="rs-card p-3.5">
          <div className="text-xs text-muted">预计可释放空间</div>
          <div className="mt-1.5 text-xl font-semibold tabular-nums text-coral">
            {formatBytes(summary.reclaimableBytes)}
          </div>
        </div>
        <div className="rs-card p-3.5">
          <div className="text-xs text-muted">已勾选待清理空间</div>
          <div className="mt-1.5 text-xl font-semibold tabular-nums text-accent">
            {formatBytes(summary.selectedBytes)}
          </div>
          <div className="mt-0.5 text-[11px] text-muted">
            已勾选 {summary.selectedFileCount} 个文件
          </div>
        </div>
      </section>

      {groups.length > 0 && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => handleStrategy('keep_oldest')}
              >
                <CheckSquare size={13} />
                每组保留最早文件
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => handleStrategy('keep_newest')}
              >
                <CheckSquare size={13} />
                每组保留最新文件
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => handleStrategy('keep_shortest_path')}
              >
                <CheckSquare size={13} />
                每组保留路径最短
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-sm rs-btn-ghost"
                disabled={selectedPaths.size === 0}
                onClick={() => handleStrategy('clear')}
              >
                <SquareX size={13} />
                清空勾选
              </button>
            </div>

            <button
              type="button"
              className="rs-btn rs-btn-danger"
              disabled={pendingPayload.length === 0 || cleaning}
              onClick={() => setConfirmOpen(true)}
            >
              <Trash2 size={14} />
              移入回收站（{summary.selectedFileCount}）
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="rs-seg" role="tablist" aria-label="重复文件分类筛选">
              {CATEGORY_TABS.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  role="tab"
                  aria-selected={categoryFilter === cat}
                  className={categoryFilter === cat ? 'bg-card text-fg shadow-xs' : 'hover:text-fg'}
                  onClick={() => {
                    setCategoryFilter(cat);
                    setVisibleGroupLimit(GROUPS_PAGE_SIZE);
                  }}
                >
                  {DUPLICATE_CATEGORY_LABELS[cat]} ({categoryCounts[cat]})
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-3 pb-4">
            {filteredGroups.length === 0 ? (
              <div className="rs-card p-6 text-center text-sm text-muted">
                当前分类下没有重复文件组
              </div>
            ) : (
              <>
                {visibleGroups.map((group) => {
                  const groupTier = getGroupSafetyTier(group);
                  const allSelected = isAllSelectedInGroup(group, selectedPaths);
                  const groupReason = group.files.find((f) => f.safetyReason)?.safetyReason;
                  return (
                    <article key={group.id} className="rs-card overflow-hidden">
                      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-hover/30 px-4 py-2.5 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Files size={14} className="text-accent" />
                          <span className="font-medium text-fg">
                            {group.files[0]?.name ?? group.id}
                          </span>
                          <span className="rs-pill bg-hover text-muted">
                            单份 {formatBytes(group.sizeBytes)}
                          </span>
                          <span className="rs-pill bg-hover text-muted">{group.files.length} 份</span>
                          {groupTier === 'protected' && (
                            <span
                              className="rs-pill inline-flex items-center gap-1 bg-hover text-muted"
                              title={groupReason ?? '程序组件或软件目录内文件，智能勾选已自动跳过'}
                            >
                              <Shield size={10} />
                              程序组件
                            </span>
                          )}
                          {groupTier === 'caution' && (
                            <span
                              className="rs-pill bg-hover text-muted"
                              title={groupReason ?? '智能勾选默认跳过，可按需手动勾选'}
                            >
                              需确认
                            </span>
                          )}
                          {allSelected && (
                            <span className="rs-pill bg-warn/12 text-warn">将清空整组</span>
                          )}
                        </div>
                        <div className="flex items-center gap-3 tabular-nums">
                          <span className="font-medium text-coral">
                            可释放 {formatBytes(group.reclaimableBytes)}
                          </span>
                          <span className="font-mono text-[11px] text-muted" title={group.fullHash}>
                            SHA-256: {group.fullHash.slice(0, 10)}…
                          </span>
                        </div>
                      </header>

                      <ul className="divide-y divide-line">
                        {group.files.map((file) => {
                          const checked = selectedPaths.has(file.path);
                          const fileTier = getFileSafetyTier(file);
                          const locked = isFileSelectionLocked(file, skipSoftwareDirs);
                          return (
                            <li
                              key={file.path}
                              className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs hover:bg-hover/30"
                            >
                              <label
                                className={`flex min-w-0 flex-1 items-center gap-2.5 ${
                                  locked ? 'cursor-not-allowed opacity-75' : 'cursor-pointer'
                                }`}
                                title={
                                  locked
                                    ? file.safetyReason ??
                                      '软件组件已锁定，关闭「跳过已安装软件与运行库」后可手动操作'
                                    : undefined
                                }
                              >
                                <input
                                  type="checkbox"
                                  className="rs-check shrink-0"
                                  checked={checked}
                                  disabled={locked}
                                  onChange={() => handleToggleFile(group, file.path)}
                                />
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-2">
                                    <span className="truncate font-medium text-fg">{file.name}</span>
                                    {locked ? (
                                      <span
                                        className="rs-pill inline-flex shrink-0 items-center gap-1 bg-hover text-[11px] text-muted"
                                        title={
                                          file.safetyReason ??
                                          '软件组件已锁定，默认禁止手动误勾'
                                        }
                                      >
                                        <Lock size={10} />
                                        软件组件已锁定
                                      </span>
                                    ) : (
                                      groupTier !== fileTier &&
                                      fileTier !== 'safe' && (
                                        <span
                                          className="rs-pill shrink-0 bg-hover text-[11px] text-muted"
                                          title={file.safetyReason ?? undefined}
                                        >
                                          {fileTier === 'protected' ? '程序组件' : '需确认'}
                                        </span>
                                      )
                                    )}
                                  </div>
                                  <div
                                    className="truncate font-mono text-[11px] text-muted"
                                    title={stripExtendedPrefix(file.path)}
                                  >
                                    {stripExtendedPrefix(file.path)}
                                  </div>
                                </div>
                              </label>

                              <div className="flex shrink-0 items-center gap-3 text-muted">
                                <span className="tabular-nums">{formatTimestamp(file.modifiedMs)}</span>
                                <button
                                  type="button"
                                  className="rs-btn rs-btn-ghost rs-btn-sm"
                                  onClick={() => void handleOpenParent(file.parentDir)}
                                >
                                  <FolderOpen size={13} />
                                  打开目录
                                </button>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    </article>
                  );
                })}
                {visibleGroups.length < filteredGroups.length && (
                  <div className="flex items-center justify-center pt-1">
                    <button
                      type="button"
                      className="rs-btn rs-btn-sm"
                      onClick={() => setVisibleGroupLimit((prev) => prev + GROUPS_PAGE_SIZE)}
                    >
                      加载更多（已显示 {visibleGroups.length} / {filteredGroups.length} 组）
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </>
      )}

      {!scanning && groups.length === 0 && (
        <div className="rs-card flex flex-col items-center justify-center gap-2 p-10 text-center text-sm text-muted">
          <Files size={24} className="opacity-60" />
          <span>
            {scanMeta
              ? (scanMeta.hiddenProtectedGroups ?? 0) > 0
                ? `未发现需要清理的个人重复文件（已自动隐藏 ${scanMeta.hiddenProtectedGroups} 组受保护的软件组件）`
                : '未发现符合当前筛选条件的重复文件'
              : '添加 1 个或多个目录/盘符后点击「开始扫描」查找重复文件'}
          </span>
        </div>
      )}

      {confirmOpen && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!cleaning) setConfirmOpen(false);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="dup-trash-confirm-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 id="dup-trash-confirm-title" className="text-base font-semibold">
                  确认移入回收站
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  所有文件均仅移入系统回收站，可随时还原。
                  {selectionRisk.deleteAllGroupCount > 0
                    ? `其中 ${selectionRisk.deleteAllGroupCount} 组已手动全选，移入后原位置不再保留副本。`
                    : '未全选的分组将由后端再次校验至少保留 1 份完整副本。'}
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                disabled={cleaning}
                aria-label="关闭"
                onClick={() => setConfirmOpen(false)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-2 px-5 py-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-muted">涉及重复分组</span>
                <span className="font-medium tabular-nums">{pendingPayload.length} 组</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted">待移入回收站文件</span>
                <span className="font-medium tabular-nums">{summary.selectedFileCount} 个</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted">预计释放空间</span>
                <span className="font-semibold tabular-nums text-coral">
                  {formatBytes(summary.selectedBytes)}
                </span>
              </div>
              {selectionRisk.deleteAllGroupCount > 0 && (
                <div className="flex items-center justify-between border-t border-line pt-2 text-warn">
                  <span>整组清空（不留副本）</span>
                  <span className="font-medium tabular-nums">
                    {selectionRisk.deleteAllGroupCount} 组
                  </span>
                </div>
              )}
              {riskySelectedCount > 0 && (
                <div className="flex items-center justify-between text-warn">
                  <span>含程序组件 / 需确认文件</span>
                  <span className="font-medium tabular-nums">{riskySelectedCount} 个</span>
                </div>
              )}
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={cleaning}
                onClick={() => setConfirmOpen(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={cleaning}
                onClick={() => void handleConfirmTrash()}
              >
                {cleaning ? <LoaderCircle size={14} className="animate-spin" /> : <Trash2 size={14} />}
                {cleaning ? '正在移入回收站…' : '确认移入回收站'}
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
