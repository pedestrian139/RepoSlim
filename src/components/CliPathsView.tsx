import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  FolderOpen,
  FolderPen,
  LoaderCircle,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  TerminalSquare,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import { formatBytes, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  analyzeCliTargetRootHints,
  applyCliPathChanges,
  canTrashCliOldCache,
  getCliCarrierBadge,
  getCliSourceLabel,
  getCliTimingHint,
  getCliToolStatusMeta,
  getDefaultCheckedCliToolIds,
  loadLastCliTargetRoot,
  markCliToolRolledBack,
  measureCliPathSizes,
  partitionCliTools,
  pickDirectory,
  previewCliPathChanges,
  rollbackCliPath,
  saveLastCliTargetRoot,
  scanCliPaths,
  summarizeCliPreview,
  trashCliOldCache,
  openInFileManager,
  type CliPathPreviewResult,
  type CliSizeMeasureRequest,
  type CliToolChangeInput,
  type CliToolStatusItem,
} from '../lib/tauri';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

type Props = {
  active: boolean;
  refreshKey: number;
  onOnSystemDriveCountChange?: (count: number) => void;
  onOpenDevCacheCleaner?: () => void;
  onSwitchToAllSoftware?: () => void;
  onNotify: (input: ToastInput) => void;
};

type SizeEntry = {
  sizeBytes: number;
  fileCount: number;
  exists: boolean;
};

function makeSizeKey(toolId: string, role: 'current' | 'oldDefault'): string {
  return `${toolId}:${role}`;
}

export function CliPathsView({
  active,
  refreshKey,
  onOnSystemDriveCountChange,
  onOpenDevCacheCleaner,
  onSwitchToAllSoftware,
  onNotify,
}: Props) {
  const [tools, setTools] = useState<CliToolStatusItem[]>([]);
  const [systemDrive, setSystemDrive] = useState('C');
  const [targetRoot, setTargetRoot] = useState<string>(() => loadLastCliTargetRoot() ?? 'D:\\DevCache');
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [includeWinGetInstallRoot, setIncludeWinGetInstallRoot] = useState(false);
  const [undetectedExpanded, setUndetectedExpanded] = useState(false);

  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [sizes, setSizes] = useState<Record<string, SizeEntry>>({});
  const [measuringSizes, setMeasuringSizes] = useState(false);

  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewResult, setPreviewResult] = useState<CliPathPreviewResult | null>(null);
  const [previewRequestItems, setPreviewRequestItems] = useState<CliToolChangeInput[]>([]);
  const [previewTargetRoot, setPreviewTargetRoot] = useState('');
  const [applying, setApplying] = useState(false);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);

  const [singleEditTool, setSingleEditTool] = useState<CliToolStatusItem | null>(null);
  const [singleEditPath, setSingleEditPath] = useState('');
  const [trashTargetTool, setTrashTargetTool] = useState<CliToolStatusItem | null>(null);
  const [trashingOldCache, setTrashingOldCache] = useState(false);

  const [lastTimingBanner, setLastTimingBanner] = useState<string | null>(null);

  const initializedRef = useRef(false);
  const lastRefreshKeyRef = useRef(refreshKey);
  const scanSeqRef = useRef(0);
  const userTouchedRootRef = useRef(Boolean(loadLastCliTargetRoot()));

  const measureSizesForTools = useCallback(async (items: CliToolStatusItem[], seq: number) => {
    const reqs: CliSizeMeasureRequest[] = [];
    for (const item of items) {
      if (item.detected && item.primaryEffectivePath) {
        reqs.push({
          toolId: item.id,
          path: item.primaryEffectivePath,
          role: 'current',
        });
      }
      if (item.oldDefaultExists && item.oldDefaultPath) {
        reqs.push({
          toolId: item.id,
          path: item.oldDefaultPath,
          role: 'oldDefault',
        });
      }
    }
    if (reqs.length === 0) {
      setMeasuringSizes(false);
      return;
    }
    setMeasuringSizes(true);
    try {
      const results = await measureCliPathSizes(reqs);
      if (seq !== scanSeqRef.current) return;
      const next: Record<string, SizeEntry> = {};
      for (const r of results) {
        const role = r.role === 'oldDefault' ? 'oldDefault' : 'current';
        next[makeSizeKey(r.toolId, role)] = {
          sizeBytes: r.sizeBytes,
          fileCount: r.fileCount,
          exists: r.exists,
        };
      }
      setSizes(next);
    } catch {
      /* non-fatal background sizing failure */
    } finally {
      if (seq === scanSeqRef.current) {
        setMeasuringSizes(false);
      }
    }
  }, []);

  const loadScan = useCallback(
    async (preserveChecked = false) => {
      const seq = ++scanSeqRef.current;
      setLoading(true);
      setScanError(null);
      try {
        const result = await scanCliPaths();
        if (seq !== scanSeqRef.current) return;
        setSystemDrive(result.systemDrive || 'C');
        setTools(result.tools);
        setLoaded(true);

        if (!userTouchedRootRef.current && result.suggestedTargetRoot) {
          setTargetRoot(result.suggestedTargetRoot);
        }

        const onSysCount = result.tools.filter(
          (t) => t.detected && t.status === 'onSystemDrive',
        ).length;
        onOnSystemDriveCountChange?.(onSysCount);

        setCheckedIds((prev) => {
          if (!preserveChecked) {
            return getDefaultCheckedCliToolIds(result.tools);
          }
          const validIds = new Set(result.tools.map((t) => t.id));
          return prev.filter((id) => validIds.has(id));
        });

        void measureSizesForTools(result.tools, seq);
      } catch (e) {
        if (seq !== scanSeqRef.current) return;
        setScanError(toErrorMessage(e));
      } finally {
        if (seq === scanSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [measureSizesForTools, onOnSystemDriveCountChange],
  );

  useEffect(() => {
    if (!active) return;
    if (!initializedRef.current) {
      initializedRef.current = true;
      void loadScan(false);
    }
  }, [active, loadScan]);

  useEffect(() => {
    if (refreshKey === lastRefreshKeyRef.current) return;
    lastRefreshKeyRef.current = refreshKey;
    if (initializedRef.current) {
      void loadScan(true);
    }
  }, [refreshKey, loadScan]);

  useEffect(() => {
    if (!previewResult && !singleEditTool && !trashTargetTool) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !applying && !previewLoading && !trashingOldCache) {
        if (trashTargetTool) setTrashTargetTool(null);
        else if (previewResult) setPreviewResult(null);
        else if (singleEditTool) setSingleEditTool(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [previewResult, singleEditTool, trashTargetTool, applying, previewLoading, trashingOldCache]);

  const rootHints = useMemo(
    () => analyzeCliTargetRootHints(targetRoot, systemDrive),
    [targetRoot, systemDrive],
  );

  const partitions = useMemo(() => partitionCliTools(tools), [tools]);

  const previewSummary = useMemo(
    () => (previewResult ? summarizeCliPreview(previewResult) : null),
    [previewResult],
  );

  function toggleChecked(id: string, checked: boolean) {
    setCheckedIds((prev) => {
      if (checked) return prev.includes(id) ? prev : [...prev, id];
      return prev.filter((x) => x !== id);
    });
  }

  function handleTargetRootChange(next: string) {
    userTouchedRootRef.current = true;
    setTargetRoot(next);
    if (next.trim()) {
      saveLastCliTargetRoot(next.trim());
    }
  }

  async function handlePickRoot() {
    try {
      const picked = await pickDirectory({
        title: '选择 CLI 缓存与下载统一目标根目录',
        defaultPath: targetRoot || undefined,
      });
      if (!picked) return;
      handleTargetRootChange(stripExtendedPrefix(picked));
    } catch (e) {
      onNotify({ type: 'error', message: `打开目录选择器失败：${toErrorMessage(e)}` });
    }
  }

  async function handlePickSinglePath() {
    try {
      const picked = await pickDirectory({
        title: singleEditTool ? `选择「${singleEditTool.name}」的新路径` : '选择目标路径',
        defaultPath: singleEditPath || targetRoot || undefined,
      });
      if (!picked) return;
      setSingleEditPath(stripExtendedPrefix(picked));
    } catch (e) {
      onNotify({ type: 'error', message: `打开目录选择器失败：${toErrorMessage(e)}` });
    }
  }

  async function requestPreview(root: string, items: CliToolChangeInput[]) {
    if (items.length === 0) {
      onNotify({ type: 'info', message: '请先勾选至少一项工具' });
      return;
    }
    setPreviewLoading(true);
    try {
      const res = await previewCliPathChanges({ targetRoot: root, items });
      setPreviewTargetRoot(root);
      setPreviewRequestItems(items);
      setPreviewResult(res);
    } catch (e) {
      onNotify({ type: 'error', message: `预检失败：${toErrorMessage(e)}` });
    } finally {
      setPreviewLoading(false);
    }
  }

  function handleBatchPreview() {
    const items: CliToolChangeInput[] = checkedIds.map((toolId) => ({
      toolId,
      includeInstallRoot: toolId === 'winget' ? includeWinGetInstallRoot : false,
    }));
    void requestPreview(targetRoot, items);
  }

  function openSingleEditModal(item: CliToolStatusItem) {
    const firstKey = item.keys[0];
    const cleanRoot = targetRoot.trim().replace(/[\\/]+$/, '');
    const suggested =
      item.keys.length === 1 && firstKey
        ? `${cleanRoot}\\${firstKey.targetSubdir}`
        : cleanRoot;
    setSingleEditTool(item);
    setSingleEditPath(suggested);
  }

  function handleSinglePreview() {
    if (!singleEditTool) return;
    const item = singleEditTool;
    const custom = singleEditPath.trim();
    setSingleEditTool(null);
    void requestPreview(targetRoot, [
      {
        toolId: item.id,
        customTargetPath: custom || null,
        includeInstallRoot: item.id === 'winget' ? includeWinGetInstallRoot : false,
      },
    ]);
  }

  async function handleConfirmApply() {
    if (!previewResult || !previewSummary?.canApply || applying) return;
    setApplying(true);
    try {
      if (previewTargetRoot.trim()) {
        saveLastCliTargetRoot(previewTargetRoot.trim());
      }
      const report = await applyCliPathChanges({
        targetRoot: previewTargetRoot,
        items: previewRequestItems,
      });
      setPreviewResult(null);

      const usedEnv = report.items.some(
        (i) => i.success && i.effectiveTiming !== 'immediateConfigFile',
      );
      const usedOllama = report.items.some(
        (i) => i.success && i.effectiveTiming === 'restartAppService',
      );
      if (report.succeededCount > 0) {
        const timingHint = usedOllama
          ? '配置文件已立即生效；环境变量需重启终端 / VS Code 与 Ollama 后台托盘服务。'
          : usedEnv
            ? '配置文件已立即生效；环境变量需重启已打开的终端 / VS Code。'
            : '配置文件已立即生效。';
        setLastTimingBanner(
          `已成功改道 ${report.succeededCount} 项工具。${timingHint} 旧缓存文件未自动删除，可按需打开旧目录或去「空间清理 → 开发缓存」处理。`,
        );
        onNotify({
          type: report.failedCount > 0 ? 'warning' : 'success',
          message:
            report.failedCount > 0
              ? `完成 ${report.succeededCount} 项，失败 ${report.failedCount} 项`
              : `已成功改道 ${report.succeededCount} 项命令路径`,
        });
      } else {
        onNotify({ type: 'error', message: `改道失败（共 ${report.failedCount} 项）` });
      }
      await loadScan(true);
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    } finally {
      setApplying(false);
    }
  }

  async function handleRollback(item: CliToolStatusItem) {
    if (rollingBackId) return;
    setRollingBackId(item.id);
    try {
      const res = await rollbackCliPath(item.id);
      setTools((prev) => markCliToolRolledBack(prev, res));
      onNotify({ type: 'success', message: res.message });
      await loadScan(true);
    } catch (e) {
      onNotify({ type: 'error', message: `还原失败：${toErrorMessage(e)}` });
    } finally {
      setRollingBackId(null);
    }
  }

  async function handleOpenFolder(path: string) {
    try {
      await openInFileManager(path);
    } catch (e) {
      onNotify({ type: 'error', message: `无法打开目录：${toErrorMessage(e)}` });
    }
  }

  async function handleConfirmTrashOldCache() {
    if (!trashTargetTool || trashingOldCache) return;
    const target = trashTargetTool;
    setTrashingOldCache(true);
    try {
      const res = await trashCliOldCache(target.id);
      setTrashTargetTool(null);
      setSizes((prev) => {
        const next = { ...prev };
        delete next[makeSizeKey(target.id, 'oldDefault')];
        return next;
      });
      setTools((prev) =>
        prev.map((t) =>
          t.id === target.id
            ? { ...t, oldDefaultExists: false, canTrashOldDefault: false }
            : t,
        ),
      );
      onNotify({
        type: 'success',
        message: `已移入回收站：${res.toolName}（释放 ${formatBytes(res.freedBytes)}）`,
      });
      await loadScan(true);
    } catch (e) {
      onNotify({ type: 'error', message: `清理旧缓存失败：${toErrorMessage(e)}` });
    } finally {
      setTrashingOldCache(false);
    }
  }

  function renderToolCard(item: CliToolStatusItem) {
    const statusMeta = getCliToolStatusMeta(item.status);
    const isChecked = checkedIds.includes(item.id);
    const currSize = sizes[makeSizeKey(item.id, 'current')];
    const oldSize = sizes[makeSizeKey(item.id, 'oldDefault')];
    const displayPath = item.primaryEffectivePath
      ? stripExtendedPrefix(item.primaryEffectivePath)
      : '尚未设置';
    const carrierBadge = getCliCarrierBadge(item);

    return (
      <div
        key={item.id}
        className={`rs-card flex flex-col gap-2.5 px-4 py-3 ${
          !item.detected ? 'opacity-85' : ''
        }`}
      >
        <div className="flex flex-wrap items-start gap-3">
          <div className="pt-0.5">
            <Checkbox
              checked={isChecked}
              label={`选择 ${item.name}`}
              onChange={(next) => toggleChecked(item.id, next)}
            />
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-fg">{item.name}</span>
              <span className={`rs-pill ${statusMeta.className}`}>{statusMeta.label}</span>
              <span className="rs-pill bg-hover text-muted">{carrierBadge}</span>
              <span className="rs-pill bg-hover text-muted">
                {getCliSourceLabel(item.primarySource)}
              </span>
              {item.updatesPathEnv && (
                <span className="rs-pill bg-warn/15 text-warn">同步 PATH</span>
              )}
            </div>

            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
              <span
                className="max-w-full truncate font-mono text-fg/90"
                title={displayPath}
              >
                {displayPath}
              </span>
              {item.detected && (
                <span className="shrink-0 text-muted tabular-nums">
                  {currSize
                    ? currSize.exists
                      ? formatBytes(currSize.sizeBytes)
                      : '目录尚未生成'
                    : measuringSizes
                      ? '测算中…'
                      : '—'}
                </span>
              )}
            </div>

            {item.keys.length > 1 && (
              <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-[11px] text-muted">
                {item.keys
                  .filter((k) => !k.optionalFlag || (item.id === 'winget' && includeWinGetInstallRoot))
                  .map((k) => (
                    <span key={k.keyId} className="truncate font-mono">
                      {k.displayKey}={k.effectiveValue ? stripExtendedPrefix(k.effectiveValue) : '默认'}
                    </span>
                  ))}
              </div>
            )}

            {item.id === 'winget' && (
              <label className="mt-2 inline-flex cursor-pointer items-center gap-2 text-xs text-muted">
                <Checkbox
                  checked={includeWinGetInstallRoot}
                  label="同时修改 WinGet 默认安装根目录"
                  onChange={setIncludeWinGetInstallRoot}
                />
                <span>
                  同时设置 <code className="font-mono">defaultInstallRoot</code>（仅对支持自定义路径的安装器生效）
                </span>
              </label>
            )}

            {item.riskNote && (
              <div className="mt-1.5 flex items-start gap-1.5 text-xs text-warn">
                <ShieldAlert size={13} className="mt-0.5 shrink-0" />
                <span>{item.riskNote}</span>
              </div>
            )}

            {item.warnings.map((w, idx) => (
              <div key={idx} className="mt-1 flex items-start gap-1.5 text-xs text-warn">
                <TriangleAlert size={13} className="mt-0.5 shrink-0" />
                <span>
                  {w}
                  {item.hasExistingToolchains && onSwitchToAllSoftware && w.includes('全部软件') && (
                    <button
                      type="button"
                      className="ml-2 underline hover:text-fg"
                      onClick={onSwitchToAllSoftware}
                    >
                      切回全部软件做目录联接
                    </button>
                  )}
                </span>
              </div>
            ))}

            {item.notes.length > 0 && (
              <div className="mt-1 flex flex-col gap-0.5 text-[11px] text-muted">
                {item.notes.map((n, idx) => (
                  <span key={idx}>{n}</span>
                ))}
              </div>
            )}
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            {item.primaryEffectivePath && currSize?.exists && (
              <button
                type="button"
                className="rs-icon-btn"
                title="打开当前目录"
                aria-label={`打开 ${item.name} 目录`}
                onClick={() => void handleOpenFolder(item.primaryEffectivePath!)}
              >
                <FolderOpen size={14} />
              </button>
            )}
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              disabled={previewLoading}
              onClick={() => openSingleEditModal(item)}
            >
              <FolderPen size={12} />
              修改路径
            </button>
            {item.canRollback && (
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                disabled={rollingBackId !== null}
                onClick={() => void handleRollback(item)}
              >
                {rollingBackId === item.id ? (
                  <LoaderCircle size={12} className="animate-spin" />
                ) : (
                  <RotateCcw size={12} />
                )}
                一键还原
              </button>
            )}
          </div>
        </div>

        {item.oldDefaultExists && item.oldDefaultPath && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-ctl border border-line bg-hover/40 px-3 py-2 text-xs">
            <div className="min-w-0 flex-1 text-muted">
              <span className="font-medium text-fg">原 C 盘目录仍有存量缓存：</span>
              <span className="font-mono" title={stripExtendedPrefix(item.oldDefaultPath)}>
                {stripExtendedPrefix(item.oldDefaultPath)}
              </span>
              {oldSize && oldSize.exists && (
                <span className="ml-2 font-medium text-warn tabular-nums">
                  {formatBytes(oldSize.sizeBytes)}
                </span>
              )}
              <span className="ml-2">（{getCliTimingHint(item.effectiveTiming)}）</span>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              {canTrashCliOldCache(item, oldSize) && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm text-warn hover:text-fg"
                  disabled={trashingOldCache}
                  onClick={() => setTrashTargetTool(item)}
                >
                  <Trash2 size={12} />
                  移入回收站清理旧缓存
                </button>
              )}
              <button
                type="button"
                className="rs-btn rs-btn-sm rs-btn-ghost"
                onClick={() => void handleOpenFolder(item.oldDefaultPath!)}
              >
                <FolderOpen size={12} />
                打开旧目录
              </button>
              {onOpenDevCacheCleaner && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm rs-btn-ghost"
                  onClick={onOpenDevCacheCleaner}
                >
                  去开发缓存清理
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3 pb-4">
      {/* Top Batch Redirection Bar */}
      <section className="rs-card flex flex-col gap-2.5 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles size={15} className="text-accent" />
            <span className="text-sm font-semibold">一键统一改道（零外部命令 · 免 UAC）</span>
          </div>
          <span className="text-xs text-muted tabular-nums">
            已勾选 <span className="font-semibold text-fg">{checkedIds.length}</span> 项
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={targetRoot}
            onChange={(e) => handleTargetRootChange(e.target.value)}
            placeholder="例如 D:\DevCache"
            aria-label="目标根目录"
            className="rs-input min-w-[220px] flex-1 font-mono text-xs"
          />
          <button
            type="button"
            className="rs-btn shrink-0"
            onClick={() => void handlePickRoot()}
          >
            <FolderOpen size={14} />
            浏览目录
          </button>
          <button
            type="button"
            className="rs-btn rs-btn-primary shrink-0"
            disabled={previewLoading || checkedIds.length === 0 || !targetRoot.trim()}
            onClick={handleBatchPreview}
          >
            {previewLoading ? (
              <LoaderCircle size={14} className="animate-spin" />
            ) : (
              <ArrowRight size={14} />
            )}
            预览变更并应用
          </button>
        </div>

        {rootHints.warnings.length > 0 && (
          <div className="flex flex-col gap-1">
            {rootHints.warnings.map((w, idx) => (
              <div key={idx} className="flex items-start gap-1.5 text-xs text-warn">
                <TriangleAlert size={13} className="mt-0.5 shrink-0" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {lastTimingBanner && (
        <Notice
          tone="success"
          title="改道已完成"
          onDismiss={() => setLastTimingBanner(null)}
        >
          <div className="flex flex-wrap items-center gap-3">
            <span>{lastTimingBanner}</span>
            {onOpenDevCacheCleaner && (
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={onOpenDevCacheCleaner}
              >
                去开发缓存清理
              </button>
            )}
          </div>
        </Notice>
      )}

      {scanError && (
        <Notice tone="danger" title="扫描命令路径失败">
          {scanError}
        </Notice>
      )}

      {loading && !loaded ? (
        <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
          <LoaderCircle size={16} className="animate-spin" />
          正在毫秒级探测本机 CLI 工具与缓存配置…
        </section>
      ) : (
        <>
          {/* Group 1: Detected Safe Cache Tools */}
          <section className="flex flex-col gap-2">
            <div className="flex items-center justify-between px-1">
              <h2 className="text-xs font-semibold text-fg">
                本机已检测到 · 安全纯缓存（{partitions.detectedSafeCache.length}）
              </h2>
              <span className="text-[11px] text-muted">仅仍在 C 盘的纯缓存工具默认勾选</span>
            </div>
            {partitions.detectedSafeCache.length === 0 ? (
              <div className="rs-card flex items-center gap-2.5 px-4 py-6 text-xs text-muted">
                <TerminalSquare size={16} />
                未检测到已安装的纯缓存 CLI 工具，可展开下方「未检测到 / 可提前预设」按需预设。
              </div>
            ) : (
              partitions.detectedSafeCache.map(renderToolCard)
            )}
          </section>

          {/* Group 2: Detected Advanced / Stateful Tools */}
          {partitions.detectedAdvanced.length > 0 && (
            <section className="flex flex-col gap-2">
              <div className="flex items-center justify-between px-1">
                <h2 className="text-xs font-semibold text-fg">
                  进阶 / 有状态工具（{partitions.detectedAdvanced.length}）
                </h2>
                <span className="text-[11px] text-warn">默认不勾选，请仔细阅读副作用说明</span>
              </div>
              {partitions.detectedAdvanced.map(renderToolCard)}
            </section>
          )}

          {/* Group 3: Undetected / Pre-configurable (collapsed by default) */}
          {partitions.undetected.length > 0 && (
            <section className="flex flex-col gap-2">
              <button
                type="button"
                className="flex items-center gap-1.5 px-1 text-left text-xs font-semibold text-muted hover:text-fg"
                onClick={() => setUndetectedExpanded((v) => !v)}
              >
                {undetectedExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                <span>未检测到 / 可提前预设（{partitions.undetected.length}）</span>
              </button>
              {undetectedExpanded && (
                <div className="flex flex-col gap-2">
                  {partitions.undetected.map(renderToolCard)}
                </div>
              )}
            </section>
          )}
        </>
      )}

      {/* Single Tool Custom Path Modal */}
      {singleEditTool && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => setSingleEditTool(null)}
        >
          <div
            className="rs-card flex w-full max-w-lg flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="single-cli-path-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="single-cli-path-title" className="text-base font-semibold">
                  修改「{singleEditTool.name}」路径
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  点击下一步将先执行安全预检并展示 Diff，确认后才会写入。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                onClick={() => setSingleEditTool(null)}
              >
                <X size={15} />
              </button>
            </header>
            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={singleEditPath}
                  onChange={(e) => setSingleEditPath(e.target.value)}
                  placeholder="例如 D:\DevCache\pip"
                  aria-label="自定义目标路径"
                  className="rs-input flex-1 font-mono text-xs"
                />
                <button
                  type="button"
                  className="rs-btn shrink-0"
                  onClick={() => void handlePickSinglePath()}
                >
                  <FolderOpen size={14} />
                  浏览
                </button>
              </div>
              {singleEditTool.keys.length > 1 && (
                <p className="text-xs text-muted">
                  该工具包含多个键，将在所选目录下自动创建独立子目录以避免结构冲突。
                </p>
              )}
            </div>
            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button type="button" className="rs-btn" onClick={() => setSingleEditTool(null)}>
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={!singleEditPath.trim()}
                onClick={handleSinglePreview}
              >
                生成 Diff 预览
              </button>
            </footer>
          </div>
        </div>
      )}

      {/* Old Cache Recycle-Bin Confirmation Modal */}
      {trashTargetTool && trashTargetTool.oldDefaultPath && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!trashingOldCache) setTrashTargetTool(null);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="cli-trash-old-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="cli-trash-old-title" className="text-base font-semibold">
                  移入回收站清理「{trashTargetTool.name}」旧缓存？
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  该目录将被移入 Windows 回收站（可随时还原），不会执行永久物理删除，也不影响新路径缓存。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={trashingOldCache}
                onClick={() => setTrashTargetTool(null)}
              >
                <X size={15} />
              </button>
            </header>
            <div className="flex flex-col gap-2 px-5 py-4 text-xs">
              <div className="rounded-ctl border border-line bg-hover/40 px-3 py-2 font-mono break-all text-fg">
                {stripExtendedPrefix(trashTargetTool.oldDefaultPath)}
              </div>
              {(() => {
                const sz = sizes[makeSizeKey(trashTargetTool.id, 'oldDefault')];
                return sz && sz.exists ? (
                  <p className="text-muted tabular-nums">
                    预计移入体积：<span className="font-semibold text-warn">{formatBytes(sz.sizeBytes)}</span>
                    （共 {sz.fileCount} 个文件）
                  </p>
                ) : null;
              })()}
              <p className="text-muted">
                请确认已重启终端或相关工具使新路径生效后再清理。
              </p>
            </div>
            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={trashingOldCache}
                onClick={() => setTrashTargetTool(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={trashingOldCache}
                onClick={() => void handleConfirmTrashOldCache()}
              >
                {trashingOldCache ? (
                  <LoaderCircle size={13} className="animate-spin" />
                ) : (
                  <Trash2 size={13} />
                )}
                {trashingOldCache ? '正在移入回收站…' : '确认移入回收站'}
              </button>
            </footer>
          </div>
        </div>
      )}

      {/* Transparent Diff Confirmation Modal */}
      {previewResult && previewSummary && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!applying) setPreviewResult(null);
          }}
        >
          <div
            className="rs-card flex max-h-[85vh] w-full max-w-2xl flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="cli-diff-modal-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="cli-diff-modal-title" className="text-base font-semibold">
                  确认命令路径变更（{previewSummary.toolCount} 项工具 / {previewSummary.keyChangeCount} 处配置）
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  写入前已记录首次基线快照，随时支持键级精准还原；绝不修改 HKLM 或自动删除旧缓存。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={applying}
                onClick={() => setPreviewResult(null)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-5 py-4 text-xs">
              {previewSummary.blockingErrors.length > 0 && (
                <Notice tone="danger" title="预检未通过（已阻止写入）">
                  <ul className="list-disc space-y-1 pl-4">
                    {previewSummary.blockingErrors.map((err, idx) => (
                      <li key={idx}>{err}</li>
                    ))}
                  </ul>
                </Notice>
              )}

              {previewSummary.allWarnings.length > 0 && (
                <Notice tone="warn" title="提醒与注意事项">
                  <ul className="list-disc space-y-1 pl-4">
                    {previewSummary.allWarnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </Notice>
              )}

              <div className="flex flex-col gap-2">
                {previewResult.diffs.map((diff) => (
                  <div
                    key={diff.toolId}
                    className="rounded-card border border-line bg-hover/30 px-3.5 py-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-fg">{diff.toolName}</span>
                      <span className="rs-pill bg-hover text-muted">{diff.carrierLabel}</span>
                      <span className="text-[11px] text-muted">
                        {getCliTimingHint(diff.effectiveTiming)}
                      </span>
                    </div>

                    <div className="mt-2 flex flex-col gap-1.5 font-mono text-[11px]">
                      {diff.keyDiffs.map((kd) => (
                        <div key={kd.keyId} className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-fg">{kd.displayKey}</span>
                          <span className="text-muted">
                            {kd.oldValue ? stripExtendedPrefix(kd.oldValue) : '默认/未设置'}
                          </span>
                          <ArrowRight size={11} className="shrink-0 text-accent" />
                          <span className="text-success">{stripExtendedPrefix(kd.newValue)}</span>
                        </div>
                      ))}

                      {diff.pathEnvDiff && (
                        <div className="flex flex-wrap items-center gap-1.5 text-warn">
                          <span className="font-semibold">用户 PATH</span>
                          <span>
                            {diff.pathEnvDiff.alreadyPresent
                              ? `已存在 ${stripExtendedPrefix(diff.pathEnvDiff.entry)}`
                              : `追加 ${stripExtendedPrefix(diff.pathEnvDiff.entry)}`}
                          </span>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={applying}
                onClick={() => setPreviewResult(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={!previewSummary.canApply || applying}
                onClick={() => void handleConfirmApply()}
              >
                {applying && <LoaderCircle size={13} className="animate-spin" />}
                {applying ? '正在写入…' : '确认应用'}
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
