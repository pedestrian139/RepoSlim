import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowDownWideNarrow,
  EyeOff,
  FolderSearch,
  Layers,
  LoaderCircle,
  Sparkles,
} from 'lucide-react';
import { formatBytes, pathKey, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { normalizeHistoryPath } from '../lib/pathHistory';
import type { AppSettings, DefaultCleanMode, DefaultViewMode } from '../lib/settings';
import { cleanItems, openInFileManager, scanWorkspace } from '../lib/tauri';
import type {
  CleanMode,
  IgnoreProjectInput,
  IgnoredProjectEntry,
  ProjectGroup,
  RuntimeOS,
  ScanResult,
  SlimItem,
} from '../types/contract';
import { ActionBar } from './ActionBar';
import { DryRunModal, type DryRunTarget } from './DryRunModal';
import type { ToastInput } from './DynamicIslandToast';
import { IgnoreConfirmModal } from './IgnoreConfirmModal';
import { ProjectCard } from './ProjectCard';
import { ScanBar } from './ScanBar';
import { Segmented } from './Segmented';
import { SizeList } from './SizeList';
import { StorageBar } from './StorageBar';

type GroupMode = DefaultViewMode;
type Entry = { item: SlimItem; project: ProjectGroup };

function toCleanMode(defaultMode: DefaultCleanMode): CleanMode {
  return defaultMode === 'permanent' ? 'permanent' : 'recycle';
}

function pruneResult(r: ScanResult, removed: Set<string>): ScanResult {
  const projects = r.projects
    .map((p) => {
      const items = p.items.filter((i) => !removed.has(i.id));
      return items.length === p.items.length
        ? p
        : { ...p, items, totalBloatBytes: items.reduce((s, i) => s + i.sizeBytes, 0) };
    })
    .filter((p) => p.items.length > 0);
  return {
    ...r,
    projects,
    totalBloatBytes: projects.reduce((s, p) => s + p.totalBloatBytes, 0),
    totalItems: projects.reduce((s, p) => s + p.items.length, 0),
  };
}

type Props = {
  os: RuntimeOS;
  settings: AppSettings;
  history: string[];
  onPushHistory: (path: string) => void;
  onRemoveHistory: (path: string) => void;
  onClearHistory: () => void;
  onCleaned: () => void;
  onIgnoreProjects: (inputs: IgnoreProjectInput[]) => Promise<IgnoredProjectEntry[]>;
  onOpenIgnoredManager: () => void;
  onNotify: (input: ToastInput) => void;
};

export function ScanView({
  os,
  settings,
  history,
  onPushHistory,
  onRemoveHistory,
  onClearHistory,
  onCleaned,
  onIgnoreProjects,
  onOpenIgnoredManager,
  onNotify,
}: Props) {
  const [path, setPath] = useState(() =>
    settings.startupPathBehavior === 'last' && history.length > 0 ? history[0] : '',
  );
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [groupMode, setGroupMode] = useState<GroupMode>(() => settings.defaultViewMode);
  const [mode, setMode] = useState<CleanMode>(() => toCleanMode(settings.defaultCleanMode));
  const [pending, setPending] = useState<string[] | null>(null);
  const [cleaning, setCleaning] = useState(false);
  const [cleanError, setCleanError] = useState<string | null>(null);
  const [pendingIgnore, setPendingIgnore] = useState<IgnoreProjectInput[] | null>(null);
  const [ignoring, setIgnoring] = useState(false);
  const [ignoreError, setIgnoreError] = useState<string | null>(null);

  const { keepRustRelease, inactiveDaysThreshold } = settings;

  useEffect(() => {
    setMode(toCleanMode(settings.defaultCleanMode));
  }, [settings.defaultCleanMode]);

  const index = useMemo(() => {
    const m = new Map<string, Entry>();
    for (const project of result?.projects ?? []) {
      for (const item of project.items) m.set(item.id, { item, project });
    }
    return m;
  }, [result]);

  const selectedBytes = useMemo(
    () => [...selected].reduce((s, id) => s + (index.get(id)?.item.sizeBytes ?? 0), 0),
    [selected, index],
  );

  const recommendedIds = useMemo(
    () =>
      (result?.projects ?? [])
        .filter((p) => p.sourceActiveDays !== null && p.sourceActiveDays >= inactiveDaysThreshold)
        .flatMap((p) => p.items.map((i) => i.id)),
    [result, inactiveDaysThreshold],
  );
  const allRecommendedSelected = recommendedIds.length > 0 && recommendedIds.every((id) => selected.has(id));

  const toggleItems = useCallback((ids: string[], next: boolean) => {
    setSelected((prev) => {
      const s = new Set(prev);
      for (const id of ids) {
        if (next) s.add(id);
        else s.delete(id);
      }
      return s;
    });
  }, []);

  async function scan(overridePath?: string) {
    const raw = (overridePath ?? path).trim();
    if (!raw || scanning) return;
    if (overridePath !== undefined) setPath(raw);
    setScanning(true);
    setScanError(null);
    try {
      const r = await scanWorkspace(raw);
      setResult(r);
      setSelected(new Set());
      setExpanded(new Set());
      const resolved =
        normalizeHistoryPath(stripExtendedPrefix(r.workspacePath || raw)) ||
        normalizeHistoryPath(raw) ||
        raw;
      if (raw.startsWith('~') || overridePath !== undefined) {
        setPath(resolved);
      }
      onPushHistory(resolved);
    } catch (e) {
      const message = toErrorMessage(e);
      setResult(null);
      setScanError(message);
      onNotify({ type: 'error', message: `扫描失败：${message}` });
    } finally {
      setScanning(false);
    }
  }

  function openDryRun(ids: string[]) {
    if (ids.length === 0) return;
    setCleanError(null);
    setPending(ids);
  }

  const closeDryRun = useCallback(() => setPending(null), []);
  const closeIgnoreModal = useCallback(() => setPendingIgnore(null), []);

  async function handleOpenFolder(rootPath: string) {
    try {
      await openInFileManager(rootPath);
    } catch (e) {
      onNotify({ type: 'error', message: `无法打开目录：${toErrorMessage(e)}` });
    }
  }

  function openIgnoreSingle(project: ProjectGroup) {
    if (cleaning || ignoring) return;
    setIgnoreError(null);
    setPendingIgnore([
      {
        projectName: project.name,
        projectPath: project.rootPath,
      },
    ]);
  }

  function openIgnoreSelected() {
    if (selected.size === 0 || cleaning || ignoring) return;
    const seen = new Set<string>();
    const list: IgnoreProjectInput[] = [];
    for (const id of selected) {
      const entry = index.get(id);
      if (!entry) continue;
      const key = pathKey(entry.project.rootPath);
      if (seen.has(key)) continue;
      seen.add(key);
      list.push({
        projectName: entry.project.name,
        projectPath: entry.project.rootPath,
      });
    }
    if (list.length === 0) return;
    setIgnoreError(null);
    setPendingIgnore(list);
  }

  async function confirmIgnore() {
    if (!pendingIgnore || pendingIgnore.length === 0 || ignoring) return;
    setIgnoring(true);
    setIgnoreError(null);
    try {
      await onIgnoreProjects(pendingIgnore);
      const ignoredKeys = new Set(pendingIgnore.map((p) => pathKey(p.projectPath)));
      const removedItemIds = new Set<string>();
      const removedProjectIds = new Set<string>();
      let matchedCount = 0;

      if (result) {
        for (const p of result.projects) {
          if (ignoredKeys.has(pathKey(p.rootPath))) {
            matchedCount += 1;
            removedProjectIds.add(p.id);
            for (const item of p.items) removedItemIds.add(item.id);
          }
        }
      }

      const effectiveCount = matchedCount > 0 ? matchedCount : pendingIgnore.length;

      setResult((prev) => {
        if (!prev) return prev;
        const projects = prev.projects.filter((p) => !ignoredKeys.has(pathKey(p.rootPath)));
        const delta = prev.projects.length - projects.length;
        return {
          ...prev,
          projects,
          totalBloatBytes: projects.reduce((s, p) => s + p.totalBloatBytes, 0),
          totalItems: projects.reduce((s, p) => s + p.items.length, 0),
          ignoredProjectCount: (prev.ignoredProjectCount ?? 0) + delta,
        };
      });
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of removedItemIds) next.delete(id);
        return next;
      });
      setExpanded((prev) => {
        const next = new Set(prev);
        for (const id of removedProjectIds) next.delete(id);
        return next;
      });
      setPendingIgnore(null);
      onNotify({
        type: 'success',
        message: `已永久忽略 ${effectiveCount} 个项目，可在设置中随时恢复`,
      });
    } catch (e) {
      setIgnoreError(toErrorMessage(e));
    } finally {
      setIgnoring(false);
    }
  }

  async function confirmClean() {
    if (!pending || cleaning) return;
    setCleaning(true);
    setCleanError(null);
    try {
      const rep = await cleanItems({ itemIds: pending, mode, keepRustRelease });
      // CleanReport only lists failures, and with keepRustRelease a failure may be a child (e.g. target/debug),
      // so an item counts as cleaned unless a failure path equals it or lies inside it.
      const failed = rep.failedItems.map((f) => pathKey(f.path));
      const succeeded = new Set(
        pending.filter((id) => {
          const entry = index.get(id);
          if (!entry) return false;
          const p = pathKey(entry.item.path);
          return !failed.some((f) => f === p || f.startsWith(`${p}/`));
        }),
      );
      setResult((prev) => (prev ? pruneResult(prev, succeeded) : prev));
      setSelected(new Set());
      setPending(null);
      if (rep.failedItems.length > 0) {
        const firstReason = rep.failedItems[0]?.reason;
        onNotify({
          type: 'warning',
          message: `已释放 ${formatBytes(rep.freedBytes)}，成功 ${rep.succeededCount} 项，${rep.failedItems.length} 项失败${firstReason ? `（${firstReason}）` : ''}`,
        });
      } else {
        onNotify({
          type: 'success',
          message: `已释放 ${formatBytes(rep.freedBytes)}，成功清理 ${rep.succeededCount} 项`,
        });
      }
      onCleaned();
    } catch (e) {
      setCleanError(toErrorMessage(e));
    } finally {
      setCleaning(false);
    }
  }

  const targets: DryRunTarget[] = (pending ?? [])
    .map((id) => index.get(id))
    .filter((e): e is Entry => e !== undefined)
    .map(({ item, project }) => ({ item, projectName: project.name }));

  const hasItems = !!result && result.projects.length > 0;
  const ignoredCount = result?.ignoredProjectCount ?? 0;
  const busy = cleaning || ignoring;

  const ignoredHint =
    ignoredCount > 0 ? (
      <div className="flex items-center gap-1.5 px-1 text-xs text-muted">
        <EyeOff size={12} className="shrink-0 opacity-75" />
        <span className="tabular-nums">已跳过 {ignoredCount} 个永久忽略项目</span>
        <span aria-hidden="true">·</span>
        <button type="button" className="rs-inline-link" onClick={onOpenIgnoredManager}>
          管理
        </button>
      </div>
    ) : null;

  return (
    <div className="flex h-full flex-col">
      <div className="rs-page flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto">
        <header>
          <h1 className="text-xl font-semibold">扫描清理</h1>
          <p className="mt-1 text-sm text-muted">按项目聚合可安全清理的依赖与构建产物</p>
        </header>

        <ScanBar
          path={path}
          scanning={scanning}
          history={history}
          onPathChange={setPath}
          onScan={(overridePath) => void scan(overridePath)}
          onRemoveHistory={onRemoveHistory}
          onClearHistory={onClearHistory}
          onError={(msg) => onNotify({ type: 'error', message: msg })}
        />

        {scanning && (
          <div className="rs-card flex items-center justify-center gap-2 p-10 text-sm text-muted">
            <LoaderCircle size={16} className="animate-spin text-accent" />
            正在扫描工作区，请稍候…
          </div>
        )}

        {!scanning && !result && !scanError && (
          <div className="rs-card flex flex-col items-center gap-2 p-10 text-center text-sm text-muted">
            <FolderSearch size={28} strokeWidth={1.5} />
            选择一个工作区目录并点击「开始扫描」
          </div>
        )}

        {!scanning && !result && scanError && (
          <div className="rs-card flex flex-col items-center gap-2 p-10 text-center text-sm text-muted">
            <AlertCircle size={26} strokeWidth={1.5} className="text-danger" />
            <div className="font-medium text-fg">未能扫描该工作区</div>
            <div className="max-w-lg text-xs text-muted">{scanError}</div>
          </div>
        )}

        {!scanning && result && result.projects.length === 0 && (
          <div className="rs-card flex flex-col items-center gap-2 p-10 text-center text-sm text-muted">
            <Sparkles size={28} strokeWidth={1.5} />
            <div>未发现可安全清理的目录，这个工作区很干净。</div>
            {ignoredHint && <div className="mt-1">{ignoredHint}</div>}
          </div>
        )}

        {!scanning && result && hasItems && (
          <>
            <div className="flex flex-col gap-1.5">
              <StorageBar result={result} />
              {ignoredHint}
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                className="rs-btn"
                disabled={recommendedIds.length === 0}
                title={
                  recommendedIds.length === 0
                    ? `没有 ${inactiveDaysThreshold} 天以上未活跃的项目`
                    : undefined
                }
                onClick={() => toggleItems(recommendedIds, !allRecommendedSelected)}
              >
                <Sparkles size={14} className="text-accent" />
                {allRecommendedSelected
                  ? `取消勾选 ${inactiveDaysThreshold} 天未活跃`
                  : `智能勾选 ${inactiveDaysThreshold} 天未活跃`}
              </button>
              <div className="ml-auto">
                <Segmented<GroupMode>
                  label="视图模式"
                  value={groupMode}
                  onChange={setGroupMode}
                  options={[
                    { value: 'project', label: '按项目', icon: <Layers size={13} /> },
                    { value: 'size', label: '按体积', icon: <ArrowDownWideNarrow size={13} /> },
                  ]}
                />
              </div>
            </div>

            {groupMode === 'project' ? (
              <div className="flex flex-col gap-2">
                {result.projects.map((project) => (
                  <ProjectCard
                    key={project.id}
                    os={os}
                    project={project}
                    selected={selected}
                    expanded={expanded.has(project.id)}
                    keepRustRelease={keepRustRelease}
                    disabled={busy}
                    onToggleExpand={() =>
                      setExpanded((prev) => {
                        const s = new Set(prev);
                        if (s.has(project.id)) s.delete(project.id);
                        else s.add(project.id);
                        return s;
                      })
                    }
                    onToggleItems={toggleItems}
                    onOpenFolder={() => void handleOpenFolder(project.rootPath)}
                    onIgnore={() => openIgnoreSingle(project)}
                    onClean={() => openDryRun(project.items.map((i) => i.id))}
                  />
                ))}
              </div>
            ) : (
              <SizeList projects={result.projects} selected={selected} onToggleItems={toggleItems} />
            )}
          </>
        )}
      </div>

      {hasItems && (
        <ActionBar
          count={selected.size}
          bytes={selectedBytes}
          mode={mode}
          disabled={busy}
          onModeChange={setMode}
          onClear={() => setSelected(new Set())}
          onIgnore={openIgnoreSelected}
          onClean={() => openDryRun([...selected])}
        />
      )}

      {pending && (
        <DryRunModal
          targets={targets}
          mode={mode}
          keepRustRelease={keepRustRelease}
          busy={cleaning}
          error={cleanError}
          onCancel={closeDryRun}
          onConfirm={() => void confirmClean()}
        />
      )}

      {pendingIgnore && (
        <IgnoreConfirmModal
          projects={pendingIgnore}
          busy={ignoring}
          error={ignoreError}
          onCancel={closeIgnoreModal}
          onConfirm={() => void confirmIgnore()}
        />
      )}
    </div>
  );
}
