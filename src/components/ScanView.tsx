import { useCallback, useMemo, useState } from 'react';
import { ArrowDownWideNarrow, FolderSearch, Layers, LoaderCircle, Sparkles } from 'lucide-react';
import { formatBytes, pathKey, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  clearPathHistory,
  loadPathHistory,
  normalizeHistoryPath,
  pushHistoryItem,
  removeHistoryItem,
  savePathHistory,
} from '../lib/pathHistory';
import { cleanItems, scanWorkspace } from '../lib/tauri';
import type { CleanMode, CleanReport, ProjectGroup, ScanResult, SlimItem } from '../types/contract';
import { ActionBar } from './ActionBar';
import { DryRunModal, type DryRunTarget } from './DryRunModal';
import { Notice } from './Notice';
import { ProjectCard } from './ProjectCard';
import { ScanBar } from './ScanBar';
import { Segmented } from './Segmented';
import { SizeList } from './SizeList';
import { StorageBar } from './StorageBar';

const LAST_PATH_KEY = 'reposlim.lastPath';

type GroupMode = 'project' | 'size';
type Entry = { item: SlimItem; project: ProjectGroup };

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
  keepRustRelease: boolean;
  onCleaned: () => void;
};

export function ScanView({ keepRustRelease, onCleaned }: Props) {
  const [path, setPath] = useState(() => localStorage.getItem(LAST_PATH_KEY) ?? '');
  const [history, setHistory] = useState<string[]>(() => loadPathHistory());
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [groupMode, setGroupMode] = useState<GroupMode>('project');
  const [mode, setMode] = useState<CleanMode>('recycle');
  const [pending, setPending] = useState<string[] | null>(null);
  const [cleaning, setCleaning] = useState(false);
  const [cleanError, setCleanError] = useState<string | null>(null);
  const [report, setReport] = useState<CleanReport | null>(null);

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
    () => (result?.projects ?? []).filter((p) => p.recommendedToClean).flatMap((p) => p.items.map((i) => i.id)),
    [result],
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
    setActionError(null);
    setReport(null);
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
      localStorage.setItem(LAST_PATH_KEY, resolved);
      setHistory((prev) => {
        const next = pushHistoryItem(prev, resolved);
        savePathHistory(next);
        return next;
      });
    } catch (e) {
      setResult(null);
      setScanError(toErrorMessage(e));
    } finally {
      setScanning(false);
    }
  }

  const handleRemoveHistory = useCallback((target: string) => {
    setHistory((prev) => {
      const next = removeHistoryItem(prev, target);
      savePathHistory(next);
      return next;
    });
  }, []);

  const handleClearHistory = useCallback(() => {
    clearPathHistory();
    setHistory([]);
  }, []);

  function openDryRun(ids: string[]) {
    if (ids.length === 0) return;
    setCleanError(null);
    setPending(ids);
  }

  const closeDryRun = useCallback(() => setPending(null), []);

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
      setReport(rep);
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
          onRemoveHistory={handleRemoveHistory}
          onClearHistory={handleClearHistory}
          onError={setActionError}
        />

        {actionError && (
          <Notice tone="danger" title="操作失败" onDismiss={() => setActionError(null)}>
            {actionError}
          </Notice>
        )}

        {scanError && (
          <Notice tone="danger" title="扫描失败" onDismiss={() => setScanError(null)}>
            {scanError}
          </Notice>
        )}

        {report && (
          <Notice
            tone={report.failedItems.length > 0 ? 'warn' : 'success'}
            title={`已释放 ${formatBytes(report.freedBytes)}，成功清理 ${report.succeededCount} 项${
              report.failedItems.length > 0 ? `，${report.failedItems.length} 项失败` : ''
            }`}
            onDismiss={() => setReport(null)}
          >
            {report.failedItems.length > 0 && (
              <ul className="mt-1 space-y-1">
                {report.failedItems.map((f) => (
                  <li key={f.path} className="select-text">
                    <code className="font-mono text-xs text-fg">{f.path}</code>
                    <span className="text-xs"> — {f.reason}</span>
                  </li>
                ))}
              </ul>
            )}
          </Notice>
        )}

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

        {!scanning && result && result.projects.length === 0 && (
          <div className="rs-card flex flex-col items-center gap-2 p-10 text-center text-sm text-muted">
            <Sparkles size={28} strokeWidth={1.5} />
            未发现可安全清理的目录，这个工作区很干净。
          </div>
        )}

        {!scanning && result && hasItems && (
          <>
            <StorageBar result={result} />

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                className="rs-btn"
                disabled={recommendedIds.length === 0}
                title={recommendedIds.length === 0 ? '没有 30 天以上未活跃的项目' : undefined}
                onClick={() => toggleItems(recommendedIds, !allRecommendedSelected)}
              >
                <Sparkles size={14} className="text-accent" />
                {allRecommendedSelected ? '取消勾选 30 天未活跃' : '智能勾选 30 天未活跃'}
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
                    project={project}
                    selected={selected}
                    expanded={expanded.has(project.id)}
                    keepRustRelease={keepRustRelease}
                    disabled={cleaning}
                    onToggleExpand={() =>
                      setExpanded((prev) => {
                        const s = new Set(prev);
                        if (s.has(project.id)) s.delete(project.id);
                        else s.add(project.id);
                        return s;
                      })
                    }
                    onToggleItems={toggleItems}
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
          disabled={cleaning}
          onModeChange={setMode}
          onClear={() => setSelected(new Set())}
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
    </div>
  );
}
