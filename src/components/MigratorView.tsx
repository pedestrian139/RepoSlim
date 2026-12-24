import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  FolderOpen,
  FolderPlus,
  FolderSync,
  LoaderCircle,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { formatBytes, formatTimestamp, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  inspectHeavyStoragePath,
  matchHeavyStoragePath,
  type HeavyStorageAdvice,
} from '../lib/heavyStorage';
import {
  EXTERNAL_LINK_REASON,
  filterAndSortMigrationCandidates,
  getCandidateBadgeInfo,
  getCandidateEffectiveSize,
  getMigrationSourceLabel,
  summarizeMigrationCandidates,
  type MigrationFilterTab,
} from '../lib/migrator';
import type { AppSettings } from '../lib/settings';
import {
  inspectCustomMigrationTarget,
  isUserCancelledUacError,
  listMigratedRecords,
  openInFileManager,
  pickDirectory,
  removeOrphanMigrationRecord,
  scanAllMigrationTargets,
} from '../lib/tauri';
import type {
  MigrationCandidate,
  MigrationHealthEntry,
  MigrationHealthStatus,
} from '../types/contract';
import { Checkbox } from './Checkbox';
import { CliPathsView } from './CliPathsView';
import type { ToastInput } from './DynamicIslandToast';
import { HeavyStorageGuideModal } from './HeavyStorageGuideModal';
import { MigrationFlowModal, type MigrationFlowTarget } from './MigrationFlowModal';
import { MigrationHealthPanel } from './MigrationHealthPanel';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

export type MigratorTab = 'all' | 'migrated' | 'cliPaths';

type Props = {
  active: boolean;
  activeTab: MigratorTab;
  onTabChange: (tab: MigratorTab) => void;
  settings: AppSettings;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  migratedCount: number;
  onMigratedCountChange: (count: number) => void;
  pendingMigratePath?: string | null;
  onConsumePendingMigratePath?: () => void;
  onOpenDevCacheCleaner?: () => void;
  onOpenDiskSmart?: () => void;
  onNotify: (input: ToastInput) => void;
};

const FILTER_OPTIONS: { value: MigrationFilterTab; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'ready', label: '可迁移' },
  { value: 'risky', label: '谨慎/高风险' },
  { value: 'otherDrive', label: '已在其他盘' },
  { value: 'linked', label: '已搬家' },
  { value: 'uwpOrUnlocated', label: 'UWP / 未定位' },
];

function isAdminProtectedPath(path: string): boolean {
  const normalized = stripExtendedPrefix(path).replace(/\//g, '\\').toLowerCase();
  return /^[a-z]:\\(program files( \(x86\))?|programdata)(\\|$)/i.test(normalized);
}

function normalizeComparableWinPath(path: string): string {
  return stripExtendedPrefix(path).trim().replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
}

export interface MigrationCandidateRowProps {
  item: MigrationCandidate;
  onOpenFolder: (path: string) => void;
  onMigrate: (item: MigrationCandidate) => void;
  onRestore: (item: MigrationCandidate) => void;
}

export function MigrationCandidateRow({
  item,
  onOpenFolder,
  onMigrate,
  onRestore,
}: MigrationCandidateRowProps) {
  const hasPath = item.sourcePath.trim().length > 0;
  const displayPath = hasPath ? stripExtendedPrefix(item.sourcePath) : '';
  const badge = getCandidateBadgeInfo(item);
  const effectiveSize = getCandidateEffectiveSize(item);
  const isHighRiskReady = item.status === 'ready' && item.riskLevel === 'highRisk';
  const isCautionReady = item.status === 'ready' && item.riskLevel === 'caution';
  const isExternalLink = item.status === 'externalLink';

  const noteText = isExternalLink
    ? item.blockReason || EXTERNAL_LINK_REASON
    : item.status === 'hardBlocked' || item.status === 'unlocated'
      ? item.blockReason
      : item.status === 'uwpReadOnly'
        ? item.warningNote || '请在 Windows「设置 → 应用 → 已安装的应用」中移动'
        : item.status === 'ready' && (isHighRiskReady || isCautionReady)
          ? item.riskReason || item.warningNote
          : item.warningNote;

  return (
    <div
      className={`rs-project-card rs-card flex items-center gap-3 px-4 py-3 ${
        badge.muted ? 'opacity-80' : ''
      }`}
    >
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="truncate text-sm font-medium">{item.name}</span>
          {item.displayVersion && (
            <span className="text-[11px] text-muted tabular-nums">v{item.displayVersion}</span>
          )}
          <span className={`rs-pill ${badge.className}`}>{badge.label}</span>
          {item.status === 'ready' && item.requiresAdmin && (
            <span className="rs-pill bg-warn/15 text-warn">
              <Shield size={10} />
              需管理员
            </span>
          )}
          <span className="rs-pill bg-hover text-muted">
            {getMigrationSourceLabel(item.source)}
          </span>
        </div>

        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted">
          {hasPath ? (
            <span className="max-w-full truncate font-mono" title={displayPath}>
              {displayPath}
            </span>
          ) : (
            <span className="italic">未定位到独立安装目录</span>
          )}
          {item.publisher && (
            <span className="truncate text-[11px] text-muted/80">{item.publisher}</span>
          )}
        </div>

        {noteText && (
          <div
            className={`mt-1 text-xs ${
              item.status === 'hardBlocked' || isHighRiskReady
                ? 'text-danger'
                : isCautionReady
                  ? 'text-warn'
                  : 'text-muted'
            }`}
          >
            {noteText}
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <span className="text-xs font-medium tabular-nums text-fg">
          {effectiveSize > 0 ? formatBytes(effectiveSize) : '—'}
        </span>

        {hasPath && (
          <button
            type="button"
            className="rs-icon-btn rs-card-hover-actions"
            title="打开文件夹"
            aria-label={`打开 ${item.name} 所在文件夹`}
            onClick={() => onOpenFolder(item.sourcePath)}
          >
            <FolderOpen size={14} />
          </button>
        )}

        {item.status === 'ready' && isHighRiskReady && (
          <button
            type="button"
            className="rs-btn rs-btn-sm rs-btn-danger"
            title="该条目为高风险组件，需阅读并勾选免责声明后强制搬家"
            onClick={() => onMigrate(item)}
          >
            <ShieldAlert size={12} />
            强制搬家
          </button>
        )}

        {item.status === 'ready' && !isHighRiskReady && (
          <button
            type="button"
            className="rs-btn rs-btn-sm rs-btn-primary"
            title={
              item.requiresAdmin
                ? '位于系统受保护目录，迁移时将弹出一次 Windows UAC 确认框'
                : undefined
            }
            onClick={() => onMigrate(item)}
          >
            {item.requiresAdmin && <Shield size={12} />}
            搬家
          </button>
        )}

        {item.status === 'linked' && (
          <button type="button" className="rs-btn rs-btn-sm" onClick={() => onRestore(item)}>
            <RotateCcw size={12} />
            还原
          </button>
        )}

        {item.status === 'otherDrive' && (
          <span className="text-xs text-muted tabular-nums">
            已在 {item.driveLetter ?? '?'}: 盘
          </span>
        )}

        {item.status === 'uwpReadOnly' && (
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled
            title="请在 Windows「设置 → 应用 → 已安装的应用」中移动此商店应用"
          >
            仅查看
          </button>
        )}

        {isExternalLink && (
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled
            title={item.blockReason || EXTERNAL_LINK_REASON}
          >
            外部链接
          </button>
        )}

        {(item.status === 'unlocated' || item.status === 'hardBlocked') && (
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled
            title={item.blockReason || '当前不可迁移'}
          >
            {item.status === 'hardBlocked' ? '禁止搬家' : '未定位'}
          </button>
        )}
      </div>
    </div>
  );
}

function healthStatusBadge(status: MigrationHealthStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case 'healthy':
      return { label: '正常', className: 'bg-success/15 text-success' };
    case 'sourceJunctionMissing':
      return { label: '联接点缺失', className: 'bg-danger/15 text-danger' };
    case 'targetMissing':
      return { label: '目标缺失', className: 'bg-danger/15 text-danger' };
    case 'targetMismatch':
      return { label: '指向异常', className: 'bg-warn/15 text-warn' };
  }
}

export function MigratorView({
  active,
  activeTab,
  onTabChange,
  settings,
  migratedCount,
  onMigratedCountChange,
  pendingMigratePath,
  onConsumePendingMigratePath,
  onOpenDevCacheCleaner,
  onOpenDiskSmart,
  onNotify,
}: Props) {
  // Unified list state
  const [candidates, setCandidates] = useState<MigrationCandidate[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [filterTab, setFilterTab] = useState<MigrationFilterTab>('all');
  const [showSystemComponents, setShowSystemComponents] = useState(false);

  // Manual directory inspection modal (also opened by Space Analyzer jump)
  const [manualModalOpen, setManualModalOpen] = useState(false);
  const [customSourcePath, setCustomSourcePath] = useState('');
  const [customCandidate, setCustomCandidate] = useState<MigrationCandidate | null>(null);
  const [customHeavyAdvice, setCustomHeavyAdvice] = useState<HeavyStorageAdvice | null>(null);
  const [inspectingCustom, setInspectingCustom] = useState(false);
  const [customError, setCustomError] = useState<string | null>(null);
  const [guideTargetPath, setGuideTargetPath] = useState<string | null>(null);

  // Migrated ledger state
  const [migratedItems, setMigratedItems] = useState<MigrationHealthEntry[]>([]);
  const [migratedLoading, setMigratedLoading] = useState(false);
  const [migratedError, setMigratedError] = useState<string | null>(null);
  const [healthRefreshKey, setHealthRefreshKey] = useState(0);

  // Active flow & orphan removal modals
  const [flowTarget, setFlowTarget] = useState<MigrationFlowTarget | null>(null);
  const [orphanTarget, setOrphanTarget] = useState<MigrationHealthEntry | null>(null);
  const [removeDanglingJunction, setRemoveDanglingJunction] = useState(true);
  const [removingOrphan, setRemovingOrphan] = useState(false);

  // CLI paths sub-tab state
  const [cliOnSystemDriveCount, setCliOnSystemDriveCount] = useState<number>(0);
  const [cliRefreshKey, setCliRefreshKey] = useState(0);
  const [cliMounted, setCliMounted] = useState(() => activeTab === 'cliPaths');

  const triggeredRef = useRef(false);
  const migratedSeqRef = useRef(0);
  const removingOrphanRef = useRef(false);

  const openFlowTarget = useCallback((next: MigrationFlowTarget) => {
    setFlowTarget((prev) => (prev !== null ? prev : next));
  }, []);

  const loadCandidates = useCallback(async () => {
    triggeredRef.current = true;
    setLoading(true);
    setScanError(null);
    try {
      const items = await scanAllMigrationTargets();
      setCandidates(items);
      setLoaded(true);
    } catch (e) {
      setScanError(toErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  const loadMigrated = useCallback(async () => {
    const seq = ++migratedSeqRef.current;
    setMigratedLoading(true);
    setMigratedError(null);
    try {
      const entries = await listMigratedRecords();
      if (seq !== migratedSeqRef.current) return;
      setMigratedItems(entries);
      onMigratedCountChange(entries.length);
      setHealthRefreshKey((k) => k + 1);
    } catch (e) {
      if (seq !== migratedSeqRef.current) return;
      setMigratedError(toErrorMessage(e));
    } finally {
      if (seq === migratedSeqRef.current) {
        setMigratedLoading(false);
      }
    }
  }, [onMigratedCountChange]);

  const inspectCustomPath = useCallback(async (rawPath: string) => {
    const trimmed = rawPath.trim();
    if (!trimmed) return;
    setInspectingCustom(true);
    setCustomError(null);
    setCustomHeavyAdvice(null);
    try {
      const [inspected, heavy] = await Promise.all([
        inspectCustomMigrationTarget(trimmed),
        inspectHeavyStoragePath(trimmed).catch(() => null),
      ]);
      setCustomCandidate(inspected);
      setCustomHeavyAdvice(heavy);
    } catch (e) {
      setCustomCandidate(null);
      setCustomHeavyAdvice(null);
      setCustomError(`目录体检失败：${toErrorMessage(e)}`);
    } finally {
      setInspectingCustom(false);
    }
  }, []);

  // Jump from Space Analyzer -> switch to unified view, open manual modal prefilled, inspect read-only.
  useEffect(() => {
    if (!pendingMigratePath) return;
    const cleaned = stripExtendedPrefix(pendingMigratePath).trim();
    if (cleaned) {
      onTabChange('all');
      setCustomSourcePath(cleaned);
      setCustomCandidate(null);
      setCustomError(null);
      setManualModalOpen(true);
      void inspectCustomPath(cleaned);
    }
    onConsumePendingMigratePath?.();
  }, [pendingMigratePath, onConsumePendingMigratePath, onTabChange, inspectCustomPath]);

  useEffect(() => {
    if (!active) return;
    if (activeTab === 'cliPaths' && !cliMounted) {
      setCliMounted(true);
    }
    if (!loaded && !triggeredRef.current) {
      triggeredRef.current = true;
      void loadCandidates();
      void loadMigrated();
    } else if (activeTab === 'migrated') {
      void loadMigrated();
    }
  }, [active, activeTab, cliMounted, loaded, loadCandidates, loadMigrated]);

  useEffect(() => {
    if (!manualModalOpen || guideTargetPath) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !inspectingCustom) {
        setManualModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [manualModalOpen, inspectingCustom, guideTargetPath]);

  function handleRefresh() {
    if (activeTab === 'all') {
      void loadCandidates();
      void loadMigrated();
    } else if (activeTab === 'cliPaths') {
      setCliRefreshKey((k) => k + 1);
    } else {
      void loadMigrated();
    }
  }

  async function handleOpenFolder(path: string) {
    try {
      await openInFileManager(path);
    } catch (e) {
      onNotify({ type: 'error', message: `无法打开目录：${toErrorMessage(e)}` });
    }
  }

  async function handlePickCustomTarget() {
    if (inspectingCustom) return;
    setInspectingCustom(true);
    setCustomError(null);
    setCustomHeavyAdvice(null);
    try {
      const picked = await pickDirectory({ title: '选择要搬家的本地软件目录' });
      if (!picked) return;
      const cleaned = stripExtendedPrefix(picked);
      setCustomSourcePath(cleaned);
      const [inspected, heavy] = await Promise.all([
        inspectCustomMigrationTarget(picked),
        inspectHeavyStoragePath(picked).catch(() => null),
      ]);
      setCustomCandidate(inspected);
      setCustomHeavyAdvice(heavy);
    } catch (e) {
      setCustomError(`目录体检失败：${toErrorMessage(e)}`);
    } finally {
      setInspectingCustom(false);
    }
  }

  function handleFlowSuccess(message: string) {
    const completedSource =
      flowTarget?.mode === 'migrate' ? flowTarget.candidate.sourcePath : null;
    setFlowTarget(null);
    onNotify({ type: 'success', message });
    void loadMigrated();
    void loadCandidates();
    if (completedSource && customCandidate?.sourcePath === completedSource) {
      setCustomCandidate(null);
      setManualModalOpen(false);
    }
  }

  function openOrphanModal(entry: MigrationHealthEntry) {
    const canHaveJunction =
      entry.status === 'targetMissing' ||
      entry.status === 'targetMismatch' ||
      entry.actualJunctionTarget !== null;
    setRemoveDanglingJunction(canHaveJunction);
    setOrphanTarget(entry);
  }

  async function handleConfirmRemoveOrphan() {
    if (!orphanTarget || removingOrphanRef.current) return;
    removingOrphanRef.current = true;
    setRemovingOrphan(true);
    try {
      const shouldRemoveJunction =
        (orphanTarget.status === 'targetMissing' ||
          orphanTarget.status === 'targetMismatch' ||
          orphanTarget.actualJunctionTarget !== null) &&
        removeDanglingJunction;
      await removeOrphanMigrationRecord(orphanTarget.record.id, shouldRemoveJunction);
      const removedName = orphanTarget.record.appName;
      setOrphanTarget(null);
      onNotify({ type: 'success', message: `已清理「${removedName}」的无效迁移记录` });
      await loadMigrated();
      void loadCandidates();
    } catch (e) {
      const msg = toErrorMessage(e);
      if (isUserCancelledUacError(msg)) {
        setOrphanTarget(null);
        onNotify({ type: 'info', message: '已取消管理员授权，原目录未做任何改动' });
      } else {
        onNotify({ type: 'error', message: `清理无效记录失败：${msg}` });
      }
    } finally {
      removingOrphanRef.current = false;
      setRemovingOrphan(false);
    }
  }

  const migratedBySource = useMemo(() => {
    const map = new Map<string, MigrationHealthEntry>();
    for (const entry of migratedItems) {
      map.set(normalizeComparableWinPath(entry.record.sourcePath), entry);
    }
    return map;
  }, [migratedItems]);

  const summary = useMemo(
    () => summarizeMigrationCandidates(candidates, showSystemComponents),
    [candidates, showSystemComponents],
  );

  const visibleItems = useMemo(
    () =>
      filterAndSortMigrationCandidates(candidates, {
        filter: filterTab,
        query,
        showSystemComponents,
      }),
    [candidates, filterTab, query, showSystemComponents],
  );

  const refreshing = activeTab === 'all' ? loading : migratedLoading;

  function renderCandidateRow(item: MigrationCandidate, options?: { inModal?: boolean }) {
    const linkedEntry =
      item.status === 'linked' && item.sourcePath.trim().length > 0
        ? migratedBySource.get(normalizeComparableWinPath(item.sourcePath))
        : undefined;

    return (
      <MigrationCandidateRow
        key={item.id}
        item={item}
        onOpenFolder={(p) => void handleOpenFolder(p)}
        onMigrate={(target) => {
          if (options?.inModal) setManualModalOpen(false);
          openFlowTarget({ mode: 'migrate', candidate: target });
        }}
        onRestore={() => {
          if (options?.inModal) setManualModalOpen(false);
          if (linkedEntry && linkedEntry.status === 'healthy') {
            openFlowTarget({ mode: 'restore', entry: linkedEntry });
          } else {
            onTabChange('migrated');
          }
        }}
      />
    );
  }

  return (
    <div className="rs-page flex h-full flex-col overflow-hidden">
      <header className="mb-4 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">软件搬家</h1>
          <p className="mt-1 text-sm text-muted">
            原生注册表全量扫描 + NTFS 目录联接无损跨盘迁移，支持按需强制搬家与一键还原
          </p>
        </div>
        <div className="flex items-center gap-2">
          {activeTab !== 'cliPaths' && (
            <button
              type="button"
              className="rs-btn"
              onClick={() => {
                setCustomError(null);
                setManualModalOpen(true);
              }}
            >
              <FolderPlus size={14} />
              手动选择目录
            </button>
          )}
          <button
            type="button"
            className="rs-btn"
            disabled={activeTab !== 'cliPaths' && refreshing}
            onClick={handleRefresh}
          >
            <RefreshCw size={14} className={activeTab !== 'cliPaths' && refreshing ? 'animate-spin' : ''} />
            刷新扫描
          </button>
        </div>
      </header>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <Segmented<MigratorTab>
          label="软件搬家视图"
          value={activeTab}
          onChange={onTabChange}
          options={[
            { value: 'all', label: '全部软件', badge: loaded ? summary.total : undefined },
            { value: 'migrated', label: '已迁移', badge: migratedCount },
            {
              value: 'cliPaths',
              label: '命令路径',
              badge: cliOnSystemDriveCount > 0 ? cliOnSystemDriveCount : undefined,
            },
          ]}
        />

        {activeTab === 'all' && loaded && (
          <div className="text-xs text-muted tabular-nums">
            共扫出 <span className="font-semibold text-fg">{summary.total}</span> 项（可迁移{' '}
            <span className="text-success font-medium">{summary.readyCount}</span> · 谨慎{' '}
            <span className="text-warn font-medium">{summary.cautionCount}</span> · 不建议{' '}
            <span className="text-danger font-medium">{summary.highRiskCount}</span> · UWP/其他{' '}
            <span className="text-fg font-medium">{summary.otherOrUwpCount}</span>）
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto pr-1">
        {activeTab === 'all' && (
          <div className="flex flex-col gap-3 pb-4">
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex h-8 min-w-[220px] flex-1 max-w-sm items-center gap-2 rounded-ctl border border-line bg-card px-3 focus-within:border-[var(--rs-focus-border)]">
                <Search size={13} className="shrink-0 text-muted" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="按名称、发布者或路径筛选…"
                  aria-label="筛选软件列表"
                  className="min-w-0 flex-1 border-0 bg-transparent p-0 text-xs text-fg outline-none focus:ring-0 focus-visible:outline-none! placeholder:text-muted"
                />
                {query && (
                  <button
                    type="button"
                    aria-label="清空筛选"
                    className="rs-icon-btn shrink-0"
                    onClick={() => setQuery('')}
                  >
                    <X size={12} />
                  </button>
                )}
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted">
                <Checkbox
                  checked={showSystemComponents}
                  label="显示底层组件/补丁"
                  onChange={setShowSystemComponents}
                />
                <span>
                  显示底层组件/补丁 (
                  {showSystemComponents
                    ? candidates.filter((c) => c.isSystemComponent).length
                    : summary.hiddenSystemComponentCount}
                  )
                </span>
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {FILTER_OPTIONS.map((opt) => {
                const activeFilter = filterTab === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setFilterTab(opt.value)}
                    className={`rounded-full px-3 py-1 text-xs transition-colors ${
                      activeFilter
                        ? 'bg-accent text-white font-medium'
                        : 'bg-hover text-muted hover:text-fg'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            {scanError && (
              <Notice tone="danger" title="扫描失败">
                {scanError}
              </Notice>
            )}

            {loading && !loaded ? (
              <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
                <LoaderCircle size={16} className="animate-spin" />
                正在原生扫描注册表、商店应用与常见缓存目录…
              </section>
            ) : visibleItems.length === 0 ? (
              <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
                <FolderSync size={28} strokeWidth={1.5} className="text-muted" />
                <div className="text-sm font-medium">没有匹配的软件条目</div>
                <p className="max-w-md text-xs text-muted">
                  可尝试切换筛选标签、清空搜索关键字，或点击右上角「手动选择目录」体检任意本地文件夹。
                </p>
              </section>
            ) : (
              <div className="flex flex-col gap-2">
                {visibleItems.map((item) => renderCandidateRow(item))}
              </div>
            )}
          </div>
        )}

        {activeTab === 'migrated' && (
          <div className="flex flex-col gap-3 pb-4">
            <MigrationHealthPanel
              recordsCount={migratedItems.length}
              refreshSignal={healthRefreshKey}
              onOpenFolder={handleOpenFolder}
              onRepaired={() => {
                void loadMigrated();
                void loadCandidates();
              }}
              onNotify={onNotify}
            />

            {migratedError && (
              <Notice tone="danger" title="读取已迁移账本失败">
                {migratedError}
              </Notice>
            )}

            {migratedLoading && migratedItems.length === 0 ? (
              <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
                <LoaderCircle size={16} className="animate-spin" />
                正在巡检已迁移记录与 NTFS 联接健康度…
              </section>
            ) : migratedItems.length === 0 ? (
              <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
                <ShieldCheck size={28} strokeWidth={1.5} className="text-muted" />
                <div className="text-sm font-medium">暂无已迁移记录</div>
                <p className="max-w-md text-xs text-muted">
                  在「全部软件」列表或通过「手动选择目录」完成跨盘搬家后，记录与健康巡检状态会统一保存在这里，随时支持一键无损回迁。
                </p>
              </section>
            ) : (
              <div className="flex flex-col gap-2">
                {migratedItems.map((entry) => {
                  const { record, status, detail } = entry;
                  const badge = healthStatusBadge(status);
                  const healthy = status === 'healthy';
                  const requiresAdmin =
                    Boolean(record.requiresAdmin) || isAdminProtectedPath(record.sourcePath);
                  const srcDisplay = stripExtendedPrefix(record.sourcePath);
                  const dstDisplay = stripExtendedPrefix(record.targetPath);

                  return (
                    <div
                      key={record.id}
                      className="rs-project-card rs-card flex items-center gap-3 px-4 py-3"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-sm font-medium">{record.appName}</span>
                          <span className={`rs-pill ${badge.className}`}>{badge.label}</span>
                          {requiresAdmin && (
                            <span className="rs-pill bg-warn/15 text-warn">
                              <Shield size={10} />
                              需管理员权限
                            </span>
                          )}
                          <span className="text-[11px] text-muted tabular-nums">
                            {formatBytes(record.totalBytes)} · 迁移于 {formatTimestamp(record.migratedAt)}
                          </span>
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 font-mono text-xs">
                          <span className="max-w-full truncate text-muted" title={srcDisplay}>
                            {srcDisplay}
                          </span>
                          <ArrowRight size={12} className="shrink-0 text-accent" />
                          <span className="max-w-full truncate text-fg" title={dstDisplay}>
                            {dstDisplay}
                          </span>
                        </div>

                        {!healthy && detail && (
                          <div className="mt-1 text-xs text-danger">{detail}</div>
                        )}
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <button
                          type="button"
                          className="rs-icon-btn rs-card-hover-actions"
                          title="打开目标目录"
                          aria-label={`打开 ${record.appName} 目标目录`}
                          onClick={() => void handleOpenFolder(record.targetPath)}
                        >
                          <FolderOpen size={14} />
                        </button>
                        {healthy ? (
                          <button
                            type="button"
                            className="rs-btn rs-btn-sm"
                            title={
                              requiresAdmin
                                ? '回迁系统受保护目录将请求一次 Windows UAC 确认'
                                : undefined
                            }
                            onClick={() => openFlowTarget({ mode: 'restore', entry })}
                          >
                            {requiresAdmin ? <Shield size={12} /> : <RotateCcw size={12} />}
                            {requiresAdmin ? '一键回迁（需管理员）' : '一键回迁'}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="rs-btn rs-btn-sm text-danger"
                            title={
                              requiresAdmin
                                ? '移除系统受保护目录中的悬空联接点将请求一次 Windows UAC 确认'
                                : undefined
                            }
                            onClick={() => openOrphanModal(entry)}
                          >
                            <Trash2 size={12} />
                            清理无效记录
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {cliMounted && (
          <div hidden={activeTab !== 'cliPaths'}>
            <CliPathsView
              active={active && activeTab === 'cliPaths'}
              refreshKey={cliRefreshKey}
              onOnSystemDriveCountChange={setCliOnSystemDriveCount}
              onOpenDevCacheCleaner={onOpenDevCacheCleaner}
              onSwitchToAllSoftware={() => onTabChange('all')}
              onNotify={onNotify}
            />
          </div>
        )}
      </div>

      {manualModalOpen && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!inspectingCustom) setManualModalOpen(false);
          }}
        >
          <div
            className="rs-card flex w-full max-w-2xl flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="manual-migrate-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="manual-migrate-title" className="text-base font-semibold">
                  手动选择目录搬家
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  适用于绿色/免安装软件、未注册程序或来自空间分析的大文件夹，先体检再复用统一搬家流程。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={inspectingCustom}
                onClick={() => setManualModalOpen(false)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={customSourcePath}
                  onChange={(e) => setCustomSourcePath(e.target.value)}
                  placeholder="输入或浏览要搬家的本地源目录路径…"
                  aria-label="手动源目录路径"
                  className="rs-input min-w-[220px] flex-1 font-mono text-xs"
                />
                <button
                  type="button"
                  className="rs-btn shrink-0"
                  disabled={inspectingCustom}
                  onClick={() => void handlePickCustomTarget()}
                >
                  <FolderOpen size={14} />
                  浏览文件夹
                </button>
                <button
                  type="button"
                  className="rs-btn rs-btn-primary shrink-0"
                  disabled={inspectingCustom || !customSourcePath.trim()}
                  onClick={() => void inspectCustomPath(customSourcePath)}
                >
                  {inspectingCustom ? (
                    <LoaderCircle size={14} className="animate-spin" />
                  ) : (
                    <FolderPlus size={14} />
                  )}
                  开始体检
                </button>
              </div>

              {customError && (
                <Notice tone="danger" title="目录体检失败">
                  {customError}
                </Notice>
              )}

              {inspectingCustom && !customCandidate && (
                <div className="flex items-center justify-center gap-2 rounded-card border border-line px-4 py-6 text-xs text-muted">
                  <LoaderCircle size={14} className="animate-spin" />
                  正在执行安全红线检测与体积测算…
                </div>
              )}

              {customCandidate && (() => {
                const quickMatch = matchHeavyStoragePath(customCandidate.sourcePath, true);
                const hintText = customHeavyAdvice?.migratorHint ?? quickMatch?.migratorHint ?? null;
                return (
                  <div className="flex flex-col gap-2">
                    <div className="text-xs text-muted">体检结果</div>
                    {renderCandidateRow(customCandidate, { inModal: true })}
                    {hintText && (
                      <Notice tone="warn" title="检测到特殊数据目录（克制风险提示）">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="min-w-0 flex-1">{hintText}</span>
                          <button
                            type="button"
                            className="rs-btn rs-btn-sm shrink-0"
                            onClick={() => setGuideTargetPath(customCandidate.sourcePath)}
                          >
                            查看回收/安全迁移方案
                          </button>
                        </div>
                      </Notice>
                    )}
                  </div>
                );
              })()}
            </div>

            <footer className="flex justify-end border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={inspectingCustom}
                onClick={() => setManualModalOpen(false)}
              >
                关闭
              </button>
            </footer>
          </div>
        </div>
      )}

      {flowTarget && (
        <MigrationFlowModal
          key={
            flowTarget.mode === 'migrate'
              ? `migrate:${flowTarget.candidate.sourcePath}`
              : `restore:${flowTarget.entry.record.id}`
          }
          target={flowTarget}
          defaultMigrationRoot={settings.defaultMigrationRoot}
          onClose={() => setFlowTarget(null)}
          onSuccess={handleFlowSuccess}
          onOpenDiskSmart={onOpenDiskSmart}
          onNotify={onNotify}
          onUacCancelled={() => {
            setFlowTarget(null);
            onNotify({ type: 'info', message: '已取消管理员授权，原目录未做任何改动' });
          }}
        />
      )}

      {orphanTarget && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!removingOrphan) setOrphanTarget(null);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="orphan-remove-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="orphan-remove-title" className="text-base font-semibold">
                  清理无效迁移记录
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  仅移除账本中的异常条目「{orphanTarget.record.appName}」，不会删除目标盘上仍存在的真实文件。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={removingOrphan}
                onClick={() => setOrphanTarget(null)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              <div className="rounded-card border border-line px-3.5 py-2.5 text-muted">
                {orphanTarget.detail || '检测到原联接点或目标目录状态异常。'}
              </div>

              {(orphanTarget.status === 'targetMissing' ||
                orphanTarget.status === 'targetMismatch' ||
                orphanTarget.actualJunctionTarget !== null) && (
                <>
                  <label className="flex cursor-pointer items-center gap-2.5 text-fg">
                    <Checkbox
                      checked={removeDanglingJunction}
                      label="同时移除悬空联接点"
                      onChange={setRemoveDanglingJunction}
                    />
                    <span>同时移除原路径处的悬空联接点</span>
                  </label>
                  {removeDanglingJunction &&
                    (Boolean(orphanTarget.record.requiresAdmin) ||
                      isAdminProtectedPath(orphanTarget.record.sourcePath)) && (
                      <div className="flex items-start gap-2 rounded-card border border-line bg-hover/40 px-3 py-2 text-muted">
                        <Shield size={13} className="mt-0.5 shrink-0 text-accent" />
                        <span>
                          移除系统受保护目录中的悬空联接点将请求一次 Windows UAC 确认。
                        </span>
                      </div>
                    )}
                </>
              )}
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={removingOrphan}
                onClick={() => setOrphanTarget(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={removingOrphan}
                onClick={() => void handleConfirmRemoveOrphan()}
              >
                {removingOrphan && <LoaderCircle size={13} className="animate-spin" />}
                确认清理
              </button>
            </footer>
          </div>
        </div>
      )}

      {guideTargetPath && (
        <HeavyStorageGuideModal
          targetPath={guideTargetPath}
          onClose={() => setGuideTargetPath(null)}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}
