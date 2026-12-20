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
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { formatBytes, formatTimestamp, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import type { AppSettings } from '../lib/settings';
import {
  inspectCustomMigrationTarget,
  isUserCancelledUacError,
  listMigratedRecords,
  openInFileManager,
  pickDirectory,
  removeOrphanMigrationRecord,
  scanAdvancedMigrationTargets,
  scanCommonMigrationTargets,
} from '../lib/tauri';
import type {
  MigrationCandidate,
  MigrationHealthEntry,
  MigrationHealthStatus,
} from '../types/contract';
import { AdvancedMigrationGateModal } from './AdvancedMigrationGateModal';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { MigrationFlowModal, type MigrationFlowTarget } from './MigrationFlowModal';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

export type MigratorTab = 'common' | 'advanced' | 'migrated';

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
  onNotify: (input: ToastInput) => void;
};

function isAdminProtectedPath(path: string): boolean {
  const normalized = stripExtendedPrefix(path).replace(/\//g, '\\').toLowerCase();
  return /^[a-z]:\\(program files( \(x86\))?|programdata)(\\|$)/i.test(normalized);
}

function candidateStatusBadge(item: MigrationCandidate): {
  label: string;
  className: string;
} {
  if (item.alreadyMigrated) {
    return { label: '已迁移', className: 'bg-accent/15 text-accent' };
  }
  if (item.riskLevel === 'blocked') {
    return { label: '不可迁移', className: 'bg-danger/15 text-danger' };
  }
  if (item.riskLevel === 'caution') {
    return { label: '注意', className: 'bg-warn/15 text-warn' };
  }
  return { label: '推荐迁移', className: 'bg-success/15 text-success' };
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
  onUpdateSettings,
  migratedCount,
  onMigratedCountChange,
  pendingMigratePath,
  onConsumePendingMigratePath,
  onNotify,
}: Props) {
  const [gateOpen, setGateOpen] = useState(false);

  // Tab 1: common targets
  const [commonItems, setCommonItems] = useState<MigrationCandidate[]>([]);
  const [commonLoaded, setCommonLoaded] = useState(false);
  const [commonLoading, setCommonLoading] = useState(false);
  const [commonError, setCommonError] = useState<string | null>(null);

  // Tab 2: advanced targets + custom target
  const [advancedItems, setAdvancedItems] = useState<MigrationCandidate[]>([]);
  const [advancedLoaded, setAdvancedLoaded] = useState(false);
  const [advancedLoading, setAdvancedLoading] = useState(false);
  const [advancedError, setAdvancedError] = useState<string | null>(null);
  const [advancedQuery, setAdvancedQuery] = useState('');
  const [hideBlocked, setHideBlocked] = useState(true);
  const [customSourcePath, setCustomSourcePath] = useState('');
  const [customCandidate, setCustomCandidate] = useState<MigrationCandidate | null>(null);
  const [inspectingCustom, setInspectingCustom] = useState(false);

  // Tab 3: migrated records
  const [migratedItems, setMigratedItems] = useState<MigrationHealthEntry[]>([]);
  const [migratedLoading, setMigratedLoading] = useState(false);
  const [migratedError, setMigratedError] = useState<string | null>(null);

  // Active flow & orphan removal modal
  const [flowTarget, setFlowTarget] = useState<MigrationFlowTarget | null>(null);
  const [orphanTarget, setOrphanTarget] = useState<MigrationHealthEntry | null>(null);
  const [removeDanglingJunction, setRemoveDanglingJunction] = useState(true);
  const [removingOrphan, setRemovingOrphan] = useState(false);

  const commonTriggeredRef = useRef(false);
  const advancedTriggeredRef = useRef(false);
  const migratedSeqRef = useRef(0);
  const removingOrphanRef = useRef(false);

  const openFlowTarget = useCallback((next: MigrationFlowTarget) => {
    setFlowTarget((prev) => (prev !== null ? prev : next));
  }, []);

  const loadCommon = useCallback(async () => {
    commonTriggeredRef.current = true;
    setCommonLoading(true);
    setCommonError(null);
    try {
      const items = await scanCommonMigrationTargets();
      setCommonItems(items);
      setCommonLoaded(true);
    } catch (e) {
      setCommonError(toErrorMessage(e));
    } finally {
      setCommonLoading(false);
    }
  }, []);

  const loadAdvanced = useCallback(async () => {
    advancedTriggeredRef.current = true;
    setAdvancedLoading(true);
    setAdvancedError(null);
    try {
      const items = await scanAdvancedMigrationTargets();
      setAdvancedItems(items);
      setAdvancedLoaded(true);
    } catch (e) {
      setAdvancedError(toErrorMessage(e));
    } finally {
      setAdvancedLoading(false);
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
    } catch (e) {
      if (seq !== migratedSeqRef.current) return;
      setMigratedError(toErrorMessage(e));
    } finally {
      if (seq === migratedSeqRef.current) {
        setMigratedLoading(false);
      }
    }
  }, [onMigratedCountChange]);

  // Prefill source path when jumped from Space Analyzer; never auto-start migration.
  useEffect(() => {
    if (!pendingMigratePath) return;
    const cleaned = stripExtendedPrefix(pendingMigratePath).trim();
    if (cleaned) {
      setCustomSourcePath(cleaned);
      setCustomCandidate(null);
      if (settings.advancedMigrationAccepted && activeTab !== 'advanced') {
        onTabChange('advanced');
      }
    }
    onConsumePendingMigratePath?.();
  }, [
    pendingMigratePath,
    onConsumePendingMigratePath,
    settings.advancedMigrationAccepted,
    activeTab,
    onTabChange,
  ]);

  // If advanced gate is relocked from Settings while on advanced tab, fall back to common.
  useEffect(() => {
    if (activeTab === 'advanced' && !settings.advancedMigrationAccepted) {
      onTabChange('common');
    }
  }, [activeTab, settings.advancedMigrationAccepted, onTabChange]);

  // Load current tab data lazily on active visit (no auto-retry loop after failure).
  useEffect(() => {
    if (!active) return;
    if (activeTab === 'common' && !commonLoaded && !commonTriggeredRef.current) {
      commonTriggeredRef.current = true;
      void loadCommon();
    } else if (
      activeTab === 'advanced' &&
      settings.advancedMigrationAccepted &&
      !advancedLoaded &&
      !advancedTriggeredRef.current
    ) {
      advancedTriggeredRef.current = true;
      void loadAdvanced();
    } else if (activeTab === 'migrated') {
      void loadMigrated();
    }
  }, [
    active,
    activeTab,
    commonLoaded,
    advancedLoaded,
    settings.advancedMigrationAccepted,
    loadCommon,
    loadAdvanced,
    loadMigrated,
  ]);

  function handleTabSelect(next: MigratorTab) {
    if (next === 'advanced' && !settings.advancedMigrationAccepted) {
      setGateOpen(true);
      return;
    }
    onTabChange(next);
  }

  function handleRefreshCurrentTab() {
    if (activeTab === 'common') {
      void loadCommon();
    } else if (activeTab === 'advanced') {
      void loadAdvanced();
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

  async function handleInspectCustomPath(rawPath: string) {
    const trimmed = rawPath.trim();
    if (!trimmed || inspectingCustom) return;
    setInspectingCustom(true);
    try {
      const inspected = await inspectCustomMigrationTarget(trimmed);
      setCustomCandidate(inspected);
    } catch (e) {
      onNotify({ type: 'error', message: `自定义目录体检失败：${toErrorMessage(e)}` });
    } finally {
      setInspectingCustom(false);
    }
  }

  async function handlePickCustomTarget() {
    if (inspectingCustom) return;
    setInspectingCustom(true);
    try {
      const picked = await pickDirectory({ title: '选择要搬家的本地软件目录' });
      if (!picked) return;
      setCustomSourcePath(stripExtendedPrefix(picked));
      const inspected = await inspectCustomMigrationTarget(picked);
      setCustomCandidate(inspected);
    } catch (e) {
      onNotify({ type: 'error', message: `自定义目录体检失败：${toErrorMessage(e)}` });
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
    if (commonLoaded) void loadCommon();
    if (advancedLoaded && settings.advancedMigrationAccepted) void loadAdvanced();
    if (completedSource && customCandidate?.sourcePath === completedSource) {
      setCustomCandidate(null);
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
      if (commonLoaded) void loadCommon();
      if (advancedLoaded && settings.advancedMigrationAccepted) void loadAdvanced();
    } catch (e) {
      const msg = toErrorMessage(e);
      if (isUserCancelledUacError(msg)) {
        setOrphanTarget(null);
        onNotify({ type: 'info', message: '已取消管理员授权' });
      } else {
        onNotify({ type: 'error', message: `清理无效记录失败：${msg}` });
      }
    } finally {
      removingOrphanRef.current = false;
      setRemovingOrphan(false);
    }
  }

  const commonGroups = useMemo(() => {
    const social = commonItems.filter((i) => i.category === 'social');
    const userApp = commonItems.filter((i) => i.category === 'userApp');
    const others = commonItems.filter(
      (i) => i.category !== 'social' && i.category !== 'userApp',
    );
    return [
      { key: 'social', title: '社交与办公数据', items: social },
      { key: 'userApp', title: '用户目录软件与游戏', items: userApp },
      ...(others.length > 0 ? [{ key: 'other', title: '其他常用软件', items: others }] : []),
    ].filter((g) => g.items.length > 0);
  }, [commonItems]);

  const filteredAdvanced = useMemo(() => {
    const q = advancedQuery.trim().toLowerCase();
    const byQuery = q
      ? advancedItems.filter(
          (i) =>
            i.name.toLowerCase().includes(q) ||
            stripExtendedPrefix(i.sourcePath).toLowerCase().includes(q),
        )
      : advancedItems;
    const blockedCount = byQuery.filter((i) => i.riskLevel === 'blocked').length;
    const visible = hideBlocked ? byQuery.filter((i) => i.riskLevel !== 'blocked') : byQuery;
    return {
      devCache: visible.filter((i) => i.category === 'devCache'),
      win32Apps: visible.filter((i) => i.category !== 'devCache'),
      blockedCount,
      totalMatched: byQuery.length,
    };
  }, [advancedItems, advancedQuery, hideBlocked]);

  const refreshing =
    (activeTab === 'common' && commonLoading) ||
    (activeTab === 'advanced' && advancedLoading) ||
    (activeTab === 'migrated' && migratedLoading);

  function renderCandidateCard(item: MigrationCandidate, options?: { muted?: boolean }) {
    const displayPath = stripExtendedPrefix(item.sourcePath);
    const badge = candidateStatusBadge(item);
    const isBlocked = item.riskLevel === 'blocked';
    const disabled = isBlocked || item.alreadyMigrated;

    let actionHint: string | undefined;
    if (item.alreadyMigrated) actionHint = '该项目已迁移，可在「已迁移」标签中管理或回迁';
    else if (isBlocked) actionHint = item.blockReason || '当前不可迁移';
    else if (item.requiresAdmin) actionHint = '位于系统受保护目录，迁移时将弹出一次 Windows UAC 确认框';

    return (
      <div
        key={item.id}
        className={`rs-project-card rs-card flex items-center gap-3 px-4 py-3 ${
          options?.muted || isBlocked ? 'opacity-75' : ''
        }`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="truncate text-sm font-medium">{item.name}</span>
            <span className={`rs-pill ${badge.className}`}>{badge.label}</span>
            {item.requiresAdmin && !isBlocked && (
              <span className="rs-pill bg-warn/15 text-warn">
                <Shield size={10} />
                需管理员权限
              </span>
            )}
          </div>
          <div className="mt-1 truncate font-mono text-xs text-muted" title={displayPath}>
            {displayPath}
          </div>
          {(item.blockReason || item.warningNote) && (
            <div
              className={`mt-1 text-xs ${
                isBlocked ? 'text-danger' : item.riskLevel === 'caution' ? 'text-warn' : 'text-muted'
              }`}
            >
              {item.blockReason || item.warningNote}
            </div>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <span className="text-xs font-medium tabular-nums text-fg">
            {formatBytes(item.sizeBytes)}
          </span>
          <button
            type="button"
            className="rs-icon-btn rs-card-hover-actions"
            title="打开文件夹"
            aria-label={`打开 ${item.name} 所在文件夹`}
            onClick={() => void handleOpenFolder(item.sourcePath)}
          >
            <FolderOpen size={14} />
          </button>
          <button
            type="button"
            className="rs-btn rs-btn-sm rs-btn-primary"
            disabled={disabled}
            title={actionHint}
            onClick={() => openFlowTarget({ mode: 'migrate', candidate: item })}
          >
            {item.alreadyMigrated ? (
              '已迁移'
            ) : item.requiresAdmin && !isBlocked ? (
              <>
                <Shield size={12} />
                迁移（需管理员）
              </>
            ) : (
              '迁移'
            )}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="rs-page flex h-full flex-col overflow-hidden">
      <header className="mb-4 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">软件搬家</h1>
          <p className="mt-1 text-sm text-muted">
            基于 NTFS 目录联接的无损跨盘迁移，原软件快捷方式与配置保持不变
          </p>
        </div>
        <button
          type="button"
          className="rs-btn"
          disabled={refreshing}
          onClick={handleRefreshCurrentTab}
        >
          <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
          刷新扫描
        </button>
      </header>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Segmented<MigratorTab>
          label="软件搬家分区"
          value={activeTab}
          onChange={handleTabSelect}
          options={[
            { value: 'common', label: '常用软件' },
            { value: 'advanced', label: '高阶迁移' },
            { value: 'migrated', label: '已迁移', badge: migratedCount },
          ]}
        />
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto pr-1">
        {activeTab === 'common' && (
          <div className="flex flex-col gap-5 pb-4">
            {(customSourcePath || customCandidate) && (
              <section className="rs-card flex flex-col gap-3 px-4 py-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-medium">来自空间分析的待搬家目录</div>
                  <button
                    type="button"
                    className="rs-inline-link text-xs"
                    onClick={() => {
                      setCustomSourcePath('');
                      setCustomCandidate(null);
                    }}
                  >
                    清除
                  </button>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={customSourcePath}
                    onChange={(e) => setCustomSourcePath(e.target.value)}
                    placeholder="源目录路径"
                    aria-label="自定义源目录路径"
                    className="rs-input min-w-[220px] flex-1 font-mono text-xs"
                  />
                  <button
                    type="button"
                    className="rs-btn rs-btn-primary shrink-0"
                    disabled={inspectingCustom || !customSourcePath.trim()}
                    onClick={() => void handleInspectCustomPath(customSourcePath)}
                  >
                    {inspectingCustom ? (
                      <LoaderCircle size={14} className="animate-spin" />
                    ) : (
                      <FolderPlus size={14} />
                    )}
                    体检目录
                  </button>
                </div>
                {customCandidate && (
                  <div className="border-t border-line pt-3">
                    {renderCandidateCard(customCandidate)}
                  </div>
                )}
              </section>
            )}

            {commonError && (
              <Notice tone="danger" title="常用软件扫描失败">
                {commonError}
              </Notice>
            )}

            {commonLoading && !commonLoaded ? (
              <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
                <LoaderCircle size={16} className="animate-spin" />
                正在扫描常用软件与用户目录…
              </section>
            ) : commonGroups.length === 0 ? (
              <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
                <FolderSync size={28} strokeWidth={1.5} className="text-muted" />
                <div className="text-sm font-medium">未检测到可展示的常用软件目录</div>
                <p className="max-w-md text-xs text-muted">
                  您可以点击右上角「刷新扫描」，或切换至「高阶迁移」自定义选择需要搬家的文件夹。
                </p>
              </section>
            ) : (
              commonGroups.map((group) => (
                <section key={group.key} className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between px-0.5">
                    <h2 className="text-sm font-semibold">{group.title}</h2>
                    <span className="text-xs text-muted tabular-nums">{group.items.length} 项</span>
                  </div>
                  <div className="flex flex-col gap-2">
                    {group.items.map((item) => renderCandidateCard(item))}
                  </div>
                </section>
              ))
            )}
          </div>
        )}

        {activeTab === 'advanced' && settings.advancedMigrationAccepted && (
          <div className="flex flex-col gap-4 pb-4">
            <section className="rs-card flex flex-col gap-3 px-4 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium">选择自定义目录（绿色/免安装软件）</div>
                  <div className="mt-0.5 text-xs text-muted">
                    任意本地文件夹均可先进行安全红线、系统禁区与权限体检，再执行无损跨盘搬家。
                  </div>
                </div>
                <button
                  type="button"
                  className="rs-btn rs-btn-primary shrink-0"
                  disabled={inspectingCustom}
                  onClick={() => void handlePickCustomTarget()}
                >
                  {inspectingCustom ? (
                    <LoaderCircle size={14} className="animate-spin" />
                  ) : (
                    <FolderPlus size={14} />
                  )}
                  选择目录体检
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={customSourcePath}
                  onChange={(e) => setCustomSourcePath(e.target.value)}
                  placeholder="输入或预填要搬家的本地源目录路径…"
                  aria-label="自定义源目录路径"
                  className="rs-input min-w-[220px] flex-1 font-mono text-xs"
                />
                <button
                  type="button"
                  className="rs-btn shrink-0"
                  disabled={inspectingCustom || !customSourcePath.trim()}
                  onClick={() => void handleInspectCustomPath(customSourcePath)}
                >
                  体检目录
                </button>
              </div>

              {customCandidate && (
                <div className="flex flex-col gap-2 border-t border-line pt-3">
                  <div className="flex items-center justify-between text-xs text-muted">
                    <span>自定义目录体检结果</span>
                    <button
                      type="button"
                      className="rs-inline-link"
                      onClick={() => setCustomCandidate(null)}
                    >
                      清除结果
                    </button>
                  </div>
                  {renderCandidateCard(customCandidate)}
                </div>
              )}
            </section>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative min-w-[220px] flex-1 max-w-sm">
                <Search
                  size={13}
                  className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted"
                />
                <input
                  type="text"
                  value={advancedQuery}
                  onChange={(e) => setAdvancedQuery(e.target.value)}
                  placeholder="按名称或路径筛选…"
                  aria-label="筛选高阶迁移项"
                  className="rs-input w-full pl-8 pr-7 text-xs"
                />
                {advancedQuery && (
                  <button
                    type="button"
                    aria-label="清空筛选"
                    className="rs-icon-btn absolute right-1 top-1/2 -translate-y-1/2"
                    onClick={() => setAdvancedQuery('')}
                  >
                    <X size={12} />
                  </button>
                )}
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted">
                <Checkbox
                  checked={hideBlocked}
                  label="隐藏不可迁移项"
                  onChange={setHideBlocked}
                />
                <span>
                  隐藏不可迁移项
                  {filteredAdvanced.blockedCount > 0 ? `（${filteredAdvanced.blockedCount}）` : ''}
                </span>
              </label>
            </div>

            {advancedError && (
              <Notice tone="danger" title="高阶迁移扫描失败">
                {advancedError}
              </Notice>
            )}

            {advancedLoading && !advancedLoaded ? (
              <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
                <LoaderCircle size={16} className="animate-spin" />
                正在扫描开发者环境与已安装程序…
              </section>
            ) : (
              <>
                <section className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between px-0.5">
                    <h2 className="text-sm font-semibold">开发者环境大户</h2>
                    <span className="text-xs text-muted tabular-nums">
                      {filteredAdvanced.devCache.length} 项
                    </span>
                  </div>
                  {filteredAdvanced.devCache.length === 0 ? (
                    <div className="rs-card px-4 py-5 text-center text-xs text-muted">
                      暂无匹配的开发者环境大户目录
                    </div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {filteredAdvanced.devCache.map((item) =>
                        renderCandidateCard(item, { muted: item.riskLevel === 'blocked' }),
                      )}
                    </div>
                  )}
                </section>

                <section className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between px-0.5">
                    <h2 className="text-sm font-semibold">已安装 Win32 程序</h2>
                    <span className="text-xs text-muted tabular-nums">
                      {filteredAdvanced.win32Apps.length} 项
                    </span>
                  </div>
                  {filteredAdvanced.win32Apps.length === 0 ? (
                    <div className="rs-card px-4 py-5 text-center text-xs text-muted">
                      暂无匹配的已安装 Win32 程序
                    </div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {filteredAdvanced.win32Apps.map((item) =>
                        renderCandidateCard(item, { muted: item.riskLevel === 'blocked' }),
                      )}
                    </div>
                  )}
                </section>
              </>
            )}
          </div>
        )}

        {activeTab === 'migrated' && (
          <div className="flex flex-col gap-3 pb-4">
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
                  通过「常用软件」或「高阶迁移」完成跨盘搬家后，记录与健康巡检状态会统一保存在这里，随时支持一键无损回迁。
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
      </div>

      {gateOpen && (
        <AdvancedMigrationGateModal
          onCancel={() => setGateOpen(false)}
          onAccept={() => {
            onUpdateSettings({ advancedMigrationAccepted: true });
            setGateOpen(false);
            onTabChange('advanced');
            onNotify({ type: 'success', message: '已解锁高阶迁移功能' });
          }}
        />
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
          onNotify={onNotify}
          onUacCancelled={() => {
            setFlowTarget(null);
            onNotify({ type: 'info', message: '已取消管理员授权' });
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
    </div>
  );
}
