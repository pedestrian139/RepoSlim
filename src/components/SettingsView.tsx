import { useCallback, useEffect, useMemo, useState, type KeyboardEvent, type ReactNode } from 'react';
import {
  ArrowDownWideNarrow,
  Check,
  Copy,
  Database,
  ExternalLink,
  EyeOff,
  FolderOpen,
  FolderSync,
  Layers,
  LoaderCircle,
  Lock,
  Monitor,
  Moon,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import pkg from '../../package.json';
import { formatTimestamp, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { formatJournalRecoveryMessage, normalizeWinPath } from '../lib/migrator';
import {
  MAX_INACTIVE_DAYS,
  MIN_INACTIVE_DAYS,
  type AppSettings,
  type DefaultViewMode,
  type StartupPathBehavior,
  type ThemeMode,
} from '../lib/settings';
import {
  checkAndRecoverMigrationJournal,
  clearAuditLogs,
  getAuditLogs,
  openAppDataDir,
  pickDirectory,
} from '../lib/tauri';
import type { IgnoredProjectEntry, RuntimeOS } from '../types/contract';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { RulesView } from './RulesView';
import { Segmented } from './Segmented';

export type SettingsTab = 'general' | 'rules' | 'ignored' | 'data';

const INACTIVE_DAY_PRESETS = [7, 14, 30, 60, 90] as const;
const MAX_AUDIT_LOGS = 200;
const REPO_URL = 'https://github.com/reposlim/reposlim';
const RELEASES_URL = 'https://github.com/reposlim/reposlim/releases';

function platformLabel(os: RuntimeOS): string {
  switch (os) {
    case 'macos':
      return 'macOS';
    case 'linux':
      return 'Linux';
    default:
      return 'Windows';
  }
}

type Props = {
  os: RuntimeOS;
  activeTab: SettingsTab;
  onTabChange: (tab: SettingsTab) => void;
  settings: AppSettings;
  pathHistoryCount: number;
  ignoredProjects: IgnoredProjectEntry[];
  migratedCount: number;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onResetSettings: () => void;
  onClearPathHistory: () => void;
  onLogsCleared: () => void;
  onRestoreIgnoredProjects: (paths: string[]) => Promise<IgnoredProjectEntry[]>;
  onOpenMigratedList: () => void;
  onRefreshMigratedCount: () => Promise<void>;
  onNotify: (input: ToastInput) => void;
};

export function SettingsView({
  os,
  activeTab,
  onTabChange,
  settings,
  pathHistoryCount,
  ignoredProjects,
  migratedCount,
  onUpdateSettings,
  onResetSettings,
  onClearPathHistory,
  onLogsCleared,
  onRestoreIgnoredProjects,
  onOpenMigratedList,
  onRefreshMigratedCount,
  onNotify,
}: Props) {
  const tab = activeTab;
  const isWindows = os === 'windows';

  const [daysInput, setDaysInput] = useState(() => String(settings.inactiveDaysThreshold));
  const [auditCount, setAuditCount] = useState<number | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [openingDataDir, setOpeningDataDir] = useState(false);
  const [clearingLogs, setClearingLogs] = useState(false);
  const [confirmClearLogs, setConfirmClearLogs] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [copiedKey, setCopiedKey] = useState<'repo' | 'releases' | null>(null);
  const [selectedIgnored, setSelectedIgnored] = useState<Set<string>>(new Set());
  const [ignoreQuery, setIgnoreQuery] = useState('');
  const [restoring, setRestoring] = useState(false);
  const [restoringSinglePath, setRestoringSinglePath] = useState<string | null>(null);
  const [pickingMigrationRoot, setPickingMigrationRoot] = useState(false);
  const [checkingJournal, setCheckingJournal] = useState(false);

  useEffect(() => {
    setDaysInput(String(settings.inactiveDaysThreshold));
  }, [settings.inactiveDaysThreshold]);

  useEffect(() => {
    setConfirmClearLogs(false);
    setConfirmReset(false);
  }, [tab]);

  useEffect(() => {
    const valid = new Set(ignoredProjects.map((e) => e.projectPath));
    setSelectedIgnored((prev) => {
      let changed = false;
      const next = new Set<string>();
      for (const p of prev) {
        if (valid.has(p)) next.add(p);
        else changed = true;
      }
      return changed ? next : prev;
    });
    if (ignoredProjects.length <= 5) {
      setIgnoreQuery('');
    }
  }, [ignoredProjects]);

  const showIgnoreSearch = ignoredProjects.length > 5;

  const filteredIgnored = useMemo(() => {
    const q = ignoreQuery.trim().toLowerCase();
    if (!showIgnoreSearch || !q) return ignoredProjects;
    return ignoredProjects.filter(
      (entry) =>
        entry.projectName.toLowerCase().includes(q) ||
        stripExtendedPrefix(entry.projectPath).toLowerCase().includes(q),
    );
  }, [ignoredProjects, ignoreQuery, showIgnoreSearch]);

  const visibleIgnoredPaths = useMemo(
    () => filteredIgnored.map((entry) => entry.projectPath),
    [filteredIgnored],
  );

  const selectedVisibleCount = useMemo(
    () => visibleIgnoredPaths.filter((p) => selectedIgnored.has(p)).length,
    [visibleIgnoredPaths, selectedIgnored],
  );

  const allVisibleSelected =
    visibleIgnoredPaths.length > 0 && selectedVisibleCount === visibleIgnoredPaths.length;
  const someVisibleSelected = selectedVisibleCount > 0 && !allVisibleSelected;

  const refreshAuditCount = useCallback(async () => {
    setAuditLoading(true);
    try {
      const logs = await getAuditLogs(MAX_AUDIT_LOGS);
      setAuditCount(logs.length);
    } catch {
      setAuditCount(null);
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab !== 'data') return;
    void refreshAuditCount();
  }, [tab, refreshAuditCount]);

  function commitDaysInput() {
    const trimmed = daysInput.trim();
    const parsed = Number.parseInt(trimmed, 10);
    if (!trimmed || Number.isNaN(parsed)) {
      setDaysInput(String(settings.inactiveDaysThreshold));
      return;
    }
    const clamped = Math.min(MAX_INACTIVE_DAYS, Math.max(MIN_INACTIVE_DAYS, parsed));
    setDaysInput(String(clamped));
    if (clamped !== settings.inactiveDaysThreshold) {
      onUpdateSettings({ inactiveDaysThreshold: clamped });
    }
  }

  function handleDaysKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter') {
      e.currentTarget.blur();
      commitDaysInput();
    }
  }

  function handleClearHistory() {
    if (pathHistoryCount === 0) return;
    onClearPathHistory();
    onNotify({ type: 'success', message: '已清除全部路径历史' });
  }

  async function handleOpenDataDir() {
    if (openingDataDir) return;
    setOpeningDataDir(true);
    try {
      await openAppDataDir();
    } catch (e) {
      onNotify({
        type: 'error',
        message: `无法打开本地数据目录：${toErrorMessage(e)}`,
      });
    } finally {
      setOpeningDataDir(false);
    }
  }

  async function handleConfirmClearLogs() {
    if (clearingLogs) return;
    setClearingLogs(true);
    try {
      await clearAuditLogs();
      setAuditCount(0);
      setConfirmClearLogs(false);
      onLogsCleared();
      onNotify({ type: 'success', message: '已清空本地清理日志' });
    } catch (e) {
      onNotify({
        type: 'error',
        message: `清空清理日志失败：${toErrorMessage(e)}`,
      });
    } finally {
      setClearingLogs(false);
    }
  }

  function handleConfirmReset() {
    onResetSettings();
    setConfirmReset(false);
    onNotify({
      type: 'success',
      message: '已恢复默认设置，已迁移账本、忽略清单与清理日志均已保留',
    });
  }

  async function handlePickDefaultMigrationRoot() {
    if (pickingMigrationRoot) return;
    setPickingMigrationRoot(true);
    try {
      const picked = await pickDirectory({
        title: '选择默认软件搬家存放目录',
        defaultPath: settings.defaultMigrationRoot || undefined,
      });
      if (!picked) return;
      const normalized = normalizeWinPath(picked);
      onUpdateSettings({ defaultMigrationRoot: normalized });
      onNotify({ type: 'success', message: `已设置默认搬家目录：${normalized}` });
    } catch (e) {
      onNotify({ type: 'error', message: `选择搬家目录失败：${toErrorMessage(e)}` });
    } finally {
      setPickingMigrationRoot(false);
    }
  }

  function handleResetDefaultMigrationRoot() {
    if (!settings.defaultMigrationRoot) return;
    onUpdateSettings({ defaultMigrationRoot: '' });
    onNotify({
      type: 'success',
      message: '已恢复为自动派生目标盘下的 RepoSlim-Moved',
    });
  }

  function handleRelockAdvancedMigration() {
    if (!settings.advancedMigrationAccepted) return;
    onUpdateSettings({ advancedMigrationAccepted: false });
    onNotify({
      type: 'success',
      message: '已重新锁定高阶迁移，下次进入需重新确认安全条款',
    });
  }

  async function handleCheckMigrationJournal() {
    if (checkingJournal) return;
    setCheckingJournal(true);
    try {
      const report = await checkAndRecoverMigrationJournal();
      if (report) {
        onNotify({
          type: 'warning',
          message: formatJournalRecoveryMessage(report),
        });
        await onRefreshMigratedCount();
      } else {
        onNotify({
          type: 'success',
          message: '事务日志检查完成，未发现残留的未完成迁移事务',
        });
      }
    } catch (e) {
      onNotify({
        type: 'error',
        message: `检查残留事务失败：${toErrorMessage(e)}`,
      });
    } finally {
      setCheckingJournal(false);
    }
  }

  async function handleCopyUrl(key: 'repo' | 'releases', url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch (e) {
      onNotify({
        type: 'warning',
        message: `复制链接失败：${toErrorMessage(e)}`,
      });
    }
  }

  function handleToggleSelectAllVisible(next: boolean) {
    setSelectedIgnored((prev) => {
      const updated = new Set(prev);
      for (const path of visibleIgnoredPaths) {
        if (next) updated.add(path);
        else updated.delete(path);
      }
      return updated;
    });
  }

  function handleToggleSelectIgnored(projectPath: string, next: boolean) {
    setSelectedIgnored((prev) => {
      const updated = new Set(prev);
      if (next) updated.add(projectPath);
      else updated.delete(projectPath);
      return updated;
    });
  }

  async function handleRestoreIgnored(paths: string[], singlePath?: string) {
    if (paths.length === 0 || restoring) return;
    setRestoring(true);
    setRestoringSinglePath(singlePath ?? null);
    try {
      await onRestoreIgnoredProjects(paths);
      const restoredSet = new Set(paths);
      setSelectedIgnored((prev) => {
        const next = new Set(prev);
        for (const p of restoredSet) next.delete(p);
        return next;
      });
      onNotify({
        type: 'success',
        message: `已恢复 ${paths.length} 个项目，下次扫描时生效`,
      });
    } catch (e) {
      onNotify({
        type: 'error',
        message: `恢复忽略项目失败：${toErrorMessage(e)}`,
      });
    } finally {
      setRestoring(false);
      setRestoringSinglePath(null);
    }
  }

  const tabs: { value: SettingsTab; label: string; icon: ReactNode; badge?: number }[] = [
    { value: 'general', label: '常规与外观', icon: <SlidersHorizontal size={13} /> },
    { value: 'rules', label: '清理与安全规则', icon: <ShieldCheck size={13} /> },
    {
      value: 'ignored',
      label: '忽略与恢复',
      icon: <EyeOff size={13} />,
      badge: ignoredProjects.length > 0 ? ignoredProjects.length : undefined,
    },
    { value: 'data', label: '数据与关于', icon: <Database size={13} /> },
  ];

  return (
    <div className="rs-page h-full overflow-y-auto">
      <header className="mb-4">
        <h1 className="text-xl font-semibold">设置</h1>
        <p className="mt-1 text-sm text-muted">管理外观偏好、清理安全规则、忽略列表与本地数据</p>
      </header>

      <div className="mb-5 overflow-x-auto pb-0.5">
        <div className="rs-seg" role="group" aria-label="设置分区">
          {tabs.map((item) => (
            <button
              key={item.value}
              type="button"
              aria-pressed={tab === item.value}
              onClick={() => onTabChange(item.value)}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.badge !== undefined && (
                <span className="rs-tab-badge tabular-nums">{item.badge}</span>
              )}
            </button>
          ))}
        </div>
      </div>

      {tab === 'general' && (
        <div className="flex flex-col gap-4">
          <section className="rs-card divide-y divide-line overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="font-medium">主题模式</div>
                <div className="mt-0.5 text-xs text-muted">
                  选择应用外观主题，或自动跟随系统深浅色切换
                </div>
              </div>
              <Segmented<ThemeMode>
                label="主题模式"
                value={settings.themeMode}
                onChange={(themeMode) => onUpdateSettings({ themeMode })}
                options={[
                  { value: 'system', label: '跟随系统', icon: <Monitor size={13} /> },
                  { value: 'light', label: '浅色', icon: <Sun size={13} /> },
                  { value: 'dark', label: '深色', icon: <Moon size={13} /> },
                ]}
              />
            </div>

            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">智能勾选未活跃阈值</div>
                  <div className="mt-0.5 text-xs text-muted">
                    扫描结果中源码超过该天数未修改的项目，将命中「智能勾选未活跃」一键筛选（1–365 天）。
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1" role="group" aria-label="快捷天数档位">
                    {INACTIVE_DAY_PRESETS.map((days) => {
                      const active = settings.inactiveDaysThreshold === days;
                      return (
                        <button
                          key={days}
                          type="button"
                          className={`rs-btn rs-btn-sm tabular-nums ${active ? 'rs-btn-primary' : ''}`}
                          aria-pressed={active}
                          onClick={() => onUpdateSettings({ inactiveDaysThreshold: days })}
                        >
                          {days} 天
                        </button>
                      );
                    })}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="number"
                      min={MIN_INACTIVE_DAYS}
                      max={MAX_INACTIVE_DAYS}
                      step={1}
                      aria-label="自定义未活跃天数"
                      className="rs-input w-20 text-center tabular-nums"
                      value={daysInput}
                      onChange={(e) => setDaysInput(e.target.value)}
                      onBlur={commitDaysInput}
                      onKeyDown={handleDaysKeyDown}
                    />
                    <span className="text-xs text-muted">天</span>
                  </div>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="font-medium">启动默认行为</div>
                <div className="mt-0.5 text-xs text-muted">
                  应用首次打开时的地址栏初始状态（仅自动填入路径，不自动触发扫描）
                </div>
              </div>
              <Segmented<StartupPathBehavior>
                label="启动默认行为"
                value={settings.startupPathBehavior}
                onChange={(startupPathBehavior) => onUpdateSettings({ startupPathBehavior })}
                options={[
                  { value: 'last', label: '自动填入上次扫描路径' },
                  { value: 'empty', label: '保持空白' },
                ]}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="font-medium">扫描默认视图</div>
                <div className="mt-0.5 text-xs text-muted">
                  启动后扫描清理页面的默认结果分组方式
                </div>
              </div>
              <Segmented<DefaultViewMode>
                label="扫描默认视图"
                value={settings.defaultViewMode}
                onChange={(defaultViewMode) => onUpdateSettings({ defaultViewMode })}
                options={[
                  { value: 'project', label: '按项目', icon: <Layers size={13} /> },
                  { value: 'size', label: '按体积', icon: <ArrowDownWideNarrow size={13} /> },
                ]}
              />
            </div>
          </section>

          <section className="rs-card flex flex-wrap items-center justify-between gap-4 px-5 py-4">
            <div className="min-w-0 flex-1">
              <div className="font-medium">路径历史管理</div>
              <div className="mt-0.5 text-xs text-muted tabular-nums">
                已记录 {pathHistoryCount} 条历史路径
              </div>
            </div>
            <button
              type="button"
              className="rs-btn"
              disabled={pathHistoryCount === 0}
              onClick={handleClearHistory}
            >
              <Trash2 size={14} />
              清除全部路径历史
            </button>
          </section>
        </div>
      )}

      {tab === 'rules' && (
        <div className="flex flex-col gap-5">
          <RulesView
            embedded
            defaultCleanMode={settings.defaultCleanMode}
            onDefaultCleanModeChange={(defaultCleanMode) => onUpdateSettings({ defaultCleanMode })}
            keepRustRelease={settings.keepRustRelease}
            onKeepRustReleaseChange={(keepRustRelease) => onUpdateSettings({ keepRustRelease })}
          />

          {isWindows && (
            <section className="rs-card divide-y divide-line overflow-hidden">
              <div className="flex items-center gap-2 px-5 py-3.5">
                <FolderSync size={16} className="text-accent" />
                <h2 className="text-sm font-semibold">软件搬家设置</h2>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">默认搬家存放目录</div>
                  <div className="mt-0.5 text-xs text-muted">
                    {settings.defaultMigrationRoot ? (
                      <span
                        className="block truncate font-mono text-fg"
                        title={stripExtendedPrefix(settings.defaultMigrationRoot)}
                      >
                        {stripExtendedPrefix(settings.defaultMigrationRoot)}
                      </span>
                    ) : (
                      <>
                        自动使用目标盘根目录下的 <code className="font-mono text-fg">RepoSlim-Moved</code>
                      </>
                    )}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    disabled={pickingMigrationRoot}
                    onClick={() => void handlePickDefaultMigrationRoot()}
                  >
                    {pickingMigrationRoot ? (
                      <LoaderCircle size={13} className="animate-spin" />
                    ) : (
                      <FolderOpen size={13} />
                    )}
                    选择目录
                  </button>
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    disabled={!settings.defaultMigrationRoot}
                    onClick={handleResetDefaultMigrationRoot}
                  >
                    恢复默认
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">高阶迁移安全闸门</span>
                    <span
                      className={`rs-pill ${
                        settings.advancedMigrationAccepted
                          ? 'bg-success/15 text-success'
                          : 'bg-hover text-muted'
                      }`}
                    >
                      {settings.advancedMigrationAccepted ? '已解锁' : '已锁定'}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs text-muted">
                    控制是否允许直接进入「软件搬家 → 高阶迁移」，重新锁定后下次进入需再次确认安全条款。
                  </div>
                </div>
                {settings.advancedMigrationAccepted && (
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm shrink-0"
                    onClick={handleRelockAdvancedMigration}
                  >
                    <Lock size={13} />
                    重新锁定
                  </button>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      {tab === 'ignored' &&
        (ignoredProjects.length === 0 ? (
          <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
            <EyeOff size={28} strokeWidth={1.5} className="text-muted" />
            <div className="text-sm font-medium">暂无永久忽略的项目</div>
            <p className="max-w-md text-xs leading-relaxed text-muted">
              在「扫描清理」页面悬停项目卡片并点击隐藏图标，或勾选条目后点击底部「永久忽略」，即可将项目加入此清单。
            </p>
          </section>
        ) : (
          <section className="rs-card overflow-hidden">
            <div className="flex flex-col gap-3 border-b border-line px-5 py-4">
              <p className="text-xs leading-relaxed text-muted">
                以下项目将在扫描时被自动跳过。恢复后，下次重新扫描对应工作区时将重新显示。
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-fg">
                  <Checkbox
                    checked={allVisibleSelected}
                    indeterminate={someVisibleSelected}
                    label="全选当前列表中的已忽略项目"
                    onChange={handleToggleSelectAllVisible}
                  />
                  <span>全选</span>
                </label>

                <span className="text-xs text-muted tabular-nums">
                  已选 <span className="font-medium text-fg">{selectedIgnored.size}</span> /{' '}
                  {ignoredProjects.length} 项
                </span>

                <div className="ml-auto flex flex-wrap items-center gap-2">
                  {showIgnoreSearch && (
                    <div className="relative">
                      <Search
                        size={13}
                        className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted"
                      />
                      <input
                        type="text"
                        value={ignoreQuery}
                        onChange={(e) => setIgnoreQuery(e.target.value)}
                        placeholder="按项目名或路径过滤…"
                        aria-label="按项目名或路径过滤已忽略项目"
                        className="rs-input w-56 pl-8 pr-7 text-xs"
                      />
                      {ignoreQuery && (
                        <button
                          type="button"
                          aria-label="清空搜索"
                          className="rs-icon-btn absolute right-1 top-1/2 -translate-y-1/2"
                          onClick={() => setIgnoreQuery('')}
                        >
                          <X size={12} />
                        </button>
                      )}
                    </div>
                  )}

                  <button
                    type="button"
                    className="rs-btn rs-btn-primary rs-btn-sm"
                    disabled={selectedIgnored.size === 0 || restoring}
                    onClick={() => void handleRestoreIgnored([...selectedIgnored])}
                  >
                    {restoring && restoringSinglePath === null ? (
                      <LoaderCircle size={13} className="animate-spin" />
                    ) : (
                      <RotateCcw size={13} />
                    )}
                    批量恢复
                  </button>
                </div>
              </div>
            </div>

            {filteredIgnored.length === 0 ? (
              <div className="flex flex-col items-center gap-2 px-5 py-8 text-center text-xs text-muted">
                <span>没有匹配「{ignoreQuery.trim()}」的已忽略项目</span>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  onClick={() => setIgnoreQuery('')}
                >
                  清空搜索
                </button>
              </div>
            ) : (
              <ul className="divide-y divide-line">
                {filteredIgnored.map((entry) => {
                  const displayPath = stripExtendedPrefix(entry.projectPath);
                  const checked = selectedIgnored.has(entry.projectPath);
                  const rowBusy = restoring && restoringSinglePath === entry.projectPath;
                  return (
                    <li
                      key={entry.projectPath}
                      className="flex items-center gap-3 px-5 py-3 transition-colors hover:bg-hover/60"
                    >
                      <Checkbox
                        checked={checked}
                        label={`选择已忽略项目 ${entry.projectName}`}
                        onChange={(next) => handleToggleSelectIgnored(entry.projectPath, next)}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                          <span className="truncate text-sm font-medium">{entry.projectName}</span>
                          <span className="text-[11px] text-muted tabular-nums">
                            忽略于 {formatTimestamp(entry.ignoredAt)}
                          </span>
                        </div>
                        <div
                          className="mt-0.5 truncate font-mono text-xs text-muted"
                          title={displayPath}
                        >
                          {displayPath}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="rs-btn rs-btn-sm shrink-0"
                        disabled={restoring}
                        onClick={() => void handleRestoreIgnored([entry.projectPath], entry.projectPath)}
                      >
                        {rowBusy ? (
                          <LoaderCircle size={12} className="animate-spin" />
                        ) : (
                          <RotateCcw size={12} />
                        )}
                        恢复
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        ))}

      {tab === 'data' && (
        <div className="flex flex-col gap-4">
          <section className="rs-card divide-y divide-line overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="font-medium">本地数据目录</div>
                <div className="mt-0.5 text-xs text-muted">
                  存放本地清理审计日志（<code className="font-mono text-fg">audit_logs.json</code>）与永久忽略清单（
                  <code className="font-mono text-fg">ignored_projects.json</code>）
                  {isWindows && (
                    <>
                      ，以及软件搬家账本（<code className="font-mono text-fg">migrations.json</code>）与事务日志（
                      <code className="font-mono text-fg">migration_journal.json</code>）
                    </>
                  )}
                </div>
              </div>
              <button
                type="button"
                className="rs-btn"
                disabled={openingDataDir}
                onClick={() => void handleOpenDataDir()}
              >
                {openingDataDir ? <LoaderCircle size={14} className="animate-spin" /> : <FolderOpen size={14} />}
                在文件管理器中打开
              </button>
            </div>

            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">清理日志管理</div>
                  <div className="mt-0.5 text-xs text-muted tabular-nums">
                    {auditLoading
                      ? '正在读取本地清理日志条数…'
                      : auditCount === null
                        ? `本地最多保留 ${MAX_AUDIT_LOGS} 条清理记录`
                        : `当前已保存 ${auditCount} 条清理日志（上限 ${MAX_AUDIT_LOGS} 条）`}
                  </div>
                </div>
                {!confirmClearLogs ? (
                  <button
                    type="button"
                    className="rs-btn text-danger"
                    disabled={clearingLogs || auditCount === 0}
                    onClick={() => setConfirmClearLogs(true)}
                  >
                    <Trash2 size={14} />
                    清空本地清理日志
                  </button>
                ) : (
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-danger">确认永久清空全部本地日志？</span>
                    <button
                      type="button"
                      className="rs-btn rs-btn-sm"
                      disabled={clearingLogs}
                      onClick={() => setConfirmClearLogs(false)}
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      className="rs-btn rs-btn-danger rs-btn-sm"
                      disabled={clearingLogs}
                      onClick={() => void handleConfirmClearLogs()}
                    >
                      {clearingLogs && <LoaderCircle size={13} className="animate-spin" />}
                      确认清空
                    </button>
                  </div>
                )}
              </div>
            </div>

            {isWindows && (
              <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">软件搬家账本与事务自检</div>
                  <div className="mt-0.5 text-xs text-muted tabular-nums">
                    当前共有 <span className="font-medium text-fg">{migratedCount}</span> 条已迁移记录，可跳转查看或手动排查异常退出残留事务。
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    onClick={onOpenMigratedList}
                  >
                    <FolderSync size={13} />
                    前往已迁移
                  </button>
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    disabled={checkingJournal}
                    onClick={() => void handleCheckMigrationJournal()}
                  >
                    {checkingJournal ? (
                      <LoaderCircle size={13} className="animate-spin" />
                    ) : (
                      <ShieldCheck size={13} />
                    )}
                    检查残留事务
                  </button>
                </div>
              </div>
            )}

            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">重置默认设置</div>
                  <div className="mt-0.5 text-xs text-muted">
                    恢复主题、未活跃阈值、启动行为、默认视图与默认清理模式为出厂配置。不会删除已迁移账本、忽略清单与清理日志。
                  </div>
                </div>
                {!confirmReset ? (
                  <button
                    type="button"
                    className="rs-btn"
                    onClick={() => setConfirmReset(true)}
                  >
                    <RotateCcw size={14} />
                    重置默认设置
                  </button>
                ) : (
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted">确认恢复默认设置？</span>
                    <button
                      type="button"
                      className="rs-btn rs-btn-sm"
                      onClick={() => setConfirmReset(false)}
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      className="rs-btn rs-btn-danger rs-btn-sm"
                      onClick={handleConfirmReset}
                    >
                      确认重置
                    </button>
                  </div>
                )}
              </div>
            </div>
          </section>

          <section className="rs-card divide-y divide-line overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="flex items-center gap-3">
                <span className="grid size-8 place-items-center rounded-md bg-coral text-sm font-bold text-white">
                  R
                </span>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-coral">RepoSlim</span>
                    <span className="rs-pill bg-hover text-muted tabular-nums">v{pkg.version}</span>
                  </div>
                  <div className="mt-0.5 text-xs text-muted">
                    跨平台开发者磁盘清理工具 · 当前运行平台：{platformLabel(os)}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs">
              <div className="min-w-0 flex-1">
                <div className="text-muted">GitHub 仓库</div>
                <a
                  href={REPO_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-0.5 inline-flex items-center gap-1 font-mono text-fg hover:text-accent hover:underline"
                >
                  {REPO_URL}
                  <ExternalLink size={12} />
                </a>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => void handleCopyUrl('repo', REPO_URL)}
              >
                {copiedKey === 'repo' ? <Check size={13} className="text-success" /> : <Copy size={13} />}
                {copiedKey === 'repo' ? '已复制' : '复制链接'}
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs">
              <div className="min-w-0 flex-1">
                <div className="text-muted">版本发布（Releases）</div>
                <a
                  href={RELEASES_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-0.5 inline-flex items-center gap-1 font-mono text-fg hover:text-accent hover:underline"
                >
                  {RELEASES_URL}
                  <ExternalLink size={12} />
                </a>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => void handleCopyUrl('releases', RELEASES_URL)}
              >
                {copiedKey === 'releases' ? <Check size={13} className="text-success" /> : <Copy size={13} />}
                {copiedKey === 'releases' ? '已复制' : '复制链接'}
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
