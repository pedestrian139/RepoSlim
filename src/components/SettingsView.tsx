import { useCallback, useEffect, useState, type KeyboardEvent } from 'react';
import {
  ArrowDownWideNarrow,
  Check,
  Copy,
  Database,
  ExternalLink,
  EyeOff,
  FolderOpen,
  Layers,
  LoaderCircle,
  Monitor,
  Moon,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Trash2,
} from 'lucide-react';
import pkg from '../../package.json';
import { toErrorMessage } from '../lib/format';
import {
  MAX_INACTIVE_DAYS,
  MIN_INACTIVE_DAYS,
  type AppSettings,
  type DefaultViewMode,
  type StartupPathBehavior,
  type ThemeMode,
} from '../lib/settings';
import { clearAuditLogs, getAuditLogs, openAppDataDir } from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';
import { Notice } from './Notice';
import { RulesView } from './RulesView';
import { Segmented } from './Segmented';

type SettingsTab = 'general' | 'rules' | 'ignored' | 'data';

type FeedbackNotice = {
  tone: 'info' | 'success' | 'warn' | 'danger';
  title: string;
  detail?: string;
};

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
  settings: AppSettings;
  pathHistoryCount: number;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onResetSettings: () => void;
  onClearPathHistory: () => void;
  onLogsCleared: () => void;
};

export function SettingsView({
  os,
  settings,
  pathHistoryCount,
  onUpdateSettings,
  onResetSettings,
  onClearPathHistory,
  onLogsCleared,
}: Props) {
  const [tab, setTab] = useState<SettingsTab>('general');
  const [notice, setNotice] = useState<FeedbackNotice | null>(null);

  const [daysInput, setDaysInput] = useState(() => String(settings.inactiveDaysThreshold));
  const [auditCount, setAuditCount] = useState<number | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [openingDataDir, setOpeningDataDir] = useState(false);
  const [clearingLogs, setClearingLogs] = useState(false);
  const [confirmClearLogs, setConfirmClearLogs] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [copiedKey, setCopiedKey] = useState<'repo' | 'releases' | null>(null);

  useEffect(() => {
    setDaysInput(String(settings.inactiveDaysThreshold));
  }, [settings.inactiveDaysThreshold]);

  useEffect(() => {
    setConfirmClearLogs(false);
    setConfirmReset(false);
  }, [tab]);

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
    setNotice({ tone: 'success', title: '已清除全部路径历史' });
  }

  async function handleOpenDataDir() {
    if (openingDataDir) return;
    setOpeningDataDir(true);
    setNotice(null);
    try {
      await openAppDataDir();
    } catch (e) {
      setNotice({
        tone: 'danger',
        title: '无法打开本地数据目录',
        detail: toErrorMessage(e),
      });
    } finally {
      setOpeningDataDir(false);
    }
  }

  async function handleConfirmClearLogs() {
    if (clearingLogs) return;
    setClearingLogs(true);
    setNotice(null);
    try {
      await clearAuditLogs();
      setAuditCount(0);
      setConfirmClearLogs(false);
      onLogsCleared();
      setNotice({ tone: 'success', title: '已清空本地清理日志' });
    } catch (e) {
      setNotice({
        tone: 'danger',
        title: '清空清理日志失败',
        detail: toErrorMessage(e),
      });
    } finally {
      setClearingLogs(false);
    }
  }

  function handleConfirmReset() {
    onResetSettings();
    setConfirmReset(false);
    setNotice({
      tone: 'success',
      title: '已恢复默认设置',
      detail: '外观与偏好设置已还原，已忽略项目与清理日志均已保留。',
    });
  }

  async function handleCopyUrl(key: 'repo' | 'releases', url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch (e) {
      setNotice({
        tone: 'warn',
        title: '复制链接失败',
        detail: toErrorMessage(e),
      });
    }
  }

  return (
    <div className="rs-page h-full overflow-y-auto">
      <header className="mb-4">
        <h1 className="text-xl font-semibold">设置</h1>
        <p className="mt-1 text-sm text-muted">管理外观偏好、清理安全规则、忽略列表与本地数据</p>
      </header>

      <div className="mb-5 overflow-x-auto pb-0.5">
        <Segmented<SettingsTab>
          label="设置分区"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'general', label: '常规与外观', icon: <SlidersHorizontal size={13} /> },
            { value: 'rules', label: '清理与安全规则', icon: <ShieldCheck size={13} /> },
            { value: 'ignored', label: '忽略与恢复', icon: <EyeOff size={13} /> },
            { value: 'data', label: '数据与关于', icon: <Database size={13} /> },
          ]}
        />
      </div>

      {notice && (
        <div className="mb-4">
          <Notice tone={notice.tone} title={notice.title} onDismiss={() => setNotice(null)}>
            {notice.detail}
          </Notice>
        </div>
      )}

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
        <RulesView
          embedded
          keepRustRelease={settings.keepRustRelease}
          onKeepRustReleaseChange={(keepRustRelease) => onUpdateSettings({ keepRustRelease })}
        />
      )}

      {tab === 'ignored' && (
        <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
          <EyeOff size={28} strokeWidth={1.5} className="text-muted" />
          <div className="text-sm font-medium">永久忽略与恢复区即将上线</div>
          <p className="max-w-md text-xs leading-relaxed text-muted">
            下一阶段将在此接入永久忽略项目清单、路径检索与一键批量恢复功能，帮助您精细控制扫描范围。
          </p>
        </section>
      )}

      {tab === 'data' && (
        <div className="flex flex-col gap-4">
          <section className="rs-card divide-y divide-line overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="font-medium">本地数据目录</div>
                <div className="mt-0.5 text-xs text-muted">
                  存放本地清理审计日志（<code className="font-mono text-fg">audit_logs.json</code>）与永久忽略清单（
                  <code className="font-mono text-fg">ignored_projects.json</code>）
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

            <div className="flex flex-col gap-3 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">重置默认设置</div>
                  <div className="mt-0.5 text-xs text-muted">
                    恢复主题、未活跃阈值、启动行为与默认视图为出厂配置。不会清除已忽略项目与清理日志。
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
