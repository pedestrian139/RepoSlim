import { useCallback, useEffect, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import { LoaderCircle, Shield, X } from 'lucide-react';
import { AuditLogsView } from './components/AuditLogsView';
import { DuplicateFinderView } from './components/DuplicateFinderView';
import {
  DEFAULT_TOAST_DURATION,
  DynamicIslandToast,
  type ToastInput,
  type ToastItem,
} from './components/DynamicIslandToast';
import { DataRecoveryView } from './components/DataRecoveryView';
import { DiskSmartView, type DiskSmartSubTab } from './components/DiskSmartView';
import { MemoryReleaseView } from './components/MemoryReleaseView';
import { MigratorView, type MigratorTab } from './components/MigratorView';
import { Notice } from './components/Notice';
import { SettingsView, type SettingsTab } from './components/SettingsView';
import { ShredderView } from './components/ShredderView';
import { Sidebar, type ViewKey } from './components/Sidebar';
import { SpaceCleanupHub } from './components/SpaceCleanupHub';
import { Titlebar, useWindowMaximized } from './components/Titlebar';
import { stripExtendedPrefix, toErrorMessage } from './lib/format';
import {
  clearPathHistory,
  loadPathHistory,
  pushHistoryItem,
  removeHistoryItem,
  savePathHistory,
} from './lib/pathHistory';
import { formatJournalRecoveryMessage } from './lib/migrator';
import {
  loadSettings,
  resetSettings,
  resolveEffectiveTheme,
  sanitizeSettings,
  saveSettings,
  type AppSettings,
} from './lib/settings';
import {
  checkAndRecoverMigrationJournal,
  getIgnoredProjects,
  getRuntimeOS,
  ignoreProjects,
  isUserCancelledUacError,
  listMigratedRecords,
  onWindowCloseRequested,
  recoverAdminMigrationJournal,
  restoreIgnoredProjects,
} from './lib/tauri';
import type {
  IgnoreProjectInput,
  IgnoredProjectEntry,
  JournalRecoveryReport,
  RuntimeOS,
} from './types/contract';

const DARK_QUERY = '(prefers-color-scheme: dark)';
const LEGACY_LAST_PATH_KEY = 'reposlim.lastPath';

export default function App() {
  const [os, setOs] = useState<RuntimeOS>(() =>
    typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform) ? 'macos' : 'windows',
  );
  const [osResolved, setOsResolved] = useState(false);
  const [view, setView] = useState<ViewKey>('cleanup');
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('general');
  const [migratorTab, setMigratorTab] = useState<MigratorTab>('all');
  const [duplicatesMounted, setDuplicatesMounted] = useState(false);
  const [memoryMounted, setMemoryMounted] = useState(false);
  const [migratorMounted, setMigratorMounted] = useState(false);
  const [diskSmartMounted, setDiskSmartMounted] = useState(false);
  const [recoveryMounted, setRecoveryMounted] = useState(false);
  const [shredderMounted, setShredderMounted] = useState(false);
  const [pendingMigratePath, setPendingMigratePath] = useState<string | null>(null);
  const [requestedCleanupTab, setRequestedCleanupTab] = useState<{
    tab: 'basic' | 'devCache' | 'analyzer';
    seq: number;
  } | null>(null);
  const [requestedDiskSmartTab, setRequestedDiskSmartTab] = useState<{
    tab: DiskSmartSubTab;
    diskNumber?: number;
    seq: number;
  } | null>(null);
  const [migratedCount, setMigratedCount] = useState(0);
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [pathHistory, setPathHistory] = useState<string[]>(() => loadPathHistory());
  const [ignoredProjects, setIgnoredProjects] = useState<IgnoredProjectEntry[]>([]);
  const [prefersDark, setPrefersDark] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.matchMedia(DARK_QUERY).matches : false,
  );
  const [logsVersion, setLogsVersion] = useState(0);
  const [toast, setToast] = useState<ToastItem | null>(null);
  const [adminRecoveryReport, setAdminRecoveryReport] = useState<JournalRecoveryReport | null>(
    null,
  );
  const [adminRecovering, setAdminRecovering] = useState(false);
  const [adminRecoveryError, setAdminRecoveryError] = useState<string | null>(null);
  const nextToastId = useRef(1);
  const startupMigrationChecked = useRef(false);
  const adminRecoveringRef = useRef(false);
  const maximized = useWindowMaximized();

  const theme = resolveEffectiveTheme(settings.themeMode, prefersDark);

  useEffect(() => {
    let alive = true;
    getRuntimeOS()
      .then((o) => {
        if (alive) setOs(o === 'macos' || o === 'linux' ? o : 'windows');
      })
      .catch(() => {
        /* not running inside Tauri: keep fallback */
      })
      .finally(() => {
        if (alive) setOsResolved(true);
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    getIgnoredProjects()
      .then((list) => {
        if (alive) setIgnoredProjects(list);
      })
      .catch(() => {
        /* silent load failure: keep empty fallback */
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.os = os;
  }, [os]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia(DARK_QUERY);
    const onChange = (e: MediaQueryListEvent) => setPrefersDark(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const handleUpdateSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => {
      const next = sanitizeSettings({ ...prev, ...patch });
      saveSettings(next);
      return next;
    });
  }, []);

  const handleResetSettings = useCallback(() => {
    setSettings(resetSettings());
  }, []);

  const handlePushHistory = useCallback((resolvedPath: string) => {
    setPathHistory((prev) => {
      const next = pushHistoryItem(prev, resolvedPath);
      savePathHistory(next);
      return next;
    });
  }, []);

  const handleRemoveHistory = useCallback((target: string) => {
    setPathHistory((prev) => {
      const next = removeHistoryItem(prev, target);
      savePathHistory(next);
      return next;
    });
  }, []);

  const handleClearHistory = useCallback(() => {
    clearPathHistory();
    try {
      localStorage.removeItem(LEGACY_LAST_PATH_KEY);
    } catch {
      /* ignore storage unavailable */
    }
    setPathHistory([]);
  }, []);

  const handleIgnoreProjects = useCallback(async (inputs: IgnoreProjectInput[]) => {
    const next = await ignoreProjects(inputs);
    setIgnoredProjects(next);
    return next;
  }, []);

  const handleRestoreIgnoredProjects = useCallback(async (paths: string[]) => {
    const next = await restoreIgnoredProjects(paths);
    setIgnoredProjects(next);
    return next;
  }, []);

  const openIgnoredManager = useCallback(() => {
    setSettingsTab('ignored');
    setView('settings');
  }, []);

  const notify = useCallback(({ type, message, duration }: ToastInput) => {
    const id = nextToastId.current++;
    setToast({
      id,
      type,
      message,
      duration: duration ?? DEFAULT_TOAST_DURATION[type],
    });
  }, []);

  const handleDismissToast = useCallback((id: number) => {
    setToast((prev) => (prev && prev.id === id ? null : prev));
  }, []);

  const refreshMigratedCount = useCallback(async () => {
    if (os !== 'windows') return;
    try {
      const entries = await listMigratedRecords();
      setMigratedCount(entries.length);
    } catch {
      /* ignore background count refresh failure */
    }
  }, [os]);

  const openMigratedList = useCallback(() => {
    if (os !== 'windows') return;
    setMigratorTab('migrated');
    setMigratorMounted(true);
    setView('migrator');
  }, [os]);

  const openMigratorCommon = useCallback(() => {
    if (os !== 'windows') return;
    setMigratorTab('all');
    setMigratorMounted(true);
    setView('migrator');
  }, [os]);

  const handleRequestMigrateFromSpace = useCallback(
    (sourcePath: string) => {
      if (os !== 'windows') return;
      setPendingMigratePath(sourcePath);
      setMigratorMounted(true);
      setView('migrator');
    },
    [os],
  );

  const handleConsumePendingMigratePath = useCallback(() => {
    setPendingMigratePath(null);
  }, []);

  const openDevCacheCleaner = useCallback(() => {
    setRequestedCleanupTab((prev) => ({ tab: 'devCache', seq: (prev?.seq ?? 0) + 1 }));
    setView('cleanup');
  }, []);

  const openDiskSmart = useCallback(() => {
    if (os !== 'windows') return;
    setDiskSmartMounted(true);
    setView('diskSmart');
  }, [os]);

  const openLostPartitionSearch = useCallback(
    (diskNumber?: number) => {
      if (os !== 'windows') return;
      setRequestedDiskSmartTab((prev) => ({
        tab: 'partSearch',
        diskNumber,
        seq: (prev?.seq ?? 0) + 1,
      }));
      setDiskSmartMounted(true);
      setView('diskSmart');
    },
    [os],
  );

  const isWindows = os === 'windows';

  useEffect(() => {
    if (view === 'duplicates' && !duplicatesMounted) {
      setDuplicatesMounted(true);
    } else if (view === 'shredder' && !shredderMounted) {
      setShredderMounted(true);
    } else if (view === 'recovery' && !recoveryMounted) {
      setRecoveryMounted(true);
    } else if (
      !isWindows &&
      (view === 'migrator' || view === 'memory' || view === 'diskSmart')
    ) {
      setView('cleanup');
    } else if (isWindows && view === 'migrator' && !migratorMounted) {
      setMigratorMounted(true);
    } else if (isWindows && view === 'diskSmart' && !diskSmartMounted) {
      setDiskSmartMounted(true);
    } else if (isWindows && view === 'memory' && !memoryMounted) {
      setMemoryMounted(true);
    }
  }, [
    isWindows,
    view,
    duplicatesMounted,
    migratorMounted,
    diskSmartMounted,
    recoveryMounted,
    memoryMounted,
    shredderMounted,
  ]);

  useEffect(() => {
    if (!osResolved || !isWindows || startupMigrationChecked.current) return;
    startupMigrationChecked.current = true;
    let alive = true;
    (async () => {
      try {
        const report = await checkAndRecoverMigrationJournal();
        if (alive && report) {
          if (report.needsAdminRecovery) {
            setAdminRecoveryError(null);
            setAdminRecoveryReport(report);
          } else {
            notify({
              type: 'warning',
              message: formatJournalRecoveryMessage(report),
            });
          }
        }
      } catch {
        /* silent startup journal check failure */
      }
      try {
        const entries = await listMigratedRecords();
        if (alive) setMigratedCount(entries.length);
      } catch {
        /* silent startup count failure */
      }
    })();
    return () => {
      alive = false;
    };
  }, [osResolved, isWindows, notify]);

  useEffect(() => {
    if (!adminRecovering) return;
    let active = true;
    let unlisten: UnlistenFn | null = null;
    onWindowCloseRequested((event) => {
      event.preventDefault();
      notify({
        type: 'warning',
        message: '正在执行安全迁移/恢复操作，请等待当前阶段完成',
      });
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* ignore close-guard registration failure outside Tauri */
      });
    return () => {
      active = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, [adminRecovering, notify]);

  useEffect(() => {
    if (!adminRecoveryReport) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !adminRecovering) {
        setAdminRecoveryReport(null);
        setAdminRecoveryError(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [adminRecoveryReport, adminRecovering]);

  const handleConfirmAdminRecovery = useCallback(async () => {
    if (adminRecoveringRef.current) return;
    adminRecoveringRef.current = true;
    setAdminRecovering(true);
    setAdminRecoveryError(null);
    try {
      const recovered = await recoverAdminMigrationJournal();
      setAdminRecoveryReport(null);
      notify({
        type: 'success',
        message: formatJournalRecoveryMessage(recovered),
      });
      await refreshMigratedCount();
    } catch (e) {
      const msg = toErrorMessage(e);
      if (isUserCancelledUacError(msg)) {
        notify({ type: 'info', message: '已取消管理员授权' });
      } else {
        setAdminRecoveryError(msg);
      }
    } finally {
      adminRecoveringRef.current = false;
      setAdminRecovering(false);
    }
  }, [notify, refreshMigratedCount]);

  // Undecorated Windows window: hairline edge keeps dark UI from melting into dark wallpapers.
  const framed = isWindows && !maximized;

  return (
    <div className={`flex h-screen overflow-hidden bg-app text-fg ${framed ? 'rs-frame-border' : ''}`}>
      <DynamicIslandToast toast={toast} onDismiss={handleDismissToast} />
      <Sidebar
        view={view}
        isMac={os === 'macos'}
        showMemoryRelease={isWindows}
        showMigrator={isWindows}
        showDiskSmart={isWindows}
        showDataRecovery={true}
        onNavigate={setView}
      />
      <main className="flex min-w-0 flex-1 flex-col">
        <Titlebar showControls={isWindows} maximized={maximized} />
        <div className="min-h-0 flex-1">
          {/* Kept mounted so scan results and sub-tab states survive view switches. */}
          <div className="h-full" hidden={view !== 'cleanup'}>
            <SpaceCleanupHub
              active={view === 'cleanup'}
              os={os}
              settings={settings}
              history={pathHistory}
              onPushHistory={handlePushHistory}
              onRemoveHistory={handleRemoveHistory}
              onClearHistory={handleClearHistory}
              onCleaned={() => setLogsVersion((v) => v + 1)}
              onIgnoreProjects={handleIgnoreProjects}
              onOpenIgnoredManager={openIgnoredManager}
              onOpenMigrator={openMigratorCommon}
              onRequestMigrate={handleRequestMigrateFromSpace}
              requestedSubTab={requestedCleanupTab}
              onNotify={notify}
            />
          </div>
          {duplicatesMounted && (
            <div className="h-full" hidden={view !== 'duplicates'}>
              <DuplicateFinderView
                active={view === 'duplicates'}
                os={os}
                onCleaned={() => setLogsVersion((v) => v + 1)}
                onNotify={notify}
              />
            </div>
          )}
          {isWindows && diskSmartMounted && (
            <div className="h-full" hidden={view !== 'diskSmart'}>
              <DiskSmartView
                active={view === 'diskSmart'}
                os={os}
                requestedSubTab={requestedDiskSmartTab}
                onNotify={notify}
              />
            </div>
          )}
          {recoveryMounted && (
            <div className="h-full" hidden={view !== 'recovery'}>
              <DataRecoveryView
                active={view === 'recovery'}
                os={os}
                onNotify={notify}
                onOpenLostPartitionSearch={() => openLostPartitionSearch()}
              />
            </div>
          )}
          {isWindows && memoryMounted && (
            <div className="h-full" hidden={view !== 'memory'}>
              <MemoryReleaseView active={view === 'memory'} onNotify={notify} />
            </div>
          )}
          {isWindows && migratorMounted && (
            <div className="h-full" hidden={view !== 'migrator'}>
              <MigratorView
                active={view === 'migrator'}
                activeTab={migratorTab}
                onTabChange={setMigratorTab}
                settings={settings}
                onUpdateSettings={handleUpdateSettings}
                migratedCount={migratedCount}
                onMigratedCountChange={setMigratedCount}
                pendingMigratePath={pendingMigratePath}
                onConsumePendingMigratePath={handleConsumePendingMigratePath}
                onOpenDevCacheCleaner={openDevCacheCleaner}
                onOpenDiskSmart={openDiskSmart}
                onNotify={notify}
              />
            </div>
          )}
          {shredderMounted && (
            <div className="h-full" hidden={view !== 'shredder'}>
              <ShredderView
                active={view === 'shredder'}
                os={os}
                onCompleted={() => setLogsVersion((v) => v + 1)}
                onNotify={notify}
              />
            </div>
          )}
          {view === 'logs' && <AuditLogsView refreshKey={logsVersion} onNotify={notify} />}
          {view === 'settings' && (
            <SettingsView
              os={os}
              activeTab={settingsTab}
              onTabChange={setSettingsTab}
              settings={settings}
              pathHistoryCount={pathHistory.length}
              ignoredProjects={ignoredProjects}
              migratedCount={migratedCount}
              onUpdateSettings={handleUpdateSettings}
              onResetSettings={handleResetSettings}
              onClearPathHistory={handleClearHistory}
              onLogsCleared={() => setLogsVersion((v) => v + 1)}
              onRestoreIgnoredProjects={handleRestoreIgnoredProjects}
              onOpenMigratedList={openMigratedList}
              onRefreshMigratedCount={refreshMigratedCount}
              onNotify={notify}
            />
          )}
        </div>
      </main>

      {adminRecoveryReport && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!adminRecovering) {
              setAdminRecoveryReport(null);
              setAdminRecoveryError(null);
            }
          }}
        >
          <div
            className="rs-card flex w-full max-w-lg flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="admin-recovery-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="admin-recovery-title" className="text-base font-semibold">
                  检测到未完成的系统目录迁移
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  检测到上次系统受保护目录的迁移未完成，您的原始数据仍保留在备份目录中。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={adminRecovering}
                onClick={() => {
                  setAdminRecoveryReport(null);
                  setAdminRecoveryError(null);
                }}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              {adminRecoveryReport.pendingSourcePath && (
                <div className="rounded-card border border-line px-4 py-3">
                  <div className="font-medium text-muted">受影响的系统目录</div>
                  <div
                    className="mt-1 truncate font-mono text-fg"
                    title={stripExtendedPrefix(adminRecoveryReport.pendingSourcePath)}
                  >
                    {stripExtendedPrefix(adminRecoveryReport.pendingSourcePath)}
                  </div>
                </div>
              )}

              <div className="flex items-start gap-2.5 rounded-card border border-line bg-hover/40 px-4 py-2.5 text-muted">
                <Shield size={14} className="mt-0.5 shrink-0 text-accent" />
                <span>
                  点击下方按钮将弹出一次 Windows UAC 确认框，自动回滚或补齐残留迁移事务；RepoSlim 主程序不会常驻管理员权限。
                </span>
              </div>

              {adminRecoveryError && (
                <Notice tone="danger" title="自动恢复失败">
                  {adminRecoveryError}
                </Notice>
              )}
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={adminRecovering}
                onClick={() => {
                  setAdminRecoveryReport(null);
                  setAdminRecoveryError(null);
                }}
              >
                稍后处理
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={adminRecovering}
                onClick={() => void handleConfirmAdminRecovery()}
              >
                {adminRecovering ? (
                  <LoaderCircle size={14} className="animate-spin" />
                ) : (
                  <Shield size={14} />
                )}
                {adminRecovering ? '正在恢复…' : '使用管理员权限自动恢复'}
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
