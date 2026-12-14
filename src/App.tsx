import { useCallback, useEffect, useRef, useState } from 'react';
import { AuditLogsView } from './components/AuditLogsView';
import {
  DEFAULT_TOAST_DURATION,
  DynamicIslandToast,
  type ToastInput,
  type ToastItem,
} from './components/DynamicIslandToast';
import { MigratorView, type MigratorTab } from './components/MigratorView';
import { ScanView } from './components/ScanView';
import { SettingsView, type SettingsTab } from './components/SettingsView';
import { Sidebar, type ViewKey } from './components/Sidebar';
import { Titlebar, useWindowMaximized } from './components/Titlebar';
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
  listMigratedRecords,
  restoreIgnoredProjects,
} from './lib/tauri';
import type { IgnoreProjectInput, IgnoredProjectEntry, RuntimeOS } from './types/contract';

const DARK_QUERY = '(prefers-color-scheme: dark)';
const LEGACY_LAST_PATH_KEY = 'reposlim.lastPath';

export default function App() {
  const [os, setOs] = useState<RuntimeOS>(() =>
    typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform) ? 'macos' : 'windows',
  );
  const [view, setView] = useState<ViewKey>('scan');
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('general');
  const [migratorTab, setMigratorTab] = useState<MigratorTab>('common');
  const [migratorMounted, setMigratorMounted] = useState(false);
  const [migratedCount, setMigratedCount] = useState(0);
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [pathHistory, setPathHistory] = useState<string[]>(() => loadPathHistory());
  const [ignoredProjects, setIgnoredProjects] = useState<IgnoredProjectEntry[]>([]);
  const [prefersDark, setPrefersDark] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.matchMedia(DARK_QUERY).matches : false,
  );
  const [logsVersion, setLogsVersion] = useState(0);
  const [toast, setToast] = useState<ToastItem | null>(null);
  const nextToastId = useRef(1);
  const startupMigrationChecked = useRef(false);
  const maximized = useWindowMaximized();

  const theme = resolveEffectiveTheme(settings.themeMode, prefersDark);

  useEffect(() => {
    getRuntimeOS()
      .then((o) => setOs(o === 'macos' || o === 'linux' ? o : 'windows'))
      .catch(() => {
        /* not running inside Tauri: keep windows fallback */
      });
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
    try {
      const entries = await listMigratedRecords();
      setMigratedCount(entries.length);
    } catch {
      /* ignore background count refresh failure */
    }
  }, []);

  const openMigratedList = useCallback(() => {
    if (os !== 'windows') return;
    setMigratorTab('migrated');
    setMigratorMounted(true);
    setView('migrator');
  }, [os]);

  const isWindows = os === 'windows';

  useEffect(() => {
    if (!isWindows && view === 'migrator') {
      setView('scan');
    } else if (isWindows && view === 'migrator' && !migratorMounted) {
      setMigratorMounted(true);
    }
  }, [isWindows, view, migratorMounted]);

  useEffect(() => {
    if (!isWindows || startupMigrationChecked.current) return;
    startupMigrationChecked.current = true;
    let alive = true;
    (async () => {
      try {
        const report = await checkAndRecoverMigrationJournal();
        if (alive && report) {
          notify({
            type: 'warning',
            message: formatJournalRecoveryMessage(report),
          });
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
  }, [isWindows, notify]);

  // Undecorated Windows window: hairline edge keeps dark UI from melting into dark wallpapers.
  const framed = isWindows && !maximized;

  return (
    <div className={`flex h-screen overflow-hidden bg-app text-fg ${framed ? 'rs-frame-border' : ''}`}>
      <DynamicIslandToast toast={toast} onDismiss={handleDismissToast} />
      <Sidebar view={view} isMac={os === 'macos'} showMigrator={isWindows} onNavigate={setView} />
      <main className="flex min-w-0 flex-1 flex-col">
        <Titlebar showControls={isWindows} maximized={maximized} />
        <div className="min-h-0 flex-1">
          {/* Kept mounted so scan results and selection survive view switches. */}
          <div className="h-full" hidden={view !== 'scan'}>
            <ScanView
              os={os}
              settings={settings}
              history={pathHistory}
              onPushHistory={handlePushHistory}
              onRemoveHistory={handleRemoveHistory}
              onClearHistory={handleClearHistory}
              onCleaned={() => setLogsVersion((v) => v + 1)}
              onIgnoreProjects={handleIgnoreProjects}
              onOpenIgnoredManager={openIgnoredManager}
              onNotify={notify}
            />
          </div>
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
    </div>
  );
}
