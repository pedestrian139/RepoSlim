import { useCallback, useEffect, useState } from 'react';
import { AuditLogsView } from './components/AuditLogsView';
import { ScanView } from './components/ScanView';
import { SettingsView } from './components/SettingsView';
import { Sidebar, type ViewKey } from './components/Sidebar';
import { Titlebar, useWindowMaximized } from './components/Titlebar';
import {
  clearPathHistory,
  loadPathHistory,
  pushHistoryItem,
  removeHistoryItem,
  savePathHistory,
} from './lib/pathHistory';
import {
  loadSettings,
  resetSettings,
  resolveEffectiveTheme,
  sanitizeSettings,
  saveSettings,
  type AppSettings,
} from './lib/settings';
import { getRuntimeOS } from './lib/tauri';
import type { RuntimeOS } from './types/contract';

const DARK_QUERY = '(prefers-color-scheme: dark)';
const LEGACY_LAST_PATH_KEY = 'reposlim.lastPath';

export default function App() {
  const [os, setOs] = useState<RuntimeOS>(() =>
    typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform) ? 'macos' : 'windows',
  );
  const [view, setView] = useState<ViewKey>('scan');
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [pathHistory, setPathHistory] = useState<string[]>(() => loadPathHistory());
  const [prefersDark, setPrefersDark] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.matchMedia(DARK_QUERY).matches : false,
  );
  const [logsVersion, setLogsVersion] = useState(0);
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

  const isWindows = os === 'windows';
  // Undecorated Windows window: hairline edge keeps dark UI from melting into dark wallpapers.
  const framed = isWindows && !maximized;

  return (
    <div className={`flex h-screen overflow-hidden bg-app text-fg ${framed ? 'rs-frame-border' : ''}`}>
      <Sidebar view={view} isMac={os === 'macos'} onNavigate={setView} />
      <main className="flex min-w-0 flex-1 flex-col">
        <Titlebar showControls={isWindows} maximized={maximized} />
        <div className="min-h-0 flex-1">
          {/* Kept mounted so scan results and selection survive view switches. */}
          <div className="h-full" hidden={view !== 'scan'}>
            <ScanView
              settings={settings}
              history={pathHistory}
              onPushHistory={handlePushHistory}
              onRemoveHistory={handleRemoveHistory}
              onClearHistory={handleClearHistory}
              onCleaned={() => setLogsVersion((v) => v + 1)}
            />
          </div>
          {view === 'logs' && <AuditLogsView refreshKey={logsVersion} />}
          {view === 'settings' && (
            <SettingsView
              os={os}
              settings={settings}
              pathHistoryCount={pathHistory.length}
              onUpdateSettings={handleUpdateSettings}
              onResetSettings={handleResetSettings}
              onClearPathHistory={handleClearHistory}
              onLogsCleared={() => setLogsVersion((v) => v + 1)}
            />
          )}
        </div>
      </main>
    </div>
  );
}
