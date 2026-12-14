import { useEffect, useState } from 'react';
import { AuditLogsView } from './components/AuditLogsView';
import { RulesView } from './components/RulesView';
import { ScanView } from './components/ScanView';
import { Sidebar, type ViewKey } from './components/Sidebar';
import { Titlebar, useWindowMaximized } from './components/Titlebar';
import { getRuntimeOS } from './lib/tauri';
import type { RuntimeOS } from './types/contract';

type Theme = 'light' | 'dark';

const KEEP_RELEASE_KEY = 'reposlim.keepRustRelease';
const DARK_QUERY = '(prefers-color-scheme: dark)';

export default function App() {
  const [os, setOs] = useState<RuntimeOS>(() =>
    typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform) ? 'macos' : 'windows',
  );
  const [view, setView] = useState<ViewKey>('scan');
  const [theme, setTheme] = useState<Theme>(() => (window.matchMedia(DARK_QUERY).matches ? 'dark' : 'light'));
  const [manualTheme, setManualTheme] = useState(false);
  const [keepRustRelease, setKeepRustRelease] = useState(() => localStorage.getItem(KEEP_RELEASE_KEY) !== 'false');
  const [logsVersion, setLogsVersion] = useState(0);
  const maximized = useWindowMaximized();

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
    if (manualTheme) return;
    const mq = window.matchMedia(DARK_QUERY);
    const onChange = (e: MediaQueryListEvent) => setTheme(e.matches ? 'dark' : 'light');
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [manualTheme]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    localStorage.setItem(KEEP_RELEASE_KEY, String(keepRustRelease));
  }, [keepRustRelease]);

  const isWindows = os === 'windows';
  // Undecorated Windows window: hairline edge keeps dark UI from melting into dark wallpapers.
  const framed = isWindows && !maximized;

  return (
    <div className={`flex h-screen overflow-hidden bg-app text-fg ${framed ? 'rs-frame-border' : ''}`}>
      <Sidebar
        view={view}
        theme={theme}
        isMac={os === 'macos'}
        onNavigate={setView}
        onToggleTheme={() => {
          setManualTheme(true);
          setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
        }}
      />
      <main className="flex min-w-0 flex-1 flex-col">
        <Titlebar showControls={isWindows} maximized={maximized} />
        <div className="min-h-0 flex-1">
          {/* Kept mounted so scan results and selection survive view switches. */}
          <div className="h-full" hidden={view !== 'scan'}>
            <ScanView keepRustRelease={keepRustRelease} onCleaned={() => setLogsVersion((v) => v + 1)} />
          </div>
          {view === 'rules' && (
            <RulesView keepRustRelease={keepRustRelease} onKeepRustReleaseChange={setKeepRustRelease} />
          )}
          {view === 'logs' && <AuditLogsView refreshKey={logsVersion} />}
        </div>
      </main>
    </div>
  );
}
