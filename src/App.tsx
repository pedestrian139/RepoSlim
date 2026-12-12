import { useEffect, useState } from 'react';
import { AuditLogsView } from './components/AuditLogsView';
import { RulesView } from './components/RulesView';
import { ScanView } from './components/ScanView';
import { Sidebar, type ViewKey } from './components/Sidebar';
import { getRuntimeOS } from './lib/tauri';

type Theme = 'light' | 'dark';

const KEEP_RELEASE_KEY = 'reposlim.keepRustRelease';
const DARK_QUERY = '(prefers-color-scheme: dark)';

export default function App() {
  const [view, setView] = useState<ViewKey>('scan');
  const [theme, setTheme] = useState<Theme>(() => (window.matchMedia(DARK_QUERY).matches ? 'dark' : 'light'));
  const [manualTheme, setManualTheme] = useState(false);
  const [keepRustRelease, setKeepRustRelease] = useState(() => localStorage.getItem(KEEP_RELEASE_KEY) !== 'false');
  const [logsVersion, setLogsVersion] = useState(0);

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.os = 'windows';
    getRuntimeOS()
      .then((os) => {
        root.dataset.os = os === 'macos' || os === 'linux' ? os : 'windows';
      })
      .catch(() => {
        /* not running inside Tauri: keep windows fallback */
      });
  }, []);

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

  return (
    <div className="flex h-screen overflow-hidden bg-app text-fg">
      <Sidebar
        view={view}
        theme={theme}
        onNavigate={setView}
        onToggleTheme={() => {
          setManualTheme(true);
          setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
        }}
      />
      <main className="min-w-0 flex-1">
        {/* Kept mounted so scan results and selection survive view switches. */}
        <div className="h-full" hidden={view !== 'scan'}>
          <ScanView keepRustRelease={keepRustRelease} onCleaned={() => setLogsVersion((v) => v + 1)} />
        </div>
        {view === 'rules' && (
          <RulesView keepRustRelease={keepRustRelease} onKeepRustReleaseChange={setKeepRustRelease} />
        )}
        {view === 'logs' && <AuditLogsView refreshKey={logsVersion} />}
      </main>
    </div>
  );
}
