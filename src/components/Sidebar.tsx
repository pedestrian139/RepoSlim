import { HardDrive, Moon, ScrollText, ShieldCheck, Sun } from 'lucide-react';

export type ViewKey = 'scan' | 'rules' | 'logs';

const NAV = [
  { key: 'scan', label: '扫描清理', Icon: HardDrive },
  { key: 'rules', label: '安全规则', Icon: ShieldCheck },
  { key: 'logs', label: '清理日志', Icon: ScrollText },
] as const;

type Props = {
  view: ViewKey;
  theme: 'light' | 'dark';
  isMac: boolean;
  onNavigate: (view: ViewKey) => void;
  onToggleTheme: () => void;
};

function Brand() {
  // pointer-events-none lets drags pass through to the drag region underneath.
  return (
    <div className="pointer-events-none flex items-center gap-2">
      <span className="grid size-6 place-items-center rounded-md bg-coral text-xs font-bold text-white">R</span>
      <span className="text-[14px] font-semibold tracking-tight text-coral">RepoSlim</span>
      <span className="rs-pill bg-hover text-muted">v0.5 Beta</span>
    </div>
  );
}

export function Sidebar({ view, theme, isMac, onNavigate, onToggleTheme }: Props) {
  return (
    <aside className={`rs-sidebar flex shrink-0 flex-col pb-3 ${isMac ? 'w-[220px]' : 'w-56'}`}>
      {/* macOS: empty strip is the traffic-light safe area; Windows: brand sits in the caption row. */}
      <div data-tauri-drag-region className="rs-titlebar flex items-center px-5">
        {!isMac && <Brand />}
      </div>
      {isMac && (
        <div className="px-4 pb-3">
          <Brand />
        </div>
      )}

      <nav className={`mt-2 flex flex-col px-3 ${isMac ? 'gap-[5px]' : 'gap-0.5'}`} aria-label="主导航">
        {NAV.map(({ key, label, Icon }) => (
          <button
            key={key}
            type="button"
            className="rs-nav-item"
            aria-current={view === key ? 'page' : undefined}
            onClick={() => onNavigate(key)}
          >
            <Icon size={16} strokeWidth={1.75} />
            {label}
          </button>
        ))}
      </nav>

      <div className="mt-auto px-3">
        <button type="button" className="rs-nav-item text-muted" onClick={onToggleTheme}>
          {theme === 'dark' ? <Sun size={16} strokeWidth={1.75} /> : <Moon size={16} strokeWidth={1.75} />}
          {theme === 'dark' ? '浅色模式' : '深色模式'}
        </button>
      </div>
    </aside>
  );
}
