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
  onNavigate: (view: ViewKey) => void;
  onToggleTheme: () => void;
};

export function Sidebar({ view, theme, onNavigate, onToggleTheme }: Props) {
  return (
    <aside className="rs-sidebar flex w-56 shrink-0 flex-col px-3 pb-3">
      <div className="flex items-center gap-2 px-2 pb-5">
        <span className="grid size-7 place-items-center rounded-lg bg-coral text-sm font-bold text-white">R</span>
        <span className="text-[15px] font-semibold tracking-tight text-coral">RepoSlim</span>
        <span className="rs-pill bg-hover text-muted">v0.5 Beta</span>
      </div>

      <nav className="flex flex-col gap-0.5" aria-label="主导航">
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

      <div className="mt-auto">
        <button type="button" className="rs-nav-item text-muted" onClick={onToggleTheme}>
          {theme === 'dark' ? <Sun size={16} strokeWidth={1.75} /> : <Moon size={16} strokeWidth={1.75} />}
          {theme === 'dark' ? '浅色模式' : '深色模式'}
        </button>
      </div>
    </aside>
  );
}
