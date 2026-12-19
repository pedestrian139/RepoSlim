import { Cpu, FolderSync, HardDrive, ScrollText, Settings, Sparkles } from 'lucide-react';

export type ViewKey = 'scan' | 'basic' | 'memory' | 'migrator' | 'logs' | 'settings';

type Props = {
  view: ViewKey;
  isMac: boolean;
  showBasicCleanup: boolean;
  showMemoryRelease: boolean;
  showMigrator: boolean;
  onNavigate: (view: ViewKey) => void;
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

export function Sidebar({
  view,
  isMac,
  showBasicCleanup,
  showMemoryRelease,
  showMigrator,
  onNavigate,
}: Props) {
  const navItems = [
    { key: 'scan' as const, label: '扫描清理', Icon: HardDrive },
    ...(showBasicCleanup ? [{ key: 'basic' as const, label: '一键清理', Icon: Sparkles }] : []),
    ...(showMemoryRelease ? [{ key: 'memory' as const, label: '内存释放', Icon: Cpu }] : []),
    ...(showMigrator ? [{ key: 'migrator' as const, label: '软件搬家', Icon: FolderSync }] : []),
    { key: 'logs' as const, label: '清理日志', Icon: ScrollText },
  ];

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
        {navItems.map(({ key, label, Icon }) => (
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
        <button
          type="button"
          className="rs-nav-item"
          aria-current={view === 'settings' ? 'page' : undefined}
          onClick={() => onNavigate('settings')}
        >
          <Settings size={16} strokeWidth={1.75} />
          设置
        </button>
      </div>
    </aside>
  );
}
