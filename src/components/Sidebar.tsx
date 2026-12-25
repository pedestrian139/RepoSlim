import { useEffect, useState } from 'react';
import { getVersion } from '@tauri-apps/api/app';
import {
  Activity,
  Cpu,
  Eraser,
  Files,
  FolderSync,
  HardDrive,
  RotateCcw,
  ScrollText,
  Settings,
} from 'lucide-react';
import pkg from '../../package.json';
import { UpdateChecker } from './UpdateChecker';

export type ViewKey =
  | 'cleanup'
  | 'duplicates'
  | 'migrator'
  | 'diskSmart'
  | 'recovery'
  | 'memory'
  | 'shredder'
  | 'logs'
  | 'settings';

const FALLBACK_VERSION = `v${pkg.version}`;

type Props = {
  view: ViewKey;
  isMac: boolean;
  showMemoryRelease: boolean;
  showMigrator: boolean;
  showDiskSmart: boolean;
  showDataRecovery: boolean;
  onNavigate: (view: ViewKey) => void;
};

function Brand({ version }: { version: string }) {
  // pointer-events-none lets drags pass through to the drag region underneath.
  return (
    <div className="pointer-events-none flex items-center gap-2">
      <span className="grid size-6 place-items-center rounded-md bg-coral text-xs font-bold text-white">R</span>
      <span className="text-[14px] font-semibold tracking-tight text-coral">RepoSlim</span>
      <span className="rs-pill bg-hover text-muted">{version}</span>
      <UpdateChecker currentVersion={version} />
    </div>
  );
}

export function Sidebar({
  view,
  isMac,
  showMemoryRelease,
  showMigrator,
  showDiskSmart,
  showDataRecovery,
  onNavigate,
}: Props) {
  const [appVersion, setAppVersion] = useState(FALLBACK_VERSION);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const ver = (await getVersion()).trim();
        if (alive && ver) {
          setAppVersion(ver.startsWith('v') ? ver : `v${ver}`);
        }
      } catch {
        /* non-Tauri preview or test env: keep package.json fallback silently */
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  const navItems = [
    { key: 'cleanup' as const, label: '空间清理', Icon: HardDrive },
    { key: 'duplicates' as const, label: '重复文件', Icon: Files },
    ...(showMigrator ? [{ key: 'migrator' as const, label: '软件搬家', Icon: FolderSync }] : []),
    ...(showDiskSmart ? [{ key: 'diskSmart' as const, label: '硬盘体检', Icon: Activity }] : []),
    ...(showDataRecovery ? [{ key: 'recovery' as const, label: '数据恢复', Icon: RotateCcw }] : []),
    ...(showMemoryRelease ? [{ key: 'memory' as const, label: '内存释放', Icon: Cpu }] : []),
    { key: 'shredder' as const, label: '文件粉碎', Icon: Eraser },
    { key: 'logs' as const, label: '清理日志', Icon: ScrollText },
  ];

  return (
    <aside className={`rs-sidebar flex shrink-0 flex-col pb-3 ${isMac ? 'w-[220px]' : 'w-56'}`}>
      {/* macOS: empty strip is the traffic-light safe area; Windows: brand sits in the caption row. */}
      <div data-tauri-drag-region className="rs-titlebar flex items-center px-5">
        {!isMac && <Brand version={appVersion} />}
      </div>
      {isMac && (
        <div className="px-4 pb-3">
          <Brand version={appVersion} />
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
