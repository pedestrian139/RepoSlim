import { useEffect, useState } from 'react';
import { getCurrentWindow, type Window } from '@tauri-apps/api/window';

// getCurrentWindow() throws outside Tauri (plain browser / vite preview).
function currentWindow(): Window | null {
  try {
    return getCurrentWindow();
  } catch {
    return null;
  }
}

function run(action: (w: Window) => Promise<void>) {
  const w = currentWindow();
  if (w) action(w).catch(() => {});
}

export function useWindowMaximized(): boolean {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const win = currentWindow();
    if (!win) return;
    let alive = true;
    let unlisten: (() => void) | undefined;
    const sync = () => {
      win.isMaximized().then((m) => alive && setMaximized(m)).catch(() => {});
    };
    sync();
    win
      .onResized(sync)
      .then((fn) => {
        if (alive) unlisten = fn;
        else fn();
      })
      .catch(() => {});
    return () => {
      alive = false;
      unlisten?.();
    };
  }, []);

  return maximized;
}

type Props = {
  showControls: boolean;
  maximized: boolean;
};

/** Drag strip; Tauri handles drag + double-click maximize on `data-tauri-drag-region`. */
export function Titlebar({ showControls, maximized }: Props) {
  return (
    <div data-tauri-drag-region className="rs-titlebar flex shrink-0 justify-end">
      {showControls && (
        <div className="flex">
          {/* Glyphs from Segoe Fluent Icons (Win11) / Segoe MDL2 Assets (Win10). */}
          <button type="button" className="rs-winbtn" aria-label="最小化" onClick={() => run((w) => w.minimize())}>
            <span aria-hidden>{'\uE921'}</span>
          </button>
          <button
            type="button"
            className="rs-winbtn"
            aria-label={maximized ? '还原' : '最大化'}
            onClick={() => run((w) => w.toggleMaximize())}
          >
            <span aria-hidden>{maximized ? '\uE923' : '\uE922'}</span>
          </button>
          <button type="button" className="rs-winbtn rs-winbtn-close" aria-label="关闭" onClick={() => run((w) => w.close())}>
            <span aria-hidden>{'\uE8BB'}</span>
          </button>
        </div>
      )}
    </div>
  );
}
