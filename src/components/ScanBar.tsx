import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import {
  ChevronDown,
  ChevronRight,
  ChevronsLeft,
  Clock,
  ExternalLink,
  Folder,
  FolderOpen,
  HardDrive,
  Home,
  LoaderCircle,
  Monitor,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { listSubdirectories, openInFileManager, resolveExistingDir } from '../lib/tauri';
import type { DirEntryInfo, RuntimeOS } from '../types/contract';

type Props = {
  path: string;
  scanning: boolean;
  history: string[];
  onPathChange: (path: string) => void;
  onScan: (overridePath?: string) => void;
  onRemoveHistory: (path: string) => void;
  onClearHistory: () => void;
  onError?: (message: string) => void;
};

type CrumbSegment = {
  label: string;
  path: string;
  isRoot?: boolean;
};

type PopoverMode = 'none' | 'overflow' | 'win-subdirs' | 'win-history' | 'mac-palette';

type PaletteAction =
  | { kind: 'overflow'; segment: CrumbSegment }
  | { kind: 'subdir'; entry: DirEntryInfo }
  | { kind: 'history'; path: string }
  | { kind: 'place'; entry: DirEntryInfo };

function detectRuntimeOs(): RuntimeOS {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.dataset.os;
    if (attr === 'windows' || attr === 'macos' || attr === 'linux') {
      return attr;
    }
  }
  if (typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform)) {
    return 'macos';
  }
  return 'windows';
}

function useRuntimeOs(): RuntimeOS {
  const [os, setOs] = useState<RuntimeOS>(detectRuntimeOs);

  useEffect(() => {
    setOs(detectRuntimeOs());
    const root = document.documentElement;
    const observer = new MutationObserver(() => {
      setOs(detectRuntimeOs());
    });
    observer.observe(root, { attributes: true, attributeFilter: ['data-os'] });
    return () => observer.disconnect();
  }, []);

  return os;
}

function parseWindowsSegments(rawPath: string): CrumbSegment[] {
  const segments: CrumbSegment[] = [{ label: '此电脑', path: '', isRoot: true }];
  const clean = stripExtendedPrefix(rawPath.trim());
  if (!clean) return segments;

  if (clean.startsWith('\\\\') || clean.startsWith('//')) {
    const parts = clean.slice(2).split(/[\\/]+/).filter(Boolean);
    if (parts.length >= 2) {
      const rootShare = `\\\\${parts[0]}\\${parts[1]}`;
      segments.push({ label: rootShare, path: rootShare });
      let acc = rootShare;
      for (const part of parts.slice(2)) {
        acc = `${acc}\\${part}`;
        segments.push({ label: part, path: acc });
      }
    } else if (parts.length === 1) {
      segments.push({ label: `\\\\${parts[0]}`, path: `\\\\${parts[0]}` });
    }
    return segments;
  }

  const driveMatch = /^([A-Za-z]:)(?:[\\/](.*))?$/.exec(clean);
  if (driveMatch) {
    const drive = driveMatch[1].toUpperCase();
    const driveRoot = `${drive}\\`;
    segments.push({ label: drive, path: driveRoot });
    const rest = (driveMatch[2] ?? '').split(/[\\/]+/).filter(Boolean);
    let acc = driveRoot;
    for (const part of rest) {
      acc = acc.endsWith('\\') ? `${acc}${part}` : `${acc}\\${part}`;
      segments.push({ label: part, path: acc });
    }
    return segments;
  }

  if (clean.startsWith('/')) {
    segments.push({ label: '/', path: '/' });
    let acc = '';
    for (const part of clean.split('/').filter(Boolean)) {
      acc = `${acc}/${part}`;
      segments.push({ label: part, path: acc });
    }
    return segments;
  }

  segments.push({ label: clean, path: clean });
  return segments;
}

function parseMacSegments(rawPath: string, homeDir: string | null): CrumbSegment[] {
  const clean =
    stripExtendedPrefix(rawPath.trim()).replace(/\/+$/, '') || (rawPath.trim() === '/' ? '/' : '');
  if (!clean) return [];

  if (clean === '~') {
    return [{ label: '~', path: homeDir || '~', isRoot: true }];
  }

  if (clean.startsWith('~/')) {
    const base = homeDir || '~';
    const segments: CrumbSegment[] = [{ label: '~', path: base, isRoot: true }];
    let acc = base === '~' ? '~' : base.replace(/\/+$/, '');
    for (const part of clean.slice(2).split('/').filter(Boolean)) {
      acc = `${acc}/${part}`;
      segments.push({ label: part, path: acc });
    }
    return segments;
  }

  if (homeDir) {
    const normHome = stripExtendedPrefix(homeDir).replace(/\/+$/, '');
    if (clean === normHome) {
      return [{ label: '~', path: normHome, isRoot: true }];
    }
    if (clean.startsWith(`${normHome}/`)) {
      const segments: CrumbSegment[] = [{ label: '~', path: normHome, isRoot: true }];
      let acc = normHome;
      for (const part of clean.slice(normHome.length + 1).split('/').filter(Boolean)) {
        acc = `${acc}/${part}`;
        segments.push({ label: part, path: acc });
      }
      return segments;
    }
  }

  if (clean === '/') {
    return [{ label: '/', path: '/', isRoot: true }];
  }

  if (clean.startsWith('/')) {
    const segments: CrumbSegment[] = [{ label: '/', path: '/', isRoot: true }];
    let acc = '';
    for (const part of clean.slice(1).split('/').filter(Boolean)) {
      acc = `${acc}/${part}`;
      segments.push({ label: part, path: acc });
    }
    return segments;
  }

  return parseWindowsSegments(clean).slice(1);
}

function splitCompletionQuery(
  rawInput: string,
): { parentDir: string; prefix: string; sep: string } | null {
  const trimmed = rawInput.trimStart();
  if (!trimmed || trimmed === '~') return null;

  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    const sep = trimmed.includes('\\') && !trimmed.includes('/') ? '\\' : '/';
    const lastIdx = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
    const parentRaw = trimmed.slice(0, lastIdx);
    const prefix = trimmed.slice(lastIdx + 1);
    return { parentDir: parentRaw || '~', prefix, sep };
  }

  const lastSlash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  if (lastSlash < 0) return null;

  const sep = trimmed[lastSlash] === '\\' ? '\\' : '/';
  let parentDir = trimmed.slice(0, lastSlash);
  const prefix = trimmed.slice(lastSlash + 1);

  if (parentDir === '' && trimmed.startsWith('/')) {
    parentDir = '/';
  } else if (/^[A-Za-z]:$/.test(parentDir)) {
    parentDir = `${parentDir}\\`;
  }

  if (!parentDir) return null;
  return { parentDir, prefix, sep };
}

export function ScanBar({
  path,
  scanning,
  history,
  onPathChange,
  onScan,
  onRemoveHistory,
  onClearHistory,
  onError,
}: Props) {
  const os = useRuntimeOs();
  const isMac = os === 'macos';

  const [editing, setEditing] = useState(false);
  const [popover, setPopover] = useState<PopoverMode>('none');
  const [popoverLeft, setPopoverLeft] = useState(0);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [justFocused, setJustFocused] = useState(false);

  const [viewportWidth, setViewportWidth] = useState(0);
  const [collapsedCount, setCollapsedCount] = useState(0);

  const [homeDir, setHomeDir] = useState<string | null>(null);
  const [commonPlaces, setCommonPlaces] = useState<DirEntryInfo[]>([]);

  const [subdirAnchorLabel, setSubdirAnchorLabel] = useState('');
  const [subdirs, setSubdirs] = useState<DirEntryInfo[]>([]);
  const [subdirsTruncated, setSubdirsTruncated] = useState(false);
  const [subdirsLoading, setSubdirsLoading] = useState(false);
  const [subdirsError, setSubdirsError] = useState<string | null>(null);

  const [macSubdirs, setMacSubdirs] = useState<DirEntryInfo[]>([]);
  const [macSubdirsTruncated, setMacSubdirsTruncated] = useState(false);

  const barContainerRef = useRef<HTMLDivElement>(null);
  const crumbsViewportRef = useRef<HTMLDivElement>(null);
  const measureRef = useRef<HTMLDivElement>(null);
  const overflowBtnRef = useRef<HTMLButtonElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const reqSeqRef = useRef(0);
  const macReqSeqRef = useRef(0);
  const dirCacheRef = useRef<Map<string, { entries: DirEntryInfo[]; truncated: boolean }>>(
    new Map(),
  );

  // Fetch initial homeDir & OS common root locations once.
  useEffect(() => {
    let cancelled = false;
    void listSubdirectories(undefined)
      .then((res) => {
        if (cancelled) return;
        setHomeDir(res.homeDir);
        setCommonPlaces(res.entries);
      })
      .catch(() => {
        /* ignore outside Tauri or if roots probe fails */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Track breadcrumb viewport width via ResizeObserver for Explorer-style left collapsing.
  useEffect(() => {
    const el = crumbsViewportRef.current;
    if (!el || editing) return;

    const update = () => setViewportWidth(el.clientWidth);
    update();

    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setViewportWidth(entry.contentRect.width);
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [editing, isMac]);

  // Exit editing and close popovers while scanning.
  useEffect(() => {
    if (scanning) {
      setEditing(false);
      setPopover('none');
      setActiveIndex(-1);
    }
  }, [scanning]);

  const enterEditMode = useCallback(
    (openMacPalette = false) => {
      if (scanning) return;
      setEditing(true);
      setJustFocused(true);
      setActiveIndex(-1);
      if (isMac && openMacPalette) {
        setPopover('mac-palette');
        setPopoverLeft(0);
      } else if (!isMac) {
        setPopover('none');
      }
      requestAnimationFrame(() => {
        inputRef.current?.focus();
        inputRef.current?.select();
      });
    },
    [isMac, scanning],
  );

  // Keyboard shortcuts: Windows Alt+D / Ctrl+L, macOS Cmd+L / Ctrl+L.
  useEffect(() => {
    function onWindowKeyDown(e: globalThis.KeyboardEvent) {
      if (scanning) return;
      const key = e.key.toLowerCase();
      if (isMac) {
        if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && key === 'l') {
          e.preventDefault();
          enterEditMode(true);
        }
      } else if ((e.altKey && key === 'd') || (e.ctrlKey && !e.altKey && key === 'l')) {
        e.preventDefault();
        enterEditMode(false);
      }
    }
    window.addEventListener('keydown', onWindowKeyDown);
    return () => window.removeEventListener('keydown', onWindowKeyDown);
  }, [enterEditMode, isMac, scanning]);

  // Close popover & edit mode on outside click.
  useEffect(() => {
    function onPointerDown(e: MouseEvent) {
      if (!barContainerRef.current?.contains(e.target as Node)) {
        setPopover('none');
        setEditing(false);
        setActiveIndex(-1);
      }
    }
    document.addEventListener('mousedown', onPointerDown);
    return () => document.removeEventListener('mousedown', onPointerDown);
  }, []);

  // Load real-time parent directory children for macOS Finder-style completion.
  const completionQuery = useMemo(
    () => (isMac && editing && popover === 'mac-palette' ? splitCompletionQuery(path) : null),
    [isMac, editing, popover, path],
  );

  useEffect(() => {
    if (!completionQuery) {
      setMacSubdirs([]);
      setMacSubdirsTruncated(false);
      return;
    }

    const { parentDir, prefix } = completionQuery;
    const applyFilter = (entries: DirEntryInfo[], truncated: boolean) => {
      const lower = prefix.toLowerCase();
      const filtered = lower
        ? entries.filter((entry) => entry.name.toLowerCase().startsWith(lower))
        : entries;
      setMacSubdirs(filtered);
      setMacSubdirsTruncated(truncated);
    };

    const cached = dirCacheRef.current.get(parentDir);
    if (cached) {
      applyFilter(cached.entries, cached.truncated);
      return;
    }

    const seq = ++macReqSeqRef.current;
    void listSubdirectories(parentDir)
      .then((res) => {
        if (seq !== macReqSeqRef.current) return;
        dirCacheRef.current.set(parentDir, { entries: res.entries, truncated: res.truncated });
        applyFilter(res.entries, res.truncated);
      })
      .catch(() => {
        if (seq !== macReqSeqRef.current) return;
        setMacSubdirs([]);
        setMacSubdirsTruncated(false);
      });
  }, [completionQuery]);

  const winSegments = useMemo(() => parseWindowsSegments(path), [path]);
  const macSegments = useMemo(() => parseMacSegments(path, homeDir), [path, homeDir]);
  const activeSegments = isMac ? macSegments : winSegments;

  // Compute how many leading breadcrumb segments must collapse into `«`.
  useLayoutEffect(() => {
    if (editing || viewportWidth <= 0 || activeSegments.length <= 1) {
      setCollapsedCount(0);
      return;
    }

    const measureEl = measureRef.current;
    if (!measureEl) return;

    const children = Array.from(measureEl.children) as HTMLElement[];
    if (children.length !== activeSegments.length) {
      setCollapsedCount(0);
      return;
    }

    const widths = children.map((child) => child.getBoundingClientRect().width);
    const minBlankPx = 28;
    const totalWidth = widths.reduce((sum, w) => sum + w, 0);
    if (totalWidth <= viewportWidth - minBlankPx) {
      setCollapsedCount(0);
      return;
    }

    const overflowBtnPx = 26;
    const budget = Math.max(0, viewportWidth - minBlankPx - overflowBtnPx);
    let used = 0;
    let firstVisible = activeSegments.length - 1;

    for (let i = activeSegments.length - 1; i >= 0; i--) {
      const w = widths[i];
      if (i === activeSegments.length - 1) {
        used = w;
        firstVisible = i;
      } else if (used + w <= budget) {
        used += w;
        firstVisible = i;
      } else {
        break;
      }
    }

    setCollapsedCount(Math.max(1, Math.min(firstVisible, activeSegments.length - 1)));
  }, [activeSegments, viewportWidth, editing, isMac]);

  useEffect(() => {
    if (collapsedCount === 0 && popover === 'overflow') {
      setPopover('none');
      setActiveIndex(-1);
    }
  }, [collapsedCount, popover]);

  const collapsedSegments = useMemo(
    () => activeSegments.slice(0, collapsedCount),
    [activeSegments, collapsedCount],
  );
  const visibleSegments = useMemo(
    () => activeSegments.slice(collapsedCount),
    [activeSegments, collapsedCount],
  );

  async function openWinSubdirs(targetPath: string, label: string, anchorEl: HTMLElement | null) {
    if (scanning) return;
    const containerRect = barContainerRef.current?.getBoundingClientRect();
    const anchorRect = anchorEl?.getBoundingClientRect();
    const rawLeft = containerRect && anchorRect ? anchorRect.left - containerRect.left : 0;
    const maxLeft = containerRect ? Math.max(0, containerRect.width - 280) : rawLeft;
    setPopoverLeft(Math.max(0, Math.min(rawLeft, maxLeft)));
    setSubdirAnchorLabel(label);
    setEditing(false);
    setPopover('win-subdirs');
    setActiveIndex(-1);
    setSubdirsLoading(true);
    setSubdirsError(null);

    const seq = ++reqSeqRef.current;
    try {
      const res = await listSubdirectories(targetPath || undefined);
      if (seq !== reqSeqRef.current) return;
      if (res.homeDir) setHomeDir(res.homeDir);
      setSubdirs(res.entries);
      setSubdirsTruncated(res.truncated);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setSubdirs([]);
      setSubdirsTruncated(false);
      setSubdirsError(toErrorMessage(err));
    } finally {
      if (seq === reqSeqRef.current) {
        setSubdirsLoading(false);
      }
    }
  }

  function toggleWinHistory() {
    if (scanning) return;
    setPopover((prev) => (prev === 'win-history' ? 'none' : 'win-history'));
    setActiveIndex(-1);
  }

  function toggleOverflowPopover() {
    if (scanning) return;
    setPopover((prev) => (prev === 'overflow' ? 'none' : 'overflow'));
    setActiveIndex(-1);
  }

  async function browse() {
    try {
      let defaultPath: string | undefined;
      const candidates = [path.trim(), ...history].filter(Boolean);
      for (const candidate of candidates) {
        const resolved = await resolveExistingDir(candidate);
        if (resolved) {
          defaultPath = resolved;
          break;
        }
      }

      const picked = await open({
        directory: true,
        multiple: false,
        title: '选择要扫描的工作区',
        ...(defaultPath ? { defaultPath } : {}),
      });
      if (typeof picked === 'string') {
        onPathChange(picked);
        setPopover('none');
        setEditing(false);
      }
    } catch {
      /* dialog cancelled or unavailable: keep current path */
    }
  }

  async function handleOpenFileManager() {
    if (scanning) return;
    try {
      const target = path.trim() || history[0] || undefined;
      await openInFileManager(target);
    } catch (err) {
      onError?.(toErrorMessage(err));
    }
  }

  const showMacPlaces = isMac && (!path.trim() || justFocused);
  const macVisiblePlaces = showMacPlaces ? commonPlaces : [];

  const activeItems = useMemo<PaletteAction[]>(() => {
    if (popover === 'overflow') {
      return collapsedSegments.map((segment) => ({ kind: 'overflow', segment }));
    }
    if (popover === 'win-subdirs') {
      return subdirs.map((entry) => ({ kind: 'subdir', entry }));
    }
    if (popover === 'win-history') {
      return history.map((item) => ({ kind: 'history', path: item }));
    }
    if (popover === 'mac-palette') {
      const items: PaletteAction[] = [];
      for (const entry of macSubdirs) items.push({ kind: 'subdir', entry });
      for (const item of history) items.push({ kind: 'history', path: item });
      for (const entry of macVisiblePlaces) items.push({ kind: 'place', entry });
      return items;
    }
    return [];
  }, [popover, collapsedSegments, subdirs, history, macSubdirs, macVisiblePlaces]);

  function completeMacSubdir(entry: DirEntryInfo) {
    const nextPath =
      entry.path.endsWith('/') || entry.path.endsWith('\\') ? entry.path : `${entry.path}/`;
    setJustFocused(false);
    onPathChange(nextPath);
    setActiveIndex(-1);
    requestAnimationFrame(() => {
      if (inputRef.current) {
        inputRef.current.focus();
        const len = nextPath.length;
        inputRef.current.setSelectionRange(len, len);
      }
    });
  }

  function selectOverflowSegment(segment: CrumbSegment) {
    if (segment.isRoot && !isMac && segment.path === '') {
      void openWinSubdirs('', segment.label, overflowBtnRef.current);
      return;
    }
    onPathChange(segment.path);
    setPopover('none');
    setActiveIndex(-1);
  }

  function executePaletteAction(action: PaletteAction) {
    if (action.kind === 'overflow') {
      selectOverflowSegment(action.segment);
      return;
    }
    if (action.kind === 'subdir') {
      if (popover === 'mac-palette') {
        completeMacSubdir(action.entry);
      } else {
        onPathChange(action.entry.path);
        setPopover('none');
        setActiveIndex(-1);
      }
      return;
    }
    if (action.kind === 'history') {
      setPopover('none');
      setEditing(false);
      setActiveIndex(-1);
      onScan(action.path);
      return;
    }
    onPathChange(action.entry.path);
    setPopover('none');
    setEditing(false);
    setActiveIndex(-1);
  }

  function handleKeyDown(e: KeyboardEvent<HTMLElement>) {
    if (scanning) return;

    if (e.key === 'Escape') {
      if (popover !== 'none' || editing) {
        e.preventDefault();
        setPopover('none');
        setEditing(false);
        setActiveIndex(-1);
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      if (!isMac && editing && popover === 'none' && history.length > 0) {
        e.preventDefault();
        setPopover('win-history');
        setActiveIndex(0);
        return;
      }
      if (activeItems.length > 0) {
        e.preventDefault();
        setActiveIndex((prev) => (prev + 1) % activeItems.length);
      }
      return;
    }

    if (e.key === 'ArrowUp') {
      if (activeItems.length > 0) {
        e.preventDefault();
        setActiveIndex((prev) => (prev <= 0 ? activeItems.length - 1 : prev - 1));
      }
      return;
    }

    if (e.key === 'Tab' && isMac && popover === 'mac-palette' && macSubdirs.length > 0) {
      e.preventDefault();
      const highlighted = activeIndex >= 0 ? activeItems[activeIndex] : undefined;
      const target = highlighted?.kind === 'subdir' ? highlighted.entry : macSubdirs[0];
      completeMacSubdir(target);
      return;
    }

    if (e.key === 'Enter') {
      if (popover !== 'none' && activeIndex >= 0 && activeItems[activeIndex]) {
        e.preventDefault();
        executePaletteAction(activeItems[activeIndex]);
        return;
      }
      if (editing) {
        e.preventDefault();
        setPopover('none');
        setEditing(false);
        setActiveIndex(-1);
        onScan();
      }
    }
  }

  const macSubdirOffset = 0;
  const macHistoryOffset = macSubdirs.length;
  const macPlacesOffset = macSubdirs.length + history.length;

  return (
    <form
      className="flex items-center gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        setPopover('none');
        setEditing(false);
        onScan();
      }}
    >
      <div ref={barContainerRef} className="relative min-w-0 flex-1" onKeyDown={handleKeyDown}>
        {/* Hidden single-line measurement mirror for ResizeObserver breadcrumb collapsing */}
        {!editing && (
          <div ref={measureRef} className="rs-breadcrumbs-measure" aria-hidden="true">
            {activeSegments.map((seg, idx) => (
              <div key={`${seg.path}-${idx}`} className="flex shrink-0 items-center">
                {isMac ? (
                  <>
                    {idx > 0 && <ChevronRight size={12} className="mx-0.5 shrink-0" />}
                    <span className="rs-crumb-seg">
                      {seg.isRoot && seg.label === '~' && <Home size={12} />}
                      <span className="rs-crumb-label">{seg.label}</span>
                    </span>
                  </>
                ) : (
                  <>
                    <span className={`rs-crumb-seg ${seg.isRoot ? 'rs-crumb-seg-root' : ''}`}>
                      {seg.isRoot ? (
                        <Monitor size={14} />
                      ) : (
                        <span className="rs-crumb-label">{seg.label}</span>
                      )}
                    </span>
                    <span className="rs-crumb-arrow">
                      <ChevronRight size={12} />
                    </span>
                  </>
                )}
              </div>
            ))}
          </div>
        )}

        <div
          className="rs-pathbar"
          data-focused={editing || popover !== 'none' ? 'true' : 'false'}
          data-disabled={scanning ? 'true' : 'false'}
        >
          {editing ? (
            <input
              ref={inputRef}
              className="rs-pathbar-input font-mono"
              value={path}
              placeholder={
                isMac
                  ? '输入路径（如 ~/Projects 或 /Users/...），Tab 补全子目录'
                  : '输入或粘贴工作区路径，例如 D:\\code'
              }
              spellCheck={false}
              aria-label="扫描路径"
              disabled={scanning}
              onChange={(e) => {
                setJustFocused(false);
                onPathChange(e.target.value);
                setActiveIndex(-1);
                if (isMac && popover !== 'mac-palette') {
                  setPopover('mac-palette');
                }
              }}
            />
          ) : isMac ? (
            <div
              ref={crumbsViewportRef}
              className="rs-breadcrumbs"
              role="group"
              aria-label="路径栏"
              onClick={() => enterEditMode(true)}
            >
              {collapsedCount > 0 && (
                <button
                  ref={overflowBtnRef}
                  type="button"
                  className="rs-crumb-overflow"
                  disabled={scanning}
                  title="显示上级目录"
                  aria-label="展开被折叠的上级目录"
                  aria-expanded={popover === 'overflow'}
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleOverflowPopover();
                  }}
                >
                  <ChevronsLeft size={14} />
                </button>
              )}

              {macSegments.length === 0 ? (
                <span className="truncate px-2 text-xs text-muted select-none">
                  输入路径或按 <kbd className="rs-kbd">⌘L</kbd> 跳转文件夹…
                </span>
              ) : (
                visibleSegments.map((seg, idx) => (
                  <div key={`${seg.path}-${idx}`} className="flex shrink-0 items-center">
                    {(idx > 0 || collapsedCount > 0) && (
                      <ChevronRight size={12} className="mx-0.5 shrink-0 text-muted/70" />
                    )}
                    <button
                      type="button"
                      className="rs-crumb-seg"
                      disabled={scanning}
                      title={seg.path}
                      onClick={(e) => {
                        e.stopPropagation();
                        setPopover('none');
                        onPathChange(seg.path);
                      }}
                    >
                      {seg.isRoot && seg.label === '~' && (
                        <Home size={12} className="shrink-0 text-muted" />
                      )}
                      <span className="rs-crumb-label">{seg.label}</span>
                    </button>
                  </div>
                ))
              )}
              <span className="min-w-[24px] flex-1 self-stretch cursor-text" aria-hidden="true" />
            </div>
          ) : (
            <div
              ref={crumbsViewportRef}
              className="rs-breadcrumbs"
              role="group"
              aria-label="路径面包屑"
              onClick={() => enterEditMode(false)}
            >
              {collapsedCount > 0 && (
                <button
                  ref={overflowBtnRef}
                  type="button"
                  className="rs-crumb-overflow"
                  disabled={scanning}
                  title="显示上级目录"
                  aria-label="展开被折叠的上级目录"
                  aria-expanded={popover === 'overflow'}
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleOverflowPopover();
                  }}
                >
                  <ChevronsLeft size={14} />
                </button>
              )}

              {visibleSegments.map((seg, idx) => (
                <div key={`${seg.path}-${idx}`} className="flex shrink-0 items-center">
                  <button
                    type="button"
                    className={`rs-crumb-seg ${seg.isRoot ? 'rs-crumb-seg-root' : ''}`}
                    disabled={scanning}
                    title={seg.isRoot ? '此电脑' : seg.path}
                    aria-label={seg.isRoot ? '此电脑' : seg.label}
                    onClick={(e) => {
                      e.stopPropagation();
                      if (seg.isRoot) {
                        void openWinSubdirs('', seg.label, e.currentTarget);
                      } else {
                        setPopover('none');
                        onPathChange(seg.path);
                      }
                    }}
                  >
                    {seg.isRoot ? (
                      <Monitor size={14} className="text-muted" />
                    ) : (
                      <span className="rs-crumb-label">{seg.label}</span>
                    )}
                  </button>
                  <button
                    type="button"
                    className="rs-crumb-arrow"
                    disabled={scanning}
                    aria-label={`展开 ${seg.label} 子文件夹`}
                    aria-expanded={popover === 'win-subdirs' && subdirAnchorLabel === seg.label}
                    onClick={(e) => {
                      e.stopPropagation();
                      void openWinSubdirs(seg.path, seg.label, e.currentTarget);
                    }}
                  >
                    <ChevronRight size={12} />
                  </button>
                </div>
              ))}
              {!path.trim() && (
                <span className="truncate px-1.5 text-xs text-muted select-none">
                  点击盘符或空白处输入路径…
                </span>
              )}
              <span className="min-w-[24px] flex-1 self-stretch cursor-text" aria-hidden="true" />
            </div>
          )}

          {!isMac && (
            <button
              type="button"
              className="rs-pathbar-dropdown-btn"
              disabled={scanning}
              aria-label="最近扫描历史"
              aria-expanded={popover === 'win-history'}
              title="最近扫描历史"
              onClick={toggleWinHistory}
            >
              <ChevronDown size={14} />
            </button>
          )}
        </div>

        {/* Left-collapsed ancestor overflow popover */}
        {popover === 'overflow' && collapsedSegments.length > 0 && (
          <div
            className="rs-popover left-0"
            style={{ width: '240px', maxWidth: '100%' }}
            role="listbox"
            aria-label="被折叠的上级目录"
          >
            <div className="rs-popover-list">
              {collapsedSegments.map((seg, idx) => (
                <button
                  key={`${seg.path}-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={activeIndex === idx}
                  data-active={activeIndex === idx ? 'true' : 'false'}
                  className="rs-popover-item"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => selectOverflowSegment(seg)}
                >
                  {seg.isRoot && !isMac ? (
                    <Monitor size={14} className="shrink-0 text-muted" />
                  ) : seg.isRoot && seg.label === '~' ? (
                    <Home size={14} className="shrink-0 text-accent" />
                  ) : seg.path.endsWith(':\\') ? (
                    <HardDrive size={14} className="shrink-0 text-muted" />
                  ) : (
                    <Folder size={14} className="shrink-0 text-accent" />
                  )}
                  <span className="truncate">{seg.label}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Windows subdirectory drill-down popover */}
        {!isMac && popover === 'win-subdirs' && (
          <div
            className="rs-popover"
            style={{ left: `${popoverLeft}px`, width: '280px', maxWidth: '100%' }}
            role="listbox"
            aria-label={`${subdirAnchorLabel} 子文件夹`}
          >
            <div className="rs-popover-list">
              {subdirsLoading && (
                <div className="flex items-center gap-2 px-3 py-2.5 text-xs text-muted">
                  <LoaderCircle size={13} className="animate-spin text-accent" />
                  正在读取目录…
                </div>
              )}
              {!subdirsLoading && subdirsError && (
                <div className="px-3 py-2.5 text-xs text-danger">{subdirsError}</div>
              )}
              {!subdirsLoading && !subdirsError && subdirs.length === 0 && (
                <div className="px-3 py-2.5 text-xs text-muted">无子文件夹</div>
              )}
              {!subdirsLoading &&
                !subdirsError &&
                subdirs.map((entry, idx) => (
                  <button
                    key={entry.path}
                    type="button"
                    role="option"
                    aria-selected={activeIndex === idx}
                    data-active={activeIndex === idx ? 'true' : 'false'}
                    className="rs-popover-item"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      onPathChange(entry.path);
                      setPopover('none');
                      setActiveIndex(-1);
                    }}
                  >
                    {entry.path.endsWith(':\\') ? (
                      <HardDrive size={14} className="shrink-0 text-muted" />
                    ) : (
                      <Folder size={14} className="shrink-0 text-accent" />
                    )}
                    <span className="truncate">{entry.name}</span>
                  </button>
                ))}
            </div>
            {subdirsTruncated && (
              <div className="rs-popover-footer">
                <span className="text-[11px] text-muted">仅显示前 200 个子文件夹</span>
              </div>
            )}
          </div>
        )}

        {/* Windows history popover */}
        {!isMac && popover === 'win-history' && (
          <div className="rs-popover left-0 right-0" role="listbox" aria-label="最近扫描历史">
            <div className="rs-popover-list">
              {history.length === 0 ? (
                <div className="px-3 py-3 text-center text-xs text-muted">暂无扫描历史记录</div>
              ) : (
                history.map((item, idx) => (
                  <div
                    key={item}
                    role="option"
                    aria-selected={activeIndex === idx}
                    data-active={activeIndex === idx ? 'true' : 'false'}
                    className="rs-popover-item group justify-between"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      setPopover('none');
                      setEditing(false);
                      setActiveIndex(-1);
                      onScan(item);
                    }}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Clock size={13} className="shrink-0 text-muted" />
                      <span className="truncate font-mono text-xs">{item}</span>
                    </div>
                    <button
                      type="button"
                      className="rounded p-0.5 text-muted opacity-0 transition-opacity hover:bg-hover hover:text-fg group-hover:opacity-100"
                      title="删除此记录"
                      aria-label={`删除 ${item}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onRemoveHistory(item);
                      }}
                    >
                      <X size={13} />
                    </button>
                  </div>
                ))
              )}
            </div>
            {history.length > 0 && (
              <div className="rs-popover-footer">
                <span className="text-[11px] text-muted">共 {history.length} 条记录</span>
                <button
                  type="button"
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted hover:bg-hover hover:text-danger"
                  onClick={() => {
                    onClearHistory();
                    setPopover('none');
                  }}
                >
                  <Trash2 size={11} />
                  清除全部历史
                </button>
              </div>
            )}
          </div>
        )}

        {/* macOS unified Finder-style palette */}
        {isMac &&
          popover === 'mac-palette' &&
          (macSubdirs.length > 0 || history.length > 0 || macVisiblePlaces.length > 0) && (
            <div className="rs-popover left-0 right-0" role="listbox" aria-label="目录补全与历史">
              <div className="rs-popover-list max-h-80">
                {macSubdirs.length > 0 && (
                  <div>
                    <div className="rs-popover-section">
                      <span>当前子目录</span>
                      <span className="text-[10px] font-normal">Tab 补全</span>
                    </div>
                    {macSubdirs.map((entry, idx) => {
                      const globalIdx = macSubdirOffset + idx;
                      return (
                        <button
                          key={entry.path}
                          type="button"
                          role="option"
                          aria-selected={activeIndex === globalIdx}
                          data-active={activeIndex === globalIdx ? 'true' : 'false'}
                          className="rs-popover-item justify-between"
                          onMouseEnter={() => setActiveIndex(globalIdx)}
                          onClick={() => completeMacSubdir(entry)}
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <Folder size={13} className="shrink-0 text-accent" />
                            <span className="truncate font-mono text-xs">{entry.name}</span>
                          </span>
                          <span className="rs-popover-sub shrink-0 text-[11px] text-muted">进入</span>
                        </button>
                      );
                    })}
                    {macSubdirsTruncated && (
                      <div className="px-3 py-1 text-[11px] text-muted">仅显示前 200 个匹配项</div>
                    )}
                  </div>
                )}

                {history.length > 0 && (
                  <div>
                    <div className="rs-popover-section">
                      <span>最近访问</span>
                      <button
                        type="button"
                        className="text-[11px] font-normal text-muted hover:text-danger"
                        onClick={(e) => {
                          e.stopPropagation();
                          onClearHistory();
                        }}
                      >
                        清除全部历史
                      </button>
                    </div>
                    {history.map((item, idx) => {
                      const globalIdx = macHistoryOffset + idx;
                      return (
                        <div
                          key={item}
                          role="option"
                          aria-selected={activeIndex === globalIdx}
                          data-active={activeIndex === globalIdx ? 'true' : 'false'}
                          className="rs-popover-item group justify-between"
                          onMouseEnter={() => setActiveIndex(globalIdx)}
                          onClick={() => {
                            setPopover('none');
                            setEditing(false);
                            setActiveIndex(-1);
                            onScan(item);
                          }}
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <Clock size={13} className="shrink-0 text-muted" />
                            <span className="truncate font-mono text-xs">{item}</span>
                          </div>
                          <button
                            type="button"
                            className="rounded p-0.5 text-muted opacity-0 transition-opacity hover:bg-hover hover:text-fg group-hover:opacity-100"
                            title="删除此记录"
                            aria-label={`删除 ${item}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              onRemoveHistory(item);
                            }}
                          >
                            <X size={13} />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}

                {macVisiblePlaces.length > 0 && (
                  <div>
                    <div className="rs-popover-section">
                      <span>常用位置</span>
                    </div>
                    {macVisiblePlaces.map((entry, idx) => {
                      const globalIdx = macPlacesOffset + idx;
                      return (
                        <button
                          key={entry.path}
                          type="button"
                          role="option"
                          aria-selected={activeIndex === globalIdx}
                          data-active={activeIndex === globalIdx ? 'true' : 'false'}
                          className="rs-popover-item justify-between"
                          onMouseEnter={() => setActiveIndex(globalIdx)}
                          onClick={() => {
                            onPathChange(entry.path);
                            setPopover('none');
                            setEditing(false);
                            setActiveIndex(-1);
                          }}
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            {entry.name === '~' ? (
                              <Home size={13} className="shrink-0 text-accent" />
                            ) : (
                              <HardDrive size={13} className="shrink-0 text-muted" />
                            )}
                            <span className="truncate text-xs font-medium">{entry.name}</span>
                          </span>
                          <span className="rs-popover-sub max-w-[55%] truncate font-mono text-[11px] text-muted">
                            {entry.path}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}
      </div>

      {/* Right-side compact 3-action group */}
      <button
        type="button"
        className="rs-btn rs-btn-icon"
        disabled={scanning}
        title={isMac ? '在访达中打开' : '在资源管理器中打开'}
        aria-label={isMac ? '在访达中打开' : '在资源管理器中打开'}
        onClick={() => void handleOpenFileManager()}
      >
        <ExternalLink size={15} />
      </button>
      <button type="button" className="rs-btn" disabled={scanning} onClick={() => void browse()}>
        <FolderOpen size={15} />
        浏览
      </button>
      <button
        type="submit"
        className="rs-btn rs-btn-primary min-w-28"
        disabled={scanning || !path.trim()}
      >
        {scanning ? <LoaderCircle size={15} className="animate-spin" /> : <Search size={15} />}
        {scanning ? '扫描中…' : '开始扫描'}
      </button>
    </form>
  );
}
