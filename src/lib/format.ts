import type { Ecosystem } from '../types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = bytes / 1024 ** exponent;
  const decimals = exponent === 0 ? 0 : value >= 100 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[exponent]}`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatTimestamp(ts: number): string {
  if (!Number.isFinite(ts) || ts <= 0) return '—';
  const ms = ts < 1e12 ? ts * 1000 : ts;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return '—';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function stripExtendedPrefix(path: string): string {
  if (path.startsWith('\\\\?\\UNC\\')) {
    return `\\\\${path.slice(8)}`;
  }
  if (path.startsWith('\\\\?\\')) {
    return path.slice(4);
  }
  return path;
}

/** Comparable path key: no `\\?\` prefix, `/` separators, no trailing slash, case-folded. */
export function pathKey(path: string): string {
  return stripExtendedPrefix(path).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
}

export function toErrorMessage(error: unknown): string {
  if (typeof error === 'string') return error;
  if (error instanceof Error) return error.message;
  try {
    return JSON.stringify(error);
  } catch {
    return String(error);
  }
}

export function getAnchorLabel(anchorPath: string): string {
  const clean = stripExtendedPrefix(anchorPath).replace(/[\\/]+$/, '');
  const parts = clean.split(/[\\/]/);
  return parts[parts.length - 1] || clean;
}

export const ECOSYSTEM_META: Record<
  Ecosystem,
  { label: string; badgeClass: string }
> = {
  node: {
    label: 'Node.js / 前端',
    badgeClass: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
  },
  rust: {
    label: 'Rust',
    badgeClass: 'bg-orange-500/15 text-orange-300 ring-orange-500/30',
  },
  python: {
    label: 'Python',
    badgeClass: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
  },
  'java-gradle': {
    label: 'Java / Gradle',
    badgeClass: 'bg-violet-500/15 text-violet-300 ring-violet-500/30',
  },
  'java-maven': {
    label: 'Java / Maven',
    badgeClass: 'bg-rose-500/15 text-rose-300 ring-rose-500/30',
  },
  'cpp-cmake': {
    label: 'C/C++ (CMake)',
    badgeClass: 'bg-blue-500/15 text-blue-300 ring-blue-500/30',
  },
  dotnet: {
    label: 'C# / .NET',
    badgeClass: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
  },
  swift: {
    label: 'Swift (SPM)',
    badgeClass: 'bg-orange-500/15 text-orange-300 ring-orange-500/30',
  },
  zig: {
    label: 'Zig',
    badgeClass: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
  },
  scala: {
    label: 'Scala (sbt)',
    badgeClass: 'bg-red-500/15 text-red-300 ring-red-500/30',
  },
  elixir: {
    label: 'Elixir (Mix)',
    badgeClass: 'bg-purple-500/15 text-purple-300 ring-purple-500/30',
  },
  flutter: {
    label: 'Flutter / Dart',
    badgeClass: 'bg-cyan-500/15 text-cyan-300 ring-cyan-500/30',
  },
  unity: {
    label: 'Unity',
    badgeClass: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
  },
  godot: {
    label: 'Godot',
    badgeClass: 'bg-blue-500/15 text-blue-300 ring-blue-500/30',
  },
  unreal: {
    label: 'Unreal Engine',
    badgeClass: 'bg-zinc-500/15 text-zinc-300 ring-zinc-500/30',
  },
};
