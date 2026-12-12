import { STACK_META, stackOf } from '../lib/stack';

export function StackTag({ value, label }: { value: string; label?: string }) {
  const { color } = STACK_META[stackOf(value)];
  return (
    <span
      className="rs-pill"
      style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}
    >
      {label ?? value}
    </span>
  );
}

export function ActivityPill({ days }: { days: number | null }) {
  if (days === null) return <span className="rs-pill bg-hover text-muted">无源码</span>;
  if (days >= 30) return <span className="rs-pill bg-warn/15 text-warn">{days} 天未改动</span>;
  return (
    <span className="rs-pill bg-success/15 text-success">
      {days === 0 ? '今天活跃' : `${days} 天前活跃`}
    </span>
  );
}
