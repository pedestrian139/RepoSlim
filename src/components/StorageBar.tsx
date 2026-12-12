import { useMemo } from 'react';
import { formatBytes, formatDuration } from '../lib/format';
import { STACK_META, stackOf, type StackKey } from '../lib/stack';
import type { ScanResult } from '../types/contract';

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div>
      <div className="text-xs text-muted">{label}</div>
      <div className="text-lg font-semibold tabular-nums">{value}</div>
    </div>
  );
}

export function StorageBar({ result }: { result: ScanResult }) {
  const segments = useMemo(() => {
    const totals = new Map<StackKey, number>();
    for (const p of result.projects) {
      for (const i of p.items) {
        const k = stackOf(i.category);
        totals.set(k, (totals.get(k) ?? 0) + i.sizeBytes);
      }
    }
    return [...totals].filter(([, b]) => b > 0).sort((a, b) => b[1] - a[1]);
  }, [result]);

  const total = segments.reduce((s, [, b]) => s + b, 0);
  const pct = (b: number) => (total > 0 ? (b / total) * 100 : 0);

  return (
    <section className="rs-card p-5" aria-label="空间占比">
      <div className="flex flex-wrap items-end gap-x-10 gap-y-3">
        <div>
          <div className="text-xs text-muted">可释放空间</div>
          <div className="text-3xl font-semibold tracking-tight tabular-nums">{formatBytes(result.totalBloatBytes)}</div>
        </div>
        <Stat label="命中项目" value={result.projects.length} />
        <Stat label="可清理目录" value={result.totalItems} />
        <Stat label="扫描耗时" value={formatDuration(result.elapsedMs)} />
      </div>

      <div className="mt-4 flex h-2.5 gap-0.5 overflow-hidden rounded-full bg-hover">
        {segments.map(([k, b]) => (
          <div
            key={k}
            title={`${STACK_META[k].label} ${formatBytes(b)}`}
            style={{ width: `${pct(b)}%`, background: STACK_META[k].color }}
          />
        ))}
      </div>

      <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
        {segments.map(([k, b]) => (
          <li key={k} className="flex items-center gap-1.5">
            <span className="size-2 rounded-full" style={{ background: STACK_META[k].color }} />
            {STACK_META[k].label}
            <span className="text-fg tabular-nums">{formatBytes(b)}</span>
            <span className="tabular-nums">{pct(b).toFixed(1)}%</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
