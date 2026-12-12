import { useEffect } from 'react';
import { LoaderCircle, Lock, Recycle, TriangleAlert, X } from 'lucide-react';
import { formatBytes, stripExtendedPrefix } from '../lib/format';
import type { CleanMode, SlimItem } from '../types/contract';
import { Notice } from './Notice';

export type DryRunTarget = { item: SlimItem; projectName: string };

type Props = {
  targets: DryRunTarget[];
  mode: CleanMode;
  keepRustRelease: boolean;
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: () => void;
};

export function DryRunModal({ targets, mode, keepRustRelease, busy, error, onCancel, onConfirm }: Props) {
  const total = targets.reduce((s, t) => s + t.item.sizeBytes, 0);
  const releaseCount = targets.filter((t) => t.item.hasRustRelease).length;
  const permanent = mode === 'permanent';

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onCancel]);

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6">
      <div
        className="rs-card flex max-h-[85vh] w-full max-w-2xl flex-col shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dryrun-title"
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          <div className="flex-1">
            <h2 id="dryrun-title" className="text-base font-semibold">
              Dry-Run 清理预演
            </h2>
            <p className="mt-0.5 text-xs text-muted">以下目录将被清理。确认前不会执行任何删除操作。</p>
          </div>
          <button type="button" className="rs-btn rs-btn-ghost rs-btn-sm px-1.5" aria-label="关闭" disabled={busy} onClick={onCancel}>
            <X size={15} />
          </button>
        </header>

        <div className="flex flex-col gap-3 overflow-y-auto px-5 py-4">
          {permanent ? (
            <div className="flex gap-3 rounded-card border border-danger/40 bg-danger/10 px-4 py-3 text-sm">
              <TriangleAlert size={18} className="mt-px shrink-0 text-danger" />
              <div>
                <div className="font-semibold text-danger">高危：彻底删除</div>
                <div className="mt-0.5 text-muted">文件将绕过回收站直接从磁盘抹除，无法恢复。</div>
              </div>
            </div>
          ) : (
            <div className="flex gap-3 rounded-card border border-line px-4 py-3 text-sm">
              <Recycle size={18} className="mt-px shrink-0 text-accent" />
              <div>
                <div className="font-medium">移入回收站</div>
                <div className="mt-0.5 text-muted">可随时从系统回收站 / 废纸篓中恢复。</div>
              </div>
            </div>
          )}

          <div className="flex gap-3 rounded-card border border-line px-4 py-3 text-sm">
            <Lock size={18} className={`mt-px shrink-0 ${keepRustRelease ? 'text-accent' : 'text-muted'}`} />
            <div>
              <div className="font-medium">Rust release 保护：{keepRustRelease ? '已开启' : '已关闭'}</div>
              {releaseCount > 0 && (
                <div className={`mt-0.5 ${keepRustRelease ? 'text-muted' : 'text-warn'}`}>
                  {keepRustRelease
                    ? `${releaseCount} 个 target 目录含 release 产物：将保留 target/release，仅清理 debug、incremental 等缓存（实际释放空间会小于预估）。`
                    : `${releaseCount} 个 target 目录含 release 产物：保护已关闭，release 产物将一并清理。`}
                </div>
              )}
            </div>
          </div>

          <div className="overflow-hidden rounded-card border border-line">
            <ul className="divide-y divide-line">
              {targets.map(({ item, projectName }) => (
                <li key={item.id} className="flex items-center gap-3 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono text-xs" title={stripExtendedPrefix(item.path)}>
                      {stripExtendedPrefix(item.path)}
                    </div>
                    <div className="text-[11px] text-muted">
                      {projectName} · {item.category}
                      {item.hasRustRelease && keepRustRelease && ' · 保留 release'}
                    </div>
                  </div>
                  <span className="text-xs tabular-nums">{formatBytes(item.sizeBytes)}</span>
                </li>
              ))}
            </ul>
          </div>

          {error && <Notice tone="danger" title="清理失败">{error}</Notice>}
        </div>

        <footer className="flex items-center gap-3 border-t border-line px-5 py-3">
          <div className="text-sm">
            共 <span className="font-semibold tabular-nums">{targets.length}</span> 项 · 预计释放{' '}
            <span className="font-semibold tabular-nums">{formatBytes(total)}</span>
          </div>
          <div className="ml-auto flex gap-2">
            <button type="button" className="rs-btn" disabled={busy} onClick={onCancel}>
              取消
            </button>
            <button
              type="button"
              className={`rs-btn ${permanent ? 'rs-btn-danger' : 'rs-btn-primary'} min-w-32`}
              disabled={busy || targets.length === 0}
              onClick={onConfirm}
            >
              {busy && <LoaderCircle size={14} className="animate-spin" />}
              {busy ? '清理中…' : permanent ? '确认彻底删除' : '确认移入回收站'}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
