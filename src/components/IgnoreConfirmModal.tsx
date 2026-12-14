import { useEffect } from 'react';
import { EyeOff, LoaderCircle, X } from 'lucide-react';
import { stripExtendedPrefix } from '../lib/format';
import type { IgnoreProjectInput } from '../types/contract';
import { Notice } from './Notice';

type Props = {
  projects: IgnoreProjectInput[];
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: () => void;
};

export function IgnoreConfirmModal({ projects, busy, error, onCancel, onConfirm }: Props) {
  const count = projects.length;
  const title = count === 1 ? '确认永久忽略该项目？' : `确认永久忽略以下 ${count} 个项目？`;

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
        className="rs-card flex max-h-[85vh] w-full max-w-xl flex-col shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ignore-confirm-title"
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          <div className="flex-1">
            <h2 id="ignore-confirm-title" className="text-base font-semibold">
              {title}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-muted">
              永久忽略不会删除磁盘上的任何文件，仅在后续扫描中自动跳过这些项目。您可以随时在「设置 → 忽略与恢复区」中恢复。
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            aria-label="关闭"
            disabled={busy}
            onClick={onCancel}
          >
            <X size={15} />
          </button>
        </header>

        <div className="flex flex-col gap-3 overflow-y-auto px-5 py-4">
          <div className="overflow-hidden rounded-card border border-line">
            <ul className="divide-y divide-line">
              {projects.map((project) => {
                const displayPath = stripExtendedPrefix(project.projectPath);
                return (
                  <li key={project.projectPath} className="flex items-center gap-3 px-3.5 py-2.5">
                    <EyeOff size={15} className="shrink-0 text-muted" />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{project.projectName}</div>
                      <div
                        className="mt-0.5 truncate font-mono text-xs text-muted"
                        title={displayPath}
                      >
                        {displayPath}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>

          {error && <Notice tone="danger" title="永久忽略失败">{error}</Notice>}
        </div>

        <footer className="flex items-center gap-3 border-t border-line px-5 py-3">
          <div className="text-xs text-muted tabular-nums">
            共 <span className="font-semibold text-fg">{count}</span> 个项目
          </div>
          <div className="ml-auto flex gap-2">
            <button type="button" className="rs-btn" disabled={busy} onClick={onCancel}>
              取消
            </button>
            <button
              type="button"
              className="rs-btn rs-btn-primary min-w-28"
              disabled={busy || count === 0}
              onClick={onConfirm}
            >
              {busy && <LoaderCircle size={14} className="animate-spin" />}
              {busy ? '提交中…' : '确认忽略'}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
