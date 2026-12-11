import { useEffect } from 'react';
import {
  Flame,
  LoaderCircle,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import type { CleanMode, ScanItem } from '../types';
import {
  ECOSYSTEM_META,
  formatBytes,
  stripExtendedPrefix,
} from '../lib/format';

interface ConfirmCleanModalProps {
  open: boolean;
  items: ScanItem[];
  mode: CleanMode;
  isCleaning: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmCleanModal({
  open,
  items,
  mode,
  isCleaning,
  onCancel,
  onConfirm,
}: ConfirmCleanModalProps) {
  useEffect(() => {
    if (!open || isCleaning) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, isCleaning, onCancel]);

  if (!open) return null;

  const isPermanent = mode === 'permanent';
  const totalBytes = items.reduce((sum, item) => sum + item.sizeBytes, 0);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-clean-title"
      onClick={() => {
        if (!isCleaning) onCancel();
      }}
    >
      <div
        className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-slate-800 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-5 py-4">
          <div className="flex items-start gap-3">
            <div
              className={`mt-0.5 rounded-lg p-2 ${
                isPermanent
                  ? 'bg-red-500/15 text-red-400'
                  : 'bg-sky-500/15 text-sky-400'
              }`}
            >
              {isPermanent ? (
                <TriangleAlert className="h-5 w-5" />
              ) : (
                <Trash2 className="h-5 w-5" />
              )}
            </div>
            <div>
              <h2
                id="confirm-clean-title"
                className="text-base font-semibold text-slate-100"
              >
                {isPermanent ? '确认彻底删除以下目录？' : '确认将以下目录移入回收站？'}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                共 {items.length} 项，预计释放{' '}
                <span className="font-medium text-slate-200 tabular-nums">
                  {formatBytes(totalBytes)}
                </span>
                。清理前后端将再次校验锚点、黑名单与非软链接属性。
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={isCleaning}
            aria-label="关闭确认弹窗"
            className="rounded-md p-1 text-slate-400 transition hover:bg-slate-800 hover:text-slate-200 disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {isPermanent && (
          <div className="mx-5 mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200">
            <Flame className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
            <span>
              当前为 <strong>彻底删除模式</strong>，文件将直接从磁盘移除且
              <strong>无法从系统回收站恢复</strong>，请仔细核对下方完整路径清单。
            </span>
          </div>
        )}

        <div className="flex-1 overflow-y-auto px-5 py-4">
          <div className="mb-2 text-xs font-medium text-slate-400">
            待处理完整目标路径清单（{items.length}）
          </div>
          <ul className="divide-y divide-slate-800/80 rounded-lg border border-slate-800 bg-slate-950/60">
            {items.map((item) => {
              const eco = ECOSYSTEM_META[item.ecosystem];
              return (
                <li
                  key={item.path}
                  className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="break-all font-mono text-slate-200">
                      {stripExtendedPrefix(item.path)}
                    </div>
                    <div className="mt-1 flex items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset ${eco.badgeClass}`}
                      >
                        {eco.label}
                      </span>
                      <span className="text-slate-500">{item.ruleName}</span>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-slate-300 tabular-nums">
                    {formatBytes(item.sizeBytes)}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="flex items-center justify-between gap-3 border-t border-slate-800 bg-slate-900/90 px-5 py-3.5">
          <span className="text-xs text-slate-400">
            模式：
            <strong
              className={isPermanent ? 'text-red-400' : 'text-sky-300'}
            >
              {isPermanent ? '彻底删除（不可恢复）' : '移入回收站（推荐）'}
            </strong>
          </span>
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={onCancel}
              disabled={isCleaning}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-40"
            >
              取消
            </button>
            <button
              type="button"
              onClick={onConfirm}
              disabled={isCleaning}
              className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold text-white transition disabled:opacity-50 ${
                isPermanent
                  ? 'bg-red-600 hover:bg-red-500'
                  : 'bg-sky-600 hover:bg-sky-500'
              }`}
            >
              {isCleaning ? (
                <>
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                  正在清理...
                </>
              ) : isPermanent ? (
                <>
                  <Flame className="h-3.5 w-3.5" />
                  确认彻底删除
                </>
              ) : (
                <>
                  <Trash2 className="h-3.5 w-3.5" />
                  确认移入回收站
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
