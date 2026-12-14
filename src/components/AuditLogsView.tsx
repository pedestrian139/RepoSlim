import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ChevronRight, LoaderCircle, RefreshCw } from 'lucide-react';
import { formatBytes, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import { getAuditLogs } from '../lib/tauri';
import type { AuditLogEntry, AuditStatus } from '../types/contract';
import type { ToastInput } from './DynamicIslandToast';

const STATUS: Record<AuditStatus, { label: string; cls: string }> = {
  success: { label: '成功', cls: 'bg-success/15 text-success' },
  partial: { label: '部分失败', cls: 'bg-warn/15 text-warn' },
  failed: { label: '失败', cls: 'bg-danger/15 text-danger' },
};

type Props = {
  refreshKey: number;
  onNotify: (input: ToastInput) => void;
};

export function AuditLogsView({ refreshKey, onNotify }: Props) {
  const [logs, setLogs] = useState<AuditLogEntry[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setLogs(await getAuditLogs(100));
    } catch (e) {
      const message = toErrorMessage(e);
      setError(message);
      onNotify({ type: 'error', message: `读取审计日志失败：${message}` });
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  return (
    <div className="rs-page h-full overflow-y-auto">
      <header className="mb-5 flex items-end gap-3">
        <div className="flex-1">
          <h1 className="text-xl font-semibold">清理日志</h1>
          <p className="mt-1 text-sm text-muted">最近 100 条本地审计记录</p>
        </div>
        <button type="button" className="rs-btn" disabled={loading} onClick={() => void load()}>
          {loading ? <LoaderCircle size={14} className="animate-spin" /> : <RefreshCw size={14} />}
          刷新
        </button>
      </header>

      {error && (!logs || logs.length === 0) && (
        <div className="rs-card flex flex-col items-center gap-2 p-10 text-center text-sm text-muted">
          <AlertCircle size={26} strokeWidth={1.5} className="text-danger" />
          <div className="font-medium text-fg">暂时无法读取清理日志</div>
          <div className="max-w-lg text-xs text-muted">{error}</div>
        </div>
      )}

      {logs && logs.length === 0 && !error && (
        <div className="rs-card p-10 text-center text-sm text-muted">暂无清理记录</div>
      )}

      {logs && logs.length > 0 && (
        <ul className="rs-card divide-y divide-line overflow-hidden">
          {logs.map((log) => {
            const open = openId === log.id;
            const status = STATUS[log.status];
            return (
              <li key={log.id}>
                <button
                  type="button"
                  className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-hover"
                  aria-expanded={open}
                  onClick={() => setOpenId(open ? null : log.id)}
                >
                  <ChevronRight size={15} className={`shrink-0 text-muted transition-transform ${open ? 'rotate-90' : ''}`} />
                  <span className={`rs-pill ${status.cls}`}>{status.label}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{log.projectName}</span>
                    <span className="block truncate font-mono text-xs text-muted">{stripExtendedPrefix(log.projectRoot)}</span>
                  </span>
                  <span className={`rs-pill ${log.mode === 'permanent' ? 'bg-danger/12 text-danger' : 'bg-hover text-muted'}`}>
                    {log.mode === 'permanent' ? '彻底删除' : '回收站'}
                  </span>
                  <span className="w-20 text-right text-sm font-semibold tabular-nums">{formatBytes(log.freedBytes)}</span>
                  <span className="w-40 text-right text-xs text-muted tabular-nums">
                    {new Date(log.timestamp).toLocaleString()}
                  </span>
                </button>
                {open && (
                  <pre className="max-h-80 overflow-auto border-t border-line bg-hover px-4 py-3 font-mono text-xs leading-relaxed select-text">
                    {JSON.stringify(log, null, 2)}
                  </pre>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
