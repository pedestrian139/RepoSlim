import { EyeOff, Recycle, Trash2, TriangleAlert } from 'lucide-react';
import { formatBytes } from '../lib/format';
import type { CleanMode } from '../types/contract';
import { Segmented } from './Segmented';

type Props = {
  count: number;
  bytes: number;
  mode: CleanMode;
  disabled: boolean;
  onModeChange: (mode: CleanMode) => void;
  onClear: () => void;
  onIgnore: () => void;
  onClean: () => void;
};

export function ActionBar({
  count,
  bytes,
  mode,
  disabled,
  onModeChange,
  onClear,
  onIgnore,
  onClean,
}: Props) {
  const active = count > 0;
  return (
    <div className="flex flex-wrap items-center gap-4 border-t border-line bg-card px-6 py-3">
      <div className="text-sm">
        {active ? (
          <>
            已选 <span className="font-semibold tabular-nums">{count}</span> 项 · 预计释放{' '}
            <span className="font-semibold tabular-nums">{formatBytes(bytes)}</span>
          </>
        ) : (
          <span className="text-muted">勾选条目后可批量清理</span>
        )}
      </div>

      <div className="ml-auto flex items-center gap-3">
        <Segmented<CleanMode>
          label="清理模式"
          value={mode}
          disabled={disabled}
          onChange={onModeChange}
          options={[
            { value: 'recycle', label: '移入回收站', icon: <Recycle size={13} /> },
            { value: 'permanent', label: '彻底删除', icon: <TriangleAlert size={13} />, danger: true },
          ]}
        />
        {mode === 'permanent' && <span className="text-xs font-medium text-danger">不可恢复</span>}
        <button type="button" className="rs-btn rs-btn-ghost" disabled={!active || disabled} onClick={onClear}>
          清空选择
        </button>
        {active && (
          <button type="button" className="rs-btn" disabled={disabled} onClick={onIgnore}>
            <EyeOff size={14} />
            永久忽略
          </button>
        )}
        <button type="button" className="rs-btn rs-btn-primary" disabled={!active || disabled} onClick={onClean}>
          <Trash2 size={14} />
          清理选中项
        </button>
      </div>
    </div>
  );
}
