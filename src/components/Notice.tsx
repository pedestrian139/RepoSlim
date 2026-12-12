import type { ReactNode } from 'react';
import { CircleCheck, CircleX, Info, TriangleAlert, X } from 'lucide-react';

type Tone = 'info' | 'success' | 'warn' | 'danger';

const TONE: Record<Tone, { cls: string; Icon: typeof Info }> = {
  info: { cls: 'border-line bg-card text-fg', Icon: Info },
  success: { cls: 'border-success/30 bg-success/10 text-fg', Icon: CircleCheck },
  warn: { cls: 'border-warn/30 bg-warn/10 text-fg', Icon: TriangleAlert },
  danger: { cls: 'border-danger/30 bg-danger/10 text-fg', Icon: CircleX },
};

const ICON_COLOR: Record<Tone, string> = {
  info: 'text-accent',
  success: 'text-success',
  warn: 'text-warn',
  danger: 'text-danger',
};

type Props = {
  tone: Tone;
  title: ReactNode;
  children?: ReactNode;
  onDismiss?: () => void;
};

export function Notice({ tone, title, children, onDismiss }: Props) {
  const { cls, Icon } = TONE[tone];
  return (
    <div className={`flex gap-3 rounded-card border px-4 py-3 text-sm ${cls}`} role={tone === 'danger' ? 'alert' : 'status'}>
      <Icon size={18} className={`mt-px shrink-0 ${ICON_COLOR[tone]}`} />
      <div className="min-w-0 flex-1">
        <div className="font-medium">{title}</div>
        {children && <div className="mt-1 text-muted">{children}</div>}
      </div>
      {onDismiss && (
        <button type="button" className="rs-btn rs-btn-ghost rs-btn-sm -mr-2 -mt-1 px-1.5" aria-label="关闭提示" onClick={onDismiss}>
          <X size={14} />
        </button>
      )}
    </div>
  );
}
