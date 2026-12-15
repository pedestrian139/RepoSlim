import { useEffect, useState } from 'react';
import { ShieldAlert, X } from 'lucide-react';
import { Checkbox } from './Checkbox';

type Props = {
  onCancel: () => void;
  onAccept: () => void;
};

const CLAUSES = [
  '我了解迁移基于 NTFS 目录联接（Junction）实现，搬家期间不可强制断电或移除目标硬盘；',
  '我了解迁移前必须关闭目标软件及相关终端/构建进程，否则会被进程锁安全拦截；',
  '我已知晓系统组件、杀毒软件、微软商店应用（UWP）与带常驻服务的程序不可迁移，且随时可在「已迁移」页一键无损迁回。',
] as const;

export function AdvancedMigrationGateModal({ onCancel, onAccept }: Props) {
  const [checked, setChecked] = useState<boolean[]>([false, false, false]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onCancel]);

  const acceptedCount = checked.filter(Boolean).length;
  const allAccepted = acceptedCount === CLAUSES.length;

  function toggleClause(index: number, next: boolean) {
    setChecked((prev) => prev.map((v, i) => (i === index ? next : v)));
  }

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
      onClick={onCancel}
    >
      <div
        className="rs-card flex max-h-[85vh] w-full max-w-xl flex-col shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="advanced-gate-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          <ShieldAlert size={20} className="mt-0.5 shrink-0 text-warn" />
          <div className="min-w-0 flex-1">
            <h2 id="advanced-gate-title" className="text-base font-semibold">
              高阶迁移安全门禁
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-muted">
              高阶迁移包含自定义目录、开发者构建缓存与已安装程序。解锁前请逐项确认以下安全须知：
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            aria-label="关闭"
            onClick={onCancel}
          >
            <X size={15} />
          </button>
        </header>

        <div className="flex flex-col gap-2.5 overflow-y-auto px-5 py-4">
          {CLAUSES.map((clause, index) => (
            <label
              key={clause}
              className="flex cursor-pointer items-start gap-3 rounded-card border border-line px-3.5 py-3 text-xs leading-relaxed transition-colors hover:bg-hover/60"
            >
              <div className="pt-0.5">
                <Checkbox
                  checked={checked[index]}
                  label={`安全条款 ${index + 1}`}
                  onChange={(next) => toggleClause(index, next)}
                />
              </div>
              <span className="text-fg">{clause}</span>
            </label>
          ))}
        </div>

        <footer className="flex items-center gap-3 border-t border-line px-5 py-3">
          <div className="text-xs text-muted tabular-nums">
            已确认 <span className="font-semibold text-fg">{acceptedCount}</span> / {CLAUSES.length} 项条款
          </div>
          <div className="ml-auto flex gap-2">
            <button type="button" className="rs-btn" onClick={onCancel}>
              取消
            </button>
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={!allAccepted}
              onClick={onAccept}
            >
              解锁高阶迁移
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
