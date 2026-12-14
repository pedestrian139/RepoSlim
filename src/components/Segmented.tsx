import type { ReactNode } from 'react';

export type SegmentedOption<T extends string> = {
  value: T;
  label: string;
  icon?: ReactNode;
  badge?: number;
  danger?: boolean;
};

type Props<T extends string> = {
  value: T;
  options: SegmentedOption<T>[];
  label: string;
  disabled?: boolean;
  onChange: (value: T) => void;
};

export function Segmented<T extends string>({ value, options, label, disabled, onChange }: Props<T>) {
  return (
    <div className="rs-seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          data-danger={o.danger ? '' : undefined}
          disabled={disabled}
          onClick={() => onChange(o.value)}
        >
          {o.icon}
          <span>{o.label}</span>
          {o.badge !== undefined && <span className="rs-tab-badge tabular-nums">{o.badge}</span>}
        </button>
      ))}
    </div>
  );
}
