import { useEffect, useRef } from 'react';

type Props = {
  checked: boolean;
  indeterminate?: boolean;
  label: string;
  onChange: (next: boolean) => void;
};

/** Native tri-state checkbox (accent-colored via CSS `accent-color`). */
export function Checkbox({ checked, indeterminate = false, label, onChange }: Props) {
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);

  return (
    <input
      ref={ref}
      type="checkbox"
      className="rs-check"
      checked={checked}
      aria-label={label}
      aria-checked={indeterminate ? 'mixed' : checked}
      onClick={(e) => e.stopPropagation()}
      onChange={(e) => onChange(e.target.checked)}
    />
  );
}
