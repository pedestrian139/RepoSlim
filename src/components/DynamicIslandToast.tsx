import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface ToastInput {
  type: ToastType;
  message: string;
  duration?: number;
}

export interface ToastItem {
  id: number;
  type: ToastType;
  message: string;
  duration: number;
}

export const DEFAULT_TOAST_DURATION: Record<ToastType, number> = {
  success: 3000,
  info: 3000,
  warning: 4500,
  error: 6000,
};

const EXIT_MS = 180;
const RESUME_MIN_MS = 1200;

const ICON_META: Record<ToastType, { Icon: typeof CheckCircle2; color: string }> = {
  success: { Icon: CheckCircle2, color: '#30D158' },
  error: { Icon: AlertCircle, color: '#FF453A' },
  warning: { Icon: AlertTriangle, color: '#FF9F0A' },
  info: { Icon: Info, color: '#64D2FF' },
};

type Phase = 'idle' | 'entering' | 'visible' | 'exiting';

type Props = {
  toast: ToastItem | null;
  onDismiss: (id: number) => void;
};

export function DynamicIslandToast({ toast, onDismiss }: Props) {
  const [rendered, setRendered] = useState<ToastItem | null>(null);
  const [phase, setPhase] = useState<Phase>('idle');
  const [pulseTick, setPulseTick] = useState(0);

  const renderedRef = useRef<ToastItem | null>(null);
  const phaseRef = useRef<Phase>('idle');
  const hoveredRef = useRef(false);
  const dismissTimerRef = useRef<number | null>(null);
  const exitTimerRef = useRef<number | null>(null);
  const startedAtRef = useRef<number>(0);
  const remainingRef = useRef<number>(0);

  const clearTimers = useCallback(() => {
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current);
      dismissTimerRef.current = null;
    }
    if (exitTimerRef.current !== null) {
      window.clearTimeout(exitTimerRef.current);
      exitTimerRef.current = null;
    }
  }, []);

  const beginExit = useCallback(() => {
    const active = renderedRef.current;
    if (!active || phaseRef.current === 'exiting') return;
    clearTimers();
    phaseRef.current = 'exiting';
    setPhase('exiting');
    const closingId = active.id;
    exitTimerRef.current = window.setTimeout(() => {
      exitTimerRef.current = null;
      renderedRef.current = null;
      phaseRef.current = 'idle';
      hoveredRef.current = false;
      setRendered(null);
      setPhase('idle');
      onDismiss(closingId);
    }, EXIT_MS);
  }, [clearTimers, onDismiss]);

  const scheduleDismiss = useCallback(
    (ms: number) => {
      if (dismissTimerRef.current !== null) {
        window.clearTimeout(dismissTimerRef.current);
        dismissTimerRef.current = null;
      }
      remainingRef.current = ms;
      if (hoveredRef.current) return;
      startedAtRef.current = Date.now();
      dismissTimerRef.current = window.setTimeout(() => {
        dismissTimerRef.current = null;
        beginExit();
      }, ms);
    },
    [beginExit],
  );

  useEffect(() => {
    if (!toast) {
      if (renderedRef.current && phaseRef.current !== 'exiting') {
        beginExit();
      }
      return;
    }

    const wasVisible = renderedRef.current !== null && phaseRef.current !== 'exiting';
    if (exitTimerRef.current !== null) {
      window.clearTimeout(exitTimerRef.current);
      exitTimerRef.current = null;
    }

    renderedRef.current = toast;
    setRendered(toast);

    if (wasVisible) {
      phaseRef.current = 'visible';
      setPhase('visible');
      setPulseTick((t) => t + 1);
    } else {
      phaseRef.current = 'entering';
      setPhase('entering');
      setPulseTick(0);
    }

    scheduleDismiss(toast.duration);
  }, [toast, beginExit, scheduleDismiss]);

  useEffect(() => clearTimers, [clearTimers]);

  function handleMouseEnter() {
    if (phaseRef.current === 'exiting') return;
    hoveredRef.current = true;
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current);
      dismissTimerRef.current = null;
      const elapsed = Date.now() - startedAtRef.current;
      remainingRef.current = Math.max(0, remainingRef.current - elapsed);
    }
  }

  function handleMouseLeave() {
    hoveredRef.current = false;
    if (!renderedRef.current || phaseRef.current === 'exiting') return;
    scheduleDismiss(Math.max(remainingRef.current, RESUME_MIN_MS));
  }

  if (!rendered) return null;

  const { Icon, color } = ICON_META[rendered.type];
  const animClass =
    phase === 'entering'
      ? 'rs-island-enter'
      : phase === 'exiting'
        ? 'rs-island-exit'
        : pulseTick > 0
          ? pulseTick % 2 === 1
            ? 'rs-island-pulse-a'
            : 'rs-island-pulse-b'
          : '';

  return (
    <div className="rs-island-layer">
      <div
        className={`rs-island ${animClass}`}
        role={rendered.type === 'error' ? 'alert' : 'status'}
        aria-live={rendered.type === 'error' ? 'assertive' : 'polite'}
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
      >
        <Icon size={15} style={{ color }} className="shrink-0" aria-hidden="true" />
        <span className="rs-island-msg">{rendered.message}</span>
        <button
          type="button"
          className="rs-island-close"
          aria-label="关闭通知"
          onClick={beginExit}
        >
          <X size={13} />
        </button>
      </div>
    </div>
  );
}
