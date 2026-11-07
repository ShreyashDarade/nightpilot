import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { buttonStyles } from '@/components/ui/button';
import { cn } from '@/lib/ui/cn';

/**
 * Deliberate "hold to confirm" control. Works with pointer and keyboard (hold Space/Enter).
 * Releasing early cancels. `onConfirm` fires once when the hold completes.
 */
export function HoldButton({
  onConfirm,
  children,
  durationMs = 1200,
  disabled,
  variant = 'success',
  className,
  hint,
  busy,
}: {
  onConfirm: () => void;
  children: ReactNode;
  durationMs?: number;
  disabled?: boolean;
  variant?: 'success' | 'danger' | 'primary';
  className?: string;
  hint?: string;
  busy?: boolean;
}) {
  const [progress, setProgress] = useState(0);
  const [announce, setAnnounce] = useState('');
  const raf = useRef<number>();
  const start = useRef(0);
  const holding = useRef(false);
  const done = useRef(false);
  const hintId = useRef(`hold-${Math.random().toString(36).slice(2, 8)}`).current;

  const cancel = useCallback(() => {
    if (!holding.current) return;
    holding.current = false;
    if (raf.current) cancelAnimationFrame(raf.current);
    if (!done.current) {
      setProgress(0);
      setAnnounce('Released before confirming. Nothing was changed.');
    }
  }, []);

  const tick = useCallback(() => {
    if (!holding.current) return;
    const p = Math.min(1, (performance.now() - start.current) / durationMs);
    setProgress(p);
    if (p >= 1) {
      holding.current = false;
      done.current = true;
      setAnnounce('Confirmed.');
      onConfirm();
      window.setTimeout(() => {
        done.current = false;
        setProgress(0);
      }, 600);
      return;
    }
    raf.current = requestAnimationFrame(tick);
  }, [durationMs, onConfirm]);

  const begin = useCallback(() => {
    if (disabled || busy || holding.current || done.current) return;
    holding.current = true;
    start.current = performance.now();
    setAnnounce('Holding…');
    raf.current = requestAnimationFrame(tick);
  }, [disabled, busy, tick]);

  useEffect(
    () => () => {
      if (raf.current) cancelAnimationFrame(raf.current);
    },
    [],
  );

  return (
    <>
      <button
        type="button"
        disabled={disabled || busy}
        aria-describedby={hintId}
        data-progress={progress.toFixed(2)}
        onPointerDown={(e) => {
          if (e.button === 0) begin();
        }}
        onPointerUp={cancel}
        onPointerLeave={cancel}
        onPointerCancel={cancel}
        onKeyDown={(e) => {
          if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) {
            e.preventDefault();
            begin();
          }
        }}
        onKeyUp={(e) => {
          if (e.key === ' ' || e.key === 'Enter') cancel();
        }}
        onBlur={cancel}
        onContextMenu={(e) => e.preventDefault()}
        className={cn(buttonStyles({ variant, size: 'lg' }), 'relative touch-none overflow-hidden', className)}
      >
        <span aria-hidden className="absolute inset-y-0 left-0 bg-white/30" style={{ width: `${progress * 100}%` }} />
        <span className="relative flex items-center gap-2">{children}</span>
      </button>
      <span id={hintId} className="sr-only">
        {hint ?? `Press and hold for ${(durationMs / 1000).toFixed(1)} seconds to confirm. Release early to cancel.`}
      </span>
      <span className="sr-only" role="status" aria-live="polite">
        {announce}
      </span>
    </>
  );
}
