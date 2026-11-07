import { AnimatePresence, motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, Construction, Copy, Hourglass, Info, Loader2, RefreshCw, ShieldX, X, type LucideIcon } from 'lucide-react';
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { ApiError, isUnavailable } from '@/api/client';
import { busyMessage, isBusy, isShed, type BusyQuery } from '@/api/shed';
import { cn } from '@/lib/ui/cn';
import { Button } from './button';

export const Skeleton = ({ className }: { className?: string }) => <div aria-hidden className={cn('skeleton h-4 w-full', className)} />;

export function LoadingRows({ rows = 6, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn('space-y-2.5', className)} role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-11" />
      ))}
      <span className="sr-only">Loading…</span>
    </div>
  );
}

export function EmptyState({ icon: Icon = Info, title, children, action }: { icon?: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      <span className="grid h-12 w-12 place-items-center rounded-full border border-line/25 bg-raised/50 text-subtle">
        <Icon className="h-5 w-5" aria-hidden />
      </span>
      <h3 className="font-display text-base font-medium">{title}</h3>
      {children && <p className="max-w-md text-sm text-muted">{children}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

/** 429 RATE_LIMITED: say when to retry (Retry-After seconds) instead of the raw message. */
export const rateLimitMessage = (retryAfter?: number) => (retryAfter ? `Too many attempts, retry in ${retryAfter}s.` : 'Too many attempts, retry in a moment.');

export function errorInfo(error: unknown): { title: string; message: string; code?: string; requestId?: string; forbidden: boolean; busy?: boolean } {
  if (error instanceof ApiError) {
    const forbidden = error.status === 403;
    // Overload shedding: not a fault, just "come back in a moment" (Retry-After seconds).
    // "Busy" means a shed response (Retry-After / X-Shed / code OVERLOADED) or a bare proxy 503 with no API error body (code HTTP_503). Any other
    // 503 is the API reporting that something it needs is unavailable (for example CONNECTOR_UNAVAILABLE: no response connector is configured):
    // show the API's own words, not "try again".
    if (error.status === 503 && (error.shed !== undefined || error.retryAfter !== undefined || error.code === 'OVERLOADED' || error.code.startsWith('HTTP_'))) {
      return { title: 'The system is busy', message: busyMessage(error.retryAfter), code: error.code, requestId: error.requestId, forbidden: false, busy: true };
    }
    if (error.status === 503) {
      return { title: 'Not available right now', message: error.message, code: error.code, requestId: error.requestId, forbidden: false };
    }
    if (error.status === 429 || error.code === 'RATE_LIMITED') {
      return { title: 'Too many attempts', message: rateLimitMessage(error.retryAfter), code: error.code, requestId: error.requestId, forbidden: false };
    }
    if (error.status === 413) {
      return { title: 'Too large', message: 'That upload is larger than the server accepts. Split it or trim it and try again.', code: error.code, requestId: error.requestId, forbidden: false };
    }
    return {
      title: forbidden ? 'Not permitted' : error.status === 404 ? 'Not found' : error.status === 0 ? 'Connection problem' : 'Something went wrong',
      message: error.message,
      code: error.code,
      requestId: error.requestId,
      forbidden,
    };
  }
  return { title: 'Something went wrong', message: error instanceof Error ? error.message : 'Unexpected error.', forbidden: false };
}

export function RequestId({ id }: { id?: string }) {
  if (!id) return null;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs text-subtle">
      Request ID <span className="text-muted">{id}</span>
      <button
        type="button"
        aria-label="Copy request ID"
        className="rounded p-0.5 hover:bg-fg/10 hover:text-fg"
        onClick={() => void navigator.clipboard?.writeText(id)}
      >
        <Copy className="h-3 w-3" />
      </button>
    </span>
  );
}

/** Calm state for a route the connected backend doesn't serve yet (Phase rollout), instead of an error. */
export function NotAvailableState({ error, compact, what = 'This area' }: { error?: unknown; compact?: boolean; what?: string }) {
  const requestId = error instanceof ApiError ? error.requestId : undefined;
  return (
    <div role="status" className={cn('flex flex-col items-center gap-2 text-center', compact ? 'px-4 py-6' : 'px-6 py-14')}>
      <span className="grid h-11 w-11 place-items-center rounded-full border border-line/25 bg-raised/50 text-subtle">
        <Construction className="h-5 w-5" aria-hidden />
      </span>
      <h3 className="font-display text-base font-medium">Not available yet</h3>
      <p className="max-w-md text-sm text-muted">{what} isn’t served by the connected API yet. It will appear here as soon as the backend enables it; nothing is broken on your side.</p>
      <RequestId id={requestId} />
    </div>
  );
}

/** Calm state for a shed (503/429 + Retry-After) response that outlasted the automatic retries. Not an error screen. */
export function BusyState({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = errorInfo(error);
  return (
    <div role="status" className={cn('flex flex-col items-center gap-2 text-center', compact ? 'px-4 py-6' : 'px-6 py-14')}>
      <span className="grid h-11 w-11 place-items-center rounded-full border border-warn/40 bg-warn/10 text-warn">
        <Hourglass className="h-5 w-5" aria-hidden />
      </span>
      <h3 className="font-display text-base font-medium">The system is busy</h3>
      <p className="max-w-md text-sm text-muted">{e.message}</p>
      {onRetry && (
        <Button size="sm" variant="outline" className="mt-2" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Retry now
        </Button>
      )}
    </div>
  );
}

/**
 * Subtle "Busy, retrying…" note for pages whose data is stale because the API shed a request (503). The polite live
 * region is always mounted so assistive tech announces the text when it appears. Pass one query or several.
 */
export function BusyIndicator({ queries, className }: { queries: BusyQuery | BusyQuery[]; className?: string }) {
  const list = Array.isArray(queries) ? queries : [queries];
  const busy = list.some(isBusy);
  const loadedAt = Math.max(0, ...list.map((q) => (q.data !== undefined && q.dataUpdatedAt ? q.dataUpdatedAt : 0)));
  const at = loadedAt ? new Date(loadedAt) : null;
  return (
    <div role="status" aria-live="polite" className={className}>
      {busy && (
        <p className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 rounded-md border border-warn/30 bg-warn/10 px-2.5 py-1 text-xs text-warn" data-testid="busy-indicator">
          <span className="inline-flex items-center gap-1.5 font-medium">
            <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" aria-hidden /> Busy, retrying…
          </span>
          {at && (
            <span className="text-muted">
              Showing data from <time dateTime={at.toISOString()}>{at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</time>
            </span>
          )}
        </p>
      )}
    </div>
  );
}

export function ErrorState({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  if (isUnavailable(error)) return <NotAvailableState error={error} compact={compact} />;
  if (isShed(error)) return <BusyState error={error} onRetry={onRetry} compact={compact} />;
  const e = errorInfo(error);
  const Icon = e.forbidden ? ShieldX : AlertTriangle;
  return (
    <div role="alert" className={cn('flex flex-col items-center gap-2 text-center', compact ? 'px-4 py-6' : 'px-6 py-14')}>
      <span className="grid h-11 w-11 place-items-center rounded-full border border-sev-critical/40 bg-sev-critical/10 text-sev-critical">
        <Icon className="h-5 w-5" aria-hidden />
      </span>
      <h3 className="font-display text-base font-medium">{e.title}</h3>
      <p className="max-w-md text-sm text-muted">{e.message}</p>
      {e.code && <p className="font-mono text-xs text-subtle">{e.code}</p>}
      <RequestId id={e.requestId} />
      {onRetry && !e.forbidden && (
        <Button size="sm" variant="outline" className="mt-2" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Retry
        </Button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ toasts */
type Tone = 'success' | 'error' | 'info';
interface ToastItem {
  id: number;
  tone: Tone;
  title: string;
  description?: string;
  requestId?: string;
}
const ToastCtx = createContext<{ toast: (t: Omit<ToastItem, 'id'>) => void; fromError: (e: unknown, title?: string) => void }>({
  toast: () => undefined,
  fromError: () => undefined,
});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const dismiss = (id: number) => setItems((xs) => xs.filter((x) => x.id !== id));
  const toast = useCallback((t: Omit<ToastItem, 'id'>) => {
    const id = Date.now() + Math.random();
    setItems((xs) => [...xs.slice(-3), { ...t, id }]);
    setTimeout(() => setItems((xs) => xs.filter((x) => x.id !== id)), t.tone === 'error' ? 9000 : 4500);
  }, []);
  const fromError = useCallback(
    (e: unknown, title = 'Action failed') => {
      const i = errorInfo(e);
      // a busy API is not a failure: keep the caller's title, say how long to wait, and don't alarm (info, not error)
      toast({ tone: i.busy ? 'info' : 'error', title, description: i.message, requestId: i.requestId });
    },
    [toast],
  );
  const value = useMemo(() => ({ toast, fromError }), [toast, fromError]);
  const icons: Record<Tone, LucideIcon> = { success: CheckCircle2, error: AlertTriangle, info: Info };
  const tones: Record<Tone, string> = { success: 'text-ok', error: 'text-sev-critical', info: 'text-cyan-text' };
  return (
    <ToastCtx.Provider value={value}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[90] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" aria-live="polite" aria-atomic="false">
        <AnimatePresence>
          {items.map((t) => {
            const Icon = icons[t.tone];
            return (
              <motion.div
                key={t.id}
                layout
                initial={{ opacity: 0, y: 16, scale: 0.97 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, x: 40 }}
                role={t.tone === 'error' ? 'alert' : 'status'}
                className="glass-solid pointer-events-auto flex gap-3 p-3.5"
              >
                <Icon className={cn('mt-0.5 h-4 w-4 shrink-0', tones[t.tone])} aria-hidden />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">{t.title}</p>
                  {t.description && <p className="mt-0.5 text-sm text-muted">{t.description}</p>}
                  <RequestId id={t.requestId} />
                </div>
                <button type="button" aria-label="Dismiss notification" onClick={() => dismiss(t.id)} className="h-6 w-6 shrink-0 rounded p-1 text-subtle hover:bg-fg/10 hover:text-fg">
                  <X className="h-4 w-4" />
                </button>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </ToastCtx.Provider>
  );
}
