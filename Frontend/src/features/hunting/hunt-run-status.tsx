import { Loader2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { ApiError } from '@/api/client';
import { Panel } from '@/components/panel';
import { Button } from '@/components/ui/button';
import { ErrorState } from '@/components/ui/feedback';
import { NARROW_HINT, NARROW_HINT_GUARD, huntWaitText, isHuntTimeGuard, suggestNarrowing, type WindowChoice } from '@/lib/domain/hunt-wait';

/**
 * Shown above the results while a hunt runs, and when it ended in an error. While it runs: what is happening and for how long, in words (not only a spinner on the button).
 * When it failed: the error stays on the page instead of a toast that disappears after a few seconds. A hunt the API says is too broad (or that timed out or found the service busy) gets an actionable
 * notice: the API's own words, the hint to narrow the window, and one button per shorter window that sets it and runs the same query again.
 */
export function HuntRunStatus({ running, error, onRetry, narrower = [], onNarrow }: {
  running: boolean;
  error: unknown;
  onRetry: () => void;
  narrower?: WindowChoice[];
  onNarrow?: (id: WindowChoice['id']) => void;
}) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    if (!running) { setElapsed(0); return; }
    const t0 = Date.now();
    const id = setInterval(() => setElapsed((Date.now() - t0) / 1000), 1000);
    return () => clearInterval(id);
  }, [running]);

  if (running) {
    return (
      <div role="status" data-testid="hunt-running" className="glass flex items-start gap-3 p-4 text-sm">
        <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-cyan-text" aria-hidden />
        <span>{huntWaitText(elapsed)}</span>
      </div>
    );
  }
  if (!error) return null;

  const api = error instanceof ApiError ? error : null;
  if (api && suggestNarrowing(api)) {
    const guard = isHuntTimeGuard(api);
    return (
      <Panel title={guard ? 'This search is too broad to finish quickly' : 'The hunt did not finish'} id="hunt-failed">
        <div role="alert" data-testid="hunt-narrow" className="space-y-3 text-sm">
          <p>{guard ? api.message : `The search did not finish (${api.status}${api.code ? `, ${api.code}` : ''}). A shorter time window is faster.`}</p>
          <p className="text-muted">{guard ? NARROW_HINT_GUARD : NARROW_HINT}</p>
          <div className="flex flex-wrap items-center gap-2">
            {narrower.map((w) => (
              <Button key={w.id} size="sm" variant="outline" onClick={() => onNarrow?.(w.id)}>Run for {w.label.toLowerCase()}</Button>
            ))}
            {!guard && <Button size="sm" variant="ghost" onClick={onRetry}>Run again as it is</Button>}
          </div>
          {api.requestId && <p className="font-mono text-xs text-subtle">Request ID {api.requestId}</p>}
        </div>
      </Panel>
    );
  }
  return (
    <Panel title="The hunt did not finish" id="hunt-failed">
      <ErrorState error={error} onRetry={onRetry} compact />
    </Panel>
  );
}
