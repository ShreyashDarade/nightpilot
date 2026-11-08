import { CloudOff } from 'lucide-react';
import { useSystemHealth } from '@/api/hooks/core';
import { healthUnreadable } from '@/lib/domain/system-health';

/** Calm amber system banner when the model gateway is degraded; non-AI workflows stay usable. */
export function DegradedBanner() {
  const { data, isError, error } = useSystemHealth();
  const unknown = healthUnreadable({ isError, hasData: !!data, error });
  if (unknown) {
    return (
      <div role="status" className="flex items-start gap-3 border-b border-warn/40 bg-warn/10 px-4 py-2.5 text-sm" data-testid="health-unreadable">
        <CloudOff className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
        <p><strong className="font-semibold text-warn">Platform status unknown</strong> <span className="text-fg">{unknown}</span></p>
      </div>
    );
  }
  const mg = data?.model_gateway;
  const down = data && (data.db !== 'ok' || data.queue !== 'ok' || data.search !== 'ok');
  if (!mg?.degraded && !down) return null;
  return (
    <div role="status" className="flex items-start gap-3 border-b border-warn/40 bg-warn/10 px-4 py-2.5 text-sm">
      <CloudOff className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
      <p>
        <strong className="font-semibold text-warn">{mg?.degraded ? 'Degraded mode' : 'Partial outage'}</strong>{' '}
        <span className="text-fg">
          {mg?.degraded
            ? `The model gateway is degraded (provider: ${mg.provider}). Investigations fall back to deterministic summaries; alerts, cases, approvals and search are unaffected.`
            : `Some platform services are reporting problems (db: ${data?.db}, queue: ${data?.queue}, search: ${data?.search}).`}
        </span>
      </p>
    </div>
  );
}
