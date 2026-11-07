import { Link } from '@tanstack/react-router';
import { EyeOff, ScanSearch, ShieldCheck } from 'lucide-react';
import { useReviewQueue } from '@/api/hooks/agentic';
import { HatchSwatch } from '@/components/risk-ring';
import { SeverityBadge } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { componentLabel } from '@/lib/ui/meta';
import type { ScoreComponentName } from '@/api/types';

const REVIEW_CODES: Record<string, string> = {
  low_score_low_completeness: 'Low score, but too few scoring inputs were observed to trust it. A human must confirm it is benign; it is never auto-suppressed.',
};
/** The real API sends a code (`review:low_score_low_completeness`); older/mock data sends prose. */
export const reviewReasonText = (r: string) => {
  const m = /^review:([a-z_]+)$/.exec(r.trim());
  return m ? (REVIEW_CODES[m[1]!] ?? m[1]!.replace(/_/g, ' ')) : r;
};

export function ReviewQueuePage() {
  const q = useReviewQueue();
  return (
    <>
      <PageHeader eyebrow="No silent drop" title="Human review queue" subtitle="Low score and low data completeness. A low score with missing context is not the same as safe, so these are never auto-suppressed." />
      <p role="note" className="mb-4 flex items-start gap-2 rounded-xl border border-cyan/30 bg-cyan/[0.06] p-3 text-sm">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-text" aria-hidden />
        <span>
          <strong>Never auto-suppressed.</strong> An alert leaves this queue only when a person reviews it (close, escalate or assign). Several lows on the same chain are also scored together on the <Link to="/incidents" className="text-cyan-text underline">Incidents</Link> page.
        </span>
      </p>
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? (
          <EmptyState icon={ScanSearch} title="Review queue is clear">No low-confidence alerts are waiting for a human.</EmptyState>
        ) : (
          <ul className="divide-y divide-line/10">
            {q.data.map((a) => (
              <li key={a.id} className="p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="flex flex-wrap items-center gap-2">
                      <SeverityBadge priority={a.priority} />
                      <Link to="/alerts/$alertId" params={{ alertId: a.id }} className="font-medium hover:text-cyan-text hover:underline">{a.title}</Link>
                    </p>
                    <p className="mt-1 text-xs text-subtle"><span className="font-mono">{a.primary_entity?.value ?? '—'}</span> · {a.source} · <Time iso={a.last_seen} /></p>
                    {a.review_reason && <p className="mt-2 text-sm text-muted">{reviewReasonText(a.review_reason)}</p>}
                    {a.missing_inputs && a.missing_inputs.length > 0 && (
                      <p className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="inline-flex items-center gap-1 font-semibold text-warn"><EyeOff className="h-3.5 w-3.5" aria-hidden /> Missing context:</span>
                        {a.missing_inputs.map((m) => (
                          <span key={m} className="inline-flex items-center gap-1.5 rounded-md border border-warn/40 bg-warn/10 px-1.5 py-0.5"><HatchSwatch />{componentLabel[m as ScoreComponentName] ?? m}</span>
                        ))}
                      </p>
                    )}
                  </div>
                  <dl className="flex gap-5 text-right text-sm">
                    <div><dt className="label-caps">Score</dt><dd className="num text-lg font-semibold">{Math.round(a.risk_score)}</dd></div>
                    <div><dt className="label-caps">Data</dt><dd className="num text-lg font-semibold text-warn">{a.completeness != null ? `${Math.round(a.completeness * 100)}%` : '—'}</dd></div>
                  </dl>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
