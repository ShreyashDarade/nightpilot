import { Link } from '@tanstack/react-router';
import { BrainCircuit } from 'lucide-react';
import { useRuns, useAlerts } from '@/api/hooks/core';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { isRunActive, runStatusLabel } from '@/lib/ui/meta';
import { VerdictPill } from './findings';
import type { Verdict } from '@/api/types';

export function RunsListPage() {
  const q = useRuns();
  const alerts = useAlerts({});
  const title = (id: string) => alerts.data?.find((a) => a.id === id);
  return (
    <>
      <PageHeader eyebrow="AI plane" title="Investigations" subtitle="Every run is scoped to this tenant, budget-limited and fully recorded: steps, evidence, model usage and verifier results." />
      <div className="glass overflow-hidden">
        {q.isLoading ? (
          <LoadingRows className="p-4" />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !q.data?.length ? (
          <EmptyState icon={BrainCircuit} title="No investigations yet">
            Open an alert and choose “Start AI investigation”. Investigations also work without an LLM using the deterministic fallback.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm" aria-label="Investigation runs">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  {['Run', 'Alert', 'Status', 'Verdict', 'Confidence', 'Started'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2.5 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {q.data.map((r) => {
                  const a = title(r.alert_id);
                  return (
                    <tr key={r.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                      <td className="px-4 py-2.5">
                        <Link to="/investigations/$runId" params={{ runId: r.id }} className="font-mono text-cyan-text hover:underline">{r.id}</Link>
                      </td>
                      <td className="max-w-[24rem] px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          {a && <SeverityBadge priority={a.priority} compact />}
                          <Link to="/alerts/$alertId" params={{ alertId: r.alert_id }} className="truncate hover:underline">{a?.title ?? r.alert_id}</Link>
                        </div>
                      </td>
                      <td className="px-4 py-2.5"><Pill tone={isRunActive(r.status) ? 'violet' : r.status === 'completed' ? 'ok' : r.status === 'failed' || r.status === 'timed_out' ? 'danger' : 'warn'}>{runStatusLabel[r.status]}</Pill></td>
                      <td className="px-4 py-2.5">{r.verdict ? <VerdictPill verdict={r.verdict as Verdict} /> : <span className="text-subtle">—</span>}</td>
                      <td className="num px-4 py-2.5">{r.confidence != null ? `${Math.round(r.confidence * 100)}%` : '—'}</td>
                      <td className="px-4 py-2.5 text-subtle"><Time iso={r.created_at} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
