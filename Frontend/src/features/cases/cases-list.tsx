import { Link } from '@tanstack/react-router';
import { Briefcase } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useCases } from '@/api/hooks/core';
import type { CaseStatus } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { SlaTimer } from '@/components/sla';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { cn } from '@/lib/ui/cn';
import { caseStatusLabel, priorityMeta } from '@/lib/ui/meta';
import { actorLabel } from '@/lib/domain/people';

const FILTERS: { id: 'active' | 'all' | CaseStatus; label: string }[] = [
  { id: 'active', label: 'Active' },
  { id: 'contained', label: 'Contained' },
  { id: 'closed', label: 'Closed' },
  { id: 'all', label: 'All' },
];

export function CasesListPage() {
  const q = useCases();
  const s = useSession();
  const [f, setF] = useState<(typeof FILTERS)[number]['id']>('active');
  const rows = useMemo(() => {
    const list = (q.data ?? []).filter((c) => (f === 'all' ? true : f === 'active' ? ['open', 'in_progress'].includes(c.status) : c.status === f || (f === 'closed' && c.status === 'resolved')));
    return list.sort((a, b) => priorityMeta[b.severity].rank - priorityMeta[a.severity].rank || +new Date(b.updated_at) - +new Date(a.updated_at));
  }, [q.data, f]);
  return (
    <>
      <PageHeader eyebrow="Response" title="Cases" subtitle="Incident workspaces with a full timeline. Cases are created by escalating alerts." />
      <div role="tablist" aria-label="Case filter" className="mb-3 flex gap-1.5">
        {FILTERS.map((x) => (
          <button key={x.id} role="tab" aria-selected={f === x.id} onClick={() => setF(x.id)} className={cn('rounded-lg border px-3 py-1.5 text-sm', f === x.id ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 text-muted hover:text-fg')}>
            {x.label}
          </button>
        ))}
      </div>
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
          <EmptyState icon={Briefcase} title="No cases here">Escalate an alert from its detail page to open a case.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[800px] text-sm" aria-label="Cases">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  {['Severity', 'Case', 'Status', 'SLA', 'Owner', 'Alerts', 'Updated'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2.5 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                    <td className="px-4 py-2.5"><SeverityBadge priority={c.severity} /></td>
                    <td className="max-w-[28rem] px-4 py-2.5">
                      <Link to="/cases/$caseId" params={{ caseId: c.id }} className="block truncate font-medium hover:text-cyan-text hover:underline">{c.title}</Link>
                      <span className="font-mono text-xs text-subtle">{c.id}</span>
                      {c.tags.slice(0, 3).map((t) => <span key={t} className="ml-1.5 rounded bg-fg/[0.07] px-1.5 text-xs text-muted">{t}</span>)}
                    </td>
                    <td className="px-4 py-2.5"><Pill tone={c.status === 'closed' || c.status === 'resolved' ? 'neutral' : c.status === 'contained' ? 'ok' : 'cyan'}>{caseStatusLabel[c.status]}</Pill></td>
                    <td className="px-4 py-2.5">{c.status === 'closed' || c.status === 'resolved' ? <span className="text-subtle">—</span> : <SlaTimer due={c.sla_due_at} />}</td>
                    <td className="px-4 py-2.5 text-muted">{actorLabel(c.owner_id, s.userId)}</td>
                    <td className="num px-4 py-2.5">{c.alert_ids.length}</td>
                    <td className="px-4 py-2.5 text-subtle"><Time iso={c.updated_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
