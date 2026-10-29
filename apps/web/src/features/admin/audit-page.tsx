import { CheckCircle2, Download, Link2, ScrollText, ShieldX, XCircle } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useAuditEvents } from '@/api/hooks';
import type { AuditEvent } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Button } from '@/components/ui/button';
import { exportAuditEvents } from '@/api/hooks-gap';
import { Input } from '@/components/ui/form';
import { humanize, shortHash } from '@/lib/format';
import { actorLabel } from '@/lib/people';

const resultMeta = {
  success: { tone: 'ok', icon: CheckCircle2, label: 'Success' },
  denied: { tone: 'warn', icon: ShieldX, label: 'Denied' },
  failure: { tone: 'danger', icon: XCircle, label: 'Failure' },
} as const;

/** Client-side check that each event's prev_hash matches the next-older event's hash (newest first). */
export function chainLinksConsistent(events: AuditEvent[]): boolean {
  return events.slice(0, -1).every((e, i) => e.prev_hash === events[i + 1]!.hash);
}

function AuditExportButtons({ actor, resource }: { actor: string; resource: string }) {
  const { toast, fromError } = useToast();
  const [busy, setBusy] = useState<'jsonl' | 'csv' | null>(null);
  async function run(format: 'jsonl' | 'csv') {
    setBusy(format);
    try {
      const i = await exportAuditEvents(format, { actor: actor || undefined, resource: resource || undefined });
      const chain = actor || resource ? 'a filtered subset (checked event by event)' : i.completeChain ? 'the complete chain, ending at the live head' : 'not a complete chain';
      toast({
        tone: i.eventHashesValid === false ? 'error' : 'success',
        title: `Exported ${i.count.toLocaleString()} audit event${i.count === 1 ? '' : 's'}${i.truncated ? ' (truncated)' : ''}`,
        description: `${i.eventHashesValid === false ? 'Some event hashes do not recompute. ' : 'Every event hash recomputes. '}This is ${chain}.${i.sha256 ? ` sha256 ${i.sha256.slice(0, 16)}…` : ''}`,
      });
    } catch (e) {
      fromError(e, 'Audit export failed');
    } finally {
      setBusy(null);
    }
  }
  return (
    <span className="flex gap-1.5">
      <Button size="sm" variant="outline" onClick={() => void run('jsonl')} loading={busy === 'jsonl'} title="JSON Lines with a final _chain verification line"><Download className="h-3.5 w-3.5" aria-hidden /> Export JSONL</Button>
      <Button size="sm" variant="outline" onClick={() => void run('csv')} loading={busy === 'csv'} title="CSV; chain metadata is in the response headers"><Download className="h-3.5 w-3.5" aria-hidden /> CSV</Button>
    </span>
  );
}

export function AuditPage() {
  const s = useSession();
  const [actor, setActor] = useState('');
  const [resource, setResource] = useState('');
  const q = useAuditEvents({ actor: actor || undefined, resource: resource || undefined }, s.can('readAudit'));
  const intact = useMemo(() => (q.data && !actor && !resource ? chainLinksConsistent(q.data) : null), [q.data, actor, resource]);

  return (
    <>
      <PageHeader eyebrow="Administration" title="Audit log" subtitle="Append-only, hash-chained record of every mutation, approval and denied attempt." />
      {!s.can('readAudit') && s.me ? (
        <div className="glass"><EmptyState icon={ShieldX} title="Audit log is restricted">Only SOC managers, admins and auditors can read the audit log. Your own actions are still recorded in it.</EmptyState></div>
      ) : (
        <>
          <div className="glass mb-3 flex flex-wrap items-center gap-2 p-2.5" role="search" aria-label="Filter audit events">
            <Input aria-label="Actor" placeholder="Actor id, exact (e.g. usr_l2)" value={actor} onChange={(e) => setActor(e.target.value)} className="w-52" />
            <Input aria-label="Resource" placeholder="Resource, exact (e.g. case:cs_001)" value={resource} onChange={(e) => setResource(e.target.value)} className="w-64" />
            <AuditExportButtons actor={actor} resource={resource} />
            {intact !== null && (
              <span className="ml-auto inline-flex items-center gap-1.5 text-xs text-muted" title="prev_hash of each event matches the hash of the event before it (checked in your browser)">
                <Link2 className="h-3.5 w-3.5" aria-hidden /> Hash-chain links {intact ? <span className="font-medium text-ok">consistent</span> : <span className="font-medium text-sev-critical">broken</span>}
              </span>
            )}
          </div>
          <div className="glass overflow-hidden">
            {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? <EmptyState icon={ScrollText} title="No audit events match" /> : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-sm" aria-label="Audit events">
                  <thead><tr className="border-b border-line/20 text-left">{['When', 'Actor', 'Action', 'Resource', 'Result', 'Correlation', 'Hash'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2.5 font-medium">{h}</th>)}</tr></thead>
                  <tbody>
                    {q.data.map((e) => {
                      const r = resultMeta[e.result];
                      return (
                        <tr key={e.id} className="border-b border-line/10 align-top hover:bg-fg/[0.04]">
                          <td className="whitespace-nowrap px-4 py-2.5 text-subtle"><Time iso={e.timestamp} /></td>
                          <td className="px-4 py-2.5">{actorLabel(e.actor, s.userId)}{e.source_ip && <span className="block font-mono text-[11px] text-subtle">{e.source_ip}</span>}</td>
                          <td className="px-4 py-2.5"><span className="font-medium">{humanize(e.action)}</span>{Object.keys(e.details).length > 0 && <span className="block max-w-[18rem] truncate font-mono text-[11px] text-subtle">{JSON.stringify(e.details)}</span>}</td>
                          <td className="px-4 py-2.5 font-mono text-xs text-cyan-text">{e.resource}</td>
                          <td className="px-4 py-2.5"><Pill tone={r.tone} icon={r.icon}>{r.label}</Pill></td>
                          <td className="px-4 py-2.5 font-mono text-xs text-subtle">{e.correlation_id}</td>
                          <td className="px-4 py-2.5 font-mono text-xs text-subtle" title={`${e.hash}\nprev: ${e.prev_hash ?? '—'}`}>{shortHash(e.hash, 10)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </>
  );
}
