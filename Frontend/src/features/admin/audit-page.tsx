import { AlertTriangle, CheckCircle2, Clock, Download, Link2, ScrollText, ShieldX, XCircle } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useAuditEvents } from '@/api/hooks/core';
import type { AuditEvent } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Button } from '@/components/ui/button';
import { type AuditExportFilters, type AuditExportInfo, chainVerdict, exportAuditEvents } from '@/api/hooks/operations';
import { Input } from '@/components/ui/form';
import { humanize, shortHash } from '@/lib/ui/format';
import { actorLabel } from '@/lib/domain/people';

const resultMeta = {
  success: { tone: 'ok', icon: CheckCircle2, label: 'Success' },
  denied: { tone: 'warn', icon: ShieldX, label: 'Denied' },
  failure: { tone: 'danger', icon: XCircle, label: 'Failure' },
} as const;

/** An event the background chainer has not linked yet: no hash, nothing to check. */
export const isPending = (e: AuditEvent): boolean => e.chain_status === 'pending' || e.hash == null;

/** Client-side check that each chained event's prev_hash matches the next-older chained event's hash (newest first).
 *  Pending rows are skipped (they have no hash yet); only consecutive chained rows are compared. */
export function chainLinksConsistent(events: AuditEvent[]): boolean {
  const chained = events.filter((e) => !isPending(e));
  return chained.slice(0, -1).every((e, i) => e.prev_hash === chained[i + 1]!.hash);
}

export const PENDING_TIP = 'Linked into the tamper-evident chain within a few seconds';

/** Text + icon (never colour alone) for an event that is stored but not chained yet. */
export function PendingChainBadge() {
  return (
    <span tabIndex={0} className="inline-flex" title={PENDING_TIP} data-testid="pending-chain-badge">
      <Pill tone="warn" icon={Clock}>Pending chain</Pill>
      <span className="sr-only">. {PENDING_TIP}</span>
    </span>
  );
}

/** Result of the in-browser link check. Pending events are counted separately; with none pending no pending text is shown. */
export function ChainIndicator({ intact, chainedCount, pendingCount }: { intact: boolean; chainedCount: number; pendingCount: number }) {
  return (
    <span className="ml-auto inline-flex items-center gap-1.5 text-xs text-muted" title="prev_hash of each chained event matches the hash of the chained event before it (checked in your browser). Pending events are not yet chained and are skipped.">
      {intact ? <CheckCircle2 className="h-3.5 w-3.5 text-ok" aria-hidden /> : <XCircle className="h-3.5 w-3.5 text-sev-critical" aria-hidden />}
      <span data-testid="chain-indicator">
        {intact
          ? chainedCount > 0 ? <><span className="font-medium text-ok">Chain verified</span> for {chainedCount.toLocaleString()} event{chainedCount === 1 ? '' : 's'}</> : 'No chained events yet'
          : <>Hash-chain links <span className="font-medium text-sev-critical">broken</span></>}
        {pendingCount > 0 && <span className="text-warn"> {'·'} {pendingCount.toLocaleString()} pending</span>}
      </span>
    </span>
  );
}

type ExportFilters = AuditExportFilters;
interface LastExport { info: AuditExportInfo; filters: ExportFilters; format: 'jsonl' | 'csv' }

/** Local datetime-local value to an ISO instant the API accepts; empty or invalid stays unset. */
export const isoFromLocal = (v: string): string | undefined => {
  const d = v ? new Date(v) : null;
  return d && !Number.isNaN(+d) ? d.toISOString() : undefined;
};

function AuditExportButtons({ filters, onDone }: { filters: ExportFilters; onDone: (r: LastExport) => void }) {
  const { toast, fromError } = useToast();
  const [busy, setBusy] = useState<'jsonl' | 'csv' | null>(null);
  async function run(format: 'jsonl' | 'csv') {
    setBusy(format);
    try {
      const info = await exportAuditEvents(format, filters);
      onDone({ info, filters, format });
      toast({ tone: info.eventHashesValid === false ? 'error' : 'success', title: `Exported ${info.count.toLocaleString()} audit event${info.count === 1 ? '' : 's'}${info.truncated ? ' (truncated)' : ''}`, description: 'Chain verification is shown below the filters.' });
    } catch (e) {
      fromError(e, 'Audit export failed');
    } finally {
      setBusy(null);
    }
  }
  return (
    <span className="flex gap-1.5">
      <Button size="sm" variant="outline" onClick={() => void run('jsonl')} loading={busy === 'jsonl'} title="JSON Lines with a final _chain verification line"><Download className="h-3.5 w-3.5" aria-hidden /> Export JSONL</Button>
      <Button size="sm" variant="outline" onClick={() => void run('csv')} loading={busy === 'csv'} title="CSV; chain metadata is in the response headers"><Download className="h-3.5 w-3.5" aria-hidden /> Export CSV</Button>
    </span>
  );
}

const yesNo = (v: boolean | null, no = 'No') => (v === null ? 'Not reported' : v ? 'Yes' : no);

/** What the last export proved. A filtered or time-limited export says so instead of claiming a complete chain. */
export function ExportVerification({ last }: { last: LastExport }) {
  const { info, filters, format } = last;
  const v = chainVerdict(info, filters);
  const scope = [filters.actor && `actor ${filters.actor}`, filters.resource && `resource ${filters.resource}`, filters.from && `from ${new Date(filters.from).toLocaleString()}`, filters.to && `to ${new Date(filters.to).toLocaleString()}`].filter(Boolean).join(', ');
  return (
    <section className="glass mb-3 space-y-2 p-3 text-sm" aria-label="Export chain verification" data-testid="export-verification">
      <p className="flex flex-wrap items-center gap-2">
        <Pill tone={v.tone} icon={v.tone === 'ok' ? CheckCircle2 : v.tone === 'danger' ? XCircle : Link2}>{info.completeChain ? 'Complete chain' : v.tone === 'danger' ? 'Hashes do not recompute' : 'Not a complete chain'}</Pill>
        <span>{info.count.toLocaleString()} event{info.count === 1 ? '' : 's'} exported as {format.toUpperCase()}{scope ? ` (${scope})` : ' (no filters)'}.</span>
      </p>
      <p className="text-muted">{v.text}</p>
      {info.chainerStalled && (
        <p role="alert" className="flex items-start gap-1.5 rounded-md border border-warn/40 bg-warn/10 p-2 font-medium text-warn"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />Audit chaining stalled: newest events are not yet covered by the tamper-evident chain.</p>
      )}
      {!info.chainerStalled && !!info.unchained && (
        <p role="note" className="flex items-start gap-1.5 text-xs text-muted"><Clock className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />{info.unchained.toLocaleString()} newest event{info.unchained === 1 ? ' is' : 's are'} pending chain and not in this export. They are linked within a few seconds.</p>
      )}
      <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
        <div><dt className="inline text-subtle">Event hashes recompute: </dt><dd className="inline font-medium">{yesNo(info.eventHashesValid)}</dd></div>
        <div><dt className="inline text-subtle">Events link to each other: </dt><dd className="inline font-medium">{format === 'csv' ? 'Only in a JSONL export' : yesNo(info.linked, 'No')}</dd></div>
        <div><dt className="inline text-subtle">Complete chain: </dt><dd className="inline font-medium">{yesNo(info.completeChain)}</dd></div>
        <div><dt className="inline text-subtle">Truncated: </dt><dd className="inline font-medium">{info.truncated ? 'Yes' : 'No'}</dd></div>
        {!!info.unchained && <div><dt className="inline text-subtle">Pending chain (not exported): </dt><dd className="inline font-medium" data-testid="export-unchained">{info.unchained.toLocaleString()}{info.oldestUnchainedAgeS ? ` · oldest ${Math.round(info.oldestUnchainedAgeS)} s` : ''}</dd></div>}
        <div className="sm:col-span-2 lg:col-span-1"><dt className="inline text-subtle">sha256 (events): </dt><dd className="inline font-mono" title={info.sha256 ?? ''}>{info.sha256 ? shortHash(info.sha256, 16) : '—'}</dd></div>
        <div><dt className="inline text-subtle">Last exported hash: </dt><dd className="inline font-mono" title={info.lastHash ?? ''}>{info.lastHash ? shortHash(info.lastHash, 16) : '—'}</dd></div>
        <div><dt className="inline text-subtle">Live chain head: </dt><dd className="inline font-mono" title={info.headHash ?? ''}>{info.headHash ? shortHash(info.headHash, 16) : '—'}</dd></div>
      </dl>
    </section>
  );
}

export function AuditPage() {
  const s = useSession();
  const [actor, setActor] = useState('');
  const [resource, setResource] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [last, setLast] = useState<LastExport | null>(null);
  const filters = { actor: actor || undefined, resource: resource || undefined, from: isoFromLocal(from), to: isoFromLocal(to) };
  const q = useAuditEvents(filters, s.can('readAudit'));
  const intact = useMemo(() => (q.data && !actor && !resource && !filters.from && !filters.to ? chainLinksConsistent(q.data) : null), [q.data, actor, resource, filters.from, filters.to]);
  const pendingCount = useMemo(() => (q.data ?? []).filter(isPending).length, [q.data]);
  const chainedCount = (q.data?.length ?? 0) - pendingCount;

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
            <label className="flex items-center gap-1.5 text-xs text-subtle">From <Input type="datetime-local" aria-label="From" value={from} onChange={(e) => setFrom(e.target.value)} className="w-48" /></label>
            <label className="flex items-center gap-1.5 text-xs text-subtle">To <Input type="datetime-local" aria-label="To" value={to} onChange={(e) => setTo(e.target.value)} className="w-48" /></label>
            <AuditExportButtons filters={filters} onDone={setLast} />
            {intact !== null && (
              <ChainIndicator intact={intact} chainedCount={chainedCount} pendingCount={pendingCount} />
            )}
          </div>
          {last && <ExportVerification last={last} />}
          <div className="glass overflow-hidden">
            {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? <EmptyState icon={ScrollText} title="No audit events match" /> : (
              <div className="overflow-x-auto outline-none focus-visible:ring-2 focus-visible:ring-cyan" tabIndex={0} role="region" aria-label="Audit events, scrollable table" /* keyboard access to the scroll area: axe scrollable-region-focusable */>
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
                          <td className="px-4 py-2.5 font-mono text-xs text-subtle" title={isPending(e) ? undefined : `${e.hash}
prev: ${e.prev_hash ?? '—'}`}>{isPending(e) ? <PendingChainBadge /> : shortHash(e.hash ?? '', 10)}</td>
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
