import { FileWarning, Inbox, RefreshCw, RotateCcw } from 'lucide-react';
import { useMemo, useState } from 'react';
import { BULK_REPLAY_MAX, type DeadLetter, type DeadLetterFilter, replaySummary, useDeadLetter, useDeadLetterReplay, useDeadLetters } from '@/api/hooks/operations';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/overlay';
import { useIntentKey } from '@/lib/domain/intent';
import { denyReason } from '@/lib/auth/permissions';

/** The API caps the stored payload at 64 KB; the console shows at most this much of it. */
export const PAYLOAD_DISPLAY_CAP = 64 * 1024;
const PAGE = 25;

/** Untrusted payload as escaped text: JSON pretty-printed, capped, never parsed as markup. */
export function payloadText(payload: unknown, cap = PAYLOAD_DISPLAY_CAP): { text: string; capped: boolean } {
  const raw = payload == null ? '' : typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
  return raw.length > cap ? { text: raw.slice(0, cap), capped: true } : { text: raw, capped: false };
}

const WINDOWS = { all: 'Any time', '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days' } as const;
type Win = keyof typeof WINDOWS;
const windowMs: Record<Win, number | null> = { all: null, '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000 };
/** The API filters by status, reason and source; the time window is applied to the loaded rows. */
export const inWindow = (d: DeadLetter, w: Win, now = Date.now()) => windowMs[w] == null || now - +new Date(d.created_at) <= windowMs[w]!;

function DetailDrawer({ id, onClose, onReplay }: { id: string; onClose: () => void; onReplay: (d: DeadLetter) => void }) {
  const q = useDeadLetter(id);
  const d = q.data;
  const shown = d ? payloadText(d.payload) : null;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Dead letter ${id}`} description="Read access is audited. The payload is shown as text only." width="max-w-3xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError || !d ? <ErrorState error={q.error} compact /> : (
        <div className="space-y-3">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-3">
            <div><dt className="label-caps">Source</dt><dd>{d.source}</dd></div>
            <div><dt className="label-caps">Reason</dt><dd className="font-mono text-xs">{d.reason_code}</dd></div>
            <div><dt className="label-caps">Received</dt><dd><Time iso={d.created_at} /></dd></div>
            <div><dt className="label-caps">Raw event</dt><dd className="font-mono text-xs">{d.raw_event_id ?? '—'}</dd></div>
            <div><dt className="label-caps">State</dt><dd>{d.replayed_at ? <>replayed <Time iso={d.replayed_at} /></> : 'open'}</dd></div>
            <div><dt className="label-caps">Replayable</dt><dd>{d.replayable ? 'yes' : 'no (payload not held)'}</dd></div>
          </dl>
          <p className="text-sm text-muted">{d.detail}</p>
          {d.raw && (
            <section aria-label="Raw metadata">
              <h4 className="label-caps mb-1">Raw metadata</h4>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[11px]">
                {Object.entries(d.raw).map(([k, v]) => <div key={k} className="contents"><dt className="text-subtle">{k}</dt><dd className="break-all text-muted">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd></div>)}
              </dl>
            </section>
          )}
          <section aria-label="Payload (untrusted content)" className="rounded-lg border border-dashed border-warn/50 bg-warn/[0.05] p-2">
            <p className="mb-1.5 flex flex-wrap items-center gap-2 text-[11px]">
              <span className="rounded bg-warn/15 px-1.5 py-0.5 font-semibold uppercase tracking-wide text-warn">Untrusted content</span>
              <span className="text-subtle">text only, never rendered{d.payload_truncated ? ' · the API truncated it at 64 KB' : ''}{shown?.capped ? ' · capped for display' : ''}</span>
            </p>
            {shown?.text ? <pre data-testid="dead-letter-payload" className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-void/60 p-2 font-mono text-[11px] text-fg">{shown.text}</pre> : <p className="text-xs text-subtle">No payload is held for this record.</p>}
          </section>
          <div className="flex justify-end">
            <Button variant="primary" disabled={!d.replayable || !!d.replayed_at} onClick={() => onReplay(d)}><RotateCcw className="h-4 w-4" aria-hidden /> Replay</Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}

type BulkPlan = { mode: 'selection'; ids: string[] } | { mode: 'filter'; reason_code?: string; source?: string; limit: number };

function DeadLettersTab() {
  const [status, setStatus] = useState<'open' | 'replayed' | ''>('open');
  const [reason, setReason] = useState('');
  const [source, setSource] = useState('');
  const [win, setWin] = useState<Win>('all');
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const [plan, setPlan] = useState<BulkPlan | null>(null);
  const [bulkLimit, setBulkLimit] = useState(100);
  const f: DeadLetterFilter = { ...(status ? { status } : {}), ...(reason.trim() ? { reason_code: reason.trim() } : {}), ...(source.trim() ? { source: source.trim() } : {}) };
  const q = useDeadLetters(f);
  const r = useDeadLetterReplay();
  const { toast, fromError } = useToast();
  const oneKey = useIntentKey();
  const bulkKey = useIntentKey();
  const rows = useMemo(() => (q.data?.rows ?? []).filter((d) => inWindow(d, win)), [q.data, win]);
  const reasons = [...new Set((q.data?.rows ?? []).map((d) => d.reason_code))].sort();
  const sources = [...new Set((q.data?.rows ?? []).map((d) => d.source))].sort();
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const view = rows.slice(page * PAGE, page * PAGE + PAGE);
  const selectable = view.filter((d) => d.replayable && !d.replayed_at);
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  async function replayOne(d: DeadLetter) {
    try {
      const res = await r.one.mutateAsync({ id: d.id, key: oneKey.key });
      oneKey.reset();
      toast({ tone: res.queued ? 'info' : 'success', title: res.queued ? 'Re-queued' : 'Processed', description: replaySummary(res) });
      setOpen(null);
    } catch (e) {
      fromError(e, 'Replay failed');
    }
  }
  async function runBulk() {
    if (!plan) return;
    try {
      const res = await r.bulk.mutateAsync(plan.mode === 'selection' ? { ids: plan.ids, limit: Math.min(plan.ids.length, BULK_REPLAY_MAX), key: bulkKey.key } : { reason_code: plan.reason_code, source: plan.source, limit: plan.limit, key: bulkKey.key });
      bulkKey.reset();
      setSelected(new Set());
      setPlan(null);
      toast({ tone: res.queued ? 'info' : 'success', title: res.queued ? 'Bulk replay re-queued' : 'Bulk replay processed', description: replaySummary(res) });
    } catch (e) {
      fromError(e, 'Bulk replay failed');
    }
  }

  return (
    <Panel title="Dead letters" icon={Inbox} bodyClassName="p-0"
      actions={<Button size="sm" variant="ghost" onClick={() => void q.refetch()} loading={q.isFetching}><RefreshCw className="h-3.5 w-3.5" aria-hidden /> Refresh</Button>}>
      <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Events the intake pipeline rejected or failed to process. The raw payload and its hash never change; replay only re-runs processing. In async intake mode a replay is <strong className="text-fg">re-queued</strong>; in sync mode it is <strong className="text-fg">processed</strong> during the request.</p>
      <div className="flex flex-wrap items-end gap-3 border-b border-line/15 px-4 py-3">
        <Field label="State">{(p) => <Select {...p} value={status} onChange={(e) => { setStatus(e.target.value as typeof status); setPage(0); }} className="w-32"><option value="open">Open</option><option value="replayed">Replayed</option><option value="">All</option></Select>}</Field>
        <Field label="Reason">{(p) => <><Input {...p} list="dl-reasons" value={reason} onChange={(e) => { setReason(e.target.value); setPage(0); }} className="w-48 font-mono" placeholder="any" /><datalist id="dl-reasons">{reasons.map((x) => <option key={x} value={x} />)}</datalist></>}</Field>
        <Field label="Source">{(p) => <><Input {...p} list="dl-sources" value={source} onChange={(e) => { setSource(e.target.value); setPage(0); }} className="w-36" placeholder="any" /><datalist id="dl-sources">{sources.map((x) => <option key={x} value={x} />)}</datalist></>}</Field>
        <Field label="Received">{(p) => <Select {...p} value={win} onChange={(e) => { setWin(e.target.value as Win); setPage(0); }} className="w-40">{(Object.keys(WINDOWS) as Win[]).map((w) => <option key={w} value={w}>{WINDOWS[w]}</option>)}</Select>}</Field>
        <div className="ml-auto flex flex-wrap gap-2">
          <Button size="sm" disabled={selected.size === 0} onClick={() => setPlan({ mode: 'selection', ids: [...selected].slice(0, BULK_REPLAY_MAX) })}><RotateCcw className="h-3.5 w-3.5" aria-hidden /> Replay selected ({selected.size})</Button>
          <Button size="sm" variant="outline" disabled={status === 'replayed' || (!f.reason_code && !f.source)} onClick={() => setPlan({ mode: 'filter', reason_code: f.reason_code, source: f.source, limit: bulkLimit })} title="Replays open dead letters matching the reason and/or source filter">Replay all matching…</Button>
        </div>
      </div>
      {q.isLoading ? <LoadingRows className="p-4" rows={4} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? <EmptyState icon={Inbox} title="No dead letters">Nothing matches these filters.</EmptyState> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-sm" aria-label="Dead letters">
              <thead><tr className="border-b border-line/20 text-left">
                <th scope="col" className="px-4 py-2"><input type="checkbox" aria-label="Select all replayable on this page" checked={selectable.length > 0 && selectable.every((d) => selected.has(d.id))} onChange={(e) => setSelected((s) => { const n = new Set(s); selectable.forEach((d) => (e.target.checked ? n.add(d.id) : n.delete(d.id))); return n; })} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" /></th>
                {['Received', 'Source', 'Reason', 'Detail', 'State', ''].map((h) => <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
              </tr></thead>
              <tbody>
                {view.map((d) => {
                  const can = d.replayable && !d.replayed_at;
                  return (
                    <tr key={d.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                      <td className="px-4 py-2"><input type="checkbox" aria-label={`Select ${d.id}`} disabled={!can} checked={selected.has(d.id)} onChange={() => toggle(d.id)} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0 disabled:opacity-40" /></td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={d.created_at} /></td>
                      <td className="px-4 py-2">{d.source}</td>
                      <td className="px-4 py-2 font-mono text-xs">{d.reason_code}</td>
                      <td className="max-w-[22rem] truncate px-4 py-2 text-xs text-muted" title={d.detail}>{d.detail}</td>
                      <td className="px-4 py-2">{d.replayed_at ? <Pill tone="ok">replayed</Pill> : d.replayable ? <Pill tone="warn">open</Pill> : <Pill>no payload</Pill>}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        <Button size="xs" variant="ghost" onClick={() => setOpen(d.id)} aria-label={`Inspect ${d.id}`}><FileWarning className="h-3 w-3" aria-hidden /> Inspect</Button>
                        <Button size="xs" variant="ghost" disabled={!can} onClick={() => void replayOne(d)} loading={r.one.isPending && r.one.variables?.id === d.id} aria-label={`Replay ${d.id}`}><RotateCcw className="h-3 w-3" aria-hidden /> Replay</Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs text-subtle">
            <span>{rows.length} shown{q.data?.truncated ? ' (first 2,000; narrow the filters to see more)' : ''}{win !== 'all' ? ` · ${WINDOWS[win].toLowerCase()}` : ''}</span>
            <span className="flex items-center gap-2">
              <Button size="xs" variant="ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
              Page {page + 1} of {pages}
              <Button size="xs" variant="ghost" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</Button>
            </span>
          </div>
        </>
      )}
      {open && <DetailDrawer id={open} onClose={() => setOpen(null)} onReplay={(d) => void replayOne(d)} />}
      {plan && (
        <Dialog open onOpenChange={(o) => !o && setPlan(null)} title="Replay dead letters?"
          description={plan.mode === 'selection' ? `${plan.ids.length} selected dead letter${plan.ids.length === 1 ? '' : 's'} will be processed again.` : `Up to ${plan.limit} open dead letters matching ${[plan.reason_code && `reason ${plan.reason_code}`, plan.source && `source ${plan.source}`].filter(Boolean).join(' and ')} will be processed again, oldest first.`}
          footer={<><Button variant="ghost" onClick={() => setPlan(null)}>Cancel</Button><Button variant="primary" onClick={() => void runBulk()} loading={r.bulk.isPending}><RotateCcw className="h-4 w-4" aria-hidden /> Replay</Button></>}>
          {plan.mode === 'filter' && (
            <Field label={`How many (1–${BULK_REPLAY_MAX})`}>{(p) => <Input {...p} type="number" min={1} max={BULK_REPLAY_MAX} value={bulkLimit} onChange={(e) => { const n = Math.max(1, Math.min(BULK_REPLAY_MAX, Number(e.target.value) || 1)); setBulkLimit(n); setPlan({ ...plan, limit: n }); }} />}</Field>
          )}
          <p className="mt-2 text-xs text-subtle">Replays are audited. Duplicates are recognised by the payload hash, so replaying something already ingested adds nothing.</p>
        </Dialog>
      )}
    </Panel>
  );
}

export function IngestionPage() {
  const s = useSession();
  if (s.me && !s.can('manageDeadLetters')) return <><PageHeader eyebrow="Administration" title="Ingestion" /><div className="glass"><EmptyState icon={Inbox} title="Restricted">{denyReason.manageDeadLetters}</EmptyState></div></>;
  return (
    <>
      <PageHeader eyebrow="Administration" title="Ingestion" subtitle="What the intake pipeline could not process, and putting it back through." />
      <Tabs defaultValue="dead-letters">
        <TabsList aria-label="Ingestion views"><TabsTrigger value="dead-letters"><Inbox className="h-4 w-4" aria-hidden /> Dead letters</TabsTrigger></TabsList>
        <TabsContent value="dead-letters" className="pt-5 outline-none"><DeadLettersTab /></TabsContent>
      </Tabs>
    </>
  );
}

