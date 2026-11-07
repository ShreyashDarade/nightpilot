import { ChevronDown, RotateCcw, Ticket } from 'lucide-react';
import { Fragment, useState } from 'react';
import { Link } from '@tanstack/react-router';
import { type TicketDelivery, useRetryTicketDelivery, useTicketDeliveries } from '@/api/hooks/operations';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Select } from '@/components/ui/form';
import { Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { humanize } from '@/lib/ui/format';
import { useIntentKey } from '@/lib/domain/intent';
import { denyReason } from '@/lib/auth/permissions';

const tone = (s: string) => (s === 'delivered' ? 'ok' : s === 'dead' ? 'danger' : 'warn') as 'ok' | 'danger' | 'warn';
/** A dead delivery can be re-queued; a retrying one already has its next attempt scheduled. */
export const canRetryDelivery = (d: TicketDelivery) => d.status === 'dead';

/** Jira / ServiceNow deliveries (create, comment, close) with their attempt history; manager/admin can retry dead ones. */
export function TicketDeliveriesPanel() {
  const s = useSession();
  const canRead = s.can('readTicketDeliveries');
  const canRetry = s.can('retryTicketDeliveries');
  const [status, setStatus] = useState('');
  const [op, setOp] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const q = useTicketDeliveries({ ...(status ? { status } : {}), ...(op ? { op } : {}) }, canRead);
  const retry = useRetryTicketDelivery();
  const key = useIntentKey();
  const { toast, fromError } = useToast();
  if (!canRead) return null;
  async function doRetry(d: TicketDelivery) {
    try {
      const r = await retry.mutateAsync({ id: d.id, key: key.key });
      key.reset();
      toast({ tone: 'info', title: 'Delivery re-queued', description: `${humanize(r.op)} for case ${r.case_id} is ${r.status}.` });
    } catch (e) {
      fromError(e, 'Retry failed');
    }
  }
  return (
    <Panel title="Ticket deliveries" icon={Ticket} className="mt-6" bodyClassName="p-0">
      <div className="flex flex-wrap items-end gap-3 border-b border-line/15 px-4 py-3">
        <Field label="Status">{(p) => <Select {...p} value={status} onChange={(e) => setStatus(e.target.value)} className="w-36"><option value="">Any</option>{['queued', 'retrying', 'delivered', 'dead'].map((x) => <option key={x} value={x}>{humanize(x)}</option>)}</Select>}</Field>
        <Field label="Operation">{(p) => <Select {...p} value={op} onChange={(e) => setOp(e.target.value)} className="w-36"><option value="">Any</option>{['create', 'comment', 'close'].map((x) => <option key={x} value={x}>{humanize(x)}</option>)}</Select>}</Field>
        <p className="ml-auto max-w-md text-xs text-subtle">Tickets are opened by case hooks or an approved create_ticket action. Each attempt is recorded; 401/403/404/400/422 are final at once.</p>
      </div>
      {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] text-sm" aria-label="Ticket deliveries">
            <thead><tr className="border-b border-line/20 text-left">{['Created', 'Case', 'Operation', 'Status', 'Attempts', 'Last result', ''].map((h) => <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {(q.data ?? []).map((d) => (
                <Fragment key={d.id}>
                  <tr className="border-b border-line/10">
                    <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={d.created_at} /></td>
                    <td className="px-4 py-2"><Link to="/cases/$caseId" params={{ caseId: d.case_id }} className="font-mono text-xs text-cyan-text hover:underline">{d.case_id}</Link></td>
                    <td className="px-4 py-2">{humanize(d.op)} <span className="text-xs text-subtle">· {humanize(d.trigger)}</span></td>
                    <td className="px-4 py-2"><Pill tone={tone(d.status)}>{humanize(d.status)}</Pill>{d.status === 'retrying' && d.next_attempt_at && <span className="block text-[11px] text-subtle">next <Time iso={d.next_attempt_at} /></span>}</td>
                    <td className="num px-4 py-2">{d.attempts}</td>
                    <td className="px-4 py-2 text-xs text-muted">{d.last_http_status ? `HTTP ${d.last_http_status}` : ''}{d.last_error_category ? `${d.last_http_status ? ' · ' : ''}${humanize(d.last_error_category)}` : d.delivered_at ? <>delivered <Time iso={d.delivered_at} /></> : ''}</td>
                    <td className="whitespace-nowrap px-4 py-2 text-right">
                      {d.history.length > 0 && <Button size="xs" variant="ghost" aria-expanded={open === d.id} onClick={() => setOpen(open === d.id ? null : d.id)}><ChevronDown className={cn('h-3 w-3 transition-transform', open === d.id && 'rotate-180')} aria-hidden /> History</Button>}
                      {canRetryDelivery(d) && (
                        <Tooltip content={canRetry ? 'Re-queue this delivery' : denyReason.retryTicketDeliveries}>
                          <span><Button size="xs" variant="ghost" disabled={!canRetry} onClick={() => void doRetry(d)} loading={retry.isPending && retry.variables?.id === d.id} aria-label={`Retry ticket delivery ${d.id}`}><RotateCcw className="h-3 w-3" aria-hidden /> Retry</Button></span>
                        </Tooltip>
                      )}
                    </td>
                  </tr>
                  {open === d.id && (
                    <tr className="border-b border-line/10 bg-raised/30">
                      <td colSpan={7} className="px-4 py-2">
                        <ol className="space-y-0.5 text-xs" aria-label={`Attempts for ${d.id}`}>
                          {d.history.map((a) => <li key={a.attempt} className="flex flex-wrap gap-x-3"><span className="num">#{a.attempt}</span><Time iso={a.at} className="text-subtle" /><span>{humanize(a.outcome)}</span>{a.http_status && <span>HTTP {a.http_status}</span>}{a.category && <span className="text-sev-critical">{humanize(a.category)}</span>}{a.retry_after_s != null && <span className="text-subtle">retry after {a.retry_after_s}s</span>}<span className="num text-subtle">{a.duration_ms} ms</span></li>)}
                        </ol>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
              {!q.data?.length && <tr><td colSpan={7} className="px-4 py-3 text-subtle">No ticket deliveries yet.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
