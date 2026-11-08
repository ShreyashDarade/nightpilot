import { Link } from '@tanstack/react-router';
import { Archive, BarChart3, Database, Download, Fingerprint, History, ListTree, Radio, ShieldAlert, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import type { HuntResult, NormalizedEvent } from '@/api/types';
import { EntityChip } from '@/components/entity';
import { Pill } from '@/components/badges';
import { Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { shortHash, utc } from '@/lib/ui/format';
import { describeQuery } from '@/lib/domain/hunt-query';
import { detectIocType } from '@/lib/domain/ioc';
import { actorLabel } from '@/lib/domain/people';

/** Values that should read as machine data (IPs, hashes, command lines, paths). */
const monoValue = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : JSON.stringify(v));

function EventDrawer({ event, related, onClose, onPivot }: { event: NormalizedEvent | null; related: string[]; onClose: () => void; onPivot: (k: 'host' | 'user' | 'ip' | 'technique', v: string) => void }) {
  if (!event) return null;
  const lookups = event.entities.filter((e) => ['ip', 'domain', 'url', 'file_hash'].includes(e.kind));
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={event.title} description={`${event.event_type} · ${event.source} · ${utc(event.event_time)}`} width="max-w-3xl">
      <dl className="grid gap-3 text-sm sm:grid-cols-3">
        <Stat label="Event id"><span className="font-mono text-xs">{event.id}</span></Stat>
        <Stat label="Raw event"><span className="font-mono text-xs">{event.raw_event_id}</span></Stat>
        <Stat label="Parser"><span className="font-mono text-xs">{event.parser_version} · schema {event.schema_version}</span></Stat>
      </dl>
      <h3 className="label-caps mb-1.5 mt-4">Entities</h3>
      <div className="flex flex-wrap gap-1.5">
        {event.entities.map((e, i) => <EntityChip key={`${i}-${e.kind}-${e.value}`} entity={e} />)}
      </div>
      {event.attack_techniques.length > 0 && (
        <>
          <h3 className="label-caps mb-1.5 mt-4">ATT&amp;CK</h3>
          <div className="flex flex-wrap gap-1.5">
            {event.attack_techniques.map((t, i) => (
              <Link key={`${i}-${t}`} to="/intel" search={{ tab: 'techniques', technique: t }} className="rounded-md border border-line/25 bg-raised/50 px-2 py-0.5 font-mono text-xs hover:border-cyan/50">{t}</Link>
            ))}
          </div>
        </>
      )}
      <h3 className="label-caps mb-1.5 mt-4">Fields</h3>
      <div className="max-h-64 overflow-auto rounded-lg border border-line/20 bg-void/40">
        <table className="w-full text-xs">
          <tbody>
            {Object.entries({ ...event.fields, ...Object.fromEntries(Object.entries(event.extensions).map(([k, v]) => [`ext.${k}`, v])) }).map(([k, v]) => (
              <tr key={k} className="border-b border-line/10 align-top">
                <th scope="row" className="w-48 px-3 py-1.5 text-left font-medium text-muted">{k}</th>
                <td className="break-all px-3 py-1.5 font-mono text-fg">{monoValue(v)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        {event.entities.filter((e) => ['host', 'user', 'ip'].includes(e.kind)).slice(0, 3).map((e, i) => (
          <Button key={`${i}-${e.value}`} size="xs" onClick={() => { onPivot(e.kind as 'host' | 'user' | 'ip', e.value); onClose(); }}>Hunt on {e.kind} <span className="font-mono">{e.value}</span></Button>
        ))}
        {lookups.slice(0, 2).map((e, i) => (
          <Link key={`${i}-${e.value}`} to="/intel" search={{ tab: 'lookup', ioc: e.value }} className="inline-flex h-7 items-center rounded-lg border border-line/[0.28] px-2 text-xs hover:bg-raised/80">Look up <span className="ml-1 font-mono">{e.value}</span></Link>
        ))}
      </div>
      {related.length > 0 && (
        <p className="mt-4 text-xs text-subtle">
          Alerts for this event:{' '}
          {related.slice(0, 8).map((id) => <Link key={id} to="/alerts/$alertId" params={{ alertId: id }} className="mr-1.5 font-mono text-cyan-text hover:underline">{id}</Link>)}
        </p>
      )}
    </Dialog>
  );
}

function Groups({ result, onPivot }: { result: HuntResult; onPivot: (key: string) => void }) {
  const max = Math.max(1, ...result.groups.map((g) => g.count));
  return (
    <section aria-labelledby="groups-h" className="mb-4">
      <h3 id="groups-h" className="label-caps mb-2 flex items-center gap-1.5"><BarChart3 className="h-3.5 w-3.5" aria-hidden /> Grouped by {result.query.group_by}</h3>
      <ul className="space-y-1.5">
        {result.groups.slice(0, 20).map((g) => (
          <li key={g.key}>
            <button type="button" onClick={() => onPivot(g.key)} className="group flex w-full items-center gap-3 rounded-md px-1.5 py-1 text-left hover:bg-fg/[0.05]" title={`Add ${result.query.group_by} = ${g.key} to the scope`}>
              <span className="w-44 shrink-0 truncate font-mono text-xs">{g.key}</span>
              <span aria-hidden className="h-2 flex-1 overflow-hidden rounded-full bg-fg/10">
                <span className="block h-full rounded-full bg-cyan" style={{ width: `${(g.count / max) * 100}%` }} />
              </span>
              <span className="num w-10 text-right text-sm font-semibold">{g.count}</span>
              <span className="hidden w-36 text-right text-[11px] text-subtle md:block"><Time iso={g.first_seen} /> → <Time iso={g.last_seen} /></span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function HuntResults({
  result,
  stored,
  huntName,
  onExport,
  exporting,
  onPivot,
  me,
}: {
  result: HuntResult;
  /** true when reopened from history: the stored result, not a re-run */
  stored: boolean;
  huntName?: string;
  onExport: () => void;
  exporting: boolean;
  onPivot: (k: 'host' | 'user' | 'ip' | 'technique' | 'event_type', v: string) => void;
  me?: string;
}) {
  const [open, setOpen] = useState<NormalizedEvent | null>(null);
  const q = result.query;
  return (
    <Panel
      title={`Results (${result.total})`}
      icon={ListTree}
      id="results"
      actions={
        <Button size="sm" onClick={onExport} loading={exporting}>
          <Download className="h-3.5 w-3.5" aria-hidden /> Export evidence bundle
        </Button>
      }
    >
      <div className={cn('mb-4 rounded-lg border p-3 text-sm', stored ? 'border-cyan/30 bg-cyan/[0.05]' : 'border-line/20 bg-raised/30')} role="status" aria-label="Result provenance">
        <p className="flex flex-wrap items-center gap-2">
          {stored ? (
            <Pill tone="cyan" icon={Archive}>Stored result · not re-run</Pill>
          ) : (
            <Pill tone="ok" icon={Radio}>Live run</Pill>
          )}
          <span className="text-muted">
            {result.hunt_id ? <>Saved hunt <strong className="font-medium text-fg">{huntName ?? result.hunt_id}</strong> v{result.hunt_version}</> : 'Ad-hoc query'} · run by {actorLabel(result.executed_by, me)} <Time iso={result.executed_at} />
          </span>
        </p>
        <p className="mt-1.5 text-xs text-subtle">
          {stored ? 'Re-read from the recorded event ids, so it is exactly what was seen then. ' : ''}Reproduce it with the query fingerprint (a short code that identifies this exact query) and the window below.
        </p>
        <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
          <div className="flex min-w-0 items-center gap-1.5"><dt className="flex shrink-0 items-center gap-1 text-subtle"><Fingerprint className="h-3.5 w-3.5" aria-hidden /> Fingerprint</dt><dd className="truncate font-mono text-fg" title={result.query_fingerprint}>{shortHash(result.query_fingerprint, 20)}</dd></div>
          <div className="flex min-w-0 items-center gap-1.5"><dt className="flex shrink-0 items-center gap-1 text-subtle"><History className="h-3.5 w-3.5" aria-hidden /> Window</dt><dd className="truncate font-mono text-fg">{utc(q.window_from)} → {utc(q.window_to)}</dd></div>
          <div className="flex min-w-0 items-center gap-1.5 sm:col-span-2"><dt className="shrink-0 text-subtle">Resolved query</dt><dd className="truncate font-mono text-fg" title={describeQuery(q)}>{describeQuery(q)}</dd></div>
        </dl>
      </div>

      <dl className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Matches">{result.total.toLocaleString()}</Stat>
        <Stat label="Rows shown">{result.events.length.toLocaleString()} <span className="text-subtle">/ limit {q.limit}</span></Stat>
        <Stat label="Rows scanned"><span className="inline-flex items-center gap-1"><Database className="h-3.5 w-3.5 text-subtle" aria-hidden />{result.rows_scanned.toLocaleString()}</span></Stat>
        <Stat label="Duration">{result.duration_ms} ms</Stat>
      </dl>
      {result.truncated && (
        <p role="alert" className="mb-4 flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
          <span><strong className="text-warn">Truncated.</strong> {result.total.toLocaleString()} events matched but only the first {q.limit} are returned. Narrow the scope or shorten the window.</span>
        </p>
      )}

      {result.groups.length > 0 && <Groups result={result} onPivot={(k) => q.group_by !== 'none' && onPivot(q.group_by as 'host' | 'user' | 'ip' | 'technique' | 'event_type', k)} />}

      {result.events.length === 0 ? (
        <EmptyState icon={ListTree} title="No events matched">Nothing in this scope and window. Widen the window, or remove a filter.</EmptyState>
      ) : (
        <div className="-mx-4 overflow-x-auto">
          <table className="w-full min-w-[760px] border-collapse text-sm" aria-label="Hunt results">
            <thead>
              <tr className="border-b border-line/20 text-left">
                {['Time', 'Type', 'Event', 'Entities', 'ATT&CK', 'Alerts'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {result.events.map((e) => (
                <tr
                  key={e.id}
                  tabIndex={0}
                  onClick={() => setOpen(e)}
                  onKeyDown={(k) => (k.key === 'Enter' || k.key === ' ') && (k.preventDefault(), setOpen(e))}
                  aria-label={`Open event ${e.title}`}
                  className="cursor-pointer border-b border-line/10 align-top outline-none hover:bg-fg/[0.04] focus-visible:bg-cyan/10 focus-visible:shadow-[inset_3px_0_0_rgb(var(--cyan))] focus-visible:ring-0"
                >
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={e.event_time} /></td>
                  <td className="px-4 py-2"><span className="font-mono text-xs text-muted">{e.event_type}</span><span className="block font-mono text-[10px] uppercase text-subtle">{e.source}</span></td>
                  <td className="max-w-[20rem] px-4 py-2">
                    <span className="line-clamp-2">{e.title}</span>
                    {typeof e.fields.command_line === 'string' && <code className="mt-0.5 block truncate font-mono text-[11px] text-subtle" title={e.fields.command_line}>{e.fields.command_line}</code>}
                  </td>
                  <td className="px-4 py-2">
                    <ul className="flex max-w-[13rem] flex-wrap gap-1">
                      {e.entities.slice(0, 3).map((x, i) => (
                        <li key={`${i}-${x.value}`} className={cn('max-w-full truncate rounded bg-fg/[0.06] px-1.5 font-mono text-[11px]', detectIocType(x.value) !== 'unknown' && x.kind !== 'host' && 'text-cyan-text')} title={`${x.kind}: ${x.value}`}>{x.value}</li>
                      ))}
                      {e.entities.length > 3 && <li className="text-[11px] text-subtle">+{e.entities.length - 3}</li>}
                    </ul>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs">{e.attack_techniques.join(', ') || <span className="text-subtle">—</span>}</td>
                  <td className="px-4 py-2" onClick={(k) => k.stopPropagation()}>
                    {(result.event_alert_ids?.[e.id] ?? []).length === 0 ? <span className="text-xs text-subtle">—</span> : (
                      <ul className="flex flex-col gap-0.5" aria-label={`Alerts for event ${e.id}`}>
                        {result.event_alert_ids![e.id]!.slice(0, 3).map((id) => <li key={id}><Link to="/alerts/$alertId" params={{ alertId: id }} className="font-mono text-[11px] text-cyan-text hover:underline">{id}</Link></li>)}
                        {result.event_alert_ids![e.id]!.length > 3 && <li className="text-[11px] text-subtle">+{result.event_alert_ids![e.id]!.length - 3}</li>}
                      </ul>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {result.related_alert_ids.length > 0 && (
        <div className="mt-4 border-t border-line/15 pt-3">
          <p className="label-caps mb-1.5 flex items-center gap-1.5"><ShieldAlert className="h-3.5 w-3.5" aria-hidden /> Related alerts ({result.related_alert_ids.length})</p>
          <ul className="flex flex-wrap gap-1.5">
            {result.related_alert_ids.map((id) => (
              <li key={id}><Link to="/alerts/$alertId" params={{ alertId: id }} className="inline-flex rounded-md border border-line/25 bg-raised/50 px-2 py-0.5 font-mono text-xs text-cyan-text hover:border-cyan/50">{id}</Link></li>
            ))}
          </ul>
        </div>
      )}
      <EventDrawer event={open} related={open ? (result.event_alert_ids?.[open.id] ?? result.related_alert_ids) : []} onClose={() => setOpen(null)} onPivot={onPivot} />
    </Panel>
  );
}
