import { Link } from '@tanstack/react-router';
import { Compass, Database, Lock, Search, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useIntelLookup, useIocs } from '@/api/hooks/hunting-intel-reports';
import type { IntelLookup } from '@/api/types';
import { Pill } from '@/components/badges';
import { Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { cn } from '@/lib/ui/cn';
import { detectIocType, hashAlgo, iocTypeLabel, refang } from '@/lib/domain/ioc';
import { IOC_LIST_TYPES, iocCountText, iocEmptyCopy } from '@/lib/domain/intel-iocs';
import { linkedAlertsWindowNote, sightingCountText, sightingEventsText, sightingsWindowNote } from '@/lib/domain/intel-sightings';
import { ConfidenceBar, FreshnessPill, TlpChip, VerdictChip, freshness } from './intel-shared';

/** Hunting filter that matches an indicator type, for the "Hunt for it" pivot. */
const huntFilter = (t: IntelLookup['type']): string | null => (t === 'ip' ? 'ip' : t === 'technique' ? 'technique' : t === 'unknown' || t === 'cve' ? null : 'entity');

export function LookupResult({ r }: { r: IntelLookup }) {
  const hf = huntFilter(r.type);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="label-caps">{iocTypeLabel[r.type]}{r.type === 'file_hash' ? ` · ${hashAlgo(r.indicator)}` : ''}</p>
          <p className="mt-0.5 break-all font-mono text-lg font-semibold">{r.indicator}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <VerdictChip verdict={r.verdict} />
          {r.cached && <Pill tone="cyan" icon={Database}>Cached</Pill>}
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-3 rounded-lg border border-line/20 bg-raised/30 p-3 sm:grid-cols-4">
        <Stat label="Sightings in this tenant">{sightingEventsText(r)}</Stat>
        <Stat label="Linked alerts" hint={linkedAlertsWindowNote(r)}>{r.sightings_alert_ids.length}</Stat>
        <Stat label="First sighted" hint={sightingsWindowNote(r)}><Time iso={r.first_sighted} /></Stat>
        <Stat label="Last sighted"><Time iso={r.last_sighted} /></Stat>
      </dl>
      {r.sightings_alert_ids.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label="Alerts sighting this indicator">
          {r.sightings_alert_ids.map((id) => (
            <li key={id}><Link to="/alerts/$alertId" params={{ alertId: id }} className="inline-flex items-center gap-1 rounded-md border border-line/25 bg-raised/50 px-2 py-0.5 font-mono text-xs text-cyan-text hover:border-cyan/50"><ShieldAlert className="h-3 w-3" aria-hidden />{id}</Link></li>
          ))}
        </ul>
      )}

      <div>
        <h3 className="label-caps mb-2">Observations ({r.observations.length})</h3>
        {r.observations.length === 0 ? (
          <p className="text-sm text-muted">No source has intel on this indicator. That is not evidence that it is safe.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line/20">
            <table className="w-full min-w-[760px] text-sm" aria-label="Intel observations">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  {['Source', 'Confidence', 'First seen', 'Last seen', 'Freshness', 'TLP', 'Licence'].map((h) => <th key={h} scope="col" className="label-caps px-3 py-2 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {r.observations.map((o, i) => (
                  <tr key={`${i}-${o.source}`} className="border-b border-line/10 align-top last:border-0">
                    <td className="px-3 py-2"><span className="font-mono text-xs">{o.source}</span>{o.summary && <span className="mt-0.5 block max-w-xs text-xs text-muted">{o.summary}</span>}</td>
                    <td className="px-3 py-2"><ConfidenceBar value={o.confidence} /></td>
                    <td className="whitespace-nowrap px-3 py-2 text-xs text-subtle"><Time iso={o.first_seen} /></td>
                    <td className="whitespace-nowrap px-3 py-2 text-xs text-subtle"><Time iso={o.last_seen} /></td>
                    <td className="px-3 py-2"><FreshnessPill f={freshness(o)} /></td>
                    <td className="px-3 py-2"><TlpChip tlp={o.tlp} /></td>
                    <td className="max-w-[12rem] px-3 py-2 text-xs text-muted">{o.license_ref ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/15 pt-3 text-xs text-subtle">
        <span>Sources checked: {r.sources_checked.map((src) => <span key={src} className="mr-1.5 rounded bg-fg/[0.06] px-1.5 py-0.5 font-mono">{src}</span>)}</span>
        {hf && (
          <Link to="/hunting" search={{ [hf]: r.indicator } as never} className="inline-flex items-center gap-1 font-medium text-cyan-text hover:underline">
            <Compass className="h-3.5 w-3.5" aria-hidden /> Hunt for this indicator
          </Link>
        )}
      </div>
    </div>
  );
}

export function IocLookupTab({ initial, onSubmit }: { initial?: string; onSubmit: (ioc: string) => void }) {
  const [text, setText] = useState(initial ?? '');
  const [query, setQuery] = useState(initial ? refang(initial) : '');
  useEffect(() => {
    if (initial !== undefined) {
      setText(initial);
      setQuery(refang(initial));
    }
  }, [initial]);
  const detected = detectIocType(text);
  const q = useIntelLookup(query);
  return (
    <div className="space-y-4">
      <Panel title="IOC lookup" icon={Search}>
        <form
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            const v = refang(text);
            if (!v) return;
            setQuery(v);
            onSubmit(v);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <label htmlFor="ioc" className="sr-only">Indicator</label>
          <Input id="ioc" value={text} onChange={(e) => setText(e.target.value)} placeholder="IP, domain, URL, file hash, CVE or ATT&CK id (defanged is fine)" className="min-w-[16rem] flex-1 font-mono" autoComplete="off" spellCheck={false} aria-describedby="ioc-type" />
          <span id="ioc-type" aria-live="polite" className={cn('rounded-md px-2 py-1 text-xs ring-1 ring-inset', text.trim() ? (detected === 'unknown' ? 'text-warn ring-warn/40' : 'text-cyan-text ring-cyan/35') : 'text-subtle ring-line/25')}>
            {text.trim() ? `Detected: ${iocTypeLabel[detected]}` : 'Type is detected automatically'}
          </span>
          <Button type="submit" variant="primary" disabled={!text.trim()}><Search className="h-4 w-4" aria-hidden /> Look up</Button>
        </form>
        <p className="mt-2 flex items-center gap-1.5 text-xs text-subtle"><Lock className="h-3.5 w-3.5" aria-hidden /> Offline and cached sources only. Indicators and customer telemetry are never sent to third parties.</p>
      </Panel>
      {query && (
        <Panel title="Result" id="lookup-result">
          {q.isLoading ? <LoadingRows rows={4} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : q.data ? <LookupResult r={q.data} /> : null}
        </Panel>
      )}
    </div>
  );
}

export function TenantIocsTab({ onOpen }: { onOpen: (ioc: string) => void }) {
  const [type, setType] = useState('');
  const [text, setText] = useState('');
  const q = useIocs({ type: type || undefined, q: text.trim() || undefined });
  const rows = q.data ?? [];
  return (
    <Panel title="Indicators seen in this tenant" icon={ShieldAlert} bodyClassName="p-0" actions={<span className="text-xs text-subtle">{iocCountText(rows.length)}</span>}>
      <div className="flex flex-wrap gap-2 border-b border-line/15 p-3">
        <Select aria-label="Indicator type" value={type} onChange={(e) => setType(e.target.value)} className="w-40">
          <option value="">All types</option>
          {IOC_LIST_TYPES.map((t) => <option key={t} value={t}>{iocTypeLabel[t]}</option>)}
        </Select>
        <Input aria-label="Filter indicators" value={text} onChange={(e) => setText(e.target.value)} placeholder="Filter by value or summary" className="w-64" />
      </div>
      {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <EmptyState icon={ShieldAlert} title={iocEmptyCopy(!!(type || text.trim())).title}>{iocEmptyCopy(!!(type || text.trim())).body}</EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] text-sm" aria-label="Tenant indicators">
            <thead>
              <tr className="border-b border-line/20 text-left">
                {['Indicator', 'Type', 'Verdict', 'Top confidence', 'Sources', 'Sightings', 'Last sighted'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.indicator} className="border-b border-line/10 hover:bg-fg/[0.04]">
                  <td className="max-w-[18rem] px-4 py-2">
                    <button type="button" onClick={() => onOpen(r.indicator)} className="block max-w-full truncate text-left font-mono text-xs text-cyan-text hover:underline" title={`Look up ${r.indicator}`}>{r.indicator}</button>
                  </td>
                  <td className="px-4 py-2 text-xs text-muted">{iocTypeLabel[r.type]}</td>
                  <td className="px-4 py-2"><VerdictChip verdict={r.verdict} caveat={false} /></td>
                  <td className="px-4 py-2">{r.observations.length ? <ConfidenceBar value={Math.max(...r.observations.map((o) => o.confidence))} /> : '—'}</td>
                  <td className="px-4 py-2 text-xs text-muted">{[...new Set(r.observations.map((o) => o.source))].join(', ') || '—'}</td>
                  <td className="num px-4 py-2 text-sm">{sightingCountText(r)} <span className="text-xs text-subtle">ev · {r.sightings_alert_ids.length} alerts</span></td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={r.last_sighted} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="px-4 py-2 text-[11px] italic text-subtle">Verdicts are a display aid, not proof.</p>
        </div>
      )}
    </Panel>
  );
}
