import { CalendarClock, FileSearch, Hash, Link2 } from 'lucide-react';
import { Fragment, useState, type ReactNode } from 'react';
import { useEvidence } from '@/api/hooks/core';
import type { Report, ReportSection, ReportStatus, ReportType } from '@/api/types';
import { Pill, ProvenanceTag, type Tone } from '@/components/badges';
import { EvidenceCard } from '@/components/evidence';
import { usePortalMode } from '@/lib/auth/portal-mode';
import { Time } from '@/components/time';
import { ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { citedKeys, parseCitations, parseMarkdown, resolveMetric, resolvePath, type CitationKind } from '@/lib/domain/citations';
import { durationShort, humanize, pct, usd } from '@/lib/ui/format';

export const reportTypeLabel: Record<ReportType, string> = { soc_metrics: 'SOC metrics', incident: 'Incident', executive: 'Executive' };
export const reportStatusMeta: Record<ReportStatus, { label: string; tone: Tone }> = {
  generating: { label: 'Generating', tone: 'cyan' },
  ready: { label: 'Ready', tone: 'ok' },
  failed: { label: 'Failed', tone: 'danger' },
};

/** Formats a metric by its key: *_s durations, *_usd money, validity/coverage as %, else a number. */
export function formatMetric(key: string, v: unknown): string {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'number') {
    if (/_s$/.test(key)) return durationShort(v);
    if (/_minutes$/.test(key)) return `${v} min`;
    if (/_hours$/.test(key)) return `${v} h`;
    if (/_days$/.test(key)) return `${v} d`;
    if (/usd$/.test(key)) return usd(v);
    if (/validity|coverage/.test(key)) return pct(v);
    return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(2);
  }
  if (typeof v === 'string' || typeof v === 'boolean') return String(v);
  return JSON.stringify(v);
}

const sectionByCase = (r: Report) => r.sections.find((s) => typeof s.data.case_id === 'string');
/** Resolves a cited key to the value it points at, within this report. */
export function resolveCitation(r: Report, key: string, kind: CitationKind): unknown {
  if (kind === 'evidence') return undefined;
  // The facts the narrator actually saw win; the metrics object / sections are the fallback for older reports.
  const facts = r.narrator_facts;
  if (facts && Object.prototype.hasOwnProperty.call(facts, key)) return facts[key];
  if (kind === 'metric') return resolveMetric(r.metrics, key);
  const [head, ...rest] = key.split('.');
  const field = rest.join('.');
  if (head === 'case') return sectionByCase(r)?.data[field];
  if (head === 'timeline' && field === 'count') return (r.sections.find((s) => s.kind === 'timeline')?.data.events as unknown[] | undefined)?.length;
  if (head === 'actions') {
    const t = r.sections.find((s) => s.kind === 'table' && (s.data.columns as string[] | undefined)?.includes('action_id'));
    const rows = (t?.data.rows as unknown[][] | undefined) ?? [];
    const cols = (t?.data.columns as string[] | undefined) ?? [];
    const si = cols.indexOf('status');
    if (field === 'total') return rows.length;
    if (field === 'executed') return rows.filter((x) => x[si] === 'executed').length;
    if (field === 'pending') return rows.filter((x) => x[si] === 'pending_approval').length;
  }
  for (const s of r.sections) {
    const v = resolvePath(s.data, field || key);
    if (v !== undefined) return v;
  }
  return undefined;
}

export const citeAnchor = (key: string) => `cite-${key.replace(/[^a-zA-Z0-9_-]/g, '_')}`;

function flash(id: string) {
  const el = document.getElementById(id);
  if (!el) return false;
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.add('ring-2', 'ring-cyan');
  setTimeout(() => el.classList.remove('ring-2', 'ring-cyan'), 1600);
  return true;
}

function EvidenceDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useEvidence(id);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Evidence ${id}`} description="Observed record cited by this report." width="max-w-2xl">
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} compact /> : q.data ? <EvidenceCard evidence={q.data} /> : null}
    </Dialog>
  );
}

/** A citation chip: metric/record keys jump to the cited value; evidence ids jump to (or open) the evidence. */
export function ReportCitation({ report, k, kind }: { report: Report; k: string; kind: CitationKind }) {
  const [openEv, setOpenEv] = useState(false);
  const portal = usePortalMode();
  const value = resolveCitation(report, k, kind);
  const resolved = kind === 'evidence' || value !== undefined;
  const label = kind === 'evidence' ? `Evidence ${k}` : `${k} = ${formatMetric(k, value)}`;
  return (
    <>
      <button
        type="button"
        onClick={() => {
          if (kind === 'evidence') {
            if (!flash(`rev-${k}`) && !portal) setOpenEv(true);
          } else flash(citeAnchor(k));
        }}
        title={resolved ? label : `${k} (could not be resolved in this report)`}
        aria-label={`Citation: ${resolved ? label : `${k}, unresolved`}`}
        className={cn(
          'mx-0.5 inline-flex max-w-[16rem] translate-y-[-1px] items-center gap-1 truncate rounded border px-1.5 py-px align-middle font-mono text-[10.5px] leading-4 hover:bg-cyan/10',
          !resolved ? 'border-warn/50 text-warn' : kind === 'evidence' ? 'border-cyan/50 text-cyan-text' : 'border-violet/45 text-violet-text',
        )}
      >
        {kind === 'evidence' ? <FileSearch className="h-3 w-3 shrink-0" aria-hidden /> : <Hash className="h-3 w-3 shrink-0" aria-hidden />}
        <span className="truncate">{k.replace(/^metrics\./, '')}</span>
        {!resolved && <span className="shrink-0 font-sans font-semibold uppercase tracking-wide">· unresolved citation</span>}
      </button>
      {openEv && <EvidenceDialog id={k} onClose={() => setOpenEv(false)} />}
    </>
  );
}

export function CitedText({ report, text }: { report: Report; text: string }) {
  return (
    <>
      {parseCitations(text).map((s, i) => (s.type === 'text' ? <Fragment key={i}>{s.text}</Fragment> : <ReportCitation key={i} report={report} k={s.key} kind={s.kind} />))}
    </>
  );
}

/** Safe markdown subset (headings, bullets, paragraphs) with citation chips. Never injects HTML. */
export function Narrative({ report, body }: { report: Report; body: string }) {
  const blocks = parseMarkdown(body);
  const out: ReactNode[] = [];
  let bullets: string[] = [];
  const flush = () => {
    if (!bullets.length) return;
    const items = bullets;
    out.push(
      <ul key={`ul-${out.length}`} className="my-2 list-disc space-y-1.5 pl-5 text-sm leading-relaxed marker:text-violet/60">
        {items.map((b, i) => <li key={i}><CitedText report={report} text={b} /></li>)}
      </ul>,
    );
    bullets = [];
  };
  blocks.forEach((b, i) => {
    if (b.type === 'bullet') return void bullets.push(b.text);
    flush();
    out.push(b.type === 'heading' ? <h4 key={i} className="mt-3 font-display text-sm font-semibold first:mt-0">{b.text}</h4> : <p key={i} className="my-2 text-sm leading-relaxed"><CitedText report={report} text={b.text} /></p>);
  });
  flush();
  return <div>{out}</div>;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function MetricsSection({ s }: { s: ReportSection }) {
  return (
    <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
      {Object.entries(s.data).map(([k, v]) => (
        <div key={k} className="min-w-0">
          <dt className="label-caps">{humanize(k)}</dt>
          {isObj(v) ? (
            <dd className="mt-1 flex flex-wrap gap-1.5">
              {Object.entries(v).map(([kk, vv]) => <span key={kk} className="rounded bg-fg/[0.06] px-1.5 py-0.5 text-xs"><span className="text-muted">{humanize(kk)}</span> <span className="num font-semibold">{formatMetric(kk, vv)}</span></span>)}
            </dd>
          ) : Array.isArray(v) ? (
            <dd className="mt-1 text-sm">{v.map(String).join(', ') || '—'}</dd>
          ) : (
            <dd className={cn('mt-1 text-sm', ['case_id', 'owner_id'].includes(k) && 'font-mono')}>{k.endsWith('_at') && typeof v === 'string' ? <Time iso={v} /> : formatMetric(k, v)}</dd>
          )}
        </div>
      ))}
    </dl>
  );
}

function TableSection({ s }: { s: ReportSection }) {
  const cols = (s.data.columns as string[] | undefined) ?? [];
  const rows = (s.data.rows as unknown[][] | undefined) ?? [];
  if (!cols.length) return <MetricsSection s={s} />;
  const mono = (c: string) => /(_id|technique|target|day)$/.test(c) || c === 'technique';
  return (
    <div className="-mx-4 overflow-x-auto">
      <table className="w-full min-w-[560px] text-sm" aria-label={s.title}>
        <thead><tr className="border-b border-line/20 text-left">{cols.map((c) => <th key={c} scope="col" className="label-caps px-4 py-2 font-medium">{humanize(c)}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-line/10 last:border-0">
              {r.map((v, j) => <td key={j} className={cn('px-4 py-1.5', typeof v === 'number' && 'num', mono(cols[j] ?? '') && 'font-mono text-xs')}>{v === null || v === undefined || v === '' ? '—' : String(v)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <p className="px-4 py-3 text-sm text-subtle">No rows.</p>}
    </div>
  );
}

function TimelineSection({ s }: { s: ReportSection }) {
  const events = (s.data.events as { at: string; type: string; actor: string; body?: string | null; reason?: string | null; after?: Record<string, unknown> | null }[] | undefined) ?? [];
  return (
    <ol className="relative space-y-3 border-l border-line/25 pl-4">
      {events.map((e, i) => (
        <li key={i} className="text-sm">
          <span aria-hidden className="absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full border border-cyan bg-panel" />
          <p><span className="font-medium">{humanize(e.type)}</span> <span className="text-xs text-subtle">· {e.actor} · <Time iso={e.at} /></span></p>
          {(e.body || e.reason) && <p className="text-muted">{e.body ?? e.reason}</p>}
          {e.after && !e.body && <p className="truncate font-mono text-[11px] text-subtle">{JSON.stringify(e.after)}</p>}
        </li>
      ))}
      {events.length === 0 && <li className="text-sm text-subtle">No timeline events.</li>}
    </ol>
  );
}

function EvidenceSection({ s }: { s: ReportSection }) {
  const items = (s.data.items as { id: string; title: string; source_type: string; observed_at: string; content_sha256?: string; raw_payload_sha256?: string; provenance?: 'observed' }[] | undefined) ?? [];
  return (
    <ul className="space-y-2">
      {items.map((e) => (
        <li key={e.id} id={`rev-${e.id}`} className="evidence-card scroll-mt-24 p-3 transition-shadow">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-semibold text-cyan-text">{e.id}</span>
            <span className="text-sm">{e.title}</span>
            <ProvenanceTag provenance={e.provenance ?? 'observed'} />
            <span className="ml-auto text-xs text-subtle">{e.source_type} · <Time iso={e.observed_at} /></span>
          </div>
          {e.content_sha256 && <p className="mt-1 truncate font-mono text-[11px] text-subtle" title={e.content_sha256}>content sha256 {e.content_sha256}</p>}
          {e.raw_payload_sha256 && <p className="truncate font-mono text-[11px] text-subtle" title={e.raw_payload_sha256}>raw sha256 {e.raw_payload_sha256}</p>}
        </li>
      ))}
    </ul>
  );
}

export function SectionBody({ report, s }: { report: Report; s: ReportSection }) {
  switch (s.kind) {
    case 'metrics':
      return <MetricsSection s={s} />;
    case 'table':
      return <TableSection s={s} />;
    case 'timeline':
      return <TimelineSection s={s} />;
    case 'evidence':
      return <EvidenceSection s={s} />; // the portal filters evidence sections out before rendering
    case 'narrative':
      return (
        <>
          <Narrative report={report} body={s.body} />
          {Array.isArray(s.data.next_steps) && (s.data.next_steps as string[]).length > 0 && (
            <>
              <h4 className="label-caps mb-1 mt-3">Next steps</h4>
              <ul className="list-disc space-y-1 pl-5 text-sm text-muted">{(s.data.next_steps as string[]).map((n, i) => <li key={i}>{n}</li>)}</ul>
            </>
          )}
        </>
      );
    default:
      return <pre className="overflow-x-auto font-mono text-xs">{JSON.stringify(s.data, null, 2)}</pre>;
  }
}

/** Every value the generated text cites, with an anchor each chip scrolls to. */
export function CitedValues({ report, texts }: { report: Report; texts: string[] }) {
  const keys = [...new Set(texts.flatMap(citedKeys))].filter((k) => !k.startsWith('ev_'));
  if (!keys.length) return null;
  return (
    <div className="mt-4 border-t border-violet/20 pt-3">
      <h4 className="label-caps mb-2 flex items-center gap-1.5"><Link2 className="h-3.5 w-3.5" aria-hidden /> Cited values ({keys.length})</h4>
      <ul className="grid gap-1 sm:grid-cols-2">
        {keys.map((k) => {
          const kind = k.startsWith('metrics.') ? 'metric' : 'ref';
          const v = resolveCitation(report, k, kind);
          return (
            <li key={k} id={citeAnchor(k)} className="flex min-w-0 items-center justify-between gap-2 rounded px-1.5 py-0.5 text-xs transition-shadow">
              <span className="truncate font-mono text-muted" title={k}>{k}</span>
              <span className={cn('num shrink-0 font-semibold', v === undefined && 'text-warn')}>{v === undefined ? 'unresolved' : formatMetric(k, v)}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Where a report came from. The schedule id is one long unbroken string: it must wrap inside its cell (it used to run over the next column of the header at 1280 px). */
export function ReportSource({ scheduleId }: { scheduleId?: string | null }) {
  if (!scheduleId) return <>On demand</>;
  return (
    <span className="flex flex-wrap items-center gap-x-1">
      <CalendarClock className="h-3.5 w-3.5 shrink-0" aria-hidden /> Schedule <span data-testid="report-schedule-id" className="min-w-0 font-mono text-xs [overflow-wrap:anywhere]">{scheduleId}</span>
    </span>
  );
}

export const ReportStatusPill = ({ status }: { status: ReportStatus }) => <Pill tone={reportStatusMeta[status].tone}>{reportStatusMeta[status].label}</Pill>;
