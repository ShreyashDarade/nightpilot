import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { BellRing, BrainCircuit, CalendarClock, CheckCircle2, CircleDollarSign, FileBarChart, Gauge, Hourglass, Inbox, Play, Plus, Power, ShieldCheck, Table2, Timer } from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import { useCases } from '@/api/hooks/core';
import { useReportMutations, useReports, useSchedules, useSocMetrics } from '@/api/hooks/hunting-intel-reports';
import type { MetricSeriesPoint, ReportSchedule, ReportType, ScheduleFrequency, ScheduleWindow, SocMetrics } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { BusyIndicator, EmptyState, ErrorState, LoadingRows, Skeleton, useToast } from '@/components/ui/feedback';
import { isShed } from '@/api/shed';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { dispositionLabel, durationShort, humanize, pct, shortHash, usd } from '@/lib/ui/format';
import { useIntentKey } from '@/lib/domain/intent';
import { PRIORITIES, actionStatusLabel, alertStatusLabel, runStatusLabel } from '@/lib/ui/meta';
import { costDisplay } from '@/lib/domain/ai-format';
import { actorLabel } from '@/lib/domain/people';
import { denyReason, scheduleAccess } from '@/lib/auth/permissions';
import { ReportStatusPill, reportTypeLabel } from './report-parts';

export type ReportsTab = 'dashboard' | 'reports' | 'schedules';
export interface ReportsSearch {
  tab?: ReportsTab;
}

const DAY = 86_400_000;
const WINDOWS = [
  { id: '24h', label: '24h', ms: DAY },
  { id: '7d', label: '7d', ms: 7 * DAY },
  { id: '30d', label: '30d', ms: 30 * DAY },
] as const;
type WindowId = (typeof WINDOWS)[number]['id'];

/** IANA zones offered in pickers: common SOC locations plus the browser's own. */
export function timezones(): string[] {
  const local = (() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone;
    } catch {
      return 'UTC';
    }
  })();
  return [...new Set(['UTC', local, 'Asia/Kolkata', 'Asia/Singapore', 'Europe/London', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Australia/Sydney'])];
}
const windowRange = (w: WindowId) => {
  const ms = WINDOWS.find((x) => x.id === w)!.ms;
  // round to the minute so the query key is stable between renders
  const to = Math.floor(Date.now() / 60_000) * 60_000;
  return { from: new Date(to - ms).toISOString(), to: new Date(to).toISOString() };
};

/* ------------------------------------------------------------------ dashboard */
function Kpi({ icon: Icon, label, value, hint, tone }: { icon: typeof Gauge; label: string; value: ReactNode; hint?: ReactNode; tone?: 'danger' | 'warn' }) {
  return (
    <div className="glass h-full p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="label-caps">{label}</span>
        <Icon className={cn('h-4 w-4 shrink-0', tone === 'danger' ? 'text-sev-critical' : tone === 'warn' ? 'text-warn' : 'text-cyan-text')} aria-hidden />
      </div>
      <div className="num mt-2 font-display text-2xl font-semibold">{value}</div>
      {hint && <p className="mt-0.5 text-xs text-subtle">{hint}</p>}
    </div>
  );
}

/** Missing (null) durations render as "—" with why, never as 0. */
const dur = (v: number | null) => (v == null ? '—' : durationShort(v));

/** Small multiples: one single-hue bar row per measure (no dual axis, no colour legend needed). */
function SeriesChart({ series }: { series: MetricSeriesPoint[] }) {
  const [hover, setHover] = useState<{ row: string; i: number } | null>(null);
  const [table, setTable] = useState(false);
  const rows: { key: keyof Omit<MetricSeriesPoint, 'day'>; label: string }[] = [
    { key: 'alerts', label: 'Alerts ingested' },
    { key: 'closed', label: 'Alerts closed' },
    { key: 'investigations', label: 'AI investigations' },
  ];
  const n = Math.max(1, series.length);
  return (
    <div>
      <div className="mb-2 flex justify-end">
        <Button size="xs" variant="ghost" aria-pressed={table} onClick={() => setTable((t) => !t)}><Table2 className="h-3.5 w-3.5" aria-hidden /> {table ? 'Show chart' : 'Show table'}</Button>
      </div>
      {table ? (
        <div className="overflow-x-auto">
          <table className="w-full text-sm" aria-label="Daily activity">
            <thead><tr className="border-b border-line/20 text-left"><th scope="col" className="label-caps px-2 py-1.5">Day</th>{rows.map((r) => <th key={r.key} scope="col" className="label-caps px-2 py-1.5 text-right">{r.label}</th>)}</tr></thead>
            <tbody>{series.map((p) => <tr key={p.day} className="border-b border-line/10"><td className="px-2 py-1 font-mono text-xs">{p.day}</td>{rows.map((r) => <td key={r.key} className="num px-2 py-1 text-right">{p[r.key]}</td>)}</tr>)}</tbody>
          </table>
        </div>
      ) : (
        <div className="space-y-4">
          {rows.map((r) => {
            const vals = series.map((p) => p[r.key]);
            const max = Math.max(1, ...vals);
            const total = vals.reduce((a, b) => a + b, 0);
            return (
              <figure key={r.key}>
                <figcaption className="mb-1 flex items-baseline justify-between text-xs">
                  <span className="font-medium text-muted">{r.label}</span>
                  <span className="text-subtle">total <span className="num font-semibold text-fg">{total}</span> · peak <span className="num">{Math.max(0, ...vals)}</span></span>
                </figcaption>
                <div className="relative">
                  <svg viewBox={`0 0 ${n * 10} 40`} preserveAspectRatio="none" className="h-14 w-full" role="img" aria-label={`${r.label} per day: ${series.map((p) => `${p.day} ${p[r.key]}`).join(', ')}`}>
                    <line x1="0" x2={n * 10} y1="39.5" y2="39.5" stroke="rgb(var(--line) / 0.3)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
                    {series.map((p, i) => {
                      const h = p[r.key] === 0 ? 0 : Math.max(1.5, (p[r.key] / max) * 38);
                      const active = hover?.row === r.key && hover.i === i;
                      return (
                        <g key={p.day} onMouseEnter={() => setHover({ row: r.key, i })} onMouseLeave={() => setHover(null)}>
                          <rect x={i * 10} y="0" width="10" height="40" fill="transparent" />
                          <rect x={i * 10 + 1.5} y={40 - h} width="7" height={h} rx="1.2" fill={`rgb(var(--cyan) / ${active ? 1 : 0.75})`} />
                        </g>
                      );
                    })}
                  </svg>
                  {hover?.row === r.key && series[hover.i] && (
                    <div className="pointer-events-none absolute -top-8 z-10 -translate-x-1/2 whitespace-nowrap rounded-md border border-line/25 bg-raised px-2 py-1 text-xs shadow-glass" style={{ left: `${((hover.i + 0.5) / n) * 100}%` }}>
                      <span className="font-mono text-subtle">{series[hover.i]!.day}</span> <span className="num font-semibold">{series[hover.i]![r.key]}</span>
                    </div>
                  )}
                </div>
              </figure>
            );
          })}
          <div className="flex justify-between font-mono text-[10px] text-subtle" aria-hidden><span>{series[0]?.day}</span><span>{series[series.length - 1]?.day}</span></div>
        </div>
      )}
    </div>
  );
}

/** `wide`: long free-text labels (dispositions) get a wider column and wrap, with the full text as a tooltip. */
function Breakdown({ title, entries, label, wide }: { title: string; entries: [string, number][]; label?: (k: string) => ReactNode; wide?: boolean }) {
  const max = Math.max(1, ...entries.map((e) => e[1]));
  const total = entries.reduce((a, e) => a + e[1], 0);
  return (
    <Panel title={title}>
      {total === 0 ? <p className="text-sm text-subtle">Nothing recorded in this window.</p> : (
        <ul className="space-y-2">
          {entries.map(([k, v]) => (
            <li key={k} className="flex items-center gap-3 text-sm">
              {(() => {
                const text = label ? label(k) : humanize(k);
                return wide
                  ? <span className="w-44 shrink-0 break-words text-xs leading-snug" title={typeof text === 'string' ? text : undefined}>{text}</span>
                  : <span className="w-32 shrink-0 truncate">{text}</span>;
              })()}
              <span aria-hidden className="h-2 flex-1 overflow-hidden rounded-full bg-fg/10"><span className="block h-full rounded-full bg-cyan" style={{ width: `${(v / max) * 100}%` }} /></span>
              <span className="num w-10 text-right font-semibold">{v}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function MetricsDashboard() {
  const [win, setWin] = useState<WindowId>('7d');
  const [tz, setTz] = useState('UTC');
  const range = useMemo(() => windowRange(win), [win]);
  const q = useSocMetrics({ from: range.from, to: range.to, tz });
  const m: SocMetrics | undefined = q.data;
  const noTriage = 'no triaged alerts in window';
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <span className="mb-1.5 block text-xs font-medium text-muted" id="win-l">Window</span>
          <div role="radiogroup" aria-labelledby="win-l" className="flex gap-1.5">
            {WINDOWS.map((w) => (
              <button key={w.id} type="button" role="radio" aria-checked={win === w.id} onClick={() => setWin(w.id)} className={cn('rounded-lg border px-3 py-1.5 font-mono text-xs', win === w.id ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 text-muted hover:text-fg')}>{w.label}</button>
            ))}
          </div>
        </div>
        <Field label="Timezone (day buckets)" className="w-56" hint="Decides where one day ends in the charts and tables.">{(p) => <Select {...p} value={tz} onChange={(e) => setTz(e.target.value)}>{timezones().map((z) => <option key={z} value={z}>{z}</option>)}</Select>}</Field>
        <p className="ml-auto text-xs text-subtle">Live figures, computed on request and not stored. {q.isFetching && <span className="text-cyan-text">Refreshing…</span>}</p>
      </div>
      <BusyIndicator queries={q} />
      {q.isError && !m && !isShed(q.error) ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : !m ? (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">{Array.from({ length: 8 }, (_, i) => <Skeleton key={i} className="h-24 rounded-xl" />)}</div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Kpi icon={Inbox} label="Alerts ingested" value={m.alerts_ingested.toLocaleString()} hint={`${(m.alerts_by_priority.critical ?? 0) + (m.alerts_by_priority.high ?? 0)} critical / high`} />
            <Kpi icon={Timer} label="Time to triage p50 / p90" value={<>{dur(m.time_to_triage_p50_s)} <span className="text-base text-subtle">/ {dur(m.time_to_triage_p90_s)}</span></>} hint={m.time_to_triage_p50_s == null ? noTriage : 'first analyst action after ingest'} />
            <Kpi icon={Hourglass} label="Time to close p50" value={dur(m.time_to_close_p50_s)} hint={m.time_to_close_p50_s == null ? 'no closed alerts in window' : undefined} />
            <Kpi icon={Gauge} label="SLA breaches" value={m.sla_breaches} tone={m.sla_breaches > 0 ? 'danger' : undefined} hint={`${m.cases_opened} cases opened · ${m.cases_closed} closed`} />
            <Kpi icon={BellRing} label="Pages sent" value={m.pages_sent} tone={m.pages_sent > 0 ? 'warn' : undefined} />
            <Kpi icon={BrainCircuit} label="AI investigations" value={m.investigations_total} hint={`${m.investigations_by_status.completed ?? 0} completed · ${m.investigations_by_status.needs_review ?? 0} need review`} />
            <Kpi icon={CircleDollarSign} label="AI cost" value={(m.ai_unmetered_calls ?? 0) > 0 && !m.ai_cost_usd ? <span className="text-xl">{costDisplay(m.ai_cost_usd, { unmeteredCalls: m.ai_unmetered_calls })}</span> : <>{usd(m.ai_cost_usd)}{(m.ai_unmetered_calls ?? 0) > 0 && <span className="text-base text-warn"> + {m.ai_unmetered_calls} unmetered call{m.ai_unmetered_calls === 1 ? '' : 's'}</span>}</>} hint={(m.ai_unmetered_calls ?? 0) > 0 ? 'unknown-price calls are not in the total' : 'model spend in window'} />
            <Kpi icon={ShieldCheck} label="Citation validity" value={m.citation_validity_avg == null ? '—' : pct(m.citation_validity_avg)} hint={m.citation_validity_avg == null ? 'no verified AI findings in window' : 'average over verified findings'} />
          </div>
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            <Panel title={`Daily activity · ${m.timezone}`} icon={FileBarChart}>{m.series.length ? <SeriesChart series={m.series} /> : <p className="text-sm text-subtle">No days in this window.</p>}</Panel>
            <Panel title="Top ATT&CK techniques" bodyClassName="p-0">
              {m.top_techniques.length === 0 ? <p className="p-4 text-sm text-subtle">No techniques observed.</p> : (
                <ul className="divide-y divide-line/10">
                  {m.top_techniques.slice(0, 8).map((t) => (
                    <li key={t.technique}>
                      <Link to="/intel" search={{ tab: 'techniques', technique: t.technique } as never} className="flex items-center gap-3 px-4 py-2 text-sm hover:bg-fg/[0.04]">
                        <span className="w-20 shrink-0 font-mono text-xs text-cyan-text">{t.technique}</span>
                        <span className="min-w-0 flex-1 truncate">{t.name}</span>
                        <span className="num font-semibold">{t.alert_count}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <Breakdown title="By priority" entries={PRIORITIES.map((p) => [p, m.alerts_by_priority[p] ?? 0])} label={(k) => <SeverityBadge priority={k as (typeof PRIORITIES)[number]} />} />
            <Breakdown title="By status" entries={Object.entries(m.alerts_by_status) as [string, number][]} label={(k) => alertStatusLabel[k as keyof typeof alertStatusLabel] ?? humanize(k)} />
            <Breakdown title="Dispositions" entries={Object.entries(m.dispositions)} label={dispositionLabel} wide />
            <Breakdown title="Response actions" entries={Object.entries(m.actions_by_status) as [string, number][]} label={(k) => actionStatusLabel[k as keyof typeof actionStatusLabel] ?? humanize(k)} />
          </div>
          <p className="text-xs text-subtle">Investigations by status: {Object.entries(m.investigations_by_status).filter(([, v]) => v).map(([k, v]) => `${runStatusLabel[k as keyof typeof runStatusLabel] ?? k} ${v}`).join(' · ') || 'none'}</p>
        </>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ generate */
function GenerateDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const m = useReportMutations();
  const cases = useCases();
  const navigate = useNavigate();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [type, setType] = useState<ReportType>('soc_metrics');
  const [title, setTitle] = useState('');
  const [win, setWin] = useState<WindowId>('7d');
  const [tz, setTz] = useState('UTC');
  const [caseId, setCaseId] = useState('');
  const [ai, setAi] = useState(true);
  const needsCase = type === 'incident' && !caseId;
  async function submit() {
    const r = windowRange(win);
    try {
      const res = await m.generate.mutateAsync({ type, title: title.trim() || undefined, params: { window_from: r.from, window_to: r.to, timezone: tz, case_id: type === 'incident' ? caseId : null, include_ai_summary: ai }, key: intent.key });
      intent.reset();
      onOpenChange(false);
      toast({ tone: 'info', title: 'Report is generating', description: 'It opens here and updates when ready.' });
      void navigate({ to: '/reports/$reportId', params: { reportId: res.report_id } });
    } catch (e) {
      fromError(e, 'Could not start the report');
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Generate a report" description="Generation runs in the background. The AI summary is optional, cites its sources and is re-verified by the API." width="max-w-xl"
      footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" onClick={() => void submit()} loading={m.generate.isPending} disabled={needsCase}>Generate</Button></>}>
      <div className="space-y-4">
        <fieldset>
          <legend className="mb-1.5 text-xs font-medium text-muted">Report type</legend>
          <div role="radiogroup" className="grid gap-2 sm:grid-cols-3">
            {(['soc_metrics', 'incident', 'executive'] as ReportType[]).map((t) => (
              <button key={t} type="button" role="radio" aria-checked={type === t} onClick={() => setType(t)} className={cn('rounded-lg border p-2.5 text-left text-sm', type === t ? 'border-cyan bg-cyan/10' : 'border-line/25 hover:border-line/50')}>
                <span className="block font-medium">{reportTypeLabel[t]}</span>
                <span className="text-xs text-subtle">{t === 'soc_metrics' ? 'Volume, speed, AI, actions' : t === 'incident' ? 'One case, timeline, evidence' : 'Risk posture for leadership'}</span>
              </button>
            ))}
          </div>
        </fieldset>
        {type === 'incident' && (
          <Field label="Case (required)" error={needsCase ? 'Choose the case this incident report covers.' : null}>
            {(p) => (
              <Select {...p} value={caseId} onChange={(e) => setCaseId(e.target.value)}>
                <option value="">Select a case…</option>
                {(cases.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.title} ({c.id})</option>)}
              </Select>
            )}
          </Field>
        )}
        <Field label="Title (optional)" hint="Defaults to the type and window.">{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} />}</Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Window">{(p) => <Select {...p} value={win} onChange={(e) => setWin(e.target.value as WindowId)}>{WINDOWS.map((w) => <option key={w.id} value={w.id}>Last {w.label}</option>)}</Select>}</Field>
          <Field label="Timezone">{(p) => <Select {...p} value={tz} onChange={(e) => setTz(e.target.value)}>{timezones().map((z) => <option key={z} value={z}>{z}</option>)}</Select>}</Field>
        </div>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={ai} onChange={(e) => setAi(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-line/40 bg-void/40 text-violet focus:ring-0 focus:ring-offset-0" />
          <span>Include an AI summary <span className="block text-xs text-subtle">Generated text, shown in violet and labelled. Every statement cites a metric or evidence id; unverified summaries are flagged.</span></span>
        </label>
      </div>
    </Dialog>
  );
}

/* ------------------------------------------------------------------ list */
function ReportsList() {
  const [type, setType] = useState('');
  const q = useReports(type || undefined);
  const navigate = useNavigate();
  const s = useSession();
  return (
    <Panel title="Reports" icon={FileBarChart} bodyClassName="p-0" actions={
      <Select aria-label="Report type" value={type} onChange={(e) => setType(e.target.value)} className="h-8 w-40 py-1 text-xs">
        <option value="">All types</option>
        {(Object.keys(reportTypeLabel) as ReportType[]).map((t) => <option key={t} value={t}>{reportTypeLabel[t]}</option>)}
      </Select>
    }>
      <BusyIndicator queries={q} className="px-4 pt-3 empty:hidden" />
      {q.isLoading || (q.isError && !q.data && isShed(q.error)) ? <LoadingRows className="p-4" /> : q.isError && !q.data ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? (
        <EmptyState icon={FileBarChart} title="No reports yet">Generate one, or create a schedule.</EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] text-sm" aria-label="Reports">
            <thead><tr className="border-b border-line/20 text-left">{['Report', 'Type', 'Status', 'Window', 'Created', 'Content hash'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {q.data.map((r) => (
                <tr key={r.id} tabIndex={0} onClick={() => void navigate({ to: '/reports/$reportId', params: { reportId: r.id } })} onKeyDown={(e) => e.key === 'Enter' && void navigate({ to: '/reports/$reportId', params: { reportId: r.id } })} className="cursor-pointer border-b border-line/10 outline-none hover:bg-fg/[0.04] focus-visible:bg-cyan/10 focus-visible:ring-0">
                  <td className="max-w-[24rem] px-4 py-2">
                    <Link to="/reports/$reportId" params={{ reportId: r.id }} className="block truncate font-medium hover:text-cyan-text" onClick={(e) => e.stopPropagation()}>{r.title}</Link>
                    <span className="flex items-center gap-1 font-mono text-[11px] text-subtle">{r.id}{r.schedule_id && <><CalendarClock className="ml-1 h-3 w-3" aria-hidden /> scheduled</>}</span>
                  </td>
                  <td className="px-4 py-2"><Pill>{reportTypeLabel[r.type]}</Pill></td>
                  <td className="px-4 py-2"><ReportStatusPill status={r.status} /></td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-muted">{r.params.window_from.slice(0, 10)} → {r.params.window_to.slice(0, 10)} <span className="text-subtle">{r.params.timezone}</span></td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle">{actorLabel(r.created_by, s.userId)} · <Time iso={r.created_at} /></td>
                  <td className="px-4 py-2 font-mono text-[11px] text-subtle" title={r.content_hash ?? undefined}>{r.content_hash ? shortHash(r.content_hash, 12) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ schedules */
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function ScheduleForm({ onDone }: { onDone: () => void }) {
  const m = useReportMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [title, setTitle] = useState('');
  const [type, setType] = useState<'soc_metrics' | 'executive'>('soc_metrics');
  const [frequency, setFrequency] = useState<ScheduleFrequency>('weekly');
  const [window, setWindow] = useState<ScheduleWindow>('7d');
  const [tz, setTz] = useState('UTC');
  const [recipients, setRecipients] = useState('');
  const list = recipients.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
  const badEmail = list.find((x) => !EMAIL.test(x));
  async function save() {
    try {
      await m.createSchedule.mutateAsync({ title: title.trim(), type, frequency, window, timezone: tz, recipients: list, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Schedule created', description: 'Recipients are stored only; delivery isn’t sent in Phase 1.' });
      onDone();
    } catch (e) {
      fromError(e, 'Could not create schedule');
    }
  }
  return (
    <div className="space-y-4">
      <Field label="Title">{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Weekly SOC metrics" />}</Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Type" hint="Incident reports cover one case and can't be scheduled.">{(p) => <Select {...p} value={type} onChange={(e) => setType(e.target.value as 'soc_metrics' | 'executive')}><option value="soc_metrics">SOC metrics</option><option value="executive">Executive</option></Select>}</Field>
        <Field label="Frequency">{(p) => <Select {...p} value={frequency} onChange={(e) => setFrequency(e.target.value as ScheduleFrequency)}><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></Select>}</Field>
        <Field label="Window">{(p) => <Select {...p} value={window} onChange={(e) => setWindow(e.target.value as ScheduleWindow)}><option value="24h">Last 24h</option><option value="7d">Last 7d</option><option value="30d">Last 30d</option></Select>}</Field>
        <Field label="Timezone">{(p) => <Select {...p} value={tz} onChange={(e) => setTz(e.target.value)}>{timezones().map((z) => <option key={z} value={z}>{z}</option>)}</Select>}</Field>
      </div>
      <Field label="Recipients" hint="Comma-separated emails. Stored for future delivery integrations." error={badEmail ? `${badEmail} is not an email address.` : null}>{(p) => <Input {...p} value={recipients} onChange={(e) => setRecipients(e.target.value)} placeholder="soc@acme.test" />}</Field>
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onDone}>Cancel</Button>
        <Button variant="primary" onClick={() => void save()} loading={m.createSchedule.isPending} disabled={!title.trim() || !!badEmail}>Create schedule</Button>
      </div>
    </div>
  );
}

export function ScheduleCard({ sc, manage }: { sc: ReportSchedule; manage: boolean }) {
  const m = useReportMutations();
  const { toast, fromError } = useToast();
  const runKey = useIntentKey();
  async function toggle() {
    try {
      await m.setEnabled.mutateAsync({ id: sc.id, enabled: !sc.enabled });
    } catch (e) {
      fromError(e, 'Could not update schedule');
    }
  }
  async function runNow() {
    try {
      const s = await m.runNow.mutateAsync({ id: sc.id, key: runKey.key });
      runKey.reset();
      toast({ tone: 'success', title: 'Report started', description: s.last_report_id ? `Report ${s.last_report_id} is generating.` : 'A new report is generating.' });
    } catch (e) {
      fromError(e, 'Run now failed');
    }
  }
  return (
    <li className={cn('glass p-4', !sc.enabled && 'opacity-80')}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-medium">{sc.title}</p>
          <p className="mt-0.5 text-xs text-subtle">{reportTypeLabel[sc.type]} · {sc.frequency} · window {sc.window} · <span className="font-mono">{sc.timezone}</span></p>
        </div>
        <Pill tone={sc.enabled ? 'ok' : 'neutral'} icon={sc.enabled ? CheckCircle2 : Power}>{sc.enabled ? 'Enabled' : 'Disabled'}</Pill>
      </div>
      <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-3">
        <div><dt className="label-caps">Next run</dt><dd className="mt-0.5">{sc.enabled ? <Time iso={sc.next_run_at} /> : <span className="text-subtle">paused</span>}</dd></div>
        <div><dt className="label-caps">Last run</dt><dd className="mt-0.5">{sc.last_run_at ? <><Time iso={sc.last_run_at} />{sc.last_report_id && <> · <Link to="/reports/$reportId" params={{ reportId: sc.last_report_id }} className="text-cyan-text hover:underline">view report</Link></>}</> : <span className="text-subtle">never</span>}</dd></div>
        <div><dt className="label-caps">Recipients</dt><dd className="mt-0.5 truncate font-mono" title={sc.recipients.join(', ')}>{sc.recipients.join(', ') || '—'}</dd></div>
      </dl>
      {manage && (
        <div className="mt-3 flex flex-wrap gap-2 border-t border-line/15 pt-3">
          <Button size="xs" onClick={() => void toggle()} loading={m.setEnabled.isPending}><Power className="h-3 w-3" aria-hidden /> {sc.enabled ? 'Disable' : 'Enable'}</Button>
          <Button size="xs" variant="primary" onClick={() => void runNow()} loading={m.runNow.isPending}><Play className="h-3 w-3" aria-hidden /> Run now</Button>
        </div>
      )}
    </li>
  );
}

function SchedulesTab() {
  const s = useSession();
  const access = scheduleAccess(s.permissions);
  const q = useSchedules(s.can('viewSchedules'));
  const [adding, setAdding] = useState(false);
  return (
    <div className="space-y-4">
      <p role="note" className="glass flex items-start gap-2 p-3 text-sm">
        <BellRing className="mt-0.5 h-4 w-4 shrink-0 text-cyan-text" aria-hidden />
        <span>Scheduled reports are generated on time and appear in Reports. <strong className="font-medium">Delivery isn’t sent in Phase 1:</strong> recipients are stored for future email or chat integrations.</span>
      </p>
      {!access.manage && <p role="note" className="text-sm text-muted">{access.reason} You can see existing schedules here.</p>}
      {access.manage && !adding && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden /> New schedule</Button>}
      {access.manage && adding && <Panel title="New schedule" icon={CalendarClock}><ScheduleForm onDone={() => setAdding(false)} /></Panel>}
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : !q.data?.length ? (
        <div className="glass"><EmptyState icon={CalendarClock} title="No schedules">{access.manage ? 'Create one to generate SOC metrics or executive reports on a cadence.' : 'A SOC manager or admin can create one.'}</EmptyState></div>
      ) : (
        <ul className="grid gap-3 lg:grid-cols-2">{q.data.map((sc) => <ScheduleCard key={sc.id} sc={sc} manage={access.manage} />)}</ul>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ page */
export function ReportsPage() {
  const search = useSearch({ strict: false }) as ReportsSearch;
  const navigate = useNavigate();
  const s = useSession();
  const [gen, setGen] = useState(false);
  const showSchedules = s.can('viewSchedules') || !s.me; // report-schedules is internal operations: customer_viewer gets 403, so the tab is not offered
  const tab = search.tab === 'schedules' && !showSchedules ? 'dashboard' : (search.tab ?? 'dashboard');
  return (
    <>
      <PageHeader
        eyebrow="Reports"
        title="SOC reporting"
        subtitle="Live SOC metrics, generated reports with verified AI summaries, and scheduled exports. Reports only ever contain this tenant’s data."
        actions={
          <Tooltip content={s.can('generateReport') ? 'Generate a SOC metrics, incident or executive report' : denyReason.generateReport}>
            <span><Button variant="primary" onClick={() => setGen(true)} disabled={!s.can('generateReport')}><Plus className="h-4 w-4" aria-hidden /> Generate report</Button></span>
          </Tooltip>
        }
      />
      <Tabs value={tab} onValueChange={(v) => void navigate({ to: '/reports', search: { tab: v as ReportsTab }, replace: true } as never)}>
        <TabsList aria-label="Report views">
          <TabsTrigger value="dashboard"><Gauge className="h-4 w-4" aria-hidden /> SOC metrics</TabsTrigger>
          <TabsTrigger value="reports"><FileBarChart className="h-4 w-4" aria-hidden /> Reports</TabsTrigger>
          {showSchedules && <TabsTrigger value="schedules"><CalendarClock className="h-4 w-4" aria-hidden /> Schedules</TabsTrigger>}
        </TabsList>
        <TabsContent value="dashboard" className="pt-5 outline-none"><MetricsDashboard /></TabsContent>
        <TabsContent value="reports" className="pt-5 outline-none"><ReportsList /></TabsContent>
        {showSchedules && <TabsContent value="schedules" className="pt-5 outline-none"><SchedulesTab /></TabsContent>}
      </Tabs>
      {gen && <GenerateDialog open={gen} onOpenChange={setGen} />}
    </>
  );
}
