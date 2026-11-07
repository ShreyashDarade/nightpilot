/**
 * Phase 2 mocks (docs/contracts/api.md "Phase 2"): threat hunting, intelligence, reports.
 * Data comes from the backend's canonical fixtures (Backend/schemas/fixtures, exported from the real
 * API), served for tnt_acme; other tenants get empty collections. Timestamps are shifted so the
 * fixture "now" is the current time. Behaviour (validation, role gates, versions, polling) mirrors the
 * live API as probed on 2026-10-28.
 */
import { http, HttpResponse } from 'msw';
import alertDetailChainFx from '@fixtures/alert_detail.attack_chain.json';
import alertDetailInjectionFx from '@fixtures/alert_detail.prompt_injection.json';
import alertDetailRansomFx from '@fixtures/alert_detail.ransomware.json';
import alertsFx from '@fixtures/alerts.acme.json';
import assetDetailFx from '@fixtures/asset.detail.acme_dc_01.json';
import assetsFx from '@fixtures/assets.acme.json';
import eventsChainFx from '@fixtures/events.attack_chain.json';
import hfReplayFx from '@fixtures/hf_replay.normalized.json';
import huntDetailFx from '@fixtures/hunt.detail.json';
import huntExecSavedFx from '@fixtures/hunt_execution.saved.json';
import huntExecutionsFx from '@fixtures/hunt_executions.list.json';
import huntResultFx from '@fixtures/hunt_result.adhoc.json';
import suggestionsFx from '@fixtures/hunt_suggestions.json';
import huntsFx from '@fixtures/hunts.acme.json';
import indexFx from '@fixtures/index.json';
import iocsFx from '@fixtures/intel_iocs.acme.json';
import lookupMaliciousFx from '@fixtures/intel_lookup.known_malicious.json';
import techniqueFx from '@fixtures/intel_technique.T1059_001.json';
import techniquesFx from '@fixtures/intel_techniques.acme.json';
import runChainFx from '@fixtures/investigation_run.attack_chain.json';
import runInjectionFx from '@fixtures/investigation_run.prompt_injection.json';
import reportExecutiveFx from '@fixtures/report.executive.json';
import reportIncidentFx from '@fixtures/report.incident.json';
import reportSocFx from '@fixtures/report.soc_metrics.json';
import incidentCsv from '@fixtures/report_export.incident.csv?raw';
import incidentHtml from '@fixtures/report_export.incident.html?raw';
import schedulesFx from '@fixtures/report_schedules.list.json';
import reportsFx from '@fixtures/reports.list.json';
import socMetricsFx from '@fixtures/soc_metrics.acme.json';
import vulnsFx from '@fixtures/vulnerabilities.acme.json';
import type {
  AlertSummary,
  AssetDetail,
  AssetRecord,
  HuntExecution,
  HuntGroup,
  HuntQuery,
  HuntResult,
  HuntSuggestion,
  HuntVersion,
  IntelLookup,
  NormalizedEvent,
  Report,
  ReportSchedule,
  ReportSummary,
  ReportType,
  SavedHunt,
  SavedHuntCreate,
  SavedHuntDetail,
  SocMetrics,
  TechniqueDetail,
  TechniqueStat,
  VulnerabilityRecord,
} from '@/api/types';
import { citedKeys, resolveMetric } from '@/lib/domain/citations';
import { detectIocType } from '@/lib/domain/ioc';
import { audit, body, fail, guarded, invalid, notFound, ok } from './core';
import { resolvePurpose } from './ai-models-state';
import { fakeSha256 } from './seed-data';

/* ------------------------------------------------------------------ fixture loading */
const data = <T,>(fx: unknown): T => (fx as { data: T }).data;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const SHIFT_MS = Date.now() - Date.parse((indexFx as { generated_at: string }).generated_at);
/** Deep clone that moves every ISO timestamp by SHIFT_MS, so fixture data always looks current. */
function fresh<T>(v: T): T {
  if (typeof v === 'string') return (ISO.test(v) ? new Date(Date.parse(v) + SHIFT_MS).toISOString() : v) as T;
  if (Array.isArray(v)) return v.map(fresh) as T;
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fresh(x)])) as T;
  return v;
}
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** Every NormalizedEvent in the fixtures. The synthetic sandbox-escape replay (tnt_replay) joins acme's pool. */
function collectEvents(): NormalizedEvent[] {
  const out = new Map<string, NormalizedEvent>();
  const walk = (o: unknown) => {
    if (Array.isArray(o)) o.forEach(walk);
    else if (o && typeof o === 'object') {
      const r = o as Record<string, unknown>;
      if (typeof r.raw_event_id === 'string' && typeof r.event_type === 'string' && Array.isArray(r.entities)) {
        out.set(r.id as string, { ...(r as unknown as NormalizedEvent), tenant_id: 'tnt_acme' });
      }
      Object.values(r).forEach(walk);
    }
  };
  [huntResultFx, huntExecSavedFx, eventsChainFx, alertDetailChainFx, alertDetailInjectionFx, alertDetailRansomFx, runChainFx, runInjectionFx, hfReplayFx].forEach(walk);
  return fresh([...out.values()]).sort((a, b) => +new Date(b.event_time) - +new Date(a.event_time));
}

interface HuntStore { versions: SavedHunt[]; history: HuntVersion[] }
interface P2DB {
  hunts: Map<string, HuntStore>;
  executions: HuntResult[];
  events: NormalizedEvent[];
  alerts: AlertSummary[];
  reports: Map<string, { report: Report; readyAt: number }>;
  schedules: ReportSchedule[];
}
const stores: Record<string, P2DB> = {};
let seq = 0;
const ulid = (p: string) => `${p}_${fakeSha256(p + Date.now() + seq++).slice(0, 20).toUpperCase()}`;

function build(tid: string): P2DB {
  const db: P2DB = { hunts: new Map(), executions: [], events: [], alerts: [], reports: new Map(), schedules: [] };
  if (tid !== 'tnt_acme') return db; // fixtures cover tnt_acme only; other tenants see empty collections (FR-020)
  db.events = collectEvents();
  db.alerts = fresh(data<AlertSummary[]>(alertsFx));
  const detail = fresh(data<SavedHuntDetail>(huntDetailFx));
  fresh(data<SavedHunt[]>(huntsFx)).forEach((h) => {
    const history = h.id === detail.id ? detail.versions : [{ version: h.version, updated_at: h.updated_at, updated_by: h.created_by }];
    db.hunts.set(h.id, { versions: [h], history });
  });
  const stored = fresh(data<HuntExecution[]>(huntExecutionsFx));
  db.executions = stored.map((x) => ({ ...x, events: db.events.filter((e) => x.event_ids.includes(e.id)) }));
  const templates: Record<string, Report> = {};
  [reportSocFx, reportExecutiveFx, reportIncidentFx].forEach((fx) => {
    const r = withFacts(fresh(data<Report>(fx)));
    templates[r.id] = r;
  });
  fresh(data<ReportSummary[]>(reportsFx)).forEach((s) => {
    const full = templates[s.id] ?? Object.values(templates).find((t) => t.type === s.type)!;
    db.reports.set(s.id, { report: { ...clone(full), ...s }, readyAt: 0 });
  });
  db.schedules = fresh(data<ReportSchedule[]>(schedulesFx));
  return db;
}
const P = (tid: string) => (stores[tid] ??= build(tid));

/* ------------------------------------------------------------------ hunting */
const DAY = 86_400_000;
const rel = (s: string | null | undefined) => {
  const m = /^(\d+)([hd])$/.exec(s ?? '');
  return m ? Number(m[1]) * (m[2] === 'h' ? 3_600_000 : DAY) : null;
};

function validateQuery(q: Partial<HuntQuery>): Response | null {
  if (!q.window_from || !q.window_to || Number.isNaN(Date.parse(q.window_from)) || Number.isNaN(Date.parse(q.window_to))) {
    return fail('VALIDATION_ERROR', 'Request validation failed', 422, [{ loc: ['body', 'window_from'], msg: 'Field required' }]);
  }
  if (q.limit !== undefined && (q.limit < 1 || q.limit > 500)) return fail('VALIDATION_ERROR', 'Request validation failed', 422, [{ loc: ['body', 'limit'], msg: 'Input should be less than or equal to 500' }]);
  const span = Date.parse(q.window_to) - Date.parse(q.window_from);
  if (span <= 0) return invalid('window_to must be after window_from', 'window_to');
  if (span > 30 * DAY) return fail('VALIDATION_ERROR', 'hunt window must not exceed 30 days', 422); // errors.hunt_window_too_long.json
  return null;
}

const normalize = (q: Partial<HuntQuery>): HuntQuery => ({
  filters: { event_type: null, source: null, technique: null, host: null, user: null, ip: null, entity: null, ...(q.filters ?? {}) },
  text: q.text ?? null,
  window_from: q.window_from!,
  window_to: q.window_to!,
  group_by: q.group_by ?? 'none',
  limit: q.limit ?? 200,
});

const lc = (s: string) => s.toLowerCase();
function matches(e: NormalizedEvent, q: HuntQuery): boolean {
  const f = q.filters;
  const t = +new Date(e.event_time);
  if (t < +new Date(q.window_from) || t > +new Date(q.window_to)) return false;
  if (f.event_type && e.event_type !== f.event_type) return false;
  if (f.source && lc(e.source) !== lc(f.source)) return false;
  if (f.technique && !e.attack_techniques.some((x) => lc(x).startsWith(lc(f.technique!)))) return false;
  const ent = (kind: string, v: string) => e.entities.some((x) => x.kind === kind && lc(x.value) === lc(v));
  if (f.host && !ent('host', f.host)) return false;
  if (f.user && !ent('user', f.user)) return false;
  if (f.ip && !ent('ip', f.ip)) return false;
  if (f.entity && !e.entities.some((x) => x.value === f.entity)) return false;
  if (q.text) {
    const hay = lc(`${e.title} ${JSON.stringify(e.fields)} ${e.entities.map((x) => x.value).join(' ')}`);
    if (!hay.includes(lc(q.text))) return false;
  }
  return true;
}

function groupKeys(e: NormalizedEvent, by: HuntQuery['group_by']): string[] {
  if (by === 'none') return [];
  if (by === 'event_type') return [e.event_type];
  if (by === 'technique') return e.attack_techniques.length ? e.attack_techniques : ['(none)'];
  const vals = e.entities.filter((x) => x.kind === by).map((x) => x.value);
  return vals.length ? vals : ['(none)'];
}

function execute(tid: string, sub: string, q: HuntQuery, hunt?: { id: string; version: number }): HuntResult {
  const d = P(tid);
  const t0 = performance.now();
  const hit = d.events.filter((e) => matches(e, q));
  const page = hit.slice(0, q.limit);
  const groups = new Map<string, HuntGroup>();
  hit.forEach((e) =>
    groupKeys(e, q.group_by).forEach((k) => {
      const g = groups.get(k);
      if (!g) groups.set(k, { key: k, count: 1, first_seen: e.event_time, last_seen: e.event_time });
      else {
        g.count += 1;
        if (e.event_time < g.first_seen) g.first_seen = e.event_time;
        if (e.event_time > g.last_seen) g.last_seen = e.event_time;
      }
    }),
  );
  // Per-row links (event_alert_ids): an event belongs to the alerts whose primary entity it involves.
  const alertsFor = (e: NormalizedEvent) => {
    const vals = new Set(e.entities.map((x) => lc(x.value)));
    return d.alerts.filter((a) => a.primary_entity && vals.has(lc(a.primary_entity.value))).map((a) => a.id).slice(0, 5);
  };
  const event_alert_ids = Object.fromEntries(page.map((e) => [e.id, alertsFor(e)]));
  const related = Object.values(event_alert_ids).flat();
  const r: HuntResult = {
    id: ulid('hex'),
    tenant_id: tid,
    hunt_id: hunt?.id ?? null,
    hunt_version: hunt?.version ?? null,
    query: q,
    query_fingerprint: fakeSha256(JSON.stringify(q)),
    executed_by: sub,
    executed_at: new Date().toISOString(),
    total: hit.length,
    truncated: hit.length > q.limit,
    duration_ms: Math.max(1, Math.round(performance.now() - t0)),
    rows_scanned: d.events.length,
    groups: [...groups.values()].sort((a, b) => b.count - a.count),
    event_ids: page.map((e) => e.id),
    related_alert_ids: [...new Set(related)].sort(),
    event_alert_ids,
    events: page,
  };
  d.executions.unshift(r);
  return r;
}

const PARAM_RE = /\{\{\s*([a-zA-Z_][\w-]*)\s*\}\}/g;
function resolveParams(h: SavedHunt, given: Record<string, string>): HuntQuery | Response {
  const values: Record<string, string> = {};
  const missing: string[] = [];
  for (const p of h.params) {
    const v = given[p.name]?.trim() || p.default || '';
    if (!v) missing.push(p.name);
    values[p.name] = v;
  }
  // errors.hunt_param_missing.json
  if (missing.length) return fail('VALIDATION_ERROR', `missing value for parameter(s): ${missing.join(', ')}`, 422, missing.map((param) => ({ param, problem: 'no default and no value supplied' })));
  const sub = (s: string | null | undefined) => (s ? s.replace(PARAM_RE, (_m, n: string) => values[n] ?? '') || null : (s ?? null));
  const q = clone(h.query);
  (Object.keys(q.filters) as (keyof HuntQuery['filters'])[]).forEach((k) => (q.filters[k] = sub(q.filters[k])));
  q.text = sub(q.text);
  const span = rel(h.window_relative);
  if (span) {
    q.window_to = new Date().toISOString();
    q.window_from = new Date(Date.now() - span).toISOString();
  }
  return q;
}

const summaryOf = (r: HuntResult): HuntExecution => {
  const { events: _e, ...x } = r;
  void _e;
  return x;
};

/* ------------------------------------------------------------------ reports */
/**
 * Report.narrator_facts: the flattened facts behind the AI summary. Served from the fixture when it has them;
 * older fixtures lack the field, so it is derived from the summary's [metrics.*] citations.
 */
function withFacts(r: Report): Report {
  if (r.narrator_facts && Object.keys(r.narrator_facts).length) return r;
  const facts: Record<string, unknown> = {};
  citedKeys(r.ai_summary ?? '').forEach((k) => {
    if (!k.startsWith('metrics.')) return;
    const v = resolveMetric(r.metrics, k);
    if (v !== undefined) facts[k] = v;
  });
  return { ...r, narrator_facts: facts };
}
const templateFor = (type: ReportType): Report => withFacts(fresh(data<Report>(type === 'incident' ? reportIncidentFx : type === 'executive' ? reportExecutiveFx : reportSocFx)));
const typeTitle: Record<ReportType, string> = { soc_metrics: 'SOC metrics', incident: 'Incident report', executive: 'Executive summary' };
const day = (iso: string) => iso.slice(0, 10);

function createReport(tid: string, sub: string, type: ReportType, params: Report['params'], title?: string, scheduleId: string | null = null): Report {
  const t = templateFor(type);
  const id = ulid('rpt');
  const r: Report = {
    ...t,
    id,
    tenant_id: tid,
    title: title?.trim() || `${typeTitle[type]}: ${day(params.window_from)} to ${day(params.window_to)} (${params.timezone})`,
    params,
    status: 'generating',
    created_by: sub,
    created_at: new Date().toISOString(),
    schedule_id: scheduleId,
    content_hash: null,
    metrics: t.metrics ? { ...t.metrics, window_from: params.window_from, window_to: params.window_to, timezone: params.timezone } : t.metrics,
  };
  const ai = resolvePurpose(tid, 'report_narration');
  r.ai_selection = params.include_ai_summary
    ? { provider: ai.provider, model: ai.model, hosted: ai.provider !== 'deterministic' && ai.provider !== 'ollama', requested_provider: ai.requested, reason: ai.reason, settings_version: ai.version, cost_complete: true }
    : null;
  if (!params.include_ai_summary) {
    r.ai_summary = null;
    r.ai_summary_verifier = null;
    r.narrator_facts = {};
    r.sections = r.sections.filter((s) => !(s.kind === 'narrative' && s.provenance === 'generated'));
  }
  const ready = { ...r, status: 'ready' as const, content_hash: fakeSha256(JSON.stringify({ ...r, status: 'ready' })) };
  P(tid).reports.set(id, { report: ready, readyAt: Date.now() + (import.meta.env.MODE === 'test' ? 0 : 1800) });
  return r;
}

const view = (x: { report: Report; readyAt: number }): Report => (Date.now() >= x.readyAt ? x.report : { ...x.report, status: 'generating', content_hash: null });
const reportSummary = (r: Report): ReportSummary => ({ id: r.id, tenant_id: r.tenant_id, type: r.type, title: r.title, params: r.params, status: r.status, created_by: r.created_by, created_at: r.created_at, schedule_id: r.schedule_id, content_hash: r.content_hash });

const validTz = (tz: string) => {
  try {
    new Intl.DateTimeFormat('en', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
};
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function nextRun(freq: ReportSchedule['frequency']) {
  const d = new Date();
  d.setUTCHours(6, 0, 0, 0);
  d.setUTCDate(d.getUTCDate() + (freq === 'daily' ? 1 : freq === 'weekly' ? 7 - ((d.getUTCDay() + 6) % 7) : 0));
  if (freq === 'monthly') d.setUTCMonth(d.getUTCMonth() + 1, 1);
  return d.toISOString();
}

function csvOf(r: Report): string {
  const rows: string[] = [`report,${r.title}`, `type,${r.type}`, `content_sha256,${r.content_hash ?? ''}`, `window,${r.params.window_from} .. ${r.params.window_to},${r.params.timezone}`];
  r.sections.forEach((s) => {
    rows.push('', `# ${s.title}`);
    const d = s.data as { columns?: string[]; rows?: unknown[][] };
    if (d.columns && d.rows) {
      rows.push(d.columns.join(','));
      d.rows.forEach((row) => rows.push(row.map((c) => JSON.stringify(c ?? '')).join(',')));
    } else Object.entries(s.data).forEach(([k, v]) => rows.push(`${k},${typeof v === 'object' ? JSON.stringify(v).replace(/,/g, ';') : String(v)}`));
  });
  return rows.join('\n');
}
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const htmlOf = (r: Report) =>
  `<!doctype html><html lang='en'><head><meta charset='utf-8'><title>${esc(r.title)}</title><style>body{font:14px/1.5 system-ui,sans-serif;color:#111;max-width:820px;margin:2rem auto}pre{white-space:pre-wrap}</style></head><body><h1>${esc(r.title)}</h1><p>content_sha256 ${esc(r.content_hash ?? '')}</p>${r.sections.map((s) => `<h2>${esc(s.title)}</h2>${s.body ? `<pre>${esc(s.body)}</pre>` : `<pre>${esc(JSON.stringify(s.data, null, 2))}</pre>`}`).join('')}</body></html>`;

/** Minimal valid one-page PDF (the real API renders the print HTML with headless Chromium). */
function pdfOf(r: Report) {
  const text = `${r.title} - content sha256 ${r.content_hash ?? ''}`.replace(/[()\\]/g, '');
  const objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>', '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>', '', '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
  const stream = `BT /F1 12 Tf 50 790 Td (${text.slice(0, 90)}) Tj ET`;
  objs[3] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  let out = '%PDF-1.4\n';
  const offs: number[] = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offs.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('')}trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return new HttpResponse(out, { headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="${r.id}.pdf"` } });
}

const file = (text: string, type: string, name: string, inline = false) =>
  new HttpResponse(text, { headers: { 'Content-Type': `${type}; charset=utf-8`, 'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename="${name}"`, 'X-Request-ID': `req_${fakeSha256(name + Date.now()).slice(0, 18)}` } });

/* ------------------------------------------------------------------ handlers */
export const phase2Handlers = [
  /* hunting: run/execute/history analyst_l1+, create/version responder_l2+, auditor read-only */
  http.post('*/v1/hunts/run', guarded('runHunt', async ({ c, d }, req) => {
    const q = await body<Partial<HuntQuery>>(req);
    const bad = validateQuery(q);
    if (bad) return bad;
    const r = execute(c.tid, c.sub, normalize(q));
    audit(d, c.tid, c.sub, 'hunt.run', `hunt_execution:${r.id}`, 'success', { fingerprint: r.query_fingerprint, total: r.total });
    return ok(r);
  })),
  http.get('*/v1/hunts/suggestions', guarded(null, ({ c }) => ok(c.tid === 'tnt_acme' ? fresh(data<HuntSuggestion[]>(suggestionsFx)) : []))),
  http.get('*/v1/hunts/executions', guarded(null, ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    let list = P(c.tid).executions;
    if (q.get('hunt_id')) list = list.filter((x) => x.hunt_id === q.get('hunt_id'));
    return ok([...list].sort((a, b) => +new Date(b.executed_at) - +new Date(a.executed_at)).slice(0, Math.min(Number(q.get('limit') ?? 50) || 50, 200)).map(summaryOf));
  })),
  http.get('*/v1/hunts/executions/:id/export', guarded(null, ({ c, d }, _r, p) => {
    const x = P(c.tid).executions.find((e) => e.id === p.id);
    if (!x) return notFound('Hunt execution');
    audit(d, c.tid, c.sub, 'hunt.export', `hunt_execution:${x.id}`);
    return ok({
      bundle_version: '1.0', tenant_id: c.tid, exported_by: c.sub, exported_at: new Date().toISOString(), execution: summaryOf(x), resolved_query: x.query,
      window: { from: x.query.window_from, to: x.query.window_to }, query_fingerprint: x.query_fingerprint,
      events: x.events.map((e) => ({ event_id: e.id, event_time: e.event_time, event_type: e.event_type, source: e.source, title: e.title, content_sha256: fakeSha256(JSON.stringify(e)), raw_event_id: e.raw_event_id })),
    });
  })),
  // Stored result: re-reads the recorded event ids; never re-runs the query.
  http.get('*/v1/hunts/executions/:id', guarded(null, ({ c }, _r, p) => {
    const x = P(c.tid).executions.find((e) => e.id === p.id);
    return x ? ok({ ...x, events: P(c.tid).events.filter((e) => x.event_ids.includes(e.id)) }) : notFound('Hunt execution');
  })),
  http.get('*/v1/hunts', guarded(null, ({ c }) => ok([...P(c.tid).hunts.values()].map((h) => h.versions[h.versions.length - 1]!)))),
  http.post('*/v1/hunts', guarded('writeHunt', async ({ c, d }, req) => {
    const b = await body<SavedHuntCreate>(req);
    if (!b.name?.trim()) return invalid('name is required', 'name');
    const bad = validateQuery(b.query ?? {});
    if (bad) return bad;
    const now = new Date().toISOString();
    const h: SavedHunt = { id: ulid('hunt'), tenant_id: c.tid, name: b.name.trim(), description: b.description ?? '', query: normalize(b.query), window_relative: b.window_relative ?? null, params: b.params ?? [], techniques: b.techniques ?? [], version: 1, created_by: c.sub, updated_at: now, shared: b.shared ?? true };
    P(c.tid).hunts.set(h.id, { versions: [h], history: [{ version: 1, updated_at: now, updated_by: c.sub }] });
    audit(d, c.tid, c.sub, 'hunt.create', `hunt:${h.id}`);
    return ok(h, 201);
  })),
  http.get('*/v1/hunts/:id', guarded(null, ({ c }, _r, p) => {
    const s = P(c.tid).hunts.get(p.id!);
    if (!s) return notFound('Hunt');
    return ok({ ...s.versions[s.versions.length - 1]!, versions: [...s.history].sort((a, b) => b.version - a.version) } satisfies SavedHuntDetail);
  })),
  http.post('*/v1/hunts/:id/versions', guarded('writeHunt', async ({ c, d }, req, p) => {
    const s = P(c.tid).hunts.get(p.id!);
    if (!s) return notFound('Hunt');
    const b = await body<SavedHuntCreate>(req);
    if (!b.name?.trim()) return invalid('name is required', 'name');
    const bad = validateQuery(b.query ?? {});
    if (bad) return bad;
    const prev = s.versions[s.versions.length - 1]!;
    const now = new Date().toISOString();
    const h: SavedHunt = { ...prev, name: b.name.trim(), description: b.description ?? '', query: normalize(b.query), window_relative: b.window_relative ?? null, params: b.params ?? [], techniques: b.techniques ?? [], shared: b.shared ?? prev.shared, version: prev.version + 1, updated_at: now };
    s.versions.push(h);
    s.history.push({ version: h.version, updated_at: now, updated_by: c.sub });
    audit(d, c.tid, c.sub, 'hunt.version', `hunt:${h.id}`, 'success', { version: h.version });
    return ok(h, 201);
  })),
  http.post('*/v1/hunts/:id/execute', guarded('runHunt', async ({ c, d }, req, p) => {
    const s = P(c.tid).hunts.get(p.id!);
    if (!s) return notFound('Hunt');
    const b = await body<{ params?: Record<string, string>; version?: number }>(req);
    const h = b.version ? s.versions.find((v) => v.version === b.version) : s.versions[s.versions.length - 1];
    if (!h) return notFound('Hunt version');
    const q = resolveParams(h, b.params ?? {});
    if (q instanceof Response) return q;
    const bad = validateQuery(q);
    if (bad) return bad;
    const r = execute(c.tid, c.sub, q, { id: h.id, version: h.version });
    audit(d, c.tid, c.sub, 'hunt.execute', `hunt:${h.id}`, 'success', { version: h.version, execution_id: r.id });
    return ok(r);
  })),

  /* intelligence: offline/cached sources only; reads are not audited */
  http.get('*/v1/intel/lookup', guarded(null, ({ c }, req) => {
    const indicator = (new URL(req.url).searchParams.get('indicator') ?? '').trim();
    if (!indicator) return invalid('indicator is required', 'indicator');
    const known = c.tid === 'tnt_acme' ? [data<IntelLookup>(lookupMaliciousFx), ...data<IntelLookup[]>(iocsFx)].find((x) => x.indicator.toLowerCase() === indicator.toLowerCase()) : undefined;
    if (known) return ok({ ...fresh(known), cached: true });
    const type = detectIocType(indicator);
    const tech = type === 'technique' ? data<TechniqueStat[]>(techniquesFx).find((t) => t.technique.toLowerCase() === indicator.toLowerCase()) : undefined;
    const out: IntelLookup = {
      indicator, type, verdict: tech ? 'suspicious' : 'no_intel',
      observations: tech ? [{ indicator: tech.technique, type: 'technique', source: 'mitre-attack-bundled', confidence: 0.5, first_seen: null, last_seen: null, expiry: null, tlp: 'clear', summary: `${tech.name} (${tech.tactics.join(', ')}): ${tech.description}`, license_ref: 'MITRE ATT&CK terms of use (CC BY 4.0); subset snapshot' }] : [],
      sightings_alert_ids: [], sightings_event_count: 0, first_sighted: null, last_sighted: null, sources_checked: ['offline-intel-bundle', 'tenant-sightings'], cached: false,
    };
    return ok(out);
  })),
  http.get('*/v1/intel/iocs', guarded(null, ({ c }, req) => {
    if (c.tid !== 'tnt_acme') return ok([]);
    const q = new URL(req.url).searchParams;
    const type = q.get('type'), text = q.get('q')?.toLowerCase();
    return ok(fresh(data<IntelLookup[]>(iocsFx)).filter((x) => (!type || x.type === type) && (!text || x.indicator.toLowerCase().includes(text) || x.observations.some((o) => o.summary?.toLowerCase().includes(text)))));
  })),
  http.get('*/v1/intel/techniques/:technique', guarded(null, ({ c }, _r, p) => {
    const id = decodeURIComponent(p.technique!);
    const fx = data<TechniqueDetail>(techniqueFx);
    if (c.tid === 'tnt_acme' && fx.technique === id) return ok(fresh(fx));
    const t = data<TechniqueStat[]>(techniquesFx).find((x) => x.technique === id);
    if (!t) return notFound('Technique');
    const alerts = c.tid === 'tnt_acme' ? P(c.tid).alerts.filter((a) => a.attack_techniques.some((x) => x === id || x.startsWith(`${id}.`))) : [];
    return ok({ ...fresh(c.tid === 'tnt_acme' ? t : { ...t, alert_count: 0, open_alert_count: 0, last_seen: null }), alerts } satisfies TechniqueDetail);
  })),
  http.get('*/v1/intel/techniques', guarded(null, ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    const tactic = q.get('tactic'), text = q.get('q')?.toLowerCase();
    return ok(fresh(data<TechniqueStat[]>(techniquesFx))
      .map((t) => (c.tid === 'tnt_acme' ? t : { ...t, alert_count: 0, open_alert_count: 0, last_seen: null }))
      .filter((t) => (!tactic || t.tactics.includes(tactic)) && (!text || t.technique.toLowerCase().includes(text) || t.name.toLowerCase().includes(text))));
  })),
  http.get('*/v1/assets/:id', guarded(null, ({ c }, _r, p) => {
    if (c.tid !== 'tnt_acme') return notFound('Asset');
    const id = decodeURIComponent(p.id!);
    const fx = data<AssetDetail>(assetDetailFx);
    if (fx.id === id) return ok(fresh(fx));
    const a = data<AssetRecord[]>(assetsFx).find((x) => x.id === id);
    if (!a) return notFound('Asset');
    const alerts = P(c.tid).alerts.filter((x) => x.primary_entity?.value.toLowerCase() === a.value.toLowerCase());
    return ok({ ...fresh(a), alerts, vulnerabilities: fresh(data<VulnerabilityRecord[]>(vulnsFx)).filter((v) => v.asset_id === a.id) } satisfies AssetDetail);
  })),
  http.get('*/v1/assets', guarded(null, ({ c }, req) => {
    if (c.tid !== 'tnt_acme') return ok([]);
    const q = new URL(req.url).searchParams;
    const kind = q.get('kind'), text = q.get('q')?.toLowerCase(), min = Number(q.get('min_criticality') ?? '') || 0;
    return ok(fresh(data<AssetRecord[]>(assetsFx)).filter((a) => (!kind || a.kind === kind) && (!text || a.value.toLowerCase().includes(text) || a.labels.some((l) => l.includes(text)) || a.owner?.toLowerCase().includes(text)) && (!min || (a.criticality ?? -1) >= min)));
  })),
  http.get('*/v1/vulnerabilities', guarded(null, ({ c }, req) => {
    if (c.tid !== 'tnt_acme') return ok([]);
    const q = new URL(req.url).searchParams;
    const ex = q.get('exploited_status'), patch = q.get('patch_state'), asset = q.get('asset_id');
    return ok(fresh(data<VulnerabilityRecord[]>(vulnsFx)).filter((v) => (!ex || v.exploited_status === ex) && (!patch || v.patch_state === patch) && (!asset || v.asset_id === asset)));
  })),

  /* reports: view analyst_l1+ (auditor reads and exports), generate responder_l2+, schedules soc_manager/admin */
  http.get('*/v1/reports/soc-metrics', guarded(null, ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    const to = q.get('to') ?? new Date().toISOString();
    const from = q.get('from') ?? new Date(Date.now() - 7 * DAY).toISOString();
    const tz = q.get('tz') ?? 'UTC';
    if (!validTz(tz)) return invalid(`unknown timezone '${tz}' (use an IANA name such as 'Asia/Kolkata')`, 'tz');
    const m = fresh(data<SocMetrics>(socMetricsFx));
    if (c.tid !== 'tnt_acme') {
      const zero = <T extends object>(o: T) => Object.fromEntries(Object.keys(o).map((k) => [k, 0])) as T;
      return ok({ ...m, window_from: from, window_to: to, timezone: tz, alerts_ingested: 0, alerts_by_priority: zero(m.alerts_by_priority), alerts_by_status: zero(m.alerts_by_status), dispositions: {}, time_to_triage_p50_s: null, time_to_triage_p90_s: null, time_to_close_p50_s: null, investigations_total: 0, investigations_by_status: zero(m.investigations_by_status), citation_validity_avg: null, ai_cost_usd: 0, actions_by_status: zero(m.actions_by_status), cases_opened: 0, cases_closed: 0, sla_breaches: 0, pages_sent: 0, top_techniques: [], series: m.series.map((s) => ({ ...s, alerts: 0, closed: 0, investigations: 0 })) } satisfies SocMetrics);
    }
    return ok({ ...m, window_from: from, window_to: to, timezone: tz });
  })),
  http.get('*/v1/reports/:id/export', guarded('exportReport', ({ c, d }, req, p) => {
    const x = P(c.tid).reports.get(p.id!);
    if (!x) return notFound('Report');
    const r = view(x);
    if (r.status !== 'ready') return fail('CONFLICT', 'report is not ready yet', 409);
    const format = new URL(req.url).searchParams.get('format') ?? 'json';
    audit(d, c.tid, c.sub, 'report.export', `report:${r.id}`, 'success', { format });
    const fromFixture = r.type === 'incident' && r.id === data<Report>(reportIncidentFx).id;
    if (format === 'csv') return file(fromFixture ? incidentCsv : csvOf(r), 'text/csv', `${r.id}.csv`);
    if (format === 'html') return file(fromFixture ? incidentHtml : htmlOf(r), 'text/html', `${r.id}.html`, true);
    if (format === 'json') return file(JSON.stringify(r, null, 2), 'application/json', `${r.id}.json`);
    if (format === 'pdf') return pdfOf(r);
    return invalid("format must be one of 'json', 'csv', 'html', 'pdf'", 'format');
  })),
  http.get('*/v1/reports/:id', guarded(null, ({ c }, _r, p) => {
    const x = P(c.tid).reports.get(p.id!);
    return x ? ok(view(x)) : notFound('Report');
  })),
  http.get('*/v1/reports', guarded(null, ({ c }, req) => {
    const type = new URL(req.url).searchParams.get('type');
    return ok([...P(c.tid).reports.values()].map(view).filter((r) => !type || r.type === type).sort((a, b) => +new Date(b.created_at) - +new Date(a.created_at)).map(reportSummary));
  })),
  http.post('*/v1/reports', guarded('generateReport', async ({ c, d }, req) => {
    const b = await body<{ type: ReportType; title?: string; params?: Partial<Report['params']> }>(req);
    if (!['soc_metrics', 'incident', 'executive'].includes(b.type)) return fail('VALIDATION_ERROR', 'Request validation failed', 422, [{ loc: ['body', 'type'], msg: "Input should be 'soc_metrics', 'incident' or 'executive'" }]);
    const pr = b.params ?? {};
    if (!pr.window_from || !pr.window_to) return fail('VALIDATION_ERROR', 'Request validation failed', 422, [{ loc: ['body', 'params', 'window_from'], msg: 'Field required' }]);
    if (Date.parse(pr.window_to) <= Date.parse(pr.window_from)) return invalid('window_to must be after window_from', 'params.window_to');
    const tz = pr.timezone ?? 'UTC';
    if (!validTz(tz)) return invalid(`unknown timezone '${tz}' (use an IANA name such as 'Asia/Kolkata')`, 'params.timezone');
    if (b.type === 'incident' && !pr.case_id) return fail('VALIDATION_ERROR', 'params.case_id is required for incident reports', 422); // errors.report_incident_needs_case.json
    const r = createReport(c.tid, c.sub, b.type, { window_from: pr.window_from, window_to: pr.window_to, timezone: tz, case_id: pr.case_id ?? null, include_ai_summary: pr.include_ai_summary ?? true }, b.title);
    audit(d, c.tid, c.sub, 'report.generate', `report:${r.id}`, 'success', { type: b.type });
    return ok({ report_id: r.id, status_url: `/v1/reports/${r.id}`, status: 'generating' }, 202);
  })),
  http.get('*/v1/report-schedules', guarded(null, ({ c }) => ok(P(c.tid).schedules))),
  http.post('*/v1/report-schedules', guarded('manageSchedules', async ({ c, d }, req) => {
    const b = await body<Partial<ReportSchedule>>(req);
    if (b.type !== 'soc_metrics' && b.type !== 'executive') return fail('VALIDATION_ERROR', 'Request validation failed', 422, [{ loc: ['body', 'type'], msg: "Input should be 'soc_metrics' or 'executive'" }]);
    if (!b.title?.trim()) return invalid('title is required', 'title');
    if (!['daily', 'weekly', 'monthly'].includes(b.frequency ?? '')) return invalid("frequency must be 'daily', 'weekly' or 'monthly'", 'frequency');
    if (!['24h', '7d', '30d'].includes(b.window ?? '')) return invalid("window must be '24h', '7d' or '30d'", 'window');
    if (!validTz(b.timezone ?? 'UTC')) return invalid(`unknown timezone '${b.timezone}' (use an IANA name such as 'Asia/Kolkata')`, 'timezone');
    if ((b.recipients ?? []).some((r) => !EMAIL.test(r))) return invalid('recipients must be email addresses', 'recipients');
    const s: ReportSchedule = { id: ulid('sch'), tenant_id: c.tid, type: b.type, title: b.title.trim(), frequency: b.frequency!, window: b.window!, timezone: b.timezone ?? 'UTC', recipients: b.recipients ?? [], enabled: true, next_run_at: nextRun(b.frequency!), last_run_at: null, last_report_id: null, created_by: c.sub };
    P(c.tid).schedules.push(s);
    audit(d, c.tid, c.sub, 'report_schedule.create', `report_schedule:${s.id}`);
    return ok(s, 201);
  })),
  http.post('*/v1/report-schedules/:id/:op', guarded('manageSchedules', ({ c, d }, _r, p) => {
    const s = P(c.tid).schedules.find((x) => x.id === p.id);
    if (!s) return notFound('Report schedule');
    if (p.op === 'enable' || p.op === 'disable') s.enabled = p.op === 'enable';
    else if (p.op === 'run-now') {
      const span = rel(s.window)!;
      const r = createReport(c.tid, c.sub, s.type, { window_from: new Date(Date.now() - span).toISOString(), window_to: new Date().toISOString(), timezone: s.timezone, case_id: null, include_ai_summary: true }, undefined, s.id);
      s.last_run_at = new Date().toISOString();
      s.last_report_id = r.id;
    } else return notFound();
    audit(d, c.tid, c.sub, `report_schedule.${p.op.replace('-', '_')}`, `report_schedule:${s.id}`);
    return ok(s);
  })),
];
