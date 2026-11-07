/**
 * MSW handlers built strictly from docs/contracts/api.md: same paths, envelopes, error codes,
 * role rules and separation-of-duties behaviour. State is in-memory per page load.
 */
import { delay, http, HttpResponse } from 'msw';
import type {
  ActionRequest,
  AlertDetail,
  AlertSummary,
  AuditEvent,
  Case,
  CaseEvent,
  Connector,
  InvestigationRun,
  InvestigationRunSummary,
  Overview,
  Priority,
  Role,
  RunStatus,
} from '@/api/types';
import { can, type Capability } from '@/lib/auth/permissions';
import rolePermissions from '@/test/role-permissions.json';
import { buildScript, snapshotRun, speed, type RunBase, type RunMeta } from './investigation-engine';
import { getKillSwitch, killSwitchBlocks } from './kill-switch-state';
import { resolvePurpose } from './ai-models-state';
import { ago, buildTenant, fakeSha256, fromNow, liveAlertSpec, materialize, NOW, POLICY_VERSION, TENANTS, USERS, userName, type TenantDB } from './seed-data';

/* ------------------------------------------------------------------ state */
const dbs: Record<string, TenantDB> = {};
export const runs = new Map<string, { base: RunBase; meta: RunMeta }>();
let seeded = false;
let seq = 0;

export const db = (tid: string): TenantDB => {
  if (!dbs[tid]) {
    dbs[tid] = buildTenant(tid);
    if (tid === 'tnt_acme' || tid === 'tnt_globex') seedRuns(tid);
    hydrateRuns(tid);
  }
  return dbs[tid]!;
};

/* Runs started in this browser session survive reloads / HMR (scripts are rebuilt deterministically). */
const RUNS_KEY = 'tp_mock_runs';
interface StoredRun { base: RunBase; startedAt: number; degraded: boolean; cancelledAt?: number }
const readStored = (): Record<string, StoredRun> => {
  try {
    return JSON.parse(sessionStorage.getItem(RUNS_KEY) ?? '{}') as Record<string, StoredRun>;
  } catch {
    return {};
  }
};
const persistRun = (id: string, v: StoredRun) => {
  try {
    sessionStorage.setItem(RUNS_KEY, JSON.stringify({ ...readStored(), [id]: v }));
  } catch {
    /* storage unavailable: runs last until reload */
  }
};
function hydrateRuns(tid: string) {
  const d = dbs[tid]!;
  Object.entries(readStored()).forEach(([id, v]) => {
    if (v.base.tenant_id !== tid || runs.has(id)) return;
    const a = d.alerts.find((x) => x.id === v.base.alert_id);
    if (!a) return;
    const related = a.related_alert_ids.map((r) => d.alerts.find((x) => x.id === r)).filter((x): x is AlertDetail => !!x);
    const script = buildScript(a, id, v.degraded, tid, related, d.events[a.id] ?? []);
    script.evidence.forEach((e) => (d.evidence[e.evidence.id] = { ...e.evidence, run_id: id }));
    runs.set(id, { base: v.base, meta: { script, startedAt: v.startedAt, cancelledAt: v.cancelledAt } });
  });
}

function seedRuns(tid: string) {
  if (seeded && tid === 'tnt_acme') return;
  const d = dbs[tid]!;
  const targets = tid === 'tnt_acme' ? ['al_chain_1', 'al_chain_2'] : [d.alerts[3]?.id].filter(Boolean) as string[];
  targets.forEach((aid, i) => {
    const a = d.alerts.find((x) => x.id === aid);
    if (!a) return;
    const id = `run_seed_${tid.slice(4, 6)}${i + 1}`;
    const related = a.related_alert_ids.map((r) => d.alerts.find((x) => x.id === r)).filter((x): x is AlertDetail => !!x);
    const script = buildScript(a, id, false, tid, related, d.events[a.id] ?? []);
    script.evidence.forEach((e) => (d.evidence[e.evidence.id] = { ...e.evidence, run_id: id }));
    const startedAt = NOW - (90 - i * 30) * 60_000;
    runs.set(id, { base: { id, tenant_id: tid, alert_id: aid, template: 'default_triage', created_at: new Date(startedAt).toISOString(), requested_by: tid === 'tnt_acme' ? 'usr_l2' : 'usr_gx', model_policy: 'hosted_default' }, meta: { script, startedAt } });
  });
  if (tid === 'tnt_acme') seeded = true;
}

const proposerOf = (id: string) => {
  const u = USERS.find((x) => x.id === id);
  return u ? { proposed_by_name: u.display_name, proposed_by_role: u.role } : {};
};
const isDegraded = () => {
  try {
    return localStorage.getItem('tp_mock_degraded') === '1';
  } catch {
    return false;
  }
};

const rid = () => `req_${fakeSha256(String(Math.random()) + Date.now()).slice(0, 18).toUpperCase()}`;
const lat = () => (import.meta.env.MODE === 'test' ? 0 : 120 + Math.random() * 220);

/* ------------------------------------------------------------------ helpers */
interface Claims {
  sub: string;
  tid: string;
  role: Role;
}
export const mintToken = (c: Claims) => `mock.${btoa(JSON.stringify(c))}.sig`;
function claimsOf(req: Request): Claims | null {
  const h = req.headers.get('authorization');
  if (!h?.startsWith('Bearer ')) return null;
  // Test hook: `localStorage.tp_mock_expire_once = "1"` makes the next request look like an expired access token.
  try {
    if (localStorage.getItem('tp_mock_expire_once') === '1') {
      localStorage.removeItem('tp_mock_expire_once');
      return null;
    }
  } catch {
    /* storage unavailable */
  }
  try {
    return JSON.parse(atob(h.slice(7).split('.')[1] ?? '')) as Claims;
  } catch {
    return null;
  }
}

const meta = (request_id: string, next_cursor: string | null = null) => ({ request_id, next_cursor });
export const ok = <T,>(data: T, status = 200, nextCursor: string | null = null) => {
  const id = rid();
  return HttpResponse.json({ data, meta: meta(id, nextCursor) }, { status, headers: { 'X-Request-ID': id } });
};
export const fail = (code: string, message: string, status: number, details: unknown[] = []) => {
  const id = rid();
  return HttpResponse.json({ error: { code, message, details }, meta: { request_id: id } }, { status, headers: { 'X-Request-ID': id } });
};
export const notFound = (what = 'Resource') => fail('NOT_FOUND', `${what} not found.`, 404);

type Ctx = { c: Claims; d: TenantDB };
/** Wraps a handler with latency, auth and tenant scoping (tenant only ever comes from the token). */
/** Routes where the contract makes Idempotency-Key mandatory (incl. all Phase 1.5 POSTs). */
/** Phase 2 mocks also require it on every POST (hunts, reports, report-schedules), per the frontend brief. */
const IDEM_REQUIRED = /\/v1\/(ingest\/events|cases|cases\/[^/]+\/action-requests|action-requests\/[^/]+\/(approvals|execute)|incidents(\/.*)?|pages(\/.*)?|decoys(\/.*)?|agent-identities(\/.*)?|platform\/.*|hunts(\/.*)?|reports|report-schedules(\/.*)?)$/;
const reauthTokens = new Map<string, { sub: string; exp: number }>();
/** Issues a 5-minute reauth token (shared by password and OIDC reauth in the mocks). */
export function issueReauthToken(sub: string) {
  const token = `reauth_${fakeSha256(sub + Date.now() + Math.random()).slice(0, 20)}`;
  const exp = Date.now() + 5 * 60_000;
  reauthTokens.set(token, { sub, exp });
  return { reauth_token: token, expires_at: new Date(exp).toISOString() };
}
const loginFailures = new Map<string, number[]>();
/** Mock stand-in for the httpOnly refresh cookie (a real browser can't read it; the mock keeps it here). */
export const REFRESH_KEY = 'tp_mock_refresh';
export function setRefresh(c: { sub: string; tid: string; role: Role; oidc?: boolean } | null) {
  try {
    if (c) localStorage.setItem(REFRESH_KEY, JSON.stringify({ ...c, rot: fakeSha256(String(Math.random())).slice(0, 12) }));
    else localStorage.removeItem(REFRESH_KEY);
  } catch {
    /* ignore */
  }
}
export const hasReauth = (req: Request, sub: string) => {
  const t = reauthTokens.get(req.headers.get('x-reauth-token') ?? '');
  return !!t && t.sub === sub && t.exp > Date.now();
};
/** Contract: missing/expired re-auth is 403 REAUTH_REQUIRED (401 is a bad session only). */
export const reauthRequired = () => fail('REAUTH_REQUIRED', 'Re-authentication required: POST /v1/auth/reauth and send X-Reauth-Token.', 403, [{ rule: 'reauth_required' }]);

export function guarded(cap: Capability | null, fn: (ctx: Ctx, req: Request, params: Record<string, string>) => Response | Promise<Response>) {
  return async ({ request, params }: { request: Request; params: Record<string, unknown> }) => {
    await delay(lat());
    const c = claimsOf(request);
    if (!c) return fail('AUTHENTICATION_REQUIRED', 'Authentication required.', 401);
    if (request.method === 'POST' && IDEM_REQUIRED.test(new URL(request.url).pathname) && !request.headers.get('idempotency-key')) {
      return fail('VALIDATION_ERROR', 'Idempotency-Key header is required on this route.', 422, [{ loc: ['header', 'Idempotency-Key'], msg: 'field required' }]);
    }
    if (cap && !canRole(c.role, cap)) return fail('PERMISSION_DENIED', `Role ${c.role} is not permitted to perform this action.`, 403);
    // Idempotency: a repeated POST with the same key returns the stored 2xx response, marked Idempotent-Replay.
    const idem = request.method === 'POST' ? request.headers.get('idempotency-key') : null;
    const rk = idem ? `${c.sub}|${new URL(request.url).pathname}|${idem}` : '';
    const hit = idem ? replays.get(rk) : undefined;
    if (hit) return new HttpResponse(hit.body, { status: hit.status, headers: [...hit.headers, ['Idempotent-Replay', 'true']] });
    const res = await fn({ c, d: db(c.tid) }, request, params as Record<string, string>);
    if (idem && res.ok && !(res.headers.get('content-type') ?? '').includes('event-stream')) {
      replays.set(rk, { status: res.status, body: await res.clone().text(), headers: [...res.headers.entries()] });
    }
    return res;
  };
}
const replays = new Map<string, { status: number; body: string; headers: [string, string][] }>();

/** Events the mock chainer has not linked yet sit at the front of d.audit (newest first), like the API lists them. */
export const pendingCount = (d: TenantDB) => d.audit.filter((e) => e.chain_status === 'pending').length;

export function audit(d: TenantDB, tid: string, actor: string, action: string, resource: string, result: AuditEvent['result'] = 'success', details: Record<string, unknown> = {}) {
  // New mock events are chained at once (the real chainer takes 1-2 s); they go after any pending ones so chain order holds.
  const at = pendingCount(d);
  const prev = d.audit[at]?.hash ?? null;
  const id = `aud_${tid.slice(4, 6)}${Date.now().toString(36)}${(seq++).toString(36)}`;
  d.audit.splice(at, 0, { id, tenant_id: tid, actor, action, resource, result, timestamp: new Date().toISOString(), correlation_id: `corr_${fakeSha256(id).slice(0, 12)}`, source_ip: '10.20.4.77', details, chain_status: 'chained', prev_hash: prev, hash: fakeSha256(id + action + (prev ?? '')) });
}

const latestRun = (tid: string, alertId: string) =>
  [...runs.values()].filter((r) => r.base.tenant_id === tid && r.base.alert_id === alertId).sort((a, b) => b.meta.startedAt - a.meta.startedAt)[0];

export function toSummary(a: AlertDetail): AlertSummary {
  const lr = latestRun(a.tenant_id, a.id);
  return {
    id: a.id, tenant_id: a.tenant_id, title: a.title, priority: a.priority, risk_score: a.risk_score, status: a.status, source: a.source, primary_entity: a.primary_entity,
    first_seen: a.first_seen, last_seen: a.last_seen, occurrence_count: a.occurrence_count, owner_id: a.owner_id, case_id: a.case_id, attack_techniques: a.attack_techniques,
    latest_run_status: lr ? snapshotRun(lr.base, lr.meta, Date.now()).status : null,
  };
}
const detail = (a: AlertDetail): AlertDetail => ({ ...a, latest_run_status: toSummary(a).latest_run_status });

const runSummary = (r: InvestigationRun): InvestigationRunSummary => ({
  id: r.id, tenant_id: r.tenant_id, alert_id: r.alert_id, status: r.status, template: r.template, created_at: r.created_at, finished_at: r.finished_at, verdict: r.verdict, confidence: r.confidence,
});
const runsFor = (tid: string) => [...runs.values()].filter((r) => r.base.tenant_id === tid);

const caseSummary = (c: Case) => {
  const { timeline: _t, evidence_ids: _e, action_request_ids: _a, closure_reason: _c, ...rest } = c;
  void _t; void _e; void _a; void _c;
  return rest;
};

export const body = async <T,>(req: Request) => (await req.json().catch(() => ({}))) as T;
export const invalid = (msg: string, field?: string) => fail('VALIDATION_ERROR', msg, 422, field ? [{ loc: ['body', field], msg }] : []);

/** Acme lets its customer stakeholders comment on cases in the portal (contract: "comments allowed if the tenant enables it"). */
export const PORTAL_COMMENTS: Record<string, boolean> = { tnt_acme: true };
/** Mock mode answers like the API: a role's effective permission list (a snapshot of the backend's rbac.py; the console's can() reads only this). */
const permissionList = (role: Role): string[] => [...((rolePermissions as unknown as Record<string, string[]>)[role] ?? [])];
const canRole = (role: Role, cap: Capability) => can(permissionList(role), cap);

const hourly = (d: TenantDB) => {
  const buckets = Array.from({ length: 24 }, () => 0);
  d.alerts.forEach((a) => {
    const h = Math.floor((NOW - +new Date(a.last_seen)) / 3_600_000);
    if (h >= 0 && h < 24) buckets[23 - h] = (buckets[23 - h] ?? 0) + 1;
  });
  return buckets.map((v, i) => ({ t: new Date(NOW - (23 - i) * 3_600_000).toISOString(), value: v + 2 + Math.round(3 + 2.5 * Math.sin(i / 2.3) + (i % 5 === 0 ? 3 : 0)) }));
};

/* ------------------------------------------------------------------ handlers */
export const handlers = [
  http.post('*/v1/auth/login', async ({ request }) => {
    await delay(lat());
    const { email, password } = await body<{ email: string; password: string }>(request);
    if (localStorage.getItem('tp_mock_local_login') === '0') return fail('LOCAL_LOGIN_DISABLED', 'Password login is disabled; sign in through your identity provider', 403);
    // Like the API: repeated failures for one email are rate limited (429 + Retry-After).
    const key = String(email ?? '').trim().toLowerCase();
    const recent = (loginFailures.get(key) ?? []).filter((t) => Date.now() - t < 60_000);
    if (recent.length >= 5) {
      const retry = Math.max(1, Math.ceil((60_000 - (Date.now() - recent[0]!)) / 1000));
      const r = fail('RATE_LIMITED', `Too many sign-in attempts; try again in ${retry} seconds`, 429);
      r.headers.set('Retry-After', String(retry));
      return r;
    }
    const u = USERS.find((x) => x.email === key && x.password === password);
    if (!u) {
      loginFailures.set(key, [...recent, Date.now()]);
      return fail('AUTHENTICATION_REQUIRED', 'Invalid email or password.', 401);
    }
    loginFailures.delete(key);
    const tenants = u.tenant_ids.map((t) => TENANTS[t]!);
    const { password: _p, tenant_ids: _t, ...user } = u;
    void _p; void _t;
    audit(db(u.tenant_ids[0]!), u.tenant_ids[0]!, u.id, 'auth.login', `user:${u.id}`);
    setRefresh({ sub: u.id, tid: u.tenant_ids[0]!, role: u.role });
    return ok({ token: mintToken({ sub: u.id, tid: u.tenant_ids[0]!, role: u.role }), user, tenants });
  }),

  http.post('*/v1/auth/reauth', async ({ request }) => {
    await delay(lat());
    const c = claimsOf(request);
    if (!c) return fail('AUTHENTICATION_REQUIRED', 'Authentication required.', 401);
    const { password } = await body<{ password: string }>(request);
    const u = USERS.find((x) => x.id === c.sub);
    if (!u || u.password !== password) return fail('PERMISSION_DENIED', 'Password incorrect. Re-authentication failed.', 403);
    const token = `reauth_${fakeSha256(c.sub + Date.now()).slice(0, 20)}`;
    const exp = Date.now() + 5 * 60_000;
    reauthTokens.set(token, { sub: c.sub, exp });
    return ok({ reauth_token: token, expires_at: new Date(exp).toISOString() });
  }),

  http.post('*/v1/auth/switch-tenant', async ({ request }) => {
    await delay(lat());
    const c = claimsOf(request);
    if (!c) return fail('AUTHENTICATION_REQUIRED', 'Authentication required.', 401);
    const { tenant_id } = await body<{ tenant_id: string }>(request);
    const u = USERS.find((x) => x.id === c.sub);
    if (!u || !u.tenant_ids.includes(tenant_id)) return fail('TENANT_SCOPE_INVALID', 'You do not have access to that tenant.', 403);
    audit(db(tenant_id), tenant_id, u.id, 'auth.switch_tenant', `tenant:${tenant_id}`);
    return ok({ token: mintToken({ sub: u.id, tid: tenant_id, role: u.role }), tenant: TENANTS[tenant_id]! });
  }),

  http.get('*/v1/me', guarded(null, ({ c }) => {
    const u = USERS.find((x) => x.id === c.sub)!;
    const { password: _p, tenant_ids: _t, ...user } = u;
    void _p; void _t;
    return ok({ user, tenant: TENANTS[c.tid]!, permissions: [...permissionList(c.role), ...(u.platform ? ['platform'] : [])] });
  })),

  http.get('*/v1/system/health', guarded(null, ({ c }) => {
    const deg = isDegraded();
    return ok({ api: 'ok', db: 'ok', queue: 'ok', search: 'ok', model_gateway: { status: deg ? 'degraded' : 'ok', provider: deg ? 'deterministic' : resolvePurpose(c.tid, 'investigation').provider, degraded: deg, purposes: Object.fromEntries((['investigation', 'report_narration', 'hunt_ranking'] as const).map((p) => { const r = resolvePurpose(c.tid, p, deg); return [p, { provider: r.provider, model: r.model, requested: r.requested, reason: r.reason }]; })) }, kill_switch: (() => { const k = getKillSwitch(); return k.engaged && (k.scope === 'all' || k.tenant_id === c.tid) ? k : { engaged: false }; })() });
  })),

  http.get('*/v1/overview', guarded(null, ({ d, c }, req) => {
    const open = d.alerts.filter((a) => a.status !== 'closed' && a.status !== 'suppressed');
    const by: Partial<Record<Priority, number>> = {};
    open.forEach((a) => (by[a.priority] = (by[a.priority] ?? 0) + 1));
    const tech: Record<string, number> = {};
    open.forEach((a) => a.attack_techniques.forEach((t) => (tech[t] = (tech[t] ?? 0) + 1)));
    const rs = runsFor(c.tid).map((r) => snapshotRun(r.base, r.meta, Date.now()));
    const deg = isDegraded();
    const o: Overview = {
      window: new URL(req.url).searchParams.get('window') ?? '24h',
      open_alerts_by_priority: by,
      alerts_trend: hourly(d),
      mean_time_to_triage_s: 412,
      investigations_running: rs.filter((r) => r.status === 'running' || r.status === 'queued').length,
      investigations_completed_24h: rs.filter((r) => !['running', 'queued'].includes(r.status)).length + 17,
      pending_approvals: Object.values(d.actions).filter((a) => a.status === 'pending_approval').length,
      open_cases: Object.values(d.cases).filter((x) => x.status !== 'closed' && x.status !== 'resolved').length,
      sla_breaches: Object.values(d.cases).filter((x) => x.sla_due_at && +new Date(x.sla_due_at) < Date.now() && x.status !== 'closed').length,
      connector_health: d.connectors.map((x) => ({ connector_id: x.id, name: x.name, status: x.health.status })),
      model_health: { provider: deg ? 'deterministic' : 'hosted', status: deg ? 'degraded' : 'ok', degraded: deg, p95_latency_ms: deg ? 40 : 4380, spend_24h_usd: 3.42 },
      top_techniques: Object.entries(tech).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([technique, count]) => ({ technique, count })),
    };
    return ok(o);
  })),

  /* ------------------------------------------------------------ connectors */
  http.get('*/v1/connectors', guarded(null, ({ d }) => ok(d.connectors))),
  http.post('*/v1/connectors', guarded('manageConnectors', async ({ d, c }, req) => {
    const b = await body<{ type: Connector['type']; name: string; config?: Record<string, unknown>; secret?: string }>(req);
    if (!b.name?.trim()) return invalid('Name is required.', 'name');
    if (!b.type) return invalid('Type is required.', 'type');
    const id = `con_${fakeSha256(b.name + Date.now()).slice(0, 8)}`;
    const con: Connector = { id, tenant_id: c.tid, type: b.type, name: b.name.trim(), secret_ref: b.secret ? `vault://${c.tid}/${id}` : null, config: b.config ?? {}, config_version: 1, paused: false, health: { status: 'healthy', last_success_at: null, lag_seconds: null, cursor_at: null, events_24h: 0 } };
    d.connectors.push(con);
    audit(d, c.tid, c.sub, 'connector.create', `connector:${id}`);
    return ok(con, 201);
  })),
  http.post('*/v1/connectors/:id/test', guarded('manageConnectors', ({ d }, _r, p) => {
    const con = d.connectors.find((x) => x.id === p.id);
    if (!con) return notFound('Connector');
    const bad = con.health.status === 'failing';
    return ok({ ok: !bad, diagnostics: bad ? ['DNS resolution: ok', 'TLS handshake: ok', 'Authentication: ok', 'Fetch cursor: upstream returned 429 (rate_limited); retry-after 900s'] : ['DNS resolution: ok', 'TLS handshake: ok', 'Authentication: ok', 'Fetch cursor: ok (sample of 25 events parsed)'] });
  })),
  http.get('*/v1/connectors/:id/health', guarded(null, ({ d }, _r, p) => {
    const con = d.connectors.find((x) => x.id === p.id);
    return con ? ok(con.health) : notFound('Connector');
  })),
  http.post('*/v1/connectors/:id/:op', guarded('manageConnectors', ({ d, c }, _r, p) => {
    if (p.op !== 'pause' && p.op !== 'resume') return notFound();
    const con = d.connectors.find((x) => x.id === p.id);
    if (!con) return notFound('Connector');
    con.paused = p.op === 'pause';
    con.health = { ...con.health, status: con.paused ? 'paused' : con.id === 'con_elastic' ? 'degraded' : con.id === 'con_ti' ? 'failing' : 'healthy' };
    con.config_version += 1;
    audit(d, c.tid, c.sub, `connector.${p.op}`, `connector:${con.id}`);
    return ok(con);
  })),

  http.post('*/v1/ingest/events', guarded(null, async ({ d, c }, req) => {
    const b = await body<{ source: string; events: unknown[] }>(req);
    if (!Array.isArray(b.events) || b.events.length > 500) return invalid('events must be an array of at most 500 items.', 'events');
    audit(d, c.tid, c.sub, 'ingest.events', `source:${b.source}`, 'success', { count: b.events.length });
    return ok({ accepted: b.events.length, duplicates: 0, rejected: [] });
  })),

  /* ---------------------------------------------------------------- alerts */
  http.get('*/v1/alerts', guarded(null, ({ d }, req) => {
    const q = new URL(req.url).searchParams;
    const get = (k: string) => q.get(k)?.trim() || undefined;
    let list = d.alerts;
    const status = get('status'), priority = get('priority'), source = get('source'), asset = get('asset'), owner = get('owner'), tech = get('technique'), text = get('q')?.toLowerCase(), from = get('from'), to = get('to');
    if (status) list = list.filter((a) => status.split(',').includes(a.status));
    if (priority) list = list.filter((a) => priority.split(',').includes(a.priority));
    if (source) list = list.filter((a) => a.source === source);
    if (asset) list = list.filter((a) => a.entities.some((e) => e.value.toLowerCase().includes(asset.toLowerCase())));
    if (owner) list = list.filter((a) => (owner === 'none' ? !a.owner_id : a.owner_id === owner));
    if (tech) list = list.filter((a) => a.attack_techniques.some((t) => t.startsWith(tech)));
    if (text) list = list.filter((a) => a.title.toLowerCase().includes(text) || a.id.includes(text) || a.entities.some((e) => e.value.toLowerCase().includes(text)) || a.attack_techniques.some((t) => t.toLowerCase().includes(text)));
    if (from) list = list.filter((a) => +new Date(a.last_seen) >= +new Date(from));
    if (to) list = list.filter((a) => +new Date(a.last_seen) <= +new Date(to));
    const limit = Math.min(Number(q.get('limit') ?? 50) || 50, 200);
    return ok([...list].sort((a, b) => +new Date(b.last_seen) - +new Date(a.last_seen)).slice(0, limit).map(toSummary));
  })),
  http.get('*/v1/alerts/:id', guarded(null, ({ d }, _r, p) => {
    const a = d.alerts.find((x) => x.id === p.id);
    return a ? ok(detail(a)) : notFound('Alert');
  })),
  http.patch('*/v1/alerts/:id', guarded('triage', async ({ d, c }, req, p) => {
    const a = d.alerts.find((x) => x.id === p.id);
    if (!a) return notFound('Alert');
    const b = await body<{ status?: AlertDetail['status']; owner_id?: string | null; priority_override?: { priority: Priority; reason_code: string } }>(req);
    if (b.priority_override && !b.priority_override.reason_code) return invalid('A reason code is required for a priority override.', 'priority_override.reason_code');
    if (b.status) a.status = b.status;
    if (b.owner_id !== undefined) a.owner_id = b.owner_id;
    if (b.priority_override) a.priority = b.priority_override.priority;
    audit(d, c.tid, c.sub, 'alert.update', `alert:${a.id}`, 'success', b as Record<string, unknown>);
    return ok(detail(a));
  })),
  http.get('*/v1/alerts/:id/events', guarded(null, ({ d }, _r, p) => (d.events[p.id!] ? ok(d.events[p.id!]) : notFound('Alert')))),

  http.get('*/v1/evidence/:id/raw', guarded(null, ({ d, c }, _r, p) => {
    const e = d.evidence[p.id!];
    if (!e) return notFound('Evidence');
    if (c.role === 'auditor' || c.role === 'customer_viewer') return fail('PERMISSION_DENIED', 'Raw payload access is not permitted for your role.', 403);
    audit(d, c.tid, c.sub, 'evidence.read_raw', `evidence:${e.id}`);
    // Shaped like the API's RawPayload. The payload is untrusted: the markup in `message` must render as text.
    return ok({
      evidence_id: e.id,
      source: e.source_type,
      received_at: e.observed_at,
      payload_sha256: e.hash,
      retention_class: 'raw_events',
      parser_version: 'mock-1',
      payload: { ...e.fields, source_ref: e.source_ref, message: '<img src=x onerror="alert(1)"> untrusted text from the source' },
    });
  })),
  http.get('*/v1/evidence/:id', guarded(null, ({ d }, _r, p) => {
    const e = d.evidence[p.id!];
    return e ? ok(e) : notFound('Evidence');
  })),

  /* -------------------------------------------------------- investigations */
  http.post('*/v1/alerts/:id/investigations', guarded('investigate', ({ d, c }, _r, p) => {
    const a = d.alerts.find((x) => x.id === p.id);
    if (!a) return notFound('Alert');
    if (killSwitchBlocks(c.tid)) return fail('CONFLICT', 'The platform kill switch is engaged: new investigation runs are blocked until an operator releases it.', 409, [{ rule: 'kill_switch_engaged' }]);
    const active = latestRun(c.tid, a.id);
    if (active && ['queued', 'running'].includes(snapshotRun(active.base, active.meta, Date.now()).status)) {
      return ok({ run_id: active.base.id, status_url: `/v1/investigations/${active.base.id}`, status: 'running' as RunStatus }, 202);
    }
    const id = `run_${fakeSha256(a.id + Date.now() + seq++).slice(0, 10)}`;
    const deg = isDegraded();
    const related = a.related_alert_ids.map((r) => d.alerts.find((x) => x.id === r)).filter((x): x is AlertDetail => !!x);
    const script = buildScript(a, id, deg, c.tid, related, d.events[a.id] ?? []);
    script.evidence.forEach((e) => (d.evidence[e.evidence.id] = { ...e.evidence, run_id: id }));
    const startedAt = Date.now();
    const ai = resolvePurpose(c.tid, 'investigation', deg);
    const base: RunBase = {
      id, tenant_id: c.tid, alert_id: a.id, template: 'default_triage', created_at: new Date(startedAt).toISOString(), requested_by: c.sub, model_policy: deg ? 'deterministic' : 'hosted_default',
      ai_provider: deg ? 'deterministic' : ai.provider, ai_model: deg ? 'rules-v1' : ai.model, settings_version: ai.version,
      degraded_reason: deg ? (ai.fellBack ? ai.reason : 'gateway_degraded') : ai.fellBack ? ai.reason : null,
      choice_reason: !ai.fellBack && ai.provider === 'deterministic' ? ai.reason : null,
      requested_provider: ai.requested,
    };
    runs.set(id, { base, meta: { script, startedAt } });
    persistRun(id, { base, startedAt, degraded: deg });
    if (a.status === 'new' || a.status === 'triaging') a.status = 'investigating';
    audit(d, c.tid, c.sub, 'investigation.start', `alert:${a.id}`, 'success', { run_id: id });
    return ok({ run_id: id, status_url: `/v1/investigations/${id}`, status: 'queued' as RunStatus }, 202);
  })),
  http.get('*/v1/investigations', guarded(null, ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    let list = runsFor(c.tid).map((r) => snapshotRun(r.base, r.meta, Date.now()));
    if (q.get('alert_id')) list = list.filter((r) => r.alert_id === q.get('alert_id'));
    if (q.get('status')) list = list.filter((r) => r.status === q.get('status'));
    return ok(list.sort((a, b) => +new Date(b.created_at) - +new Date(a.created_at)).map(runSummary));
  })),
  http.get('*/v1/investigations/:id/stream', async ({ request, params }) => {
    const c = claimsOf(request);
    if (!c) return fail('AUTHENTICATION_REQUIRED', 'Authentication required.', 401);
    const r = runs.get(params.id as string);
    if (!r || r.base.tenant_id !== c.tid) return notFound('Investigation');
    return sseResponse(r.base, r.meta, request.signal);
  }),
  http.get('*/v1/investigations/:id', guarded(null, ({ c }, _r, p) => {
    const r = runs.get(p.id!);
    return r && r.base.tenant_id === c.tid ? ok(snapshotRun(r.base, r.meta, Date.now())) : notFound('Investigation');
  })),
  http.post('*/v1/investigations/:id/cancel', guarded('investigate', ({ c, d }, _r, p) => {
    const r = runs.get(p.id!);
    if (!r || r.base.tenant_id !== c.tid) return notFound('Investigation');
    const snap = snapshotRun(r.base, r.meta, Date.now());
    if (!['queued', 'running'].includes(snap.status)) return fail('CONFLICT', 'The run has already finished.', 409);
    r.meta.cancelledAt = Date.now();
    persistRun(r.base.id, { base: r.base, startedAt: r.meta.startedAt, degraded: r.base.model_policy === 'deterministic', cancelledAt: r.meta.cancelledAt });
    audit(d, c.tid, c.sub, 'investigation.cancel', `run:${r.base.id}`);
    return ok(snapshotRun(r.base, r.meta, Date.now()));
  })),
  http.post('*/v1/investigations/:id/feedback', guarded('investigate', async ({ c, d }, req, p) => {
    const r = runs.get(p.id!);
    if (!r || r.base.tenant_id !== c.tid) return notFound('Investigation');
    const b = await body<{ rating: string; categories: string[]; note?: string }>(req);
    if (!['useful', 'incorrect', 'incomplete', 'unsafe'].includes(b.rating)) return invalid('Unknown rating.', 'rating');
    audit(d, c.tid, c.sub, 'investigation.feedback', `run:${r.base.id}`, 'success', { rating: b.rating, categories: b.categories });
    return ok({ ok: true });
  })),

  /* ----------------------------------------------------------------- cases */
  http.get('*/v1/cases', guarded(null, ({ d }) => ok(Object.values(d.cases).sort((a, b) => +new Date(b.updated_at) - +new Date(a.updated_at)).map(caseSummary)))),
  http.post('*/v1/cases', guarded('createCase', async ({ d, c }, req) => {
    const b = await body<{ title: string; severity: Priority; alert_ids?: string[]; owner_id?: string | null; tags?: string[] }>(req);
    if (!b.title?.trim()) return invalid('Title is required.', 'title');
    const alertIds = b.alert_ids ?? [];
    if (alertIds.some((id) => !d.alerts.find((a) => a.id === id))) return notFound('Alert');
    const id = `cs_${String(Object.keys(d.cases).length + 1).padStart(3, '0')}`;
    const now = new Date().toISOString();
    const sla = { critical: 60, high: 240, medium: 60 * 24, low: 60 * 72, informational: 60 * 120 }[b.severity] ?? 240;
    const tl: CaseEvent[] = [{ id: `${id}_ce1`, case_id: id, event_type: 'created', actor: c.sub, timestamp: now, after: { severity: b.severity, status: 'open' } }];
    alertIds.forEach((aid, i) => tl.push({ id: `${id}_ce${i + 2}`, case_id: id, event_type: 'alert_linked', actor: c.sub, timestamp: now, after: { alert_id: aid } }));
    const cs: Case = { id, tenant_id: c.tid, title: b.title.trim(), severity: b.severity, status: 'open', owner_id: b.owner_id ?? c.sub, alert_ids: alertIds, sla_due_at: fromNow(sla), created_at: now, updated_at: now, tags: b.tags ?? [], timeline: tl, evidence_ids: alertIds.flatMap((aid) => d.alerts.find((a) => a.id === aid)?.evidence.map((e) => e.id) ?? []), action_request_ids: [] };
    d.cases[id] = cs;
    alertIds.forEach((aid) => {
      const a = d.alerts.find((x) => x.id === aid)!;
      a.case_id = id;
      a.status = 'escalated';
    });
    audit(d, c.tid, c.sub, 'case.create', `case:${id}`, 'success', { alert_ids: alertIds });
    return ok(cs, 201);
  })),
  http.get('*/v1/cases/:id/export', guarded(null, ({ d, c }, _r, p) => {
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    const ev = cs.evidence_ids.map((id) => d.evidence[id]).filter(Boolean);
    audit(d, c.tid, c.sub, 'case.export', `case:${cs.id}`);
    return ok({ case: caseSummary(cs), exported_at: new Date().toISOString(), policy_version: POLICY_VERSION, evidence: ev.map((e) => ({ ...e, provenance: e!.provenance })), timeline: cs.timeline, manifest_hash: fakeSha256(JSON.stringify(ev.map((e) => e!.hash))) });
  })),
  http.get('*/v1/cases/:id', guarded(null, ({ d }, _r, p) => (d.cases[p.id!] ? ok(d.cases[p.id!]) : notFound('Case')))),
  http.patch('*/v1/cases/:id', guarded('triage', async ({ d, c }, req, p) => {
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    const b = await body<{ status?: Case['status']; severity?: Priority; owner_id?: string | null; closure_reason?: string }>(req);
    if ((b.status === 'closed' || b.status === 'resolved') && !(b.closure_reason?.trim() || cs.closure_reason)) return invalid('A closure reason is required to resolve or close a case.', 'closure_reason');
    const before: Record<string, unknown> = {}, after: Record<string, unknown> = {};
    (['status', 'severity', 'owner_id'] as const).forEach((k) => {
      if (b[k] !== undefined && b[k] !== cs[k]) {
        before[k] = cs[k];
        after[k] = b[k];
        (cs as unknown as Record<string, unknown>)[k] = b[k];
      }
    });
    if (b.closure_reason) cs.closure_reason = b.closure_reason;
    cs.updated_at = new Date().toISOString();
    cs.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'status_changed', actor: c.sub, timestamp: cs.updated_at, before, after, reason: b.closure_reason ?? null });
    audit(d, c.tid, c.sub, 'case.update', `case:${cs.id}`, 'success', after);
    return ok(cs);
  })),
  http.post('*/v1/cases/:id/comments', guarded(null, async ({ d, c }, req, p) => {
    if (!canRole(c.role, 'triage') && !(c.role === 'customer_viewer' && PORTAL_COMMENTS[c.tid])) return fail('PERMISSION_DENIED', `Role ${c.role} is not permitted to perform this action.`, 403);
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    const b = await body<{ body: string }>(req);
    if (!b.body?.trim()) return invalid('Comment cannot be empty.', 'body');
    const ev: CaseEvent = { id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'comment', actor: c.sub, timestamp: new Date().toISOString(), body: b.body.trim() };
    cs.timeline.push(ev);
    cs.updated_at = ev.timestamp;
    audit(d, c.tid, c.sub, 'case.comment', `case:${cs.id}`);
    return ok(ev, 201);
  })),
  http.post('*/v1/cases/:id/action-requests', guarded('proposeAction', async ({ d, c }, req, p) => {
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    const b = await body<Partial<ActionRequest> & { from_run_id?: string }>(req);
    if (!b.action_type || !b.target?.trim()) return invalid('action_type and target are required.', 'target');
    if (!b.rationale?.trim()) return invalid('A rationale is required.', 'rationale');
    const id = `ar_${String(Object.keys(d.actions).length + 1).padStart(3, '0')}`;
    const ar: ActionRequest = { id, tenant_id: c.tid, case_id: cs.id, action_type: b.action_type, target: b.target.trim(), rationale: b.rationale, evidence_ids: b.evidence_ids ?? [], risk_level: b.risk_level ?? 'medium', expected_effect: b.expected_effect ?? '', rollback: b.rollback ?? null, proposed_by: c.sub, status: 'pending_approval', policy_version: 'action-policy-2026.10.1', required_approvals: 1, approvals: [], expires_at: fromNow(240), executed_at: null, result: null, ...proposerOf(c.sub) };
    d.actions[id] = ar;
    cs.action_request_ids.push(id);
    cs.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'action_requested', actor: c.sub, timestamp: new Date().toISOString(), body: `Requested ${ar.action_type.replace('_', ' ')} on ${ar.target}.`, after: { action_request_id: id } });
    audit(d, c.tid, c.sub, 'action_request.create', `action_request:${id}`, 'success', { from_run_id: b.from_run_id });
    return ok(ar, 201);
  })),

  /* --------------------------------------------------------------- actions */
  http.get('*/v1/action-requests', guarded(null, ({ d }, req) => {
    const st = new URL(req.url).searchParams.get('status');
    return ok(Object.values(d.actions).filter((a) => !st || st.split(',').includes(a.status)).sort((a, b) => +new Date(b.expires_at) - +new Date(a.expires_at)));
  })),
  http.post('*/v1/action-requests/:id/approvals', guarded(null, async ({ d, c }, req, p) => {
    const ar = d.actions[p.id!];
    if (!ar) return notFound('Action request');
    if (!canRole(c.role, 'approve')) {
      audit(d, c.tid, c.sub, 'action_request.approve', `action_request:${ar.id}`, 'denied', { reason: 'role' });
      return fail('PERMISSION_DENIED', 'Approving actions requires the SOC manager or admin role.', 403);
    }
    if (ar.proposed_by === c.sub) {
      audit(d, c.tid, c.sub, 'action_request.approve', `action_request:${ar.id}`, 'denied', { reason: 'separation_of_duties' });
      return fail('PERMISSION_DENIED', 'Separation of duties: you proposed this action, so a different approver must decide.', 403, [{ rule: 'separation_of_duties' }]);
    }
    if (ar.risk_level === 'high' && !hasReauth(req, c.sub)) return reauthRequired(); // mock tenant policy: high-risk approvals need re-auth
    const b = await body<{ decision: 'approve' | 'reject'; reason: string }>(req);
    if (!['approve', 'reject'].includes(b.decision)) return invalid('decision must be approve or reject.', 'decision');
    if (!b.reason?.trim()) return invalid('A reason is required.', 'reason');
    if (+new Date(ar.expires_at) < Date.now()) { ar.status = 'expired'; return fail('RESOURCE_EXPIRED', 'This action request has expired.', 410); }
    if (ar.status !== 'pending_approval') return fail('CONFLICT', `Request is already ${ar.status}.`, 409);
    ar.approvals.push({ approver: c.sub, decision: b.decision, reason: b.reason.trim(), at: new Date().toISOString() });
    ar.status = b.decision === 'reject' ? 'rejected' : ar.approvals.filter((x) => x.decision === 'approve').length >= ar.required_approvals ? 'approved' : 'pending_approval';
    const cs = d.cases[ar.case_id];
    cs?.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: b.decision === 'approve' ? 'action_approved' : 'action_rejected', actor: c.sub, timestamp: new Date().toISOString(), body: `${userName(c.sub)} ${b.decision === 'approve' ? 'approved' : 'rejected'} ${ar.action_type.replace('_', ' ')} on ${ar.target}.`, reason: b.reason, after: { action_request_id: ar.id } });
    audit(d, c.tid, c.sub, `action_request.${b.decision}`, `action_request:${ar.id}`, 'success', { reason: b.reason });
    return ok(ar);
  })),
  http.post('*/v1/action-requests/:id/dry-run', guarded('proposeAction', ({ d }, _r, p) => {
    const ar = d.actions[p.id!];
    if (!ar) return notFound('Action request');
    const crit = d.alerts.flatMap((a) => a.entities).find((e) => e.value === ar.target)?.criticality ?? 0;
    return ok({ expected_effect: ar.expected_effect || 'No simulated effect available.', target_scope: ar.action_type === 'block_ip' ? `Perimeter egress rule for ${ar.target}` : ar.action_type === 'disable_account' ? `Directory account ${ar.target} + active sessions` : `Endpoint ${ar.target}`, warnings: [...(crit >= 80 ? [`${ar.target} has criticality ${crit}/100 — business impact is likely.`] : []), ...(ar.risk_level === 'high' ? ['High-risk action: a second reviewer is recommended.'] : [])] });
  })),
  http.post('*/v1/action-requests/:id/execute', guarded('approve', ({ d, c }, _r, p) => {
    const ar = d.actions[p.id!];
    if (!ar) return notFound('Action request');
    if (ar.status !== 'approved') return fail('ACTION_APPROVAL_REQUIRED', 'Approval is required before this action can execute.', 409);
    if (+new Date(ar.expires_at) < Date.now()) { ar.status = 'expired'; return fail('RESOURCE_EXPIRED', 'This action request has expired.', 410); }
    ar.status = 'executed';
    ar.executed_at = new Date().toISOString();
    ar.result = { connector: 'mock_edr', outcome: 'success', simulated: true, ticket: `EDR-${Math.floor(1000 + Math.random() * 8999)}` };
    const cs = d.cases[ar.case_id];
    cs?.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'action_executed', actor: 'system', timestamp: ar.executed_at, body: `${ar.action_type.replace('_', ' ')} on ${ar.target} executed via mock_edr.`, after: { action_request_id: ar.id } });
    audit(d, c.tid, 'system', 'action_request.execute', `action_request:${ar.id}`, 'success', { connector: 'mock_edr', requested_by: c.sub });
    return ok(ar);
  })),

  /* ----------------------------------------------------------------- audit */
  http.get('*/v1/audit-events', guarded('readAudit', ({ d }, req) => {
    const q = new URL(req.url).searchParams;
    let list = d.audit;
    const actor = q.get('actor'), resource = q.get('resource'), from = q.get('from'), to = q.get('to');
    // Exact match, like the real API (verified 2026-10-28: ?resource=act_… returns nothing, ?resource=action_request:act_… matches).
    if (actor) list = list.filter((e) => e.actor === actor);
    if (resource) list = list.filter((e) => e.resource === resource);
    if (from) list = list.filter((e) => +new Date(e.timestamp) >= +new Date(from));
    if (to) list = list.filter((e) => +new Date(e.timestamp) <= +new Date(to));
    return ok(list.slice(0, Math.min(Number(q.get('limit') ?? 50) || 50, 200)));
  })),
];

/* ----------------------------------------------------------------- SSE playback */
function sseResponse(base: RunBase, meta: RunMeta, signal: AbortSignal) {
  const { script, startedAt } = meta;
  type Msg = { at: number; event: string; data: unknown };
  const msgs: Msg[] = [{ at: 0, event: 'status', data: { run_id: base.id, status: 'running' } }];
  const stepAt = (i: number, finished: boolean) => {
    const s = script.steps[i]!;
    const sp = speed();
    return { index: i, node: s.node, status: finished ? s.status : 'running', started_at: new Date(startedAt + s.startMs * sp).toISOString(), finished_at: finished ? new Date(startedAt + s.endMs * sp).toISOString() : null, tool: s.tool ?? null, tool_args: s.tool_args ?? {}, evidence_ids: finished ? s.evidence_ids : [], note: finished || s.status === 'skipped' ? (s.note ?? null) : null };
  };
  script.steps.forEach((s, i) => {
    msgs.push({ at: s.startMs, event: 'step', data: stepAt(i, false) });
    msgs.push({ at: s.endMs, event: 'step', data: stepAt(i, true) });
  });
  script.evidence.forEach((e) => msgs.push({ at: e.at, event: 'evidence', data: { ...e.evidence, run_id: base.id } }));
  script.claims.forEach((c) => msgs.push({ at: c.at, event: 'finding', data: c.claim }));
  msgs.push({ at: script.totalMs, event: 'status', data: { run_id: base.id, status: script.finalStatus, verdict: script.result.verdict, confidence: script.result.confidence } });
  msgs.sort((a, b) => a.at - b.at);

  const enc = new TextEncoder();
  let closed = false;
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (m: Msg) => controller.enqueue(enc.encode(`event: ${m.event}\ndata: ${JSON.stringify(m.data)}\n\n`));
      const stop = () => {
        closed = true;
      };
      signal.addEventListener('abort', stop);
      for (const m of msgs) {
        if (closed) break;
        if (meta.cancelledAt) {
          send({ at: 0, event: 'status', data: { run_id: base.id, status: 'cancelled' } });
          break;
        }
        const wait = startedAt + m.at * speed() - Date.now();
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
        if (closed) break;
        if (meta.cancelledAt) {
          send({ at: 0, event: 'status', data: { run_id: base.id, status: 'cancelled' } });
          break;
        }
        send(m);
      }
      try { controller.close(); } catch { /* client already gone */ }
    },
    cancel() {
      closed = true;
    },
  });
  return new HttpResponse(stream, { headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'X-Request-ID': rid() } });
}

/** Mock-only: new alerts trickle in so the queue's live slide-in is demonstrable. */
export function startLiveAlerts(everyMs = 40_000) {
  let n = 0;
  return window.setInterval(() => {
    n += 1;
    (['tnt_acme', 'tnt_globex'] as const).forEach((tid) => {
      const d = dbs[tid];
      if (!d) return;
      const a = materialize(liveAlertSpec(tid, n + (tid === 'tnt_globex' ? 50 : 0)), d);
      a.last_seen = ago(0);
      a.first_seen = ago(1);
      d.alerts.sort((x, y) => +new Date(y.last_seen) - +new Date(x.last_seen));
    });
  }, everyMs);
}

export { ago as _ago };
