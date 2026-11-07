// TriagePilot load test (k6). Runs in the grafana/k6 container against the prod stack over TLS (Caddy), see run.sh.
//
// MODE=step    ingest-only staircase (STEPS eps, STEP_S seconds each) to find the highest ingest rate this machine sustains
// MODE=steady  mixed load: ingest at EPS + hot reads + investigation kickoffs (deterministic provider) + hunts + reports,
//              then a 2x ingest burst (BURST_S), then back to EPS for RECOVER_S (recovery time is computed by analyze.py)
//
// Data: every ingested event is a REAL event from the OTRF Mordor datasets (EVENT_FILES, mounted read-only from data/datasets), converted to the Wazuh alert
// format exactly as scripts/datasets/replay.py does (same rule table, windows_event_rules.json) and walked in order, one per send, with the send time as
// its timestamp and a unique id so the API does not de-duplicate a second pass. Nothing is generated. Sign-in (AUTH, default local): the scan accounts
// (MGR_EMAIL, L2_EMAIL, MGR2_EMAIL, e.g. manager@a.scan.example) through POST /v1/auth/login, or AUTH=oidc for Keycloak realm users (authorization code + PKCE);
// the password is read from /secrets/loadtest_password (run.sh mounts LOADTEST_PASSWORD_FILE there) and is never printed.
//
// Ingest is synchronous in the API (an event is durable and its alert visible when POST /v1/ingest/events returns), so
// the event lag IS the ingest request latency. constant-arrival-rate with enough VUs means requests start on schedule:
// when the server falls behind the backlog shows up as latency (and as dropped_iterations if even maxVUs run out).
import http from 'k6/http';
import { check, sleep } from 'k6';
import exec from 'k6/execution';
import { Counter, Trend } from 'k6/metrics';
import { SharedArray } from 'k6/data';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';

const BASE = __ENV.BASE_URL || 'https://triagepilot.localhost:8443';
const MODE = __ENV.MODE || 'steady';
const EPS = Number(__ENV.EPS || 500);
const BATCH = Number(__ENV.BATCH || 25);
const STEADY_S = Number(__ENV.STEADY_S || 300);
const BURST_S = Number(__ENV.BURST_S || 60);
const RECOVER_S = Number(__ENV.RECOVER_S || 180);
const READ_RPS = Number(__ENV.READ_RPS || 40);
const KICKOFF_RPS = Number(__ENV.KICKOFF_RPS || 1);
const HUNT_RPS = Number(__ENV.HUNT_RPS || 0.5);
const REPORT_PER_MIN = Number(__ENV.REPORT_PER_MIN || 2);
const STEPS = (__ENV.STEPS || '100,200,300,400,500,600').split(',').map(Number);
const STEP_S = Number(__ENV.STEP_S || 60);
const PASSWORD = open('/secrets/loadtest_password').trim();
const EMAILS = { mgr: __ENV.MGR_EMAIL, l2: __ENV.L2_EMAIL, mgr2: __ENV.MGR2_EMAIL };   // soc_manager, responder_l2 (or analyst), a second tenant's manager
if (!EMAILS.mgr || !EMAILS.l2) throw new Error('set MGR_EMAIL and L2_EMAIL (scan accounts, or Keycloak realm users with AUTH=oidc)');
const EVENT_FILES = (__ENV.EVENT_FILES || '').split(',').filter(Boolean);   // container paths of Mordor JSON-lines files, see run.sh
if (!EVENT_FILES.length) throw new Error('set EVENT_FILES (run.sh passes the fetched Mordor telemetry)');

const ingestEvents = new Counter('tp_ingest_events');
const ingestAccepted = new Counter('tp_ingest_accepted');
const kickoffConflict = new Counter('tp_kickoff_conflict');
const reportReady = new Trend('tp_report_ready_ms', true);
const runComplete = new Trend('tp_investigation_complete_ms', true);
// end-to-end lag: ingest one uniquely tagged event, poll until its alert is visible (async intake: ack != processed)
const ingestLag = new Trend('tp_ingest_lag_ms', true);
const LAG_PER_MIN = Number(__ENV.LAG_PER_MIN || 12);
const TENANTS = EMAILS.mgr2 ? Number(__ENV.TENANTS || 2) : 1;   // ingest spread over the first tenant (+ a second one when MGR2_EMAIL is set)
const TERMINAL = ['completed', 'degraded', 'needs_review', 'failed', 'cancelled', 'timed_out'];

const ratePerSec = (eps) => Math.max(1, Math.round(eps / BATCH));
function ingestScenarios() {
  if (MODE === 'step') {
    return {
      ingest: {
        executor: 'ramping-arrival-rate', exec: 'ingest', startRate: ratePerSec(STEPS[0]), timeUnit: '1s',
        preAllocatedVUs: 50, maxVUs: 400,
        stages: STEPS.flatMap((eps) => [{ target: ratePerSec(eps), duration: '1s' }, { target: ratePerSec(eps), duration: `${STEP_S - 1}s` }]),
      },
    };
  }
  const r = ratePerSec(EPS);
  return {
    ingest: {
      executor: 'ramping-arrival-rate', exec: 'ingest', startRate: Math.max(1, Math.round(r / 4)), timeUnit: '1s',
      preAllocatedVUs: 50, maxVUs: 400,
      stages: [
        { target: r, duration: '20s' },                          // ramp
        { target: r, duration: `${STEADY_S}s` },                 // steady state
        { target: 2 * r, duration: '1s' }, { target: 2 * r, duration: `${BURST_S - 1}s` },   // 2x burst
        { target: r, duration: '1s' }, { target: r, duration: `${RECOVER_S - 1}s` },         // recovery
      ],
    },
  };
}
const mixedDuration = `${20 + STEADY_S + BURST_S + RECOVER_S}s`;
const mixed = MODE === 'step' ? {} : {
  reads: { executor: 'constant-arrival-rate', exec: 'reads', rate: READ_RPS, timeUnit: '1s', duration: mixedDuration, preAllocatedVUs: 20, maxVUs: 200 },
  kickoffs: { executor: 'constant-arrival-rate', exec: 'kickoff', rate: Math.max(1, Math.round(KICKOFF_RPS * 10)), timeUnit: '10s', duration: mixedDuration, preAllocatedVUs: 5, maxVUs: 50 },
  hunts: { executor: 'constant-arrival-rate', exec: 'hunt', rate: Math.max(1, Math.round(HUNT_RPS * 10)), timeUnit: '10s', duration: mixedDuration, preAllocatedVUs: 5, maxVUs: 50 },
  reports: { executor: 'constant-arrival-rate', exec: 'report', rate: REPORT_PER_MIN, timeUnit: '1m', duration: mixedDuration, preAllocatedVUs: 2, maxVUs: 20 },
  lagprobe: { executor: 'constant-arrival-rate', exec: 'lagprobe', rate: LAG_PER_MIN, timeUnit: '1m', duration: mixedDuration, preAllocatedVUs: 5, maxVUs: 80 },
};

// MODE=reads: hot reads only (READ_RPS for READS_S seconds), to separate read capacity from write contention
const readsOnly = { reads: { executor: 'constant-arrival-rate', exec: 'reads', rate: READ_RPS, timeUnit: '1s', duration: `${Number(__ENV.READS_S || 120)}s`, preAllocatedVUs: 20, maxVUs: 200 } };
export const options = {
  scenarios: MODE === 'reads' ? readsOnly : { ...ingestScenarios(), ...mixed },
  discardResponseBodies: false,
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
  // Thresholds are the SLOs (spec 14.1 / api.md Phase 3); analyze.py reports them per endpoint and per phase.
  thresholds: {
    'http_req_failed{scenario:reads}': ['rate<0.01'],
    'http_req_duration{name:GET /alerts/{id}}': ['p(95)<2000'],
    'http_req_duration{name:POST /alerts/{id}/investigations}': ['p(95)<300'],
    'http_req_duration{name:POST /hunts/run}': ['p(95)<1000'],
  },
  tlsVersion: { min: 'tls1.2' },
  noConnectionReuse: false,
};

const q = (o) => Object.entries(o).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
// AUTH=local (default): POST /v1/auth/login with the scan accounts' shared password (the scan overlay enables the audited break-glass login and lifts the
// auth rate limit); AUTH=oidc: the console's Keycloak authorization code + PKCE for users that exist in the realm. Both return data.token.
const AUTH = (__ENV.AUTH || 'local').toLowerCase();
if (AUTH !== 'local' && AUTH !== 'oidc') throw new Error(`AUTH must be local or oidc, got ${AUTH}`);
function loginLocal(email) {
  const r = http.post(`${BASE}/v1/auth/login`, JSON.stringify({ email, password: PASSWORD }),
    { headers: { 'Content-Type': 'application/json' }, tags: { name: 'POST /auth/login' } });
  if (r.status !== 200) throw new Error(`local login ${email} -> HTTP ${r.status} ${r.body && r.body.slice(0, 200)}`);
  return r.json('data.token');
}
function login(email) {
  return AUTH === 'oidc' ? loginOidc(email) : loginLocal(email);
}
function loginOidc(email) {
  const cfg = http.get(`${BASE}/v1/auth/oidc/config`, { tags: { name: 'GET /auth/oidc/config' } }).json('data');
  if (!cfg || !cfg.enabled) throw new Error('the API reports OIDC sign-in is not configured');
  const verifier = encoding.b64encode(crypto.randomBytes(48), 'rawurl');
  const challenge = encoding.b64encode(crypto.sha256(verifier, 'binary'), 'rawurl');
  const nonce = encoding.b64encode(crypto.randomBytes(16), 'rawurl');
  const params = { redirects: 0, jar: new http.CookieJar(), tags: { name: 'IdP login' } };
  const auth = http.get(`${cfg.authorization_endpoint}?${q({ client_id: cfg.client_id, response_type: 'code', scope: cfg.scopes || 'openid profile email',
    redirect_uri: cfg.redirect_uri, state: nonce.slice(0, 8), nonce, code_challenge: challenge, code_challenge_method: 'S256' })}`, params);
  const form = auth.body && auth.body.match(/<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"/);
  if (!form) throw new Error(`IdP showed no login form for ${email} (HTTP ${auth.status})`);
  const post = http.post(form[1].replace(/&amp;/g, '&'), { username: email, password: PASSWORD, credentialId: '' }, params);
  const loc = post.headers.Location || post.headers.location || '';
  const code = (loc.match(/[?&]code=([^&]+)/) || [])[1];
  if (!code) throw new Error(`IdP refused the login for ${email} (HTTP ${post.status})`);
  const r = http.post(`${BASE}/v1/auth/oidc/callback`, JSON.stringify({ code: decodeURIComponent(code), code_verifier: verifier, redirect_uri: cfg.redirect_uri, nonce }),
    { headers: { 'Content-Type': 'application/json' }, tags: { name: 'POST /auth/oidc/callback' } });
  if (r.status !== 200) throw new Error(`oidc callback ${email} -> HTTP ${r.status} ${r.body && r.body.slice(0, 200)}`);
  return r.json('data.token');
}

export function setup() {
  const mgr = login(EMAILS.mgr);
  const l2 = login(EMAILS.l2);
  const mgr2 = TENANTS > 1 ? login(EMAILS.mgr2) : mgr;
  const h = { headers: { Authorization: `Bearer ${mgr}` } };
  const alerts = http.get(`${BASE}/v1/alerts?limit=200`, h).json('data') || [];
  const detail = alerts.filter((a) => ['critical', 'high'].includes(a.priority)).map((a) => a.id);
  const fresh = alerts.filter((a) => ['new', 'triaging'].includes(a.status)).map((a) => a.id);
  const cases = http.get(`${BASE}/v1/cases?limit=20`, h).json('data') || [];
  if (!alerts.length) throw new Error('no alerts visible: load real data first (scripts/datasets/replay.py, then let the Wazuh connector poll)');
  console.log(`setup: ${alerts.length} alerts, ${detail.length} high/critical, ${fresh.length} kickoff candidates, ${cases.length} cases`);
  return { mgr, l2, mgr2, t0: Date.now(), detail: detail.length ? detail : alerts.map((a) => a.id), fresh: fresh.length ? fresh : alerts.map((a) => a.id) };
}

// Access tokens live 15 min (TP_JWT_TTL_S=900) and a gate run is longer: after 12 min each VU signs in again (once per role).
const TOKEN_REFRESH_MS = Number(__ENV.TOKEN_REFRESH_MIN || 55) * 60 * 1000;
const vuTokens = {};
function tok(d, role) {
  if (Date.now() - d.t0 < TOKEN_REFRESH_MS) return d[role];
  const cur = vuTokens[role];
  if (!cur || Date.now() - cur.t > TOKEN_REFRESH_MS) {
    try { vuTokens[role] = { v: login(EMAILS[role]), t: Date.now() }; } catch (e) { return cur ? cur.v : d[role]; }
  }
  return vuTokens[role].v;
}

const auth = (t, extra = {}) => ({ Authorization: `Bearer ${t}`, 'Content-Type': 'application/json', 'Accept-Encoding': 'gzip', ...extra });
const uid = () => `${exec.vu.idInTest}-${exec.scenario.iterationInTest}-${Date.now()}-${Math.floor(Math.random() * 1e9)}`;

// the same table and field skip-list replay.py uses (scripts/datasets/windows_event_rules.json)
const RULES = JSON.parse(open('/replay/windows_event_rules.json'));
const INTERESTING = new Map(RULES.interesting.map(([ch, id, what, level]) => [`${ch}|${id}`, [what, level]]));
const SKIP = new Set(RULES.skip_fields);
const camel = (k) => (k ? k[0].toLowerCase() + k.slice(1) : k);
const keyOf = (ev) => `${ev.Channel || ev.channel || ''}|${parseInt(ev.EventID, 10)}`;
const EVENTS = new SharedArray('real-events', () => {   // parsed once, shared by every VU
  const out = [];
  for (const f of EVENT_FILES) {
    for (const line of open(f).split('\n')) {
      if (!line.trim()) continue;
      let ev;
      try { ev = JSON.parse(line); } catch (e) { continue; }   // a truncated upstream line: skipped, not repaired
      if (ev && typeof ev === 'object' && INTERESTING.has(keyOf(ev))) out.push(ev);
    }
  }
  if (!out.length) throw new Error('no usable events in EVENT_FILES');
  return out;
});

// The n-th real event as a Wazuh alert (replay.py's to_alert): content from the dataset, timestamp = now, id unique per send.
function wazuhEvent(n) {
  const ev = EVENTS[n % EVENTS.length];
  const [what, level] = INTERESTING.get(keyOf(ev));
  const host = ev.Hostname || ev.Computer || 'unknown-host';
  const now = new Date().toISOString();
  const eventdata = {};
  for (const [k, v] of Object.entries(ev)) {
    if (SKIP.has(k) || v === null || v === '') continue;
    eventdata[camel(k)] = ['string', 'number', 'boolean'].includes(typeof v) ? v : JSON.stringify(v);
  }
  const chan = ev.Channel || ev.channel || '';
  const eid = parseInt(ev.EventID, 10);
  return {
    timestamp: now.replace('Z', '+0000'), '@timestamp': now, id: `lt-${uid()}-${n}`,
    agent: { id: '000', name: host }, manager: { name: 'tp-loadtest' },
    rule: { id: `tp-replay-${eid}`, level, description: `${what} (Windows ${chan} ${eid}) from otrf-mordor`, groups: ['windows', 'replay', 'otrf-mordor'], firedtimes: 1, mail: false },
    decoder: { name: 'tp_replay' }, location: 'EventChannel',
    data: { win: { system: { eventID: String(eid), channel: chan, computer: host, providerName: ev.SourceName || ev.ProviderName || '', systemTime: now }, eventdata } },
    full_log: String(ev.Message || '').slice(0, 2000),
    replay: { dataset: 'otrf-mordor', original_timestamp: ev['@timestamp'] || null, source: 'loadtest', index: n % EVENTS.length },
  };
}

export function ingest(d) {
  const base = exec.scenario.iterationInTest * BATCH;   // walk the real events in order, one per send
  const events = Array.from({ length: BATCH }, (_, i) => wazuhEvent(base + i));
  const r = http.post(`${BASE}/v1/ingest/events`, JSON.stringify({ source: 'wazuh', events }),
    { headers: auth(tok(d, TENANTS > 1 && exec.scenario.iterationInTest % 2 ? 'mgr2' : 'mgr'), { 'Idempotency-Key': `lt-${uid()}` }),
      tags: { name: 'POST /ingest/events' }, timeout: '60s',
      responseCallback: http.expectedStatuses(200, 202) });
  ingestEvents.add(BATCH);
  // sync mode answers 200 (processed), async mode 202 (stored + queued; processed by the intake worker)
  const ok = check(r, { 'ingest 200/202': (x) => x.status === 200 || x.status === 202 });
  if (ok) ingestAccepted.add(r.json('data.accepted') + r.json('data.duplicates'));
}

const READS = [
  ['GET /me', () => '/v1/me', 2],
  ['GET /system/health', () => '/v1/system/health', 1],
  ['GET /overview', () => '/v1/overview', 3],
  ['GET /alerts', () => '/v1/alerts?limit=50', 4],
  ['GET /alerts (filtered)', () => '/v1/alerts?status=new&priority=high&limit=50', 2],
  ['GET /alerts/{id}', (d) => `/v1/alerts/${d.detail[Math.floor(Math.random() * d.detail.length)]}`, 4],
  ['GET /incidents', () => '/v1/incidents', 2],
  ['GET /cases', () => '/v1/cases?limit=50', 2],
  ['GET /reports/soc-metrics', () => '/v1/reports/soc-metrics?tz=UTC', 1],
];
const WEIGHTED = READS.flatMap((r) => Array(r[2]).fill(r));
export function reads(d) {
  const [name, path] = WEIGHTED[Math.floor(Math.random() * WEIGHTED.length)];
  const r = http.get(`${BASE}${path(d)}`, { headers: auth(tok(d, 'mgr')), tags: { name } });
  check(r, { 'read 200': (x) => x.status === 200 });
}

export function kickoff(d) {
  const id = d.fresh[exec.scenario.iterationInTest % d.fresh.length];
  const r = http.post(`${BASE}/v1/alerts/${id}/investigations`, '{}',
    { headers: auth(tok(d, 'l2'), { 'Idempotency-Key': `lt-${uid()}` }), tags: { name: 'POST /alerts/{id}/investigations' },
      responseCallback: http.expectedStatuses(202, 409) });
  if (r.status === 409) kickoffConflict.add(1);   // a run is already active on that alert: not a failure
  check(r, { 'kickoff 202/409': (x) => x.status === 202 || x.status === 409 });
  // every 5th kickoff: follow the run to a terminal state (spec 14.1: lightweight investigation completion p95 < 60 s)
  if (r.status !== 202 || exec.scenario.iterationInTest % 5 !== 0) return;
  const t0 = Date.now();
  const runId = r.json('data.run_id');
  for (let i = 0; i < 120; i += 1) {
    sleep(1);
    const s = http.get(`${BASE}/v1/investigations/${runId}`, { headers: auth(tok(d, 'l2')), tags: { name: 'GET /investigations/{id} (poll)' } });
    const st = s.status === 200 ? s.json('data.status') : null;
    if (st && TERMINAL.includes(st)) { runComplete.add(Date.now() - t0, { status: st }); return; }
  }
}

export function hunt(d) {
  const to = new Date();
  const from = new Date(to.getTime() - 7 * 86400e3);
  const body = { filters: {}, window_from: from.toISOString().replace(/\.\d+Z$/, 'Z'), window_to: to.toISOString().replace(/\.\d+Z$/, 'Z'), group_by: 'host', limit: 200 };
  const r = http.post(`${BASE}/v1/hunts/run`, JSON.stringify(body), { headers: auth(tok(d, 'mgr'), { 'Idempotency-Key': `lt-${uid()}` }), tags: { name: 'POST /hunts/run' } });
  check(r, { 'hunt 200': (x) => x.status === 200 });
}

export function report(d) {
  const to = new Date();
  const from = new Date(to.getTime() - 7 * 86400e3);
  const body = { type: 'soc_metrics', title: 'load test', params: { window_from: from.toISOString(), window_to: to.toISOString(), timezone: 'UTC', include_ai_summary: true } };
  const t0 = Date.now();
  const r = http.post(`${BASE}/v1/reports`, JSON.stringify(body), { headers: auth(tok(d, 'l2'), { 'Idempotency-Key': `lt-${uid()}` }), tags: { name: 'POST /reports' } });
  if (!check(r, { 'report 202': (x) => x.status === 202 })) return;
  const id = r.json('data.report_id');
  for (let i = 0; i < 60; i += 1) {
    const s = http.get(`${BASE}/v1/reports/${id}`, { headers: auth(tok(d, 'l2')), tags: { name: 'GET /reports/{id} (poll)' } });
    const st = s.status === 200 ? s.json('data.status') : 'error';
    if (st && st !== 'generating' && st !== 'queued') { reportReady.add(Date.now() - t0, { status: st }); return; }
    sleep(0.5);
  }
}

export function lagprobe(d) {
  // a real event whose host name is replaced by a tag nobody else uses, so its alert can be found; lag = from sending it until that alert is listed
  // (ingest + queue + processing). The tag is the only edit: the probe measures latency, not detection quality.
  const host = `lagprobe-${uid()}`;
  const ev = wazuhEvent(exec.scenario.iterationInTest);
  ev.agent.name = host;
  ev.data.win.system.computer = host;
  ev.id = `lp-${uid()}`;
  const t0 = Date.now();
  const r = http.post(`${BASE}/v1/ingest/events`, JSON.stringify({ source: 'wazuh', events: [ev] }),
    { headers: auth(tok(d, 'mgr'), { 'Idempotency-Key': `lp-${uid()}` }), tags: { name: 'POST /ingest/events (lag probe)' }, timeout: '60s',
      responseCallback: http.expectedStatuses(200, 202) });
  if (r.status !== 200 && r.status !== 202) return;
  // poll every 1 s for the first 15 s (resolution for the 10 s SLO), then every 5 s: a probe must measure lag, not add load.
  // (Polling every 0.5 s for up to 150 s put ~60 extra text searches/s on the API exactly when lag was high, amplifying overload.)
  while (Date.now() - t0 < 180000) {
    const a = http.get(`${BASE}/v1/alerts?q=${host}&limit=1`, { headers: auth(tok(d, 'mgr')), tags: { name: 'GET /alerts (lag probe)' } });
    if (a.status === 200 && (a.json('data') || []).length) { ingestLag.add(Date.now() - t0); return; }
    sleep(Date.now() - t0 < 15000 ? 1 : 5);
  }
  ingestLag.add(Date.now() - t0, { timeout: 'true' });   // not visible after ~3 min: recorded as a (censored) lag sample
}
