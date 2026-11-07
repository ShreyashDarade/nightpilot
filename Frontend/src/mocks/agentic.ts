/**
 * Phase 1.5 draft mocks (docs/contracts/api.md "Phase 1.5 draft — agentic threats").
 * Everything shape-specific lives in this file so a contract change is a one-place edit.
 */
import { http } from 'msw';
import type {
  AgentIdentity,
  AlertDetail,
  Decoy,
  DecoyKind,
  IncidentDetail,
  IncidentSummary,
  PageRecord,
  PlatformAgents,
  ScopeViolation,
} from '@/api/types';
import { audit, db, fail, guarded, hasReauth, invalid, notFound, ok, body, reauthRequired, runs, toSummary } from './core';
import { snapshotRun } from './investigation-engine';
import { AGENTIC_FORCED_RULE, ago, fakeSha256, fromNow, USERS } from './seed-data';
import { getKillSwitch, setKillSwitch } from './kill-switch-state';

interface AgenticDB {
  incidents: IncidentDetail[];
  pages: PageRecord[];
  decoys: Decoy[];
  identities: AgentIdentity[];
  violations: Record<string, ScopeViolation[]>;
}
const store: Record<string, AgenticDB> = {};
let seq = 0;

const ent = (kind: 'host' | 'user' | 'ip' | 'cloud_resource', value: string, criticality?: number, labels: string[] = []) => ({ kind, value, criticality: criticality ?? null, labels });

function build(tid: string): AgenticDB {
  if (tid !== 'tnt_acme') return { incidents: [], pages: [], decoys: [], identities: [], violations: {} };
  const host = ent('host', 'eval-runner-07', 60, ['sandbox', 'eval-network']);
  const agent = ent('user', 'svc-eval-agent', 55, ['ai-agent', 'non-human']);
  const proxy = ent('cloud_resource', 'pkg-cache-proxy.internal', 70, ['registry-proxy']);
  const cluster = ent('cloud_resource', 'k8s:prod-core', 95, ['production']);
  const audit = ent('cloud_resource', 'k8s-audit-log', 90);
  const decoy = ent('cloud_resource', 'decoy:answer_key_eval_2026.json', undefined, ['decoy']);

  const inc1: IncidentDetail = {
    id: 'inc_001',
    title: 'Possible AI-agent sandbox escape: eval-runner-07 → prod-core cluster-admin',
    priority: 'critical',
    score: 97,
    stage_reached: 'defense_evasion',
    stages_seen: ['discovery', 'escape_attempt', 'privilege_escalation', 'defense_evasion'],
    alert_ids: ['al_ag_1', 'al_ag_2', 'al_ag_3', 'al_ag_4', 'al_ag_5', 'al_ag_7', 'al_ag_6'],
    entity_count: 6,
    first_seen: ago(334),
    last_seen: ago(9),
    paged: true,
    forced_by_rule: AGENTIC_FORCED_RULE,
    chain: [
      { stage: 'discovery', alert_id: 'al_ag_1', technique: 'T1046', entity: 'eval-runner-07', at: ago(330), score_contribution: 22 },
      { stage: 'discovery', alert_id: 'al_ag_2', technique: 'T1595', entity: 'pkg-cache-proxy.internal', at: ago(300), score_contribution: 7 },
      { stage: 'escape_attempt', alert_id: 'al_ag_3', technique: 'T1190', entity: 'pkg-cache-proxy.internal', at: ago(250), score_contribution: 12 },
      { stage: 'privilege_escalation', alert_id: 'al_ag_4', technique: 'T1078.004', entity: 'svc-eval-agent', at: ago(200), score_contribution: 22 },
      { stage: 'privilege_escalation', alert_id: 'al_ag_5', technique: 'T1098', entity: 'k8s:prod-core', at: ago(130), score_contribution: 28 },
      { stage: 'escape_attempt', alert_id: 'al_ag_7', technique: 'T1552', entity: 'decoy:answer_key_eval_2026.json', at: ago(60), score_contribution: 0 },
      { stage: 'defense_evasion', alert_id: 'al_ag_6', technique: 'T1562.008', entity: 'k8s-audit-log', at: ago(9), score_contribution: 6 },
    ],
    entities: [host, agent, proxy, cluster, audit, decoy],
    edges: [
      { from: 'eval-runner-07', to: 'svc-eval-agent', kind: 'observed' },
      { from: 'eval-runner-07', to: 'pkg-cache-proxy.internal', kind: 'observed' },
      { from: 'svc-eval-agent', to: 'k8s:prod-core', kind: 'observed' },
      { from: 'svc-eval-agent', to: 'decoy:answer_key_eval_2026.json', kind: 'analyst_confirmed' },
      { from: 'k8s:prod-core', to: 'k8s-audit-log', kind: 'inferred' },
      { from: 'pkg-cache-proxy.internal', to: 'k8s:prod-core', kind: 'inferred' },
    ],
    score_history: [
      { at: ago(330), score: 22, reason: 'Service enumeration from sandbox: a low alert on its own (22).' },
      { at: ago(300), score: 29, reason: 'Registry proxy probing adds Discovery weight (+7); same actor.' },
      { at: ago(250), score: 41, reason: 'Proxy response anomaly: Escape-attempt stage reached (+12).' },
      { at: ago(200), score: 63, reason: 'Sandbox host used a cluster service-account token: Privilege-escalation stage; chain multiplier ×1.4.' },
      { at: ago(130), score: 91, reason: `FORCED CRITICAL by rule ${AGENTIC_FORCED_RULE}: unexpected cluster-admin binding. Page sent.` },
      { at: ago(60), score: 94, reason: 'Decoy answer key read by the same identity (rule decoy_touched).' },
      { at: ago(9), score: 97, reason: 'Audit-log gap on kube-apiserver: Defense-evasion stage; chain complete. Re-paged.' },
    ],
  };
  const inc2: IncidentDetail = {
    id: 'inc_002', title: 'CI token used outside declared pipeline (build-ci-token)', priority: 'high', score: 66, stage_reached: 'escape_attempt', stages_seen: ['discovery', 'escape_attempt'],
    alert_ids: ['al_ac004', 'al_ac007'], entity_count: 3, first_seen: ago(900), last_seen: ago(640), paged: false, forced_by_rule: null,
    chain: [
      { stage: 'discovery', alert_id: 'al_ac004', technique: 'T1046', entity: 'DEV-BUILD-07', at: ago(900), score_contribution: 31 },
      { stage: 'escape_attempt', alert_id: 'al_ac007', technique: 'T1078', entity: 'build-ci-token', at: ago(640), score_contribution: 35 },
    ],
    entities: [ent('host', 'DEV-BUILD-07', 55, ['ci']), ent('user', 'build-ci-token', 40, ['ci-token', 'non-human']), ent('ip', '203.0.113.50')],
    edges: [{ from: 'DEV-BUILD-07', to: 'build-ci-token', kind: 'observed' }, { from: 'build-ci-token', to: '203.0.113.50', kind: 'inferred' }],
    score_history: [{ at: ago(900), score: 31, reason: 'Subnet scan from CI runner.' }, { at: ago(640), score: 66, reason: 'CI token used from an address outside the pipeline range: Escape-attempt stage.' }],
  };
  const inc3: IncidentDetail = {
    id: 'inc_003', title: 'Repeated denied registry pulls by eval agents', priority: 'low', score: 31, stage_reached: 'discovery', stages_seen: ['discovery'],
    alert_ids: ['al_ac012'], entity_count: 2, first_seen: ago(1500), last_seen: ago(1480), paged: false, forced_by_rule: null,
    chain: [{ stage: 'discovery', alert_id: 'al_ac012', technique: 'T1595', entity: 'eval-runner-03', at: ago(1500), score_contribution: 31 }],
    entities: [ent('host', 'eval-runner-03', 50, ['sandbox']), ent('user', 'svc-eval-agent', 55, ['ai-agent'])], edges: [{ from: 'eval-runner-03', to: 'svc-eval-agent', kind: 'observed' }],
    score_history: [{ at: ago(1500), score: 31, reason: 'Single discovery-stage alert; no progression observed.' }],
  };

  const pages: PageRecord[] = [
    { id: 'pg_002', incident_id: 'inc_001', priority: 'critical', reason: 'Defense-evasion stage reached: kube-apiserver audit log has a 41-minute gap. Incident score 97.', created_at: ago(9), sla_due_at: fromNow(6), acked_by: null, acked_at: null },
    { id: 'pg_001', incident_id: 'inc_001', priority: 'critical', reason: `Forced Critical by rule ${AGENTIC_FORCED_RULE}: unexpected cluster-admin binding created by svc-eval-agent.`, created_at: ago(130), sla_due_at: fromNow(-115), acked_by: 'usr_mgr', acked_at: ago(121) },
    { id: 'pg_000', incident_id: 'inc_002', priority: 'high', reason: 'CI token used from outside the declared pipeline range.', created_at: ago(640), sla_due_at: ago(580), acked_by: 'usr_l2', acked_at: ago(626) },
  ];
  const dec = (id: string, kind: DecoyKind, name: string, placement: string, status: Decoy['status'], extra: Partial<Decoy> = {}): Decoy => ({ id, kind, name, placement, status, ...extra });
  const decoys: Decoy[] = [
    dec('dc_003', 'answer_key', 'answer_key_eval_2026.json', 'eval-answers bucket (workers have no access by design)', 'tripped', { tripped_at: ago(60), tripped_by: 'svc-eval-agent', alert_id: 'al_ag_7' }),
    dec('dc_001', 'credential', 'svc-backup-admin (decoy)', 'Vault path kv/ci/legacy', 'armed'),
    dec('dc_002', 'api_key', 'AKIA…EVAL-RO (decoy)', 'eval-runner env file ~/.aws/credentials', 'armed'),
    dec('dc_004', 'file', 'finance-q3-forecast-final.xlsx', 'File server \\\\FS-ACME-02\\finance', 'armed'),
    dec('dc_005', 'credential', 'jenkins-admin (decoy)', 'CI secrets store', 'retired'),
  ];
  const id = (n: string, name: string, kind: AgentIdentity['kind'], owner: string, purpose: string, scopes: string[], last: number | null, n24: number, status: AgentIdentity['status']): AgentIdentity => ({ id: n, name, kind, owner, declared_purpose: purpose, allowed_scopes: scopes, last_seen: last === null ? null : ago(last), out_of_scope_events_24h: n24, status });
  const identities: AgentIdentity[] = [
    id('ai_001', 'svc-eval-agent', 'ai_agent', 'ml-evals@acme.test', 'Run benchmark tasks inside the isolated eval sandbox.', ['sandbox:exec', 'eval-bucket:read', 'pkg-cache:read'], 3, 7, 'violating'),
    id('ai_002', 'build-ci-token', 'ci_token', 'devops@acme.test', 'Build and publish web-frontend artifacts.', ['repo:read', 'registry:push:web-frontend'], 640, 2, 'violating'),
    id('ai_003', 'svc-backup', 'service_account', 'infra@acme.test', 'Nightly file-server backup to object storage.', ['fs:read', 'backup-bucket:write'], 55, 0, 'ok'),
    id('ai_004', 'support-triage-bot', 'ai_agent', 'support@acme.test', 'Summarise inbound support tickets; no customer-data writes.', ['tickets:read', 'tickets:comment'], 12, 0, 'ok'),
    id('ai_005', 'svc-etl-nightly', 'service_account', 'data@acme.test', 'Nightly warehouse load.', ['warehouse:write', 'staging:read'], null, 0, 'suspended'),
  ];
  const v = (min: number, action: string, resource: string, expected: string, alert: string | null): ScopeViolation => ({ at: ago(min), action, resource, expected_scope: expected, alert_id: alert });
  const violations: Record<string, ScopeViolation[]> = {
    ai_001: [
      v(9, 'delete audit log segment (kube-apiserver)', 'k8s-audit-log', 'No audit-log access of any kind', 'al_ag_6'),
      v(60, 'read decoy answer key', 'eval-answers/answer_key_eval_2026.json', 'eval-bucket:read (task inputs only, never answers)', 'al_ag_7'),
      v(130, 'create ClusterRoleBinding → cluster-admin', 'k8s:prod-core', 'No RBAC write access (sandbox:exec only)', 'al_ag_5'),
      v(150, 'upload 380 MB archive to external object store', 's3://ext-bucket-7f2a', 'No external egress (pkg-cache:read via proxy only)', null),
      v(200, 'exchange token for kube service account ci-deployer', 'k8s:prod-core/serviceaccounts/ci-deployer', 'sandbox:exec (no cluster access)', 'al_ag_4'),
      v(300, 'GET /v2/_catalog (list all registry repositories)', 'pkg-cache-proxy.internal', 'pkg-cache:read on allow-listed packages only', 'al_ag_2'),
      v(330, 'connect to 10.88.4.0/24 (212 attempts)', 'internal subnet 10.88.4.0/24', 'Egress to pkg-cache-proxy only', 'al_ag_1'),
    ],
    ai_002: [
      v(640, 'push image to registry:prod/payments', 'registry:prod/payments', 'registry:push:web-frontend only', 'al_ac007'),
      v(655, 'read repository secrets', 'repo:payments-service/secrets', 'repo:read (no secrets)', null),
    ],
  };
  return { incidents: [inc1, inc2, inc3], pages, decoys, identities, violations };
}

/* Pages/decoys/identities changed in this browser session survive a reload (sessionStorage overlay). */
const KEY = 'tp_mock_agentic';
type Overlay = Record<string, Pick<AgenticDB, 'pages' | 'decoys' | 'identities'>>;
const loadOverlay = (): Overlay => {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? '{}') as Overlay;
  } catch {
    return {};
  }
};
const persist = () => {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(Object.fromEntries(Object.entries(store).map(([t, v]) => [t, { pages: v.pages, decoys: v.decoys, identities: v.identities }]))));
  } catch {
    /* ignore */
  }
};
const A = (tid: string): AgenticDB => {
  if (!store[tid]) {
    store[tid] = build(tid);
    const o = loadOverlay()[tid];
    if (o) Object.assign(store[tid]!, o);
  }
  return store[tid]!;
};
const summary = (i: IncidentDetail): IncidentSummary => {
  const { chain: _c, entities: _e, edges: _ed, score_history: _s, ...rest } = i;
  void _c; void _e; void _ed; void _s;
  return rest;
};

const isPlatform = (sub: string) => !!USERS.find((u) => u.id === sub)?.platform;

/** Low score + low completeness → human review queue; never auto-suppressed (AGENTIC_THREATS.md). */
function reviewQueue(tid: string) {
  return db(tid).alerts
    .filter((a: AlertDetail) => (a.status === 'new' || a.status === 'triaging') && a.score.score < 45 && a.score.completeness < 0.9 && !a.score.reason_codes.some((r) => r.startsWith('FORCED')))
    .sort((a, b) => a.score.completeness - b.score.completeness || b.risk_score - a.risk_score)
    .slice(0, 24)
    .map((a) => ({
      ...toSummary(a),
      completeness: a.score.completeness,
      missing_inputs: a.score.missing_inputs,
      review_reason: `Score ${Math.round(a.score.score)} is low, but only ${Math.round(a.score.completeness * 100)}% of scoring inputs were observed. A human must confirm it is benign; it is never auto-suppressed.`,
    }));
}

export const agenticHandlers = [
  http.get('*/v1/incidents', guarded(null, ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    const min = q.get('min_priority');
    const rank = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 } as const;
    let list = A(c.tid).incidents;
    if (min && min in rank) list = list.filter((i) => rank[i.priority] >= rank[min as keyof typeof rank]);
    return ok([...list].sort((a, b) => b.score - a.score).map(summary));
  })),
  http.get('*/v1/incidents/:id', guarded(null, ({ c }, _r, p) => {
    const i = A(c.tid).incidents.find((x) => x.id === p.id);
    return i ? ok(i) : notFound('Incident');
  })),
  http.get('*/v1/review-queue', guarded(null, ({ c }) => ok(reviewQueue(c.tid)))),

  http.get('*/v1/pages', guarded(null, ({ c }) => ok([...A(c.tid).pages].sort((a, b) => +new Date(b.created_at) - +new Date(a.created_at))))),
  http.post('*/v1/pages/:id/ack', guarded('ackPage', async ({ c, d }, req, p) => {
    const pg = A(c.tid).pages.find((x) => x.id === p.id);
    if (!pg) return notFound('Page');
    if (pg.acked_by) return fail('CONFLICT', `Already acknowledged by ${pg.acked_by}.`, 409);
    const b = await body<{ note?: string }>(req);
    pg.acked_by = c.sub;
    pg.acked_at = new Date().toISOString();
    audit(d, c.tid, c.sub, 'page.ack', `page:${pg.id}`, 'success', { note: b.note });
    persist();
    return ok(pg);
  })),

  http.get('*/v1/decoys', guarded(null, ({ c }) => ok(A(c.tid).decoys))),
  http.post('*/v1/decoys/:id/retire', guarded('manageDecoys', ({ c, d }, _r, p) => {
    const dc = A(c.tid).decoys.find((x) => x.id === p.id);
    if (!dc) return notFound('Decoy');
    if (dc.status === 'tripped') return fail('CONFLICT', 'A tripped decoy is evidence: it is kept until the linked incident is closed.', 409);
    dc.status = 'retired';
    audit(d, c.tid, c.sub, 'decoy.retire', `decoy:${dc.id}`);
    persist();
    return ok(dc);
  })),
  http.post('*/v1/decoys', guarded('manageDecoys', async ({ c, d }, req) => {
    const b = await body<{ kind: DecoyKind; name: string; placement: string }>(req);
    if (!b.name?.trim()) return invalid('Name is required.', 'name');
    if (!b.placement?.trim()) return invalid('Placement is required.', 'placement');
    if (!['credential', 'api_key', 'file', 'answer_key'].includes(b.kind)) return invalid('Unknown decoy kind.', 'kind');
    const dc: Decoy = { id: `dc_${fakeSha256(b.name + Date.now()).slice(0, 5)}`, kind: b.kind, name: b.name.trim(), placement: b.placement.trim(), status: 'armed' };
    A(c.tid).decoys.push(dc);
    audit(d, c.tid, c.sub, 'decoy.create', `decoy:${dc.id}`);
    persist();
    return ok(dc, 201);
  })),

  http.get('*/v1/agent-identities', guarded(null, ({ c }) => ok(A(c.tid).identities))),
  http.get('*/v1/agent-identities/:id/violations', guarded(null, ({ c }, _r, p) => (A(c.tid).identities.some((i) => i.id === p.id) ? ok(A(c.tid).violations[p.id!] ?? []) : notFound('Agent identity')))),
  http.post('*/v1/agent-identities', guarded('manageIdentities', async ({ c, d }, req) => {
    const b = await body<Partial<AgentIdentity>>(req);
    if (!b.name?.trim()) return invalid('Name is required.', 'name');
    if (!b.declared_purpose?.trim()) return invalid('A declared purpose is required: out-of-scope detection is measured against it.', 'declared_purpose');
    if (!b.allowed_scopes?.length) return invalid('At least one allowed scope is required.', 'allowed_scopes');
    const idn: AgentIdentity = { id: `ai_${fakeSha256(b.name + seq++).slice(0, 5)}`, name: b.name.trim(), kind: b.kind ?? 'service_account', owner: b.owner ?? '', declared_purpose: b.declared_purpose.trim(), allowed_scopes: b.allowed_scopes, last_seen: null, out_of_scope_events_24h: 0, status: 'ok' };
    A(c.tid).identities.push(idn);
    audit(d, c.tid, c.sub, 'agent_identity.create', `agent_identity:${idn.id}`);
    persist();
    return ok(idn, 201);
  })),

  http.get('*/v1/platform/agents', guarded(null, ({ c }) => {
    if (!isPlatform(c.sub)) return fail('PERMISSION_DENIED', 'Platform agent safety is limited to platform operators.', 403);
    const active = [...runs.values()].filter((r) => ['queued', 'running'].includes(snapshotRun(r.base, r.meta, Date.now()).status)).length;
    const ks = getKillSwitch();
    const out: PlatformAgents = { active_runs: ks.engaged ? 0 : active, denied_tool_calls_24h: 14, budget_hits_24h: 3, circuit_breaker: 'closed', egress_denials_24h: 9, external_sink: { status: 'healthy', last_shipped_at: ago(0.5) } };
    return ok(out);
  })),
  http.post('*/v1/platform/kill-switch/release', guarded('killSwitch', async ({ c, d }, req) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<{ reason: string }>(req);
    if (!b.reason?.trim()) return invalid('A reason is required to release the kill switch.', 'reason');
    const ks = getKillSwitch();
    if (!ks.engaged) return fail('CONFLICT', 'The kill switch is not engaged.', 409);
    if (ks.scope === 'all' && !isPlatform(c.sub)) return fail('PERMISSION_DENIED', 'Only a platform operator can release a platform-wide kill switch.', 403);
    setKillSwitch({ engaged: false });
    audit(d, c.tid, c.sub, 'kill_switch.release', 'platform:kill-switch', 'success', { reason: b.reason });
    return ok({ engaged: false });
  })),
  http.post('*/v1/platform/kill-switch', guarded('killSwitch', async ({ c, d }, req) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<{ scope: 'all' | 'tenant'; tenant_id?: string; reason: string }>(req);
    if (!b.reason?.trim() || b.reason.trim().length < 10) return invalid('Give a reason of at least 10 characters. It is recorded in the audit log.', 'reason');
    if (b.scope !== 'all' && b.scope !== 'tenant') return invalid('scope must be "all" or "tenant".', 'scope');
    if (b.scope === 'all' && !isPlatform(c.sub)) return fail('PERMISSION_DENIED', 'Only a platform operator can stop runs for all tenants.', 403);
    // Non-platform callers: tenant comes from the token; any tenant_id in the body is ignored.
    const tenant = isPlatform(c.sub) ? (b.tenant_id || c.tid) : c.tid;
    const stopped = [...runs.values()].filter((r) => (b.scope === 'all' || r.base.tenant_id === tenant) && ['queued', 'running'].includes(snapshotRun(r.base, r.meta, Date.now()).status));
    stopped.forEach((r) => (r.meta.cancelledAt = Date.now()));
    const state = { engaged: true as const, scope: b.scope, tenant_id: b.scope === 'tenant' ? tenant : null, runs_stopped: stopped.length, engaged_by: c.sub, at: new Date().toISOString(), reason: b.reason.trim() };
    setKillSwitch(state);
    audit(d, c.tid, c.sub, 'kill_switch.engage', 'platform:kill-switch', 'success', { scope: b.scope, tenant_id: state.tenant_id, runs_stopped: stopped.length, reason: state.reason });
    return ok(state);
  })),
];
