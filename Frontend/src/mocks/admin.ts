/**
 * Phase 4 mocks (docs/contracts/api.md "Phase 4"): OIDC + PKCE (with a same-origin mock IdP), refresh/logout,
 * users & roles, SCIM tokens, notification channels, audit sink, retention, exports, metering, connector
 * manifests + backfill, Sigma detection rules with two-person promotion.
 * Secrets (channel secrets, SCIM tokens after creation) are never returned.
 */
import { http, HttpResponse } from 'msw';
import type {
  AdminUser,
  AuditSink,
  ConnectorJob,
  NetworkLabelEntry,
  NetworkLabels,
  ChannelEvent,
  DataExport,
  DetectionRule,
  NotificationChannel,
  NotificationDelivery,
  RetentionClass,
  RetentionSettings,
  Role,
  ScimToken,
} from '@/api/types';
import { CHANNEL_EVENTS, RETENTION_CLASSES } from '@/api/types';
import { PORTAL_COMMENTS, REFRESH_KEY, audit, body, db, fail, guarded, hasReauth, invalid, issueReauthToken, mintToken, notFound, ok, reauthRequired, setRefresh } from './core';
import { TENANTS, USERS, ago, fakeSha256 } from './seed-data';

let seq = 0;
const id = (p: string) => `${p}_${fakeSha256(p + Date.now() + seq++).slice(0, 10)}`;
const now = () => new Date().toISOString();

/* ------------------------------------------------------------------ OIDC */
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha256b64url = async (v: string) => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v))));
type CodeRec = { sub: string; challenge: string; redirect_uri: string; exp: number; used: boolean };
/** Issued codes survive the full-page redirect (and the re-auth popup): kept in localStorage, not module memory. */
const CODES_KEY = 'tp_mock_oidc_codes';
const codes = {
  all(): Record<string, CodeRec> {
    try {
      return JSON.parse(localStorage.getItem(CODES_KEY) ?? '{}') as Record<string, CodeRec>;
    } catch {
      return {};
    }
  },
  get(code: string): CodeRec | undefined {
    return codes.all()[code];
  },
  set(code: string, v: CodeRec) {
    const live = Object.fromEntries(Object.entries(codes.all()).filter(([, x]) => x.exp > Date.now()));
    localStorage.setItem(CODES_KEY, JSON.stringify({ ...live, [code]: v }));
  },
  use(code: string) {
    const c = codes.get(code);
    if (c) codes.set(code, { ...c, used: true });
  },
};
const localLogin = () => {
  try {
    return localStorage.getItem('tp_mock_local_login') !== '0';
  } catch {
    return true;
  }
};
const publicUser = (u: (typeof USERS)[number]) => ({ id: u.id, email: u.email, display_name: u.display_name, role: u.role, ...(u.platform ? { platform: true } : {}) });

/* ------------------------------------------------------------------ network labels (mirrors Backend/api network_labels.normalize_entries) */
const LABELS = ['shared_egress', 'authorized_scanner'];
function normalizeLabels(raw: NetworkLabelEntry[]): { entries: NetworkLabelEntry[] } | { error: string } {
  if (raw.length > 200) return { error: 'at most 200 entries' };
  const seen = new Set<string>();
  const out: NetworkLabelEntry[] = [];
  for (const [i, e] of raw.entries()) {
    const where = `entries[${i}]`;
    if (!LABELS.includes(e.label)) return { error: `${where}.label must be one of ${LABELS.join(', ')}` };
    const m = /^(?:(\d{1,3}(?:\.\d{1,3}){3})|([0-9a-fA-F:]*:[0-9a-fA-F:.]*))(?:\/(\d{1,3}))?$/.exec(String(e.cidr ?? '').trim());
    const v4 = m?.[1]?.split('.').map(Number);
    if (!m || (v4 && v4.some((n) => n > 255)) || (m[3] !== undefined && Number(m[3]) > (v4 ? 32 : 128))) return { error: `${where}.cidr is not an address or CIDR` };
    const len = m[3] === undefined ? (v4 ? 32 : 128) : Number(m[3]);
    if (len < (v4 ? 16 : 48)) return { error: `${where}.cidr is too wide: the widest accepted range is /16 (IPv4) or /48 (IPv6)` };
    const cidr = `${(m[1] ?? m[2]!).toLowerCase()}/${len}`;
    const key = `${cidr}|${e.label}`;
    if (seen.has(key)) return { error: `${where} duplicates ${cidr} / ${e.label}` };
    seen.add(key);
    if (e.expires_at && +new Date(e.expires_at) <= Date.now()) return { error: `${where}.expires_at must be in the future` };
    out.push({ cidr, label: e.label, note: e.note ?? null, expires_at: e.expires_at ?? null });
  }
  return { entries: out };
}

/* ------------------------------------------------------------------ per-tenant admin state */
interface P4 {
  users: AdminUser[];
  scim: (ScimToken & { hash: string })[];
  channels: NotificationChannel[];
  secrets: Record<string, Record<string, string>>; // channel id -> secret fields (never returned)
  deliveries: NotificationDelivery[];
  sink: AuditSink;
  networkLabels: NetworkLabels;
  retention: RetentionSettings;
  exports: (DataExport & { startedAt: number })[];
  backfills: (ConnectorJob & { startedAt: number })[];
  rules: DetectionRule[];
  retentionRuns: RunRec[];
}
const store: Record<string, P4> = {};
const SECRET_FIELDS: Record<string, string[]> = { webhook: ['secret'], email: ['smtp_password'], slack: ['webhook_url'] };

const SAMPLE_RULE = `title: Encoded PowerShell command line
id: 5f3c8f2e-2b0a-4f67-9a63-1c1d3c4b8a11
status: experimental
description: Detects PowerShell started with an encoded command.
author: TriagePilot sample
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
    CommandLine|contains: ' -enc'
  condition: selection
level: high
license: DRL-1.1`;

function parseSigma(yaml: string): { title?: string; sigma_id?: string; techniques: string[]; license: string; error?: string } {
  const get = (k: string) => new RegExp(`^${k}:\\s*(.+)$`, 'm').exec(yaml)?.[1]?.trim().replace(/^['"]|['"]$/g, '');
  if (!/^detection:/m.test(yaml)) return { techniques: [], license: '', error: 'Sigma rule has no detection section.' };
  if (!/condition:/m.test(yaml)) return { techniques: [], license: '', error: 'detection.condition is required.' };
  const techniques = [...yaml.matchAll(/attack\.(t\d{4}(?:\.\d{3})?)/gi)].map((m) => m[1]!.toUpperCase());
  return { title: get('title'), sigma_id: get('id'), techniques: [...new Set(techniques)], license: get('license') ?? 'unspecified' };
}

function build(tid: string): P4 {
  const users: AdminUser[] = USERS.filter((u) => u.tenant_ids.includes(tid)).map((u, i) => ({
    id: u.id, email: u.email, display_name: u.display_name, role: u.role, status: 'active', source: u.role === 'admin' ? 'local' : i % 2 ? 'oidc' : 'scim', last_login_at: ago(30 + i * 90), created_at: ago(60 * 24 * (30 + i)),
  }));
  const sampleParsed = parseSigma(SAMPLE_RULE);
  return {
    users,
    scim: [{ id: 'scim_1', last4: 'q7Rk', created_at: ago(60 * 24 * 12), created_by: 'usr_admin', hash: 'x', revoked_at: null }],
    channels: [
      { id: 'ch_oncall', kind: 'webhook', name: 'On-call bridge (PagerDuty-style)', config: { url: 'https://hooks.example.test/oncall', secret_set: true }, enabled: true, events: ['page.created', 'page.unacked_sla', 'incident.critical'], last_delivery: { at: ago(42), status: 'delivered', http_status: 200 } },
      { id: 'ch_soc_mail', kind: 'email', name: 'SOC leads mailbox', config: { to: ['soc-leads@acme.test'], smtp_password_set: false }, enabled: true, events: ['report.ready', 'connector.failing'], last_delivery: null },
    ],
    secrets: { ch_oncall: { secret: 'whsec_mock_oncall' } },
    deliveries: [
      { id: 'dl_1', channel_id: 'ch_oncall', event: 'page.created', at: ago(42), status: 'delivered', attempts: 1, http_status: 200 },
      { id: 'dl_2', channel_id: 'ch_oncall', event: 'incident.critical', at: ago(130), status: 'delivered', attempts: 2, http_status: 200 },
      { id: 'dl_3', channel_id: 'ch_oncall', event: 'page.unacked_sla', at: ago(300), status: 'failed', attempts: 5, http_status: 503, error: 'upstream returned 503 after 5 attempts' },
    ],
    sink: { kind: 'syslog', config: { host: 'siem.acme.internal', port: 6514, protocol: 'tls' }, enabled: true, last_shipped_at: ago(1), lag_events: 3, status: 'ok' },
    networkLabels: {
      tenant_id: tid,
      // Acme's risk policy has the spray signal; the other tenants do not (so the "no effect yet" note is demoable)
      pack_enabled: tid === 'tnt_acme',
      version: tid === 'tnt_acme' ? 3 : 0,
      updated_by: tid === 'tnt_acme' ? 'usr_admin' : null,
      updated_at: tid === 'tnt_acme' ? ago(60 * 24 * 2) : null,
      entries: tid === 'tnt_acme' ? [
        { cidr: '203.0.113.0/24', label: 'shared_egress', note: 'HQ NAT gateway', expires_at: null },
        { cidr: '198.51.100.17/32', label: 'authorized_scanner', note: 'Quarterly vulnerability scan', expires_at: new Date(Date.now() + 60 * 24 * 3600_000).toISOString() },
        { cidr: '2001:db8:10::/48', label: 'shared_egress', note: 'VPN concentrator', expires_at: null },
      ] : [],
    },
    retention: { days: { raw_events: 30, normalized_events: 90, embeddings: 90, model_traces: 30, cases: 730, audit: 2555, exports: 14 }, updated_at: ago(60 * 24 * 3), updated_by: 'usr_admin' },
    exports: [],
    backfills: [],
    retentionRuns: [],
    rules: [
      { id: 'rule_ps_enc', title: sampleParsed.title!, sigma_id: sampleParsed.sigma_id!, status: 'production', version: 3, techniques: sampleParsed.techniques, source: 'SigmaHQ (adapted)', license: 'DRL-1.1', fixtures: [{ name: 'powershell_encoded.json', expect: 'match' }, { name: 'powershell_benign.json', expect: 'no_match' }], last_test: { passed: true, at: ago(60 * 26), results: [{ fixture: 'powershell_encoded.json', passed: true }, { fixture: 'powershell_benign.json', passed: true }] }, yaml: SAMPLE_RULE, created_by: 'usr_l2', promotion: null, promoted_by: 'usr_mgr' },
    ],
  };
}
const S = (tid: string) => (store[tid] ??= build(tid));
const maskChannel = (c: NotificationChannel): NotificationChannel => c; // stored masked already
const pct = (startedAt: number, ms: number) => Math.min(100, Math.round(((Date.now() - startedAt) / ms) * 100));

/* ------------------------------------------------------------------ connector manifests */
/** Same shape as the API's GET /v1/connector-types (captured from the dev API on 2026-10-29; the UI normalises it). */
const POLL_FIELDS = [
  { name: 'verify_tls', label: 'Verify TLS certificate', type: 'boolean', required: false, default: true },
  { name: 'poll_enabled', label: 'Poll this source', type: 'boolean', required: false, default: true, help: 'Turn off to keep the connector for pushed events only.' },
  { name: 'poll_interval_s', label: 'Poll interval (seconds)', type: 'integer', required: false, default: 60, min: 15, max: 3600 },
  { name: 'lookback_s', label: 'First-run look-back (seconds)', type: 'integer', required: false, default: 3600, min: 60, max: 2592000 },
  { name: 'page_size', label: 'Page size', type: 'integer', required: false, default: 200, min: 1, max: 1000 },
  { name: 'max_pages', label: 'Pages per poll', type: 'integer', required: false, default: 10, min: 1, max: 200 },
];
const RETRY = 'Exponential backoff 30 s, 60 s, 120 s ... capped at 15 min; 429 honours Retry-After; a rejected credential stops polling until it is changed.';
export const CONNECTOR_TYPES: Record<string, unknown>[] = [
  {
    type: 'wazuh', version: '1.1', title: 'Wazuh', category: 'siem',
    description: 'Reads alerts from the Wazuh indexer (OpenSearch). The Wazuh manager API does not serve alerts, so the connector queries the wazuh-alerts index.',
    capabilities: ['poll', 'backfill', 'push'],
    required_scopes: ['read on the wazuh-alerts-* index'],
    fields_collected: ['rule id/level/description/groups/mitre', 'agent id/name/ip', 'data.* (source IPs, users, process, file)', 'full_log (clipped)', 'timestamps'],
    egress_destinations: ['customer Wazuh indexer'],
    supported_versions: ['Wazuh 4.3 - 4.14 (indexer / OpenSearch 2.x)'],
    supported_actions: [],
    rate_limit: 'One query per page; at most page_size x max_pages documents per poll (defaults 200 x 10 per 60 s). 429 is honoured.',
    retry_policy: RETRY,
    licensing_note: 'Wazuh is GPLv2/Apache-2.0 open source; reading your own indexer needs no licence. No Wazuh code is redistributed.',
    data_classification: 'internal',
    known_limitations: ['Alerts are read-only; no response actions', 'Self-signed lab certificates need verify_tls=false (refused in prod)'],
    secret: { label: 'Indexer credentials', format: 'user:password (a read-only role on wazuh-alerts-*)' },
    config_fields: [
      { name: 'base_url', label: 'Wazuh indexer URL', type: 'url', required: true, help: 'e.g. https://wazuh-indexer.corp.internal:9200' },
      { name: 'index', label: 'Alert index pattern', type: 'string', required: false, default: 'wazuh-alerts-*' },
      { name: 'auth', label: 'Authentication', type: 'enum', required: false, default: 'basic', options: ['basic', 'bearer', 'api_key'] },
      ...POLL_FIELDS,
    ],
  },
  {
    type: 'elastic', version: '1.1', title: 'Elastic Security', category: 'siem',
    description: 'Reads detection alerts from Elastic Security through Kibana (or directly from Elasticsearch).',
    capabilities: ['poll', 'backfill', 'push'],
    required_scopes: ['read on .alerts-security.alerts-* (or the Kibana detection engine privilege)'],
    fields_collected: ['rule name/severity/risk score/threat', 'host, user, source/destination', 'process and file fields', 'timestamps'],
    egress_destinations: ['customer Kibana or Elasticsearch'],
    supported_versions: ['Elastic Stack 8.x'],
    supported_actions: [],
    rate_limit: 'One query per page; at most page_size x max_pages documents per poll.',
    retry_policy: RETRY,
    licensing_note: 'Reading your own cluster through its API needs no additional licence. No Elastic code is redistributed.',
    data_classification: 'internal',
    known_limitations: ['Alerts are read-only; no response actions'],
    secret: { label: 'API key (or user:password)', format: "the base64 'encoded' API key from Kibana (auth=api_key), or user:password (auth=basic)" },
    config_fields: [
      { name: 'base_url', label: 'Kibana (or Elasticsearch) URL', type: 'url', required: true },
      { name: 'api', label: 'Read through', type: 'enum', required: false, default: 'kibana', options: ['kibana', 'elasticsearch'] },
      { name: 'space', label: 'Kibana space', type: 'string', required: false, default: 'default' },
      { name: 'index', label: 'Alerts index (elasticsearch mode)', type: 'string', required: false, default: '.alerts-security.alerts-*' },
      { name: 'auth', label: 'Authentication', type: 'enum', required: false, default: 'api_key', options: ['api_key', 'basic', 'bearer'] },
      ...POLL_FIELDS,
    ],
  },
  {
    type: 'webhook', version: '1.0', title: 'Generic webhook intake', category: 'custom',
    description: 'Accepts pushed events at /v1/ingest/events (HMAC-signed).',
    capabilities: ['push'], required_scopes: [], fields_collected: ['whatever the sender posts (normalised; unknown fields kept)'], egress_destinations: [], supported_versions: ['n/a'], supported_actions: [],
    licensing_note: 'No third-party licence.', known_limitations: [], secret: null, config_fields: [],
  },
  {
    type: 'webhook_action', version: '1.0', title: 'SOAR / EDR bridge (webhook action)', category: 'response',
    description: 'Posts signed action requests to your SOAR/EDR bridge; success is reported only after its signed callback.',
    capabilities: ['actions', 'callback'], required_scopes: ['Bridge endpoint that can call back POST /v1/action-callbacks/{token}'],
    fields_collected: ['action request (type, target, rationale, approvals)'], egress_destinations: ['your bridge URL'], supported_versions: ['n/a'],
    supported_actions: ['isolate_host', 'disable_account', 'block_ip'], licensing_note: 'No third-party licence.', known_limitations: ['Never reports success without the signed callback'],
    secret: { label: 'Signing secret', format: 'a long random string shared with the bridge (HMAC-SHA256)' },
    config_fields: [
      { name: 'url', label: 'Bridge URL', type: 'url', required: true },
      { name: 'supported_actions', label: 'Actions this bridge accepts', type: 'multi', required: false, default: ['isolate_host', 'disable_account', 'block_ip'], options: ['isolate_host', 'disable_account', 'block_ip'] },
      { name: 'callback_ttl_s', label: 'Callback deadline (seconds)', type: 'integer', required: false, default: 900, min: 30, max: 86400 },
      { name: 'timeout_s', label: 'Request timeout (seconds)', type: 'integer', required: false, default: 10, min: 1, max: 60 },
    ],
  },
  // ticketing (Connectors-MCP/connectors/tp_connectors/ticketing.py, abridged)
  {
    type: 'jira', version: '1.0', title: 'Jira Cloud', category: 'ticketing',
    description: 'Opens a Jira issue for a case (on creation, escalation or an approved create_ticket action), stores its key and link on the case, adds case updates as comments and can move the issue through a workflow transition when the case closes.',
    capabilities: ['actions', 'tickets'], supported_actions: ['create_ticket'],
    required_scopes: ['Jira project permissions: Browse projects, Create issues, Add comments, Transition issues'],
    fields_collected: ['sent, not collected: case title, severity, status, case id and console link'], egress_destinations: ['customer Jira Cloud site (https://<site>.atlassian.net)'],
    supported_versions: ['Jira Cloud platform REST API v3'], rate_limit: 'One request per delivery. 429 and Retry-After are honoured.',
    retry_policy: 'Queued deliveries, at most 6 attempts with backoff; 401/403/404/400/422 are final at once.', licensing_note: 'Uses your Jira site and your licences; no Atlassian code is redistributed.',
    known_limitations: ['Jira Server / Data Center (REST v2) is not supported'],
    secret: { label: 'API token', format: 'email:api_token (auth=basic, an Atlassian account API token) or an OAuth 2.0 access token (auth=bearer)' },
    config_fields: [
      { name: 'base_url', label: 'Jira site URL', type: 'url', required: true, help: 'e.g. https://acme.atlassian.net' },
      { name: 'project_key', label: 'Project key', type: 'string', required: true, help: 'e.g. SEC' },
      { name: 'issue_type', label: 'Issue type', type: 'string', required: false, default: 'Task' },
      { name: 'auth', label: 'Authentication', type: 'enum', required: false, default: 'basic', options: ['basic', 'bearer'] },
      { name: 'on_case_created', label: 'Open a ticket when a case is created', type: 'boolean', required: false, default: true },
      { name: 'min_severity', label: 'Lowest case severity that opens a ticket automatically', type: 'enum', required: false, default: 'high', options: ['informational', 'low', 'medium', 'high', 'critical'] },
      { name: 'sync_comments', label: 'Copy analyst comments to the ticket', type: 'boolean', required: false, default: false, help: 'Off by default: comments may hold details the ticket audience should not see.' },
    ],
  },
  {
    type: 'servicenow', version: '1.0', title: 'ServiceNow', category: 'ticketing',
    description: 'Creates a ServiceNow record (an incident by default) for a case through the Table API, stores its number and link on the case, adds case updates as work notes and can resolve the record when the case closes.',
    capabilities: ['actions', 'tickets'], supported_actions: ['create_ticket'],
    required_scopes: ['A user with create/write on the target table (e.g. itil for incident)'],
    fields_collected: ['sent, not collected: case title, severity, status, case id and console link'], egress_destinations: ['customer ServiceNow instance (https://<instance>.service-now.com)'],
    supported_versions: ['ServiceNow Table API (/api/now/table), current releases'], rate_limit: 'One request per delivery. 429 + Retry-After is honoured.',
    retry_policy: 'Queued deliveries, at most 6 attempts with backoff; 401/403/404/400/422 are final at once.', licensing_note: 'Uses your ServiceNow instance and your licences.',
    known_limitations: ['OAuth token refresh is not performed: a bearer token must be rotated before it expires'],
    secret: { label: 'Credentials', format: 'user:password (auth=basic, an integration user) or an OAuth access token (auth=bearer)' },
    config_fields: [
      { name: 'base_url', label: 'Instance URL', type: 'url', required: true, help: 'e.g. https://acme.service-now.com' },
      { name: 'table', label: 'Table', type: 'string', required: false, default: 'incident' },
      { name: 'auth', label: 'Authentication', type: 'enum', required: false, default: 'basic', options: ['basic', 'bearer'] },
      { name: 'resolve_on_close', label: 'Resolve the record when the case closes', type: 'boolean', required: false, default: false },
    ],
  },
];

/* ------------------------------------------------------------------ handlers */
export const p4Handlers = [
  // auth
  http.get('*/v1/auth/oidc/config', () =>
    ok({
      enabled: true,
      issuer: `${location.origin}/mock-idp`,
      client_id: 'triagepilot-web',
      scopes: 'openid profile email groups',
      redirect_uri: null,
      local_login_enabled: localLogin(),
      authorization_endpoint: `${location.origin}/mock-idp/authorize`,
      end_session_endpoint: null,
    })),
  http.get('*/mock-idp/.well-known/openid-configuration', () => HttpResponse.json({ issuer: `${location.origin}/mock-idp`, authorization_endpoint: `${location.origin}/mock-idp/authorize`, token_endpoint: `${location.origin}/mock-idp/token` })),
  http.post('*/mock-idp/code', async ({ request }) => {
    const b = await body<{ email: string; password: string; challenge: string; method: string; redirect_uri: string }>(request);
    const u = USERS.find((x) => x.email === b.email && x.password === b.password);
    if (!u) return HttpResponse.json({ error: 'Invalid credentials at the identity provider.' }, { status: 401 });
    if (b.method !== 'S256' || !b.challenge) return HttpResponse.json({ error: 'PKCE S256 is required.' }, { status: 400 });
    const code = `code_${fakeSha256(u.id + Date.now() + seq++).slice(0, 24)}`;
    codes.set(code, { sub: u.id, challenge: b.challenge, redirect_uri: b.redirect_uri, exp: Date.now() + 60_000, used: false });
    return HttpResponse.json({ code });
  }),
  http.post('*/v1/auth/oidc/callback', async ({ request }) => {
    const b = await body<{ code: string; code_verifier: string; redirect_uri: string }>(request);
    const c = codes.get(b.code);
    if (!c || c.used || c.exp < Date.now()) return fail('AUTHENTICATION_REQUIRED', 'The authorization code is invalid, expired or already used.', 401);
    codes.use(b.code);
    if (c.redirect_uri !== b.redirect_uri) return fail('AUTHENTICATION_REQUIRED', 'redirect_uri does not match the authorization request.', 401);
    if ((await sha256b64url(b.code_verifier ?? '')) !== c.challenge) return fail('AUTHENTICATION_REQUIRED', 'PKCE verification failed (code_verifier does not match the challenge).', 401);
    const u = USERS.find((x) => x.id === c.sub)!;
    const tid = u.tenant_ids[0]!;
    setRefresh({ sub: u.id, tid, role: u.role, oidc: true });
    audit(db(tid), tid, u.id, 'auth.login.oidc', `user:${u.id}`);
    return ok({ token: mintToken({ sub: u.id, tid, role: u.role }), user: publicUser(u), tenants: u.tenant_ids.map((t) => TENANTS[t]!) });
  }),
  // OIDC reauth: a prompt=login code (fresh auth_time) for a reauth token
  http.post('*/v1/auth/oidc/reauth', async ({ request }) => {
    const b = await body<{ code: string; code_verifier: string; redirect_uri: string }>(request);
    const c = codes.get(b.code);
    if (!c || c.used || c.exp < Date.now() || (await sha256b64url(b.code_verifier ?? '')) !== c.challenge) return fail('AUTHENTICATION_REQUIRED', 'Sign-in with your identity provider failed', 401);
    codes.use(b.code);
    return ok(issueReauthToken(c.sub));
  }),
  http.post('*/v1/auth/refresh', () => {
    let r: { sub: string; tid: string; role: Role } | null = null;
    try {
      r = JSON.parse(localStorage.getItem(REFRESH_KEY) ?? 'null');
    } catch {
      r = null;
    }
    if (!r) return fail('AUTHENTICATION_REQUIRED', 'Invalid or expired session', 401);
    setRefresh(r); // rotate
    const u = USERS.find((x) => x.id === r!.sub);
    if (!u) return fail('AUTHENTICATION_REQUIRED', 'Invalid or expired session', 401);
    return ok({ token: mintToken({ sub: r.sub, tid: r.tid, role: r.role }), user: publicUser(u), tenants: u.tenant_ids.map((t) => TENANTS[t]!) });
  }),
  http.post('*/v1/auth/logout', () => {
    let fromOidc = false;
    try {
      fromOidc = !!(JSON.parse(localStorage.getItem(REFRESH_KEY) ?? 'null') as { oidc?: boolean } | null)?.oidc;
    } catch {
      fromOidc = false;
    }
    setRefresh(null);
    // RP-initiated logout: the mock IdP "ends its session" and returns straight to the login page.
    return ok({ ok: true, end_session_url: fromOidc ? `${location.origin}/login?signed_out=1` : null });
  }),

  // users & roles
  http.get('*/v1/admin/users', guarded('manageUsers', ({ c }) => ok(S(c.tid).users))),
  http.post('*/v1/admin/users', guarded('manageUsers', async ({ c, d }, req) => {
    const b = await body<{ email: string; display_name: string; role: Role }>(req);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email ?? '')) return invalid('A valid email is required.', 'email');
    if (b.role === 'admin' && !hasReauth(req, c.sub)) return reauthRequired();
    if (S(c.tid).users.some((u) => u.email === b.email.toLowerCase())) return fail('CONFLICT', 'A user with that email already exists.', 409, [{ reason: 'EMAIL_EXISTS' }]);
    const u: AdminUser = { id: id('usr'), email: b.email.toLowerCase(), display_name: b.display_name?.trim() || b.email, role: b.role ?? 'analyst_l1', status: 'active', source: 'local', last_login_at: null, created_at: now() };
    S(c.tid).users.push(u);
    audit(d, c.tid, c.sub, 'admin.user.create', `user:${u.id}`, 'success', { role: u.role });
    return ok(u, 201);
  })),
  http.patch('*/v1/admin/users/:id', guarded('manageUsers', async ({ c, d }, req, p) => {
    const st = S(c.tid);
    const u = st.users.find((x) => x.id === p.id);
    if (!u) return notFound('User');
    const b = await body<{ role?: Role; status?: 'active' | 'disabled' }>(req);
    if (b.role && b.role !== u.role && (b.role === 'admin' || u.role === 'admin') && !hasReauth(req, c.sub)) return reauthRequired();
    const demotes = b.role !== undefined && u.role === 'admin' && b.role !== 'admin';
    const disables = b.status === 'disabled' && u.status !== 'disabled';
    if (b.role && b.role !== u.role && (u.source === 'oidc' || u.source === 'scim')) return fail('CONFLICT', 'Role is managed by the identity provider', 409, [{ reason: 'IDP_MANAGED' }]);
    if (u.id === c.sub && (demotes || disables)) return fail('CONFLICT', disables ? 'You cannot disable your own account' : 'You cannot remove your own admin role', 409, [{ reason: 'SELF_CHANGE' }]);
    if (u.role === 'admin' && u.status === 'active' && (demotes || disables) && st.users.filter((x) => x.role === 'admin' && x.status === 'active').length <= 1) return fail('CONFLICT', 'The last active admin cannot be removed.', 409, [{ reason: 'LAST_ADMIN' }]);
    if (b.role) u.role = b.role;
    if (b.status) u.status = b.status;
    audit(d, c.tid, c.sub, 'admin.user.update', `user:${u.id}`, 'success', b as Record<string, unknown>);
    return ok(u);
  })),
  http.post('*/v1/admin/users/:id/sessions/revoke', guarded('manageUsers', ({ c, d }, _r, p) => {
    if (!S(c.tid).users.some((x) => x.id === p.id)) return notFound('User');
    audit(d, c.tid, c.sub, 'admin.user.sessions_revoke', `user:${p.id}`);
    return ok({ revoked: 2 });
  })),

  // SCIM tokens: the token is returned once, at creation
  http.get('*/v1/admin/scim/tokens', guarded('manageUsers', ({ c }) => ok(S(c.tid).scim.map(({ hash: _h, token: _t, ...t }) => (void _h, void _t, t))))),
  http.post('*/v1/admin/scim/tokens', guarded('manageUsers', async ({ c, d }, req) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<{ name?: string; default_role?: Role; allow_admin?: boolean }>(req);
    const token = `tpscim.${c.tid}.${fakeSha256(c.tid + Date.now() + seq++)}`;
    const t = { id: id('scm'), name: (b.name ?? '').trim(), default_role: b.default_role ?? 'analyst_l1', allow_admin: !!b.allow_admin, last4: token.slice(-4), created_at: now(), created_by: c.sub, last_used_at: null, revoked_at: null, hash: fakeSha256(token) };
    S(c.tid).scim.unshift(t);
    audit(d, c.tid, c.sub, 'admin.scim_token.create', `scim_token:${t.id}`, 'success', { last4: t.last4 });
    const { hash: _h, ...pub } = t;
    void _h;
    return ok({ ...pub, token }, 201);
  })),
  http.post('*/v1/admin/scim/tokens/:id/revoke', guarded('manageUsers', ({ c, d }, req, p) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const t = S(c.tid).scim.find((x) => x.id === p.id);
    if (!t) return notFound('SCIM token');
    t.revoked_at = now();
    audit(d, c.tid, c.sub, 'admin.scim_token.revoke', `scim_token:${t.id}`);
    const { hash: _h, ...pub } = t;
    void _h;
    return ok(pub);
  })),

  // notification channels (secret fields are write-only)
  http.get('*/v1/notification-channels', guarded('viewNotifications', ({ c }) => ok(S(c.tid).channels.map(maskChannel)))),
  http.post('*/v1/notification-channels', guarded('manageNotifications', async ({ c, d }, req) => {
    const b = await body<Partial<NotificationChannel>>(req);
    if (!['webhook', 'email', 'slack'].includes(b.kind ?? '')) return invalid('kind must be webhook, email or slack.', 'kind');
    if (!b.name?.trim()) return invalid('A name is required.', 'name');
    const events = (b.events ?? []).filter((e): e is ChannelEvent => (CHANNEL_EVENTS as readonly string[]).includes(e));
    const ch: NotificationChannel = { id: id('ch'), kind: b.kind!, name: b.name.trim(), config: {}, enabled: b.enabled ?? true, events, last_delivery: null };
    const r = applyConfig(c.tid, ch, b.config ?? {});
    if (r) return r;
    S(c.tid).channels.push(ch);
    audit(d, c.tid, c.sub, 'notification_channel.create', `notification_channel:${ch.id}`, 'success', { kind: ch.kind });
    return ok(ch, 201);
  })),
  http.patch('*/v1/notification-channels/:id', guarded('manageNotifications', async ({ c, d }, req, p) => {
    const ch = S(c.tid).channels.find((x) => x.id === p.id);
    if (!ch) return notFound('Notification channel');
    const b = await body<Partial<NotificationChannel>>(req);
    if (b.name !== undefined) ch.name = b.name.trim() || ch.name;
    if (b.enabled !== undefined) ch.enabled = b.enabled;
    if (b.events) ch.events = b.events.filter((e): e is ChannelEvent => (CHANNEL_EVENTS as readonly string[]).includes(e));
    if (b.config) {
      const r = applyConfig(c.tid, ch, b.config);
      if (r) return r;
    }
    audit(d, c.tid, c.sub, 'notification_channel.update', `notification_channel:${ch.id}`);
    return ok(ch);
  })),
  http.post('*/v1/notification-channels/:id/test', guarded('viewNotifications', ({ c, d }, _r, p) => {
    const ch = S(c.tid).channels.find((x) => x.id === p.id);
    if (!ch) return notFound('Notification channel');
    const failing = JSON.stringify(ch.config).includes('fail');
    const dl: NotificationDelivery = { id: id('dl'), channel_id: ch.id, event: 'test', at: now(), status: failing ? 'failed' : 'delivered', attempts: failing ? 3 : 1, http_status: failing ? 502 : ch.kind === 'email' ? null : 200, error: failing ? 'upstream returned 502 after 3 attempts (backoff 1s, 4s)' : null };
    S(c.tid).deliveries.unshift(dl);
    ch.last_delivery = { at: dl.at, status: dl.status, http_status: dl.http_status };
    audit(d, c.tid, c.sub, 'notification_channel.test', `notification_channel:${ch.id}`, failing ? 'failure' : 'success');
    return ok(dl);
  })),
  http.post('*/v1/notification-deliveries/:id/retry', guarded('manageNotifications', ({ c, d }, _r, p) => {
    const dl = S(c.tid).deliveries.find((x) => x.id === p.id);
    if (!dl) return notFound('Delivery');
    if (dl.status !== 'failed') return fail('CONFLICT', 'only failed deliveries can be retried', 409);
    const ch = S(c.tid).channels.find((x) => x.id === dl.channel_id);
    const failing = !!ch && JSON.stringify(ch.config).includes('fail');
    Object.assign(dl, { status: failing ? 'failed' : 'delivered', attempts: dl.attempts + 1, http_status: failing ? 502 : 200, error: failing ? dl.error : null, at: now() });
    audit(d, c.tid, c.sub, 'notification_delivery.retry', `notification_delivery:${dl.id}`, failing ? 'failure' : 'success');
    return ok(dl);
  })),
  http.get('*/v1/notification-deliveries', guarded('viewNotifications', ({ c }, req) => {
    const ch = new URL(req.url).searchParams.get('channel_id');
    return ok(S(c.tid).deliveries.filter((x) => !ch || x.channel_id === ch).slice(0, 50));
  })),

  // audit sink
  http.get('*/v1/admin/audit-sink', guarded('manageUsers', ({ c }) => ok(S(c.tid).sink))),
  http.put('*/v1/admin/audit-sink', guarded('manageUsers', async ({ c, d }, req) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<Partial<AuditSink>>(req);
    if (!['none', 'syslog', 's3'].includes(b.kind ?? '')) return invalid('kind must be none, syslog or s3.', 'kind');
    const cfg = { ...(b.config ?? {}) } as Record<string, unknown>;
    if (b.kind === 'syslog' && !cfg.host) return invalid('config.host is required for syslog.', 'config.host');
    if (b.kind === 's3' && !cfg.bucket) return invalid('config.bucket is required for s3.', 'config.bucket');
    if ('secret_access_key' in cfg) {
      cfg.secret_access_key_set = !!cfg.secret_access_key || !!S(c.tid).sink.config.secret_access_key_set;
      delete cfg.secret_access_key;
    }
    S(c.tid).sink = { kind: b.kind!, config: cfg, enabled: b.kind === 'none' ? false : (b.enabled ?? true), last_shipped_at: b.kind === 'none' ? null : now(), lag_events: 0, status: b.kind === 'none' ? 'disabled' : 'ok' };
    audit(d, c.tid, c.sub, 'admin.audit_sink.update', 'audit_sink', 'success', { kind: b.kind });
    return ok(S(c.tid).sink);
  })),
  http.post('*/v1/admin/audit-sink/verify', guarded('manageUsers', ({ c, d }) => {
    audit(d, c.tid, c.sub, 'admin.audit_sink.verify', 'audit_sink');
    // Covers the chained prefix only; pending events are reported, not verified.
    const chained = d.audit.filter((e) => e.chain_status !== 'pending');
    const pending = d.audit.length - chained.length;
    // The mock chainer is idle and its pending events are always fresh (1.4 s): the stalled state is covered by unit tests.
    return ok({ ok: true, verified_through: chained[0]?.id ?? null, broken_at: null, checked_events: chained.length, sink_checked: S(c.tid).sink.kind === 's3', reason: S(c.tid).sink.kind === 's3' ? null : 'syslog cannot be read back', unchained_events: pending, chained_through_pos: chained.length, oldest_unchained_age_s: pending ? 1.4 : 0 });
  })),

  // network labels: GET admin:settings:read (admin, auditor); PUT admin only, needs re-authentication
  http.get('*/v1/admin/network-labels', guarded('viewAdminSettings', ({ c }) => ok(S(c.tid).networkLabels))),
  http.put('*/v1/admin/network-labels', guarded('manageUsers', async ({ c, d }, req) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<{ entries?: NetworkLabelEntry[] }>(req);
    const entries = b.entries ?? [];
    const checked = normalizeLabels(entries);
    if ('error' in checked) return invalid(checked.error);
    const nl = S(c.tid).networkLabels;
    const before = nl.entries;
    S(c.tid).networkLabels = { ...nl, entries: checked.entries, version: nl.version + 1, updated_by: c.sub, updated_at: now() };
    audit(d, c.tid, c.sub, 'tenant.network_labels.update', 'network_labels', 'success', { before: before.length, after: checked.entries.length });
    return ok(S(c.tid).networkLabels);
  })),

  // retention
  http.get('*/v1/admin/retention', guarded('manageUsers', ({ c }) => ok({
    ...S(c.tid).retention,
    defaults: { raw_events: 30, normalized_events: 90, embeddings: 90, model_traces: 30, cases: 730, audit: 2555, exports: 14 },
    notes: { audit: 'Append-only: keep at least 365 days; archive older records to the audit sink', embeddings: 'Vector index for retrieval' },
  }))),
  // retention runs: a manual run; failing classes can be retried
  http.post('*/v1/admin/retention/run', guarded('manageUsers', ({ c, d }) => {
    const st = S(c.tid);
    if (st.retentionRuns.some((r) => runStatus(r) === 'queued' || runStatus(r) === 'running')) return fail('CONFLICT', 'a retention run is already queued or running', 409);
    const r = { id: id('rr'), trigger: 'manual', attempts: 1, retry_of: null, created_by: c.sub, created_at: now(), startedAt: Date.now(), failClass: st.retentionRuns.length === 0 ? 'model_traces' : null };
    st.retentionRuns.unshift(r);
    audit(d, c.tid, c.sub, 'retention.run_requested', `retention_run:${r.id}`);
    return ok(runView(r), 202);
  })),
  http.get('*/v1/admin/retention/runs', guarded('manageUsers', ({ c }) => ok(S(c.tid).retentionRuns.map(runView)))),
  http.post('*/v1/admin/retention/runs/:id/retry', guarded('manageUsers', ({ c, d }, _r, p) => {
    const st = S(c.tid);
    const prev = st.retentionRuns.find((x) => x.id === p.id);
    if (!prev) return notFound('Retention run');
    if (runStatus(prev) !== 'partial') return fail('CONFLICT', 'only a failed run can be retried', 409);
    const r = { id: id('rr'), trigger: 'retry', attempts: prev.attempts + 1, retry_of: prev.id, created_by: c.sub, created_at: now(), startedAt: Date.now(), failClass: null };
    st.retentionRuns.unshift(r);
    audit(d, c.tid, c.sub, 'retention.run_retry', `retention_run:${r.id}`);
    return ok(runView(r), 202);
  })),

  // MSSP customer portal settings (the comment route checks the same flag)
  http.get('*/v1/admin/portal', guarded('manageUsers', ({ c }) => ok({ comments_enabled: !!PORTAL_COMMENTS[c.tid], role: 'customer_viewer', can_see: ['overview', 'incidents', 'cases', 'reports'] }))),
  http.put('*/v1/admin/portal', guarded('manageUsers', async ({ c, d }, req) => {
    const b = await body<{ comments_enabled?: boolean }>(req);
    if (typeof b.comments_enabled !== 'boolean') return invalid('comments_enabled must be true or false', 'comments_enabled');
    PORTAL_COMMENTS[c.tid] = b.comments_enabled;
    audit(d, c.tid, c.sub, 'admin.portal.update', 'portal', 'success', { comments_enabled: b.comments_enabled });
    return ok({ comments_enabled: b.comments_enabled, role: 'customer_viewer', can_see: ['overview', 'incidents', 'cases', 'reports'] });
  })),
  http.put('*/v1/admin/retention', guarded('manageUsers', async ({ c, d }, req) => {
    const b = await body<RetentionSettings>(req);
    for (const k of RETENTION_CLASSES) {
      const v = b.days?.[k as RetentionClass];
      if (v === undefined) continue;
      if (!Number.isInteger(v) || v < 1 || v > 3650) return invalid(`days.${k} must be a whole number of days between 1 and 3650.`, `days.${k}`);
      if (k === 'audit' && v < 365) return invalid('Audit records must be kept for at least 365 days.', 'days.audit');
    }
    S(c.tid).retention = { days: { ...S(c.tid).retention.days, ...b.days }, updated_at: now(), updated_by: c.sub };
    audit(d, c.tid, c.sub, 'admin.retention.update', 'retention', 'success', b.days as Record<string, unknown>);
    return ok(S(c.tid).retention);
  })),

  // data export (async)
  http.get('*/v1/admin/exports', guarded('manageUsers', ({ c }) => ok(S(c.tid).exports.map(exportView)))),
  http.get('*/v1/admin/exports/:id/download', guarded('manageUsers', ({ c, d }, _r, p) => {
    const x = S(c.tid).exports.find((e) => e.id === p.id);
    if (!x) return notFound('Export');
    const v = exportView(x);
    if (v.status !== 'ready') return fail('CONFLICT', `the export is ${v.status}; download is available once it is ready`, 409);
    audit(d, c.tid, c.sub, 'admin.export.download', `export:${x.id}`);
    // a tiny stand-in zip (just the "PK" header): real exports stream the archive
    return new HttpResponse(new Uint8Array([0x50, 0x4b, 0x05, 0x06, ...new Array(18).fill(0)]), {
      headers: { 'Content-Type': 'application/zip', 'Content-Disposition': `attachment; filename="triagepilot-export-${x.id}.zip"`, 'X-Manifest-SHA256': v.manifest_sha256 ?? '' },
    });
  })),
  http.get('*/v1/admin/exports/:id', guarded('manageUsers', ({ c }, _r, p) => {
    const x = S(c.tid).exports.find((e) => e.id === p.id);
    return x ? ok(exportView(x)) : notFound('Export');
  })),
  http.post('*/v1/admin/exports', guarded('manageUsers', ({ c, d }) => {
    const x = { id: id('exp'), status: 'queued' as const, progress: 0, created_at: now(), created_by: c.sub, startedAt: Date.now() };
    S(c.tid).exports.unshift(x);
    audit(d, c.tid, c.sub, 'admin.export.start', `export:${x.id}`);
    return ok(exportView(x), 202);
  })),

  // metering
  http.get('*/v1/usage/metering', guarded('manageUsers', ({ c, d }, req) => {
    const q = new URL(req.url).searchParams;
    const from = q.get('from') ?? ago(60 * 24 * 30), to = q.get('to') ?? now();
    const days = Math.max(1, Math.round((+new Date(to) - +new Date(from)) / 86_400_000));
    const daily = Array.from({ length: Math.min(days, 31) }, (_, i) => ({ day: new Date(+new Date(to) - (days - 1 - i) * 86_400_000).toISOString().slice(0, 10), ingest_events: 180_000 + ((i * 7919) % 40_000), analyzed_alerts: 30 + ((i * 13) % 25), model_tokens: 12_000 + ((i * 3571) % 9000) }));
    const sum = (k: 'ingest_events' | 'analyzed_alerts' | 'model_tokens') => daily.reduce((a, x) => a + x[k], 0);
    const m = { from, to, ingest_events: sum('ingest_events'), analyzed_alerts: sum('analyzed_alerts'), model_tokens: sum('model_tokens'), storage_bytes: 48_318_382_080, connector_count: d.connectors.length, daily };
    if (q.get('format') === 'csv') {
      const csv = ['day,ingest_events,analyzed_alerts,model_tokens', ...daily.map((x) => `${x.day},${x.ingest_events},${x.analyzed_alerts},${x.model_tokens}`), `total,${m.ingest_events},${m.analyzed_alerts},${m.model_tokens}`].join('\n');
      return new HttpResponse(csv, { headers: { 'Content-Type': 'text/csv', 'Content-Disposition': `attachment; filename="usage-${c.tid}-${from.slice(0, 10)}-${to.slice(0, 10)}.csv"` } });
    }
    return ok(m);
  })),

  // connectors: manifests + backfill
  http.get('*/v1/connector-types', guarded(null, () => ok(CONNECTOR_TYPES))),
  // connector jobs, shaped like the API's ConnectorJob (progress is a counters object)
  http.get('*/v1/connector-jobs/:id', guarded(null, ({ c }, _r, p) => {
    const j = S(c.tid).backfills.find((x) => x.id === p.id);
    return j ? ok(jobView(j)) : notFound('Job');
  })),
  http.get('*/v1/connectors/:id/jobs', guarded(null, ({ c, d }, _r, p) => {
    if (!d.connectors.some((x) => x.id === p.id)) return notFound('Connector');
    return ok(S(c.tid).backfills.filter((x) => x.connector_id === p.id).map(jobView));
  })),
  http.patch('*/v1/connectors/:id', guarded('manageConnectors', async ({ c, d }, req, p) => {
    const con = d.connectors.find((x) => x.id === p.id);
    if (!con) return notFound('Connector');
    const b = await body<{ name?: string; config?: Record<string, unknown> }>(req);
    if (b.name === undefined && b.config === undefined) return invalid('nothing to change: send name and/or config', 'name');
    if (b.config && Object.keys(b.config).some((k) => /secret|password|token|api_key/i.test(k))) return invalid('config must not contain secrets; use rotate-secret', 'config');
    if (b.config?.poll_interval_s !== undefined && Number(b.config.poll_interval_s) < 15) return invalid('poll_interval_s must be at least 15', 'config.poll_interval_s');
    if (b.name) con.name = b.name.trim();
    if (b.config) con.config = { ...b.config };
    con.config_version += 1;
    audit(d, c.tid, c.sub, 'connector.update', `connector:${con.id}`, 'success', { config_version: con.config_version });
    return ok(con);
  })),
  http.post('*/v1/connectors/:id/rotate-secret', guarded('manageConnectors', async ({ c, d }, req, p) => {
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const con = d.connectors.find((x) => x.id === p.id);
    if (!con) return notFound('Connector');
    const b = await body<{ secret?: string }>(req);
    if (!b.secret) return invalid('secret is required', 'secret');
    con.secret_ref = con.secret_ref ?? `vault://tenants/${c.tid}/connectors/${con.id}`;
    con.config_version += 1;
    audit(d, c.tid, c.sub, 'connector.rotate_secret', `connector:${con.id}`, 'success', { config_version: con.config_version });
    return ok(con);
  })),
  http.post('*/v1/connectors/:id/poll', guarded('manageConnectors', ({ c, d }, _r, p) => {
    const con = d.connectors.find((x) => x.id === p.id);
    if (!con) return notFound('Connector');
    if (con.type !== 'wazuh' && con.type !== 'elastic') return invalid('this connector type does not poll', 'type');
    if (con.paused) return fail('CONFLICT', 'connector is paused', 409);
    audit(d, c.tid, c.sub, 'connector.poll_requested', `connector:${con.id}`);
    return ok({ queued: true }, 202);
  })),
  http.post('*/v1/connectors/:id/backfill', guarded('manageConnectors', async ({ c, d }, req, p) => {
    if (!d.connectors.some((x) => x.id === p.id)) return notFound('Connector');
    const b = await body<{ from: string; to: string }>(req);
    if (!b.from || !b.to || +new Date(b.to) <= +new Date(b.from)) return invalid('from must be before to.', 'from');
    if (+new Date(b.to) - +new Date(b.from) > 30 * 86_400_000) return invalid('A backfill can cover at most 30 days.', 'to');
    const j = { id: id('job'), connector_id: p.id!, kind: 'backfill', from: b.from, to: b.to, status: 'queued', progress: {}, created_at: now(), startedAt: Date.now() };
    S(c.tid).backfills.unshift(j);
    audit(d, c.tid, c.sub, 'connector.backfill', `connector:${p.id}`, 'success', { from: b.from, to: b.to });
    return ok(jobView(j), 202);
  })),

  // detection rules (Sigma)
  http.get('*/v1/rules', guarded(null, ({ c }) => ok(S(c.tid).rules.map(({ yaml: _y, ...r }) => (void _y, r))))),
  http.get('*/v1/rules/:id/export', guarded(null, ({ c }, _r, p) => {
    const r = S(c.tid).rules.find((x) => x.id === p.id);
    if (!r) return notFound('Rule');
    return new HttpResponse(r.yaml ?? '', { headers: { 'Content-Type': 'application/x-yaml', 'Content-Disposition': `attachment; filename="${r.id}.yml"` } });
  })),
  http.get('*/v1/rules/:id', guarded(null, ({ c }, _r, p) => {
    const r = S(c.tid).rules.find((x) => x.id === p.id);
    return r ? ok(r) : notFound('Rule');
  })),
  http.post('*/v1/rules', guarded('manageRules', async ({ c, d }, req) => {
    const b = await body<{ yaml?: string }>(req);
    const yaml = (b.yaml ?? '').trim();
    if (!yaml) return invalid('Paste or upload a Sigma YAML rule.', 'yaml');
    const parsed = parseSigma(yaml);
    if (parsed.error) return fail('VALIDATION_ERROR', parsed.error, 422, [{ loc: ['body', 'yaml'], msg: parsed.error }]);
    if (!parsed.title) return invalid('title is required.', 'yaml');
    const r: DetectionRule = { id: id('rule'), title: parsed.title, sigma_id: parsed.sigma_id ?? id('sigma'), status: 'draft', version: 1, techniques: parsed.techniques, source: 'imported', license: parsed.license, fixtures: [{ name: 'positive_sample.json', expect: 'match' }, { name: 'benign_lookalike.json', expect: 'no_match' }], last_test: null, yaml, created_by: c.sub, promotion: null, promoted_by: null };
    S(c.tid).rules.unshift(r);
    audit(d, c.tid, c.sub, 'rule.import', `rule:${r.id}`);
    return ok(r, 201);
  })),
  http.post('*/v1/rules/:id/test', guarded('manageRules', ({ c, d }, _r, p) => {
    const r = S(c.tid).rules.find((x) => x.id === p.id);
    if (!r) return notFound('Rule');
    const broken = /condition:\s*never/.test(r.yaml ?? '');
    r.last_test = { passed: !broken, at: now(), results: r.fixtures.map((f) => ({ fixture: f.name, passed: !(broken && f.expect === 'match'), detail: broken && f.expect === 'match' ? 'expected a match, got none' : undefined })) };
    if (r.status === 'draft') r.status = 'testing';
    audit(d, c.tid, c.sub, 'rule.test', `rule:${r.id}`, broken ? 'failure' : 'success');
    return ok(r);
  })),
  http.post('*/v1/rules/:id/promote', guarded('manageRules', ({ c, d }, _r, p) => {
    const r = S(c.tid).rules.find((x) => x.id === p.id);
    if (!r) return notFound('Rule');
    if (!r.last_test?.passed) return fail('CONFLICT', 'Tests must pass before promotion.', 409, [{ rule: 'tests_required' }]);
    if (r.status === 'production') return fail('CONFLICT', 'Already in production.', 409);
    if (!r.promotion) {
      r.promotion = { requested_by: c.sub, requested_at: now() };
      audit(d, c.tid, c.sub, 'rule.promote.request', `rule:${r.id}`);
      return ok(r);
    }
    if (r.promotion.requested_by === c.sub) return fail('PERMISSION_DENIED', 'Two-person rule: the requester cannot approve their own promotion.', 403, [{ rule: 'two_person' }]);
    if (!['soc_manager', 'admin'].includes(c.role)) return fail('PERMISSION_DENIED', 'Approving a promotion needs the SOC manager or admin role.', 403);
    r.status = 'production';
    r.promoted_by = c.sub;
    r.version += 1;
    r.promotion = null;
    audit(d, c.tid, c.sub, 'rule.promote', `rule:${r.id}`);
    return ok(r);
  })),
];

/** Progress over ~4 s; counters like the API's runtime (pages, fetched, accepted, duplicates, complete). */
function jobView(j: ConnectorJob & { startedAt: number }): ConnectorJob {
  const p = pct(j.startedAt, 4000);
  const fetched = Math.round((p / 100) * 12_480);
  const { startedAt: _s, ...rest } = j;
  void _s;
  return {
    ...rest,
    status: p >= 100 ? 'succeeded' : p > 5 ? 'running' : 'queued',
    progress: { percent: p, pages: Math.ceil(fetched / 500), fetched, accepted: Math.round(fetched * 0.97), duplicates: Math.round(fetched * 0.03), complete: p >= 100 },
    started_at: new Date(j.startedAt).toISOString(),
    finished_at: p >= 100 ? new Date(j.startedAt + 4000).toISOString() : null,
  };
}

function applyConfig(tid: string, ch: NotificationChannel, cfg: Record<string, unknown>): Response | null {
  const secrets = (S(tid).secrets[ch.id] ??= {});
  const pub: Record<string, unknown> = { ...ch.config };
  for (const [k, v] of Object.entries(cfg)) {
    if (k.endsWith('_set')) continue;
    if (SECRET_FIELDS[ch.kind]?.includes(k)) {
      if (typeof v === 'string' && v.trim()) secrets[k] = v.trim(); // blank = keep the stored value
    } else pub[k] = v;
  }
  if (ch.kind === 'webhook' && !/^https:\/\//.test(String(pub.url ?? ''))) return invalid('config.url must be an https:// URL.', 'config.url');
  if (ch.kind === 'slack' && !secrets.webhook_url) return invalid('config.webhook_url is required (Slack-compatible incoming webhook).', 'config.webhook_url');
  if (ch.kind === 'email' && !(Array.isArray(pub.to) && pub.to.length)) return invalid('config.to needs at least one address.', 'config.to');
  for (const f of SECRET_FIELDS[ch.kind] ?? []) pub[`${f}_set`] = !!secrets[f];
  ch.config = pub;
  return null;
}

type RunRec = { id: string; trigger: string; attempts: number; retry_of: string | null; created_by: string; created_at: string; startedAt: number; failClass: string | null };
const RUN_CLASSES = ['raw_events', 'normalized_events', 'embeddings', 'model_traces', 'cases', 'audit', 'exports'] as const;
function runStatus(r: RunRec) {
  const p = pct(r.startedAt, 2500);
  return p < 20 ? 'queued' : p < 100 ? 'running' : r.failClass ? 'partial' : 'succeeded';
}
function runView(r: RunRec) {
  const status = runStatus(r);
  const done = status === 'succeeded' || status === 'partial';
  const results = done
    ? Object.fromEntries(RUN_CLASSES.map((k, i) => [k, k === r.failClass ? { error: 'storage_timeout' } : k === 'audit' ? { deleted: 0, skipped: true, note: 'append-only: archive to the audit sink' } : { deleted: (i + 1) * 1_337 }]))
    : {};
  const { startedAt, failClass: _f, ...rest } = r;
  void _f;
  return { ...rest, status, results, error_category: status === 'partial' ? 'class_failed' : null, started_at: new Date(startedAt).toISOString(), finished_at: done ? new Date(startedAt + 2500).toISOString() : null };
}

function exportView(x: DataExport & { startedAt: number }): DataExport {
  const progress = pct(x.startedAt, 3500);
  const done = progress >= 100;
  const files = done
    ? ['alerts.ndjson', 'cases.ndjson', 'evidence.ndjson', 'audit.ndjson', 'reports.ndjson'].map((name, i) => ({ name, bytes: 1_200_000 * (i + 1) + i * 77_123, sha256: fakeSha256(x.id + name) }))
    : undefined;
  const { startedAt: _s, ...rest } = x;
  void _s;
  return { ...rest, status: done ? 'ready' : progress > 5 ? 'running' : 'queued', progress, files, manifest_sha256: done ? fakeSha256(x.id + 'manifest') : null, download_url: done ? `/v1/admin/exports/${x.id}/download` : null };
}
