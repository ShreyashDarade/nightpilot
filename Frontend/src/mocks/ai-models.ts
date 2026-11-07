/**
 * Phase 3 mocks: AI model selection with the tenant's own keys (docs/contracts/api.md "Phase 3").
 * - Keys are write-only: PUT stores last-4 only; no response, audit entry or error ever contains the key.
 * - Key changes need X-Reauth-Token; settings PUT needs If-Match and returns 409 on a stale version.
 * - Roles: admin edits; soc_manager reads settings/usage and may test; others get 403.
 */
import { HttpResponse, http } from 'msw';
import type { AIProviderId, AIProviderTestResult, AIPurpose, AISettings, AIUsageSummary } from '@/api/types';
import { CATALOG, LIVE_EXTRA, MOONSHOT_HOSTS, PROVIDERS, RECOMMENDED, aiState, persistAi } from './ai-models-state';
import { audit, body, fail, guarded, hasReauth, invalid, notFound, ok, reauthRequired, runs } from './core';

const PURPOSES: AIPurpose[] = ['investigation', 'report_narration', 'hunt_ranking'];
const isProvider = (p: string | undefined): p is AIProviderId => !!p && (PROVIDERS as string[]).includes(p);
/** Mock rule: a key containing "bad" or "invalid" doesn't authenticate (lets the UI show auth_failed). */
const keyWorks = (k: string) => !/bad|invalid/i.test(k);
const lat = (lo: number, hi: number) => Math.round(lo + Math.random() * (hi - lo));

const RULE_PACKS: Record<string, { status: string; why: string; rules: string[] }> = {
  'candidate-critical-rules-2026-10': {
    status: 'candidate',
    why: 'Forces Critical for credential dumping on domain controllers and ransomware notes on file servers. Not yet validated on held-out data.',
    rules: ['cred_dump_on_dc', 'ransom_note_on_fileserver', 'kube_audit_gap_with_exec'],
  },
};
const scoring: Record<string, { packs: string[]; by: string | null; at: string | null }> = {};
function scoringView(tid: string) {
  const st = scoring[tid] ?? { packs: [], by: null, at: null };
  const base = 'risk-policy-1.4a';
  return {
    policy_version: base,
    effective_policy_version: st.packs.length ? [base, ...st.packs].join('+') : base,
    rule_packs: st.packs,
    available: Object.entries(RULE_PACKS).map(([id, p]) => ({ id, ...p, enabled: st.packs.includes(id) })),
    updated_by: st.by,
    updated_at: st.at,
    note: 'Applies to alerts scored from now on; existing scores keep the policy version they were computed with.',
  };
}

export const aiHandlers = [
  http.get('*/v1/ai/providers', guarded('viewAi', ({ c }) => {
    const t = aiState(c.tid);
    return ok(PROVIDERS.map((p) => (p === 'moonshot' ? { ...t.providers[p], api_host: MOONSHOT_HOSTS[t.settings.provider_regions?.moonshot ?? 'global'] ?? 'api.moonshot.ai' } : t.providers[p])));
  })),

  http.put('*/v1/ai/providers/:provider/key', guarded('manageAi', async ({ c, d }, req, p) => {
    if (!isProvider(p.provider)) return notFound('Provider');
    const t = aiState(c.tid);
    const info = t.providers[p.provider];
    if (!info.key_required) return invalid(`${info.name} does not use an API key.`, 'provider');
    if (!hasReauth(req, c.sub)) return reauthRequired(); // 403 REAUTH_REQUIRED per the contract
    const b = await body<{ api_key?: string }>(req);
    const key = (b.api_key ?? '').trim();
    if (key.length < 8) return invalid('api_key looks too short.', 'api_key'); // never echo the value
    t.keyValid[p.provider] = keyWorks(key);
    Object.assign(info, { key_configured: true, key_last4: key.slice(-4), key_set_by: c.sub, key_set_at: new Date().toISOString(), status: 'untested', last_tested_at: null, last_test_latency_ms: null, last_error_category: null });
    audit(d, c.tid, c.sub, 'ai.key.set', `ai_provider:${p.provider}`, 'success', { provider: p.provider, last4: info.key_last4 });
    persistAi();
    return ok(info);
  })),

  http.post('*/v1/ai/providers/:provider/key/remove', guarded('manageAi', async ({ c, d }, req, p) => {
    if (!isProvider(p.provider)) return notFound('Provider');
    if (!hasReauth(req, c.sub)) return reauthRequired();
    const b = await body<{ reason?: string }>(req);
    if (!b.reason?.trim() || b.reason.trim().length < 5) return invalid('Give a reason of at least 5 characters. It is recorded in the audit log.', 'reason');
    const t = aiState(c.tid);
    const info = t.providers[p.provider];
    if (!info.key_configured) return fail('CONFLICT', `${info.name} has no key to remove.`, 409);
    const last4 = info.key_last4;
    delete t.keyValid[p.provider];
    Object.assign(info, { key_configured: false, key_last4: null, key_set_by: null, key_set_at: null, status: 'not_configured', last_tested_at: null, last_test_latency_ms: null, last_error_category: null });
    audit(d, c.tid, c.sub, 'ai.key.remove', `ai_provider:${p.provider}`, 'success', { provider: p.provider, last4, reason: b.reason.trim() });
    persistAi();
    return ok(info);
  })),

  http.post('*/v1/ai/providers/:provider/test', guarded('testAi', ({ c, d }, _r, p) => {
    if (!isProvider(p.provider)) return notFound('Provider');
    const t = aiState(c.tid);
    const info = t.providers[p.provider];
    const tested_at = new Date().toISOString();
    let r: AIProviderTestResult;
    if (p.provider === 'deterministic') r = { provider: p.provider, ok: true, latency_ms: 1, status: 'ok', models_found: 1, tested_at };
    else if (p.provider === 'ollama') r = { provider: p.provider, ok: false, latency_ms: null, status: 'unreachable', models_found: 0, error_category: 'ollama_not_configured', tested_at };
    else if (!info.key_configured) r = { provider: p.provider, ok: false, latency_ms: null, status: 'auth_failed', models_found: 0, error_category: 'no_key_configured', tested_at };
    else if (t.keyValid[p.provider] === false) r = { provider: p.provider, ok: false, latency_ms: lat(120, 260), status: 'auth_failed', models_found: 0, error_category: 'invalid_api_key', tested_at };
    else r = { provider: p.provider, ok: true, latency_ms: lat(180, 620), status: 'ok', models_found: CATALOG[p.provider].length + (LIVE_EXTRA[p.provider] ? 1 : 0), tested_at };
    Object.assign(info, { status: info.key_required && !info.key_configured ? 'not_configured' : r.status === 'bad_response' ? 'unreachable' : r.status, last_tested_at: tested_at, last_test_latency_ms: r.latency_ms ?? null, last_error_category: r.error_category ?? null });
    audit(d, c.tid, c.sub, 'ai.provider.test', `ai_provider:${p.provider}`, r.ok ? 'success' : 'failure', { status: r.status, latency_ms: r.latency_ms });
    persistAi();
    return ok(r);
  })),

  http.get('*/v1/ai/providers/:provider/models', guarded('viewAi', ({ c }, _r, p) => {
    if (!isProvider(p.provider)) return notFound('Provider');
    const t = aiState(c.tid);
    const live = t.providers[p.provider].key_configured && t.keyValid[p.provider] !== false;
    const extra = live && LIVE_EXTRA[p.provider] ? [LIVE_EXTRA[p.provider]!] : [];
    return ok([...CATALOG[p.provider].map((m) => ({ ...m, source: live ? ('provider_api' as const) : m.source })), ...extra]);
  })),

  http.get('*/v1/ai/settings', guarded('viewAi', ({ c }) => {
    const id = `req_${Date.now().toString(36)}`;
    return HttpResponse.json({ data: aiState(c.tid).settings, meta: { request_id: id, next_cursor: null, recommended: RECOMMENDED } }, { headers: { 'X-Request-ID': id } });
  })),
  http.put('*/v1/ai/settings', guarded('manageAi', async ({ c, d }, req) => {
    const t = aiState(c.tid);
    const ifMatch = req.headers.get('if-match');
    if (!ifMatch) return fail('PRECONDITION_REQUIRED', 'If-Match header (the settings version you edited) is required', 428);
    if (Number(ifMatch) !== t.settings.version) return fail('CONFLICT', `Settings changed since version ${ifMatch} (now ${t.settings.version}). Reload and try again.`, 409, [{ current_version: t.settings.version }]);
    const b = await body<Partial<AISettings>>(req);
    for (const purpose of PURPOSES) {
      const ps = b.purposes?.[purpose];
      if (!ps || !isProvider(ps.provider)) return invalid(`purposes.${purpose}.provider is required.`, `purposes.${purpose}.provider`);
      if (ps.provider !== 'deterministic' && !CATALOG[ps.provider].concat(LIVE_EXTRA[ps.provider] ?? []).some((m) => m.id === ps.model)) return invalid(`Unknown model "${ps.model}" for ${ps.provider}.`, `purposes.${purpose}.model`);
      if (!(ps.max_output_tokens >= 64 && ps.max_output_tokens <= 32000)) return invalid('max_output_tokens must be between 64 and 32000.', `purposes.${purpose}.max_output_tokens`);
      if (!(ps.timeout_s >= 5 && ps.timeout_s <= 120)) return invalid('timeout_s must be between 5 and 120.', `purposes.${purpose}.timeout_s`);
    }
    if (!(Number(b.max_cost_per_run_usd) >= 0 && Number(b.max_cost_per_run_usd) <= 20)) return invalid('max_cost_per_run_usd must be between 0 and 20.', 'max_cost_per_run_usd');
    if (b.monthly_budget_usd != null && !(b.monthly_budget_usd >= 0)) return invalid('monthly_budget_usd must be 0 or more.', 'monthly_budget_usd');
    // Turning pseudonymization off is a re-authentication moment (raw entity values would reach the provider).
    if (b.pseudonymize_entities === false && t.settings.pseudonymize_entities !== false && !hasReauth(req, c.sub)) return reauthRequired();
    const region = b.provider_regions?.moonshot;
    if (region && !MOONSHOT_HOSTS[region]) return invalid('provider_regions.moonshot must be "global" or "cn".', 'provider_regions.moonshot');
    t.settings = {
      tenant_id: c.tid,
      allow_hosted: !!b.allow_hosted,
      purposes: Object.fromEntries(PURPOSES.map((x) => [x, { ...b.purposes![x]!, model: b.purposes![x]!.provider === 'deterministic' ? 'deterministic' : b.purposes![x]!.model }])) as AISettings['purposes'],
      fallback_to_deterministic: b.fallback_to_deterministic ?? true,
      max_cost_per_run_usd: Number(b.max_cost_per_run_usd),
      monthly_budget_usd: b.monthly_budget_usd ?? null,
      redact_before_hosted: b.redact_before_hosted ?? true,
      provider_regions: { ...(t.settings.provider_regions ?? {}), ...(b.provider_regions ?? {}) },
      pseudonymize_entities: b.pseudonymize_entities ?? t.settings.pseudonymize_entities ?? true,
      ai_verdicts_advisory: true,
      version: t.settings.version + 1,
      updated_by: c.sub,
      updated_at: new Date().toISOString(),
    };
    audit(d, c.tid, c.sub, 'ai.settings.update', 'ai_settings', 'success', { version: t.settings.version, allow_hosted: t.settings.allow_hosted });
    persistAi();
    // meta.warnings: a per-run cost cap can't be enforced for a model whose price is unknown.
    const priceOf = (prov: AIProviderId, model: string) => [...CATALOG[prov], ...(LIVE_EXTRA[prov] ? [LIVE_EXTRA[prov]!] : [])].find((mm) => mm.id === model)?.input_usd_per_mtok;
    const warnings = [
      ...(t.settings.allow_hosted
        ? [...new Set(PURPOSES.map((x) => t.settings.purposes[x]).filter((ps) => ps.provider !== 'deterministic' && priceOf(ps.provider, ps.model) == null).map((ps) => `cost cap not enforceable for ${ps.model}`))]
        : []),
      ...(t.settings.pseudonymize_entities === false ? ['pseudonymization is off: raw entity values (hosts, users, IPs, domains, hashes) are sent to hosted providers'] : []),
    ];
    const res = ok(t.settings);
    if (!warnings.length) return res;
    const id = res.headers.get('X-Request-ID') ?? '';
    return HttpResponse.json({ data: t.settings, meta: { request_id: id, next_cursor: null, warnings } }, { headers: { 'X-Request-ID': id } });
  })),

  // scoring policy + opt-in rule packs (admin); packs are candidates until validated on held-out data
  http.get('*/v1/admin/scoring', guarded('killSwitch', ({ c }) => ok(scoringView(c.tid)))),
  http.put('*/v1/admin/scoring', guarded('killSwitch', async ({ c, d }, req) => {
    const b = await body<{ rule_packs?: string[] }>(req);
    const unknown = (b.rule_packs ?? []).filter((p) => !RULE_PACKS[p]);
    if (unknown.length) return invalid(`unknown rule pack(s): ${unknown.join(', ')}`, 'rule_packs');
    scoring[c.tid] = { packs: [...new Set(b.rule_packs ?? [])], by: c.sub, at: new Date().toISOString() };
    audit(d, c.tid, c.sub, 'admin.scoring.update', 'scoring', 'success', { rule_packs: scoring[c.tid]!.packs });
    return ok(scoringView(c.tid));
  })),
  http.get('*/v1/ai/usage', guarded('viewAi', ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    const t = aiState(c.tid);
    const n = [...runs.values()].filter((r) => r.base.tenant_id === c.tid).length;
    const by: AIUsageSummary['by_provider'] = { deterministic: { calls: 40 + n * 3, input_tokens: 0, output_tokens: 0, cost_usd: 0, unmetered_calls: 0, p50_latency_ms: 35, p95_latency_ms: 90, errors: 0, fallbacks: 0 } };
    PROVIDERS.filter((p) => t.providers[p].hosted && t.providers[p].key_configured).forEach((p, i) => {
      const ok = t.keyValid[p] !== false;
      by[p] = { calls: ok ? 18 + i * 7 : 3, input_tokens: ok ? 182_400 + i * 9000 : 0, output_tokens: ok ? 24_300 + i * 1500 : 0, cost_usd: ok && CATALOG[p][0]?.input_usd_per_mtok != null ? 0.97 + i * 0.4 : 0, unmetered_calls: ok && CATALOG[p][0]?.input_usd_per_mtok == null ? 18 + i * 7 : 0, p50_latency_ms: 2100 + i * 300, p95_latency_ms: 6400 + i * 700, errors: ok ? 1 : 3, fallbacks: ok ? 1 : 3 };
    });
    const mtd = Object.values(by).reduce((s, x) => s + (x.cost_usd ?? 0), 0);
    return ok({ window_from: q.get('from') ?? new Date(Date.now() - 30 * 86_400_000).toISOString(), window_to: q.get('to') ?? new Date().toISOString(), by_provider: by, month_to_date_cost_usd: Math.round(mtd * 100) / 100, monthly_budget_usd: t.settings.monthly_budget_usd ?? null } satisfies AIUsageSummary);
  })),
];
