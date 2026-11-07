import { describe, expect, it } from 'vitest';
import { ApiError, isReauthRequired } from '@/api/client';
import { NAV } from '@/app/nav';
import { UNMETERED, contextLabel, costDisplay, costLabel, priceLabel, reasonText, runModel } from '@/lib/domain/ai-format';
import { aiAccess } from '@/lib/auth/permissions';
import { paramErrorsOf } from '@/features/hunting/hunt-panels';
import { permsFor } from '@/test/grants';

// Pure functions only: no API, hook, session or fetch is faked here. Anything that needs the API is a live e2e spec.

describe('model pricing display', () => {
  it('renders an unknown price as "unmetered · capped by max output tokens", never a number', () => {
    expect(UNMETERED).toBe('unmetered · capped by max output tokens');
    expect(priceLabel({ input_usd_per_mtok: null, output_usd_per_mtok: null })).toBe(UNMETERED);
    expect(priceLabel({ input_usd_per_mtok: 2, output_usd_per_mtok: null })).toBe(UNMETERED);
    expect(costLabel(null)).toBe('unmetered');
    expect(costLabel(0)).toBe('$0.00');
    expect(priceLabel({ input_usd_per_mtok: 2, output_usd_per_mtok: 10 })).toBe('$2.00 in / $10.00 out per Mtok');
    expect(priceLabel({ input_usd_per_mtok: 0, output_usd_per_mtok: 0 })).toBe('$0.00 in / $0.00 out per Mtok');
    expect(contextLabel(1_000_000)).toBe('1M');
    expect(contextLabel(128_000)).toBe('128K');
    expect(contextLabel(null)).toBe('—');
  });
});

describe('AI models role gating', () => {
  it('admin edits; soc_manager reads and tests; everyone else cannot see it', () => {
    expect(aiAccess(permsFor('admin'))).toEqual({ view: true, test: true, edit: true });
    expect(aiAccess(permsFor('soc_manager'))).toEqual({ view: true, test: true, edit: false });
    (['analyst_l1', 'responder_l2', 'auditor', undefined] as const).forEach((r) => expect(aiAccess(permsFor(r))).toEqual({ view: false, test: false, edit: false }));
  });
  it('the nav entry is gated on viewAi', () => {
    const item = NAV.flatMap((g) => g.items).find((i) => i.to === '/admin/ai');
    expect(item?.cap).toBe('viewAi');
  });
});

describe('active model on runs', () => {
  it('labels hosted runs "Claude · model" and explains a deterministic fallback', () => {
    expect(runModel({ status: 'completed', usage: [], error: null, model_policy: 'hosted_default', ai_selection: { provider: 'anthropic', model: 'claude-sonnet-5-5', hosted: true, requested_provider: 'anthropic', reason: null } }).label).toBe('Claude · claude-sonnet-5-5');
    const d = runModel({ status: 'degraded', usage: [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 40, degraded: true }], error: null, model_policy: 'deterministic', ai_selection: { provider: 'deterministic', model: 'rules-v1', requested_provider: 'anthropic', reason: 'Claude was unreachable; fell back to deterministic.' } });
    expect(d).toMatchObject({ label: 'Deterministic', degraded: true, reason: 'Claude was unreachable; fell back to deterministic.', requested: 'anthropic' });
    expect(runModel({ status: 'degraded', usage: [], error: null, model_policy: 'deterministic', ai_selection: { provider: 'deterministic', reason: 'anthropic:timeout' } }).reason).toBe('Claude timed out; the deterministic provider finished the work.');
    expect(runModel({ status: 'completed', usage: [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 1, degraded: false }], error: null, model_policy: 'deterministic' })).toMatchObject({ label: 'Deterministic', degraded: false, reason: null });
  });
});

describe('deterministic reasons in plain language', () => {
  it.each(['allow_hosted_off', 'key_missing', 'provider_deterministic', 'purpose_not_configured', 'unknown_provider', 'invalid_model', 'ollama_not_configured'])('%s has readable text', (code) => {
    const t = reasonText(code)!;
    expect(t).not.toContain('_');
    expect(t.length).toBeGreaterThan(20);
  });
  it('reads provider-scoped failures and passes prose through', () => {
    expect(reasonText('openai:rate_limit')).toBe('OpenAI was rate limited; the deterministic provider finished the work.');
    expect(reasonText('Already a sentence.')).toBe('Already a sentence.');
    expect(reasonText(null)).toBeNull();
    expect(runModel({ status: 'completed', usage: [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 1, degraded: false, reason: 'allow_hosted_off' }], error: null, model_policy: 'deterministic' }).reason).toMatch(/Hosted models are switched off/);
  });
});

describe('hunt execute 422 per-parameter errors', () => {
  it('maps [{param, problem}] details to inline field errors', () => {
    expect(paramErrorsOf([{ param: 'user', problem: 'no default and no value supplied' }, { loc: ['body'] }])).toEqual({ user: 'no default and no value supplied' });
  });
});

describe('re-auth errors never sign the user out', () => {
  it('treats a 401 "Re-authentication required" from the key routes as re-auth, not a lost session', () => {
    expect(isReauthRequired(new ApiError({ code: 'AUTHENTICATION_REQUIRED', message: 'Re-authentication required: POST /v1/auth/reauth and send X-Reauth-Token', status: 401 }))).toBe(true);
    expect(isReauthRequired(new ApiError({ code: 'PERMISSION_DENIED', message: 'x', status: 403, details: [{ rule: 'reauth_required' }] }))).toBe(true);
    expect(isReauthRequired(new ApiError({ code: 'REAUTH_REQUIRED', message: 'Re-authentication required', status: 403 }))).toBe(true); // contract form
    expect(isReauthRequired(new ApiError({ code: 'AUTHENTICATION_REQUIRED', message: 'Authentication required.', status: 401 }))).toBe(false);
    expect(isReauthRequired(new ApiError({ code: 'PERMISSION_DENIED', message: 'Role not permitted', status: 403 }))).toBe(false);
  });
});

describe('incomplete costs are never "$0.00"', () => {
  it('shows unmetered with tokens or calls when nothing priced was spent', () => {
    expect(costDisplay(0, { complete: false, tokens: 18_420 })).toBe('unmetered · 18,420 tokens');
    expect(costDisplay(0, { unmeteredCalls: 3 })).toBe('unmetered · 3 calls');
    expect(costDisplay(null, {})).toBe('unmetered');
    expect(costDisplay(0.42, { complete: false })).toBe('≥ $0.42 · some unmetered');
    expect(costDisplay(0, { complete: true })).toBe('$0.00');
    expect(costDisplay(1.5)).toBe('$1.50');
  });
});

describe('deterministic by choice vs a real fallback', () => {
  const det = { provider: 'deterministic', model: 'deterministic' };
  it('does not call a purpose set to Deterministic a fallback, even when the run is flagged degraded', () => {
    const m = runModel({ status: 'degraded', usage: [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 1, degraded: true }], error: null, model_policy: 'deterministic', ai_selection: { ...det, requested_provider: 'deterministic', reason: 'provider_deterministic', degraded: true } });
    expect(m).toMatchObject({ provider: 'deterministic', degraded: false, deliberate: true, label: 'Deterministic' });
    expect(m.reason).toMatch(/set to the deterministic provider/);
  });
  it.each(['allow_hosted_off', 'key_missing', 'purpose_not_configured'])('treats %s as a configuration choice', (reason) => {
    expect(runModel({ status: 'completed', usage: [], error: null, model_policy: 'deterministic', ai_selection: { ...det, requested_provider: 'anthropic', reason } })).toMatchObject({ degraded: false, deliberate: true });
  });
  it('still reports a hosted provider failure as a fallback', () => {
    const m = runModel({ status: 'degraded', usage: [{ provider: 'anthropic', model: 'claude-sonnet-5-5', input_tokens: 0, output_tokens: 0, cost_usd: null, latency_ms: 9, degraded: true, reason: 'anthropic:timeout' }], error: null, model_policy: 'hosted_default', ai_selection: { ...det, requested_provider: 'anthropic', reason: 'anthropic:timeout', degraded: true } });
    expect(m).toMatchObject({ degraded: true, deliberate: false, requested: 'anthropic' });
  });
  it('trusts ai_selection.degraded from the API', () => {
    expect(runModel({ status: 'completed', usage: [], error: null, model_policy: 'hosted_default', ai_selection: { ...det, requested_provider: 'openai', reason: 'openai:rate_limit', degraded: true } }).degraded).toBe(true);
  });
});
