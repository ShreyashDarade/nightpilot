/**
 * Phase 3 mock state: per-tenant AI providers, keys and settings (docs/contracts/api.md "Phase 3").
 * Kept apart from the handlers so the core handlers (investigations, reports) can resolve the provider
 * a run uses without an import cycle.
 *
 * Keys: the mock never persists or returns a key. Only `key_last4` and a validity flag are stored; the
 * key string itself is dropped as soon as the PUT handler has read it.
 */
import type { AIModelInfo, AIProviderId, AIProviderInfo, AIPurpose, AISettings } from '@/api/types';

const NOW = () => new Date().toISOString();

/** Bundled catalog for the mock. Claude prices are Anthropic's published rates; other prices are left unknown (null → "unmetered"). */
export const CATALOG: Record<AIProviderId, AIModelInfo[]> = {
  // Cheap by default (supervisor, 2026-10-28): every purpose recommends the cheapest capable model per provider.
  anthropic: [
    { id: 'claude-sonnet-5-5', display_name: 'Claude Sonnet 5.5', context_window: 1_000_000, input_usd_per_mtok: 2, output_usd_per_mtok: 10, supports_json: true, recommended_for: [], source: 'catalog' },
    { id: 'claude-opus-5-5', display_name: 'Claude Opus 5.5', context_window: 1_000_000, input_usd_per_mtok: 4, output_usd_per_mtok: 20, supports_json: true, recommended_for: [], source: 'catalog' },
    { id: 'claude-haiku-5-5', display_name: 'Claude Haiku 5.5', context_window: 1_000_000, input_usd_per_mtok: 0.1, output_usd_per_mtok: 0.5, supports_json: true, recommended_for: ['investigation', 'report_narration', 'hunt_ranking'], source: 'catalog' },
  ],
  openai: [
    { id: 'gpt-6-luna', display_name: 'GPT-6 Luna', context_window: null, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  mistral: [
    { id: 'ministral-8b-latest', display_name: 'Ministral 8B', context_window: null, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  moonshot: [
    { id: 'kimi-k3.1-pro-highspeed', display_name: 'Kimi K3.1 Pro (high speed)', context_window: null, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: false, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  ollama: [],
  deterministic: [
    { id: 'rules-v1', display_name: 'Deterministic rules v1', context_window: null, input_usd_per_mtok: 0, output_usd_per_mtok: 0, supports_json: true, recommended_for: ['investigation', 'report_narration', 'hunt_ranking'], source: 'catalog' },
  ],
};
/** Models a provider "lists live" once a valid key is set (adds one the bundled catalog doesn't know). */
export const LIVE_EXTRA: Partial<Record<AIProviderId, AIModelInfo>> = {
  anthropic: { id: 'claude-opus-5', display_name: 'Claude Opus 5', context_window: 1_000_000, input_usd_per_mtok: 5, output_usd_per_mtok: 25, supports_json: true, recommended_for: [], source: 'provider_api' },
};

const META: Record<AIProviderId, Pick<AIProviderInfo, 'name' | 'hosted' | 'api_host' | 'key_required'>> = {
  anthropic: { name: 'Claude (Anthropic)', hosted: true, api_host: 'api.anthropic.com', key_required: true },
  openai: { name: 'OpenAI', hosted: true, api_host: 'api.openai.com', key_required: true },
  mistral: { name: 'Mistral', hosted: true, api_host: 'api.mistral.ai', key_required: true },
  moonshot: { name: 'Moonshot (Kimi)', hosted: true, api_host: 'api.moonshot.ai', key_required: true },
  ollama: { name: 'Ollama (local)', hosted: false, api_host: 'localhost:11434', key_required: false },
  deterministic: { name: 'Deterministic', hosted: false, api_host: null, key_required: false },
};
export const PROVIDERS = Object.keys(META) as AIProviderId[];

interface TenantAI {
  providers: Record<AIProviderId, AIProviderInfo>;
  /** never the key: only whether the (mock) key would authenticate */
  keyValid: Partial<Record<AIProviderId, boolean>>;
  settings: AISettings;
}

const KEY = 'tp_mock_ai';
/** Per-purpose output defaults from the gateway: investigation 4096, narration 2048, ranking 1024. */
const det = (max_output_tokens: number, timeout_s: number) => ({ provider: 'deterministic' as const, model: 'deterministic', max_output_tokens, timeout_s });
/** GET /v1/ai/settings meta.recommended (mirrors the live API on 2026-10-28). */
export const RECOMMENDED = {
  purposes: { investigation: { max_output_tokens: 4096, timeout_s: 45 }, report_narration: { max_output_tokens: 2048, timeout_s: 30 }, hunt_ranking: { max_output_tokens: 1024, timeout_s: 10 } },
  models: {
    anthropic: { investigation: 'claude-haiku-5-5', report_narration: 'claude-haiku-5-5', hunt_ranking: 'claude-haiku-5-5' },
    openai: { investigation: 'gpt-6-luna', report_narration: 'gpt-6-luna', hunt_ranking: 'gpt-6-luna' },
    mistral: { investigation: 'ministral-8b-latest', report_narration: 'ministral-8b-latest', hunt_ranking: 'ministral-8b-latest' },
    moonshot: { investigation: 'kimi-k3.1-pro-highspeed', report_narration: 'kimi-k3.1-pro-highspeed', hunt_ranking: 'kimi-k3.1-pro-highspeed' },
  },
};
export const MOONSHOT_HOSTS: Record<string, string> = { global: 'api.moonshot.ai', cn: 'api.moonshot.cn' };
function fresh(tid: string): TenantAI {
  const providers = Object.fromEntries(
    PROVIDERS.map((id) => [id, { id, ...META[id], key_configured: false, key_last4: null, key_set_by: null, key_set_at: null, status: id === 'deterministic' ? 'ok' : META[id].key_required ? 'not_configured' : 'untested', last_tested_at: null, last_test_latency_ms: null, last_error_category: null } satisfies AIProviderInfo]),
  ) as Record<AIProviderId, AIProviderInfo>;
  providers.moonshot.unconfirmed = ['prices', 'json_mode'];
  providers.ollama.status = 'not_configured';
  return {
    providers,
    keyValid: {},
    settings: { tenant_id: tid, allow_hosted: false, purposes: { investigation: det(4096, 45), report_narration: det(2048, 30), hunt_ranking: det(1024, 10) }, fallback_to_deterministic: true, max_cost_per_run_usd: 0.5, monthly_budget_usd: null, redact_before_hosted: true, provider_regions: { moonshot: 'global' }, pseudonymize_entities: true, ai_verdicts_advisory: true, version: 1, updated_by: 'system', updated_at: NOW() },
  };
}

const store: Record<string, TenantAI> = (() => {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? '{}') as Record<string, TenantAI>;
  } catch {
    return {};
  }
})();
export const aiState = (tid: string): TenantAI => (store[tid] ??= fresh(tid));
export const persistAi = () => {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(store));
  } catch {
    /* session-only */
  }
};

/**
 * Which provider a purpose actually uses (api.md "Explicit choice"): hosted only when allow_hosted is on, the
 * purpose names the provider and its key is set; anything else resolves to deterministic, with a reason code
 * (allow_hosted_off, key_missing, provider_deterministic, ollama_not_configured, ... or "<provider>:<failure>" on fallback).
 * `providerDown` simulates a failing provider (the mock's degraded-gateway switch).
 */
export function resolvePurpose(tid: string, purpose: AIPurpose, providerDown = false): { provider: AIProviderId; model: string; reason: string | null; fellBack: boolean; version: number; requested: AIProviderId } {
  const t = aiState(tid);
  const p = t.settings.purposes[purpose];
  const v = t.settings.version;
  const requested = (p?.provider ?? 'deterministic') as AIProviderId;
  const det = (reason: string, fellBack = false) => ({ provider: 'deterministic' as const, model: 'rules-v1', reason, fellBack, version: v, requested });
  if (!p) return det('purpose_not_configured');
  if (p.provider === 'deterministic') return det('provider_deterministic');
  const info = t.providers[p.provider];
  if (!info) return det('unknown_provider');
  if (p.provider === 'ollama') return det('ollama_not_configured');
  if (info.hosted && !t.settings.allow_hosted) return det('allow_hosted_off');
  if (info.key_required && !info.key_configured) return det('key_missing');
  if (!CATALOG[p.provider].concat(LIVE_EXTRA[p.provider] ?? []).some((m) => m.id === p.model)) return det('invalid_model');
  if (providerDown || t.keyValid[p.provider] === false) {
    const code = `${p.provider}:${t.keyValid[p.provider] === false ? 'auth_failed' : 'unreachable'}`;
    return t.settings.fallback_to_deterministic ? det(code, true) : { provider: p.provider, model: p.model, reason: code, fellBack: false, version: v, requested };
  }
  return { provider: p.provider, model: p.model, reason: null, fellBack: false, version: v, requested };
}

/** Model price lookup (null = unknown -> cost_usd null, "unmetered"). */
export const modelPrice = (provider: string, model: string) => {
  const m = (CATALOG[provider as AIProviderId] ?? []).concat(LIVE_EXTRA[provider as AIProviderId] ?? []).find((x) => x.id === model);
  return m ? { in: m.input_usd_per_mtok ?? null, out: m.output_usd_per_mtok ?? null } : { in: null, out: null };
};
