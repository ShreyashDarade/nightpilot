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
  anthropic: [
    { id: 'claude-opus-5-5', display_name: 'Claude Opus 5.5', context_window: 1_000_000, input_usd_per_mtok: 4, output_usd_per_mtok: 20, supports_json: true, recommended_for: ['investigation'], source: 'catalog' },
    { id: 'claude-sonnet-5-5', display_name: 'Claude Sonnet 5.5', context_window: 1_000_000, input_usd_per_mtok: 2, output_usd_per_mtok: 10, supports_json: true, recommended_for: ['report_narration'], source: 'catalog' },
    { id: 'claude-haiku-5-5', display_name: 'Claude Haiku 5.5', context_window: 1_000_000, input_usd_per_mtok: 0.1, output_usd_per_mtok: 0.5, supports_json: true, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  openai: [
    { id: 'gpt-5', display_name: 'GPT-5', context_window: 400_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['investigation'], source: 'catalog' },
    { id: 'gpt-5-mini', display_name: 'GPT-5 mini', context_window: 400_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  mistral: [
    { id: 'mistral-large-latest', display_name: 'Mistral Large', context_window: 128_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['investigation'], source: 'catalog' },
    { id: 'mistral-small-latest', display_name: 'Mistral Small', context_window: 128_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['hunt_ranking'], source: 'catalog' },
  ],
  moonshot: [
    { id: 'kimi-k2', display_name: 'Kimi K2', context_window: 128_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: ['investigation'], source: 'catalog' },
  ],
  ollama: [
    { id: 'llama3.1:8b', display_name: 'Llama 3.1 8B (local)', context_window: 128_000, input_usd_per_mtok: null, output_usd_per_mtok: null, supports_json: true, recommended_for: [], source: 'catalog' },
  ],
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
const det = { provider: 'deterministic' as const, model: 'rules-v1', max_output_tokens: 2048, timeout_s: 30 };
function fresh(tid: string): TenantAI {
  const providers = Object.fromEntries(
    PROVIDERS.map((id) => [id, { id, ...META[id], key_configured: false, key_last4: null, key_set_by: null, key_set_at: null, status: id === 'deterministic' ? 'ok' : META[id].key_required ? 'not_configured' : 'untested', last_tested_at: null, last_test_latency_ms: null, last_error_category: null } satisfies AIProviderInfo]),
  ) as Record<AIProviderId, AIProviderInfo>;
  return {
    providers,
    keyValid: {},
    settings: { tenant_id: tid, allow_hosted: false, purposes: { investigation: { ...det }, report_narration: { ...det }, hunt_ranking: { ...det } }, fallback_to_deterministic: true, max_cost_per_run_usd: 0.5, monthly_budget_usd: null, redact_before_hosted: true, version: 1, updated_by: 'system', updated_at: NOW() },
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
 * purpose names the provider and its key is set; anything else resolves to deterministic, with the reason.
 * `providerDown` simulates a failing provider (the mock's degraded-gateway switch).
 */
export function resolvePurpose(tid: string, purpose: AIPurpose, providerDown = false): { provider: AIProviderId; model: string; reason: string | null; fellBack: boolean; version: number } {
  const t = aiState(tid);
  const p = t.settings.purposes[purpose];
  const v = t.settings.version;
  if (p.provider === 'deterministic') return { provider: 'deterministic', model: 'rules-v1', reason: null, fellBack: false, version: v };
  const info = t.providers[p.provider];
  if (info.hosted && !t.settings.allow_hosted) return { provider: 'deterministic', model: 'rules-v1', reason: 'Hosted models are switched off for this tenant.', fellBack: false, version: v };
  if (info.key_required && !info.key_configured) return { provider: 'deterministic', model: 'rules-v1', reason: `No key is set for ${info.name}.`, fellBack: false, version: v };
  if (providerDown || t.keyValid[p.provider] === false) {
    return t.settings.fallback_to_deterministic
      ? { provider: 'deterministic', model: 'rules-v1', reason: `${info.name} ${t.keyValid[p.provider] === false ? 'rejected the key (auth_failed)' : 'was unreachable'}; fell back to deterministic.`, fellBack: true, version: v }
      : { provider: p.provider, model: p.model, reason: `${info.name} failed and fallback is off.`, fellBack: false, version: v };
  }
  return { provider: p.provider, model: p.model, reason: null, fellBack: false, version: v };
}
