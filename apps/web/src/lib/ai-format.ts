import type { AIModelInfo, AIProviderId, AIProviderStatus, AIPurpose, AISelection, InvestigationRun, ModelUsage } from '@/api/types';

export const PROVIDER_ORDER: AIProviderId[] = ['anthropic', 'openai', 'mistral', 'moonshot', 'ollama', 'deterministic'];

export const providerLabel: Record<AIProviderId, string> = {
  anthropic: 'Claude',
  openai: 'OpenAI',
  mistral: 'Mistral',
  moonshot: 'Moonshot (Kimi)',
  ollama: 'Ollama (local)',
  deterministic: 'Deterministic',
};

export const purposeLabel: Record<AIPurpose, { label: string; hint: string }> = {
  investigation: { label: 'Investigation', hint: 'Alert triage runs: plan, synthesize, cite.' },
  report_narration: { label: 'Report narration', hint: 'The AI summary on SOC, incident and executive reports.' },
  hunt_ranking: { label: 'Hunt ranking', hint: 'Orders the AI-suggested hunts.' },
};
export const PURPOSES: AIPurpose[] = ['investigation', 'report_narration', 'hunt_ranking'];

export const statusMeta: Record<AIProviderStatus, { label: string; tone: 'neutral' | 'ok' | 'warn' | 'danger' | 'cyan' }> = {
  not_configured: { label: 'Not configured', tone: 'neutral' },
  untested: { label: 'Untested', tone: 'cyan' },
  ok: { label: 'OK', tone: 'ok' },
  auth_failed: { label: 'Auth failed', tone: 'danger' },
  unreachable: { label: 'Unreachable', tone: 'danger' },
  rate_limited: { label: 'Rate limited', tone: 'warn' },
  disabled: { label: 'Disabled', tone: 'neutral' },
};

export const UNMETERED = 'unmetered · capped by max output tokens';

/** "$4.00 in / $20.00 out per Mtok"; unmetered when either price is unknown (never a guessed number). */
export function priceLabel(m: Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>): string {
  const i = m.input_usd_per_mtok;
  const o = m.output_usd_per_mtok;
  if (i == null || o == null) return UNMETERED;
  const f = (v: number) => `$${v.toFixed(2)}`;
  return `${f(i)} in / ${f(o)} out per Mtok`;
}

/** Input + output USD per Mtok, or null when either price is unknown (never guessed). */
export function modelCost(m: Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>): number | null {
  const i = m.input_usd_per_mtok;
  const o = m.output_usd_per_mtok;
  return i == null || o == null ? null : i + o;
}

/** Cheapest first by the prices the models endpoint returns; unpriced ("unmetered") models last, order otherwise kept. */
export function sortCheapestFirst<T extends Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>>(models: T[]): T[] {
  return models
    .map((m, i) => ({ m, i, c: modelCost(m) }))
    .sort((a, b) => (a.c == null ? (b.c == null ? a.i - b.i : 1) : b.c == null ? -1 : a.c - b.c || a.i - b.i))
    .map((x) => x.m);
}

/** A "higher cost" model costs 5x or more of the cheapest priced model of the same provider (free models don't set the bar). */
export const HIGHER_COST_FACTOR = 5;
export function isHigherCost(m: Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>, sameProvider: Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>[]): boolean {
  const c = modelCost(m);
  const priced = sameProvider.map(modelCost).filter((x): x is number => x != null && x > 0);
  if (c == null || !priced.length) return false;
  return c >= HIGHER_COST_FACTOR * Math.min(...priced);
}

/** 1_000_000 → "1M", 200_000 → "200K", null → "—". */
export function contextLabel(n?: number | null): string {
  if (n == null) return '—';
  if (n >= 1_000_000) return `${+(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${Math.round(n / 1_000)}K`;
  return String(n);
}

/** Run/usage cost: null means the price is unknown, never $0. */
export const costLabel = (v: number | null | undefined) => (v == null ? 'unmetered' : `$${v.toFixed(v < 0.01 && v > 0 ? 4 : 2)}`);

/**
 * A run/period cost for display. When the cost is incomplete (unknown-price calls) and nothing priced was spent,
 * never show "$0.00": show "unmetered · N tokens" (or calls). A partial priced amount is a lower bound: "≥ $X".
 */
export function costDisplay(priced: number | null | undefined, opts: { complete?: boolean | null; tokens?: number; unmeteredCalls?: number } = {}): string {
  const incomplete = opts.complete === false || (opts.unmeteredCalls ?? 0) > 0 || priced == null;
  const what = opts.tokens != null ? `${opts.tokens.toLocaleString()} tokens` : opts.unmeteredCalls ? `${opts.unmeteredCalls} call${opts.unmeteredCalls === 1 ? '' : 's'}` : null;
  if (!incomplete) return `$${(priced ?? 0).toFixed(2)}`;
  if (!priced) return what ? `unmetered · ${what}` : 'unmetered';
  return `≥ $${priced.toFixed(2)} · some unmetered`;
}

/** Moonshot region (AISettings.provider_regions.moonshot) and the egress host it selects. */
export const MOONSHOT_REGIONS = [
  { id: 'global', label: 'Global', host: 'api.moonshot.ai' },
  { id: 'cn', label: 'China', host: 'api.moonshot.cn' },
] as const;

const REASONS: Record<string, string> = {
  allow_hosted_off: 'Hosted models are switched off for this tenant, so the deterministic provider ran.',
  key_missing: 'No API key is set for the selected provider, so the deterministic provider ran.',
  provider_deterministic: 'This purpose is set to the deterministic provider.',
  purpose_not_configured: 'No model is configured for this purpose, so the deterministic provider ran.',
  unknown_provider: 'The configured provider isn’t recognised, so the deterministic provider ran.',
  invalid_model: 'The configured model isn’t offered by that provider, so the deterministic provider ran.',
  ollama_not_configured: 'Ollama has no host configured, so the deterministic provider ran.',
  gateway_degraded: 'The model gateway is degraded, so the deterministic provider ran with a fixed playbook.',
};
const FAILURES: Record<string, string> = {
  rate_limit: 'was rate limited',
  rate_limited: 'was rate limited',
  timeout: 'timed out',
  unreachable: 'was unreachable',
  auth_failed: 'rejected the API key',
  budget: 'would have exceeded the cost budget',
  budget_exhausted: 'would have exceeded the cost budget',
  bad_response: 'returned an invalid response',
};
/** Reason codes meaning "deterministic by configuration", as opposed to a failed hosted attempt (`openai:timeout`...). */
const DELIBERATE_CODES = new Set(['allow_hosted_off', 'key_missing', 'provider_deterministic', 'purpose_not_configured', 'unknown_provider', 'invalid_model', 'ollama_not_configured']);

/**
 * Plain-language text for a deterministic/fallback reason code. Accepts a bare code (`allow_hosted_off`) or a
 * provider-scoped failure (`openai:rate_limit`); anything else (already prose) is returned unchanged.
 */
export function reasonText(code: string | null | undefined): string | null {
  if (!code) return null;
  const c = code.trim();
  if (REASONS[c]) return REASONS[c]!;
  const m = /^([a-z]+):([a-z_]+)$/.exec(c);
  if (m) {
    const who = providerLabel[m[1] as AIProviderId] ?? m[1];
    return `${who} ${FAILURES[m[2]!] ?? m[2]!.replace(/_/g, ' ')}; the deterministic provider finished the work.`;
  }
  return c;
}

/** Key display: never the key itself, only "•••• last4". */
export const maskedKey = (last4?: string | null) => (last4 ? `•••• ${last4}` : 'No key');

/**
 * Which provider/model a run actually used, and why. Prefers the run's `ai_selection`, else the model-usage rows.
 * `degraded` = a fallback happened (run degraded / usage degraded); `reason` is also returned for deliberate
 * deterministic choices (e.g. allow_hosted_off) so the UI can say why without alarming styling.
 */
export function runModel(run: Pick<InvestigationRun, 'status' | 'usage' | 'error' | 'model_policy'> & { ai_selection?: AISelection | null }): {
  provider: string;
  model: string | null;
  label: string;
  degraded: boolean;
  reason: string | null;
  requested: string | null;
  /** deterministic because that is what was configured (not because a hosted provider failed) */
  deliberate: boolean;
} {
  const sel = run.ai_selection ?? null;
  const usage: ModelUsage[] = run.usage ?? [];
  const hosted = usage.find((u) => u.provider !== 'deterministic' && !u.degraded);
  const last = usage[usage.length - 1];
  const provider = sel?.provider ?? hosted?.provider ?? last?.provider ?? 'deterministic';
  const model = sel?.model ?? hosted?.model ?? last?.model ?? null;
  // A deliberate deterministic choice (purpose set to Deterministic, hosted off, no key...) is not a fallback: nothing failed.
  const deliberate = !!sel && (sel.requested_provider === 'deterministic' || (!!sel.reason && DELIBERATE_CODES.has(sel.reason)));
  const degraded = !deliberate && (run.status === 'degraded' || usage.some((u) => u.degraded) || sel?.degraded === true);
  const name = providerLabel[provider as AIProviderId] ?? provider;
  const label = provider === 'deterministic' ? 'Deterministic' : model ? `${name} · ${model}` : name;
  const code = sel?.reason ?? usage.find((u) => u.reason)?.reason ?? null;
  const reason = degraded ? (reasonText(code) ?? run.error ?? 'The hosted model was unavailable, so the deterministic provider finished the run.') : reasonText(code);
  const requested = sel?.requested_provider && sel.requested_provider !== provider ? String(sel.requested_provider) : null;
  return { provider, model, label, degraded, reason, requested, deliberate: deliberate || (provider === 'deterministic' && !degraded) };
}
