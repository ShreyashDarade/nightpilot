import type { AIModelInfo, AIProviderId, AIProviderStatus, AIPurpose, InvestigationRun, ModelUsage } from '@/api/types';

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

/** "$4.00 / $20.00 per Mtok"; "unmetered" when either price is unknown (never a guessed number). */
export function priceLabel(m: Pick<AIModelInfo, 'input_usd_per_mtok' | 'output_usd_per_mtok'>): string {
  const i = m.input_usd_per_mtok;
  const o = m.output_usd_per_mtok;
  if (i == null || o == null) return 'unmetered';
  const f = (v: number) => `$${v.toFixed(2)}`;
  return `${f(i)} in / ${f(o)} out per Mtok`;
}

/** 1_000_000 → "1M", 200_000 → "200K", null → "—". */
export function contextLabel(n?: number | null): string {
  if (n == null) return '—';
  if (n >= 1_000_000) return `${+(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${Math.round(n / 1_000)}K`;
  return String(n);
}

/** Key display: never the key itself, only "•••• last4". */
export const maskedKey = (last4?: string | null) => (last4 ? `•••• ${last4}` : 'No key');

/**
 * Which provider/model a run actually used, and why it fell back if it did. Prefers the run's own record
 * (Phase 3 fields), else the model-usage rows the run already carries.
 */
export function runModel(run: Pick<InvestigationRun, 'status' | 'usage' | 'error' | 'model_policy'> & { ai_provider?: AIProviderId | null; ai_model?: string | null; degraded_reason?: string | null }): {
  provider: string;
  model: string | null;
  label: string;
  degraded: boolean;
  reason: string | null;
} {
  const usage: ModelUsage[] = run.usage ?? [];
  const hosted = usage.find((u) => u.provider !== 'deterministic' && !u.degraded);
  const last = usage[usage.length - 1];
  const provider = run.ai_provider ?? hosted?.provider ?? last?.provider ?? 'deterministic';
  const model = run.ai_model ?? hosted?.model ?? last?.model ?? null;
  const degraded = run.status === 'degraded' || usage.some((u) => u.degraded) || !!run.degraded_reason;
  const name = providerLabel[provider as AIProviderId] ?? provider;
  const label = provider === 'deterministic' ? 'Deterministic' : model ? `${name} · ${model}` : name;
  return { provider, model, label, degraded, reason: degraded ? (run.degraded_reason ?? run.error ?? 'The hosted model was unavailable, so the deterministic provider finished the run.') : null };
}
