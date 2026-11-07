import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, http, isUnavailable } from '../client';
import { withShedRetry } from '../shed';
import type { AIModelInfo, AIProviderId, AIProviderInfo, AIProviderTestResult, AIRecommended, AISettings, AISettingsUpdate, AIUsageSummary } from '../types';

/** Phase 3: AI model selection with the tenant's own keys (docs/contracts/api.md "Phase 3"). */

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = withShedRetry((n: number, err: unknown) => !isUnavailable(err) && ![403, 404].includes((err as { status?: number }).status ?? 0) && n < 2);

export const qkAi = {
  providers: ['ai-providers'] as const,
  models: (p: string) => ['ai-models', p] as const,
  settings: ['ai-settings'] as const,
  usage: (f: object) => ['ai-usage', f] as const,
};

export const useAiProviders = (enabled = true) =>
  useQuery({ queryKey: qkAi.providers, queryFn: () => unwrap(http.get<AIProviderInfo[]>('/v1/ai/providers')), enabled, retry });

/** Live-listed with the tenant's key when set (cached 10 min server-side), else the bundled catalog. */
export const useAiModels = (provider: AIProviderId | null) =>
  useQuery({
    queryKey: qkAi.models(provider ?? ''),
    queryFn: () => unwrap(http.get<AIModelInfo[]>(`/v1/ai/providers/${provider}/models`)),
    enabled: !!provider && provider !== 'deterministic',
    staleTime: 5 * 60_000,
    retry,
  });

interface SettingsEntry { settings: AISettings; recommended: AIRecommended }
const fetchSettings = async (): Promise<SettingsEntry> => {
  const env = await http.get<AISettings>('/v1/ai/settings');
  return { settings: env.data, recommended: ((env.meta as { recommended?: AIRecommended }).recommended ?? {}) };
};
export const useAiSettings = (enabled = true) =>
  useQuery({ queryKey: qkAi.settings, queryFn: fetchSettings, select: (d) => d.settings, enabled, retry });
/** Recommended limits and default model ids from the API (never hardcoded in components). */
export const useAiRecommended = (enabled = true) =>
  useQuery({ queryKey: qkAi.settings, queryFn: fetchSettings, select: (d) => d.recommended, enabled, retry });

export const useAiUsage = (f: { from: string; to: string }, enabled = true) =>
  useQuery({ queryKey: qkAi.usage(f), queryFn: () => unwrap(http.get<AIUsageSummary>('/v1/ai/usage', f)), enabled, retry });

/** 409 on PUT /v1/ai/settings: someone else saved first (If-Match version is stale). */
export const isStaleVersion = (e: unknown) => e instanceof ApiError && e.status === 409;

export function useAiMutations() {
  const qc = useQueryClient();
  const setProvider = (p: AIProviderInfo) => qc.setQueryData<AIProviderInfo[]>(qkAi.providers, (xs) => xs?.map((x) => (x.id === p.id ? p : x)));
  return {
    /** Write-only: the response never contains the key, only `key_last4`. */
    setKey: useMutation({
      mutationFn: ({ provider, apiKey, reauthToken }: { provider: AIProviderId; apiKey: string; reauthToken: string }) =>
        unwrap(http.put<AIProviderInfo>(`/v1/ai/providers/${provider}/key`, { api_key: apiKey }, { reauthToken })),
      onSuccess: (p) => {
        setProvider(p);
        void qc.invalidateQueries({ queryKey: qkAi.models(p.id) });
      },
    }),
    removeKey: useMutation({
      mutationFn: ({ provider, reason, reauthToken, key }: { provider: AIProviderId; reason: string; reauthToken: string; key?: string }) =>
        unwrap(http.post<AIProviderInfo>(`/v1/ai/providers/${provider}/key/remove`, { reason }, { reauthToken, idempotencyKey: key })),
      onSuccess: (p) => {
        setProvider(p);
        void qc.invalidateQueries({ queryKey: qkAi.models(p.id) });
      },
    }),
    test: useMutation({
      mutationFn: ({ provider, key }: { provider: AIProviderId; key?: string }) => unwrap(http.post<AIProviderTestResult>(`/v1/ai/providers/${provider}/test`, undefined, { idempotencyKey: key })),
      onSuccess: () => void qc.invalidateQueries({ queryKey: qkAi.providers }),
    }),
    /** Optimistic concurrency: If-Match carries the version that was loaded. */
    /** Returns the saved settings plus any `meta.warnings` (e.g. "cost cap not enforceable for <model>"). */
    saveSettings: useMutation({
      mutationFn: async ({ version, body, reauthToken }: { version: number; body: AISettingsUpdate; reauthToken?: string }) => {
        const env = await http.put<AISettings>('/v1/ai/settings', body, { headers: { 'If-Match': String(version) }, reauthToken });
        return { settings: env.data, warnings: env.meta.warnings ?? [] };
      },
      onSuccess: ({ settings }) => {
        qc.setQueryData<SettingsEntry>(qkAi.settings, (old) => ({ settings, recommended: old?.recommended ?? {} }));
        void qc.invalidateQueries({ queryKey: qkAi.providers }); // region changes move api_host
        void qc.invalidateQueries({ queryKey: ['system-health'] });
      },
    }),
  };
}
