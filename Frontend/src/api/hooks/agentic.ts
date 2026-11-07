import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { http } from '../client';
import { withShedRetry } from '../shed';
import type {
  AgentIdentity,
  AgentIdentityKind,
  AlertSummary,
  Decoy,
  DecoyKind,
  IncidentDetail,
  IncidentSummary,
  KillSwitchState,
  PageRecord,
  PlatformAgents,
  ScopeViolation,
} from '../types';

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;

/** Review-queue rows: AlertSummary plus optional missing-context fields (proposed contract extension). */
export type ReviewItem = AlertSummary & { completeness?: number; missing_inputs?: string[]; review_reason?: string };

export const qka = {
  incidents: ['incidents'] as const,
  incident: (id: string) => ['incident', id] as const,
  review: ['review-queue'] as const,
  pages: ['pages'] as const,
  decoys: ['decoys'] as const,
  identities: ['agent-identities'] as const,
  violations: (id: string) => ['agent-violations', id] as const,
  platform: ['platform-agents'] as const,
};

export const useIncidents = () =>
  useQuery({ queryKey: qka.incidents, queryFn: () => unwrap(http.get<IncidentSummary[]>('/v1/incidents')), refetchInterval: 20_000 });

export const useIncident = (id: string) =>
  useQuery({ queryKey: qka.incident(id), queryFn: () => unwrap(http.get<IncidentDetail>(`/v1/incidents/${id}`)) });

export const useReviewQueue = () =>
  useQuery({ queryKey: qka.review, queryFn: () => unwrap(http.get<ReviewItem[]>('/v1/review-queue')), refetchInterval: 30_000 });

/** Polled fast: the paging banner must appear within seconds of a page being created. */
export const usePages = () =>
  useQuery({ queryKey: qka.pages, queryFn: () => unwrap(http.get<PageRecord[]>('/v1/pages')), refetchInterval: 10_000 });

export const useDecoys = () => useQuery({ queryKey: qka.decoys, queryFn: () => unwrap(http.get<Decoy[]>('/v1/decoys')), refetchInterval: 20_000 });

export const useAgentIdentities = () =>
  useQuery({ queryKey: qka.identities, queryFn: () => unwrap(http.get<AgentIdentity[]>('/v1/agent-identities')) });

export const useViolations = (id: string) =>
  useQuery({ queryKey: qka.violations(id), queryFn: () => unwrap(http.get<ScopeViolation[]>(`/v1/agent-identities/${id}/violations`)) });

export const usePlatformAgents = (enabled: boolean) =>
  useQuery({
    queryKey: qka.platform,
    queryFn: () => unwrap(http.get<PlatformAgents>('/v1/platform/agents')),
    enabled,
    refetchInterval: 10_000,
    retry: withShedRetry((n, err) => (err as { status?: number }).status !== 403 && n < 2),
  });

export function useAgenticMutations() {
  const qc = useQueryClient();
  const inv = (...keys: (readonly unknown[])[]) => keys.forEach((k) => void qc.invalidateQueries({ queryKey: k as unknown[] }));
  return {
    ackPage: useMutation({
      mutationFn: ({ id, note, key }: { id: string; note?: string; key?: string }) => unwrap(http.post<PageRecord>(`/v1/pages/${id}/ack`, { note }, { idempotencyKey: key })),
      onSuccess: () => inv(qka.pages, ['audit']),
    }),
    createDecoy: useMutation({
      mutationFn: ({ key, ...b }: { kind: DecoyKind; name: string; placement: string; key?: string }) => unwrap(http.post<Decoy>('/v1/decoys', b, { idempotencyKey: key })),
      onSuccess: () => inv(qka.decoys),
    }),
    retireDecoy: useMutation({
      mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<Decoy>(`/v1/decoys/${id}/retire`, undefined, { idempotencyKey: key })),
      onSuccess: () => inv(qka.decoys),
    }),
    createIdentity: useMutation({
      mutationFn: ({ key, ...b }: { name: string; kind: AgentIdentityKind; owner: string; declared_purpose: string; allowed_scopes: string[]; key?: string }) =>
        unwrap(http.post<AgentIdentity>('/v1/agent-identities', b, { idempotencyKey: key })),
      onSuccess: () => inv(qka.identities),
    }),
    engageKillSwitch: useMutation({
      mutationFn: ({ scope, tenant_id, reason, reauthToken, key }: { scope: 'all' | 'tenant'; tenant_id?: string; reason: string; reauthToken: string; key?: string }) =>
        unwrap(http.post<KillSwitchState>('/v1/platform/kill-switch', { scope, tenant_id, reason }, { idempotencyKey: key, reauthToken })),
      onSuccess: () => inv(['system-health'], qka.platform, ['runs'], ['alerts'], ['audit']),
    }),
    releaseKillSwitch: useMutation({
      mutationFn: ({ reason, reauthToken, key }: { reason: string; reauthToken: string; key?: string }) =>
        unwrap(http.post<{ engaged: false }>('/v1/platform/kill-switch/release', { reason }, { idempotencyKey: key, reauthToken })),
      onSuccess: () => inv(['system-health'], qka.platform, ['audit']),
    }),
  };
}
