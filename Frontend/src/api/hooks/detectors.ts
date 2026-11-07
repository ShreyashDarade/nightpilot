import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { Envelope } from '../types';
import { http, isUnavailable } from '../client';
import { isScanActive, type AgentCreated, type AgentIdentity, type AiAgentSafety, type Category, type Detector, type Finding, type NotificationRule, type ProtectionSummary, type Scan, type Severity } from '@/lib/domain/detectors';
import type { NotificationDelivery } from '../types';

/** Threat detectors (docs/audit/detectors_api_contract.txt). Lists are {items, next_cursor}; the API's usual envelope may carry them as `data.items` or as `data` with `meta.next_cursor`: both are read. */
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404, 422].includes((err as { status?: number }).status ?? 0) && n < 1;

type Loose<T> = Envelope<T> | { items?: T; next_cursor?: string | null; data?: unknown; meta?: Envelope<T>['meta'] };
export function pageOf<T>(env: unknown): { items: T[]; next: string | null } {
  const e = env as { data?: unknown; items?: unknown; next_cursor?: string | null; meta?: { next_cursor?: string | null } };
  const d = e.data;
  if (Array.isArray(d)) return { items: d as T[], next: e.meta?.next_cursor ?? null };
  const holder = (d && typeof d === 'object' ? d : e) as { items?: unknown; next_cursor?: string | null };
  return { items: Array.isArray(holder.items) ? (holder.items as T[]) : [], next: holder.next_cursor ?? e.meta?.next_cursor ?? null };
}
export function itemOf<T>(env: unknown): T {
  const e = env as { data?: unknown };
  return (e.data ?? env) as T;
}
void (null as unknown as Loose<unknown>);

export const qkDet = {
  summary: ['protection', 'summary'] as const,
  detectors: (category?: string) => ['protection', 'detectors', category ?? 'all'] as const,
  detector: (id: string) => ['protection', 'detector', id] as const,
  findings: (key: string) => ['protection', 'findings', key] as const,
  scans: ['protection', 'scans'] as const,
  scan: (id: string) => ['protection', 'scan', id] as const,
  rules: ['protection', 'notification-rules'] as const,
  deliveries: (id: string) => ['protection', 'notification-rules', id, 'deliveries'] as const,
  agents: ['protection', 'agents'] as const,
  safety: ['protection', 'ai-agent-safety'] as const,
};

export const useProtectionSummary = () => useQuery({ queryKey: qkDet.summary, queryFn: async () => itemOf<ProtectionSummary>(await http.get('/v1/protection/summary')), retry, refetchInterval: 30_000 });

export const useDetectors = (category?: Category) =>
  useQuery({ queryKey: qkDet.detectors(category), queryFn: async () => pageOf<Detector>(await http.get('/v1/detectors', { category })).items, retry });

export const useDetector = (id: string | null) =>
  useQuery({ queryKey: qkDet.detector(id ?? ''), queryFn: async () => itemOf<Detector>(await http.get(`/v1/detectors/${id}`)), enabled: !!id, retry });

export function useDetectorMutations() {
  const qc = useQueryClient();
  return {
    /** admin: enable/disable and thresholds; a reason of at least 10 characters is required and audited */
    patch: useMutation({
      mutationFn: async ({ id, ...body }: { id: string; enabled?: boolean; config?: Record<string, unknown>; reason: string }) => itemOf<Detector>(await http.patch(`/v1/detectors/${id}`, body)),
      onSuccess: (d) => {
        qc.setQueryData(qkDet.detector(d.id), d);
        void qc.invalidateQueries({ queryKey: ['protection'] });
      },
    }),
  };
}

/** Findings of one detector, newest first, paged by cursor. */
export const useDetectorFindings = (id: string | null) =>
  useInfiniteQuery({
    queryKey: qkDet.findings(`detector:${id}`),
    queryFn: async ({ pageParam }) => pageOf<Finding>(await http.get(`/v1/detectors/${id}/findings`, { cursor: pageParam ?? undefined })),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next,
    enabled: !!id,
    retry,
  });

/** Findings across detectors, optionally of one category and of at least `minSeverity` (this severity or worse; the API's `min_severity`). */
export const useFindings = (f: { category?: Category; minSeverity?: Severity }, enabled = true) =>
  useInfiniteQuery({
    queryKey: qkDet.findings(`all:${f.category ?? ''}:${f.minSeverity ?? ''}`),
    queryFn: async ({ pageParam }) => pageOf<Finding>(await http.get('/v1/findings', { category: f.category, min_severity: f.minSeverity, cursor: pageParam ?? undefined })),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next,
    enabled,
    retry,
    refetchInterval: 30_000,
  });

/* ------------------------------------------------------------------ repository scans */
export const useScans = () =>
  useQuery({
    queryKey: qkDet.scans,
    queryFn: async () => pageOf<Scan>(await http.get('/v1/scans')).items,
    retry,
    refetchInterval: (q) => (q.state.data?.some((s) => isScanActive(s.status)) ? 3_000 : 20_000),
  });

/** One scan with its findings once completed; polls every 2 s while it runs. */
export const useScan = (id: string) =>
  useQuery({
    queryKey: qkDet.scan(id),
    queryFn: async () => itemOf<Scan>(await http.get(`/v1/scans/${id}`)),
    enabled: !!id,
    retry,
    refetchInterval: (q) => (q.state.data && !isScanActive(q.state.data.status) ? false : 2_000),
  });

export function useScanMutations() {
  const qc = useQueryClient();
  const done = (s: Scan) => {
    qc.setQueryData(qkDet.scan(s.id), s);
    void qc.invalidateQueries({ queryKey: qkDet.scans });
  };
  return {
    /** a git URL (https), fetched through the platform's egress gateway; the repository's code is never run */
    startUrl: useMutation({ mutationFn: async ({ url, key }: { url: string; key?: string }) => itemOf<Scan>(await http.post('/v1/scans/repositories', { url }, { idempotencyKey: key })), onSuccess: done }),
    /** an uploaded .zip or .tar.gz */
    startArchive: useMutation({
      mutationFn: async ({ file, key }: { file: File; key?: string }) => {
        const form = new FormData();
        form.append('archive', file, file.name);
        return itemOf<Scan>(await http.postForm('/v1/scans/repositories', form, { idempotencyKey: key }));
      },
      onSuccess: done,
    }),
  };
}

/* ------------------------------------------------------------------ notification rules */
export const useNotificationRules = () => useQuery({ queryKey: qkDet.rules, queryFn: async () => pageOf<NotificationRule>(await http.get('/v1/notification-rules')).items, retry });

export const useRuleDeliveries = (id: string | null) =>
  useQuery({ queryKey: qkDet.deliveries(id ?? ''), queryFn: async () => pageOf<NotificationDelivery>(await http.get(`/v1/notification-rules/${id}/deliveries`)).items, enabled: !!id, retry, refetchInterval: 10_000 });

export function useNotificationRuleMutations() {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: qkDet.rules });
  return {
    create: useMutation({
      mutationFn: async ({ key, ...body }: { name: string; match: NotificationRule['match']; channel_id: string; enabled: boolean; key?: string }) => itemOf<NotificationRule>(await http.post('/v1/notification-rules', body, { idempotencyKey: key })),
      onSuccess: refresh,
    }),
    remove: useMutation({ mutationFn: (id: string) => http.delete(`/v1/notification-rules/${id}`).then(() => undefined), onSuccess: refresh }),
    /** sends a test-labelled payload to the rule's channel; 202 with the delivery id */
    test: useMutation({
      mutationFn: async ({ id, key }: { id: string; key?: string }) => itemOf<{ delivery_id: string }>(await http.post(`/v1/notification-rules/${id}/test`, undefined, { idempotencyKey: key })),
      onSuccess: (_d, v) => void qc.invalidateQueries({ queryKey: qkDet.deliveries(v.id) }),
    }),
  };
}

/* ------------------------------------------------------------------ AI agents */
export const useAgents = () => useQuery({ queryKey: qkDet.agents, queryFn: async () => pageOf<AgentIdentity>(await http.get('/v1/agents')).items, retry });
export const useAiAgentSafety = () => useQuery({ queryKey: qkDet.safety, queryFn: async () => itemOf<AiAgentSafety>(await http.get('/v1/protection/ai-agent-safety')), retry, refetchInterval: 30_000 });

export function useAgentMutations() {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: ['protection'] });
  return {
    create: useMutation({
      mutationFn: async ({ key, ...body }: { name: string; kind: AgentIdentity['kind']; allowed_actions: string[]; allowed_egress: string[]; decoys: boolean; key?: string }) => itemOf<AgentCreated>(await http.post('/v1/agents', body, { idempotencyKey: key })),
      onSuccess: refresh,
    }),
    /** admin: disable or enable an agent, or change what it may do; the reason (10+ characters) is audited */
    patch: useMutation({
      mutationFn: async ({ id, ...body }: { id: string; disabled?: boolean; allowed_actions?: string[]; allowed_egress?: string[]; reason: string }) => itemOf<AgentIdentity>(await http.patch(`/v1/agents/${id}`, body)),
      onSuccess: refresh,
    }),
  };
}
