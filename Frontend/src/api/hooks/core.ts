import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { http, type Query } from '../client';
import type {
  AcceptedJob,
  ActionRequest,
  ActionRequestCreate,
  AlertDetail,
  AlertSummary,
  AuditEvent,
  Case,
  CaseCreate,
  CaseEvent,
  CaseSummary,
  Connector,
  ConnectorCreate,
  ConnectorHealth,
  DryRunResult,
  Evidence,
  FeedbackRating,
  InvestigationRun,
  InvestigationRunSummary,
  LoginResult,
  Me,
  NormalizedEvent,
  Overview,
  Priority,
  SystemHealth,
  Tenant,
} from '../types';

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;

/* ------------------------------------------------------------------ queries */

export const qk = {
  me: ['me'] as const,
  health: ['system-health'] as const,
  overview: (w: string) => ['overview', w] as const,
  alerts: (f: object) => ['alerts', f] as const,
  alert: (id: string) => ['alert', id] as const,
  alertEvents: (id: string) => ['alert-events', id] as const,
  evidence: (id: string) => ['evidence', id] as const,
  runs: (f: object) => ['runs', f] as const,
  run: (id: string) => ['run', id] as const,
  cases: ['cases'] as const,
  case: (id: string) => ['case', id] as const,
  actions: (s?: string) => ['actions', s ?? 'all'] as const,
  connectors: ['connectors'] as const,
  connectorHealth: (id: string) => ['connector-health', id] as const,
  audit: (f: object) => ['audit', f] as const,
};

export const useMe = (enabled = true) =>
  useQuery({ queryKey: qk.me, queryFn: () => unwrap(http.get<Me>('/v1/me')), enabled, staleTime: 60_000 });

export const useSystemHealth = () =>
  useQuery({
    queryKey: qk.health,
    queryFn: () => unwrap(http.get<SystemHealth>('/v1/system/health')),
    refetchInterval: 20_000,
    retry: 0,
  });

export const useOverview = (window = '24h') =>
  useQuery({
    queryKey: qk.overview(window),
    queryFn: () => unwrap(http.get<Overview>('/v1/overview', { window })),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

export interface AlertFilters {
  status?: string;
  priority?: string;
  source?: string;
  asset?: string;
  owner?: string;
  technique?: string;
  /** siem: alerts from a SIEM source; triagepilot_rule: raised by one of this tenant's production rules. Any other value is a 422. */
  detection_source?: string;
  q?: string;
}

export const useAlerts = (filters: AlertFilters = {}, poll = false) =>
  useQuery({
    queryKey: qk.alerts(filters),
    queryFn: () => unwrap(http.get<AlertSummary[]>('/v1/alerts', { ...filters, limit: 200 } as Query)),
    placeholderData: keepPreviousData,
    refetchInterval: poll ? 12_000 : false,
  });

/** Disabled until there is an id: an empty id would request `/v1/alerts/` (the list route, redirected by the API). */
export const useAlert = (id: string) =>
  useQuery({ queryKey: qk.alert(id), queryFn: () => unwrap(http.get<AlertDetail>(`/v1/alerts/${id}`)), enabled: !!id });

export const useAlertEvents = (id: string, enabled = true) =>
  useQuery({
    queryKey: qk.alertEvents(id),
    queryFn: () => unwrap(http.get<NormalizedEvent[]>(`/v1/alerts/${id}/events`)),
    enabled,
  });

export const useEvidence = (id: string | undefined) =>
  useQuery({
    queryKey: qk.evidence(id ?? ''),
    queryFn: () => unwrap(http.get<Evidence>(`/v1/evidence/${id}`)),
    enabled: !!id,
  });

export const useRuns = (filters: { alert_id?: string; status?: string } = {}) =>
  useQuery({
    queryKey: qk.runs(filters),
    queryFn: () => unwrap(http.get<InvestigationRunSummary[]>('/v1/investigations', filters)),
    refetchInterval: 8_000,
  });

export const useRun = (id: string) =>
  useQuery({ queryKey: qk.run(id), queryFn: () => unwrap(http.get<InvestigationRun>(`/v1/investigations/${id}`)), enabled: !!id });

export const useCases = () =>
  useQuery({ queryKey: qk.cases, queryFn: () => unwrap(http.get<CaseSummary[]>('/v1/cases', { limit: 200 })) });

export const useCase = (id: string) =>
  useQuery({ queryKey: qk.case(id), queryFn: () => unwrap(http.get<Case>(`/v1/cases/${id}`)), enabled: !!id });

export const useActionRequests = (status?: string) =>
  useQuery({
    queryKey: qk.actions(status),
    queryFn: () => unwrap(http.get<ActionRequest[]>('/v1/action-requests', { status, limit: 200 })),
    // an action that was sent waits for the manager's confirmation: look more often while one is in flight
    refetchInterval: (q) => (q.state.data?.some((x) => x.status === 'executing') ? 5_000 : 15_000),
  });

export const useConnectors = () =>
  useQuery({
    queryKey: qk.connectors,
    queryFn: () => unwrap(http.get<Connector[]>('/v1/connectors')),
    refetchInterval: 20_000,
  });

export const useConnectorHealth = (id: string, enabled: boolean) =>
  useQuery({
    queryKey: qk.connectorHealth(id),
    queryFn: () => unwrap(http.get<ConnectorHealth>(`/v1/connectors/${id}/health`)),
    enabled,
  });

export interface AuditFilters {
  actor?: string;
  resource?: string;
  from?: string;
  to?: string;
}

export const useAuditEvents = (filters: AuditFilters = {}, enabled = true) =>
  useQuery({
    queryKey: qk.audit(filters),
    queryFn: () => unwrap(http.get<AuditEvent[]>('/v1/audit-events', { ...filters, limit: 200 } as Query)),
    enabled,
    retry: (n, err) => (err as { status?: number }).status !== 403 && n < 2,
  });

/* ---------------------------------------------------------------- mutations */

export const login = (email: string, password: string) =>
  unwrap(http.post<LoginResult>('/v1/auth/login', { email, password }));

export const reauth = (password: string) =>
  unwrap(http.post<{ reauth_token: string; expires_at: string }>('/v1/auth/reauth', { password }));

export const switchTenant = (tenant_id: string) =>
  unwrap(http.post<{ token: string; tenant: Tenant }>('/v1/auth/switch-tenant', { tenant_id }));

export function useApiMutations() {
  const qc = useQueryClient();
  const inv = (...keys: (readonly unknown[])[]) => keys.forEach((k) => void qc.invalidateQueries({ queryKey: k as unknown[] }));

  return {
    patchAlert: useMutation({
      mutationFn: ({ id, ...body }: { id: string; status?: string; owner_id?: string | null; priority_override?: { priority: Priority; reason_code: string } }) =>
        unwrap(http.patch<AlertDetail>(`/v1/alerts/${id}`, body)),
      onSuccess: (a) => {
        qc.setQueryData(qk.alert(a.id), a);
        inv(['alerts'], ['audit'], ['overview']);
      },
    }),
    startInvestigation: useMutation({
      mutationFn: ({ alertId, template }: { alertId: string; template?: string }) =>
        unwrap(http.post<AcceptedJob>(`/v1/alerts/${alertId}/investigations`, template ? { template } : {})),
      onSuccess: (_d, v) => inv(['runs'], qk.alert(v.alertId), ['alerts'], ['overview']),
    }),
    cancelRun: useMutation({
      mutationFn: (runId: string) => unwrap(http.post<InvestigationRun>(`/v1/investigations/${runId}/cancel`)),
      onSuccess: (r) => {
        qc.setQueryData(qk.run(r.id), r);
        inv(['runs'], ['alerts']);
      },
    }),
    feedback: useMutation({
      mutationFn: ({ runId, ...body }: { runId: string; rating: FeedbackRating; categories: string[]; note?: string }) =>
        unwrap(http.post<{ ok: boolean }>(`/v1/investigations/${runId}/feedback`, body)),
    }),
    createCase: useMutation({
      mutationFn: ({ key, ...body }: CaseCreate & { key?: string }) => unwrap(http.post<Case>('/v1/cases', body, { idempotencyKey: key })),
      onSuccess: () => inv(qk.cases, ['alerts'], ['alert'], ['overview']),
    }),
    patchCase: useMutation({
      mutationFn: ({ id, ...body }: { id: string; status?: string; severity?: string; owner_id?: string | null; closure_reason?: string; reason?: string }) =>
        unwrap(http.patch<Case>(`/v1/cases/${id}`, body)),
      onSuccess: (c) => {
        qc.setQueryData(qk.case(c.id), c);
        inv(qk.cases, ['overview']);
      },
    }),
    addComment: useMutation({
      mutationFn: ({ caseId, body }: { caseId: string; body: string }) =>
        unwrap(http.post<CaseEvent>(`/v1/cases/${caseId}/comments`, { body })),
      onSuccess: (_e, v) => inv(qk.case(v.caseId)),
    }),
    createActionRequest: useMutation({
      mutationFn: ({ caseId, key, ...body }: { caseId: string; key?: string } & ActionRequestCreate) =>
        unwrap(http.post<ActionRequest>(`/v1/cases/${caseId}/action-requests`, body, { idempotencyKey: key })),
      onSuccess: (a) => inv(['actions'], qk.case(a.case_id), ['overview']),
    }),
    decide: useMutation({
      mutationFn: ({ id, decision, reason, key, reauthToken }: { id: string; decision: 'approve' | 'reject'; reason: string; key?: string; reauthToken?: string }) =>
        unwrap(http.post<ActionRequest>(`/v1/action-requests/${id}/approvals`, { decision, reason }, { idempotencyKey: key, reauthToken })),
      onSuccess: (a) => inv(['actions'], qk.case(a.case_id), ['overview'], ['audit']),
    }),
    dryRun: useMutation({
      mutationFn: (id: string) => unwrap(http.post<DryRunResult>(`/v1/action-requests/${id}/dry-run`)),
    }),
    execute: useMutation({
      mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<ActionRequest>(`/v1/action-requests/${id}/execute`, undefined, { idempotencyKey: key })),
      onSuccess: (a) => inv(['actions'], qk.case(a.case_id), ['overview'], ['audit']),
    }),
    createConnector: useMutation({
      mutationFn: (body: ConnectorCreate) => unwrap(http.post<Connector>('/v1/connectors', body)),
      onSuccess: () => inv(qk.connectors),
    }),
    testConnector: useMutation({
      mutationFn: (id: string) => unwrap(http.post<{ ok: boolean; diagnostics: string[] }>(`/v1/connectors/${id}/test`)),
    }),
    pauseConnector: useMutation({
      mutationFn: ({ id, pause }: { id: string; pause: boolean }) =>
        unwrap(http.post<Connector>(`/v1/connectors/${id}/${pause ? 'pause' : 'resume'}`)),
      onSuccess: () => inv(qk.connectors, ['overview']),
    }),
  };
}
