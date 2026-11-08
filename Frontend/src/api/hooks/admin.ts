import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, fetchFile, http, isUnavailable, saveBlob, type Query } from '../client';
import type {
  AdminUser,
  AdminUserCreate,
  AuditSink,
  AuditSinkVerify,
  Connector,
  NetworkLabelEntry,
  NetworkLabels,
  ConnectorJob,
  PortalSettings,
  RawPayload,
  RetentionRun,
  ConnectorTypeField,
  ConnectorTypeManifest,
  DataExport,
  DetectionRule,
  LoginResult,
  NotificationChannel,
  ChannelTestResult,
  NotificationDelivery,
  OidcConfig,
  RetentionSettings,
  Role,
  ScimToken,
  ScimTokenCreate,
  UsageMetering,
} from '../types';

/** Phase 4: production auth, administration, integrations (docs/contracts/api.md "Phase 4"). */
const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404].includes((err as { status?: number }).status ?? 0) && n < 1;

export const qk4 = {
  oidc: ['oidc-config'] as const,
  users: ['admin-users'] as const,
  scim: ['scim-tokens'] as const,
  channels: ['notification-channels'] as const,
  deliveries: (c?: string) => ['notification-deliveries', c ?? 'all'] as const,
  sink: ['audit-sink'] as const,
  networkLabels: ['network-labels'] as const,
  retention: ['retention'] as const,
  exports: ['data-exports'] as const,
  exp: (id: string) => ['data-export', id] as const,
  metering: (f: object) => ['metering', f] as const,
  connectorTypes: ['connector-types'] as const,
  backfill: (id: string) => ['backfill', id] as const,
  rules: ['rules'] as const,
  rule: (id: string) => ['rule', id] as const,
};

/* ------------------------------------------------------------------ auth */
/** A backend without OIDC (404) behaves like local login only. */
export const LOCAL_ONLY: OidcConfig = { enabled: false, issuer: null, client_id: null, scopes: null, redirect_uri: null, local_login_enabled: true };
export const useOidcConfig = () =>
  useQuery({
    queryKey: qk4.oidc,
    queryFn: async () => {
      try {
        return await unwrap(http.get<OidcConfig>('/v1/auth/oidc/config'));
      } catch (e) {
        if (e instanceof ApiError && (e.status === 404 || isUnavailable(e))) return LOCAL_ONLY;
        throw e;
      }
    },
    staleTime: 5 * 60_000,
    retry: false,
  });

export interface OidcCodeBody { code: string; code_verifier: string; redirect_uri: string; nonce?: string }
export const oidcCallback = (body: OidcCodeBody) => unwrap(http.post<LoginResult>('/v1/auth/oidc/callback', body));
/** OIDC re-authentication (POST /v1/auth/oidc/reauth): exchanges a prompt=login code for a reauth token. */
export const oidcReauth = (body: OidcCodeBody) => unwrap(http.post<{ reauth_token: string; expires_at: string }>('/v1/auth/oidc/reauth', body));

/** Authorization endpoint from the issuer's discovery document (Keycloak-style path as the fallback). */
export async function authorizationEndpoint(issuer: string): Promise<string> {
  const base = issuer.replace(/\/$/, '');
  try {
    const r = await fetch(`${base}/.well-known/openid-configuration`, { headers: { Accept: 'application/json' } });
    if (r.ok) {
      const d = (await r.json()) as { authorization_endpoint?: string };
      if (d.authorization_endpoint) return d.authorization_endpoint;
    }
  } catch {
    /* fall through */
  }
  return `${base}/protocol/openid-connect/auth`;
}

/* ------------------------------------------------------------------ users & SCIM */
export const useAdminUsers = (enabled = true) => useQuery({ queryKey: qk4.users, queryFn: () => unwrap(http.get<AdminUser[]>('/v1/admin/users')), enabled, retry });
export const useScimTokens = (enabled = true) => useQuery({ queryKey: qk4.scim, queryFn: () => unwrap(http.get<ScimToken[]>('/v1/admin/scim/tokens')), enabled, retry });

export function useAdminMutations() {
  const qc = useQueryClient();
  const inv = (...k: (readonly unknown[])[]) => k.forEach((x) => void qc.invalidateQueries({ queryKey: x as unknown[] }));
  return {
    // Creating an admin, or changing a role to/from admin, is a re-authentication moment (X-Reauth-Token).
    createUser: useMutation({ mutationFn: ({ key, reauthToken, ...b }: AdminUserCreate & { key?: string; reauthToken?: string }) => unwrap(http.post<AdminUser>('/v1/admin/users', b, { idempotencyKey: key, reauthToken })), onSuccess: () => inv(qk4.users) }),
    patchUser: useMutation({ mutationFn: ({ id, reauthToken, ...b }: { id: string; role?: Role; status?: 'active' | 'disabled'; reauthToken?: string }) => unwrap(http.patch<AdminUser>(`/v1/admin/users/${id}`, b, { reauthToken })), onSuccess: () => inv(qk4.users, ['audit']) }),
    revokeSessions: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<{ revoked: number }>(`/v1/admin/users/${id}/sessions/revoke`, undefined, { idempotencyKey: key })) }),
    createScim: useMutation({ mutationFn: ({ key, reauthToken, ...b }: ScimTokenCreate & { key?: string; reauthToken?: string }) => unwrap(http.post<ScimToken>('/v1/admin/scim/tokens', b, { idempotencyKey: key, reauthToken })), onSuccess: () => inv(qk4.scim) }),
    revokeScim: useMutation({ mutationFn: ({ id, key, reauthToken }: { id: string; key?: string; reauthToken?: string }) => unwrap(http.post<ScimToken>(`/v1/admin/scim/tokens/${id}/revoke`, undefined, { idempotencyKey: key, reauthToken })), onSuccess: () => inv(qk4.scim) }),
  };
}

/* ------------------------------------------------------------------ notifications */
export const useChannels = (enabled = true) => useQuery({ queryKey: qk4.channels, queryFn: () => unwrap(http.get<NotificationChannel[]>('/v1/notification-channels')), enabled, retry });
export const useDeliveries = (channelId?: string, enabled = true) =>
  useQuery({ queryKey: qk4.deliveries(channelId), queryFn: () => unwrap(http.get<NotificationDelivery[]>('/v1/notification-deliveries', { channel_id: channelId, limit: 50 })), enabled, retry, refetchInterval: 15_000 });

export function useChannelMutations() {
  const qc = useQueryClient();
  const inv = () => {
    void qc.invalidateQueries({ queryKey: qk4.channels });
    void qc.invalidateQueries({ queryKey: ['notification-deliveries'] });
  };
  return {
    // The API treats creating a channel, and changing where one delivers (config / secret), as a re-authentication moment (X-Reauth-Token).
    create: useMutation({ mutationFn: ({ key, reauthToken, ...b }: Omit<NotificationChannel, 'id' | 'last_delivery'> & { key?: string; reauthToken?: string }) => unwrap(http.post<NotificationChannel>('/v1/notification-channels', b, { idempotencyKey: key, reauthToken })), onSuccess: inv }),
    patch: useMutation({ mutationFn: ({ id, reauthToken, ...b }: Partial<NotificationChannel> & { id: string; reauthToken?: string }) => unwrap(http.patch<NotificationChannel>(`/v1/notification-channels/${id}`, b, { reauthToken })), onSuccess: inv }),
    test: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<ChannelTestResult>(`/v1/notification-channels/${id}/test`, undefined, { idempotencyKey: key })), onSuccess: inv }),
    retryDelivery: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<NotificationDelivery>(`/v1/notification-deliveries/${id}/retry`, undefined, { idempotencyKey: key })), onSuccess: inv }),
  };
}

/* ------------------------------------------------------------------ audit sink, retention, export, metering */
export const useAuditSink = (enabled = true) => useQuery({ queryKey: qk4.sink, queryFn: () => unwrap(http.get<AuditSink>('/v1/admin/audit-sink')), enabled, retry, refetchInterval: 20_000 });
export const useNetworkLabels = (enabled = true) => useQuery({ queryKey: qk4.networkLabels, queryFn: () => unwrap(http.get<NetworkLabels>('/v1/admin/network-labels')), enabled, retry });
/** Replaces the whole list. Which addresses detection ignores is a re-authentication moment (X-Reauth-Token). */
export function useSaveNetworkLabels() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ entries, reauthToken }: { entries: NetworkLabelEntry[]; reauthToken?: string }) => unwrap(http.put<NetworkLabels>('/v1/admin/network-labels', { entries }, { reauthToken })),
    onSuccess: (n) => qc.setQueryData(qk4.networkLabels, n),
  });
}
export const useRetention = (enabled = true) => useQuery({ queryKey: qk4.retention, queryFn: () => unwrap(http.get<RetentionSettings>('/v1/admin/retention')), enabled, retry });
/** Exports started in this browser session: the contract only guarantees GET /v1/admin/exports/{id}, not a list. */
const EXPORTS_KEY = 'tp_export_ids';
const sessionExportIds = (): string[] => {
  try {
    return JSON.parse(sessionStorage.getItem(EXPORTS_KEY) ?? '[]') as string[];
  } catch {
    return [];
  }
};
const rememberExport = (id: string) => {
  try {
    sessionStorage.setItem(EXPORTS_KEY, JSON.stringify([id, ...sessionExportIds().filter((x) => x !== id)].slice(0, 20)));
  } catch {
    /* storage unavailable */
  }
};
async function listExports(): Promise<DataExport[]> {
  try {
    return await unwrap(http.get<DataExport[]>('/v1/admin/exports'));
  } catch (e) {
    if (!isUnavailable(e)) throw e;
    // No list route: poll the exports this session started, one by one.
    const all = await Promise.all(sessionExportIds().map((id) => unwrap(http.get<DataExport>(`/v1/admin/exports/${id}`)).catch(() => null)));
    return all.filter((x): x is DataExport => !!x);
  }
}
export const useExports = (enabled = true) =>
  useQuery({
    queryKey: qk4.exports,
    queryFn: listExports,
    enabled,
    retry,
    refetchInterval: (q) => ((q.state.data as DataExport[] | undefined)?.some((x) => x.status === 'queued' || x.status === 'running') ? 1_000 : false),
  });
export const useMetering = (f: { from: string; to: string }, enabled = true) =>
  useQuery({ queryKey: qk4.metering(f), queryFn: () => unwrap(http.get<UsageMetering>('/v1/usage/metering', f as Query)), enabled, retry, placeholderData: keepPreviousData });

export function useOpsMutations() {
  const qc = useQueryClient();
  return {
    saveSink: useMutation({
      // where the audit log goes is a re-authentication moment
      mutationFn: ({ reauthToken, ...b }: Pick<AuditSink, 'kind' | 'config' | 'enabled'> & { reauthToken?: string }) => unwrap(http.put<AuditSink>('/v1/admin/audit-sink', b, { reauthToken })),
      onSuccess: (s) => qc.setQueryData(qk4.sink, s),
    }),
    verifySink: useMutation({ mutationFn: (key?: string) => unwrap(http.post<AuditSinkVerify>('/v1/admin/audit-sink/verify', undefined, { idempotencyKey: key })) }),
    saveRetention: useMutation({
      mutationFn: (b: RetentionSettings) => unwrap(http.put<RetentionSettings>('/v1/admin/retention', b)),
      onSuccess: (s) => qc.setQueryData(qk4.retention, s),
    }),
    startExport: useMutation({
      mutationFn: (key?: string) => unwrap(http.post<DataExport>('/v1/admin/exports', {}, { idempotencyKey: key })),
      onSuccess: (x) => {
        rememberExport(x.id);
        void qc.invalidateQueries({ queryKey: qk4.exports });
      },
    }),
  };
}
/* retention runs and the customer portal (backend item 12) */
const runActive = (r: RetentionRun) => r.status === 'queued' || r.status === 'running';
export const useRetentionRuns = (enabled = true) =>
  useQuery({
    queryKey: ['retention-runs'] as const,
    queryFn: () => unwrap(http.get<RetentionRun[]>('/v1/admin/retention/runs', { limit: 20 })),
    enabled,
    retry,
    refetchInterval: (q) => ((q.state.data as RetentionRun[] | undefined)?.some(runActive) ? 1_500 : false),
  });
export function useRetentionRunMutations() {
  const qc = useQueryClient();
  const inv = () => void qc.invalidateQueries({ queryKey: ['retention-runs'] });
  return {
    run: useMutation({ mutationFn: (key?: string) => unwrap(http.post<RetentionRun>('/v1/admin/retention/run', undefined, { idempotencyKey: key })), onSuccess: inv }),
    retry: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<RetentionRun>(`/v1/admin/retention/runs/${id}/retry`, undefined, { idempotencyKey: key })), onSuccess: inv }),
  };
}
export const usePortalSettings = (enabled = true) => useQuery({ queryKey: ['portal-settings'] as const, queryFn: () => unwrap(http.get<PortalSettings>('/v1/admin/portal')), enabled, retry });
export function useSavePortalSettings() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: (b: { comments_enabled: boolean }) => unwrap(http.put<PortalSettings>('/v1/admin/portal', b)), onSuccess: (s) => qc.setQueryData(['portal-settings'], s) });
}
/** A finished export is a zip behind auth: fetched with the bearer token, then saved (the API sends X-Manifest-SHA256). */
export async function downloadExport(x: DataExport) {
  const { blob, filename } = await fetchFile(`/v1/admin/exports/${x.id}/download`);
  saveBlob(blob, filename ?? `triagepilot-export-${x.id}.zip`);
}

export async function downloadMeteringCsv(f: { from: string; to: string }) {
  const { blob, filename } = await fetchFile('/v1/usage/metering', { ...f, format: 'csv' });
  saveBlob(blob, filename ?? `usage-metering-${f.from.slice(0, 10)}-${f.to.slice(0, 10)}.csv`);
}

/* ------------------------------------------------------------------ connectors */
const FIELD_KIND: Record<string, ConnectorTypeField['kind']> = { url: 'url', string: 'text', text: 'text', enum: 'select', select: 'select', boolean: 'boolean', integer: 'number', number: 'number', multi: 'multi' };
const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
/** The API's manifest (title, egress_destinations, capabilities, secret{label,format}, field `type`) to the UI's shape. */
export function normalizeManifest(raw: Record<string, unknown>): ConnectorTypeManifest {
  const rawFields = (Array.isArray(raw.config_fields) ? raw.config_fields : []) as Record<string, unknown>[];
  const secretFieldRaw = rawFields.find((f) => f.type === 'secret' || f.kind === 'secret');
  const sec = raw.secret as { label?: string; format?: string } | null | undefined;
  const capabilities = arr(raw.capabilities);
  const supported_actions = arr(raw.supported_actions);
  return {
    type: String(raw.type),
    name: String(raw.title ?? raw.name ?? raw.type),
    direction: raw.direction === 'action' || supported_actions.length > 0 || capabilities.includes('actions') ? 'action' : 'intake',
    category: raw.category as string | undefined,
    description: String(raw.description ?? ''),
    capabilities,
    required_scopes: arr(raw.required_scopes),
    fields_collected: arr(raw.fields_collected),
    egress_hosts: arr(raw.egress_destinations ?? raw.egress_hosts),
    supported_versions: arr(raw.supported_versions),
    supported_actions,
    licensing_note: String(raw.licensing_note ?? ''),
    rate_limit: (raw.rate_limit as string | null | undefined) ?? null,
    retry_policy: (raw.retry_policy as string | null | undefined) ?? null,
    known_limitations: arr(raw.known_limitations),
    data_classification: (raw.data_classification as string | null | undefined) ?? null,
    // The API sends {label, format} (and, when it knows, `required`). A label that says "(optional)" is optional: the wizard must not demand it.
    secret: sec?.label
      ? { label: sec.label.replace(/\s*\(optional\)\s*$/i, ''), format: sec.format, required: typeof (sec as { required?: unknown }).required === 'boolean' ? !!(sec as { required?: boolean }).required : !/optional/i.test(sec.label) }
      : secretFieldRaw
        ? { label: String(secretFieldRaw.label), format: secretFieldRaw.help as string | undefined, required: !!secretFieldRaw.required }
        : null,
    config_fields: rawFields
      .filter((f) => f !== secretFieldRaw)
      .map((f) => ({
        name: String(f.name),
        label: String(f.label ?? f.name),
        kind: FIELD_KIND[String(f.type ?? f.kind)] ?? 'text',
        required: !!f.required,
        help: f.help as string | undefined,
        options: Array.isArray(f.options) ? f.options.map(String) : undefined,
        default: f.default,
        min: typeof f.min === 'number' ? f.min : undefined,
        max: typeof f.max === 'number' ? f.max : undefined,
      })),
  };
}
/** Pull-based types: poll now and backfill apply (from the manifest's capabilities; Wazuh/Elastic when unknown). */
export const canPoll = (m: ConnectorTypeManifest | undefined, type: string) => (m ? m.capabilities.includes('poll') : type === 'wazuh' || type === 'elastic');
export const canBackfill = (m: ConnectorTypeManifest | undefined, type: string) => (m ? m.capabilities.includes('backfill') : type === 'wazuh' || type === 'elastic');
/** Form strings to typed config values for the API (numbers, booleans, lists); blanks are left out so defaults apply. */
export function typedConfig(fields: ConnectorTypeField[], values: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values)) {
    if (v === '') continue;
    const f = fields.find((x) => x.name === k);
    out[k] = f?.kind === 'number' ? Number(v) : f?.kind === 'boolean' ? v === 'true' : f?.kind === 'multi' ? v.split(',').filter(Boolean) : v;
  }
  return out;
}
/**
 * PATCH /v1/connectors/{id} merges `config`: a key left out keeps its stored value, an explicit null removes it. So a form field that was emptied must be sent as null, or the old value stays.
 * Returns `{ field: null }` for each manifest field the user blanked that has a stored value; fields that were already empty are not mentioned.
 */
export function clearedConfig(fields: ConnectorTypeField[], values: Record<string, string>, stored: Record<string, unknown>): Record<string, null> {
  const out: Record<string, null> = {};
  for (const f of fields) {
    if ((values[f.name] ?? '') === '' && stored[f.name] !== undefined && stored[f.name] !== null) out[f.name] = null;
  }
  return out;
}
/** Range and required checks per field; returns messages keyed by field name. */
export function configErrors(fields: ConnectorTypeField[], values: Record<string, string>): Record<string, string> {
  const e: Record<string, string> = {};
  for (const f of fields) {
    const v = values[f.name] ?? '';
    if (f.required && !v.trim()) e[f.name] = 'Required.';
    else if (f.kind === 'number' && v !== '') {
      const n = Number(v);
      if (!Number.isFinite(n) || !Number.isInteger(n)) e[f.name] = 'A whole number.';
      else if (f.min !== undefined && n < f.min) e[f.name] = `At least ${f.min}.`;
      else if (f.max !== undefined && n > f.max) e[f.name] = `At most ${f.max}.`;
    }
  }
  return e;
}
/** Initial form values: existing config first, else the manifest's defaults. */
export function configValues(fields: ConnectorTypeField[], current?: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of fields) {
    const v = current && f.name in current ? current[f.name] : f.default;
    out[f.name] = v == null ? '' : Array.isArray(v) ? v.join(',') : String(v);
  }
  return out;
}
export const useConnectorTypes = (enabled = true) =>
  useQuery({
    queryKey: qk4.connectorTypes,
    queryFn: async () => (await unwrap(http.get<Record<string, unknown>[]>('/v1/connector-types'))).map(normalizeManifest),
    enabled,
    retry,
    staleTime: 10 * 60_000,
  });
export const jobFinished = (j?: ConnectorJob) => !!j && (j.status === 'succeeded' || j.status === 'failed' || j.status === 'done');
/** Percent when the API reports one; 100 when finished; null while running without a known total. */
export function jobPercent(j: ConnectorJob): number | null {
  const p = j.progress as Record<string, unknown> | number | undefined;
  if (typeof p === 'number') return p;
  if (p && typeof p.percent === 'number') return p.percent;
  if (j.status === 'succeeded' || j.status === 'done') return 100;
  return null;
}
export const jobEvents = (j: ConnectorJob) => {
  const p = j.progress as Record<string, unknown>;
  return Number(p?.accepted ?? p?.fetched ?? p?.events ?? 0) || 0;
};
export const useConnectorJob = (id: string | null) =>
  useQuery({
    queryKey: qk4.backfill(id ?? ''),
    queryFn: () => unwrap(http.get<ConnectorJob>(`/v1/connector-jobs/${id}`)),
    enabled: !!id,
    refetchInterval: (q) => (jobFinished(q.state.data as ConnectorJob | undefined) ? false : 1_000),
  });
export const useBackfill = useConnectorJob;
export const useConnectorJobs = (connectorId: string | null) =>
  useQuery({
    queryKey: ['connector-jobs', connectorId ?? ''] as const,
    queryFn: () => unwrap(http.get<ConnectorJob[]>(`/v1/connectors/${connectorId}/jobs`)),
    enabled: !!connectorId,
    retry,
    refetchInterval: (q) => ((q.state.data as ConnectorJob[] | undefined)?.some((j) => !jobFinished(j)) ? 2_000 : false),
  });
export const startBackfill = (id: string, body: { from: string; to: string }, key?: string) => unwrap(http.post<ConnectorJob>(`/v1/connectors/${id}/backfill`, body, { idempotencyKey: key }));

/** Edit, rotate the credential (write-only, reauth) and poll now. */
export function useConnectorAdmin() {
  const qc = useQueryClient();
  const inv = (id: string) => {
    void qc.invalidateQueries({ queryKey: ['connectors'] });
    void qc.invalidateQueries({ queryKey: ['connector-jobs', id] });
  };
  return {
    patch: useMutation({
      mutationFn: ({ id, ...b }: { id: string; name?: string; config?: Record<string, unknown> }) => unwrap(http.patch<Connector>(`/v1/connectors/${id}`, b)),
      onSuccess: (c) => inv(c.id),
    }),
    rotateSecret: useMutation({
      mutationFn: ({ id, secret, reauthToken }: { id: string; secret: string; reauthToken?: string }) => unwrap(http.post<Connector>(`/v1/connectors/${id}/rotate-secret`, { secret }, { reauthToken })),
      onSuccess: (c) => inv(c.id),
    }),
    poll: useMutation({
      mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<{ queued: boolean }>(`/v1/connectors/${id}/poll`, undefined, { idempotencyKey: key })),
      onSuccess: (_r, v) => inv(v.id),
    }),
  };
}

/** GET /v1/evidence/{id}/raw: fetched only on request (the read is audited). */
export const useEvidenceRaw = (id: string | null) =>
  useQuery({ queryKey: ['evidence-raw', id ?? ''] as const, queryFn: () => unwrap(http.get<RawPayload>(`/v1/evidence/${id}/raw`)), enabled: !!id, retry: false, staleTime: 60_000 });

/* ------------------------------------------------------------------ detection rules */
export const useRules = () => useQuery({ queryKey: qk4.rules, queryFn: () => unwrap(http.get<DetectionRule[]>('/v1/rules')), retry });
export const useRule = (id: string | null) => useQuery({ queryKey: qk4.rule(id ?? ''), queryFn: () => unwrap(http.get<DetectionRule>(`/v1/rules/${id}`)), enabled: !!id, retry });
export function useRuleMutations() {
  const qc = useQueryClient();
  const set = (r: DetectionRule) => {
    qc.setQueryData(qk4.rule(r.id), r);
    void qc.invalidateQueries({ queryKey: qk4.rules });
  };
  return {
    importYaml: useMutation({ mutationFn: ({ yaml, key }: { yaml: string; key?: string }) => unwrap(http.post<DetectionRule>('/v1/rules', { yaml }, { idempotencyKey: key })), onSuccess: set }),
    test: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<DetectionRule>(`/v1/rules/${id}/test`, undefined, { idempotencyKey: key })), onSuccess: set }),
    /** Admin only: states the licence of a rule that has none, from recorded provenance (409 when it already has one). Metadata: no new version. */
    setLicense: useMutation({ mutationFn: ({ id, license, basis }: { id: string; license: string; basis: string }) => unwrap(http.put<DetectionRule>(`/v1/rules/${id}/license`, { license, basis })), onSuccess: set }),
    /** Two-person: the first call records the request; a different user's call promotes. */
    promote: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<DetectionRule>(`/v1/rules/${id}/promote`, undefined, { idempotencyKey: key })), onSuccess: set }),
    /** Switches a production rule off at once (soc_manager or admin; the reason is required and audited). Re-auth when the API asks for it. */
    disable: useMutation({ mutationFn: ({ id, reason, key, reauthToken }: { id: string; reason: string; key?: string; reauthToken?: string }) => unwrap(http.post<DetectionRule>(`/v1/rules/${id}/disable`, { reason }, { idempotencyKey: key, reauthToken })), onSuccess: set }),
  };
}
export async function exportRule(id: string) {
  const { blob, filename } = await fetchFile(`/v1/rules/${id}/export`);
  saveBlob(blob, filename ?? `${id}.yml`);
}
