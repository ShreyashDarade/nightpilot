import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchFile, http, saveBlob, type Query } from '../client';
import { withShedRetry } from '../shed';

/* Gap-closure batch: dead letters (admin), case tasks, case tickets and ticket deliveries. Shapes from the API's OpenAPI. */

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = withShedRetry((n: number, e: unknown) => !(e instanceof Error && 'status' in e && [401, 403, 404, 405, 501].includes((e as { status: number }).status)) && n < 2);

/* ------------------------------------------------------------------ dead letters */
export interface DeadLetter {
  id: string;
  source: string;
  raw_event_id: string | null;
  reason_code: string;
  detail: string;
  created_at: string;
  replayed_at: string | null;
  /** false when the raw payload is gone (a connector's counts-only record, or expired by retention) */
  replayable: boolean;
  raw_status?: string | null;
}
export interface DeadLetterDetail extends DeadLetter {
  /** hash, size, received_at, parser_version, parse_issues, retention class */
  raw?: Record<string, unknown> | null;
  /** the stored event (JSON), capped at 64 KB by the API; untrusted */
  payload?: unknown;
  payload_truncated?: boolean;
}
export interface ReplayResult {
  replayed: number;
  /** true: re-queued for the intake consumers (async mode); false: processed during the request */
  queued: boolean;
  /** sync mode: accepted / duplicate / rejected */
  outcome: Record<string, number>;
}
export interface DeadLetterFilter {
  status?: 'open' | 'replayed';
  reason_code?: string;
  source?: string;
}
export const BULK_REPLAY_MAX = 500;

export const useDeadLetters = (f: DeadLetterFilter, enabled = true) =>
  useQuery({
    queryKey: ['dead-letters', f] as const,
    queryFn: async () => {
      // walk every page (the API pages at <= 200); the console caps the walk so a flood can't hang the screen
      const rows: DeadLetter[] = [];
      let cursor: string | null = null;
      for (let page = 0; page < 10; page++) {
        const env: { data: DeadLetter[]; meta: { next_cursor?: string | null } } = await http.get<DeadLetter[]>('/v1/admin/dead-letters', { ...f, limit: 200, cursor: cursor ?? undefined } as Query);
        rows.push(...env.data);
        cursor = env.meta.next_cursor ?? null;
        if (!cursor) break;
      }
      return { rows, truncated: !!cursor };
    },
    enabled,
    retry,
    placeholderData: keepPreviousData,
  });
export const useDeadLetter = (id: string | null) =>
  useQuery({ queryKey: ['dead-letter', id ?? ''] as const, queryFn: () => unwrap(http.get<DeadLetterDetail>(`/v1/admin/dead-letters/${id}`)), enabled: !!id, retry });

export function useDeadLetterReplay() {
  const qc = useQueryClient();
  const inv = () => {
    void qc.invalidateQueries({ queryKey: ['dead-letters'] });
    void qc.invalidateQueries({ queryKey: ['dead-letter'] });
  };
  return {
    one: useMutation({ mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<ReplayResult>(`/v1/admin/dead-letters/${id}/replay`, undefined, { idempotencyKey: key })), onSuccess: inv }),
    bulk: useMutation({
      mutationFn: ({ key, ...b }: { ids?: string[]; reason_code?: string; source?: string; limit: number; key?: string }) => unwrap(http.post<ReplayResult>('/v1/admin/dead-letters/replay', b, { idempotencyKey: key })),
      onSuccess: inv,
    }),
  };
}

/** "Re-queued" (async intake) vs "processed now" (sync), with the sync outcome counts. */
export function replaySummary(r: ReplayResult): string {
  if (r.replayed === 0) return 'Nothing to replay: the selection was already replayed or has no stored payload.';
  const n = `${r.replayed} dead letter${r.replayed === 1 ? '' : 's'}`;
  if (r.queued) return `${n} re-queued for intake. They are processed in the background; refresh to see the results.`;
  const o = r.outcome ?? {};
  const parts = [o.accepted ? `${o.accepted} accepted` : null, o.duplicate ? `${o.duplicate} duplicate` : null, o.rejected ? `${o.rejected} rejected again` : null].filter(Boolean);
  return `${n} processed now${parts.length ? `: ${parts.join(', ')}` : ''}.`;
}

/** POST /v1/ingest/events: 200 in sync mode, 202 with `queued: true` in async mode (stored and queued, not yet processed). */
export interface IngestResult {
  accepted: number;
  duplicates: number;
  rejected: { index: number; code: string; message: string }[];
  schema_version?: string;
  queued?: boolean;
}

/** In async mode "accepted" means stored and queued; normalization, scoring and correlation follow. Never say "processed" then. */
export function ingestSummary(r: IngestResult): string {
  const rej = r.rejected?.length ?? 0;
  const parts = [`${r.accepted} ${r.queued ? 'queued' : 'accepted'}`, r.duplicates ? `${r.duplicates} duplicate` : null, rej ? `${rej} rejected` : null].filter(Boolean).join(', ');
  return r.queued ? `${parts}. Processing follows in the background; alerts appear within seconds.` : `${parts}.`;
}

/* ------------------------------------------------------------------ case tasks */
export interface CaseTask {
  id: string;
  case_id: string;
  title: string;
  description?: string | null;
  assignee_id?: string | null;
  due_at?: string | null;
  status: 'open' | 'done' | 'cancelled';
  /** open and past its due time */
  overdue: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  completed_by?: string | null;
  completed_at?: string | null;
  completion_note?: string | null;
}
export interface TaskInput {
  title?: string;
  description?: string | null;
  assignee_id?: string | null;
  due_at?: string | null;
  status?: 'open' | 'cancelled';
}

export const useCaseTasks = (caseId: string, enabled = true) =>
  useQuery({ queryKey: ['case-tasks', caseId] as const, queryFn: () => unwrap(http.get<CaseTask[]>(`/v1/cases/${caseId}/tasks`)), enabled, retry });

export function useTaskMutations(caseId: string) {
  const qc = useQueryClient();
  const inv = () => {
    void qc.invalidateQueries({ queryKey: ['case-tasks', caseId] });
    void qc.invalidateQueries({ queryKey: ['case', caseId] }); // the timeline gains task events
  };
  return {
    create: useMutation({ mutationFn: ({ key, ...b }: TaskInput & { title: string; key?: string }) => unwrap(http.post<CaseTask>(`/v1/cases/${caseId}/tasks`, b, { idempotencyKey: key })), onSuccess: inv }),
    patch: useMutation({ mutationFn: ({ id, ...b }: TaskInput & { id: string }) => unwrap(http.patch<CaseTask>(`/v1/cases/${caseId}/tasks/${id}`, b)), onSuccess: inv }),
    complete: useMutation({ mutationFn: ({ id, note, key }: { id: string; note?: string; key?: string }) => unwrap(http.post<CaseTask>(`/v1/cases/${caseId}/tasks/${id}/complete`, note ? { note } : {}, { idempotencyKey: key })), onSuccess: inv }),
  };
}

/** Open first (overdue, then soonest due, then newest), then done and cancelled. */
export function sortTasks(tasks: CaseTask[]): CaseTask[] {
  const rank = (t: CaseTask) => (t.status === 'open' ? (t.overdue ? 0 : 1) : t.status === 'done' ? 2 : 3);
  const due = (t: CaseTask) => (t.due_at ? +new Date(t.due_at) : Number.POSITIVE_INFINITY);
  return [...tasks].sort((a, b) => rank(a) - rank(b) || due(a) - due(b) || +new Date(b.created_at) - +new Date(a.created_at));
}

/* ------------------------------------------------------------------ tickets */
export interface ExternalTicket {
  id: string;
  case_id: string;
  connector_id: string;
  system: 'jira' | 'servicenow' | string;
  /** pending | created | failed */
  status: string;
  external_id?: string | null;
  external_key?: string | null;
  url?: string | null;
  trigger: string;
  last_error_category?: string | null;
  created_at: string;
  updated_at: string;
}
export interface TicketAttempt {
  attempt: number;
  at: string;
  /** delivered | adopted | retrying | dead */
  outcome: string;
  http_status?: number | null;
  category?: string | null;
  retry_after_s?: number | null;
  duration_ms: number;
}
export interface TicketDelivery {
  id: string;
  connector_id: string;
  case_id: string;
  link_id: string;
  /** create | comment | close */
  op: string;
  trigger: string;
  action_request_id?: string | null;
  /** queued | retrying | delivered | dead */
  status: string;
  attempts: number;
  next_attempt_at?: string | null;
  last_http_status?: number | null;
  last_error_category?: string | null;
  created_at: string;
  delivered_at?: string | null;
  history: TicketAttempt[];
}

export const useCaseTickets = (caseId: string, enabled = true) =>
  useQuery({ queryKey: ['case-tickets', caseId] as const, queryFn: () => unwrap(http.get<ExternalTicket[]>(`/v1/cases/${caseId}/tickets`)), enabled, retry, refetchInterval: 20_000 });
export const useTicketDeliveries = (f: { status?: string; op?: string; case_id?: string }, enabled = true) =>
  useQuery({
    queryKey: ['ticket-deliveries', f] as const,
    queryFn: () => unwrap(http.get<TicketDelivery[]>('/v1/ticket-deliveries', { ...f, limit: 100 } as Query)),
    enabled,
    retry,
    refetchInterval: (q) => ((q.state.data as TicketDelivery[] | undefined)?.some((d) => d.status === 'queued' || d.status === 'retrying') ? 5_000 : false),
  });
export function useRetryTicketDelivery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<TicketDelivery>(`/v1/ticket-deliveries/${id}/retry`, undefined, { idempotencyKey: key })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ticket-deliveries'] });
      void qc.invalidateQueries({ queryKey: ['case-tickets'] });
    },
  });
}

/* ------------------------------------------------------------------ audit export (FR-013) */
export interface AuditExportInfo {
  count: number;
  sha256: string | null;
  truncated: boolean;
  eventHashesValid: boolean | null;
  completeChain: boolean | null;
  /** Do the exported events link to one another? Only the JSONL `_chain` trailer says so (a CSV has no room for it); null for a filtered subset. */
  linked: boolean | null;
  lastHash: string | null;
  headHash: string | null;
  /** Events stored but not yet in the hash chain: NOT in this export (X-Audit-Unchained / _chain.unchained_tail). null when the server did not say. */
  unchained: number | null;
  oldestUnchainedAgeS: number | null;
  /** The oldest unchained event is over the stall threshold: nobody is chaining the tail. */
  chainerStalled: boolean;
}
export interface AuditChainTrailer { linked?: boolean | null; unchained_tail?: { events?: number; oldest_age_seconds?: number; chainer_stalled?: boolean } | null }
const bool = (v: string | null) => (v === 'true' ? true : v === 'false' ? false : null);
/** Reads the chain-verification headers the API sends with an audit export. */
export function auditExportInfo(h: Headers, trailer?: AuditChainTrailer | null): AuditExportInfo {
  const hdr = h.get('X-Audit-Unchained');
  const tail = trailer?.unchained_tail;
  const fromHeader = hdr !== null && hdr !== '' && Number.isFinite(Number(hdr)) ? Number(hdr) : null;
  return {
    unchained: fromHeader ?? (typeof tail?.events === 'number' ? tail.events : null),
    oldestUnchainedAgeS: typeof tail?.oldest_age_seconds === 'number' ? tail.oldest_age_seconds : null,
    chainerStalled: tail?.chainer_stalled === true,
    count: Number(h.get('X-Audit-Count') ?? 0),
    sha256: h.get('X-Export-SHA256'),
    truncated: h.get('X-Audit-Truncated') === 'true',
    eventHashesValid: bool(h.get('X-Audit-Event-Hashes-Valid')),
    completeChain: bool(h.get('X-Audit-Complete-Chain')),
    linked: typeof trailer?.linked === 'boolean' ? trailer.linked : null,
    lastHash: h.get('X-Audit-Last-Hash') || null,
    headHash: h.get('X-Audit-Head-Hash') || null,
  };
}
const readText = (b: Blob) => new Promise<string>((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = () => rej(r.error); r.readAsText(b); });
/** The JSONL export ends with one `{"_chain": {...}}` line; read it from the tail of the file without parsing every event. */
export async function readChainTrailer(blob: Blob): Promise<AuditChainTrailer | null> {
  const lines = (await readText(blob.slice(Math.max(0, blob.size - 8192)))).trimEnd().split('\n');
  try {
    const parsed = JSON.parse(lines.at(-1) ?? '') as { _chain?: AuditChainTrailer };
    return parsed._chain ?? null;
  } catch {
    return null;
  }
}
export interface AuditExportFilters { actor?: string; resource?: string; action?: string; from?: string; to?: string }
/** What an export's chain metadata proves, said plainly: a filtered or time-limited export is never "the complete chain". */
export function chainVerdict(i: AuditExportInfo, f: AuditExportFilters): { tone: 'ok' | 'warn' | 'danger'; text: string } {
  const subset = !!(f.actor || f.resource || f.action);
  const ranged = !!(f.from || f.to);
  if (i.eventHashesValid === false) return { tone: 'danger', text: 'Some event hashes do not recompute from their own fields. Treat this export as tampered or corrupted.' };
  if (i.completeChain) return { tone: 'ok', text: 'Complete chain: every event hash recomputes, the events link end to end, and the last one is the live chain head.' };
  if (subset) return { tone: 'warn', text: 'Filtered subset: each event hash recomputes, but events between the matches are left out, so this is not proof of a complete chain.' };
  if (ranged || i.truncated) return { tone: 'warn', text: `${i.truncated ? 'Truncated export' : 'Time-limited export'}: every event hash recomputes${i.linked ? ' and the events link to one another' : ''}, but it does not cover the whole chain up to the live head.` };
  return { tone: 'warn', text: 'Every event hash recomputes, but the export does not match the live chain head, so it is not shown as the complete chain.' };
}
/** GET /v1/audit-events/export (JSONL with a final _chain line, or CSV): saved as a file; returns the chain metadata. */
export async function exportAuditEvents(format: 'jsonl' | 'csv', f: AuditExportFilters): Promise<AuditExportInfo> {
  const { blob, filename, headers } = await fetchFile('/v1/audit-events/export', { format, ...f } as Query);
  saveBlob(blob, filename ?? `audit-export.${format}`);
  return auditExportInfo(headers, format === 'jsonl' ? await readChainTrailer(blob) : null);
}
