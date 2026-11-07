/**
 * Mock API for the gap-closure batch: dead letters (admin only, incl. reads), case tasks (L1+ edit, auditor read,
 * never the portal), linked tickets and ticket deliveries. Shapes follow the API's OpenAPI.
 */
import { HttpResponse, http } from 'msw';
import type { CaseEvent } from '@/api/types';
import type { CaseTask, DeadLetter, DeadLetterDetail, ExternalTicket, TicketDelivery } from '@/api/hooks/operations';
import { audit, body, fail, guarded, invalid, notFound, ok } from './core';
import { USERS, ago, fakeSha256 } from './seed-data';

let seq = 0;
const NL = String.fromCharCode(10);
const id = (p: string) => `${p}_${Date.now().toString(36)}${(seq++).toString(36)}`;
const now = () => new Date().toISOString();

/* ------------------------------------------------------------------ dead letters */
type DL = DeadLetterDetail;
const dls: Record<string, DL[]> = {};
function deadLetters(tid: string): DL[] {
  if (dls[tid]) return dls[tid]!;
  const mk = (i: number, source: string, reason: string, detail: string, payload: unknown, replayable = true): DL => ({
    id: `dlq_${tid.slice(4, 8)}_${String(i).padStart(3, '0')}`,
    source,
    raw_event_id: replayable ? `raw_dl_${i}` : null,
    reason_code: reason,
    detail,
    created_at: ago(15 + i * 47),
    replayed_at: null,
    replayable,
    raw_status: replayable ? 'failed' : null,
    raw: replayable ? { payload_sha256: fakeSha256(`dl${i}`), size_bytes: 812 + i * 37, received_at: ago(15 + i * 47), parser_version: `${source}-1.1.0`, parse_issues: [{ loc: 'timestamp', msg: 'not ISO 8601' }], retention_class: 'raw_events' } : null,
    payload: replayable ? payload : null,
    payload_truncated: false,
  });
  const list: DL[] = [];
  for (let i = 0; i < 31; i++) {
    const kind = i % 3;
    list.push(
      kind === 0
        ? mk(i, 'wazuh', 'PARSE_ERROR', 'timestamp is not ISO 8601', { timestamp: '28/10/2026 10:4' + (i % 10), rule: { id: '5710', level: 5, description: '<script>alert("x")</script> sshd: invalid user' }, agent: { name: `acme-ws-0${i}` }, full_log: `Failed password for invalid user admin${i}` })
        : kind === 1
          ? mk(i, 'elastic', 'SCHEMA_INVALID', 'missing required field kibana.alert.rule.name', { '@timestamp': ago(i), 'kibana.alert.severity': 'high', host: { name: `acme-srv-0${i}` } })
          : mk(i, 'wazuh', 'CONNECTOR_REJECTED', 'counts-only record from a poll (no payload kept)', null, false),
    );
  }
  dls[tid] = list;
  return list;
}
const listView = ({ raw: _r, payload: _p, payload_truncated: _t, ...d }: DL): DeadLetter => (void _r, void _p, void _t, d);
/** Mock intake runs "async" when localStorage.tp_mock_intake_async = "1"; sync otherwise. */
const asyncIntake = () => {
  try {
    return localStorage.getItem('tp_mock_intake_async') === '1';
  } catch {
    return false;
  }
};
function replay(rows: DL[]) {
  const todo = rows.filter((d) => d.replayable && !d.replayed_at);
  const outcome = { accepted: 0, duplicate: 0, rejected: 0 };
  for (const d of todo) {
    d.replayed_at = now();
    if (!asyncIntake()) {
      if (d.reason_code === 'SCHEMA_INVALID') outcome.rejected++;
      else outcome.accepted++;
    }
  }
  return { replayed: todo.length, queued: asyncIntake(), outcome: asyncIntake() ? {} : outcome };
}

/* ------------------------------------------------------------------ tasks, tickets, deliveries */
const tasks: Record<string, CaseTask[]> = {};
const tickets: Record<string, ExternalTicket[]> = {};
const deliveries: Record<string, TicketDelivery[]> = {};
function seedTicketing(tid: string, caseIds: string[]) {
  if (tickets[tid]) return;
  tickets[tid] = [];
  deliveries[tid] = [];
  const [c1, c2] = caseIds;
  if (c1) {
    tickets[tid]!.push({ id: 'tkl_1', case_id: c1, connector_id: 'con_jira', system: 'jira', status: 'created', external_id: '10421', external_key: 'SEC-1287', url: 'https://acme.atlassian.net/browse/SEC-1287', trigger: 'case_created', last_error_category: null, created_at: ago(300), updated_at: ago(40) });
    deliveries[tid]!.push(
      { id: 'tdl_1', connector_id: 'con_jira', case_id: c1, link_id: 'tkl_1', op: 'create', trigger: 'case_created', status: 'delivered', attempts: 1, last_http_status: 201, created_at: ago(300), delivered_at: ago(300), history: [{ attempt: 1, at: ago(300), outcome: 'delivered', http_status: 201, duration_ms: 412 }] },
      { id: 'tdl_2', connector_id: 'con_jira', case_id: c1, link_id: 'tkl_1', op: 'comment', trigger: 'case_updated', status: 'dead', attempts: 6, last_http_status: 503, last_error_category: 'upstream_unavailable', created_at: ago(200), history: [1, 2, 3, 4, 5, 6].map((n) => ({ attempt: n, at: ago(200 - n * 20), outcome: n === 6 ? 'dead' : 'retrying', http_status: 503, category: 'upstream_unavailable', retry_after_s: n === 6 ? null : 30 * n, duration_ms: 1200 })) },
    );
  }
  if (c2) {
    tickets[tid]!.push({ id: 'tkl_2', case_id: c2, connector_id: 'con_snow', system: 'servicenow', status: 'failed', external_id: null, external_key: null, url: null, trigger: 'action:create_ticket', last_error_category: 'auth_rejected', created_at: ago(120), updated_at: ago(118) });
    deliveries[tid]!.push({ id: 'tdl_3', connector_id: 'con_snow', case_id: c2, link_id: 'tkl_2', op: 'create', trigger: 'action:create_ticket', status: 'dead', attempts: 1, last_http_status: 401, last_error_category: 'auth_rejected', created_at: ago(120), history: [{ attempt: 1, at: ago(119), outcome: 'dead', http_status: 401, category: 'auth_rejected', duration_ms: 300 }] });
  }
}
const isMember = (tid: string, uid: string) => USERS.some((u) => u.id === uid && u.tenant_ids.includes(tid));
const overdue = (t: CaseTask) => t.status === 'open' && !!t.due_at && +new Date(t.due_at) < Date.now();
const view = (t: CaseTask): CaseTask => ({ ...t, overdue: overdue(t) });
const snap = (t: CaseTask) => ({ title: t.title, assignee_id: t.assignee_id ?? null, due_at: t.due_at ?? null, status: t.status });

const SLA_H: Record<string, number> = { critical: 4, high: 8, medium: 24, low: 72, informational: 168 };
const slaFrom = (sev: string, from: string | number) => new Date(+new Date(from) + (SLA_H[sev] ?? 24) * 3_600_000).toISOString();

export const gapHandlers = [
  // FR-011 case lifecycle: a reason is required to close, reopen and change severity; a severity change recalculates the SLA from
  // creation; a reopen starts a fresh SLA; one timeline event per change (status_changed / reopened / severity_changed / owner_changed)
  http.patch('*/v1/cases/:id', guarded('triage', async ({ c, d }, req, p) => {
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    const b = await body<{ status?: string; severity?: string; owner_id?: string | null; closure_reason?: string; reason?: string }>(req);
    const reason = b.reason?.trim() || null;
    const closure = b.closure_reason?.trim() || null;
    const fields = Object.keys(b).filter((k) => k !== 'reason');
    if (!fields.length) return invalid('no changes supplied', 'status');
    const before: Record<string, unknown> = { status: cs.status, severity: cs.severity, owner_id: cs.owner_id ?? null, closure_reason: cs.closure_reason ?? null, sla_due_at: cs.sla_due_at ?? null };
    const after = { ...before };
    let reopen = false;
    if (b.status && b.status !== cs.status) {
      reopen = (cs.status === 'resolved' || cs.status === 'closed') && (b.status === 'open' || b.status === 'in_progress');
      if ((b.status === 'closed' || reopen) && !(reason || closure)) return invalid(reopen ? 'a reason is required to reopen a case' : 'a reason is required to close a case', 'reason');
      after.status = b.status;
      if (b.status === 'closed' || b.status === 'resolved') after.closure_reason = closure || reason;
      else if (reopen) after.closure_reason = null;
    }
    if (b.severity && b.severity !== cs.severity) {
      if (!reason) return invalid('a reason is required to change the severity', 'reason');
      after.severity = b.severity;
      after.sla_due_at = slaFrom(b.severity, cs.created_at);
    }
    if (reopen) after.sla_due_at = slaFrom(String(after.severity), Date.now());
    if ('owner_id' in b && (b.owner_id ?? null) !== (cs.owner_id ?? null)) {
      if (b.owner_id && !isMember(c.tid, b.owner_id)) return invalid('owner is not a member of this tenant', 'owner_id');
      after.owner_id = b.owner_id ?? null;
    }
    const changed = Object.keys(after).filter((k) => after[k] !== before[k]);
    if (!changed.length) return ok(cs);
    Object.assign(cs, { status: after.status, severity: after.severity, owner_id: after.owner_id, closure_reason: after.closure_reason, sla_due_at: after.sla_due_at, updated_at: now() });
    const openTasks = after.status === 'closed' ? (tasks[cs.id] ?? []).filter((t) => t.status === 'open').length : 0;
    const type = reopen ? 'reopened' : changed.includes('status') ? 'status_changed' : changed.includes('severity') ? 'severity_changed' : changed.includes('owner_id') ? 'owner_changed' : 'updated';
    cs.timeline.push({
      id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: type, actor: c.sub, timestamp: now(),
      before: Object.fromEntries(changed.map((k) => [k, before[k]])), after: Object.fromEntries(changed.map((k) => [k, after[k]])),
      reason: reason || (changed.includes('closure_reason') ? (after.closure_reason as string | null) : null),
      body: openTasks ? `closed with ${openTasks} open task(s)` : null,
    } as CaseEvent);
    audit(d, c.tid, c.sub, 'case.update', `case:${cs.id}`, 'success', { changed, reason, reopen });
    return ok(cs);
  })),
  // FR-007: recompute an alert's score from its recorded inputs (read-only)
  http.get('*/v1/alerts/:id/score/reproduce', guarded(null, ({ d }, _r, p) => {
    const a = d.alerts.find((x) => x.id === p.id);
    if (!a) return notFound('Alert');
    const recorded = { score: a.score.score, priority: a.priority, policy_version: a.score.policy_version, completeness: a.score.completeness };
    return ok({ match: true, policy_version: a.score.policy_version, policy_known: true, inputs_source: 'recorded', events_used: 3, events_at_scoring: 3, diff: [], notes: [], recorded, recomputed: recorded });
  })),
  // audit export (FR-013): JSONL with a final _chain line, or CSV; chain metadata in headers
  http.get('*/v1/audit-events/export', guarded('readAudit', ({ c, d }, req) => {
    const q = new URL(req.url).searchParams;
    const format = q.get('format') === 'csv' ? 'csv' : 'jsonl';
    const actor = q.get('actor'), resource = q.get('resource'), from = q.get('from'), to = q.get('to');
    // Only chained events are exported (oldest first, with pos); the pending tail is reported in the metadata.
    const chainedAll = [...d.audit].filter((e) => e.chain_status !== 'pending').reverse();
    const unchained = d.audit.length - chainedAll.length;
    const pos = new Map(chainedAll.map((e, i) => [e.id, i + 1]));
    const events = chainedAll.filter((e) => (!actor || e.actor === actor) && (!resource || e.resource === resource) && (!from || +new Date(e.timestamp) >= +new Date(from)) && (!to || +new Date(e.timestamp) <= +new Date(to)));
    const subset = !!(actor || resource);
    const complete = !subset && !from && !to;
    const linked = events.every((e, i) => i === 0 || e.prev_hash === events[i - 1]!.hash);
    const cols = ['id', 'timestamp', 'actor', 'action', 'resource', 'result', 'prev_hash', 'hash'] as const;
    const text = format === 'csv'
      ? [cols.join(','), ...events.map((e) => cols.map((k) => JSON.stringify(String((e as unknown as Record<string, unknown>)[k] ?? ''))).join(','))].join(NL)
      : events.map((e) => JSON.stringify({ ...e, pos: pos.get(e.id) })).join(NL);
    const sha = fakeSha256(text);
    const trailer = format === 'jsonl' ? `${NL}${JSON.stringify({ _chain: { count: events.length, linked: subset ? null : linked, event_hashes_valid: true, complete_chain: complete && linked, last_hash: events.at(-1)?.hash ?? null, unchained_tail: { events: unchained, oldest_age_seconds: unchained ? 1.4 : 0, chainer_stalled: false } } })}` : '';
    audit(d, c.tid, c.sub, 'audit.export', `audit:${c.tid}`, 'success', { format, count: events.length, sha256: sha });
    return new HttpResponse(text + trailer, {
      headers: {
        'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson',
        'Content-Disposition': `attachment; filename="audit-${c.tid}.${format}"`,
        'X-Export-SHA256': sha, 'X-Audit-Count': String(events.length), 'X-Audit-Truncated': 'false',
        'X-Audit-Event-Hashes-Valid': 'true', 'X-Audit-Complete-Chain': String(complete && linked), 'X-Audit-Last-Hash': events.at(-1)?.hash ?? '', 'X-Audit-Head-Hash': chainedAll.at(-1)?.hash ?? '', 'X-Audit-Unchained': String(unchained),
      },
    });
  })),

  // dead letters: admin only, reads included (they expose raw payloads); every read and replay is audited
  http.get('*/v1/admin/dead-letters', guarded('manageDeadLetters', ({ c }, req) => {
    const q = new URL(req.url).searchParams;
    const status = q.get('status'), reason = q.get('reason_code'), source = q.get('source');
    const limit = Math.min(200, Number(q.get('limit') ?? 50));
    const off = Number(q.get('cursor') ?? 0) || 0;
    const rows = deadLetters(c.tid)
      .filter((d) => (!status || (status === 'open' ? !d.replayed_at : !!d.replayed_at)) && (!reason || d.reason_code === reason) && (!source || d.source === source))
      .sort((a, b) => +new Date(b.created_at) - +new Date(a.created_at));
    const page = rows.slice(off, off + limit).map(listView);
    return ok(page, 200, off + limit < rows.length ? String(off + limit) : null);
  })),
  http.get('*/v1/admin/dead-letters/:id', guarded('manageDeadLetters', ({ c, d }, _r, p) => {
    const x = deadLetters(c.tid).find((y) => y.id === p.id);
    if (!x) return notFound('Dead letter');
    audit(d, c.tid, c.sub, 'dead_letter.read', `dead_letter:${x.id}`);
    return ok(x);
  })),
  http.post('*/v1/admin/dead-letters/replay', guarded('manageDeadLetters', async ({ c, d }, req) => {
    const b = await body<{ ids?: string[]; reason_code?: string; source?: string; limit?: number }>(req);
    const limit = b.limit ?? 100;
    if (limit < 1 || limit > 500) return invalid('limit must be between 1 and 500', 'limit');
    if (!b.ids?.length && !b.reason_code && !b.source) return invalid('send ids, or a reason_code and/or source', 'ids');
    const all = deadLetters(c.tid);
    const rows = (b.ids?.length ? all.filter((x) => b.ids!.includes(x.id)) : all.filter((x) => !x.replayed_at && (!b.reason_code || x.reason_code === b.reason_code) && (!b.source || x.source === b.source)))
      .sort((x, y) => +new Date(x.created_at) - +new Date(y.created_at))
      .slice(0, limit);
    const r = replay(rows);
    audit(d, c.tid, c.sub, 'dead_letter.replay_many', 'dead_letters', 'success', { replayed: r.replayed });
    return ok(r);
  })),
  http.post('*/v1/admin/dead-letters/:id/replay', guarded('manageDeadLetters', ({ c, d }, _r, p) => {
    const x = deadLetters(c.tid).find((y) => y.id === p.id);
    if (!x) return notFound('Dead letter');
    if (x.replayed_at) return fail('CONFLICT', 'this dead letter was already replayed', 409);
    if (!x.replayable) return fail('CONFLICT', 'this dead letter cannot be replayed: its raw payload is not available (counts-only record, or expired by retention)', 409);
    const r = replay([x]);
    audit(d, c.tid, c.sub, 'dead_letter.replay', `dead_letter:${x.id}`);
    return ok(r);
  })),

  // case tasks
  http.get('*/v1/cases/:id/tasks', guarded('readTasks', ({ d }, _r, p) => {
    if (!d.cases[p.id!]) return notFound('Case');
    return ok((tasks[p.id!] ?? []).map(view));
  })),
  http.post('*/v1/cases/:id/tasks', guarded('editTasks', async ({ c, d }, req, p) => {
    const cs = d.cases[p.id!];
    if (!cs) return notFound('Case');
    if (!req.headers.get('idempotency-key')) return invalid('Idempotency-Key header is required on this route.', 'Idempotency-Key');
    if (cs.status === 'closed') return fail('CONFLICT', 'this case is closed: reopen it before changing its tasks', 409);
    const b = await body<{ title?: string; description?: string | null; assignee_id?: string | null; due_at?: string | null }>(req);
    if (!b.title?.trim()) return invalid('title is required', 'title');
    if (b.assignee_id && !isMember(c.tid, b.assignee_id)) return invalid('assignee is not a member of this tenant', 'assignee_id');
    const t: CaseTask = { id: id('tsk'), case_id: cs.id, title: b.title.trim(), description: b.description ?? null, assignee_id: b.assignee_id ?? null, due_at: b.due_at ?? null, status: 'open', overdue: false, created_by: c.sub, created_at: now(), updated_at: now() };
    (tasks[cs.id] ??= []).push(t);
    cs.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'task_created', actor: c.sub, timestamp: now(), after: { task_id: t.id, ...snap(t) } } as CaseEvent);
    audit(d, c.tid, c.sub, 'case.task.create', `case:${cs.id}`, 'success', { task_id: t.id });
    return ok(view(t), 201);
  })),
  http.patch('*/v1/cases/:id/tasks/:tid', guarded('editTasks', async ({ c, d }, req, p) => {
    const cs = d.cases[p.id!];
    const t = (tasks[p.id!] ?? []).find((x) => x.id === p.tid);
    if (!cs || !t) return notFound('Task');
    if (cs.status === 'closed') return fail('CONFLICT', 'this case is closed: reopen it before changing its tasks', 409);
    const b = await body<{ title?: string; description?: string | null; assignee_id?: string | null; due_at?: string | null; status?: 'open' | 'cancelled' }>(req);
    if (t.status === 'done') return fail('CONFLICT', 'a completed task cannot be edited (reopen it first)', 409);
    if (b.assignee_id && !isMember(c.tid, b.assignee_id)) return invalid('assignee is not a member of this tenant', 'assignee_id');
    const before = snap(t);
    if (b.title !== undefined) t.title = b.title.trim();
    if (b.description !== undefined) t.description = b.description;
    if ('assignee_id' in b) t.assignee_id = b.assignee_id ?? null;
    if ('due_at' in b) t.due_at = b.due_at ?? null;
    if (b.status) t.status = b.status;
    t.updated_at = now();
    const after = snap(t);
    const changed = (Object.keys(after) as (keyof typeof after)[]).filter((k) => after[k] !== before[k]);
    if (!changed.length) return ok(view(t));
    const kind = 'status' in b && b.status !== before.status ? (t.status === 'cancelled' ? 'task_cancelled' : 'task_reopened') : changed.length === 1 && changed[0] === 'assignee_id' ? 'task_assigned' : 'task_updated';
    cs.timeline.push({
      id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: kind, actor: c.sub, timestamp: now(),
      before: { task_id: t.id, title: before.title, ...Object.fromEntries(changed.map((k) => [k, before[k]])) },
      after: { task_id: t.id, title: t.title, ...Object.fromEntries(changed.map((k) => [k, after[k]])) },
    } as CaseEvent);
    audit(d, c.tid, c.sub, `case.${kind.replace('_', '.')}`, `case:${cs.id}`, 'success', { task_id: t.id });
    return ok(view(t));
  })),
  http.post('*/v1/cases/:id/tasks/:tid/complete', guarded('editTasks', async ({ c, d }, req, p) => {
    const cs = d.cases[p.id!];
    const t = (tasks[p.id!] ?? []).find((x) => x.id === p.tid);
    if (!cs || !t) return notFound('Task');
    if (t.status !== 'open') return fail('CONFLICT', `this task is already ${t.status}`, 409);
    const b = await body<{ note?: string }>(req);
    t.status = 'done';
    t.completed_by = c.sub;
    t.completed_at = now();
    t.completion_note = b.note ?? null;
    t.updated_at = now();
    cs.timeline.push({ id: `${cs.id}_ce${cs.timeline.length + 1}`, case_id: cs.id, event_type: 'task_completed', actor: c.sub, timestamp: now(), before: { task_id: t.id, status: 'open' }, after: { task_id: t.id, title: t.title, status: 'done', completion_note: t.completion_note } } as CaseEvent);
    audit(d, c.tid, c.sub, 'case.task.complete', `case:${cs.id}`, 'success', { task_id: t.id });
    return ok(view(t));
  })),

  // tickets and deliveries
  http.get('*/v1/cases/:id/tickets', guarded('readTickets', ({ c, d }, _r, p) => {
    if (!d.cases[p.id!]) return notFound('Case');
    seedTicketing(c.tid, Object.keys(d.cases));
    return ok(tickets[c.tid]!.filter((t) => t.case_id === p.id));
  })),
  http.get('*/v1/ticket-deliveries', guarded('readTicketDeliveries', ({ c, d }, req) => {
    seedTicketing(c.tid, Object.keys(d.cases));
    const q = new URL(req.url).searchParams;
    return ok(deliveries[c.tid]!.filter((x) => (!q.get('status') || x.status === q.get('status')) && (!q.get('op') || x.op === q.get('op')) && (!q.get('case_id') || x.case_id === q.get('case_id'))));
  })),
  http.post('*/v1/ticket-deliveries/:id/retry', guarded('retryTicketDeliveries', ({ c, d }, _r, p) => {
    seedTicketing(c.tid, Object.keys(d.cases));
    const x = deliveries[c.tid]!.find((y) => y.id === p.id);
    if (!x) return notFound('Ticket delivery');
    if (x.status !== 'dead') return fail('CONFLICT', `only a dead delivery can be retried (this one is ${x.status})`, 409);
    x.status = 'queued';
    x.next_attempt_at = now();
    audit(d, c.tid, c.sub, 'ticket_delivery.retry', `ticket_delivery:${x.id}`);
    return ok(x);
  })),
];
