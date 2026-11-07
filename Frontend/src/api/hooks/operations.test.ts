import { describe, expect, it } from 'vitest';
import type { CaseEvent } from '@/api/types';
import { taskEventText } from '@/features/cases/case-workspace';
import { inWindow, payloadText } from '@/features/admin/dead-letters-page';
import { canRetryDelivery } from '@/features/integrations/ticket-deliveries';
import { reproductionVerdict } from '@/features/alerts/score-reproduce';
import { can } from '@/lib/auth/permissions';
import { type CaseTask, type TicketDelivery, auditExportInfo, chainVerdict, readChainTrailer, replaySummary, sortTasks } from './operations';
import { permsFor } from '@/test/grants';

const task = (p: Partial<CaseTask>): CaseTask => ({ id: 't', case_id: 'c', title: 'x', status: 'open', overdue: false, created_by: 'u', created_at: '2026-10-29T10:00:00Z', updated_at: '2026-10-29T10:00:00Z', ...p });

describe('gap-closure roles (api.md Phase 4)', () => {
  it('dead letters are admin only, reads included', () => {
    expect(can(permsFor('admin'), 'manageDeadLetters')).toBe(true);
    for (const r of ['soc_manager', 'responder_l2', 'analyst_l1', 'auditor', 'customer_viewer'] as const) expect(can(permsFor(r), 'manageDeadLetters')).toBe(false);
  });
  it('tasks: L1+ edit, auditor reads only, customers never', () => {
    for (const r of ['analyst_l1', 'responder_l2', 'soc_manager', 'admin'] as const) expect([can(permsFor(r), 'readTasks'), can(permsFor(r), 'editTasks')]).toEqual([true, true]);
    expect([can(permsFor('auditor'), 'readTasks'), can(permsFor('auditor'), 'editTasks')]).toEqual([true, false]);
    expect([can(permsFor('customer_viewer'), 'readTasks'), can(permsFor('customer_viewer'), 'readTickets')]).toEqual([false, false]);
  });
  it('ticket deliveries: manager/admin/auditor read; manager/admin retry', () => {
    expect(['soc_manager', 'admin', 'auditor', 'analyst_l1'].map((r) => can(permsFor(r as never), 'readTicketDeliveries'))).toEqual([true, true, true, false]);
    expect(['soc_manager', 'admin', 'auditor'].map((r) => can(permsFor(r as never), 'retryTicketDeliveries'))).toEqual([true, true, false]);
  });
});

describe('dead letters', () => {
  it('says whether a replay was re-queued (async) or processed now (sync)', () => {
    expect(replaySummary({ replayed: 3, queued: true, outcome: {} })).toMatch(/3 dead letters re-queued/);
    expect(replaySummary({ replayed: 2, queued: false, outcome: { accepted: 1, duplicate: 0, rejected: 1 } })).toBe('2 dead letters processed now: 1 accepted, 1 rejected again.');
    expect(replaySummary({ replayed: 0, queued: false, outcome: {} })).toMatch(/Nothing to replay/);
  });
  it('payload is plain text, capped, and markup stays text', () => {
    const p = payloadText({ msg: '<script>alert(1)</script>' });
    expect(p.text).toContain('<script>alert(1)</script>');
    expect(payloadText('x'.repeat(100), 10)).toEqual({ text: 'x'.repeat(10), capped: true });
    expect(payloadText(null).text).toBe('');
  });
  it('time window filter', () => {
    const d = { created_at: new Date(Date.now() - 2 * 86_400_000).toISOString() } as never;
    expect(inWindow(d, 'all')).toBe(true);
    expect(inWindow(d, '24h')).toBe(false);
    expect(inWindow(d, '7d')).toBe(true);
  });
});

describe('case tasks', () => {
  it('orders overdue, then open by due time, then done and cancelled', () => {
    const out = sortTasks([
      task({ id: 'done', status: 'done' }),
      task({ id: 'late', overdue: true, due_at: '2026-10-20T00:00:00Z' }),
      task({ id: 'cancel', status: 'cancelled' }),
      task({ id: 'later', due_at: '2026-11-05T00:00:00Z' }),
      task({ id: 'soon', due_at: '2026-10-30T00:00:00Z' }),
      task({ id: 'nodue' }),
    ]);
    expect(out.map((t) => t.id)).toEqual(['late', 'soon', 'later', 'nodue', 'done', 'cancel']);
  });
  it('timeline text for task events', () => {
    const ev = (event_type: string, after: Record<string, unknown>, before?: Record<string, unknown>): CaseEvent => ({ id: 'e', case_id: 'c', event_type, actor: 'usr_l1', timestamp: '2026-10-29T10:00:00Z', after, before });
    expect(taskEventText(ev('task_created', { task_id: 't', title: 'Pull EDR package', assignee_id: 'usr_l2' }))).toBe('“Pull EDR package” · for l2');
    expect(taskEventText(ev('task_assigned', { task_id: 't', title: 'X', assignee_id: 'usr_mgr' }, { task_id: 't', title: 'X', assignee_id: null }), 'usr_mgr')).toBe('“X” · assigned to You');
    expect(taskEventText(ev('task_completed', { task_id: 't', title: 'X', completion_note: 'done' }))).toBe('“X” · note: done');
    expect(taskEventText(ev('comment', {}))).toBeNull();
  });
});

describe('tickets and audit export', () => {
  it('only dead deliveries offer Retry', () => {
    const d = (status: string) => ({ status }) as TicketDelivery;
    expect(['dead', 'retrying', 'queued', 'delivered'].map((s) => canRetryDelivery(d(s)))).toEqual([true, false, false, false]);
  });
  it('reads the chain-verification headers of an audit export', () => {
    const h = new Headers({ 'X-Audit-Count': '42', 'X-Export-SHA256': 'abc', 'X-Audit-Truncated': 'false', 'X-Audit-Event-Hashes-Valid': 'true', 'X-Audit-Complete-Chain': 'false', 'X-Audit-Last-Hash': 'h1', 'X-Audit-Head-Hash': '' });
    expect(auditExportInfo(h)).toEqual({ count: 42, sha256: 'abc', truncated: false, eventHashesValid: true, completeChain: false, linked: null, lastHash: 'h1', headHash: null, unchained: null, oldestUnchainedAgeS: null, chainerStalled: false });
    expect(auditExportInfo(h, { linked: true }).linked).toBe(true);
  });
  it('reads the unchained tail from X-Audit-Unchained and the _chain trailer', () => {
    const h = new Headers({ 'X-Audit-Count': '3', 'X-Audit-Unchained': '2' });
    expect(auditExportInfo(h)).toMatchObject({ unchained: 2, oldestUnchainedAgeS: null, chainerStalled: false });
    expect(auditExportInfo(new Headers(), { unchained_tail: { events: 4, oldest_age_seconds: 150.5, chainer_stalled: true } })).toMatchObject({ unchained: 4, oldestUnchainedAgeS: 150.5, chainerStalled: true });
  });
  it('reads the linked flag from the JSONL _chain trailer', async () => {
    const body = ['{"id":"a"}', '{"id":"b"}', JSON.stringify({ _chain: { count: 2, linked: true, complete_chain: false } }), ''].join('\n');
    expect(await readChainTrailer(new Blob([body]))).toEqual({ count: 2, linked: true, complete_chain: false });
    expect(await readChainTrailer(new Blob(['id,hash\n1,abc\n']))).toBeNull();
  });
  it('never calls a filtered or time-limited export the complete chain', () => {
    const info = (o: object) => ({ count: 5, sha256: 'x', truncated: false, eventHashesValid: true, completeChain: false, linked: null, lastHash: 'h', headHash: 'h', unchained: null, oldestUnchainedAgeS: null, chainerStalled: false, ...o });
    expect(chainVerdict(info({ completeChain: true, linked: true }), {}).tone).toBe('ok');
    expect(chainVerdict(info({}), { actor: 'usr_l1' }).text).toMatch(/Filtered subset.*not proof of a complete chain/);
    expect(chainVerdict(info({ linked: true }), { from: '2026-10-01T00:00:00Z' }).text).toMatch(/Time-limited export.*link to one another.*not cover the whole chain/);
    expect(chainVerdict(info({ truncated: true }), {}).text).toMatch(/Truncated export/);
    expect(chainVerdict(info({ eventHashesValid: false }), {}).tone).toBe('danger');
  });
});

describe('score reproduction (FR-007)', () => {
  const base = { policy_version: 'risk-policy-1.4a', policy_known: true, inputs_source: 'recorded', events_used: 3, diff: [], notes: [], recorded: {} };
  it('says whether the recorded score was reproduced', () => {
    expect(reproductionVerdict({ ...base, match: true })).toEqual({ ok: true, text: 'Reproduced: the same score under risk-policy-1.4a from recorded inputs (3 events).' });
    expect(reproductionVerdict({ ...base, match: false, inputs_source: 'reconstructed', diff: [{ field: 'score' }] }).text).toMatch(/Differs in 1 field \(inputs were reconstructed/);
    expect(reproductionVerdict({ ...base, match: false, policy_known: false }).ok).toBe(false);
  });
});


describe('ingest results never imply processing finished in async mode', () => {
  it('async (202, queued=true) says queued and that processing follows', async () => {
    const { ingestSummary } = await import('./operations');
    const t = ingestSummary({ accepted: 3, duplicates: 1, rejected: [], queued: true });
    expect(t).toMatch(/3 queued/);
    expect(t).toMatch(/Processing follows/);
    expect(t).not.toMatch(/processed now|accepted/);
  });
  it('sync (200) says accepted', async () => {
    const { ingestSummary } = await import('./operations');
    expect(ingestSummary({ accepted: 2, duplicates: 0, rejected: [{ index: 1, code: 'X', message: 'm' }], queued: false })).toBe('2 accepted, 1 rejected.');
  });
});
