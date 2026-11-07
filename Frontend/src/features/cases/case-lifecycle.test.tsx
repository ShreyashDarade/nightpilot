import { describe, expect, it } from 'vitest';
import type { Case } from '@/api/types';
import { isReopen, needsReason, openTaskWarning, slaDueFor, SLA_HOURS } from './case-lifecycle';
import { changeValue } from './case-workspace';

// Pure rules only: the dialogs and their API calls are covered by e2e/admin-ops.spec.ts against the live stack.
const mk = (o: Partial<Case>): Case => ({ id: 'cs_1', title: 'T', status: 'open', severity: 'high', owner_id: null, alert_ids: [], tags: [], created_at: '2026-10-29T00:00:00Z', timeline: [], ...o }) as Case;

describe('case lifecycle rules', () => {
  it('close, resolve and reopen need a reason; ordinary moves do not', () => {
    expect(needsReason('open', 'closed')).toBe(true);
    expect(needsReason('in_progress', 'resolved')).toBe(true);
    expect(needsReason('closed', 'open')).toBe(true);
    expect(needsReason('resolved', 'in_progress')).toBe(true);
    expect(needsReason('open', 'in_progress')).toBe(false);
    expect(isReopen('closed', 'closed')).toBe(false);
  });
  it('severity change recalculates the SLA from creation', () => {
    expect(+slaDueFor('critical', '2026-10-29T00:00:00Z')).toBe(+new Date('2026-10-29T04:00:00Z'));
    expect(SLA_HOURS.low).toBe(72);
  });
  it('picks the open-task note from the newest timeline event', () => {
    const c = mk({ timeline: [{ id: 'a', case_id: 'cs_1', event_type: 'comment', actor: 'x', timestamp: '2026-10-29T09:00:00Z', body: 'hi' }, { id: 'b', case_id: 'cs_1', event_type: 'status_changed', actor: 'x', timestamp: '2026-10-29T10:00:00Z', body: 'closed with 2 open task(s)' }] as Case['timeline'] });
    expect(openTaskWarning(c)).toBe('closed with 2 open task(s)');
    expect(openTaskWarning(mk({}))).toBeNull();
  });
  it('shows owners, SLA and status changes in words', () => {
    expect(changeValue('owner_id', null)).toBe('Unassigned');
    expect(changeValue('status', 'in_progress')).toMatch(/progress/i);
    expect(changeValue('closure_reason', null)).toBe('—');
  });
});
