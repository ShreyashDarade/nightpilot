import { describe, expect, it } from 'vitest';
import type { ActionRequest } from '@/api/types';
import { actionTrail, releaseState, releasesOf } from './action-trail';

const base: ActionRequest = { id: 'act_1', tenant_id: 't', case_id: 'case_1', action_type: 'isolate_host', target: 'WS-1', rationale: 'r', evidence_ids: ['evd_1'], risk_level: 'high', expected_effect: 'e', proposed_by: 'u1', status: 'pending_approval', policy_version: 'p', required_approvals: 1, approvals: [], expires_at: '2026-11-08T00:00:00Z' };
const ok = { approver: 'u2', decision: 'approve' as const, reason: 'ok', at: '2026-11-07T09:55:00Z' };
const wazuh = (over: Record<string, unknown> = {}) => ({ connector: 'wazuh_response', simulated: false, status: 'sent', confirmed: false, awaiting_confirmation: true, command: 'firewall-drop', agents: ['007'], sent_at: '2026-11-07T10:00:00Z', ...over });
const executed = (over: Partial<ActionRequest> = {}, res: Record<string, unknown> = {}): ActionRequest => ({
  ...base, status: 'executed', approvals: [ok], executed_at: '2026-11-07T10:00:00Z',
  result: wazuh({ status: 'succeeded', confirmed: true, awaiting_confirmation: false, confirmed_at: '2026-11-07T10:00:20Z', evidence: 'alert_9', ...res }), ...over,
});
const ids = (a: ActionRequest, all: ActionRequest[] = []) => actionTrail(a, all).map((s) => `${s.id}:${s.state}`);

describe('action trail', () => {
  it('a pending action waits for approval and nothing after it', () => {
    expect(ids(base)).toEqual(['proposed:done', 'approved:waiting']);
  });
  it('a rejected or expired action stops at the decision', () => {
    expect(ids({ ...base, status: 'rejected', approvals: [{ approver: 'u2', decision: 'reject', reason: 'no', at: 'x' }] })).toEqual(['proposed:done', 'approved:failed']);
    expect(ids({ ...base, status: 'expired' })).toEqual(['proposed:done', 'approved:failed']);
  });
  it('an approved action that has not run says it is not sent yet', () => {
    expect(ids({ ...base, status: 'approved', approvals: [ok] })).toEqual(['proposed:done', 'approved:done', 'sent:waiting']);
  });
  it('sent is not confirmed: an executing Wazuh action waits for the manager', () => {
    expect(ids({ ...base, status: 'executing', approvals: [ok], result: wazuh() })).toEqual(['proposed:done', 'approved:done', 'sent:done', 'confirmed:waiting']);
  });
  it('an action Wazuh confirmed shows the evidence and that the host is still isolated', () => {
    const a = executed();
    expect(ids(a)).toEqual(['proposed:done', 'approved:done', 'sent:done', 'confirmed:done', 'released:upcoming']);
    expect(actionTrail(a).find((s) => s.id === 'confirmed')!.detail).toBe('Evidence: alert_9');
    expect(actionTrail(a).find((s) => s.id === 'sent')!.detail).toBe('firewall-drop to agent 007');
  });
  it('an unconfirmed action is failed, never reported as done', () => {
    const a: ActionRequest = { ...executed(), status: 'failed', result: wazuh({ status: 'unconfirmed', confirmed: false, awaiting_confirmation: false, error: 'unconfirmed' }) };
    expect(ids(a)).toEqual(['proposed:done', 'approved:done', 'sent:done', 'confirmed:failed']);
  });
  it('a webhook bridge action waits for its callback and is done when executed', () => {
    const wait: ActionRequest = { ...base, status: 'executing', approvals: [ok], result: { connector: 'webhook_action', awaiting_callback: true } };
    expect(ids(wait).at(-1)).toBe('confirmed:waiting');
    expect(ids({ ...wait, status: 'executed', result: { connector: 'webhook_action', awaiting_callback: false } }).at(-1)).toBe('confirmed:done');
  });
});

describe('release host', () => {
  const rel = (status: ActionRequest['status'], over: Partial<ActionRequest> = {}): ActionRequest => ({ ...base, id: 'act_2', action_type: 'release_host', parent_action_id: 'act_1', status, ...over });
  it('is offered only for a confirmed Wazuh isolation that is not released and has no release in flight', () => {
    const a = executed();
    expect(releaseState(a, [a])).toBe('available');
    expect(releaseState({ ...a, status: 'executing' }, [])).toBe('not_applicable');
    expect(releaseState(executed({}, { confirmed: false }), [])).toBe('not_applicable');
    expect(releaseState(executed({ action_type: 'block_ip' }), [])).toBe('not_applicable');
    expect(releaseState(executed({ result: { connector: 'webhook_action', confirmed: true } }), [])).toBe('not_applicable');
  });
  it('a release in flight blocks a second one; a released host shows as released', () => {
    const a = executed();
    expect(releaseState(a, [a, rel('pending_approval')])).toBe('in_progress');
    expect(releaseState(a, [a, rel('executing')])).toBe('in_progress');
    expect(releaseState(a, [a, rel('rejected')])).toBe('available');
    expect(releaseState(executed({}, { released_by_action_id: 'act_2', released_at: '2026-11-07T11:00:00Z' }), [])).toBe('released');
    expect(releasesOf(a, [a, rel('executed')]).map((r) => r.id)).toEqual(['act_2']);
  });
  it('the isolation trail ends with the release', () => {
    const a = executed({}, { released_by_action_id: 'act_2', released_at: '2026-11-07T11:00:00Z' });
    expect(actionTrail(a, []).at(-1)).toMatchObject({ id: 'released', state: 'done', detail: 'By action act_2' });
    expect(actionTrail(executed(), [rel('pending_approval')]).at(-1)).toMatchObject({ id: 'released', state: 'waiting' });
  });
  it('a release action says it released the host once Wazuh confirmed', () => {
    const r = rel('executed', { approvals: [ok], result: wazuh({ status: 'succeeded', confirmed: true, awaiting_confirmation: false, effect: 'delete', releases_action_id: 'act_1' }) });
    expect(actionTrail(r).map((s) => s.label)).toEqual(['Release proposed', 'Approved', 'Release command sent', 'Wazuh confirmed the host is released']);
  });
});
