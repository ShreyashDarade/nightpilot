import { describe, expect, it } from 'vitest';
import type { Claim, Evidence, RunStep } from '@/api/types';
import { applyMessage, isTerminal, type LiveRun } from './use-run-stream';

const empty: LiveRun = { steps: [], evidence: [], claims: [], status: null, connected: false, error: null };
const msg = (event: string, data: unknown) => ({ event, data: JSON.stringify(data) });
const step = (index: number, status: RunStep['status']): RunStep => ({ index, node: 'plan', status, started_at: '2026-10-28T09:00:00Z', tool_args: {}, evidence_ids: [] });

describe('applyMessage', () => {
  it('upserts steps by index so replayed running→ok events do not duplicate', () => {
    let s = applyMessage(empty, msg('step', step(0, 'running')));
    s = applyMessage(s, msg('step', step(1, 'running')));
    s = applyMessage(s, msg('step', step(0, 'ok')));
    expect(s.steps.map((x) => [x.index, x.status])).toEqual([[0, 'ok'], [1, 'running']]);
  });
  it('de-duplicates evidence by id and claims by text (reconnect replay is harmless)', () => {
    const ev = { id: 'ev_1' } as Evidence;
    const claim: Claim = { text: 'A', evidence_ids: ['ev_1'], support: 'direct', provenance: 'generated' };
    let s = applyMessage(empty, msg('evidence', ev));
    s = applyMessage(s, msg('evidence', ev));
    s = applyMessage(s, msg('finding', claim));
    s = applyMessage(s, msg('finding', claim));
    expect(s.evidence).toHaveLength(1);
    expect(s.claims).toHaveLength(1);
  });
  it('tracks status and ignores malformed or unknown frames', () => {
    let s = applyMessage(empty, msg('status', { status: 'running' }));
    expect(s.status).toBe('running');
    s = applyMessage(s, { event: 'status', data: '{oops' });
    s = applyMessage(s, msg('mystery', {}));
    expect(s.status).toBe('running');
  });
});

describe('isTerminal', () => {
  it('treats queued/running as live and everything else as done', () => {
    expect(isTerminal('running')).toBe(false);
    expect(isTerminal('queued')).toBe(false);
    expect(isTerminal('needs_review')).toBe(true);
    expect(isTerminal('degraded')).toBe(true);
    expect(isTerminal(null)).toBe(false);
  });
});
