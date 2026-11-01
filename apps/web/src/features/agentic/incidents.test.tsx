import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { IncidentDetail } from '@/api/types';
import { ScoreChart, entityEdges } from './incidents';

const ent = (kind: 'host' | 'user' | 'ip', value: string) => ({ kind, value, labels: [] as string[] });
const inc = {
  chain: [
    { stage: 'initial_access', alert_id: 'al_1', technique: 'T1566', entity: 'ws-014', at: '2026-11-01T13:31:00Z', score_contribution: 5 },
    { stage: 'credential_access', alert_id: 'al_2', technique: 'T1078', entity: 'vpn-01', at: '2026-11-01T13:53:00Z', score_contribution: 6 },
    { stage: 'lateral_movement', alert_id: 'al_3', technique: 'T1021', entity: 'ws-014', at: '2026-11-01T14:23:00Z', score_contribution: 8 },
  ],
  entities: [ent('host', 'ws-014'), ent('host', 'vpn-01'), ent('user', 'bob.smith'), ent('ip', '10.0.0.9')],
  edges: [
    { from: 'al_1', to: 'al_2', kind: 'observed', reason: 'shared identity bob.smith within 4 hours; ordered attack stages (1->2)' },
    { from: 'al_1', to: 'al_3', kind: 'observed', reason: 'shared host ws-014 within 60 minutes; shared identity bob.smith within 4 hours' },
  ],
} as unknown as IncidentDetail;

describe('entityEdges', () => {
  it('turns the real API alert-to-alert edges into entity relationships (never an empty graph)', () => {
    const edges = entityEdges(inc);
    const pairs = edges.map((e) => [e.from, e.to].sort().join(' <> '));
    expect(pairs).toContain('host:vpn-01 <> host:ws-014'); // alerts on different entities
    expect(pairs).toContain('host:ws-014 <> user:bob.smith'); // joined through the shared identity named in the reason
    expect(pairs).toContain('host:vpn-01 <> user:bob.smith');
    expect(new Set(pairs).size).toBe(pairs.length); // no duplicates, no self loops
    expect(edges.every((e) => e.from !== e.to)).toBe(true);
  });
  it('keeps entity-to-entity edges (mock contract) as they are', () => {
    const e = entityEdges({ ...inc, chain: [], edges: [{ from: 'ws-014', to: 'bob.smith', kind: 'inferred' }] } as IncidentDetail);
    expect(e).toEqual([{ from: 'host:ws-014', to: 'user:bob.smith', kind: 'inferred' }]);
  });
  it('is empty only when there is truly nothing linking entities', () => {
    expect(entityEdges({ ...inc, edges: [] } as IncidentDetail)).toEqual([]);
  });
});

describe('ScoreChart', () => {
  it('spreads points across the plot even when every rescore happened within a second', () => {
    const { container } = render(<ScoreChart points={[{ at: '2026-11-01T15:42:10.370Z', score: 55.8, reason: 'incident created' }, { at: '2026-11-01T15:42:11.482Z', score: 91.9, reason: 'rescored' }]} />);
    const xs = [...container.querySelectorAll('circle')].map((c) => Number(c.getAttribute('cx')));
    expect(xs).toHaveLength(2);
    expect(xs[1]! - xs[0]!).toBeGreaterThan(400);
  });
  it('centres a single point', () => {
    const { container } = render(<ScoreChart points={[{ at: '2026-11-01T15:42:10Z', score: 60, reason: 'x' }]} />);
    const cx = Number(container.querySelector('circle')!.getAttribute('cx'));
    expect(cx).toBeGreaterThan(250);
    expect(cx).toBeLessThan(470);
  });
});
