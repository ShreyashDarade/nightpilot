import { describe, expect, it } from 'vitest';
import type { AlertDetail, Entity } from '@/api/types';
import { layout } from '@/components/entity-graph';
import { buildGraph } from './graph-page';

const e = (kind: Entity['kind'], value: string): Entity => ({ kind, value, labels: [] });
const alert = (over: Partial<AlertDetail>): AlertDetail =>
  ({ id: 'a1', status: 'new', case_id: null, entities: [e('host', 'H'), e('user', 'U')], primary_entity: e('host', 'H'), ...over }) as AlertDetail;

describe('buildGraph', () => {
  it('links entities that co-occur in an event as observed', () => {
    const g = buildGraph(alert({}), [[e('host', 'H'), e('user', 'U')]], []);
    expect(g.entities).toHaveLength(2);
    expect(g.edges).toEqual([expect.objectContaining({ kind: 'observed' })]);
  });
  it('upgrades edges to analyst_confirmed once the alert is escalated', () => {
    const g = buildGraph(alert({ status: 'escalated' }), [[e('host', 'H'), e('user', 'U')]], []);
    expect(g.edges[0]?.kind).toBe('analyst_confirmed');
  });
  it('adds correlated alerts as inferred (dashed) edges and never downgrades observed ones', () => {
    const rel = alert({ id: 'a2', primary_entity: e('host', 'H2'), entities: [e('host', 'H2'), e('user', 'U')] });
    const g = buildGraph(alert({}), [[e('host', 'H'), e('user', 'U')]], [rel]);
    expect(g.entities.map((x) => x.value).sort()).toEqual(['H', 'H2', 'U']);
    expect(g.edges.some((x) => x.kind === 'inferred')).toBe(true);
    expect(g.edges.filter((x) => x.kind === 'observed')).toHaveLength(1);
  });
});

describe('layout', () => {
  it('gives every node a finite, distinct position', () => {
    const pos = layout(['a', 'b', 'c'], [{ source: 'a', target: 'b' }, { source: 'b', target: 'c' }]);
    const pts = Object.values(pos);
    expect(pts).toHaveLength(3);
    pts.forEach((p) => expect(Number.isFinite(p.x) && Number.isFinite(p.y)).toBe(true));
    expect(new Set(pts.map((p) => `${Math.round(p.x)},${Math.round(p.y)}`)).size).toBe(3);
  });
});

describe('layout with unlinked nodes', () => {
  it('keeps unlinked nodes close to the linked cluster instead of scattering them', () => {
    const keys = ['a', 'b', 'c', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7'];
    const pos = layout(keys, [{ source: 'a', target: 'b' }, { source: 'b', target: 'c' }]);
    const xs = keys.map((k) => pos[k]!.x);
    const ys = keys.map((k) => pos[k]!.y);
    expect(Math.max(...xs) - Math.min(...xs)).toBeLessThan(1400);
    expect(Math.max(...ys) - Math.min(...ys)).toBeLessThan(700);
    expect(new Set(keys.map((k) => `${Math.round(pos[k]!.x)},${Math.round(pos[k]!.y)}`)).size).toBe(keys.length);
  });
  it('lays out a graph with no relationships at all as a grid', () => {
    const pos = layout(['a', 'b', 'c', 'd'], []);
    expect(new Set(Object.values(pos).map((p) => `${p.x},${p.y}`)).size).toBe(4);
  });
});
