import { Background, Controls, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, type SimulationLinkDatum, type SimulationNodeDatum } from 'd3-force';
import { useMemo } from 'react';
import type { Entity } from '@/api/types';
import { cn } from '@/lib/ui/cn';
import { entityKindLabel } from '@/lib/ui/meta';
import { entityIcon } from './entity';

export type EdgeKind = 'observed' | 'inferred' | 'analyst_confirmed';
export interface GraphEdge {
  from: string; // entity key: `${kind}:${value}` or just the value when unambiguous
  to: string;
  kind: EdgeKind;
  label?: string;
}
export const entityKey = (e: Pick<Entity, 'kind' | 'value'>) => `${e.kind}:${e.value}`;

const edgeLabel: Record<EdgeKind, string> = { observed: 'Observed', inferred: 'Inferred', analyst_confirmed: 'Analyst-confirmed' };

interface NodeData extends Record<string, unknown> {
  entity: Entity;
  highlight?: boolean;
}

function EntityNode({ data }: NodeProps<Node<NodeData>>) {
  const e = data.entity;
  const Icon = entityIcon[e.kind];
  const threat = e.labels.includes('threat-listed');
  return (
    <div
      role="group"
      aria-label={`${entityKindLabel[e.kind]} ${e.value}${threat ? ', threat-listed' : ''}${e.criticality != null ? `, criticality ${e.criticality}` : ''}`}
      className={cn('flex max-w-[190px] items-center gap-2 rounded-xl border bg-panel/90 px-3 py-2 backdrop-blur', threat ? 'border-sev-critical/70 shadow-[0_0_18px_-4px_rgb(var(--sev-critical))]' : data.highlight ? 'border-cyan shadow-glow' : 'border-line/30')}
    >
      <Handle type="target" position={Position.Top} className="!h-1 !w-1 !border-0 !bg-transparent" />
      <Icon className={cn('h-4 w-4 shrink-0', threat ? 'text-sev-critical' : 'text-cyan-text')} aria-hidden />
      <div className="min-w-0">
        <p className="truncate font-mono text-xs font-medium text-fg">{e.value}</p>
        <p className="text-[10px] uppercase tracking-wide text-subtle">
          {entityKindLabel[e.kind]}
          {threat && <span className="ml-1 font-bold text-sev-critical">· threat-listed</span>}
        </p>
      </div>
      <Handle type="source" position={Position.Bottom} className="!h-1 !w-1 !border-0 !bg-transparent" />
    </div>
  );
}
const nodeTypes = { entity: EntityNode };

interface SimNode extends SimulationNodeDatum {
  id: string;
}

/**
 * Positions for the graph. Linked nodes are laid out by a force simulation; nodes with no relationship at all are NOT part of it
 * (repelled, they drift far from the cluster and fitView then shrinks everything to a speck): they are parked in a tidy grid
 * below the cluster instead, or form the whole grid when nothing is linked.
 */
export function layout(keys: string[], links: { source: string; target: string }[]): Record<string, { x: number; y: number }> {
  const linked = new Set(links.flatMap((l) => [l.source, l.target]));
  const connected = keys.filter((k) => linked.has(k));
  const loose = keys.filter((k) => !linked.has(k));
  const out: Record<string, { x: number; y: number }> = {};
  let top = 0;
  if (connected.length) {
    const nodes: SimNode[] = connected.map((id) => ({ id }));
    const sim = forceSimulation(nodes)
      .force('link', forceLink<SimNode, SimulationLinkDatum<SimNode>>(links.map((l) => ({ ...l }))).id((d) => d.id).distance(200).strength(0.5))
      .force('charge', forceManyBody().strength(-900))
      .force('collide', forceCollide(115))
      .force('center', forceCenter(0, 0))
      .stop();
    for (let i = 0; i < 320; i++) sim.tick();
    for (const n of nodes) out[n.id] = { x: n.x ?? 0, y: n.y ?? 0 };
    top = Math.max(...nodes.map((n) => n.y ?? 0)) + 150;
  }
  const cols = Math.min(loose.length, connected.length ? 6 : Math.max(2, Math.ceil(Math.sqrt(loose.length))));
  loose.forEach((k, i) => {
    const row = Math.floor(i / cols);
    const col = i % cols;
    out[k] = { x: (col - (cols - 1) / 2) * 220, y: top + row * 80 };
  });
  return out;
}

/** Force-directed entity graph. Edge style encodes provenance: solid = observed, dashed = inferred, glowing = analyst-confirmed. */
export function EntityGraph({ entities, edges, height = 460, highlight }: { entities: Entity[]; edges: GraphEdge[]; height?: number; highlight?: string }) {
  const { nodes, rfEdges } = useMemo(() => {
    const byKey = new Map<string, Entity>();
    entities.forEach((e) => byKey.set(entityKey(e), e));
    const resolve = (id: string) => (byKey.has(id) ? id : [...byKey.keys()].find((k) => k.endsWith(`:${id}`)));
    const valid = edges
      .map((e) => ({ ...e, from: resolve(e.from), to: resolve(e.to) }))
      .filter((e): e is GraphEdge => !!e.from && !!e.to && e.from !== e.to);
    const pos = layout([...byKey.keys()], valid.map((e) => ({ source: e.from, target: e.to })));
    const ns: Node<NodeData>[] = [...byKey.entries()].map(([k, entity]) => ({
      id: k,
      type: 'entity',
      position: { x: (pos[k]?.x ?? 0) - 80, y: (pos[k]?.y ?? 0) - 20 },
      data: { entity, highlight: highlight === entity.value },
      draggable: true,
      ariaLabel: `${entityKindLabel[entity.kind]} ${entity.value}`,
    }));
    const es: Edge[] = valid.map((e, i) => ({
      id: `${e.from}>${e.to}:${i}`,
      source: e.from,
      target: e.to,
      type: 'default',
      ariaLabel: `${edgeLabel[e.kind]} relationship`,
      style:
        e.kind === 'observed'
          ? { stroke: 'rgb(var(--cyan))', strokeWidth: 1.8 }
          : e.kind === 'inferred'
            ? { stroke: 'rgb(var(--subtle))', strokeWidth: 1.6, strokeDasharray: '6 5' }
            : { stroke: 'rgb(var(--ok))', strokeWidth: 3, filter: 'drop-shadow(0 0 5px rgb(var(--ok)))' },
      label: e.label,
      labelStyle: { fontSize: 10, fill: 'rgb(var(--muted))' },
      labelBgStyle: { fill: 'rgb(var(--base))', fillOpacity: 0.85 },
    }));
    return { nodes: ns, rfEdges: es };
  }, [entities, edges, highlight]);

  return (
    <div style={{ height }} className="overflow-hidden rounded-lg border border-line/20 bg-void/30" role="region" aria-label="Entity relationship graph. A text list of relationships follows.">
      <ReactFlow nodes={nodes} edges={rfEdges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.2 }} nodesConnectable={false} minZoom={0.3} maxZoom={1.8}>
        <Background gap={26} color="rgb(140 175 235 / 0.1)" />
        <Controls showInteractive={false} position="bottom-right" />
      </ReactFlow>
    </div>
  );
}

export function GraphLegend() {
  return (
    <ul className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-muted" aria-label="Edge legend">
      <li className="flex items-center gap-2"><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" stroke="rgb(var(--cyan))" strokeWidth="2" /></svg>Observed (solid)</li>
      <li className="flex items-center gap-2"><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" stroke="rgb(var(--subtle))" strokeWidth="2" strokeDasharray="6 4" /></svg>Inferred (dashed)</li>
      <li className="flex items-center gap-2"><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" stroke="rgb(var(--ok))" strokeWidth="3.5" style={{ filter: 'drop-shadow(0 0 3px rgb(var(--ok)))' }} /></svg>Analyst-confirmed (glow)</li>
    </ul>
  );
}

/** Accessible text equivalent of the graph. */
export function RelationshipList({ edges }: { edges: GraphEdge[] }) {
  if (!edges.length) return <p className="text-sm text-subtle">No relationships to list.</p>;
  return (
    <ul className="grid gap-1.5 text-sm md:grid-cols-2" aria-label="Relationships">
      {edges.map((e, i) => (
        <li key={i} className="flex flex-wrap items-center gap-1.5 rounded-lg bg-fg/[0.04] px-2.5 py-1.5">
          <span className="font-mono text-xs">{e.from.split(':').slice(1).join(':') || e.from}</span>
          <span aria-hidden className="text-subtle">↔</span>
          <span className="font-mono text-xs">{e.to.split(':').slice(1).join(':') || e.to}</span>
          <span className={cn('ml-auto rounded px-1.5 text-[11px] font-medium', e.kind === 'analyst_confirmed' ? 'bg-ok/15 text-ok' : e.kind === 'inferred' ? 'bg-fg/10 text-muted' : 'bg-cyan/15 text-cyan-text')}>{edgeLabel[e.kind]}</span>
          {e.label && <span className="basis-full text-xs text-subtle">{e.label}</span>}
        </li>
      ))}
    </ul>
  );
}
