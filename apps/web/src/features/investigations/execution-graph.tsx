import { Background, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import { Check, CircleDashed, Loader2, MinusCircle, XCircle } from 'lucide-react';
import { memo, useMemo } from 'react';
import type { RunStep } from '@/api/types';
import { cn } from '@/lib/cn';
import { GRAPH_NODES } from '@/lib/meta';

type NodeState = 'pending' | 'running' | 'ok' | 'skipped' | 'failed';

export function nodeState(steps: RunStep[], node: string): NodeState {
  const mine = steps.filter((s) => s.node === node);
  if (!mine.length) return 'pending';
  if (mine.some((s) => s.status === 'running')) return 'running';
  if (mine.some((s) => s.status === 'failed')) return 'failed';
  if (mine.every((s) => s.status === 'skipped')) return 'skipped';
  return 'ok';
}

const stateMeta: Record<NodeState, { label: string; icon: typeof Check; cls: string }> = {
  pending: { label: 'Pending', icon: CircleDashed, cls: 'border-line/25 text-subtle' },
  running: { label: 'Running', icon: Loader2, cls: 'border-violet/70 text-violet-text shadow-glow-violet' },
  ok: { label: 'Done', icon: Check, cls: 'border-cyan/50 text-cyan-text' },
  skipped: { label: 'Skipped', icon: MinusCircle, cls: 'border-warn/50 text-warn' },
  failed: { label: 'Failed', icon: XCircle, cls: 'border-sev-critical/60 text-sev-critical' },
};

interface StepNodeData extends Record<string, unknown> {
  label: string;
  state: NodeState;
  tools: { tool: string; state: string }[];
  note?: string | null;
}

const StepNode = memo(function StepNode({ data }: NodeProps<Node<StepNodeData>>) {
  const m = stateMeta[data.state];
  const Icon = m.icon;
  return (
    <div
      role="group"
      aria-label={`${data.label} step: ${m.label}${data.tools.length ? `. Tools: ${data.tools.map((t) => t.tool).join(', ')}` : ''}`}
      className={cn('relative w-[138px] rounded-xl border bg-panel/80 px-3 py-2.5 backdrop-blur transition-all duration-300', m.cls)}
    >
      <Handle type="target" position={Position.Left} className="!h-1.5 !w-1.5 !border-0 !bg-subtle" />
      {data.state === 'running' && <span aria-hidden className="absolute -inset-1 animate-pulse rounded-2xl border border-violet/50" />}
      <div className="flex items-center gap-2">
        <Icon className={cn('h-4 w-4 shrink-0', data.state === 'running' && 'animate-spin')} aria-hidden />
        <span className="font-display text-sm font-semibold text-fg">{data.label}</span>
      </div>
      <p className="mt-0.5 text-[11px] font-medium uppercase tracking-wide">{m.label}</p>
      {data.tools.length > 0 && (
        <ul className="mt-1.5 space-y-0.5">
          {data.tools.map((t) => (
            <li key={t.tool} className="flex items-center gap-1 truncate font-mono text-[10px] text-muted">
              <span aria-hidden>{t.state === 'running' ? '…' : t.state === 'ok' ? '✓' : '·'}</span>
              {t.tool}
            </li>
          ))}
        </ul>
      )}
      <Handle type="source" position={Position.Right} className="!h-1.5 !w-1.5 !border-0 !bg-subtle" />
    </div>
  );
});

const nodeTypes = { step: StepNode };

/** Live execution graph: route → triage → plan → tools → retrieve → synthesize → verify. */
export function ExecutionGraph({ steps }: { steps: RunStep[] }) {
  const { nodes, edges } = useMemo(() => {
    const states = GRAPH_NODES.map((n) => nodeState(steps, n.id));
    const ns: Node<StepNodeData>[] = GRAPH_NODES.map((n, i) => ({
      id: n.id,
      type: 'step',
      position: { x: i * 178, y: 10 },
      data: {
        label: n.label,
        state: states[i]!,
        tools: steps.filter((s) => s.node === n.id && s.tool).map((s) => ({ tool: s.tool!, state: s.status })),
      },
      draggable: false,
      ariaLabel: `${n.label}: ${stateMeta[states[i]!].label}`,
    }));
    const es: Edge[] = GRAPH_NODES.slice(1).map((n, i) => {
      const prev = states[i]!;
      const cur = states[i + 1]!;
      const flowing = cur === 'running';
      return {
        id: `${GRAPH_NODES[i]!.id}-${n.id}`,
        source: GRAPH_NODES[i]!.id,
        target: n.id,
        animated: flowing,
        markerEnd: { type: MarkerType.ArrowClosed, color: prev === 'ok' ? 'rgb(34 211 238)' : 'rgb(128 141 172)' },
        style: { stroke: prev === 'ok' ? 'rgb(34 211 238)' : 'rgb(128 141 172 / 0.6)', strokeWidth: 2, strokeDasharray: prev === 'ok' ? undefined : '4 5' },
      };
    });
    return { nodes: ns, edges: es };
  }, [steps]);

  return (
    <div className="h-[168px] w-full" role="region" aria-label="Investigation execution graph">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.08 }}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        zoomOnScroll={false}
        zoomOnDoubleClick={false}
        panOnDrag={false}
        panOnScroll={false}
        preventScrolling={false}
        proOptions={{ hideAttribution: true }}
        minZoom={0.3}
      >
        <Background gap={24} size={1} color="rgb(140 175 235 / 0.12)" />
      </ReactFlow>
    </div>
  );
}
