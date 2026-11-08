import { Link, useParams } from '@tanstack/react-router';
import { BellRing, Check, Circle, Siren, TrendingUp, Waypoints } from 'lucide-react';
import { useMemo } from 'react';
import { useIncident, useIncidents, usePages } from '@/api/hooks/agentic';
import type { IncidentDetail, IncidentSummary, KillChainStage, ScorePoint } from '@/api/types';
import { ForcedBadge, Pill, SeverityBadge } from '@/components/badges';
import { EntityGraph, GraphLegend, RelationshipList, entityKey, type GraphEdge } from '@/components/entity-graph';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows, Skeleton } from '@/components/ui/feedback';
import { cn } from '@/lib/ui/cn';
import { humanize, utc } from '@/lib/ui/format';
import { entityKindLabel, priorityMeta, stageLabel, stagesFor } from '@/lib/ui/meta';

/** One pip per relevant kill-chain stage: filled = seen. Icon + text, so never colour-only. */
export function StageProgress({ seen, reached }: { seen: KillChainStage[]; reached: KillChainStage | null }) {
  return (
    <ol className="flex items-center gap-1" aria-label={`Kill-chain progress: reached ${stageLabel(reached)}; seen ${seen.map(stageLabel).join(', ')}`}>
      {stagesFor(seen).map((k) => {
        const on = seen.includes(k.id as KillChainStage);
        return (
          <li key={k.id} title={k.label} className={cn('inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] font-medium ring-1 ring-inset', on ? 'bg-sev-critical/15 text-sev-critical ring-sev-critical/40' : 'text-subtle ring-line/25')}>
            {on ? <Check className="h-3 w-3" aria-hidden /> : <Circle className="h-3 w-3" aria-hidden />}
            <span className="hidden xl:inline">{k.label}</span>
            <span className="xl:hidden">{k.label.split(' ')[0]}</span>
            <span className="sr-only">{on ? ' (seen)' : ' (not seen)'}</span>
          </li>
        );
      })}
    </ol>
  );
}

export function IncidentsPage() {
  const q = useIncidents();
  return (
    <>
      <PageHeader eyebrow="Agentic threats" title="Incidents" subtitle="Alerts on one attack chain, scored together. Several low alerts that progress through the stages of an attack can add up to Critical." />
      <div className="glass overflow-hidden">
        {q.isLoading ? (
          <LoadingRows className="p-4" rows={4} />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !q.data?.length ? (
          <EmptyState icon={Siren} title="No correlated incidents">When linked alerts progress through the stages of an attack (the kill chain), they are grouped here and scored as one incident.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[920px] text-sm" aria-label="Incidents">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  {['Priority', 'Incident', 'Score', 'Kill-chain', 'Alerts', 'Last seen'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2.5 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {q.data.map((i: IncidentSummary) => (
                  <tr key={i.id} className="border-b border-line/10 align-top hover:bg-fg/[0.04]">
                    <td className="px-4 py-3"><SeverityBadge priority={i.priority} /></td>
                    <td className="max-w-[26rem] px-4 py-3">
                      <Link to="/incidents/$incidentId" params={{ incidentId: i.id }} className="font-medium hover:text-cyan-text hover:underline">{i.title}</Link>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {i.forced_by_rule && <ForcedBadge rule={i.forced_by_rule} />}
                        {i.paged && <Pill tone="danger" icon={BellRing}>Paged</Pill>}
                      </div>
                    </td>
                    <td className="num px-4 py-3 text-base font-semibold">{Math.round(i.score)}</td>
                    <td className="px-4 py-3"><StageProgress seen={i.stages_seen} reached={i.stage_reached} /></td>
                    <td className="num px-4 py-3">{i.alert_ids.length}<span className="ml-1 text-xs text-subtle">· {i.entity_count} entities</span></td>
                    <td className="px-4 py-3 text-subtle"><Time iso={i.last_seen} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

/* ----------------------------------------------------------- kill-chain timeline */
function KillChainTimeline({ inc }: { inc: IncidentDetail }) {
  return (
    <ol className="grid gap-3 lg:grid-cols-4" aria-label="Kill chain">
      {stagesFor([...new Set([...inc.stages_seen, ...inc.chain.map((c) => c.stage)])]).map((k, idx) => {
        const links = inc.chain.filter((c) => c.stage === k.id).sort((a, b) => +new Date(a.at) - +new Date(b.at));
        const seen = links.length > 0;
        return (
          <li key={k.id} className={cn('rounded-xl border p-3', seen ? 'border-sev-critical/40 bg-sev-critical/[0.06]' : 'border-dashed border-line/30 bg-fg/[0.02]')}>
            <div className="flex items-center justify-between gap-2">
              <span className="label-caps flex items-center gap-1.5 text-fg">
                <span className="num grid h-5 w-5 place-items-center rounded-full bg-fg/10 text-[11px]">{idx + 1}</span> {k.label}
              </span>
              <Pill tone={seen ? 'danger' : 'neutral'}>{seen ? `${links.length} alert${links.length > 1 ? 's' : ''}` : 'Not seen'}</Pill>
            </div>
            <p className="mt-1 text-xs text-subtle">{k.blurb}</p>
            <ul className="mt-3 space-y-2">
              {links.map((c, j) => (
                <li key={`${j}-${c.alert_id}-${c.at}`}>
                  <Link to="/alerts/$alertId" params={{ alertId: c.alert_id }} className="block rounded-lg border border-line/20 bg-raised/50 p-2.5 text-sm hover:border-cyan/50">
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-cyan-text">{c.technique}</span>
                      <span className="num text-xs font-semibold text-sev-critical" title="Contribution to the incident score">{c.score_contribution > 0 ? `+${c.score_contribution}` : 'rule'}</span>
                    </span>
                    <span className="mt-0.5 block truncate font-mono text-xs">{c.entity}</span>
                    <Time iso={c.at} className="text-xs text-subtle" />
                  </Link>
                </li>
              ))}
              {!seen && <li className="text-xs text-subtle">No activity observed at this stage.</li>}
            </ul>
          </li>
        );
      })}
    </ol>
  );
}

/* -------------------------------------------------------- score over time chart */
const W = 720;
const H = 230;
const PAD = { l: 34, r: 16, t: 14, b: 26 };
const X_INSET = 40;

export function ScoreChart({ points }: { points: ScorePoint[] }) {
  const pts = useMemo(() => [...points].sort((a, b) => +new Date(a.at) - +new Date(b.at)), [points]);
  if (pts.length < 1) return null;
  // Points are spaced evenly in order (numbered 1..n, timestamps in the list below), not by elapsed time: rescoring happens in
  // bursts, so a time axis would squeeze every point into a sliver at one edge.
  const inner = W - PAD.l - PAD.r - 2 * X_INSET;
  const xAt = (i: number) => PAD.l + X_INSET + (pts.length === 1 ? inner / 2 : (i / (pts.length - 1)) * inner);
  const y = (v: number) => PAD.t + (1 - v / 100) * (H - PAD.t - PAD.b);
  const path = pts.map((p, i) => `${i ? 'L' : 'M'}${xAt(i).toFixed(1)} ${y(p.score).toFixed(1)}`).join(' ');
  const bands: [number, string, 'critical' | 'high' | 'medium'][] = [
    [85, 'Critical', 'critical'],
    [70, 'High', 'high'],
    [45, 'Medium', 'medium'],
  ];
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={`Incident score over time, from ${Math.round(pts[0]!.score)} to ${Math.round(pts[pts.length - 1]!.score)}. Reasons are listed below the chart.`}>
      {bands.map(([v, label, key]) => (
        <g key={v}>
          <line x1={PAD.l} x2={W - PAD.r} y1={y(v)} y2={y(v)} stroke={priorityMeta[key].fill} strokeOpacity="0.45" strokeDasharray="4 5" />
          <text x={PAD.l + 4} y={y(v) - 4} className="fill-muted text-[10px]">{label} ≥ {v}</text>
        </g>
      ))}
      {[0, 50, 100].map((v) => (
        <text key={v} x={PAD.l - 6} y={y(v) + 3} textAnchor="end" className="fill-subtle text-[10px]">{v}</text>
      ))}
      <path d={`${path} L${xAt(pts.length - 1)} ${y(0)} L${xAt(0)} ${y(0)} Z`} fill="rgb(var(--sev-critical) / 0.10)" />
      <path d={path} fill="none" stroke="rgb(var(--sev-critical))" strokeWidth="2.5" strokeLinejoin="round" />
      {pts.map((p, i) => {
        const forced = /forced critical/i.test(p.reason);
        const cx = xAt(i);
        const cy = y(p.score);
        return (
          <g key={`${i}-${p.at}`}>
            <title>{`${utc(p.at)} · score ${p.score} · ${p.reason}`}</title>
            {forced ? <path d={`M${cx} ${cy - 8} L${cx + 8} ${cy} L${cx} ${cy + 8} L${cx - 8} ${cy} Z`} fill="rgb(var(--sev-critical))" stroke="rgb(var(--base))" /> : <circle cx={cx} cy={cy} r="4.5" fill="rgb(var(--sev-critical))" />}
            <text x={cx} y={cy - 12} textAnchor="middle" className="num fill-fg text-[11px] font-semibold">{Math.round(p.score)}</text>
            <text x={cx} y={H - 8} textAnchor="middle" className="fill-subtle text-[10px]">{i + 1}</text>
          </g>
        );
      })}
    </svg>
  );
}

/**
 * Entity-to-entity relationships for the graph. The contract allows an edge between two entity values (mock API); the real API links
 * ALERTS (`from`/`to` are alert ids, with a `reason`). An alert edge becomes a relationship between the alerts' chain entities, and
 * every other incident entity named in its reason (the shared host / identity that linked them) is joined to both ends.
 */
export function entityEdges(inc: IncidentDetail): GraphEdge[] {
  const byValue = new Map(inc.entities.map((e) => [e.value, entityKey(e)]));
  const alertEntity = new Map(inc.chain.map((c) => [c.alert_id, c.entity]));
  const resolve = (id: string) => byValue.get(id) ?? byValue.get(alertEntity.get(id) ?? '');
  const seen = new Set<string>();
  const out: GraphEdge[] = [];
  const add = (from: string | undefined, to: string | undefined, kind: GraphEdge['kind'], label?: string) => {
    if (!from || !to || from === to) return;
    const k = [from, to].sort().join('|');
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ from, to, kind, ...(label ? { label } : {}) });
  };
  for (const e of inc.edges) {
    const from = resolve(e.from);
    const to = resolve(e.to);
    const label = e.reason?.split(';')[0]?.trim();
    add(from, to, e.kind, label);
    const named = (e.reason ?? '') ? inc.entities.filter((x) => x.value.length > 2 && e.reason!.includes(x.value)) : [];
    for (const n of named) {
      add(from, entityKey(n), e.kind, `shared ${entityKindLabel[n.kind].toLowerCase()}`);
      add(to, entityKey(n), e.kind, `shared ${entityKindLabel[n.kind].toLowerCase()}`);
    }
  }
  return out;
}

export function IncidentDetailPage() {
  const { incidentId } = useParams({ strict: false }) as { incidentId: string };
  const q = useIncident(incidentId);
  const pages = usePages();
  const inc = q.data;
  const edges = useMemo(() => (inc ? entityEdges(inc) : []), [inc]);

  if (q.isLoading) return <div className="space-y-4"><Skeleton className="h-24 rounded-xl" /><Skeleton className="h-64 rounded-xl" /></div>;
  if (q.isError || !inc) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const myPages = (pages.data ?? []).filter((p) => p.incident_id === inc.id);
  const sorted = [...inc.score_history].sort((a, b) => +new Date(a.at) - +new Date(b.at));
  const lowest = sorted[0]?.score ?? 0;

  return (
    <>
      <PageHeader eyebrow={`Incident · ${inc.id}`} title={inc.title} actions={<Link to="/incidents" className="text-sm text-cyan-text hover:underline">All incidents</Link>} />
      <section aria-label="Incident summary" className="glass mb-4 grid gap-x-6 gap-y-4 p-4 sm:grid-cols-2 lg:grid-cols-5">
        <Stat label="Priority"><SeverityBadge priority={inc.priority} /></Stat>
        <Stat label="Incident score"><span className="num font-display text-2xl font-semibold">{Math.round(inc.score)}</span></Stat>
        <Stat label="Stage reached">{stageLabel(inc.stage_reached)}</Stat>
        <Stat label="Window"><Time iso={inc.first_seen} /> → <Time iso={inc.last_seen} /></Stat>
        <Stat label="Paging">{inc.paged ? <Pill tone="danger" icon={BellRing}>Paged</Pill> : <span className="text-muted">Not paged</span>}</Stat>
        {inc.forced_by_rule && (
          <div className="sm:col-span-2 lg:col-span-5">
            <ForcedBadge rule={inc.forced_by_rule} className="text-sm" />
            <p className="mt-1 text-sm text-muted">A deterministic policy rule set this priority, so it cannot be under-ranked by the score or by AI output.</p>
          </div>
        )}
      </section>

      <Panel title="How low alerts added up" icon={Siren} id="chain" className="mb-4">
        <p className="mb-3 text-sm text-muted">
          {inc.alert_ids.length} alerts across {inc.stages_seen.length} kill-chain stage{inc.stages_seen.length > 1 ? 's' : ''}. The first alert scored only <strong className="num text-fg">{Math.round(lowest)}</strong>; the chain together reached <strong className="num text-sev-critical">{Math.round(inc.score)}</strong>.
        </p>
        <KillChainTimeline inc={inc} />
      </Panel>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <Panel title="Score over time" icon={TrendingUp} id="score">
          <ScoreChart points={inc.score_history} />
          <ol className="mt-3 space-y-2" aria-label="Score changes and reasons">
            {sorted.map((p, i) => (
              <li key={`${i}-${p.at}`} className="flex gap-3 text-sm">
                <span className="num w-5 shrink-0 text-right font-mono text-xs text-subtle">{i + 1}</span>
                <span className="num w-9 shrink-0 font-semibold">{Math.round(p.score)}</span>
                <span className="min-w-0 flex-1">
                  <span className={cn(/forced critical/i.test(p.reason) && 'font-semibold text-sev-critical')}>{p.reason}</span>
                  <Time iso={p.at} className="block text-xs text-subtle" />
                </span>
              </li>
            ))}
          </ol>
        </Panel>

        <div className="space-y-4">
          <Panel title="Pages" icon={BellRing} id="pages" actions={<Link to="/pages" className="text-xs text-cyan-text hover:underline">Pages inbox</Link>}>
            {myPages.length === 0 ? <p className="text-sm text-subtle">No pages for this incident.</p> : (
              <ul className="space-y-2">
                {myPages.map((p) => (
                  <li key={p.id} className="rounded-lg border border-line/20 bg-raised/40 p-2.5 text-sm">
                    <p className="flex flex-wrap items-center gap-2"><SeverityBadge priority={p.priority} compact /> <span className="font-mono text-xs text-subtle">{p.id}</span> {p.acked_by ? <Pill tone="ok" icon={Check}>Acked by {p.acked_by.replace('usr_', '')}</Pill> : <Pill tone="danger" icon={BellRing}>Unacknowledged</Pill>}</p>
                    <p className="mt-1 text-muted">{p.reason}</p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title={`Linked alerts (${inc.alert_ids.length})`} icon={Waypoints} id="alerts">
            <ul className="space-y-1.5">
              {inc.chain.map((c, j) => (
                <li key={`${j}-${c.stage}-${c.alert_id}`}>
                  <Link to="/alerts/$alertId" params={{ alertId: c.alert_id }} className="flex items-center gap-2 rounded-lg border border-line/20 bg-raised/40 px-2.5 py-1.5 text-sm hover:border-cyan/50">
                    <span className="font-mono text-xs text-cyan-text">{c.alert_id}</span>
                    <span className="min-w-0 flex-1 truncate text-muted">{humanize(c.stage)} · {c.technique}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </div>

      <Panel title="Entity graph" icon={Waypoints} id="graph" className="mt-4">
        <div className="space-y-4">
          <GraphLegend />
          <EntityGraph entities={inc.entities} edges={edges} height={440} highlight={inc.entities[0]?.value} />
          <details>
            <summary className="cursor-pointer text-sm text-muted hover:text-fg">Relationships as a list ({edges.length})</summary>
            <div className="mt-3"><RelationshipList edges={edges} /></div>
          </details>
        </div>
      </Panel>
    </>
  );
}
