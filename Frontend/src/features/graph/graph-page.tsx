import { useNavigate, useSearch } from '@tanstack/react-router';
import { useQueries } from '@tanstack/react-query';
import { Network } from 'lucide-react';
import { useMemo } from 'react';
import { http } from '@/api/client';
import { qk, useAlert, useAlertEvents, useAlerts } from '@/api/hooks/core';
import type { AlertDetail, Entity } from '@/api/types';
import { SeverityBadge } from '@/components/badges';
import { EntityGraph, GraphLegend, RelationshipList, entityKey, type GraphEdge } from '@/components/entity-graph';
import { PageHeader, Panel } from '@/components/panel';
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/feedback';
import { Select } from '@/components/ui/form';

/**
 * No graph endpoint exists in Phase 1, so the graph is derived client-side from the alert's events:
 *  - observed: two entities appear in the same normalized event
 *  - inferred: primary entities of correlated (related) alerts are linked to this alert's primary entity
 *  - analyst-confirmed: observed edges from alerts an analyst has escalated to a case
 */
export function buildGraph(alert: AlertDetail, eventEntities: Entity[][], related: AlertDetail[]): { entities: Entity[]; edges: GraphEdge[] } {
  const entities = new Map<string, Entity>();
  const add = (e: Entity) => entities.set(entityKey(e), entities.get(entityKey(e)) ?? e);
  const edges = new Map<string, GraphEdge>();
  const link = (a: Entity, b: Entity, kind: GraphEdge['kind'], label?: string) => {
    const [ka, kb] = [entityKey(a), entityKey(b)].sort();
    const id = `${ka}|${kb}`;
    const prev = edges.get(id);
    const rank = { observed: 1, inferred: 0, analyst_confirmed: 2 };
    if (!prev || rank[kind] > rank[prev.kind]) edges.set(id, { from: ka!, to: kb!, kind, label });
  };
  const confirmed = alert.status === 'escalated' || !!alert.case_id;
  alert.entities.forEach(add);
  eventEntities.forEach((list) => {
    list.forEach(add);
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) link(list[i]!, list[j]!, confirmed ? 'analyst_confirmed' : 'observed');
  });
  related.forEach((r) => {
    r.entities.forEach(add);
    const a = alert.primary_entity ?? alert.entities[0];
    const b = r.primary_entity ?? r.entities[0];
    if (a && b) link(a, b, 'inferred', `correlated: ${r.id}`);
    r.entities.forEach((e) => {
      if (alert.entities.some((x) => entityKey(x) === entityKey(e))) link(e, b ?? e, 'inferred', `shared with ${r.id}`);
    });
  });
  return { entities: [...entities.values()], edges: [...edges.values()] };
}

export function GraphPage() {
  const { alert: alertId } = useSearch({ strict: false }) as { alert?: string };
  const navigate = useNavigate();
  const alerts = useAlerts({});
  const pick = alertId ?? alerts.data?.find((a) => a.id === 'al_chain_3')?.id ?? [...(alerts.data ?? [])].sort((a, b) => b.risk_score - a.risk_score)[0]?.id ?? '';
  const q = useAlert(pick);
  const ev = useAlertEvents(pick, !!pick);
  const relatedQs = useQueries({
    queries: (q.data?.related_alert_ids ?? []).slice(0, 5).map((id) => ({ queryKey: qk.alert(id), queryFn: async () => (await http.get<AlertDetail>(`/v1/alerts/${id}`)).data })),
  });
  const related = relatedQs.map((r) => r.data).filter((x): x is AlertDetail => !!x);
  const graph = useMemo(() => (q.data && ev.data ? buildGraph(q.data, ev.data.map((e) => e.entities), related) : null), [q.data, ev.data, related.length]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <PageHeader eyebrow="Pivot" title="Entity graph" subtitle="Hosts, users, IPs and domains linked by what was observed, inferred by correlation, or confirmed by an analyst." actions={
        <Select aria-label="Alert to explore" value={pick} onChange={(e) => void navigate({ to: '/graph', search: { alert: e.target.value } } as never)} className="w-72">
          {(alerts.data ?? []).slice(0, 80).map((a) => <option key={a.id} value={a.id}>{a.title.slice(0, 48)} · {a.primary_entity?.value}</option>)}
        </Select>
      } />
      <Panel title={q.data ? q.data.title : 'Graph'} icon={Network} actions={q.data ? <SeverityBadge priority={q.data.priority} /> : null}>
        {!pick || q.isLoading || ev.isLoading ? <Skeleton className="h-[460px]" /> : q.isError || ev.isError ? <ErrorState error={q.error ?? ev.error} /> : !graph || graph.entities.length === 0 ? <EmptyState icon={Network} title="No entities to graph" /> : (
          <div className="space-y-4">
            <GraphLegend />
            <EntityGraph entities={graph.entities} edges={graph.edges} highlight={q.data?.primary_entity?.value} />
            <details>
              <summary className="cursor-pointer text-sm text-muted hover:text-fg">Relationships as a list ({graph.edges.length})</summary>
              <div className="mt-3"><RelationshipList edges={graph.edges} /></div>
            </details>
          </div>
        )}
      </Panel>
    </>
  );
}
