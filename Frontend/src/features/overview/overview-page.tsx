import { Link, useNavigate } from '@tanstack/react-router';
import { Briefcase, Cpu, Hourglass, ShieldAlert, Timer, TrendingUp, Workflow } from 'lucide-react';
import { useMemo } from 'react';
import { useAlerts, useOverview } from '@/api/hooks/core';
import { isShed } from '@/api/shed';
import type { AlertSummary, Priority } from '@/api/types';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { BusyIndicator, EmptyState, ErrorState, Skeleton } from '@/components/ui/feedback';
import { AnimatedNumber, Sparkline } from '@/components/viz';
import { cn } from '@/lib/ui/cn';
import { durationShort, usd } from '@/lib/ui/format';
import { PRIORITIES, priorityMeta } from '@/lib/ui/meta';
import { Time } from '@/components/time';
import { ProtectionStrip } from '@/features/protection/protection-strip';

const hash = (s: string) => [...s].reduce((h, c) => (Math.imul(h, 33) + c.charCodeAt(0)) >>> 0, 5381);

/** Threat radar: closer to the centre = higher risk. Shape + label differ per severity (not colour-only). */
function ThreatRadar({ alerts }: { alerts: AlertSummary[] }) {
  const navigate = useNavigate();
  const blips = useMemo(
    () =>
      [...alerts]
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 16)
        .map((a) => {
          const ang = ((hash(a.id) % 3600) / 3600) * Math.PI * 2;
          const r = 34 + ((100 - a.risk_score) / 100) * 140;
          return { a, x: 200 + Math.cos(ang) * r, y: 200 + Math.sin(ang) * r };
        }),
    [alerts],
  );
  const shape = (p: Priority, x: number, y: number, fill: string) => {
    switch (p) {
      case 'critical':
        return <path d={`M${x} ${y - 9} L${x + 9} ${y} L${x} ${y + 9} L${x - 9} ${y} Z`} fill={fill} />;
      case 'high':
        return <path d={`M${x} ${y - 8} L${x + 8} ${y + 7} L${x - 8} ${y + 7} Z`} fill={fill} />;
      case 'medium':
        return <circle cx={x} cy={y} r="6.5" fill={fill} />;
      default:
        return <rect x={x - 5} y={y - 5} width="10" height="10" rx="1.5" fill={fill} opacity="0.85" />;
    }
  };
  return (
    <div className="relative mx-auto aspect-square w-full max-w-[460px]">
      <svg viewBox="0 0 400 400" className="h-full w-full" role="group" aria-label="Threat radar: open alerts plotted by risk. Closer to the centre is higher risk.">
        <defs>
          <radialGradient id="rg" cx="50%" cy="50%" r="50%">
            <stop offset="0" stopColor="rgb(var(--cyan))" stopOpacity="0.14" />
            <stop offset="1" stopColor="rgb(var(--cyan))" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="sw" x1="0" x2="1" y1="0" y2="0">
            <stop offset="0" stopColor="rgb(var(--cyan))" stopOpacity="0" />
            <stop offset="1" stopColor="rgb(var(--cyan))" stopOpacity="0.3" />
          </linearGradient>
        </defs>
        <circle cx="200" cy="200" r="196" fill="url(#rg)" />
        {[50, 100, 150, 196].map((r, i) => (
          <circle key={r} cx="200" cy="200" r={r} fill="none" stroke="rgb(var(--cyan) / 0.22)" strokeDasharray={i % 2 ? '2 5' : undefined} />
        ))}
        <path d="M200 4V396M4 200H396" stroke="rgb(var(--cyan) / 0.14)" />
        <g style={{ transformOrigin: '200px 200px' }} className="animate-[spin_10s_linear_infinite]" aria-hidden>
          <path d="M200 200 L200 4 A196 196 0 0 1 338.6 61.4 Z" fill="url(#sw)" />
        </g>
        <text x="204" y="154" className="fill-subtle text-[8px]">HIGH RISK</text>
        <text x="204" y="54" className="fill-subtle text-[8px]">LOWER</text>
        {blips.map(({ a, x, y }) => {
          const m = priorityMeta[a.priority];
          return (
            <g
              key={a.id}
              role="link"
              tabIndex={0}
              aria-label={`${m.label} alert, score ${Math.round(a.risk_score)}: ${a.title}`}
              className="cursor-pointer outline-none focus-visible:[&>circle.f]:opacity-100"
              onClick={() => void navigate({ to: '/alerts/$alertId', params: { alertId: a.id } })}
              onKeyDown={(e) => e.key === 'Enter' && void navigate({ to: '/alerts/$alertId', params: { alertId: a.id } })}
            >
              <title>{`${m.label} · ${Math.round(a.risk_score)} · ${a.title}`}</title>
              <circle className="f opacity-0" cx={x} cy={y} r="14" fill="none" stroke="rgb(var(--cyan))" strokeWidth="2" />
              {a.priority === 'critical' && <circle cx={x} cy={y} r="9" fill="none" stroke={m.fill} className="animate-pulse-ring" style={{ transformOrigin: `${x}px ${y}px` }} />}
              <g style={{ filter: `drop-shadow(0 0 4px ${m.fill})` }}>{shape(a.priority, x, y, m.fill)}</g>
            </g>
          );
        })}
        <circle cx="200" cy="200" r="5" fill="rgb(var(--cyan))" />
      </svg>
    </div>
  );
}

function Kpi({ icon: Icon, label, value, sub, tone, to, decimals }: { icon: typeof Cpu; label: string; value: number | null; sub?: string; tone?: 'danger' | 'warn'; to?: string; decimals?: number }) {
  const body = (
    <div className={cn('glass h-full p-4 transition-colors', to && 'hover:border-cyan/50')}>
      <div className="flex items-center justify-between">
        <span className="label-caps">{label}</span>
        <Icon className={cn('h-4 w-4', tone === 'danger' ? 'text-sev-critical' : tone === 'warn' ? 'text-warn' : 'text-cyan-text')} aria-hidden />
      </div>
      <div className="mt-2 font-display text-3xl font-semibold">{value === null ? '—' : <AnimatedNumber value={value} decimals={decimals} />}</div>
      {sub && <p className="mt-0.5 text-xs text-subtle">{sub}</p>}
    </div>
  );
  return to ? (
    <Link to={to} className="block rounded-xl">
      {body}
    </Link>
  ) : (
    body
  );
}

const statusTone = (s: string): 'ok' | 'warn' | 'danger' | 'neutral' => (s === 'healthy' || s === 'ok' ? 'ok' : s === 'degraded' ? 'warn' : s === 'failing' ? 'danger' : 'neutral');

export function OverviewPage() {
  const ov = useOverview('24h');
  const alertsQ = useAlerts({});
  const open = useMemo(() => (alertsQ.data ?? []).filter((a) => a.status !== 'closed' && a.status !== 'suppressed'), [alertsQ.data]);
  const top = useMemo(() => [...open].sort((a, b) => b.risk_score - a.risk_score).slice(0, 6), [open]);

  const o = ov.data;
  // A shed (503) response is never a full error screen: keep the last data (or skeletons) and show "Busy, retrying…".
  // Only a real failure with nothing to show replaces the page.
  if (ov.isError && !o && !isShed(ov.error)) return <ErrorState error={ov.error} onRetry={() => void ov.refetch()} />;
  const total = o ? Object.values(o.open_alerts_by_priority).reduce((s, n) => s + (n ?? 0), 0) : 0;
  const maxBar = Math.max(1, ...PRIORITIES.map((p) => o?.open_alerts_by_priority[p] ?? 0));

  return (
    <>
      <PageHeader eyebrow="Command deck" title="Overview" subtitle="Live posture for this tenant · last 24 hours" />
      <BusyIndicator queries={[ov, alertsQ]} className="-mt-3 mb-3 empty:hidden" />
      <div className="mb-4"><ProtectionStrip /></div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,1.5fr)]">
        <Panel title="Threat radar" icon={ShieldAlert} delay={0.02} bodyClassName="p-3">
          {alertsQ.isLoading ? <Skeleton className="mx-auto aspect-square w-full max-w-[460px] rounded-full" /> : alertsQ.isError && !alertsQ.data ? <ErrorState error={alertsQ.error} compact onRetry={() => void alertsQ.refetch()} /> : <ThreatRadar alerts={open} />}
          <ul className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-muted" aria-label="Legend">
            {PRIORITIES.slice(0, 4).map((p) => (
              <li key={p}>
                <SeverityBadge priority={p} />
              </li>
            ))}
          </ul>
        </Panel>

        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {!o ? (
              Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-28 rounded-xl" />)
            ) : (
              <>
                <Kpi icon={ShieldAlert} label="Open alerts" value={total} sub={`${(o.open_alerts_by_priority.critical ?? 0) + (o.open_alerts_by_priority.high ?? 0)} critical / high`} to="/alerts" tone={(o.open_alerts_by_priority.critical ?? 0) > 0 ? 'danger' : undefined} />
                <Kpi icon={Cpu} label="Investigations" value={o.investigations_running} sub={`${o.investigations_completed_24h} completed · 24h`} to="/investigations" />
                <Kpi icon={Workflow} label="Pending approvals" value={o.pending_approvals} sub="Awaiting a human" to="/automation" tone={o.pending_approvals > 0 ? 'warn' : undefined} />
                <Kpi icon={Briefcase} label="Open cases" value={o.open_cases} sub={`${o.sla_breaches} SLA breach${o.sla_breaches === 1 ? '' : 'es'}`} to="/cases" tone={o.sla_breaches > 0 ? 'danger' : undefined} />
              </>
            )}
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Alert volume · 24h" icon={TrendingUp} delay={0.08}>
              <div className="h-20">{o ? <Sparkline values={o.alerts_trend.map((p) => p.value)} label="Alerts per hour over the last 24 hours" /> : <Skeleton className="h-full" />}</div>
              <div className="mt-3 flex items-center justify-between text-xs text-subtle">
                <span className="inline-flex items-center gap-1">
                  <Timer className="h-3.5 w-3.5" aria-hidden /> Mean time to triage
                </span>
                <span className="num font-medium text-fg">{o?.mean_time_to_triage_s != null ? durationShort(o.mean_time_to_triage_s) : '—'}</span>
              </div>
            </Panel>
            <Panel title="Open by priority" icon={Hourglass} delay={0.1}>
              <ul className="space-y-2">
                {PRIORITIES.map((p) => {
                  const n = o ? (o.open_alerts_by_priority[p] ?? 0) : null; // no answer yet is a dash, never 0
                  const m = priorityMeta[p];
                  return (
                    <li key={p} className="flex items-center gap-3">
                      <SeverityBadge priority={p} className="w-[5.5rem] justify-start" />
                      <span aria-hidden className="h-2 flex-1 overflow-hidden rounded-full bg-fg/10">
                        <span className="block h-full rounded-full transition-[width] duration-700" style={{ width: `${((n ?? 0) / maxBar) * 100}%`, background: m.fill }} />
                      </span>
                      <span className="num w-7 text-right text-sm font-semibold">{n ?? '—'}</span>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          </div>
        </div>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel title="Needs attention" delay={0.12} className="lg:col-span-2" bodyClassName="p-0">
          {alertsQ.isLoading ? (
            <div className="space-y-2 p-4">{Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-10" />)}</div>
          ) : alertsQ.isError && !alertsQ.data ? (
            <ErrorState error={alertsQ.error} onRetry={() => void alertsQ.refetch()} />
          ) : top.length === 0 ? (
            <EmptyState icon={ShieldAlert} title="No open alerts">Nothing is waiting for triage right now.</EmptyState>
          ) : (
            <ul className="divide-y divide-line/10">
              {top.map((a) => (
                <li key={a.id}>
                  <Link to="/alerts/$alertId" params={{ alertId: a.id }} className="flex items-center gap-3 px-4 py-2.5 hover:bg-fg/[0.04]">
                    <SeverityBadge priority={a.priority} className="shrink-0" />
                    <span className="min-w-0 flex-1 truncate text-sm">{a.title}</span>
                    <span className="hidden truncate font-mono text-xs text-subtle sm:block">{a.primary_entity?.value}</span>
                    <span className="num w-8 text-right text-sm font-semibold">{Math.round(a.risk_score)}</span>
                    <Time iso={a.last_seen} className="w-16 text-right text-xs text-subtle" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Systems" delay={0.14} id="systems">
          <ul className="space-y-2.5 text-sm">
            {o?.connector_health.map((c) => (
              <li key={c.connector_id} className="flex items-center justify-between gap-2">
                <span className="truncate text-muted">{c.name}</span>
                <Pill tone={statusTone(c.status)}>{c.status}</Pill>
              </li>
            ))}
            {o && (
              <li className="flex items-center justify-between gap-2 border-t border-line/15 pt-2.5">
                <span className="text-muted">
                  Model gateway <span className="font-mono text-xs text-subtle">{o.model_health.provider}</span>
                </span>
                <Pill tone={o.model_health.degraded ? 'warn' : 'ok'}>{o.model_health.degraded ? 'degraded' : 'ok'}</Pill>
              </li>
            )}
            {o && (
              <li className="flex justify-between text-xs text-subtle">
                <span>p95 {o.model_health.p95_latency_ms ?? '—'} ms</span>
                <span>Spend 24h {usd(o.model_health.spend_24h_usd)}</span>
              </li>
            )}
          </ul>
          {o && o.top_techniques.length > 0 && (
            <div className="mt-4 border-t border-line/15 pt-3">
              <p className="label-caps mb-2">Top ATT&amp;CK techniques</p>
              <ul className="flex flex-wrap gap-1.5">
                {o.top_techniques.map((t) => (
                  <li key={t.technique}>
                    <Link to="/alerts" search={{ technique: t.technique }} className="inline-flex items-center gap-1 rounded-md border border-line/25 bg-raised/50 px-2 py-0.5 font-mono text-xs hover:border-cyan/50">
                      {t.technique} <span className="num text-subtle">×{t.count}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>
      </div>
    </>
  );
}
