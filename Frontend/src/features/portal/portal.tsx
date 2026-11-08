import { Link, Outlet, useNavigate, useParams, useRouterState } from '@tanstack/react-router';
import { Briefcase, FileBarChart, Gauge, LogOut, MessageSquare, MonitorSmartphone, Siren } from 'lucide-react';
import { useEffect, useState } from 'react';
import { ApiError } from '@/api/client';
import { useApiMutations, useCase, useCases, useOverview } from '@/api/hooks/core';
import { useIncidents } from '@/api/hooks/agentic';
import { useReports } from '@/api/hooks/hunting-intel-reports';
import { useSession } from '@/app/session';
import { SeverityBadge, Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { SlaTimer } from '@/components/sla';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { BusyIndicator, EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { isShed } from '@/api/shed';
import { Textarea } from '@/components/ui/form';
import { cn } from '@/lib/ui/cn';
import { PortalMode } from '@/lib/auth/portal-mode';
import { PRIORITIES, caseStatusLabel, stageLabel } from '@/lib/ui/meta';


const REFUSED_KEY = 'tp_portal_comments_refused';
const readRefused = () => {
  try {
    return sessionStorage.getItem(REFUSED_KEY) === '1';
  } catch {
    return false;
  }
};
const writeRefused = () => {
  try {
    sessionStorage.setItem(REFUSED_KEY, '1');
  } catch {
    /* storage unavailable */
  }
};

const NAV = [
  { to: '/portal', label: 'Overview', icon: Gauge, exact: true },
  { to: '/portal/incidents', label: 'Incidents', icon: Siren },
  { to: '/portal/cases', label: 'Cases', icon: Briefcase },
  { to: '/portal/reports', label: 'Reports', icon: FileBarChart },
  { to: '/portal/account', label: 'Your sessions', icon: MonitorSmartphone },
] as const;

export function PortalShell() {
  const s = useSession();
  const navigate = useNavigate();
  const path = useRouterState({ select: (x) => x.location.pathname });
  // Staff without portal access go back to the console (admins may preview the portal).
  useEffect(() => {
    if (s.role && !s.can('portal')) void navigate({ to: '/', replace: true });
  }, [s, navigate]);
  return (
    <PortalMode.Provider value>
      <div className="min-h-screen">
        <a href="#portal-main" className="sr-only z-[100] rounded-md bg-cyan px-3 py-2 font-medium text-cyan-ink focus:not-sr-only focus:fixed focus:left-3 focus:top-3">Skip to main content</a>
        <header className="sticky top-0 z-20 border-b border-line/[0.14] bg-canvas/80 backdrop-blur-xl">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 px-4 py-2.5">
            <p className="font-display text-sm font-semibold">
              {s.me?.tenant.name ?? 'Your organisation'} <span className="font-normal text-subtle">· security service portal</span>
            </p>
            <nav aria-label="Portal" className="flex flex-wrap gap-1">
              {NAV.map((n) => {
                const active = 'exact' in n ? path === n.to : path.startsWith(n.to);
                const Icon = n.icon;
                return (
                  <Link key={n.to} to={n.to} aria-current={active ? 'page' : undefined} className={cn('inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm', active ? 'bg-cyan/15 text-cyan-text' : 'text-muted hover:text-fg')}>
                    <Icon className="h-4 w-4" aria-hidden /> {n.label}
                  </Link>
                );
              })}
            </nav>
            <span className="ml-auto text-xs text-subtle">{s.me?.user.display_name}</span>
            <Link to="/about" className="text-xs text-subtle hover:text-fg hover:underline">About and licences</Link>
            <Button size="sm" variant="ghost" onClick={s.logout}><LogOut className="h-3.5 w-3.5" aria-hidden /> Sign out</Button>
          </div>
        </header>
        <main id="portal-main" className="mx-auto max-w-6xl px-4 py-6">
          <Outlet />
        </main>
      </div>
    </PortalMode.Provider>
  );
}

export function PortalOverview() {
  const ov = useOverview('24h');
  const inc = useIncidents();
  const cases = useCases();
  const o = ov.data;
  const openCases = (cases.data ?? []).filter((c) => c.status !== 'closed' && c.status !== 'resolved');
  return (
    <>
      <PageHeader eyebrow="Security service" title="Overview" subtitle="What your managed SOC is seeing and working on for you. Read-only." />
      <BusyIndicator queries={ov} className="-mt-3 mb-3 empty:hidden" />
      {ov.isError && !o && !isShed(ov.error) ? <div className="glass"><ErrorState error={ov.error} /></div> : (
        <div className="grid gap-4 md:grid-cols-3">
          <Panel title="Open alerts by priority" icon={Gauge}>
            {!o ? <LoadingRows rows={3} /> : (
              <ul className="space-y-1.5">{PRIORITIES.map((p) => <li key={p} className="flex items-center justify-between text-sm"><SeverityBadge priority={p} /><span className="num font-semibold">{o.open_alerts_by_priority[p] ?? 0}</span></li>)}</ul>
            )}
          </Panel>
          <Panel title="Active incidents" icon={Siren}>
            <p className="num font-display text-3xl font-semibold">{inc.data?.length ?? '—'}</p>
            <p className="text-xs text-subtle">{(inc.data ?? []).filter((i) => i.priority === 'critical').length} critical</p>
            <Link to="/portal/incidents" className="mt-2 inline-block text-sm text-cyan-text hover:underline">View incidents</Link>
          </Panel>
          <Panel title="Open cases" icon={Briefcase}>
            <p className="num font-display text-3xl font-semibold">{cases.data ? openCases.length : '—'}</p>
            <p className="text-xs text-subtle">{o ? `${o.sla_breaches} SLA breach${o.sla_breaches === 1 ? '' : 'es'}` : ''}</p>
            <Link to="/portal/cases" className="mt-2 inline-block text-sm text-cyan-text hover:underline">View cases</Link>
          </Panel>
        </div>
      )}
    </>
  );
}

export function PortalIncidents() {
  const q = useIncidents();
  return (
    <>
      <PageHeader eyebrow="Security service" title="Incidents" subtitle="Correlated attack chains the SOC is tracking for your organisation." />
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} /> : !q.data?.length ? <EmptyState icon={Siren} title="No active incidents" /> : (
          <table className="w-full text-sm" aria-label="Incidents">
            <thead><tr className="border-b border-line/20 text-left">{['Priority', 'Incident', 'Stage reached', 'Alerts', 'Last activity'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {q.data.map((i) => (
                <tr key={i.id} className="border-b border-line/10">
                  <td className="px-4 py-2"><SeverityBadge priority={i.priority} /></td>
                  <td className="px-4 py-2 font-medium">{i.title}{i.paged && <Pill tone="danger" className="ml-2">on-call paged</Pill>}</td>
                  <td className="px-4 py-2 text-muted">{stageLabel(i.stage_reached)}</td>
                  <td className="num px-4 py-2">{i.alert_ids.length}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={i.last_seen} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

export function PortalCases() {
  const q = useCases();
  return (
    <>
      <PageHeader eyebrow="Security service" title="Cases" subtitle="Investigations the SOC has opened for your organisation." />
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} /> : !q.data?.length ? <EmptyState icon={Briefcase} title="No cases" /> : (
          <table className="w-full text-sm" aria-label="Cases">
            <thead><tr className="border-b border-line/20 text-left">{['Severity', 'Case', 'Status', 'SLA', 'Updated'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {q.data.map((c) => (
                <tr key={c.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                  <td className="px-4 py-2"><SeverityBadge priority={c.severity} /></td>
                  <td className="px-4 py-2"><Link to="/portal/cases/$caseId" params={{ caseId: c.id }} className="font-medium hover:text-cyan-text">{c.title}</Link></td>
                  <td className="px-4 py-2 text-muted">{caseStatusLabel[c.status]}</td>
                  <td className="px-4 py-2">{c.sla_due_at ? <SlaTimer due={c.sla_due_at} /> : <span className="text-subtle">—</span>}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={c.updated_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

/** Timeline entries a customer may see: no evidence ids, action internals or raw payloads. */
const PORTAL_EVENTS = new Set(['created', 'comment', 'status_changed', 'action_executed', 'action_approved', 'action_rejected']);

export function PortalCase() {
  const { caseId } = useParams({ strict: false }) as { caseId: string };
  const s = useSession();
  const q = useCase(caseId);
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [body, setBody] = useState('');
  // /me may not say whether the tenant allows portal comments: offer the box to customers, and if the API
  // refuses (403), remember that for this session and show why instead.
  const [refused, setRefused] = useState(() => readRefused());
  const canComment = !refused && (!!s.me?.permissions.includes('cases:comment') || s.role === 'customer_viewer');
  const c = q.data;
  async function comment() {
    try {
      await m.addComment.mutateAsync({ caseId, body: body.trim() });
      setBody('');
      toast({ tone: 'success', title: 'Comment added', description: 'Your SOC team is notified.' });
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setRefused(true);
        writeRefused();
        toast({ tone: 'info', title: 'Comments are turned off', description: 'Your organisation has not enabled portal comments. Contact your SOC team.' });
      } else fromError(e, 'Comment not added');
    }
  }
  if (q.isLoading) return <LoadingRows rows={5} />;
  if (q.isError || !c) return <div className="glass"><ErrorState error={q.error} /></div>;
  return (
    <>
      <PageHeader eyebrow={`Case · ${c.id}`} title={c.title} actions={<Link to="/portal/cases" className="text-sm text-cyan-text hover:underline">All cases</Link>} />
      <div className="glass mb-4 flex flex-wrap gap-6 p-4 text-sm">
        <span><span className="label-caps block">Severity</span><SeverityBadge priority={c.severity} /></span>
        <span><span className="label-caps block">Status</span>{caseStatusLabel[c.status]}</span>
        <span><span className="label-caps block">SLA</span>{c.sla_due_at ? <SlaTimer due={c.sla_due_at} /> : '—'}</span>
        <span><span className="label-caps block">Opened</span><Time iso={c.created_at} /></span>
      </div>
      <Panel title="Updates" icon={MessageSquare}>
        <ol className="space-y-3">
          {c.timeline.filter((e) => PORTAL_EVENTS.has(e.event_type)).map((e) => (
            <li key={e.id} className="rounded-lg border border-line/15 p-3 text-sm">
              <p className="text-xs text-subtle">{e.event_type.replace(/_/g, ' ')} · <Time iso={e.timestamp} /></p>
              {e.body && <p className="mt-1">{e.body}</p>}
              {e.event_type === 'status_changed' && e.after?.status != null && <p className="mt-1 text-muted">Status → {String(e.after.status).replace(/_/g, ' ')}{e.reason ? ` (${e.reason})` : ''}</p>}
            </li>
          ))}
        </ol>
        {canComment ? (
          <div className="mt-4 border-t border-line/15 pt-3">
            <label htmlFor="portal-comment" className="mb-1.5 block text-xs font-medium text-muted">Add a comment for your SOC team</label>
            <Textarea id="portal-comment" value={body} onChange={(e) => setBody(e.target.value)} className="min-h-[70px]" />
            <Button className="mt-2" variant="primary" disabled={!body.trim()} loading={m.addComment.isPending} onClick={() => void comment()}>Send comment</Button>
          </div>
        ) : (
          <p className="mt-4 text-xs text-subtle">Comments from the portal are turned off for your organisation.</p>
        )}
      </Panel>
    </>
  );
}

export function PortalReports() {
  const q = useReports();
  const navigate = useNavigate();
  return (
    <>
      <PageHeader eyebrow="Security service" title="Reports" subtitle="Service reports prepared by your SOC." />
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} /> : !q.data?.length ? <EmptyState icon={FileBarChart} title="No reports yet" /> : (
          <ul className="divide-y divide-line/10">
            {q.data.filter((r) => r.status === 'ready').map((r) => (
              <li key={r.id}>
                <button type="button" onClick={() => void navigate({ to: '/portal/reports/$reportId', params: { reportId: r.id } })} className="flex w-full items-center gap-3 px-4 py-3 text-left text-sm hover:bg-fg/[0.04]">
                  <FileBarChart className="h-4 w-4 text-cyan-text" aria-hidden />
                  <span className="min-w-0 flex-1 truncate font-medium">{r.title}</span>
                  <Time iso={r.created_at} className="text-xs text-subtle" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
