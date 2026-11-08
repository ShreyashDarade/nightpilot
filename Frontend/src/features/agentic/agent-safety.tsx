import { Activity, CircuitBoard, Cloud, Globe, OctagonX, ShieldCheck, ShieldX, Wallet, Wrench } from 'lucide-react';
import { useState } from 'react';
import { usePlatformAgents } from '@/api/hooks/agentic';
import { useSystemHealth } from '@/api/hooks/core';
import type { PlatformAgents } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/feedback';
import { Field, Select } from '@/components/ui/form';
import { AnimatedNumber } from '@/components/viz';
import { cn } from '@/lib/ui/cn';
import { actorLabel } from '@/lib/domain/people';
import { healthUnreadable } from '@/lib/domain/system-health';
import { EngageDialog, ReleaseDialog, scopeText, useCanRelease, useKillSwitch } from './kill-switch';

function Tile({ icon: Icon, label, value, tone, sub }: { icon: typeof Activity; label: string; value: number; tone?: 'warn' | 'danger'; sub: string }) {
  return (
    <div className="glass p-4">
      <div className="flex items-center justify-between"><span className="label-caps">{label}</span><Icon className={cn('h-4 w-4', tone === 'danger' ? 'text-sev-critical' : tone === 'warn' ? 'text-warn' : 'text-cyan-text')} aria-hidden /></div>
      <p className="mt-2 font-display text-3xl font-semibold"><AnimatedNumber value={value} /></p>
      <p className="mt-0.5 text-xs text-subtle">{sub}</p>
    </div>
  );
}

const sinkTone: Record<PlatformAgents['external_sink']['status'], Tone> = { healthy: 'ok', degraded: 'warn', failing: 'danger' };

function KillSwitchPanel() {
  const s = useSession();
  const k = useKillSwitch();
  const health = useSystemHealth();
  const unknown = healthUnreadable({ isError: health.isError, hasData: !!health.data, error: health.error });
  const canRelease = useCanRelease(k);
  // Derived from the live session (not initial state) so the shown scope is always the scope sent.
  const [picked, setTarget] = useState<string | null>(null);
  const target = picked ?? (s.isPlatformOperator ? 'all' : (s.me?.tenant.id ?? ''));
  const [engage, setEngage] = useState(false);
  const [release, setRelease] = useState(false);
  const tenantName = s.tenants.find((t) => t.id === target)?.name ?? s.me?.tenant.name;
  const scope: 'all' | 'tenant' = target === 'all' ? 'all' : 'tenant';
  return (
    <Panel title="Kill switch" icon={OctagonX} id="killswitch" className={cn(k.engaged && 'border-2 border-sev-critical')}>
      {k.engaged ? (
        <div>
          <p className="flex flex-wrap items-center gap-2"><Pill tone="danger" icon={OctagonX}>ENGAGED</Pill> <span className="text-sm">for <strong>{scopeText(k)}</strong></span></p>
          <dl className="mt-3 grid gap-3 text-sm sm:grid-cols-3">
            <div><dt className="label-caps">Engaged by</dt><dd className="mt-1">{actorLabel(k.engaged_by)}</dd></div>
            <div><dt className="label-caps">When</dt><dd className="mt-1"><Time iso={k.at} /></dd></div>
            <div><dt className="label-caps">Runs stopped</dt><dd className="num mt-1">{k.runs_stopped ?? 0}</dd></div>
          </dl>
          {k.reason && <p className="mt-3 rounded-lg bg-fg/[0.05] p-2.5 text-sm"><span className="label-caps mr-2">Reason</span>{k.reason}</p>}
          <div className="mt-4">
            <Button variant="primary" onClick={() => setRelease(true)} disabled={!canRelease} title={canRelease ? undefined : 'Only a platform operator can release a platform-wide kill switch.'}>
              <ShieldCheck className="h-4 w-4" aria-hidden /> Release kill switch
            </Button>
          </div>
        </div>
      ) : (
        <div>
          {unknown && <p role="status" className="mb-3 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm" data-testid="killswitch-unknown">Whether the kill switch is engaged could not be read. {unknown}</p>}
          <p className="text-sm text-muted">Immediately cancels running AI investigations in scope and blocks new ones. Alerts, cases, approvals and search keep working. Needs a typed reason, your password, and a deliberate hold. Everything is audited.</p>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <Field label="Scope" className="w-64">
              {(p) => (
                <Select {...p} value={target} onChange={(e) => setTarget(e.target.value)} disabled={!s.isPlatformOperator}>
                  {s.isPlatformOperator && <option value="all">All tenants</option>}
                  {(s.isPlatformOperator ? s.tenants : s.tenants.filter((t) => t.id === s.me?.tenant.id)).map((t) => <option key={t.id} value={t.id}>This tenant: {t.name}</option>)}
                </Select>
              )}
            </Field>
            <Button variant="danger" onClick={() => setEngage(true)} disabled={!s.can('killSwitch') || !target}>
              <OctagonX className="h-4 w-4" aria-hidden /> Stop runs…
            </Button>
          </div>
          {!s.isPlatformOperator && <p className="mt-2 text-xs text-subtle">Tenant administrators can stop runs for their own tenant only. “All tenants” is reserved for platform operators.</p>}
        </div>
      )}
      {engage && <EngageDialog open={engage} onOpenChange={setEngage} scope={scope} tenantId={scope === 'tenant' ? target : undefined} tenantName={tenantName} />}
      {release && <ReleaseDialog open={release} onOpenChange={setRelease} />}
    </Panel>
  );
}

export function AgentSafetyPage() {
  const s = useSession();
  const q = usePlatformAgents(s.isPlatformOperator);
  const a = q.data;
  const open = a?.circuit_breaker === 'open';
  return (
    <>
      <PageHeader eyebrow="Administration" title="Agent safety" subtitle="Health and containment of TriagePilot’s own investigation agents. Controls here are enforced by infrastructure and code, not by model behaviour." />
      <div className="space-y-4">
        {s.isPlatformOperator ? (
          q.isLoading ? (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-28 rounded-xl" />)}</div>
          ) : q.isError ? (
            <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>
          ) : a ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Tile icon={Activity} label="Active runs" value={a.active_runs} sub="Investigations running now" />
                <Tile icon={Wrench} label="Denied tool calls · 24h" value={a.denied_tool_calls_24h} tone={a.denied_tool_calls_24h > 20 ? 'danger' : a.denied_tool_calls_24h > 0 ? 'warn' : undefined} sub="Outside the allowed-tool list" />
                <Tile icon={Wallet} label="Budget hits · 24h" value={a.budget_hits_24h} tone={a.budget_hits_24h > 0 ? 'warn' : undefined} sub="Runs stopped by cost/step caps" />
                <Tile icon={Globe} label="Egress denials · 24h" value={a.egress_denials_24h} tone={a.egress_denials_24h > 0 ? 'warn' : undefined} sub="Blocked by the network allowlist" />
              </div>
              <div className="grid gap-4 lg:grid-cols-2">
                <Panel title="Circuit breaker" icon={CircuitBoard} id="breaker">
                  <p className="flex items-center gap-2"><Pill tone={open ? 'danger' : 'ok'} icon={open ? ShieldX : ShieldCheck}>{open ? 'OPEN: runs blocked' : 'Closed: runs allowed'}</Pill></p>
                  <p className="mt-2 text-sm text-muted">Trips automatically on repeated denied tool calls, budget hits or retry storms. {open ? 'New runs are refused until it resets or an operator intervenes.' : 'No trip condition is currently met.'}</p>
                </Panel>
                <Panel title="External log sink" icon={Cloud} id="sink">
                  <p className="flex items-center gap-2"><Pill tone={sinkTone[a.external_sink.status]}>{a.external_sink.status}</Pill> <span className="text-sm text-muted">Last shipped <Time iso={a.external_sink.last_shipped_at} /></span></p>
                  <p className="mt-2 text-sm text-muted">Agent tool calls are copied to storage the agents cannot modify, so the record survives a compromised worker.</p>
                </Panel>
              </div>
            </>
          ) : null
        ) : (
          <div className="glass"><EmptyState icon={ShieldCheck} title="Platform metrics are limited to platform operators">Tenant administrators can still use the kill switch below for their own tenant.</EmptyState></div>
        )}
        <KillSwitchPanel />
      </div>
    </>
  );
}
