import { ClipboardList, FileWarning, KeyRound, ListChecks, MonitorSmartphone, RefreshCw, ScanSearch, ShieldCheck, ShieldQuestion, Settings2 } from 'lucide-react';
import { useSecurityPosture } from '@/api/hooks/security';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { denyReason } from '@/lib/auth/permissions';
import { NOT_REPORTED, SEVERITIES, checkStatusMeta, isReported, mfaLabel, summarizeChecks, summaryText, ttlLabel, type SecurityPosture } from '@/lib/domain/security-posture';

const yesNo = (b: boolean) => (b ? 'Yes' : 'No');

/** A source that did not report: stated plainly, never shown as zero or "clean". */
function NotReported({ what }: { what: string }) {
  return (
    <div role="note" className="flex items-start gap-2 rounded-lg border border-line/25 bg-fg/[0.04] p-3 text-sm">
      <ShieldQuestion className="mt-0.5 h-4 w-4 shrink-0 text-subtle" aria-hidden />
      <div>
        <p className="font-medium">{NOT_REPORTED}</p>
        <p className="text-xs text-muted">{what} Nothing is implied about it either way: this is not a clean result.</p>
      </div>
    </div>
  );
}

function SeverityCounts({ counts }: { counts: SecurityPosture['security_exceptions']['by_severity'] }) {
  return (
    <ul className="flex flex-wrap gap-2" aria-label="Count by severity">
      {SEVERITIES.map((s) => (
        <li key={s}><Pill tone={s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral'}><span className="capitalize">{s}</span> <span className="num">{counts[s] ?? 0}</span></Pill></li>
      ))}
    </ul>
  );
}

function Authentication({ a }: { a: SecurityPosture['authentication'] }) {
  return (
    <Panel title="Authentication" icon={KeyRound} id="posture-authentication">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
        <Stat label="Single sign-on (OIDC)" hint={a.oidc_enabled ? (a.oidc_issuer_host ? `Issuer host: ${a.oidc_issuer_host}` : undefined) : 'No identity provider is configured.'}>
          {a.oidc_enabled ? 'Enabled' : 'Not enabled'}
        </Stat>
        <Stat label="Local password sign-in" hint={a.local_login_enabled ? (a.local_login_is_break_glass ? 'Kept as an emergency (break-glass) route.' : undefined) : undefined}>
          <span className="inline-flex flex-wrap items-center gap-2">
            {a.local_login_enabled ? 'Enabled' : 'Off'}
            {a.local_login_enabled && a.local_login_is_break_glass && <Pill tone="warn">break-glass</Pill>}
          </span>
        </Stat>
        <Stat label="Minimum password length">{a.password_min_length} characters</Stat>
        <Stat label="Multi-factor authentication" hint={a.mfa.detail}>{mfaLabel(a.mfa.state)}</Stat>
        <Stat label="Group-to-role mappings" hint="Identity provider groups that map to a console role.">{a.oidc_role_map_entries}</Stat>
      </dl>
    </Panel>
  );
}

function Sessions({ s }: { s: SecurityPosture['sessions'] }) {
  return (
    <Panel title="Sessions" icon={MonitorSmartphone} id="posture-sessions">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
        <Stat label="Access token lifetime">{ttlLabel(s.access_token_ttl_s)}</Stat>
        <Stat label="Refresh: absolute lifetime" hint="A sign-in ends this long after it started, whatever the activity.">{ttlLabel(s.refresh_absolute_ttl_s)}</Stat>
        <Stat label="Refresh: idle timeout" hint="A sign-in ends after this long without activity.">{ttlLabel(s.refresh_idle_ttl_s)}</Stat>
        <Stat label="Active sessions in this tenant">{s.active_sessions_in_tenant}</Stat>
        <Stat label="Re-authentication for approvals" hint="Approving or rejecting a response action asks for the password again.">{yesNo(s.reauth_required_for_approvals)}</Stat>
      </dl>
    </Panel>
  );
}

function ProdConfig({ p: raw, profile }: { p: SecurityPosture['prod_config']; profile: string }) {
  const p = { ...raw, problems: raw.problems ?? [] };
  return (
    <Panel title="Production configuration" icon={Settings2} id="posture-prod-config" actions={<Pill tone="neutral">Profile: {profile}</Pill>}>
      <p className="mb-2 flex items-center gap-2 text-sm">
        {p.ok ? <Pill tone="ok" icon={ShieldCheck}>OK</Pill> : <Pill tone="danger" icon={FileWarning}>{p.problems.length} {p.problems.length === 1 ? 'problem' : 'problems'}</Pill>}
        <span className="text-muted">{p.ok ? 'The startup checks for production settings found nothing to fix.' : 'These settings would stop a production start.'}</span>
      </p>
      {p.problems.length > 0 && <ul className="list-disc space-y-1 pl-5 text-sm" aria-label="Configuration problems">{p.problems.map((x, i) => <li key={i}>{x}</li>)}</ul>}
    </Panel>
  );
}

function Checks({ checks: raw }: { checks: SecurityPosture['checks'] }) {
  const checks = raw ?? [];
  const sum = summarizeChecks(checks);
  return (
    <Panel title="Checks" icon={ListChecks} id="posture-checks" bodyClassName="p-0" actions={<span className="text-xs text-muted" data-testid="posture-check-summary">{summaryText(sum)}</span>}>
      {checks.length === 0 ? <EmptyState icon={ListChecks} title="No checks reported" /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm" aria-label="Security checks">
            <thead><tr className="border-b border-line/20 text-left">{['Status', 'Check', 'Detail'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {checks.map((c) => {
                const m = checkStatusMeta(c.status);
                return (
                  <tr key={c.id} className="border-b border-line/10 align-top" data-check-id={c.id}>
                    <td className="px-4 py-2"><Pill tone={m.tone} icon={m.icon}>{m.label}</Pill></td>
                    <td className="px-4 py-2"><span className="block font-medium">{c.title}</span><span className="block font-mono text-[11px] text-subtle">{c.id}</span></td>
                    <td className="px-4 py-2 text-muted">{c.detail}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function Exceptions({ e: raw }: { e: SecurityPosture['security_exceptions'] }) {
  const e = { ...raw, items: raw.items ?? [], by_severity: raw.by_severity ?? { critical: 0, high: 0, medium: 0, low: 0 } };
  return (
    <Panel title="Security exceptions" icon={ClipboardList} id="posture-exceptions" bodyClassName={isReported(e.state) && e.items.length ? 'p-0' : undefined}>
      {!isReported(e.state) ? <NotReported what="The accepted-risk register was not available to this API." /> : (
        <>
          <div className={e.items.length ? 'space-y-3 p-4' : 'space-y-3'}>
            <p className="text-sm"><span className="num font-semibold" data-testid="posture-exceptions-open">{e.open_count}</span> open {e.open_count === 1 ? 'exception' : 'exceptions'}</p>
            <SeverityCounts counts={e.by_severity} />
          </div>
          {e.items.length > 0 && (
            <div className="overflow-x-auto border-t border-line/15">
              <table className="w-full min-w-[640px] text-sm" aria-label="Open security exceptions">
                <thead><tr className="border-b border-line/20 text-left">{['Exception', 'Severity', 'Owner', 'Expires'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
                <tbody>
                  {e.items.map((x) => (
                    <tr key={x.id} className="border-b border-line/10 align-top">
                      <td className="px-4 py-2"><span className="block font-medium">{x.title}</span><span className="block font-mono text-[11px] text-subtle">{x.id}</span></td>
                      <td className="px-4 py-2"><Pill tone={x.severity === 'critical' || x.severity === 'high' ? 'danger' : x.severity === 'medium' ? 'warn' : 'neutral'}><span className="capitalize">{x.severity}</span></Pill></td>
                      <td className="px-4 py-2">{x.owner}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle">{x.expires_at ? <Time iso={x.expires_at} /> : <span>Never expires</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

function LastScan({ s: raw }: { s: SecurityPosture['last_scan'] }) {
  const s = { ...raw, tools: (raw.tools ?? []).map((t) => ({ ...t, findings: t.findings ?? { critical: 0, high: 0, medium: 0, low: 0 } })) };
  return (
    <Panel title="Last scan" icon={ScanSearch} id="posture-last-scan" bodyClassName={isReported(s.state) && s.tools.length ? 'p-0' : undefined}>
      {!isReported(s.state) ? <NotReported what="No scan result was available to this API." /> : (
        <>
          <p className={s.tools.length ? 'p-4 text-sm' : 'text-sm'}>Scanned <Time iso={s.scanned_at} />{s.tools.length === 0 ? '. No tools were listed in the result.' : ''}</p>
          {s.tools.length > 0 && (
            <div className="overflow-x-auto border-t border-line/15">
              <table className="w-full min-w-[640px] text-sm" aria-label="Last scan results by tool">
                <thead><tr className="border-b border-line/20 text-left">{['Tool', 'Result', ...SEVERITIES.map((x) => x[0]!.toUpperCase() + x.slice(1))].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
                <tbody>
                  {s.tools.map((t) => {
                    const m = checkStatusMeta(t.status);
                    return (
                      <tr key={t.name} className="border-b border-line/10">
                        <td className="px-4 py-2 font-medium">{t.name}</td>
                        <td className="px-4 py-2"><Pill tone={m.tone} icon={m.icon}>{m.label}</Pill></td>
                        {SEVERITIES.map((k) => <td key={k} className="num px-4 py-2">{t.findings[k] ?? 0}</td>)}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

function Restricted() {
  return <><PageHeader eyebrow="Administration" title="Security posture" /><div className="glass"><EmptyState icon={ShieldCheck} title="Restricted">{denyReason.manageAdminSettings}</EmptyState></div></>;
}

export function SecurityPosturePage() {
  const s = useSession();
  const allowed = s.can('manageAdminSettings');
  const q = useSecurityPosture(allowed);
  if (s.me && !allowed) return <Restricted />;
  const p = q.data;
  return (
    <>
      <PageHeader eyebrow="Administration" title="Security posture"
        subtitle="How this deployment is configured today, read from the running API. Read-only; secrets are never shown here."
        actions={
          <>
            {p && <span className="text-xs text-muted">Generated <Time iso={p.generated_at} /></span>}
            <Button size="sm" variant="ghost" onClick={() => void q.refetch()} loading={q.isFetching}><RefreshCw className="h-3.5 w-3.5" aria-hidden /> Refresh</Button>
          </>
        } />
      {q.isLoading || !s.me ? <LoadingRows rows={5} /> : q.isError || !p ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : (
        <div className="space-y-4">
          <div className="grid gap-4 xl:grid-cols-2">
            <Authentication a={p.authentication} />
            <Sessions s={p.sessions} />
          </div>
          <ProdConfig p={p.prod_config} profile={p.profile} />
          <Checks checks={p.checks} />
          <div className="grid gap-4 xl:grid-cols-2">
            <Exceptions e={p.security_exceptions} />
            <LastScan s={p.last_scan} />
          </div>
        </div>
      )}
    </>
  );
}
