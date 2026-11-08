import type { SystemHealth } from '@/api/types';
import { collectorView, type AiAgentSafety, type ProtectionSummary } from './detectors';
import { isReported, summarizeChecks, summaryText, type SecurityPosture } from './security-posture';

/**
 * Release readiness: one list built ONLY from answers the API already gives (system health, security posture, the detector proof summary, the AI agent collector and guardrails).
 * Each row is "ready" (the platform reports it fine), "attention" (it reports a problem) or "unknown" (it did not report, or could not be read). Unknown is never counted as ready, and
 * nothing is computed that an answer does not say. It is a view of what the platform reports now, not a sign-off.
 */
export type ReadinessStatus = 'ready' | 'attention' | 'unknown';
export interface ReadinessRow {
  id: string;
  title: string;
  status: ReadinessStatus;
  detail: string;
  /** where to look at the full picture */
  to?: '/admin/security-posture' | '/protection' | '/protection/agents' | '/admin/agent-safety';
}

/** What a query gave: the data, or why not. A failed refresh that keeps its earlier data counts as having data. */
export interface Source<T> {
  data?: T | null;
  isLoading?: boolean;
  isError?: boolean;
}

/** What the console has no API answer for, so it can say nothing about it. Listed so the gap is visible, not hidden. */
export const NOT_REPORTED_BY_ANY_API = [
  'Backups and restore drills',
  'TLS certificate expiry',
  'Versions and image digests of the running containers',
  'Database migration state',
  'Disk space and capacity',
] as const;

const unknown = (id: string, title: string, why: string, to?: ReadinessRow['to']): ReadinessRow => ({ id, title, status: 'unknown', detail: why, to });
const missing = <T,>(s: Source<T>, what: string): string | null => (s.data ? null : s.isLoading ? `Still reading ${what}.` : `${what[0]!.toUpperCase()}${what.slice(1)} could not be read, so nothing is claimed about it.`);

export function buildReadiness(input: { health: Source<SystemHealth>; posture: Source<SecurityPosture>; summary: Source<ProtectionSummary>; safety: Source<AiAgentSafety> }): ReadinessRow[] {
  const rows: ReadinessRow[] = [];
  const { health, posture, summary, safety } = input;

  // platform health
  const h = health.data;
  const noHealth = missing(health, 'the platform health');
  if (!h) {
    rows.push(unknown('platform', 'Platform services', noHealth!));
    rows.push(unknown('kill_switch', 'AI kill switch', noHealth!, '/admin/agent-safety'));
  } else {
    const parts: [string, string][] = [['API', h.api], ['database', h.db], ['queue', h.queue], ['search', h.search]];
    const bad = parts.filter(([, v]) => v !== 'ok').map(([k, v]) => `${k}: ${v}`);
    if (h.model_gateway?.degraded) bad.push(`model gateway degraded (provider ${h.model_gateway.provider})`);
    rows.push(bad.length === 0
      ? { id: 'platform', title: 'Platform services', status: 'ready', detail: 'API, database, queue and search report ok; the model gateway is not degraded.' }
      : { id: 'platform', title: 'Platform services', status: 'attention', detail: bad.join('; ') });
    if (!h.kill_switch) rows.push(unknown('kill_switch', 'AI kill switch', 'The platform did not report whether the kill switch is engaged.', '/admin/agent-safety'));
    else rows.push(h.kill_switch.engaged
      ? { id: 'kill_switch', title: 'AI kill switch', status: 'attention', detail: 'The kill switch is engaged: AI investigations are stopped.', to: '/admin/agent-safety' }
      : { id: 'kill_switch', title: 'AI kill switch', status: 'ready', detail: 'Not engaged.', to: '/admin/agent-safety' });
  }

  // security posture
  const p = posture.data;
  const noPosture = missing(posture, 'the security posture');
  if (!p) {
    for (const [id, title] of [['prod_config', 'Production configuration'], ['security_checks', 'Security checks'], ['security_exceptions', 'Open security exceptions'], ['last_scan', 'Last security scan'], ['mfa', 'Multi-factor sign-in']] as const) {
      rows.push(unknown(id, title, noPosture!, '/admin/security-posture'));
    }
  } else {
    const to = '/admin/security-posture' as const;
    rows.push(p.profile !== 'prod'
      ? { id: 'prod_config', title: 'Production configuration', status: 'attention', detail: `The platform is running the "${p.profile}" profile, not "prod".`, to }
      : p.prod_config.ok
        ? { id: 'prod_config', title: 'Production configuration', status: 'ready', detail: 'The production profile is active and reports no configuration problem.', to }
        : { id: 'prod_config', title: 'Production configuration', status: 'attention', detail: `${p.prod_config.problems.length} configuration ${p.prod_config.problems.length === 1 ? 'problem' : 'problems'}: ${p.prod_config.problems.join('; ')}`, to });

    const c = summarizeChecks(p.checks);
    rows.push(c.total === 0
      ? unknown('security_checks', 'Security checks', 'The platform reported no checks.', to)
      : { id: 'security_checks', title: 'Security checks', status: c.fail > 0 || c.warn > 0 || c.other > 0 ? 'attention' : 'ready', detail: summaryText(c), to });

    const e = p.security_exceptions;
    if (!isReported(e.state)) rows.push(unknown('security_exceptions', 'Open security exceptions', 'Not reported by the platform.', to));
    else {
      const worst = (e.by_severity.critical ?? 0) + (e.by_severity.high ?? 0);
      rows.push({ id: 'security_exceptions', title: 'Open security exceptions', status: worst > 0 ? 'attention' : 'ready', to,
        detail: e.open_count === 0 ? 'None open.' : `${e.open_count} open (${e.by_severity.critical ?? 0} critical, ${e.by_severity.high ?? 0} high, ${e.by_severity.medium ?? 0} medium, ${e.by_severity.low ?? 0} low).` });
    }

    const s = p.last_scan;
    if (!isReported(s.state)) rows.push(unknown('last_scan', 'Last security scan', 'Not reported by the platform.', to));
    else {
      const failed = s.tools.filter((t) => t.status === 'fail').map((t) => t.name);
      rows.push({ id: 'last_scan', title: 'Last security scan', status: failed.length ? 'attention' : 'ready', to,
        detail: failed.length ? `Failing: ${failed.join(', ')}.` : `${s.tools.length} ${s.tools.length === 1 ? 'tool' : 'tools'} passing${s.scanned_at ? `, scanned ${s.scanned_at}` : ''}.` });
    }

    // MFA is the identity provider's: the platform cannot check it, so it is never "ready"
    rows.push(unknown('mfa', 'Multi-factor sign-in', p.authentication.mfa.state === 'delegated_to_idp' ? 'Enforced by your identity provider; the platform cannot check it.' : `Reported as "${p.authentication.mfa.state.replace(/_/g, ' ')}".`, to));
  }

  // detector proof
  const sum = summary.data;
  if (!sum) rows.push(unknown('detector_proof', 'Detectors', missing(summary, 'the detector summary')!, '/protection'));
  else {
    const total = sum.categories.reduce((n, c) => n + c.detectors_total, 0);
    const enabled = sum.categories.reduce((n, c) => n + c.detectors_enabled, 0);
    const proven = sum.categories.reduce((n, c) => n + c.proof.proven, 0);
    const notYet = sum.categories.reduce((n, c) => n + c.proof.not_yet_proven, 0);
    const where = sum.categories.filter((c) => c.proof.not_yet_proven > 0).map((c) => `${c.title}: ${c.proof.not_yet_proven}`).join('; ');
    const off = total - enabled;
    const problems = [off > 0 && `${off} of ${total} detectors are switched off`, notYet > 0 && `${notYet} of ${total} are on but not yet proven on real data (${where})`].filter(Boolean);
    rows.push(total === 0
      ? unknown('detector_proof', 'Detectors', 'The platform lists no detectors.', '/protection')
      : { id: 'detector_proof', title: 'Detectors', status: problems.length ? 'attention' : 'ready', to: '/protection',
          detail: problems.length ? `${problems.join('; ')}.` : `All ${total} detectors are on and proven on real data (${proven}).` });
  }

  // AI agent safety: collector and guardrails
  const sf = safety.data;
  if (!sf) {
    const why = missing(safety, 'the AI agent safety report')!;
    rows.push(unknown('collector', 'AI agent collector', why, '/protection/agents'), unknown('guardrails', 'AI guardrails', why, '/protection/agents'));
  } else {
    const v = collectorView(sf.collector ?? null);
    rows.push(v.meta.label === 'Not reported'
      ? unknown('collector', 'AI agent collector', v.headline, '/protection/agents')
      : { id: 'collector', title: 'AI agent collector', status: v.meta.tone === 'ok' ? 'ready' : 'attention', detail: `${v.meta.label}. ${v.headline}`, to: '/protection/agents' });
    const off = sf.guardrails.filter((g) => g.status !== 'enforced');
    rows.push(sf.guardrails.length === 0
      ? unknown('guardrails', 'AI guardrails', 'The platform reported no guardrails.', '/protection/agents')
      : { id: 'guardrails', title: 'AI guardrails', status: off.length ? 'attention' : 'ready', to: '/protection/agents',
          detail: off.length ? `Not enforced: ${off.map((g) => g.title).join('; ')}.` : `All ${sf.guardrails.length} enforced.` });
  }
  return rows;
}

export interface ReadinessCounts { ready: number; attention: number; unknown: number; total: number }
export function countReadiness(rows: readonly ReadinessRow[]): ReadinessCounts {
  const c = { ready: 0, attention: 0, unknown: 0, total: rows.length };
  for (const r of rows) c[r.status] += 1;
  return c;
}

/** "5 ready, 2 need attention, 3 unknown". Never "all clear" while anything is unknown. */
export function readinessLine(c: ReadinessCounts): string {
  if (c.total === 0) return 'Nothing to show yet.';
  const parts = [c.ready && `${c.ready} ready`, c.attention && `${c.attention} need${c.attention === 1 ? 's' : ''} attention`, c.unknown && `${c.unknown} unknown`].filter(Boolean);
  return parts.join(', ');
}
