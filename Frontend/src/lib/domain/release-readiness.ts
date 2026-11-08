import type { SystemHealth } from '@/api/types';
import { collectorView, type AiAgentSafety, type ProtectionSummary } from './detectors';
import { STORAGE_ATTENTION_PERCENT, TLS_ATTENTION_DAYS, bytesText, partWhy, type PlatformStatus } from './platform-status';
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
  to?: '/admin/security-posture' | '/protection' | '/protection/agents' | '/admin/agent-safety' | '/admin/compliance';
}

/** What a query gave: the data, or why not. A failed refresh that keeps its earlier data counts as having data. */
export interface Source<T> {
  data?: T | null;
  isLoading?: boolean;
  isError?: boolean;
}

/** What the console has no API answer for, so it can say nothing about it. Listed so the gap is visible, not hidden. */
export const NOT_REPORTED_BY_ANY_API = [
  'Restore drills (whether a backup has ever been restored)',
  'Base backups made by WAL-G (the platform holds no credential to read them)',
  'Versions and image digests of the containers other than the API',
] as const;

const unknown = (id: string, title: string, why: string, to?: ReadinessRow['to']): ReadinessRow => ({ id, title, status: 'unknown', detail: why, to });
const missing = <T,>(s: Source<T>, what: string): string | null => (s.data ? null : s.isLoading ? `Still reading ${what}.` : `${what[0]!.toUpperCase()}${what.slice(1)} could not be read, so nothing is claimed about it.`);

export function buildReadiness(input: { health: Source<SystemHealth>; posture: Source<SecurityPosture>; summary: Source<ProtectionSummary>; safety: Source<AiAgentSafety>; status?: Source<PlatformStatus> }): ReadinessRow[] {
  const rows: ReadinessRow[] = [];
  const { health, posture, summary, safety } = input;
  const status = input.status ?? { data: null };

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
  rows.push(...platformStatusRows(status));
  return rows;
}

/** The rows from GET /v1/admin/platform-status: build, migrations, WAL archiving, the dump backup, WAL-G, TLS and storage. A part with a reason is unknown, with the API's own words. */
function platformStatusRows(src: Source<PlatformStatus>): ReadinessRow[] {
  const s = src.data;
  const titles: [string, string][] = [['build', 'Running build'], ['migrations', 'Database migrations'], ['archiver', 'WAL archiving'], ['dump_backup', 'Scheduled backup'], ['walg_base_backup', 'Base backup (WAL-G)'], ['tls', 'TLS certificate'], ['storage', 'Data volume']];
  if (!s) return titles.map(([id, title]) => unknown(id, title, missing(src, 'the platform status')!));
  const to = '/admin/compliance' as const;
  const rows: ReadinessRow[] = [];
  // what a part that could not be fully read still reports (the API says a part can be partly filled): shown after its reason, never turned into a status
  const known: Record<string, () => (string | null | false)[]> = {
    build: () => [s.build.version && `Version ${s.build.version}.`, s.build.commit && `Commit ${s.build.commit.slice(0, 12)}.`],
    migrations: () => [s.migrations.database_revision && `Database at ${s.migrations.database_revision}.`, s.migrations.code_head && `Image head ${s.migrations.code_head}.`],
    archiver: () => [s.archiver.archive_mode && `Archive mode ${s.archiver.archive_mode}.`, s.archiver.last_archived_at && `Last archived ${s.archiver.last_archived_at}.`],
    dump_backup: () => [s.dump_backup.last_success_at && `Last success ${s.dump_backup.last_success_at}.`],
    tls: () => [s.tls.not_after && `Expires ${s.tls.not_after}.`],
    storage: () => [s.storage.data_volume_free_percent != null && `${s.storage.data_volume_free_percent.toFixed(1)}% free.`],
  };
  const part = (id: string, title: string, p: { reason?: string | null; reason_text?: string | null }, read: () => ReadinessRow | null): void => {
    const why = partWhy(p);
    const r = why ? null : read();
    const facts = (known[id]?.() ?? []).filter(Boolean).join(' ');
    rows.push(r ?? unknown(id, title, [why || 'Not reported.', facts].filter(Boolean).join(' '), id === 'build' ? undefined : to));
  };

  part('build', 'Running build', s.build, () => (s.build.commit ? { id: 'build', title: 'Running build', status: 'ready', detail: `Version ${s.build.version ?? 'unknown'}, commit ${s.build.commit.slice(0, 12)}${s.build.built_at ? `, built ${s.build.built_at}` : ''}.` } : null));

  part('migrations', 'Database migrations', s.migrations, () => (s.migrations.up_to_date === null ? null
    : s.migrations.up_to_date
      ? { id: 'migrations', title: 'Database migrations', status: 'ready', detail: `The database is at ${s.migrations.database_revision}, the head of the migrations in this image.`, to }
      : { id: 'migrations', title: 'Database migrations', status: 'attention', detail: `The database is at ${s.migrations.database_revision ?? 'no recorded revision'}, but this image's head is ${s.migrations.code_head ?? 'unknown'}.`, to }));

  part('archiver', 'WAL archiving', s.archiver, () => {
    const a = s.archiver;
    if (a.archive_mode === null) return null;
    if (a.archive_mode === 'off') return { id: 'archiver', title: 'WAL archiving', status: 'attention', detail: 'Continuous archiving is switched off in PostgreSQL.', to };
    const failedSince = !!a.last_failed_at && (!a.last_archived_at || +new Date(a.last_failed_at) > +new Date(a.last_archived_at));
    return failedSince
      ? { id: 'archiver', title: 'WAL archiving', status: 'attention', detail: `The last archive attempt failed (${a.failed_count ?? '?'} failures in total, last at ${a.last_failed_at}); the last success was ${a.last_archived_at ?? 'never'}.`, to }
      : { id: 'archiver', title: 'WAL archiving', status: 'ready', detail: `Archiving is on; ${a.archived_count ?? 0} segments archived, the last at ${a.last_archived_at ?? 'never'}, no failure since.`, to };
  });

  part('dump_backup', 'Scheduled backup', s.dump_backup, () => (s.dump_backup.last_run_succeeded === null ? null
    : s.dump_backup.last_run_succeeded
      ? { id: 'dump_backup', title: 'Scheduled backup', status: 'ready', detail: `The last run succeeded${s.dump_backup.last_success_at ? ` at ${s.dump_backup.last_success_at}` : ''}${s.dump_backup.size_bytes != null ? `, ${bytesText(s.dump_backup.size_bytes)}` : ''}.`, to }
      : { id: 'dump_backup', title: 'Scheduled backup', status: 'attention', detail: `The last run FAILED (${s.dump_backup.failures_total ?? '?'} failures in total); the last success was ${s.dump_backup.last_success_at ?? 'never'}.`, to }));

  // the platform says it cannot read WAL-G's catalogue: unknown with its reason, unless it ever reports a time
  rows.push(s.walg_base_backup.last_backup_at
    ? { id: 'walg_base_backup', title: 'Base backup (WAL-G)', status: 'ready', detail: `Last base backup at ${s.walg_base_backup.last_backup_at}.`, to }
    : unknown('walg_base_backup', 'Base backup (WAL-G)', partWhy(s.walg_base_backup) || 'Not reported.', to));

  part('tls', 'TLS certificate', s.tls, () => (s.tls.days_remaining === null ? null
    : { id: 'tls', title: 'TLS certificate', status: s.tls.days_remaining < TLS_ATTENTION_DAYS ? 'attention' : 'ready', to,
        detail: `${s.tls.host ?? 'The public address'} serves a certificate that expires in ${s.tls.days_remaining} ${s.tls.days_remaining === 1 ? 'day' : 'days'}${s.tls.not_after ? ` (${s.tls.not_after})` : ''}; attention below ${TLS_ATTENTION_DAYS} days.` }));

  part('storage', 'Data volume', s.storage, () => (s.storage.data_volume_free_percent === null ? null
    : { id: 'storage', title: 'Data volume', status: s.storage.data_volume_free_percent < STORAGE_ATTENTION_PERCENT ? 'attention' : 'ready', to,
        detail: `${s.storage.data_volume_free_percent.toFixed(1)}% free (${bytesText(s.storage.data_volume_free_bytes)} of ${bytesText(s.storage.data_volume_total_bytes)})${s.storage.database_bytes != null ? `; the database is ${bytesText(s.storage.database_bytes)}` : ''}; attention below ${STORAGE_ATTENTION_PERCENT}% free.` }));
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
