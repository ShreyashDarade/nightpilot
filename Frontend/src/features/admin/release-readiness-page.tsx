import { Link } from '@tanstack/react-router';
import { CheckCircle2, CircleHelp, ClipboardCheck, ShieldOff, TriangleAlert } from 'lucide-react';
import { useSystemHealth } from '@/api/hooks/core';
import { useAiAgentSafety, useProtectionSummary } from '@/api/hooks/detectors';
import { usePlatformStatus, useSecurityPosture } from '@/api/hooks/security';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { EmptyState, LoadingRows } from '@/components/ui/feedback';
import { NOT_REPORTED_BY_ANY_API, buildReadiness, countReadiness, readinessLine, type ReadinessStatus } from '@/lib/domain/release-readiness';

const META: Record<ReadinessStatus, { label: string; tone: 'ok' | 'warn' | 'neutral'; icon: typeof CheckCircle2 }> = {
  ready: { label: 'Ready', tone: 'ok', icon: CheckCircle2 },
  attention: { label: 'Needs attention', tone: 'warn', icon: TriangleAlert },
  unknown: { label: 'Unknown', tone: 'neutral', icon: CircleHelp },
};

/** Release readiness (admin): one list from the answers the platform already gives. A view of what is reported now, not a sign-off; what no API reports is listed, not guessed. */
export function ReleaseReadinessPage() {
  const s = useSession();
  const allowed = s.can('manageAdminSettings');
  const health = useSystemHealth();
  const posture = useSecurityPosture(allowed);
  const status = usePlatformStatus(allowed);
  const summary = useProtectionSummary();
  const safety = useAiAgentSafety();
  if (s.me && !allowed) {
    return (
      <>
        <PageHeader eyebrow="Administration" title="Release readiness" />
        <div className="glass"><EmptyState icon={ShieldOff} title="Restricted">The release readiness view is limited to administrators.</EmptyState></div>
      </>
    );
  }
  const loading = !s.me || [health, posture, summary, safety, status].some((q) => q.isLoading);
  const rows = buildReadiness({
    health: { data: health.data, isLoading: health.isLoading, isError: health.isError },
    posture: { data: posture.data, isLoading: posture.isLoading, isError: posture.isError },
    summary: { data: summary.data, isLoading: summary.isLoading, isError: summary.isError },
    safety: { data: safety.data, isLoading: safety.isLoading, isError: safety.isError },
    status: { data: status.data, isLoading: status.isLoading, isError: status.isError },
  });
  const counts = countReadiness(rows);
  return (
    <>
      <PageHeader eyebrow="Administration" title="Release readiness"
        subtitle="What the platform reports about itself right now, in one list. It is a view, not a sign-off: a row the platform did not report is shown as unknown, never as ready." />
      <div className="space-y-4">
        <Panel title="Summary" icon={ClipboardCheck} id="readiness-summary">
          {loading ? <LoadingRows rows={1} /> : <p className="text-sm font-medium" data-testid="readiness-summary-line">{readinessLine(counts)}</p>}
        </Panel>
        <Panel title="What the platform reports" icon={ClipboardCheck} id="readiness-rows" bodyClassName="p-0">
          {loading ? <LoadingRows className="p-4" rows={6} /> : (
            <ul aria-label="Readiness checks" className="divide-y divide-line/10">
              {rows.map((r) => {
                const m = META[r.status];
                return (
                  <li key={r.id} data-readiness-id={r.id} data-status={r.status} className="flex flex-wrap items-start gap-x-3 gap-y-1 px-4 py-3">
                    <Pill tone={m.tone} icon={m.icon}>{m.label}</Pill>
                    <div className="min-w-0 flex-1">
                      <p className="font-medium">{r.title}</p>
                      <p className="text-sm text-muted [overflow-wrap:anywhere]">{r.detail}</p>
                    </div>
                    {r.to && <Link to={r.to} className="text-xs font-medium text-cyan-text hover:underline">Details</Link>}
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>
        <Panel title="Not reported by any API" icon={CircleHelp} id="readiness-gaps">
          <p className="text-sm text-muted">The console has no platform answer for these, so it says nothing about them. Check them where they are kept.</p>
          <ul className="mt-2 list-disc pl-5 text-sm" data-testid="readiness-gaps">
            {NOT_REPORTED_BY_ANY_API.map((g) => <li key={g}>{g}</li>)}
          </ul>
        </Panel>
      </div>
    </>
  );
}
