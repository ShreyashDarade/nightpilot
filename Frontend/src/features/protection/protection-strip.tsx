import { Link } from '@tanstack/react-router';
import { Radar } from 'lucide-react';
import { useProtectionSummary } from '@/api/hooks/detectors';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Skeleton } from '@/components/ui/feedback';
import { CATEGORIES, categoryStatus, enabledText } from '@/lib/domain/detectors';

/** The overview's entry point to Threat protection: the four kinds of attack, each with whether its detectors are on and what they found in the last day. */
export function ProtectionStrip() {
  const q = useProtectionSummary();
  const byId = new Map((q.data?.categories ?? []).map((c) => [c.category, c]));
  return (
    <Panel title="What TriagePilot protects" icon={Radar} delay={0.01} actions={<Link to="/protection" className="text-xs font-medium text-cyan-text hover:underline">Open Threat protection</Link>}>
      {q.isLoading ? (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-20 rounded-lg" />)}</div>
      ) : q.isError ? (
        <p className="text-sm text-muted">The protection summary is not available right now. <Link to="/protection" className="text-cyan-text underline">Open Threat protection</Link> for details.</p>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Protection by kind of attack">
          {CATEGORIES.map((info) => {
            const c = byId.get(info.id);
            const st = c ? categoryStatus(c) : null;
            return (
              <li key={info.id}>
                <Link to="/protection/$category" params={{ category: info.id }} className="block rounded-lg border border-line/20 bg-fg/[0.03] p-3 hover:border-cyan/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan" data-category={info.id}>
                  <span className="flex items-start justify-between gap-2">
                    <span className="text-sm font-medium">{info.title}</span>
                    {st ? <Pill tone={st.tone} icon={st.icon}>{st.label}</Pill> : <Pill>Not reported</Pill>}
                  </span>
                  <span className="mt-1 block text-xs text-muted">{c ? `${enabledText(c)} · ${c.findings_24h} finding${c.findings_24h === 1 ? '' : 's'} in 24 h` : 'The platform did not report this category.'}</span>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
