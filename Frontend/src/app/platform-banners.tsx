import { Link } from '@tanstack/react-router';
import { BellRing, OctagonX } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useAgenticMutations, usePages } from '@/api/hooks/agentic';
import { useSession } from './session';
import { SlaTimer } from '@/components/sla';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/feedback';
import { ReleaseDialog, scopeText, useCanRelease, useKillSwitch } from '@/features/agentic/kill-switch';
import { useIntentKey } from '@/lib/domain/intent';
import { actorLabel } from '@/lib/domain/people';
import { denyReason } from '@/lib/auth/permissions';
import { priorityMeta } from '@/lib/ui/meta';

/**
 * Persistent, high-salience paging banner. Unmissable without relying on colour or motion alone:
 * a bold "PAGE" label, an icon, the reason, an SLA countdown and a screen-reader alert.
 */
export function PagingBanner() {
  const s = useSession();
  const pages = usePages();
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const open = useMemo(
    () => (pages.data ?? []).filter((p) => !p.acked_by && (p.priority === 'critical' || p.priority === 'high')).sort((a, b) => priorityMeta[b.priority].rank - priorityMeta[a.priority].rank || +new Date(a.created_at) - +new Date(b.created_at)),
    [pages.data],
  );
  const top = open[0];
  if (!top) return null;
  const more = open.length - 1;
  const canAck = s.can('ackPage');

  async function ack() {
    try {
      await m.ackPage.mutateAsync({ id: top!.id, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Page acknowledged', description: 'You now own this page. Your name and time are recorded.' });
    } catch (e) {
      fromError(e, 'Could not acknowledge page');
    }
  }
  return (
    <section aria-label="Active page" className="relative z-40 border-b-2 border-sev-critical bg-sev-critical/20 px-4 py-3 backdrop-blur">
      <div role="alert" className="sr-only">
        {`Page: ${priorityMeta[top.priority].label} incident needs acknowledgement. ${top.reason}`}
        {more > 0 ? ` ${more} more unacknowledged.` : ''}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="inline-flex items-center gap-2 rounded-md bg-sev-critical px-2.5 py-1 text-sm font-extrabold uppercase tracking-wider text-void">
          <BellRing className="h-4 w-4 motion-safe:animate-pulse" aria-hidden /> PAGE · {priorityMeta[top.priority].label}
        </span>
        <p className="min-w-0 flex-1 text-sm font-medium text-fg">
          {top.reason}
          {more > 0 && <span className="ml-2 text-xs font-semibold text-sev-critical">+{more} more unacknowledged</span>}
        </p>
        <span className="text-sm" aria-hidden>
          <SlaTimer due={top.sla_due_at} />
        </span>
        <span className="sr-only">Acknowledgement SLA: due <Time iso={top.sla_due_at} /></span>
        <div className="flex items-center gap-2">
          <Link to="/incidents/$incidentId" params={{ incidentId: top.incident_id }} className="rounded-lg border border-line/40 bg-void/40 px-3 py-1.5 text-sm font-medium hover:bg-void/70">
            Open incident
          </Link>
          <Button variant="danger" size="sm" onClick={() => void ack()} disabled={!canAck} loading={m.ackPage.isPending} title={canAck ? undefined : denyReason.ackPage}>
            Acknowledge
          </Button>
        </div>
      </div>
    </section>
  );
}

/** Whole-app engaged state: shown on every screen while the kill switch is active. */
export function KillSwitchBanner() {
  const k = useKillSwitch();
  const can = useCanRelease(k);
  const [release, setRelease] = useState(false);
  if (!k.engaged) return null;
  return (
    <section aria-label="Kill switch engaged" className="relative z-40 border-b-2 border-sev-critical bg-void px-4 py-3">
      <div role="alert" className="sr-only">{`Kill switch engaged for ${scopeText(k)}. AI investigation runs are stopped.`}</div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="inline-flex items-center gap-2 rounded-md border-2 border-sev-critical bg-sev-critical/20 px-2.5 py-1 text-sm font-extrabold uppercase tracking-wider text-sev-critical">
          <OctagonX className="h-4 w-4" aria-hidden /> Kill switch engaged
        </span>
        <p className="min-w-0 flex-1 text-sm">
          AI investigation runs are <strong>stopped</strong> for <strong>{scopeText(k)}</strong>
          {k.runs_stopped != null && <> ({k.runs_stopped} stopped)</>}. By {actorLabel(k.engaged_by)} <Time iso={k.at} />. Non-AI workflows are unaffected.
          {k.reason && <span className="block text-xs text-muted">Reason: {k.reason}</span>}
        </p>
        {can ? (
          <Button variant="outline" size="sm" onClick={() => setRelease(true)}>Release…</Button>
        ) : (
          <span className="text-xs text-subtle">Only an authorised administrator can release it.</span>
        )}
      </div>
      {release && <ReleaseDialog open={release} onOpenChange={setRelease} />}
    </section>
  );
}

export function PlatformBanners() {
  return (
    <>
      <KillSwitchBanner />
      <PagingBanner />
    </>
  );
}
