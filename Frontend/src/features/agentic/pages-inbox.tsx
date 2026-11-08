import { Link } from '@tanstack/react-router';
import { BellRing, CheckCircle2, Inbox } from 'lucide-react';
import { useState } from 'react';
import { useAgenticMutations, usePages } from '@/api/hooks/agentic';
import type { PageRecord } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { SlaTimer } from '@/components/sla';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Input } from '@/components/ui/form';
import { useIntentKey } from '@/lib/domain/intent';
import { durationShort } from '@/lib/ui/format';
import { actorLabel } from '@/lib/domain/people';
import { ACK_NOTE_MAX, ackNoteIssue, ackNoteToSend } from '@/lib/domain/page-ack';
import { denyReason } from '@/lib/auth/permissions';

function PageRow({ p }: { p: PageRecord }) {
  const s = useSession();
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [note, setNote] = useState('');
  const noteIssue = ackNoteIssue(note);
  async function ack() {
    if (noteIssue) return;
    try {
      const sent = ackNoteToSend(note);
      await m.ackPage.mutateAsync({ id: p.id, note: sent, key: intent.key });
      intent.reset();
      setNote('');
      toast({ tone: 'success', title: 'Page acknowledged', description: sent ? 'Your name, the time and your note are recorded on the page and in the audit log.' : 'Your name and the time are recorded on the page.' });
    } catch (e) {
      fromError(e, 'Could not acknowledge page');
    }
  }
  const ackSeconds = p.acked_at ? (+new Date(p.acked_at) - +new Date(p.created_at)) / 1000 : null;
  const slaMet = p.acked_at ? +new Date(p.acked_at) <= +new Date(p.sla_due_at) : null;
  return (
    <li className={`glass p-4 ${p.acked_by ? '' : 'border-sev-critical/60'}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2">
            <SeverityBadge priority={p.priority} />
            <span className="font-mono text-xs text-subtle">{p.id}</span>
            <Link to="/incidents/$incidentId" params={{ incidentId: p.incident_id }} className="text-sm font-medium text-cyan-text hover:underline">Incident {p.incident_id}</Link>
            <Time iso={p.created_at} prefix="Paged " className="text-xs text-subtle" />
          </p>
          <p className="mt-2 text-sm [overflow-wrap:anywhere]">{p.reason}</p>
        </div>
        <div className="flex flex-col items-end gap-2 text-right">
          {p.acked_by ? (
            <>
              <Pill tone="ok" icon={CheckCircle2}>Acknowledged by {actorLabel(p.acked_by, s.userId)}</Pill>
              <p className="text-xs text-subtle">
                <Time iso={p.acked_at} /> · {ackSeconds != null && <>took {durationShort(ackSeconds)} · </>}
                {slaMet ? 'within SLA' : 'SLA missed'}
              </p>
              {p.ack_note && <p className="max-w-xs break-words text-xs text-muted [overflow-wrap:anywhere]" data-testid="ack-note">Note: {p.ack_note}</p>}
            </>
          ) : (
            <>
              <SlaTimer due={p.sla_due_at} />
              {s.can('ackPage') && (
                <div className="w-full sm:w-64">
                  <Input aria-label={`Note for acknowledging ${p.id} (optional)`} placeholder="Note (optional)" maxLength={ACK_NOTE_MAX + 200} value={note} onChange={(e) => setNote(e.target.value)} aria-invalid={noteIssue ? true : undefined} />
                  {noteIssue && <p className="mt-1 text-xs text-sev-critical">{noteIssue}</p>}
                </div>
              )}
              <Button variant="danger" size="sm" onClick={() => void ack()} disabled={!s.can('ackPage') || !!noteIssue} loading={m.ackPage.isPending} title={s.can('ackPage') ? undefined : denyReason.ackPage}>
                Acknowledge
              </Button>
            </>
          )}
        </div>
      </div>
    </li>
  );
}

export function PagesInboxPage() {
  const q = usePages();
  const open = (q.data ?? []).filter((p) => !p.acked_by);
  const done = (q.data ?? []).filter((p) => p.acked_by);
  return (
    <>
      <PageHeader eyebrow="Escalation" title="Pages" subtitle="Critical incidents page a human. Each page has a time limit to acknowledge it (its SLA); whoever acknowledges it owns it, and it is recorded." />
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <div className="space-y-6">
          <section aria-labelledby="open-h">
            <h2 id="open-h" className="label-caps mb-2 flex items-center gap-2 text-sev-critical"><BellRing className="h-4 w-4" aria-hidden /> Needs acknowledgement ({open.length})</h2>
            {open.length === 0 ? <div className="glass"><EmptyState icon={Inbox} title="No unacknowledged pages">Every page so far has an owner.</EmptyState></div> : <ul className="space-y-3">{open.map((p) => <PageRow key={p.id} p={p} />)}</ul>}
          </section>
          <section aria-labelledby="done-h">
            <h2 id="done-h" className="label-caps mb-2">Acknowledged ({done.length})</h2>
            {done.length === 0 ? <p className="text-sm text-subtle">Nothing yet.</p> : <ul className="space-y-3">{done.map((p) => <PageRow key={p.id} p={p} />)}</ul>}
          </section>
        </div>
      )}
    </>
  );
}
