import { Link, useParams } from '@tanstack/react-router';
import { ArrowUpRight, CheckCircle2, Download, FileSearch, Flag, GitCommitVertical, History, ListChecks, MessageSquare, RotateCcw, Send, ShieldAlert, Tag, UserRound, Workflow, XCircle } from 'lucide-react';
import { useState } from 'react';
import { useActionRequests, useAlerts, useApiMutations, useCase } from '@/api/hooks/core';
import { http } from '@/api/client';
import type { CaseEvent, CaseStatus } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, SeverityBadge } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { SlaTimer } from '@/components/sla';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { ErrorState, Skeleton, useToast } from '@/components/ui/feedback';
import { Textarea } from '@/components/ui/form';
import { actionStatusLabel, actionTypeLabel, caseStatusLabel } from '@/lib/ui/meta';
import { actorLabel, personLabel } from '@/lib/domain/people';
import { humanize } from '@/lib/ui/format';
import { denyReason } from '@/lib/auth/permissions';
import { OwnerDialog, SeverityDialog, StatusDialog } from './case-lifecycle';
import { TasksPanel, TicketsPanel } from './case-tasks';

const eventMeta: Record<string, { icon: typeof Flag; label: string }> = {
  created: { icon: Flag, label: 'Case created' },
  status_changed: { icon: GitCommitVertical, label: 'Updated' },
  comment: { icon: MessageSquare, label: 'Comment' },
  alert_linked: { icon: ShieldAlert, label: 'Alert linked' },
  action_requested: { icon: Workflow, label: 'Action requested' },
  action_approved: { icon: CheckCircle2, label: 'Action approved' },
  action_rejected: { icon: XCircle, label: 'Action rejected' },
  action_executed: { icon: CheckCircle2, label: 'Action executed' },
  task_created: { icon: ListChecks, label: 'Task created' },
  task_assigned: { icon: ListChecks, label: 'Task assigned' },
  task_updated: { icon: ListChecks, label: 'Task updated' },
  task_completed: { icon: CheckCircle2, label: 'Task completed' },
  task_cancelled: { icon: XCircle, label: 'Task cancelled' },
  task_reopened: { icon: ListChecks, label: 'Task reopened' },
  reopened: { icon: RotateCcw, label: 'Case reopened' },
  severity_changed: { icon: GitCommitVertical, label: 'Severity changed' },
  owner_changed: { icon: UserRound, label: 'Owner changed' },
};

/** Task events carry {task_id, title?, assignee_id?, due_at?, status?}: show them as words, not ids. */
export function taskEventText(e: CaseEvent, me?: string): string | null {
  if (!e.event_type.startsWith('task_')) return null;
  const a = (e.after ?? {}) as Record<string, unknown>;
  const b = (e.before ?? {}) as Record<string, unknown>;
  const title = a.title ?? b.title;
  const parts: string[] = [];
  if (title) parts.push(`“${String(title)}”`);
  if (e.event_type !== 'task_created' && 'assignee_id' in a && a.assignee_id !== b.assignee_id) parts.push(a.assignee_id ? `assigned to ${actorLabel(String(a.assignee_id), me)}` : 'unassigned');
  if ('due_at' in a && e.event_type !== 'task_created' && a.due_at !== b.due_at) parts.push(a.due_at ? `due ${new Date(String(a.due_at)).toLocaleString()}` : 'no due time');
  if (e.event_type === 'task_created' && a.assignee_id) parts.push(`for ${actorLabel(String(a.assignee_id), me)}`);
  if (e.event_type === 'task_created' && a.due_at) parts.push(`due ${new Date(String(a.due_at)).toLocaleString()}`);
  if (e.event_type === 'task_completed' && a.completion_note) parts.push(`note: ${String(a.completion_note)}`);
  return parts.join(' · ') || null;
}

/** Before/after values in words: owners by name, SLA times as dates, status labels. */
export function changeValue(key: string, v: unknown, me?: string): string {
  if (v == null || v === '') return key === 'owner_id' ? 'Unassigned' : '—';
  if (key === 'owner_id') return actorLabel(String(v), me);
  if (key === 'sla_due_at') return new Date(String(v)).toLocaleString();
  if (key === 'status') return caseStatusLabel[v as CaseStatus] ?? humanize(String(v));
  return String(v);
}

function TimelineItem({ e, me }: { e: CaseEvent; me?: string }) {
  const m = eventMeta[e.event_type] ?? { icon: History, label: humanize(e.event_type) };
  const Icon = m.icon;
  const taskText = taskEventText(e, me);
  const change = taskText ? null : e.before && e.after ? Object.keys(e.after).map((k) => `${humanize(k)}: ${changeValue(k, e.before?.[k], me)} → ${changeValue(k, e.after?.[k], me)}`).join(' · ') : null;
  const isComment = e.event_type === 'comment';
  return (
    <li className="relative flex gap-3 pb-5 last:pb-0">
      <span aria-hidden className="absolute bottom-0 left-[15px] top-8 w-px bg-line/25 last:hidden" />
      <span className="z-10 grid h-8 w-8 shrink-0 place-items-center rounded-full border border-line/30 bg-panel text-cyan-text">
        <Icon className="h-4 w-4" aria-hidden />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-sm">
          <strong className="font-medium">{actorLabel(e.actor, me)}</strong> <span className="text-muted">· {m.label}</span>
          <Time iso={e.timestamp} className="ml-2 text-xs text-subtle" />
        </p>
        {change && <p className="mt-0.5 text-sm text-muted">{change}</p>}
        {taskText && <p className="mt-0.5 text-sm text-muted">{taskText}</p>}
        {e.after && e.event_type === 'alert_linked' && <p className="mt-0.5 text-sm"><Link to="/alerts/$alertId" params={{ alertId: String(e.after.alert_id) }} className="font-mono text-cyan-text hover:underline">{String(e.after.alert_id)}</Link></p>}
        {e.body && (isComment ? <p className="mt-1 whitespace-pre-wrap rounded-lg border border-line/20 bg-raised/50 p-3 text-sm">{e.body}</p> : <p className="mt-0.5 text-sm text-muted">{e.body}</p>)}
        {e.reason && <p className="mt-0.5 text-xs text-subtle">Reason: {e.reason}</p>}
      </div>
    </li>
  );
}

export function CaseWorkspacePage() {
  const { caseId } = useParams({ strict: false }) as { caseId: string };
  const s = useSession();
  const { toast, fromError } = useToast();
  const m = useApiMutations();
  const q = useCase(caseId);
  const alerts = useAlerts({});
  const actions = useActionRequests();
  const [comment, setComment] = useState('');
  const [dialog, setDialog] = useState<'status' | 'severity' | 'owner' | null>(null);
  const c = q.data;

  if (q.isLoading) return <div className="space-y-4"><Skeleton className="h-20 rounded-xl" /><Skeleton className="h-80 rounded-xl" /></div>;
  if (q.isError || !c) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;

  const linked = (alerts.data ?? []).filter((a) => c.alert_ids.includes(a.id));
  const myActions = (actions.data ?? []).filter((a) => a.case_id === c.id);
  const closed = c.status === 'closed' || c.status === 'resolved';
  const timeline = [...c.timeline].sort((a, b) => +new Date(b.timestamp) - +new Date(a.timestamp));

  async function post() {
    try {
      await m.addComment.mutateAsync({ caseId: c!.id, body: comment });
      setComment('');
    } catch (e) {
      fromError(e, 'Could not add comment');
    }
  }
  async function exportBundle() {
    try {
      const res = await http.get<unknown>(`/v1/cases/${c!.id}/export`);
      const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${c!.id}-evidence-bundle.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      toast({ tone: 'success', title: 'Evidence bundle exported', description: 'Includes hashes and provenance for every item.' });
    } catch (e) {
      fromError(e, 'Export failed');
    }
  }

  return (
    <>
      <PageHeader
        eyebrow={`Case · ${c.id}`}
        title={c.title}
        actions={
          <>
            <Button variant="outline" onClick={() => void exportBundle()}><Download className="h-4 w-4" aria-hidden /> Export evidence</Button>
            <Button variant="outline" onClick={() => setDialog('severity')} disabled={!s.can('triage') || closed}>Change severity</Button>
            <Button variant="primary" onClick={() => setDialog('status')} disabled={!s.can('triage')}>{closed ? <><RotateCcw className="h-4 w-4" aria-hidden /> Reopen…</> : 'Update status'}</Button>
          </>
        }
      />
      <section aria-label="Case summary" className="glass mb-4 grid gap-x-6 gap-y-4 p-4 sm:grid-cols-2 lg:grid-cols-5">
        <Stat label="Severity"><SeverityBadge priority={c.severity} /></Stat>
        <Stat label="Status"><Pill tone={c.status === 'closed' || c.status === 'resolved' ? 'neutral' : c.status === 'contained' ? 'ok' : 'cyan'}>{caseStatusLabel[c.status]}</Pill></Stat>
        <Stat label="SLA">{c.status === 'closed' || c.status === 'resolved' ? 'Closed' : <SlaTimer due={c.sla_due_at} />}</Stat>
        <Stat label="Owner"><span className="inline-flex items-center gap-1.5">{actorLabel(c.owner_id, s.userId)}{s.can('triage') && <Button size="xs" variant="ghost" onClick={() => setDialog('owner')} aria-label="Change owner"><UserRound className="h-3 w-3" aria-hidden /> Change</Button>}</span></Stat>
        <Stat label="Tags"><span className="flex flex-wrap gap-1">{c.tags.length ? c.tags.map((t) => <span key={t} className="inline-flex items-center gap-1 rounded bg-fg/[0.07] px-1.5 text-xs"><Tag className="h-3 w-3" aria-hidden />{t}</span>) : '—'}</span></Stat>
        {c.closure_reason && <div className="sm:col-span-2 lg:col-span-5"><Stat label="Closure reason">{c.closure_reason}</Stat></div>}
      </section>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Panel title="Timeline" icon={History} id="timeline">
          <form onSubmit={(e) => { e.preventDefault(); void post(); }} className="mb-5">
            <label htmlFor="comment" className="sr-only">Add a comment</label>
            <Textarea id="comment" value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add a note for the team…" disabled={!s.can('triage')} />
            <div className="mt-2 flex justify-end">
              <Button type="submit" variant="primary" size="sm" disabled={!comment.trim() || !s.can('triage')} loading={m.addComment.isPending}><Send className="h-3.5 w-3.5" aria-hidden /> Comment</Button>
            </div>
          </form>
          <ol>{timeline.map((e) => <TimelineItem key={e.id} e={e} me={s.userId} />)}</ol>
        </Panel>

        <div className="space-y-4">
          <TasksPanel caseId={c.id} ownerId={c.owner_id} closed={c.status === 'closed'} />
          <TicketsPanel caseId={c.id} />
          <Panel title={`Linked alerts (${c.alert_ids.length})`} icon={ShieldAlert} id="alerts">
            {c.alert_ids.length === 0 ? <p className="text-sm text-subtle">No alerts linked.</p> : (
              <ul className="space-y-1.5">
                {c.alert_ids.map((id) => {
                  const a = linked.find((x) => x.id === id);
                  return (
                    <li key={id}>
                      <Link to="/alerts/$alertId" params={{ alertId: id }} className="flex items-center gap-2 rounded-lg border border-line/20 bg-raised/40 px-2.5 py-1.5 text-sm hover:border-cyan/50">
                        {a && <SeverityBadge priority={a.priority} compact />}
                        <span className="min-w-0 flex-1 truncate">{a?.title ?? id}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>
          <Panel title={`Response actions (${actions.isError && !actions.data ? '—' : myActions.length})`} icon={Workflow} id="actions" actions={<Link to="/automation" className="inline-flex items-center gap-1 text-xs font-medium text-cyan-text hover:underline">Approval queue <ArrowUpRight className="h-3 w-3" aria-hidden /></Link>}>
            {actions.isError && !actions.data ? <p role="status" className="rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-sm" data-testid="actions-unreadable">The list of requested actions could not be read, so nothing is claimed about actions on this case. Reload to try again.</p> : myActions.length === 0 ? <p className="text-sm text-subtle">No actions requested. Open a linked alert to request one from an AI proposal. {s.can('proposeAction') ? '' : denyReason.proposeAction}</p> : (
              <ul className="space-y-2">
                {myActions.map((a) => (
                  <li key={a.id} className="rounded-lg border border-line/20 bg-raised/40 p-2.5 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-fg">{actionTypeLabel[a.action_type]}</span>
                      <span className="font-mono text-xs text-cyan-text">{a.target}</span>
                      <Pill tone={a.status === 'executed' || a.status === 'approved' ? 'ok' : a.status === 'rejected' || a.status === 'failed' ? 'danger' : 'warn'}>{actionStatusLabel[a.status]}</Pill>
                    </div>
                    <p className="mt-1 text-xs text-subtle">Proposed by {personLabel(a.proposed_by, a.proposed_by_name, a.proposed_by_role, s.userId)}{a.approvals[0] && <> · {a.approvals[0].decision === 'approve' ? 'approved' : 'rejected'} by {actorLabel(a.approvals[0].approver, s.userId)}</>}</p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title={`Evidence (${c.evidence_ids.length})`} icon={FileSearch} id="evidence">
            {c.evidence_ids.length === 0 ? <p className="text-sm text-subtle">No evidence collected yet.</p> : <ul className="flex flex-wrap gap-1.5">{c.evidence_ids.map((id) => <li key={id} className="rounded bg-cyan/10 px-1.5 py-0.5 font-mono text-[11px] text-cyan-text">{id}</li>)}</ul>}
            <p className="mt-3 text-xs text-subtle">Export produces a bundle with hashes and provenance (FR-004).</p>
          </Panel>
        </div>
      </div>
      {dialog === 'status' && <StatusDialog c={c} onClose={() => setDialog(null)} />}
      {dialog === 'severity' && <SeverityDialog c={c} onClose={() => setDialog(null)} />}
      {dialog === 'owner' && <OwnerDialog c={c} onClose={() => setDialog(null)} />}
    </>
  );
}
