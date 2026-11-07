import { CalendarClock, CheckCircle2, ExternalLink, ListChecks, Pencil, Plus, Ticket, XCircle } from 'lucide-react';
import { useState } from 'react';
import { type CaseTask, sortTasks, useCaseTasks, useCaseTickets, useTaskMutations } from '@/api/hooks/operations';
import { useAdminUsers } from '@/api/hooks/admin';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { humanize } from '@/lib/ui/format';
import { useIntentKey } from '@/lib/domain/intent';
import { actorLabel } from '@/lib/domain/people';
import { denyReason } from '@/lib/auth/permissions';

/** `datetime-local` (local time) <-> ISO with offset, as the API requires a timezone. */
export const toLocalInput = (iso?: string | null) => {
  if (!iso) return '';
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
export const fromLocalInput = (v: string) => (v ? new Date(v).toISOString() : null);

/**
 * Assignee choices. The API has no user directory for analysts, so the list is: you, the case owner, people already on
 * this case's tasks and (for admins) the tenant's users; "Other" takes a user id.
 */
function useAssignees(ownerId: string | null | undefined, tasks: CaseTask[]) {
  const s = useSession();
  const admin = useAdminUsers(s.can('manageUsers'));
  const ids = new Map<string, string>();
  if (s.userId) ids.set(s.userId, `You (${s.me?.user.display_name ?? s.userId})`);
  if (ownerId) ids.set(ownerId, ids.get(ownerId) ?? `${actorLabel(ownerId)} (case owner)`);
  for (const t of tasks) if (t.assignee_id && !ids.has(t.assignee_id)) ids.set(t.assignee_id, actorLabel(t.assignee_id));
  for (const u of (admin.data ?? []).filter((x) => x.status === 'active' && x.role !== 'customer_viewer' && x.role !== 'ingest_service')) if (!ids.has(u.id)) ids.set(u.id, `${u.display_name} (${u.email})`);
  return [...ids.entries()];
}

function AssigneeField({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: [string, string][] }) {
  const known = !value || options.some(([id]) => id === value);
  const [other, setOther] = useState(!known);
  return (
    <div className="space-y-2">
      <Field label="Assignee">{(p) => (
        <Select {...p} value={other ? '__other' : value} onChange={(e) => { if (e.target.value === '__other') { setOther(true); onChange(''); } else { setOther(false); onChange(e.target.value); } }}>
          <option value="">Unassigned</option>
          {options.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          <option value="__other">Other user id…</option>
        </Select>
      )}</Field>
      {other && <Field label="User id" hint="Must be a member of this tenant.">{(p) => <Input {...p} value={value} onChange={(e) => onChange(e.target.value.trim())} placeholder="usr_…" className="font-mono" />}</Field>}
    </div>
  );
}

function TaskDialog({ caseId, task, assignees, onClose }: { caseId: string; task?: CaseTask; assignees: [string, string][]; onClose: () => void }) {
  const m = useTaskMutations(caseId);
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [title, setTitle] = useState(task?.title ?? '');
  const [description, setDescription] = useState(task?.description ?? '');
  const [assignee, setAssignee] = useState(task?.assignee_id ?? '');
  const [due, setDue] = useState(toLocalInput(task?.due_at));
  async function save() {
    const body = { title: title.trim(), description: description.trim() || null, assignee_id: assignee || null, due_at: fromLocalInput(due) };
    try {
      if (task) await m.patch.mutateAsync({ id: task.id, ...body });
      else await m.create.mutateAsync({ ...body, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: task ? 'Task updated' : 'Task created', description: 'Recorded on the case timeline.' });
      onClose();
    } catch (e) {
      fromError(e, task ? 'Could not update the task' : 'Could not create the task');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={task ? 'Edit task' : 'New task'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} disabled={!title.trim()} loading={m.create.isPending || m.patch.isPending}>{task ? 'Save task' : 'Create task'}</Button></>}>
      <div className="space-y-3">
        <Field label="Title">{(p) => <Input {...p} value={title} maxLength={300} onChange={(e) => setTitle(e.target.value)} placeholder="Collect EDR triage package from acme-ws-014" />}</Field>
        <Field label="Details (optional)">{(p) => <Textarea {...p} value={description} maxLength={5000} onChange={(e) => setDescription(e.target.value)} className="min-h-[70px]" />}</Field>
        <AssigneeField value={assignee} onChange={setAssignee} options={assignees} />
        <Field label="Due (optional)" hint="Your local time.">{(p) => <Input {...p} type="datetime-local" value={due} onChange={(e) => setDue(e.target.value)} />}</Field>
      </div>
    </Dialog>
  );
}

function CompleteDialog({ caseId, task, onClose }: { caseId: string; task: CaseTask; onClose: () => void }) {
  const m = useTaskMutations(caseId);
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [note, setNote] = useState('');
  async function done() {
    try {
      await m.complete.mutateAsync({ id: task.id, note: note.trim() || undefined, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Task completed' });
      onClose();
    } catch (e) {
      fromError(e, 'Could not complete the task');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Complete task" description={task.title}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void done()} loading={m.complete.isPending}><CheckCircle2 className="h-4 w-4" aria-hidden /> Mark done</Button></>}>
      <Field label="Completion note (optional)">{(p) => <Textarea {...p} value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} className="min-h-[70px]" placeholder="What was done, and where the output is." />}</Field>
    </Dialog>
  );
}

const statusTone = (t: CaseTask) => (t.status === 'done' ? 'ok' : t.status === 'cancelled' ? 'neutral' : t.overdue ? 'danger' : 'cyan') as 'ok' | 'neutral' | 'danger' | 'cyan';

/** Case tasks (FR-011). Staff and auditors read; L1 and above create, assign, edit, complete. Never in the portal. */
export function TasksPanel({ caseId, ownerId, closed }: { caseId: string; ownerId?: string | null; closed: boolean }) {
  const s = useSession();
  const canRead = s.can('readTasks');
  const canEdit = s.can('editTasks') && !closed;
  const q = useCaseTasks(caseId, canRead);
  const m = useTaskMutations(caseId);
  const { fromError } = useToast();
  const tasks = sortTasks(q.data ?? []);
  const assignees = useAssignees(ownerId, tasks);
  const [edit, setEdit] = useState<CaseTask | 'new' | null>(null);
  const [complete, setComplete] = useState<CaseTask | null>(null);
  if (!canRead) return null;
  const open = tasks.filter((t) => t.status === 'open').length;
  const editReason = closed ? 'This case is closed: reopen it to change its tasks.' : denyReason.editTasks;
  async function reopenOrCancel(t: CaseTask, status: 'open' | 'cancelled') {
    try {
      await m.patch.mutateAsync({ id: t.id, status });
    } catch (e) {
      fromError(e, 'Could not change the task');
    }
  }
  return (
    <Panel title={`Tasks (${open} open)`} icon={ListChecks} id="tasks"
      actions={<Tooltip content={canEdit ? 'Add a task to this case' : editReason}><span><Button size="xs" variant="primary" disabled={!canEdit} onClick={() => setEdit('new')}><Plus className="h-3 w-3" aria-hidden /> Task</Button></span></Tooltip>}>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : tasks.length === 0 ? (
        <p className="text-sm text-subtle">No tasks yet.{canEdit ? ' Split the response into assignable steps with due times.' : ''}</p>
      ) : (
        <ul className="space-y-2" aria-label="Case tasks">
          {tasks.map((t) => (
            <li key={t.id} className={cn('rounded-lg border p-2.5 text-sm', t.overdue ? 'border-sev-critical/40' : 'border-line/20', t.status !== 'open' && 'opacity-80')} aria-label={`Task: ${t.title}`}>
              <div className="flex items-start gap-2">
                <span className={cn('min-w-0 flex-1 font-medium', t.status === 'done' && 'line-through decoration-subtle')}>{t.title}</span>
                <Pill tone={statusTone(t)}>{t.status === 'open' && t.overdue ? 'overdue' : humanize(t.status)}</Pill>
              </div>
              {t.description && <p className="mt-1 whitespace-pre-wrap text-xs text-muted">{t.description}</p>}
              <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-subtle">
                <span>{t.assignee_id ? <>Assigned to <strong className="font-medium text-fg">{actorLabel(t.assignee_id, s.userId)}</strong></> : 'Unassigned'}</span>
                {t.due_at && <span className={cn('inline-flex items-center gap-1', t.overdue && 'text-sev-critical')}><CalendarClock className="h-3 w-3" aria-hidden /> due <Time iso={t.due_at} /></span>}
                {t.status === 'done' && t.completed_at && <span>done by {actorLabel(t.completed_by, s.userId)} · <Time iso={t.completed_at} /></span>}
              </p>
              {t.completion_note && <p className="mt-1 text-xs text-muted">Note: {t.completion_note}</p>}
              {canEdit && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {t.status === 'open' && <Button size="xs" variant="outline" onClick={() => setComplete(t)} aria-label={`Complete task ${t.title}`}><CheckCircle2 className="h-3 w-3" aria-hidden /> Complete</Button>}
                  {t.status === 'open' && <Button size="xs" variant="ghost" onClick={() => setEdit(t)} aria-label={`Edit task ${t.title}`}><Pencil className="h-3 w-3" aria-hidden /> Edit / assign</Button>}
                  {t.status === 'open' && <Button size="xs" variant="ghost" onClick={() => void reopenOrCancel(t, 'cancelled')} aria-label={`Cancel task ${t.title}`}><XCircle className="h-3 w-3" aria-hidden /> Cancel</Button>}
                  {t.status === 'cancelled' && <Button size="xs" variant="ghost" onClick={() => void reopenOrCancel(t, 'open')} aria-label={`Reopen task ${t.title}`}>Reopen</Button>}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {!canEdit && s.can('readTasks') && !s.can('editTasks') && <p className="mt-2 text-xs text-subtle">Read-only for your role.</p>}
      {edit && <TaskDialog caseId={caseId} task={edit === 'new' ? undefined : edit} assignees={assignees} onClose={() => setEdit(null)} />}
      {complete && <CompleteDialog caseId={caseId} task={complete} onClose={() => setComplete(null)} />}
    </Panel>
  );
}

const SYSTEM: Record<string, string> = { jira: 'Jira', servicenow: 'ServiceNow' };
const ticketTone = (s: string) => (s === 'created' ? 'ok' : s === 'failed' ? 'danger' : 'warn') as 'ok' | 'danger' | 'warn';

/** Linked external tickets. They are opened by case/action hooks or an approved create_ticket action, never from here. */
export function TicketsPanel({ caseId }: { caseId: string }) {
  const s = useSession();
  const can = s.can('readTickets');
  const q = useCaseTickets(caseId, can);
  if (!can) return null;
  const rows = q.data ?? [];
  return (
    <Panel title={`Tickets (${rows.length})`} icon={Ticket} id="tickets">
      {q.isLoading ? <LoadingRows rows={1} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <p className="text-sm text-subtle">No linked tickets. A Jira or ServiceNow connector opens one when the case qualifies, or through an approved create_ticket action.</p>
      ) : (
        <ul className="space-y-2" aria-label="Linked tickets">
          {rows.map((t) => (
            <li key={t.id} className="rounded-lg border border-line/20 bg-raised/40 p-2.5 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold">{SYSTEM[t.system] ?? humanize(t.system)}</span>
                {t.url && t.external_key ? (
                  <a href={t.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 font-mono text-xs text-cyan-text hover:underline">{t.external_key} <ExternalLink className="h-3 w-3" aria-hidden /></a>
                ) : <span className="font-mono text-xs text-subtle">{t.external_key ?? 'not created yet'}</span>}
                <Pill tone={ticketTone(t.status)} className="ml-auto">{humanize(t.status)}</Pill>
              </div>
              <p className="mt-1 text-xs text-subtle">via {humanize(t.trigger)} · updated <Time iso={t.updated_at} />{t.last_error_category && <span className="text-sev-critical"> · last error: {humanize(t.last_error_category)}</span>}</p>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
