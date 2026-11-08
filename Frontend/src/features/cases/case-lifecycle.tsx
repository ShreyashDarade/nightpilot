import { ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { useApiMutations } from '@/api/hooks/core';
import { useCaseTasks } from '@/api/hooks/operations';
import { useAdminUsers } from '@/api/hooks/admin';
import type { Case, CaseStatus, Priority } from '@/api/types';
import { useSession } from '@/app/session';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { PRIORITIES, caseStatusLabel, priorityMeta } from '@/lib/ui/meta';
import { actorLabel } from '@/lib/domain/people';

/** SLA hours per severity (Backend/cases SLA_HOURS): a severity change recalculates the due time from the case's creation. */
export const SLA_HOURS: Record<Priority, number> = { critical: 4, high: 8, medium: 24, low: 72, informational: 168 };
export const slaDueFor = (severity: Priority, from: string | Date) => new Date(+new Date(from) + SLA_HOURS[severity] * 3_600_000);

/** Closing and reopening need a reason (422 otherwise); resolving keeps the closure note the console has always asked for. */
export const isReopen = (from: CaseStatus, to: CaseStatus) => (from === 'resolved' || from === 'closed') && (to === 'open' || to === 'in_progress');
export const needsReason = (from: CaseStatus, to: CaseStatus) => to === 'closed' || to === 'resolved' || isReopen(from, to);

/** The backend notes "closed with N open task(s)" on the closing event; surface it after the save. */
export function openTaskWarning(c: Case): string | null {
  const last = [...c.timeline].sort((a, b) => +new Date(b.timestamp) - +new Date(a.timestamp))[0];
  return last?.body && /open task/i.test(last.body) ? last.body : null;
}

/** Open tasks of the case. `unreadable` is true when the account may read tasks but the read failed: the dialog then says so instead of implying there are none. */
function useOpenTasks(caseId: string) {
  const s = useSession();
  const q = useCaseTasks(caseId, s.can('readTasks'));
  return { count: (q.data ?? []).filter((t) => t.status === 'open').length, unreadable: q.isError && !q.data };
}

export function StatusDialog({ c, onClose }: { c: Case; onClose: () => void }) {
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const { count: openTasks, unreadable: tasksUnreadable } = useOpenTasks(c.id);
  const reopening = c.status === 'closed' || c.status === 'resolved';
  const options = (Object.keys(caseStatusLabel) as CaseStatus[]).filter((k) => k !== c.status && (!reopening || k === 'open' || k === 'in_progress' || k === 'closed'));
  const [status, setStatus] = useState<CaseStatus>(options[0]!);
  const [reason, setReason] = useState('');
  const closing = status === 'closed' || status === 'resolved';
  const required = needsReason(c.status, status);
  async function save() {
    try {
      const r = reason.trim();
      const out = await m.patchCase.mutateAsync({ id: c.id, status, ...(closing ? { closure_reason: r, reason: r } : r ? { reason: r } : {}) });
      const warn = status === 'closed' ? openTaskWarning(out) : null;
      toast({ tone: warn ? 'info' : 'success', title: isReopen(c.status, status) ? 'Case reopened' : `Case ${caseStatusLabel[status].toLowerCase()}`, description: warn ? `Note: ${warn}.` : isReopen(c.status, status) ? 'A fresh SLA clock has started.' : undefined });
      onClose();
    } catch (e) {
      fromError(e, 'Could not update the case');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={reopening ? 'Reopen or close the case' : 'Update case status'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.patchCase.isPending} disabled={required && !reason.trim()}>Save</Button></>}>
      <div className="space-y-4">
        <Field label="Status">{(p) => <Select {...p} value={status} onChange={(e) => setStatus(e.target.value as CaseStatus)}>{options.map((k) => <option key={k} value={k}>{isReopen(c.status, k) ? `Reopen as ${caseStatusLabel[k].toLowerCase()}` : caseStatusLabel[k]}</option>)}</Select>}</Field>
        {status === 'closed' && openTasks > 0 && (
          <p role="alert" className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-sm"><ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden /> This case has {openTasks} open task{openTasks === 1 ? '' : 's'}. Closing records that on the timeline; the tasks stay open.</p>
        )}
        {status === 'closed' && tasksUnreadable && (
          <p role="status" className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-sm" data-testid="tasks-unreadable"><ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden /> The open tasks of this case could not be read, so this dialog cannot say whether there are any. If there are, closing records that on the timeline and the tasks stay open.</p>
        )}
        {(required || !closing) && (
          <Field label={closing ? 'Closure reason' : isReopen(c.status, status) ? 'Why reopen?' : 'Reason (optional)'} hint={required ? 'Required. Recorded on the timeline.' : 'Recorded on the timeline.'}>
            {(p) => <Textarea {...p} value={reason} maxLength={2000} onChange={(e) => setReason(e.target.value)} placeholder={closing ? 'What was found, and why is it safe to close?' : isReopen(c.status, status) ? 'What came back, or what was missed?' : ''} />}
          </Field>
        )}
        {isReopen(c.status, status) && <p className="text-xs text-subtle">Reopening starts a fresh SLA clock ({SLA_HOURS[c.severity]} h for {priorityMeta[c.severity].label.toLowerCase()}).</p>}
      </div>
    </Dialog>
  );
}

export function SeverityDialog({ c, onClose }: { c: Case; onClose: () => void }) {
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [severity, setSeverity] = useState<Priority>(c.severity);
  const [reason, setReason] = useState('');
  const due = slaDueFor(severity, c.created_at);
  async function save() {
    try {
      const out = await m.patchCase.mutateAsync({ id: c.id, severity, reason: reason.trim() });
      toast({ tone: 'success', title: `Severity set to ${priorityMeta[severity].label}`, description: out.sla_due_at ? `SLA now due ${new Date(out.sla_due_at).toLocaleString()}.` : undefined });
      onClose();
    } catch (e) {
      fromError(e, 'Could not change the severity');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Change severity"
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.patchCase.isPending} disabled={severity === c.severity || !reason.trim()}>Change severity</Button></>}>
      <div className="space-y-4">
        <Field label="Severity">{(p) => <Select {...p} value={severity} onChange={(e) => setSeverity(e.target.value as Priority)}>{PRIORITIES.map((x) => <option key={x} value={x}>{priorityMeta[x].label}</option>)}</Select>}</Field>
        {severity !== c.severity && (
          <p className="text-sm" data-testid="sla-preview">SLA is recalculated from the case’s creation: due <strong>{due.toLocaleString()}</strong> ({SLA_HOURS[severity]} h){+due < Date.now() && <span className="text-sev-critical"> · already past</span>}.</p>
        )}
        <Field label="Reason" hint="Required. Recorded on the timeline.">{(p) => <Textarea {...p} value={reason} maxLength={2000} onChange={(e) => setReason(e.target.value)} placeholder="What changed the assessment?" />}</Field>
      </div>
    </Dialog>
  );
}

export function OwnerDialog({ c, onClose }: { c: Case; onClose: () => void }) {
  const s = useSession();
  const m = useApiMutations();
  const admin = useAdminUsers(s.can('manageUsers'));
  const { toast, fromError } = useToast();
  const ids = new Map<string, string>();
  if (s.userId) ids.set(s.userId, `You (${s.me?.user.display_name ?? s.userId})`);
  if (c.owner_id && !ids.has(c.owner_id)) ids.set(c.owner_id, `${actorLabel(c.owner_id)} (current owner)`);
  for (const u of (admin.data ?? []).filter((x) => x.status === 'active' && x.role !== 'customer_viewer' && x.role !== 'ingest_service' && x.role !== 'auditor')) if (!ids.has(u.id)) ids.set(u.id, `${u.display_name} (${u.email})`);
  const [owner, setOwner] = useState(c.owner_id ?? '');
  const [other, setOther] = useState(false);
  const [reason, setReason] = useState('');
  async function save() {
    try {
      await m.patchCase.mutateAsync({ id: c.id, owner_id: owner || null, ...(reason.trim() ? { reason: reason.trim() } : {}) });
      toast({ tone: 'success', title: owner ? `Owner set to ${actorLabel(owner, s.userId)}` : 'Owner removed' });
      onClose();
    } catch (e) {
      fromError(e, 'Could not change the owner');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Change owner"
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.patchCase.isPending} disabled={(owner || null) === (c.owner_id ?? null)}>Save owner</Button></>}>
      <div className="space-y-3">
        <Field label="Owner">{(p) => (
          <Select {...p} value={other ? '__other' : owner} onChange={(e) => { if (e.target.value === '__other') { setOther(true); setOwner(''); } else { setOther(false); setOwner(e.target.value); } }}>
            <option value="">Unassigned</option>
            {[...ids.entries()].map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            <option value="__other">Other user id…</option>
          </Select>
        )}</Field>
        {other && <Field label="User id" hint="Must be a member of this tenant.">{(p) => <Input {...p} value={owner} onChange={(e) => setOwner(e.target.value.trim())} className="font-mono" placeholder="usr_…" />}</Field>}
        <Field label="Reason (optional)">{(p) => <Input {...p} value={reason} maxLength={2000} onChange={(e) => setReason(e.target.value)} />}</Field>
      </div>
    </Dialog>
  );
}

