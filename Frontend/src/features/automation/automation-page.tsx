import { Link } from '@tanstack/react-router';
import { ArrowUpRight, Ban, CheckCheck, CheckCircle2, Circle, FlaskConical, Hourglass, LockOpen, Play, ShieldCheck, Undo2, UserX, Workflow, XCircle } from 'lucide-react';
import { useState } from 'react';
import { isReauthRequired } from '@/api/client';
import { useActionRequests, useApiMutations } from '@/api/hooks/core';
import type { ActionRequest, DryRunResult } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { HoldButton } from '@/components/hold-button';
import { PageHeader } from '@/components/panel';
import { useReauth } from '@/components/reauth';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Textarea } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/overlay';
import { STEP_STATE_TEXT, actionTrail, releaseState, type TrailStep } from '@/lib/domain/action-trail';
import { cn } from '@/lib/ui/cn';
import { useIntentKey } from '@/lib/domain/intent';
import { actionStatusLabel, actionTypeLabel } from '@/lib/ui/meta';
import { actorLabel, personLabel } from '@/lib/domain/people';
import { approvalBlock, denyReason } from '@/lib/auth/permissions';

const blast: Record<string, string> = {
  isolate_host: 'One endpoint loses network access; its user is offline until released.',
  disable_account: 'One directory account and all active sessions/tokens.',
  block_ip: 'Perimeter egress/ingress rule for a single IP.',
  reset_credentials: 'One credential; dependent jobs and integrations may fail until updated.',
  create_ticket: 'No production impact (ticket only).',
  release_host: 'One endpoint is reconnected to the network; it can reach the network again.',
};

const needsReauth = isReauthRequired;

const stepIcon = { done: CheckCircle2, waiting: Hourglass, failed: XCircle, upcoming: Circle } as const;
const stepTone = { done: 'text-ok', waiting: 'text-warn', failed: 'text-sev-critical', upcoming: 'text-subtle' } as const;

/** What the API recorded for this action, one line per step. A command that was sent is shown as sent, not as done, until Wazuh confirms it. */
function ActionTrail({ steps }: { steps: TrailStep[] }) {
  return (
    <section aria-label="What happened" className="mt-3 rounded-lg border border-line/20 bg-fg/[0.03] p-3">
      <h4 className="label-caps mb-2">What happened</h4>
      <ol className="space-y-2">
        {steps.map((st) => {
          const Icon = stepIcon[st.state];
          return (
            <li key={st.id} className="flex items-start gap-2 text-sm" data-step={st.id} data-state={st.state}>
              <Icon className={cn('mt-0.5 h-4 w-4 shrink-0', stepTone[st.state])} aria-hidden />
              <span>
                <span className="font-medium">{st.label}</span>
                <span className="sr-only"> ({STEP_STATE_TEXT[st.state]})</span>
                {st.at && <> · <Time iso={st.at} className="text-xs text-subtle" /></>}
                {st.detail && <span className="block text-xs text-muted">{st.detail}</span>}
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/** Proposes the undo of an isolation: the same two-person approval as any action, then the same send-and-confirm. */
function ReleaseHostDialog({ a, onClose }: { a: ActionRequest; onClose: () => void }) {
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [why, setWhy] = useState('');
  const [touched, setTouched] = useState(false);
  const issue = why.trim().length < 10 ? 'Say why it is safe to reconnect this host (at least 10 characters).' : null;
  async function propose() {
    setTouched(true);
    if (issue) return;
    try {
      const r = await m.createActionRequest.mutateAsync({
        caseId: a.case_id, key: intent.key, action_type: 'release_host', target: a.target, rationale: why.trim(), evidence_ids: a.evidence_ids, risk_level: 'medium',
        expected_effect: `${a.target} is reconnected to the network.`, rollback: 'Isolate the host again.', parent_action_id: a.id,
      });
      intent.reset();
      toast({ tone: 'success', title: 'Release proposed', description: `${r.id} needs approval by a different person before it is sent.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not propose the release');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Release ${a.target}?`} width="max-w-lg"
      description="This asks for the isolation to be undone so the host can reach the network again. It is a request: a different person must approve it, then it is sent to Wazuh and counted as done only when Wazuh confirms."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void propose()} loading={m.createActionRequest.isPending}><LockOpen className="h-4 w-4" aria-hidden /> Propose release</Button></>}>
      <Field label="Why is it safe to release this host?" error={touched ? issue : null}>
        {(p) => <Textarea {...p} value={why} onChange={(e) => setWhy(e.target.value)} className="min-h-[96px]" placeholder="For example: the malware was removed and the host was re-imaged" />}
      </Field>
    </Dialog>
  );
}

function ApprovalCard({ a, all = [] }: { a: ActionRequest; all?: ActionRequest[] }) {
  const s = useSession();
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const approveKey = useIntentKey();
  const execKey = useIntentKey();
  const [reason, setReason] = useState('');
  const [dry, setDry] = useState<DryRunResult | null>(null);
  const [releasing, setReleasing] = useState(false);
  const rel = releaseState(a, all);
  const trail = a.status === 'pending_approval' ? [] : actionTrail(a, all);

  const gate = approvalBlock(a.proposed_by, s.userId, s.permissions);
  const mine = gate.selfProposed;
  const canApprove = s.can('approve');
  const pending = a.status === 'pending_approval';
  const blocked = gate.reason;

  async function decide(decision: 'approve' | 'reject') {
    const why = decision === 'reject' ? reason.trim() : reason.trim() || 'Approved after review of evidence and blast radius.';
    if (!why) return;
    // Mock/real tenant policy may require re-auth for high-risk approvals; ask up front, and handle a late 403 too.
    let token: string | undefined;
    if (a.risk_level === 'high') {
      const t = await ensure('This is a high-risk action. Confirm your password to record your decision.');
      if (!t) return;
      token = t;
    }
    try {
      try {
        await m.decide.mutateAsync({ id: a.id, decision, reason: why, key: approveKey.key, reauthToken: token });
      } catch (e) {
        if (!needsReauth(e)) throw e;
        const t = await ensure('Tenant policy requires you to confirm your password for this decision.');
        if (!t) return;
        await m.decide.mutateAsync({ id: a.id, decision, reason: why, key: approveKey.key, reauthToken: t });
      }
      approveKey.reset();
      toast({ tone: 'success', title: decision === 'approve' ? 'Approved — ready to execute' : 'Request rejected', description: `${actionTypeLabel[a.action_type]} on ${a.target}. Recorded in the audit log.` });
    } catch (e) {
      fromError(e, decision === 'approve' ? 'Approval failed' : 'Rejection failed');
    }
  }
  async function execute() {
    try {
      const r = await m.execute.mutateAsync({ id: a.id, key: execKey.key });
      execKey.reset();
      // Say what the API reports, not what we hope happened: a response connector may only have queued the command so far.
      const via = typeof r.result?.connector === 'string' ? ` via ${r.result.connector}` : '';
      if (r.status === 'executed') toast({ tone: 'success', title: 'Action executed', description: `${actionTypeLabel[a.action_type]} on ${a.target} ran${via} and was confirmed.` });
      else if (r.status === 'failed') toast({ tone: 'error', title: 'Action failed', description: `${actionTypeLabel[a.action_type]} on ${a.target} did not complete${via}. See the action's result.` });
      else toast({ tone: 'info', title: 'Action sent', description: `${actionTypeLabel[a.action_type]} on ${a.target} was sent${via}; status is ${actionStatusLabel[r.status].toLowerCase()} until the connector confirms.` });
    } catch (e) {
      fromError(e, 'Execution blocked');
    }
  }
  async function dryRun() {
    try {
      setDry(await m.dryRun.mutateAsync(a.id));
    } catch (e) {
      fromError(e, 'Dry-run failed');
    }
  }

  const riskTone = a.risk_level === 'high' ? 'danger' : a.risk_level === 'medium' ? 'warn' : 'neutral';
  return (
    <article aria-labelledby={`ar-${a.id}`} className={cn('glass min-w-0 p-4', pending && a.risk_level === 'high' && 'border-sev-high/40')}>
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 id={`ar-${a.id}`} className="flex flex-wrap items-center gap-x-2 font-display text-lg font-semibold">
            <span className="text-fg">{actionTypeLabel[a.action_type]}</span> <span className="font-mono text-cyan-text [overflow-wrap:anywhere]">{a.target}</span>
          </h3>
          <p className="mt-0.5 text-xs text-subtle [overflow-wrap:anywhere]">
            {a.id} · case <Link to="/cases/$caseId" params={{ caseId: a.case_id }} className="font-mono text-cyan-text hover:underline">{a.case_id}</Link> · proposed by {personLabel(a.proposed_by, a.proposed_by_name, a.proposed_by_role, s.userId)} · policy {a.policy_version}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Pill tone={riskTone}>{a.risk_level} risk</Pill>
          <Pill tone={a.status === 'executed' || a.status === 'approved' ? 'ok' : a.status === 'rejected' || a.status === 'failed' || a.status === 'expired' ? 'danger' : 'warn'} icon={pending ? Hourglass : undefined}>{actionStatusLabel[a.status]}</Pill>
        </div>
      </header>

      <p className="mt-3 text-sm">{a.rationale}</p>
      <dl className="mt-3 grid gap-3 text-sm md:grid-cols-3">
        <div><dt className="label-caps">Expected effect</dt><dd className="mt-1 text-muted">{a.expected_effect || '—'}</dd></div>
        <div><dt className="label-caps">Blast radius</dt><dd className="mt-1 text-muted">{blast[a.action_type]}</dd></div>
        <div><dt className="label-caps flex items-center gap-1"><Undo2 className="h-3 w-3" aria-hidden /> Rollback</dt><dd className="mt-1 text-muted">{a.rollback ?? 'No rollback defined'}</dd></div>
      </dl>
      {a.evidence_ids.length > 0 && (
        <p className="mt-3 flex flex-wrap items-center gap-1.5 text-xs text-subtle">
          Evidence: {a.evidence_ids.map((id) => <span key={id} className="rounded bg-cyan/10 px-1.5 py-0.5 font-mono text-cyan-text">{id}</span>)}
        </p>
      )}
      <p className="mt-2 text-xs text-subtle">
        {pending ? <>Expires <Time iso={a.expires_at} /> · {a.required_approvals} approval required</> : a.executed_at ? <>Executed <Time iso={a.executed_at} /></> : null}
      </p>

      {a.approvals.length > 0 && (
        <ul className="mt-3 space-y-1.5" aria-label="Decisions">
          {a.approvals.map((p, i) => (
            <li key={i} className="flex items-start gap-2 rounded-lg bg-fg/[0.05] p-2.5 text-sm">
              {p.decision === 'approve' ? <CheckCheck className="mt-0.5 h-4 w-4 shrink-0 text-ok" aria-hidden /> : <Ban className="mt-0.5 h-4 w-4 shrink-0 text-sev-critical" aria-hidden />}
              <span><strong className="font-medium">{actorLabel(p.approver, s.userId)}</strong> {p.decision === 'approve' ? 'approved' : 'rejected'} · <Time iso={p.at} className="text-xs text-subtle" /><span className="block text-muted">“{p.reason}”</span></span>
            </li>
          ))}
        </ul>
      )}
      {a.parent_action_id && <p className="mt-2 text-xs text-subtle">Releases the isolation requested in <span className="font-mono text-cyan-text">{a.parent_action_id}</span>.</p>}
      {trail.length > 0 && <ActionTrail steps={trail} />}
      {rel === 'available' && (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <Button variant="outline" onClick={() => setReleasing(true)} disabled={!s.can('proposeAction')}><LockOpen className="h-4 w-4" aria-hidden /> Release host</Button>
          <p className="text-xs text-subtle">{s.can('proposeAction') ? 'Asks a different person to approve reconnecting this host.' : denyReason.proposeAction}</p>
        </div>
      )}
      {releasing && <ReleaseHostDialog a={a} onClose={() => setReleasing(false)} />}

      {dry && (
        <div className="mt-3 rounded-lg border border-cyan/30 bg-cyan/[0.06] p-3 text-sm" role="status">
          <p className="label-caps mb-1 text-cyan-text">Dry-run · nothing was changed</p>
          <p>{dry.expected_effect}</p>
          <p className="mt-1 text-xs text-muted">Target scope: {dry.target_scope}</p>
          {dry.warnings.map((w) => <p key={w} className="mt-1 text-xs text-warn">⚠ {w}</p>)}
        </div>
      )}

      {pending && (
        <div className="mt-4 border-t border-line/15 pt-4">
          {blocked && (
            <p role="note" className="mb-3 flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm">
              {mine ? <UserX className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden /> : <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />}
              <span><strong className="text-warn">{mine ? 'You can’t approve your own request.' : 'Approval not available.'}</strong> {blocked}{mine && !canApprove ? ` ${denyReason.approve}` : ''}</span>
            </p>
          )}
          <label htmlFor={`why-${a.id}`} className="mb-1.5 block text-xs font-medium text-muted">Decision rationale <span className="text-subtle">(required to reject)</span></label>
          <Textarea id={`why-${a.id}`} value={reason} onChange={(e) => setReason(e.target.value)} disabled={!!blocked} placeholder="Why is this safe / not safe to execute?" className="min-h-[64px]" />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <HoldButton onConfirm={() => void decide('approve')} disabled={!!blocked} busy={m.decide.isPending}>
              <CheckCheck className="h-4 w-4" aria-hidden /> Hold to approve
            </HoldButton>
            <Button variant="outline" size="lg" disabled={!!blocked || !reason.trim()} onClick={() => void decide('reject')}>
              <Ban className="h-4 w-4" aria-hidden /> Reject
            </Button>
            <Button variant="ghost" onClick={() => void dryRun()} disabled={!s.can('proposeAction')} loading={m.dryRun.isPending}>
              <FlaskConical className="h-4 w-4" aria-hidden /> Dry-run
            </Button>
          </div>
        </div>
      )}
      {a.status === 'approved' && (
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-line/15 pt-4">
          <HoldButton variant="primary" onConfirm={() => void execute()} disabled={!canApprove} busy={m.execute.isPending}>
            <Play className="h-4 w-4" aria-hidden /> Hold to execute
          </HoldButton>
          <p className="text-xs text-subtle">The server re-verifies approval and policy before anything runs.</p>
        </div>
      )}
      {dialog}
    </article>
  );
}

export function AutomationPage() {
  const q = useActionRequests();
  const rows = q.data ?? [];
  const pending = rows.filter((r) => r.status === 'pending_approval');
  const approved = rows.filter((r) => r.status === 'approved');
  const history = rows.filter((r) => !['pending_approval', 'approved'].includes(r.status));
  return (
    <>
      <PageHeader eyebrow="Automation" title="Approval queue" subtitle="Recommendations are proposals, not actions. Disruptive actions need a different human to approve, and the server re-checks policy before executing." />
      {q.isLoading ? <LoadingRows /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <Tabs defaultValue="queue">
          <TabsList aria-label="Automation views">
            <TabsTrigger value="queue">Needs a decision ({pending.length + approved.length})</TabsTrigger>
            <TabsTrigger value="history">History ({history.length})</TabsTrigger>
            <TabsTrigger value="playbooks">Playbooks <span className="rounded bg-fg/10 px-1.5 text-[10px] uppercase">Soon</span></TabsTrigger>
          </TabsList>
          <TabsContent value="queue" className="space-y-4 pt-5 outline-none">
            {[...pending, ...approved].length === 0 ? <div className="glass"><EmptyState icon={Workflow} title="Nothing waiting on you">When an analyst or the AI proposes a response action, it appears here for approval.</EmptyState></div> : [...pending, ...approved].map((a) => <ApprovalCard key={a.id} a={a} all={rows} />)}
          </TabsContent>
          <TabsContent value="history" className="space-y-4 pt-5 outline-none">
            {history.length === 0 ? <div className="glass"><EmptyState title="No history yet" /></div> : history.map((a) => <ApprovalCard key={a.id} a={a} all={rows} />)}
          </TabsContent>
          <TabsContent value="playbooks" className="pt-5 outline-none">
            <div className="glass"><EmptyState icon={Workflow} title="Playbooks are coming soon" action={<Link to="/automation" className="inline-flex items-center gap-1 text-sm text-cyan-text"><ArrowUpRight className="h-3.5 w-3.5" aria-hidden />Approved action catalog is fixed in Phase 1</Link>}>Phase 1 supports isolate host, disable account, block IP, reset credentials and create ticket through a simulated connector.</EmptyState></div>
          </TabsContent>
        </Tabs>
      )}
    </>
  );
}
