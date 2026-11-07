import { Check, PencilLine, ShieldAlert, X } from 'lucide-react';
import { useState } from 'react';
import { useApiMutations } from '@/api/hooks/core';
import type { FeedbackRating, Verdict } from '@/api/types';
import { useSession } from '@/app/session';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/feedback';
import { Field, Select, Textarea } from '@/components/ui/form';
import { Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { denyReason } from '@/lib/auth/permissions';
import { VerdictPill, verdictLabel } from './findings';

/** AI verdicts are advisory (AISettings.ai_verdicts_advisory): a suggestion until an analyst records a disposition. */
export function AdvisoryNote({ className }: { className?: string }) {
  return (
    <p role="note" className={cn('flex items-start gap-2 rounded-lg border border-violet/30 bg-violet/[0.07] px-3 py-2 text-xs text-muted', className)}>
      <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-violet-text" aria-hidden />
      <span><strong className="text-fg">AI verdicts are advisory — an analyst disposition is required.</strong> Priority comes from the deterministic score and forced rules; nothing AI-derived closes, suppresses or de-escalates an alert.</span>
    </p>
  );
}

/** The model's verdict, worded as a suggestion. */
export const SuggestedVerdict = ({ verdict }: { verdict: Verdict }) => (
  <span className="inline-flex items-center gap-1.5 text-xs text-muted">
    AI suggests <VerdictPill verdict={verdict} />
  </span>
);

type Disposition = 'accepted' | 'amended' | 'rejected';
const RATING: Record<Disposition, FeedbackRating> = { accepted: 'useful', amended: 'incomplete', rejected: 'incorrect' };
const VERDICTS = Object.keys(verdictLabel) as Verdict[];

/**
 * Accept / Amend / Reject, always visible next to an AI verdict. Recorded with the run (POST .../feedback) as the
 * analyst's disposition; it never changes the alert's status: closing or escalating stays a separate analyst action.
 */
export function VerdictDisposition({ runId, verdict }: { runId: string; verdict: Verdict }) {
  const s = useSession();
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [mode, setMode] = useState<Disposition | null>(null);
  const [amended, setAmended] = useState<Verdict>(verdict === 'true_positive' ? 'false_positive' : 'true_positive');
  const [note, setNote] = useState('');
  const [done, setDone] = useState<{ d: Disposition; v: Verdict } | null>(null);
  const can = s.can('investigate');

  async function record(d: Disposition) {
    const v = d === 'amended' ? amended : verdict;
    const categories = [`disposition:${d}`, ...(d === 'amended' ? [`verdict:${v}`] : []), ...(d === 'rejected' ? ['wrong verdict'] : [])];
    try {
      await m.feedback.mutateAsync({ runId, rating: RATING[d], categories, note: note.trim() || undefined });
      setDone({ d, v });
      setMode(null);
      toast({ tone: 'success', title: `Disposition recorded: ${d}`, description: 'Stored with the run. The alert’s status is unchanged.' });
    } catch (e) {
      fromError(e, 'Could not record the disposition');
    }
  }

  const btn = (d: Disposition, label: string, Icon: typeof Check) => (
    <Tooltip content={can ? `${label} the AI’s suggested verdict` : denyReason.investigate}>
      <span>
        <Button size="xs" variant={mode === d || done?.d === d ? 'primary' : 'outline'} disabled={!can} aria-pressed={mode === d || done?.d === d}
          onClick={() => (d === 'accepted' ? void record('accepted') : setMode(mode === d ? null : d))} loading={m.feedback.isPending && (d === 'accepted' ? !mode : mode === d)}>
          <Icon className="h-3 w-3" aria-hidden /> {label}
        </Button>
      </span>
    </Tooltip>
  );

  return (
    <div className="rounded-lg border border-line/20 p-3" role="group" aria-label="Analyst disposition">
      <div className="flex flex-wrap items-center gap-2">
        <span className="label-caps mr-1">Your disposition</span>
        {btn('accepted', 'Accept', Check)}
        {btn('amended', 'Amend', PencilLine)}
        {btn('rejected', 'Reject', X)}
        <span className="text-xs text-subtle">
          {done ? <>Recorded: <strong className="text-fg">{done.d}</strong>{done.d === 'amended' && <> to {verdictLabel[done.v]}</>}</> : 'Required before acting on this verdict.'}
        </span>
      </div>
      {mode === 'amended' && (
        <div className="mt-3 grid gap-3 sm:grid-cols-[14rem_minmax(0,1fr)]">
          <Field label="Your verdict">{(p) => <Select {...p} value={amended} onChange={(e) => setAmended(e.target.value as Verdict)}>{VERDICTS.filter((v) => v !== verdict).map((v) => <option key={v} value={v}>{verdictLabel[v]}</option>)}</Select>}</Field>
          <Field label="Why (optional)">{(p) => <Textarea {...p} value={note} onChange={(e) => setNote(e.target.value)} className="min-h-[60px]" />}</Field>
          <Button size="sm" variant="primary" className="sm:col-start-2 sm:justify-self-start" onClick={() => void record('amended')} loading={m.feedback.isPending}>Record amended verdict</Button>
        </div>
      )}
      {mode === 'rejected' && (
        <div className="mt-3 space-y-2">
          <Field label="Why is the verdict wrong? (optional)">{(p) => <Textarea {...p} value={note} onChange={(e) => setNote(e.target.value)} className="min-h-[60px]" />}</Field>
          <Button size="sm" variant="primary" onClick={() => void record('rejected')} loading={m.feedback.isPending}>Record rejection</Button>
        </div>
      )}
      <p className="mt-2 text-[11px] text-subtle">Recording a disposition never closes, suppresses or de-escalates the alert. Change its status from the alert itself.</p>
    </div>
  );
}
