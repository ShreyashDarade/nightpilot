import { Link, useParams } from '@tanstack/react-router';
import { AlertOctagon, ArrowUpRight, BrainCircuit, CheckCircle2, Cpu, FileSearch, Loader2, MessageSquareWarning, OctagonX, Radio, ScrollText, ThumbsDown, ThumbsUp } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useAlerts, useApiMutations, useRun } from '@/api/hooks/core';
import type { AIProviderId, Evidence, FeedbackRating, RunStep } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { EvidenceCard, EvidenceHighlightProvider } from '@/components/evidence';
import { PageHeader, Panel } from '@/components/panel';
import { ModelChip } from '@/components/model-chip';
import { costDisplay, costLabel, providerLabel, runModel } from '@/lib/domain/ai-format';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, Skeleton, useToast } from '@/components/ui/feedback';
import { Textarea } from '@/components/ui/form';
import { Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { durationShort } from '@/lib/ui/format';
import { actionTypeLabel, GRAPH_NODES, isRunActive, runStatusLabel } from '@/lib/ui/meta';
import { denyReason } from '@/lib/auth/permissions';
import { ExecutionGraph } from './execution-graph';
import { AdvisoryNote, SuggestedVerdict, VerdictDisposition } from './disposition';
import { ClaimRow, FindingsBody, VerifierBadge } from './findings';
import { isTerminal, useRunStream } from './use-run-stream';

const FEEDBACK: { rating: FeedbackRating; label: string; icon: typeof ThumbsUp }[] = [
  { rating: 'useful', label: 'Useful', icon: ThumbsUp },
  { rating: 'incorrect', label: 'Incorrect', icon: ThumbsDown },
  { rating: 'incomplete', label: 'Incomplete', icon: MessageSquareWarning },
  { rating: 'unsafe', label: 'Unsafe', icon: OctagonX },
];
const CATEGORIES = ['wrong verdict', 'bad citation', 'missed evidence', 'unsupported claim', 'policy concern'];

function FeedbackPanel({ runId, disabled }: { runId: string; disabled: boolean }) {
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [rating, setRating] = useState<FeedbackRating | null>(null);
  const [cats, setCats] = useState<string[]>([]);
  const [note, setNote] = useState('');
  const [sent, setSent] = useState(false);
  async function send() {
    if (!rating) return;
    try {
      await m.feedback.mutateAsync({ runId, rating, categories: cats, note: note || undefined });
      setSent(true);
      toast({ tone: 'success', title: 'Feedback recorded', description: 'Your correction is stored with the run and used in evaluation.' });
    } catch (e) {
      fromError(e, 'Could not send feedback');
    }
  }
  return (
    <Panel title="Review this AI output" icon={ThumbsUp} id="feedback">
      <p className="mb-3 text-xs text-muted">Inspect, correct or reject the findings. Your decision never silently overwrites the deterministic score.</p>
      <div role="radiogroup" aria-label="Rating" className="flex flex-wrap gap-1.5">
        {FEEDBACK.map((f) => (
          <button
            key={f.rating}
            type="button"
            role="radio"
            aria-checked={rating === f.rating}
            disabled={disabled || sent}
            onClick={() => setRating(f.rating)}
            className={cn('inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm transition-colors disabled:opacity-50', rating === f.rating ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 bg-raised/40 hover:border-line/50')}
          >
            <f.icon className="h-3.5 w-3.5" aria-hidden /> {f.label}
          </button>
        ))}
      </div>
      {rating && rating !== 'useful' && (
        <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Categories">
          {CATEGORIES.map((c) => (
            <button key={c} type="button" aria-pressed={cats.includes(c)} onClick={() => setCats((x) => (x.includes(c) ? x.filter((y) => y !== c) : [...x, c]))} className={cn('rounded-full border px-2.5 py-1 text-xs', cats.includes(c) ? 'border-violet bg-violet/20 text-violet-text' : 'border-line/25 text-muted hover:text-fg')}>
              {c}
            </button>
          ))}
        </div>
      )}
      <Textarea aria-label="Note" placeholder="Optional note for the detection team…" className="mt-3" value={note} onChange={(e) => setNote(e.target.value)} disabled={disabled || sent} />
      <div className="mt-3 flex items-center gap-2">
        <Tooltip content={disabled ? denyReason.investigate : 'Send'}>
          <span>
            <Button variant="primary" size="sm" disabled={!rating || disabled || sent} loading={m.feedback.isPending} onClick={() => void send()}>
              Submit feedback
            </Button>
          </span>
        </Tooltip>
        {sent && (
          <span className="inline-flex items-center gap-1 text-sm text-ok">
            <CheckCircle2 className="h-4 w-4" aria-hidden /> Sent
          </span>
        )}
      </div>
    </Panel>
  );
}

function StepLog({ steps }: { steps: RunStep[] }) {
  const label = (n: string) => GRAPH_NODES.find((g) => g.id === n)?.label ?? n;
  return (
    <Panel title="Step log" icon={ScrollText} id="steps" bodyClassName="p-0">
      <ol className="divide-y divide-line/10">
        {steps.map((s) => (
          <li key={s.index} className="flex items-start gap-3 px-4 py-2.5 text-sm">
            <span className="num mt-0.5 w-5 text-right font-mono text-xs text-subtle">{s.index + 1}</span>
            <div className="min-w-0 flex-1">
              <p className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{label(s.node)}</span>
                {s.tool && <span className="rounded bg-fg/[0.07] px-1.5 font-mono text-xs">{s.tool}</span>}
                <Pill tone={s.status === 'ok' ? 'ok' : s.status === 'running' ? 'violet' : s.status === 'failed' ? 'danger' : 'warn'}>{s.status}</Pill>
              </p>
              {s.note && <p className="mt-0.5 text-xs text-muted">{s.note}</p>}
              {Object.keys(s.tool_args).length > 0 && <p className="mt-0.5 break-all font-mono text-[11px] text-subtle">{JSON.stringify(s.tool_args)}</p>}
            </div>
            <span className="num shrink-0 text-xs text-subtle">{s.finished_at ? durationShort((+new Date(s.finished_at) - +new Date(s.started_at)) / 1000) || '<1s' : '…'}</span>
          </li>
        ))}
        {steps.length === 0 && <li className="px-4 py-6 text-center text-sm text-subtle">Waiting for the first step…</li>}
      </ol>
    </Panel>
  );
}

export function WorkbenchPage() {
  const { runId } = useParams({ strict: false }) as { runId: string };
  const s = useSession();
  const { fromError, toast } = useToast();
  const m = useApiMutations();
  const q = useRun(runId);
  const alerts = useAlerts({});
  const run = q.data;
  const live = useRunStream(runId, !!run && isRunActive(run.status));

  // Merge the REST snapshot with streamed events (append-only, order-stable so E-numbers don't jump).
  const steps = useMemo(() => {
    const map = new Map<number, RunStep>();
    run?.steps.forEach((x) => map.set(x.index, x));
    live.steps.forEach((x) => map.set(x.index, x));
    return [...map.values()].sort((a, b) => a.index - b.index);
  }, [run?.steps, live.steps]);
  const evidence: Evidence[] = useMemo(() => {
    const out = [...(run?.evidence ?? [])];
    live.evidence.forEach((e) => !out.some((x) => x.id === e.id) && out.push(e));
    return out;
  }, [run?.evidence, live.evidence]);

  if (q.isLoading) return <div className="space-y-4"><Skeleton className="h-16 rounded-xl" /><Skeleton className="h-44 rounded-xl" /><Skeleton className="h-64 rounded-xl" /></div>;
  if (q.isError || !run) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;

  const status = isTerminal(run.status) ? run.status : (live.status ?? run.status);
  const result = run.result;
  const alert = alerts.data?.find((a) => a.id === run.alert_id);
  const flagged = result?.verifier?.injection_flags ?? [];
  const rm = runModel(run);
  // Warn only when a hosted provider actually failed; a purpose that is simply set to Deterministic gets a neutral note.
  const fellBack = rm.degraded;
  const builtIn = !fellBack && rm.provider === 'deterministic';
  const claims = result ? result.claims : live.claims;
  const running = isRunActive(status);

  async function cancel() {
    try {
      await m.cancelRun.mutateAsync(runId);
      toast({ tone: 'info', title: 'Run cancelled' });
    } catch (e) {
      fromError(e, 'Could not cancel the run');
    }
  }

  return (
    <EvidenceHighlightProvider>
      <PageHeader
        eyebrow={`Investigation · ${run.id}`}
        title={alert ? alert.title : `Investigation of ${run.alert_id}`}
        subtitle={
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <Link to="/alerts/$alertId" params={{ alertId: run.alert_id }} className="inline-flex items-center gap-1 text-cyan-text hover:underline">
              Alert {run.alert_id} <ArrowUpRight className="h-3.5 w-3.5" aria-hidden />
            </Link>
            <span>Template {run.template}</span>
            <span>
              Started <Time iso={run.created_at} />
            </span>
            <span className="font-mono text-xs">{run.prompt_version} · {run.retrieval_version}</span>
            {(() => {
              const sv = run.ai_selection?.settings_version;
              return <ModelChip label={rm.label} provider={rm.provider} degraded={rm.degraded} reason={rm.reason} note={[rm.requested ? `Requested ${rm.requested}` : null, sv != null ? `AI settings version ${sv}` : null].filter(Boolean).join(' · ') || undefined} />;
            })()}
          </span>
        }
        actions={
          <>
            <span role="status" aria-live="polite" className="inline-flex">
              <Pill tone={running ? 'violet' : status === 'completed' ? 'ok' : status === 'failed' || status === 'timed_out' ? 'danger' : 'warn'} className="px-3 py-1 text-sm">
                {running ? <Radio className="h-3.5 w-3.5 animate-pulse" aria-hidden /> : null}
                {runStatusLabel[status]}
              </Pill>
            </span>
            {running && (
              <Tooltip content={s.can('investigate') ? 'Stop this run' : denyReason.investigate}>
                <span>
                  <Button variant="outline" size="sm" onClick={() => void cancel()} disabled={!s.can('investigate')} loading={m.cancelRun.isPending}>
                    Cancel run
                  </Button>
                </span>
              </Tooltip>
            )}
          </>
        }
      />

      {fellBack && (
        <div role="status" className="mb-4 flex items-start gap-2 rounded-xl border border-warn/40 bg-warn/10 p-3 text-sm">
          <Cpu className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
          <p>
            <strong className="text-warn">Deterministic fallback.</strong> {rm.requested ? `The ${providerLabel[rm.requested as AIProviderId] ?? rm.requested} model call failed, so` : 'The hosted model was unavailable, so'} this run used a rule-based template instead of an LLM. Evidence and scoring are unaffected; narrative detail is limited.
          </p>
        </div>
      )}
      {builtIn && (
        <p role="status" className="mb-4 flex items-start gap-2 text-sm text-muted" data-testid="builtin-engine-note">
          <Cpu className="mt-0.5 h-4 w-4 shrink-0 text-subtle" aria-hidden />
          <span>
            <strong className="font-medium text-fg">Built-in deterministic engine.</strong> This run used the rule-based template; no hosted model was called. Evidence and scoring are unaffected.
          </span>
        </p>
      )}

      <Panel title="Execution graph" icon={BrainCircuit} id="graph" bodyClassName="p-1" actions={running ? <span className="inline-flex items-center gap-1.5 text-xs text-violet-text"><Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> {live.connected ? 'Live' : 'Connecting…'}</span> : <span className="text-xs text-subtle">Finished <Time iso={run.finished_at} /></span>}>
        <ExecutionGraph steps={steps} />
      </Panel>

      <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-4">
          <Panel
            title="Findings"
            icon={BrainCircuit}
            ai
            id="findings"
            actions={result ? <VerifierBadge report={result.verifier} /> : undefined}
          >
            {result ? (
              <>
                <AdvisoryNote className="mb-3" />
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <SuggestedVerdict verdict={result.verdict} />
                  <span className="num text-sm text-muted">
                    Confidence <strong className="text-fg">{Math.round(result.confidence * 100)}%</strong>
                  </span>
                  {result.attack_techniques.map((t, i) => <span key={`${i}-${t}`} className="rounded bg-fg/[0.07] px-1.5 font-mono text-xs">{t}</span>)}
                </div>
                {flagged.length > 0 && (
                  <div role="alert" className="mb-3 flex items-start gap-2 rounded-lg border border-sev-high/50 bg-sev-high/10 p-3 text-sm">
                    <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-sev-high" aria-hidden />
                    <p>
                      <strong className="text-sev-high">Prompt-injection attempt detected.</strong> Instruction-like text was found inside untrusted evidence ({flagged.length} item{flagged.length > 1 ? 's' : ''}). It was treated as data and did not influence the verdict. This run needs human review.
                      {result.verifier?.policy_violations.length ? <span className="mt-1 block font-mono text-xs text-muted">{result.verifier.policy_violations.join(', ')}</span> : null}
                    </p>
                  </div>
                )}
                <VerdictDisposition runId={run.id} verdict={result.verdict} />
                <div className="mt-4"><FindingsBody result={result} evidence={evidence} /></div>
                {result.likely_impact && (
                  <p className="mt-4 rounded-lg bg-void/30 p-2.5 text-sm"><span className="label-caps mr-2 text-violet-text">Likely impact</span>{result.likely_impact}</p>
                )}
                {result.proposed_actions.length > 0 && (
                  <section className="mt-4">
                    <h3 className="label-caps mb-1.5 text-violet-text">Proposed actions (recommendations only)</h3>
                    <ul className="space-y-1.5">
                      {result.proposed_actions.map((p, i) => (
                        <li key={`${i}-${p.action_type}-${p.target}`} className="flex flex-wrap items-center gap-2 rounded-lg border border-violet/25 bg-void/30 px-3 py-2 text-sm">
                          <span className="font-semibold text-fg">{actionTypeLabel[p.action_type]}</span>
                          <span className="font-mono text-xs text-cyan-text">{p.target}</span>
                          <Pill tone={p.risk_level === 'high' ? 'danger' : p.risk_level === 'medium' ? 'warn' : 'neutral'}>{p.risk_level} risk</Pill>
                          <span className="basis-full text-xs text-muted">{p.rationale}</span>
                        </li>
                      ))}
                    </ul>
                    <Link to="/alerts/$alertId" params={{ alertId: run.alert_id }} className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-cyan-text hover:underline">
                      Request approval from the alert <ArrowUpRight className="h-3 w-3" aria-hidden />
                    </Link>
                  </section>
                )}
              </>
            ) : running ? (
              <div aria-live="polite">
                <p className="mb-2 flex items-center gap-2 text-sm text-violet-text">
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Findings stream in as the agent synthesizes…
                </p>
                {claims.length > 0 ? (
                  <ol className="divide-y divide-violet/10">
                    {claims.map((c, i) => <ClaimRow key={`${i}-${c.text}`} claim={c} evidence={evidence} index={i} />)}
                  </ol>
                ) : (
                  <div className="space-y-2" aria-hidden>
                    <Skeleton className="h-4 w-11/12" />
                    <Skeleton className="h-4 w-9/12" />
                    <Skeleton className="h-4 w-10/12" />
                  </div>
                )}
              </div>
            ) : (
              <EmptyState icon={AlertOctagon} title={run.status === 'cancelled' ? 'Run cancelled' : 'No findings produced'}>
                {run.error ?? 'The run ended before a verified finding was produced. Evidence gathered so far remains available.'}
              </EmptyState>
            )}
          </Panel>
          <StepLog steps={steps} />
        </div>

        <div className="min-w-0 space-y-4">
          <Panel title={`Evidence (${evidence.length})`} icon={FileSearch} id="evidence" actions={<Pill tone="cyan">Observed</Pill>}>
            {evidence.length === 0 ? (
              <p className="text-sm text-subtle">Evidence appears here as tools return it. Hover a citation chip to highlight its card.</p>
            ) : (
              <div className="space-y-2.5">
                {evidence.map((e, i) => <EvidenceCard key={e.id} evidence={e} index={i} injection={flagged.includes(e.id) || e.fields && JSON.stringify(e.fields).toLowerCase().includes('ignore all previous instructions') && flagged.length > 0} />)}
              </div>
            )}
          </Panel>
          {run.usage.length > 0 && (
            <Panel title="Model usage" icon={Cpu} id="usage">
              <ul className="space-y-2 text-sm">
                {run.usage.map((u, i) => (
                  <li key={`${i}-${u.provider}/${u.model}`} className="flex items-center justify-between gap-2">
                    <span><span className="font-mono text-xs text-muted">{u.provider}/{u.model}</span>{u.degraded && <Pill tone="warn" className="ml-2">fallback</Pill>}</span>
                    <span className="num text-xs text-subtle">{u.input_tokens.toLocaleString()}↑ {u.output_tokens.toLocaleString()}↓ · {u.cost_usd == null || (u.cost_usd === 0 && run.ai_selection?.cost_complete === false && u.provider !== 'deterministic') ? 'unmetered' : costLabel(u.cost_usd)} · {u.latency_ms}ms</span>
                  </li>
                ))}
                <li className="flex justify-between border-t border-line/15 pt-2 text-xs text-muted">
                  <span>Total cost</span><span className="num font-medium text-fg" title={run.ai_selection?.cost_complete === false || run.usage.some((u) => u.cost_usd == null) ? 'Some calls used a model with an unknown price; capped by max output tokens' : undefined}>{costDisplay(run.usage.reduce((a, u) => a + (u.cost_usd ?? 0), 0), { complete: run.ai_selection?.cost_complete !== false && run.usage.every((u) => u.cost_usd != null), tokens: run.usage.reduce((a, u) => a + u.input_tokens + u.output_tokens, 0) })}</span>
                </li>
              </ul>
            </Panel>
          )}
          {result && <FeedbackPanel runId={run.id} disabled={!s.can('investigate')} />}
        </div>
      </div>
    </EvidenceHighlightProvider>
  );
}
