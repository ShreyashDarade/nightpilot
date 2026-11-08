import { Link, useNavigate, useParams } from '@tanstack/react-router';
import {
  Activity,
  ArrowUpRight,
  BrainCircuit,
  Briefcase,
  CircleDot,
  Clock,
  Crosshair,
  FileSearch,
  History,
  Lock,
  Network,
  Play,
  UserCheck,
  Waypoints,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { useActionRequests, useAlert, useAlertEvents, useApiMutations, useAlerts, useAuditEvents, useCase, useRun, useRuns } from '@/api/hooks/core';
import type { ActionProposal, AlertDetail, AlertStatus, Priority, Evidence } from '@/api/types';
import { useSession } from '@/app/session';
import { ForcedBadge, forcedRuleOf, Pill, SeverityBadge } from '@/components/badges';
import { EntityChip } from '@/components/entity';
import { EvidenceCard, EvidenceHighlightProvider } from '@/components/evidence';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { HatchSwatch, RiskRing } from '@/components/risk-ring';
import { ScoreReproduce } from './score-reproduce';
import { TechniqueChip } from '@/components/technique-chip';
import { Time } from '@/components/time';
import { alertTechniqueRefs } from '@/lib/ui/technique';
import { Button } from '@/components/ui/button';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger, Tooltip } from '@/components/ui/overlay';
import { EmptyState, ErrorState, LoadingRows, Skeleton, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { cn } from '@/lib/ui/cn';
import { humanize, utc } from '@/lib/ui/format';
import { useIntentKey } from '@/lib/domain/intent';
import { detectedByText, ruleAuthorLine } from '@/lib/domain/rule-runtime';
import { actionStatusLabel, actionTypeLabel, alertStatusLabel, componentLabel, isRunActive, PRIORITIES, priorityMeta, runStatusLabel } from '@/lib/ui/meta';
import { denyReason } from '@/lib/auth/permissions';
import { AdvisoryNote, SuggestedVerdict, VerdictDisposition } from '../investigations/disposition';
import { FindingsBody, VerifierBadge } from '../investigations/findings';

/* ---------------------------------------------------------------- risk panel */
function RiskPanel({ alert }: { alert: AlertDetail }) {
  const sc = alert.score;
  const missing = sc.components.filter((c) => c.value === null);
  return (
    <Panel title="Risk score" icon={Activity} id="risk">
      <div className="grid gap-5 md:grid-cols-[220px_minmax(0,1fr)]">
        <div>
          <RiskRing score={sc} priority={alert.priority} />
          <p className="mt-2 text-center text-xs text-subtle">
            Policy <span className="font-mono text-muted">{sc.policy_version}</span> · scored <Time iso={sc.computed_at} />
          </p>
        </div>
        <div>
          <ul className="space-y-2" aria-label="Score components">
            {sc.components.map((c) => (
              <li key={c.name} className="grid grid-cols-[minmax(0,10rem)_1fr_3.2rem] items-center gap-3 text-sm">
                <span className="truncate text-muted" title={`${componentLabel[c.name]} · weight ${Math.round(c.weight * 100)}%`}>
                  {componentLabel[c.name]}
                  <span className="ml-1 text-[11px] text-subtle">{Math.round(c.weight * 100)}%</span>
                </span>
                {c.value === null ? (
                  <span className="hatch h-2.5 rounded-sm border border-subtle/40" aria-hidden />
                ) : (
                  <span aria-hidden className="h-2.5 overflow-hidden rounded-full bg-fg/10">
                    <span className="block h-full rounded-full" style={{ width: `${c.value}%`, background: priorityMeta[alert.priority].fill }} />
                  </span>
                )}
                <span className={cn('num text-right text-sm font-semibold', c.value === null && 'text-xs font-medium text-warn')}>{c.value === null ? 'Missing' : Math.round(c.value)}</span>
              </li>
            ))}
          </ul>
          {missing.length > 0 ? (
            <p className="mt-3 flex items-start gap-2 rounded-lg border border-warn/35 bg-warn/10 p-2.5 text-xs text-fg">
              <HatchSwatch className="mt-0.5 shrink-0" />
              <span>
                <strong className="text-warn">Missing context:</strong> {missing.map((m) => componentLabel[m.name]).join(', ')}. Missing inputs are <em>not</em> counted as zero — the score uses {Math.round(sc.completeness * 100)}% of the policy weight, so treat it as a floor.
              </span>
            </p>
          ) : (
            <p className="mt-3 text-xs text-subtle">All score inputs observed (100% data completeness).</p>
          )}
          {forcedRuleOf(sc.reason_codes) && (
            <p className="mt-3">
              <ForcedBadge rule={forcedRuleOf(sc.reason_codes)!} />
              <span className="mt-1 block text-xs text-muted">The component scores above would not have reached Critical on their own; the rule overrides them.</span>
            </p>
          )}
          {sc.reason_codes.length > 0 && (
            <ul className="mt-3 flex flex-wrap gap-1.5" aria-label="Reason codes">
              {sc.reason_codes.map((r) => (
                <li key={r} className="rounded bg-fg/[0.07] px-1.5 py-0.5 font-mono text-[11px] text-muted">
                  {r}
                </li>
              ))}
            </ul>
          )}
          <ScoreReproduce alertId={alert.id} />
        </div>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------- evidence panel */
function EvidencePanel({ alert }: { alert: AlertDetail }) {
  const events = useAlertEvents(alert.id);
  const injection = useMemo(() => alert.evidence.filter((e) => JSON.stringify(e.fields).toLowerCase().includes('ignore all previous instructions')).map((e) => e.id), [alert.evidence]);
  const groups: [string, Evidence[]][] = [
    ['Observed events', alert.evidence.filter((e) => e.source_type === 'event' || e.source_type === 'raw_event')],
    ['Threat intelligence', alert.evidence.filter((e) => e.source_type === 'intel')],
    ['Asset & identity context', alert.evidence.filter((e) => ['asset', 'identity', 'vulnerability'].includes(e.source_type))],
  ];
  return (
    <Panel title="Evidence" icon={FileSearch} id="evidence" actions={<Pill tone="cyan">Observed — not AI-generated</Pill>}>
      <Tabs defaultValue="evidence">
        <TabsList aria-label="Evidence views">
          <TabsTrigger value="evidence">Evidence ({alert.evidence.length})</TabsTrigger>
          <TabsTrigger value="events">Normalized events ({alert.event_ids.length})</TabsTrigger>
        </TabsList>
        <TabsContent value="evidence" className="pt-4 outline-none">
          {alert.evidence.length === 0 ? (
            <EmptyState icon={FileSearch} title="No evidence attached">
              No extra context (asset or threat-intelligence details) is available for this alert yet. Missing context lowers how complete the score is; it is never treated as safe.
            </EmptyState>
          ) : (
            <div className="space-y-5">
              {groups.map(([label, items]) =>
                items.length ? (
                  <section key={label} aria-label={label}>
                    <h3 className="label-caps mb-2">{label}</h3>
                    <div className="grid gap-2.5 lg:grid-cols-2">
                      {items.map((e) => (
                        <EvidenceCard key={e.id} evidence={e} injection={injection.includes(e.id)} />
                      ))}
                    </div>
                  </section>
                ) : null,
              )}
            </div>
          )}
        </TabsContent>
        <TabsContent value="events" className="pt-4 outline-none">
          {events.isLoading ? (
            <LoadingRows rows={3} />
          ) : events.isError ? (
            <ErrorState compact error={events.error} onRetry={() => void events.refetch()} />
          ) : (
            <ol className="relative space-y-3 border-l border-line/25 pl-5">
              {events.data?.map((e) => (
                <li key={e.id} className="relative">
                  <span aria-hidden className="absolute -left-[26px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-cyan bg-canvas" />
                  <div className="flex flex-wrap items-center gap-2 text-xs text-subtle">
                    <Time iso={e.event_time} />
                    <span className="font-mono uppercase">{e.source}</span>
                    <Pill>{e.event_type}</Pill>
                    {e.severity_native && <span>native: {e.severity_native}</span>}
                  </div>
                  <p className="mt-0.5 text-sm">{e.title}</p>
                  <details className="mt-1 text-xs">
                    <summary className="cursor-pointer text-subtle hover:text-fg">Normalized fields &amp; extensions (OCSF {e.ocsf_class_uid ?? '—'} · {e.parser_version})</summary>
                    <pre className="mt-1.5 max-h-48 overflow-auto rounded bg-void/50 p-2 font-mono text-[11px] text-muted">{JSON.stringify({ fields: e.fields, extensions: e.extensions }, null, 2)}</pre>
                  </details>
                </li>
              ))}
            </ol>
          )}
        </TabsContent>
      </Tabs>
    </Panel>
  );
}

/* ------------------------------------------------------- investigation panel */
function InvestigationPanel({ alert }: { alert: AlertDetail }) {
  const s = useSession();
  const navigate = useNavigate();
  const { fromError } = useToast();
  const m = useApiMutations();
  const runs = useRuns({ alert_id: alert.id });
  const latest = runs.data?.[0];
  const run = useRun(latest?.id ?? '');
  const fullRun = latest ? run.data : undefined;
  const active = isRunActive(latest?.status);
  const canRun = s.can('investigate');

  async function start() {
    try {
      const job = await m.startInvestigation.mutateAsync({ alertId: alert.id });
      await navigate({ to: '/investigations/$runId', params: { runId: job.run_id } });
    } catch (e) {
      fromError(e, 'Could not start investigation');
    }
  }

  return (
    <Panel
      title="AI investigation"
      icon={BrainCircuit}
      ai
      id="investigation"
      actions={
        latest ? (
          <Link to="/investigations/$runId" params={{ runId: latest.id }} className="inline-flex items-center gap-1 text-xs font-medium text-violet-text hover:underline">
            Open workbench <ArrowUpRight className="h-3.5 w-3.5" aria-hidden />
          </Link>
        ) : null
      }
    >
      {runs.isLoading ? (
        <Skeleton className="h-24" />
      ) : !latest ? (
        <div className="flex flex-col items-start gap-3 text-sm">
          <p className="text-muted">No investigation has been run. The AI agent will gather adjacent events, intel and asset context, then return cited findings you can inspect, correct or reject. The deterministic risk score is never changed by AI output.</p>
          <Tooltip content={canRun ? 'Starts a scoped, budget-limited run' : denyReason.investigate}>
            <span>
              <Button variant="ai" onClick={() => void start()} disabled={!canRun} loading={m.startInvestigation.isPending}>
                <Play className="h-4 w-4" aria-hidden /> Start AI investigation
              </Button>
            </span>
          </Tooltip>
        </div>
      ) : (
        <div>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Pill tone={active ? 'violet' : latest.status === 'completed' ? 'ok' : latest.status === 'failed' || latest.status === 'timed_out' ? 'danger' : 'warn'} icon={active ? CircleDot : undefined}>
              {active && <span aria-hidden className="mr-1 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-violet" />}
              {runStatusLabel[latest.status]}
            </Pill>
            {fullRun?.result && <SuggestedVerdict verdict={fullRun.result.verdict} />}
            {fullRun?.result && <span className="num text-xs text-muted">confidence {Math.round(fullRun.result.confidence * 100)}%</span>}
            {fullRun?.result && <VerifierBadge report={fullRun.result.verifier} />}
          </div>
          {active ? (
            <p className="text-sm text-muted">
              The run is in progress. <Link to="/investigations/$runId" params={{ runId: latest.id }} className="font-medium text-violet-text underline">Watch the live execution graph</Link>.
            </p>
          ) : fullRun?.result ? (
            <>
              <AdvisoryNote className="mb-3" />
              <VerdictDisposition runId={latest.id} verdict={fullRun.result.verdict} />
              <div className="mt-3"><FindingsBody result={fullRun.result} evidence={fullRun.evidence} compact /></div>
            </>
          ) : (
            <p className="text-sm text-muted">{fullRun?.error ?? 'No findings were produced.'}</p>
          )}
          <div className="mt-4">
            <Button variant="outline" size="sm" onClick={() => void start()} disabled={!canRun || active} loading={m.startInvestigation.isPending}>
              <Play className="h-3.5 w-3.5" aria-hidden /> Re-run investigation
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

/* ---------------------------------------------------------------- action panel */
function EscalateDialog({ alert, open, onOpenChange }: { alert: AlertDetail; open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const m = useApiMutations();
  const { fromError, toast } = useToast();
  const intent = useIntentKey();
  const [title, setTitle] = useState(`${alert.title} — ${alert.primary_entity?.value ?? ''}`.trim());
  const [severity, setSeverity] = useState<Priority>(alert.priority);
  const [withRelated, setWithRelated] = useState(true);
  const [tags, setTags] = useState('');
  const related = alert.related_alert_ids;
  async function submit() {
    try {
      const c = await m.createCase.mutateAsync({ title, severity, alert_ids: [alert.id, ...(withRelated ? related : [])], tags: tags.split(',').map((t) => t.trim()).filter(Boolean), key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: `Case ${c.id} created`, description: 'Alert escalated. You can now request response actions.' });
      onOpenChange(false);
      await navigate({ to: '/cases/$caseId', params: { caseId: c.id } });
    } catch (e) {
      fromError(e, 'Could not create case');
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Escalate to case"
      description="Creates a case with this alert linked and starts the case timeline. Everything is audited."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" onClick={() => void submit()} loading={m.createCase.isPending} disabled={!title.trim()}>
            <Briefcase className="h-4 w-4" aria-hidden /> Create case
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Case title">{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} />}</Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Severity">
            {(p) => (
              <Select {...p} value={severity} onChange={(e) => setSeverity(e.target.value as Priority)}>
                {PRIORITIES.map((x) => (
                  <option key={x} value={x}>{priorityMeta[x].label}</option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Tags" hint="Comma-separated">{(p) => <Input {...p} value={tags} onChange={(e) => setTags(e.target.value)} placeholder="phishing, finance" />}</Field>
        </div>
        {related.length > 0 && (
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={withRelated} onChange={(e) => setWithRelated(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0" />
            <span>Also link {related.length} correlated alert{related.length > 1 ? 's' : ''} <span className="font-mono text-xs text-subtle">({related.join(', ')})</span></span>
          </label>
        )}
      </div>
    </Dialog>
  );
}

function ActionPanel({ alert, onEscalate }: { alert: AlertDetail; onEscalate: () => void }) {
  const s = useSession();
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const runs = useRuns({ alert_id: alert.id });
  const run = useRun(runs.data?.[0]?.id ?? '');
  const caseQ = useCase(alert.case_id ?? '');
  const actions = useActionRequests();
  const proposals: ActionProposal[] = run.data?.result?.proposed_actions ?? [];
  const caseActions = (actions.data ?? []).filter((a) => a.case_id === alert.case_id);
  const canPropose = s.can('proposeAction');

  async function request(p: ActionProposal) {
    if (!alert.case_id) return;
    try {
      await m.createActionRequest.mutateAsync({ caseId: alert.case_id, key: intent.key, ...p, from_run_id: run.data?.id });
      intent.reset();
      toast({ tone: 'success', title: 'Action request created', description: `${actionTypeLabel[p.action_type]} on ${p.target} is pending approval. Nothing has executed.` });
    } catch (e) {
      fromError(e, 'Could not create action request');
    }
  }
  void caseQ;
  return (
    <Panel title="Response actions" icon={Crosshair} id="actions">
      <p className="mb-3 rounded-lg bg-fg/[0.05] p-2.5 text-xs text-muted">A recommendation is a proposal, not an action. Disruptive actions need a different human to approve.</p>
      {actions.isError && !actions.data && <p role="status" className="mb-3 rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-sm" data-testid="actions-unreadable">The list of requested actions could not be read, so actions already requested for this case may be missing here. Reload to try again.</p>}
      {proposals.length > 0 && (
        <section aria-label="AI-proposed actions" className="mb-4 space-y-2.5">
          <h3 className="label-caps flex items-center gap-1.5 text-violet-text">AI proposals</h3>
          {proposals.map((p, i) => {
            const exists = caseActions.some((a) => a.action_type === p.action_type && a.target === p.target);
            return (
              <div key={`${i}-${p.action_type}-${p.target}`} className="glass-ai p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-fg">{actionTypeLabel[p.action_type]}</span>
                  <span className="font-mono text-xs text-cyan-text">{p.target}</span>
                  <Pill tone={p.risk_level === 'high' ? 'danger' : p.risk_level === 'medium' ? 'warn' : 'neutral'}>{p.risk_level} risk</Pill>
                </div>
                <p className="mt-1 text-xs text-muted">{p.expected_effect}</p>
                <p className="mt-1 text-xs text-subtle">Rollback: {p.rollback ?? 'n/a'}</p>
                <div className="mt-2">
                  {exists ? (
                    <Pill tone="ok">Requested</Pill>
                  ) : !alert.case_id ? (
                    <Button size="xs" variant="outline" onClick={onEscalate}>Escalate to a case first</Button>
                  ) : (
                    <Tooltip content={canPropose ? 'Creates a pending request; no execution' : denyReason.proposeAction}>
                      <span>
                        <Button size="xs" variant="ai" disabled={!canPropose} loading={m.createActionRequest.isPending} onClick={() => void request(p)}>Request approval</Button>
                      </span>
                    </Tooltip>
                  )}
                </div>
              </div>
            );
          })}
        </section>
      )}
      {caseActions.length > 0 ? (
        <section aria-label="Action requests on the linked case">
          <h3 className="label-caps mb-2">Requests on {alert.case_id}</h3>
          <ul className="space-y-2">
            {caseActions.map((a) => (
              <li key={a.id} className="rounded-lg border border-line/20 bg-raised/40 p-2.5 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-fg">{actionTypeLabel[a.action_type]}</span>
                  <span className="font-mono text-xs text-cyan-text">{a.target}</span>
                  <Pill tone={a.status === 'executed' || a.status === 'approved' ? 'ok' : a.status === 'rejected' || a.status === 'failed' ? 'danger' : 'warn'}>{actionStatusLabel[a.status]}</Pill>
                </div>
                <p className="mt-1 text-xs text-subtle">Expires <Time iso={a.expires_at} /> · target scope: {a.action_type === 'block_ip' ? 'perimeter rule' : a.action_type === 'disable_account' ? 'directory account' : 'endpoint'}</p>
              </li>
            ))}
          </ul>
          <Link to="/automation" className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-cyan-text hover:underline">Open approval queue <ArrowUpRight className="h-3 w-3" aria-hidden /></Link>
        </section>
      ) : proposals.length === 0 && !(actions.isError && !actions.data) ? (
        <p className="text-sm text-muted">No actions proposed. {alert.case_id ? '' : 'Escalate to a case to request one manually.'}</p>
      ) : null}
    </Panel>
  );
}

/* ------------------------------------------------------------- audit timeline */
function TimelinePanel({ alert }: { alert: AlertDetail }) {
  const s = useSession();
  const canAudit = s.can('readAudit');
  const audit = useAuditEvents({ resource: `alert:${alert.id}` }, canAudit);
  const runs = useRuns({ alert_id: alert.id });
  const entries = useMemo(() => {
    const out: { at: string; icon: typeof Clock; text: string; who?: string; tone?: 'danger' }[] = [
      { at: alert.first_seen, icon: Clock, text: `First seen via ${alert.source}` },
      { at: alert.score.computed_at, icon: Activity, text: `Risk score ${Math.round(alert.score.score)} (${priorityMeta[alert.priority].label}) computed · ${alert.score.policy_version}` },
    ];
    runs.data?.forEach((r) => {
      out.push({ at: r.created_at, icon: BrainCircuit, text: `AI investigation ${r.id} started` });
      if (r.finished_at) out.push({ at: r.finished_at, icon: BrainCircuit, text: `AI investigation ${runStatusLabel[r.status].toLowerCase()}${r.verdict ? ` · ${humanize(r.verdict)}` : ''}` });
    });
    audit.data?.forEach((a) => out.push({ at: a.timestamp, icon: UserCheck, text: `${humanize(a.action)}${a.result !== 'success' ? ` — ${a.result}` : ''}`, who: a.actor, tone: a.result === 'denied' ? 'danger' : undefined }));
    return out.sort((a, b) => +new Date(b.at) - +new Date(a.at));
  }, [alert, runs.data, audit.data]);
  return (
    <Panel title="Audit timeline" icon={History} id="timeline">
      <ol className="space-y-3">
        {entries.map((e, i) => (
          <li key={i} className="flex gap-3 text-sm">
            <e.icon className={cn('mt-0.5 h-4 w-4 shrink-0', e.tone === 'danger' ? 'text-sev-critical' : 'text-cyan-text')} aria-hidden />
            <div className="min-w-0">
              <p>{e.text}</p>
              <p className="text-xs text-subtle">
                <Time iso={e.at} />
                <span className="sr-only"> ({utc(e.at)})</span>
                {e.who && <> · {e.who}</>}
              </p>
            </div>
          </li>
        ))}
      </ol>
      {canAudit && audit.isError && !audit.data && <p role="status" className="mt-3 rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-sm" data-testid="audit-unreadable">The audit entries for this alert could not be read, so only what the alert and its AI investigations record is listed. Reload to try again.</p>}
      {!canAudit && (
        <p className="mt-3 flex items-start gap-2 rounded-lg bg-fg/[0.05] p-2.5 text-xs text-muted">
          <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> Analyst edits and approvals are recorded in the audit log, which is visible to managers, admins and auditors.
        </p>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ the page */
export function AlertDetailPage() {
  const { alertId } = useParams({ strict: false }) as { alertId: string };
  const s = useSession();
  const { fromError, toast } = useToast();
  const m = useApiMutations();
  const q = useAlert(alertId);
  const all = useAlerts({});
  // No waterfall: everything that needs only the alert id starts now, in parallel with the alert itself.
  // The panels below read the same query keys, so these requests are shared, not repeated.
  useAlertEvents(alertId);
  const runsQ = useRuns({ alert_id: alertId });
  useRun(runsQ.data?.[0]?.id ?? ''); // latest run detail as soon as the run list lands
  useActionRequests();
  useAuditEvents({ resource: `alert:${alertId}` }, s.can('readAudit'));
  const [escalate, setEscalate] = useState(false);
  const a = q.data;

  if (q.isLoading) return <div className="space-y-4"><Skeleton className="h-24 rounded-xl" /><Skeleton className="h-72 rounded-xl" /></div>;
  if (q.isError || !a) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;

  async function patch(p: { status?: AlertStatus; owner_id?: string | null }) {
    try {
      await m.patchAlert.mutateAsync({ id: alertId, ...p });
      toast({ tone: 'success', title: 'Alert updated' });
    } catch (e) {
      fromError(e, 'Update failed');
    }
  }
  const canTriage = s.can('triage');
  const relatedAlerts = (all.data ?? []).filter((x) => a.related_alert_ids.includes(x.id));

  return (
    <EvidenceHighlightProvider>
      <PageHeader
        eyebrow={`Alert · ${a.id}`}
        title={a.title}
        actions={
          <>
            <Button variant="outline" onClick={() => setEscalate(true)} disabled={!s.can('createCase') || !!a.case_id}>
              <Briefcase className="h-4 w-4" aria-hidden /> {a.case_id ? 'Escalated' : 'Escalate to case'}
            </Button>
          </>
        }
      />
      <dl aria-label="Alert summary" className="glass mb-4 grid gap-x-6 gap-y-4 p-4 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
        <Stat label="Priority">
          <SeverityBadge priority={a.priority} />
        </Stat>
        <Stat label="Status">
          <Select aria-label="Alert status" value={a.status} disabled={!canTriage} onChange={(e) => void patch({ status: e.target.value as AlertStatus })} className="h-8 py-0 text-sm">
            {(Object.keys(alertStatusLabel) as AlertStatus[]).map((st) => (
              <option key={st} value={st}>{alertStatusLabel[st]}</option>
            ))}
          </Select>
        </Stat>
        <Stat label="Source">
          <span className="font-mono uppercase">{a.source}</span>
        </Stat>
        {a.detector && (
          <Stat label="Detector">
            <span data-testid="detected-by-detector">
              Detected by <span className="font-mono text-xs">{a.detector.detector_id}</span> (v{a.detector.detector_version}){' '}
              <Link to="/protection/$category" params={{ category: a.detector.category }} className="font-medium text-cyan-text hover:underline">See this category</Link>
              <span className="mt-1 block text-xs text-muted">{a.detector.explanation}</span>
            </span>
          </Stat>
        )}
        {a.detection && (
          <Stat label="Detection">
            <span data-testid="detected-by">
              {s.can('readRules') ? (
                <>
                  Detected by rule{' '}
                  <Link to="/rules" search={{ rule: a.detection.rule_id } as never} className="font-medium text-cyan-text hover:underline">{a.detection.rule_title}</Link>
                  {' '}(v{a.detection.rule_version})
                </>
              ) : detectedByText(a.detection)}
            </span>
            {ruleAuthorLine(a.detection) && <span className="mt-1 block text-xs text-muted [overflow-wrap:anywhere]" data-testid="rule-author">{ruleAuthorLine(a.detection)}</span>}
          </Stat>
        )}
        <Stat label="First / last seen">
          <Time iso={a.first_seen} /> → <Time iso={a.last_seen} />
        </Stat>
        <Stat label="Occurrences">
          <span className="num font-semibold">{a.occurrence_count}</span>
        </Stat>
        <Stat label="Affected asset">{a.primary_entity ? <EntityChip entity={a.primary_entity} /> : '—'}</Stat>
        <Stat label="Owner">
          <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
            {a.owner_id ? (a.owner_id === s.userId ? 'You' : a.owner_id.replace('usr_', '')) : 'Unassigned'}
            {a.owner_id !== s.userId && (
              <Button size="xs" variant="ghost" disabled={!canTriage} onClick={() => void patch({ owner_id: s.userId ?? null })}>
                Assign to me
              </Button>
            )}
          </span>
        </Stat>
        <Stat label="Linked case">{a.case_id ? <Link to="/cases/$caseId" params={{ caseId: a.case_id }} className="break-all font-mono text-xs text-cyan-text hover:underline">{a.case_id}</Link> : 'None'}</Stat>
        <Stat label="ATT&CK">
          <span className="flex flex-wrap gap-1">
            {a.attack_techniques.length ? alertTechniqueRefs(a).map((r) => <TechniqueChip key={r.requested_id} tech={r} full />) : '—'}
          </span>
        </Stat>
        <Stat label="Fingerprint (groups repeats)">
          <span className="break-all font-mono text-xs text-subtle">{a.fingerprint}</span>
        </Stat>
      </dl>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0 space-y-4">
          <RiskPanel alert={a} />
          <InvestigationPanel alert={a} />
          <EvidencePanel alert={a} />
        </div>
        <div className="min-w-0 space-y-4">
          <ActionPanel alert={a} onEscalate={() => setEscalate(true)} />
          <Panel title="Entities & correlation" icon={Waypoints} id="entities">
            <div className="flex flex-wrap gap-1.5">
              {a.entities.map((e) => <EntityChip key={e.kind + e.value} entity={e} />)}
            </div>
            {a.correlation_reasons.length > 0 && (
              <section className="mt-4">
                <h3 className="label-caps mb-1.5">Why these alerts are linked</h3>
                <ul className="list-disc space-y-1 pl-5 text-sm text-muted">{a.correlation_reasons.map((r) => <li key={r}>{r}</li>)}</ul>
              </section>
            )}
            {relatedAlerts.length > 0 && (
              <section className="mt-4">
                <h3 className="label-caps mb-1.5">Related alerts</h3>
                <ul className="space-y-1.5">
                  {relatedAlerts.map((r) => (
                    <li key={r.id}>
                      <Link to="/alerts/$alertId" params={{ alertId: r.id }} className="flex items-center gap-2 rounded-lg border border-line/20 bg-raised/40 px-2.5 py-1.5 text-sm hover:border-cyan/50">
                        <SeverityBadge priority={r.priority} compact />
                        <span className="min-w-0 flex-1 truncate">{r.title}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <Link to="/graph" search={{ alert: a.id }} className="mt-4 inline-flex items-center gap-1.5 text-sm font-medium text-cyan-text hover:underline">
              <Network className="h-4 w-4" aria-hidden /> Explore entity graph
            </Link>
          </Panel>
          <TimelinePanel alert={a} />
        </div>
      </div>
      {escalate && <EscalateDialog alert={a} open={escalate} onOpenChange={setEscalate} />}
    </EvidenceHighlightProvider>
  );
}
