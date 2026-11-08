import { Link } from '@tanstack/react-router';
import { Bot, Copy, KeyRound, Plus, Radar, ScanSearch, ShieldCheck, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { useAgentMutations, useAgents, useAiAgentSafety, useFindings } from '@/api/hooks/detectors';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { denyReason } from '@/lib/auth/permissions';
import { AGENT_ACTIONS_HELP, REASON_MIN, collectorSourceLabel, collectorSourceMeta, collectorView, guardrailMeta, reasonIssue, severityLabel, splitList, thresholdLines, type AgentCreated, type AgentIdentity, type DecoyMarker, type Finding } from '@/lib/domain/detectors';
import { useIntentKey } from '@/lib/domain/intent';

const KIND_TEXT: Record<string, string> = { external: 'External agent', triagepilot: "TriagePilot's own" };
const kindText = (k: string) => KIND_TEXT[k] ?? k;
const sevTone = (s: string): Tone => (s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral');

function RegisterDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (a: AgentCreated) => void }) {
  const m = useAgentMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [name, setName] = useState('');
  const [kind, setKind] = useState<AgentIdentity['kind']>('external');
  const [actions, setActions] = useState('');
  const [egress, setEgress] = useState('');
  const [decoys, setDecoys] = useState(true);
  const [touched, setTouched] = useState(false);
  const nameIssue = name.trim() ? null : 'Give the agent a name.';

  async function save() {
    setTouched(true);
    if (nameIssue) return;
    try {
      const a = await m.create.mutateAsync({ name: name.trim(), kind, allowed_actions: splitList(actions), allowed_egress: splitList(egress), decoys, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Agent registered', description: `${a.name} is now watched. The change is audited.` });
      onCreated(a);
    } catch (e) {
      fromError(e, 'Could not register the agent');
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Register an AI agent" width="max-w-xl"
      description="Tell TriagePilot what this agent is allowed to do and where it may connect. Anything outside that is reported as a finding."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.create.isPending} disabled={touched && !!nameIssue}>Register agent</Button></>}>
      <form className="space-y-3" onSubmit={(e) => e.preventDefault()}>
        <Field label="Name" hint="The name TriagePilot shows for this agent in lists and findings." error={touched ? nameIssue : null}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="support-assistant" autoComplete="off" />}</Field>
        <Field label="Kind" hint="External agents are agents you run; TriagePilot&apos;s own are its built-in investigation agents.">{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as AgentIdentity['kind'])}><option value="external">External agent</option><option value="triagepilot">TriagePilot's own</option></Select>}</Field>
        <Field label="Allowed actions" hint={AGENT_ACTIONS_HELP}>{(p) => <Input {...p} value={actions} onChange={(e) => setActions(e.target.value)} placeholder="read_alerts, search_knowledge" autoComplete="off" />}</Field>
        <Field label="Allowed network destinations" hint="Hosts the agent may contact. Anything else is reported.">{(p) => <Input {...p} value={egress} onChange={(e) => setEgress(e.target.value)} placeholder="api.example.org" autoComplete="off" />}</Field>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1 h-4 w-4" checked={decoys} onChange={(e) => setDecoys(e.target.checked)} />
          <span>Plant decoy credentials for this agent<span className="block text-xs text-subtle">Fake credentials that nothing legitimate uses. If one is ever used, the agent or its credentials have been misused.</span></span>
        </label>
      </form>
    </Dialog>
  );
}

/** The markers are held only in the page's state while this dialog is open; closing it drops them for good (the API never returns them again). Plain text, never logged. */
function MarkersDialog({ name, markers, onClose }: { name: string; markers: DecoyMarker[]; onClose: () => void }) {
  const { toast } = useToast();
  const [copied, setCopied] = useState<string | null>(null);
  async function copy(m: DecoyMarker) {
    try {
      await navigator.clipboard.writeText(m.marker);
      setCopied(m.id);
      toast({ tone: 'success', title: 'Copied' });
    } catch {
      toast({ tone: 'error', title: 'Could not copy', description: 'Select the value and copy it by hand.' });
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Decoy credentials planted" width="max-w-xl" dismissible={false}
      description={`Place these where ${name} could find them. Any use of one is reported.`}
      footer={<Button variant="primary" onClick={onClose}>I have stored them</Button>}>
      <div role="alert" className="mb-3 flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm" data-testid="decoy-shown-once">
        <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
        <p><strong>Shown once.</strong> Store these now: they cannot be shown again.</p>
      </div>
      <ul className="space-y-2" aria-label="Decoy credentials">
        {markers.map((d) => (
          <li key={d.id} className="rounded-lg border border-line/20 bg-void/40 p-2">
            <label htmlFor={`decoy-${d.id}`} className="label-caps mb-1 block">{d.kind.replace(/_/g, ' ')}</label>
            <div className="flex items-center gap-2">
              <Input id={`decoy-${d.id}`} readOnly value={d.marker} onFocus={(e) => e.currentTarget.select()} className="font-mono text-xs" data-testid="decoy-marker" autoComplete="off" spellCheck={false} />
              <Button size="xs" onClick={() => void copy(d)} aria-label={`Copy ${d.kind.replace(/_/g, ' ')}`}><Copy className="h-3 w-3" aria-hidden /> {copied === d.id ? 'Copied' : 'Copy'}</Button>
            </div>
          </li>
        ))}
      </ul>
    </Dialog>
  );
}

function DisableDialog({ agent, onClose }: { agent: AgentIdentity; onClose: () => void }) {
  const m = useAgentMutations();
  const { toast, fromError } = useToast();
  const [reason, setReason] = useState('');
  const [touched, setTouched] = useState(false);
  const issue = reasonIssue(reason);
  const disabling = !agent.disabled;
  async function save() {
    setTouched(true);
    if (issue) return;
    try {
      await m.patch.mutateAsync({ id: agent.id, disabled: disabling, reason: reason.trim() });
      toast({ tone: 'success', title: disabling ? 'Agent disabled' : 'Agent enabled', description: `${agent.name}. The reason is kept in the audit log.` });
      onClose();
    } catch (e) {
      fromError(e, disabling ? 'Could not disable the agent' : 'Could not enable the agent');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={disabling ? 'Disable this agent?' : 'Enable this agent?'} width="max-w-lg"
      description={disabling ? `${agent.name} will be treated as switched off: any activity from it is reported.` : `${agent.name} will be treated as active again.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant={disabling ? 'danger' : 'primary'} onClick={() => void save()} loading={m.patch.isPending} disabled={touched && !!issue}>{disabling ? 'Disable agent' : 'Enable agent'}</Button></>}>
      <form onSubmit={(e) => e.preventDefault()}>
        <Field label="Reason" hint={`At least ${REASON_MIN} characters. It is kept in the audit log.`} error={touched ? issue : null}>
          {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} className="min-h-[80px]" />}
        </Field>
      </form>
    </Dialog>
  );
}

function PillList({ items, none }: { items: string[]; none: string }) {
  if (items.length === 0) return <span className="text-xs text-subtle">{none}</span>;
  return <ul className="flex flex-wrap gap-1">{items.map((x) => <li key={x}><Pill tone="neutral"><span className="font-mono text-[11px]">{x}</span></Pill></li>)}</ul>;
}

function FindingCard({ f }: { f: Finding }) {
  const lines = thresholdLines(f.threshold);
  return (
    <li className="min-w-0 space-y-1.5 py-3" data-finding-id={f.id}>
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={sevTone(f.severity)} icon={TriangleAlert}>{severityLabel(f.severity)}</Pill>
        <span className="min-w-0 font-medium [overflow-wrap:anywhere]">{f.title}</span>
        <Time iso={f.created_at} className="ml-auto text-xs text-subtle" />
      </div>
      <p className="text-sm text-muted [overflow-wrap:anywhere]">{f.explanation}</p>
      <p className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-subtle">
        <span className="min-w-0 [overflow-wrap:anywhere]">{f.entity.kind}: <span className="font-mono">{f.entity.value}</span></span>
        {lines.length > 0 && <span className="min-w-0 [overflow-wrap:anywhere]">{lines.join(' · ')}</span>}
        {f.alert_id && <Link to="/alerts/$alertId" params={{ alertId: f.alert_id }} className="font-mono text-cyan-text hover:underline [overflow-wrap:anywhere]">alert {f.alert_id}</Link>}
      </p>
    </li>
  );
}

export function AgentSafetyPage() {
  const s = useSession();
  const admin = !!s.me && s.can('manageIdentities');
  const safety = useAiAgentSafety();
  const agents = useAgents();
  const findings = useFindings({ category: 'ai_agent' });
  const [registering, setRegistering] = useState(false);
  const [markers, setMarkers] = useState<{ name: string; markers: DecoyMarker[] } | null>(null);
  const [toggling, setToggling] = useState<AgentIdentity | null>(null);

  const guardrails = safety.data?.guardrails ?? [];
  const enforced = guardrails.filter((g) => g.status === 'enforced').length;
  const rows = agents.data ?? [];
  const found = findings.data?.pages.flatMap((p) => p.items) ?? [];
  const total7d = safety.data?.findings_7d;

  return (
    <>
      <PageHeader eyebrow="Threat protection" title="AI agent safety"
        subtitle="Two questions: are TriagePilot's own AI safeguards switched on, and is anything wrong with the AI agents running in your estate."
        actions={admin
          ? <Button variant="primary" onClick={() => setRegistering(true)}><Plus className="h-4 w-4" aria-hidden /> Register agent</Button>
          : s.me ? <span className="text-xs text-subtle" data-testid="agents-readonly-hint">{denyReason.manageIdentities}</span> : undefined} />

      <div className="space-y-5">
        <Panel title="TriagePilot's own AI guardrails" icon={ShieldCheck} id="agent-guardrails" bodyClassName="p-0"
          actions={safety.data && guardrails.length > 0 ? <span className="text-xs text-muted" data-testid="guardrail-summary">{enforced} of {guardrails.length} enforced</span> : undefined}>
          <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Each line is checked by the platform right now. The evidence is what the platform reports, not a promise.</p>
          {safety.isLoading ? <LoadingRows className="p-4" rows={4} /> : safety.isError ? <ErrorState error={safety.error} onRetry={() => void safety.refetch()} /> : guardrails.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No guardrails reported">The platform did not report any guardrail, so nothing is claimed about them.</EmptyState>
          ) : (
            <ul aria-label="AI guardrails" className="divide-y divide-line/10">
              {guardrails.map((g) => {
                const m = guardrailMeta(g.status);
                return (
                  <li key={g.id} data-guardrail-id={g.id} className="flex flex-wrap items-start gap-x-3 gap-y-1 px-4 py-3">
                    <Pill tone={m.tone} icon={m.icon}>{m.label}</Pill>
                    <div className="min-w-0 flex-1">
                      <p className="font-medium">{g.title}</p>
                      <p className="text-sm text-muted [overflow-wrap:anywhere]">{g.evidence}</p>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>

        <Panel title="Agent activity collector" icon={Radar} id="agent-collector">
          {safety.isLoading ? <LoadingRows rows={2} /> : safety.isError ? <ErrorState error={safety.error} onRetry={() => void safety.refetch()} /> : (() => {
            const c = safety.data?.collector ?? null;
            const v = collectorView(c);
            return (
              <div data-testid="collector-status" data-collector-status={c?.status ?? 'unreported'}>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <Pill tone={v.meta.tone} icon={v.meta.icon}>{v.meta.label}</Pill>
                  <p className="min-w-0 flex-1 text-sm">{v.headline}</p>
                </div>
                <p className="mt-2 text-sm text-muted">{v.note}</p>
                {c && c.status !== 'never_seen' && (
                  <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 xl:grid-cols-4">
                    <div><dt className="label-caps">Last check-in</dt><dd>{c.last_seen_at ? <Time iso={c.last_seen_at} /> : 'Never'}</dd></div>
                    <div><dt className="label-caps">Last event delivered</dt><dd data-testid="collector-last-event">{c.last_event_at ? <Time iso={c.last_event_at} /> : 'None yet'}</dd></div>
                    <div><dt className="label-caps">Waiting to send</dt><dd>{c.queue_depth} event{c.queue_depth === 1 ? '' : 's'}</dd></div>
                    <div className="min-w-0"><dt className="label-caps">Collector</dt><dd className="break-words">{c.collector_id ?? 'Unnamed'}{c.version ? ` · version ${c.version}` : ''}</dd></div>
                  </dl>
                )}
                {c && (c.sources ?? []).length > 0 && (
                  <ul aria-label="Collector sources" className="mt-3 divide-y divide-line/10 rounded-lg border border-line/15">
                    {(c.sources ?? []).map((x) => {
                      const m = collectorSourceMeta(x.state);
                      return (
                        <li key={x.name} data-source={x.name} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm">
                          <span className="font-medium">{collectorSourceLabel(x.name)}</span>
                          <Pill tone={m.tone} icon={m.icon}>{m.label}</Pill>
                          <span className="min-w-0 text-xs text-muted [overflow-wrap:anywhere]">{x.events_total} event{x.events_total === 1 ? '' : 's'}{x.errors_total > 0 ? `, ${x.errors_total} error${x.errors_total === 1 ? '' : 's'}` : ''}{x.last_error ? ` (last: ${x.last_error})` : ''}</span>
                          <span className="ml-auto text-xs text-subtle">{x.last_event_at ? <Time iso={x.last_event_at} prefix="last event " /> : 'no event yet'}</span>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            );
          })()}
        </Panel>

        <Panel title={`AI agents in your estate${agents.data ? ` (${rows.length})` : ''}`} icon={Bot} id="agent-identities" bodyClassName="p-0"
          actions={safety.data ? <span className="text-xs text-muted">{total7d} finding{total7d === 1 ? '' : 's'} in the last 7 days</span> : undefined}>
          {agents.isLoading ? <LoadingRows className="p-4" rows={3} /> : agents.isError ? <ErrorState error={agents.error} onRetry={() => void agents.refetch()} /> : (
            <>
              {rows.length === 0 && (
                <div role="note" className="m-4 flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm" data-testid="no-agents-note">
                  <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
                  <p>No AI agent is registered. TriagePilot cannot tell when an agent acts outside what it is allowed to do until you register it.</p>
                </div>
              )}
              {rows.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[980px] text-sm" aria-label="AI agent identities">
                    <thead>
                      <tr className="border-b border-line/20 text-left">
                        {['Agent', 'Kind', 'May do', 'May connect to', 'Decoys', 'Findings (7 days)', 'Last seen', 'Status'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
                        {admin && <th scope="col" className="label-caps px-4 py-2 font-medium"><span className="sr-only">Actions</span></th>}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((a) => (
                        <tr key={a.id} className="border-b border-line/10 align-top" data-agent-id={a.id}>
                          <td className="px-4 py-2"><span className="block font-medium">{a.name}</span><span className="block font-mono text-[11px] text-subtle">{a.id}</span></td>
                          <td className="px-4 py-2">{kindText(a.kind)}</td>
                          <td className="px-4 py-2"><PillList items={a.allowed_actions} none="Nothing listed" /></td>
                          <td className="px-4 py-2"><PillList items={a.allowed_egress} none="None: any connection is reported" /></td>
                          <td className="px-4 py-2">
                            <span className="num">{a.decoy_count}</span>
                            {a.decoy_count === 0 && <span className="mt-1 block max-w-[14rem] text-xs text-warn">No decoy credentials: a stolen or misused credential would not be noticed through a decoy.</span>}
                          </td>
                          <td className="num px-4 py-2">{a.findings_7d}</td>
                          <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle">{a.last_seen_at ? <Time iso={a.last_seen_at} /> : 'Never seen'}</td>
                          <td className="px-4 py-2">{a.disabled ? <Pill tone="warn" icon={TriangleAlert}>Disabled</Pill> : <Pill tone="ok" icon={ShieldCheck}>Active</Pill>}</td>
                          {admin && (
                            <td className="whitespace-nowrap px-4 py-2 text-right">
                              <Button size="xs" variant="outline" onClick={() => setToggling(a)} aria-label={`${a.disabled ? 'Enable' : 'Disable'} ${a.name}`}>{a.disabled ? 'Enable' : 'Disable'}</Button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {!admin && s.me && rows.length > 0 && <p className="border-t border-line/15 px-4 py-2 text-xs text-subtle">{denyReason.manageIdentities}</p>}
            </>
          )}
        </Panel>

        <Panel title="Recent findings about AI agents" icon={ScanSearch} id="agent-findings">
          {findings.isLoading ? <LoadingRows rows={3} /> : findings.isError ? <ErrorState error={findings.error} onRetry={() => void findings.refetch()} /> : found.length === 0 ? (
            total7d === 0
              ? <EmptyState icon={KeyRound} title="No findings in the last 7 days.">Nothing an AI agent did has matched a detector.</EmptyState>
              : <EmptyState icon={ScanSearch} title="No findings are listed">{total7d === undefined ? 'The 7-day count is not available, so nothing is claimed either way.' : `The platform counts ${total7d} in the last 7 days but returned none to list. Retry in a moment.`}</EmptyState>
          ) : (
            <>
              <dl className="mb-2"><Stat label="Listed below">{found.length}{findings.hasNextPage ? '+' : ''}</Stat></dl>
              <ul aria-label="AI agent findings" className="divide-y divide-line/10">{found.map((f) => <FindingCard key={f.id} f={f} />)}</ul>
              {findings.hasNextPage && (
                <div className="flex justify-center pt-3">
                  <Button size="sm" variant="outline" onClick={() => void findings.fetchNextPage()} loading={findings.isFetchingNextPage}>Load more</Button>
                </div>
              )}
            </>
          )}
        </Panel>
      </div>

      {registering && <RegisterDialog onClose={() => setRegistering(false)} onCreated={(a) => { setRegistering(false); if ((a.decoy_markers ?? []).length > 0) setMarkers({ name: a.name, markers: a.decoy_markers! }); }} />}
      {markers && <MarkersDialog name={markers.name} markers={markers.markers} onClose={() => setMarkers(null)} />}
      {toggling && <DisableDialog agent={toggling} onClose={() => setToggling(null)} />}
    </>
  );
}
