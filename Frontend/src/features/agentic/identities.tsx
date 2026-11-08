import { Link, useParams } from '@tanstack/react-router';
import { Bot, Fingerprint, KeyRound, Plus, ServerCog, ShieldAlert, type LucideIcon } from 'lucide-react';
import { useState } from 'react';
import { useAgentIdentities, useAgenticMutations, useViolations } from '@/api/hooks/agentic';
import type { AgentIdentity, AgentIdentityKind } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, Skeleton, useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { useIntentKey } from '@/lib/domain/intent';
import { denyReason } from '@/lib/auth/permissions';

const kindMeta: Record<AgentIdentityKind, { label: string; icon: LucideIcon }> = {
  ci_token: { label: 'CI token', icon: KeyRound },
  service_account: { label: 'Service account', icon: ServerCog },
  ai_agent: { label: 'AI agent', icon: Bot },
};
const statusMeta: Record<AgentIdentity['status'], { label: string; tone: Tone }> = {
  ok: { label: 'Within scope', tone: 'ok' },
  violating: { label: 'Out of scope', tone: 'danger' },
  suspended: { label: 'Suspended', tone: 'neutral' },
};

function RegisterDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [f, setF] = useState({ name: '', kind: 'ai_agent' as AgentIdentityKind, owner: '', purpose: '', scopes: '' });
  async function save() {
    try {
      await m.createIdentity.mutateAsync({ name: f.name, kind: f.kind, owner: f.owner, declared_purpose: f.purpose, allowed_scopes: f.scopes.split(/[\n,]/).map((x) => x.trim()).filter(Boolean), key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Identity registered', description: 'Activity outside its declared scopes will raise an alert.' });
      onOpenChange(false);
      setF({ name: '', kind: 'ai_agent', owner: '', purpose: '', scopes: '' });
    } catch (e) {
      fromError(e, 'Could not register identity');
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Register non-human identity" description="Detection compares what an identity does against what you declare here." footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.createIdentity.isPending} disabled={!f.name.trim() || !f.purpose.trim() || !f.scopes.trim()}>Register</Button></>}>
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name">{(p) => <Input {...p} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="svc-report-bot" />}</Field>
          <Field label="Kind">{(p) => <Select {...p} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as AgentIdentityKind })}>{(Object.keys(kindMeta) as AgentIdentityKind[]).map((k) => <option key={k} value={k}>{kindMeta[k].label}</option>)}</Select>}</Field>
        </div>
        <Field label="Owner" hint="The person or team responsible for this identity.">{(p) => <Input {...p} value={f.owner} onChange={(e) => setF({ ...f, owner: e.target.value })} placeholder="team@company.test" />}</Field>
        <Field label="Declared purpose">{(p) => <Textarea {...p} value={f.purpose} onChange={(e) => setF({ ...f, purpose: e.target.value })} placeholder="What is this identity for?" />}</Field>
        <Field label="Allowed scopes" hint="Comma or newline separated, e.g. repo:read, registry:push:web">{(p) => <Textarea {...p} value={f.scopes} onChange={(e) => setF({ ...f, scopes: e.target.value })} className="min-h-[64px] font-mono" />}</Field>
      </div>
    </Dialog>
  );
}

export function IdentitiesPage() {
  const q = useAgentIdentities();
  const s = useSession();
  const [add, setAdd] = useState(false);
  const list = [...(q.data ?? [])].sort((a, b) => b.out_of_scope_events_24h - a.out_of_scope_events_24h);
  return (
    <>
      <PageHeader eyebrow="Non-human identities" title="Agent identities" subtitle="CI tokens, service accounts and AI agents, each with a declared purpose and allowed scopes. Acting outside them is stronger evidence than speed alone."
        actions={<Tooltip content={s.can('manageIdentities') ? 'Register an identity' : denyReason.manageIdentities}><span><Button variant="primary" onClick={() => setAdd(true)} disabled={!s.can('manageIdentities')}><Plus className="h-4 w-4" aria-hidden /> Register identity</Button></span></Tooltip>} />
      <div className="glass overflow-hidden">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : list.length === 0 ? <EmptyState icon={Fingerprint} title="No identities registered">Register CI tokens, service accounts and AI agents to detect out-of-scope behaviour.</EmptyState> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-sm" aria-label="Agent identities">
              <thead><tr className="border-b border-line/20 text-left">{['Identity', 'Declared purpose', 'Allowed scopes', 'Last seen', 'Out-of-scope · 24h', 'Status'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2.5 font-medium">{h}</th>)}</tr></thead>
              <tbody>
                {list.map((i) => {
                  const K = kindMeta[i.kind];
                  const st = statusMeta[i.status];
                  return (
                    <tr key={i.id} className="border-b border-line/10 align-top hover:bg-fg/[0.04]">
                      <td className="px-4 py-3">
                        <Link to="/identities/$identityId" params={{ identityId: i.id }} className="inline-flex items-center gap-2 font-medium hover:text-cyan-text hover:underline"><K.icon className="h-4 w-4 text-cyan-text" aria-hidden />{i.name}</Link>
                        <p className="mt-0.5 text-xs text-subtle">{K.label} · {i.owner}</p>
                      </td>
                      <td className="max-w-[18rem] px-4 py-3 text-muted">{i.declared_purpose}</td>
                      <td className="px-4 py-3"><span className="flex flex-wrap gap-1">{i.allowed_scopes.map((sc) => <span key={sc} className="rounded bg-fg/[0.07] px-1.5 py-0.5 font-mono text-[11px]">{sc}</span>)}</span></td>
                      <td className="px-4 py-3 text-subtle"><Time iso={i.last_seen} /></td>
                      <td className={cn('num px-4 py-3 text-base font-semibold', i.out_of_scope_events_24h > 0 && 'text-sev-critical')}>{i.out_of_scope_events_24h}</td>
                      <td className="px-4 py-3"><Pill tone={st.tone} icon={i.status === 'violating' ? ShieldAlert : undefined}>{st.label}</Pill></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {add && <RegisterDialog open={add} onOpenChange={setAdd} />}
    </>
  );
}

export function IdentityDetailPage() {
  const { identityId } = useParams({ strict: false }) as { identityId: string };
  const all = useAgentIdentities();
  const v = useViolations(identityId);
  const idn = all.data?.find((x) => x.id === identityId);
  if (all.isLoading) return <Skeleton className="h-64 rounded-xl" />;
  if (all.isError) return <ErrorState error={all.error} onRetry={() => void all.refetch()} />;
  if (!idn) return <ErrorState error={new Error('That identity does not exist, or you do not have access to it.')} />;
  const K = kindMeta[idn.kind];
  const st = statusMeta[idn.status];
  return (
    <>
      <PageHeader eyebrow={`${K.label} · ${idn.id}`} title={idn.name} actions={<Link to="/identities" className="text-sm text-cyan-text hover:underline">All identities</Link>} />
      <section aria-label="Identity summary" className="glass mb-4 grid gap-x-6 gap-y-4 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Status"><Pill tone={st.tone}>{st.label}</Pill></Stat>
        <Stat label="Owner">{idn.owner}</Stat>
        <Stat label="Last seen"><Time iso={idn.last_seen} /></Stat>
        <Stat label="Out-of-scope · 24h"><span className={cn('num text-xl font-semibold', idn.out_of_scope_events_24h > 0 && 'text-sev-critical')}>{idn.out_of_scope_events_24h}</span></Stat>
        <div className="sm:col-span-2 lg:col-span-4"><Stat label="Declared purpose">{idn.declared_purpose}</Stat></div>
        <div className="sm:col-span-2 lg:col-span-4"><dt className="label-caps">Allowed scopes</dt><dd className="mt-1 flex flex-wrap gap-1.5">{idn.allowed_scopes.map((sc) => <span key={sc} className="rounded bg-ok/10 px-2 py-0.5 font-mono text-xs text-ok ring-1 ring-inset ring-ok/30">{sc}</span>)}</dd></div>
      </section>
      <Panel title="Out-of-scope activity: expected vs. actual" icon={ShieldAlert} id="violations" bodyClassName="p-0">
        {v.isLoading ? <LoadingRows className="p-4" rows={3} /> : v.isError ? <ErrorState error={v.error} onRetry={() => void v.refetch()} /> : !v.data?.length ? (
          <EmptyState icon={Fingerprint} title="No out-of-scope activity">Everything this identity did was within its declared scopes.</EmptyState>
        ) : (
          <ol className="divide-y divide-line/10">
            {v.data.map((x) => (
              <li key={x.at + x.action} className="grid gap-3 p-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
                <div className="rounded-lg border border-ok/30 bg-ok/[0.06] p-3"><p className="label-caps text-ok">Expected scope</p><p className="mt-1 text-sm">{x.expected_scope}</p></div>
                <div className="rounded-lg border border-sev-critical/40 bg-sev-critical/[0.07] p-3"><p className="label-caps text-sev-critical">What it did</p><p className="mt-1 text-sm font-medium">{x.action}</p><p className="mt-0.5 break-all font-mono text-xs text-muted">{x.resource}</p></div>
                <div className="text-right text-xs text-subtle"><Time iso={x.at} className="block" />{x.alert_id ? <Link to="/alerts/$alertId" params={{ alertId: x.alert_id }} className="mt-1 inline-block font-mono text-cyan-text hover:underline">{x.alert_id}</Link> : <span className="mt-1 inline-block">No alert raised</span>}</div>
              </li>
            ))}
          </ol>
        )}
      </Panel>
    </>
  );
}
