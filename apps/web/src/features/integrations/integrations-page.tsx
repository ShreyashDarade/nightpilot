import { CheckCircle2, CircleAlert, Pause, Play, Plug, Plus, RefreshCw, XCircle, TestTube2 } from 'lucide-react';
import { useState } from 'react';
import { useApiMutations, useConnectors } from '@/api/hooks';
import type { Connector, ConnectorType } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { durationShort, humanize } from '@/lib/format';
import { denyReason } from '@/lib/permissions';

const typeLabel: Record<ConnectorType, string> = { wazuh: 'Wazuh', elastic: 'Elastic Security', webhook: 'Webhook intake', mock_edr: 'Simulated EDR', threat_intel: 'Threat intel feed' };
const statusMeta: Record<Connector['health']['status'], { tone: Tone; icon: typeof CheckCircle2; label: string }> = {
  healthy: { tone: 'ok', icon: CheckCircle2, label: 'Healthy' },
  degraded: { tone: 'warn', icon: CircleAlert, label: 'Degraded' },
  failing: { tone: 'danger', icon: XCircle, label: 'Failing' },
  paused: { tone: 'neutral', icon: Pause, label: 'Paused' },
};

function AddDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [type, setType] = useState<ConnectorType>('wazuh');
  const [name, setName] = useState('');
  const [endpoint, setEndpoint] = useState('');
  const [secret, setSecret] = useState('');
  async function save() {
    try {
      await m.createConnector.mutateAsync({ type, name, config: endpoint ? { endpoint } : {}, secret: secret || null });
      toast({ tone: 'success', title: 'Connector added', description: 'The secret is stored by reference only and is never shown again.' });
      onOpenChange(false);
      setName('');
      setEndpoint('');
      setSecret('');
    } catch (e) {
      fromError(e, 'Could not add connector');
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Add connector" description="Credentials are write-only: they go to the secrets store and only a reference is kept." footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.createConnector.isPending} disabled={!name.trim()}>Add connector</Button></>}>
      <div className="space-y-4">
        <Field label="Type">{(p) => <Select {...p} value={type} onChange={(e) => setType(e.target.value as ConnectorType)}>{(Object.keys(typeLabel) as ConnectorType[]).map((t) => <option key={t} value={t}>{typeLabel[t]}</option>)}</Select>}</Field>
        <Field label="Name">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="Wazuh Manager · EU" />}</Field>
        <Field label="Endpoint" hint="Optional">{(p) => <Input {...p} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://…" />}</Field>
        <Field label="Secret / API key" hint="Write-only. Never displayed after saving.">{(p) => <Input {...p} type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} />}</Field>
      </div>
    </Dialog>
  );
}

function ConnectorCard({ c }: { c: Connector }) {
  const s = useSession();
  const m = useApiMutations();
  const { fromError } = useToast();
  const [diag, setDiag] = useState<{ ok: boolean; lines: string[] } | null>(null);
  const meta = statusMeta[c.health.status];
  const can = s.can('manageConnectors');
  async function test() {
    try {
      const r = await m.testConnector.mutateAsync(c.id);
      setDiag({ ok: r.ok, lines: r.diagnostics });
    } catch (e) {
      fromError(e, 'Connection test failed to run');
    }
  }
  async function toggle() {
    try {
      await m.pauseConnector.mutateAsync({ id: c.id, pause: !c.paused });
    } catch (e) {
      fromError(e, 'Could not change connector state');
    }
  }
  return (
    <article aria-labelledby={`c-${c.id}`} className="glass flex flex-col p-4">
      <header className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id={`c-${c.id}`} className="truncate font-display text-base font-semibold">{c.name}</h3>
          <p className="text-xs text-subtle">{typeLabel[c.type]} · config v{c.config_version} {c.secret_ref && <span className="font-mono">· {c.secret_ref}</span>}</p>
        </div>
        <Pill tone={meta.tone} icon={meta.icon}>{meta.label}</Pill>
      </header>
      <dl className="mt-4 grid grid-cols-3 gap-3 text-sm">
        <div><dt className="label-caps">Last success</dt><dd className="mt-1"><Time iso={c.health.last_success_at} /></dd></div>
        <div><dt className="label-caps">Lag</dt><dd className="num mt-1">{c.health.lag_seconds != null ? durationShort(c.health.lag_seconds) : '—'}</dd></div>
        <div><dt className="label-caps">Events 24h</dt><dd className="num mt-1">{c.health.events_24h.toLocaleString()}</dd></div>
      </dl>
      {c.health.last_error_category && (
        <p className="mt-3 rounded-lg bg-warn/10 p-2 text-xs text-fg">
          <strong className="text-warn">Last error:</strong> {humanize(c.health.last_error_category)} <span className="text-subtle">(sanitized category; raw errors and secrets are never shown)</span>
        </p>
      )}
      {diag && (
        <div role="status" className="mt-3 rounded-lg border border-line/25 bg-void/40 p-3">
          <p className={`mb-1 flex items-center gap-1.5 text-sm font-medium ${diag.ok ? 'text-ok' : 'text-sev-critical'}`}>{diag.ok ? <CheckCircle2 className="h-4 w-4" aria-hidden /> : <XCircle className="h-4 w-4" aria-hidden />}{diag.ok ? 'Connection test passed' : 'Connection test failed'}</p>
          <ul className="space-y-0.5 font-mono text-[11px] text-muted">{diag.lines.map((l) => <li key={l}>{l}</li>)}</ul>
        </div>
      )}
      <div className="mt-auto flex flex-wrap gap-2 pt-4">
        <Tooltip content={can ? 'Runs a sanitized connectivity check' : denyReason.manageConnectors}>
          <span><Button size="sm" variant="outline" onClick={() => void test()} disabled={!can} loading={m.testConnector.isPending && m.testConnector.variables === c.id}><TestTube2 className="h-3.5 w-3.5" aria-hidden /> Test</Button></span>
        </Tooltip>
        <Tooltip content={can ? undefined : denyReason.manageConnectors}>
          <span><Button size="sm" variant="ghost" onClick={() => void toggle()} disabled={!can}>{c.paused ? <><Play className="h-3.5 w-3.5" aria-hidden /> Resume</> : <><Pause className="h-3.5 w-3.5" aria-hidden /> Pause</>}</Button></span>
        </Tooltip>
      </div>
    </article>
  );
}

export function IntegrationsPage() {
  const q = useConnectors();
  const s = useSession();
  const [add, setAdd] = useState(false);
  return (
    <>
      <PageHeader eyebrow="Platform" title="Integrations" subtitle="Connector health and configuration. Failures degrade gracefully: alerts keep flowing from healthy sources."
        actions={<>
          <Button variant="ghost" size="sm" onClick={() => void q.refetch()} loading={q.isFetching}><RefreshCw className="h-3.5 w-3.5" aria-hidden /> Refresh</Button>
          <Tooltip content={s.can('manageConnectors') ? 'Add a connector' : denyReason.manageConnectors}><span><Button variant="primary" onClick={() => setAdd(true)} disabled={!s.can('manageConnectors')}><Plus className="h-4 w-4" aria-hidden /> Add connector</Button></span></Tooltip>
        </>} />
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? <div className="glass"><EmptyState icon={Plug} title="No connectors configured">Add Wazuh, Elastic or a webhook to start ingesting events.</EmptyState></div> : (
        <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">{q.data.map((c) => <ConnectorCard key={c.id} c={c} />)}</div>
      )}
      {add && <AddDialog open={add} onOpenChange={setAdd} />}
    </>
  );
}
