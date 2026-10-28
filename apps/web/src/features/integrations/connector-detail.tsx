import { KeyRound, RadioTower, Save } from 'lucide-react';
import { useRef, useState } from 'react';
import { jobEvents, jobFinished, jobPercent, useConnectorAdmin, useConnectorJobs, useConnectorTypes } from '@/api/hooks-p4';
import type { Connector } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { useReauth } from '@/components/reauth';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger, Tooltip } from '@/components/ui/overlay';
import { humanize } from '@/lib/format';
import { useIntentKey } from '@/lib/intent';
import { denyReason } from '@/lib/permissions';

const PULL = new Set(['wazuh', 'elastic']);
const MIN_POLL_S = 15;

/** Editable settings: name, the manifest's non-secret config fields, and the poll interval for polling connectors. */
function SettingsTab({ c, can }: { c: Connector; can: boolean }) {
  const types = useConnectorTypes(can);
  const man = types.data?.find((t) => t.type === c.type);
  const m = useConnectorAdmin();
  const { toast, fromError } = useToast();
  const [name, setName] = useState(c.name);
  const [config, setConfig] = useState<Record<string, string>>(() => Object.fromEntries(Object.entries(c.config ?? {}).map(([k, v]) => [k, v == null ? '' : String(v)])));
  const fields = (man?.config_fields ?? []).filter((f) => f.kind !== 'secret');
  const poll = PULL.has(c.type);
  const interval = Number(config.poll_interval_s || 60);
  const intervalError = poll && (!Number.isFinite(interval) || interval < MIN_POLL_S) ? `At least ${MIN_POLL_S} seconds.` : null;
  async function save() {
    // Keep types for keys the API already has as numbers/booleans.
    const typed = Object.fromEntries(Object.entries(config).filter(([, v]) => v !== '').map(([k, v]) => {
      const orig = (c.config ?? {})[k];
      return [k, typeof orig === 'number' || k === 'poll_interval_s' || fields.find((f) => f.name === k)?.kind === 'number' ? Number(v) : typeof orig === 'boolean' ? v === 'true' : v];
    }));
    try {
      const r = await m.patch.mutateAsync({ id: c.id, name: name.trim(), config: typed });
      toast({ tone: 'success', title: 'Connector updated', description: `Config v${r.config_version}. Backoff and any credential block were reset.` });
    } catch (e) {
      fromError(e, 'Could not update the connector');
    }
  }
  return (
    <form className="space-y-3" autoComplete="off" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <Field label="Name">{(p) => <Input {...p} value={name} disabled={!can} onChange={(e) => setName(e.target.value)} />}</Field>
      {fields.map((f) => (
        <Field key={f.name} label={`${f.label}${f.required ? '' : ' (optional)'}`} hint={f.help}>
          {(p) => f.kind === 'select'
            ? <Select {...p} value={config[f.name] ?? ''} disabled={!can} onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })}><option value="">Select…</option>{f.options?.map((o) => <option key={o} value={o}>{o}</option>)}</Select>
            : <Input {...p} type={f.kind === 'number' ? 'number' : f.kind === 'url' ? 'url' : 'text'} value={config[f.name] ?? ''} disabled={!can} onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })} />}
        </Field>
      ))}
      {poll && (
        <Field label="Poll interval (seconds)" hint={`Minimum ${MIN_POLL_S}. Default 60.`} error={intervalError}>
          {(p) => <Input {...p} type="number" min={MIN_POLL_S} value={config.poll_interval_s ?? ''} placeholder="60" disabled={!can} onChange={(e) => setConfig({ ...config, poll_interval_s: e.target.value })} />}
        </Field>
      )}
      <p className="text-xs text-subtle">Credentials are not editable here: use Rotate credential. Saving bumps the config version.</p>
      <Button type="submit" variant="primary" disabled={!can || !name.trim() || !!intervalError} loading={m.patch.isPending}><Save className="h-4 w-4" aria-hidden /> Save changes</Button>
    </form>
  );
}

/** Write-only: the new value goes straight to the request and the field is cleared; nothing is shown back. */
function RotateTab({ c, can }: { c: Connector; can: boolean }) {
  const m = useConnectorAdmin();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const ref = useRef<HTMLInputElement>(null);
  const [has, setHas] = useState(false);
  async function rotate() {
    const token = await ensure(`Confirm your identity to rotate the credential for ${c.name}.`);
    if (!token) return;
    let secret = ref.current?.value ?? '';
    if (ref.current) ref.current.value = '';
    setHas(false);
    try {
      const r = await m.rotateSecret.mutateAsync({ id: c.id, secret, reauthToken: token });
      secret = '';
      toast({ tone: 'success', title: 'Credential rotated', description: `Stored in the secrets store; config v${r.config_version}. Run Test to confirm it works.` });
    } catch (e) {
      fromError(e, 'Could not rotate the credential');
    }
  }
  return (
    <form className="space-y-3" autoComplete="off" onSubmit={(e) => { e.preventDefault(); void rotate(); }}>
      <p className="text-sm text-muted">The current credential {c.secret_ref ? <>is stored as <span className="font-mono">{c.secret_ref}</span></> : 'is not set'}. Its value is never shown.</p>
      <Field label="New credential" hint="Write-only. Rotating asks you to re-authenticate and is audited (the value never is).">
        {(p) => <Input {...p} ref={ref} name={`tp-rotate-${c.id}`} type="password" autoComplete="new-password" spellCheck={false} defaultValue="" data-1p-ignore data-lpignore="true" disabled={!can} onChange={(e) => setHas(e.target.value.length > 0)} className="font-mono" />}
      </Field>
      <Button type="submit" variant="primary" disabled={!can || !has} loading={m.rotateSecret.isPending}><KeyRound className="h-4 w-4" aria-hidden /> Rotate credential</Button>
      {dialog}
    </form>
  );
}

export function JobHistory({ connectorId }: { connectorId: string }) {
  const q = useConnectorJobs(connectorId);
  if (q.isLoading) return <LoadingRows rows={2} />;
  if (q.isError) return <ErrorState error={q.error} compact />;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-sm" aria-label="Connector jobs">
        <thead><tr className="border-b border-line/20 text-left">{['Started', 'Kind', 'Window', 'Status', 'Progress'].map((h) => <th key={h} scope="col" className="label-caps px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
        <tbody>
          {(q.data ?? []).map((j) => {
            const pct = jobPercent(j);
            return (
              <tr key={j.id} className="border-b border-line/10">
                <td className="whitespace-nowrap px-3 py-1.5 text-xs text-subtle"><Time iso={j.started_at ?? j.created_at} /></td>
                <td className="px-3 py-1.5">{humanize(j.kind)}</td>
                <td className="whitespace-nowrap px-3 py-1.5 font-mono text-[11px]">{j.from.slice(0, 10)} → {j.to.slice(0, 10)}</td>
                <td className="px-3 py-1.5"><Pill tone={j.status === 'succeeded' ? 'ok' : j.status === 'failed' ? 'danger' : 'cyan'}>{humanize(j.status)}</Pill>{j.error_category && <span className="ml-1 text-xs text-sev-critical">{humanize(j.error_category)}</span>}</td>
                <td className="num px-3 py-1.5 text-xs">{pct != null ? `${pct}%` : jobFinished(j) ? '—' : 'running'} · {jobEvents(j).toLocaleString()} events</td>
              </tr>
            );
          })}
          {!q.data?.length && <tr><td colSpan={5} className="px-3 py-3 text-subtle">No jobs yet. Backfills and other connector jobs appear here.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

export function ConnectorDetailDialog({ c, onClose }: { c: Connector; onClose: () => void }) {
  const s = useSession();
  const can = s.can('manageConnectors');
  const m = useConnectorAdmin();
  const { toast, fromError } = useToast();
  const pollKey = useIntentKey();
  async function pollNow() {
    try {
      await m.poll.mutateAsync({ id: c.id, key: pollKey.key });
      pollKey.reset();
      toast({ tone: 'info', title: 'Poll queued', description: `${c.name} polls now; the schedule keeps running.` });
    } catch (e) {
      fromError(e, 'Could not poll now');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={c.name} description={`Connector ${c.id} · config v${c.config_version}`} width="max-w-2xl">
      {PULL.has(c.type) && (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <Tooltip content={!can ? denyReason.manageConnectors : c.paused ? 'Resume the connector first' : 'Poll right now'}>
            <span><Button size="sm" onClick={() => void pollNow()} disabled={!can || c.paused} loading={m.poll.isPending}><RadioTower className="h-3.5 w-3.5" aria-hidden /> Poll now</Button></span>
          </Tooltip>
          <span className="text-xs text-subtle">Every {Number((c.config ?? {}).poll_interval_s ?? 60)} s on schedule.</span>
        </div>
      )}
      <Tabs defaultValue="jobs">
        <TabsList aria-label="Connector views">
          <TabsTrigger value="jobs">Job history</TabsTrigger>
          <TabsTrigger value="settings">Settings</TabsTrigger>
          <TabsTrigger value="credential">Rotate credential</TabsTrigger>
        </TabsList>
        <TabsContent value="jobs" className="pt-4 outline-none"><JobHistory connectorId={c.id} /></TabsContent>
        <TabsContent value="settings" className="pt-4 outline-none"><SettingsTab c={c} can={can} /></TabsContent>
        <TabsContent value="credential" className="pt-4 outline-none"><RotateTab c={c} can={can} /></TabsContent>
      </Tabs>
    </Dialog>
  );
}
