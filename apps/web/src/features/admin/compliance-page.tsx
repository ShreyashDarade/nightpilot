import { Archive, BarChart3, Network, Scale, Database, Download, FileArchive, History, Link2, Play, RotateCcw, ShieldCheck, Timer } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { downloadExport, downloadMeteringCsv, useAuditSink, useExports, useMetering, useOpsMutations, useRetention, useRetentionRunMutations, useRetentionRuns } from '@/api/hooks-p4';
import { RETENTION_CLASSES, type AuditSinkKind, type AuditSinkVerify, type RetentionClass } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Tabs, TabsContent, TabsList, TabsTrigger, Tooltip } from '@/components/ui/overlay';
import { Sparkline } from '@/components/viz';
import { cn } from '@/lib/cn';
import { humanize, shortHash } from '@/lib/format';
import { useIntentKey } from '@/lib/intent';
import { useReauth } from '@/components/reauth';
import { READ_ONLY_ADMIN, denyReason } from '@/lib/permissions';
import { ScoringPanel } from '@/features/ai/scoring-panel';
import { SecretField } from './notifications-page';
import { NetworkLabelsTab } from './network-labels-panel';
import { PortalSettingsPanel } from './portal-settings';

/* ------------------------------------------------------------------ audit sink */
function AuditSinkTab({ readOnly }: { readOnly: boolean }) {
  const q = useAuditSink();
  const m = useOpsMutations();
  const { toast, fromError } = useToast();
  const verifyKey = useIntentKey();
  const { ensure, dialog } = useReauth();
  const [kind, setKind] = useState<AuditSinkKind>('none');
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [verify, setVerify] = useState<AuditSinkVerify | null>(null);
  const secretRef = useRef<HTMLInputElement>(null);
  const sink = q.data;
  useEffect(() => {
    if (!sink) return;
    setKind(sink.kind);
    setCfg(Object.fromEntries(Object.entries(sink.config).filter(([k, v]) => !k.endsWith('_set') && v != null).map(([k, v]) => [k, String(v)])));
  }, [sink?.kind, sink?.last_shipped_at]); // eslint-disable-line react-hooks/exhaustive-deps
  async function save() {
    const reauthToken = await ensure('Confirm your identity to change where the audit log is shipped.');
    if (!reauthToken) return;
    const config: Record<string, unknown> = { ...cfg };
    const secret = secretRef.current?.value ?? '';
    if (secretRef.current) secretRef.current.value = '';
    if (kind === 's3' && secret) config.secret_access_key = secret;
    if (config.port) config.port = Number(config.port);
    try {
      await m.saveSink.mutateAsync({ kind, config, enabled: kind !== 'none', reauthToken });
      toast({ tone: 'success', title: 'Audit sink saved', description: kind === 'none' ? 'External shipping is off.' : 'Shipping is append-only, batched and keeps the hash chain.' });
    } catch (e) {
      fromError(e, 'Could not save the audit sink');
    }
  }
  async function doVerify() {
    try {
      setVerify(await m.verifySink.mutateAsync(verifyKey.key));
      verifyKey.reset();
    } catch (e) {
      fromError(e, 'Verification failed to run');
    }
  }
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setCfg({ ...cfg, [k]: e.target.value });
  if (q.isLoading) return <LoadingRows rows={3} />;
  if (q.isError) return <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>;
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
      <Panel title="External audit sink" icon={Archive}>
        <fieldset disabled={readOnly} className="min-w-0 space-y-3 border-0 p-0">
          <Field label="Destination">{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as AuditSinkKind)}><option value="none">None (keep in-app only)</option><option value="syslog">Syslog (RFC 5424 over TLS)</option><option value="s3">S3-compatible bucket (object lock)</option></Select>}</Field>
          {kind === 'syslog' && (
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Host" className="sm:col-span-2">{(p) => <Input {...p} value={cfg.host ?? ''} onChange={set('host')} className="font-mono" placeholder="siem.acme.internal" />}</Field>
              <Field label="Port">{(p) => <Input {...p} type="number" value={cfg.port ?? '6514'} onChange={set('port')} />}</Field>
              <Field label="Protocol">{(p) => <Select {...p} value={cfg.protocol ?? 'tls'} onChange={set('protocol')}><option value="tls">TLS</option><option value="tcp">TCP</option><option value="udp">UDP</option></Select>}</Field>
            </div>
          )}
          {kind === 's3' && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Bucket">{(p) => <Input {...p} value={cfg.bucket ?? ''} onChange={set('bucket')} className="font-mono" />}</Field>
              <Field label="Prefix">{(p) => <Input {...p} value={cfg.prefix ?? 'triagepilot/audit/'} onChange={set('prefix')} className="font-mono" />}</Field>
              <Field label="Endpoint (S3-compatible)">{(p) => <Input {...p} value={cfg.endpoint ?? ''} onChange={set('endpoint')} className="font-mono" placeholder="https://s3.eu-west-1.amazonaws.com" />}</Field>
              <Field label="Access key id">{(p) => <Input {...p} value={cfg.access_key_id ?? ''} onChange={set('access_key_id')} className="font-mono" />}</Field>
              <div className="sm:col-span-2"><SecretField label="Secret access key" hint="Write-only." isSet={!!sink?.config.secret_access_key_set} inputRef={secretRef} name="tp-sink-secret" /></div>
            </div>
          )}
          {readOnly ? <p role="note" className="text-xs text-muted">{READ_ONLY_ADMIN}</p> : <Button variant="primary" onClick={() => void save()} loading={m.saveSink.isPending}>Save destination</Button>}
          {dialog}
        </fieldset>
      </Panel>
      <Panel title="Status" icon={ShieldCheck}>
        <dl className="grid grid-cols-2 gap-3">
          <Stat label="Status"><Pill tone={sink?.status === 'ok' ? 'ok' : sink?.status === 'disabled' ? 'neutral' : 'warn'}>{humanize(sink?.status ?? 'unknown')}</Pill></Stat>
          <Stat label="Lag">{(sink?.lag_events ?? 0).toLocaleString()} events</Stat>
          <Stat label="Last shipped"><Time iso={sink?.last_shipped_at} /></Stat>
          <Stat label="Destination">{humanize(sink?.kind ?? 'none')}</Stat>
        </dl>
        <div className="mt-4 border-t border-line/15 pt-3">
          <Tooltip content={readOnly ? READ_ONLY_ADMIN : 'Re-check the audit hash chain'}>
            <span><Button onClick={() => void doVerify()} loading={m.verifySink.isPending} disabled={readOnly}><Link2 className="h-4 w-4" aria-hidden /> Verify hash chain</Button></span>
          </Tooltip>
          {verify && (
            <p role="status" className={cn('mt-2 text-sm', verify.ok ? 'text-ok' : 'text-sev-critical')}>
              {verify.ok ? <>Chain intact through <span className="font-mono">{verify.verified_through ?? '—'}</span>.</> : <>Chain broken at <span className="font-mono">{verify.broken_at}</span>. Treat records after it as untrusted.</>}
              {verify.checked_events != null && <span className="block text-xs text-subtle">{verify.checked_events.toLocaleString()} events checked{verify.sink_checked === false ? ' · in-app chain only (the sink copy could not be read back)' : verify.sink_checked ? ' · sink copy compared' : ''}{verify.reason ? ` · ${verify.reason}` : ''}</span>}
            </p>
          )}
        </div>
      </Panel>
    </div>
  );
}

/* ------------------------------------------------------------------ retention */
const RETENTION_HINT: Record<RetentionClass, string> = {
  raw_events: 'Original payloads as received',
  normalized_events: 'Searchable, normalised events',
  embeddings: 'Vector index for retrieval',
  model_traces: 'Prompts, tool calls and outputs',
  cases: 'Cases, timelines and evidence links',
  audit: 'Audit log (minimum 365 days)',
  exports: 'Generated exports and reports',
};
function RetentionTab({ readOnly }: { readOnly: boolean }) {
  const q = useRetention();
  const m = useOpsMutations();
  const { toast, fromError } = useToast();
  const [days, setDays] = useState<Partial<Record<RetentionClass, number>>>({});
  useEffect(() => {
    if (q.data) setDays(q.data.days);
  }, [q.data]);
  const errors = RETENTION_CLASSES.filter((k) => {
    const v = days[k];
    return v !== undefined && (!Number.isInteger(v) || v < 1 || v > 3650 || (k === 'audit' && v < 365));
  });
  async function save() {
    try {
      await m.saveRetention.mutateAsync({ days });
      toast({ tone: 'success', title: 'Retention saved', description: 'Deletion jobs apply it on their next run; each run is audited and retryable.' });
    } catch (e) {
      fromError(e, 'Could not save retention');
    }
  }
  if (q.isLoading) return <LoadingRows rows={4} />;
  if (q.isError) return <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>;
  return (
    <Panel title="Retention per data class" icon={Timer} actions={q.data?.updated_at && <span className="text-xs text-subtle">Updated <Time iso={q.data.updated_at} />{q.data.updated_by && <> by {q.data.updated_by}</>}</span>}>
      <fieldset disabled={readOnly} className="grid min-w-0 gap-3 border-0 p-0 sm:grid-cols-2 xl:grid-cols-3">
        {RETENTION_CLASSES.map((k) => (
          <Field key={k} label={`${humanize(k)} (days)`} hint={q.data?.notes?.[k] ?? RETENTION_HINT[k]} error={errors.includes(k) ? (k === 'audit' ? 'Audit needs 365–3650 days.' : '1–3650 whole days.') : null}>
            {(p) => <Input {...p} type="number" min={k === 'audit' ? 365 : 1} max={3650} value={days[k] ?? ''} onChange={(e) => setDays({ ...days, [k]: e.target.value === '' ? undefined : Number(e.target.value) })} />}
          </Field>
        ))}
      </fieldset>
      {readOnly ? <p role="note" className="mt-4 text-xs text-muted">{READ_ONLY_ADMIN}</p> : <Button variant="primary" className="mt-4" onClick={() => void save()} loading={m.saveRetention.isPending} disabled={errors.length > 0}>Save retention</Button>}
    </Panel>
  );
}

const runTone = (s: string) => (s === 'succeeded' ? 'ok' : s === 'failed' ? 'danger' : s === 'partial' ? 'warn' : 'cyan') as 'ok' | 'danger' | 'warn' | 'cyan';
function RetentionRuns({ readOnly }: { readOnly: boolean }) {
  const q = useRetentionRuns();
  const m = useRetentionRunMutations();
  const { toast, fromError } = useToast();
  const runKey = useIntentKey();
  const retryKey = useIntentKey();
  const busy = (q.data ?? []).some((r) => r.status === 'queued' || r.status === 'running');
  async function runNow() {
    try {
      await m.run.mutateAsync(runKey.key);
      runKey.reset();
      toast({ tone: 'info', title: 'Retention run queued', description: 'Deletes data older than each class’s retention. Audited; failed classes can be retried.' });
    } catch (e) {
      fromError(e, 'Could not start a retention run');
    }
  }
  async function retry(id: string) {
    try {
      await m.retry.mutateAsync({ id, key: retryKey.key });
      retryKey.reset();
      toast({ tone: 'info', title: 'Retry queued' });
    } catch (e) {
      fromError(e, 'Could not retry the run');
    }
  }
  return (
    <Panel title="Retention runs" icon={History} className="mt-4" bodyClassName="p-0"
      actions={readOnly ? <span className="text-xs text-subtle">Read-only</span> : <Button size="sm" onClick={() => void runNow()} loading={m.run.isPending} disabled={busy}><Play className="h-3.5 w-3.5" aria-hidden /> Run now</Button>}>
      <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Runs daily on schedule. A manual run applies the saved policy now.</p>
      {q.isLoading ? <LoadingRows className="p-4" rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm" aria-label="Retention runs">
            <thead><tr className="border-b border-line/20 text-left">{['Started', 'Trigger', 'Status', 'Results', 'Attempts', ''].map((h) => <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {(q.data ?? []).map((r) => (
                <tr key={r.id} className="border-b border-line/10 align-top">
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={r.started_at ?? r.created_at} /></td>
                  <td className="px-4 py-2">{humanize(r.trigger)}{r.retry_of && <span className="block font-mono text-[11px] text-subtle">retry of {r.retry_of}</span>}</td>
                  <td className="px-4 py-2"><Pill tone={runTone(r.status)}>{humanize(r.status)}</Pill>{r.error_category && <span className="block text-xs text-sev-critical">{humanize(r.error_category)}</span>}</td>
                  <td className="px-4 py-2 text-xs">
                    <ul className="space-y-0.5">
                      {Object.entries(r.results ?? {}).map(([k, v]) => (
                        <li key={k}><span className="text-muted">{humanize(k)}:</span> {v.error ? <span className="text-sev-critical">error ({humanize(v.error)})</span> : v.skipped ? <span className="text-subtle">skipped{v.note ? ` · ${v.note}` : ''}</span> : <span className="num">{(v.deleted ?? 0).toLocaleString()} deleted</span>}</li>
                      ))}
                    </ul>
                  </td>
                  <td className="num px-4 py-2">{r.attempts}</td>
                  <td className="px-4 py-2 text-right">{!readOnly && (r.status === 'failed' || r.status === 'partial') && <Button size="xs" variant="ghost" onClick={() => void retry(r.id)} loading={m.retry.isPending && m.retry.variables?.id === r.id} aria-label={`Retry retention run ${r.id}`}><RotateCcw className="h-3 w-3" aria-hidden /> Retry</Button>}</td>
                </tr>
              ))}
              {!q.data?.length && <tr><td colSpan={6} className="px-4 py-3 text-subtle">No runs yet.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ data export */
function ExportTab() {
  const q = useExports();
  const m = useOpsMutations();
  const { toast, fromError } = useToast();
  const key = useIntentKey();
  async function start() {
    try {
      await m.startExport.mutateAsync(key.key);
      key.reset();
      toast({ tone: 'info', title: 'Export started', description: 'A full tenant export runs in the background, with a SHA-256 checksum per file.' });
    } catch (e) {
      fromError(e, 'Could not start the export');
    }
  }
  return (
    <Panel title="Data export and exit" icon={FileArchive} actions={<Button size="sm" variant="primary" onClick={() => void start()} loading={m.startExport.isPending}><Download className="h-3.5 w-3.5" aria-hidden /> Start full export</Button>}>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : !q.data?.length ? <EmptyState icon={FileArchive} title="No exports yet">A full export contains alerts, cases, evidence, audit and reports for this tenant only.</EmptyState> : (
        <ul className="space-y-3">
          {q.data.map((x) => (
            <li key={x.id} className="rounded-lg border border-line/20 p-3" aria-label={`Export ${x.id}`}>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-mono text-xs">{x.id}</span>
                <Pill tone={x.status === 'ready' ? 'ok' : x.status === 'failed' ? 'danger' : 'cyan'}>{humanize(x.status)}</Pill>
                <span className="ml-auto text-xs text-subtle">started <Time iso={x.created_at} /></span>
              </div>
              {x.status !== 'ready' && x.status !== 'failed' && (
                <div className="mt-2 h-2 overflow-hidden rounded-full bg-fg/10" role="progressbar" aria-label="Export progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={x.progress}>
                  <div className="h-full rounded-full bg-cyan transition-[width]" style={{ width: `${x.progress}%` }} />
                </div>
              )}
              {x.files && (
                <table className="mt-2 w-full text-xs" aria-label={`Files in ${x.id}`}>
                  <tbody>{x.files.map((f) => <tr key={f.name} className="border-b border-line/10 last:border-0"><td className="py-1 font-mono">{f.name}</td><td className="num py-1 text-right text-muted">{(f.bytes / 1e6).toFixed(1)} MB</td><td className="py-1 pl-3 font-mono text-subtle" title={f.sha256}>sha256 {shortHash(f.sha256, 16)}</td></tr>)}</tbody>
                </table>
              )}
              {x.manifest_sha256 && <p className="mt-1 text-[11px] text-subtle">Manifest sha256 <span className="font-mono">{x.manifest_sha256}</span></p>}
              {x.status === 'ready' && <Button size="sm" className="mt-2" onClick={() => void downloadExport(x).catch((e) => fromError(e, 'Download failed'))} aria-label={`Download export ${x.id}`}><Download className="h-3.5 w-3.5" aria-hidden /> Download (.zip)</Button>}
              {x.error && <p className="mt-1 text-sm text-sev-critical">{x.error}</p>}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ metering */
function MeteringTab() {
  const range = useMemo(() => ({ from: new Date(Date.now() - 30 * 86_400_000).toISOString(), to: new Date().toISOString() }), []);
  const q = useMetering(range);
  const { fromError } = useToast();
  const [busy, setBusy] = useState(false);
  const m = q.data;
  async function csv() {
    setBusy(true);
    try {
      await downloadMeteringCsv(range);
    } catch (e) {
      fromError(e, 'CSV download failed');
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel title="Usage metering · last 30 days" icon={BarChart3} actions={<Button size="sm" onClick={() => void csv()} loading={busy}><Download className="h-3.5 w-3.5" aria-hidden /> Download CSV</Button>}>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : m ? (
        <>
          <dl className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Stat label="Ingested events">{m.ingest_events.toLocaleString()}</Stat>
            <Stat label="Analyzed alerts">{m.analyzed_alerts.toLocaleString()}</Stat>
            <Stat label="Model tokens">{m.model_tokens.toLocaleString()}</Stat>
            <Stat label="Storage"><span className="inline-flex items-center gap-1"><Database className="h-3.5 w-3.5 text-subtle" aria-hidden />{(m.storage_bytes / 1e9).toFixed(1)} GB</span></Stat>
            <Stat label="Connectors">{m.connector_count}</Stat>
          </dl>
          {m.daily && m.daily.length > 1 && (
            <figure className="mt-4">
              <figcaption className="mb-1 text-xs text-muted">Ingested events per day</figcaption>
              <div className="h-16"><Sparkline values={m.daily.map((d) => d.ingest_events)} label={`Ingested events per day, ${m.daily.length} days`} /></div>
            </figure>
          )}
        </>
      ) : null}
    </Panel>
  );
}

export function CompliancePage() {
  const s = useSession();
  // admin:settings:read (admin, auditor) opens the page; admin:settings (admin) edits. Exports (tenant data) are admin only.
  const edit = s.can('manageUsers');
  if (s.me && !s.can('viewAdminSettings')) return <><PageHeader eyebrow="Administration" title="Data & compliance" /><div className="glass"><EmptyState icon={Archive} title="Restricted">{denyReason.viewAdminSettings}</EmptyState></div></>;
  const readOnly = !edit;
  return (
    <>
      <PageHeader eyebrow="Administration" title="Data & compliance" subtitle="External audit shipping, retention, tenant export, usage metering, network labels and tenant policies."
        actions={readOnly && s.me ? <Pill tone="neutral">Read-only</Pill> : undefined} />
      {readOnly && s.me && <p role="note" className="glass mb-4 p-3 text-sm text-muted">{READ_ONLY_ADMIN} Tenant exports are not available to auditors.</p>}
      <Tabs defaultValue="sink">
        <TabsList aria-label="Compliance views" className="overflow-x-auto">
          <TabsTrigger value="sink"><Archive className="h-4 w-4" aria-hidden /> Audit sink</TabsTrigger>
          <TabsTrigger value="retention"><Timer className="h-4 w-4" aria-hidden /> Retention</TabsTrigger>
          {edit && <TabsTrigger value="export"><FileArchive className="h-4 w-4" aria-hidden /> Data export</TabsTrigger>}
          <TabsTrigger value="metering"><BarChart3 className="h-4 w-4" aria-hidden /> Usage metering</TabsTrigger>
          <TabsTrigger value="labels"><Network className="h-4 w-4" aria-hidden /> Network labels</TabsTrigger>
          <TabsTrigger value="policies"><Scale className="h-4 w-4" aria-hidden /> Portal &amp; scoring</TabsTrigger>
        </TabsList>
        <TabsContent value="sink" className="pt-5 outline-none"><AuditSinkTab readOnly={readOnly} /></TabsContent>
        <TabsContent value="retention" className="pt-5 outline-none"><RetentionTab readOnly={readOnly} /><RetentionRuns readOnly={readOnly} /></TabsContent>
        {edit && <TabsContent value="export" className="pt-5 outline-none"><ExportTab /></TabsContent>}
        <TabsContent value="metering" className="pt-5 outline-none"><MeteringTab /></TabsContent>
        <TabsContent value="labels" className="pt-5 outline-none"><NetworkLabelsTab readOnly={readOnly} /></TabsContent>
        <TabsContent value="policies" className="space-y-4 pt-5 outline-none"><PortalSettingsPanel readOnly={readOnly} /><ScoringPanel readOnly={readOnly} /></TabsContent>
      </Tabs>
    </>
  );
}
