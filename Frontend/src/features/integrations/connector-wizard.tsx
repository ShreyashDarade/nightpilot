import { CheckCircle2, ChevronLeft, ChevronRight, Globe2, History, Lock, ScrollText, XCircle } from 'lucide-react';
import { useRef, useState } from 'react';
import { useApiMutations } from '@/api/hooks/core';
import { canBackfill, configErrors, configValues, jobEvents, jobPercent, startBackfill, typedConfig, useBackfill, useConnectorTypes } from '@/api/hooks/admin';
import { ConfigFieldInput } from './config-fields';
import type { Connector, ConnectorType, ConnectorTypeManifest } from '@/api/types';
import { Pill } from '@/components/badges';
import { Button } from '@/components/ui/button';
import { ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { useIntentKey } from '@/lib/domain/intent';

const STEPS = ['Type', 'Review', 'Configure', 'Test', 'Backfill'] as const;

function ManifestReview({ m }: { m: ConnectorTypeManifest }) {
  const L = ({ title, icon: Icon, items }: { title: string; icon: typeof Lock; items: string[] }) => (
    <section>
      <h4 className="label-caps mb-1 flex items-center gap-1.5"><Icon className="h-3.5 w-3.5" aria-hidden /> {title}</h4>
      {items.length ? <ul className="list-disc space-y-0.5 pl-5 text-sm text-muted">{items.map((x) => <li key={x} className="break-words">{x}</li>)}</ul> : <p className="text-sm text-subtle">None</p>}
    </section>
  );
  return (
    <div className="space-y-4" aria-label="Connector manifest">
      <p className="text-sm">{m.description}</p>
      <div className="grid gap-4 sm:grid-cols-2">
        <L title="Required scopes" icon={Lock} items={m.required_scopes} />
        <L title="Fields collected" icon={ScrollText} items={m.fields_collected} />
        <L title="Egress destinations" icon={Globe2} items={m.egress_hosts} />
        <L title="Supported versions" icon={History} items={m.supported_versions} />
        {m.supported_actions.length > 0 && <L title="Response actions" icon={ScrollText} items={m.supported_actions} />}
        {m.known_limitations.length > 0 && <L title="Known limitations" icon={XCircle} items={m.known_limitations} />}
      </div>
      {(m.rate_limit || m.retry_policy) && (
        <dl className="grid gap-2 text-xs text-muted sm:grid-cols-2">
          {m.rate_limit && <div><dt className="label-caps">Rate limit</dt><dd className="mt-0.5">{m.rate_limit}</dd></div>}
          {m.retry_policy && <div><dt className="label-caps">Retry policy</dt><dd className="mt-0.5">{m.retry_policy}</dd></div>}
        </dl>
      )}
      <p role="note" className="rounded-lg border border-line/25 bg-raised/40 p-3 text-xs text-muted"><strong className="text-fg">Licensing:</strong> {m.licensing_note}</p>
    </div>
  );
}

export function BackfillProgress({ jobId }: { jobId: string }) {
  const q = useBackfill(jobId);
  const j = q.data;
  if (!j) return <LoadingRows rows={1} />;
  const pct = jobPercent(j);
  const done = j.status === 'succeeded' || j.status === 'done';
  return (
    <div role="status" aria-live="polite" className="space-y-1.5">
      <div className="flex items-center justify-between text-sm">
        <span>{done ? 'Backfill complete' : j.status === 'failed' ? `Backfill failed${j.error_category ? `: ${j.error_category.replace(/_/g, ' ')}` : ''}` : j.status === 'queued' ? 'Queued…' : 'Backfilling…'}</span>
        <span className="num text-subtle">{pct != null ? `${pct}% · ` : ''}{jobEvents(j).toLocaleString()} events</span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-fg/10" role="progressbar" aria-label="Backfill progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct ?? undefined}>
        <div className={cn('h-full rounded-full transition-[width]', j.status === 'failed' ? 'bg-sev-critical' : 'bg-cyan', pct == null && 'animate-pulse')} style={{ width: `${pct ?? 35}%` }} />
      </div>
    </div>
  );
}

/** Backfill form shared by the wizard's last step and the connector card. At most 30 days. */
export function BackfillForm({ connectorId, onStarted }: { connectorId: string; onStarted?: (id: string) => void }) {
  const { fromError } = useToast();
  const intent = useIntentKey();
  const toInput = (d: Date) => d.toISOString().slice(0, 10);
  const [from, setFrom] = useState(toInput(new Date(Date.now() - 7 * 86_400_000)));
  const [to, setTo] = useState(toInput(new Date()));
  const [job, setJob] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function start() {
    setBusy(true);
    try {
      const j = await startBackfill(connectorId, { from: new Date(from).toISOString(), to: new Date(`${to}T23:59:59Z`).toISOString() }, intent.key);
      intent.reset();
      setJob(j.id);
      onStarted?.(j.id);
    } catch (e) {
      fromError(e, 'Backfill could not start');
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="From (UTC date)" hint="The first day to load. The whole range can be at most 30 days.">{(p) => <Input {...p} type="date" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
        <Field label="To (UTC date)" hint="At most 30 days per backfill.">{(p) => <Input {...p} type="date" value={to} onChange={(e) => setTo(e.target.value)} />}</Field>
      </div>
      {job ? <BackfillProgress jobId={job} /> : <Button variant="primary" onClick={() => void start()} loading={busy}>Start backfill</Button>}
    </div>
  );
}

export function ConnectorWizard({ onClose }: { onClose: () => void }) {
  const types = useConnectorTypes();
  const m = useApiMutations();
  const { toast, fromError } = useToast();
  const [step, setStep] = useState(0);
  const [type, setType] = useState<string | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [name, setName] = useState('');
  const [config, setConfig] = useState<Record<string, string>>({});
  const [touched, setTouched] = useState(false);
  const secretRef = useRef<HTMLInputElement>(null);
  const [hasSecret, setHasSecret] = useState(false);
  const [created, setCreated] = useState<Connector | null>(null);
  const [diag, setDiag] = useState<{ ok: boolean; lines: string[] } | null>(null);

  const man = types.data?.find((t) => t.type === type) ?? null;
  const secretField = man?.secret ?? null;
  const fieldErrors = man ? configErrors(man.config_fields, config) : {};
  const missing = man ? man.config_fields.filter((f) => fieldErrors[f.name]).map((f) => f.label) : [];

  async function createAndTest() {
    if (!man) return;
    let secret = secretRef.current?.value ?? '';
    if (secretRef.current) secretRef.current.value = ''; // write-only: cleared before the request, never re-rendered
    setHasSecret(false);
    try {
      const cfg = typedConfig(man.config_fields, config);
      const c = await m.createConnector.mutateAsync({ type: man.type as ConnectorType, name: name.trim(), config: cfg, secret: secret || null });
      secret = '';
      setCreated(c);
      setStep(3);
      const r = await m.testConnector.mutateAsync(c.id);
      setDiag({ ok: r.ok, lines: r.diagnostics });
    } catch (e) {
      fromError(e, 'Could not create the connector');
    }
  }

  const canNext = step === 0 ? !!man : step === 1 ? reviewed : step === 2 ? !!name.trim() && missing.length === 0 && (!secretField?.required || hasSecret) : step === 3 ? !!created : false;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Add a connector" description="Guided setup from the connector's manifest. Credentials are write-only." width="max-w-3xl">
      <ol className="mb-5 flex flex-wrap gap-2" aria-label="Setup steps">
        {STEPS.map((s, i) => (
          <li key={s} aria-current={i === step ? 'step' : undefined} className={cn('rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset', i === step ? 'bg-cyan/15 text-cyan-text ring-cyan/40' : i < step ? 'text-ok ring-ok/35' : 'text-subtle ring-line/25')}>
            {i + 1}. {s}
          </li>
        ))}
      </ol>
      {types.isLoading ? <LoadingRows rows={3} /> : types.isError ? <ErrorState error={types.error} compact /> : (
        <>
          {step === 0 && (
            <div role="radiogroup" aria-label="Connector type" className="grid gap-2 sm:grid-cols-2">
              {types.data?.map((t) => (
                <button key={t.type} type="button" role="radio" aria-checked={type === t.type} onClick={() => setType(t.type)} className={cn('rounded-lg border p-3 text-left', type === t.type ? 'border-cyan bg-cyan/10' : 'border-line/25 hover:border-line/50')}>
                  <span className="flex items-center justify-between gap-2"><span className="font-medium">{t.name}</span><Pill tone={t.direction === 'action' ? 'warn' : 'cyan'}>{t.direction}</Pill></span>
                  <span className="mt-1 block text-xs text-muted">{t.description}</span>
                </button>
              ))}
            </div>
          )}
          {step === 1 && man && (
            <>
              <ManifestReview m={man} />
              <label className="mt-4 flex items-start gap-2 text-sm">
                <input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
                I have reviewed the scopes, collected fields, egress hosts and licensing for {man.name}.
              </label>
            </>
          )}
          {step === 2 && man && (
            <form className="space-y-3" autoComplete="off" onSubmit={(e) => e.preventDefault()}>
              <Field label="Name">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder={`${man.name} · production`} />}</Field>
              {man.config_fields.map((f) => (
                <ConfigFieldInput key={f.name} f={f} value={config[f.name] ?? ''} error={touched ? fieldErrors[f.name] : undefined} onChange={(v) => { setTouched(true); setConfig({ ...config, [f.name]: v }); }} />
              ))}
              {secretField && (
                <Field label={`${secretField.label}${secretField.required ? '' : ' (optional)'}`} hint={`${secretField.format ? `Format: ${secretField.format}. ` : ''}Write-only: stored in the secrets store, never shown again.`}>
                  {(p) => <Input {...p} ref={secretRef} type="password" autoComplete="new-password" spellCheck={false} defaultValue="" data-1p-ignore data-lpignore="true" onChange={(e) => setHasSecret(e.target.value.length > 0)} className="font-mono" />}
                </Field>
              )}
              {missing.length > 0 && <p className="text-xs text-warn">Required: {missing.join(', ')}</p>}
            </form>
          )}
          {step === 3 && (
            <div className="space-y-3">
              {!diag ? <LoadingRows rows={2} /> : (
                <div role="status" className="rounded-lg border border-line/25 bg-void/40 p-3">
                  <p className={cn('mb-1 flex items-center gap-1.5 text-sm font-medium', diag.ok ? 'text-ok' : 'text-sev-critical')}>{diag.ok ? <CheckCircle2 className="h-4 w-4" aria-hidden /> : <XCircle className="h-4 w-4" aria-hidden />}{diag.ok ? 'Connection test passed' : 'Connection test failed'}</p>
                  <ul className="space-y-0.5 font-mono text-[11px] text-muted">{diag.lines.map((l, i) => <li key={`${i}-${l}`}>{l}</li>)}</ul>
                </div>
              )}
              {created && <p className="text-xs text-subtle">Created <span className="font-mono">{created.id}</span>{created.secret_ref && <> · secret stored as <span className="font-mono">{created.secret_ref}</span></>}.</p>}
            </div>
          )}
          {step === 4 && created && <BackfillForm connectorId={created.id} onStarted={() => toast({ tone: 'info', title: 'Backfill started', description: 'Historic events are ingested in the background; dedupe makes re-runs safe.' })} />}
        </>
      )}
      <div className="mt-6 flex flex-wrap justify-between gap-2">
        <Button variant="ghost" onClick={() => (step === 0 || step >= 3 ? onClose() : setStep(step - 1))}>
          {step === 0 || step >= 3 ? 'Close' : <><ChevronLeft className="h-4 w-4" aria-hidden /> Back</>}
        </Button>
        {step < 2 && <Button variant="primary" disabled={!canNext} onClick={() => { if (step === 1 && man) setConfig((c) => ({ ...configValues(man.config_fields), ...c })); setStep(step + 1); }}>Next <ChevronRight className="h-4 w-4" aria-hidden /></Button>}
        {step === 2 && <Button variant="primary" disabled={!canNext} loading={m.createConnector.isPending} onClick={() => void createAndTest()}>Create and test</Button>}
        {step === 3 && created && canBackfill(man ?? undefined, created.type) && <Button variant="primary" disabled={!diag} onClick={() => setStep(4)}>Backfill history <ChevronRight className="h-4 w-4" aria-hidden /></Button>}
        {step === 4 && <Button variant="primary" onClick={onClose}>Done</Button>}
      </div>
    </Dialog>
  );
}
