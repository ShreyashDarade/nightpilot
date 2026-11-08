import { Activity, AlertTriangle, Bot, Cpu, Globe2, HardDrive, KeyRound, PlugZap, RefreshCw, Save, ShieldCheck, ShieldOff, SlidersHorizontal, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { isStaleVersion, useAiMutations, useAiModels, useAiProviders, useAiRecommended, useAiSettings, useAiUsage } from '@/api/hooks/ai-models';
import type { AIModelInfo, AIProviderId, AIProviderInfo, AIPurpose, AIPurposeSetting, AIRecommended, AISettings, AISettingsUpdate } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { useReauth } from '@/components/reauth';
import { HIGHER_COST_FACTOR, MOONSHOT_REGIONS, PROVIDER_ORDER, costDisplay, PURPOSES, contextLabel, isHigherCost, maskedKey, priceLabel, providerLabel, purposeLabel, sortCheapestFirst, statusMeta } from '@/lib/domain/ai-format';
import { cn } from '@/lib/ui/cn';
import { usd } from '@/lib/ui/format';
import { actorLabel } from '@/lib/domain/people';
import { aiAccess, denyReason } from '@/lib/auth/permissions';
import { RemoveKeyDialog, SetKeyDialog } from './key-dialogs';
import { ScoringPanel } from './scoring-panel';

/* ------------------------------------------------------------------ provider cards */
export function ProviderCard({ p, canTest, canEdit, me, region, onRegion, regionBusy }: { p: AIProviderInfo; canTest: boolean; canEdit: boolean; me?: string; region?: string; onRegion?: (r: string) => void; regionBusy?: boolean }) {
  const m = useAiMutations();
  const { toast, fromError } = useToast();
  const [dialog, setDialog] = useState<'set' | 'remove' | null>(null);
  const st = statusMeta[p.status];
  async function test() {
    try {
      const r = await m.test.mutateAsync({ provider: p.id });
      toast(r.ok
        ? { tone: 'success', title: `${p.name}: connection OK`, description: `${r.latency_ms ?? '—'} ms · ${r.models_found} model${r.models_found === 1 ? '' : 's'} found` }
        : { tone: 'error', title: `${p.name}: ${statusMeta[r.status === 'bad_response' ? 'unreachable' : r.status].label}`, description: r.error_category ? `Reason: ${r.error_category.replace(/_/g, ' ')}` : undefined });
    } catch (e) {
      fromError(e, 'Test failed to run');
    }
  }
  return (
    <li className="glass flex flex-col p-4" aria-label={`${p.name} provider`}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 font-display text-base font-semibold">
            {p.hosted ? <Globe2 className="h-4 w-4 text-cyan-text" aria-hidden /> : p.id === 'deterministic' ? <Cpu className="h-4 w-4 text-cyan-text" aria-hidden /> : <HardDrive className="h-4 w-4 text-cyan-text" aria-hidden />}
            {providerLabel[p.id]}
          </p>
          <p className="mt-0.5 text-xs text-subtle">{p.hosted ? 'Hosted' : p.id === 'deterministic' ? 'Built in · always available' : 'Local'}{p.api_host && <> · <span className="font-mono">{p.api_host}</span></>}</p>
        </div>
        <Pill tone={st.tone}>{st.label}</Pill>
      </div>
      {(p.unconfirmed?.length ?? 0) > 0 && (
        <Tooltip content={`Not confirmed by the provider yet: ${p.unconfirmed!.map((u) => u.replace(/_/g, ' ')).join(', ')}. Costs may show as unmetered.`}>
          <p tabIndex={0} className="mt-1 inline-flex w-fit items-center gap-1 text-[11px] text-warn underline decoration-dotted underline-offset-2">
            <AlertTriangle className="h-3 w-3" aria-hidden /> Some details unconfirmed
          </p>
        </Tooltip>
      )}
      {p.id === 'moonshot' && onRegion && (
        <Field label="Region" className="mt-3" hint="Which regional address of the provider TriagePilot will contact.">
          {(fp) => (
            <Select {...fp} value={region ?? 'global'} disabled={!canEdit || regionBusy} onChange={(e) => onRegion(e.target.value)} className="h-8 py-1 text-xs">
              {MOONSHOT_REGIONS.map((r) => <option key={r.id} value={r.id}>{r.label} · {r.host}</option>)}
            </Select>
          )}
        </Field>
      )}
      <dl className="mt-3 grid grid-cols-2 gap-2 text-xs">
        <div>
          <dt className="label-caps">Key</dt>
          <dd className="mt-0.5 font-mono text-sm">{p.key_required ? maskedKey(p.key_configured ? p.key_last4 : null) : <span className="font-sans text-subtle">Not needed</span>}</dd>
          {p.key_configured && <dd className="text-subtle">{actorLabel(p.key_set_by, me)} · <Time iso={p.key_set_at} /></dd>}
        </div>
        <div>
          <dt className="label-caps">Last test</dt>
          <dd className="mt-0.5 text-sm">{p.last_tested_at ? <><span className="num">{p.last_test_latency_ms != null ? `${p.last_test_latency_ms} ms` : '—'}</span> <Time iso={p.last_tested_at} className="text-xs text-subtle" /></> : <span className="text-subtle">Never</span>}</dd>
          {p.last_error_category && <dd className="text-warn">{p.last_error_category.replace(/_/g, ' ')}</dd>}
        </div>
      </dl>
      <div className="mt-auto flex flex-wrap gap-2 pt-4">
        <Tooltip content={canTest ? 'One cheap call (e.g. list models) with a 10 s timeout' : denyReason.testAi}>
          <span><Button size="xs" onClick={() => void test()} disabled={!canTest} loading={m.test.isPending} aria-label={`Test connection to ${p.name}`}><PlugZap className="h-3 w-3" aria-hidden /> Test connection</Button></span>
        </Tooltip>
        {p.key_required && canEdit && (
          <Button size="xs" variant="primary" onClick={() => setDialog('set')} aria-label={`${p.key_configured ? 'Replace' : 'Set'} ${p.name} key`}><KeyRound className="h-3 w-3" aria-hidden /> {p.key_configured ? 'Replace key' : 'Set key'}</Button>
        )}
        {p.key_required && canEdit && p.key_configured && (
          <Button size="xs" variant="ghost" onClick={() => setDialog('remove')} aria-label={`Remove ${p.name} key`}><Trash2 className="h-3 w-3" aria-hidden /> Remove</Button>
        )}
      </div>
      {dialog === 'set' && <SetKeyDialog provider={p} onClose={() => setDialog(null)} />}
      {dialog === 'remove' && <RemoveKeyDialog provider={p} onClose={() => setDialog(null)} />}
    </li>
  );
}

/* ------------------------------------------------------------------ model selection */
const modelOption = (m: AIModelInfo, rec: boolean, pricey: boolean) =>
  [m.display_name, `${contextLabel(m.context_window)} ctx`, priceLabel(m), pricey ? 'higher cost' : null, m.source === 'provider_api' ? 'live' : 'catalog', rec ? 'recommended' : null].filter(Boolean).join(' · ');

function ModelPicker({ purpose, value, providers, disabled, onChange, recommended }: { purpose: AIPurpose; value: AIPurposeSetting; providers: AIProviderInfo[]; disabled: boolean; onChange: (v: AIPurposeSetting) => void; recommended?: AIRecommended }) {
  const models = useAiModels(value.provider);
  // Cheapest first (prices from the models endpoint); unpriced models last, labelled unmetered.
  const list = value.provider === 'deterministic' ? [] : sortCheapestFirst(models.data ?? []);
  const pricey = (m: AIModelInfo) => isHigherCost(m, list);
  const sel = list.find((m) => m.id === value.model);
  const prov = providers.find((p) => p.id === value.provider);
  const recLimits = recommended?.purposes?.[purpose];
  // When the provider changes, preselect the API's recommended model for this purpose (the cheapest capable one),
  // else one tagged for it, else the cheapest listed.
  useEffect(() => {
    if (disabled || value.provider === 'deterministic' || !models.data?.length) return;
    if (!models.data.some((m) => m.id === value.model)) {
      const recId = recommended?.models?.[value.provider]?.[purpose];
      const sorted = sortCheapestFirst(models.data);
      const best = sorted.find((m) => m.id === recId) ?? sorted.find((m) => m.recommended_for.includes(purpose)) ?? sorted[0]!;
      onChange({ ...value, model: best.id });
    }
  }, [models.data, value.provider]); // eslint-disable-line react-hooks/exhaustive-deps
  const isRec = (m: AIModelInfo) => recommended?.models?.[value.provider]?.[purpose] === m.id || m.recommended_for.includes(purpose);
  const t = purposeLabel[purpose];
  return (
    <fieldset className="rounded-lg border border-line/20 p-3" aria-label={`${t.label} model`}>
      <legend className="px-1 text-sm font-semibold">{t.label}</legend>
      <p className="mb-2 text-xs text-subtle">{t.hint}</p>
      <div className="grid gap-3 md:grid-cols-[12rem_minmax(0,1fr)]">
        <Field label="Provider">
          {(fp) => (
            <Select {...fp} value={value.provider} disabled={disabled} onChange={(e) => onChange({ ...value, provider: e.target.value as AIProviderId, model: e.target.value === 'deterministic' ? 'deterministic' : '' })}>
              {PROVIDER_ORDER.map((id) => {
                const p = providers.find((x) => x.id === id);
                return <option key={id} value={id}>{providerLabel[id]}{p?.key_required && !p.key_configured ? ' (no key)' : ''}</option>;
              })}
            </Select>
          )}
        </Field>
        <Field label="Model" hint={value.provider === 'deterministic' ? 'Rules-based; no data leaves the deployment.' : undefined}>
          {(fp) =>
            value.provider === 'deterministic' ? (
              <Select {...fp} disabled value="deterministic"><option value="deterministic">Deterministic (rules)</option></Select>
            ) : models.isLoading ? (
              <Select {...fp} disabled><option>Loading models…</option></Select>
            ) : models.isError ? (
              <p className="text-sm text-sev-critical">Could not list models.</p>
            ) : (
              <Select {...fp} value={value.model} disabled={disabled} onChange={(e) => onChange({ ...value, model: e.target.value })}>
                {!sel && <option value="">Select a model…</option>}
                {list.map((m) => <option key={m.id} value={m.id}>{modelOption(m, isRec(m), pricey(m))}</option>)}
              </Select>
            )
          }
        </Field>
      </div>
      {sel && (
        <p className="mt-2 flex flex-wrap items-center gap-1.5 text-xs" aria-label="Selected model details">
          <span className="font-mono text-muted">{sel.id}</span>
          <Pill tone={sel.source === 'provider_api' ? 'cyan' : 'neutral'}>{sel.source === 'provider_api' ? 'Live from provider' : 'Bundled catalog'}</Pill>
          <Pill>{contextLabel(sel.context_window)} context</Pill>
          <Pill tone={sel.input_usd_per_mtok == null ? 'warn' : 'neutral'} title={sel.input_usd_per_mtok == null ? 'Price unknown: run cost is recorded as null, never guessed' : undefined}>{priceLabel(sel)}</Pill>
          {pricey(sel) && <Pill tone="warn" title={`Costs ${HIGHER_COST_FACTOR}x or more than the cheapest priced model from this provider`}>higher cost · {priceLabel(sel)}</Pill>}
          {isRec(sel) && <Pill tone="ok">recommended</Pill>}
        </p>
      )}
      {prov && prov.key_required && !prov.key_configured && <p className="mt-2 flex items-center gap-1.5 text-xs text-warn"><AlertTriangle className="h-3.5 w-3.5" aria-hidden /> No key for {prov.name}: this purpose runs deterministic until one is set.</p>}
      <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:max-w-md">
        <Field label="Max output tokens (64–32000)" hint={recLimits?.max_output_tokens ? `Recommended: ${recLimits.max_output_tokens}` : undefined}>{(fp) => <Input {...fp} type="number" min={64} max={32000} disabled={disabled} value={value.max_output_tokens} onChange={(e) => onChange({ ...value, max_output_tokens: Number(e.target.value) })} />}</Field>
        <Field label="Timeout, seconds (5–120)" hint={recLimits?.timeout_s ? `Recommended: ${recLimits.timeout_s} s` : undefined}>{(fp) => <Input {...fp} type="number" min={5} max={120} disabled={disabled} value={value.timeout_s} onChange={(e) => onChange({ ...value, timeout_s: Number(e.target.value) })} />}</Field>
      </div>
    </fieldset>
  );
}

/* ------------------------------------------------------------------ settings form */
const toUpdate = (s: AISettings): AISettingsUpdate => ({
  allow_hosted: s.allow_hosted,
  purposes: s.purposes,
  fallback_to_deterministic: s.fallback_to_deterministic,
  max_cost_per_run_usd: s.max_cost_per_run_usd,
  monthly_budget_usd: s.monthly_budget_usd ?? null,
  redact_before_hosted: s.redact_before_hosted,
  provider_regions: s.provider_regions ?? {},
  pseudonymize_entities: s.pseudonymize_entities ?? true,
});

/** Client-side bounds so obviously invalid settings are caught before the PUT. */
export function settingsErrors(d: AISettingsUpdate): string[] {
  const e: string[] = [];
  PURPOSES.forEach((p) => {
    const x = d.purposes[p];
    if (x.provider !== 'deterministic' && !x.model) e.push(`${purposeLabel[p].label}: choose a model.`);
    if (!(x.max_output_tokens >= 64 && x.max_output_tokens <= 32000)) e.push(`${purposeLabel[p].label}: max output tokens must be 64–32000.`);
    if (!(x.timeout_s >= 5 && x.timeout_s <= 120)) e.push(`${purposeLabel[p].label}: timeout must be 5–120 s.`);
  });
  if (!(d.max_cost_per_run_usd >= 0 && d.max_cost_per_run_usd <= 20)) e.push('Max cost per run must be $0–$20.');
  if (d.monthly_budget_usd != null && !(d.monthly_budget_usd >= 0)) e.push('Monthly budget must be $0 or more.');
  return e;
}

export function Switch({ checked, onChange, disabled, label, children }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label: string; children?: ReactNode }) {
  return (
    <div className="flex items-start gap-3">
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cn('relative mt-0.5 h-6 w-11 shrink-0 rounded-full border transition-colors disabled:opacity-50', checked ? 'border-cyan bg-cyan/80' : 'border-line/40 bg-fg/10')}
      >
        <span aria-hidden className={cn('absolute top-0.5 h-[18px] w-[18px] rounded-full bg-fg shadow transition-[left]', checked ? 'left-[22px]' : 'left-0.5')} />
      </button>
      <div className="text-sm">
        <p className="font-medium">{label} <span className="text-xs font-normal text-subtle">· {checked ? 'On' : 'Off'}</span></p>
        {children && <div className="mt-0.5 text-xs text-muted">{children}</div>}
      </div>
    </div>
  );
}

export function SettingsForm({ settings, providers, canEdit, onReload, recommended }: { settings: AISettings; providers: AIProviderInfo[]; canEdit: boolean; onReload: () => void; recommended?: AIRecommended }) {
  const m = useAiMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog: reauthDialog } = useReauth();
  const [confirmUnmask, setConfirmUnmask] = useState(false);
  /** The server version the draft is based on (sent as If-Match). */
  const [loaded, setLoaded] = useState<AISettings>(settings);
  const [draft, setDraft] = useState<AISettingsUpdate>(() => toUpdate(settings));
  const [stale, setStale] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const reloadRequested = useRef(false);
  const dirty = JSON.stringify(draft) !== JSON.stringify(toUpdate(loaded));
  // A newer server version replaces the draft only if nothing is being edited, or the user asked to reload.
  useEffect(() => {
    if (settings.version === loaded.version) return;
    if (!dirty || reloadRequested.current) {
      reloadRequested.current = false;
      setLoaded(settings);
      setDraft(toUpdate(settings));
      setStale(null);
    }
  }, [settings]); // eslint-disable-line react-hooks/exhaustive-deps
  const errors = settingsErrors(draft);
  const hostedPicked = PURPOSES.filter((p) => providers.find((x) => x.id === draft.purposes[p].provider)?.hosted);

  async function save() {
    setStale(null);
    // Turning pseudonymization off sends raw entity values to the provider: a re-authentication moment.
    let reauthToken: string | undefined;
    if ((loaded.pseudonymize_entities ?? true) && draft.pseudonymize_entities === false) {
      const t = await ensure('Confirm your identity to send raw entity values to hosted models.');
      if (!t) return;
      reauthToken = t;
    }
    try {
      const { settings: s, warnings: w } = await m.saveSettings.mutateAsync({ version: loaded.version, body: draft, reauthToken });
      setLoaded(s);
      setDraft(toUpdate(s));
      setWarnings(w);
      toast({ tone: 'success', title: 'AI settings saved', description: `Version ${s.version}. New runs use these settings; runs record the version they used.` });
    } catch (e) {
      if (isStaleVersion(e)) setStale((e as Error).message);
      else fromError(e, 'Could not save AI settings');
    }
  }

  const setPurpose = (p: AIPurpose, v: AIPurposeSetting) => setDraft((d) => ({ ...d, purposes: { ...d.purposes, [p]: v } }));
  const ro = !canEdit;
  return (
    <div className="space-y-4">
      {stale && (
        <div role="alert" className="glass flex flex-wrap items-center gap-3 border-warn/50 p-3 text-sm">
          <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
          <span className="flex-1"><strong className="text-warn">Settings changed, reload.</strong> Someone saved a newer version while you were editing, so nothing was saved. {stale}</span>
          <Button size="sm" onClick={() => { reloadRequested.current = true; onReload(); }}><RefreshCw className="h-3.5 w-3.5" aria-hidden /> Reload settings</Button>
        </div>
      )}
      {warnings.length > 0 && (
        <div role="alert" className="glass border-warn/50 p-3 text-sm">
          <p className="flex items-center gap-2 font-medium text-warn"><AlertTriangle className="h-4 w-4" aria-hidden /> Saved, with warnings</p>
          <ul className="mt-1 list-disc pl-6 text-muted">{warnings.map((w, i) => <li key={`${i}-${w}`}>{w}</li>)}</ul>
          <Button size="xs" variant="ghost" className="mt-1" onClick={() => setWarnings([])}>Dismiss</Button>
        </div>
      )}
      <Panel title="Policy" icon={ShieldCheck} id="ai-policy" actions={<span className="text-xs text-subtle">Version {loaded.version} · {actorLabel(loaded.updated_by)} · <Time iso={loaded.updated_at} /></span>}>
        <div className="space-y-4">
          <div className={cn('rounded-lg border p-3', draft.allow_hosted ? 'border-warn/40 bg-warn/[0.06]' : 'border-ok/35 bg-ok/[0.05]')}>
            <Switch checked={draft.allow_hosted} disabled={ro} onChange={(v) => setDraft((d) => ({ ...d, allow_hosted: v }))} label="Allow hosted models">
              {draft.allow_hosted ? (
                <>Purposes that name a hosted provider with a key send {draft.redact_before_hosted ? 'redacted ' : ''}alert context to that provider’s API host only. Everything else stays deterministic.</>
              ) : (
                <><ShieldOff className="mr-1 inline h-3.5 w-3.5" aria-hidden />Off: every purpose runs on the deterministic provider and <strong className="text-fg">no data leaves this deployment</strong>, whatever is selected below.</>
              )}
            </Switch>
            {!draft.allow_hosted && hostedPicked.length > 0 && <p className="mt-2 text-xs text-subtle">{hostedPicked.map((p) => purposeLabel[p].label).join(', ')} name{hostedPicked.length === 1 ? 's' : ''} a hosted provider but will run deterministic while this is off.</p>}
          </div>
          <Switch checked={draft.fallback_to_deterministic} disabled={ro} onChange={(v) => setDraft((d) => ({ ...d, fallback_to_deterministic: v }))} label="Fall back to deterministic">
            On a provider error, timeout or budget limit, finish the work deterministically and mark the run degraded with the reason. Off: the run fails instead.
          </Switch>
          <Switch checked={draft.redact_before_hosted} disabled={ro} onChange={(v) => setDraft((d) => ({ ...d, redact_before_hosted: v }))} label="Redact before sending to hosted models">
            Masks user names, internal hosts and IPs in the context sent to a hosted provider.
          </Switch>
          <Switch checked={draft.pseudonymize_entities !== false} disabled={ro} onChange={(v) => (v ? setDraft((d) => ({ ...d, pseudonymize_entities: true })) : setConfirmUnmask(true))} label="Pseudonymize entities">
            Mask hostnames, users, IPs, domains and hashes before sending to hosted models (typed tokens such as HOST_1, restored before verification and storage).
            {draft.pseudonymize_entities === false && <strong className="mt-1 block text-warn">Off: raw entity values reach the provider.</strong>}
          </Switch>
          <p role="note" className="flex items-start gap-2 rounded-lg border border-line/20 bg-raised/30 p-2.5 text-xs text-muted">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ok" aria-hidden />
            <span><strong className="text-fg">AI verdicts are advisory{loaded.ai_verdicts_advisory === false ? ' (off)' : ''}.</strong> An analyst disposition is required for every AI verdict, and nothing AI-derived can close, suppress or de-escalate an alert. This is fixed for now.</span>
          </p>
          <div className="grid gap-3 sm:grid-cols-2 lg:max-w-lg">
            <Field label="Max cost per run (USD, 0–20)">{(fp) => <Input {...fp} type="number" step="0.05" min={0} max={20} disabled={ro} value={draft.max_cost_per_run_usd} onChange={(e) => setDraft((d) => ({ ...d, max_cost_per_run_usd: Number(e.target.value) }))} />}</Field>
            <Field label="Monthly budget (USD)" hint="Blank = no budget.">{(fp) => <Input {...fp} type="number" step="1" min={0} disabled={ro} value={draft.monthly_budget_usd ?? ''} onChange={(e) => setDraft((d) => ({ ...d, monthly_budget_usd: e.target.value === '' ? null : Number(e.target.value) }))} />}</Field>
          </div>
        </div>
      </Panel>
      <ScoringPanel />
      <Panel title="Model per purpose" icon={SlidersHorizontal} id="ai-purposes">
        <div className="space-y-3">
          {PURPOSES.map((p) => <ModelPicker key={p} purpose={p} value={draft.purposes[p]} providers={providers} disabled={ro} onChange={(v) => setPurpose(p, v)} recommended={recommended} />)}
        </div>
      </Panel>
      {confirmUnmask && (
        <Dialog open onOpenChange={(o) => !o && setConfirmUnmask(false)} title="Send raw entity values to hosted models?"
          description="With pseudonymization off, real hostnames, user names, IP addresses, domains and file hashes from your alerts are sent to the hosted provider's API and may be logged there under the provider's terms."
          footer={<><Button variant="ghost" onClick={() => setConfirmUnmask(false)}>Keep masking</Button><Button variant="danger" onClick={() => { setDraft((d) => ({ ...d, pseudonymize_entities: false })); setConfirmUnmask(false); }}>Turn off pseudonymization</Button></>}>
          <p className="text-sm text-muted">Saving this change asks you to re-authenticate, and it is recorded in the audit log. Redaction (above) still applies if it is on.</p>
        </Dialog>
      )}
      {reauthDialog}
      {canEdit ? (
        <div className="glass sticky bottom-3 z-10 flex flex-wrap items-center gap-3 p-3">
          {errors.length > 0 ? <p role="alert" className="flex-1 text-sm text-sev-critical">{errors[0]}{errors.length > 1 ? ` (+${errors.length - 1} more)` : ''}</p> : <p className="flex-1 text-sm text-muted">{dirty ? 'Unsaved changes.' : 'All changes saved.'}</p>}
          <Button variant="ghost" disabled={!dirty} onClick={() => setDraft(toUpdate(loaded))}>Discard</Button>
          <Button variant="primary" onClick={() => void save()} loading={m.saveSettings.isPending} disabled={!dirty || errors.length > 0 || !!stale}><Save className="h-4 w-4" aria-hidden /> Save settings</Button>
        </div>
      ) : (
        <p role="note" className="text-sm text-muted">{denyReason.manageAi} You can view these settings and test connections.</p>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ usage */
function UsagePanel() {
  const range = useMemo(() => {
    const now = new Date();
    return { from: new Date(now.getFullYear(), now.getMonth(), 1).toISOString(), to: now.toISOString() };
  }, []);
  const q = useAiUsage(range);
  const u = q.data;
  const rows = u ? Object.entries(u.by_provider).sort((a, b) => (b[1].calls ?? 0) - (a[1].calls ?? 0)) : [];
  const budget = u?.monthly_budget_usd ?? null;
  const pctUsed = budget ? Math.min(100, ((u?.month_to_date_cost_usd ?? 0) / budget) * 100) : 0;
  return (
    <Panel title="Usage this month" icon={Activity} id="ai-usage" bodyClassName="p-0">
      {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : u ? (
        <>
          <div className="border-b border-line/15 p-4">
            <p className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
              <span><span className="label-caps">Month to date</span> <span className="num ml-2 font-display text-2xl font-semibold">{usd(u.month_to_date_cost_usd)}</span></span>
              <span className="text-xs text-subtle">{budget != null ? <>of {usd(budget)} budget · {pctUsed.toFixed(0)}%</> : 'No monthly budget set'}</span>
            </p>
            {budget != null && (
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-fg/10" role="progressbar" aria-label="Budget used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pctUsed)}>
                <div className={cn('h-full rounded-full', pctUsed >= 90 ? 'bg-sev-critical' : pctUsed >= 70 ? 'bg-warn' : 'bg-cyan')} style={{ width: `${pctUsed}%` }} />
              </div>
            )}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm" aria-label="AI usage by provider">
              <thead><tr className="border-b border-line/20 text-left">{['Provider', 'Calls', 'Tokens in / out', 'Cost', 'Latency p50 / p95', 'Errors', 'Fallbacks'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
              <tbody>
                {rows.map(([p, x]) => (
                  <tr key={p} className="border-b border-line/10 last:border-0">
                    <td className="px-4 py-2 font-medium">{providerLabel[p as AIProviderId] ?? p}</td>
                    <td className="num px-4 py-2">{(x.calls ?? 0).toLocaleString()}</td>
                    <td className="num px-4 py-2 text-muted">{(x.input_tokens ?? 0).toLocaleString()} / {(x.output_tokens ?? 0).toLocaleString()}</td>
                    <td className="num px-4 py-2">{(x.unmetered_calls ?? 0) > 0 && !x.cost_usd ? <span className="text-warn">{costDisplay(x.cost_usd, { unmeteredCalls: x.unmetered_calls, tokens: (x.input_tokens ?? 0) + (x.output_tokens ?? 0) })}</span> : <>{usd(x.cost_usd ?? 0)}{(x.unmetered_calls ?? 0) > 0 && <span className="block text-[11px] text-warn" title="Calls to models with an unknown price are not included in the cost">+{x.unmetered_calls} unmetered</span>}</>}</td>
                    <td className="num px-4 py-2 text-muted">{x.p50_latency_ms ?? '—'} / {x.p95_latency_ms ?? '—'} ms</td>
                    <td className={cn('num px-4 py-2', (x.errors ?? 0) > 0 && 'text-warn')}>{x.errors ?? 0}</td>
                    <td className={cn('num px-4 py-2', (x.fallbacks ?? 0) > 0 && 'text-warn')}>{x.fallbacks ?? 0}</td>
                  </tr>
                ))}
                {rows.length === 0 && <tr><td colSpan={7} className="px-4 py-3 text-subtle">No AI calls this month.</td></tr>}
              </tbody>
            </table>
          </div>
        </>
      ) : null}
    </Panel>
  );
}

/* ------------------------------------------------------------------ page */
export function AiModelsPage() {
  const s = useSession();
  const access = aiAccess(s.permissions);
  const providers = useAiProviders(access.view);
  const settings = useAiSettings(access.view);
  const recommended = useAiRecommended(access.view);
  const m = useAiMutations();
  const { toast, fromError } = useToast();
  /** Moonshot region is part of AISettings: saved on its own, with If-Match on the current version. */
  async function saveRegion(region: string) {
    const cur = settings.data;
    if (!cur) return;
    try {
      const { settings: s } = await m.saveSettings.mutateAsync({ version: cur.version, body: { ...toUpdate(cur), provider_regions: { ...(cur.provider_regions ?? {}), moonshot: region } } });
      toast({ tone: 'success', title: 'Moonshot region saved', description: `Calls go to ${MOONSHOT_REGIONS.find((r) => r.id === region)?.host ?? region}. Settings version ${s.version}.` });
    } catch (e) {
      if (isStaleVersion(e)) toast({ tone: 'error', title: 'Settings changed, reload', description: 'Someone saved a newer version. Reload the page and set the region again.' });
      else fromError(e, 'Could not save the region');
    }
  }
  if (s.me && !access.view) {
    return (
      <>
        <PageHeader eyebrow="Administration" title="AI models" />
        <div className="glass"><EmptyState icon={Bot} title="AI model settings are restricted">{denyReason.viewAi} Investigations and reports still show which model produced them.</EmptyState></div>
      </>
    );
  }
  const list = PROVIDER_ORDER.map((id) => providers.data?.find((p) => p.id === id)).filter((p): p is AIProviderInfo => !!p);
  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="AI models"
        subtitle="Bring your own keys for Claude, OpenAI, Mistral or Moonshot (Kimi), choose a model per purpose, and keep deterministic as the always-on fallback."
      />
      {!access.edit && access.view && <p role="note" className="glass mb-4 p-3 text-sm text-muted">Read-only for your role: you can review settings and usage and run connection tests. {denyReason.manageAi}</p>}
      <section aria-labelledby="providers-h" className="mb-6">
        <h2 id="providers-h" className="label-caps mb-2">Providers</h2>
        {providers.isLoading ? <LoadingRows rows={3} /> : providers.isError ? <div className="glass"><ErrorState error={providers.error} onRetry={() => void providers.refetch()} /></div> : (
          <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{list.map((p) => <ProviderCard key={p.id} p={p} canTest={access.test} canEdit={access.edit} me={s.userId} region={settings.data?.provider_regions?.moonshot} onRegion={settings.data ? (r) => void saveRegion(r) : undefined} regionBusy={m.saveSettings.isPending} />)}</ul>
        )}
      </section>
      <div className="grid gap-4 2xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <div className="min-w-0">
          {settings.isLoading ? <LoadingRows rows={6} /> : settings.isError ? <div className="glass"><ErrorState error={settings.error} onRetry={() => void settings.refetch()} /></div> : settings.data ? (
            <SettingsForm settings={settings.data} providers={list} canEdit={access.edit} onReload={() => void settings.refetch()} recommended={recommended.data} />
          ) : null}
        </div>
        <div className="min-w-0"><UsagePanel /></div>
      </div>
    </>
  );
}
