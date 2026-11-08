import { Link, useParams } from '@tanstack/react-router';
import { ChevronDown, ChevronRight, Compass, Power, Settings2, ShieldAlert, TriangleAlert } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useDetectorMutations, useDetectors, useFindings } from '@/api/hooks/detectors';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/overlay';
import { denyReason } from '@/lib/auth/permissions';
import {
  SEVERITIES, categoryInfo, configPatch, parseCategory, parseSeverity, proofMeta, reasonIssue, secondsText, settingFields, settingIssues, settingRangeText, settingValueText, settingValues, severityLabel, thresholdLines,
  type Category, type Detector, type Finding, type Severity,
} from '@/lib/domain/detectors';
import { cn } from '@/lib/ui/cn';

const sevTone = (s: string) => (s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral') as 'danger' | 'warn' | 'neutral';

function AttackChips({ ids }: { ids: string[] }) {
  if (!ids.length) return null;
  return (
    <span className="flex flex-wrap gap-1">
      {ids.map((t) => (
        <Link key={t} to="/intel" search={{ tab: 'techniques', technique: t } as never} className="rounded border border-line/25 bg-raised/50 px-1.5 py-0.5 font-mono text-[11px] hover:border-cyan/50">{t}</Link>
      ))}
    </span>
  );
}

/** One finding: the headline, and on request WHY it fired (the explanation, the threshold and the events behind it) and where to go next (the alert, the proposed action). */
function FindingRow({ f, detectorTitle }: { f: Finding; detectorTitle: string }) {
  const [open, setOpen] = useState(false);
  const lines = thresholdLines(f.threshold);
  return (
    <li className="border-b border-line/10 last:border-0" data-finding-id={f.id}>
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-fg/[0.04] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan">
        {open ? <ChevronDown className="mt-1 h-4 w-4 shrink-0 text-subtle" aria-hidden /> : <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-subtle" aria-hidden />}
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <Pill tone={sevTone(f.severity)} icon={ShieldAlert}>{severityLabel(f.severity)}</Pill>
            <span className="font-medium [overflow-wrap:anywhere]">{f.title}</span>
          </span>
          <span className="mt-0.5 flex flex-wrap items-center gap-x-3 text-xs text-subtle">
            <span>{detectorTitle}</span>
            <span className="font-mono [overflow-wrap:anywhere]">{f.entity.kind}: {f.entity.value}</span>
            <Time iso={f.created_at} />
          </span>
        </span>
      </button>
      {open && (
        <div className="space-y-3 px-4 pb-4 pl-11 text-sm">
          <section aria-label="Why this was flagged">
            <h4 className="label-caps mb-1">Why this was flagged</h4>
            <p className="[overflow-wrap:anywhere]">{f.explanation}</p>
          </section>
          {lines.length > 0 && (
            <section aria-label="The threshold that was crossed">
              <h4 className="label-caps mb-1">The threshold that was crossed</h4>
              <ul className="list-disc pl-5 text-muted [overflow-wrap:anywhere]">{lines.map((l) => <li key={l}>{l}</li>)}</ul>
            </section>
          )}
          <section aria-label="Evidence">
            <h4 className="label-caps mb-1">Events behind it ({f.evidence_event_ids.length})</h4>
            {f.evidence_event_ids.length ? <p className="flex flex-wrap gap-1.5">{f.evidence_event_ids.slice(0, 30).map((id) => <span key={id} className="rounded bg-cyan/10 px-1.5 py-0.5 font-mono text-[11px] text-cyan-text [overflow-wrap:anywhere]">{id}</span>)}{f.evidence_event_ids.length > 30 && <span className="text-xs text-subtle">and {f.evidence_event_ids.length - 30} more</span>}</p> : <p className="text-subtle">The detector did not attach event ids.</p>}
          </section>
          <p className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {f.alert_id ? <Link to="/alerts/$alertId" params={{ alertId: f.alert_id }} className="font-medium text-cyan-text hover:underline">Open the alert</Link> : <span className="text-subtle">No alert was raised for this finding.</span>}
            {f.proposed_action_id && <Link to="/automation" className="text-cyan-text hover:underline">A response was proposed: {f.proposed_action_id} (needs approval)</Link>}
            <AttackChips ids={f.attack_ids} />
          </p>
        </div>
      )}
    </li>
  );
}

function FindingsTab({ category, detectors }: { category: Category; detectors: Detector[] }) {
  const [sev, setSev] = useState<Severity | ''>('');
  const q = useFindings({ category, minSeverity: sev || undefined });
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const title = useMemo(() => new Map(detectors.map((d) => [d.id, d.title])), [detectors]);
  return (
    <Panel
      title={`Findings${q.data ? ` (${rows.length}${q.hasNextPage ? '+' : ''})` : ''}`}
      icon={ShieldAlert}
      bodyClassName="p-0"
      actions={
        <label className="flex items-center gap-2 text-xs text-muted">
          Show
          <Select value={sev} onChange={(e) => setSev((parseSeverity(e.target.value) ?? '') as Severity | '')} className="h-8 w-44 py-1 text-xs" aria-label="Severity filter">
            <option value="">Every severity</option>
            {SEVERITIES.filter((s) => s !== 'informational').map((s) => <option key={s} value={s}>{s === 'critical' ? 'Critical only' : `${severityLabel(s)} and above`}</option>)}
          </Select>
        </label>
      }
    >
      {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <EmptyState icon={ShieldAlert} title="No findings">{sev ? 'No findings at this severity or above.' : 'This category has not raised a finding yet. Check the Detectors tab to see which detectors are on and whether they have been shown to work on real data.'}</EmptyState>
      ) : (
        <>
          <ul aria-label="Findings">{rows.map((f) => <FindingRow key={f.id} f={f} detectorTitle={title.get(f.detector_id) ?? f.detector_id} />)}</ul>
          {q.hasNextPage && <div className="flex justify-center border-t border-line/15 p-3"><Button size="sm" variant="outline" onClick={() => void q.fetchNextPage()} loading={q.isFetchingNextPage}>Load more</Button></div>}
        </>
      )}
    </Panel>
  );
}

/** Admin only: turn a detector on or off, with a reason that is kept in the audit log. */
function EnableDialog({ d, onClose }: { d: Detector; onClose: () => void }) {
  const m = useDetectorMutations();
  const { toast, fromError } = useToast();
  const [reason, setReason] = useState('');
  const [touched, setTouched] = useState(false);
  const issue = reasonIssue(reason);
  const next = !d.enabled;
  async function go() {
    setTouched(true);
    if (issue) return;
    try {
      await m.patch.mutateAsync({ id: d.id, enabled: next, reason: reason.trim() });
      toast({ tone: 'success', title: next ? 'Detector turned on' : 'Detector turned off', description: `${d.title} is now ${next ? 'on' : 'off'}. The change is audited.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not change the detector');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`${next ? 'Turn on' : 'Turn off'} ${d.title}?`} width="max-w-lg"
      description={next ? 'It starts checking new events straight away.' : 'It stops checking new events. Findings it already raised stay.'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant={next ? 'primary' : 'danger'} onClick={() => void go()} loading={m.patch.isPending}><Power className="h-4 w-4" aria-hidden /> {next ? 'Turn on' : 'Turn off'}</Button></>}>
      <Field label="Reason" hint="Kept in the audit log. At least 10 characters." error={touched ? issue : null}>
        {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} className="min-h-[88px]" />}
      </Field>
    </Dialog>
  );
}

/** Admin only: the detector's thresholds, drawn from the schema the API sends. Only changed values are sent; the API checks them again. */
function SettingsDialog({ d, onClose }: { d: Detector; onClose: () => void }) {
  const m = useDetectorMutations();
  const { toast, fromError } = useToast();
  const { fields, unsupported } = useMemo(() => settingFields(d.config_schema), [d.config_schema]);
  const [values, setValues] = useState(() => settingValues(fields, d.config));
  const [reason, setReason] = useState('');
  const [touched, setTouched] = useState(false);
  const issues = settingIssues(fields, values);
  const patch = configPatch(fields, values, d.config);
  const rIssue = reasonIssue(reason);
  const set = (name: string, v: string) => setValues({ ...values, [name]: v });
  async function save() {
    setTouched(true);
    if (rIssue || Object.keys(issues).length || Object.keys(patch).length === 0) return;
    try {
      await m.patch.mutateAsync({ id: d.id, config: patch, reason: reason.trim() });
      toast({ tone: 'success', title: 'Settings saved', description: `${d.title}: ${Object.keys(patch).join(', ')} changed. The change is audited.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not save the settings');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Settings: ${d.title}`} width="max-w-lg"
      description="Lower thresholds find more but raise more false alarms; higher ones are quieter and can miss slow attacks."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.patch.isPending} disabled={touched && Object.keys(patch).length === 0}>Save settings</Button></>}>
      <div className="space-y-3">
        {fields.length === 0 && <p className="text-sm text-muted">{unsupported.length ? 'The settings of this detector cannot be changed here.' : 'This detector has no settings you can change.'}</p>}
        {fields.map((f) => (
          <Field key={f.name} label={f.unit === 'seconds' ? `${f.label} (seconds)` : f.label} hint={[f.help, settingRangeText(f), settingValueText(f, values[f.name] ?? '')].filter(Boolean).join(' ') || undefined} error={issues[f.name] ?? null}>
            {(p) =>
              f.kind === 'boolean' ? (
                <Select {...p} value={values[f.name] ?? ''} onChange={(e) => set(f.name, e.target.value)}><option value="true">On</option><option value="false">Off</option></Select>
              ) : f.kind === 'select' ? (
                <Select {...p} value={values[f.name] ?? ''} onChange={(e) => set(f.name, e.target.value)}>{f.options!.map((o) => <option key={o} value={o}>{o}</option>)}</Select>
              ) : (
                <Input {...p} value={values[f.name] ?? ''} onChange={(e) => set(f.name, e.target.value)} inputMode={f.kind === 'text' ? undefined : 'decimal'} className="font-mono" />
              )
            }
          </Field>
        ))}
        {unsupported.length > 0 && <p className="text-xs text-subtle">Not editable here: {unsupported.join(', ')}.</p>}
        <Field label="Reason" hint="Kept in the audit log. At least 10 characters." error={touched ? rIssue : null}>
          {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} className="min-h-[72px]" />}
        </Field>
        {touched && fields.length > 0 && Object.keys(patch).length === 0 && <p role="alert" className="text-xs text-warn">Nothing was changed.</p>}
      </div>
    </Dialog>
  );
}

function DetectorCard({ d, admin }: { d: Detector; admin: boolean }) {
  const [enabling, setEnabling] = useState(false);
  const [settings, setSettings] = useState(false);
  const proof = proofMeta(d.proof_state);
  const cfg = Object.entries(d.config);
  return (
    <article aria-labelledby={`det-${d.id}`} className={cn('glass p-4', !d.enabled && 'opacity-90')} data-detector-id={d.id} data-enabled={d.enabled ? 'true' : 'false'}>
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id={`det-${d.id}`} className="font-display text-base font-semibold">{d.title}</h3>
          <p className="text-xs text-subtle">{d.id} · version {d.version}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Pill tone={d.enabled ? 'ok' : 'danger'} icon={d.enabled ? undefined : TriangleAlert}>{d.enabled ? 'On' : 'Off'}</Pill>
          <Pill tone={proof.tone} icon={proof.icon}>{proof.label}</Pill>
        </div>
      </header>
      <p className="mt-2 text-sm">{d.description}</p>
      {d.proof_note && <p className={cn('mt-2 text-xs', d.proof_state === 'proven_real_data' ? 'text-muted' : 'text-warn')}>{d.proof_note}</p>}
      <dl className="mt-3 grid gap-3 text-sm sm:grid-cols-3">
        <div><dt className="label-caps">Needs these logs</dt><dd className="mt-0.5 text-muted">{d.required_sources.length ? d.required_sources.join(', ') : 'None listed'}</dd></div>
        <div><dt className="label-caps">Findings, 7 days</dt><dd className="mt-0.5 num">{d.findings_7d}{d.last_finding_at && <span className="ml-1 text-xs text-subtle">last <Time iso={d.last_finding_at} /></span>}</dd></div>
        <div><dt className="label-caps">ATT&amp;CK</dt><dd className="mt-0.5">{d.attack_ids.length ? <AttackChips ids={d.attack_ids} /> : <span className="text-subtle">None listed</span>}</dd></div>
      </dl>
      {cfg.length > 0 && (
        <p className="mt-3 text-xs text-muted [overflow-wrap:anywhere]" aria-label="Current settings">Current settings: {cfg.map(([k, v]) => `${k.replace(/_s$/, '').replace(/_/g, ' ')} ${typeof v === 'object' ? JSON.stringify(v) : /_s$/.test(k) && typeof v === 'number' ? `${v} seconds (${secondsText(v)})` : String(v)}`).join(' · ')}</p>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line/15 pt-3">
        <Button size="sm" variant="outline" onClick={() => setEnabling(true)} disabled={!admin} title={admin ? undefined : denyReason.manageDetectors}><Power className="h-3.5 w-3.5" aria-hidden /> {d.enabled ? 'Turn off' : 'Turn on'}</Button>
        <Button size="sm" variant="ghost" onClick={() => setSettings(true)} disabled={!admin} title={admin ? undefined : denyReason.manageDetectors}><Settings2 className="h-3.5 w-3.5" aria-hidden /> Settings</Button>
        {!admin && <span className="text-xs text-subtle">Only an administrator can change a detector.</span>}
      </div>
      {enabling && <EnableDialog d={d} onClose={() => setEnabling(false)} />}
      {settings && <SettingsDialog d={d} onClose={() => setSettings(false)} />}
    </article>
  );
}

export function CategoryPage() {
  const raw = (useParams({ strict: false }) as { category?: string }).category;
  const category = parseCategory(raw);
  const s = useSession();
  const q = useDetectors(category);
  if (!category) {
    return (
      <>
        <PageHeader eyebrow="Protection" title="Threat protection" />
        <div className="glass"><EmptyState icon={Compass} title="Unknown category" action={<Link to="/protection" className="text-sm font-medium text-cyan-text hover:underline">Back to Threat protection</Link>}>There is no category called “{raw}”.</EmptyState></div>
      </>
    );
  }
  const info = categoryInfo(category)!;
  const detectors = q.data ?? [];
  return (
    <>
      <PageHeader
        eyebrow="Threat protection"
        title={info.title}
        subtitle={info.plain}
        actions={
          category === 'supply_chain' ? <Link to="/protection/scans" className="text-sm font-medium text-cyan-text hover:underline">Scan a repository</Link>
            : category === 'ai_agent' ? <Link to="/protection/agents" className="text-sm font-medium text-cyan-text hover:underline">AI agent safety</Link> : undefined
        }
      />
      <Tabs defaultValue="findings">
        <TabsList aria-label={`${info.title} views`}>
          <TabsTrigger value="findings">Findings</TabsTrigger>
          <TabsTrigger value="detectors">Detectors{q.data ? ` (${detectors.length})` : ''}</TabsTrigger>
        </TabsList>
        <TabsContent value="findings" className="pt-5 outline-none"><FindingsTab category={category} detectors={detectors} /></TabsContent>
        <TabsContent value="detectors" className="space-y-4 pt-5 outline-none">
          {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : detectors.length === 0 ? (
            <div className="glass"><EmptyState icon={ShieldAlert} title="No detectors in this category">The platform lists none for {info.title.toLowerCase()} yet.</EmptyState></div>
          ) : detectors.map((d) => <DetectorCard key={d.id} d={d} admin={s.can('manageDetectors')} />)}
        </TabsContent>
      </Tabs>
    </>
  );
}
