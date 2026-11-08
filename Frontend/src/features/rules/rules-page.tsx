import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { AlertTriangle, Ban, CheckCircle2, Download, FileCode2, FlaskConical, Rocket, ScrollText, Upload, Users2, Volume2, XCircle } from 'lucide-react';
import { useState } from 'react';
import { ApiError } from '@/api/client';
import { exportRule, useRule, useRuleMutations, useRules } from '@/api/hooks/admin';
import type { DetectionRule, RuleStatus } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Select, Textarea } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { useReauth } from '@/components/reauth';
import { useIntentKey } from '@/lib/domain/intent';
import { disableReasonIssue, hitsText, noisyText, runtimeView } from '@/lib/domain/rule-runtime';
import { BASIS_MAX, RULE_LICENCES, basisIssue, basisText, isLicenceUnset, isRuleLicence, licenceFormIssue, licenceLine, licenceText } from '@/lib/domain/rule-license';
import { actorLabel } from '@/lib/domain/people';
import { denyReason, promotionBlock } from '@/lib/auth/permissions';

const statusMeta: Record<RuleStatus, { label: string; tone: Tone }> = {
  draft: { label: 'Draft', tone: 'neutral' },
  testing: { label: 'Testing', tone: 'cyan' },
  production: { label: 'Production', tone: 'ok' },
  disabled: { label: 'Disabled', tone: 'neutral' },
};

export const TechniqueChips = ({ ids }: { ids: string[] }) => (
  <span className="flex flex-wrap gap-1">
    {ids.length === 0 ? <span className="text-xs text-subtle">no ATT&amp;CK tags</span> : ids.map((t) => (
      <Link key={t} to="/intel" search={{ tab: 'techniques', technique: t } as never} className="rounded border border-line/25 bg-raised/50 px-1.5 py-0.5 font-mono text-[11px] hover:border-cyan/50">{t}</Link>
    ))}
  </span>
);

function ImportDialog({ onClose, onImported }: { onClose: () => void; onImported: (r: DetectionRule) => void }) {
  const m = useRuleMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [yaml, setYaml] = useState('');
  async function save() {
    try {
      const r = await m.importYaml.mutateAsync({ yaml, key: intent.key });
      intent.reset();
      onImported(r);
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.status === 413) toast({ tone: 'error', title: 'Import rejected', description: 'This YAML is larger than the server accepts. Import one rule per file.', requestId: e.requestId });
      else fromError(e, 'Import rejected');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Import a Sigma rule" description="Paste YAML or choose a .yml file. The rule starts as a draft; it runs in production only after its tests pass and a second person approves." width="max-w-2xl"
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.importYaml.isPending} disabled={!yaml.trim()}><Upload className="h-4 w-4" aria-hidden /> Import</Button></>}>
      <div className="space-y-3">
        <Field label="Sigma YAML">{(p) => <Textarea {...p} value={yaml} onChange={(e) => setYaml(e.target.value)} className="min-h-[260px] font-mono text-xs" spellCheck={false} placeholder={'title: …\nid: …\ntags:\n  - attack.t1059.001\ndetection:\n  selection: …\n  condition: selection'} />}</Field>
        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-cyan-text">
          <FileCode2 className="h-4 w-4" aria-hidden /> Load from file
          <input type="file" accept=".yml,.yaml,text/yaml" className="sr-only" onChange={(e) => void e.target.files?.[0]?.text().then(setYaml)} />
        </label>
      </div>
    </Dialog>
  );
}

/** Switches a production rule off now: soc_manager or admin, a reason (kept in the audit log), a fresh password check only when the API asks for it. Switching it on again is the normal two-person promotion. */
function DisableDialog({ rule, onClose }: { rule: DetectionRule; onClose: () => void }) {
  const m = useRuleMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const { ensure, dialog: reauthDialog } = useReauth();
  const [reason, setReason] = useState('');
  const [touched, setTouched] = useState(false);
  const issue = disableReasonIssue(reason);
  const run = (reauthToken?: string) => m.disable.mutateAsync({ id: rule.id, reason: reason.trim(), key: intent.key, reauthToken });
  async function submit() {
    setTouched(true);
    if (issue) return;
    try {
      let out: DetectionRule;
      try {
        out = await run();
      } catch (e) {
        if (!(e instanceof ApiError && e.code === 'REAUTH_REQUIRED')) throw e;
        const token = await ensure('Confirm your identity to switch this rule off.');
        if (!token) return;
        out = await run(token);
      }
      intent.reset();
      toast({ tone: 'success', title: 'Rule switched off', description: `${out.title} no longer runs. Its existing alerts keep their rule reference. Switching it on again needs the normal two-person promotion.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not switch the rule off');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Disable ${rule.title}?`} width="max-w-lg"
      description="The rule stops running on the next event it would have seen. Alerts it already raised stay, with their rule reference. This does not wait for a second person; switching it on again does."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="danger" onClick={() => void submit()} loading={m.disable.isPending}><Ban className="h-4 w-4" aria-hidden /> Disable rule</Button></>}>
      <Field label="Reason" hint="Kept in the audit log. 10 to 500 characters." error={touched ? issue : null}>
        {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} className="min-h-[96px]" placeholder="For example: matches every administrator logon, switched off until it is tuned" />}
      </Field>
      {reauthDialog}
    </Dialog>
  );
}

/** Admin only: states the licence of a rule that has none, from recorded provenance. It cannot be changed afterwards (the API answers 409), so the dialog asks for a basis and a confirmation. */
function SetLicenceDialog({ rule, onClose }: { rule: DetectionRule; onClose: () => void }) {
  const m = useRuleMutations();
  const { toast, fromError } = useToast();
  const [licence, setLicence] = useState('');
  const [basis, setBasis] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [touched, setTouched] = useState(false);
  const issue = licenceFormIssue({ licence, basis, confirmed });
  async function submit() {
    setTouched(true);
    if (issue) return;
    try {
      const out = await m.setLicense.mutateAsync({ id: rule.id, license: licence, basis: basis.trim() });
      toast({ tone: 'success', title: 'Licence set', description: `${out.title} is now recorded as ${out.license}. The change is audited; its existing alerts show it too.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not set the licence');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Set the licence of ${rule.title}`} width="max-w-lg"
      description="This rule states no licence. Record the one it is published under, from where you got it. It cannot be changed afterwards, and the rule text is never edited."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void submit()} loading={m.setLicense.isPending} disabled={touched && !!issue}>Set licence</Button></>}>
      <div className="space-y-3">
        <Field label="Licence" error={touched && !isRuleLicence(licence) ? 'Choose a licence.' : null} hint="Only the licences listed are accepted.">
          {(p) => (
            <Select {...p} value={licence} onChange={(e) => setLicence(e.target.value)}>
              <option value="">Choose a licence</option>
              {RULE_LICENCES.map((l) => <option key={l} value={l}>{l}</option>)}
            </Select>
          )}
        </Field>
        <Field label="Where this licence comes from" hint={`10 to ${BASIS_MAX} characters. Kept in the audit log. For example the release or address the rule was taken from.`} error={touched ? basisIssue(basis) : null}>
          {(p) => <Textarea {...p} value={basis} onChange={(e) => setBasis(e.target.value)} className="min-h-[96px]" />}
        </Field>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1 h-4 w-4" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          <span>I confirm this licence comes from the rule&apos;s recorded provenance, and I understand it cannot be changed afterwards.</span>
        </label>
        {touched && !confirmed && <p role="alert" className="text-xs text-sev-critical">Confirm that the licence comes from the rule&apos;s recorded provenance.</p>}
      </div>
    </Dialog>
  );
}

function RuleDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const s = useSession();
  const q = useRule(id);
  const m = useRuleMutations();
  const { toast, fromError } = useToast();
  const testKey = useIntentKey();
  const promoteKey = useIntentKey();
  const r = q.data;
  const [disabling, setDisabling] = useState(false);
  const [settingLicence, setSettingLicence] = useState(false);
  async function test() {
    if (!r) return;
    try {
      const x = await m.test.mutateAsync({ id: r.id, key: testKey.key });
      testKey.reset();
      toast(x.last_test?.passed ? { tone: 'success', title: 'All fixtures passed' } : { tone: 'error', title: 'Fixture tests failed', description: 'See the results below.' });
    } catch (e) {
      fromError(e, 'Tests could not run');
    }
  }
  async function promote() {
    if (!r) return;
    try {
      const x = await m.promote.mutateAsync({ id: r.id, key: promoteKey.key });
      promoteKey.reset();
      toast(x.status === 'production' ? { tone: 'success', title: 'Promoted to production', description: `${x.title} v${x.version} is live.` } : { tone: 'info', title: 'Promotion requested', description: 'A different SOC manager or admin must approve it.' });
    } catch (e) {
      fromError(e, 'Promotion refused');
    }
  }
  // one gate for both steps (request, then a different person approves): role, author, tests, two-person
  const block = r ? promotionBlock(r, s.userId, s.permissions) : null;
  const requestStep = !!r && !r.promotion; // first step of two-person promotion
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={r?.title ?? 'Rule'} description={r ? `${r.sigma_id} · v${r.version} · ${r.source} · licence: ${licenceText(r.license)}` : 'Loading'} width="max-w-3xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError || !r ? <ErrorState error={q.error} compact /> : (
        <div className="space-y-4">
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label="Status"><Pill tone={statusMeta[r.status].tone}>{statusMeta[r.status].label}</Pill></Stat>
            <Stat label="Last test">{r.last_test ? <>{r.last_test.passed ? <Pill tone="ok" icon={CheckCircle2}>Passed</Pill> : <Pill tone="danger" icon={XCircle}>Failed</Pill>} <Time iso={r.last_test.at} className="text-xs text-subtle" /></> : <span className="text-subtle">Never run</span>}</Stat>
            <Stat label="Promotion">{r.promotion ? <>Requested by {actorLabel(r.promotion.requested_by, s.userId)}</> : r.promoted_by ? <>Approved by {actorLabel(r.promoted_by, s.userId)}</> : '—'}</Stat>
            <Stat label="ATT&CK"><TechniqueChips ids={r.techniques} /></Stat>
            <Stat label="Licence">
              <span data-testid="rule-licence">{licenceText(r.license)}</span>
              <span className="mt-0.5 block text-xs font-normal text-muted" data-testid="rule-licence-basis">{basisText(r.license, r.license_basis)}</span>
              {isLicenceUnset(r.license) && s.can('setRuleLicense') && <Button size="xs" className="mt-1" onClick={() => setSettingLicence(true)}>Set licence</Button>}
            </Stat>
          </dl>
          {r.disabled && (
            <p role="note" className="rounded-lg border border-line/25 bg-fg/[0.04] p-3 text-sm" data-testid="rule-disabled">
              Switched off by {actorLabel(r.disabled.by, s.userId)} <Time iso={r.disabled.at} className="text-subtle" /> (v{r.disabled.version}): {r.disabled.reason}
            </p>
          )}
          {r.runtime && (
            <section aria-label="Runtime" data-testid="rule-runtime">
              <h4 className="label-caps mb-1">Runtime, last 24 hours</h4>
              <div className="rounded-lg border border-line/20 p-3"><RuntimeCell rule={r} /></div>
              {r.runtime.noisy && <p role="note" className="mt-1 text-xs text-warn">{noisyText(r.runtime)}</p>}
            </section>
          )}
          <section>
            <h4 className="label-caps mb-1">Fixtures</h4>
            <ul className="divide-y divide-line/10 rounded-lg border border-line/20 text-sm">
              {r.fixtures.map((f) => {
                const res = r.last_test?.results?.find((x) => x.fixture === f.name);
                return (
                  <li key={f.name} className="flex flex-wrap items-center gap-2 px-3 py-1.5">
                    <span className="font-mono text-xs">{f.name}</span>
                    <Pill>{f.expect === 'match' ? 'expects a match' : 'expects no match'}</Pill>
                    {res && (res.passed ? <Pill tone="ok" icon={CheckCircle2} className="ml-auto">pass</Pill> : <Pill tone="danger" icon={XCircle} className="ml-auto">fail{res.detail ? `: ${res.detail}` : ''}</Pill>)}
                  </li>
                );
              })}
            </ul>
          </section>
          {r.yaml && (
            <section>
              <h4 className="label-caps mb-1">Sigma YAML</h4>
              <pre className="max-h-72 overflow-auto rounded-lg border border-line/20 bg-void/50 p-3 font-mono text-xs" aria-label="Rule YAML">{r.yaml}</pre>
            </section>
          )}
          <div className="flex flex-wrap items-center gap-2 border-t border-line/15 pt-3">
            <Tooltip content={s.can('manageRules') ? 'Run the attached fixtures' : denyReason.manageRules}>
              <span><Button onClick={() => void test()} loading={m.test.isPending} disabled={!s.can('manageRules')}><FlaskConical className="h-4 w-4" aria-hidden /> Run tests</Button></span>
            </Tooltip>
            {requestStep ? (
              <Tooltip content={block ?? 'Ask a second reviewer to approve production'}>
                <span><Button variant="primary" onClick={() => void promote()} loading={m.promote.isPending} disabled={!!block}><Users2 className="h-4 w-4" aria-hidden /> Request promotion</Button></span>
              </Tooltip>
            ) : r.status !== 'production' ? (
              <Tooltip content={block ?? 'Approve and promote to production'}>
                <span><Button variant="primary" onClick={() => void promote()} loading={m.promote.isPending} disabled={!!block}><Rocket className="h-4 w-4" aria-hidden /> Approve promotion</Button></span>
              </Tooltip>
            ) : null}
            {r.status === 'production' && (
              <Tooltip content={s.can('promoteRules') ? 'Switch this rule off now' : denyReason.promoteRules}>
                <span><Button variant="danger" onClick={() => setDisabling(true)} disabled={!s.can('promoteRules')}><Ban className="h-4 w-4" aria-hidden /> Disable rule</Button></span>
              </Tooltip>
            )}
            <Button variant="ghost" onClick={() => void exportRule(r.id).catch((e) => fromError(e, 'Export failed'))}><Download className="h-4 w-4" aria-hidden /> Export YAML</Button>
            {block && r.status !== 'production' && <p role="note" className="w-full text-xs text-warn">{block}</p>}
          </div>
        </div>
      )}
      {disabling && r && <DisableDialog rule={r} onClose={() => setDisabling(false)} />}
      {settingLicence && r && <SetLicenceDialog rule={r} onClose={() => setSettingLicence(false)} />}
    </Dialog>
  );
}

export interface RulesSearch {
  /** Opens this rule's detail (the alert detail links here). */
  rule?: string;
}

/** Whether a production rule is really running, and how often it fired: its own status (lifecycle) is a separate fact. */
function RuntimeCell({ rule }: { rule: DetectionRule }) {
  const v = runtimeView(rule);
  const rt = rule.runtime;
  if (!v || !rt) return <span className="text-xs text-subtle">—</span>;
  return (
    <div className="space-y-1 text-xs">
      <span className="flex flex-wrap items-center gap-1.5">
        <Pill tone={v.tone} icon={rt.status === 'not_loaded' ? AlertTriangle : undefined}>{v.label}</Pill>
        {rt.noisy && <Pill tone="warn" icon={Volume2} title={noisyText(rt)}>Noisy</Pill>}
      </span>
      {rt.status === 'active' && <span className="block text-muted" data-testid="rule-hits">{hitsText(rt)}</span>}
      {rt.status === 'active' && rt.last_hit_at && <span className="block text-subtle">Last hit <Time iso={rt.last_hit_at} /></span>}
      {v.note && <span className="block max-w-[16rem] break-words text-muted">{v.note}</span>}
    </div>
  );
}

export function RulesPage() {
  const s = useSession();
  const q = useRules();
  const search = useSearch({ strict: false }) as RulesSearch;
  const navigate = useNavigate();
  const [imp, setImp] = useState(false);
  const [openLocal, setOpen] = useState<string | null>(null);
  const open = openLocal ?? search.rule ?? null;
  const close = () => {
    setOpen(null);
    if (search.rule) void navigate({ to: '/rules', search: {}, replace: true } as never);
  };
  return (
    <>
      <PageHeader eyebrow="Detection content" title="Detection rules" subtitle="Sigma rules (a common, shareable format for detection rules) with their test cases. Promotion to production needs passing tests and a second reviewer."
        actions={<Tooltip content={s.can('manageRules') ? 'Import a Sigma YAML rule' : denyReason.manageRules}><span><Button variant="primary" onClick={() => setImp(true)} disabled={!s.can('manageRules')}><Upload className="h-4 w-4" aria-hidden /> Import Sigma</Button></span></Tooltip>} />
      {!s.can('manageRules') && <p role="note" className="glass mb-4 p-3 text-sm text-muted">Read-only for your role. {denyReason.manageRules}</p>}
      <Panel title="Rules" icon={ScrollText} bodyClassName="p-0">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? <EmptyState icon={ScrollText} title="No rules yet">Import a Sigma rule to get started.</EmptyState> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm" aria-label="Detection rules">
              <thead><tr className="border-b border-line/20 text-left">{['Rule', 'Status', 'Runtime, last 24 hours', 'ATT&CK', 'Last test', 'Promotion', 'Source'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
              <tbody>
                {q.data.map((r) => (
                  <tr key={r.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                    <td className="max-w-[22rem] px-4 py-2">
                      <button type="button" onClick={() => setOpen(r.id)} className="block max-w-full truncate text-left font-medium hover:text-cyan-text">{r.title}</button>
                      <span className="font-mono text-[11px] text-subtle">{r.sigma_id} · v{r.version}</span>
                    </td>
                    <td className="px-4 py-2"><Pill tone={statusMeta[r.status].tone}>{statusMeta[r.status].label}</Pill></td>
                    <td className="px-4 py-2"><RuntimeCell rule={r} /></td>
                    <td className="px-4 py-2"><TechniqueChips ids={r.techniques} /></td>
                    <td className="px-4 py-2 text-xs">{r.last_test ? <>{r.last_test.passed ? <span className="text-ok">passed</span> : <span className="text-sev-critical">failed</span>} · <Time iso={r.last_test.at} className="text-subtle" /></> : <span className="text-subtle">never</span>}</td>
                    <td className="px-4 py-2 text-xs text-muted">{r.promotion ? `awaiting a second reviewer (requested by ${actorLabel(r.promotion.requested_by, s.userId)})` : r.promoted_by ? `approved by ${actorLabel(r.promoted_by, s.userId)}` : '—'}</td>
                    <td className="px-4 py-2 text-xs text-muted">{r.source} · {licenceLine(r.license, r.license_basis)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {imp && <ImportDialog onClose={() => setImp(false)} onImported={(r) => setOpen(r.id)} />}
      {open && <RuleDetail id={open} onClose={close} />}
    </>
  );
}
