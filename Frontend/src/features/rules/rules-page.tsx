import { Link } from '@tanstack/react-router';
import { CheckCircle2, Download, FileCode2, FlaskConical, Rocket, ScrollText, Upload, Users2, XCircle } from 'lucide-react';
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
import { Field, Textarea } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { useIntentKey } from '@/lib/domain/intent';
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

function RuleDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const s = useSession();
  const q = useRule(id);
  const m = useRuleMutations();
  const { toast, fromError } = useToast();
  const testKey = useIntentKey();
  const promoteKey = useIntentKey();
  const r = q.data;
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
    <Dialog open onOpenChange={(o) => !o && onClose()} title={r?.title ?? 'Rule'} description={r ? `${r.sigma_id} · v${r.version} · ${r.source} · licence ${r.license}` : 'Loading'} width="max-w-3xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError || !r ? <ErrorState error={q.error} compact /> : (
        <div className="space-y-4">
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label="Status"><Pill tone={statusMeta[r.status].tone}>{statusMeta[r.status].label}</Pill></Stat>
            <Stat label="Last test">{r.last_test ? <>{r.last_test.passed ? <Pill tone="ok" icon={CheckCircle2}>Passed</Pill> : <Pill tone="danger" icon={XCircle}>Failed</Pill>} <Time iso={r.last_test.at} className="text-xs text-subtle" /></> : <span className="text-subtle">Never run</span>}</Stat>
            <Stat label="Promotion">{r.promotion ? <>Requested by {actorLabel(r.promotion.requested_by, s.userId)}</> : r.promoted_by ? <>Approved by {actorLabel(r.promoted_by, s.userId)}</> : '—'}</Stat>
            <Stat label="ATT&CK"><TechniqueChips ids={r.techniques} /></Stat>
          </dl>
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
            <Button variant="ghost" onClick={() => void exportRule(r.id).catch((e) => fromError(e, 'Export failed'))}><Download className="h-4 w-4" aria-hidden /> Export YAML</Button>
            {block && r.status !== 'production' && <p role="note" className="w-full text-xs text-warn">{block}</p>}
          </div>
        </div>
      )}
    </Dialog>
  );
}

export function RulesPage() {
  const s = useSession();
  const q = useRules();
  const [imp, setImp] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <>
      <PageHeader eyebrow="Detection content" title="Detection rules" subtitle="Sigma rules with test fixtures. Promotion to production needs passing tests and a second reviewer."
        actions={<Tooltip content={s.can('manageRules') ? 'Import a Sigma YAML rule' : denyReason.manageRules}><span><Button variant="primary" onClick={() => setImp(true)} disabled={!s.can('manageRules')}><Upload className="h-4 w-4" aria-hidden /> Import Sigma</Button></span></Tooltip>} />
      {!s.can('manageRules') && <p role="note" className="glass mb-4 p-3 text-sm text-muted">Read-only for your role. {denyReason.manageRules}</p>}
      <Panel title="Rules" icon={ScrollText} bodyClassName="p-0">
        {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : !q.data?.length ? <EmptyState icon={ScrollText} title="No rules yet">Import a Sigma rule to get started.</EmptyState> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm" aria-label="Detection rules">
              <thead><tr className="border-b border-line/20 text-left">{['Rule', 'Status', 'ATT&CK', 'Last test', 'Promotion', 'Source'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
              <tbody>
                {q.data.map((r) => (
                  <tr key={r.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                    <td className="max-w-[22rem] px-4 py-2">
                      <button type="button" onClick={() => setOpen(r.id)} className="block max-w-full truncate text-left font-medium hover:text-cyan-text">{r.title}</button>
                      <span className="font-mono text-[11px] text-subtle">{r.sigma_id} · v{r.version}</span>
                    </td>
                    <td className="px-4 py-2"><Pill tone={statusMeta[r.status].tone}>{statusMeta[r.status].label}</Pill></td>
                    <td className="px-4 py-2"><TechniqueChips ids={r.techniques} /></td>
                    <td className="px-4 py-2 text-xs">{r.last_test ? <>{r.last_test.passed ? <span className="text-ok">passed</span> : <span className="text-sev-critical">failed</span>} · <Time iso={r.last_test.at} className="text-subtle" /></> : <span className="text-subtle">never</span>}</td>
                    <td className="px-4 py-2 text-xs text-muted">{r.promotion ? `awaiting a second reviewer (requested by ${actorLabel(r.promotion.requested_by, s.userId)})` : r.promoted_by ? `approved by ${actorLabel(r.promoted_by, s.userId)}` : '—'}</td>
                    <td className="px-4 py-2 text-xs text-muted">{r.source} · {r.license}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {imp && <ImportDialog onClose={() => setImp(false)} onImported={(r) => setOpen(r.id)} />}
      {open && <RuleDetail id={open} onClose={() => setOpen(null)} />}
    </>
  );
}
