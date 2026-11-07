import { Link } from '@tanstack/react-router';
import { Bot, GitBranch, Radar, Siren, TriangleAlert } from 'lucide-react';
import { useProtectionSummary } from '@/api/hooks/detectors';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { ErrorState, LoadingRows } from '@/components/ui/feedback';
import { CATEGORIES, categoryInfo, categoryStatus, enabledText, proofMeta, proofText, type CategorySummary } from '@/lib/domain/detectors';

const ICON = { intrusion: Siren, implant: Radar, supply_chain: GitBranch, ai_agent: Bot } as const;

function Stat({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="label-caps">{label}</dt>
      <dd className="mt-0.5 text-sm font-medium">{children}</dd>
    </div>
  );
}

/** One kind of attack: whether its detectors are on, what they found, and whether they have been shown to work on real data. Nothing here is a claim the API did not make. */
function CategoryCard({ c }: { c: CategorySummary }) {
  const info = categoryInfo(c.category);
  const st = categoryStatus(c);
  const Icon = ICON[c.category];
  const allProven = c.proof.not_yet_proven === 0 && c.proof.proven > 0;
  const proof = proofMeta(allProven ? 'proven_real_data' : 'not_yet_proven');
  return (
    <article aria-labelledby={`cat-${c.category}`} className="glass flex flex-col p-4" data-category={c.category}>
      <header className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 rounded-lg bg-cyan/10 p-2 text-cyan-text"><Icon className="h-5 w-5" aria-hidden /></span>
          <div>
            <h2 id={`cat-${c.category}`} className="font-display text-lg font-semibold">
              <Link to="/protection/$category" params={{ category: c.category }} className="hover:text-cyan-text hover:underline">{info?.title ?? c.title}</Link>
            </h2>
            <p className="text-xs text-subtle">{info?.short}</p>
          </div>
        </div>
        <Pill tone={st.tone} icon={st.icon}>{st.label}</Pill>
      </header>
      <p className="mt-3 text-sm text-muted">{info?.plain}</p>
      <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-4">
        <Stat label="Detectors">{enabledText(c)}</Stat>
        <Stat label="Findings, 24 h"><span className="num" data-testid={`f24-${c.category}`}>{c.findings_24h}</span></Stat>
        <Stat label="Findings, 7 days"><span className="num" data-testid={`f7-${c.category}`}>{c.findings_7d}</span></Stat>
        <Stat label="Last finding">{c.last_finding_at ? <Time iso={c.last_finding_at} /> : <span className="text-subtle">None yet</span>}</Stat>
      </dl>
      <div className="mt-4 space-y-2">
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <Pill tone={proof.tone} icon={proof.icon}>{proof.label}</Pill>
          <span className="text-muted">{proofText(c.proof)}</span>
        </p>
        {(st.tone !== 'ok' || c.proof.not_yet_proven > 0) && (
          <p role="note" className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm">
            <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span>
              {st.tone !== 'ok' && <>{st.text} </>}
              {c.proof.not_yet_proven > 0 && <>{c.proof.not_yet_proven} detector{c.proof.not_yet_proven === 1 ? ' is' : 's are'} on but not yet shown to work on real data, so a quiet week here is not proof that nothing happened.</>}
            </span>
          </p>
        )}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-line/15 pt-3 text-sm">
        <Link to="/protection/$category" params={{ category: c.category }} className="font-medium text-cyan-text hover:underline">See findings and settings</Link>
        {c.category === 'supply_chain' && <Link to="/protection/scans" className="text-cyan-text hover:underline">Scan a repository</Link>}
        {c.category === 'ai_agent' && <Link to="/protection/agents" className="text-cyan-text hover:underline">AI agent safety</Link>}
      </div>
    </article>
  );
}

export function ThreatProtectionPage() {
  const q = useProtectionSummary();
  const s = useSession();
  const cats = q.data?.categories ?? [];
  const byId = new Map(cats.map((c) => [c.category, c]));
  const total = cats.reduce((n, c) => n + c.detectors_total, 0);
  const enabled = cats.reduce((n, c) => n + c.detectors_enabled, 0);
  return (
    <>
      <PageHeader
        eyebrow="Protection"
        title="Threat protection"
        subtitle="The four kinds of attack TriagePilot watches for. Each card says whether its detectors are on, what they found, and whether they have been shown to work on real data. Detection comes from your own logs: TriagePilot does not scan the files on your machines and is not an antivirus."
        actions={q.data ? <span className="text-xs text-muted" data-testid="hub-total">{enabled} of {total} detectors on · updated <Time iso={q.data.generated_at} /></span> : undefined}
      />
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : (
        <>
          <div className="grid gap-4 xl:grid-cols-2">
            {CATEGORIES.map((info) => {
              const c = byId.get(info.id);
              return c ? <CategoryCard key={info.id} c={c} /> : (
                <article key={info.id} aria-labelledby={`cat-${info.id}`} className="glass p-4" data-category={info.id}>
                  <h2 id={`cat-${info.id}`} className="font-display text-lg font-semibold">{info.title}</h2>
                  <p className="mt-2 text-sm text-muted">{info.plain}</p>
                  <p role="note" className="mt-3 flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm"><TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden /> The platform did not report this category. Nothing is implied about it either way.</p>
                </article>
              );
            })}
          </div>
          <nav aria-label="More protection tools" className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-sm">
            <Link to="/protection/scans" className="inline-flex items-center gap-1.5 text-cyan-text hover:underline"><GitBranch className="h-4 w-4" aria-hidden /> Repository scan</Link>
            <Link to="/protection/agents" className="inline-flex items-center gap-1.5 text-cyan-text hover:underline"><Bot className="h-4 w-4" aria-hidden /> AI agent safety</Link>
            {s.can('manageNotifications') && <Link to="/admin/notification-rules" className="inline-flex items-center gap-1.5 text-cyan-text hover:underline">Notification rules</Link>}
          </nav>
        </>
      )}
    </>
  );
}
