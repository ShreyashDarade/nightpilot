import { AlertTriangle, CheckCircle2, HelpCircle, ListChecks, ShieldQuestion, Split } from 'lucide-react';
import type { Claim, Evidence, InvestigationResult, VerifierReport, Verdict } from '@/api/types';
import { Pill } from '@/components/badges';
import { CitationChip } from '@/components/evidence';
import { cn } from '@/lib/ui/cn';
import { pct } from '@/lib/ui/format';
import { supportLabel } from '@/lib/ui/meta';

export const verdictLabel: Record<Verdict, string> = {
  true_positive: 'True positive',
  benign_true_positive: 'Benign true positive',
  false_positive: 'False positive',
  insufficient_evidence: 'Insufficient evidence',
};
const verdictTone: Record<Verdict, 'danger' | 'ok' | 'neutral' | 'warn'> = {
  true_positive: 'danger',
  benign_true_positive: 'ok',
  false_positive: 'ok',
  insufficient_evidence: 'warn',
};
export const VerdictPill = ({ verdict }: { verdict: Verdict }) => (
  <Pill tone={verdictTone[verdict]} icon={verdict === 'insufficient_evidence' ? HelpCircle : verdict === 'true_positive' ? AlertTriangle : CheckCircle2}>
    {verdictLabel[verdict]}
  </Pill>
);

export function VerifierBadge({ report }: { report: VerifierReport | null | undefined }) {
  if (!report) return <Pill icon={ShieldQuestion}>Verifier pending</Pill>;
  const ok = report.passed;
  return (
    <span
      className={cn('inline-flex items-center gap-2 rounded-md px-2 py-1 text-xs font-medium ring-1 ring-inset', ok ? 'bg-ok/15 text-ok ring-ok/35' : 'bg-warn/15 text-warn ring-warn/40')}
      title={`Citation validity ${pct(report.citation_validity)} · claim support coverage ${pct(report.claim_support_coverage)}`}
    >
      {ok ? <CheckCircle2 className="h-3.5 w-3.5" aria-hidden /> : <AlertTriangle className="h-3.5 w-3.5" aria-hidden />}
      {ok ? 'Verified' : 'Needs review'}
      <span className="num font-mono">· citations {pct(report.citation_validity)}</span>
    </span>
  );
}

/** A generated claim with claim-level citation chips. Unsupported claims are marked, never styled as fact. */
export function ClaimRow({ claim, evidence, index }: { claim: Claim; evidence: Evidence[]; index: number }) {
  const unverified = claim.support === 'unverified' || claim.evidence_ids.length === 0;
  return (
    <li className="flex gap-3 py-2">
      <span className="num mt-0.5 w-5 shrink-0 text-right font-mono text-xs text-violet-text">{index + 1}.</span>
      <div className="min-w-0 flex-1">
        <p className={cn('text-sm leading-relaxed', unverified && 'text-muted')}>
          {claim.text}
          {claim.evidence_ids.map((id, j) => {
            const idx = evidence.findIndex((e) => e.id === id);
            return <CitationChip key={`${j}-${id}`} evidenceId={id} index={idx >= 0 ? idx : 0} resolved={idx >= 0} support={claim.support} title={evidence[idx]?.title} />;
          })}
        </p>
        <div className="mt-1 flex flex-wrap items-center gap-1.5">
          <Pill tone={unverified ? 'warn' : claim.support === 'direct' ? 'cyan' : 'neutral'} icon={unverified ? AlertTriangle : undefined}>
            {unverified ? 'Unverified — no supporting evidence' : supportLabel[claim.support]}
          </Pill>
        </div>
      </div>
    </li>
  );
}

const likeTone = { likely: 'violet', possible: 'neutral', unlikely: 'neutral' } as const;

export function FindingsBody({ result, evidence, compact }: { result: InvestigationResult; evidence: Evidence[]; compact?: boolean }) {
  const dl = (title: string, items: string[], icon: typeof Split) => {
    const Icon = icon;
    return items.length ? (
      <section className="mt-4">
        <h3 className="label-caps mb-1.5 flex items-center gap-1.5 text-violet-text">
          <Icon className="h-3.5 w-3.5" aria-hidden /> {title}
        </h3>
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted marker:text-violet/60">
          {items.map((t, i) => (
            <li key={`${i}-${t}`}>{t}</li>
          ))}
        </ul>
      </section>
    ) : null;
  };
  return (
    <div>
      <p className="text-[15px] leading-relaxed">{result.summary}</p>
      <ol className="mt-3 divide-y divide-violet/10" aria-label="Claims">
        {result.claims.map((c, i) => (
          <ClaimRow key={i} claim={c} evidence={evidence} index={i} />
        ))}
      </ol>
      {!compact && result.hypotheses.length > 0 && (
        <section className="mt-4">
          <h3 className="label-caps mb-1.5 flex items-center gap-1.5 text-violet-text">
            <Split className="h-3.5 w-3.5" aria-hidden /> Alternative hypotheses
          </h3>
          <ul className="space-y-2">
            {result.hypotheses.map((h, i) => (
              <li key={`${i}-${h.title}`} className="rounded-lg border border-violet/20 bg-void/30 p-2.5 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Pill tone={likeTone[h.likelihood]}>{h.likelihood}</Pill>
                  <span className="font-medium">{h.title}</span>
                </div>
                {(h.supporting_evidence_ids.length > 0 || h.contradicting_evidence_ids.length > 0) && (
                  <p className="mt-1.5 text-xs text-subtle">
                    {h.supporting_evidence_ids.length > 0 && (
                      <span>
                        Supports:{' '}
                        {h.supporting_evidence_ids.map((id, j) => {
                          const idx = evidence.findIndex((e) => e.id === id);
                          return <CitationChip key={`${j}-${id}`} evidenceId={id} index={Math.max(0, idx)} resolved={idx >= 0} support="direct" title={evidence[idx]?.title} />;
                        })}
                      </span>
                    )}
                    {h.contradicting_evidence_ids.length > 0 && (
                      <span className="ml-3">
                        Contradicts:{' '}
                        {h.contradicting_evidence_ids.map((id, j) => {
                          const idx = evidence.findIndex((e) => e.id === id);
                          return <CitationChip key={`${j}-${id}`} evidenceId={id} index={Math.max(0, idx)} resolved={idx >= 0} support="contextual" title={evidence[idx]?.title} />;
                        })}
                      </span>
                    )}
                  </p>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      {dl('Contradictions', result.contradictions, AlertTriangle)}
      {dl('Unknowns', result.unknowns, HelpCircle)}
      {!compact && dl('Suggested next steps', result.next_steps, ListChecks)}
    </div>
  );
}
