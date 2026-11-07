import { useReducedMotion } from 'framer-motion';
import { AlertOctagon, ChevronDown, FileSearch } from 'lucide-react';
import { createContext, useContext, useMemo, useState, type ReactNode } from 'react';
import type { ClaimSupport, Evidence } from '@/api/types';
import { cn } from '@/lib/ui/cn';
import { shortHash } from '@/lib/ui/format';
import { supportLabel } from '@/lib/ui/meta';
import { Pill, ProvenanceTag } from './badges';
import { RawPayloadButton } from './raw-payload';
import { Time } from './time';

/* Hovering/focusing a citation chip highlights its evidence card (and vice-versa). */
const Ctx = createContext<{ active: string | null; setActive: (id: string | null) => void }>({ active: null, setActive: () => undefined });
export function EvidenceHighlightProvider({ children }: { children: ReactNode }) {
  const [active, setActive] = useState<string | null>(null);
  const v = useMemo(() => ({ active, setActive }), [active]);
  return <Ctx.Provider value={v}>{children}</Ctx.Provider>;
}
export const useEvidenceHighlight = () => useContext(Ctx);

const supportStyle: Record<ClaimSupport, string> = {
  direct: 'border-cyan/50 text-cyan-text',
  corroborating: 'border-cyan/30 text-cyan-text',
  contextual: 'border-line/30 text-muted',
  unverified: 'border-warn/50 text-warn',
};

export function CitationChip({ evidenceId, index, support, title, resolved = true }: { evidenceId: string; index: number; support: ClaimSupport; title?: string; resolved?: boolean }) {
  const { active, setActive } = useEvidenceHighlight();
  const reduce = useReducedMotion();
  const label = `Evidence ${index + 1}${title ? `: ${title}` : ''} (${supportLabel[support]}${resolved ? '' : ', unresolved'})`;
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onMouseEnter={() => setActive(evidenceId)}
      onMouseLeave={() => setActive(null)}
      onFocus={() => setActive(evidenceId)}
      onBlur={() => setActive(null)}
      onClick={() => {
        const el = document.getElementById(`evidence-${evidenceId}`);
        el?.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' });
        el?.focus({ preventScroll: true });
      }}
      className={cn(
        'mx-0.5 inline-flex h-5 min-w-[1.5rem] items-center justify-center rounded border bg-void/40 px-1 align-baseline font-mono text-[11px] font-semibold transition-colors hover:bg-cyan/20',
        supportStyle[support],
        !resolved && 'border-dashed border-sev-critical text-sev-critical',
        active === evidenceId && 'bg-cyan/25 ring-2 ring-cyan/60',
      )}
    >
      {resolved ? `E${index + 1}` : '?'}
    </button>
  );
}

const typeLabel: Record<Evidence['source_type'], string> = {
  event: 'Event',
  raw_event: 'Raw event',
  intel: 'Threat intel',
  asset: 'Asset',
  identity: 'Identity',
  vulnerability: 'Vulnerability',
  runbook: 'Runbook',
  prior_case: 'Prior case',
};

export function EvidenceCard({ evidence, index, injection, className }: { evidence: Evidence; index?: number; injection?: boolean; className?: string }) {
  const { active, setActive } = useEvidenceHighlight();
  const [open, setOpen] = useState(false);
  const isActive = active === evidence.id;
  return (
    <article
      id={`evidence-${evidence.id}`}
      tabIndex={-1}
      onMouseEnter={() => setActive(evidence.id)}
      onMouseLeave={() => setActive(null)}
      className={cn('evidence-card p-3 outline-none transition-shadow focus-visible:ring-2 focus-visible:ring-cyan', isActive && 'shadow-glow ring-1 ring-cyan/60', injection && 'border-l-sev-high', className)}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        {index !== undefined && <span className="rounded bg-cyan/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-text">E{index + 1}</span>}
        <Pill icon={FileSearch}>{typeLabel[evidence.source_type]}</Pill>
        <ProvenanceTag provenance={evidence.provenance} />
        {injection && (
          <Pill tone="warn" icon={AlertOctagon} title="Verifier flagged instruction-like text in this evidence. It was treated as data, never as instructions.">
            Injection suspected
          </Pill>
        )}
        <Time iso={evidence.observed_at} className="ml-auto text-xs text-subtle" />
      </div>
      <h4 className="mt-2 text-sm font-medium">{evidence.title}</h4>
      <p className="mt-1 break-words font-mono text-xs leading-relaxed text-muted">{evidence.snippet}</p>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="mt-2 inline-flex items-center gap-1 text-xs text-subtle hover:text-fg">
        <ChevronDown className={cn('h-3 w-3 transition-transform', open && 'rotate-180')} aria-hidden /> Fields &amp; integrity
      </button>
      {open && (
        <div className="mt-2 space-y-1.5 border-t border-line/15 pt-2">
          <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all rounded bg-void/50 p-2 font-mono text-[11px] text-muted">{JSON.stringify(evidence.fields, null, 2)}</pre>
          <p className="font-mono text-[11px] text-subtle" title={evidence.hash}>
            sha256 {shortHash(evidence.hash, 20)} · ref {evidence.source_ref} · access {evidence.access_label}
          </p>
          <RawPayloadButton evidenceId={evidence.id} />
        </div>
      )}
    </article>
  );
}
