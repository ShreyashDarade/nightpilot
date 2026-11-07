import { Eye, Gavel, Sparkles, UserCheck, Waypoints, type LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import type { Priority, Provenance } from '@/api/types';
import { cn } from '@/lib/ui/cn';
import { priorityMeta } from '@/lib/ui/meta';

export type Tone = 'neutral' | 'cyan' | 'violet' | 'ok' | 'warn' | 'danger';
const tones: Record<Tone, string> = {
  neutral: 'bg-fg/[0.07] text-muted ring-line/25',
  cyan: 'bg-cyan/15 text-cyan-text ring-cyan/35',
  violet: 'bg-violet/15 text-violet-text ring-violet/40',
  ok: 'bg-ok/15 text-ok ring-ok/35',
  warn: 'bg-warn/15 text-warn ring-warn/40',
  danger: 'bg-danger/15 text-danger ring-danger/40',
};

export function Pill({ tone = 'neutral', icon: Icon, children, className, title }: { tone?: Tone; icon?: LucideIcon; children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset', tones[tone], className)}>
      {Icon && <Icon className="h-3 w-3 shrink-0" aria-hidden />}
      {children}
    </span>
  );
}

/** Icon + text + colour: severity is never colour-only (spec §12.3). */
export function SeverityBadge({ priority, className, compact }: { priority: Priority; className?: string; compact?: boolean }) {
  const m = priorityMeta[priority];
  const Icon = m.icon;
  return (
    <span className={cn('inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ring-inset', m.bg, m.text, m.ring, className)}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden />
      {compact ? <span className="sr-only">{m.label}</span> : m.label}
      {compact && <span aria-hidden>{m.label.slice(0, 4)}</span>}
    </span>
  );
}

/** Mandatory marker on every piece of generated content. */
export function AIBadge({ className, label = 'AI · generated' }: { className?: string; label?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 rounded-md bg-violet/20 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-violet-text ring-1 ring-inset ring-violet/45', className)}>
      <Sparkles className="h-3 w-3" aria-hidden />
      {label}
    </span>
  );
}

const provMeta: Record<Provenance, { label: string; icon: LucideIcon; tone: Tone }> = {
  observed: { label: 'Observed', icon: Eye, tone: 'cyan' },
  inferred: { label: 'Inferred', icon: Waypoints, tone: 'neutral' },
  generated: { label: 'AI · generated', icon: Sparkles, tone: 'violet' },
  analyst_confirmed: { label: 'Analyst-confirmed', icon: UserCheck, tone: 'ok' },
};
export function ProvenanceTag({ provenance }: { provenance: Provenance }) {
  const m = provMeta[provenance];
  return (
    <Pill tone={m.tone} icon={m.icon}>
      {m.label}
    </Pill>
  );
}

/** Priority was set by a policy rule (ScorePolicy.min_priority_rules), not by the computed score. */
export function ForcedBadge({ rule, className }: { rule: string; className?: string }) {
  return (
    <span
      title="A policy rule raised this to Critical regardless of the computed score, so it cannot be under-ranked."
      className={cn('inline-flex items-center gap-1.5 rounded-md bg-sev-critical/20 px-2 py-0.5 text-xs font-bold text-sev-critical ring-1 ring-inset ring-sev-critical/60', className)}
    >
      <Gavel className="h-3.5 w-3.5 shrink-0" aria-hidden />
      Forced Critical by rule: <span className="font-mono font-semibold">{rule}</span>
    </span>
  );
}

/** Extracts the rule name from a score reason code like FORCED_MIN_PRIORITY:audit_log_gap. */
export const forcedRuleOf = (reasonCodes: string[]): string | null => {
  const hit = reasonCodes.find((r) => r.startsWith('FORCED_MIN_PRIORITY:'));
  return hit ? hit.split(':')[1] ?? null : null;
};
