import { Ban, CheckCircle2, CircleHelp, OctagonAlert, ShieldAlert, TriangleAlert, type LucideIcon } from 'lucide-react';
import type { ExploitedStatus, IntelVerdict, PatchState, Tlp } from '@/api/types';
import { Pill, type Tone } from '@/components/badges';
import { cn } from '@/lib/ui/cn';

/** Verdict is a display aid, never proof: always rendered with that caveat next to it. */
export const verdictMeta: Record<IntelVerdict, { label: string; tone: Tone; icon: LucideIcon }> = {
  known_malicious: { label: 'Known malicious', tone: 'danger', icon: OctagonAlert },
  suspicious: { label: 'Suspicious', tone: 'warn', icon: TriangleAlert },
  no_intel: { label: 'No intel', tone: 'neutral', icon: CircleHelp },
  allowlisted: { label: 'Allowlisted', tone: 'ok', icon: CheckCircle2 },
};

export function VerdictChip({ verdict, caveat = true, className }: { verdict: IntelVerdict; caveat?: boolean; className?: string }) {
  const m = verdictMeta[verdict];
  return (
    <span className={cn('inline-flex flex-wrap items-center gap-1.5', className)}>
      <Pill tone={m.tone} icon={m.icon} className="text-[13px]">{m.label}</Pill>
      {caveat && <span className="text-[11px] italic text-subtle">display aid, not proof</span>}
    </span>
  );
}

/** TLP chips follow FIRST TLP 2.0 colours; the text label carries the meaning. */
const tlpCls: Record<Tlp, string> = {
  clear: 'bg-fg/10 text-fg ring-line/40',
  green: 'bg-ok/15 text-ok ring-ok/40',
  amber: 'bg-warn/15 text-warn ring-warn/45',
  red: 'bg-sev-critical/15 text-sev-critical ring-sev-critical/45',
};
export function TlpChip({ tlp }: { tlp: Tlp }) {
  return <span className={cn('inline-flex rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase ring-1 ring-inset', tlpCls[tlp])} title={`Traffic Light Protocol: ${tlp}`}>TLP:{tlp}</span>;
}

export type Freshness = 'expired' | 'fresh' | 'aging' | 'stale' | 'unknown';
/** Freshness of an observation: expired by its own expiry, else by age of last_seen. */
export function freshness(o: { last_seen?: string | null; expiry?: string | null }, now = Date.now()): Freshness {
  if (o.expiry && +new Date(o.expiry) < now) return 'expired';
  if (!o.last_seen) return 'unknown';
  const days = (now - +new Date(o.last_seen)) / 86_400_000;
  return days <= 7 ? 'fresh' : days <= 30 ? 'aging' : 'stale';
}
const freshMeta: Record<Freshness, { label: string; tone: Tone }> = {
  fresh: { label: 'Fresh (≤7d)', tone: 'ok' },
  aging: { label: 'Aging (≤30d)', tone: 'warn' },
  stale: { label: 'Stale (>30d)', tone: 'neutral' },
  expired: { label: 'Expired', tone: 'danger' },
  unknown: { label: 'No dates', tone: 'neutral' },
};
export const FreshnessPill = ({ f }: { f: Freshness }) => <Pill tone={freshMeta[f].tone}>{freshMeta[f].label}</Pill>;

export function ConfidenceBar({ value }: { value: number }) {
  return (
    <span className="inline-flex items-center gap-2" title={`Confidence ${(value * 100).toFixed(0)}%`}>
      <span className="num w-9 text-right text-xs font-semibold">{(value * 100).toFixed(0)}%</span>
      <span aria-hidden className="h-1.5 w-14 overflow-hidden rounded-full bg-fg/10"><span className="block h-full rounded-full bg-cyan" style={{ width: `${value * 100}%` }} /></span>
    </span>
  );
}

/** Asset criticality: number + bar. Missing is hatched and labelled, never drawn as zero. */
export function CriticalityBar({ value }: { value?: number | null }) {
  if (value == null) {
    return (
      <span className="inline-flex items-center gap-2 text-xs text-subtle" title="Criticality not rated">
        <span className="w-7 text-right">—</span>
        <span aria-hidden className="hatch h-1.5 w-16 rounded-full" />
        <span>Unrated</span>
      </span>
    );
  }
  const tone = value >= 85 ? 'rgb(var(--sev-critical))' : value >= 70 ? 'rgb(var(--sev-high))' : value >= 45 ? 'rgb(var(--sev-medium))' : 'rgb(var(--sev-low))';
  return (
    <span className="inline-flex items-center gap-2" title={`Criticality ${value}/100`}>
      <span className="num w-7 text-right text-sm font-semibold">{value}</span>
      <span aria-hidden className="h-1.5 w-16 overflow-hidden rounded-full bg-fg/10"><span className="block h-full rounded-full" style={{ width: `${value}%`, background: tone }} /></span>
    </span>
  );
}

export const exploitedMeta: Record<ExploitedStatus, { label: string; tone: Tone; icon?: LucideIcon }> = {
  known_exploited: { label: 'Known exploited', tone: 'danger', icon: ShieldAlert },
  poc_available: { label: 'PoC available', tone: 'warn', icon: TriangleAlert },
  none_known: { label: 'None known', tone: 'neutral' },
};
export function ExploitedChip({ status }: { status: ExploitedStatus }) {
  const m = exploitedMeta[status];
  if (status === 'known_exploited') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md bg-sev-critical/20 px-2 py-0.5 text-xs font-bold uppercase tracking-wide text-sev-critical ring-1 ring-inset ring-sev-critical/60">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden /> Known exploited
      </span>
    );
  }
  return <Pill tone={m.tone} icon={m.icon}>{m.label}</Pill>;
}

export const patchMeta: Record<PatchState, { label: string; tone: Tone; icon?: LucideIcon }> = {
  unpatched: { label: 'Unpatched', tone: 'danger', icon: Ban },
  patch_available: { label: 'Patch available', tone: 'warn' },
  mitigated: { label: 'Mitigated', tone: 'cyan' },
  patched: { label: 'Patched', tone: 'ok', icon: CheckCircle2 },
};
export const PatchPill = ({ state }: { state: PatchState }) => <Pill tone={patchMeta[state].tone} icon={patchMeta[state].icon}>{patchMeta[state].label}</Pill>;

/** CVSS v3 qualitative band with the number (never colour alone). */
export function CvssBadge({ score }: { score?: number | null }) {
  if (score == null) return <span className="text-xs text-subtle">No score</span>;
  const band = score >= 9 ? ['Critical', 'text-sev-critical'] : score >= 7 ? ['High', 'text-sev-high'] : score >= 4 ? ['Medium', 'text-sev-medium'] : score > 0 ? ['Low', 'text-sev-low'] : ['None', 'text-subtle'];
  return (
    <span className="inline-flex items-baseline gap-1.5">
      <span className={cn('num text-sm font-bold', band[1])}>{score.toFixed(1)}</span>
      <span className="text-[11px] text-subtle">{band[0]}</span>
    </span>
  );
}
