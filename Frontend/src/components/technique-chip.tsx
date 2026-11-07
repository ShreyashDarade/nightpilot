import { Link } from '@tanstack/react-router';
import type { TechniqueRef } from '@/api/types';
import { cn } from '@/lib/ui/cn';
import { techniqueLabel } from '@/lib/ui/technique';

/**
 * One ATT&CK technique as a chip. `full` shows the name and the "(was T…)" note; otherwise just the id, with the whole
 * label in the tooltip and for screen readers. It links to the alert queue filtered by the STORED id (that is what the
 * queue filters on), so a renamed technique still finds its alerts.
 */
export function TechniqueChip({ tech: r, full = false, className }: { tech: TechniqueRef; full?: boolean; className?: string }) {
  const l = techniqueLabel(r);
  const flagged = r.status === 'revoked' || r.status === 'deprecated' || r.status === 'unknown';
  return (
    <Link
      to="/alerts"
      search={{ technique: r.requested_id }}
      title={l.text}
      aria-label={`ATT&CK ${l.text}. Show alerts with ${r.requested_id}`}
      className={cn('rounded bg-fg/[0.07] px-1.5 text-xs hover:bg-cyan/15', flagged && 'ring-1 ring-inset ring-warn/40', className)}
    >
      <span className="font-mono">{l.id}</span>
      {full && l.name && <span className="ml-1">{l.name}</span>}
      {full && l.was && <span className="ml-1 text-subtle">(was <span className="font-mono">{l.was}</span>)</span>}
      {full && l.note && <span className="ml-1 text-subtle">({l.note})</span>}
    </Link>
  );
}
