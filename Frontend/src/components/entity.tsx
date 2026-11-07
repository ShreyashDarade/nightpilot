import { Link } from '@tanstack/react-router';
import { Cloud, FileDigit, Globe, Link2, Network, Server, Terminal, User, type LucideIcon } from 'lucide-react';
import type { Entity, EntityKind } from '@/api/types';
import { cn } from '@/lib/ui/cn';
import { entityKindLabel } from '@/lib/ui/meta';

export const entityIcon: Record<EntityKind, LucideIcon> = {
  host: Server,
  user: User,
  ip: Network,
  domain: Globe,
  process: Terminal,
  file_hash: FileDigit,
  url: Link2,
  cloud_resource: Cloud,
};

/** Entity pivot chip: click to filter the alert queue by this entity. */
export function EntityChip({ entity, link = true, className }: { entity: Entity; link?: boolean; className?: string }) {
  const Icon = entityIcon[entity.kind];
  const threat = entity.labels.includes('threat-listed');
  const inner = (
    <>
      <Icon className="h-3.5 w-3.5 shrink-0 text-cyan-text" aria-hidden />
      <span className="sr-only">{entityKindLabel[entity.kind]}: </span>
      <span className="truncate font-mono">{entity.value}</span>
      {threat && <span className="rounded bg-sev-critical/20 px-1 text-[10px] font-semibold uppercase text-sev-critical">TI</span>}
      {entity.criticality != null && <span className="num text-subtle">·{entity.criticality}</span>}
    </>
  );
  const cls = cn('inline-flex max-w-full items-center gap-1.5 rounded-md border border-line/25 bg-raised/50 px-2 py-1 text-xs text-fg', link && 'hover:border-cyan/60 hover:bg-cyan/10', className);
  return link ? (
    <Link to="/alerts" search={{ q: entity.value }} className={cls} title={`Pivot: alerts involving ${entity.value}`}>
      {inner}
    </Link>
  ) : (
    <span className={cls}>{inner}</span>
  );
}
