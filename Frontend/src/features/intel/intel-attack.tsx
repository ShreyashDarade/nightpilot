import { Link } from '@tanstack/react-router';
import { Compass, ExternalLink, Grid3x3, ShieldAlert } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useTechnique, useTechniques } from '@/api/hooks/hunting-intel-reports';
import type { TechniqueStat } from '@/api/types';
import { SeverityBadge } from '@/components/badges';
import { Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Input } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';

/** Enterprise ATT&CK tactic order. Tactics not in this list are appended. */
export const TACTICS = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'stealth', 'defense-impairment', 'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
export const tacticLabel = (t: string) => t.split('-').map((w) => (w === 'and' ? 'and' : w[0]!.toUpperCase() + w.slice(1))).join(' ');

/** Groups techniques into matrix columns by tactic, highest alert count first. */
export function matrixColumns(list: TechniqueStat[]): { tactic: string; items: TechniqueStat[] }[] {
  const by = new Map<string, TechniqueStat[]>();
  list.forEach((t) => t.tactics.forEach((tac) => by.set(tac, [...(by.get(tac) ?? []), t])));
  const order = [...TACTICS.filter((t) => by.has(t)), ...[...by.keys()].filter((t) => !TACTICS.includes(t)).sort()];
  return order.map((tactic) => ({ tactic, items: by.get(tactic)!.sort((a, b) => b.alert_count - a.alert_count || a.technique.localeCompare(b.technique)) }));
}

/** MITRE's terms require its copyright notice to accompany ATT&CK content: this line is on the ATT&CK tab and in the technique drawer, and points at the full notice. */
export function AttackNotice({ className }: { className?: string }) {
  return (
    <p className={cn('text-xs text-subtle', className)} data-testid="attack-notice">
      ATT&amp;CK&reg; content &copy; The MITRE Corporation, used under its terms (see <Link to="/about" className="text-cyan-text underline">About</Link>).
    </p>
  );
}

function TechniqueDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useTechnique(id);
  const t = q.data;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={t ? `${t.technique} · ${t.name}` : id} description={t ? t.tactics.map(tacticLabel).join(' · ') : 'Loading technique'} width="max-w-2xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError ? <ErrorState error={q.error} compact /> : t ? (
        <div className="space-y-4">
          <p className="text-sm">{t.description || 'No description in the bundled ATT&CK subset.'}</p>
          <dl className="grid grid-cols-3 gap-3">
            <Stat label="Alerts">{t.alert_count}</Stat>
            <Stat label="Open">{t.open_alert_count}</Stat>
            <Stat label="Last seen"><Time iso={t.last_seen} /></Stat>
          </dl>
          <div className="flex flex-wrap gap-3 text-sm">
            {t.url && <a href={t.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-cyan-text hover:underline">MITRE ATT&amp;CK reference <ExternalLink className="h-3.5 w-3.5" aria-hidden /><span className="sr-only">(opens in a new tab)</span></a>}
            <Link to="/alerts" search={{ technique: t.technique }} className="inline-flex items-center gap-1 text-cyan-text hover:underline"><ShieldAlert className="h-3.5 w-3.5" aria-hidden /> Alert queue filtered to {t.technique}</Link>
            <Link to="/hunting" search={{ technique: t.technique } as never} className="inline-flex items-center gap-1 text-cyan-text hover:underline"><Compass className="h-3.5 w-3.5" aria-hidden /> Hunt this technique</Link>
          </div>
          <div>
            <h3 className="label-caps mb-1.5">Alerts in this tenant ({t.alerts.length})</h3>
            {t.alerts.length === 0 ? <p className="text-sm text-subtle">No alerts carry this technique.</p> : (
              <ul className="divide-y divide-line/10 rounded-lg border border-line/20">
                {t.alerts.map((a) => (
                  <li key={a.id}>
                    <Link to="/alerts/$alertId" params={{ alertId: a.id }} className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-fg/[0.04]">
                      <SeverityBadge priority={a.priority} />
                      <span className="min-w-0 flex-1 truncate">{a.title}</span>
                      <span className="hidden font-mono text-xs text-subtle sm:block">{a.primary_entity?.value}</span>
                      <Time iso={a.last_seen} className="text-xs text-subtle" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <AttackNotice />
        </div>
      ) : null}
    </Dialog>
  );
}

export function AttackTab({ selected, onSelect }: { selected?: string; onSelect: (t: string | undefined) => void }) {
  const [text, setText] = useState('');
  const [onlyHits, setOnlyHits] = useState(false);
  const q = useTechniques({ q: text.trim() || undefined });
  const list = useMemo(() => (q.data ?? []).filter((t) => !onlyHits || t.alert_count > 0), [q.data, onlyHits]);
  const cols = useMemo(() => matrixColumns(list), [list]);
  const max = Math.max(1, ...list.map((t) => t.alert_count));
  return (
    <Panel title="ATT&CK techniques" icon={Grid3x3} actions={<span className="text-xs text-subtle">{list.filter((t) => t.alert_count > 0).length} of {list.length} seen in this tenant</span>}>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Input aria-label="Filter techniques" value={text} onChange={(e) => setText(e.target.value)} placeholder="T1059 or PowerShell" className="w-60" />
        <label className="inline-flex items-center gap-2 text-sm text-muted">
          <input type="checkbox" checked={onlyHits} onChange={(e) => setOnlyHits(e.target.checked)} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
          Only techniques with alerts
        </label>
        <span className="ml-auto flex items-center gap-1.5 text-xs text-subtle" aria-hidden>
          Fewer <span className="h-3 w-24 rounded bg-gradient-to-r from-cyan/5 to-cyan/60" /> more alerts
        </span>
      </div>
      <AttackNotice className="mb-3" />
      {q.isLoading ? <LoadingRows /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : cols.length === 0 ? (
        <EmptyState icon={Grid3x3} title="No techniques match" />
      ) : (
        <div className="overflow-x-auto pb-2">
          <div className="flex gap-2" role="list" aria-label="ATT&CK matrix by tactic">
            {cols.map((c) => (
              <section key={c.tactic} role="listitem" aria-label={`${tacticLabel(c.tactic)}: ${c.items.length} techniques`} className="w-40 shrink-0">
                <h3 className="mb-1.5 rounded-md bg-raised/60 px-2 py-1.5 text-[11px] font-semibold uppercase tracking-wide text-muted">
                  {tacticLabel(c.tactic)} <span className="num font-normal text-subtle">· {c.items.length}</span>
                </h3>
                <ul className="space-y-1">
                  {c.items.map((t) => {
                    const heat = t.alert_count / max;
                    return (
                      <li key={t.technique}>
                        <button
                          type="button"
                          onClick={() => onSelect(t.technique)}
                          aria-label={`${t.technique} ${t.name}: ${t.alert_count} alerts, ${t.open_alert_count} open`}
                          className={cn('block w-full rounded-md border px-2 py-1.5 text-left transition-colors hover:border-cyan/60', t.alert_count ? 'border-cyan/30' : 'border-line/15 opacity-70', selected === t.technique && 'ring-2 ring-cyan')}
                          style={{ background: t.alert_count ? `rgb(var(--cyan) / ${0.06 + heat * 0.5})` : undefined }}
                        >
                          <span className="flex items-center justify-between gap-1">
                            <span className="font-mono text-[11px] text-muted">{t.technique}</span>
                            {t.alert_count > 0 && <span className="num rounded bg-void/50 px-1 text-[11px] font-bold">{t.alert_count}</span>}
                          </span>
                          <span className="mt-0.5 line-clamp-2 block text-xs leading-snug text-fg">{t.name}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))}
          </div>
        </div>
      )}
      {selected && <TechniqueDrawer id={selected} onClose={() => onSelect(undefined)} />}
    </Panel>
  );
}
