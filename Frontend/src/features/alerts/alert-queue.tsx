import { useNavigate, useSearch } from '@tanstack/react-router';
import { BrainCircuit, CheckSquare, Radar, ScrollText, Search, ShieldAlert, UserCheck, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useAlerts, useApiMutations } from '@/api/hooks/core';
import type { AlertStatus, AlertSummary, Priority } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, SeverityBadge } from '@/components/badges';
import { Kbd, PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { ScoreBar } from '@/components/viz';
import { DETECTION_SOURCES, detectedByText, parseDetectionSource, type DetectionSource } from '@/lib/domain/rule-runtime';
import { cn } from '@/lib/ui/cn';
import { alertTechniqueRefs, techniqueLabel } from '@/lib/ui/technique';
import { alertStatusLabel, PRIORITIES, priorityMeta, runStatusLabel } from '@/lib/ui/meta';

export interface AlertSearch {
  q?: string;
  status?: string;
  priority?: string;
  technique?: string;
  detection_source?: DetectionSource;
}

const ownerLabel = (id: string | null | undefined, me?: string) => (!id ? 'Unassigned' : id === me ? 'You' : id.replace('usr_', ''));

export function AlertQueuePage() {
  const search = useSearch({ strict: false }) as AlertSearch;
  const navigate = useNavigate();
  const { toast, fromError } = useToast();
  const s = useSession();
  const m = useApiMutations();
  const [qText, setQText] = useState(search.q ?? '');
  const listQ = useAlerts({ q: search.q, status: search.status, priority: search.priority, technique: search.technique, detection_source: search.detection_source }, true);
  const rows = listQ.data ?? [];
  const [active, setActive] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const searchRef = useRef<HTMLInputElement>(null);
  const rowRefs = useRef<Record<string, HTMLTableRowElement | null>>({});
  const seen = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());

  const setFilter = useCallback(
    (patch: Partial<AlertSearch>) => void navigate({ to: '/alerts', search: (prev: AlertSearch) => ({ ...prev, ...patch }), replace: true } as never),
    [navigate],
  );

  // debounce free-text search into the URL
  useEffect(() => {
    if ((search.q ?? '') === qText) return;
    const t = setTimeout(() => setFilter({ q: qText || undefined }), 250);
    return () => clearTimeout(t);
  }, [qText, search.q, setFilter]);
  useEffect(() => setQText(search.q ?? ''), [search.q]);

  // live arrivals: rows not seen on the previous poll slide in and are flagged "new"
  useEffect(() => {
    if (!listQ.data) return;
    const ids = new Set(listQ.data.map((a) => a.id));
    if (seen.current) {
      const added = [...ids].filter((id) => !seen.current!.has(id));
      if (added.length) {
        setFresh((f) => new Set([...f, ...added]));
        setTimeout(() => setFresh((f) => new Set([...f].filter((x) => !added.includes(x)))), 20_000);
      }
    }
    seen.current = ids;
  }, [listQ.data]);

  const focusRow = useCallback(
    (i: number) => {
      const idx = Math.max(0, Math.min(rows.length - 1, i));
      setActive(idx);
      const id = rows[idx]?.id;
      if (id) requestAnimationFrame(() => rowRefs.current[id]?.focus());
    },
    [rows],
  );

  const open = (a: AlertSummary) => void navigate({ to: '/alerts/$alertId', params: { alertId: a.id } });
  const toggle = (id: string) =>
    setSelected((cur) => {
      const n = new Set(cur);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  // queue-level shortcuts: "/" focuses search, Esc clears selection
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      const typing = t.closest('input, textarea, select, [role="dialog"]');
      if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey) {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (e.key === 'Escape' && !typing && selected.size) setSelected(new Set());
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selected.size]);

  const onRowKey = (e: React.KeyboardEvent, a: AlertSummary, i: number) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      focusRow(i + 1);
    } else if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      focusRow(i - 1);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      open(a);
    } else if (e.key === 'x') {
      e.preventDefault();
      toggle(a.id);
    }
  };

  async function bulk(patch: { status?: AlertStatus; owner_id?: string }, label: string) {
    const ids = [...selected];
    try {
      await Promise.all(ids.map((id) => m.patchAlert.mutateAsync({ id, ...patch })));
      toast({ tone: 'success', title: `${label}: ${ids.length} alert${ids.length > 1 ? 's' : ''} updated` });
      setSelected(new Set());
    } catch (e) {
      fromError(e, `${label} failed`);
    }
  }

  const counts = useMemo(() => ({ total: rows.length, fresh: rows.filter((r) => fresh.has(r.id)).length }), [rows, fresh]);
  const canTriage = s.can('triage');

  return (
    <>
      <PageHeader
        eyebrow="Triage"
        title="Alert queue"
        subtitle={
          <>
            Keyboard-first: <Kbd>j</Kbd> <Kbd>k</Kbd> move · <Kbd>Enter</Kbd> open · <Kbd>x</Kbd> select · <Kbd>/</Kbd> search
          </>
        }
      />

      <div className="glass mb-3 flex flex-wrap items-center gap-2 p-2.5" role="search" aria-label="Filter alerts">
        <div className="relative min-w-[14rem] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden />
          <Input ref={searchRef} aria-label="Search alerts" placeholder="Search title, host, user, IP, technique…" value={qText} onChange={(e) => setQText(e.target.value)} className="pl-9" />
        </div>
        <Select aria-label="Priority" value={search.priority ?? ''} onChange={(e) => setFilter({ priority: e.target.value || undefined })} className="w-36">
          <option value="">All priorities</option>
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>
              {priorityMeta[p].label}
            </option>
          ))}
        </Select>
        <Select aria-label="Status" value={search.status ?? ''} onChange={(e) => setFilter({ status: e.target.value || undefined })} className="w-40">
          <option value="">All statuses</option>
          {(Object.keys(alertStatusLabel) as AlertStatus[]).map((st) => (
            <option key={st} value={st}>
              {alertStatusLabel[st]}
            </option>
          ))}
        </Select>
        <Select aria-label="Detection source" value={search.detection_source ?? ''} onChange={(e) => setFilter({ detection_source: parseDetectionSource(e.target.value) })} className="w-44">
          <option value="">All detection sources</option>
          {DETECTION_SOURCES.map((d) => (
            <option key={d.value} value={d.value}>
              {d.label}
            </option>
          ))}
        </Select>
        {(search.q || search.status || search.priority || search.technique || search.detection_source) && (
          <Button variant="ghost" size="sm" onClick={() => void navigate({ to: '/alerts', search: {}, replace: true } as never)}>
            <X className="h-3.5 w-3.5" aria-hidden /> Clear{search.technique ? ` ${search.technique}` : ''}
          </Button>
        )}
        <p className="ml-auto text-xs text-subtle" role="status" aria-live="polite">
          {counts.total} alert{counts.total === 1 ? '' : 's'}
          {counts.fresh > 0 && <span className="ml-1 font-medium text-cyan-text">· {counts.fresh} new</span>}
        </p>
      </div>

      {selected.size > 0 && (
        <div className="glass mb-3 flex flex-wrap items-center gap-2 border-cyan/40 p-2.5" role="region" aria-label="Bulk actions">
          <span className="px-2 text-sm font-medium">
            <CheckSquare className="mr-1.5 inline h-4 w-4 text-cyan-text" aria-hidden />
            {selected.size} selected
          </span>
          <Button size="sm" variant="outline" disabled={!canTriage} onClick={() => void bulk({ owner_id: s.userId }, 'Assigned to you')}>
            <UserCheck className="h-4 w-4" aria-hidden /> Assign to me
          </Button>
          <Button size="sm" variant="outline" disabled={!canTriage} onClick={() => void bulk({ status: 'triaging' }, 'Marked triaging')}>
            Mark triaging
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
            Clear <Kbd>Esc</Kbd>
          </Button>
          {!canTriage && <span className="text-xs text-subtle">Your role is read-only.</span>}
        </div>
      )}

      <div className="glass overflow-hidden">
        {listQ.isLoading ? (
          <LoadingRows className="p-4" rows={8} />
        ) : listQ.isError ? (
          <ErrorState error={listQ.error} onRetry={() => void listQ.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={ShieldAlert} title="No alerts match these filters" action={<Button size="sm" onClick={() => void navigate({ to: '/alerts', search: {} } as never)}>Reset filters</Button>}>
            Nothing is hiding: low-confidence alerts are routed to the Review queue instead of being dropped.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-sm" aria-label="Alerts">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  <th scope="col" className="w-10 px-3 py-2.5">
                    <span className="sr-only">Select</span>
                  </th>
                  {['Priority', 'Alert', 'Risk', 'Status', 'Owner', 'Last seen', 'AI'].map((h) => (
                    <th key={h} scope="col" className="label-caps px-3 py-2.5 font-medium">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((a, i) => {
                  const isNew = fresh.has(a.id);
                  const sel = selected.has(a.id);
                  return (
                    <tr
                      key={a.id}
                      ref={(el) => {
                        rowRefs.current[a.id] = el;
                      }}
                      tabIndex={i === active ? 0 : -1}
                      aria-selected={sel}
                      onFocus={() => setActive(i)}
                      onKeyDown={(e) => onRowKey(e, a, i)}
                      onDoubleClick={() => open(a)}
                      className={cn(
                        'group cursor-pointer border-b border-line/10 outline-none transition-colors hover:bg-fg/[0.04] focus-visible:bg-cyan/10 focus-visible:shadow-[inset_3px_0_0_rgb(var(--cyan))] focus-visible:ring-0',
                        sel && 'bg-cyan/[0.08]',
                        isNew && 'animate-slide-in bg-cyan/[0.06]',
                      )}
                    >
                      <td className="px-3 py-2.5">
                        <input type="checkbox" aria-label={`Select alert: ${a.title}`} checked={sel} onChange={() => toggle(a.id)} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
                      </td>
                      <td className="px-3 py-2.5">
                        <SeverityBadge priority={a.priority} />
                      </td>
                      <td className="max-w-[28rem] px-3 py-2.5" onClick={() => open(a)}>
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium">{a.title}</span>
                          {isNew && <Pill tone="cyan">New</Pill>}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-xs text-subtle">
                          <span className="truncate font-mono">{a.primary_entity?.value ?? '—'}</span>
                          <span aria-hidden>·</span>
                          <span className="font-mono uppercase">{a.source}</span>
                          {a.detector && (
                            <span title={`Detected by ${a.detector.detector_id} (v${a.detector.detector_version})`} className="inline-flex shrink-0 items-center gap-1 rounded bg-violet/15 px-1 text-violet-text">
                              <Radar className="h-3 w-3" aria-hidden /> TriagePilot detector
                            </span>
                          )}
                          {a.detection && (
                            <span title={detectedByText(a.detection)} className="inline-flex shrink-0 items-center gap-1 rounded bg-violet/15 px-1 text-violet-text">
                              <ScrollText className="h-3 w-3" aria-hidden /> TriagePilot rule
                            </span>
                          )}
                          {alertTechniqueRefs(a).slice(0, 2).map((r) => (
                            <span key={r.requested_id} title={techniqueLabel(r).text} className="hidden rounded bg-fg/[0.07] px-1 font-mono lg:inline">
                              {techniqueLabel(r).id}
                            </span>
                          ))}
                          {a.occurrence_count > 1 && <span className="num">×{a.occurrence_count}</span>}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <ScoreBar score={a.risk_score} priority={a.priority} />
                      </td>
                      <td className="px-3 py-2.5 text-muted">{alertStatusLabel[a.status]}</td>
                      <td className="px-3 py-2.5 text-muted">{ownerLabel(a.owner_id, s.userId)}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-subtle">
                        <Time iso={a.last_seen} />
                      </td>
                      <td className="px-3 py-2.5">
                        {a.latest_run_status ? (
                          <span className="inline-flex items-center gap-1 text-xs text-violet-text" title={`Investigation: ${runStatusLabel[a.latest_run_status]}`}>
                            <BrainCircuit className="h-3.5 w-3.5" aria-hidden />
                            <span className="hidden xl:inline">{runStatusLabel[a.latest_run_status]}</span>
                            <span className="sr-only xl:hidden">{runStatusLabel[a.latest_run_status]}</span>
                          </span>
                        ) : (
                          <span className="text-subtle">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

export type { Priority };
