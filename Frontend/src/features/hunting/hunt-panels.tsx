import { Bookmark, ChevronDown, ChevronRight, Globe2, History, Lock, Play, Sparkles, Upload } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useHunt, useHuntExecutions, useHuntSuggestions, useHunts } from '@/api/hooks/hunting-intel-reports';
import type { HuntExecution, HuntParam, HuntSuggestion, SavedHunt } from '@/api/types';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { describeQuery, WINDOW_PRESETS, type WindowPreset } from '@/lib/domain/hunt-query';
import { actorLabel } from '@/lib/domain/people';

/* ------------------------------------------------------------------ suggestions */
export function SuggestionsPanel({ onLoad }: { onLoad: (s: HuntSuggestion) => void }) {
  const q = useHuntSuggestions();
  const [all, setAll] = useState(false);
  const list = all ? (q.data ?? []) : (q.data ?? []).slice(0, 3);
  return (
    <Panel title="AI suggested hunts" icon={Sparkles} ai id="suggestions">
      <p className="mb-3 text-xs text-muted">Proposals from this tenant’s recent techniques. Loading one fills the builder; nothing runs until you choose to.</p>
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : !q.data?.length ? (
        <p className="text-sm text-subtle">No suggestions right now. They appear as alerts with ATT&amp;CK techniques come in.</p>
      ) : (
        <ul className="space-y-2.5">
          {list.map((s, i) => (
            <li key={`${i}-${s.title}`} className="rounded-lg border border-violet/25 bg-void/30 p-3">
              <p className="text-sm font-medium">{s.title}</p>
              <p className="mt-1 text-xs text-muted"><span className="font-medium text-violet-text">Why: </span>{s.rationale}</p>
              <p className="mt-1.5 truncate font-mono text-[11px] text-subtle" title={describeQuery(s.query)}>{describeQuery(s.query)}</p>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {s.techniques.map((t) => <span key={t} className="rounded bg-fg/[0.07] px-1.5 font-mono text-[11px]">{t}</span>)}
                {s.based_on.length > 0 && <span className="text-[11px] text-subtle">based on {s.based_on.slice(0, 3).join(', ')}{s.based_on.length > 3 ? '…' : ''}</span>}
                <Button size="xs" variant="ai" className="ml-auto" onClick={() => onLoad(s)} aria-label={`Load suggestion into builder: ${s.title}`}>
                  <Upload className="h-3 w-3" aria-hidden /> Load into builder
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}
      {(q.data?.length ?? 0) > 3 && (
        <Button size="xs" variant="ghost" className="mt-2" aria-expanded={all} onClick={() => setAll((a) => !a)}>
          {all ? 'Show fewer' : `Show all ${q.data!.length} suggestions`}
        </Button>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ saved hunts */
function Versions({ id, onExecute, canRun }: { id: string; onExecute: (version: number) => void; canRun: boolean }) {
  const q = useHunt(id);
  if (q.isLoading) return <LoadingRows rows={2} className="mt-2" />;
  if (q.isError) return <ErrorState error={q.error} compact />;
  return (
    <ol className="mt-2 space-y-1 border-l border-line/20 pl-3" aria-label="Version history">
      {q.data?.versions.map((v) => (
        <li key={v.version} className="flex items-center gap-2 text-xs">
          <span className="font-mono font-semibold">v{v.version}</span>
          <span className="text-subtle">{actorLabel(v.updated_by)} · <Time iso={v.updated_at} /></span>
          {v.version === q.data?.version && <Pill tone="cyan">latest</Pill>}
          <Button size="xs" variant="ghost" className="ml-auto" disabled={!canRun} onClick={() => onExecute(v.version)}>Execute v{v.version}</Button>
        </li>
      ))}
    </ol>
  );
}

export function SavedHuntsPanel({ onLoad, onExecute, canRun, runDenied, activeId }: { onLoad: (h: SavedHunt) => void; onExecute: (h: SavedHunt, version?: number) => void; canRun: boolean; runDenied: string; activeId?: string }) {
  const q = useHunts();
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Panel title={`Saved hunts${q.data ? ` (${q.data.length})` : ''}`} icon={Bookmark} id="saved">
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : !q.data?.length ? (
        <EmptyState icon={Bookmark} title="No saved hunts">Build a query and save it to rerun it later with the same logic.</EmptyState>
      ) : (
        <ul className="space-y-2">
          {q.data.map((h) => (
            <li key={h.id} className={cn('rounded-lg border p-3', activeId === h.id ? 'border-cyan/50 bg-cyan/[0.05]' : 'border-line/20 bg-raised/30')}>
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{h.name}</p>
                  {h.description && <p className="mt-0.5 line-clamp-2 text-xs text-muted">{h.description}</p>}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Pill className="font-mono">v{h.version}</Pill>
                  <Pill tone={h.shared ? 'neutral' : 'warn'} icon={h.shared ? Globe2 : Lock}>{h.shared ? 'Shared' : 'Private'}</Pill>
                </div>
              </div>
              <p className="mt-1.5 truncate font-mono text-[11px] text-subtle" title={describeQuery(h.query)}>{describeQuery(h.query)}{h.window_relative ? ` · last ${h.window_relative}` : ''}</p>
              {h.params.length > 0 && <p className="mt-1 text-[11px] text-subtle">Parameters: {h.params.map((p) => <span key={p.name} className="mr-1 font-mono text-cyan-text">{`{{${p.name}}}`}</span>)}</p>}
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <Button size="xs" onClick={() => onLoad(h)}>Load</Button>
                <Tooltip content={canRun ? 'Execute this saved hunt' : runDenied}>
                  <span><Button size="xs" variant="primary" disabled={!canRun} onClick={() => onExecute(h)} aria-label={`Execute ${h.name}`}><Play className="h-3 w-3" aria-hidden /> Execute</Button></span>
                </Tooltip>
                <Button size="xs" variant="ghost" aria-expanded={open === h.id} onClick={() => setOpen(open === h.id ? null : h.id)}>
                  {open === h.id ? <ChevronDown className="h-3 w-3" aria-hidden /> : <ChevronRight className="h-3 w-3" aria-hidden />} Versions
                </Button>
                <span className="ml-auto text-[11px] text-subtle">{actorLabel(h.created_by)} · <Time iso={h.updated_at} /></span>
              </div>
              {open === h.id && <Versions id={h.id} canRun={canRun} onExecute={(v) => onExecute(h, v)} />}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ history */
export function HistoryPanel({ activeId, onOpen, hunts }: { activeId?: string; onOpen: (x: HuntExecution) => void; hunts: SavedHunt[] }) {
  const q = useHuntExecutions({ limit: 30 });
  const name = (id?: string | null) => hunts.find((h) => h.id === id)?.name;
  return (
    <Panel title="Query history" icon={History} id="history" bodyClassName="p-0">
      {q.isLoading ? <LoadingRows rows={4} className="p-4" /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : !q.data?.length ? (
        <p className="p-4 text-sm text-subtle">No hunts run yet. Every run is recorded here with its resolved query.</p>
      ) : (
        <ul className="max-h-[26rem] divide-y divide-line/10 overflow-y-auto">
          {q.data.map((x) => (
            <li key={x.id}>
              <button type="button" onClick={() => onOpen(x)} aria-current={activeId === x.id ? 'true' : undefined} className={cn('block w-full px-4 py-2.5 text-left hover:bg-fg/[0.04]', activeId === x.id && 'bg-cyan/10 shadow-[inset_2px_0_0_rgb(var(--cyan))]')}>
                <span className="flex items-center gap-2 text-sm">
                  <span className="min-w-0 flex-1 truncate font-medium">{x.hunt_id ? (name(x.hunt_id) ?? x.hunt_id) : 'Ad-hoc query'}</span>
                  {x.hunt_version != null && <span className="font-mono text-[11px] text-subtle">v{x.hunt_version}</span>}
                  <span className="num text-xs font-semibold">{x.total}{x.truncated ? '+' : ''}</span>
                </span>
                <span className="mt-0.5 block truncate font-mono text-[11px] text-subtle">{describeQuery(x.query)}</span>
                <span className="mt-0.5 block text-[11px] text-subtle">{actorLabel(x.executed_by)} · <Time iso={x.executed_at} /> · <span className="font-mono">{x.query_fingerprint.slice(0, 10)}</span></span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------------ save dialog */
export interface SaveValues {
  name: string;
  description: string;
  shared: boolean;
  techniques: string[];
  params: HuntParam[];
  windowRelative: string | null;
}

export function SaveHuntDialog({
  open,
  onOpenChange,
  mode,
  initial,
  preset,
  busy,
  onSave,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  mode: 'create' | 'version';
  initial: SaveValues;
  preset: WindowPreset;
  busy: boolean;
  onSave: (v: SaveValues) => void;
}) {
  const [v, setV] = useState(initial);
  useEffect(() => {
    if (open) setV(initial); // reset each time the dialog opens
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const relativeOk = preset !== 'custom';
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={mode === 'create' ? 'Save hunt' : 'Save as new version'}
      description={mode === 'create' ? 'Saved hunts are versioned: editing later creates a new version and keeps the old ones reproducible.' : 'Creates the next version. Earlier versions are kept and can still be executed.'}
      width="max-w-xl"
      footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" loading={busy} disabled={!v.name.trim()} onClick={() => onSave(v)}>{mode === 'create' ? 'Save hunt' : 'Save version'}</Button></>}
    >
      <div className="space-y-4">
        <Field label="Name">{(p) => <Input {...p} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Encoded PowerShell across hosts" />}</Field>
        <Field label="Description">{(p) => <Textarea {...p} value={v.description} onChange={(e) => setV({ ...v, description: e.target.value })} className="min-h-[60px]" />}</Field>
        <Field label="Techniques" hint="Comma-separated ATT&CK ids, for discovery and reporting.">{(p) => <Input {...p} value={v.techniques.join(', ')} onChange={(e) => setV({ ...v, techniques: e.target.value.split(',').map((t) => t.trim()).filter(Boolean) })} className="font-mono" />}</Field>
        <Field label="Time window on execute" hint={relativeOk ? 'Relative windows are re-evaluated each time the hunt runs.' : 'A custom window is saved as fixed start and end times.'}>
          {(p) => (
            <Select {...p} value={v.windowRelative ?? ''} onChange={(e) => setV({ ...v, windowRelative: e.target.value || null })}>
              <option value="">Fixed (the window in the builder)</option>
              {WINDOW_PRESETS.map((w) => <option key={w.id} value={w.id}>Relative: {w.label.toLowerCase()}</option>)}
            </Select>
          )}
        </Field>
        <fieldset>
          <legend className="mb-1.5 text-xs font-medium text-muted">Visibility</legend>
          <div role="radiogroup" className="flex gap-2">
            {[{ id: true, label: 'Shared with the tenant', icon: Globe2 }, { id: false, label: 'Private to me', icon: Lock }].map((o) => (
              <button key={String(o.id)} type="button" role="radio" aria-checked={v.shared === o.id} onClick={() => setV({ ...v, shared: o.id })} className={cn('inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm', v.shared === o.id ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 text-muted hover:text-fg')}>
                <o.icon className="h-3.5 w-3.5" aria-hidden /> {o.label}
              </button>
            ))}
          </div>
        </fieldset>
        {v.params.length > 0 && (
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-muted">Parameters</legend>
            <div className="space-y-2">
              {v.params.map((p, i) => (
                <div key={p.name} className="grid gap-2 rounded-lg border border-line/20 p-2.5 sm:grid-cols-[8rem_1fr_1fr] sm:items-end">
                  <span className="font-mono text-sm text-cyan-text">{`{{${p.name}}}`}</span>
                  <Field label="Description">{(fp) => <Input {...fp} value={p.description} onChange={(e) => setV({ ...v, params: v.params.map((x, j) => (j === i ? { ...x, description: e.target.value } : x)) })} />}</Field>
                  <Field label="Default">{(fp) => <Input {...fp} value={p.default ?? ''} onChange={(e) => setV({ ...v, params: v.params.map((x, j) => (j === i ? { ...x, default: e.target.value || null } : x)) })} className="font-mono" />}</Field>
                </div>
              ))}
            </div>
          </fieldset>
        )}
      </div>
    </Dialog>
  );
}

/* ------------------------------------------------------------------ execute dialog */
/** Server-side 422 details for execute: [{param, problem}] (errors.hunt_param_missing.json). */
export const paramErrorsOf = (details: unknown[]): Record<string, string> =>
  Object.fromEntries(details.flatMap((d) => (d && typeof d === 'object' && 'param' in d ? [[String((d as { param: unknown }).param), String((d as { problem?: unknown }).problem ?? 'invalid value')]] : [])));

export function ExecuteDialog({ hunt, version, onOpenChange, busy, onExecute, errors = {} }: { hunt: SavedHunt | null; version?: number; onOpenChange: (o: boolean) => void; busy: boolean; onExecute: (params: Record<string, string>) => void; errors?: Record<string, string> }) {
  const [vals, setVals] = useState<Record<string, string>>({});
  useEffect(() => {
    if (hunt) setVals(Object.fromEntries(hunt.params.map((p) => [p.name, p.default ?? ''])));
  }, [hunt]);
  if (!hunt) return null;
  const missing = hunt.params.filter((p) => !vals[p.name]?.trim());
  return (
    <Dialog
      open
      onOpenChange={onOpenChange}
      title={`Execute “${hunt.name}”`}
      description={`Version ${version ?? hunt.version}${hunt.window_relative ? ` · window: last ${hunt.window_relative}, evaluated now` : ' · fixed window'}. The run is recorded with its resolved query.`}
      footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" loading={busy} disabled={missing.length > 0} onClick={() => onExecute(vals)}><Play className="h-4 w-4" aria-hidden /> Execute</Button></>}
    >
      {hunt.params.length === 0 ? (
        <p className="text-sm text-muted">This hunt has no parameters.</p>
      ) : (
        <div className="space-y-3">
          {hunt.params.map((p) => (
            <Field key={p.name} label={`{{${p.name}}}`} hint={p.description || undefined} error={errors[p.name] ? `Server: ${errors[p.name]}` : null}>
              {(fp) => <Input {...fp} value={vals[p.name] ?? ''} onChange={(e) => setVals({ ...vals, [p.name]: e.target.value })} className="font-mono" />}
            </Field>
          ))}
        </div>
      )}
    </Dialog>
  );
}

