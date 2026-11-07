import { Filter, Play, RotateCcw, Save, Search, Sparkles, Variable, GitBranchPlus } from 'lucide-react';
import type { HuntGroupBy } from '@/api/types';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Button } from '@/components/ui/button';
import { Field, Input, Select } from '@/components/ui/form';
import { Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import {
  FILTER_KEYS,
  GROUP_BY,
  MAX_LIMIT,
  MAX_WINDOW_DAYS,
  WINDOW_PRESETS,
  filterLabel,
  scopeCount,
  type FilterKey,
  type FormErrors,
  type HuntForm,
  type WindowPreset,
} from '@/lib/domain/hunt-query';

/** Examples only: always worded "e.g. ..." and drawn light and italic, so an empty field never looks pre-filled. */
export const placeholders: Record<FilterKey, string> = {
  event_type: 'e.g. process_start',
  source: 'e.g. wazuh',
  technique: 'e.g. T1059',
  host: 'e.g. acme-ws-014',
  user: 'e.g. bob.smith',
  ip: 'e.g. 198.51.100.23',
  entity: 'e.g. any exact value',
};

export interface BuilderProps {
  form: HuntForm;
  onChange: (f: HuntForm) => void;
  errors: FormErrors;
  params: string[];
  paramValues: Record<string, string>;
  onParamValues: (v: Record<string, string>) => void;
  onRun: () => void;
  onSave: () => void;
  onSaveVersion?: () => void;
  onReset: () => void;
  running: boolean;
  canRun: boolean;
  canWrite: boolean;
  runDenied: string;
  writeDenied: string;
  /** Saved hunt currently loaded (for "save as new version"). */
  loaded?: { name: string; version: number; fromSuggestion?: boolean } | null;
}

export function QueryBuilder(p: BuilderProps) {
  const { form, onChange } = p;
  const set = (patch: Partial<HuntForm>) => onChange({ ...form, ...patch });
  const setFilter = (k: FilterKey, v: string) => onChange({ ...form, filters: { ...form.filters, [k]: v } });
  const scoped = scopeCount(form);
  const unresolved = p.params.filter((n) => !p.paramValues[n]?.trim());

  return (
    <Panel
      title="Query builder"
      icon={Search}
      id="builder"
      actions={p.loaded && (
        <Pill tone={p.loaded.fromSuggestion ? 'violet' : 'cyan'} icon={p.loaded.fromSuggestion ? Sparkles : undefined}>
          {p.loaded.fromSuggestion ? 'From AI suggestion' : `${p.loaded.name} · v${p.loaded.version}`}
        </Pill>
      )}
    >
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          p.onRun();
        }}
        aria-describedby="scope-note"
      >
        <fieldset>
          <legend className="label-caps mb-1 flex items-center gap-1.5 text-cyan-text">
            <Filter className="h-3.5 w-3.5" aria-hidden /> Scope · structured filters
          </legend>
          <p id="scope-note" className="mb-3 text-xs text-muted">
            Filters define what is searched. Free text below only narrows <em>within</em> that scope; it never widens it.
            {scoped === 0 && <span className="text-warn"> No filters set: the whole time window is in scope.</span>}
          </p>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {FILTER_KEYS.map((k) => (
              <Field key={k} label={filterLabel[k]}>
                {(fp) => (
                  <Input
                    {...fp}
                    value={form.filters[k]}
                    onChange={(e) => setFilter(k, e.target.value)}
                    placeholder={placeholders[k]}
                    className={cn('placeholder:font-sans placeholder:italic placeholder:text-subtle/60', ['ip', 'host', 'entity', 'technique', 'user'].includes(k) && 'font-mono')}
                    autoComplete="off"
                    spellCheck={false}
                  />
                )}
              </Field>
            ))}
          </div>
        </fieldset>

        <div className="mt-4 grid gap-3 lg:grid-cols-[minmax(0,1fr)_auto]">
          <Field label="Narrow within scope (free text)" hint="Case-insensitive match on title, fields and entity values.">
            {(fp) => <Input {...fp} value={form.text} onChange={(e) => set({ text: e.target.value })} placeholder="e.g. -EncodedCommand" className="font-mono placeholder:font-sans placeholder:italic placeholder:text-subtle/60" spellCheck={false} />}
          </Field>
        </div>

        <fieldset className="mt-4">
          <legend className="mb-1.5 block text-xs font-medium text-muted">Time window <span className="text-subtle">(max {MAX_WINDOW_DAYS} days)</span></legend>
          <div role="radiogroup" aria-label="Time window" className="flex flex-wrap gap-1.5">
            {[...WINDOW_PRESETS.map((w) => ({ id: w.id as WindowPreset, label: w.id })), { id: 'custom' as WindowPreset, label: 'Custom' }].map((w) => (
              <button
                key={w.id}
                type="button"
                role="radio"
                aria-checked={form.preset === w.id}
                onClick={() => set({ preset: w.id })}
                className={cn('rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors', form.preset === w.id ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 text-muted hover:text-fg')}
              >
                {w.label}
              </button>
            ))}
          </div>
          {form.preset === 'custom' && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field label="From (local time)">{(fp) => <Input {...fp} type="datetime-local" value={form.customFrom} onChange={(e) => set({ customFrom: e.target.value })} />}</Field>
              <Field label="To (local time)">{(fp) => <Input {...fp} type="datetime-local" value={form.customTo} onChange={(e) => set({ customTo: e.target.value })} />}</Field>
            </div>
          )}
          {p.errors.window && <p role="alert" className="mt-1.5 text-xs text-sev-critical">{p.errors.window}</p>}
        </fieldset>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:max-w-md">
          <Field label="Group by">
            {(fp) => (
              <Select {...fp} value={form.groupBy} onChange={(e) => set({ groupBy: e.target.value as HuntGroupBy })}>
                {GROUP_BY.map((g) => <option key={g.id} value={g.id}>{g.label}</option>)}
              </Select>
            )}
          </Field>
          <Field label={`Row limit (1–${MAX_LIMIT})`} error={p.errors.limit}>
            {(fp) => <Input {...fp} type="number" min={1} max={MAX_LIMIT} value={form.limit} onChange={(e) => set({ limit: e.target.value === '' ? 0 : Number(e.target.value) })} />}
          </Field>
        </div>

        {p.params.length > 0 && (
          <div className="mt-4 rounded-lg border border-cyan/25 bg-cyan/[0.05] p-3">
            <p className="flex items-center gap-1.5 text-xs font-medium text-cyan-text"><Variable className="h-3.5 w-3.5" aria-hidden /> Parameters in this query</p>
            <p className="mt-0.5 text-xs text-muted">Values are substituted before this ad-hoc run. Saved hunts keep the <span className="font-mono">{'{{name}}'}</span> placeholders and ask for values on execute.</p>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              {p.params.map((n) => (
                <Field key={n} label={`{{${n}}}`}>
                  {(fp) => <Input {...fp} value={p.paramValues[n] ?? ''} onChange={(e) => p.onParamValues({ ...p.paramValues, [n]: e.target.value })} className="font-mono placeholder:font-sans placeholder:italic placeholder:text-subtle/60" placeholder={`e.g. a value for ${n}`} />}
                </Field>
              ))}
            </div>
          </div>
        )}

        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-line/15 pt-4">
          <Tooltip content={p.canRun ? (unresolved.length ? `Fill ${unresolved.map((n) => `{{${n}}}`).join(', ')} first` : 'Run this query now') : p.runDenied}>
            <span>
              <Button type="submit" variant="primary" loading={p.running} disabled={!p.canRun || unresolved.length > 0}>
                <Play className="h-4 w-4" aria-hidden /> Run hunt
              </Button>
            </span>
          </Tooltip>
          <Tooltip content={p.canWrite ? 'Save as a new hunt (version 1)' : p.writeDenied}>
            <span>
              <Button onClick={p.onSave} disabled={!p.canWrite}>
                <Save className="h-4 w-4" aria-hidden /> Save hunt
              </Button>
            </span>
          </Tooltip>
          {p.loaded && !p.loaded.fromSuggestion && p.onSaveVersion && (
            <Tooltip content={p.canWrite ? `Save as v${p.loaded.version + 1}; earlier versions are kept and stay reproducible` : p.writeDenied}>
              <span>
                <Button onClick={p.onSaveVersion} disabled={!p.canWrite}>
                  <GitBranchPlus className="h-4 w-4" aria-hidden /> Save as new version
                </Button>
              </span>
            </Tooltip>
          )}
          <Button variant="ghost" onClick={p.onReset}>
            <RotateCcw className="h-4 w-4" aria-hidden /> Reset
          </Button>
          <span className="ml-auto text-xs text-subtle">{scoped} filter{scoped === 1 ? '' : 's'} in scope</span>
        </div>
      </form>
    </Panel>
  );
}
