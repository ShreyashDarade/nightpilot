import { useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { Compass, Eye } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { exportHuntExecution, qk2, useHuntExecution, useHuntMutations, useHunts } from '@/api/hooks/hunting-intel-reports';
import type { HuntQuery, HuntSuggestion, SavedHunt } from '@/api/types';
import { useSession } from '@/app/session';
import { PageHeader, Panel } from '@/components/panel';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { useIntentKey } from '@/lib/domain/intent';
import { WINDOW_PRESETS, buildHuntQuery, emptyForm, extractParams, formFromQuery, resolveWindow, substituteParams, syncParams, toLocalInput, type FilterKey, type FormErrors, type HuntForm } from '@/lib/domain/hunt-query';
import { narrowerWindows } from '@/lib/domain/hunt-wait';
import { denyReason } from '@/lib/auth/permissions';
import { HuntResults } from './hunt-results';
import { HuntRunStatus } from './hunt-run-status';
import { ExecuteDialog, HistoryPanel, SaveHuntDialog, SavedHuntsPanel, SuggestionsPanel, paramErrorsOf, type SaveValues } from './hunt-panels';
import { ApiError } from '@/api/client';
import { QueryBuilder } from './query-builder';

export interface HuntingSearch {
  execution?: string;
  /** Pivots from other screens prefill one structured filter. */
  ip?: string;
  host?: string;
  user?: string;
  entity?: string;
  technique?: string;
}
const PIVOT_KEYS = ['ip', 'host', 'user', 'entity', 'technique'] as const;

const scrollTo = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });

export function HuntingPage() {
  const s = useSession();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const search = useSearch({ strict: false }) as HuntingSearch;
  const m = useHuntMutations();
  const { toast, fromError } = useToast();
  const runKey = useIntentKey();
  const saveKey = useIntentKey();
  const execKey = useIntentKey();
  const hunts = useHunts();

  const [form, setForm] = useState<HuntForm>(emptyForm);
  const [errors, setErrors] = useState<FormErrors>({});
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [loaded, setLoaded] = useState<{ hunt?: SavedHunt; fromSuggestion?: boolean } | null>(null);
  const [saveMode, setSaveMode] = useState<'create' | 'version' | null>(null);
  const [executing, setExecuting] = useState<{ hunt: SavedHunt; version?: number } | null>(null);
  const [execErrors, setExecErrors] = useState<Record<string, string>>({});
  const [liveIds, setLiveIds] = useState<Set<string>>(() => new Set());
  const [exporting, setExporting] = useState(false);

  // A pivot (e.g. "Hunt for this indicator") prefills the scope; it never runs on its own.
  const pivotKey = PIVOT_KEYS.map((k) => search[k] ?? '').join('|');
  useEffect(() => {
    const hit = PIVOT_KEYS.filter((k) => search[k]);
    if (!hit.length) return;
    setForm((f) => ({ ...f, preset: '7d', filters: { ...emptyForm().filters, ...Object.fromEntries(hit.map((k) => [k, search[k]!])) } }));
    setLoaded(null);
  }, [pivotKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const canRun = s.can('runHunt');
  const canWrite = s.can('writeHunt');
  const execution = useHuntExecution(search.execution ?? null);

  // Parameters referenced by the builder's current values ({{name}}).
  const draft = useMemo((): HuntQuery => {
    const built = buildHuntQuery({ ...form, preset: '24h' }).query;
    return built ?? { filters: {}, text: form.text, window_from: '', window_to: '', group_by: form.groupBy, limit: 1 };
  }, [form]);
  const params = useMemo(() => extractParams(draft), [draft]);

  const showExecution = (id: string, live: boolean) => {
    if (live) setLiveIds((x) => new Set(x).add(id));
    else {
      // Reopened from history: drop any cached live copy so the stored result is re-read from the server.
      setLiveIds((x) => {
        const n = new Set(x);
        n.delete(id);
        return n;
      });
      qc.removeQueries({ queryKey: qk2.execution(id) });
    }
    void navigate({ to: '/hunting', search: { execution: id } } as never);
    setTimeout(() => scrollTo('results'), 60);
  };

  function updateForm(f: HuntForm) {
    if (f.preset === 'custom' && !f.customFrom && !f.customTo) {
      f = { ...f, customFrom: toLocalInput(new Date(Date.now() - 86_400_000).toISOString()), customTo: toLocalInput(new Date().toISOString()) };
    }
    setForm(f);
    if (Object.keys(errors).length) setErrors(buildHuntQuery(f).errors);
  }

  async function run(f: HuntForm = form) {
    const { query, errors: errs } = buildHuntQuery(f);
    setErrors(errs);
    if (!query) return;
    try {
      const r = await m.run.mutateAsync({ query: substituteParams(query, paramValues), key: runKey.key });
      runKey.reset();
      showExecution(r.id, true);
    } catch (e) {
      fromError(e, 'Hunt could not run');
    }
  }

  /** length of the window the form would search now, for offering shorter ones after a failed run */
  const windowSpanMs = (f: HuntForm): number | null => {
    const w = resolveWindow(f);
    return w ? w.to.getTime() - w.from.getTime() : null;
  };
  /** the same query over a shorter preset window: set it in the form (everything else is kept) and run it */
  const narrowTo = (id: HuntForm['preset']) => {
    const f = { ...form, preset: id };
    updateForm(f);
    void run(f);
  };

  const loadQuery = (q: HuntQuery, rel?: string | null) => {
    setForm(formFromQuery(q, rel));
    setErrors({});
    setTimeout(() => scrollTo('builder'), 30);
  };
  const loadHunt = (h: SavedHunt) => {
    loadQuery(h.query, h.window_relative);
    setParamValues(Object.fromEntries(h.params.map((p) => [p.name, p.default ?? ''])));
    setLoaded({ hunt: h });
  };
  const loadSuggestion = (sg: HuntSuggestion) => {
    loadQuery(sg.query);
    setLoaded({ fromSuggestion: true });
    toast({ tone: 'info', title: 'Suggestion loaded into the builder', description: 'Review the scope, then run it. Suggestions never run on their own.' });
  };

  const pivot = (k: FilterKey, v: string) => {
    setForm((f) => ({ ...f, filters: { ...f.filters, [k]: v } }));
    toast({ tone: 'info', title: `Scope narrowed to ${k} = ${v}`, description: 'Run the hunt again to apply it.' });
    setTimeout(() => scrollTo('builder'), 30);
  };

  const saveInitial = (mode: 'create' | 'version'): SaveValues => {
    const h = mode === 'version' ? loaded?.hunt : undefined;
    return {
      name: h?.name ?? '',
      description: h?.description ?? '',
      shared: h?.shared ?? true,
      techniques: h?.techniques ?? (form.filters.technique.trim() ? [form.filters.technique.trim()] : []),
      params: syncParams(h?.params ?? [], params).map((p) => ({ ...p, default: p.default ?? (paramValues[p.name] || null) })),
      windowRelative: form.preset === 'custom' ? null : form.preset,
    };
  };

  function openSave(mode: 'create' | 'version') {
    const { errors: errs } = buildHuntQuery(form);
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setSaveMode(mode);
  }

  async function save(v: SaveValues) {
    const { query } = buildHuntQuery(form);
    if (!query || !saveMode) return;
    const bodyIn = { name: v.name.trim(), description: v.description, query, window_relative: v.windowRelative, params: v.params, techniques: v.techniques, shared: v.shared, key: saveKey.key };
    try {
      const h = saveMode === 'version' && loaded?.hunt ? await m.version.mutateAsync({ id: loaded.hunt.id, ...bodyIn }) : await m.create.mutateAsync(bodyIn);
      saveKey.reset();
      setLoaded({ hunt: h });
      setSaveMode(null);
      toast({ tone: 'success', title: saveMode === 'version' ? `Saved as version ${h.version}` : 'Hunt saved', description: `${h.name} · v${h.version}${h.shared ? ' · shared with the tenant' : ' · private'}` });
    } catch (e) {
      fromError(e, 'Could not save hunt');
    }
  }

  async function execute(vals: Record<string, string>) {
    if (!executing) return;
    try {
      const r = await m.execute.mutateAsync({ id: executing.hunt.id, params: vals, version: executing.version, key: execKey.key });
      execKey.reset();
      setExecuting(null);
      setExecErrors({});
      showExecution(r.id, true);
    } catch (e) {
      const perParam = e instanceof ApiError && e.status === 422 ? paramErrorsOf(e.details) : {};
      if (Object.keys(perParam).length) setExecErrors(perParam); // shown inline on the parameter inputs
      else fromError(e, 'Hunt could not execute');
    }
  }

  async function doExport() {
    if (!search.execution) return;
    setExporting(true);
    try {
      await exportHuntExecution(search.execution);
      toast({ tone: 'success', title: 'Evidence bundle exported', description: 'Resolved query, fingerprint, window and event hashes. The export is audited.' });
    } catch (e) {
      fromError(e, 'Export failed');
    } finally {
      setExporting(false);
    }
  }

  const huntList = hunts.data ?? [];
  const result = execution.data;
  return (
    <>
      <PageHeader
        eyebrow="Threat hunting"
        title="Hunt"
        subtitle="Search the security events collected for this organisation (all held in one common format) with a structured scope. Hunts are versioned, and any past run can be reopened exactly as it was."
      />
      {!canRun && (
        <p role="note" className="glass mb-4 flex items-center gap-2 p-3 text-sm">
          <Eye className="h-4 w-4 shrink-0 text-cyan-text" aria-hidden /> Read-only: you can browse saved hunts and stored results. {denyReason.runHunt}
        </p>
      )}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_23rem]">
        <div className="min-w-0 space-y-4">
          <QueryBuilder
            form={form}
            onChange={updateForm}
            errors={errors}
            params={params}
            paramValues={paramValues}
            onParamValues={setParamValues}
            onRun={() => void run()}
            onSave={() => openSave('create')}
            onSaveVersion={() => openSave('version')}
            onReset={() => {
              setForm(emptyForm());
              setErrors({});
              setParamValues({});
              setLoaded(null);
            }}
            running={m.run.isPending}
            canRun={canRun}
            canWrite={canWrite}
            runDenied={denyReason.runHunt}
            writeDenied={denyReason.writeHunt}
            loaded={loaded?.hunt ? { name: loaded.hunt.name, version: loaded.hunt.version } : loaded?.fromSuggestion ? { name: '', version: 0, fromSuggestion: true } : null}
          />
          <HuntRunStatus running={m.run.isPending} error={m.run.isError ? m.run.error : null} onRetry={() => void run()} narrower={narrowerWindows(WINDOW_PRESETS, windowSpanMs(form))} onNarrow={narrowTo} />
          {!search.execution ? (
            <Panel title="Results" id="results">
              <EmptyState icon={Compass} title="Run a hunt to see events">Build a scope above, load a saved hunt, or start from an AI suggestion. Past runs are in Query history.</EmptyState>
            </Panel>
          ) : execution.isLoading ? (
            <Panel title="Results" id="results"><LoadingRows rows={6} /></Panel>
          ) : execution.isError ? (
            <Panel title="Results" id="results"><ErrorState error={execution.error} onRetry={() => void execution.refetch()} /></Panel>
          ) : result ? (
            <HuntResults
              result={result}
              stored={!liveIds.has(result.id)}
              huntName={huntList.find((h) => h.id === result.hunt_id)?.name}
              onExport={() => void doExport()}
              exporting={exporting}
              onPivot={pivot}
              me={s.userId}
            />
          ) : null}
        </div>
        <div className="min-w-0 space-y-4">
          <SuggestionsPanel onLoad={loadSuggestion} />
          <SavedHuntsPanel onLoad={loadHunt} onExecute={(h, version) => setExecuting({ hunt: h, version })} canRun={canRun} runDenied={denyReason.runHunt} activeId={loaded?.hunt?.id} />
          <HistoryPanel
            activeId={search.execution}
            hunts={huntList}
            onOpen={(x) => {
              loadQuery(x.query);
              setLoaded(null);
              showExecution(x.id, false);
            }}
          />
        </div>
      </div>
      {saveMode && (
        <SaveHuntDialog open onOpenChange={(o) => !o && setSaveMode(null)} mode={saveMode} initial={saveInitial(saveMode)} preset={form.preset} busy={m.create.isPending || m.version.isPending} onSave={(v) => void save(v)} />
      )}
      <ExecuteDialog hunt={executing?.hunt ?? null} version={executing?.version} onOpenChange={(o) => { if (!o) { setExecuting(null); setExecErrors({}); } }} busy={m.execute.isPending} onExecute={(v) => void execute(v)} errors={execErrors} />
    </>
  );
}
