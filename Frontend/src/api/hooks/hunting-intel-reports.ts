import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchFile, http, isUnavailable, saveBlob, type Query } from '../client';
import { withShedRetry } from '../shed';
import type {
  AssetDetail,
  AssetRecord,
  HuntExecution,
  HuntQuery,
  HuntResult,
  HuntSuggestion,
  IntelLookup,
  Report,
  ReportAccepted,
  ReportCreate,
  ReportSchedule,
  ReportScheduleCreate,
  ReportSummary,
  SavedHunt,
  SavedHuntCreate,
  SavedHuntDetail,
  SocMetrics,
  TechniqueDetail,
  TechniqueStat,
  VulnerabilityRecord,
} from '../types';

/** Phase 2: threat hunting, intelligence, reports (docs/contracts/api.md "Phase 2"). */

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
/** Don't retry permission errors or routes the backend doesn't serve yet. */
const retry = withShedRetry((n: number, err: unknown) => !isUnavailable(err) && ![403, 404, 422].includes((err as { status?: number }).status ?? 0) && n < 2);

export const qk2 = {
  hunts: ['hunts'] as const,
  hunt: (id: string) => ['hunt', id] as const,
  executions: (f: object) => ['hunt-executions', f] as const,
  execution: (id: string) => ['hunt-execution', id] as const,
  suggestions: ['hunt-suggestions'] as const,
  lookup: (i: string) => ['intel-lookup', i] as const,
  iocs: (f: object) => ['intel-iocs', f] as const,
  techniques: (f: object) => ['intel-techniques', f] as const,
  technique: (t: string) => ['intel-technique', t] as const,
  assets: (f: object) => ['assets', f] as const,
  asset: (id: string) => ['asset', id] as const,
  vulns: (f: object) => ['vulnerabilities', f] as const,
  metrics: (f: object) => ['soc-metrics', f] as const,
  reports: (t?: string) => ['reports', t ?? 'all'] as const,
  report: (id: string) => ['report', id] as const,
  schedules: ['report-schedules'] as const,
};

/* ------------------------------------------------------------------ hunting */

export const useHunts = () => useQuery({ queryKey: qk2.hunts, queryFn: () => unwrap(http.get<SavedHunt[]>('/v1/hunts')), retry });

export const useHunt = (id: string | null) =>
  useQuery({ queryKey: qk2.hunt(id ?? ''), queryFn: () => unwrap(http.get<SavedHuntDetail>(`/v1/hunts/${id}`)), enabled: !!id, retry });

export const useHuntExecutions = (f: { hunt_id?: string; limit?: number } = {}) =>
  useQuery({ queryKey: qk2.executions(f), queryFn: () => unwrap(http.get<HuntExecution[]>('/v1/hunts/executions', { limit: 50, ...f } as Query)), retry });

/** Stored result of a past execution: re-reads the recorded event ids, never re-runs the query. */
export const useHuntExecution = (id: string | null) =>
  useQuery({ queryKey: qk2.execution(id ?? ''), queryFn: () => unwrap(http.get<HuntResult>(`/v1/hunts/executions/${id}`)), enabled: !!id, staleTime: Infinity, retry });

export const useHuntSuggestions = () =>
  useQuery({ queryKey: qk2.suggestions, queryFn: () => unwrap(http.get<HuntSuggestion[]>('/v1/hunts/suggestions')), staleTime: 5 * 60_000, retry });

export function useHuntMutations() {
  const qc = useQueryClient();
  const inv = (...keys: (readonly unknown[])[]) => keys.forEach((k) => void qc.invalidateQueries({ queryKey: k as unknown[] }));
  const cache = (r: HuntResult) => qc.setQueryData(qk2.execution(r.id), r);
  return {
    run: useMutation({
      mutationFn: ({ query, key }: { query: HuntQuery; key?: string }) => unwrap(http.post<HuntResult>('/v1/hunts/run', query, { idempotencyKey: key })),
      onSuccess: (r) => {
        cache(r);
        inv(['hunt-executions']);
      },
    }),
    create: useMutation({
      mutationFn: ({ key, ...body }: SavedHuntCreate & { key?: string }) => unwrap(http.post<SavedHunt>('/v1/hunts', body, { idempotencyKey: key })),
      onSuccess: () => inv(qk2.hunts),
    }),
    version: useMutation({
      mutationFn: ({ id, key, ...body }: SavedHuntCreate & { id: string; key?: string }) => unwrap(http.post<SavedHunt>(`/v1/hunts/${id}/versions`, body, { idempotencyKey: key })),
      onSuccess: (h) => inv(qk2.hunts, qk2.hunt(h.id)),
    }),
    execute: useMutation({
      mutationFn: ({ id, params, version, key }: { id: string; params: Record<string, string>; version?: number; key?: string }) =>
        unwrap(http.post<HuntResult>(`/v1/hunts/${id}/execute`, version ? { params, version } : { params }, { idempotencyKey: key })),
      onSuccess: (r) => {
        cache(r);
        inv(['hunt-executions']);
      },
    }),
  };
}

/** Evidence bundle: resolved query, fingerprint, window, event ids + hashes. */
export async function exportHuntExecution(id: string) {
  const bundle = await unwrap(http.get<unknown>(`/v1/hunts/executions/${id}/export`));
  saveBlob(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }), `hunt-evidence-${id}.json`);
}

/* ------------------------------------------------------------- intelligence */

export const useIntelLookup = (indicator: string) =>
  useQuery({
    queryKey: qk2.lookup(indicator),
    queryFn: () => unwrap(http.get<IntelLookup>('/v1/intel/lookup', { indicator })),
    enabled: indicator.trim().length > 0,
    staleTime: 60_000,
    retry,
  });

export const useIocs = (f: { type?: string; q?: string } = {}) =>
  useQuery({ queryKey: qk2.iocs(f), queryFn: () => unwrap(http.get<IntelLookup[]>('/v1/intel/iocs', { ...f, limit: 200 } as Query)), placeholderData: keepPreviousData, retry });

export const useTechniques = (f: { tactic?: string; q?: string } = {}) =>
  useQuery({ queryKey: qk2.techniques(f), queryFn: () => unwrap(http.get<TechniqueStat[]>('/v1/intel/techniques', f as Query)), placeholderData: keepPreviousData, retry });

export const useTechnique = (t: string | null) =>
  useQuery({ queryKey: qk2.technique(t ?? ''), queryFn: () => {
      const technique = encodeURIComponent(t ?? '');
      return unwrap(http.get<TechniqueDetail>(`/v1/intel/techniques/${technique}`));
    }, enabled: !!t, retry });

export const useAssets = (f: { kind?: string; q?: string; min_criticality?: number } = {}) =>
  useQuery({ queryKey: qk2.assets(f), queryFn: () => unwrap(http.get<AssetRecord[]>('/v1/assets', f as Query)), placeholderData: keepPreviousData, retry });

export const useAsset = (id: string | null) =>
  useQuery({ queryKey: qk2.asset(id ?? ''), queryFn: () => {
      const assetId = encodeURIComponent(id ?? '');
      return unwrap(http.get<AssetDetail>(`/v1/assets/${assetId}`));
    }, enabled: !!id, retry });

export const useVulnerabilities = (f: { exploited_status?: string; patch_state?: string; asset_id?: string } = {}) =>
  useQuery({ queryKey: qk2.vulns(f), queryFn: () => unwrap(http.get<VulnerabilityRecord[]>('/v1/vulnerabilities', f as Query)), placeholderData: keepPreviousData, retry });

/* ------------------------------------------------------------------ reports */

export const useSocMetrics = (f: { from: string; to: string; tz: string }) =>
  useQuery({ queryKey: qk2.metrics(f), queryFn: () => unwrap(http.get<SocMetrics>('/v1/reports/soc-metrics', f)), placeholderData: keepPreviousData, retry });

export const useReports = (type?: string) =>
  useQuery({
    queryKey: qk2.reports(type),
    queryFn: () => unwrap(http.get<ReportSummary[]>('/v1/reports', { type })),
    retry,
    // keep the list fresh while anything is still generating
    refetchInterval: (q) => ((q.state.data as ReportSummary[] | undefined)?.some((r) => r.status === 'generating') ? 2_000 : false),
  });

/** Polls while the report is generating (POST /v1/reports returns 202; generation runs off the request path). */
export const useReport = (id: string | null) =>
  useQuery({
    queryKey: qk2.report(id ?? ''),
    queryFn: () => unwrap(http.get<Report>(`/v1/reports/${id}`)),
    enabled: !!id,
    retry,
    refetchInterval: (q) => ((q.state.data as Report | undefined)?.status === 'generating' ? 1_000 : false),
  });

export const useSchedules = (enabled = true) =>
  useQuery({ queryKey: qk2.schedules, queryFn: () => unwrap(http.get<ReportSchedule[]>('/v1/report-schedules')), enabled, retry });

export function useReportMutations() {
  const qc = useQueryClient();
  const inv = (...keys: (readonly unknown[])[]) => keys.forEach((k) => void qc.invalidateQueries({ queryKey: k as unknown[] }));
  const setSchedule = (s: ReportSchedule) => qc.setQueryData<ReportSchedule[]>(qk2.schedules, (xs) => xs?.map((x) => (x.id === s.id ? s : x)));
  return {
    generate: useMutation({
      mutationFn: ({ key, ...body }: ReportCreate & { key?: string }) => unwrap(http.post<ReportAccepted>('/v1/reports', body, { idempotencyKey: key })),
      onSuccess: () => inv(['reports']),
    }),
    createSchedule: useMutation({
      mutationFn: ({ key, ...body }: ReportScheduleCreate & { key?: string }) => unwrap(http.post<ReportSchedule>('/v1/report-schedules', body, { idempotencyKey: key })),
      onSuccess: () => inv(qk2.schedules),
    }),
    setEnabled: useMutation({
      mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => unwrap(http.post<ReportSchedule>(`/v1/report-schedules/${id}/${enabled ? 'enable' : 'disable'}`)),
      onSuccess: setSchedule,
    }),
    runNow: useMutation({
      mutationFn: ({ id, key }: { id: string; key?: string }) => unwrap(http.post<ReportSchedule>(`/v1/report-schedules/${id}/run-now`, undefined, { idempotencyKey: key })),
      onSuccess: (s) => {
        setSchedule(s);
        inv(['reports']);
      },
    }),
  };
}

/** pdf is rendered server-side (headless Chromium) from the same print HTML. */
export type ExportFormat = 'json' | 'csv' | 'html' | 'pdf';

/** json/csv download; html opens the print-ready page in a new tab (Save as PDF from the browser). */
export async function exportReport(id: string, format: ExportFormat, target?: Window | null) {
  const { blob, filename } = await fetchFile(`/v1/reports/${id}/export`, { format });
  if (format === 'html') {
    const url = URL.createObjectURL(new Blob([blob], { type: 'text/html' }));
    if (target) target.location.href = url;
    else window.open(url, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    return;
  }
  saveBlob(blob, filename ?? `${id}.${format}`);
}
