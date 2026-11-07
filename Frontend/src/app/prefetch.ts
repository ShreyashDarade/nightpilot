import type { QueryClient } from '@tanstack/react-query';
import { http } from '@/api/client';
import { qk } from '@/api/hooks/core';
import { qka } from '@/api/hooks/agentic';
import { qkAi } from '@/api/hooks/ai-models';
import { qk2 } from '@/api/hooks/hunting-intel-reports';

/**
 * Nav-hover prefetch: the router already preloads route code on intent (defaultPreload: 'intent'); this warms the
 * page's first query with the same key its hook uses, so the page renders from cache on click. Fresh data
 * (under 15 s old) is not refetched.
 */
const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const PREFETCH: Record<string, { key: readonly unknown[]; fn: () => Promise<unknown> }> = {
  '/alerts': { key: qk.alerts({}), fn: () => unwrap(http.get('/v1/alerts', { limit: 200 })) },
  '/cases': { key: qk.cases, fn: () => unwrap(http.get('/v1/cases', { limit: 200 })) },
  '/incidents': { key: qka.incidents, fn: () => unwrap(http.get('/v1/incidents')) },
  '/review': { key: qka.review, fn: () => unwrap(http.get('/v1/review-queue')) },
  '/investigations': { key: qk.runs({}), fn: () => unwrap(http.get('/v1/investigations', {})) },
  '/automation': { key: qk.actions(undefined), fn: () => unwrap(http.get('/v1/action-requests', { limit: 200 })) },
  '/hunting': { key: qk2.hunts, fn: () => unwrap(http.get('/v1/hunts')) },
  '/reports': { key: qk2.reports(undefined), fn: () => unwrap(http.get('/v1/reports')) },
  '/admin/ai': { key: qkAi.providers, fn: () => unwrap(http.get('/v1/ai/providers')) },
};

export function prefetchNav(qc: QueryClient, to: string) {
  const p = PREFETCH[to];
  if (!p) return;
  void qc.prefetchQuery({ queryKey: p.key as unknown[], queryFn: p.fn, staleTime: 15_000, retry: false });
}
