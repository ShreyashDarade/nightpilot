import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { makeQueryClient } from '@/app/providers';
import { useOverview } from './hooks/core';
import { isBusy } from './shed';
import type { Overview } from './types';

const ov = (open: number): Overview => ({
  window: '24h',
  open_alerts_by_priority: { critical: open },
  alerts_trend: [],
  mean_time_to_triage_s: null,
  investigations_running: 0,
  investigations_completed_24h: 0,
  pending_approvals: 0,
  open_cases: 0,
  sla_breaches: 0,
  connector_health: [],
  model_health: { provider: 'deterministic', status: 'ok', degraded: false },
  top_techniques: [],
});
const ok = (open: number) => new Response(JSON.stringify({ data: ov(open), meta: { request_id: 'r' } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
const shed = () =>
  new Response(JSON.stringify({ error: { code: 'OVERLOADED', message: 'busy', details: [] }, meta: {} }), {
    status: 503,
    headers: { 'Content-Type': 'application/json', 'Retry-After': '1', 'X-Shed': 'tier2' },
  });

/** The app's real client defaults, with the wait shrunk so the test does not sit through Retry-After. */
function client() {
  const c = makeQueryClient();
  c.setDefaultOptions({ queries: { ...c.getDefaultOptions().queries, retryDelay: () => 5, staleTime: 0 } });
  return c;
}
const wrap = (c: QueryClient) => ({ children }: { children: ReactNode }) => <QueryClientProvider client={c}>{children}</QueryClientProvider>;

describe('GET queries under overload shedding', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('keeps the previous data and never flips to error while a 503 is retried, then recovers', async () => {
    const seq = [ok(1), shed(), shed(), ok(9)];
    const f = vi.fn(async () => seq.shift()!);
    vi.stubGlobal('fetch', f);
    const seen: { data: number | undefined; isError: boolean; busy: boolean }[] = [];
    const { result } = renderHook(
      () => {
        const q = useOverview('24h');
        seen.push({ data: q.data?.open_alerts_by_priority.critical, isError: q.isError, busy: isBusy(q) });
        return q;
      },
      { wrapper: wrap(client()) },
    );
    await waitFor(() => expect(result.current.data?.open_alerts_by_priority.critical).toBe(1));
    await act(async () => {
      void result.current.refetch();
    });
    await waitFor(() => expect(result.current.data?.open_alerts_by_priority.critical).toBe(9));
    expect(f).toHaveBeenCalledTimes(4);
    const afterFirst = seen.slice(seen.findIndex((s) => s.data === 1));
    // never lost the data and never reported an error across the 503s...
    expect(afterFirst.every((s) => s.data !== undefined && !s.isError)).toBe(true);
    // ...and the page was told it was busy meanwhile
    expect(afterFirst.some((s) => s.busy)).toBe(true);
    expect(result.current.isError).toBe(false);
  });

  it('retries at most 3 times after the first 503, then reports the shed error but still holds the old data', async () => {
    const seq: Response[] = [ok(4)];
    const f = vi.fn(async () => seq.shift() ?? shed());
    vi.stubGlobal('fetch', f);
    const { result } = renderHook(() => useOverview('24h'), { wrapper: wrap(client()) });
    await waitFor(() => expect(result.current.data?.open_alerts_by_priority.critical).toBe(4));
    await act(async () => {
      void result.current.refetch();
    });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(f).toHaveBeenCalledTimes(1 + 4); // initial load + (1 attempt + 3 retries)
    expect(result.current.data?.open_alerts_by_priority.critical).toBe(4);
    expect(isBusy(result.current)).toBe(true);
  });

  it('does not retry a 404 (existing behaviour)', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'no', details: [] }, meta: {} }), { status: 404, headers: { 'Content-Type': 'application/json' } }));
    vi.stubGlobal('fetch', f);
    const { result } = renderHook(() => useOverview('24h'), { wrapper: wrap(client()) });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(f).toHaveBeenCalledTimes(1);
  });
});
