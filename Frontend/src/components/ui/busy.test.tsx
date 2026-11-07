import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useReportMutations } from '@/api/hooks/hunting-intel-reports';
import { makeQueryClient } from '@/app/providers';
import { OverviewPage } from '@/features/overview/overview-page';
import { ToastProvider, useToast } from './feedback';

vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
  useNavigate: () => vi.fn(),
}));

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
const shed = (retryAfter = 7) => json(503, { error: { code: 'OVERLOADED', message: 'shed', details: [] }, meta: {} }, { 'Retry-After': String(retryAfter), 'X-Shed': 'tier2' });
const wrap = (c: QueryClient, children: ReactNode) => (
  <QueryClientProvider client={c}>
    <ToastProvider>{children}</ToastProvider>
  </QueryClientProvider>
);
const fastClient = () => {
  const c = makeQueryClient();
  c.setDefaultOptions({ queries: { ...c.getDefaultOptions().queries, retryDelay: () => 5 } });
  return c;
};

describe('mutation under overload shedding', () => {
  afterEach(() => vi.unstubAllGlobals());

  function GenerateButton() {
    const m = useReportMutations();
    const { fromError } = useToast();
    return (
      <button
        type="button"
        onClick={() =>
          void m.generate
            .mutateAsync({ type: 'soc_metrics', params: { window_from: 'a', window_to: 'b', timezone: 'UTC', case_id: null, include_ai_summary: false } } as never)
            .catch((e) => fromError(e, 'Could not start the report'))
        }
      >
        Generate
      </button>
    );
  }

  it('a 503 on POST shows "The system is busy. Try again in N s." and is not retried', async () => {
    const f = vi.fn(async () => shed(7));
    vi.stubGlobal('fetch', f);
    render(wrap(fastClient(), <GenerateButton />));
    await userEvent.click(screen.getByRole('button', { name: 'Generate' }));
    expect(await screen.findByText('The system is busy. Try again in 7 s.')).toBeInTheDocument();
    expect(screen.getByText('Could not start the report')).toBeInTheDocument();
    // informational, not an error alert
    expect(screen.queryByRole('alert')).toBeNull();
    // give any (unwanted) retry a chance to fire
    await new Promise((r) => setTimeout(r, 60));
    expect(f).toHaveBeenCalledTimes(1);
  });
});

describe('Overview under overload shedding', () => {
  afterEach(() => vi.unstubAllGlobals());

  const stubApi = (overview: () => Response) =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => (String(url).includes('/v1/overview') ? overview() : json(200, { data: [], meta: {} }))),
    );

  it('with no data yet: shows "Busy, retrying…" and keeps the page, not an error', async () => {
    stubApi(() => shed(1));
    render(wrap(fastClient(), <OverviewPage />));
    expect(await screen.findByText(/Busy, retrying…/)).toBeInTheDocument();
    // even after the retries run out, the page keeps its shell
    await new Promise((r) => setTimeout(r, 120));
    expect(screen.getByText(/Busy, retrying…/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByText('Something went wrong')).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
  });

  it('with data already loaded: keeps the figures and says when they are from', async () => {
    stubApi(() => shed(1));
    const c = fastClient();
    const old = {
      window: '24h',
      open_alerts_by_priority: { critical: 3, high: 2 },
      alerts_trend: [],
      mean_time_to_triage_s: 60,
      investigations_running: 1,
      investigations_completed_24h: 2,
      pending_approvals: 0,
      open_cases: 4,
      sla_breaches: 0,
      connector_health: [],
      model_health: { provider: 'deterministic', status: 'ok', degraded: false },
      top_techniques: [],
    };
    c.setQueryData(['overview', '24h'], old, { updatedAt: Date.now() - 120_000 });
    render(wrap(c, <OverviewPage />));
    const note = await screen.findByTestId('busy-indicator');
    expect(note).toHaveTextContent(/Busy, retrying…/);
    expect(note).toHaveTextContent(/Showing data from \d/);
    expect(screen.getByText('Open alerts')).toBeInTheDocument();
    expect(screen.getByText('5 critical / high')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 120));
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    expect(screen.getByText('Open cases')).toBeInTheDocument();
    // the live region is polite
    expect(note.parentElement).toHaveAttribute('aria-live', 'polite');
    expect(note.parentElement).toHaveAttribute('role', 'status');
  });
});
