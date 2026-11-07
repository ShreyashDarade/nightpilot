import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { TooltipProvider } from '@/components/ui/overlay';

const feedback = { mutateAsync: vi.fn(), isPending: false };
vi.mock('@/api/hooks/core', async (orig) => ({ ...(await orig<typeof import('@/api/hooks/core')>()), useApiMutations: () => ({ feedback }) }));
vi.mock('@/app/session', () => ({ useSession: () => ({ role: 'analyst_l1', userId: 'u1', can: () => true, me: {} }) }));
vi.mock('@/api/hooks/admin', () => ({
  useEvidenceRaw: () => ({ isLoading: false, isError: false, data: { evidence_id: 'ev1', source: 'wazuh', received_at: '2026-10-28T10:00:00Z', payload_sha256: 'ab'.repeat(32), retention_class: 'raw_events', parser_version: 'p1', payload: { message: '<img src=x onerror="alert(1)"><b>bold</b>' } } }),
}));

const { VerdictDisposition, AdvisoryNote } = await import('./disposition');
const { RawPayloadView } = await import('@/components/raw-payload');
const wrap = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}><TooltipProvider>{ui}</TooltipProvider></QueryClientProvider>);

beforeEach(() => feedback.mutateAsync.mockReset().mockResolvedValue({ ok: true }));

describe('advisory AI verdicts', () => {
  it('Accept / Amend / Reject are always visible and nothing offers to close, suppress or de-escalate', () => {
    wrap(<><AdvisoryNote /><VerdictDisposition runId="run_1" verdict="false_positive" /></>);
    expect(screen.getByText(/AI verdicts are advisory — an analyst disposition is required/)).toBeInTheDocument();
    for (const n of ['Accept', 'Amend', 'Reject']) expect(screen.getByRole('button', { name: n })).toBeVisible();
    expect(screen.queryByRole('button', { name: /close|suppress|de-escalate/i })).toBeNull();
  });

  it('records the disposition with the run, never an alert status change', async () => {
    wrap(<VerdictDisposition runId="run_1" verdict="false_positive" />);
    fireEvent.click(screen.getByRole('button', { name: 'Reject' }));
    fireEvent.click(screen.getByRole('button', { name: 'Record rejection' }));
    await waitFor(() => expect(feedback.mutateAsync).toHaveBeenCalledTimes(1));
    const arg = feedback.mutateAsync.mock.calls[0]![0];
    expect(arg).toMatchObject({ runId: 'run_1', rating: 'incorrect' });
    expect(arg.categories).toContain('disposition:rejected');
    expect(Object.keys(arg)).not.toContain('status');
  });
});

describe('raw payload', () => {
  it('renders untrusted markup as text only', () => {
    const { container } = wrap(<RawPayloadView evidenceId="ev1" />);
    expect(screen.getByText('Untrusted content')).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
    expect(screen.getByTestId('raw-payload').textContent).toContain('<img src=x onerror=');
    expect(screen.getByTestId('raw-sha256').textContent).toBe('ab'.repeat(32));
  });
});
