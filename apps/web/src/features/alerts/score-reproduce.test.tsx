import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const get = vi.fn();
vi.mock('@/api/client', async (orig) => ({ ...(await orig<typeof import('@/api/client')>()), http: { get } }));
const { ScoreReproduce } = await import('./score-reproduce');
const run = () => {
  render(<QueryClientProvider client={new QueryClient()}><ScoreReproduce alertId="al_1" /></QueryClientProvider>);
  fireEvent.click(screen.getByRole('button', { name: /Reproduce score/ }));
};
const base = { policy_version: 'risk-policy-1.4a', policy_known: true, inputs_source: 'recorded', events_used: 3, events_at_scoring: 3, notes: [], recorded: {} };

beforeEach(() => get.mockReset());

describe('score reproduction panel', () => {
  it('a match shows the verdict and no diff table', async () => {
    get.mockResolvedValue({ data: { ...base, match: true, diff: [] } });
    run();
    expect(await screen.findByText(/Reproduced: the same score under risk-policy-1.4a from recorded inputs/)).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Score differences' })).toBeNull();
    expect(get).toHaveBeenCalledWith('/v1/alerts/al_1/score/reproduce');
  });
  it('a mismatch renders every differing field and says reconstructed inputs may explain it', async () => {
    get.mockResolvedValue({ data: { ...base, inputs_source: 'reconstructed', match: false, diff: [{ field: 'score', recorded: 71, recomputed: 64 }, { field: 'priority', recorded: 'high', recomputed: null }], notes: ['asset criticality changed since'] } });
    run();
    expect(await screen.findByText(/Differs in 2 fields \(inputs were reconstructed/)).toBeInTheDocument();
    const t = screen.getByRole('table', { name: 'Score differences' });
    expect(t).toHaveTextContent('71');
    expect(t).toHaveTextContent('64');
    expect(t).toHaveTextContent('priority');
    expect(t).toHaveTextContent('—');
    expect(screen.getByText('asset criticality changed since')).toBeInTheDocument();
  });
  it('an unknown policy cannot be recomputed', async () => {
    get.mockResolvedValue({ data: { ...base, policy_known: false, match: false, diff: [] } });
    run();
    expect(await screen.findByText(/no longer available, so the score cannot be recomputed/)).toBeInTheDocument();
  });
});
