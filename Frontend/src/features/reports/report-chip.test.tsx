import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Report } from '@/api/types';

vi.mock('@/api/hooks/core', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/core')>()),
  useSystemHealth: () => ({ data: { model_gateway: { status: 'ok', provider: 'deterministic', degraded: false, purposes: { report_narration: { provider: 'openai', model: 'gpt-6-luna', reason: null } } } } }),
}));
const { NarrationChip } = await import('./report-viewer');

const base = { id: 'rpt_1', tenant_id: 't', type: 'soc_metrics', title: 'x', status: 'ready', created_by: 'u', created_at: '2026-10-28T00:00:00Z', sections: [], ai_summary: 'Summary [metrics.a]', params: { window_from: '2026-10-21T00:00:00Z', window_to: '2026-10-28T00:00:00Z', timezone: 'UTC', include_ai_summary: true } } as unknown as Report;
const wrap = (r: Report) => render(<QueryClientProvider client={new QueryClient()}><NarrationChip r={r} /></QueryClientProvider>);

describe('report narration chip', () => {
  it('uses the report\'s own ai_selection when present', () => {
    wrap({ ...base, ai_selection: { provider: 'moonshot', model: 'kimi-k3.1-pro-highspeed', requested_provider: 'moonshot', reason: null } });
    expect(screen.getByLabelText('Model: Moonshot (Kimi) · kimi-k3.1-pro-highspeed')).toBeInTheDocument();
  });
  it('falls back to the current setting only when ai_selection is absent, and says so', () => {
    wrap(base);
    const chip = screen.getByLabelText('Model: OpenAI · gpt-6-luna');
    expect(chip.getAttribute('title')).toMatch(/current setting/);
  });
});
