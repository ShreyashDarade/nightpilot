import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Report } from '@/api/types';
import { CitedText, resolveCitation } from './report-parts';

const base = (patch: Partial<Report> = {}): Report => ({
  id: 'rpt_1',
  tenant_id: 'tnt_acme',
  type: 'soc_metrics',
  title: 'SOC metrics',
  params: { window_from: '2026-10-21T00:00:00Z', window_to: '2026-10-28T00:00:00Z', timezone: 'UTC', include_ai_summary: true },
  status: 'ready',
  created_by: 'usr_l2',
  created_at: '2026-10-28T00:00:00Z',
  sections: [],
  metrics: { alerts_ingested: 56, time_to_close_p50_s: 194_400 } as unknown as Report['metrics'],
  ...patch,
});

describe('report citation resolution', () => {
  it('resolves against narrator_facts first, including derived display keys', () => {
    const r = base({ narrator_facts: { 'metrics.time_to_close_p50_days': 2.25, 'metrics.alerts_ingested': 57 } });
    expect(resolveCitation(r, 'metrics.time_to_close_p50_days', 'metric')).toBe(2.25);
    expect(resolveCitation(r, 'metrics.alerts_ingested', 'metric')).toBe(57); // facts win over the metrics object
  });

  it('falls back to the metrics object for older reports without narrator_facts', () => {
    const r = base();
    expect(resolveCitation(r, 'metrics.alerts_ingested', 'metric')).toBe(56);
    expect(resolveCitation(r, 'metrics.time_to_close_p50_days', 'metric')).toBe(2.25);
  });

  it('marks a key found nowhere as an unresolved citation, never silently', () => {
    const r = base({ narrator_facts: {} });
    expect(resolveCitation(r, 'metrics.does_not_exist', 'metric')).toBeUndefined();
    render(<p><CitedText report={r} text="Ghost value [metrics.does_not_exist]." /></p>);
    expect(screen.getByRole('button', { name: /metrics\.does_not_exist, unresolved/ })).toHaveTextContent(/unresolved citation/);
  });

  it('renders a resolved chip with its value in the accessible name', () => {
    render(<p><CitedText report={base()} text="Alerts: 56 [metrics.alerts_ingested]." /></p>);
    expect(screen.getByRole('button', { name: 'Citation: metrics.alerts_ingested = 56' })).toBeInTheDocument();
  });
});
