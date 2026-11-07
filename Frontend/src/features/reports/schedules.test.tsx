import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ReportSchedule } from '@/api/types';
import { scheduleAccess } from '@/lib/auth/permissions';
import { ScheduleCard } from './reports-page';
import type { Role } from '@/api/types';
import { permsFor } from '@/test/grants';

const sc: ReportSchedule = {
  id: 'sch_1',
  tenant_id: 'tnt_acme',
  type: 'soc_metrics',
  title: 'Weekly SOC',
  frequency: 'weekly',
  window: '7d',
  timezone: 'UTC',
  recipients: ['soc@acme.test'],
  enabled: true,
  next_run_at: '2026-11-02T06:00:00Z',
  last_run_at: null,
  last_report_id: null,
  created_by: 'usr_mgr',
};

const renderAs = (role: Role) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ul>
        <ScheduleCard sc={sc} manage={scheduleAccess(permsFor(role)).manage} />
      </ul>
    </QueryClientProvider>,
  );

describe('Schedules role gating', () => {
  it('shows enable/disable and run-now to a SOC manager', () => {
    renderAs('soc_manager');
    expect(screen.getByRole('button', { name: /Disable/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Run now/ })).toBeInTheDocument();
  });
  it.each(['analyst_l1', 'responder_l2', 'auditor'] as const)('hides schedule controls from %s', (role) => {
    renderAs(role);
    expect(screen.getByText('Weekly SOC')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Disable|Enable/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Run now/ })).toBeNull();
  });
});
