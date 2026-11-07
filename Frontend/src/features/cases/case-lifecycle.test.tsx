import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Case } from '@/api/types';
import { TooltipProvider } from '@/components/ui/overlay';

const patchCase = { mutateAsync: vi.fn(), isPending: false };
let openTasks = 0;
vi.mock('@/api/hooks/core', async (orig) => ({ ...(await orig<typeof import('@/api/hooks/core')>()), useApiMutations: () => ({ patchCase }) }));
vi.mock('@/api/hooks/operations', () => ({ useCaseTasks: () => ({ data: Array.from({ length: openTasks }, (_, i) => ({ id: `t${i}`, status: 'open' })) }) }));
vi.mock('@/api/hooks/admin', () => ({ useAdminUsers: () => ({ data: [] }) }));
vi.mock('@/app/session', () => ({ useSession: () => ({ role: 'responder_l2', userId: 'usr_l2', can: () => true, me: { user: { display_name: 'Lee' } } }) }));

const { StatusDialog, SeverityDialog, OwnerDialog, isReopen, needsReason, openTaskWarning, slaDueFor, SLA_HOURS } = await import('./case-lifecycle');
const { changeValue } = await import('./case-workspace');
const wrap = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}><TooltipProvider>{ui}</TooltipProvider></QueryClientProvider>);
const mk = (o: Partial<Case>): Case => ({ id: 'cs_1', title: 'T', status: 'open', severity: 'high', owner_id: null, alert_ids: [], tags: [], created_at: '2026-10-29T00:00:00Z', timeline: [], ...o }) as Case;

beforeEach(() => {
  patchCase.mutateAsync.mockReset().mockResolvedValue(mk({}));
  openTasks = 0;
});

describe('case lifecycle rules', () => {
  it('close, resolve and reopen need a reason; ordinary moves do not', () => {
    expect(needsReason('open', 'closed')).toBe(true);
    expect(needsReason('in_progress', 'resolved')).toBe(true);
    expect(needsReason('closed', 'open')).toBe(true);
    expect(needsReason('resolved', 'in_progress')).toBe(true);
    expect(needsReason('open', 'in_progress')).toBe(false);
    expect(isReopen('closed', 'closed')).toBe(false);
  });
  it('severity change recalculates the SLA from creation', () => {
    expect(+slaDueFor('critical', '2026-10-29T00:00:00Z')).toBe(+new Date('2026-10-29T04:00:00Z'));
    expect(SLA_HOURS.low).toBe(72);
  });
  it('picks the open-task note from the newest timeline event', () => {
    const c = mk({ timeline: [{ id: 'a', case_id: 'cs_1', event_type: 'comment', actor: 'x', timestamp: '2026-10-29T09:00:00Z', body: 'hi' }, { id: 'b', case_id: 'cs_1', event_type: 'status_changed', actor: 'x', timestamp: '2026-10-29T10:00:00Z', body: 'closed with 2 open task(s)' }] as Case['timeline'] });
    expect(openTaskWarning(c)).toBe('closed with 2 open task(s)');
    expect(openTaskWarning(mk({}))).toBeNull();
  });
  it('shows owners, SLA and status changes in words', () => {
    expect(changeValue('owner_id', null)).toBe('Unassigned');
    expect(changeValue('status', 'in_progress')).toMatch(/progress/i);
    expect(changeValue('closure_reason', null)).toBe('—');
  });
});

describe('StatusDialog', () => {
  it('Save stays disabled until a closure reason is typed, then sends reason and closure_reason', async () => {
    wrap(<StatusDialog c={mk({})} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'closed' } });
    const save = screen.getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Closure reason/), { target: { value: '  benign admin scan  ' } });
    expect(save).toBeEnabled();
    fireEvent.click(save);
    await waitFor(() => expect(patchCase.mutateAsync).toHaveBeenCalledWith({ id: 'cs_1', status: 'closed', closure_reason: 'benign admin scan', reason: 'benign admin scan' }));
  });
  it('warns about open tasks before closing', () => {
    openTasks = 2;
    wrap(<StatusDialog c={mk({})} onClose={() => {}} />);
    expect(screen.queryByRole('alert')).toBeNull();
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'closed' } });
    expect(screen.getByRole('alert')).toHaveTextContent('This case has 2 open tasks');
  });
  it('a closed case offers Reopen and requires why', async () => {
    wrap(<StatusDialog c={mk({ status: 'closed' })} onClose={() => {}} />);
    expect(screen.getByRole('option', { name: /Reopen as open/ })).toBeInTheDocument();
    const save = screen.getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Why reopen?'), { target: { value: 'beacon returned' } });
    fireEvent.click(save);
    await waitFor(() => expect(patchCase.mutateAsync).toHaveBeenCalledWith({ id: 'cs_1', status: 'open', reason: 'beacon returned' }));
  });
});

describe('SeverityDialog', () => {
  it('needs a different severity and a reason, and previews the new SLA', async () => {
    wrap(<SeverityDialog c={mk({})} onClose={() => {}} />);
    const save = screen.getByRole('button', { name: 'Change severity' });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'critical' } });
    expect(screen.getByTestId('sla-preview')).toHaveTextContent('4 h');
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'confirmed C2' } });
    fireEvent.click(save);
    await waitFor(() => expect(patchCase.mutateAsync).toHaveBeenCalledWith({ id: 'cs_1', severity: 'critical', reason: 'confirmed C2' }));
  });
});

describe('OwnerDialog', () => {
  it('unassign sends owner_id null; an unchanged owner cannot be saved', async () => {
    wrap(<OwnerDialog c={mk({ owner_id: 'usr_l2' })} onClose={() => {}} />);
    const save = screen.getByRole('button', { name: 'Save owner' });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Owner'), { target: { value: '' } });
    fireEvent.click(save);
    await waitFor(() => expect(patchCase.mutateAsync).toHaveBeenCalledWith({ id: 'cs_1', owner_id: null }));
  });
});
