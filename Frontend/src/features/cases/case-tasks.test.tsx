import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { can } from '@/lib/auth/permissions';
import { TooltipProvider } from '@/components/ui/overlay';
import { permsFor } from '@/test/grants';

let role = 'analyst_l1';
const tasks = [{ id: 't1', case_id: 'cs_1', title: 'Pull EDR package', status: 'open', assignee_id: null, overdue: false, created_at: '2026-10-29T08:00:00Z' }];
vi.mock('@/api/hooks/operations', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/operations')>()),
  useCaseTasks: (_id: string, enabled: boolean) => ({ data: enabled ? tasks : undefined, isLoading: false, isError: false }),
  useTaskMutations: () => ({ create: { mutateAsync: vi.fn() }, patch: { mutateAsync: vi.fn() }, complete: { mutateAsync: vi.fn() } }),
}));
vi.mock('@/api/hooks/admin', () => ({ useAdminUsers: () => ({ data: [] }) }));
vi.mock('@/app/session', () => ({ useSession: () => ({ role, permissions: permsFor(role as never), userId: 'usr_x', can: (p: never) => can(permsFor(role as never), p), me: { user: { display_name: 'X' } } }) }));

const { TasksPanel } = await import('./case-tasks');
const show = (r: string, closed = false) => {
  role = r;
  return render(<QueryClientProvider client={new QueryClient()}><TooltipProvider><TasksPanel caseId="cs_1" closed={closed} /></TooltipProvider></QueryClientProvider>);
};

beforeEach(() => { role = 'analyst_l1'; });

describe('tasks panel role gating', () => {
  it('staff can add, complete and edit', () => {
    show('responder_l2');
    expect(screen.getByRole('button', { name: /Task/ })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Complete task Pull EDR package' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Edit task Pull EDR package' })).toBeInTheDocument();
  });
  it('an auditor reads the tasks but cannot change them', () => {
    show('auditor');
    expect(screen.getByText('Pull EDR package')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Task/ })).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Complete task/ })).toBeNull();
    expect(screen.getByText('Read-only for your role.')).toBeInTheDocument();
  });
  it('a customer viewer never sees the panel', () => {
    const { container } = show('customer_viewer');
    expect(container).toBeEmptyDOMElement();
  });
  it('a closed case freezes its tasks even for staff', () => {
    show('soc_manager', true);
    expect(screen.getByRole('button', { name: /Task/ })).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Complete task/ })).toBeNull();
  });
});
