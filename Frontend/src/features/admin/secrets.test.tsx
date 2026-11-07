import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NotificationChannel } from '@/api/types';
import { TooltipProvider } from '@/components/ui/overlay';

const SECRET = 'whsec_unit_never_render_0xBEEF';
let channels: NotificationChannel[] = [];
const mut = {
  create: { mutateAsync: vi.fn(), isPending: false },
  patch: { mutateAsync: vi.fn(), isPending: false },
  test: { mutateAsync: vi.fn(), isPending: false },
};
vi.mock('@/api/hooks/admin', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/admin')>()),
  useChannels: () => ({ data: channels, isLoading: false, isError: false }),
  useDeliveries: () => ({ data: [], isLoading: false, isError: false }),
  useChannelMutations: () => mut,
}));
vi.mock('@/app/session', () => ({ useSession: () => ({ me: { user: { id: 'u_admin' } }, userId: 'u_admin', role: 'admin', can: () => true }) }));

const { NotificationsPage } = await import('./notifications-page');
const wrap = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}><TooltipProvider>{ui}</TooltipProvider></QueryClientProvider>);
const hook: NotificationChannel = { id: 'ch_1', kind: 'webhook', name: 'Bridge', config: { url: 'https://hooks.test/x', secret_set: true }, enabled: true, events: ['page.created'], last_delivery: null };

beforeEach(() => {
  Object.values(mut).forEach((m) => m.mutateAsync.mockReset());
  channels = [hook];
});

describe('write-only secrets', () => {
  it('a stored secret is never rendered back: the edit field starts empty with a "stored" placeholder', () => {
    wrap(<NotificationsPage />);
    expect(screen.getByText(/secret set/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    const field = screen.getByLabelText('HMAC signing secret') as HTMLInputElement;
    expect(field.type).toBe('password');
    expect(field.value).toBe('');
    expect(field.placeholder).toMatch(/stored/);
    expect(field.getAttribute('autocomplete')).toBe('new-password');
  });

  it('a typed secret is sent once, cleared from the input before the request resolves, and never appears in the DOM', async () => {
    let seenValueDuringRequest = 'unset';
    mut.patch.mutateAsync.mockImplementation(async () => {
      seenValueDuringRequest = (document.querySelector('input[name="tp-ch-secret"]') as HTMLInputElement | null)?.value ?? 'gone';
      return { ...hook };
    });
    const { container } = wrap(<NotificationsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByLabelText('HMAC signing secret'), { target: { value: SECRET } });
    fireEvent.click(screen.getByRole('button', { name: 'Save channel' }));
    await waitFor(() => expect(mut.patch.mutateAsync).toHaveBeenCalledTimes(1));
    expect(mut.patch.mutateAsync.mock.calls[0]![0].config.secret).toBe(SECRET);
    expect(seenValueDuringRequest).toBe('');
    expect(container.innerHTML).not.toContain(SECRET);
    expect(document.body.innerHTML).not.toContain(SECRET);
  });

  it('leaving the field blank keeps the stored secret (no secret key in the patch)', async () => {
    mut.patch.mutateAsync.mockResolvedValue(hook);
    wrap(<NotificationsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save channel' }));
    await waitFor(() => expect(mut.patch.mutateAsync).toHaveBeenCalledTimes(1));
    expect(mut.patch.mutateAsync.mock.calls[0]![0].config).not.toHaveProperty('secret');
  });
});
