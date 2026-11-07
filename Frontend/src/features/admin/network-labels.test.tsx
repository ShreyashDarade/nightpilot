import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/client';
import type { NetworkLabels, Role } from '@/api/types';
import { TooltipProvider } from '@/components/ui/overlay';
import { can } from '@/lib/auth/permissions';
import { permsFor } from '@/test/grants';

const session: { role: Role } = { role: 'admin' };
vi.mock('@/app/session', () => ({
  useSession: () => ({ me: { user: { id: 'usr_x', role: session.role } }, role: session.role, permissions: permsFor(session.role), userId: 'usr_x', can: (c: Parameters<typeof can>[1]) => can(permsFor(session.role), c), isPlatformOperator: false }),
}));

const IN_ONE_YEAR = new Date(Date.now() + 365 * 24 * 3600_000).toISOString();
const mk = (o: Partial<NetworkLabels> = {}): NetworkLabels => ({
  tenant_id: 'tnt_acme',
  pack_enabled: true,
  version: 3,
  updated_by: 'usr_admin',
  updated_at: '2026-10-29T10:00:00Z',
  entries: [
    { cidr: '203.0.113.0/24', label: 'shared_egress', note: 'HQ NAT', expires_at: null },
    { cidr: '198.51.100.17/32', label: 'authorized_scanner', note: null, expires_at: IN_ONE_YEAR },
  ],
  ...o,
});
const state: { data: NetworkLabels } = { data: mk() };
const save = { mutateAsync: vi.fn(), isPending: false };
const sink = { data: { kind: 'none', config: {}, enabled: false, lag_events: 0, status: 'disabled' }, isLoading: false, isError: false, refetch: vi.fn() };
vi.mock('@/api/hooks/admin', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/admin')>()),
  useNetworkLabels: () => ({ data: state.data, isLoading: false, isError: false, error: null, refetch: vi.fn() }),
  useSaveNetworkLabels: () => save,
  useAuditSink: () => sink,
  useOpsMutations: () => ({ saveSink: save, verifySink: save, saveRetention: save, startExport: save }),
}));
const ensure = vi.fn();
vi.mock('@/components/reauth', () => ({ useReauth: () => ({ ensure, dialog: null }), clearReauth: vi.fn() }));

const { NetworkLabelsTab } = await import('./network-labels-panel');
const { CompliancePage } = await import('./compliance-page');
const wrap = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}><TooltipProvider>{ui}</TooltipProvider></QueryClientProvider>);
const saveBtn = () => screen.getByRole('button', { name: /Save labels/ });

beforeEach(() => {
  save.mutateAsync.mockReset();
  ensure.mockReset();
  ensure.mockResolvedValue('tok');
  session.role = 'admin';
  state.data = mk();
});

describe('role visibility on Data & compliance', () => {
  it('admin sees the Network labels tab with editable rows', async () => {
    wrap(<CompliancePage />);
    await userEvent.click(screen.getByRole('tab', { name: /Network labels/ }));
    expect(screen.getByLabelText('Address or CIDR, row 1')).toHaveValue('203.0.113.0/24');
    expect(screen.getByRole('button', { name: /Add address/ })).toBeEnabled();
    expect(saveBtn()).toBeDisabled(); // nothing changed yet
  });
  it('auditor sees the tab read-only: values as text, no add, save, discard or remove, plus the Read-only pill', async () => {
    session.role = 'auditor';
    wrap(<CompliancePage />);
    expect(screen.getAllByText('Read-only').length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole('tab', { name: /Network labels/ }));
    expect(screen.getByText('203.0.113.0/24')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('Shared egress')).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(screen.queryByRole('combobox')).toBeNull();
    expect(screen.queryByRole('button', { name: /Add address|Save labels|Discard|Remove row/ })).toBeNull();
    expect(screen.getAllByRole('note').some((n) => /Read-only for your role/.test(n.textContent ?? ''))).toBe(true);
  });
  it('l2 responder does not see the screen at all', () => {
    session.role = 'responder_l2';
    wrap(<CompliancePage />);
    expect(screen.getByText('Restricted')).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Network labels/ })).toBeNull();
  });
});

describe('purpose and activation note', () => {
  it('explains in plain words what a label does', () => {
    wrap(<NetworkLabelsTab readOnly={false} />);
    expect(screen.getByText(/not counted toward/)).toBeInTheDocument();
    expect(screen.getByText(/office NAT, VPN, SSO, proxy/)).toBeInTheDocument();
    expect(screen.queryByText('Not active yet.')).toBeNull();
  });
  it('says the labels have no effect when the spray signal is not enabled', () => {
    state.data = mk({ pack_enabled: false });
    wrap(<NetworkLabelsTab readOnly={false} />);
    expect(screen.getByText(/no effect until this tenant's risk policy enables the password-spray signal/)).toBeInTheDocument();
  });
  it('marks an expired entry with a text badge', () => {
    state.data = mk({ entries: [{ cidr: '192.0.2.0/24', label: 'shared_egress', note: null, expires_at: '2020-01-01T00:00:00Z' }] });
    wrap(<NetworkLabelsTab readOnly={false} />);
    expect(screen.getByText(/Expired: ignored/)).toBeInTheDocument();
  });
});

describe('client-side validation (the server stays the authority)', () => {
  it('blocks a save and announces each problem next to its field', async () => {
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: /Add address/ }));
    const cidr = screen.getByLabelText('Address or CIDR, row 3');
    await userEvent.type(cidr, '10.0.0.0/8');
    expect(screen.getByText(/Too wide/)).toBeInTheDocument();
    expect(cidr).toHaveAttribute('aria-invalid', 'true');
    await userEvent.clear(cidr);
    await userEvent.type(cidr, '203.0.113.9/24'); // same network and label as row 1
    expect(screen.getByText(/Duplicate of row 1/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Expires, row 1/), { target: { value: '2020-01-01T10:00' } });
    expect(screen.getByText(/Must be in the future/)).toBeInTheDocument();
    await userEvent.click(saveBtn());
    expect(screen.getByRole('alert')).toHaveTextContent(/Fix 2 problems before saving/);
    expect(save.mutateAsync).not.toHaveBeenCalled();
    expect(ensure).not.toHaveBeenCalled();
  });
  it('flags a malformed address as it is typed', async () => {
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: /Add address/ }));
    await userEvent.type(screen.getByLabelText('Address or CIDR, row 3'), '999.1.1.1');
    expect(screen.getByText(/Not a valid IP address/)).toBeInTheDocument();
  });
  it('flags a blank new row once a save is attempted', async () => {
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: /Add address/ }));
    expect(screen.queryByText(/Enter an IP address/)).toBeNull();
    await userEvent.click(saveBtn());
    expect(screen.getByText(/Enter an IP address/)).toBeInTheDocument();
  });
  it('stops adding rows at 200 entries', () => {
    state.data = mk({ entries: Array.from({ length: 200 }, (_, i) => ({ cidr: `10.${Math.floor(i / 250)}.${i % 250}.0/24`, label: 'shared_egress', note: null, expires_at: null })) });
    wrap(<NetworkLabelsTab readOnly={false} />);
    expect(screen.getByRole('button', { name: /Add address/ })).toBeDisabled();
  });
});

describe('saving', () => {
  it('re-authenticates, then PUTs the full list (kept rows, the added row and the edit) in order', async () => {
    save.mutateAsync.mockResolvedValue(mk());
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: /Add address/ }));
    await userEvent.type(screen.getByLabelText('Address or CIDR, row 3'), '2001:db8:10::/48');
    await userEvent.type(screen.getByLabelText('Note, row 3'), 'VPN');
    await userEvent.selectOptions(screen.getByLabelText('Label, row 3'), 'authorized_scanner');
    await userEvent.clear(screen.getByLabelText('Note, row 1'));
    await userEvent.type(screen.getByLabelText('Note, row 1'), 'HQ NAT gateway');
    await userEvent.click(saveBtn());
    await waitFor(() => expect(save.mutateAsync).toHaveBeenCalledTimes(1));
    expect(ensure).toHaveBeenCalledTimes(1);
    expect(save.mutateAsync).toHaveBeenCalledWith({
      reauthToken: 'tok',
      entries: [
        { cidr: '203.0.113.0/24', label: 'shared_egress', note: 'HQ NAT gateway', expires_at: null },
        { cidr: '198.51.100.17/32', label: 'authorized_scanner', note: null, expires_at: IN_ONE_YEAR },
        { cidr: '2001:db8:10::/48', label: 'authorized_scanner', note: 'VPN', expires_at: null },
      ],
    });
  });
  it('removing a row sends the list without it; Discard restores the saved list', async () => {
    save.mutateAsync.mockResolvedValue(mk());
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: 'Remove row 1 (203.0.113.0/24)' }));
    expect(screen.queryByLabelText('Address or CIDR, row 2')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: /Discard changes/ }));
    expect(screen.getByLabelText('Address or CIDR, row 2')).toHaveValue('198.51.100.17/32');
    await userEvent.click(screen.getByRole('button', { name: 'Remove row 2 (198.51.100.17/32)' }));
    await userEvent.click(saveBtn());
    await waitFor(() => expect(save.mutateAsync).toHaveBeenCalled());
    expect((save.mutateAsync.mock.calls[0]![0] as { entries: unknown[] }).entries).toEqual([{ cidr: '203.0.113.0/24', label: 'shared_egress', note: 'HQ NAT', expires_at: null }]);
  });
  it('does not save when re-authentication is cancelled', async () => {
    ensure.mockResolvedValue(null);
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: 'Remove row 1 (203.0.113.0/24)' }));
    await userEvent.click(saveBtn());
    await waitFor(() => expect(ensure).toHaveBeenCalled());
    expect(save.mutateAsync).not.toHaveBeenCalled();
  });
  it('retries once with a fresh token when the server says REAUTH_REQUIRED', async () => {
    ensure.mockResolvedValueOnce('old').mockResolvedValueOnce('new');
    save.mutateAsync.mockRejectedValueOnce(new ApiError({ code: 'REAUTH_REQUIRED', message: 'Re-authentication required', status: 403 })).mockResolvedValueOnce(mk());
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: 'Remove row 1 (203.0.113.0/24)' }));
    await userEvent.click(saveBtn());
    await waitFor(() => expect(save.mutateAsync).toHaveBeenCalledTimes(2));
    expect(save.mutateAsync.mock.calls[1]![0]).toMatchObject({ reauthToken: 'new' });
  });
  it("shows the server's 422 message on the row it names and in an announced summary", async () => {
    save.mutateAsync.mockRejectedValue(new ApiError({ code: 'VALIDATION_ERROR', message: 'entries[1].cidr is too wide: the widest accepted range is /16 (IPv4) or /48 (IPv6)', status: 422 }));
    wrap(<NetworkLabelsTab readOnly={false} />);
    // a change the client accepts (the server disagrees)
    const cell = screen.getByLabelText('Address or CIDR, row 2');
    await userEvent.clear(cell);
    await userEvent.type(cell, '198.51.0.0/16');
    await userEvent.click(saveBtn());
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/The server rejected the list: entries\[1\]\.cidr is too wide/);
    expect(cell).toHaveAttribute('aria-invalid', 'true');
    const err = document.getElementById(cell.getAttribute('aria-describedby')!)!;
    expect(within(err).getByText(/Address is too wide: the widest accepted range is \/16/)).toBeInTheDocument();
    expect(screen.getByLabelText('Address or CIDR, row 1')).not.toHaveAttribute('aria-invalid'); // row 1 is untouched
    await userEvent.type(cell, '0'); // editing the cell clears the stale server message (198.51.0.0/160 is a client error, so use a valid edit)
    await userEvent.clear(cell);
    await userEvent.type(cell, '198.51.100.0/24');
    expect(cell).not.toHaveAttribute('aria-invalid');
  });
  it('shows a list-level server message (for example too many entries) without a row', async () => {
    save.mutateAsync.mockRejectedValue(new ApiError({ code: 'VALIDATION_ERROR', message: 'at most 200 entries', status: 422 }));
    wrap(<NetworkLabelsTab readOnly={false} />);
    await userEvent.click(screen.getByRole('button', { name: 'Remove row 1 (203.0.113.0/24)' }));
    await userEvent.click(saveBtn());
    expect((await screen.findByRole('alert')).textContent).toMatch(/at most 200 entries/);
  });
});
