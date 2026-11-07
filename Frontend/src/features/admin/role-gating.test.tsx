import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/client';
import type { DetectionRule, Role } from '@/api/types';
import { NAV } from '@/app/nav';
import { TooltipProvider } from '@/components/ui/overlay';
import { can } from '@/lib/auth/permissions';
import { permsFor } from '@/test/grants';

/**
 * Role gating after the role-permission update, per role:
 *  - auditor (admin:settings:read): Data & compliance, scoring and portal settings are visible but read-only;
 *    exports, SCIM tokens and raw evidence stay hidden;
 *  - customer_viewer: no report-schedules UI;
 *  - rules: l1 read-only, l2 creates/tests but cannot promote, the author cannot promote, manager/admin can.
 */
const session: { role: Role; userId: string } = { role: 'admin', userId: 'usr_admin' };
vi.mock('@/app/session', () => ({
  useSession: () => ({ me: { user: { id: session.userId, role: session.role } }, role: session.role, permissions: permsFor(session.role), userId: session.userId, can: (c: Parameters<typeof can>[1]) => can(permsFor(session.role), c), isPlatformOperator: false }),
}));

const ok = <T,>(data: T) => ({ data, isLoading: false, isError: false, error: null, refetch: vi.fn() });
const idle = { mutateAsync: vi.fn(), isPending: false, variables: undefined };
const rule: DetectionRule = {
  id: 'rule_1', title: 'Encoded PowerShell', sigma_id: 'sig-1', status: 'testing', version: 2, techniques: ['T1059.001'], source: 'imported', license: 'DRL',
  fixtures: [{ name: 'hit', expect: 'match' }], last_test: { passed: true, at: '2026-10-29T10:00:00Z' }, created_by: 'usr_author', promotion: null,
};
const rawState: { error: unknown } = { error: null };
// Stable references: the pages sync form state from query data in effects, so a fresh object per render would loop.
const sink = ok({ kind: 'syslog', config: { host: 'siem.acme.test', port: 6514, protocol: 'tls' }, enabled: true, lag_events: 0, status: 'ok', last_shipped_at: null });
const retention = ok({ days: { raw_events: 30, normalized_events: 90, embeddings: 90, model_traces: 30, cases: 730, audit: 365, exports: 30 } });
const runs = ok([{ id: 'rr_1', trigger: 'manual', status: 'failed', attempts: 1, created_at: '2026-10-29T10:00:00Z', results: {} }]);
const metering = ok({ ingest_events: 10, analyzed_alerts: 2, model_tokens: 5, storage_bytes: 1e6, connector_count: 3 });
const exportsQ = ok([]);
const portal = ok({ comments_enabled: true, can_see: ['overview'] });
const rulesQ = ok([rule]);
const ruleQ = ok(rule);
const ops = { saveSink: idle, verifySink: idle, saveRetention: idle, startExport: idle };
const runMut = { run: idle, retry: idle };
const ruleMut = { importYaml: idle, test: idle, promote: idle };
vi.mock('@/api/hooks/admin', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/admin')>()),
  useAuditSink: () => sink,
  useRetention: () => retention,
  useRetentionRuns: () => runs,
  useMetering: () => metering,
  useExports: () => exportsQ,
  usePortalSettings: () => portal,
  useSavePortalSettings: () => idle,
  useOpsMutations: () => ops,
  useRetentionRunMutations: () => runMut,
  useRules: () => rulesQ,
  useRule: () => ruleQ,
  useRuleMutations: () => ruleMut,
  useEvidenceRaw: () => ({ data: undefined, isLoading: false, isError: !!rawState.error, error: rawState.error }),
}));
vi.mock('@tanstack/react-router', async (orig) => ({ ...(await orig<typeof import('@tanstack/react-router')>()), Link: ({ children }: { children?: ReactNode }) => <a href="#">{children}</a> }));
vi.mock('@/features/ai/scoring-panel', async () => {
  const { useSession } = await import('@/app/session');
  return { ScoringPanel: ({ readOnly }: { readOnly?: boolean }) => { const s = useSession(); return <div data-testid="scoring" data-readonly={String(!!readOnly || !s.can('manageUsers'))} />; } };
});
vi.mock('@/components/reauth', () => ({ useReauth: () => ({ ensure: () => Promise.resolve('tok'), dialog: null }), clearReauth: () => undefined }));

const { CompliancePage } = await import('./compliance-page');
const { RulesPage } = await import('@/features/rules/rules-page');
const { RawPayloadButton } = await import('@/components/raw-payload');

const wrap = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}><TooltipProvider>{ui}</TooltipProvider></QueryClientProvider>);
const as = (role: Role, userId = `usr_${role}`) => { session.role = role; session.userId = userId; };
beforeEach(() => { rawState.error = null; as('admin'); });

describe('capability matrix for the role-permission update', () => {
  it('admin:settings:read is held by admin and auditor only', () => {
    (['admin', 'auditor'] as Role[]).forEach((r) => expect(can(permsFor(r), 'viewAdminSettings')).toBe(true));
    (['analyst_l1', 'responder_l2', 'soc_manager', 'customer_viewer'] as Role[]).forEach((r) => expect(can(permsFor(r), 'viewAdminSettings')).toBe(false));
  });
  it('only admin can edit settings; auditor can never edit, export (manageUsers) or see dead letters', () => {
    expect(can(permsFor('admin'), 'manageUsers')).toBe(true);
    expect(can(permsFor('auditor'), 'manageUsers')).toBe(false);
    expect(can(permsFor('auditor'), 'manageDeadLetters')).toBe(false);
    expect(can(permsFor('soc_manager'), 'manageDeadLetters')).toBe(false);
    expect(can(permsFor('admin'), 'manageDeadLetters')).toBe(true);
  });
  it('raw evidence is L2+ (never l1, auditor or the customer)', () => {
    (['responder_l2', 'soc_manager', 'admin'] as Role[]).forEach((r) => expect(can(permsFor(r), 'readRawEvidence')).toBe(true));
    (['analyst_l1', 'auditor', 'customer_viewer'] as Role[]).forEach((r) => expect(can(permsFor(r), 'readRawEvidence')).toBe(false));
  });
  it('report schedules: not for the customer portal', () => {
    expect(can(permsFor('customer_viewer'), 'viewSchedules')).toBe(false);
    (['analyst_l1', 'responder_l2', 'soc_manager', 'admin', 'auditor'] as Role[]).forEach((r) => expect(can(permsFor(r), 'viewSchedules')).toBe(true));
  });
  it('rules: everyone on staff reads, l2+ manage, manager/admin promote; customer sees none', () => {
    (['analyst_l1', 'responder_l2', 'soc_manager', 'admin', 'auditor'] as Role[]).forEach((r) => expect(can(permsFor(r), 'readRules')).toBe(true));
    expect(can(permsFor('customer_viewer'), 'readRules')).toBe(false);
    expect(can(permsFor('analyst_l1'), 'manageRules')).toBe(false);
    expect(can(permsFor('responder_l2'), 'manageRules')).toBe(true);
    expect(can(permsFor('responder_l2'), 'promoteRules')).toBe(false);
    expect(can(permsFor('soc_manager'), 'promoteRules')).toBe(true);
  });
  it('navigation: compliance follows admin:settings:read, rules follow rules:read', () => {
    const item = (to: string) => NAV.flatMap((g) => g.items).find((i) => i.to === to)!;
    expect(item('/admin/compliance').cap).toBe('viewAdminSettings');
    expect(item('/admin/compliance').adminOnly).toBeFalsy();
    expect(item('/rules').cap).toBe('readRules');
    expect(item('/admin/users').cap).toBe('manageUsers'); // SCIM tokens live here: auditor never sees it
  });
});

describe('Data & compliance', () => {
  it('admin edits: save buttons present, export tab present', () => {
    wrap(<CompliancePage />);
    expect(screen.getByRole('button', { name: 'Save destination' })).toBeEnabled();
    expect(screen.getByRole('tab', { name: /Data export/ })).toBeInTheDocument();
    expect(screen.queryByText(/Read-only for your role/)).toBeNull();
  });
  it('auditor sees every settings tab read-only, without exports', () => {
    as('auditor');
    wrap(<CompliancePage />);
    expect(screen.getAllByText(/Read-only for your role/).length).toBeGreaterThan(0);
    expect(screen.queryByRole('tab', { name: /Data export/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Save destination' })).toBeNull();
    expect(screen.getByRole('combobox', { name: /Destination/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Verify hash chain/ })).toBeDisabled();
    expect(screen.getByRole('tab', { name: /Usage metering/ })).toBeInTheDocument();
  });
  it('auditor: retention fields locked, no save/run/retry', async () => {
    as('auditor');
    wrap(<CompliancePage />);
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Retention/ }), { button: 0 });
    fireEvent.click(screen.getByRole('tab', { name: /Retention/ }));
    expect(await screen.findByLabelText(/Raw events \(days\)/)).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save retention' })).toBeNull();
    expect(screen.queryByRole('button', { name: /Run now/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Retry retention run/ })).toBeNull();
  });
  it('auditor: portal and scoring are read-only', async () => {
    as('auditor');
    wrap(<CompliancePage />);
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Portal/ }), { button: 0 });
    fireEvent.click(screen.getByRole('tab', { name: /Portal/ }));
    expect(await screen.findByRole('switch')).toBeDisabled();
    expect(screen.getByTestId('scoring')).toHaveAttribute('data-readonly', 'true');
  });
  it.each(['analyst_l1', 'responder_l2', 'soc_manager', 'customer_viewer'] as Role[])('%s is told the page is restricted', (r) => {
    as(r);
    wrap(<CompliancePage />);
    expect(screen.getByText('Restricted')).toBeInTheDocument();
    expect(screen.queryByRole('tab')).toBeNull();
  });
});

describe('Detection rules gating', () => {
  const open = (importEnabled?: boolean) => {
    wrap(<RulesPage />);
    // checked before the detail dialog opens: Radix hides the page behind it from the accessibility tree
    if (importEnabled !== undefined) expect(screen.getByRole('button', { name: /Import Sigma/ }))[importEnabled ? 'toBeEnabled' : 'toBeDisabled']();
    fireEvent.click(screen.getByRole('button', { name: 'Encoded PowerShell' }));
  };
  it('l1 is read-only: import, test and promote are disabled with a reason', () => {
    as('analyst_l1');
    open(false);
    expect(screen.getByRole('button', { name: /Run tests/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Request promotion/ })).toBeDisabled();
    expect(screen.getAllByText(/Read-only for your role/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Promoting a rule to production needs the SOC manager or admin role/).length).toBeGreaterThan(0);
  });
  it('l2 creates and tests but cannot request or approve promotion', () => {
    as('responder_l2');
    open(true);
    expect(screen.getByRole('button', { name: /Run tests/ })).toBeEnabled();
    expect(screen.getByRole('button', { name: /Request promotion/ })).toBeDisabled();
  });
  it('the rule author cannot promote, even as a manager or admin', () => {
    as('soc_manager', 'usr_author');
    open();
    expect(screen.getByRole('button', { name: /Request promotion/ })).toBeDisabled();
    expect(screen.getAllByText(/someone other than the rule's author/).length).toBeGreaterThan(0);
  });
  it('a different manager can request promotion', () => {
    as('soc_manager', 'usr_other_mgr');
    open();
    expect(screen.getByRole('button', { name: /Request promotion/ })).toBeEnabled();
  });
  it('the requester cannot approve their own request; a third person can', () => {
    rule.promotion = { requested_by: 'usr_mgr_a', requested_at: '2026-10-29T11:00:00Z' };
    try {
      as('soc_manager', 'usr_mgr_a');
      const first = render(<QueryClientProvider client={new QueryClient()}><TooltipProvider><RulesPage /></TooltipProvider></QueryClientProvider>);
      fireEvent.click(screen.getByRole('button', { name: 'Encoded PowerShell' }));
      expect(screen.getByRole('button', { name: /Approve promotion/ })).toBeDisabled();
      first.unmount();
      as('admin', 'usr_admin_b');
      wrap(<RulesPage />);
      fireEvent.click(screen.getByRole('button', { name: 'Encoded PowerShell' }));
      expect(screen.getByRole('button', { name: /Approve promotion/ })).toBeEnabled();
    } finally {
      rule.promotion = null;
    }
  });
});

describe('Raw evidence', () => {
  it.each(['analyst_l1', 'auditor', 'customer_viewer'] as Role[])('%s never gets the raw payload control', (r) => {
    as(r);
    wrap(<RawPayloadButton evidenceId="ev_1" />);
    expect(screen.queryByRole('button', { name: /raw payload/i })).toBeNull();
  });
  it.each(['responder_l2', 'soc_manager', 'admin'] as Role[])('%s gets it, and a 403 renders a calm note, not a crash', (r) => {
    as(r);
    rawState.error = new ApiError({ code: 'PERMISSION_DENIED', message: 'raw evidence needs evidence:read_raw', status: 403 });
    wrap(<RawPayloadButton evidenceId="ev_1" />);
    fireEvent.click(screen.getByRole('button', { name: /View raw payload/ }));
    expect(screen.getByRole('note')).toHaveTextContent(/raw evidence needs evidence:read_raw/);
  });
});
