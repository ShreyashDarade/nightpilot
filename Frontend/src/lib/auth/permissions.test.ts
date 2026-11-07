import { describe, expect, it } from 'vitest';
import { NO_ACCESS_PAGE_TEXT, SERVICE_PAGE_TEXT, SERVICE_PASSWORD_MIN, SOD_REASON, approvalBlock, can, denyReason, isServiceAccount, principalKind, promotionBlock, roleLabel, scheduleAccess, servicePasswordIssue, userChangeBlock } from './permissions';
import { permsFor } from '@/test/grants';

describe('role capabilities mirror api.md', () => {
  it('L1 can investigate and ack pages but not propose or approve', () => {
    expect(can(permsFor('analyst_l1'), 'investigate')).toBe(true);
    expect(can(permsFor('analyst_l1'), 'ackPage')).toBe(true);
    expect(can(permsFor('analyst_l1'), 'proposeAction')).toBe(false);
    expect(can(permsFor('analyst_l1'), 'approve')).toBe(false);
  });
  it('L2 can propose but not approve', () => {
    expect(can(permsFor('responder_l2'), 'proposeAction')).toBe(true);
    expect(can(permsFor('responder_l2'), 'approve')).toBe(false);
  });
  it('only manager/admin approve; only admin uses the kill switch or registers identities', () => {
    expect(can(permsFor('soc_manager'), 'approve')).toBe(true);
    expect(can(permsFor('soc_manager'), 'killSwitch')).toBe(false);
    expect(can(permsFor('admin'), 'killSwitch')).toBe(true);
    expect(can(permsFor('admin'), 'manageIdentities')).toBe(true);
    expect(can(permsFor('soc_manager'), 'manageIdentities')).toBe(false);
    expect(can(permsFor('soc_manager'), 'manageDecoys')).toBe(true);
  });
  it('auditor is read-only but can read audit', () => {
    expect(can(permsFor('auditor'), 'readAudit')).toBe(true);
    expect(can(permsFor('auditor'), 'triage')).toBe(false);
    expect(can(permsFor('auditor'), 'ackPage')).toBe(false);
  });
  it('is false without a role', () => {
    expect(can(permsFor(undefined), 'triage')).toBe(false);
  });
});

describe('Phase 2 role gates (api.md "Phase 2")', () => {
  it('hunts: L1+ run, L2+ save/version, auditor read-only', () => {
    expect(can(permsFor('analyst_l1'), 'runHunt')).toBe(true);
    expect(can(permsFor('analyst_l1'), 'writeHunt')).toBe(false);
    expect(can(permsFor('responder_l2'), 'writeHunt')).toBe(true);
    expect(can(permsFor('auditor'), 'runHunt')).toBe(false);
    expect(can(permsFor('auditor'), 'writeHunt')).toBe(false);
  });
  it('reports: L2+ generate, auditor exports but cannot generate', () => {
    expect(can(permsFor('analyst_l1'), 'generateReport')).toBe(false);
    expect(can(permsFor('responder_l2'), 'generateReport')).toBe(true);
    expect(can(permsFor('auditor'), 'exportReport')).toBe(true);
    expect(can(permsFor('auditor'), 'generateReport')).toBe(false);
  });
  it('schedules are managed only by soc_manager and admin', () => {
    expect(scheduleAccess(permsFor('soc_manager'))).toEqual({ manage: true, reason: null });
    expect(scheduleAccess(permsFor('admin')).manage).toBe(true);
    (['analyst_l1', 'responder_l2', 'auditor'] as const).forEach((r) => {
      const a = scheduleAccess(permsFor(r));
      expect(a.manage).toBe(false);
      expect(a.reason).toMatch(/SOC managers and admins/);
    });
    expect(scheduleAccess(permsFor(undefined)).manage).toBe(false);
  });
});

describe('hold-to-approve separation of duties', () => {
  it('blocks the proposer even when they hold an approver role', () => {
    const g = approvalBlock('usr_mgr', 'usr_mgr', permsFor('soc_manager'));
    expect(g).toEqual({ blocked: true, selfProposed: true, reason: SOD_REASON });
  });
  it('lets a different manager approve', () => {
    expect(approvalBlock('usr_l2', 'usr_mgr', permsFor('soc_manager'))).toEqual({ blocked: false, selfProposed: false, reason: null });
  });
  it('blocks non-approver roles with the role reason, not the SoD reason', () => {
    const g = approvalBlock('usr_l1', 'usr_l2', permsFor('responder_l2'));
    expect(g.blocked).toBe(true);
    expect(g.selfProposed).toBe(false);
    expect(g.reason).toMatch(/SOC manager or admin/);
  });
  it('treats an unknown user as blocked (no session yet)', () => {
    expect(approvalBlock('usr_l2', undefined, permsFor(undefined)).blocked).toBe(true);
  });
});

describe('Phase 4 guards', () => {
  const users = [
    { id: 'u_admin', role: 'admin' as const, status: 'active' },
    { id: 'u_mgr', role: 'soc_manager' as const, status: 'active' },
  ];
  it('an admin cannot demote or disable themself', () => {
    expect(userChangeBlock(users[0]!, { role: 'soc_manager' }, 'u_admin', [...users, { id: 'u_a2', role: 'admin', status: 'active' }])).toMatch(/your own admin role/);
    expect(userChangeBlock(users[0]!, { status: 'disabled' }, 'u_admin', users)).toMatch(/disable your own account/);
    expect(userChangeBlock(users[0]!, { role: 'admin' }, 'u_admin', users)).toBeNull();
  });
  it('the last active admin cannot be removed by anyone', () => {
    expect(userChangeBlock(users[0]!, { role: 'auditor' }, 'u_other', users)).toMatch(/last active admin/);
    expect(userChangeBlock(users[0]!, { status: 'disabled' }, 'u_other', users)).toMatch(/last active admin/);
    const two = [...users, { id: 'u_a2', role: 'admin' as const, status: 'active' }];
    expect(userChangeBlock(users[0]!, { role: 'auditor' }, 'u_a2', two)).toBeNull();
    // a disabled second admin does not count
    const disabled = [...users, { id: 'u_a2', role: 'admin' as const, status: 'disabled' }];
    expect(userChangeBlock(users[0]!, { status: 'disabled' }, 'u_a2', disabled)).toMatch(/last active admin/);
  });
  it('roles of SSO/SCIM users are IdP-managed, but they can still be disabled', () => {
    const sso = { id: 'u_sso', role: 'analyst_l1' as const, status: 'active', source: 'oidc' };
    expect(userChangeBlock(sso, { role: 'responder_l2' }, 'u_admin', users)).toMatch(/managed by your identity provider/);
    expect(userChangeBlock({ ...sso, source: 'scim' }, { role: 'responder_l2' }, 'u_admin', users)).toMatch(/managed by your identity provider/);
    expect(userChangeBlock(sso, { status: 'disabled' }, 'u_admin', users)).toBeNull();
    expect(userChangeBlock({ ...sso, source: 'local' }, { role: 'responder_l2' }, 'u_admin', users)).toBeNull();
  });
  it('non-admin changes are not blocked', () => {
    expect(userChangeBlock(users[1]!, { role: 'analyst_l1' }, 'u_admin', users)).toBeNull();
    expect(userChangeBlock(users[1]!, { status: 'disabled' }, 'u_admin', users)).toBeNull();
  });

  it('rule promotion: two-person, tests must pass, managers/admins only', () => {
    const rule = { status: 'testing', last_test: { passed: true }, promotion: { requested_by: 'u_mgr' } };
    expect(promotionBlock(rule, 'u_mgr', permsFor('soc_manager'))).toMatch(/Two-person rule/);
    expect(promotionBlock(rule, 'u_admin', permsFor('admin'))).toBeNull();
    expect(promotionBlock(rule, 'u_l2', permsFor('responder_l2'))).toBe(denyReason.promoteRules);
    expect(promotionBlock({ ...rule, last_test: { passed: false } }, 'u_admin', permsFor('admin'))).toMatch(/Tests must pass/);
    expect(promotionBlock({ ...rule, last_test: null }, 'u_admin', permsFor('admin'))).toMatch(/Tests must pass/);
    expect(promotionBlock({ ...rule, status: 'production' }, 'u_admin', permsFor('admin'))).toMatch(/Already in production/);
  });
  it('customer viewers only get the portal and report export', () => {
    expect(can(permsFor('customer_viewer'), 'portal')).toBe(true);
    expect(can(permsFor('customer_viewer'), 'exportReport')).toBe(true);
    expect(can(permsFor('customer_viewer'), 'triage')).toBe(false);
    expect(can(permsFor('customer_viewer'), 'viewAi')).toBe(false);
    expect(can(permsFor('customer_viewer'), 'manageUsers')).toBe(false);
  });
});

describe('role-permission update: promotion gate', () => {
  const rule = { status: 'testing', last_test: { passed: true }, promotion: null, created_by: 'usr_author' };
  it('l1/l2 can never promote (create and test only)', () => {
    expect(promotionBlock(rule, 'usr_x', permsFor('analyst_l1'))).toBe(denyReason.promoteRules);
    expect(promotionBlock(rule, 'usr_x', permsFor('responder_l2'))).toBe(denyReason.promoteRules);
    expect(promotionBlock(rule, 'usr_x', permsFor('auditor'))).toBe(denyReason.promoteRules);
  });
  it('the author is blocked even as manager or admin', () => {
    expect(promotionBlock(rule, 'usr_author', permsFor('soc_manager'))).toMatch(/author/);
    expect(promotionBlock(rule, 'usr_author', permsFor('admin'))).toMatch(/author/);
  });
  it('a different manager may request, tests must pass, the requester cannot approve', () => {
    expect(promotionBlock(rule, 'usr_m', permsFor('soc_manager'))).toBeNull();
    expect(promotionBlock({ ...rule, last_test: { passed: false } }, 'usr_m', permsFor('soc_manager'))).toMatch(/Tests must pass/);
    expect(promotionBlock({ ...rule, promotion: { requested_by: 'usr_m' } }, 'usr_m', permsFor('admin'))).toMatch(/Two-person/);
    expect(promotionBlock({ ...rule, promotion: { requested_by: 'usr_m' } }, 'usr_n', permsFor('admin'))).toBeNull();
  });
});

describe('security posture and knowledge documents are administrator-only', () => {
  it.each(['manageAdminSettings', 'manageKnowledge'] as const)('%s: admin yes, every other role no (the auditor reads settings but cannot manage them)', (cap) => {
    expect(can(permsFor('admin'), cap)).toBe(true);
    for (const r of ['analyst_l1', 'responder_l2', 'soc_manager', 'auditor', 'customer_viewer'] as const) expect(can(permsFor(r), cap), r).toBe(false);
  });
  it('every capability has a denial reason', () => {
    expect(denyReason.manageAdminSettings).toMatch(/administrators/);
    expect(denyReason.manageKnowledge).toMatch(/administrators/);
  });
});

describe('service account role (ingest_service)', () => {
  it('is labelled as a service account, and recognised from the flag or the role', () => {
    expect(roleLabel.ingest_service).toMatch(/Service account/);
    expect(isServiceAccount({ role: 'ingest_service' })).toBe(true);
    expect(isServiceAccount({ role: 'analyst_l1', service_account: true })).toBe(true);
    expect(isServiceAccount({ role: 'analyst_l1', service_account: false })).toBe(false);
    expect(isServiceAccount({ role: 'admin' })).toBe(false);
  });
  it('requires a password of at least 12 characters, for this role only', () => {
    expect(servicePasswordIssue('ingest_service', '')).toMatch(/needs a password/);
    expect(servicePasswordIssue('ingest_service', 'x'.repeat(SERVICE_PASSWORD_MIN - 1))).toMatch(/At least 12/);
    expect(servicePasswordIssue('ingest_service', 'x'.repeat(SERVICE_PASSWORD_MIN))).toBeNull();
    expect(servicePasswordIssue('analyst_l1', '')).toBeNull();
  });
  it('lets nobody turn their own account into one, and leaves an IdP-managed user alone', () => {
    const me = { id: 'u_me', role: 'soc_manager' as const, status: 'active', source: 'local' };
    expect(userChangeBlock(me, { role: 'ingest_service' }, 'u_me', [me])).toMatch(/your own account/);
    expect(userChangeBlock({ ...me, id: 'u_x' }, { role: 'ingest_service' }, 'u_me', [me])).toBeNull();
    expect(userChangeBlock({ ...me, id: 'u_x', source: 'oidc' }, { role: 'ingest_service' }, 'u_me', [me])).toMatch(/identity provider/);
  });
  it('a service account holds only ingest:write, so it opens none of the console', () => {
    for (const cap of ['triage', 'readAudit', 'manageUsers', 'portal'] as const) expect(can(['ingest:write'], cap), cap).toBe(false);
  });
});

describe('who gets the console (principalKind)', () => {
  const me = (role: string, permissions: string[], extra: { service_account?: boolean } = {}) => ({ user: { role, ...extra }, permissions });
  it('a service account gets the plain page, from the role, the flag, or a permission list of only ingest:write', () => {
    expect(principalKind(me('ingest_service', ['ingest:write']))).toBe('service');
    expect(principalKind(me('analyst_l1', ['alerts:read'], { service_account: true }))).toBe('service');
    expect(principalKind(me('whatever', ['ingest:write']))).toBe('service');
  });
  it('a principal with no permission at all gets a different, honest page', () => {
    expect(principalKind(me('analyst_l1', []))).toBe('no_access');
  });
  it('every person with a console permission is staff, including the customer portal role', () => {
    for (const role of ['analyst_l1', 'responder_l2', 'soc_manager', 'admin', 'auditor', 'customer_viewer'] as const) {
      expect(principalKind(me(role, permsFor(role) as string[])), role).toBe('staff');
    }
    expect(principalKind(me('analyst_l1', ['ingest:write', 'alerts:read']))).toBe('staff');
  });
  it('is loading until /v1/me answers, never a verdict', () => {
    expect(principalKind(undefined)).toBe('loading');
  });
  it('the service page says what the supervisor asked, and the other page does not claim a service account', () => {
    expect(SERVICE_PAGE_TEXT).toBe('This is a service account. It can only send data to TriagePilot and cannot use the console.');
    expect(NO_ACCESS_PAGE_TEXT).not.toMatch(/service account/);
  });
});

describe('starting a repository scan needs scans:run; reading results does not', () => {
  it('follows the backend role table: auditors read, analysts and up start', () => {
    for (const r of ['analyst_l1', 'responder_l2', 'soc_manager', 'admin'] as const) expect(can(permsFor(r), 'runScans'), r).toBe(true);
    for (const r of ['auditor', 'customer_viewer', 'ingest_service'] as const) expect(can(permsFor(r), 'runScans'), r).toBe(false);
    expect(denyReason.runScans).toMatch(/read scan results/);
  });
});
