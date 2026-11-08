import { describe, expect, it } from 'vitest';
import type { Role } from '@/api/types';
import { NAV } from '@/app/nav';
import { can } from '@/lib/auth/permissions';
import { permsFor } from '@/test/grants';

/**
 * The capability matrix after the role-permission update, derived from the backend's own role table (src/test/role-permissions.json,
 * pinned to Backend/authz/triagepilot/authz/rbac.py by tests/contract/test_ui_permissions.py). Pure: the live per-role UI checks are
 * e2e/role-gating.spec.ts and e2e/admin-ops.spec.ts.
 */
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
