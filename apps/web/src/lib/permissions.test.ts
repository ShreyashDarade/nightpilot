import { describe, expect, it } from 'vitest';
import { SOD_REASON, approvalBlock, can, scheduleAccess } from './permissions';

describe('role capabilities mirror api.md', () => {
  it('L1 can investigate and ack pages but not propose or approve', () => {
    expect(can('analyst_l1', 'investigate')).toBe(true);
    expect(can('analyst_l1', 'ackPage')).toBe(true);
    expect(can('analyst_l1', 'proposeAction')).toBe(false);
    expect(can('analyst_l1', 'approve')).toBe(false);
  });
  it('L2 can propose but not approve', () => {
    expect(can('responder_l2', 'proposeAction')).toBe(true);
    expect(can('responder_l2', 'approve')).toBe(false);
  });
  it('only manager/admin approve; only admin uses the kill switch or registers identities', () => {
    expect(can('soc_manager', 'approve')).toBe(true);
    expect(can('soc_manager', 'killSwitch')).toBe(false);
    expect(can('admin', 'killSwitch')).toBe(true);
    expect(can('admin', 'manageIdentities')).toBe(true);
    expect(can('soc_manager', 'manageIdentities')).toBe(false);
    expect(can('soc_manager', 'manageDecoys')).toBe(true);
  });
  it('auditor is read-only but can read audit', () => {
    expect(can('auditor', 'readAudit')).toBe(true);
    expect(can('auditor', 'triage')).toBe(false);
    expect(can('auditor', 'ackPage')).toBe(false);
  });
  it('is false without a role', () => {
    expect(can(undefined, 'triage')).toBe(false);
  });
});

describe('Phase 2 role gates (api.md "Phase 2")', () => {
  it('hunts: L1+ run, L2+ save/version, auditor read-only', () => {
    expect(can('analyst_l1', 'runHunt')).toBe(true);
    expect(can('analyst_l1', 'writeHunt')).toBe(false);
    expect(can('responder_l2', 'writeHunt')).toBe(true);
    expect(can('auditor', 'runHunt')).toBe(false);
    expect(can('auditor', 'writeHunt')).toBe(false);
  });
  it('reports: L2+ generate, auditor exports but cannot generate', () => {
    expect(can('analyst_l1', 'generateReport')).toBe(false);
    expect(can('responder_l2', 'generateReport')).toBe(true);
    expect(can('auditor', 'exportReport')).toBe(true);
    expect(can('auditor', 'generateReport')).toBe(false);
  });
  it('schedules are managed only by soc_manager and admin', () => {
    expect(scheduleAccess('soc_manager')).toEqual({ manage: true, reason: null });
    expect(scheduleAccess('admin').manage).toBe(true);
    (['analyst_l1', 'responder_l2', 'auditor'] as const).forEach((r) => {
      const a = scheduleAccess(r);
      expect(a.manage).toBe(false);
      expect(a.reason).toMatch(/SOC managers and admins/);
    });
    expect(scheduleAccess(undefined).manage).toBe(false);
  });
});

describe('hold-to-approve separation of duties', () => {
  it('blocks the proposer even when they hold an approver role', () => {
    const g = approvalBlock('usr_mgr', 'usr_mgr', 'soc_manager');
    expect(g).toEqual({ blocked: true, selfProposed: true, reason: SOD_REASON });
  });
  it('lets a different manager approve', () => {
    expect(approvalBlock('usr_l2', 'usr_mgr', 'soc_manager')).toEqual({ blocked: false, selfProposed: false, reason: null });
  });
  it('blocks non-approver roles with the role reason, not the SoD reason', () => {
    const g = approvalBlock('usr_l1', 'usr_l2', 'responder_l2');
    expect(g.blocked).toBe(true);
    expect(g.selfProposed).toBe(false);
    expect(g.reason).toMatch(/SOC manager or admin/);
  });
  it('treats an unknown user as blocked (no session yet)', () => {
    expect(approvalBlock('usr_l2', undefined, undefined).blocked).toBe(true);
  });
});
