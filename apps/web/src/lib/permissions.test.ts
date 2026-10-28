import { describe, expect, it } from 'vitest';
import { can } from './permissions';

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
