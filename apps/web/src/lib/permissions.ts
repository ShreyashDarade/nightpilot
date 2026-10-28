import type { Role } from '@/api/types';

/** UI affordances only — the API enforces every one of these (api.md "Roles"). */
export type Capability =
  | 'triage'
  | 'investigate'
  | 'createCase'
  | 'proposeAction'
  | 'approve'
  | 'readAudit'
  | 'manageConnectors'
  | 'ackPage'
  | 'manageDecoys'
  | 'manageIdentities'
  | 'killSwitch';

const matrix: Record<Role, Capability[]> = {
  analyst_l1: ['triage', 'investigate', 'createCase', 'ackPage'],
  responder_l2: ['triage', 'investigate', 'createCase', 'proposeAction', 'ackPage'],
  soc_manager: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys'],
  admin: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys', 'manageIdentities', 'killSwitch'],
  auditor: ['readAudit'],
};

export const can = (role: Role | undefined, cap: Capability): boolean => !!role && matrix[role].includes(cap);

export const roleLabel: Record<Role, string> = {
  analyst_l1: 'SOC Analyst · L1',
  responder_l2: 'Responder · L2',
  soc_manager: 'SOC Manager',
  admin: 'Administrator',
  auditor: 'Auditor (read-only)',
};

export const denyReason: Record<Capability, string> = {
  triage: 'Your role is read-only.',
  investigate: 'Starting investigations needs the L1 analyst role or higher.',
  createCase: 'Creating cases needs the L1 analyst role or higher.',
  proposeAction: 'Proposing response actions needs the L2 responder role or higher.',
  approve: 'Approving actions needs the SOC manager or admin role.',
  readAudit: 'Audit log access is limited to managers, admins and auditors.',
  manageConnectors: 'Connector changes need the SOC manager or admin role.',
  ackPage: 'Acknowledging pages needs the L1 analyst role or higher.',
  manageDecoys: 'Creating or retiring decoys needs the SOC manager or admin role.',
  manageIdentities: 'Registering agent identities needs the admin role.',
  killSwitch: 'The kill switch is limited to administrators.',
};
