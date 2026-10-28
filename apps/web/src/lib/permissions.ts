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
  | 'killSwitch'
  // Phase 2 (api.md "Phase 2"): hunts, reports, schedules
  | 'runHunt'
  | 'writeHunt'
  | 'generateReport'
  | 'exportReport'
  | 'manageSchedules'
  // Phase 3 (api.md "Phase 3"): AI model selection
  | 'viewAi'
  | 'testAi'
  | 'manageAi';

const P2_L1: Capability[] = ['runHunt', 'exportReport'];
const P2_L2: Capability[] = [...P2_L1, 'writeHunt', 'generateReport'];
const P2_MGR: Capability[] = [...P2_L2, 'manageSchedules', 'viewAi', 'testAi'];

const matrix: Record<Role, Capability[]> = {
  analyst_l1: ['triage', 'investigate', 'createCase', 'ackPage', ...P2_L1],
  responder_l2: ['triage', 'investigate', 'createCase', 'proposeAction', 'ackPage', ...P2_L2],
  soc_manager: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys', ...P2_MGR],
  admin: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys', 'manageIdentities', 'killSwitch', ...P2_MGR, 'manageAi'],
  // Auditor: read-only everywhere; may read and export reports.
  auditor: ['readAudit', 'exportReport'],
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
  runHunt: 'Running hunts needs the L1 analyst role or higher.',
  writeHunt: 'Saving or versioning hunts needs the L2 responder role or higher.',
  generateReport: 'Generating reports needs the L2 responder role or higher.',
  exportReport: 'Exporting reports needs the L1 analyst role or higher, or the auditor role.',
  manageSchedules: 'Report schedules are managed by SOC managers and admins.',
  viewAi: 'AI model settings are visible to SOC managers and admins.',
  testAi: 'Testing provider connections needs the SOC manager or admin role.',
  manageAi: 'Only administrators can change AI keys and model settings.',
};

/** Administration → AI models: admin edits; soc_manager reads and can run Test; everyone else doesn't see the page. */
export function aiAccess(role: Role | undefined): { view: boolean; test: boolean; edit: boolean } {
  return { view: can(role, 'viewAi'), test: can(role, 'testAi'), edit: can(role, 'manageAi') };
}

/** Report schedules (api.md "Reports"): managers and admins create, enable/disable and run them; others don't see the controls. */
export function scheduleAccess(role: Role | undefined): { manage: boolean; reason: string | null } {
  const manage = can(role, 'manageSchedules');
  return { manage, reason: manage ? null : denyReason.manageSchedules };
}

export const SOD_REASON = 'Separation of duties: you proposed this action, so a different approver must decide.';

/** Hold-to-approve state for one action request: the proposer can never approve their own request (api.md "Roles"). */
export function approvalBlock(proposedBy: string, userId: string | undefined, role: Role | undefined): { blocked: boolean; selfProposed: boolean; reason: string | null } {
  const selfProposed = !!userId && proposedBy === userId;
  const reason = selfProposed ? SOD_REASON : !can(role, 'approve') ? denyReason.approve : null;
  return { blocked: reason !== null, selfProposed, reason };
}
