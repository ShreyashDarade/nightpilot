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
  | 'manageAi'
  // Phase 4 (api.md "Phase 4")
  | 'manageUsers'
  | 'manageRules'
  | 'promoteRules'
  | 'viewNotifications'
  | 'manageNotifications'
  | 'portal'
  // gap-closure batch (api.md Phase 4, "Roles for routes added in the gap-closure batch")
  | 'readTasks'
  | 'editTasks'
  | 'readTickets'
  | 'readTicketDeliveries'
  | 'retryTicketDeliveries'
  | 'manageDeadLetters';

const P2_L1: Capability[] = ['runHunt', 'exportReport'];
const P2_L2: Capability[] = [...P2_L1, 'writeHunt', 'generateReport'];
const P2_MGR: Capability[] = [...P2_L2, 'manageSchedules', 'viewAi', 'testAi'];

const matrix: Record<Role, Capability[]> = {
  analyst_l1: ['triage', 'investigate', 'createCase', 'ackPage', ...P2_L1, 'readTasks', 'editTasks', 'readTickets'],
  responder_l2: ['triage', 'investigate', 'createCase', 'proposeAction', 'ackPage', ...P2_L2, 'manageRules', 'readTasks', 'editTasks', 'readTickets'],
  soc_manager: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys', ...P2_MGR, 'manageRules', 'promoteRules', 'viewNotifications', 'readTasks', 'editTasks', 'readTickets', 'readTicketDeliveries', 'retryTicketDeliveries'],
  admin: ['triage', 'investigate', 'createCase', 'proposeAction', 'approve', 'readAudit', 'manageConnectors', 'ackPage', 'manageDecoys', 'manageIdentities', 'killSwitch', ...P2_MGR, 'manageAi', 'manageUsers', 'manageRules', 'promoteRules', 'viewNotifications', 'manageNotifications', 'readTasks', 'editTasks', 'readTickets', 'readTicketDeliveries', 'retryTicketDeliveries', 'manageDeadLetters'],
  // Auditor: read-only everywhere; may read and export reports.
  auditor: ['readAudit', 'exportReport', 'readTasks', 'readTickets', 'readTicketDeliveries'],
  // MSSP customer stakeholder: the read-only portal only.
  customer_viewer: ['portal', 'exportReport'],
};

export const can = (role: Role | undefined, cap: Capability): boolean => !!role && matrix[role].includes(cap);

export const roleLabel: Record<Role, string> = {
  analyst_l1: 'SOC Analyst · L1',
  responder_l2: 'Responder · L2',
  soc_manager: 'SOC Manager',
  admin: 'Administrator',
  auditor: 'Auditor (read-only)',
  customer_viewer: 'Customer (portal)',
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
  manageUsers: 'User, SCIM, retention, export and audit-sink administration needs the admin role.',
  manageRules: 'Importing and testing detection rules needs the L2 responder role or higher.',
  promoteRules: 'Promoting a rule to production needs the SOC manager or admin role.',
  viewNotifications: 'Notification channels are visible to SOC managers and admins.',
  manageNotifications: 'Changing notification channels needs the admin role.',
  portal: 'The customer portal is for customer accounts.',
  readTasks: 'Case tasks are for SOC staff and auditors.',
  editTasks: 'Creating, assigning and completing tasks needs the L1 analyst role or higher.',
  readTickets: 'Linked tickets are for SOC staff and auditors.',
  readTicketDeliveries: 'Ticket deliveries are visible to SOC managers, admins and auditors.',
  retryTicketDeliveries: 'Retrying a ticket delivery needs the SOC manager or admin role.',
  manageDeadLetters: 'Dead letters hold raw payloads, so only administrators can see or replay them.',
};

/**
 * Users & roles guard (api.md "Users and roles"): an admin can't demote or disable themselves, and the last
 * active admin can't be demoted or disabled. Returns the reason, or null when the change is allowed.
 */
export const IDP_MANAGED_REASON = 'Role is managed by your identity provider. Change the group there; disabling here is still possible.';

export function userChangeBlock(
  target: { id: string; role: Role; status: string; source?: string },
  change: { role?: Role; status?: 'active' | 'disabled' },
  me: string | undefined,
  users: { id: string; role: Role; status: string }[],
): string | null {
  const demotes = change.role !== undefined && target.role === 'admin' && change.role !== 'admin';
  const disables = change.status === 'disabled' && target.status !== 'disabled';
  // oidc/scim users: the IdP owns the role (status, the emergency disable, stays editable)
  if (change.role !== undefined && change.role !== target.role && (target.source === 'oidc' || target.source === 'scim')) return IDP_MANAGED_REASON;
  if (target.id === me && (demotes || disables)) return demotes ? 'You cannot remove your own admin role. Ask another admin.' : 'You cannot disable your own account.';
  const activeAdmins = users.filter((u) => u.role === 'admin' && u.status === 'active').length;
  if (target.role === 'admin' && target.status === 'active' && (demotes || disables) && activeAdmins <= 1) return 'This is the last active admin. Make someone else an admin first.';
  return null;
}

/** Detection rules: promotion needs passing tests, and the promoter must not be the person who requested it. */
export function promotionBlock(rule: { last_test?: { passed: boolean } | null; promotion?: { requested_by: string } | null; status: string }, me: string | undefined, role: Role | undefined): string | null {
  if (!can(role, 'promoteRules')) return denyReason.promoteRules;
  if (rule.status === 'production') return 'Already in production.';
  if (!rule.last_test?.passed) return 'Tests must pass before promotion.';
  if (rule.promotion && rule.promotion.requested_by === me) return 'Two-person rule: you requested this promotion, so a different reviewer must approve it.';
  return null;
}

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
