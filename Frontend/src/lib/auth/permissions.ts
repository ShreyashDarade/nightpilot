import type { Role } from '@/api/types';
import { CAPABILITY_PERMISSION, type Capability } from './capability-map';

export type { Capability };

/**
 * UI affordances only: the API enforces every one of these (api.md "Roles").
 * Access comes from the effective permission list the API returns for the signed-in user (GET /v1/me -> permissions), never
 * from a role name held in the browser. CAPABILITY_PERMISSION (capability-map.ts) says which permissions each capability needs.
 */
export type Grants = readonly string[] | ReadonlySet<string> | undefined;

const has = (g: NonNullable<Grants>, p: string): boolean => (Array.isArray(g) ? g.includes(p) : (g as ReadonlySet<string>).has(p));

export const can = (grants: Grants, cap: Capability): boolean => {
  if (!grants) return false;
  const need = CAPABILITY_PERMISSION[cap];
  return need.allOf.every((p) => has(grants, p)) && !(need.noneOf ?? []).some((p) => has(grants, p));
};

export const roleLabel: Record<Role, string> = {
  analyst_l1: 'SOC Analyst · L1',
  responder_l2: 'Responder · L2',
  soc_manager: 'SOC Manager',
  admin: 'Administrator',
  auditor: 'Auditor (read-only)',
  customer_viewer: 'Customer (portal)',
  ingest_service: 'Service account (sends data only)',
};

/** ingest_service: one permission (ingest:write), no console and no portal. Only an administrator assigns it, to a local account with a password; SSO and SCIM can never grant it. */
export const SERVICE_ROLE: Role = 'ingest_service';
export const SERVICE_PASSWORD_MIN = 12;
export const isServiceAccount = (u: { role: string; service_account?: boolean }): boolean => u.service_account === true || u.role === SERVICE_ROLE;
/** Why the form can't be submitted yet for a service account, or null. A human role never needs a password here. */
export function servicePasswordIssue(role: string, password: string): string | null {
  if (role !== SERVICE_ROLE) return null;
  if (!password) return `A service account needs a password of at least ${SERVICE_PASSWORD_MIN} characters.`;
  if (password.length < SERVICE_PASSWORD_MIN) return `At least ${SERVICE_PASSWORD_MIN} characters (now ${password.length}).`;
  return null;
}
/** What the signed-in principal is, decided only from what GET /v1/me returned. A service account (or a principal with no permission beyond sending data, or none at all) never gets the console. */
export type PrincipalKind = 'loading' | 'staff' | 'service' | 'no_access';
export function principalKind(me: { user: { role: string; service_account?: boolean }; permissions: readonly string[] } | undefined): PrincipalKind {
  if (!me) return 'loading';
  if (isServiceAccount(me.user)) return 'service';
  const others = me.permissions.filter((p) => p !== 'ingest:write');
  if (others.length > 0) return 'staff';
  return me.permissions.includes('ingest:write') ? 'service' : 'no_access';
}
export const SERVICE_PAGE_TEXT = 'This is a service account. It can only send data to TriagePilot and cannot use the console.';
export const NO_ACCESS_PAGE_TEXT = 'This account has no permission to use the console. Ask an administrator of your organisation to give it a role.';
export const SERVICE_ACCOUNT_NOTE = 'Service accounts send data to TriagePilot (events and collector check-ins) and nothing else: they cannot read anything and have no console. Do not give one to a person.';
export const NO_LOCAL_PASSWORD_REASON = 'Only a local account that has a password can become a service account. Create a new service account with a password instead.';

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
  setRuleLicense: 'Setting the licence of a detection rule is limited to administrators.',
  promoteRules: 'Promoting a rule to production needs the SOC manager or admin role (L1 and L2 can create and test rules, not promote them).',
  viewNotifications: 'Notification channels are visible to SOC managers, admins and auditors.',
  manageNotifications: 'Changing notification channels needs the admin role.',
  portal: 'The customer portal is for customer accounts.',
  readTasks: 'Case tasks are for SOC staff and auditors.',
  editTasks: 'Creating, assigning and completing tasks needs the L1 analyst role or higher.',
  readTickets: 'Linked tickets are for SOC staff and auditors.',
  readTicketDeliveries: 'Ticket deliveries are visible to SOC managers, admins and auditors.',
  retryTicketDeliveries: 'Retrying a ticket delivery needs the SOC manager or admin role.',
  manageDeadLetters: 'Dead letters hold raw payloads, so only administrators can see or replay them.',
  readRules: 'Detection rules are for SOC staff and auditors.',
  viewAdminSettings: 'Data and compliance settings are visible to administrators and auditors.',
  readRawEvidence: 'Raw event payloads need the L2 responder role or higher.',
  viewSchedules: 'Report schedules are internal operations: SOC staff and auditors only.',
  manageAdminSettings: 'The security posture review is limited to administrators.',
  manageDetectors: 'Changing detectors, AI agents and notification rules is limited to administrators.',
  manageKnowledge: 'Knowledge documents (runbooks and reference text) are managed by administrators.',
  runScans: 'Starting a repository scan needs the L1 analyst role or higher. Your role can read scan results.',
};

export const READ_ONLY_ADMIN = 'Read-only for your role. Auditors can review these settings; only administrators can change them.';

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
  if (change.role === SERVICE_ROLE && target.role !== SERVICE_ROLE && target.id === me) return 'You cannot turn your own account into a service account: you would lose the console.';
  if (target.id === me && (demotes || disables)) return demotes ? 'You cannot remove your own admin role. Ask another admin.' : 'You cannot disable your own account.';
  const activeAdmins = users.filter((u) => u.role === 'admin' && u.status === 'active').length;
  if (target.role === 'admin' && target.status === 'active' && (demotes || disables) && activeAdmins <= 1) return 'This is the last active admin. Make someone else an admin first.';
  return null;
}

/**
 * Detection rules (api.md "Detection rules"): l2+ create and test; promote is soc_manager/admin only, never by the rule's
 * author, and (two-person) never approved by the person who requested it. Returns the reason, or null when allowed.
 */
export const AUTHOR_REASON = "Promotion is by someone other than the rule's author: ask another SOC manager or admin.";
export function promotionBlock(rule: { last_test?: { passed: boolean } | null; promotion?: { requested_by: string } | null; status: string; created_by?: string | null }, me: string | undefined, grants: Grants): string | null {
  if (!can(grants, 'promoteRules')) return denyReason.promoteRules;
  if (rule.status === 'production') return 'Already in production.';
  if (rule.created_by && rule.created_by === me) return AUTHOR_REASON;
  if (!rule.last_test?.passed) return 'Tests must pass before promotion.';
  if (rule.promotion && rule.promotion.requested_by === me) return 'Two-person rule: you requested this promotion, so a different reviewer must approve it.';
  return null;
}

/** Administration → AI models: admin edits; soc_manager reads and can run Test; everyone else doesn't see the page. */
export function aiAccess(grants: Grants): { view: boolean; test: boolean; edit: boolean } {
  return { view: can(grants, 'viewAi'), test: can(grants, 'testAi'), edit: can(grants, 'manageAi') };
}

/** Report schedules (api.md "Reports"): managers and admins create, enable/disable and run them; others don't see the controls. */
export function scheduleAccess(grants: Grants): { manage: boolean; reason: string | null } {
  const manage = can(grants, 'manageSchedules');
  return { manage, reason: manage ? null : denyReason.manageSchedules };
}

export const SOD_REASON = 'Separation of duties: you proposed this action, so a different approver must decide.';

/** Hold-to-approve state for one action request: the proposer can never approve their own request (api.md "Roles"). */
export function approvalBlock(proposedBy: string, userId: string | undefined, grants: Grants): { blocked: boolean; selfProposed: boolean; reason: string | null } {
  const selfProposed = !!userId && proposedBy === userId;
  const reason = selfProposed ? SOD_REASON : !can(grants, 'approve') ? denyReason.approve : null;
  return { blocked: reason !== null, selfProposed, reason };
}
