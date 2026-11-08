/**
 * What each console capability needs from the API's effective permission list (GET /v1/me -> permissions).
 * The console never decides access from a role name: `can()` asks whether the API says the signed-in user holds these
 * permissions. Every entry names the permission the corresponding backend route requires (Backend/authz/triagepilot/authz/rbac.py,
 * ctx.require(...) in Backend/api/triagepilot_api/routes). tests/contract/test_ui_permissions.py checks, on every run, that
 * each capability is mapped, each permission string exists in the backend, and each one is enforced by at least one route.
 *
 * Keep the table a plain literal, one entry per line: the contract test parses it.
 */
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
  | 'setRuleLicense'
  | 'viewNotifications'
  | 'manageNotifications'
  | 'portal'
  // gap-closure batch (api.md Phase 4, "Roles for routes added in the gap-closure batch")
  | 'readTasks'
  | 'editTasks'
  | 'readTickets'
  | 'readTicketDeliveries'
  | 'retryTicketDeliveries'
  | 'manageDeadLetters'
  // role-permission update: rules reads, read-only admin settings, raw evidence, schedules
  | 'readRules'
  | 'viewAdminSettings'
  | 'readRawEvidence'
  | 'viewSchedules'
  // security posture (admin:settings) and the runbook / reference text the investigation search retrieves (knowledge:manage)
  | 'manageAdminSettings'
  | 'manageDetectors'
  | 'manageKnowledge'
  // starting a repository scan (scans:run); reading scan results stays protection:read
  | 'runScans';

/** allOf: every permission is needed. noneOf: the user must hold none of these (the customer portal has no alerts:read). */
export interface Requirement {
  allOf: string[];
  noneOf?: string[];
}

export const CAPABILITY_PERMISSION: Record<Capability, Requirement> = {
  triage: { allOf: ['alerts:update'] },
  investigate: { allOf: ['investigations:start'] },
  createCase: { allOf: ['cases:create'] },
  proposeAction: { allOf: ['actions:propose'] },
  approve: { allOf: ['actions:approve'] },
  readAudit: { allOf: ['audit:read'] },
  manageConnectors: { allOf: ['connectors:manage'] },
  ackPage: { allOf: ['pages:ack'] },
  manageDecoys: { allOf: ['decoys:manage'] },
  manageIdentities: { allOf: ['agent_identities:manage'] },
  killSwitch: { allOf: ['kill_switch:tenant'] },
  runHunt: { allOf: ['hunts:run'] },
  writeHunt: { allOf: ['hunts:write'] },
  generateReport: { allOf: ['reports:generate'] },
  exportReport: { allOf: ['reports:read'] },
  manageSchedules: { allOf: ['report_schedules:manage'] },
  viewAi: { allOf: ['ai:read'] },
  testAi: { allOf: ['ai:test'] },
  manageAi: { allOf: ['ai:manage'] },
  manageUsers: { allOf: ['users:manage'] },
  manageRules: { allOf: ['rules:manage'] },
  promoteRules: { allOf: ['rules:promote'] },
  setRuleLicense: { allOf: ['admin:settings'] },
  viewNotifications: { allOf: ['notifications:read'] },
  manageNotifications: { allOf: ['notifications:manage'] },
  portal: { allOf: ['reports:read'], noneOf: ['alerts:read'] },
  readTasks: { allOf: ['alerts:read'] },
  editTasks: { allOf: ['cases:update'] },
  readTickets: { allOf: ['cases:read', 'connectors:read'] },
  readTicketDeliveries: { allOf: ['notifications:read'] },
  retryTicketDeliveries: { allOf: ['actions:approve'] },
  manageDeadLetters: { allOf: ['admin:settings'] },
  readRules: { allOf: ['rules:read'] },
  viewAdminSettings: { allOf: ['admin:settings:read'] },
  readRawEvidence: { allOf: ['evidence:read_raw'] },
  viewSchedules: { allOf: ['alerts:read'] },
  manageAdminSettings: { allOf: ['admin:settings'] },
  manageDetectors: { allOf: ['admin:settings'] },
  manageKnowledge: { allOf: ['knowledge:manage'] },
  runScans: { allOf: ['scans:run'] },
};
