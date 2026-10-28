/**
 * Hand-mirrored from packages/schemas/triagepilot_schemas/models.py (schema 1.0.0).
 * Replace with `npm run gen:api` output once the backend serves /openapi.json.
 * Timestamps are UTC ISO-8601 strings.
 */

export type Role = 'analyst_l1' | 'responder_l2' | 'soc_manager' | 'admin' | 'auditor';
export type Priority = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type AlertStatus = 'new' | 'triaging' | 'investigating' | 'escalated' | 'suppressed' | 'closed';
export type Provenance = 'observed' | 'inferred' | 'generated' | 'analyst_confirmed';
export type RunStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'degraded'
  | 'needs_review'
  | 'failed'
  | 'cancelled'
  | 'timed_out';
export type SupportLabel = 'direct' | 'corroborating' | 'contextual';
export type CaseStatus = 'open' | 'in_progress' | 'contained' | 'resolved' | 'closed';
export type ActionType = 'isolate_host' | 'disable_account' | 'block_ip' | 'reset_credentials' | 'create_ticket';
export type ActionStatus =
  | 'pending_approval'
  | 'approved'
  | 'rejected'
  | 'executing'
  | 'executed'
  | 'failed'
  | 'expired'
  | 'rolled_back';
export type RiskLevel = 'low' | 'medium' | 'high';

export interface Tenant {
  id: string;
  name: string;
  parent_id?: string | null;
  region: string;
  status: 'active' | 'suspended';
}

export interface User {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  /** Platform-operator flag on the MSSP-parent admin (Phase 1.5 draft). */
  platform?: boolean;
}

export type EntityKind = 'host' | 'user' | 'ip' | 'domain' | 'process' | 'file_hash' | 'url' | 'cloud_resource';

export interface Entity {
  kind: EntityKind;
  value: string;
  criticality?: number | null;
  labels: string[];
}

export interface NormalizedEvent {
  id: string;
  tenant_id: string;
  raw_event_id: string;
  source: string;
  source_event_id?: string | null;
  event_time: string;
  event_type: string;
  ocsf_class_uid?: number | null;
  severity_native?: string | null;
  title: string;
  entities: Entity[];
  fields: Record<string, unknown>;
  extensions: Record<string, unknown>;
  attack_techniques: string[];
  schema_version: string;
  parser_version: string;
}

export type ScoreComponentName =
  | 'source_severity'
  | 'asset_criticality'
  | 'exploitability'
  | 'threat_intel_confidence'
  | 'behavioral_anomaly'
  | 'exposure_scope'
  | 'identity_risk';

export interface ScoreComponent {
  name: ScoreComponentName;
  weight: number;
  /** 0..100; null = missing input (never treated as 0) */
  value: number | null;
  reason_codes: string[];
  evidence_ids: string[];
}

export interface ScoreResult {
  score: number;
  priority: Priority;
  completeness: number;
  components: ScoreComponent[];
  missing_inputs: string[];
  reason_codes: string[];
  policy_version: string;
  computed_at: string;
}

export interface Evidence {
  id: string;
  tenant_id: string;
  run_id?: string | null;
  case_id?: string | null;
  source_type: 'event' | 'raw_event' | 'intel' | 'asset' | 'identity' | 'vulnerability' | 'runbook' | 'prior_case';
  source_ref: string;
  title: string;
  snippet: string;
  fields: Record<string, unknown>;
  observed_at: string;
  hash: string;
  access_label: string;
  provenance: Provenance;
}

export interface AlertSummary {
  id: string;
  tenant_id: string;
  title: string;
  priority: Priority;
  risk_score: number;
  status: AlertStatus;
  source: string;
  primary_entity?: Entity | null;
  first_seen: string;
  last_seen: string;
  occurrence_count: number;
  owner_id?: string | null;
  case_id?: string | null;
  attack_techniques: string[];
  latest_run_status?: RunStatus | null;
}

export interface AlertDetail extends AlertSummary {
  fingerprint: string;
  score: ScoreResult;
  entities: Entity[];
  event_ids: string[];
  evidence: Evidence[];
  related_alert_ids: string[];
  correlation_reasons: string[];
}

export interface RunStep {
  index: number;
  node: string;
  status: 'running' | 'ok' | 'skipped' | 'failed';
  started_at: string;
  finished_at?: string | null;
  tool?: string | null;
  tool_args: Record<string, unknown>;
  evidence_ids: string[];
  note?: string | null;
}

export type ClaimSupport = SupportLabel | 'unverified';

export interface Claim {
  text: string;
  evidence_ids: string[];
  support: ClaimSupport;
  provenance: Provenance;
}

export interface Hypothesis {
  title: string;
  likelihood: 'likely' | 'possible' | 'unlikely';
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
}

export interface ActionProposal {
  action_type: ActionType;
  target: string;
  rationale: string;
  evidence_ids: string[];
  risk_level: RiskLevel;
  expected_effect: string;
  rollback?: string | null;
}

export interface VerifierReport {
  passed: boolean;
  citation_validity: number;
  claim_support_coverage: number;
  invalid_evidence_ids: string[];
  unsupported_claims: number[];
  policy_violations: string[];
  injection_flags: string[];
}

export type Verdict = 'true_positive' | 'benign_true_positive' | 'false_positive' | 'insufficient_evidence';

export interface InvestigationResult {
  schema_version: string;
  verdict: Verdict;
  confidence: number;
  summary: string;
  claims: Claim[];
  hypotheses: Hypothesis[];
  contradictions: string[];
  unknowns: string[];
  likely_impact?: string | null;
  next_steps: string[];
  proposed_actions: ActionProposal[];
  attack_techniques: string[];
  verifier?: VerifierReport | null;
}

export interface ModelUsage {
  provider: string;
  model: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  latency_ms: number;
  degraded: boolean;
}

export interface InvestigationRunSummary {
  id: string;
  tenant_id: string;
  alert_id: string;
  status: RunStatus;
  template: string;
  created_at: string;
  finished_at?: string | null;
  verdict?: string | null;
  confidence?: number | null;
}

export interface InvestigationRun extends InvestigationRunSummary {
  requested_by: string;
  model_policy: string;
  prompt_version: string;
  retrieval_version: string;
  steps: RunStep[];
  evidence: Evidence[];
  usage: ModelUsage[];
  result?: InvestigationResult | null;
  error?: string | null;
}

export interface CaseEvent {
  id: string;
  case_id: string;
  event_type: string;
  actor: string;
  timestamp: string;
  before?: Record<string, unknown> | null;
  after?: Record<string, unknown> | null;
  body?: string | null;
  reason?: string | null;
}

export interface CaseSummary {
  id: string;
  tenant_id: string;
  title: string;
  severity: Priority;
  status: CaseStatus;
  owner_id?: string | null;
  alert_ids: string[];
  sla_due_at?: string | null;
  created_at: string;
  updated_at: string;
  tags: string[];
}

export interface Case extends CaseSummary {
  timeline: CaseEvent[];
  evidence_ids: string[];
  action_request_ids: string[];
  closure_reason?: string | null;
}

export interface ApprovalRecord {
  approver: string;
  decision: 'approve' | 'reject';
  reason: string;
  at: string;
}

export interface ActionRequest {
  id: string;
  tenant_id: string;
  case_id: string;
  action_type: ActionType;
  target: string;
  rationale: string;
  evidence_ids: string[];
  risk_level: RiskLevel;
  expected_effect: string;
  rollback?: string | null;
  proposed_by: string;
  status: ActionStatus;
  policy_version: string;
  required_approvals: number;
  approvals: ApprovalRecord[];
  expires_at: string;
  executed_at?: string | null;
  result?: Record<string, unknown> | null;
}

export interface CaseCreate {
  title: string;
  severity: Priority;
  alert_ids: string[];
  owner_id?: string | null;
  tags: string[];
}

export interface ActionRequestCreate {
  action_type: ActionType;
  target: string;
  rationale: string;
  evidence_ids: string[];
  risk_level: RiskLevel;
  expected_effect: string;
  rollback?: string | null;
  from_run_id?: string | null;
}

export type ConnectorType = 'wazuh' | 'elastic' | 'webhook' | 'mock_edr' | 'threat_intel';

export interface ConnectorHealth {
  status: 'healthy' | 'degraded' | 'failing' | 'paused';
  last_success_at?: string | null;
  last_error_category?: string | null;
  lag_seconds?: number | null;
  cursor_at?: string | null;
  events_24h: number;
}

export interface Connector {
  id: string;
  tenant_id: string;
  type: ConnectorType;
  name: string;
  secret_ref?: string | null;
  config: Record<string, unknown>;
  config_version: number;
  paused: boolean;
  health: ConnectorHealth;
}

export interface ConnectorCreate {
  type: ConnectorType;
  name: string;
  config: Record<string, unknown>;
  secret?: string | null;
}

export interface TrendPoint {
  t: string;
  value: number;
}

export interface Overview {
  window: string;
  open_alerts_by_priority: Partial<Record<Priority, number>>;
  alerts_trend: TrendPoint[];
  mean_time_to_triage_s: number | null;
  investigations_running: number;
  investigations_completed_24h: number;
  pending_approvals: number;
  open_cases: number;
  sla_breaches: number;
  connector_health: { connector_id: string; name: string; status: string }[];
  model_health: {
    provider: string;
    status: string;
    degraded: boolean;
    p95_latency_ms?: number;
    spend_24h_usd?: number;
  };
  top_techniques: { technique: string; count: number }[];
}

export interface AuditEvent {
  id: string;
  tenant_id: string;
  actor: string;
  action: string;
  resource: string;
  result: 'success' | 'denied' | 'failure';
  timestamp: string;
  correlation_id: string;
  source_ip?: string | null;
  details: Record<string, unknown>;
  prev_hash?: string | null;
  hash: string;
}

export interface SystemHealth {
  api: string;
  db: string;
  queue: string;
  search: string;
  model_gateway: { status: string; provider: string; degraded: boolean };
  /** Not in the draft contract yet: needed so every screen can show the engaged state. Proposed to supervisor. */
  kill_switch?: KillSwitchState;
}

export interface Me {
  user: User;
  tenant: Tenant;
  permissions: string[];
}

export interface LoginResult {
  token: string;
  user: User;
  tenants: Tenant[];
}

export interface AcceptedJob {
  run_id: string;
  status_url: string;
  status: RunStatus;
}

export interface DryRunResult {
  expected_effect: string;
  target_scope: string;
  warnings: string[];
}

export interface Envelope<T> {
  data: T;
  meta: { request_id: string; next_cursor?: string | null };
}

export type FeedbackRating = 'useful' | 'incorrect' | 'incomplete' | 'unsafe';

/* ------------------------------------------------------------------------------------------------
 * Phase 1.5 draft — agentic threats (docs/contracts/api.md "Phase 1.5 draft"). Shapes may change;
 * keep every consumer going through these types so a contract change is a one-file edit.
 * ---------------------------------------------------------------------------------------------- */

export type KillChainStage = 'discovery' | 'escape_attempt' | 'privilege_escalation' | 'defense_evasion';

export interface IncidentSummary {
  id: string;
  title: string;
  priority: Priority;
  score: number;
  stage_reached: KillChainStage;
  stages_seen: KillChainStage[];
  alert_ids: string[];
  entity_count: number;
  first_seen: string;
  last_seen: string;
  paged: boolean;
  forced_by_rule?: string | null;
}

export interface ChainLink {
  stage: KillChainStage;
  alert_id: string;
  technique: string;
  entity: string;
  at: string;
  score_contribution: number;
}

export interface IncidentEdge {
  from: string;
  to: string;
  kind: 'observed' | 'inferred' | 'analyst_confirmed';
}

export interface ScorePoint {
  at: string;
  score: number;
  reason: string;
}

export interface IncidentDetail extends IncidentSummary {
  chain: ChainLink[];
  entities: Entity[];
  edges: IncidentEdge[];
  score_history: ScorePoint[];
}

export interface PageRecord {
  id: string;
  incident_id: string;
  priority: Priority;
  reason: string;
  created_at: string;
  acked_by?: string | null;
  acked_at?: string | null;
  sla_due_at: string;
}

export type DecoyKind = 'credential' | 'api_key' | 'file' | 'answer_key';
export type DecoyStatus = 'armed' | 'tripped' | 'retired';

export interface Decoy {
  id: string;
  kind: DecoyKind;
  name: string;
  placement: string;
  status: DecoyStatus;
  tripped_at?: string | null;
  tripped_by?: string | null;
  alert_id?: string | null;
}

export type AgentIdentityKind = 'ci_token' | 'service_account' | 'ai_agent';

export interface AgentIdentity {
  id: string;
  name: string;
  kind: AgentIdentityKind;
  owner: string;
  declared_purpose: string;
  allowed_scopes: string[];
  last_seen: string | null;
  out_of_scope_events_24h: number;
  status: 'ok' | 'violating' | 'suspended';
}

export interface ScopeViolation {
  at: string;
  action: string;
  resource: string;
  expected_scope: string;
  alert_id: string | null;
}

export interface PlatformAgents {
  active_runs: number;
  denied_tool_calls_24h: number;
  budget_hits_24h: number;
  circuit_breaker: 'closed' | 'open';
  egress_denials_24h: number;
  external_sink: { status: 'healthy' | 'degraded' | 'failing'; last_shipped_at: string | null };
}

export interface KillSwitchState {
  engaged: boolean;
  scope?: 'all' | 'tenant';
  tenant_id?: string | null;
  runs_stopped?: number;
  engaged_by?: string;
  at?: string;
  reason?: string;
}
