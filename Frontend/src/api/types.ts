/**
 * Hand-mirrored from Backend/schemas/triagepilot_schemas/models.py (schema 1.0.0).
 * Replace with `npm run gen:api` output once the backend serves /openapi.json.
 * Timestamps are UTC ISO-8601 strings.
 */

/** customer_viewer (Phase 4): MSSP customer stakeholder, read-only portal at /portal. */
export type Role = 'analyst_l1' | 'responder_l2' | 'soc_manager' | 'admin' | 'auditor' | 'customer_viewer' | 'ingest_service';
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
export type ActionType = 'isolate_host' | 'disable_account' | 'block_ip' | 'reset_credentials' | 'create_ticket' | 'release_host';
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
  /** set by the API for an ingest_service principal; the role and the permission list say the same */
  service_account?: boolean;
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

/** A technique id as the sensor reported it, resolved against the loaded ATT&CK release (read time; stored ids are never rewritten). */
export interface TechniqueRef {
  requested_id: string;
  current_id?: string | null;
  /** unavailable: the ATT&CK dataset could not be read, so the id was not checked; unknown ids are kept as given */
  status: 'current' | 'revoked' | 'deprecated' | 'unknown' | 'unavailable';
  name?: string | null;
  tactics: string[];
}

/** Set on an alert raised by one of the tenant's own production rules (the rule runtime); null or absent for alerts that come from a SIEM source. */
export interface AlertDetection {
  kind: 'sigma';
  source: 'triagepilot_rule';
  /** The tenant's rule row id (GET /v1/rules/{id}); sigma_id is the Sigma UUID. */
  rule_id: string;
  sigma_id: string;
  rule_version: number;
  rule_title: string;
  level: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  runtime_version: string;
  /** The rule's own author text (Sigma Detection Rule License 1.1 asks that an alert based on a rule keeps it); null when the rule names none. */
  rule_author?: string | null;
  /** The licence the rule itself states, e.g. "DRL 1.1"; null when it states none (the SigmaHQ files as shipped do not). */
  rule_license?: string | null;
}

/** Set on an alert raised by one of TriagePilot's threat detectors (the detectors subsystem); `detection` stays rule-only. */
export interface AlertDetectorRef {
  detector_id: string;
  detector_version: string;
  category: 'intrusion' | 'implant' | 'supply_chain' | 'ai_agent';
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  explanation: string;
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
  technique_refs?: TechniqueRef[];
  detection?: AlertDetection | null;
  detector?: AlertDetectorRef | null;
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
  /** null = price unknown ("unmetered"); 0 only for genuinely free calls */
  cost_usd: number | null;
  latency_ms: number;
  degraded: boolean;
  /** sanitized fallback/downgrade reason, e.g. "openai:rate_limit" or "allow_hosted_off" */
  reason?: string | null;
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
  /** Phase 3: which provider/model the run resolved to, and why (InvestigationRun.ai_selection). */
  ai_selection?: AISelection | null;
}

export interface AISelection {
  provider: AIProviderId | string;
  model?: string | null;
  hosted?: boolean;
  /** what the purpose asked for; differs from `provider` when it resolved to deterministic */
  requested_provider?: AIProviderId | string | null;
  /** reason code, e.g. allow_hosted_off, key_missing, provider_deterministic, "anthropic:timeout" */
  reason?: string | null;
  settings_version?: number | null;
  /** true when a hosted call failed and the deterministic fallback did the work (never for a deliberate deterministic choice) */
  degraded?: boolean | null;
  /** false when some calls had an unknown price, so the total cost is a lower bound */
  cost_complete?: boolean | null;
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
  /** display name / role of the proposer in this tenant (null when unknown, e.g. a deleted user or "system") */
  proposed_by_name?: string | null;
  proposed_by_role?: string | null;
  status: ActionStatus;
  policy_version: string;
  required_approvals: number;
  approvals: ApprovalRecord[];
  expires_at: string;
  executed_at?: string | null;
  result?: Record<string, unknown> | null;
  /** release_host: the executed isolate_host action it releases */
  parent_action_id?: string | null;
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
  /** release_host only: the executed isolate_host action to release */
  parent_action_id?: string | null;
}

export type ConnectorType = 'wazuh' | 'elastic' | 'webhook' | 'webhook_action' | 'wazuh_response' | 'threat_intel' | 'jira' | 'servicenow';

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
  /** wazuh_response: the second stored credential (the indexer password); only the fact, never the value */
  has_indexer_secret?: boolean;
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
  /** "pending": stored but not yet linked into the tamper-evident chain (a background chainer links it within a few seconds). */
  chain_status: 'chained' | 'pending';
  /** null while pending */
  prev_hash?: string | null;
  /** null while pending */
  hash: string | null;
}

export interface SystemHealth {
  api: string;
  db: string;
  queue: string;
  search: string;
  model_gateway: {
    status: string;
    provider: string;
    degraded: boolean;
    /** Phase 3: this tenant's resolved provider per purpose (api.md "Runs"). Shape not pinned in the contract yet. */
    purposes?: Partial<Record<AIPurpose, { provider: AIProviderId | string; model?: string | null; reason?: string | null }>>;
  };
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
  template?: string;
  budget?: Record<string, unknown> | null;
}

export interface DryRunResult {
  expected_effect: string;
  target_scope: string;
  warnings: string[];
}

export interface Envelope<T> {
  data: T;
  meta: { request_id: string; next_cursor?: string | null; warnings?: string[] };
}

export type FeedbackRating = 'useful' | 'incorrect' | 'incomplete' | 'unsafe';

/* ------------------------------------------------------------------------------------------------
 * Phase 1.5 draft — agentic threats (docs/contracts/api.md "Phase 1.5 draft"). Shapes may change;
 * keep every consumer going through these types so a contract change is a one-file edit.
 * ---------------------------------------------------------------------------------------------- */

/** ChainStageName in Backend/schemas: agentic stages plus the ATT&CK-style ones the real API uses. */
export type KillChainStage =
  | 'discovery'
  | 'initial_access'
  | 'execution'
  | 'persistence'
  | 'credential_access'
  | 'escape_attempt'
  | 'privilege_escalation'
  | 'lateral_movement'
  | 'defense_evasion'
  | 'stealth'
  | 'defense_impairment'
  | 'collection'
  | 'exfiltration'
  | 'impact'
  | 'decoy_access';

export interface IncidentSummary {
  id: string;
  title: string;
  priority: Priority;
  score: number;
  /** null when no stage could be assigned (real API) */
  stage_reached: KillChainStage | null;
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
  technique: string | null;
  entity: string | null;
  at: string;
  score_contribution: number;
}

export interface IncidentEdge {
  from: string;
  to: string;
  kind: 'observed' | 'inferred' | 'analyst_confirmed';
  /** why the backend linked the two (real API) */
  reason?: string | null;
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
  /** Latest IncidentScore (api.md "Phase 1.5"); shape in Backend/schemas. */
  score_detail?: Record<string, unknown> | null;
}

export interface PageRecord {
  id: string;
  incident_id: string;
  priority: Priority;
  reason: string;
  created_at: string;
  acked_by?: string | null;
  acked_at?: string | null;
  /** what the person who acknowledged wrote (optional); the API returns it once it carries ack_note */
  ack_note?: string | null;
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
  marker?: string | null;
}

export type AgentIdentityKind = 'ci_token' | 'service_account' | 'ai_agent';

export interface AgentIdentity {
  id: string;
  name: string;
  kind: AgentIdentityKind;
  owner: string;
  declared_purpose: string;
  allowed_scopes: string[];
  aliases?: string[];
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
  kill_switch?: KillSwitchState;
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

/* ------------------------------------------------------------------------------------------------
 * Phase 2: threat hunting, intelligence, reports (docs/contracts/api.md "Phase 2"). Mirrors the
 * "threat hunting", "intelligence" and "reports" sections of Backend/schemas models.py.
 * ---------------------------------------------------------------------------------------------- */

export type HuntGroupBy = 'none' | 'host' | 'user' | 'ip' | 'technique' | 'event_type';

export interface HuntFilters {
  event_type?: string | null;
  source?: string | null;
  /** ATT&CK id prefix match, e.g. "T1059" */
  technique?: string | null;
  host?: string | null;
  user?: string | null;
  ip?: string | null;
  /** any entity value, exact match */
  entity?: string | null;
}

/** Structured filters are the scope; `text` only narrows within them (never an authorization filter). */
export interface HuntQuery {
  filters: HuntFilters;
  text?: string | null;
  window_from: string;
  window_to: string;
  group_by: HuntGroupBy;
  /** 1..500 */
  limit: number;
}

export interface HuntParam {
  /** referenced as {{name}} in filter values or text */
  name: string;
  description: string;
  default?: string | null;
}

export interface SavedHunt {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  query: HuntQuery;
  /** e.g. "24h", "7d"; overrides window_from/window_to on execute */
  window_relative?: string | null;
  params: HuntParam[];
  techniques: string[];
  version: number;
  created_by: string;
  updated_at: string;
  shared: boolean;
}

export interface HuntVersion {
  version: number;
  updated_at: string;
  updated_by: string;
}

export interface SavedHuntDetail extends SavedHunt {
  versions: HuntVersion[];
}

export interface SavedHuntCreate {
  name: string;
  description: string;
  query: HuntQuery;
  window_relative?: string | null;
  params: HuntParam[];
  techniques: string[];
  shared: boolean;
}

export interface HuntGroup {
  key: string;
  count: number;
  first_seen: string;
  last_seen: string;
}

/** Reproducible record of one run: saved query + version + resolved query + window + time (FR-018). */
export interface HuntExecution {
  id: string;
  tenant_id: string;
  hunt_id?: string | null;
  hunt_version?: number | null;
  /** fully resolved (params substituted, relative window applied) */
  query: HuntQuery;
  query_fingerprint: string;
  executed_by: string;
  executed_at: string;
  total: number;
  truncated: boolean;
  duration_ms: number;
  rows_scanned: number;
  groups: HuntGroup[];
  event_ids: string[];
  related_alert_ids: string[];
  /** event id -> alert ids it belongs to (per-row links; decided 2026-10-28) */
  event_alert_ids?: Record<string, string[]>;
}

export interface HuntResult extends HuntExecution {
  events: NormalizedEvent[];
}

/** Suggested hunt from the AI plane. A proposal only: never auto-run. */
export interface HuntSuggestion {
  title: string;
  rationale: string;
  query: HuntQuery;
  techniques: string[];
  based_on: string[];
  provenance: Provenance;
}

export type IntelType = 'ip' | 'domain' | 'url' | 'file_hash' | 'cve' | 'technique';
export type Tlp = 'clear' | 'green' | 'amber' | 'red';

export interface IntelObservation {
  indicator: string;
  type: IntelType;
  source: string;
  confidence: number;
  first_seen?: string | null;
  last_seen?: string | null;
  expiry?: string | null;
  tlp: Tlp;
  summary?: string | null;
  license_ref?: string | null;
}

export type IntelVerdict = 'known_malicious' | 'suspicious' | 'no_intel' | 'allowlisted';

export interface IntelLookup {
  indicator: string;
  type: IntelType | 'unknown';
  observations: IntelObservation[];
  /** display aid, not proof */
  verdict: IntelVerdict;
  sightings_alert_ids: string[];
  sightings_event_count: number;
  /** true when the API stopped at its window (the most recent 5,000 events): the count is then "at least" and first_sighted is the oldest of that window */
  sightings_truncated?: boolean;
  first_sighted?: string | null;
  last_sighted?: string | null;
  sources_checked: string[];
  cached: boolean;
}

export interface TechniqueStat {
  technique: string;
  name: string;
  tactics: string[];
  description: string;
  alert_count: number;
  open_alert_count: number;
  last_seen?: string | null;
  url?: string | null;
}

export interface TechniqueDetail extends TechniqueStat {
  alerts: AlertSummary[];
}

export interface AssetRecord {
  id: string;
  tenant_id: string;
  kind: 'host' | 'user' | 'cloud_resource';
  value: string;
  criticality?: number | null;
  labels: string[];
  owner?: string | null;
  source: string;
  updated_at: string;
  open_alert_count: number;
  open_vulnerability_count: number;
}

export type ExploitedStatus = 'known_exploited' | 'poc_available' | 'none_known';
export type PatchState = 'unpatched' | 'patch_available' | 'patched' | 'mitigated';

export interface VulnerabilityRecord {
  id: string;
  tenant_id: string;
  cve_id: string;
  asset_id: string;
  asset_value: string;
  cvss?: number | null;
  exploited_status: ExploitedStatus;
  patch_state: PatchState;
  observed_at: string;
  summary: string;
}

export interface AssetDetail extends AssetRecord {
  alerts: AlertSummary[];
  vulnerabilities: VulnerabilityRecord[];
}

export type ReportType = 'soc_metrics' | 'incident' | 'executive';

export interface ReportParams {
  window_from: string;
  window_to: string;
  /** IANA name; buckets and display only, storage stays UTC */
  timezone: string;
  /** required for "incident" */
  case_id?: string | null;
  include_ai_summary: boolean;
}

export interface MetricSeriesPoint {
  /** YYYY-MM-DD in the report timezone */
  day: string;
  alerts: number;
  closed: number;
  investigations: number;
}

export interface SocMetrics {
  window_from: string;
  window_to: string;
  timezone: string;
  alerts_ingested: number;
  alerts_by_priority: Partial<Record<Priority, number>>;
  alerts_by_status: Partial<Record<AlertStatus, number>>;
  dispositions: Record<string, number>;
  time_to_triage_p50_s: number | null;
  time_to_triage_p90_s: number | null;
  time_to_close_p50_s: number | null;
  investigations_total: number;
  investigations_by_status: Partial<Record<RunStatus, number>>;
  citation_validity_avg: number | null;
  ai_cost_usd: number;
  /** hosted calls whose price is unknown (excluded from ai_cost_usd) */
  ai_unmetered_calls?: number;
  actions_by_status: Partial<Record<ActionStatus, number>>;
  cases_opened: number;
  cases_closed: number;
  sla_breaches: number;
  pages_sent: number;
  top_techniques: TechniqueStat[];
  series: MetricSeriesPoint[];
}

export type ReportSectionKind = 'metrics' | 'table' | 'timeline' | 'narrative' | 'evidence';

export interface ReportSection {
  title: string;
  kind: ReportSectionKind;
  /** markdown for narrative sections */
  body: string;
  data: Record<string, unknown>;
  /** narrative from the AI plane is "generated" */
  provenance: Provenance;
  evidence_ids: string[];
}

export type ReportStatus = 'generating' | 'ready' | 'failed';

export interface ReportSummary {
  id: string;
  tenant_id: string;
  type: ReportType;
  title: string;
  params: ReportParams;
  status: ReportStatus;
  created_by: string;
  created_at: string;
  schedule_id?: string | null;
  /** sha256 over the canonical report JSON */
  content_hash?: string | null;
}

export interface Report extends ReportSummary {
  metrics?: SocMetrics | null;
  sections: ReportSection[];
  /** generated; every factual sentence cites evidence ids or metric keys */
  ai_summary?: string | null;
  ai_summary_verifier?: VerifierReport | null;
  /**
   * Exact flattened facts the narrator was given, keyed as cited (e.g. "metrics.time_to_close_p50_days").
   * Citation chips resolve against this first; older reports may not have it.
   */
  narrator_facts?: Record<string, unknown>;
  error?: string | null;
  /** The narration model actually used (Phase 3). Absent on older reports. */
  ai_selection?: AISelection | null;
}

export interface ReportCreate {
  type: ReportType;
  title?: string;
  params: ReportParams;
}

export interface ReportAccepted {
  report_id: string;
  status_url: string;
  status: ReportStatus;
}

export type ScheduleFrequency = 'daily' | 'weekly' | 'monthly';
export type ScheduleWindow = '24h' | '7d' | '30d';

export interface ReportSchedule {
  id: string;
  tenant_id: string;
  /** incident reports cannot be scheduled (422) */
  type: ReportType;
  title: string;
  frequency: ScheduleFrequency;
  window: ScheduleWindow;
  timezone: string;
  /** stored for delivery integrations; Phase 1 does not send email */
  recipients: string[];
  enabled: boolean;
  next_run_at: string;
  last_run_at?: string | null;
  last_report_id?: string | null;
  created_by: string;
}

export interface ReportScheduleCreate {
  type: Exclude<ReportType, 'incident'>;
  title: string;
  frequency: ScheduleFrequency;
  window: ScheduleWindow;
  timezone: string;
  recipients: string[];
}

/* ------------------------------------------------------------------------------------------------
 * Phase 3: AI model selection with the tenant's own keys (docs/contracts/api.md "Phase 3").
 * Mirrors "AI model selection" in Backend/schemas models.py. Key material is never returned.
 * ---------------------------------------------------------------------------------------------- */

export type AIProviderId = 'anthropic' | 'openai' | 'mistral' | 'moonshot' | 'ollama' | 'deterministic';
export type AIPurpose = 'investigation' | 'report_narration' | 'hunt_ranking';
export type AIProviderStatus = 'not_configured' | 'untested' | 'ok' | 'auth_failed' | 'unreachable' | 'rate_limited' | 'disabled';

export interface AIModelInfo {
  /** provider's model id, exactly as the provider API expects it */
  id: string;
  display_name: string;
  context_window?: number | null;
  /** null = unknown; cost then shows "unmetered" */
  input_usd_per_mtok?: number | null;
  output_usd_per_mtok?: number | null;
  supports_json: boolean;
  recommended_for: AIPurpose[];
  /** live-listed with the tenant's key vs bundled default */
  source: 'provider_api' | 'catalog';
}

export interface AIProviderInfo {
  id: AIProviderId;
  name: string;
  /** false for ollama/deterministic */
  hosted: boolean;
  /** egress host the gateway will contact; null for deterministic */
  api_host: string | null;
  key_required: boolean;
  key_configured: boolean;
  key_last4?: string | null;
  key_set_by?: string | null;
  key_set_at?: string | null;
  status: AIProviderStatus;
  last_tested_at?: string | null;
  last_test_latency_ms?: number | null;
  /** sanitized, never raw provider text */
  last_error_category?: string | null;
  /** capabilities the backend couldn't confirm, e.g. ["prices", "json_mode"] (Moonshot); optional until in the schema */
  unconfirmed?: string[];
}

export interface AIProviderTestResult {
  provider: AIProviderId;
  ok: boolean;
  latency_ms?: number | null;
  status: 'ok' | 'auth_failed' | 'unreachable' | 'rate_limited' | 'bad_response';
  models_found: number;
  error_category?: string | null;
  tested_at: string;
}

export interface AIPurposeSetting {
  provider: AIProviderId;
  /** must be a model id of that provider; ignored for deterministic */
  model: string;
  /** 64..32000 */
  max_output_tokens: number;
  /** 5..120 */
  timeout_s: number;
}

export interface AISettings {
  tenant_id: string;
  /** master switch; false = no hosted call regardless of purposes */
  allow_hosted: boolean;
  purposes: Record<AIPurpose, AIPurposeSetting>;
  fallback_to_deterministic: boolean;
  /** 0..20 */
  max_cost_per_run_usd: number;
  monthly_budget_usd?: number | null;
  redact_before_hosted: boolean;
  /** only moonshot: "global" (api.moonshot.ai) | "cn" (api.moonshot.cn) is meaningful today */
  provider_regions?: Partial<Record<AIProviderId, string>>;
  /** default true: replace hosts, users, IPs, domains and hashes with typed tokens before any hosted call */
  pseudonymize_entities?: boolean;
  /** read-only (true for now): AI verdicts are suggestions; an analyst disposition is required */
  ai_verdicts_advisory?: boolean;
  version: number;
  updated_by: string;
  updated_at: string;
}

/** GET /v1/ai/settings meta.recommended: per-purpose limits and per-provider default model ids. */
export interface AIRecommended {
  purposes?: Partial<Record<AIPurpose, { max_output_tokens?: number; timeout_s?: number }>>;
  models?: Partial<Record<AIProviderId, Partial<Record<AIPurpose, string>>>>;
}

/** PUT /v1/ai/settings body: AISettings without server-owned fields (version goes in If-Match). */
export type AISettingsUpdate = Omit<AISettings, 'tenant_id' | 'version' | 'updated_by' | 'updated_at' | 'ai_verdicts_advisory'>;

export interface AIUsageProvider {
  calls: number;
  /** calls whose model price is unknown (their cost is not in cost_usd) */
  unmetered_calls: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  errors: number;
  fallbacks: number;
}

export interface AIUsageSummary {
  window_from: string;
  window_to: string;
  /** provider -> metrics */
  by_provider: Record<string, Partial<AIUsageProvider>>;
  month_to_date_cost_usd: number;
  monthly_budget_usd?: number | null;
}

/* ------------------------------------------------------------------------------------------------
 * Phase 4: production auth, administration, integrations (docs/contracts/api.md "Phase 4").
 * The backend's Pydantic models aren't in Backend/schemas; shapes follow the contract text.
 * ---------------------------------------------------------------------------------------------- */

export interface OidcConfig {
  enabled: boolean;
  issuer: string | null;
  client_id: string | null;
  /** space-separated (API) or a list */
  scopes: string[] | string | null;
  redirect_uri: string | null;
  /** false in prod (unless break-glass): hide the password form and demo users */
  local_login_enabled: boolean;
  /** from the IdP's discovery document, when the API could fetch it */
  authorization_endpoint?: string | null;
  end_session_endpoint?: string | null;
}

export type UserStatus = 'active' | 'disabled';
export type UserSource = 'oidc' | 'scim' | 'local';
export interface AdminUser {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  status: UserStatus;
  source: UserSource;
  last_login_at?: string | null;
  created_at: string;
  /** true when role is ingest_service: a machine account that can only send data (ingest:write), never a person. */
  service_account?: boolean;
}
export interface AdminUserCreate {
  email: string;
  display_name: string;
  role: Role;
  /** required by the API for ingest_service (at least 12 characters); never sent for a human role */
  password?: string;
}

export interface ScimToken {
  id: string;
  /** label, e.g. the IdP's name */
  name?: string;
  /** present only in the create response, never again */
  token?: string;
  last4: string;
  /** role of a provisioned user that arrives without a mapped group */
  default_role?: Role;
  /** may this token put someone into the admin role? */
  allow_admin?: boolean;
  created_at: string;
  created_by?: string;
  last_used_at?: string | null;
  revoked_at?: string | null;
}
export interface ScimTokenCreate {
  name: string;
  default_role: Role;
  allow_admin: boolean;
}

export type ChannelKind = 'webhook' | 'email' | 'slack';
export const CHANNEL_EVENTS = ['page.created', 'page.unacked_sla', 'incident.critical', 'action.pending_approval', 'report.ready', 'connector.failing'] as const;
export type ChannelEvent = (typeof CHANNEL_EVENTS)[number];
export interface NotificationChannel {
  id: string;
  kind: ChannelKind;
  name: string;
  /** secret fields are write-only: the API omits them and returns `<field>_set: true` */
  config: Record<string, unknown>;
  enabled: boolean;
  events: ChannelEvent[];
  last_delivery?: { at: string; status: 'delivered' | 'failed' | 'retrying'; http_status?: number | null } | null;
}
/** A row of the delivery log (GET /v1/notification-deliveries). queued, retrying (tries again on its backoff), delivered, dead (given up: only a person can retry it). */
export interface NotificationDelivery {
  id: string;
  channel_id: string;
  kind: ChannelKind;
  event: string;
  summary: string;
  status: 'queued' | 'retrying' | 'delivered' | 'dead';
  attempts: number;
  next_attempt_at?: string | null;
  last_http_status?: number | null;
  last_error_category?: string | null;
  created_at: string;
  delivered_at?: string | null;
  /** a test delivery (sent by a person to check a channel or rule): never retried in the background */
  test?: boolean;
}
/** The answer to "Send a test": one synchronous attempt, never retried in the background. */
export interface ChannelTestResult {
  ok: boolean;
  delivery_id: string;
  status: NotificationDelivery['status'];
  http_status?: number | null;
  error_category?: string | null;
}

/** Tenant source-address labels (api.md "Network labels"): addresses the password-spray signal does not count. */
export const NETWORK_LABELS = ['shared_egress', 'authorized_scanner'] as const;
export type NetworkLabelName = (typeof NETWORK_LABELS)[number];
export interface NetworkLabelEntry {
  cidr: string;
  /** a NetworkLabelName; kept a string because the server is the authority and may add labels */
  label: string;
  note?: string | null;
  expires_at?: string | null;
}
export interface NetworkLabels {
  tenant_id: string;
  entries: NetworkLabelEntry[];
  /** false: the tenant's risk policy has no spray signal, so the labels have no effect yet */
  pack_enabled: boolean;
  version: number;
  updated_by?: string | null;
  updated_at?: string | null;
}

export type AuditSinkKind = 'none' | 'syslog' | 's3';
export interface AuditSink {
  kind: AuditSinkKind;
  config: Record<string, unknown>;
  enabled: boolean;
  last_shipped_at?: string | null;
  lag_events: number;
  status: string;
  last_error_category?: string | null;
  consecutive_failures?: number;
  shipped_through?: string | null;
}
export interface AuditSinkVerify {
  ok: boolean;
  verified_through?: string | null;
  broken_at?: string | null;
  checked_events?: number;
  /** false: only the in-app chain could be checked (no sink, or syslog cannot be read back) */
  sink_checked?: boolean;
  /** "chainer_stalled": the oldest unchained event is over 120 s old, so the tail is not covered; ok is false */
  reason?: string | null;
  /** events stored but not yet in the chain (not covered by this check) */
  unchained_events?: number;
  /** the check covers chain positions 1..this */
  chained_through_pos?: number;
  oldest_unchained_age_s?: number;
}

export const RETENTION_CLASSES = ['raw_events', 'normalized_events', 'embeddings', 'model_traces', 'cases', 'audit', 'exports'] as const;
export type RetentionClass = (typeof RETENTION_CLASSES)[number];
export interface RetentionSettings {
  days: Partial<Record<RetentionClass, number>>;
  /** server defaults per class (GET only) */
  defaults?: Partial<Record<RetentionClass, number>>;
  /** per-class notes, e.g. why audit is archive-only (GET only) */
  notes?: Partial<Record<RetentionClass, string>>;
  updated_at?: string | null;
  updated_by?: string | null;
}

/** POST /v1/admin/retention/run, GET .../runs, POST .../runs/{id}/retry */
export interface RetentionRun {
  id: string;
  trigger: 'manual' | 'scheduled' | 'retry' | string;
  status: 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | string;
  /** per data class: {deleted, skipped?, note?} or {error} */
  results: Record<string, { deleted?: number; skipped?: boolean; note?: string; error?: string }>;
  error_category?: string | null;
  attempts: number;
  retry_of?: string | null;
  created_by: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}

/** GET/PUT /v1/admin/portal: MSSP customer portal settings for this tenant. */
export interface PortalSettings {
  comments_enabled: boolean;
  role?: string;
  can_see?: string[];
}

export interface DataExport {
  id: string;
  status: 'queued' | 'running' | 'ready' | 'failed' | 'expired' | string;
  progress: number;
  created_at: string;
  created_by?: string;
  files?: { name: string; bytes: number; sha256: string }[];
  manifest_sha256?: string | null;
  download_url?: string | null;
  error?: string | null;
}

export interface UsageMetering {
  from: string;
  to: string;
  ingest_events: number;
  analyzed_alerts: number;
  model_tokens: number;
  storage_bytes: number;
  connector_count: number;
  daily?: { day: string; ingest_events: number; analyzed_alerts: number; model_tokens: number }[];
}

/** A config field as the UI renders it (normalised from the API's `type`: url|string|enum|boolean|integer|multi). */
export interface ConnectorTypeField {
  name: string;
  label: string;
  kind: 'text' | 'url' | 'number' | 'select' | 'boolean' | 'multi';
  required: boolean;
  help?: string;
  options?: string[];
  default?: unknown;
  min?: number;
  max?: number;
}
/** GET /v1/connector-types, normalised (see normalizeManifest in hooks-p4). */
export interface ConnectorTypeManifest {
  type: string;
  name: string;
  /** 'action' when the type executes response actions */
  direction: 'intake' | 'action';
  category?: string;
  description: string;
  /** e.g. poll, backfill, push, actions, callback */
  capabilities: string[];
  required_scopes: string[];
  fields_collected: string[];
  egress_hosts: string[];
  supported_versions: string[];
  supported_actions: string[];
  licensing_note: string;
  rate_limit?: string | null;
  retry_policy?: string | null;
  known_limitations: string[];
  data_classification?: string | null;
  /** the write-only credential, if this type takes one */
  secret: { label: string; format?: string; required: boolean } | null;
  config_fields: ConnectorTypeField[];
}
/** GET /v1/connector-jobs/{id} and GET /v1/connectors/{id}/jobs (backfills and other connector jobs). */
export interface ConnectorJob {
  id: string;
  connector_id: string;
  kind: string;
  status: 'queued' | 'running' | 'succeeded' | 'failed' | string;
  from: string;
  to: string;
  /** runtime counters, e.g. {pages, fetched, unusable, accepted, duplicates, complete}; a percent when the API knows one */
  progress: Record<string, unknown>;
  error_category?: string | null;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}
/** @deprecated name kept for callers; same shape as ConnectorJob */
export type BackfillJob = ConnectorJob;

/** GET /v1/evidence/{id}/raw: the original payload as received (untrusted). */
export interface RawPayload {
  evidence_id: string;
  source: string;
  received_at: string;
  payload_sha256: string;
  retention_class: string;
  parser_version?: string | null;
  payload: unknown;
}

export type RuleStatus = 'draft' | 'testing' | 'production' | 'disabled';
/**
 * Whether a rule is really running, apart from its lifecycle status. `not_loaded` is a production rule the runtime could not compile
 * ("promoted but not running"); `noisy` is only a flag (hit-rate guard): a noisy rule keeps firing until a person demotes it.
 */
export interface RuleRuntime {
  status: 'active' | 'not_loaded' | 'inactive';
  reason: string | null;
  hits_24h: number;
  evaluated_24h: number;
  /** hits_24h / evaluated_24h; null when nothing was evaluated */
  hit_rate_24h: number | null;
  last_hit_at: string | null;
  noisy: boolean;
  /** fraction (0.20 = 20%) */
  noisy_threshold: number;
}

export interface DetectionRule {
  id: string;
  /** Absent on an API that predates the rule runtime. */
  runtime?: RuleRuntime | null;
  title: string;
  sigma_id: string;
  status: RuleStatus;
  version: number;
  techniques: string[];
  source: string;
  /** "unspecified" until the rule states one or an administrator sets it from recorded provenance (PUT /v1/rules/{id}/license). */
  license: string;
  /** where `license` came from; null while it is unspecified */
  license_basis?: 'rule_text' | 'import_provenance' | null;
  fixtures: { name: string; expect: 'match' | 'no_match' }[];
  last_test?: { passed: boolean; at: string; results?: { fixture: string; passed: boolean; detail?: string }[] } | null;
  yaml?: string;
  created_by?: string;
  /** set when someone asks for promotion; a different user must approve */
  promotion?: { requested_by: string; requested_at: string } | null;
  promoted_by?: string | null;
  /** set when a production rule was switched off (POST /v1/rules/{id}/disable); switching it on again is a normal two-person promotion */
  disabled?: { by: string; at: string; reason: string; version: number } | null;
}
