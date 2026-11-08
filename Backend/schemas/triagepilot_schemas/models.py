"""Shared domain models for TriagePilot AI (Phase 1 contract).

Owned by the supervisor session. Backend and AI import these; the frontend gets them via OpenAPI.
Propose changes to the supervisor rather than editing here.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool

SCHEMA_VERSION = "1.0.0"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


# ---------------------------------------------------------------- enums


class Role(StrEnum):
    ANALYST_L1 = "analyst_l1"
    RESPONDER_L2 = "responder_l2"
    SOC_MANAGER = "soc_manager"
    ADMIN = "admin"
    AUDITOR = "auditor"
    CUSTOMER_VIEWER = "customer_viewer"  # MSSP customer portal: read-only views of its own tenant
    INGEST_SERVICE = "ingest_service"  # non-human service account: may send events (ingest:write) and nothing else


class Priority(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGING = "triaging"
    INVESTIGATING = "investigating"
    ESCALATED = "escalated"
    SUPPRESSED = "suppressed"
    CLOSED = "closed"


class Provenance(StrEnum):
    """Spec §12.3: show whether data is observed, inferred, generated, or analyst-confirmed."""

    OBSERVED = "observed"
    INFERRED = "inferred"
    GENERATED = "generated"
    ANALYST_CONFIRMED = "analyst_confirmed"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    DEGRADED = "degraded"  # completed with fallback / partial evidence
    NEEDS_REVIEW = "needs_review"  # verifier downgraded
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class SupportLabel(StrEnum):
    DIRECT = "direct"
    CORROBORATING = "corroborating"
    CONTEXTUAL = "contextual"


class CaseStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class ActionType(StrEnum):
    ISOLATE_HOST = "isolate_host"
    DISABLE_ACCOUNT = "disable_account"
    BLOCK_IP = "block_ip"
    RESET_CREDENTIALS = "reset_credentials"
    CREATE_TICKET = "create_ticket"
    RELEASE_HOST = "release_host"  # releases an executed isolate_host (its own action: proposed, approved and executed like any other)
    DISABLE_AGENT = "disable_agent"  # sets AgentRow.disabled for a registered AI agent (its executor does nothing else)
    ENABLE_AGENT = "enable_agent"  # re-enables an agent a disable_agent action disabled (the undo; parent_action_id = that action)


class ActionStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    EXECUTED = "executed"
    FAILED = "failed"
    EXPIRED = "expired"
    ROLLED_BACK = "rolled_back"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# ---------------------------------------------------------------- identity / tenancy


class Tenant(Model):
    id: str
    name: str
    parent_id: str | None = None
    region: str = "ap-south-1"
    status: Literal["active", "suspended"] = "active"


class User(Model):
    id: str
    email: str
    display_name: str
    role: Role


# ---------------------------------------------------------------- events & entities


class Entity(Model):
    """A host, user, ip, domain, process, file hash, or cloud resource referenced by events."""

    kind: Literal["host", "user", "ip", "domain", "process", "file_hash", "url", "cloud_resource"]
    value: str
    criticality: int | None = Field(default=None, ge=0, le=100)
    labels: list[str] = []


class NormalizedEvent(Model):
    id: str
    tenant_id: str
    raw_event_id: str
    source: str  # e.g. "wazuh", "elastic"
    source_event_id: str | None = None
    event_time: datetime
    event_type: str  # e.g. "process_start", "auth_success", "network_conn"
    ocsf_class_uid: int | None = None
    severity_native: str | None = None
    title: str
    entities: list[Entity] = []
    fields: dict[str, Any] = {}
    extensions: dict[str, Any] = {}  # unknown fields retained (FR-005)
    attack_techniques: list[str] = []  # e.g. ["T1059.001"]
    schema_version: str = SCHEMA_VERSION
    parser_version: str


# ---------------------------------------------------------------- risk scoring (spec §7)

ScoreComponentName = Literal[
    "source_severity",
    "asset_criticality",
    "exploitability",
    "threat_intel_confidence",
    "behavioral_anomaly",
    "exposure_scope",
    "identity_risk",
]


class ScoreComponent(Model):
    name: ScoreComponentName
    weight: float  # 0..1
    value: float | None  # 0..100; None = missing (never treated as 0)
    reason_codes: list[str] = []
    evidence_ids: list[str] = []


class ScoreInputs(Model):
    tenant_id: str
    alert_id: str
    events: list[NormalizedEvent]
    asset_context: list[Entity] = []
    intel_matches: list[IntelObservation] = []


class ScorePolicy(Model):
    version: str
    weights: dict[str, float]
    thresholds: dict[Priority, float]  # minimum score for each label
    min_priority_rules: list[dict[str, Any]] = []  # e.g. {"technique": "T1486", "min": "critical"}
    # Completeness guard: a score-derived High/Critical needs at least this completeness, otherwise it is capped at
    # Medium and routed to human review (forced min-priority rules still apply). None = no guard.
    high_requires_completeness: float | None = Field(default=None, ge=0, le=1)
    # Structured dampening, e.g. {"id": "authorized_change", "when": {...structured fields...}, "max_priority": "medium"}.
    # Conditions must be structured evidence (ticket id format, signed binary + allowlisted vendor), never free text.
    dampening_rules: list[dict[str, Any]] = []


class ScoreResult(Model):
    score: float = Field(ge=0, le=100)
    priority: Priority
    completeness: float = Field(ge=0, le=1)  # share of weight observed
    components: list[ScoreComponent]
    missing_inputs: list[str]
    reason_codes: list[str]
    policy_version: str
    computed_at: datetime


# ---------------------------------------------------------------- intel & evidence


class IntelObservation(Model):
    indicator: str
    type: Literal["ip", "domain", "url", "file_hash", "cve", "technique"]
    source: str
    confidence: float = Field(ge=0, le=1)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    expiry: datetime | None = None
    tlp: Literal["clear", "green", "amber", "red"] = "clear"
    summary: str | None = None
    license_ref: str | None = None


class Evidence(Model):
    """Stable, citable evidence record (spec §6.4). Generated text is never stored as evidence."""

    id: str  # evidence_id, e.g. "ev_..."
    tenant_id: str
    run_id: str | None = None
    case_id: str | None = None
    source_type: Literal["event", "raw_event", "intel", "asset", "identity", "vulnerability", "runbook", "prior_case"]
    source_ref: str  # id of the underlying record
    title: str
    snippet: str  # short, sanitized excerpt for display
    fields: dict[str, Any] = {}
    observed_at: datetime
    hash: str  # sha256 of canonical source content
    access_label: str = "default"
    provenance: Provenance = Provenance.OBSERVED


# ---------------------------------------------------------------- alerts


class TechniqueRef(Model):
    """A technique id as the sensor reported it, and what it means in the loaded ATT&CK release (MITRE ATT&CK v20 revoked or replaced several ids: T1562.001 is now T1685).
    ``status`` ``unavailable`` means the ATT&CK dataset could not be read, so the id could not be checked; ``unknown`` ids are kept as given and never dropped."""

    requested_id: str
    current_id: str | None = None
    status: Literal["current", "revoked", "deprecated", "unknown", "unavailable"]
    name: str | None = None
    tactics: list[str] = []


class AlertDetection(Model):
    """Set on an alert that one of the tenant's own production rules raised (null for an alert that comes from a SIEM source)."""

    kind: Literal["sigma"] = "sigma"
    source: Literal["triagepilot_rule"] = "triagepilot_rule"
    rule_id: str
    sigma_id: str
    rule_version: int
    rule_title: str
    level: Literal["informational", "low", "medium", "high", "critical"]
    runtime_version: str
    rule_author: str | None = None  # the author text of the rule, as the rule gives it (Sigma's Detection Rule License 1.1 requires an alert based on a rule to keep it); null when the rule names none
    rule_license: str | None = None  # the licence the rule states (for example 'DRL 1.1'); null when the rule states none


class AlertDetectorInfo(Model):
    """Set on an alert that one of the threat detectors raised: which detector (and version) and why, in plain English."""

    detector_id: str
    detector_version: str
    category: Literal["intrusion", "implant", "supply_chain", "ai_agent"]
    severity: Literal["informational", "low", "medium", "high", "critical"]
    explanation: str


class AlertSummary(Model):
    id: str
    tenant_id: str
    title: str
    priority: Priority
    risk_score: float
    status: AlertStatus
    source: str
    primary_entity: Entity | None = None
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    owner_id: str | None = None
    case_id: str | None = None
    attack_techniques: list[str] = []  # as stored: the ids the sensors reported
    technique_refs: list[TechniqueRef] = []  # the same ids resolved against the loaded ATT&CK release (read time; nothing is rewritten in storage)
    detection: AlertDetection | None = None  # the tenant's own rule that raised this alert; null when it comes from a SIEM source
    detector: AlertDetectorInfo | None = None  # set when a threat detector raised the alert
    latest_run_status: RunStatus | None = None


class AlertDetail(AlertSummary):
    fingerprint: str
    score: ScoreResult
    entities: list[Entity]
    event_ids: list[str]
    evidence: list[Evidence]
    related_alert_ids: list[str] = []
    correlation_reasons: list[str] = []


# ---------------------------------------------------------------- incidents / attack chains (Phase 1.5)

ChainStageName = Literal[
    "discovery",
    "initial_access",
    "execution",
    "persistence",
    "credential_access",
    "escape_attempt",
    "privilege_escalation",
    "lateral_movement",
    "defense_evasion",  # ATT&CK v19+ split this tactic: stored rows keep reading as defense_evasion, new chain stages use stealth / defense_impairment
    "stealth",
    "defense_impairment",
    "collection",
    "exfiltration",
    "impact",
    "decoy_access",
]


class ChainEdge(Model):
    from_alert_id: str
    to_alert_id: str
    kind: Literal["observed", "inferred", "analyst_confirmed"]
    reason: str | None = None


class IncidentAlertInput(Model):
    alert_id: str
    score: ScoreResult
    events: list[NormalizedEvent]
    first_seen: datetime
    last_seen: datetime


class IncidentInputs(Model):
    tenant_id: str
    incident_id: str
    alerts: list[IncidentAlertInput]
    edges: list[ChainEdge] = []


class ChainEntry(Model):
    stage: ChainStageName
    alert_id: str
    technique: str | None = None
    entity: Entity | None = None
    at: datetime
    score_contribution: float


class IncidentScore(Model):
    """Deterministic, versioned incident-level score (docs/design/AGENTIC_THREATS.md)."""

    incident_id: str
    score: float = Field(ge=0, le=100)
    priority: Priority
    completeness: float = Field(ge=0, le=1)
    stage_reached: ChainStageName | None = None
    stages_seen: list[ChainStageName]  # kill-chain order
    chain: list[ChainEntry]
    breakdown: dict[str, float]  # anchor / stage_total / progression / links; sums to score before the 100 cap
    forced_by_rule: str | None = None
    page_required: bool
    page_reason: str | None = None
    review_required: bool
    reason_codes: list[str]
    policy_version: str  # chain policy, e.g. "chain-policy-1.0"
    score_policy_version: str  # alert ScorePolicy, e.g. "risk-policy-1.1"
    computed_at: datetime


# ---------------------------------------------------------------- agent identities (Phase 1.5 part 2)


class AgentIdentity(Model):
    """A registered non-human identity and the scope it is allowed to act in.

    Scope entries are ``<verb>:<resource-glob>``, e.g. ``egress:pkg-registry-cache.internal``,
    ``k8s:get:pods``, ``cloud:GetObject:s3://own-artifacts/*``.
    """

    id: str
    tenant_id: str
    name: str
    kind: Literal["ci_token", "service_account", "ai_agent"]
    owner: str
    declared_purpose: str
    allowed_scopes: list[str]
    principals: list[str]  # identifiers seen in events: SA subject, role ARN, token id, ...
    aliases: list[str] = []  # canonical-identity aliases from authoritative sources (backend correlation)
    status: Literal["active", "disabled", "unscoped"] = "active"  # unscoped = registered with no scopes yet
    last_seen: datetime | None = None
    out_of_scope_events_24h: int = 0


class ScopeViolation(Model):
    at: datetime
    agent_id: str
    principal: str
    action: str  # the event's verb, e.g. "k8s:create:clusterrolebindings"
    resource: str
    expected_scope: list[str]
    event_id: str
    severity: Priority
    alert_id: str | None = None  # set once the backend raises an alert for it


class ScopingFinding(Model):
    """One finding per registered identity that acts with no declared scopes (instead of a violation per event)."""

    agent_id: str
    principal: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    families_seen: list[str]  # e.g. ["k8s", "egress"]
    sample_event_ids: list[str] = []
    message: str = "Registered identity is acting without declared scopes; add allowed_scopes."


# ---------------------------------------------------------------- threat hunting (spec §4.12, FR-018)


class HuntFilters(Model):
    event_type: str | None = None
    source: str | None = None
    technique: str | None = None  # ATT&CK id prefix match, e.g. "T1059"
    host: str | None = None
    user: str | None = None
    ip: str | None = None
    entity: str | None = None  # any entity value, exact match


class HuntQuery(Model):
    """Structured filters are required scope; ``text`` narrows within them and is never an authorization filter."""

    filters: HuntFilters = HuntFilters()
    text: str | None = None
    window_from: datetime
    window_to: datetime
    group_by: Literal["none", "host", "user", "ip", "technique", "event_type"] = "none"
    limit: int = Field(default=200, ge=1, le=500)


class HuntParam(Model):
    name: str  # referenced as {{name}} in filter values or text
    description: str = ""
    default: str | None = None


class SavedHunt(Model):
    id: str
    tenant_id: str
    name: str
    description: str = ""
    query: HuntQuery  # window is relative at execution time when window_relative is set
    window_relative: str | None = None  # e.g. "24h", "7d"; overrides window_from/window_to on execute
    params: list[HuntParam] = []
    techniques: list[str] = []
    version: int
    created_by: str
    updated_at: datetime
    shared: bool = True


class HuntGroup(Model):
    key: str
    count: int
    first_seen: datetime
    last_seen: datetime


class HuntExecution(Model):
    """Reproducible record of one run: saved query + version + resolved query + window + time (FR-018)."""

    id: str
    tenant_id: str
    hunt_id: str | None = None
    hunt_version: int | None = None
    query: HuntQuery  # fully resolved (params substituted, relative window applied)
    query_fingerprint: str
    executed_by: str
    executed_at: datetime
    total: int
    truncated: bool
    duration_ms: int
    rows_scanned: int
    groups: list[HuntGroup] = []
    event_ids: list[str] = []
    related_alert_ids: list[str] = []
    event_alert_ids: dict[str, list[str]] = {}  # event id -> alert ids it belongs to (per-row links)


class HuntResult(HuntExecution):
    events: list[NormalizedEvent] = []


class HuntSuggestion(Model):
    """Suggested hunt from the AI plane: deterministic templates, optionally model-ranked. Proposal only."""

    title: str
    rationale: str
    query: HuntQuery
    techniques: list[str] = []
    based_on: list[str] = []  # alert ids / technique ids that motivated it
    provenance: Provenance = Provenance.GENERATED


# ---------------------------------------------------------------- intelligence (spec §4.7, §12.1)


class IntelLookup(Model):
    indicator: str
    type: Literal["ip", "domain", "url", "file_hash", "cve", "technique", "unknown"]
    observations: list[IntelObservation]
    verdict: Literal["known_malicious", "suspicious", "no_intel", "allowlisted"]  # display aid, not proof
    sightings_alert_ids: list[str] = []
    sightings_event_count: int = 0  # events counted; at least this many when sightings_truncated
    first_sighted: datetime | None = None  # the oldest counted sighting (of the most recent ones when truncated)
    last_sighted: datetime | None = None
    sightings_truncated: bool = False  # more sightings exist than were counted: the count, the alert ids and first_sighted cover only the most recent ones (the bound is 5,000 events)
    sources_checked: list[str] = []
    cached: bool = False


class TechniqueStat(Model):
    technique: str  # e.g. "T1059.001"
    name: str
    tactics: list[str]
    description: str = ""
    alert_count: int
    open_alert_count: int
    last_seen: datetime | None = None
    url: str | None = None  # attack.mitre.org reference
    status: Literal["current", "revoked", "deprecated", "unknown", "unavailable"] = "current"  # what the loaded ATT&CK release says about this id
    current_id: str | None = None  # the id that replaces a revoked one (e.g. T1562.001 -> T1685)


class AssetRecord(Model):
    id: str
    tenant_id: str
    kind: Literal["host", "user", "cloud_resource"]
    value: str
    criticality: int | None = Field(default=None, ge=0, le=100)
    labels: list[str] = []
    owner: str | None = None
    source: str
    updated_at: datetime
    open_alert_count: int = 0
    open_vulnerability_count: int = 0


class VulnerabilityRecord(Model):
    id: str
    tenant_id: str
    cve_id: str
    asset_id: str
    asset_value: str
    cvss: float | None = Field(default=None, ge=0, le=10)
    exploited_status: Literal["known_exploited", "poc_available", "none_known"]
    patch_state: Literal["unpatched", "patch_available", "patched", "mitigated"]
    observed_at: datetime
    summary: str = ""


# ---------------------------------------------------------------- reports (spec §4.13, FR-020)

ReportType = Literal["soc_metrics", "incident", "executive"]


class ReportParams(Model):
    window_from: datetime
    window_to: datetime
    timezone: str = "UTC"  # IANA name; buckets and display only, storage stays UTC
    case_id: str | None = None  # required for "incident"
    include_ai_summary: StrictBool = True


class MetricSeriesPoint(Model):
    day: str  # YYYY-MM-DD in the report timezone
    alerts: int
    closed: int
    investigations: int


class SocMetrics(Model):
    window_from: datetime
    window_to: datetime
    timezone: str
    alerts_ingested: int
    alerts_by_priority: dict[Priority, int]
    alerts_by_status: dict[AlertStatus, int]
    dispositions: dict[str, int]  # investigation verdicts / closure reasons
    time_to_triage_p50_s: float | None
    time_to_triage_p90_s: float | None
    time_to_close_p50_s: float | None
    investigations_total: int
    investigations_by_status: dict[RunStatus, int]
    citation_validity_avg: float | None
    ai_cost_usd: float  # sum over priced calls only
    ai_unmetered_calls: int = 0  # hosted calls whose price is unknown (excluded from ai_cost_usd)
    actions_by_status: dict[ActionStatus, int]
    cases_opened: int
    cases_closed: int
    sla_breaches: int
    pages_sent: int
    top_techniques: list[TechniqueStat]
    series: list[MetricSeriesPoint]


class ReportSection(Model):
    title: str
    kind: Literal["metrics", "table", "timeline", "narrative", "evidence"]
    body: str = ""  # markdown for narrative sections
    data: dict[str, Any] = {}
    provenance: Provenance = Provenance.OBSERVED  # narrative from the AI plane is GENERATED
    evidence_ids: list[str] = []


class ReportSummary(Model):
    id: str
    tenant_id: str
    type: ReportType
    title: str
    params: ReportParams
    status: Literal["generating", "ready", "failed"]
    created_by: str
    created_at: datetime
    schedule_id: str | None = None
    content_hash: str | None = None  # sha256 over the canonical report JSON
    ai_selection: dict[str, Any] | None = None  # resolved narration model (same shape as InvestigationRun.ai_selection)


class Report(ReportSummary):
    metrics: SocMetrics | None = None
    sections: list[ReportSection] = []
    ai_summary: str | None = None  # generated; every factual sentence cites evidence/metric keys
    ai_summary_verifier: VerifierReport | None = None
    # The exact flattened facts the narrator was given (raw metrics + derived display facts such as
    # "metrics.time_to_close_p50_days"), so every [metrics.*] citation in ai_summary resolves later.
    narrator_facts: dict[str, Any] = {}
    error: str | None = None


class ReportSchedule(Model):
    id: str
    tenant_id: str
    type: ReportType
    title: str
    frequency: Literal["daily", "weekly", "monthly"]
    window: Literal["24h", "7d", "30d"]
    timezone: str = "UTC"
    recipients: list[str] = []  # stored for delivery integrations; Phase 1 does not send email
    enabled: bool = True
    next_run_at: datetime
    last_run_at: datetime | None = None
    last_report_id: str | None = None
    created_by: str


# ---------------------------------------------------------------- AI model selection, bring your own key (Phase 3)

AIProviderId = Literal["anthropic", "openai", "mistral", "moonshot", "ollama", "deterministic"]
AIPurpose = Literal["investigation", "report_narration", "hunt_ranking"]


class AIModelInfo(Model):
    id: str  # provider's model id, exactly as the provider API expects it
    display_name: str
    context_window: int | None = None
    input_usd_per_mtok: float | None = None  # None = unknown; cost then shows "unmetered"
    output_usd_per_mtok: float | None = None
    supports_json: bool = True
    recommended_for: list[AIPurpose] = []
    source: Literal["provider_api", "catalog"] = "catalog"  # live-listed with the tenant's key vs bundled default


class AIProviderInfo(Model):
    """One provider as seen by a tenant. Key material is never returned, only whether one is set and its last 4."""

    id: AIProviderId
    name: str
    hosted: bool  # False for ollama/deterministic
    api_host: str | None  # egress host the gateway will contact; None for deterministic
    key_required: bool
    key_configured: bool = False
    key_last4: str | None = None
    key_set_by: str | None = None
    key_set_at: datetime | None = None
    status: Literal["not_configured", "untested", "ok", "auth_failed", "unreachable", "rate_limited", "disabled"]
    last_tested_at: datetime | None = None
    last_test_latency_ms: int | None = None
    last_error_category: str | None = None  # sanitized, never raw provider text that could echo the key
    unconfirmed: list[str] = []  # capabilities/prices not confirmed from official docs (shown as a note)


class AIProviderTestResult(Model):
    provider: AIProviderId
    ok: bool
    latency_ms: int | None = None
    status: Literal["ok", "auth_failed", "unreachable", "rate_limited", "bad_response"]
    models_found: int = 0
    error_category: str | None = None
    tested_at: datetime


class AIPurposeSetting(Model):
    provider: AIProviderId
    model: str  # must be a model id of that provider; ignored for deterministic
    max_output_tokens: int = Field(default=2048, ge=64, le=32000)
    timeout_s: int = Field(default=30, ge=5, le=120)


class AISettings(Model):
    """Per-tenant model policy. Deterministic is always the fallback and the default."""

    tenant_id: str
    allow_hosted: bool = False  # master switch; False = no hosted call regardless of purposes
    purposes: dict[AIPurpose, AIPurposeSetting]
    fallback_to_deterministic: bool = True  # on provider error/timeout/budget, never fail the workflow
    max_cost_per_run_usd: float = Field(default=0.50, ge=0, le=20)
    monthly_budget_usd: float | None = Field(default=None, ge=0)
    redact_before_hosted: bool = True
    provider_regions: dict[AIProviderId, str] = {}  # only "moonshot": "global" | "cn" is meaningful today
    # Replace host/user/ip/domain/url/hash/process/resource values with typed tokens (HOST_1, ...) before any
    # hosted call; mapping held in memory for that call only, rehydrated before verification and storage.
    pseudonymize_entities: bool = True
    # AI verdicts are advisory: priority comes from the deterministic score and forced rules, nothing AI-derived can
    # close, suppress or de-escalate, and every AI verdict needs an analyst disposition (release gate 4 not yet met).
    ai_verdicts_advisory: bool = True
    version: int
    updated_by: str
    updated_at: datetime


class NetworkLabelEntry(Model):
    """One labelled address range. ``label`` must be one of triagepilot.risk_engine.SOURCE_LABELS (today ``shared_egress`` for
    NAT/VPN/SSO/proxy egress and ``authorized_scanner`` for sanctioned scanners); an unknown label is a 422, not a no-op.
    ``cidr`` is an address or CIDR no wider than /16 (IPv4) or /48 (IPv6); an expired entry is ignored."""

    cidr: str = Field(min_length=1, max_length=64)  # the longest textual IPv6 network is 43 characters
    label: str = Field(min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=200)
    expires_at: datetime | None = None


class NetworkLabels(Model):
    """Per-tenant address labels. The risk engine sees each alert ip entity that matches an entry as a labelled ip entity
    in the score context: it does not count toward the auth-spray per-address condition (risk-policy-1.5), and the alert
    is routed to a human instead of escalating."""

    tenant_id: str
    entries: list[NetworkLabelEntry] = Field(default_factory=list, max_length=200)
    pack_enabled: bool  # whether the tenant's risk policy includes the spray signal (labels have no effect otherwise)
    version: int
    updated_by: str | None = None
    updated_at: datetime | None = None


class NetworkLabelsUpdate(Model):
    entries: list[NetworkLabelEntry] = Field(default_factory=list, max_length=200)


class AIUsageSummary(Model):
    window_from: datetime
    window_to: datetime
    by_provider: dict[str, dict[str, float]]  # provider -> {calls, input_tokens, output_tokens, cost_usd, p50_latency_ms, p95_latency_ms, errors, fallbacks}
    month_to_date_cost_usd: float  # priced calls only
    monthly_budget_usd: float | None
    unmetered_calls: int = 0  # hosted calls with unknown price in the window


# ---------------------------------------------------------------- investigations (spec §6)


class RunContext(Model):
    """Fixed scope for one investigation run (spec §3.3 step 2)."""

    run_id: str
    tenant_id: str
    alert_id: str
    requested_by: str
    template: str = "default_triage"
    allowed_tools: list[str]
    model_policy: str  # e.g. "hosted_default", "local_only", "deterministic"
    max_steps: int = 12
    max_cost_usd: float = 0.50
    deadline_s: int = 90
    correlation_id: str


class RunStep(Model):
    index: int
    node: str  # "route", "triage", "plan", "execute_tools", "retrieve", "synthesize", "verify"
    status: Literal["running", "ok", "skipped", "failed"]
    started_at: datetime
    finished_at: datetime | None = None
    tool: str | None = None
    tool_args: dict[str, Any] = {}
    evidence_ids: list[str] = []
    note: str | None = None


class Claim(Model):
    text: str
    evidence_ids: list[str]  # empty only if support == "unverified"
    support: SupportLabel | Literal["unverified"]
    provenance: Provenance = Provenance.GENERATED


class Hypothesis(Model):
    title: str
    likelihood: Literal["likely", "possible", "unlikely"]
    supporting_evidence_ids: list[str] = []
    contradicting_evidence_ids: list[str] = []


class ActionProposal(Model):
    """A recommendation only. Becomes an ActionRequest via the backend; AI never executes."""

    action_type: ActionType
    target: str
    rationale: str
    evidence_ids: list[str]
    risk_level: RiskLevel
    expected_effect: str
    rollback: str | None = None


class VerifierReport(Model):
    passed: bool
    citation_validity: float = Field(ge=0, le=1)
    claim_support_coverage: float = Field(ge=0, le=1)
    invalid_evidence_ids: list[str] = []
    unsupported_claims: list[int] = []  # indices into findings.claims
    policy_violations: list[str] = []
    injection_flags: list[str] = []  # evidence ids containing suspected prompt injection


class InvestigationResult(Model):
    """Versioned JSON schema the model output must satisfy (FR-010)."""

    schema_version: str = SCHEMA_VERSION
    verdict: Literal["true_positive", "benign_true_positive", "false_positive", "insufficient_evidence"]
    confidence: float = Field(ge=0, le=1)
    summary: str
    claims: list[Claim]
    hypotheses: list[Hypothesis] = []
    contradictions: list[str] = []
    unknowns: list[str] = []
    likely_impact: str | None = None
    next_steps: list[str] = []
    proposed_actions: list[ActionProposal] = []
    attack_techniques: list[str] = []
    verifier: VerifierReport | None = None


class ModelUsage(Model):
    provider: str
    model: str
    input_tokens: int | None = 0  # None = the provider did not report usage (reason "usage_not_reported")
    output_tokens: int | None = 0
    cost_usd: float | None = None  # None = price unknown ("unmetered"); 0.0 only for genuinely free calls
    latency_ms: int = 0
    degraded: bool = False
    reason: str | None = None  # sanitized fallback/downgrade reason, e.g. "openai:rate_limit"


class InvestigationRunSummary(Model):
    id: str
    tenant_id: str
    alert_id: str
    status: RunStatus
    template: str
    created_at: datetime
    finished_at: datetime | None = None
    verdict: str | None = None
    confidence: float | None = None


class InvestigationRun(InvestigationRunSummary):
    requested_by: str
    model_policy: str
    prompt_version: str
    retrieval_version: str
    steps: list[RunStep] = []
    evidence: list[Evidence] = []
    usage: list[ModelUsage] = []
    result: InvestigationResult | None = None
    error: str | None = None
    # Resolved model selection for this run: provider, model, hosted, requested_provider, reason,
    # settings_version, cost_complete. Never contains key material.
    ai_selection: dict[str, Any] | None = None


# ---------------------------------------------------------------- cases & actions


class CaseEvent(Model):
    id: str
    case_id: str
    event_type: str  # "created", "status_changed", "comment", "alert_linked", "action_requested", ...
    actor: str
    timestamp: datetime
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    body: str | None = None
    reason: str | None = None


class CaseSummary(Model):
    id: str
    tenant_id: str
    title: str
    severity: Priority
    status: CaseStatus
    owner_id: str | None = None
    alert_ids: list[str] = []
    sla_due_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    tags: list[str] = []


class Case(CaseSummary):
    timeline: list[CaseEvent] = []
    evidence_ids: list[str] = []
    action_request_ids: list[str] = []
    closure_reason: str | None = None


class ActionRequest(Model):
    id: str
    tenant_id: str
    case_id: str
    action_type: ActionType
    target: str
    rationale: str
    evidence_ids: list[str]
    risk_level: RiskLevel
    expected_effect: str
    rollback: str | None = None
    proposed_by: str
    # Display name and role of the proposer in this tenant, for approvers who cannot list users (additive; null when unknown).
    proposed_by_name: str | None = None
    proposed_by_role: str | None = None
    status: ActionStatus
    policy_version: str
    required_approvals: int = 1
    approvals: list[dict[str, Any]] = []  # {approver, decision, reason, at}
    expires_at: datetime
    executed_at: datetime | None = None
    result: dict[str, Any] | None = None
    parent_action_id: str | None = None  # release_host: the executed isolate_host action it releases


class CaseCreate(Model):
    title: str
    severity: Priority
    alert_ids: list[str] = []
    owner_id: str | None = None
    tags: list[str] = []


class ActionRequestCreate(Model):
    action_type: ActionType
    target: str
    rationale: str
    evidence_ids: list[str]
    risk_level: RiskLevel
    expected_effect: str
    rollback: str | None = None
    from_run_id: str | None = None  # set when created from an AI ActionProposal
    parent_action_id: str | None = Field(default=None, max_length=64)  # release_host / enable_agent only: the executed isolate_host / disable_agent action to undo


# ---------------------------------------------------------------- connectors & overview


class ConnectorHealth(Model):
    status: Literal["healthy", "degraded", "failing", "paused"]
    last_success_at: datetime | None = None
    last_error_category: str | None = None  # sanitized, never raw secrets/stack traces
    lag_seconds: int | None = None
    cursor_at: datetime | None = None
    events_24h: int = 0


class Connector(Model):
    id: str
    tenant_id: str
    type: Literal["wazuh", "elastic", "webhook", "webhook_action", "wazuh_response", "threat_intel", "jira", "servicenow"]
    name: str
    secret_ref: str | None = None  # reference only, never the secret
    config: dict[str, Any] = {}
    config_version: int = 1
    paused: bool = False
    health: ConnectorHealth
    has_indexer_secret: bool = False  # a second stored credential (the Wazuh indexer password of wazuh_response); only the fact is shown, never the value


class ConnectorCreate(Model):
    type: Literal["wazuh", "elastic", "webhook", "webhook_action", "wazuh_response", "threat_intel", "jira", "servicenow"]
    name: str
    config: dict[str, Any] = {}
    secret: str | None = Field(default=None, json_schema_extra={"writeOnly": True})
    indexer_secret: str | None = Field(default=None, json_schema_extra={"writeOnly": True})  # wazuh_response only: the indexer password (the user is config.indexer_username)


class TrendPoint(Model):
    t: datetime
    value: float


class Overview(Model):
    window: str
    open_alerts_by_priority: dict[Priority, int]
    alerts_trend: list[TrendPoint]
    mean_time_to_triage_s: float | None
    investigations_running: int
    investigations_completed_24h: int
    pending_approvals: int
    open_cases: int
    sla_breaches: int
    connector_health: list[dict[str, Any]]  # {connector_id, name, status}
    model_health: dict[str, Any]  # {provider, status, degraded, p95_latency_ms, spend_24h_usd}
    top_techniques: list[dict[str, Any]]  # {technique, count}


# ---------------------------------------------------------------- audit


class AuditEvent(Model):
    id: str
    tenant_id: str
    actor: str
    action: str  # e.g. "alert.update", "action_request.approve"
    resource: str  # e.g. "alert:al_123"
    result: Literal["success", "denied", "failure"]
    timestamp: datetime
    correlation_id: str
    source_ip: str | None = None
    details: dict[str, Any] = {}
    prev_hash: str | None = None  # hash chain for integrity (FR-013); None while the event waits for the chainer (about a second)
    hash: str | None = None  # None until the chainer has linked the event
    chain_status: Literal["chained", "pending"] = "chained"  # pending: stored, waiting for the chainer (about a second); prev_hash and hash are null. A client verifying links must skip pending events



# ---------------------------------------------------------------- login sessions and security posture


class SessionInfo(Model):
    """A LIVE login session (not revoked, not expired, not idle too long). Never any token, hash or refresh material."""

    id: str  # ses_...
    created_at: datetime
    last_seen_at: datetime  # the last time the session was used to obtain an access token (sign-in or refresh)
    expires_at: datetime
    method: Literal["local", "oidc"]
    ip: str | None
    user_agent: str | None = Field(max_length=256)  # as the client sent it (control characters removed); null for sessions created before it was recorded
    current: bool  # the session behind the access token of this call (always false in the admin view)


class MfaPosture(Model):
    state: Literal["delegated_to_idp"]
    detail: str


class AuthenticationPosture(Model):
    oidc_enabled: bool
    oidc_issuer_host: str | None  # the host only, never the path, query or credentials
    local_login_enabled: bool
    local_login_is_break_glass: bool
    password_min_length: int
    mfa: MfaPosture
    oidc_role_map_entries: int  # how many group mappings exist, never their group names


class SessionPosture(Model):
    access_token_ttl_s: int
    refresh_absolute_ttl_s: int
    refresh_idle_ttl_s: int
    active_sessions_in_tenant: int
    reauth_required_for_approvals: bool


class ProdConfigPosture(Model):
    ok: bool
    problems: list[str]  # setting names and reasons, never a value


class SecurityCheck(Model):
    id: str
    title: str
    status: Literal["pass", "fail", "warn", "not_applicable"]
    detail: str


class SeverityCounts(Model):
    critical: int
    high: int
    medium: int
    low: int


class SecurityExceptionItem(Model):
    id: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    owner: str
    expires_at: datetime | None


class SecurityExceptions(Model):
    state: Literal["reported", "not_reported"]
    open_count: int
    by_severity: SeverityCounts
    items: list[SecurityExceptionItem]


class ScanTool(Model):
    name: str
    status: Literal["pass", "fail"]
    findings: SeverityCounts


class LastScan(Model):
    state: Literal["reported", "not_reported"]
    scanned_at: datetime | None
    tools: list[ScanTool]


class SecurityPosture(Model):
    """GET /v1/admin/security-posture: read-only, computed live from the running configuration (setting names only, never a value)."""

    generated_at: datetime
    profile: Literal["prod", "dev", "test"]
    authentication: AuthenticationPosture
    sessions: SessionPosture
    prod_config: ProdConfigPosture
    checks: list[SecurityCheck]
    security_exceptions: SecurityExceptions
    last_scan: LastScan


ScoreInputs.model_rebuild()
