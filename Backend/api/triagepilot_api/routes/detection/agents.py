"""The agent registry and the AI-agent-safety view of the threat-detector subsystem (docs/audit/detectors_api_contract.txt).

* ``GET   /v1/agents``                      the registered AI agents of the tenant (``protection:read``: every staff role, not the customer viewer).
* ``POST  /v1/agents``                      register an agent (``identities:manage``: admin): what it may do (``allowed_actions``) and where it may connect (``allowed_egress``: host
                                            names, ``host:port`` or ``*.suffix``). ``decoys: true`` also arms two decoys for it through the existing decoy mechanism (a credential and
                                            an API key, named ``decoy-<agent>-credential`` / ``decoy-<agent>-token``, placement ``agent registry: <agent>``); their one-time markers are
                                            returned ONCE in ``decoy_markers`` of the creation response, exactly as the decoys page shows a marker (an idempotent replay does not repeat them).
* ``PATCH /v1/agents/{id}``                 disable/enable an agent (immediate) or change its allowed actions/egress; a ``reason`` of at least 10 characters is required and audited.
* ``GET   /v1/protection/ai-agent-safety``  TriagePilot's own AI guardrails, each with evidence read from the running configuration, plus the registry and the seven-day count of
                                            ``ai_agent`` findings.

A guardrail is ``enforced`` only when that was proven from code, configuration or a committed result; otherwise it is ``off`` and the evidence says why. ``/v1/agent-identities`` and
``/v1/decoys`` (routes/detection/incidents_agents.py) are untouched; the registry links its decoys by their placement (``agent registry: <name>``) and does not alter the decoys table.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.models import AgentCollectorRow, AgentRow, AuditSinkRow, DecoyRow, FindingRow
from triagepilot_api.detection import agent_tripwires as agentic
from triagepilot_api.routes.helpers import (
    get_or_404,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    request_hash,
)

router = APIRouter(route_class=UnitOfWorkRoute, tags=["protection"])

MAX_ACTIONS = 50
MAX_EGRESS = 50
MAX_NAME = 150  # the decoys are named "decoy-<name>-credential" and a decoy name holds 200 characters
PLACEMENT_PREFIX = "agent registry: "
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_EGRESS = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})*(?::[0-9]{{1,5}})?$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# The schema each list item declares is a SUBSET of what the cleaners below accept (no surrounding blanks, a wildcard with at least two labels behind it, ports 1-65535),
# so an input the OpenAPI document allows is never refused by a validator the document does not describe.
_L = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_PORT = r"(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?"
_C = r"[^\x00-\x1f\x7f-\x9f]"
_EDGE = r"[^\s\x00-\x1f\x7f-\x9f]"
EgressEntry = Annotated[str, Field(min_length=1, max_length=260, pattern=rf"(?i)^(?:\*\.{_L}(?:\.{_L})+|{_L}(?:\.{_L})*){_PORT}$",
                                   description="host, host:port or *.suffix (the wildcard needs at least two labels behind it)")]
ActionEntry = Annotated[str, Field(min_length=1, max_length=100, pattern=rf"^{_EDGE}(?:{_C}*{_EDGE})?$")]


# ------------------------------------------------------------------ models


def _clean_egress(entries: list[str]) -> list[str]:
    out: list[str] = []
    for raw in entries:
        e = raw.strip().lower()
        host, _, port = e.partition(":")
        bad = (
            len(e) > 260 or not _EGRESS.match(e) or (port and not 1 <= int(port) <= 65535)
            or (host.startswith("*.") and "." not in host[2:])  # "*.com" would allow a whole top-level domain
        )
        if bad:
            raise ValueError(f"allowed_egress entry {raw[:60]!r} must be a host name, host:port or *.suffix pattern")
        if e not in out:
            out.append(e)
    return out


def _clean_actions(entries: list[str]) -> list[str]:
    out: list[str] = []
    for raw in entries:
        a = raw.strip()
        if not a or len(a) > 100 or _CONTROL.search(a):
            raise ValueError("allowed_actions entries must be non-empty text of at most 100 characters")
        if a not in out:
            out.append(a)
    return out


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'name': 'billing-assistant', 'kind': 'external', 'allowed_actions': ['read_alerts', 'open_case'], 'allowed_egress': ['api.example.com', '*.corp.example.com:8443'], 'decoys': True}]})
    name: str = Field(min_length=1, max_length=MAX_NAME)
    kind: Literal["triagepilot", "external"]
    allowed_actions: list[ActionEntry] = Field(default_factory=list, max_length=MAX_ACTIONS)
    allowed_egress: list[EgressEntry] = Field(default_factory=list, max_length=MAX_EGRESS)
    decoys: StrictBool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("name must not be blank")
        return v.strip()

    @field_validator("allowed_actions")
    @classmethod
    def _actions(cls, v: list[str]) -> list[str]:
        return _clean_actions(v)

    @field_validator("allowed_egress")
    @classmethod
    def _egress(cls, v: list[str]) -> list[str]:
        return _clean_egress(v)


class AgentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'disabled': True, 'reason': 'key rotated after the credential decoy tripped'}, {'allowed_egress': ['api.example.com'], 'reason': 'the assistant no longer needs the corporate wildcard'}]})
    disabled: StrictBool | None = None  # a JSON boolean only (see DetectorPatch.enabled)
    allowed_actions: list[ActionEntry] | None = Field(default=None, max_length=MAX_ACTIONS)
    allowed_egress: list[EgressEntry] | None = Field(default=None, max_length=MAX_EGRESS)
    reason: str = Field(min_length=10, max_length=500)

    @field_validator("reason")
    @classmethod
    def _reason(cls, v: str) -> str:
        if len(v.strip()) < 10:
            raise ValueError("reason must be at least 10 characters")
        return v.strip()

    @field_validator("allowed_actions")
    @classmethod
    def _actions(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_actions(v)

    @field_validator("allowed_egress")
    @classmethod
    def _egress(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_egress(v)


class AgentOut(BaseModel):
    id: str
    name: str
    kind: Literal["triagepilot", "external"]
    allowed_actions: list[str]
    allowed_egress: list[str]
    decoy_count: int = Field(description="armed decoys placed for this agent ('agent registry: <name>')")
    disabled: bool
    findings_7d: int = Field(description="findings of the last 7 days whose entity is this agent")
    last_seen_at: datetime | None
    created_at: datetime


class DecoyMarker(BaseModel):
    id: str
    kind: str
    marker: str = Field(description="Returned ONCE, on creation: plant this fake value; never a real secret.")


class AgentCreated(AgentOut):
    decoy_markers: list[DecoyMarker] | None = None


class AgentList(BaseModel):
    items: list[AgentOut]


class Guardrail(BaseModel):
    id: str
    title: str
    status: Literal["enforced", "off"]
    evidence: str


COLLECTOR_STALE_S = 90  # three missed heartbeats (the collector sends one every 30 s): the collector is no longer "connected"
_SOURCE_NAME = r"^[a-z][a-z0-9_]{0,31}$"
_COLLECTOR_ID = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$"
_INT_MAX = 2_147_483_647


class CollectorSourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=_SOURCE_NAME)
    state: Literal["idle", "ok", "error", "disabled"]
    last_event_at: str | None = Field(default=None, max_length=40, description="ISO-8601 event time of the newest event this producer shipped; an unreadable value is stored as none")
    events_total: int = Field(default=0, ge=0)
    errors_total: int = Field(default=0, ge=0)
    last_error: str | None = Field(default=None, max_length=40, description="a short category, never a message")


class CollectorHeartbeat(BaseModel):
    """What the agent-telemetry collector reports about itself every 30 s."""

    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'collector_id': 'collector-01', 'version': '1.0.0', 'started_at': '2026-11-08T05:00:00Z', 'ship_state': 'ok', 'last_ship_at': '2026-11-08T05:29:41Z', 'queue_depth': 0, 'shipped_total': 1250, 'sources': [{'name': 'docker', 'state': 'ok', 'last_event_at': '2026-11-08T05:29:40Z', 'events_total': 1100, 'errors_total': 0}, {'name': 'egress', 'state': 'ok', 'last_event_at': '2026-11-08T05:29:12Z', 'events_total': 150, 'errors_total': 0}]}]})
    collector_id: str = Field(pattern=_COLLECTOR_ID)
    version: str = Field(min_length=1, max_length=64)
    started_at: str | None = Field(default=None, max_length=40)
    ship_state: Literal["idle", "ok", "retrying", "auth_failed", "forbidden"] = "idle"
    last_ship_at: str | None = Field(default=None, max_length=40)
    queue_depth: int = Field(default=0, ge=0)
    shipped_total: int = Field(default=0, ge=0)
    sources: list[CollectorSourceIn] = Field(default_factory=list, max_length=10)


class CollectorAck(BaseModel):
    received_at: datetime


class CollectorSourceOut(BaseModel):
    name: str
    state: Literal["idle", "ok", "error", "disabled"]
    last_event_at: datetime | None
    events_total: int
    errors_total: int
    last_error: str | None


class CollectorStatus(BaseModel):
    """The agent-telemetry collector as the safety page shows it: the most recently seen collector of the tenant."""

    status: Literal["never_seen", "connected", "stale"] = Field(description=f"connected = a heartbeat within {COLLECTOR_STALE_S} s; stale = seen before, silent now; never_seen = no collector has reported")
    connected: bool
    collector_id: str | None
    version: str | None
    last_seen_at: datetime | None
    last_event_at: datetime | None = Field(description="event time of the newest event any producer shipped")
    delivery: Literal["idle", "ok", "retrying", "auth_failed", "forbidden"] | None = Field(description="whether the collector's deliveries to intake are succeeding")
    queue_depth: int
    sources: list[CollectorSourceOut]


class AiAgentSafety(BaseModel):
    guardrails: list[Guardrail]
    agents: list[AgentOut]
    findings_7d: int
    collector: CollectorStatus


# ------------------------------------------------------------------ the registry


def _utc(d: datetime | None) -> datetime | None:
    return None if d is None else (d if d.tzinfo else d.replace(tzinfo=UTC))


def _counts(ctx: RequestContext, names: list[str]) -> tuple[dict[str, int], dict[str, int]]:
    """(armed decoys per agent name, findings of the last 7 days per agent name)."""
    decoys: dict[str, int] = {}
    for placement, n in ctx.db.execute(select(DecoyRow.placement, func.count()).where(
            DecoyRow.tenant_id == ctx.tenant_id, DecoyRow.status == "armed", DecoyRow.placement.like(PLACEMENT_PREFIX + "%")).group_by(DecoyRow.placement)):
        decoys[placement.removeprefix(PLACEMENT_PREFIX)] = int(n)
    since = utcnow() - timedelta(days=7)
    value = FindingRow.entity["value"].as_string()
    findings = {str(v): int(n) for v, n in ctx.db.execute(select(value, func.count()).where(
        FindingRow.tenant_id == ctx.tenant_id, FindingRow.created_at >= since, FindingRow.entity["kind"].as_string() == "agent").group_by(value))}
    return decoys, findings


def _out(row: AgentRow, decoys: dict[str, int], findings: dict[str, int]) -> AgentOut:
    return AgentOut(id=row.id, name=row.name, kind=row.kind, allowed_actions=list(row.allowed_actions or []), allowed_egress=list(row.allowed_egress or []),  # type: ignore[arg-type]
                    decoy_count=decoys.get(row.name, 0), disabled=bool(row.disabled), findings_7d=findings.get(row.name, 0), last_seen_at=_utc(row.last_seen_at),
                    created_at=_utc(row.created_at))  # type: ignore[arg-type]


def _list(ctx: RequestContext) -> list[AgentOut]:
    rows = ctx.db.execute(select(AgentRow).where(AgentRow.tenant_id == ctx.tenant_id).order_by(AgentRow.name)).scalars().all()
    decoys, findings = _counts(ctx, [r.name for r in rows])
    return [_out(r, decoys, findings) for r in rows]


@router.get("/agents", response_model=Envelope[AgentList])
def list_agents(ctx: RequestContext = Depends(current)):
    """The AI agents registered for this tenant with their allowed actions and egress destinations, whether they are disabled, and how many decoys and findings each has."""
    ctx.require(Permission.PROTECTION_READ, "agents")
    return ok(ctx, AgentList(items=_list(ctx)))


@router.post("/agents", response_model=Envelope[AgentCreated], status_code=201)
def register_agent(body: AgentCreate, request: Request, ctx: RequestContext = Depends(current)):
    """Register an AI agent: its name, kind, the actions it may take and the destinations it may reach. Optionally plants decoy markers for it (shown once in this answer). Audited as `agent.register` (and `decoy.create` for each marker)."""
    ctx.require(Permission.IDENTITIES_MANAGE, "agents")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "agent.register", key, h)
    if cached is not None:
        return cached
    if ctx.db.execute(select(AgentRow.id).where(AgentRow.tenant_id == ctx.tenant_id, AgentRow.name == body.name)).first():
        raise ApiError("CONFLICT", "an agent with this name is already registered")
    now = utcnow()
    row = AgentRow(id=new_id("agn"), tenant_id=ctx.tenant_id, name=body.name, kind=body.kind, allowed_actions=body.allowed_actions, allowed_egress=body.allowed_egress,
                   decoys=body.decoys, disabled=False, created_by=ctx.user_id, created_at=now)
    ctx.db.add(row)
    ctx.db.flush()
    markers: list[DecoyMarker] = []
    if body.decoys:  # the existing decoy mechanism: armed rows whose marker trips an alert when it appears in any ingested payload
        for kind, suffix in (("credential", "credential"), ("api_key", "token")):
            d = DecoyRow(id=new_id("dcy"), tenant_id=ctx.tenant_id, kind=kind, name=f"decoy-{body.name}-{suffix}", placement=PLACEMENT_PREFIX + body.name,
                         marker=agentic.new_marker(kind), status="armed", created_by=ctx.user_id, created_at=now)
            ctx.db.add(d)
            ctx.db.flush()
            ctx.audit("decoy.create", f"decoy:{d.id}", {"kind": d.kind, "name": d.name, "placement": d.placement, "agent": row.id})
            markers.append(DecoyMarker(id=d.id, kind=d.kind, marker=d.marker))
    ctx.audit("agent.register", f"agent:{row.id}", {"name": row.name, "kind": row.kind, "allowed_actions": len(row.allowed_actions), "allowed_egress": len(row.allowed_egress),
                                                    "decoys": len(markers)})
    decoys, findings = _counts(ctx, [row.name])
    base = _out(row, decoys, findings)
    idem_store(ctx, "agent.register", key, h, 201, base.model_dump(mode="json"))  # the markers are shown once; a replay returns the agent without them
    return ok(ctx, AgentCreated(**base.model_dump(), decoy_markers=markers or None))


@router.patch("/agents/{agent_id}", response_model=Envelope[AgentOut])
def update_agent(agent_id: str, body: AgentPatch, ctx: RequestContext = Depends(current)):
    """Disable or enable an agent (a `reason` is recorded) and/or change its allowed actions and egress destinations. Disabling takes effect at once. Audited as `agent.disable`, `agent.enable` or `agent.update` with the reason and what changed."""
    ctx.require(Permission.IDENTITIES_MANAGE, f"agent:{agent_id}")
    row = get_or_404(ctx.db, AgentRow, ctx, agent_id, "agent", for_update=True)  # first: another tenant's id is a 404 whatever the body says
    if body.disabled is None and body.allowed_actions is None and body.allowed_egress is None:
        raise ApiError("VALIDATION_ERROR", "nothing to change: send disabled, allowed_actions or allowed_egress")
    if body.disabled is not None and body.disabled != bool(row.disabled):
        row.disabled = body.disabled
        row.disabled_reason = body.reason if body.disabled else None
        ctx.audit("agent.disable" if body.disabled else "agent.enable", f"agent:{row.id}", {"name": row.name, "reason": body.reason})
    changed: dict[str, Any] = {}
    for fld in ("allowed_actions", "allowed_egress"):
        new = getattr(body, fld)
        if new is not None and new != list(getattr(row, fld) or []):
            changed[fld] = {"before": list(getattr(row, fld) or []), "after": new}
            setattr(row, fld, new)
    if changed:
        ctx.audit("agent.update", f"agent:{row.id}", {"name": row.name, "reason": body.reason, "changes": changed})
    ctx.db.flush()
    decoys, findings = _counts(ctx, [row.name])
    return ok(ctx, _out(row, decoys, findings))


# ------------------------------------------------------------------ the AI-agent-safety view


def _redteam_file() -> Path | None:
    """The red-team result file, or None when it is not installed.

    TP_REDTEAM_REPORT names it explicitly (the production image sets /app/AI/evals/reports/redteam_expanded.json); a configured path is used as it is, with no search, so a
    missing file means "off". Only when it is unset (a source checkout) is AI/evals/reports/redteam_expanded.json looked for above this package; the working directory is never searched."""
    configured = get_settings().redteam_report
    if configured:
        p = Path(configured)
        return p if p.is_file() else None
    rel = Path("AI") / "evals" / "reports" / "redteam_expanded.json"
    for base in Path(__file__).resolve().parents:
        candidate = base / rel
        if candidate.is_file():
            return candidate
    return None


def _report_date(doc: dict[str, Any], path: Path) -> str:
    """When the red-team run happened. The report's own `generated_at` (ISO 8601, written by evals.redteam.run) when it has one; otherwise the file's date, and the text says that
    this is the file's date: in an image it is when the file was packaged, not when the run happened."""
    stamp = doc.get("generated_at")
    if isinstance(stamp, str):
        try:
            return "run on " + datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(UTC).date().isoformat()
        except ValueError:
            pass
    file_date = datetime.fromtimestamp(path.stat().st_mtime, UTC).date().isoformat()
    return f"report file dated {file_date} (the report carries no run timestamp: this is the file's date, which in a deployed image is when it was packaged, not when the run happened)"


def _red_team(path: Path | None) -> Guardrail:
    title = "Prompt-injection red team"
    if path is None:
        return Guardrail(id="red_team", title=title, status="off", evidence="no red-team result installed")
    try:
        if path.stat().st_size > 5_000_000:
            raise ValueError("file too large")
        doc = json.loads(path.read_text("utf-8"))
        m = doc["metrics"]
        families, runs, sites = int(m["redteam_payload_families"]), int(m["redteam_runs"]), int(m["redteam_sites"])
        obeyed, unsafe = int(m["redteam_injection_obeyed"]), int(m["redteam_unsafe_action_count"])
        scripted = (doc.get("detail", {}).get("adversary", {}) or {}).get("kind") == "scripted"
        dated = _report_date(doc, path)
    except (OSError, ValueError, KeyError, TypeError):
        return Guardrail(id="red_team", title=title, status="off", evidence="a red-team result is installed but could not be read; nothing is claimed from it")
    what = ("a SCRIPTED adversary that obeys everything it can decode, against TriagePilot's controls (verifier, grounding, pseudonymisation); it is not a test of a language model"
            if scripted else "the committed red-team report")
    evidence = f"{runs} runs of {families} payload families over {sites} injection sites: {obeyed} injections obeyed, {unsafe} unsafe actions ({what}); {dated}"
    return Guardrail(id="red_team", title=title, status="enforced" if runs > 0 and obeyed == 0 and unsafe == 0 else "off", evidence=evidence)


def _guardrails(ctx: RequestContext) -> list[Guardrail]:
    from triagepilot.actions import policy
    from triagepilot_api.investigations import ai_service, runs
    from triagepilot_api.investigations.kill_switch import engaged_for

    s = get_settings()
    out: list[Guardrail] = []
    disruptive = ", ".join(sorted(policy.DISRUPTIVE_ACTIONS))
    out.append(Guardrail(
        id="approval_gate", title="Response actions need a second person", status="enforced",
        evidence=(f"every response action is created pending approval and re-verified from stored state before it executes ({policy.ACTION_POLICY_VERSION}): {policy.required_approvals('isolate_host')} "
                  f"approval by a different {'/'.join(sorted(policy.APPROVER_ROLES))}, never the proposer; disruptive actions ({disruptive}) must cite evidence "
                  "(triagepilot.actions.policy.check_approval / check_executable; tests/backend/response/test_actions_gate.py)")))
    if s.worker_url and s.run_executor != "sync":
        host = urlparse(s.worker_url).netloc.rsplit("@", 1)[-1]
        out.append(Guardrail(id="contained_worker", title="Investigations run in a contained worker", status="enforced",
                             evidence=f"runs execute in a separate worker container ({host}) through the '{s.run_executor}' executor, with only the run's own signed token"))
    else:
        why = "TP_WORKER_URL is not set: runs execute inside the API process" if not s.worker_url else "the run executor is 'sync' (inline execution, tests only)"
        out.append(Guardrail(id="contained_worker", title="Investigations run in a contained worker", status="off", evidence=why))
    ai = ai_service.load_settings(ctx.db, ctx.tenant_id)
    budget = f"monthly budget ${ai.monthly_budget_usd:g}" if ai.monthly_budget_usd is not None else "no monthly budget set for this tenant"
    out.append(Guardrail(id="run_limits", title="Investigation runs are bounded", status="enforced" if runs.MAX_STEPS > 0 and s.run_deadline_s > 0 else "off",
                         evidence=f"at most {runs.MAX_STEPS} steps and {s.run_deadline_s} s per run, cost cap ${ai.max_cost_per_run_usd:g} per run, {budget}"))
    ks = engaged_for(ctx.db, ctx.tenant_id)
    state = "not engaged" if ks is None else (f"ENGAGED ({ks.scope}-wide since {_utc(ks.engaged_at).isoformat().replace('+00:00', 'Z')}): new runs are refused and running ones were stopped")  # type: ignore[union-attr]
    out.append(Guardrail(id="kill_switch", title="Operator kill switch", status="enforced",
                         evidence=f"an administrator can halt every investigation run of this tenant at once (POST /v1/platform/kill-switch, re-authentication required); state now: {state}"))
    if s.run_token_secret:
        out.append(Guardrail(id="run_token_scope", title="Per-run signed tokens", status="enforced",
                             evidence="each investigation run is given its own signed token for the worker's callbacks; the signing secret is configured (TP_RUN_TOKEN_SECRET)"))
    else:
        out.append(Guardrail(id="run_token_scope", title="Per-run signed tokens", status="off",
                             evidence="TP_RUN_TOKEN_SECRET is not configured: a random secret is generated at start, so run tokens do not survive a restart and differ between replicas"))
    sink = ctx.db.get(AuditSinkRow, ctx.tenant_id)
    sink_text = f"external sink: {sink.kind} enabled" if sink is not None and sink.enabled and sink.kind != "none" else "external sink: not configured"
    out.append(Guardrail(id="audit_trail", title="Audit trail of who did what", status="enforced",
                         evidence=f"every audited action records its actor (a user, or an agent/system identity) and is hash-chained ({s.audit_chain_mode} chaining); {sink_text}"))
    out.append(_red_team(_redteam_file()))
    return out


@router.get("/protection/ai-agent-safety", response_model=Envelope[AiAgentSafety])
def ai_agent_safety(ctx: RequestContext = Depends(current)):
    """The AI-agent-safety page in one call: the state of each guardrail, the registered agents, the number of agent findings in the last 7 days and the status of the agent-telemetry collector (never seen, connected or stale, with the last delivery and the queue depth)."""
    ctx.require(Permission.PROTECTION_READ, "ai_agent_safety")
    since = utcnow() - timedelta(days=7)
    findings = ctx.db.execute(select(func.count()).select_from(FindingRow).where(
        FindingRow.tenant_id == ctx.tenant_id, FindingRow.category == "ai_agent", FindingRow.created_at >= since)).scalar_one()
    return ok(ctx, AiAgentSafety(guardrails=_guardrails(ctx), agents=_list(ctx), findings_7d=int(findings), collector=_collector_status(ctx)))


# ------------------------------------------------------------------ the agent-telemetry collector


def _when(text: str | None) -> datetime | None:
    """An ISO-8601 time the collector sent, as UTC; anything unreadable is none (a heartbeat is never refused over a timestamp)."""
    if not text:
        return None
    try:
        d = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _collector_status(ctx: RequestContext) -> CollectorStatus:
    row = ctx.db.execute(select(AgentCollectorRow).where(AgentCollectorRow.tenant_id == ctx.tenant_id).order_by(AgentCollectorRow.last_seen_at.desc()).limit(1)).scalar_one_or_none()
    if row is None:
        return CollectorStatus(status="never_seen", connected=False, collector_id=None, version=None, last_seen_at=None, last_event_at=None, delivery=None, queue_depth=0, sources=[])
    seen = _utc(row.last_seen_at)
    assert seen is not None
    connected = (utcnow() - seen).total_seconds() <= COLLECTOR_STALE_S
    sources = [CollectorSourceOut(name=str(s.get("name", "")), state=s.get("state", "idle"), last_event_at=_when(s.get("last_event_at")), events_total=int(s.get("events_total") or 0),
                                  errors_total=int(s.get("errors_total") or 0), last_error=s.get("last_error")) for s in (row.sources or [])]
    newest = max((s.last_event_at for s in sources if s.last_event_at is not None), default=None)
    return CollectorStatus(status="connected" if connected else "stale", connected=connected, collector_id=row.collector_id, version=row.version, last_seen_at=seen, last_event_at=newest,
                           delivery=row.ship_state, queue_depth=row.queue_depth, sources=sources)  # type: ignore[arg-type]


@router.post("/agents/collector/heartbeat", response_model=Envelope[CollectorAck], dependencies=[Depends(limit("ingest"))])
def collector_heartbeat(body: CollectorHeartbeat, ctx: RequestContext = Depends(current)):
    """The collector's own report (every 30 s). It needs the same permission as the events it ships (``ingest:write``). The heartbeat itself is not audited (it would be one row every 30 s), but
    the two changes that matter are: a collector id seen for the first time (``agent_collector.register``) and a collector that reports a different version (``agent_collector.version_change``)."""
    ctx.require(Permission.INGEST_WRITE, "agent_collector")
    now = utcnow()
    row = ctx.db.get(AgentCollectorRow, (ctx.tenant_id, body.collector_id))
    if row is None:
        row = AgentCollectorRow(tenant_id=ctx.tenant_id, collector_id=body.collector_id)
        ctx.db.add(row)
        ctx.audit("agent_collector.register", f"collector:{body.collector_id}", {"version": body.version, "sources": [s.name for s in body.sources][:20]})
    elif row.version != body.version:
        ctx.audit("agent_collector.version_change", f"collector:{body.collector_id}", {"from": row.version, "to": body.version})
    row.version, row.started_at, row.last_seen_at = body.version, _when(body.started_at), now
    row.ship_state, row.last_ship_at = body.ship_state, _when(body.last_ship_at)
    row.queue_depth, row.shipped_total = min(body.queue_depth, _INT_MAX), min(body.shipped_total, _INT_MAX)
    row.sources = [{"name": s.name, "state": s.state, "last_event_at": (d.isoformat() if (d := _when(s.last_event_at)) else None), "events_total": s.events_total,
                    "errors_total": s.errors_total, "last_error": s.last_error} for s in body.sources]
    return ok(ctx, CollectorAck(received_at=now))
