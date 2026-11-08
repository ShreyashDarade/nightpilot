from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot.connectors import CONNECTOR_MANIFESTS, run_connection_test
from triagepilot.telemetry import new_id, redact, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core import net_guard, pem
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.serializers import connector_out
from triagepilot_api.db.models import ConnectorJobRow, ConnectorRow, ConnectorStateRow, RawEventRow
from triagepilot_api.intake import connector_runtime
from triagepilot_api.response import wazuh_runtime
from triagepilot_api.routes.helpers import get_or_404, ok
from triagepilot_api.trust import secret_store
from triagepilot_api.work import ticketing as ticketing_runtime
from triagepilot_schemas import Connector, ConnectorCreate, ConnectorHealth

router = APIRouter(route_class=UnitOfWorkRoute, tags=["connectors"])

CONFIGURED_TYPES = ("wazuh", "elastic", "webhook_action", "wazuh_response", *ticketing_runtime.TYPES)  # connectors whose config is validated field by field
MAX_BACKFILL_DAYS = 31


class TestResult(BaseModel):
    ok: bool
    diagnostics: list[str]


class ConnectorType(BaseModel):
    type: str
    version: str
    title: str
    category: str
    description: str
    capabilities: list[str]
    required_scopes: list[str]
    fields_collected: list[str]
    egress_destinations: list[str]
    supported_versions: list[str]
    supported_actions: list[str]
    rate_limit: str
    retry_policy: str
    licensing_note: str
    data_classification: str
    known_limitations: list[str]
    secret: dict[str, str] | None = None  # {label, format} of the write-only secret, if the connector needs one
    config_fields: list[dict[str, Any]]


class ConnectorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    config: dict[str, Any] | None = None


class RotateSecret(BaseModel):
    model_config = ConfigDict(extra="forbid")
    secret: str | None = Field(default=None, min_length=1, max_length=4096)
    indexer_secret: str | None = Field(default=None, min_length=1, max_length=4096)  # wazuh_response: the indexer password, stored beside the main secret

    @model_validator(mode="after")
    def _something_to_rotate(self) -> RotateSecret:
        if self.secret is None and self.indexer_secret is None:
            raise ValueError("send 'secret' and/or 'indexer_secret'")
        return self

    def __repr_args__(self):  # noqa: ANN204 - never in a repr/log
        return []


class BackfillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_: datetime = Field(alias="from")
    to: datetime


class ConnectorJob(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: str
    connector_id: str
    kind: str
    status: str
    from_: datetime = Field(alias="from", serialization_alias="from")
    to: datetime
    progress: dict[str, Any]
    error_category: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


def _job_out(r: ConnectorJobRow) -> dict[str, Any]:
    return ConnectorJob(id=r.id, connector_id=r.connector_id, kind=r.kind, status=r.status, from_=r.window_from, to=r.window_to, progress=r.progress or {},
                        error_category=r.error_category, created_at=r.created_at, started_at=r.started_at,
                        finished_at=r.finished_at).model_dump(mode="json", by_alias=True)


INDEXER_SECRET_TYPES = ("wazuh_response",)


def indexer_ref(tenant_id: str, connector_id: str) -> str:
    """Where the second credential (the indexer password) is stored: the connector's own secret reference plus ``.indexer`` (no schema column; deleted with the connector).
    response/wazuh_runtime.build() derives the same reference."""
    return secret_store.ref_for(tenant_id, connector_id) + ".indexer"


def _check_indexer_secret_type(ctype: str, indexer_secret: str | None) -> None:
    if indexer_secret is not None and ctype not in INDEXER_SECRET_TYPES:
        raise ApiError("VALIDATION_ERROR", f"'indexer_secret' applies to {', '.join(INDEXER_SECRET_TYPES)} connectors only")


STATS_TTL_S = 15.0  # how old the per-source figures of the LIST may be (the detail view and every write answer are always live)
_stats_cache: dict[tuple[str, str], tuple[float, int, datetime | None]] = {}
_stats_lock = threading.Lock()


def _source_stats(db: Any, tenant_id: str, types: set[str], *, cached: bool) -> dict[str, tuple[int, datetime | None]]:  # noqa: ANN401
    """(events in the last 24 h, newest event time) of the tenant's raw events per source type: ONE pair of index lookups per distinct type, however many connectors share it.
    With ``cached`` a figure younger than ``STATS_TTL_S`` is reused (the list is polled by the console); without it every figure is read now."""
    out: dict[str, tuple[int, datetime | None]] = {}
    now_m = time.monotonic()
    missing: list[str] = []
    for t in sorted(types):
        with _stats_lock:
            hit = _stats_cache.get((tenant_id, t))
        if cached and hit is not None and hit[0] > now_m:
            out[t] = (hit[1], hit[2])
        else:
            missing.append(t)
    since = utcnow() - timedelta(hours=24)
    for t in missing:
        count = db.execute(select(func.count()).select_from(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.source == t, RawEventRow.received_at >= since)).scalar_one()
        last = db.execute(select(func.max(RawEventRow.received_at)).where(RawEventRow.tenant_id == tenant_id, RawEventRow.source == t)).scalar_one()
        out[t] = (int(count), last)
        with _stats_lock:
            _stats_cache[(tenant_id, t)] = (now_m + STATS_TTL_S, int(count), last)
    return out


def _with_live_health(ctx: RequestContext, row: ConnectorRow, indexer_refs: set[str] | None = None, stats: dict[str, tuple[int, datetime | None]] | None = None) -> Connector:
    refs = indexer_refs if indexer_refs is not None else {r for r in secret_store.list_refs(ctx.db, ctx.tenant_id) if r.endswith(".indexer")}
    out = connector_out(row, has_indexer_secret=indexer_ref(ctx.tenant_id, row.id) in refs)
    count, last = (stats or _source_stats(ctx.db, ctx.tenant_id, {row.type}, cached=False))[row.type]
    h = out.health.model_copy(update={"events_24h": int(count), "last_success_at": last or out.health.last_success_at})
    return out.model_copy(update={"health": h})


# ------------------------------------------------------------------ config validation


def _check_dest(ctx: RequestContext, kind: str, url: str) -> None:
    try:
        net_guard.check_url(url)
    except net_guard.OutboundBlocked as e:
        if e.reason == "unresolvable":
            return  # DNS may simply not be ready yet (or only resolve from inside the network): the test/poll reports it with a clear diagnostic
        ctx.deferred_audits.append(dict(action="security.outbound_blocked", resource=kind, result="denied",
                                        details={"reason": e.reason, "host": (urlparse(url).hostname or "")[:120]}))
        raise ApiError("VALIDATION_ERROR", f"the destination is not allowed ({e.reason}); ask an administrator to allow-list it (TP_OUTBOUND_ALLOW)") from None


LONG_STRING_FIELDS = {"agent_ids": 2000, "host_agent_ids": 2000}  # lists of ids (about 20 characters per host): a fleet does not fit in 200


def _without_pem(config: dict[str, Any]) -> dict[str, Any]:
    """A certificate is public data and base64 text: keep it out of the secret-looking-value check (a run of capitals and digits in it could match a key pattern by chance)."""
    return {k: v for k, v in config.items() if k != "ca_pem"}


def validate_config(ctx: RequestContext, ctype: str, config: dict[str, Any]) -> dict[str, Any]:
    """Field-by-field validation for the connectors that have a manifest-described config. Unknown keys are refused so a typo cannot silently
    leave a setting at its default; values that ARE given must be valid; destinations go through the SSRF guard. Required-but-missing settings
    are not an error here: the connector can exist as a draft, and ``/test`` says exactly what is missing."""
    if ctype not in CONFIGURED_TYPES:
        return config
    fields = {f["name"]: f for f in CONNECTOR_MANIFESTS[ctype].config_fields}
    unknown = sorted(set(config) - set(fields))
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown setting(s): {', '.join(unknown)}", [{"allowed": sorted(fields)}])
    for name, f in fields.items():
        if name not in config:  # missing required settings are reported by /test (a connector may be created as a draft)
            continue
        v = config[name]
        kind = f["type"]
        if kind == "url":
            if not isinstance(v, str) or urlparse(v).scheme not in ("http", "https") or not urlparse(v).hostname:
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be an http(s) URL")
            _check_dest(ctx, f"connector:{ctype}", v)
        elif kind == "integer":
            if isinstance(v, bool) or not isinstance(v, int) or not (f.get("min", 0) <= v <= f.get("max", 10**9)):
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be an integer between {f.get('min', 0)} and {f.get('max')}")
        elif kind == "boolean":
            if not isinstance(v, bool):
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be true or false")
        elif kind == "enum":
            if v not in f["options"]:
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be one of {', '.join(f['options'])}")
        elif kind == "multi":
            if not isinstance(v, list) or not v or any(x not in f["options"] for x in v):
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be a non-empty list drawn from {', '.join(f['options'])}")
        elif kind == "pem":
            if not isinstance(v, str):
                raise ApiError("VALIDATION_ERROR", f"'{name}' must be PEM text")
            try:
                config = {**config, name: pem.validate(v)}
            except pem.PemError as e:
                raise ApiError("VALIDATION_ERROR", f"'{name}': {e}") from None
        elif kind == "string" and (not isinstance(v, str) or len(v) > LONG_STRING_FIELDS.get(name, 200)):
            raise ApiError("VALIDATION_ERROR", f"'{name}' must be a string up to {LONG_STRING_FIELDS.get(name, 200)} characters")
    if config.get("verify_tls") is False:
        from triagepilot_api.core.config import get_settings

        if get_settings().env == "prod":
            raise ApiError("VALIDATION_ERROR", "verify_tls=false is not allowed in production")
    return config


# ------------------------------------------------------------------ catalogue


@router.get("/connector-types", response_model=Envelope[list[ConnectorType]])
def connector_types(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, "connector_types")
    out = []
    for m in CONNECTOR_MANIFESTS.values():
        out.append(ConnectorType(
            type=m.type, version=m.version, title=m.title or m.type, category=m.category, description=m.description, capabilities=list(m.capabilities),
            required_scopes=list(m.required_scopes), fields_collected=list(m.fields_collected), egress_destinations=list(m.egress_destinations),
            supported_versions=list(m.supported_versions), supported_actions=list(m.supported_actions), rate_limit=m.rate_limit,
            retry_policy=m.retry_policy, licensing_note=m.licensing_note, data_classification=m.data_classification,
            known_limitations=list(m.known_limitations), secret={"label": m.secret_label, "format": m.secret_format} if m.secret_label else None,
            config_fields=[dict(f) for f in m.config_fields],
        ))
    return ok(ctx, out)


# ------------------------------------------------------------------ connectors


@router.get("/connectors", response_model=Envelope[list[Connector]])
def list_connectors(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, "connectors")
    rows = ctx.db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == ctx.tenant_id).order_by(ConnectorRow.created_at)).scalars().all()
    refs = {r for r in secret_store.list_refs(ctx.db, ctx.tenant_id) if r.endswith(".indexer")}  # one query, not one per connector
    stats = _source_stats(ctx.db, ctx.tenant_id, {r.type for r in rows}, cached=True)  # the figures are per source type: one pair of lookups per type, not two per connector
    return ok(ctx, [_with_live_health(ctx, r, refs, stats) for r in rows])


@router.get("/connectors/{connector_id}", response_model=Envelope[Connector])
def get_connector(connector_id: str, ctx: RequestContext = Depends(current)):
    """One connector as the list shows it (secrets never returned, a pinned certificate only as its summary): what to read before editing its config."""
    ctx.require(Permission.CONNECTORS_READ, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    refs = {r for r in secret_store.list_refs(ctx.db, ctx.tenant_id) if r.endswith(".indexer")}
    return ok(ctx, _with_live_health(ctx, row, refs))


@router.post("/connectors", response_model=Envelope[Connector], status_code=201)
def create_connector(body: ConnectorCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, "connectors")
    if body.type in ticketing_runtime.TYPES and body.secret:  # ticketing: storing a credential that will be sent to a destination is a re-authentication moment
        check_reauth(ctx, request, required=True, resource="connectors")
    if redact(_without_pem(body.config)) != _without_pem(body.config):  # secret-looking keys/values must go through `secret`
        raise ApiError("VALIDATION_ERROR", "config must not contain secrets; pass credentials via the write-only 'secret' field")
    config = validate_config(ctx, body.type, body.config)
    _check_indexer_secret_type(body.type, body.indexer_secret)
    cid = new_id("con")
    ref = secret_store.put(ctx.db, ctx.tenant_id, secret_store.ref_for(ctx.tenant_id, cid), body.secret, ctx.user_id) if body.secret else None
    if body.indexer_secret:
        secret_store.put(ctx.db, ctx.tenant_id, indexer_ref(ctx.tenant_id, cid), body.indexer_secret, ctx.user_id)
    row = ConnectorRow(
        id=cid, tenant_id=ctx.tenant_id, type=body.type, name=body.name.strip()[:200], secret_ref=ref, config=config,
        config_version=1, paused=False, health={"status": "healthy"}, created_at=utcnow(),
    )
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("connector.create", f"connector:{cid}", {"type": body.type, "auth_configured": bool(ref), "has_indexer_auth": bool(body.indexer_secret), "config_keys": sorted(config)})
    return ok(ctx, connector_out(row, has_indexer_secret=bool(body.indexer_secret)))


@router.patch("/connectors/{connector_id}", response_model=Envelope[Connector])
def update_connector(connector_id: str, body: ConnectorUpdate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    if body.name is None and body.config is None:
        raise ApiError("VALIDATION_ERROR", "nothing to change: send name and/or config")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector", for_update=True)
    merged: dict[str, Any] | None = None
    if body.config is not None:  # MERGE semantics: a key that is absent keeps its stored value, an explicit null removes the key; every resulting setting is validated as on create
        merged = {**(row.config or {}), **body.config}
        merged = {k: v for k, v in merged.items() if v is not None}
    if row.type in ticketing_runtime.TYPES and merged is not None and any(merged.get(k) != (row.config or {}).get(k) for k in ("base_url", "auth")):
        check_reauth(ctx, request, required=True, resource=f"connector:{connector_id}")  # ticketing: the stored credential would go to a new destination
    changed: list[str] = []
    if body.name is not None and body.name.strip() != row.name:
        row.name = body.name.strip()[:200]
        changed.append("name")
    if body.config is not None:
        if redact(_without_pem(body.config)) != _without_pem(body.config):
            raise ApiError("VALIDATION_ERROR", "config must not contain secrets; use rotate-secret")
        incoming = dict(merged or {})
        stored_pem = (row.config or {}).get("ca_pem")
        if stored_pem and incoming.get("ca_pem") == pem.summary(stored_pem):  # the console sends back what a listing showed (the summary): that means 'keep the certificate'
            incoming["ca_pem"] = stored_pem
        config = validate_config(ctx, row.type, incoming)
        if config != row.config:
            changed += sorted({k for k in set(config) | set(row.config or {}) if config.get(k) != (row.config or {}).get(k)})
            row.config = config
            row.config_version += 1
            connector_runtime.reset_state(ctx.db, ctx.tenant_id, row.id)  # new settings: forget backoff and any "credential rejected" block
    if changed:
        ctx.audit("connector.update", f"connector:{row.id}", {"changed": changed, "config_version": row.config_version})
    ctx.db.flush()
    return ok(ctx, _with_live_health(ctx, row))


class ConnectorRemoved(BaseModel):
    id: str
    removed: bool = True


@router.delete("/connectors/{connector_id}", response_model=Envelope[ConnectorRemoved])
def delete_connector(connector_id: str, request: Request, ctx: RequestContext = Depends(current)):
    """Remove a connector with its stored secret, poll state and backfill jobs. Events and alerts it already delivered are untouched. A ticketing connector that still has
    ticket links is refused (409): the links are the case's record of its tickets; pause the connector instead."""
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector", for_update=True)
    if row.type in ticketing_runtime.TYPES:
        check_reauth(ctx, request, required=True, resource=f"connector:{connector_id}")
        from triagepilot_api.db.ticketing_models import TicketLinkRow

        if ctx.db.execute(select(func.count()).select_from(TicketLinkRow).where(TicketLinkRow.tenant_id == ctx.tenant_id, TicketLinkRow.connector_id == row.id)).scalar_one():
            raise ApiError("CONFLICT", "the connector has ticket links on cases; pause it instead of deleting it")
    for model in (ConnectorStateRow, ConnectorJobRow):
        ctx.db.query(model).filter(model.tenant_id == ctx.tenant_id, model.connector_id == row.id).delete(synchronize_session=False)
    if row.secret_ref:
        secret_store.delete(ctx.db, ctx.tenant_id, row.secret_ref)
    had_indexer = secret_store.delete(ctx.db, ctx.tenant_id, indexer_ref(ctx.tenant_id, row.id))
    ctx.audit("connector.delete", f"connector:{row.id}", {"type": row.type, "name": row.name[:80], "stored_value_removed": bool(row.secret_ref) or had_indexer})
    ctx.db.delete(row)
    ctx.db.flush()
    return ok(ctx, ConnectorRemoved(id=connector_id))


@router.post("/connectors/{connector_id}/rotate-secret", response_model=Envelope[Connector])
def rotate_secret(connector_id: str, body: RotateSecret, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    check_reauth(ctx, request, required=True, resource=f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector", for_update=True)
    _check_indexer_secret_type(row.type, body.indexer_secret)
    rotated: list[str] = []
    if body.secret is not None:
        row.secret_ref = secret_store.put(ctx.db, ctx.tenant_id, row.secret_ref or secret_store.ref_for(ctx.tenant_id, row.id), body.secret, ctx.user_id)
        rotated.append("secret")
    if body.indexer_secret is not None:
        secret_store.put(ctx.db, ctx.tenant_id, indexer_ref(ctx.tenant_id, row.id), body.indexer_secret, ctx.user_id)
        rotated.append("indexer_secret")
    row.config_version += 1
    connector_runtime.reset_state(ctx.db, ctx.tenant_id, row.id)
    ctx.audit("connector.rotate_secret", f"connector:{row.id}", {"config_version": row.config_version, "rotated": rotated, **({"has_indexer_auth": True} if body.indexer_secret is not None else {})})  # never a value, not even the last 4. (The key is not named ..._secret: triagepilot.telemetry.redact masks every key that contains "secret", flag included)
    ctx.db.flush()
    return ok(ctx, _with_live_health(ctx, row))


@router.post("/connectors/{connector_id}/test", response_model=Envelope[TestResult])
def test_connector(connector_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    good, diag = run_connection_test(row.type, row.config, bool(row.secret_ref))
    if good and row.type in connector_runtime.PULL_TYPES:
        good, diag = connector_runtime.test_live(row.type, dict(row.config or {}), secret_store.get(ctx.db, ctx.tenant_id, row.secret_ref))
    elif good and row.type in ticketing_runtime.TYPES:
        good, diag = ticketing_runtime.test_live(row.type, dict(row.config or {}), secret_store.get(ctx.db, ctx.tenant_id, row.secret_ref))
    elif good and row.type == wazuh_runtime.TYPE:  # a real call to the manager (verified TLS, credentials, the agents' state), not just 'the settings are present'
        ctx.db.rollback()
        good, diag = wazuh_runtime.test_live(ctx.db, row)
    ctx.audit("connector.test", f"connector:{row.id}", {"ok": good})
    return ok(ctx, TestResult(ok=good, diagnostics=diag))


@router.get("/connectors/{connector_id}/health", response_model=Envelope[ConnectorHealth])
def connector_health(connector_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    return ok(ctx, _with_live_health(ctx, row).health)


def _set_paused(ctx: RequestContext, connector_id: str, paused: bool) -> Connector:
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector", for_update=True)
    if row.paused == paused:
        raise ApiError("CONFLICT", "connector is already " + ("paused" if paused else "running"))
    row.paused = paused
    row.config_version += 1
    ctx.audit("connector.pause" if paused else "connector.resume", f"connector:{row.id}", {"config_version": row.config_version})
    ctx.db.flush()
    return _with_live_health(ctx, row)


@router.post("/connectors/{connector_id}/pause", response_model=Envelope[Connector])
def pause(connector_id: str, ctx: RequestContext = Depends(current)):
    return ok(ctx, _set_paused(ctx, connector_id, True))


@router.post("/connectors/{connector_id}/resume", response_model=Envelope[Connector])
def resume(connector_id: str, ctx: RequestContext = Depends(current)):
    return ok(ctx, _set_paused(ctx, connector_id, False))


# ------------------------------------------------------------------ polling and backfill


class Accepted(BaseModel):
    queued: bool = True


@router.post("/connectors/{connector_id}/poll", response_model=Envelope[Accepted], status_code=202)
def poll_now(connector_id: str, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    """Ask for a poll right now (the schedule keeps running). Runs after this request commits."""
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    if row.type not in connector_runtime.PULL_TYPES:
        raise ApiError("VALIDATION_ERROR", "this connector type does not poll")
    if row.paused:
        raise ApiError("CONFLICT", "connector is paused")
    if (row.config or {}).get("poll_enabled") is False:
        raise ApiError("CONFLICT", "polling is turned off for this connector (poll_enabled=false)")
    st = ctx.db.get(ConnectorStateRow, row.id)
    if st is not None and st.blocked_config_version == row.config_version:
        raise ApiError("CONFLICT", "the last credential was rejected: update the credential (rotate-secret) before polling again")
    ctx.audit("connector.poll_requested", f"connector:{row.id}", {})
    background.add_task(connector_runtime.poll_connector, ctx.tenant_id, row.id, force=True)
    return ok(ctx, Accepted())


@router.post("/connectors/{connector_id}/backfill", response_model=Envelope[ConnectorJob], status_code=202)
def backfill(connector_id: str, body: BackfillRequest, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    if row.type not in connector_runtime.PULL_TYPES:
        raise ApiError("VALIDATION_ERROR", "backfill is only available for polling connectors (wazuh, elastic)")
    if row.paused:
        raise ApiError("CONFLICT", "connector is paused")
    f, t = body.from_, body.to
    if f.tzinfo is None or t.tzinfo is None:
        raise ApiError("VALIDATION_ERROR", "from and to must carry a timezone (ISO 8601 with Z or an offset)")
    now = utcnow()
    if not f < t:
        raise ApiError("VALIDATION_ERROR", "'from' must be before 'to'")
    if t > now + timedelta(minutes=5):
        raise ApiError("VALIDATION_ERROR", "'to' cannot be in the future")
    if t - f > timedelta(days=MAX_BACKFILL_DAYS):
        raise ApiError("VALIDATION_ERROR", f"a backfill covers at most {MAX_BACKFILL_DAYS} days; run it in slices")
    busy = ctx.db.execute(select(ConnectorJobRow.id).where(ConnectorJobRow.tenant_id == ctx.tenant_id, ConnectorJobRow.connector_id == row.id,
                                                           ConnectorJobRow.status.in_(["queued", "running"]))).first()
    if busy:
        raise ApiError("CONFLICT", "a backfill is already queued or running for this connector")
    job = ConnectorJobRow(id=new_id("job"), tenant_id=ctx.tenant_id, connector_id=row.id, kind="backfill", window_from=f, window_to=t, status="queued",
                          progress={}, created_by=ctx.user_id, created_at=now)
    ctx.db.add(job)
    ctx.db.flush()
    ctx.audit("connector.backfill", f"connector_job:{job.id}", {"connector_id": row.id, "from": f.isoformat(), "to": t.isoformat()})
    background.add_task(connector_runtime.run_backfill, ctx.tenant_id, job.id)
    return ok(ctx, _job_out(job))


@router.get("/connectors/{connector_id}/jobs", response_model=Envelope[list[ConnectorJob]])
def list_jobs(connector_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, f"connector:{connector_id}")
    get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    rows = ctx.db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == ctx.tenant_id, ConnectorJobRow.connector_id == connector_id)
                          .order_by(ConnectorJobRow.created_at.desc()).limit(50)).scalars().all()
    return ok(ctx, [_job_out(r) for r in rows])


@router.get("/connector-jobs/{job_id}", response_model=Envelope[ConnectorJob])
def get_job(job_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, f"connector_job:{job_id}")
    row = ctx.db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == ctx.tenant_id, ConnectorJobRow.id == job_id)).scalar_one_or_none()
    if row is None:
        raise not_found("job")
    return ok(ctx, _job_out(row))
