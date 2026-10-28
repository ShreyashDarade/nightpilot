from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from tp_authz import Permission
from tp_connectors import CONNECTOR_MANIFESTS, run_connection_test
from tp_telemetry import new_id, redact, utcnow
from triagepilot_schemas import Connector, ConnectorCreate, ConnectorHealth

from ..config import REPO_ROOT, get_settings
from ..context import RequestContext, UnitOfWorkRoute, current
from ..db.models import ConnectorRow, RawEventRow
from ..envelope import Envelope
from ..errors import ApiError
from ..serializers import connector_out
from .common import get_or_404, ok

router = APIRouter(route_class=UnitOfWorkRoute, tags=["connectors"])


class TestResult(BaseModel):
    ok: bool
    diagnostics: list[str]


def _secret_dir() -> Path:
    d = Path(os.environ.get("TP_SECRET_DIR", str(Path(get_settings().blob_dir) / "_secrets")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def store_secret(tenant_id: str, connector_id: str, secret: str) -> str:
    """Dev secret store: value lives only in a git-ignored file, never in operational tables or logs."""
    ref = f"secret://{tenant_id}/{connector_id}"
    path = _secret_dir() / f"{tenant_id}__{connector_id}"
    path.write_text(secret, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return ref


def _with_live_health(ctx: RequestContext, row: ConnectorRow) -> Connector:
    out = connector_out(row)
    since = utcnow() - timedelta(hours=24)
    count = ctx.db.execute(
        select(func.count()).select_from(RawEventRow).where(
            RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.source == row.type, RawEventRow.received_at >= since
        )
    ).scalar_one()
    last = ctx.db.execute(
        select(func.max(RawEventRow.received_at)).where(RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.source == row.type)
    ).scalar_one()
    h = out.health.model_copy(update={"events_24h": int(count), "last_success_at": last or out.health.last_success_at})
    return out.model_copy(update={"health": h})


@router.get("/connectors", response_model=Envelope[list[Connector]])
def list_connectors(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_READ, "connectors")
    rows = ctx.db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == ctx.tenant_id).order_by(ConnectorRow.created_at)).scalars().all()
    return ok(ctx, [_with_live_health(ctx, r) for r in rows])


@router.post("/connectors", response_model=Envelope[Connector], status_code=201)
def create_connector(body: ConnectorCreate, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, "connectors")
    if redact(body.config) != body.config:  # secret-looking keys/values must go through `secret`
        raise ApiError("VALIDATION_ERROR", "config must not contain secrets; pass credentials via the write-only 'secret' field")
    cid = new_id("con")
    ref = store_secret(ctx.tenant_id, cid, body.secret) if body.secret else None
    row = ConnectorRow(
        id=cid, tenant_id=ctx.tenant_id, type=body.type, name=body.name.strip()[:200], secret_ref=ref, config=body.config,
        config_version=1, paused=False, health={"status": "healthy"}, created_at=utcnow(),
    )
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("connector.create", f"connector:{cid}", {"type": body.type, "has_secret": bool(ref), "config_keys": sorted(body.config)})
    return ok(ctx, connector_out(row))


@router.post("/connectors/{connector_id}/test", response_model=Envelope[TestResult])
def test_connector(connector_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CONNECTORS_MANAGE, f"connector:{connector_id}")
    row = get_or_404(ctx.db, ConnectorRow, ctx, connector_id, "connector")
    good, diag = run_connection_test(row.type, row.config, bool(row.secret_ref))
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


_ = (CONNECTOR_MANIFESTS, REPO_ROOT)
