"""Internal evidence-tool endpoints for the containerised investigation worker.

Not part of the public contract (hidden from OpenAPI). Authenticated ONLY by a per-run token
(tenant-bound, read-only scope, expires at the run deadline); user JWTs are rejected here and run
tokens are rejected on every /v1 route. Each call re-checks that the run is still active, so
cancellation and deadlines stop the worker server-side regardless of what the worker does.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import RunClaims, RunTokenError, decode_run_token
from triagepilot_api.core.config import run_token_secret
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.runtime_services import enrichment
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import InvestigationRunRow
from triagepilot_api.investigations.evidence_tools import EvidenceService, ToolDenied, ToolOutOfScope
from triagepilot_api.trust import audit

router = APIRouter(prefix="/internal/v1/tools", include_in_schema=False)


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str | None = Field(default=None, max_length=64)
    entity: str | None = Field(default=None, max_length=300)
    text: str | None = Field(default=None, max_length=300)
    window_minutes: int = Field(default=60, ge=1, le=7 * 24 * 60)
    limit: int = Field(default=50, ge=1, le=100)
    entity_value: str | None = Field(default=None, max_length=300)
    indicator: str | None = Field(default=None, max_length=300)
    query: str | None = Field(default=None, max_length=500)
    evidence_id: str | None = Field(default=None, max_length=64)


def _claims(request: Request) -> RunClaims:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError("AUTHENTICATION_REQUIRED", "run credential required")
    try:
        return decode_run_token(token, secret=run_token_secret())
    except RunTokenError as exc:
        raise ApiError("AUTHENTICATION_REQUIRED", "run credential rejected") from exc


@router.post("/status")
def status(request: Request) -> dict[str, Any]:
    claims = _claims(request)
    with tenant_session(claims.tenant_id) as db:
        run = db.execute(
            select(InvestigationRunRow.status, InvestigationRunRow.cancel_requested).where(
                InvestigationRunRow.tenant_id == claims.tenant_id, InvestigationRunRow.id == claims.run_id
            )
        ).first()
    active = bool(run and run.status in {"queued", "running"} and not run.cancel_requested)
    return {"active": active}


@router.post("/{op}")
def call_tool(op: str, args: Args, request: Request) -> Any:
    claims = _claims(request)
    svc = EvidenceService(claims.tenant_id, claims.run_id, claims.alert_id, enrichment())
    try:
        if op == "get_alert_events":
            out = svc.get_alert_events(args.alert_id or claims.alert_id)
        elif op == "search_events":
            out = svc.search_events(entity=args.entity, text=args.text, window_minutes=args.window_minutes, limit=args.limit)
        elif op == "get_asset_context":
            out = svc.get_asset_context(args.entity_value or "")
        elif op == "lookup_intel":
            out = svc.lookup_intel(args.indicator or "")
        elif op == "search_knowledge":
            out = svc.search_knowledge(args.query or "", args.limit)
        elif op == "get_evidence":
            one = svc.get_evidence(args.evidence_id or "")
            return {"evidence": one.model_dump(mode="json") if one else None}
        else:
            raise ApiError("NOT_FOUND", "unknown tool")
    except ToolOutOfScope as exc:
        audit.record_independent(
            tenant_id=claims.tenant_id, actor=f"run:{claims.run_id}", action="investigation.tool_denied", resource=f"run:{claims.run_id}",
            correlation_id=claims.run_id, result="denied", details={"op": op, "reason": "alert outside run scope"},
        )
        raise ApiError("PERMISSION_DENIED", "alert is outside this run's scope") from exc
    except ToolDenied as exc:
        raise ApiError("PERMISSION_DENIED", "run is not active") from exc
    return {"evidence": [e.model_dump(mode="json") for e in out]}
