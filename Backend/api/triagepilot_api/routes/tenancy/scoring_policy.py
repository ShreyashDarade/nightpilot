"""Per-tenant scoring options (admin): the default policy and the opt-in rule packs. Packs are candidates until validated; enabling one is audited."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import TenantPolicyRow
from triagepilot_api.routes.helpers import ok
from triagepilot_api.tenancy import scoring_policy as tenant_policy

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])


class ScoringIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_packs: list[str]


class Pack(BaseModel):
    id: str
    status: str
    why: str
    rules: list[str]
    enabled: bool


class Scoring(BaseModel):
    policy_version: str | None
    effective_policy_version: str | None
    rule_packs: list[str]
    available: list[Pack]
    updated_by: str | None = None
    updated_at: datetime | None = None
    note: str = "Applies to alerts scored from now on; existing scores keep the policy version they were computed with."


def _out(ctx: RequestContext) -> Scoring:
    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    enabled = tenant_policy.enabled_packs(ctx.db, ctx.tenant_id)
    base = tenant_policy.default_version()
    avail: dict[str, Any] = tenant_policy.available_packs()
    return Scoring(policy_version=base, effective_policy_version="+".join([base, *enabled]) if base and enabled else base, rule_packs=enabled,
                   available=[Pack(**p, enabled=pid in enabled) for pid, p in avail.items()], updated_by=row.updated_by if row else None, updated_at=row.updated_at if row else None)


@router.get("/admin/scoring", response_model=Envelope[Scoring])
def get_scoring(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS_READ, "scoring")
    return ok(ctx, _out(ctx))


@router.put("/admin/scoring", response_model=Envelope[Scoring])
def put_scoring(body: ScoringIn, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "scoring")
    avail = tenant_policy.available_packs()
    unknown = sorted(set(body.rule_packs) - set(avail))
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown rule pack(s): {', '.join(unknown)}", [{"available": sorted(avail)}])
    packs = list(dict.fromkeys(body.rule_packs))  # order of enabling is the order of application; duplicates add nothing
    before = tenant_policy.enabled_packs(ctx.db, ctx.tenant_id)
    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    if row is None:
        row = TenantPolicyRow(tenant_id=ctx.tenant_id, rule_packs=[])
        ctx.db.add(row)
    row.rule_packs, row.updated_by, row.updated_at = packs, ctx.user_id, utcnow()
    ctx.db.flush()
    if packs != before:
        ctx.audit("admin.scoring.update", "scoring", {"rule_packs": {"before": before, "after": packs}, "status": {p: avail[p]["status"] for p in packs}})
    return ok(ctx, _out(ctx))
