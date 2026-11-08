"""Tenant source-address labels (admin): GET / PUT /v1/admin/network-labels. See ``triagepilot_api.tenancy.network_labels``."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.db.models import TenantPolicyRow
from triagepilot_api.routes.helpers import ok
from triagepilot_api.tenancy import network_labels as nl
from triagepilot_api.tenancy import scoring_policy as tenant_policy
from triagepilot_schemas import NetworkLabelEntry, NetworkLabels, NetworkLabelsUpdate

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])


def _out(ctx: RequestContext) -> NetworkLabels:
    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    entries = [NetworkLabelEntry(**e) for e in ((row.network_labels if row else None) or [])]
    return NetworkLabels(tenant_id=ctx.tenant_id, entries=entries, pack_enabled=nl.SPRAY_PACK in tenant_policy.enabled_packs(ctx.db, ctx.tenant_id),
                         version=row.network_labels_version if row else 0, updated_by=row.network_labels_updated_by if row else None,
                         updated_at=row.network_labels_updated_at if row else None)


@router.get("/admin/network-labels", response_model=Envelope[NetworkLabels])
def get_network_labels(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS_READ, "network_labels")
    return ok(ctx, _out(ctx))


@router.put("/admin/network-labels", response_model=Envelope[NetworkLabels])
def put_network_labels(body: NetworkLabelsUpdate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "network_labels")
    check_reauth(ctx, request, required=True, resource="network_labels")  # which addresses the detection ignores is a re-authentication moment
    entries = nl.normalize_entries([e.model_dump() for e in body.entries])
    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    if row is None:
        row = TenantPolicyRow(tenant_id=ctx.tenant_id, rule_packs=[])
        ctx.db.add(row)
    before = list(row.network_labels or [])
    now = utcnow()
    row.network_labels, row.network_labels_updated_by, row.network_labels_updated_at = entries, ctx.user_id, now
    row.network_labels_version = (row.network_labels_version or 0) + 1
    ctx.db.flush()
    ctx.audit("tenant.network_labels.update", "network_labels", {"entries": {"before": before, "after": entries}, "version": row.network_labels_version})
    return ok(ctx, _out(ctx))
