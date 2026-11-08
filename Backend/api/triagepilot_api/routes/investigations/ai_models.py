"""Model selection with the tenant's own keys (Phase 3). Keys are write-only: nothing here ever returns, logs or audits one."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import AIProviderKeyRow
from triagepilot_api.investigations import ai_service, ollama_probe
from triagepilot_api.routes.helpers import QueryFrom, QueryTime, bounded_window, ok
from triagepilot_api.trust import secrets_box
from triagepilot_schemas import AIModelInfo, AIProviderInfo, AIProviderTestResult, AISettings, AIUsageSummary

router = APIRouter(route_class=UnitOfWorkRoute, tags=["ai"])

_KEY = re.compile(r"^[\x21-\x7e]{8,512}$")  # printable ASCII, no whitespace: provider keys are opaque tokens


class KeyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_key: str = Field(min_length=8, max_length=512)

    def __repr_args__(self):  # noqa: ANN204 - the key never appears in a repr, traceback or log line
        return []


class RemoveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=300)


class SettingsBody(BaseModel):
    """AISettings without the server-owned fields."""

    model_config = ConfigDict(extra="forbid")
    allow_hosted: StrictBool = False
    purposes: dict[str, Any]
    fallback_to_deterministic: StrictBool = True
    max_cost_per_run_usd: float = Field(default=0.50, ge=0, le=20)
    monthly_budget_usd: float | None = Field(default=None, ge=0)
    redact_before_hosted: StrictBool = True
    provider_regions: dict[str, str] = {}
    pseudonymize_entities: StrictBool = True
    ai_verdicts_advisory: StrictBool = True


def _provider(ctx: RequestContext, provider: str) -> dict[str, Any]:
    spec = next((c for c in ai_service._gw().provider_catalog() if c["id"] == provider), None)  # noqa: SLF001
    if spec is None:
        raise not_found("provider")
    return spec


def _info(ctx: RequestContext, provider: str) -> AIProviderInfo:
    return next(i for i in ai_service.provider_infos(ctx.db, ctx.tenant_id) if i.id == provider)


def _row(ctx: RequestContext, provider: str, for_update: bool = False) -> AIProviderKeyRow | None:
    stmt = select(AIProviderKeyRow).where(AIProviderKeyRow.tenant_id == ctx.tenant_id, AIProviderKeyRow.provider == provider)
    return ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()


@router.get("/ai/providers", response_model=Envelope[list[AIProviderInfo]])
def list_providers(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_READ, "ai_providers")
    return ok(ctx, ai_service.provider_infos(ctx.db, ctx.tenant_id), recommended=ai_service.recommended())


@router.put("/ai/providers/{provider}/key", response_model=Envelope[AIProviderInfo])
def set_key(provider: str, body: KeyBody, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_MANAGE, f"ai_provider:{provider}")
    check_reauth(ctx, request, required=True, resource=f"ai_provider:{provider}")
    spec = _provider(ctx, provider)
    if not spec["hosted"]:
        raise ApiError("VALIDATION_ERROR", f"{provider} does not use an API key")
    key = body.api_key.strip()
    if not _KEY.match(key):
        raise ApiError("VALIDATION_ERROR", "api_key must be 8-512 printable characters without spaces")
    cipher = secrets_box.encrypt(ctx.tenant_id, provider, key)
    row = _row(ctx, provider, for_update=True)
    now = utcnow()
    replaced = row is not None
    if row is None:
        row = AIProviderKeyRow(tenant_id=ctx.tenant_id, provider=provider, ciphertext=cipher, key_last4=secrets_box.last4(key),
                               set_by=ctx.user_id, set_at=now, status="untested")
        ctx.db.add(row)
    else:
        row.ciphertext, row.key_last4, row.set_by, row.set_at, row.status = cipher, secrets_box.last4(key), ctx.user_id, now, "untested"
        row.last_tested_at = row.last_test_latency_ms = row.last_error_category = None
    ctx.db.flush()
    del key
    ai_service.invalidate_models(ctx.tenant_id, provider)
    ai_service.reset_provider(ctx.tenant_id, provider)
    ctx.audit("ai.key.set", f"ai_provider:{provider}", {"provider": provider, "last4": row.key_last4, "replaced": replaced})
    return ok(ctx, _info(ctx, provider))


@router.post("/ai/providers/{provider}/key/remove", response_model=Envelope[AIProviderInfo])
def remove_key(provider: str, body: RemoveBody, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_MANAGE, f"ai_provider:{provider}")
    check_reauth(ctx, request, required=True, resource=f"ai_provider:{provider}")
    _provider(ctx, provider)
    row = _row(ctx, provider, for_update=True)
    if row is None:
        raise ApiError("CONFLICT", "no key is stored for this provider")
    last4 = row.key_last4
    ctx.db.delete(row)
    ctx.db.flush()
    ai_service.invalidate_models(ctx.tenant_id, provider)
    ai_service.reset_provider(ctx.tenant_id, provider)
    ctx.audit("ai.key.remove", f"ai_provider:{provider}", {"provider": provider, "last4": last4, "reason": body.reason.strip()})
    return ok(ctx, _info(ctx, provider))


@router.post("/ai/providers/{provider}/test", response_model=Envelope[AIProviderTestResult])
def test_provider(provider: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_TEST, f"ai_provider:{provider}")
    spec = _provider(ctx, provider)
    if provider == "ollama":  # a real call to the local endpoint (through the SSRF guard), not the bundled stand-in
        ctx.db.rollback()  # never hold a transaction across the call
        found = ollama_probe.probe()
        ollama_probe.remember(ctx.tenant_id, found)
        res = AIProviderTestResult(provider="ollama", ok=found.ok, latency_ms=found.latency_ms, status=found.status, models_found=len(found.models),  # type: ignore[arg-type]
                                   error_category=found.category, tested_at=found.at)
        ctx.audit("ai.provider.test", f"ai_provider:{provider}", {"provider": provider, "ok": res.ok, "status": res.status, "latency_ms": res.latency_ms, "category": res.error_category})
        return ok(ctx, res)
    if not spec["hosted"]:
        res = ai_service._gw().test_connection(provider, None)  # noqa: SLF001 - local/deterministic: no network, no key
        ctx.audit("ai.provider.test", f"ai_provider:{provider}", {"provider": provider, "ok": res.ok, "status": res.status})
        return ok(ctx, res)
    key = ai_service.decrypt_key(ctx.db, ctx.tenant_id, provider)
    region = ai_service.load_settings(ctx.db, ctx.tenant_id).provider_regions.get(provider)  # type: ignore[call-overload]
    ctx.db.rollback()  # never hold a transaction across the provider call
    res = ai_service._gw().test_connection(provider, key, region=region)  # noqa: SLF001
    del key
    row = _row(ctx, provider, for_update=True)
    if row is not None:
        row.status = res.status if res.ok else {"auth_failed": "auth_failed", "rate_limited": "rate_limited"}.get(res.status, "unreachable")
        row.status = "ok" if res.ok else row.status
        row.last_tested_at, row.last_test_latency_ms, row.last_error_category = res.tested_at, res.latency_ms, res.error_category
    ctx.audit("ai.provider.test", f"ai_provider:{provider}", {
        "provider": provider, "ok": res.ok, "status": res.status, "latency_ms": res.latency_ms, "category": res.error_category})
    return ok(ctx, res)


@router.get("/ai/providers/{provider}/models", response_model=Envelope[list[AIModelInfo]])
def list_models(provider: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_READ, f"ai_provider:{provider}")
    spec = _provider(ctx, provider)
    g = ai_service._gw()  # noqa: SLF001
    if provider == "ollama":  # the models the local Ollama really has (GET /api/tags); an empty list with a warning when it cannot be reached
        ctx.db.rollback()
        found = ollama_probe.probe()
        ollama_probe.remember(ctx.tenant_id, found)
        if found.ok:
            return ok(ctx, found.models)
        return ok(ctx, [], warnings=[f"Ollama could not be reached ({found.category}); no models are listed"])
    if not spec["hosted"]:
        return ok(ctx, g.catalog_models(provider))
    cached = ai_service.cached_models(ctx.tenant_id, provider)
    if cached is not None:
        return ok(ctx, cached)
    key = ai_service.decrypt_key(ctx.db, ctx.tenant_id, provider)
    if key is None:
        return ok(ctx, g.catalog_models(provider))  # no key: the bundled catalog, nothing to cache per tenant
    region = ai_service.load_settings(ctx.db, ctx.tenant_id).provider_regions.get(provider)  # type: ignore[call-overload]
    ctx.db.rollback()
    models, error = g.list_models_detailed(provider, key, region=region)
    del key
    if error is None:  # only a successful live list is cached; a failure is retried on the next call
        ai_service.cache_models(ctx.tenant_id, provider, models)
    return ok(ctx, models)


@router.get("/ai/settings", response_model=Envelope[AISettings])
def get_ai_settings(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_READ, "ai_settings")
    return ok(ctx, ai_service.load_settings(ctx.db, ctx.tenant_id), recommended=ai_service.recommended())


@router.put("/ai/settings", response_model=Envelope[AISettings])
def put_ai_settings(body: SettingsBody, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.AI_MANAGE, "ai_settings")
    header = request.headers.get("if-match")
    if header is None:
        raise ApiError("PRECONDITION_REQUIRED", "If-Match header (the settings version you edited) is required")
    try:
        expected = int(header.strip().strip('"').removeprefix("W/").strip('"'))
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", "If-Match must be the integer settings version") from exc
    if body.ai_verdicts_advisory is False:  # not negotiable until the release gate is met: every AI verdict needs an analyst disposition
        raise ApiError("VALIDATION_ERROR", "ai_verdicts_advisory cannot be turned off: release gate 4 not met", [{"field": "ai_verdicts_advisory", "reason": "release gate 4 not met"}])
    current_s = ai_service.load_settings(ctx.db, ctx.tenant_id)
    if expected != current_s.version:
        raise ApiError("CONFLICT", f"settings were changed by someone else (current version {current_s.version}); reload and retry")
    try:
        new = AISettings(**body.model_dump(), tenant_id=ctx.tenant_id, version=current_s.version + 1, updated_by=ctx.user_id,
                         updated_at=utcnow())
    except ValueError as exc:  # pydantic: wrong provider id, out-of-range limits...
        raise ApiError("VALIDATION_ERROR", "settings are invalid", [{"problem": str(exc.errors()[0]["msg"]) if hasattr(exc, "errors") else "invalid"}]) from exc
    ai_service.validate_settings(ctx.tenant_id, new)
    ai_service.store_settings(ctx.db, new)
    ctx.audit("ai.settings.update", "ai_settings", {
        "version": new.version, "allow_hosted": {"before": current_s.allow_hosted, "after": new.allow_hosted},
        "purposes": {p: {"before": f"{current_s.purposes[p].provider}/{current_s.purposes[p].model}" if p in current_s.purposes else None,
                         "after": f"{c.provider}/{c.model}"} for p, c in new.purposes.items()},
        "fallback_to_deterministic": new.fallback_to_deterministic, "max_cost_per_run_usd": new.max_cost_per_run_usd,
        "monthly_budget_usd": new.monthly_budget_usd, "redact_before_hosted": new.redact_before_hosted,
        "provider_regions": dict(new.provider_regions),
        "pseudonymize_entities": {"before": current_s.pseudonymize_entities, "after": new.pseudonymize_entities},
        "ai_verdicts_advisory": new.ai_verdicts_advisory})
    warnings = ai_service.cost_warnings(ctx.tenant_id, new)
    if not new.pseudonymize_entities:
        warnings = [*warnings, "entity values will be sent to the provider unmasked"]
    return ok(ctx, new, warnings=warnings, recommended=ai_service.recommended())


@router.get("/ai/usage", response_model=Envelope[AIUsageSummary], description="A schema-valid window is always answered. A window longer than the limit (366 days) is cut to its newest days, and a `from` that is not before `to` is cut to the last second before `to`; every cut is reported in `meta.warnings`, never as an error.")
def ai_usage(ctx: RequestContext = Depends(current), from_: QueryFrom = None, to: QueryTime = None):
    ctx.require(Permission.AI_READ, "ai_usage")
    wf, wt, warnings = bounded_window(from_, to, default_days=30, max_days=366)
    s = ai_service.load_settings(ctx.db, ctx.tenant_id)
    return ok(ctx, ai_service.usage_summary(ctx.db, ctx.tenant_id, wf, wt, s.monthly_budget_usd), warnings=warnings or None)
