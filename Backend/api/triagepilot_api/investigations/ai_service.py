"""Tenant AI settings, provider keys (BYOK), per-run gateway construction and usage metering (Phase 3).

Rules enforced here:
* A hosted call happens only when ``allow_hosted`` is true, the purpose names that provider and a key is stored.
  Anything else resolves to the deterministic provider and the run records why (b3's ``resolve_selection``).
* Keys are decrypted only inside :func:`gateway_for` / :func:`worker_model_config`, at call time, and handed straight to
  the per-run gateway. They are never logged, audited, returned, cached or placed in any record.
* Nothing here keeps a database transaction open across a provider call.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import AIProviderKeyRow, AISettingsRow, AIUsageRow
from triagepilot_api.trust import secrets_box
from triagepilot_schemas import (
    AIModelInfo,
    AIProviderInfo,
    AISettings,
    AIUsageSummary,
    ModelUsage,
)

log = logging.getLogger("triagepilot.ai")

PURPOSES = ("investigation", "report_narration", "hunt_ranking")
MODELS_TTL_S = 600


def _gw():  # noqa: ANN202 - lazy: the AI plane is optional at import time
    import triagepilot.model_gateway as g

    return g


# ------------------------------------------------------------------ settings


def default_settings(tenant_id: str, *, now: datetime | None = None) -> AISettings:
    """Deterministic everywhere, hosted calls off: nothing leaves the deployment until an admin opts in."""
    from triagepilot_schemas import AIPurposeSetting

    g = _gw()  # b3's per-purpose recommendations: investigation synthesis degrades with the schema's flat 2048-token default
    return AISettings(
        tenant_id=tenant_id, allow_hosted=False,
        purposes={p: AIPurposeSetting(provider="deterministic", model="deterministic", max_output_tokens=g.RECOMMENDED_MAX_OUTPUT_TOKENS[p],
                                      timeout_s=g.RECOMMENDED_TIMEOUT_S[p]) for p in PURPOSES},  # type: ignore[misc]
        version=1, updated_by="system:default", updated_at=now or utcnow(),
    )


def load_settings(db: Session, tenant_id: str) -> AISettings:
    row = db.execute(select(AISettingsRow).where(AISettingsRow.tenant_id == tenant_id)).scalar_one_or_none()
    if row is None:
        return default_settings(tenant_id)
    return AISettings(**{**row.settings, "tenant_id": tenant_id, "version": row.version, "updated_by": row.updated_by,
                         "updated_at": row.updated_at})


def store_settings(db: Session, settings: AISettings) -> None:
    """Upsert. The caller has already checked the version precondition."""
    payload = settings.model_dump(mode="json", exclude={"tenant_id", "version", "updated_by", "updated_at"})
    row = db.execute(select(AISettingsRow).where(AISettingsRow.tenant_id == settings.tenant_id).with_for_update()).scalar_one_or_none()
    if row is None:
        db.add(AISettingsRow(tenant_id=settings.tenant_id, settings=payload, version=settings.version,
                             updated_by=settings.updated_by, updated_at=settings.updated_at))
    else:
        row.settings, row.version, row.updated_by, row.updated_at = payload, settings.version, settings.updated_by, settings.updated_at
    db.flush()


def known_models(tenant_id: str, provider: str, cached_only: bool = True) -> set[str]:
    """Model ids acceptable in settings: the bundled catalog plus whatever the tenant's live list returned (if cached)."""
    ids = {m.id for m in _gw().catalog_models(provider)}
    hit = _MODELS.get((tenant_id, provider))
    if hit and hit[0] > time.monotonic():
        ids |= {m.id for m in hit[1]}
    return ids


_OLLAMA_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")


def validate_settings(tenant_id: str, s: AISettings) -> None:
    g = _gw()
    specs = {c["id"]: c for c in g.provider_catalog()}
    for purpose in s.purposes:
        if purpose not in PURPOSES:
            raise ApiError("VALIDATION_ERROR", f"unknown purpose '{purpose}'")
    for purpose, cfg in s.purposes.items():
        if cfg.provider not in specs and cfg.provider != "deterministic":
            raise ApiError("VALIDATION_ERROR", f"unknown provider '{cfg.provider}' for {purpose}")
        if cfg.provider in ("deterministic",):
            continue
        if cfg.provider == "ollama":
            if not get_settings().ollama_url:
                raise ApiError("VALIDATION_ERROR", "ollama is not configured on this deployment (TP_OLLAMA_URL)")
            if not _OLLAMA_MODEL.fullmatch(cfg.model or ""):  # a customer-hosted model is free text (no catalog), but it is a name, not a payload
                raise ApiError("VALIDATION_ERROR", f"model for {purpose} must be an ollama model name such as 'llama3.1:8b' (letters, digits, . _ : / -; at most 100 characters)")
            continue
        if cfg.model not in known_models(tenant_id, cfg.provider):
            raise ApiError("VALIDATION_ERROR", f"model '{cfg.model[:80]}' is not a known {cfg.provider} model; "
                                               f"list models for this provider first")
    for prov, region in s.provider_regions.items():
        regions = specs.get(prov, {}).get("regions") or []
        if region not in regions:
            raise ApiError("VALIDATION_ERROR", f"region '{region}' is not available for {prov}")


def recommended() -> dict[str, Any]:
    """Prefill hints for the settings UI: per-purpose token/time limits and the recommended model per provider and purpose."""
    g = _gw()
    return {
        "purposes": {p: {"max_output_tokens": g.RECOMMENDED_MAX_OUTPUT_TOKENS[p], "timeout_s": g.RECOMMENDED_TIMEOUT_S[p]} for p in PURPOSES},
        "models": {c["id"]: c.get("recommended", {}) for c in g.provider_catalog() if c["hosted"]},
    }


def cost_warnings(tenant_id: str, s: AISettings) -> list[str]:
    """A per-run cost cap cannot be enforced for a model whose price is unknown: say so, and name what bounds the spend instead."""
    out: list[str] = []
    seen: set[str] = set()
    for cfg in s.purposes.values():
        if cfg.provider in ("deterministic", "ollama") or cfg.model in seen:
            continue
        pool = {m.id: m for m in _gw().catalog_models(cfg.provider)}
        hit = cached_models(tenant_id, cfg.provider)
        pool.update({m.id: m for m in hit or []})
        info = pool.get(cfg.model)
        if info is not None and (info.input_usd_per_mtok is None or info.output_usd_per_mtok is None):
            seen.add(cfg.model)
            out.append(f"cost cap not enforceable for {cfg.model}; bounded by max_output_tokens")
    return out


def reset_provider(tenant_id: str, provider: str) -> None:
    """A new/removed key invalidates pooled clients and breaker state for that tenant+provider (b3's runtime)."""
    try:
        _gw().reset_provider_state(tenant_id, provider)
    except (ImportError, AttributeError):  # older gateway: nothing to reset
        pass


# ------------------------------------------------------------------ keys


def key_rows(db: Session, tenant_id: str) -> dict[str, AIProviderKeyRow]:
    return {r.provider: r for r in db.execute(select(AIProviderKeyRow).where(AIProviderKeyRow.tenant_id == tenant_id)).scalars()}


def provider_infos(db: Session, tenant_id: str) -> list[AIProviderInfo]:
    keys = key_rows(db, tenant_id)
    out: list[AIProviderInfo] = []
    for c in _gw().provider_catalog():
        k = keys.get(c["id"])
        if not c["hosted"]:
            if c["id"] == "deterministic":
                status = "ok"
            elif not get_settings().ollama_url:
                status = "not_configured"
            else:  # the tenant's last real probe of Ollama (remembered for a few minutes), else 'untested'
                from triagepilot_api.investigations import ollama_probe

                last = ollama_probe.last(tenant_id)
                status = "untested" if last is None else ("ok" if last.ok else "unreachable")
        else:
            status = "not_configured" if k is None else k.status
        out.append(AIProviderInfo(
            id=c["id"], name=c["name"], hosted=c["hosted"], api_host=c["api_host"] or None, key_required=c["key_required"],
            key_configured=k is not None, key_last4=k.key_last4 if k else None, key_set_by=k.set_by if k else None,
            key_set_at=k.set_at if k else None, status=status,  # type: ignore[arg-type]
            last_tested_at=k.last_tested_at if k else None, last_test_latency_ms=k.last_test_latency_ms if k else None,
            last_error_category=k.last_error_category if k else None, unconfirmed=list(c.get("unconfirmed") or []),
        ))
    return out


def decrypt_key(db: Session, tenant_id: str, provider: str) -> str | None:
    row = db.execute(select(AIProviderKeyRow).where(AIProviderKeyRow.tenant_id == tenant_id,
                                                    AIProviderKeyRow.provider == provider)).scalar_one_or_none()
    if row is None:
        return None
    try:
        return secrets_box.decrypt(tenant_id, provider, row.ciphertext)
    except secrets_box.SecretsUnavailable:
        log.error("stored provider key cannot be decrypted tenant=%s provider=%s", tenant_id, provider)  # no key material
        return None


# ------------------------------------------------------------------ models cache (10 min per tenant+provider)

_MODELS: dict[tuple[str, str], tuple[float, list[AIModelInfo]]] = {}
_MODELS_LOCK = threading.Lock()


def cached_models(tenant_id: str, provider: str) -> list[AIModelInfo] | None:
    with _MODELS_LOCK:
        hit = _MODELS.get((tenant_id, provider))
        return hit[1] if hit and hit[0] > time.monotonic() else None


def cache_models(tenant_id: str, provider: str, models: list[AIModelInfo]) -> None:
    with _MODELS_LOCK:
        _MODELS[(tenant_id, provider)] = (time.monotonic() + MODELS_TTL_S, models)


def invalidate_models(tenant_id: str, provider: str | None = None) -> None:
    with _MODELS_LOCK:
        for k in [k for k in _MODELS if k[0] == tenant_id and (provider is None or k[1] == provider)]:
            del _MODELS[k]


# ------------------------------------------------------------------ per-run gateway


def _region(settings: AISettings, provider: str) -> str | None:
    return settings.provider_regions.get(provider)  # type: ignore[call-overload]


def selection_context(db: Session, tenant_id: str) -> tuple[AISettings, set[str], bool]:
    """What every purpose's selection reads (settings, the providers that have a key, over budget?), read ONCE: ``/system/health`` resolves every purpose and used to repeat these
    queries for each (gate r9: that route cost twice a plain read in CPU)."""
    s = load_settings(db, tenant_id)
    return s, set(key_rows(db, tenant_id)), _over_budget(db, tenant_id, s)


def selection_for(db: Session, tenant_id: str, purpose: str, context: tuple[AISettings, set[str], bool] | None = None) -> dict[str, Any]:
    """What a run of this purpose WILL use, without decrypting anything (key presence only). Safe on the request path."""
    g = _gw()
    s, keys, over = context or selection_context(db, tenant_id)
    cfg = s.purposes.get(purpose)  # type: ignore[call-overload]
    present = bool(cfg and cfg.provider in keys)
    sel = g.resolve_selection(s.model_copy(update={"allow_hosted": False}) if over else s, purpose, "present" if present else None,
                              region=_region(s, cfg.provider) if cfg else None, ollama_url=get_settings().ollama_url)
    d = _sel_dict(sel)
    if over and d["provider"] == "deterministic" and d["requested_provider"] != "deterministic":
        d["reason"] = REASON_BUDGET
    return d


def _sel_dict(sel: Any) -> dict[str, Any]:
    return {"purpose": sel.purpose, "provider": sel.provider, "model": sel.model, "requested_provider": sel.requested_provider,
            "hosted": sel.hosted, "reason": sel.reason, "settings_version": sel.settings_version, "region": sel.region,
            "max_cost_usd": sel.max_cost_usd}


def selection_for_run(tenant_id: str, purpose: str, gw: Any | None) -> dict[str, Any]:
    """The selection a started run really uses: from its gateway when built here, else resolved from the stored settings."""
    if gw is not None and getattr(gw, "selection", None) is not None:
        return _sel_dict(gw.selection)
    with tenant_session(tenant_id, read_only=True) as db:
        return selection_for(db, tenant_id, purpose)


REASON_BUDGET = "monthly_budget_exhausted"


def _over_budget(db: Session, tenant_id: str, s: AISettings) -> bool:
    """Hosted calls stop (fall back to deterministic) once the month's KNOWN spend reaches the budget. Unknown prices add 0."""
    return s.monthly_budget_usd is not None and month_to_date_cost(db, tenant_id) >= s.monthly_budget_usd


def policy_for(selection: dict[str, Any]) -> str:
    if selection["provider"] == "deterministic":
        return "deterministic"
    return "hosted_default" if selection["hosted"] else "local_only"


def gateway_for(tenant_id: str, purpose: str, db: Session | None = None) -> Any:
    """Build this run's gateway. Decrypts the tenant's key for the selected provider, uses it once, keeps no reference."""
    g = _gw()

    def build(session: Session) -> Any:
        s = load_settings(session, tenant_id)
        cfg = s.purposes.get(purpose)  # type: ignore[call-overload]
        over = _over_budget(session, tenant_id, s)
        key = None if over or not cfg or cfg.provider in ("deterministic", "ollama") else decrypt_key(session, tenant_id, cfg.provider)
        gw = g.build_run_gateway(s.model_copy(update={"allow_hosted": False}) if over else s, purpose, key,
                                 region=_region(s, cfg.provider) if cfg else None, tenant_id=tenant_id, ollama_url=get_settings().ollama_url)
        if over and gw.primary == "deterministic" and cfg and cfg.provider != "deterministic":
            import dataclasses

            gw.selection = dataclasses.replace(gw.selection, reason=REASON_BUDGET)
            gw.resolution = {**gw.resolution, "reason": REASON_BUDGET}
        return gw

    if db is not None:
        return build(db)
    with tenant_session(tenant_id, read_only=True) as session:
        return build(session)


def worker_model_config(tenant_id: str, purpose: str) -> dict[str, Any]:
    """Payload for the contained worker: settings + the decrypted key for the selected provider only (internal network)."""
    with tenant_session(tenant_id, read_only=True) as db:
        s = load_settings(db, tenant_id)
        cfg = s.purposes.get(purpose)  # type: ignore[call-overload]
        key = decrypt_key(db, tenant_id, cfg.provider) if cfg and cfg.provider not in ("deterministic", "ollama") else None
        return {"settings": s.model_dump(mode="json"), "api_key": key, "region": _region(s, cfg.provider) if cfg else None,
                "ollama_url": get_settings().ollama_url}


OUTAGE_WINDOW_S = 900  # the recent calls that count towards "is this provider down right now"
OUTAGE_LOOKBACK = 3  # the latest N calls of the provider: if at least OUTAGE_MIN of them failed and the NEWEST one failed, it is an outage
OUTAGE_MIN = 2


def provider_outage(db: Session, tenant_id: str, provider: str, now: Any = None) -> dict[str, Any] | None:  # noqa: ANN401
    """FR-015: an outage is read from what really happened, not from configuration. The gateway already retries a transient failure a bounded number of times and falls back
    to the deterministic provider (the run still finishes, flagged degraded); every such failed attempt leaves a metered row. If the latest calls to this provider failed
    (the newest one too) within the last 15 minutes it is reported as an outage; one later success ends it."""
    from datetime import timedelta

    now = now or utcnow()
    rows = db.execute(select(AIUsageRow).where(AIUsageRow.tenant_id == tenant_id, AIUsageRow.provider == provider, AIUsageRow.ts >= now - timedelta(seconds=OUTAGE_WINDOW_S))
                      .order_by(AIUsageRow.ts.desc(), AIUsageRow.id.desc()).limit(OUTAGE_LOOKBACK)).scalars().all()
    if not rows or not rows[0].degraded or sum(1 for r in rows if r.degraded) < OUTAGE_MIN:
        return None
    failing = []
    for r in rows:  # the unbroken run of failures, newest first
        if not r.degraded:
            break
        failing.append(r)
    return {"provider": provider, "since": failing[-1].ts, "last_failure_at": failing[0].ts, "failures": len(failing), "last_error": (failing[0].reason or "unavailable")[:120],
            "retries_per_call": int(getattr(_gw(), "DEFAULT_MAX_RETRIES", 2))}


def health_for_tenant(db: Session, tenant_id: str) -> dict[str, Any]:
    """Resolved provider per purpose for this tenant, for /system/health. No key material. ``degraded`` is true when a hosted provider was asked for but cannot be used (no key,
    not configured, budget) OR when the provider is failing right now (outage): the AI features fall back to the deterministic provider and everything else is unaffected."""
    per: dict[str, Any] = {}
    degraded = False
    outages: dict[str, dict[str, Any]] = {}
    context = selection_context(db, tenant_id)
    for p in PURPOSES:
        sel = selection_for(db, tenant_id, p, context)
        per[p] = {"provider": sel["provider"], "model": sel["model"], "requested": sel["requested_provider"], "reason": sel["reason"] or None}
        if sel["requested_provider"] not in ("deterministic",) and sel["provider"] == "deterministic":
            degraded = True
        elif sel["provider"] != "deterministic":
            if sel["provider"] not in outages:
                found = provider_outage(db, tenant_id, sel["provider"])
                if found:
                    outages[sel["provider"]] = found
            if sel["provider"] in outages:
                per[p]["outage"] = True
                per[p]["reason"] = f"{sel['provider']}:outage"
                degraded = True
    first = per["investigation"]
    cfg = load_settings(db, tenant_id)
    out: dict[str, Any] = {"status": "degraded" if degraded else "ok", "provider": first["provider"], "degraded": degraded, "purposes": per,
                           "ai_verdicts_advisory": cfg.ai_verdicts_advisory, "pseudonymize_entities": cfg.pseudonymize_entities,  # the UI labels AI verdicts "advisory"
                           **({"reason": next(v["reason"] for v in per.values() if v["reason"])} if degraded else {})}
    if outages:
        out["outage"] = [{**o, "since": o["since"].isoformat().replace("+00:00", "Z"), "last_failure_at": o["last_failure_at"].isoformat().replace("+00:00", "Z")} for o in outages.values()]
        out["non_ai_workflows"] = "unaffected"  # alerts, ingest, cases, hunts and reports do not call a model; AI work falls back to the deterministic provider
    return out


# ------------------------------------------------------------------ usage metering


def record_usage(db: Session, tenant_id: str, purpose: str, usage: list[ModelUsage], *, ref: str | None,
                 settings_version: int | None) -> None:
    now = utcnow()
    for u in usage:
        if u.provider in ("stub",):
            continue
        db.add(AIUsageRow(
            tenant_id=tenant_id, ts=now, purpose=purpose, provider=u.provider[:24], model=u.model[:100],
            input_tokens=u.input_tokens, output_tokens=u.output_tokens,  # None stays NULL: unreported is not zero
            cost_usd=u.cost_usd,  # None stays NULL: unknown price is never coerced to 0
            latency_ms=int(u.latency_ms or 0), degraded=bool(u.degraded), reason=(u.reason or None) and u.reason[:256],
            settings_version=settings_version, ref=ref,
        ))
        from triagepilot_api.core import metrics

        outcome = "degraded" if u.degraded else "ok"
        metrics.MODEL_CALLS.labels(u.provider, purpose, outcome).inc()
        metrics.MODEL_LATENCY.labels(u.provider, purpose).observe(max(0, int(u.latency_ms or 0)) / 1000)
        if u.cost_usd is not None:
            metrics.MODEL_COST.labels(u.provider, purpose).inc(float(u.cost_usd))
        elif u.provider not in ("deterministic", "stub"):
            metrics.MODEL_UNMETERED.labels(u.provider, purpose).inc()
        for direction, n in (("input", u.input_tokens), ("output", u.output_tokens)):
            if n:
                metrics.MODEL_TOKENS.labels(u.provider, purpose, direction).inc(int(n))
    db.flush()


def selection_with_usage(used: dict[str, Any], usage: list[ModelUsage], extra_incomplete: bool = False) -> dict[str, Any]:
    """What ACTUALLY happened for one run/report, derived only from the ModelUsage rows that exist (never from the selection alone).

    * If the selection was hosted but no hosted call produced a usable result (every hosted row is a failed/degraded attempt, or there
      is none), the work was done by the deterministic fallback: provider/model/hosted say so, ``requested_provider`` keeps what was
      asked for, ``degraded`` is true and ``reason`` is the failed attempt's reason (e.g. ``moonshot:timeout``).
    * ``cost_complete`` comes from the gateway's ``cost_summary`` (a failed attempt that may have been billed is an unknown cost).
    * A hosted attempt that left NO hosted usage row at all has an unknown cost: ``cost_complete`` false, ``cost_usd`` null,
      ``usage_missing`` true. It is never a free, complete $0 call."""
    hosted_rows = [u for u in usage if u.provider not in ("deterministic", "stub")]
    ok_rows = [u for u in hosted_rows if not u.degraded]
    attempted_hosted = bool(used.get("hosted") or used.get("requested_hosted"))
    sel = {**used, **totals(usage)}
    complete = _gw().cost_summary(usage).complete and not extra_incomplete
    sel["degraded"] = any(u.degraded for u in usage)
    if attempted_hosted and hosted_rows and not ok_rows:  # every hosted attempt failed: the fallback did the work
        failed = next((u.reason for u in usage if u.degraded and u.reason), None)
        sel.update(requested_provider=used.get("requested_provider") or used.get("provider"), provider="deterministic",
                   model="deterministic", hosted=False, requested_hosted=True, degraded=True,
                   reason=failed or used.get("reason") or "no_hosted_result")
    elif sel["degraded"]:
        sel["reason"] = next((u.reason for u in usage if u.degraded and u.reason), used.get("reason"))
    if attempted_hosted and not hosted_rows:
        complete, sel["cost_usd"], sel["usage_missing"] = False, None, True
        if used.get("hosted"):
            sel["reason"] = "usage_missing"
    sel["cost_complete"] = complete
    if not complete and hosted_rows and not any(u.cost_usd is not None for u in hosted_rows):
        sel["cost_usd"] = None  # nothing priced: "unmetered", not a number
    return sel


def totals(usage: list[dict[str, Any]] | list[ModelUsage]) -> dict[str, Any]:
    """Run totals. cost_usd is None when no call had a known price; ``unmetered_calls`` counts the rest."""
    rows = [u.model_dump() if isinstance(u, ModelUsage) else u for u in usage]
    known = [float(r["cost_usd"]) for r in rows if r.get("cost_usd") is not None]
    unreported = sum(1 for r in rows if r.get("input_tokens") is None or r.get("output_tokens") is None)
    return {"calls": len(rows), "input_tokens": sum(int(r["input_tokens"]) for r in rows if r.get("input_tokens") is not None),
            "output_tokens": sum(int(r["output_tokens"]) for r in rows if r.get("output_tokens") is not None),
            "tokens_complete": unreported == 0, "unreported_token_calls": unreported,  # token sums count only what was reported
            "cost_usd": round(sum(known), 6) if known else None,
            "unmetered_calls": sum(1 for r in rows if r.get("cost_usd") is None and r.get("provider") not in ("deterministic", "stub")),
            "latency_ms": sum(int(r.get("latency_ms") or 0) for r in rows)}


def _pct(sorted_vals: list[int], q: float) -> float:
    if not sorted_vals:
        return 0.0
    return float(sorted_vals[min(len(sorted_vals) - 1, int(round(q * (len(sorted_vals) - 1))))])


def usage_summary(db: Session, tenant_id: str, wf: datetime, wt: datetime, budget: float | None) -> AIUsageSummary:
    rows = db.execute(select(AIUsageRow).where(AIUsageRow.tenant_id == tenant_id, AIUsageRow.ts >= wf, AIUsageRow.ts <= wt)).scalars().all()
    by: dict[str, dict[str, float]] = {}
    lat: dict[str, list[int]] = {}
    for r in rows:
        b = by.setdefault(r.provider, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "unmetered_calls": 0, "unreported_token_calls": 0,
                                       "errors": 0, "fallbacks": 0, "p50_latency_ms": 0.0, "p95_latency_ms": 0.0})
        b["calls"] += 1
        if r.input_tokens is None or r.output_tokens is None:
            b["unreported_token_calls"] += 1  # excluded from the token sums, never counted as 0
        b["input_tokens"] += r.input_tokens or 0
        b["output_tokens"] += r.output_tokens or 0
        if r.cost_usd is None:
            if r.provider != "deterministic":
                b["unmetered_calls"] += 1  # excluded from the cost sum, never counted as 0
        else:
            b["cost_usd"] += r.cost_usd
        if r.degraded:
            b["fallbacks"] += 1
        if r.reason and not r.degraded:
            b["errors"] += 1
        lat.setdefault(r.provider, []).append(r.latency_ms)
    for prov, vals in lat.items():
        vals.sort()
        by[prov]["p50_latency_ms"], by[prov]["p95_latency_ms"] = _pct(vals, 0.5), _pct(vals, 0.95)
        by[prov]["cost_usd"] = round(by[prov]["cost_usd"], 6)
    now = utcnow()
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    mtd = db.execute(select(AIUsageRow.cost_usd).where(AIUsageRow.tenant_id == tenant_id, AIUsageRow.ts >= month_start)).scalars().all()
    return AIUsageSummary(window_from=wf, window_to=wt, by_provider=by, unmetered_calls=int(sum(b["unmetered_calls"] for b in by.values())),
                          month_to_date_cost_usd=round(sum(c for c in mtd if c is not None), 6), monthly_budget_usd=budget)


def month_to_date_cost(db: Session, tenant_id: str) -> float:
    start = utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return sum(c for c in db.execute(select(AIUsageRow.cost_usd).where(
        AIUsageRow.tenant_id == tenant_id, AIUsageRow.ts >= start)).scalars() if c is not None)


_ = timedelta
