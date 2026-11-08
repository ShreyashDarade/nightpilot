"""Per-tenant scoring policy: the global default plus the opt-in rule packs the tenant's admin enabled (default none).

A pack only ADDS forced-priority rules (``triagepilot.risk_engine.with_rule_pack``) and is recorded in the score's ``policy_version``
(``risk-policy-1.4+candidate-critical-rules-2026-10``), so every stored score says which rules produced it and is reproducible with
``get_policy(<that string>)``. A tenant that never opts in is scored with the unmodified default.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from triagepilot_api.db.models import TenantPolicyRow


def available_packs() -> dict[str, dict[str, Any]]:
    try:
        import triagepilot.risk_engine
    except ImportError:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for pid, meta in getattr(triagepilot.risk_engine, "RULE_PACKS", {}).items():
        out[pid] = {"id": pid, "status": meta.get("status", ""), "why": meta.get("why", ""),
                    "rules": [str(r.get("id", r)) if isinstance(r, dict) else str(getattr(r, "id", r)) for r in meta.get("rules", [])]}
    return out


def default_version() -> str | None:
    try:
        import triagepilot.risk_engine

        return str(triagepilot.risk_engine.DEFAULT_POLICY.version)
    except (ImportError, AttributeError):
        return None


def enabled_packs(db: Session, tenant_id: str) -> list[str]:
    row = db.get(TenantPolicyRow, tenant_id)
    return [p for p in (row.rule_packs if row else []) if p in available_packs()]


def resolve(db: Session, tenant_id: str, base_policy: Any) -> Any:  # noqa: ANN401
    """The policy to score THIS tenant's alerts with: the base policy plus its enabled packs, in the order they were enabled."""
    packs = enabled_packs(db, tenant_id)
    if not packs:
        return base_policy
    try:
        import triagepilot.risk_engine
    except ImportError:
        return base_policy
    policy = base_policy
    for pid in packs:
        policy = triagepilot.risk_engine.with_rule_pack(policy, pid)
    return policy
