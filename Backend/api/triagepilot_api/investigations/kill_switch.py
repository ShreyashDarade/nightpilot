"""Operator kill switch: while engaged, no new investigation run may be created or started in scope."""

from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import KillSwitchRow


def engaged_for(db: Session, tenant_id: str) -> KillSwitchRow | None:
    """The engaged switch (platform-wide or for this tenant) affecting ``tenant_id``, if any."""
    return db.execute(
        select(KillSwitchRow).where(
            KillSwitchRow.engaged.is_(True), or_(KillSwitchRow.scope == "all", KillSwitchRow.tenant_id == tenant_id)
        ).order_by(KillSwitchRow.engaged_at.desc()).limit(1)
    ).scalar_one_or_none()


def assert_runs_allowed(db: Session, tenant_id: str) -> None:
    ks = engaged_for(db, tenant_id)
    if ks is not None:
        raise ApiError("KILL_SWITCH_ENGAGED", "Investigation runs are halted by an operator kill switch", status=423)


def state_dict(ks: KillSwitchRow | None) -> dict:
    if ks is None:
        return {"engaged": False}
    return {"engaged": True, "scope": ks.scope, "tenant_id": ks.tenant_id, "runs_stopped": ks.runs_stopped,
            "engaged_by": ks.engaged_by, "at": ks.engaged_at.isoformat().replace("+00:00", "Z"), "reason": ks.reason}
