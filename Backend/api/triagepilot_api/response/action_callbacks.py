"""Applying a ``webhook_action`` bridge callback, and failing actions whose callback never came (see :mod:`action_bridge` for the protocol).

Only a callback that proves three things moves an action out of ``executing``: the single-use URL token (stored only as a SHA-256), the HMAC signature
made with the connector's secret, and a timestamp inside the replay window. Anything else is an indistinguishable 401 (and an audit record).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import ActionRequestRow, CaseEventRow, ConnectorRow, TenantRow
from triagepilot_api.response.action_bridge import expired, parse_token, token_matches, verify_signature
from triagepilot_api.trust import audit, secret_store

_FINAL = {"executed": "succeeded", "failed": "failed"}


def _case_event(db: Session, row: ActionRequestRow, event_type: str, actor: str, after: dict[str, Any], reason: str | None = None) -> None:
    db.add(CaseEventRow(id=new_id("cev"), tenant_id=row.tenant_id, case_id=row.case_id, event_type=event_type, actor=actor, timestamp=utcnow(),
                        before={"status": "executing"}, after=after, body=None, reason=reason))


def _err(status: int, code: str, message: str) -> tuple[int, dict[str, Any]]:
    return status, {"error": {"code": code, "message": message, "details": []}}


def _finish(db: Session, row: ActionRequestRow, outcome: str, detail: str | None, external_id: str | None, actor: str, correlation_id: str,
            source_ip: str | None) -> None:
    ok = outcome == "succeeded"
    now = utcnow()
    row.status = "executed" if ok else "failed"
    if ok:
        row.executed_at = now
    row.result = {**(row.result or {}), "awaiting_callback": False, "simulated": False,
                  "callback": {"status": outcome, "detail": (detail or "")[:500] or None, "external_id": (external_id or "")[:200] or None,
                               "received_at": now.isoformat().replace("+00:00", "Z")}}
    row.version += 1
    _case_event(db, row, "action_executed" if ok else "action_failed", actor, {"status": row.status, "action_request_id": row.id, "simulated": False})
    audit.record(db, tenant_id=row.tenant_id, actor=actor, action="action_request.callback", resource=f"action_request:{row.id}", correlation_id=correlation_id,
                 result="success" if ok else "failure", source_ip=source_ip,
                 details={"outcome": outcome, "action_type": row.action_type, "target": row.target, "external_id": (external_id or "")[:200] or None})


def _expire(db: Session, row: ActionRequestRow, correlation_id: str) -> None:
    row.status = "failed"
    row.result = {**(row.result or {}), "awaiting_callback": False, "error": "callback_timeout"}
    row.version += 1
    _case_event(db, row, "action_failed", "system", {"status": "failed", "action_request_id": row.id, "error": "callback_timeout"},
                "no signed callback from the bridge before the deadline")
    audit.record(db, tenant_id=row.tenant_id, actor="system", action="action_request.callback_timeout", resource=f"action_request:{row.id}",
                 correlation_id=correlation_id, result="failure", details={"action_type": row.action_type, "target": row.target})


def _apply(db: Session, row: ActionRequestRow, raw: bytes, actor: str, correlation_id: str, source_ip: str | None) -> tuple[int, dict[str, Any]]:
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        return _err(400, "VALIDATION_ERROR", "the callback body must be JSON")
    outcome = body.get("status") if isinstance(body, dict) else None
    if outcome not in ("succeeded", "failed"):
        return _err(400, "VALIDATION_ERROR", "status must be 'succeeded' or 'failed'")
    if body.get("idempotency_key") not in (None, row.execution_key):
        return _err(400, "VALIDATION_ERROR", "idempotency_key does not match this action")
    detail = body.get("detail") if isinstance(body.get("detail"), str) else None
    external_id = body.get("external_id") if isinstance(body.get("external_id"), str) else None
    if row.status in _FINAL:  # a replay: the same outcome is fine, a contradiction is not
        if _FINAL[row.status] == outcome:
            return 200, {"data": {"action_id": row.id, "status": row.status, "replayed": True}}
        return _err(409, "CONFLICT", f"this action is already '{row.status}'")
    if row.status != "executing":
        return _err(409, "CONFLICT", f"this action is '{row.status}' and is not waiting for a callback")
    if expired(row.dispatch):
        _expire(db, row, correlation_id)
        return _err(410, "RESOURCE_EXPIRED", "the callback arrived after its deadline; the action was marked failed")
    _finish(db, row, outcome, detail, external_id, actor, correlation_id, source_ip)
    return 200, {"data": {"action_id": row.id, "status": row.status, "replayed": False}}


def process(token: str, raw: bytes, timestamp: str | None, signature: str | None, *, source_ip: str | None, correlation_id: str) -> tuple[int, dict[str, Any]]:
    """Verify and apply a bridge callback. Returns (http status, payload). A bad token, bad signature and unknown action look the same (401)."""
    denied = _err(401, "AUTHENTICATION_REQUIRED", "invalid callback")
    parsed = parse_token(token)
    if parsed is None:
        return denied
    tenant_id, action_id, token_secret = parsed
    reason: str | None = None
    result = denied
    with tenant_session(tenant_id) as db:
        row = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tenant_id, ActionRequestRow.id == action_id).with_for_update()).scalar_one_or_none()
        if row is None:
            return denied  # nothing to audit against: never write audit rows for made-up tenants/actions
        if not token_matches(row.dispatch, token_secret):
            reason = "bad_token"
        else:
            connector = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.id == (row.dispatch or {}).get("connector_id"))).scalar_one_or_none()
            secret = secret_store.get(db, tenant_id, connector.secret_ref) if connector is not None else None
            actor = f"connector:{connector.id}" if connector is not None else "connector:unknown"
            if not secret or not verify_signature(secret, timestamp, signature, raw):
                reason = "bad_signature"
            else:
                result = _apply(db, row, raw, actor, correlation_id, source_ip)
    if reason is not None:
        audit.record_independent(tenant_id=tenant_id, actor="connector:callback", action="action_request.callback_rejected", resource=f"action_request:{action_id}",
                                 correlation_id=correlation_id, result="denied", source_ip=source_ip, details={"reason": reason})
    return result


def sweep(now=None) -> int:  # noqa: ANN001
    """Fail every action that was dispatched but never confirmed before its deadline. Idempotent; run by the background loop and by tests."""
    now = now or utcnow()
    n = 0
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    for tid in tenants:
        with tenant_session(tid) as db:
            for row in db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tid, ActionRequestRow.status == "executing").with_for_update()).scalars():
                if expired(row.dispatch, now):
                    _expire(db, row, new_id("req"))
                    n += 1
    return n
