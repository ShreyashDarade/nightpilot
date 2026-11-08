"""``wazuh_response``: run an APPROVED action as Wazuh active response, and report it executed only when the manager confirms the agent ran it.

The executor (``triagepilot.connectors.WazuhActiveResponse``) is the client; this module is the product's state machine around it:

* ``execute_action``   the action goes ``approved -> executing``. The intent is COMMITTED before the manager is called, so a crash between "the command was queued" and
                       "we noted it" can never lead to a second command: Wazuh does not de-duplicate, we do, and an action that has an intent on record is never sent again
                       (not by a retry, not by a second worker, not after a restart).
* ``settle_due``       the background loop asks the manager's own record (an ``active_response`` alert in the indexer) whether the agent ran it:
                       confirmed -> ``executed`` (with the alert as evidence); not confirmed before the deadline -> ``failed`` (``unconfirmed``), never "succeeded".
* An action that provably never reached the manager (credentials refused, no such agent, the agent is not active, the host unreachable) goes back to ``approved``
  with the reason, exactly like an unreachable webhook bridge. Anything ambiguous (a timeout after the request left) stays ``executing`` and is settled by confirmation.

Nothing here simulates an effect. No credential is ever put in a response, an audit record or a case event.
"""

from __future__ import annotations

import inspect
import logging
import ssl
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.connectors import ResponseError, TargetError, WazuhActiveResponse, parse_host_agent_ids
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import net_guard
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import ActionRequestRow, CaseEventRow, ConnectorRow, TenantRow
from triagepilot_api.trust import audit, secret_store

log = logging.getLogger("triagepilot.wazuh_response")

TYPE = "wazuh_response"
DEFAULT_CONFIRM_WINDOW_S = 300
CONFIRM_POLL_BUDGET_S = 1.0  # one look per sweep: the loop is the poller, a request or a worker never sleeps waiting for an agent
DEFAULT_ACTIONS = ("isolate_host", "disable_account", "block_ip")
# The action goes back to approved ONLY when it is provable that no command reached an agent. The explicit refusals below qualify; a refused HTTP request (4xx) did not queue
# anything. Everything else stays executing and settle_due()'s confirmation decides, because a retry could isolate a host twice: a read timeout, a reset after the request
# was written, a 5xx, a malformed answer, and a "rejected" that says some agents DID accept the command.
NOT_SENT = {"auth_failed", "rate_limited", "no_agent", "ambiguous_agent", "agent_not_active", "no_indexer"}
NOT_SENT_TRANSPORT = {"ConnectError", "ConnectTimeout", "PoolTimeout"}  # ResponseError("unavailable", detail=<exception class>): the connection was never made


class NotConfigured(Exception):
    """The connector lacks its credential or a required setting."""


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def supports(conn: ConnectorRow, action_type: str) -> bool:
    return action_type in ((conn.config or {}).get("supported_actions") or DEFAULT_ACTIONS)


def connectors(db: Session, tenant_id: str, action_type: str) -> list[ConnectorRow]:
    rows = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.type == TYPE).order_by(ConnectorRow.created_at)).scalars()
    return [r for r in rows if supports(r, action_type)]


def build(db: Session, conn: ConnectorRow) -> tuple[WazuhActiveResponse, httpx.Client]:
    """The executor with the SSRF-guarded client (the caller closes the client). Raises NotConfigured when something is missing."""
    cfg = dict(conn.config or {})
    secret = secret_store.get(db, conn.tenant_id, conn.secret_ref)
    if not secret or not cfg.get("manager_url") or not cfg.get("username"):
        raise NotConfigured("the connector has no API password, manager URL or user configured")
    try:
        host_agent_ids = parse_host_agent_ids(cfg.get("host_agent_ids"))
    except ValueError as exc:
        raise NotConfigured("host_agent_ids is not name=id pairs") from exc
    timeout = float(cfg.get("timeout_s") or 15)
    pem = str(cfg.get("ca_pem") or "").strip()
    if pem:  # a manager with a private or self-signed certificate: trust exactly this certificate, hostname verification stays ON (SNI is preserved by the guarded transport)
        try:
            context = ssl.create_default_context(cadata=pem)
        except (ssl.SSLError, ValueError) as exc:
            raise NotConfigured("the connector's CA certificate is not usable") from exc
        client = net_guard.guarded_client(timeout=timeout, transport=httpx.HTTPTransport(verify=context, retries=0))
    else:
        client = net_guard.guarded_client(timeout=timeout)
    agent_ids = [a.strip() for a in str(cfg.get("agent_ids") or "").split(",") if a.strip()]
    kwargs: dict[str, Any] = {}
    indexer_user = str(cfg.get("indexer_username") or "").strip()
    # the indexer's own credential (confirming the effect reads the wazuh-alerts index): its password is the connector's second stored secret, reference = <connector ref> + ".indexer"
    indexer_password = secret_store.get(db, conn.tenant_id, secret_store.ref_for(conn.tenant_id, conn.id) + ".indexer")
    if bool(indexer_user) != bool(indexer_password):
        client.close()
        raise NotConfigured("the indexer user and the indexer password must be configured together")
    if indexer_user and indexer_password and "indexer_auth" in inspect.signature(WazuhActiveResponse.__init__).parameters:  # (the executor learns the keyword in lane DATA's change)
        kwargs["indexer_auth"] = (indexer_user, indexer_password)
    exe = WazuhActiveResponse(client, manager_url=str(cfg["manager_url"]), username=str(cfg["username"]), password=secret,
                              indexer_url=str(cfg["indexer_url"]) if cfg.get("indexer_url") else None, agent_ids=agent_ids, host_agent_ids=host_agent_ids, **kwargs)
    return exe, client


def api_error(exc: Exception) -> ApiError:
    """The caller-facing meaning of an executor failure: a category, never a URL, response body or credential."""
    if isinstance(exc, TargetError):
        return ApiError("VALIDATION_ERROR", str(exc))
    if isinstance(exc, NotConfigured):
        return ApiError("CONNECTOR_UNAVAILABLE", f"{exc}; the action remains approved")
    cat = getattr(exc, "category", "unavailable")
    message = {
        "auth_failed": "the Wazuh manager refused the connector's credentials",
        "rate_limited": "the Wazuh manager is rate limiting this connector",
        "rejected": "the Wazuh manager rejected the command",
        "no_agent": "no matching Wazuh agent is registered for this action",
        "ambiguous_agent": "more than one Wazuh agent matches this host name",
        "agent_not_active": "the Wazuh agent is not active (not connected to the manager)",
        "no_indexer": "the connector has no indexer URL, so the effect could not be confirmed",
    }.get(cat, "the Wazuh manager is unavailable")
    return ApiError("CONNECTOR_UNAVAILABLE", f"{message}; the action remains approved")


def test_live(db: Session, conn: ConnectorRow) -> tuple[bool, list[str]]:
    """The connector's real connection test: the executor authenticates to the manager over the pinned TLS and reads the agent summary. Sanitized diagnostics only (no URL, no credential)."""
    try:
        exe, client = build(db, conn)
    except NotConfigured as exc:
        return False, [f"Configuration problem: {exc}."]
    try:
        return exe.test()
    finally:
        client.close()


def dry_run(db: Session, conn: ConnectorRow, action_type: str, target: str) -> dict[str, Any]:
    exe, client = build(db, conn)
    try:
        return exe.dry_run(action_type, target)
    finally:
        client.close()


def dry_run_release(db: Session, conn: ConnectorRow, target: str) -> dict[str, Any]:
    """What releasing an isolated host would do: the executor's own read-only lookup (agent scope and warnings), described as the release it is."""
    result = dry_run(db, conn, "isolate_host", target)
    result["expected_effect"] = f"Releases the network isolation of host {target}: the isolate-host script removes its firewall restrictions (command argument 'delete')."
    result["warnings"] = [w for w in result.get("warnings", []) if "Isolation interrupts" not in w] + ["Releasing a possibly compromised host lets whatever runs on it reach the network again."]
    result["target_scope"] = {**result["target_scope"], "kind": "release_host"}
    return result


def _case_event(db: Session, row: ActionRequestRow, event_type: str, actor: str, before: str, after: dict[str, Any], reason: str | None = None) -> None:
    db.add(CaseEventRow(id=new_id("cev"), tenant_id=row.tenant_id, case_id=row.case_id, event_type=event_type, actor=actor, timestamp=utcnow(),
                        before={"status": before}, after=after, body=None, reason=reason))


def _definitely_not_sent(exc: Exception) -> bool:
    if isinstance(exc, (TargetError, NotConfigured)):
        return True
    if isinstance(exc, ResponseError):
        if exc.category == "auth_failed" and exc.detail == "indexer":  # the INDEXER refused the credentials: that is the confirmation step, so the command WAS sent: cannot confirm yet, never 'not sent'
            return False
        if exc.category == "rejected":  # "status 4xx" = the API refused the request; "no agent accepted the command" = nothing was queued; "N of M agents accepted the command" = queued for some
            return exc.detail.startswith("status 4") or exc.detail == "no agent accepted the command"
        return exc.category in NOT_SENT or (exc.category == "unavailable" and exc.detail in NOT_SENT_TRANSPORT)
    return getattr(exc, "reason", None) is not None  # the SSRF guard refusing the destination: nothing left the process


def execute_action(ctx: Any, row: ActionRequestRow, conn: ConnectorRow, release_of: ActionRequestRow | None = None) -> None:  # noqa: ANN401 - RequestContext (not imported: no route dependency here)
    """Run an APPROVED action. On return the action is ``executing`` (sent, or sent-and-unknown); on a refusal it is back to ``approved`` and ApiError is raised.
    ``release_of``: the executed isolate_host action this one releases; the executor then sends the reversal (``undo``) of what that action sent."""
    db = ctx.db
    parent_sent = dict(((release_of.dispatch or {}).get("wazuh") or {}).get("sent") or {}) if release_of is not None else None
    if release_of is not None and not parent_sent:
        raise ApiError("CONFLICT", "the action to release has no recorded command to reverse")
    if (row.dispatch or {}).get("wazuh"):  # at most once per action: an intent or a sent command is already on record
        return
    now = utcnow()
    window = int((conn.config or {}).get("confirm_window_s") or DEFAULT_CONFIRM_WINDOW_S)
    row.status = "executing"
    row.dispatch = {"connector_id": conn.id, "connector": TYPE, "dispatched_at": _iso(now), "confirm_deadline_at": _iso(now + timedelta(seconds=window)), "attempts": 1,
                    "wazuh": {"state": "sending", "idempotency_key": row.execution_key, "target": row.target,
                              **({"kind": "release", "parent_id": release_of.id, "parent_sent": parent_sent} if release_of is not None else {})}}
    row.version += 1
    db.flush()
    db.commit()  # the intent is durable BEFORE the manager is called (see the module docstring)
    sent: dict[str, Any] | None = None
    unknown: str | None = None
    try:
        exe, client = build(db, conn)
        try:
            sent = exe.undo(parent_sent, row.execution_key) if parent_sent is not None else exe.execute(row.action_type, row.target, row.execution_key)
        finally:
            client.close()
    except Exception as exc:  # noqa: BLE001
        if _definitely_not_sent(exc):
            row.status, row.dispatch = "approved", None
            row.version += 1
            ctx.deferred_audits.append(dict(action="action_request.execute", resource=f"action_request:{row.id}", result="failure",
                                            details={"reason": "wazuh_not_sent", "category": getattr(exc, "category", type(exc).__name__)}))
            db.commit()
            raise api_error(exc) from exc
        unknown = getattr(exc, "category", type(exc).__name__)
        log.warning("wazuh execute outcome unknown for action %s (%s): left to confirmation", row.id, unknown)
    wz = dict((row.dispatch or {}).get("wazuh") or {})
    if sent is not None:
        wz.update(state="sent", sent=sent)
        row.result = {"connector": TYPE, "simulated": False, "status": "sent", "confirmed": False, "awaiting_confirmation": True, "command": sent["command"],
                      "agents": sent["agents"], "sent_at": sent["sent_at"], "detail": sent["detail"], "effect": sent.get("effect", "add"),
                      **({"warnings": list(sent["warnings"])} if sent.get("warnings") else {}), **({"releases_action_id": release_of.id} if release_of is not None else {})}
    else:
        row.result = {"connector": TYPE, "simulated": False, "status": "sent_unknown", "confirmed": False, "awaiting_confirmation": True,
                      "detail": "the manager did not answer the command request; waiting for the agent's confirmation, the command is not repeated"}
    row.dispatch = {**row.dispatch, "wazuh": wz}
    row.version += 1
    _case_event(db, row, "action_dispatched", ctx.user_id, "approved", {"status": "executing", "action_request_id": row.id, "connector": conn.id, "simulated": False})
    ctx.audit("action_request.dispatch", f"action_request:{row.id}",
              {"action_type": row.action_type, "target": row.target, "connector_id": conn.id, "state": wz["state"], "outcome": unknown})
    db.flush()


def _confirm_input(exe: WazuhActiveResponse, row: ActionRequestRow, wz: dict[str, Any]) -> dict[str, Any]:
    if wz.get("sent"):
        return dict(wz["sent"])
    # state "sending": the process died, or the answer was lost, after the intent was recorded. Look for the effect; never send again.
    if wz.get("kind") == "release":  # the agents are the ones the original command went to; the effect to look for is the reversal
        original = dict(wz.get("parent_sent") or {})
        return {**original, "effect": "delete", "sent_at": (row.dispatch or {})["dispatched_at"], "idempotency_key": row.execution_key}
    scope = exe.dry_run(row.action_type, row.target)["target_scope"]
    return {"connector": TYPE, "action_type": row.action_type, "target": scope["target"], "agents": scope["agents"], "sent_at": (row.dispatch or {})["dispatched_at"],
            "idempotency_key": row.execution_key}


def _settle_one(db: Session, row: ActionRequestRow, now: datetime) -> bool:
    wz = dict((row.dispatch or {}).get("wazuh") or {})
    conn = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == row.tenant_id, ConnectorRow.id == (row.dispatch or {}).get("connector_id"))).scalar_one_or_none()
    deadline = _parse(row.dispatch["confirm_deadline_at"])
    confirmed: dict[str, Any] | None = None
    error: str | None = None
    if conn is None:
        error = "connector_removed"
    else:
        try:
            exe, client = build(db, conn)
            try:
                confirmed = exe.confirm(_confirm_input(exe, row, wz), timeout_s=CONFIRM_POLL_BUDGET_S, poll_s=CONFIRM_POLL_BUDGET_S)
            finally:
                client.close()
        except (ResponseError, NotConfigured, TargetError) as exc:
            error = getattr(exc, "category", type(exc).__name__)
    if confirmed and confirmed.get("confirmed"):
        row.status, row.executed_at = "executed", now
        row.result = {**(row.result or {}), "status": "succeeded", "confirmed": True, "awaiting_confirmation": False, "evidence": confirmed["evidence"], "confirmed_at": _iso(now),
                      "detail": "the Wazuh manager recorded the agent running the command"}
        row.dispatch = {**row.dispatch, "wazuh": {**wz, "state": "confirmed"}}
        row.version += 1
        _case_event(db, row, "action_executed", "system", "executing", {"status": "executed", "action_request_id": row.id, "simulated": False})
        if wz.get("kind") == "release" and wz.get("parent_id"):
            parent = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == row.tenant_id, ActionRequestRow.id == wz["parent_id"]).with_for_update()).scalar_one_or_none()
            if parent is not None:
                parent.result = {**(parent.result or {}), "released_by_action_id": row.id, "released_at": _iso(now)}
                parent.version += 1
                _case_event(db, parent, "host_released", "system", "executed", {"status": "executed", "action_request_id": parent.id, "released_by": row.id})
        audit.record(db, tenant_id=row.tenant_id, actor="system", action="action_request.confirm", resource=f"action_request:{row.id}", correlation_id=new_id("req"),
                     details={"action_type": row.action_type, "target": row.target, "evidence": confirmed["evidence"], "connector_id": conn.id if conn else None})
        return True
    if now >= deadline:
        row.status = "failed"
        row.result = {**(row.result or {}), "status": "unconfirmed", "confirmed": False, "awaiting_confirmation": False, "error": "unconfirmed",
                      "detail": "the manager showed no record of the agent running the command before the deadline; check the agent before executing again"}
        row.dispatch = {**row.dispatch, "wazuh": {**wz, "state": "unconfirmed"}}
        row.version += 1
        _case_event(db, row, "action_failed", "system", "executing", {"status": "failed", "action_request_id": row.id, "error": "unconfirmed"},
                    "the Wazuh manager did not confirm the effect in time")
        audit.record(db, tenant_id=row.tenant_id, actor="system", action="action_request.confirm_timeout", resource=f"action_request:{row.id}", correlation_id=new_id("req"),
                     result="failure", details={"action_type": row.action_type, "target": row.target, "last_error": error})
        return True
    return False


def settle_due(now: datetime | None = None, *, tenant_ids: list[str] | None = None, limit: int = 50) -> int:
    """Settle every ``executing`` Wazuh action once: confirmed, timed out, or still waiting. Idempotent; run by the background loop (leader only) and by tests.
    Returns how many reached a final state."""
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    settled = 0
    for tid in tenants:
        try:
            with tenant_session(tid) as db:
                rows = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tid, ActionRequestRow.status == "executing").with_for_update(skip_locked=True)
                                  .limit(limit * 4)).scalars()
                for row in [r for r in rows if (r.dispatch or {}).get("wazuh")][:limit]:
                    settled += int(_settle_one(db, row, now))
        except Exception:  # noqa: BLE001 - one tenant's trouble never stops the others
            log.error("wazuh settle failed for tenant %s", tid, exc_info=True)
    return settled
