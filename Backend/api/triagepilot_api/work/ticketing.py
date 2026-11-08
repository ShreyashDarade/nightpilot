"""Ticketing connectors (Jira Cloud, ServiceNow) at runtime: a transactional outbox, a retrying sender and a per-attempt delivery history (FR-017).

* **Triggers** write a delivery row IN THE SAME TRANSACTION as the case change that caused it: a case created (or escalated) at or above the connector's
  ``min_severity``, an approved ``create_ticket`` action, case status/severity changes (comments), analyst comments (opt-in) and the case closing
  (transition / resolve). Nothing is sent from inside a request; nothing is lost if the process dies right after commit.
* **One ticket per (case, connector)**: ``ticket_links`` has a unique key on it and the create delivery is unique per link, so concurrent triggers
  (case creation + an action + a retry) converge on one row. The external id is stored the moment the ticket exists; a create whose outcome was unclear
  (timeout after sending, 5xx, 409) marks the delivery ``ambiguous`` and the next attempt LOOKS THE TICKET UP (Jira label / ServiceNow correlation_id)
  before creating, so a retry never makes a second ticket.
* **Sending** (``run_due`` on the lease holder, ``deliver_one`` per row): claim the row (a short lease, so two senders never send the same row), read the
  credential at the moment of use, talk to the destination with no database lock held, then record the attempt: ``queued`` -> ``delivered`` |
  ``retrying`` (backoff 30 s .. 2 h, Retry-After honoured) | ``dead`` (401/403/404/4xx, configuration, or the 6th failure). Every attempt is a
  ``ticket_delivery_attempts`` row; a dead delivery stays visible and an admin can re-queue it.
* A ``create_ticket`` action is ``executing`` while its ticket is being created and becomes ``executed`` (with the ticket key and link) or ``failed``
  only when the delivery reaches a final state, so an outage never drops the accepted action nor hides its final status.
* Destinations go through the SSRF guard with TLS verification; credentials come from the secrets box and never appear in a row, a log line or an error.
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from triagepilot.connectors import ticketing
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import net_guard
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import ActionRequestRow, CaseEventRow, CaseRow, ConnectorRow, TenantRow
from triagepilot_api.db.ticketing_models import TicketAttemptRow, TicketDeliveryRow, TicketLinkRow
from triagepilot_api.trust import audit, secret_store

log = logging.getLogger("triagepilot.ticketing")

TYPES = ticketing.TYPES
ACTOR = "system:ticketing"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
WAIT_FOR_TICKET_S = 30  # a comment/close waits this long for its ticket to exist (not counted as an attempt)
PAUSED_RECHECK_S = 60

_client_factory: Callable[[dict[str, Any]], httpx.Client] | None = None


def set_client_factory(factory: Callable[[dict[str, Any]], httpx.Client] | None) -> None:
    """Tests inject a transport (fake Jira / ServiceNow); production always uses the guarded client."""
    global _client_factory
    _client_factory = factory


def _client(config: dict[str, Any]) -> httpx.Client:
    if _client_factory is not None:
        return _client_factory(config)
    timeout = float(config.get("timeout_s") or ticketing.DEFAULT_TIMEOUT_S)
    return net_guard.guarded_client(timeout=timeout, settings=get_settings())  # TLS verification is never switched off for ticket systems


def link_key(tenant_id: str, connector_id: str, case_id: str) -> str:
    """Deterministic idempotency key for the ticket of one case in one destination (the Jira label / ServiceNow correlation_id)."""
    return "tp-" + hashlib.sha256(f"{tenant_id}|{connector_id}|{case_id}".encode()).hexdigest()[:32]


def _iso(dt) -> str | None:  # noqa: ANN001
    return dt.isoformat().replace("+00:00", "Z") if dt else None


# ------------------------------------------------------------------ enqueue (the outbox; called inside the request transaction)


def live_connectors(db: Session, tenant_id: str, *, include_paused: bool = False) -> list[ConnectorRow]:
    stmt = select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.type.in_(TYPES)).order_by(ConnectorRow.created_at, ConnectorRow.id)
    rows = list(db.execute(stmt).scalars())
    return rows if include_paused else [r for r in rows if not r.paused]


def _cfg(conn: ConnectorRow) -> dict[str, Any]:
    return ticketing.defaults(conn.type, dict(conn.config or {}))


def _insert_once(db: Session, row: Any, lookup: Callable[[], Any]) -> tuple[Any, bool]:  # noqa: ANN401
    """Insert ``row`` unless ``lookup`` finds it; a concurrent insert that wins the unique key is returned instead (savepoint, no lost transaction)."""
    existing = lookup()
    if existing is not None:
        return existing, False
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
        return row, True
    except IntegrityError:
        found = lookup()
        if found is None:
            raise
        return found, False


def _link(db: Session, tenant_id: str, connector_id: str, case_id: str) -> TicketLinkRow | None:
    return db.execute(select(TicketLinkRow).where(TicketLinkRow.tenant_id == tenant_id, TicketLinkRow.connector_id == connector_id,
                                                  TicketLinkRow.case_id == case_id)).scalar_one_or_none()


def _delivery_by_key(db: Session, connector_id: str, dedup_key: str) -> TicketDeliveryRow | None:
    return db.execute(select(TicketDeliveryRow).where(TicketDeliveryRow.connector_id == connector_id, TicketDeliveryRow.dedup_key == dedup_key[:200])).scalar_one_or_none()


def _enqueue(db: Session, conn: ConnectorRow, link: TicketLinkRow, op: str, trigger: str, dedup_key: str, payload: dict[str, Any],
             *, action_request_id: str | None = None, now=None) -> tuple[TicketDeliveryRow, bool]:  # noqa: ANN001
    now = now or utcnow()
    row = TicketDeliveryRow(id=new_id("tkd"), tenant_id=conn.tenant_id, connector_id=conn.id, link_id=link.id, case_id=link.case_id, op=op, trigger=trigger,
                            dedup_key=dedup_key[:200], action_request_id=action_request_id, payload=payload, status="queued", attempts=0, next_attempt_at=now,
                            ambiguous=False, created_at=now)
    return _insert_once(db, row, lambda: _delivery_by_key(db, conn.id, dedup_key))


def describe_case(case: CaseRow, alert_count: int | None = None) -> str:
    lines = [f"TriagePilot case {case.id}", f"Severity: {case.severity}", f"Status: {case.status}"]
    if alert_count is not None:
        lines.append(f"Related alerts: {alert_count}")
    base = (get_settings().public_url or "").rstrip("/")
    if base:
        lines.append(f"Open in TriagePilot: {base}/cases/{case.id}")
    lines.append("Created automatically by TriagePilot. Evidence stays in TriagePilot; this ticket carries references only.")
    return "\n".join(lines)


def request_ticket(db: Session, conn: ConnectorRow, case: CaseRow, trigger: str, *, action_request_id: str | None = None,
                   requeue_failed: bool = False, now=None) -> tuple[TicketLinkRow, TicketDeliveryRow | None]:  # noqa: ANN001
    """Make sure the case has (or will get) exactly one ticket in ``conn``. Returns the link and its create delivery (None when the ticket already exists)."""
    now = now or utcnow()
    tenant_id = conn.tenant_id
    link, _ = _insert_once(db, TicketLinkRow(
        id=new_id("tkl"), tenant_id=tenant_id, connector_id=conn.id, case_id=case.id, system=conn.type, idempotency_key=link_key(tenant_id, conn.id, case.id),
        status="pending", trigger=trigger, created_at=now, updated_at=now), lambda: _link(db, tenant_id, conn.id, case.id))
    if link.status == "created":
        return link, None
    payload = {"title": case.title[:250], "severity": case.severity, "text": describe_case(case)}
    d, created = _enqueue(db, conn, link, "create", trigger, f"create:{link.id}", payload, action_request_id=action_request_id, now=now)
    if not created and d.status == "dead" and requeue_failed:  # an explicit request (create_ticket action) gives a failed ticket another full try
        d.status, d.attempts, d.next_attempt_at, d.last_error_category, d.claimed_until = "queued", 0, now, None, None
        link.status, link.last_error_category, link.updated_at = "pending", None, now
    return link, d


def on_case_created(db: Session, tenant_id: str, case: CaseRow) -> int:
    n = 0
    for conn in live_connectors(db, tenant_id):
        cfg = _cfg(conn)
        if cfg.get("on_case_created") and SEVERITY_RANK.get(case.severity, 0) >= SEVERITY_RANK.get(str(cfg.get("min_severity")), 3):
            request_ticket(db, conn, case, "case.created")
            n += 1
    return n


def on_case_updated(db: Session, tenant_id: str, case: CaseRow, before: dict[str, Any], after: dict[str, Any], event_id: str) -> int:
    """Escalation opens a ticket; status/severity changes become comments; closing runs the close step (transition / resolve)."""
    n = 0
    for conn in live_connectors(db, tenant_id):
        cfg = _cfg(conn)
        link = _link(db, tenant_id, conn.id, case.id)
        if link is None or link.status == "failed":
            raised = "severity" in after and SEVERITY_RANK.get(after["severity"], 0) > SEVERITY_RANK.get(before.get("severity"), 0)
            if link is None and raised and cfg.get("on_case_escalated") and SEVERITY_RANK.get(after["severity"], 0) >= SEVERITY_RANK.get(str(cfg.get("min_severity")), 3):
                request_ticket(db, conn, case, "case.escalated")
                n += 1
            continue
        changes = [f"{k.replace('_', ' ')}: {before.get(k) or '-'} -> {after.get(k) or '-'}" for k in ("status", "severity", "owner_id") if k in after]
        if cfg.get("sync_updates") and changes:
            _enqueue(db, conn, link, "comment", "case.updated", f"comment:{event_id}", {"text": "TriagePilot case update - " + "; ".join(changes)})
            n += 1
        if after.get("status") == "closed":
            note = f"Case closed in TriagePilot. Reason: {(after.get('closure_reason') or case.closure_reason or '-')[:500]}"
            _enqueue(db, conn, link, "close", "case.closed", f"close:{link.id}:{event_id}", {"text": note})
            n += 1
    return n


def on_case_comment(db: Session, tenant_id: str, case: CaseRow, event: CaseEventRow) -> int:
    n = 0
    for conn in live_connectors(db, tenant_id):
        if not _cfg(conn).get("sync_comments"):
            continue
        link = _link(db, tenant_id, conn.id, case.id)
        if link is not None and link.status != "failed":
            _enqueue(db, conn, link, "comment", "case.comment", f"comment:{event.id}", {"text": f"Comment from TriagePilot: {(event.body or '')[:3500]}"})
            n += 1
    return n


def handles_action(db: Session, tenant_id: str, action_type: str) -> bool:
    """A ``create_ticket`` action goes to a ticketing connector whenever the tenant has one (paused or not: a paused one refuses, it does not fall back)."""
    return action_type == "create_ticket" and bool(live_connectors(db, tenant_id, include_paused=True))


def execute_action(ctx: Any, row: ActionRequestRow) -> None:  # noqa: ANN401 - RequestContext (not imported: no route dependency here)
    """Run an APPROVED create_ticket action: the case's ticket is created (or found) by the outbox; the action is ``executing`` until then."""
    db, tenant_id = ctx.db, ctx.tenant_id
    live = live_connectors(db, tenant_id)
    if not live:
        ctx.deferred_audits.append(dict(action="action_request.execute", resource=f"action_request:{row.id}", result="failure",
                                        details={"reason": "connector_unavailable"}))
        raise ApiError("CONNECTOR_UNAVAILABLE", "the ticketing connector is paused; resume it to execute this action (the action remains approved)")
    conn = live[0]
    case = db.execute(select(CaseRow).where(CaseRow.tenant_id == tenant_id, CaseRow.id == row.case_id)).scalar_one()
    link, d = request_ticket(db, conn, case, "action.create_ticket", action_request_id=row.id, requeue_failed=True)
    now = utcnow()
    base = {"connector": conn.type, "connector_id": conn.id, "ticket_link_id": link.id}
    row.version += 1
    if link.status == "created":  # the case already has its ticket: report it, never open a second one
        row.status, row.executed_at = "executed", now
        row.result = {**base, "status": "succeeded", "existing": True, "ticket": _ticket(link)}
        _case_event(db, row.case_id, "action_executed", {"status": "approved"}, {"status": "executed", "action_request_id": row.id, "ticket": link.external_key},
                    actor=ctx.user_id, tenant_id=tenant_id)
        ctx.audit("action_request.execute", f"action_request:{row.id}", {"action_type": row.action_type, "connector_id": conn.id, "existing_ticket": True})
    else:
        row.status = "executing"
        row.result = {**base, "awaiting_delivery": True, "delivery_id": d.id if d else None, "delivery_status": d.status if d else None}
        _case_event(db, row.case_id, "action_dispatched", {"status": "approved"}, {"status": "executing", "action_request_id": row.id, "connector": conn.id},
                    actor=ctx.user_id, tenant_id=tenant_id)
        ctx.audit("action_request.dispatch", f"action_request:{row.id}", {"action_type": row.action_type, "connector_id": conn.id,
                                                                          "delivery_id": d.id if d else None})
    db.flush()


def _ticket(link: TicketLinkRow) -> dict[str, Any]:
    return {"system": link.system, "id": link.external_id, "key": link.external_key, "url": link.url}


def _case_event(db: Session, case_id: str, event_type: str, before: dict | None, after: dict | None, *, actor: str = ACTOR, tenant_id: str | None = None) -> None:
    tid = tenant_id or db.execute(select(CaseRow.tenant_id).where(CaseRow.id == case_id)).scalar_one()
    db.add(CaseEventRow(id=new_id("cev"), tenant_id=tid, case_id=case_id, event_type=event_type, actor=actor, timestamp=utcnow(), before=before, after=after))


# ------------------------------------------------------------------ the sender


def _lease_s(config: dict[str, Any]) -> int:
    return int(float(config.get("timeout_s") or ticketing.DEFAULT_TIMEOUT_S) * 4 + 30)  # worst case: lookup + create + transition GET/POST


def _claim(tenant_id: str, delivery_id: str, now) -> dict[str, Any] | str:  # noqa: ANN001
    """Short write transaction: take the row (or say why not) and snapshot what the network step needs. Returns a status string when there is nothing to send."""
    with tenant_session(tenant_id) as db:
        d = db.execute(select(TicketDeliveryRow).where(TicketDeliveryRow.id == delivery_id).with_for_update()).scalar_one_or_none()
        if d is None:
            return "missing"
        if d.status not in ("queued", "retrying"):
            return d.status
        if d.claimed_until is not None and d.claimed_until > now:
            return "claimed"
        conn = db.get(ConnectorRow, d.connector_id)
        link = db.get(TicketLinkRow, d.link_id)
        if conn is None or conn.tenant_id != tenant_id or link is None:
            _finish(db, d, link, ticketing.Outcome(False, None, "connector_removed", permanent=True), now, 0)
            return d.status
        if conn.paused:
            d.next_attempt_at = now + timedelta(seconds=PAUSED_RECHECK_S)  # paused = hold, not fail: it is sent after resume
            return "paused"
        if d.op == "create" and link.external_id:
            _finish(db, d, link, ticketing.Outcome(True, None, "already_linked", external_id=link.external_id, external_key=link.external_key, url=link.url),
                    now, 0, network=False)
            return d.status
        if d.op != "create" and not link.external_id:
            if link.status == "failed":
                _finish(db, d, link, ticketing.Outcome(False, None, "ticket_not_created", permanent=True), now, 0)
                return d.status
            d.next_attempt_at = now + timedelta(seconds=WAIT_FOR_TICKET_S)
            return "waiting"
        cfg = _cfg(conn)
        if d.op == "create" and d.claimed_until is not None:
            d.ambiguous = True  # an earlier sender's lease ran out mid-flight: its create may have landed, so look before creating
        d.claimed_until = now + timedelta(seconds=_lease_s(cfg))
        return {"type": conn.type, "config": cfg, "secret_ref": conn.secret_ref, "op": d.op, "payload": dict(d.payload or {}), "ambiguous": bool(d.ambiguous),
                "key": link.idempotency_key, "external_id": link.external_id, "connector_id": conn.id}


def _send(tenant_id: str, job: dict[str, Any]) -> ticketing.Outcome:
    with tenant_session(tenant_id, read_only=True) as db:
        secret = secret_store.get(db, tenant_id, job["secret_ref"])  # read at the moment of use: a rotated credential applies to the next attempt
    try:
        client = _client(job["config"])
    except Exception as e:  # noqa: BLE001 - e.g. the guarded client refusing to build
        return ticketing.classify_exception(e)
    with client:
        try:
            system = ticketing.system_for(job["type"], client, job["config"], secret)
        except ticketing.ConfigProblem as e:
            return ticketing.Outcome(False, None, e.category, permanent=True)
        return _run_op(system, job)


def _run_op(system: ticketing.TicketSystem, job: dict[str, Any]) -> ticketing.Outcome:
    p = job["payload"]
    if job["op"] == "create":
        content = ticketing.TicketContent(title=p.get("title", ""), severity=p.get("severity", "medium"), description=p.get("text", ""), idempotency_key=job["key"])
        if job["ambiguous"]:  # an earlier attempt may have created it: find before creating
            found = system.find(job["key"])
            if found.ok or found.category != "not_found_by_lookup":
                if not found.ok:
                    found.ambiguous = True  # the lookup itself failed: still unknown, keep looking next time
                return found
        return system.create(content)
    if job["op"] == "comment":
        return system.comment(job["external_id"], p.get("text", ""))
    return system.close(job["external_id"], p.get("text", ""))


def deliver_one(tenant_id: str, delivery_id: str, now=None) -> str:  # noqa: ANN001
    """Claim -> send (no lock held) -> record. Returns the delivery's status afterwards (or why nothing was sent)."""
    now = now or utcnow()
    job = _claim(tenant_id, delivery_id, now)
    if isinstance(job, str):
        return job
    t0 = time.perf_counter()
    try:
        outcome = _send(tenant_id, job)
    except Exception:  # noqa: BLE001 - never leave a claimed row behind; the category is generic, the traceback never reaches a row
        log.error("ticket delivery %s failed unexpectedly", delivery_id, exc_info=False)
        outcome = ticketing.Outcome(False, None, "internal_error")
    ms = int((time.perf_counter() - t0) * 1000)
    with tenant_session(tenant_id) as db:
        d = db.execute(select(TicketDeliveryRow).where(TicketDeliveryRow.id == delivery_id).with_for_update()).scalar_one()
        if d.status not in ("queued", "retrying"):
            return d.status
        _finish(db, d, db.get(TicketLinkRow, d.link_id), outcome, now, ms)
        log.info("ticket delivery %s op=%s attempt=%s status=%s http=%s category=%s", d.id, d.op, d.attempts, d.status, outcome.http_status, outcome.category)
        return d.status


def _finish(db: Session, d: TicketDeliveryRow, link: TicketLinkRow | None, o: ticketing.Outcome, now, ms: int, *, network: bool = True) -> None:  # noqa: ANN001
    """Apply one attempt's outcome: the history row, the delivery state machine, the link, waiting actions, the case timeline and the connector health."""
    if network or not o.ok:
        d.attempts += 1
    d.claimed_until = None
    d.last_http_status, d.last_error_category = o.http_status, (None if o.ok else o.category)
    if o.ok:
        d.status, d.delivered_at, d.next_attempt_at = "delivered", now, None
        outcome = "adopted" if o.detail.get("adopted") or o.category == "already_linked" else "delivered"
    elif o.permanent or d.attempts >= ticketing.MAX_ATTEMPTS:
        d.status, d.next_attempt_at, outcome = "dead", None, "dead"
    else:
        d.status, outcome = "retrying", "retrying"
        d.next_attempt_at = now + timedelta(seconds=ticketing.backoff_s(d.attempts, o.retry_after_s))
        d.ambiguous = bool(d.ambiguous or o.ambiguous)
    seq = db.execute(select(func.count()).select_from(TicketAttemptRow).where(TicketAttemptRow.tenant_id == d.tenant_id, TicketAttemptRow.delivery_id == d.id)).scalar_one()
    db.add(TicketAttemptRow(id=new_id("tka"), tenant_id=d.tenant_id, delivery_id=d.id, attempt=seq + 1, at=now, outcome=outcome,  # cumulative across admin re-queues
                            http_status=o.http_status, category=o.category if (not o.ok or outcome == "adopted") else None,
                            retry_after_s=o.retry_after_s, duration_ms=ms))
    conn = db.get(ConnectorRow, d.connector_id)
    if network and conn is not None:
        _health(conn, o, d, now)
    if d.op == "create" and link is not None:
        if o.ok and not link.external_id:
            link.status, link.external_id, link.external_key, link.url, link.last_error_category = "created", o.external_id, o.external_key, o.url, None
            link.updated_at = now
            _case_event(db, d.case_id, "ticket_created", None, {"connector_id": d.connector_id, "system": link.system, "ticket": _ticket(link),
                                                                  "adopted": outcome == "adopted", "delivery_id": d.id}, tenant_id=d.tenant_id)
            audit.record(db, tenant_id=d.tenant_id, actor=ACTOR, action="ticket.created", resource=f"case:{d.case_id}", correlation_id=new_id("req"),
                         details={"connector_id": d.connector_id, "system": link.system, "key": link.external_key, "adopted": outcome == "adopted", "attempts": d.attempts})
        elif d.status == "dead":
            link.status, link.last_error_category, link.updated_at = "failed", o.category, now
            _case_event(db, d.case_id, "ticket_failed", None, {"connector_id": d.connector_id, "system": link.system, "error_category": o.category,
                                                                 "http_status": o.http_status, "delivery_id": d.id}, tenant_id=d.tenant_id)
        if d.status in ("delivered", "dead"):
            _settle_actions(db, d, link, now)
    if d.status == "dead":
        audit.record(db, tenant_id=d.tenant_id, actor=ACTOR, action="ticket.delivery_dead", resource=f"ticket_delivery:{d.id}", correlation_id=new_id("req"),
                     result="failure", details={"connector_id": d.connector_id, "op": d.op, "attempts": d.attempts, "category": o.category, "http_status": o.http_status})


def _health(conn: ConnectorRow, o: ticketing.Outcome, d: TicketDeliveryRow, now) -> None:  # noqa: ANN001
    h = dict(conn.health or {})
    if o.ok:
        h.update(status="healthy", last_success_at=now.isoformat(), last_error_category=None)
    else:
        h.update(status="failing" if d.status == "dead" or o.category in ("auth_failed", "forbidden") else "degraded", last_error_category=o.category)
    conn.health = h


def _settle_actions(db: Session, d: TicketDeliveryRow, link: TicketLinkRow, now) -> None:  # noqa: ANN001
    """create_ticket actions waiting on this ticket become executed (with the ticket) or failed (with the reason): their final status is always set."""
    rows = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == d.tenant_id, ActionRequestRow.case_id == d.case_id,
                                                     ActionRequestRow.status == "executing", ActionRequestRow.action_type == "create_ticket")).scalars()
    for a in rows:
        if (a.result or {}).get("ticket_link_id") != link.id:
            continue
        a.version += 1
        if d.status == "delivered":
            a.status, a.executed_at = "executed", now
            a.result = {**(a.result or {}), "awaiting_delivery": False, "delivery_status": "delivered", "status": "succeeded", "ticket": _ticket(link)}
            _case_event(db, a.case_id, "action_executed", {"status": "executing"}, {"status": "executed", "action_request_id": a.id, "ticket": link.external_key},
                        tenant_id=a.tenant_id)
            audit.record(db, tenant_id=a.tenant_id, actor=ACTOR, action="action_request.execute", resource=f"action_request:{a.id}", correlation_id=new_id("req"),
                         details={"action_type": a.action_type, "connector_id": d.connector_id, "ticket": link.external_key})
        else:
            a.status = "failed"
            a.result = {**(a.result or {}), "awaiting_delivery": False, "delivery_status": "dead", "error": d.last_error_category or "delivery_failed",
                        "http_status": d.last_http_status}
            _case_event(db, a.case_id, "action_failed", {"status": "executing"}, {"status": "failed", "action_request_id": a.id, "error": d.last_error_category},
                        tenant_id=a.tenant_id)
            audit.record(db, tenant_id=a.tenant_id, actor=ACTOR, action="action_request.execute", resource=f"action_request:{a.id}", correlation_id=new_id("req"),
                         result="failure", details={"action_type": a.action_type, "connector_id": d.connector_id, "error": d.last_error_category})


def run_due(now=None, *, limit: int = 100, tenant_ids: list[str] | None = None) -> int:  # noqa: ANN001
    """Send everything due, per tenant (one tenant's trouble never stops the others). Returns how many deliveries were attempted."""
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    sent = 0
    for tid in tenants:
        try:
            with tenant_session(tid, read_only=True) as db:
                ids = list(db.execute(select(TicketDeliveryRow.id).where(
                    TicketDeliveryRow.tenant_id == tid, TicketDeliveryRow.status.in_(["queued", "retrying"]), TicketDeliveryRow.next_attempt_at <= now)
                    .order_by(TicketDeliveryRow.next_attempt_at, TicketDeliveryRow.created_at).limit(limit)).scalars())
            for did in ids:
                if deliver_one(tid, did, now) not in ("claimed", "paused", "waiting", "missing"):
                    sent += 1
        except Exception:  # noqa: BLE001
            log.error("ticket run failed for a tenant", exc_info=True)
    return sent


def requeue(db: Session, tenant_id: str, delivery_id: str) -> TicketDeliveryRow | None:
    """Admin retry of a dead delivery: a fresh attempt budget. A create keeps its ``ambiguous`` flag, so it still looks before it creates."""
    d = db.execute(select(TicketDeliveryRow).where(TicketDeliveryRow.tenant_id == tenant_id, TicketDeliveryRow.id == delivery_id).with_for_update()).scalar_one_or_none()
    if d is None:
        return None
    if d.status != "dead":
        raise ApiError("CONFLICT", "only a dead (given-up) delivery can be retried")
    now = utcnow()
    d.status, d.attempts, d.next_attempt_at, d.claimed_until = "queued", 0, now, None
    if d.op == "create":
        link = db.get(TicketLinkRow, d.link_id)
        if link is not None and link.status == "failed":
            link.status, link.last_error_category, link.updated_at = "pending", None, now
    return d


def test_live(connector_type: str, config: dict[str, Any], secret: str | None) -> tuple[bool, list[str]]:
    cfg = ticketing.defaults(connector_type, config)
    try:
        client = _client(cfg)
    except Exception:  # noqa: BLE001
        return False, ["The destination is not allowed by the outbound policy."]
    with client:
        return ticketing.test_connection(connector_type, client, cfg, secret)

