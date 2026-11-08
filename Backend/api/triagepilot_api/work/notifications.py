"""Notifications: signed webhooks, SMTP e-mail and Slack-compatible incoming webhooks, driven by a transactional outbox.

* ``emit`` writes one delivery row per enabled, subscribed channel IN THE SAME TRANSACTION as the thing that happened (page created, incident escalated, action
  waiting for approval, report ready, connector failing). Nothing is sent from inside a request path, and nothing is lost if the process dies right after commit.
* ``run_due`` (called by the background loop on the lease holder, and directly by tests) sends what is due, with exponential backoff, and keeps a delivery log:
  ``queued`` -> ``delivered`` | ``retrying`` -> ... -> ``dead``. 4xx answers (other than 408/425/429) and configuration problems are permanent (no retry storm).
* Payloads carry ids, titles, priorities and API paths; never raw evidence, never secrets. Webhooks are signed: ``X-TP-Timestamp`` and
  ``X-TP-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`` (the same scheme as the response-bridge protocol, so one verifier serves both).
* ``detection.finding`` (a threat-detector finding routed by a notification RULE, see work/finding_notifications.py) is delivered through the same outbox and runner. Its webhook body is
  ``{"type": "detection.finding", "finding": {...}, "tenant_id", "sent_at"}`` and it carries the same signature under BOTH header pairs: ``X-TP-*`` (as every event) and
  ``X-TriagePilot-Timestamp`` / ``X-TriagePilot-Signature``. It is not a channel-subscribable event (RULE_EVENTS, not EVENTS): the rule names the channel.
* Every destination goes through the SSRF guard (HTTP and SMTP); the validated address is pinned for the connection.
"""

from __future__ import annotations

import json
import logging
import re
import smtplib
import socket
import ssl
import time
from datetime import timedelta
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import metrics, net_guard
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import NotificationChannelRow, NotificationDeliveryRow, PageRow, TenantRow
from triagepilot_api.response.action_bridge import sign
from triagepilot_api.trust import audit, secret_store

log = logging.getLogger("triagepilot.notifications")

EVENTS = ("page.created", "page.unacked_sla", "incident.critical", "action.pending_approval", "report.ready", "connector.failing")
RULE_EVENTS = ("detection.finding",)  # delivered because a notification rule routes a finding to a channel, never through a channel's own ``events`` subscription
KINDS = ("webhook", "email", "slack")
BACKOFF_S = (30, 120, 600, 1800, 7200)  # after attempt 1..5; a 6th failure is final
MAX_ATTEMPTS = len(BACKOFF_S) + 1
DEFAULT_TIMEOUT_S = 10.0
PERMANENT_HTTP = lambda code: 400 <= code < 500 and code not in (408, 425, 429)  # noqa: E731

_client_factory = None
_smtp_factory = None


def set_client_factory(factory) -> None:  # noqa: ANN001
    """Tests inject a transport; production always uses the guarded client."""
    global _client_factory
    _client_factory = factory


def set_smtp_factory(factory) -> None:  # noqa: ANN001
    global _smtp_factory
    _smtp_factory = factory


# ------------------------------------------------------------------ emit (the outbox)


def emit(db: Session, tenant_id: str, event: str, data: dict[str, Any], *, dedup_key: str, now=None) -> int:  # noqa: ANN001
    """Queue ``event`` for every enabled channel of the tenant that subscribes to it. Idempotent per (channel, dedup_key). Returns how many were queued."""
    if event not in EVENTS:  # (rule events are queued by work/finding_notifications.py, one delivery per rule and finding)
        raise ValueError(f"unknown notification event {event}")
    channels = db.execute(select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == tenant_id, NotificationChannelRow.enabled.is_(True))).scalars().all()
    now = now or utcnow()
    n = 0
    for ch in channels:
        if event not in (ch.events or []):
            continue
        exists = db.execute(select(NotificationDeliveryRow.id).where(NotificationDeliveryRow.channel_id == ch.id, NotificationDeliveryRow.dedup_key == dedup_key[:200])).first()
        if exists:
            continue
        did = new_id("ntf")
        db.add(NotificationDeliveryRow(id=did, tenant_id=tenant_id, channel_id=ch.id, kind=ch.kind, event=event, dedup_key=dedup_key[:200],
                                       payload=_envelope(did, tenant_id, event, data, now), status="queued", attempts=0, next_attempt_at=now, created_at=now))
        n += 1
    if n:
        db.flush()
    return n


def _envelope(delivery_id: str, tenant_id: str, event: str, data: dict[str, Any], now) -> dict[str, Any]:  # noqa: ANN001
    return {"id": delivery_id, "type": event, "event": event, "tenant_id": tenant_id, "created_at": now.isoformat().replace("+00:00", "Z"), "data": data}  # `type` is what every webhook receiver switches on; `event` is kept for receivers written against the first shape


# ------------------------------------------------------------------ rendering


_UNSAFE_HEADER = re.compile(r"[\r\n<>\x00]")


def _one_line(s: Any, limit: int = 200) -> str:  # noqa: ANN401
    return re.sub(r"[\r\n\t]+", " ", str(s or "")).strip()[:limit]


def headline(event: str, data: dict[str, Any]) -> str:
    d = data
    return {
        "page.created": f"Page ({_one_line(d.get('priority'), 20)}): {_one_line(d.get('reason'), 160)}",
        "page.unacked_sla": f"Page NOT acknowledged within its SLA ({_one_line(d.get('priority'), 20)}): {_one_line(d.get('reason'), 140)}",
        "incident.critical": f"Critical incident: {_one_line(d.get('title'), 160)}",
        "action.pending_approval": f"Action awaiting approval: {_one_line(d.get('action_type'), 60)} on {_one_line(d.get('target'), 80)}",
        "report.ready": f"Report ready: {_one_line(d.get('title'), 160)}",
        "connector.failing": f"Connector failing: {_one_line(d.get('name'), 80)} ({_one_line(d.get('last_error_category'), 40) or 'unknown'})",
        "test": "Test notification from TriagePilot",
        "detection.finding": finding_headline(d),
    }.get(event, event)


def finding_headline(d: dict[str, Any]) -> str:
    f = d.get("finding") or {}
    label = "[TEST] " if d.get("test") else ""
    return f"{label}Detection ({_one_line(f.get('severity'), 20)}, {_one_line(f.get('category'), 20)}): {_one_line(f.get('title'), 160)}"


def body_text(payload: dict[str, Any]) -> str:
    d = payload.get("data", {})
    lines = [headline(payload["event"], d), ""]
    if payload["event"] == "detection.finding":  # a nested finding does not read well as "key: value": show its parts
        f = d.get("finding") or {}
        ent = f.get("entity") or {}
        d = {"detector": f"{f.get('detector_id')} {f.get('detector_version')}", "entity": f"{ent.get('kind')}: {ent.get('value')}", "explanation": f.get("explanation"),
             "attack_ids": ", ".join(f.get("attack_ids") or []), "finding": f.get("id"), "alert": f.get("alert_id"), "proposed_action": f.get("proposed_action_id"), "rule": d.get("rule_name")}
    for k, v in d.items():
        if k == "message":
            lines.append(_one_line(v, 300))
        elif v not in (None, "", []):
            lines.append(f"{k}: {_one_line(v, 200)}")
    lines += ["", f"event: {payload['event']}", f"delivery: {payload['id']}", f"tenant: {payload['tenant_id']}"]
    return "\n".join(lines)


# ------------------------------------------------------------------ senders


class SendResult:
    def __init__(self, ok: bool, *, http_status: int | None = None, category: str | None = None, permanent: bool = False, retry_after_s: float | None = None):
        self.ok, self.http_status, self.category, self.permanent, self.retry_after_s = ok, http_status, category, permanent, retry_after_s


def _http_client(timeout_s: float) -> httpx.Client:
    if _client_factory is not None:
        return _client_factory()
    return net_guard.guarded_client(timeout=timeout_s)


def _classify_http_error(e: Exception) -> SendResult:
    reason = getattr(e, "reason", None)
    if reason == "unresolvable":  # the name does not resolve (yet): a mail relay or webhook host that is down or not started; retried on the normal backoff, never dead on the first try
        return SendResult(False, category="unavailable")
    if reason:  # the SSRF guard refused the destination: retrying cannot help
        return SendResult(False, category="outbound_blocked", permanent=True)
    if isinstance(e, httpx.TimeoutException):
        return SendResult(False, category="timeout")
    return SendResult(False, category="unavailable")


def _after_http(resp: httpx.Response) -> SendResult:
    code = resp.status_code
    if 200 <= code < 300:
        return SendResult(True, http_status=code)
    retry_after = None
    ra = resp.headers.get("retry-after")
    if ra:
        try:
            retry_after = max(0.0, min(float(ra), 3600.0))
        except ValueError:
            retry_after = None
    return SendResult(False, http_status=code, category="rejected" if PERMANENT_HTTP(code) else ("rate_limited" if code == 429 else "unavailable"),
                      permanent=PERMANENT_HTTP(code), retry_after_s=retry_after)


def send_webhook(config: dict[str, Any], secret: str | None, payload: dict[str, Any]) -> SendResult:
    url = config.get("url")
    if not url or not secret:
        return SendResult(False, category="config_invalid", permanent=True)
    ts = str(int(time.time()))
    if payload["event"] == "detection.finding":  # the finding contract: its own body shape and header names (the X-TP-* pair is sent as well, so one verifier still serves every event)
        sent = {"type": "detection.finding", "finding": (payload.get("data") or {}).get("finding"), "tenant_id": payload["tenant_id"], "sent_at": _now_iso()}
        if (payload.get("data") or {}).get("test"):
            sent["test"] = True
        body = json.dumps(sent, separators=(",", ":"), sort_keys=True).encode()
        sig = sign(secret, ts, body)
        extra = {"X-TriagePilot-Timestamp": ts, "X-TriagePilot-Signature": sig}
    else:
        body = json.dumps({**payload, "type": payload["event"]}, separators=(",", ":"), sort_keys=True).encode()  # every body carries `type` (a delivery queued before the field existed gets it here)
        sig, extra = sign(secret, ts, body), {}
    headers = {"Content-Type": "application/json", "User-Agent": "TriagePilot-Notifier/1", "X-TP-Event": payload["event"], "X-TP-Delivery": payload["id"],
               "X-TP-Timestamp": ts, "X-TP-Signature": sig, **extra}
    timeout = float(config.get("timeout_s") or DEFAULT_TIMEOUT_S)
    try:
        return _after_http(_http_client(timeout).post(url, content=body, headers=headers, timeout=timeout))
    except Exception as e:  # noqa: BLE001
        return _classify_http_error(e)


def _now_iso() -> str:
    return utcnow().isoformat().replace("+00:00", "Z")


def send_slack(config: dict[str, Any], secret: str | None, payload: dict[str, Any]) -> SendResult:
    if not secret:
        return SendResult(False, category="config_invalid", permanent=True)
    text = f"*[TriagePilot]* {headline(payload['event'], payload.get('data', {}))}"
    body = {"text": text, "username": "TriagePilot", "attachments": [{"text": body_text(payload)[:2500], "color": "#c0392b" if "critical" in payload["event"] or ((payload.get("data") or {}).get("finding") or {}).get("severity") in ("critical", "high") else "#2c7be5"}]}
    try:
        return _after_http(_http_client(DEFAULT_TIMEOUT_S).post(secret, json=body, headers={"User-Agent": "TriagePilot-Notifier/1"}, timeout=DEFAULT_TIMEOUT_S))
    except Exception as e:  # noqa: BLE001
        return _classify_http_error(e)


class _PinnedSMTP(smtplib.SMTP):
    """Connects to the address the SSRF guard validated, but keeps the hostname for TLS verification / SNI (no DNS rebinding between check and connect)."""

    pinned_ip: str = ""

    def _get_socket(self, host: str, port: int, timeout: float):  # noqa: ANN202
        return socket.create_connection((self.pinned_ip or host, port), timeout)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    pinned_ip: str = ""

    def _get_socket(self, host: str, port: int, timeout: float):  # noqa: ANN202
        raw = socket.create_connection((self.pinned_ip or host, port), timeout)
        return self.context.wrap_socket(raw, server_hostname=self._host)


def send_email(config: dict[str, Any], secret: str | None, payload: dict[str, Any]) -> SendResult:
    host, port = str(config.get("smtp_host") or ""), int(config.get("smtp_port") or 587)
    tls = str(config.get("tls") or "starttls")
    recipients = [str(r) for r in (config.get("to") or [])]
    sender = str(config.get("from") or "")
    if not host or not recipients or not sender:
        return SendResult(False, category="config_invalid", permanent=True)
    try:
        target = net_guard.check_host(host, port, plain=(tls == "none"))
    except net_guard.OutboundBlocked as blocked:
        if blocked.reason == "unresolvable":  # the relay's name does not resolve (its container is down): retry on the backoff, as for any unavailable relay
            return SendResult(False, category="unavailable")
        return SendResult(False, category="outbound_blocked", permanent=True)
    if any(_UNSAFE_HEADER.search(v) for v in (sender, *recipients)):  # an address with CR/LF/angle brackets could add recipients or headers: refuse, never "clean up"
        return SendResult(False, category="config_invalid", permanent=True)
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    # every value is one physical line (CR/LF/TAB collapsed) BEFORE it reaches the library: a long Subject is then folded by the library at a space (RFC 5322 folding
    # = the next line starts with whitespace and belongs to the same header), which can never start a new header. (Python 3.11's parser keeps that fold when reading a
    # message back, 3.12+ unfolds it: tests compare unfolded values and header NAMES.)
    msg["Subject"] = f"[TriagePilot] {_one_line(headline(payload['event'], payload.get('data', {})), 150)}"
    msg["X-TP-Event"] = _one_line(payload["event"], 80)
    msg["X-TP-Delivery"] = _one_line(payload["id"], 80)
    msg.set_content(body_text(payload))
    try:
        if _smtp_factory is not None:
            cli = _smtp_factory(host, port)
        elif tls == "ssl":
            cli = _PinnedSMTPSSL(host, port, timeout=DEFAULT_TIMEOUT_S, context=ssl.create_default_context())
            cli.pinned_ip = target.ip
        else:
            cli = _PinnedSMTP(timeout=DEFAULT_TIMEOUT_S)
            cli.pinned_ip = target.ip
            cli.connect(host, port)
        with cli:
            if tls == "starttls":
                cli.starttls(context=ssl.create_default_context())
            user = config.get("username")
            if user and secret:
                cli.login(str(user), secret)
            cli.send_message(msg)
        return SendResult(True)
    except smtplib.SMTPAuthenticationError:
        return SendResult(False, category="auth_failed", permanent=True)
    except smtplib.SMTPRecipientsRefused:
        return SendResult(False, category="rejected", permanent=True)
    except smtplib.SMTPResponseException as e:
        return SendResult(False, http_status=e.smtp_code, category="rejected" if 500 <= e.smtp_code < 600 else "unavailable", permanent=500 <= e.smtp_code < 600)
    except TimeoutError:
        return SendResult(False, category="timeout")
    except ssl.SSLError:
        return SendResult(False, category="tls_error")
    except (OSError, smtplib.SMTPException):
        return SendResult(False, category="unavailable")


SENDERS = {"webhook": send_webhook, "slack": send_slack, "email": send_email}


def send(kind: str, config: dict[str, Any], secret: str | None, payload: dict[str, Any]) -> SendResult:
    fn = SENDERS.get(kind)
    return fn(config, secret, payload) if fn else SendResult(False, category="config_invalid", permanent=True)


# ------------------------------------------------------------------ delivery runner


def _last(ok: bool, res: SendResult, now) -> dict[str, Any]:  # noqa: ANN001
    out: dict[str, Any] = {"at": now.isoformat().replace("+00:00", "Z"), "status": "delivered" if ok else "failed"}
    if res.http_status is not None:
        out["http_status"] = res.http_status
    if res.category:
        out["error_category"] = res.category
    return out


def record_attempt(db: Session, d: NotificationDeliveryRow, ch: NotificationChannelRow | None, res: SendResult, now) -> None:  # noqa: ANN001
    """Apply one attempt's outcome to the delivery (state machine) and to the channel's ``last_delivery``."""
    d.attempts += 1
    d.last_http_status, d.last_error_category = res.http_status, res.category
    if res.ok:
        d.status, d.delivered_at, d.next_attempt_at = "delivered", now, None
        d.last_error_category = None
    elif res.permanent or d.attempts >= MAX_ATTEMPTS:
        d.status, d.next_attempt_at = "dead", None
        audit.record(db, tenant_id=d.tenant_id, actor="system:notifier", action="notification.delivery_dead", resource=f"notification_delivery:{d.id}",
                     correlation_id=new_id("req"), result="failure", details={"channel_id": d.channel_id, "event": d.event, "attempts": d.attempts,
                                                                              "category": res.category, "http_status": res.http_status})
    else:
        delay = max(BACKOFF_S[min(d.attempts - 1, len(BACKOFF_S) - 1)], res.retry_after_s or 0)
        d.status, d.next_attempt_at = "retrying", now + timedelta(seconds=delay)
    if ch is not None:
        ch.last_delivery = _last(res.ok, res, now)
    metrics.NOTIFICATIONS.labels(d.kind, "delivered" if res.ok else ("dead" if d.status == "dead" else "retry")).inc()


def deliver_one(tenant_id: str, delivery_id: str, now=None) -> str:  # noqa: ANN001
    """Send one delivery now (read -> network -> write; no database lock is held while talking to the destination). Returns the new status."""
    now = now or utcnow()
    with tenant_session(tenant_id, read_only=True) as db:
        d = db.get(NotificationDeliveryRow, delivery_id)
        if d is None or d.status not in ("queued", "retrying"):
            return d.status if d else "missing"
        ch = db.get(NotificationChannelRow, d.channel_id)
        if ch is None or not ch.enabled:
            kind, config, secret, payload, gone = d.kind, {}, None, d.payload, True
        else:
            kind, config, secret, payload, gone = ch.kind, dict(ch.config or {}), secret_store.get(db, tenant_id, ch.secret_ref), d.payload, False
    res = SendResult(False, category="channel_disabled", permanent=True) if gone else send(kind, config, secret, payload)
    with tenant_session(tenant_id) as db:
        d = db.execute(select(NotificationDeliveryRow).where(NotificationDeliveryRow.id == delivery_id).with_for_update()).scalar_one()
        if d.status not in ("queued", "retrying"):
            return d.status  # another worker finished it first
        record_attempt(db, d, db.get(NotificationChannelRow, d.channel_id), res, now)
        return d.status


def run_due(now=None, *, limit: int = 100, tenant_ids: list[str] | None = None) -> int:  # noqa: ANN001
    """Send everything due (across tenants, or only ``tenant_ids``). Also raises ``page.unacked_sla`` for pages past their SLA."""
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    sent = 0
    for tid in tenants:
        try:
            sweep_unacked_pages(tid, now)
            with tenant_session(tid, read_only=True) as db:
                ids = list(db.execute(select(NotificationDeliveryRow.id).where(
                    NotificationDeliveryRow.tenant_id == tid, NotificationDeliveryRow.status.in_(["queued", "retrying"]),
                    NotificationDeliveryRow.next_attempt_at <= now).order_by(NotificationDeliveryRow.next_attempt_at).limit(limit)).scalars())
            for did in ids:
                deliver_one(tid, did, now)
                sent += 1
        except Exception:  # noqa: BLE001 - one tenant's problem never stops the others
            log.error("notification run failed", exc_info=True)
    return sent


def sweep_unacked_pages(tenant_id: str, now) -> int:  # noqa: ANN001
    """A page nobody acknowledged by ``sla_due_at`` raises ``page.unacked_sla`` once (dedup per page)."""
    with tenant_session(tenant_id) as db:
        has = db.execute(select(NotificationChannelRow.id).where(NotificationChannelRow.tenant_id == tenant_id, NotificationChannelRow.enabled.is_(True)).limit(1)).first()
        if has is None:
            return 0
        n = 0
        for p in db.execute(select(PageRow).where(PageRow.tenant_id == tenant_id, PageRow.acked_at.is_(None), PageRow.sla_due_at <= now)).scalars():
            n += emit(db, tenant_id, "page.unacked_sla", page_data(p, now), dedup_key=f"page.unacked_sla:{p.id}", now=now)
        return n


# ------------------------------------------------------------------ payload builders (the hooks call these)


def page_data(p: PageRow, now=None) -> dict[str, Any]:  # noqa: ANN001
    d: dict[str, Any] = {"page_id": p.id, "incident_id": p.incident_id, "priority": p.priority, "reason": _one_line(p.reason, 300),
                         "created_at": p.created_at.isoformat().replace("+00:00", "Z"), "sla_due_at": p.sla_due_at.isoformat().replace("+00:00", "Z"),
                         "path": f"/v1/incidents/{p.incident_id}"}
    if now is not None and now > p.sla_due_at:
        d["minutes_overdue"] = int((now - p.sla_due_at).total_seconds() // 60)
    return d


def public_base() -> str:
    return (get_settings().public_url or "").rstrip("/")
