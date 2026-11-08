"""Notification rules for threat-detector findings: the endpoint that triggers when the activity is detected.

``notify_finding`` is called by the intake pipeline right after a finding is stored (in the same transaction). It finds the tenant's enabled rules whose match fits the finding and queues ONE
delivery per (rule, finding) in the existing notification outbox (``work/notifications.py``): the same queue, retry with backoff, delivery log and SSRF guard as every other event. The
dedup key is ``rule:<rule id>:<finding id>`` (unique per channel), so a replayed finding never sends twice.

Channels are the ones the engine has: webhook, slack, email. There is no pager channel kind (``page.*`` events are TriagePilot's own pages, not a destination): a rule can only point at a
channel that exists.

The webhook body for this event is ``{"type": "detection.finding", "finding": <Finding>, "tenant_id", "sent_at"}``; see ``notifications.send_webhook`` for the signature headers.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.db.detector_models import FindingRow, NotificationRuleRow
from triagepilot_api.db.models import NotificationChannelRow, NotificationDeliveryRow
from triagepilot_api.work import notifications

EVENT = "detection.finding"
CATEGORIES = ("intrusion", "implant", "supply_chain", "ai_agent")
SEVERITIES = ("informational", "low", "medium", "high", "critical")  # ascending: a rule's min_severity is an index into this

# Hook for the detector registry: called with the rule's detector_ids when a rule is created. Lane AI's registry replaces it with a function that raises ValueError for an unknown id
# (the routes turn that into a 422). Until then the ids are only checked to be strings.
DETECTOR_ID_CHECK: Callable[[list[str]], None] | None = None


def check_detector_ids(ids: list[str]) -> None:
    if DETECTOR_ID_CHECK is not None:
        DETECTOR_ID_CHECK(ids)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def finding_payload(f: FindingRow) -> dict[str, Any]:
    """The Finding of docs/audit/detectors_api_contract.txt: the very object the findings endpoints return (routes/detection/detectors.py ``_finding_out``), as JSON."""
    from triagepilot_api.routes.detection.detectors import (
        _finding_out,  # (imported here: the routes import the work modules)
    )

    return _finding_out(f).model_dump(mode="json")


def rule_matches(match: dict[str, Any], f: FindingRow) -> bool:
    """categories empty = any; min_severity = this severity or above; detector_ids empty = any. A severity the engine does not know never matches (it cannot be ranked)."""
    cats = list(match.get("categories") or [])
    if cats and f.category not in cats:
        return False
    floor = match.get("min_severity") or SEVERITIES[0]
    if floor not in SEVERITIES or f.severity not in SEVERITIES or SEVERITIES.index(f.severity) < SEVERITIES.index(floor):
        return False
    ids = list(match.get("detector_ids") or [])
    return not ids or f.detector_id in ids


def _envelope(delivery_id: str, tenant_id: str, rule: NotificationRuleRow, finding: dict[str, Any], now: datetime, *, test: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {"finding": finding, "rule_id": rule.id, "rule_name": rule.name[:200]}
    if test:
        data["test"] = True
    return notifications._envelope(delivery_id, tenant_id, EVENT, data, now)  # noqa: SLF001


def dedup_key(rule_id: str, finding_id: str) -> str:
    return f"rule:{rule_id}:{finding_id}"


def notify_finding(db: Session, tenant_id: str, finding: FindingRow, now: datetime | None = None) -> int:
    """Queue one delivery per matching enabled rule whose channel is enabled. Idempotent per (rule, finding). Returns how many deliveries were queued."""
    now = now or utcnow()
    rules = db.execute(select(NotificationRuleRow).where(NotificationRuleRow.tenant_id == tenant_id, NotificationRuleRow.enabled.is_(True)).order_by(NotificationRuleRow.created_at)).scalars().all()
    payload: dict[str, Any] | None = None
    queued = 0
    for rule in rules:
        if not rule_matches(rule.match or {}, finding):
            continue
        channel = db.execute(select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == tenant_id, NotificationChannelRow.id == rule.channel_id)).scalar_one_or_none()
        if channel is None or not channel.enabled:
            continue  # a deleted or switched-off destination: nothing to send to (the rule stays so it works again when the channel does)
        key = dedup_key(rule.id, finding.id)
        if db.execute(select(NotificationDeliveryRow.id).where(NotificationDeliveryRow.channel_id == channel.id, NotificationDeliveryRow.dedup_key == key)).first():
            continue
        payload = payload or finding_payload(finding)
        did = new_id("ntf")
        db.add(NotificationDeliveryRow(id=did, tenant_id=tenant_id, channel_id=channel.id, kind=channel.kind, event=EVENT, dedup_key=key, payload=_envelope(did, tenant_id, rule, payload, now),
                                       status="queued", attempts=0, next_attempt_at=now, created_at=now))
        rule.last_fired_at = now
        queued += 1
    if queued:
        db.flush()
    return queued


def enqueue_test(db: Session, tenant_id: str, rule: NotificationRuleRow, channel: NotificationChannelRow, now: datetime) -> NotificationDeliveryRow:
    """A clearly labelled test finding through the SAME outbox row shape as a real one (event, payload, channel, delivery log); it is not a stored finding and it is never retried."""
    did = new_id("ntf")
    finding = {"id": f"fnd_test_{did[-12:]}", "detector_id": "test", "detector_version": "0", "category": next(iter((rule.match or {}).get("categories") or []), "intrusion"),
               "severity": (rule.match or {}).get("min_severity") or "informational", "title": f"[TEST] notification rule '{rule.name[:100]}'",
               "explanation": "This is a test sent by an administrator to check the delivery path of this rule. No detector fired and no alert exists.",
               "entity": {"kind": "host", "value": "test-host"}, "evidence_event_ids": [], "threshold": {"test": True}, "attack_ids": [], "alert_id": None,
               "proposed_action_id": None, "created_at": _iso(now)}
    row = NotificationDeliveryRow(id=did, tenant_id=tenant_id, channel_id=channel.id, kind=channel.kind, event=EVENT, dedup_key=dedup_key(rule.id, f"test:{did}"),
                                  payload=_envelope(did, tenant_id, rule, finding, now, test=True), status="queued", attempts=0, next_attempt_at=None, created_at=now)  # not due: only deliver_test sends it, once
    db.add(row)
    db.flush()
    return row
