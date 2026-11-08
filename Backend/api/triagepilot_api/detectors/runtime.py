"""The threat detectors at ingest: which detectors a tenant runs, evaluating one normalized event, and turning a finding into the alert's detection event.

* ``detectors_for(db, tenant_id)``: the tenant's detector set. The detectors themselves are shared and stateless (``triagepilot.detectors.registry``); what is per tenant is the enabled flag and the settings
  (``detector_configs``: the detector's defaults overlaid with the tenant's overrides, validated against its schema; a bad stored setting leaves that detector off and is reported, never silently run
  with something else) and, for the ai_agent detectors, the tenant's registered agents (``config["agents"]``: name -> allowed_actions, allowed_egress, disabled). Built once per change and cached per
  tenant; a change by any process is seen at the next ingest transaction (the table signature is compared once per transaction).
* ``evaluate(db, tenant_id, ev)``: the event goes to every detector that can use its type (``event_types``, so an event no detector listens to costs one set lookup). A detector that raises is
  isolated, logged and counted: one defective detector never stops ingest or the other detectors.
* ``finding_event`` / ``fingerprint`` / ``detection_meta``: the alert gets ONE detection event per finding, tagged with the detector id and version and carrying the explanation; the alert is keyed by
  the finding's fingerprint (detector + entity + discriminator) so a repeat of the same behaviour updates the same alert.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from triagepilot.correlation import Fingerprint
from triagepilot.detectors import ConfigError, Detector, Finding, registry
from triagepilot_api.db.models import AgentRow, DetectorConfigRow
from triagepilot_api.detection.rule_runtime import DETECTION_EVENT_TYPE, DETECTION_OCSF_CLASS
from triagepilot_api.detectors.state import bind
from triagepilot_schemas import Entity, NormalizedEvent

log = logging.getLogger("triagepilot.detectors")
RUNTIME_VERSION = "detectors-runtime-1"
COOLDOWN_S = 900  # a repeat of the same finding (same fingerprint) inside this event-time window only updates the alert: no new finding row, no notification, no proposal. A repeat at a HIGHER severity is not a repeat (see ``due``).
SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Entity kinds the alert model knows; a detector's extra kinds are carried as the nearest one with a label that keeps the original kind.
_ENTITY_KIND = {"host": "host", "user": "user", "ip": "ip", "domain": "domain", "process": "process", "file_hash": "file_hash", "url": "url", "cloud_resource": "cloud_resource",
                "agent": "user", "credential": "user", "repository": "cloud_resource"}
_lock = threading.Lock()


@dataclass
class TenantSet:
    signature: tuple[Any, ...]
    detectors: list[tuple[Detector, dict[str, Any]]] = field(default_factory=list)  # (detector, its resolved config for this tenant), by id
    errors: dict[str, str] = field(default_factory=dict)  # detector id -> why it is not running although it is enabled


_cache: dict[str, TenantSet] = {}


def split_enabled(detector: Detector, row: DetectorConfigRow | None) -> tuple[bool, dict[str, Any]]:
    """(enabled, overrides without the enabled flag) a tenant has for a detector: its row, else the detector's own default."""
    if row is None:
        return bool(detector.default_config.get("enabled", True)), {}
    return row.enabled, {k: v for k, v in (row.config or {}).items() if k != "enabled"}


def effective_config(detector: Detector, row: DetectorConfigRow | None) -> dict[str, Any]:
    """The detector's settings for the tenant as the API shows them: defaults + overrides + the enabled flag."""
    enabled, overrides = split_enabled(detector, row)
    cfg = registry.resolve_config(detector, overrides)
    cfg["enabled"] = enabled
    return cfg


def agent_policies(db: Session, tenant_id: str) -> dict[str, dict[str, Any]]:
    """The tenant's registered agents in the shape the ai_agent detectors read: name -> allowed actions / egress (and whether the agent is disabled)."""
    return {a.name: {"allowed_actions": list(a.allowed_actions or []), "allowed_egress": list(a.allowed_egress or []), "allow": [], "disabled": bool(a.disabled)}
            for a in db.execute(select(AgentRow).where(AgentRow.tenant_id == tenant_id)).scalars()}


def _signature(rows: dict[str, DetectorConfigRow], agents: dict[str, dict[str, Any]]) -> tuple[Any, ...]:
    cfg = sorted((i, r.enabled, json.dumps(r.config, sort_keys=True, default=str)) for i, r in rows.items())
    return (tuple(registry.REGISTRY), hashlib.sha256(json.dumps([cfg, agents], sort_keys=True, default=str).encode()).hexdigest())


def detectors_for(db: Session, tenant_id: str) -> TenantSet:
    memo = db.info.setdefault("tp_detector_sets", {})
    if tenant_id in memo:
        return memo[tenant_id]
    rows = {r.detector_id: r for r in db.execute(select(DetectorConfigRow).where(DetectorConfigRow.tenant_id == tenant_id)).scalars()}
    agents = agent_policies(db, tenant_id)
    sig = _signature(rows, agents)
    with _lock:
        cached = _cache.get(tenant_id)
    if cached is not None and cached.signature == sig:
        memo[tenant_id] = cached
        return cached
    out = TenantSet(signature=sig)
    for det in registry.all_detectors():
        enabled, overrides = split_enabled(det, rows.get(det.id))
        if not enabled:
            continue
        try:
            cfg = registry.resolve_config(det, overrides)
        except ConfigError as exc:
            out.errors[det.id] = str(exc)[:200]
            log.warning("detector %s is enabled for %s but its settings are invalid: %s", det.id, tenant_id, str(exc)[:200])
            continue
        cfg["enabled"] = True
        if det.category == "ai_agent":
            cfg["agents"] = agents  # the tenant's registered agents: what each may do and where it may connect
        out.detectors.append((det, cfg))
    with _lock:
        _cache[tenant_id] = out
    memo[tenant_id] = out
    return out


def forget(tenant_id: str | None = None) -> None:
    with _lock:
        if tenant_id is None:
            _cache.clear()
        else:
            _cache.pop(tenant_id, None)


def evaluate(db: Session, tenant_id: str, ev: NormalizedEvent) -> list[Finding]:
    if ev.event_type == DETECTION_EVENT_TYPE:  # a finding of the rule runtime or of a detector is never evaluated again
        return []
    ts = detectors_for(db, tenant_id)
    if not ts.detectors:
        return []
    out: list[Finding] = []
    for det, cfg in ts.detectors:
        if det.event_types is not None and ev.event_type not in det.event_types:
            continue
        try:
            out.extend(det.evaluate(ev, bind(db, tenant_id, det.id, ev.event_time), cfg))
        except SQLAlchemyError:
            raise  # a database error is not a detector defect: swallowed, the transaction stays poisoned (PostgreSQL: every later statement fails with a different, misleading error) and the detector
            # silently stops judging; surfaced, a lock or statement timeout becomes the 503 "busy" answer and the sender retries the (idempotent) batch
        except Exception:  # noqa: BLE001 - a defect in one detector must never stop ingest or the other detectors
            log.exception("detector %s raised on event %s", det.id, ev.id)
            db.info["tp_detector_errors"] = db.info.get("tp_detector_errors", 0) + 1
    return out


def fingerprint(tenant_id: str, f: Finding) -> Fingerprint:
    basis = "\x1f".join(("detector", tenant_id, f.detector_id, f.entity.kind, f.entity.value.lower(), f.fingerprint_key.lower()))
    return Fingerprint(value="dt_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:37], basis="detector")


def _entities(f: Finding) -> list[Entity]:
    out: list[Entity] = []
    seen: set[tuple[str, str]] = set()
    for e in (f.entity, *f.related):
        kind = _ENTITY_KIND.get(e.kind)
        if kind is None or (kind, e.value) in seen:
            continue
        seen.add((kind, e.value))
        out.append(Entity(kind=kind, value=e.value, labels=[e.kind] if e.kind != kind else []))  # type: ignore[arg-type]
    return out


def finding_event(ev: NormalizedEvent, f: Finding, event_id: str) -> NormalizedEvent:
    """The detection event of a finding: the finding's title, severity, ATT&CK ids, entities and the explanation, with ``tp_detector_*`` fields the risk policy reads as corroboration."""
    fields: dict[str, Any] = dict(ev.fields)
    fields.update({"tp_detector_id": f.detector_id, "tp_detector_version": f.detector_version, "tp_rule_id": f"detector:{f.detector_id}",  # (the risk policy counts a rule of this tenant as corroboration)
                   "detector": {"id": f.detector_id, "version": f.detector_version, "category": f.category, "explanation": f.explanation, "threshold": f.threshold.model_dump(mode="json"),
                                "evidence_event_ids": list(f.evidence_event_ids), "details": f.details, "runtime_version": RUNTIME_VERSION}})
    return NormalizedEvent(
        id=event_id, tenant_id=ev.tenant_id, raw_event_id=ev.raw_event_id, source=ev.source, source_event_id=None, event_time=f.last_seen, event_type=DETECTION_EVENT_TYPE,
        ocsf_class_uid=DETECTION_OCSF_CLASS, severity_native=f.severity, title=f.title, entities=_entities(f) or list(ev.entities), fields=fields, extensions={},
        attack_techniques=list(f.attack_ids), parser_version=f"{ev.parser_version}+{RUNTIME_VERSION}",
    )


def detection_meta(f: Finding) -> dict[str, Any]:
    return {"kind": "detector", "detector_id": f.detector_id, "detector_version": f.detector_version, "category": f.category, "severity": f.severity, "explanation": f.explanation,
            "runtime_version": RUNTIME_VERSION}


def due(db: Session, tenant_id: str, f: Finding, fp: Fingerprint) -> bool:
    """True when this finding is new news: no finding with the same fingerprint was recorded within ``COOLDOWN_S`` of EVENT time, OR it is more severe than the one recorded (a detector re-emits a finding
    on purpose when its severity rises: the escalation must reach the finding log, the alert and the notification rules, once). Equal or lower severity inside the window only updates the alert."""
    state = bind(db, tenant_id, "api", f.last_seen)
    key = f"finding:{fp.value}"
    rank = SEVERITY_RANK.get(f.severity, 0)
    last = state.get(key)
    if last is not None:
        try:
            # ABSOLUTE difference: a late finding whose event time is EARLIER than the recorded one is "inside" only when it is within the window of it, not whenever it lies before it
            inside = abs(f.last_seen - datetime.fromisoformat(last["at"])) < timedelta(seconds=COOLDOWN_S)
            recorded = SEVERITY_RANK.get(last.get("severity"), rank)  # a state row without a severity (written before this field existed) counts as equal: the old behaviour
            if inside and rank <= recorded:
                return False
        except (KeyError, ValueError, AttributeError):
            pass
    state.set(key, {"at": f.last_seen.isoformat(), "severity": f.severity}, ttl_s=COOLDOWN_S)
    return True
