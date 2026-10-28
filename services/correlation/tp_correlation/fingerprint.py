"""Versioned alert fingerprints (spec 7.3, FR-006).

Precedence:
1. source-native *alert* id (stable across updates; e.g. Elastic ``kibana.alert.uuid``)
2. otherwise a versioned hash over normalized stable fields (rule, event type, primary host/user).

Source event ids are *not* alert identities (Wazuh ids are unique per firing); they are used for
event-level idempotency instead, so repeated detections on the same host fold into one alert with
an incremented occurrence count.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from triagepilot_schemas import NormalizedEvent

FINGERPRINT_VERSION = "fp1"


@dataclass(frozen=True)
class Fingerprint:
    value: str
    basis: str  # "source_alert_id" | "stable_fields"
    version: str = FINGERPRINT_VERSION


def _h(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:40]


def _entity(event: NormalizedEvent, kind: str) -> str:
    for e in event.entities:
        if e.kind == kind:
            return e.value.lower()
    return ""


def fingerprint_for(event: NormalizedEvent, native_alert_id: str | None) -> Fingerprint:
    tenant = event.tenant_id
    if native_alert_id:
        return Fingerprint(f"{FINGERPRINT_VERSION}:{_h(tenant, event.source, 'alert', native_alert_id)}", "source_alert_id")
    rule = str(event.fields.get("rule_id") or event.title.lower())
    value = _h(
        tenant,
        event.source,
        "fields",
        rule,
        event.event_type,
        _entity(event, "host"),
        _entity(event, "user") if event.event_type.startswith("auth") else "",
    )
    return Fingerprint(f"{FINGERPRINT_VERSION}:{value}", "stable_fields")


def event_dedup_key(event: NormalizedEvent) -> str | None:
    """Event-level identity (source-namespaced, FR-005/9.4). None when the source gave no id."""
    if not event.source_event_id:
        return None
    return f"{event.tenant_id}:{event.source}:{event.source_event_id}"
