"""Versioned alert fingerprints (spec 7.3, FR-006).

Precedence:
1. source-native *alert* id (stable across updates; e.g. Elastic ``kibana.alert.uuid``)
2. otherwise a versioned hash over normalized stable fields: fp1 (rule, event type, primary host) for every event type except auth; fp2 (rule, event type, host or
   source address) for auth event types, the users rolled up as entities.

Source event ids are *not* alert identities (Wazuh ids are unique per firing); they are used for
event-level idempotency instead, so repeated detections on the same host fold into one alert with
an incremented occurrence count.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from triagepilot_schemas import NormalizedEvent

FINGERPRINT_VERSION = "fp1"  # source-native alert ids and every non-auth event type
FINGERPRINT_VERSION_AUTH = "fp2"  # auth event types: one alert per (rule, event type, host) with the users rolled up as entities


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
    if event.event_type.startswith("auth"):
        # fp2. A feed sends one event per failed logon, so keying on the user gives one alert per account and a spray (many accounts from one address) is never visible as
        # one alert. Key on the host the logons are against; the users, and the source addresses, roll up as entities (capped per alert). Without a host (IdP / cloud
        # sign-ins) key on the source address; with neither, the user stays in the key, so unrelated sign-ins never fold into one alert for the whole tenant.
        host, src = _entity(event, "host"), _entity(event, "ip")
        anchor = ("host", host) if host else (("ip", src) if src else ("user", _entity(event, "user")))
        value = _h(tenant, event.source, "fields", rule, event.event_type, *anchor)
        return Fingerprint(f"{FINGERPRINT_VERSION_AUTH}:{value}", "stable_fields", FINGERPRINT_VERSION_AUTH)
    value = _h(
        tenant,
        event.source,
        "fields",
        rule,
        event.event_type,
        _entity(event, "host"),
        "",
    )
    return Fingerprint(f"{FINGERPRINT_VERSION}:{value}", "stable_fields")


def event_dedup_key(event: NormalizedEvent) -> str | None:
    """Event-level identity (source-namespaced, FR-005/9.4). None when the source gave no id."""
    if not event.source_event_id:
        return None
    return f"{event.tenant_id}:{event.source}:{event.source_event_id}"
