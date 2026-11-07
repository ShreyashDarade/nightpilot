"""What the intake does with an event of each source.

* ``alert`` (the default; every source of a SIEM or EDR that raises its own alerts: wazuh, elastic, ...): the event becomes, or joins, an alert through the source's fingerprint, exactly as
  it always did. The production rules of the tenant ALSO run on it.
* ``telemetry`` (raw logs that are not detections: Windows event logs shipped as they are, ...): the normalized event is stored and searchable (hunts, search, evidence for rule alerts) and
  creates NO alert by itself. An alert exists only if one of the tenant's production rules matched it.

A source that has no entry is an alert source. Registering a new raw source = one line here and its normalizer.
"""

from __future__ import annotations

ALERT = "alert"
TELEMETRY = "telemetry"

SOURCE_DISPOSITION: dict[str, str] = {
    "winlog": TELEMETRY,  # raw Windows event log records (Security, Sysmon, PowerShell)
    "agent": TELEMETRY,  # what AI agents do (container spawns, egress, tool calls, auth attempts): raw activity, an alert comes only from a detector or a rule
}


def disposition(source: str) -> str:
    return SOURCE_DISPOSITION.get(source, ALERT)
