"""ai_agent.decoy: a decoy (honeytoken) was touched.

A decoy is a credential, token, file name or URL planted where only an intruder or a runaway agent would look (the API creates them with the marker prefix ``tp-decoy-``). Nothing legitimate ever uses
one, so any appearance of a marker in an event is a finding: no threshold, no window. Looks at ``decoy_tripped`` events and at the title and every string field value (one level of nesting) of any
other event; the first matching marker token becomes the fingerprint key (one alert per decoy per entity). The finding is about the agent when the event names one, otherwise the user, otherwise the host.
Severity: critical (the strongest signal in the product).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Any

from triagepilot.detectors.ai_agent._agents import any_agent
from triagepilot.detectors.base import (
    SRC_AGENT,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    entity_values,
)
from triagepilot.detectors.common import REPEAT_AFTER_S_SCHEMA, host_key, once
from triagepilot_schemas import NormalizedEvent


def _strings(event: NormalizedEvent) -> Iterator[tuple[str, str]]:
    yield "title", event.title
    for k, v in event.fields.items():
        if isinstance(v, str):
            yield k, v
        elif isinstance(v, Mapping):
            for k2, v2 in v.items():
                if isinstance(v2, str):
                    yield f"{k}.{k2}", v2


class Decoy(Detector):
    id = "ai_agent.decoy"
    category = "ai_agent"
    title = "Decoy touched"
    description = "A decoy credential, token or file name that nothing legitimate should ever use appeared in an event. Any touch is a finding."
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ('Proven live on the real stack (tnt_scan_a, 2026-11-07): n=1 finding (critical), precision 1/1: fnd_01M6W4JFAZ3Z8TYPWFVH3HY861 for a planted decoy credential (value deliberately not recorded here). DISCLOSURE: the credential was presented in a real API request (answered 401), but the agent tool-call record that carried it was posted by the proof script standing in for an agent platform (none is integrated, and the collector redacts credentials by design). Production false-positive rate not measured.')
    attack_ids = ("T1552", "T1078")
    required_sources = (SRC_AGENT,)
    event_types = None
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 86400, "markers": ["tp-decoy-"]}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA,
        "markers": {"type": "array", "items": {"type": "string", "minLength": 3, "maxLength": 200}, "maxItems": 50, "description": "Text fragments that identify a decoy wherever they appear in an event"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        markers = [m for m in config["markers"] if m]
        hit: tuple[str, str] | None = None
        for where, text in _strings(event):
            low = text.lower()
            for m in markers:
                i = low.find(m.lower())
                if i >= 0:
                    token = re.match(r"[\w\-.]+", text[i:])
                    hit = (where, (token.group(0) if token else m)[:100])  # the run of word characters after a marker is the sender's to make long: the title, key and fingerprint keep 100
                    break
            if hit:
                break
        if hit is None:
            return []
        where, token = hit
        agent = any_agent(event)
        users = entity_values(event, "user")
        host = host_key(event)
        if agent:
            entity = EntityRef(kind="agent", value=agent)
        elif users:
            entity = EntityRef(kind="user", value=users[0])
        elif host:
            entity = EntityRef(kind="host", value=host)
        else:
            return []
        if not once(state, f"seen:{entity.kind}:{entity.value.lower()}:{token.lower()}", int(config["repeat_after_s"])):
            return []
        return [self.finding(
            severity="critical", title=f"Decoy {token} was touched", entity=entity, related=([EntityRef(kind="host", value=host)] if host and entity.kind != "host" else []),
            evidence=[event.id], threshold=Threshold(name="presence", limit=1, observed=1, unit="decoy touches"),
            explanation=(f"The decoy {token} appeared in the {where} of an event attributed to {entity.kind} {entity.value}. A decoy is planted where only an intruder or a runaway agent "
                         f"would look and nothing legitimate uses it, so any touch means something is searching or using credentials it was never given."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=token.lower(), details={"decoy": token, "found_in": where, "event_type": event.event_type})]
