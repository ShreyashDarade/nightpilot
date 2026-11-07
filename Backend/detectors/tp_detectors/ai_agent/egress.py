"""ai_agent.egress: a REGISTERED agent contacts a host that is not on its allow-list.

Inputs, for a registered agent (see ``_agents``): ``network_conn`` events attributable to the agent, and ``agent_action`` events with an egress action (egress / http_request / fetch / connect) whose
destination is ``dest_host`` / ``dest_ip`` / ``target``. The destination is allowed when it matches (case-insensitive glob) the agent's own ``allowed_egress``, the global ``allowed_hosts``, or is
loopback. An agent with no ``allowed_egress`` may reach nothing but loopback. Severity: high. One finding per (agent, destination) per hour of event time.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from triagepilot_schemas import NormalizedEvent

from tp_detectors.ai_agent._agents import AGENTS_SCHEMA, registered_agent
from tp_detectors.base import (
    SRC_AGENT,
    SRC_NETWORK,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    field_of,
)
from tp_detectors.common import glob_any, host_key, once

EGRESS_ACTIONS = {"egress", "http_request", "fetch", "connect", "network"}
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class Egress(Detector):
    id = "ai_agent.egress"
    category = "ai_agent"
    title = "Agent called a non-allow-listed host"
    description = "A registered AI agent connected to a host that is not on its allow-list."
    version = "1.0.0"
    proof_state = "not_yet_proven"
    proof_note = ('Active; not yet proven: it needs real agent actions on the live stack (a registered agent identity acting through the real worker path), which have not been produced yet. No real Windows event can stand in for an agent action.')
    attack_ids = ("T1041", "T1567", "T1071")
    required_sources = (SRC_AGENT, SRC_NETWORK)
    event_types = frozenset({"network_conn", "agent_action"})
    default_config: Mapping[str, Any] = {"enabled": True, "allowed_hosts": [], "agents": {}}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "agents": AGENTS_SCHEMA,
        "allowed_hosts": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Host names or *.suffix patterns every agent may reach"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type not in self.event_types:
            return []
        who = registered_agent(event, config["agents"])
        if who is None:
            return []
        name, policy = who
        if event.event_type == "agent_action":
            if str(field_of(event, "action") or "").lower() not in EGRESS_ACTIONS:
                return []
            dest = field_of(event, "dest_host", "dest_ip", "target")
        else:
            if field_of(event, "initiated") is False:
                return []
            dest = field_of(event, "dest_host", "dest_ip", "dst_ip")
        if dest is None:
            return []
        dest = str(dest)
        host_part = (urlparse(dest).hostname if "://" in dest else dest.split(":")[0] if dest.count(":") == 1 else dest) or dest
        host_part = host_part.lower().strip("[]")
        allowed = [str(p) for p in policy.get("allowed_egress", [])] + [str(p) for p in config["allowed_hosts"]]
        if host_part in LOOPBACK or glob_any(host_part, allowed):
            return []
        if not once(state, f"seen:{name.lower()}:{host_part}", 3600):
            return []
        host = host_key(event)
        return [self.finding(
            severity="high", title=f"Agent {name} contacted {host_part}, which is not allow-listed", entity=EntityRef(kind="agent", value=name),
            related=[EntityRef(kind="domain" if not host_part.replace(".", "").isdigit() else "ip", value=host_part)] + ([EntityRef(kind="host", value=host)] if host else []),
            evidence=[event.id], threshold=Threshold(name="allowed_egress", limit=len(allowed), observed=0, unit="allow-list patterns matching the destination"),
            explanation=(f"The registered agent {name} connected to {host_part}, which matches none of its {len(allowed)} allowed destination pattern(s). "
                         f"An agent that reaches hosts outside its allow-list may be sending data out or fetching instructions."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=host_part, details={"destination": dest, "port": field_of(event, "dest_port"), "allowed": allowed[:50]})]
