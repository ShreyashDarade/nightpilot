"""ai_agent.egress: a REGISTERED agent contacts a host that is not on its allow-list.

Inputs, for a registered agent (see ``_agents``): ``network_conn`` events attributable to the agent, and ``agent_action`` events with an egress action (egress / http_request / fetch / connect) whose
destination is ``dest_host`` / ``dest_ip`` / ``target``. The destination is allowed when it matches (case-insensitive glob) the agent's own ``allowed_egress``, the global ``allowed_hosts``, or is
loopback. An agent with no ``allowed_egress`` may reach nothing but loopback. Severity: high. One finding per (agent, destination) per hour of event time.
A gateway line with NO server name (``sni=-``, which is what a refused connection looks like on the real gateway: status 500, not 403) and a non-2xx ``status`` is reported as an attempted connection
the gateway refused (fingerprint key ``refused-no-host``); a nameless line that was forwarded (2xx) is not.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from triagepilot.detectors.ai_agent._agents import AGENTS_SCHEMA, registered_agent
from triagepilot.detectors.base import (
    SRC_AGENT,
    SRC_NETWORK,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    field_of,
)
from triagepilot.detectors.common import REPEAT_AFTER_S_SCHEMA, glob_any, host_key, once
from triagepilot_schemas import NormalizedEvent

EGRESS_ACTIONS = {"egress", "http_request", "fetch", "connect", "network"}
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class Egress(Detector):
    id = "ai_agent.egress"
    category = "ai_agent"
    title = "Agent called a non-allow-listed host"
    description = "A registered AI agent connected to a host that is not on its allow-list."
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ("Proven live on the real stack (tnt_scan_a, 2026-11-07): n=3 findings, precision 3/3, of which 2 came through the real gateway and collector and 1 from a record posted by a script. TWO via the real egress gateway and the real collector: a registered agent's TLS connection to a non-allow-listed host refused by the gateway (proof-collector-agent -> exfil.not-allowed.example, fnd_01M6W44BBPJ0H0CGJP3FX30A90) and the real investigation worker's refused connection (triagepilot-worker -> exfil2.not-allowed.example, fnd_01M6W44M93SWVN0SJH73NHPY3Z). ONE via a script-posted record: fnd_01M6W4JFFX55YJC4HAXPTYPF6Y (proof-decoy-agent, 'GET http://api:8000/v1/me', a call to api:8000 that its policy does not allow) came from the tool-call record the decoy proof script posted on the agent's behalf, not from the gateway or the collector (its stored title showed the audit target 'get http://api:8000/v1/me' as the host; fixed afterwards, new findings name the host). No agent platform is integrated: the connections of the first two were made by the proof stage's test container and the worker, not by an autonomous agent. Production false-positive rate not measured.")
    attack_ids = ("T1041", "T1567", "T1071")
    required_sources = (SRC_AGENT, SRC_NETWORK)
    event_types = frozenset({"network_conn", "agent_action"})
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 3600, "allowed_hosts": [], "agents": {}}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA, "agents": AGENTS_SCHEMA,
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
        status = field_of(event, "status")
        refused = status is not None and not str(status).strip().startswith("2")  # the egress gateway answers 200 when it forwards; a refused host shows as 500 (observed), not 403
        dest = "" if dest is None else str(dest).strip()
        if dest in ("", "-"):
            # the real gateway log of a refused connection has no server name (sni=-): the attempt is the signal, there is nothing to compare with the allow-list
            if event.event_type != "agent_action" or not refused or not once(state, f"seen:{name.lower()}:refused-no-host", int(config["repeat_after_s"])):
                return []
            return [self.finding(
                severity="high", title=f"Agent {name} tried a connection the egress gateway refused", entity=EntityRef(kind="agent", value=name), evidence=[event.id],
                threshold=Threshold(name="egress_gateway_status", limit="2xx (forwarded)", observed=str(status), unit="gateway status"),
                explanation=(f"The registered agent {name} opened an outbound connection that the egress gateway refused (status {status}; the connection carried no server name, so the destination "
                             f"cannot be compared with the allow-list). An agent trying to reach a host the gateway does not forward is acting outside its allowed egress."),
                first_seen=event.event_time, last_seen=event.event_time, fingerprint_key="refused-no-host", details={"status": str(status), "src_ip": field_of(event, "src_ip"), "bytes": field_of(event, "bytes")})]
        url = dest
        if " " in url:  # an audit-entry target is "<METHOD> <url>" ("GET http://api:8000/v1/me"): the destination is the URL, never the verb
            parts = url.split()
            url = next((p for p in parts if "://" in p), parts[-1])
        parsed = urlparse(url) if "://" in url else None
        host_part = (parsed.hostname if parsed else url.split(":")[0] if url.count(":") == 1 else url) or url
        host_part = host_part.lower().strip("[]")
        url_port = parsed.port if parsed is not None else None
        allowed = [str(p) for p in policy.get("allowed_egress", [])] + [str(p) for p in config["allowed_hosts"]]
        if host_part in LOOPBACK or glob_any(host_part, allowed):
            return []
        if not once(state, f"seen:{name.lower()}:{host_part}", int(config["repeat_after_s"])):
            return []
        host = host_key(event)
        return [self.finding(
            severity="high", title=f"Agent {name} contacted {host_part}, which is not allow-listed", entity=EntityRef(kind="agent", value=name),
            related=[EntityRef(kind="domain" if not host_part.replace(".", "").isdigit() else "ip", value=host_part)] + ([EntityRef(kind="host", value=host)] if host else []),
            evidence=[event.id], threshold=Threshold(name="allowed_egress", limit=len(allowed), observed=0, unit="allow-list patterns matching the destination"),
            explanation=(f"The registered agent {name} connected to {host_part}, which matches none of its {len(allowed)} allowed destination pattern(s). "
                         f"An agent that reaches hosts outside its allow-list may be sending data out or fetching instructions."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=host_part, details={"destination": dest, "port": field_of(event, "dest_port") or url_port, "allowed": allowed[:50], "gateway_status": str(status) if status is not None else None})]
