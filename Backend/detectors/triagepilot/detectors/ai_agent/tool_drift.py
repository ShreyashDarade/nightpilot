"""ai_agent.tool_drift: the definition of a tool an agent uses CHANGED from the first one seen (trust on first use): how a poisoned tool or MCP server changes what an agent does.

Input: ``agent_action`` events carrying a ``tool`` and its definition: ``tool_hash`` (a digest the platform computed), or ``tool_description`` (plus optional ``tool_schema``), which is hashed here with
SHA-256. The first definition seen for (server, tool) in a tenant is remembered; a different one later is a finding (the new one is then remembered, so each further change is a new finding).
Severity: high. The finding is about the agent that used the changed tool.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.ai_agent._agents import any_agent
from triagepilot.detectors.base import (
    SRC_AGENT,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    field_of,
)
from triagepilot.detectors.common import bounded_key, host_key
from triagepilot_schemas import NormalizedEvent


def definition_hash(event: NormalizedEvent) -> str | None:
    h = field_of(event, "tool_hash", "tool_definition_hash")
    if h:
        return str(h).lower()
    desc = field_of(event, "tool_description")
    if desc is None:
        return None
    schema = event.fields.get("tool_schema")
    blob = json.dumps({"description": str(desc), "schema": schema}, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class ToolDrift(Detector):
    id = "ai_agent.tool_drift"
    category = "ai_agent"
    title = "Agent tool definition changed"
    description = ("The description, schema or digest of a tool an AI agent uses changed from the first one seen: how a poisoned tool or MCP server changes what an agent does.")
    version = "1.0.0"
    proof_state = "proven_real_data"
    proof_note = ('Proven live on the real stack (tnt_scan_a, 2026-11-08, v1.0.0): n=1 finding, precision 1/1, no other finding: fnd_01M6X1Q6QJFCCXTH48N6S1Z4TF (high) for the tool write_file of a registered agent, '
                  'raised only after the baseline of 12 real tool definitions (the official MCP filesystem server\'s descriptions, npm @modelcontextprotocol/server-filesystem 1.0.0) and 2 unchanged repeats, all silent; '
                  'the finding\'s hash prefix equals the SHA-256 computed outside the product from the posted record. DISCLOSURE: no agent platform is integrated, so the agent\'s tool-definition records were posted '
                  'by a script (scripts/live_proofs/tool_drift_live.py) through the real ingest (source agent); and the one changed definition is a STAGED tool poisoning (the real write_file description with an '
                  'injected instruction appended), not a real poisoned server: it shows the product detects that shape, not that any real tool drifted. n=1 on one tool; trust on first use means the first definition '
                  'seen is the baseline, so a tool poisoned before its first use is not detected. Production false-positive rate not measured.')
    attack_ids = ("T1195", "T1565")
    required_sources = (SRC_AGENT,)
    event_types = frozenset({"agent_action"})
    default_config: Mapping[str, Any] = {"enabled": True}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type != "agent_action":
            return []
        tool = field_of(event, "tool")
        digest = definition_hash(event)
        if not tool or digest is None:
            return []
        server = str(field_of(event, "server") or "-")
        key = bounded_key(f"tool:{server.lower()}:{str(tool).lower()}")
        known = state.get(key)
        state.set(key, {"hash": digest, "first_t": (known or {}).get("first_t", event.event_time.timestamp()), "id": event.id if known is None else known["id"]})
        if known is None or known["hash"] == digest:
            return []
        agent = any_agent(event)
        host = host_key(event)
        entity = EntityRef(kind="agent", value=agent) if agent else EntityRef(kind="host", value=host) if host else None
        if entity is None:
            return []
        return [self.finding(
            severity="high", title=f"Tool {tool} changed its definition", entity=entity, evidence=[known["id"], event.id],
            threshold=Threshold(name="definition_hash_changed", limit="first seen", observed=digest[:16], unit="sha256 prefix"),
            explanation=(f"The tool {tool} (server {server}) used by {entity.value} now has a different definition than the first one seen "
                         f"({known['hash'][:12]} -> {digest[:12]}). A tool whose description or schema silently changes can be used to steer an agent into actions its operator never approved."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=f"{server.lower()}:{str(tool).lower()}:{digest[:16]}",
            details={"tool": str(tool), "server": server, "previous_hash": known["hash"], "new_hash": digest})]
