"""ai_agent.identity_policy: a REGISTERED agent performs an action its declared policy does not allow.

Input: ``agent_action`` events (see ``_agents``) from a registered agent (a key of ``config["agents"]``). The policy's ``allowed_actions`` are glob patterns matched (case-insensitive) against, in order,
``<action>``, ``<action>:<target>`` and ``tool:<tool>``; an action allowed by none is a violation. An agent with no ``allowed_actions`` key is not judged (nothing declared); an EMPTY list allows nothing.
Severity: high when the action matches ``high_risk_actions`` (destructive or privilege-changing verbs), otherwise medium. One finding per (agent, action, target) per hour of event time.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from triagepilot_schemas import NormalizedEvent

from tp_detectors.ai_agent._agents import AGENTS_SCHEMA, registered_agent
from tp_detectors.base import SRC_AGENT, Detector, EntityRef, Finding, StateStore, Threshold, field_of
from tp_detectors.common import REPEAT_AFTER_S_SCHEMA, glob_any, host_key, once

HIGH_RISK = ["*delete*", "*destroy*", "*drop*", "*grant*", "*exec*", "*shell*", "*disable*", "*create_user*", "*assume_role*", "*terminate*"]


class IdentityPolicy(Detector):
    id = "ai_agent.identity_policy"
    category = "ai_agent"
    title = "Agent acted outside its policy"
    description = "A registered AI-agent identity performed an action, used a tool or reached a target that its declared policy does not allow."
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ("Proven live on the real stack (tnt_scan_a, 2026-11-07): n=12 findings, precision 12/12: each is an action the daemon or the egress gateway recorded for a registered agent (container_create, start, exec, shell_spawn, egress; 4 agents/runs, incl. the real investigation worker's egress) that none of its registered allowed_actions permits; exec and shell_spawn are High, the rest Medium. The policies were registered by the proof script with deliberately narrow allow-lists, so this shows the detector matches real actions against a declared policy, not that real agents violate real policies. Ids include fnd_01M6W44B1Y8GDDHE296YZJ7A82, fnd_01M6W44B72XXV6MMV34T064V8Y, fnd_01M6W44B9XDK9GG7Y9G1HTFTW8. Production false-positive rate not measured.")
    attack_ids = ("T1078", "T1098")
    required_sources = (SRC_AGENT,)
    event_types = frozenset({"agent_action"})
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 3600, "agents": {}, "high_risk_actions": HIGH_RISK}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA, "agents": AGENTS_SCHEMA,
        "high_risk_actions": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Action patterns that make a violation high severity"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type != "agent_action":
            return []
        who = registered_agent(event, config["agents"])
        if who is None or "allowed_actions" not in who[1]:
            return []
        name, policy = who
        action = str(field_of(event, "action") or "")
        target = str(field_of(event, "target") or "")
        tool = str(field_of(event, "tool") or "")
        if not action:
            return []
        scopes = [action, f"{action}:{target}" if target else action] + ([f"tool:{tool}"] if tool else [])
        allowed = [str(p) for p in policy["allowed_actions"]]
        if any(glob_any(s, allowed) for s in scopes):
            return []
        key = f"{action}:{target}".lower()
        if not once(state, f"seen:{name.lower()}:{key}", int(config["repeat_after_s"])):
            return []
        high = glob_any(action, config["high_risk_actions"])
        host = host_key(event)
        return [self.finding(
            severity="high" if high else "medium", title=f"Agent {name} did '{action}' outside its policy", entity=EntityRef(kind="agent", value=name),
            related=([EntityRef(kind="host", value=host)] if host else []), evidence=[event.id],
            threshold=Threshold(name="allowed_actions", limit=len(allowed), observed=0, unit="allowed patterns matching this action"),
            explanation=(f"The registered agent {name} performed '{action}'{f' on {target}' if target else ''}{f' using the tool {tool}' if tool else ''}, which none of its "
                         f"{len(allowed)} allowed action pattern(s) permits. Agents are expected to stay inside the actions they were registered for."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=key,
            details={"action": action, "target": target, "tool": tool, "allowed_actions": allowed[:50]})]
