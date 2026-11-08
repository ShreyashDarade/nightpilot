"""What the ai_agent detectors read from events and from config (the contract with lane API / the platform that produces agent telemetry).

An agent-attributable event carries the agent's name in one of: ``fields.agent`` / ``agent_id`` / ``agent_name``, a ``user`` entity or ``fields.user`` (``DOMAIN\\name`` is reduced to ``name``), or
``fields.k8s.subject``. An explicit agent action is ``event_type == "agent_action"`` with fields ``action`` (what), ``tool`` (which tool), ``target`` (what it acted on), and optional ``dest_host`` /
``dest_ip`` / ``privileged`` / ``tool_hash`` / ``tool_description`` / ``server``. A decoy touch is ``event_type == "decoy_tripped"`` or any event carrying a decoy marker (``tp-decoy-...``).

Policy arrives per call in ``config["agents"]``: ``{agent name: {"allowed_actions": [glob], "allowed_egress": [glob], "allow": [executable]}}`` (lane API fills it from the registered agent identities).
Only a REGISTERED agent (a key of ``config["agents"]``) is judged against policy: an event from an unknown actor is not an agent event.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import entity_values, field_of
from triagepilot_schemas import NormalizedEvent


def _bare(name: str) -> str:
    return name.rsplit("\\", 1)[-1].strip().lower()


def candidates(event: NormalizedEvent) -> list[str]:
    out: list[str] = []
    for key in ("agent", "agent_id", "agent_name"):
        v = event.fields.get(key)
        if isinstance(v, str) and v.strip():
            out.append(_bare(v))
    out += [_bare(v) for v in entity_values(event, "user")]
    u = field_of(event, "user")
    if isinstance(u, str):
        out.append(_bare(u))
    k8s = event.fields.get("k8s")
    if isinstance(k8s, Mapping) and k8s.get("subject"):
        out.append(_bare(str(k8s["subject"])))
    return out


def registered_agent(event: NormalizedEvent, agents: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]] | None:
    """(configured name, its policy) of the registered agent this event is attributable to, or None."""
    reg = {_bare(n): (n, p) for n, p in agents.items()}
    for c in candidates(event):
        if c in reg:
            return reg[c][0], (reg[c][1] if isinstance(reg[c][1], Mapping) else {})
    return None


def any_agent(event: NormalizedEvent) -> str | None:
    """The agent name an event states about itself (explicit agent field first), registered or not."""
    c = candidates(event)
    return c[0] if c else None


AGENTS_SCHEMA: dict[str, Any] = {"type": "object", "description": "Registered agents: name -> policy {allowed_actions, allowed_egress, allow}", "additionalProperties": {"type": "object"}}
