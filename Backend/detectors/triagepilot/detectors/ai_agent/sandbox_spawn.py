"""ai_agent.sandbox_spawn: a REGISTERED agent starts a container, VM, shell, or scheduled task: a way to run work outside the agent's sandbox.

Two inputs, both for a registered agent (see ``_agents``):
* ``process_start`` events attributable to the agent (its name as the user / agent field): the executable (from process_name, else the command line) is one of ``spawn_commands`` and is not in the
  agent's own ``allow`` list (``config["agents"][name]["allow"]``).
* ``agent_action`` events whose action is one of container_create / vm_create / shell_spawn / schedule_task / exec, or that carry ``privileged: true``.
Severity: high; critical when the action is a privileged container. One finding per (agent, what) per hour of event time.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.ai_agent._agents import AGENTS_SCHEMA, registered_agent
from triagepilot.detectors.base import (
    SRC_AGENT,
    SRC_PROCESS,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    field_of,
)
from triagepilot.detectors.common import REPEAT_AFTER_S_SCHEMA, exe_name, host_key, norm_cmd, once
from triagepilot_schemas import NormalizedEvent

SPAWN = ["docker", "podman", "kubectl", "nerdctl", "ctr", "crictl", "vboxmanage", "qemu-system-x86_64", "virsh", "powershell", "pwsh", "cmd", "bash", "sh", "zsh", "schtasks", "at", "crontab"]
SPAWN_ACTIONS = {"container_create", "vm_create", "shell_spawn", "schedule_task", "exec"}


class SandboxSpawn(Detector):
    id = "ai_agent.sandbox_spawn"
    category = "ai_agent"
    title = "Agent created a container, VM or shell"
    description = "A process owned by a registered AI agent started a container, a virtual machine, a shell or a scheduled task: ways to run work outside the agent's sandbox."
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ('Proven live on the real stack (tnt_scan_a, 2026-11-07): n=7 findings from 3 real runs of a registered agent container (label tp.agent) whose Docker daemon events the real agent collector delivered: container_create x3, exec x3, shell_spawn x1; precision 7/7 (each is an event the daemon recorded for the registered agent). Ids: fnd_01M6W44B4D88C5RXQSFK2CTXCV, fnd_01M6W44B8QQQ9C2KB0Q30ZR40R, fnd_01M6W44BAR2C2B6X1WGN7BTRB2 (+4 more in later runs). The containers were started by the proof script, not by an autonomous agent platform (none is integrated). Production false-positive rate not measured.')
    attack_ids = ("T1610", "T1611", "T1059", "T1053")
    required_sources = (SRC_AGENT, SRC_PROCESS)
    event_types = frozenset({"process_start", "agent_action"})
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 3600, "spawn_commands": SPAWN, "agents": {}}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA, "agents": AGENTS_SCHEMA,
        "spawn_commands": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200,
                           "description": "Executable names (lower case, without .exe) that count as spawning outside the sandbox"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type not in self.event_types:
            return []
        who = registered_agent(event, config["agents"])
        if who is None:
            return []
        name, policy = who
        allow = {str(a).lower().removesuffix(".exe") for a in policy.get("allow", [])}
        severity = "high"
        if event.event_type == "agent_action":
            action = str(field_of(event, "action") or "").lower()
            privileged = field_of(event, "privileged") in (True, "true", "True", 1)
            if action not in SPAWN_ACTIONS and not privileged:
                return []
            what = f"{action}{':' + str(field_of(event, 'target')) if field_of(event, 'target') else ''}"
            if action in allow:
                return []
            if privileged and "container" in action:
                severity = "critical"
            detail = f"performed '{action}'" + (" with privileged rights" if privileged else "")
        else:
            exe = exe_name(event).removesuffix(".exe")
            if exe not in {c.lower().removesuffix(".exe") for c in config["spawn_commands"]} or exe in allow:
                return []
            what = exe
            detail = f"started {exe} ({norm_cmd(event)[:120]})"
        if not once(state, f"seen:{name.lower()}:{what.lower()}", int(config["repeat_after_s"])):
            return []
        host = host_key(event)
        return [self.finding(
            severity=severity, title=f"Agent {name} {detail.split(' (')[0]}", entity=EntityRef(kind="agent", value=name), related=([EntityRef(kind="host", value=host)] if host else []),
            evidence=[event.id], threshold=Threshold(name="presence", limit=1, observed=1, unit="spawns outside the sandbox"),
            explanation=(f"The registered agent {name} {detail}. Starting a container, VM, shell or scheduled task lets work run outside the sandbox the agent was given, "
                         f"and it is not on the agent's allowed list."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=what.lower(), details={"what": what, "command": norm_cmd(event)[:300] if event.event_type == "process_start" else None})]
