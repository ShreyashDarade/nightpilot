"""intrusion.discovery_burst: one host runs many DIFFERENT reconnaissance commands in a few minutes.

Why it is a signal: an operator who has just landed on a machine asks the same questions in a short run (who am I, what is this box, what network is it on, who else is here, what domain is this). Any one of
these commands is routine for an administrator; five different kinds of them within five minutes on one host is not routine. Counting DIFFERENT kinds (not events) also means the Sysmon 1 + Security 4688
double record of the same process, and a script that repeats one command, cannot reach the threshold alone.

Deterministic and explainable: a fixed table of command patterns (below), a threshold on distinct kinds in a window. Findings: medium at ``min_distinct_commands``, high at ``high_distinct_commands``; the
finding is re-emitted (same fingerprint, so it updates one alert) only when the severity rises.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_PROCESS,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    epoch,
    stamp,
    window,
)
from triagepilot.detectors.common import host_key, iso, norm_cmd, user_name
from triagepilot_schemas import NormalizedEvent

# (kind, regex on "<program> <arguments>" lower-case, ATT&CK id). The kind is what is counted; two commands of one kind count once.
_NET_SUB = r"(user|users|group|localgroup|accounts|view|share|session|sessions|config|time|use|statistics)"
RULES: tuple[tuple[str, re.Pattern[str], str], ...] = tuple((k, re.compile(rx), t) for k, rx, t in (
    ("whoami", r"^whoami(\s|$)", "T1033"),
    ("hostname", r"^hostname(\s|$)", "T1082"),
    ("systeminfo", r"^systeminfo(\s|$)", "T1082"),
    ("ipconfig", r"^ipconfig(\s|$)", "T1016"),
    ("arp", r"^arp\s+-a", "T1016"),
    ("route print", r"^route\s+print", "T1016"),
    ("netstat", r"^netstat(\s|$)", "T1049"),
    ("nbtstat", r"^nbtstat(\s|$)", "T1016"),
    ("tasklist", r"^(tasklist|qprocess)(\s|$)", "T1057"),
    ("logged-on users", r"^(quser|qwinsta|query\s+(user|session))(\s|$)", "T1033"),
    ("nltest", r"^nltest(\s|$)", "T1482"),
    ("dsquery", r"^dsquery(\s|$)", "T1087.002"),
    ("setspn", r"^setspn(\s|$)", "T1087.002"),
    ("driverquery", r"^driverquery(\s|$)", "T1082"),
    ("gpresult", r"^gpresult(\s|$)", "T1615"),
    ("sc query", r"^sc\s+(\\\\\S+\s+)?(query|queryex)(\s|$)", "T1007"),
    ("reg query", r"^reg\s+query(\s|$)", "T1012"),
    ("wmic query", r"^wmic\b.*\b(process|useraccount|group|qfe|computersystem|os|logicaldisk|nic|nicconfig|product|service|startup|share|bios|cpu|diskdrive|volume)\b", "T1047"),
    ("powershell AD enumeration", r"get-(net|ad|domain)(user|computer|group|domaincontroller|localgroup|loggedon|session|share|forest|domain)\b", "T1087.002"),
    ("powershell host enumeration", r"get-wmiobject\s+win32_(process|useraccount|group|computersystem|operatingsystem|logicaldisk|networkadapterconfiguration|service|quickfixengineering|product)", "T1082"),
))
_NET = re.compile(rf"^net1?\s+{_NET_SUB}(\s|$)")
_NET_ATTACK = {"user": "T1087", "users": "T1087", "accounts": "T1201", "group": "T1069", "localgroup": "T1069", "view": "T1135", "share": "T1135", "session": "T1049", "sessions": "T1049",
               "config": "T1016", "time": "T1124", "use": "T1049", "statistics": "T1049"}


def classify(norm: str) -> tuple[str, str] | None:
    """(kind, ATT&CK id) of a discovery command, or None."""
    m = _NET.match(norm)
    if m:
        sub = {"users": "user", "sessions": "session"}.get(m.group(1), m.group(1))
        return f"net {sub}", _NET_ATTACK[m.group(1)]
    for kind, rx, attack in RULES:
        if rx.search(norm):
            return kind, attack
    return None


class DiscoveryBurst(Detector):
    id = "intrusion.discovery_burst"
    category = "intrusion"
    title = "Discovery burst"
    description = ("One host runs many different reconnaissance commands (whoami, net user, ipconfig, nltest, systeminfo, tasklist ...) in a few minutes: "
                   "an operator learning the machine and the network after getting in.")
    version = "1.0.0"
    proof_state = "proven_real_data"
    proof_note = ('n=2 captures: 3 findings, all 3 true (precision 3/3 on DEV): Empire post-exploitation on APT3 HR001 and an Empire stager run as SYSTEM (5, then 10 kinds). 0 false positives among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding). Production false-positive rate not measured.')
    attack_ids = ("T1033", "T1082", "T1016", "T1049", "T1057", "T1069", "T1087", "T1135", "T1482")
    required_sources = (SRC_PROCESS,)
    event_types = frozenset({"process_start"})
    default_config: Mapping[str, Any] = {"enabled": True, "window_s": 300, "min_distinct_commands": 5, "high_distinct_commands": 10}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"},
        "window_s": {"type": "integer", "minimum": 30, "maximum": 3600, "description": "Time window in seconds"},
        "min_distinct_commands": {"type": "integer", "minimum": 2, "maximum": 50, "description": "Different kinds of discovery command needed in the window to fire"},
        "high_distinct_commands": {"type": "integer", "minimum": 3, "maximum": 100, "description": "Different kinds that raise the severity to high"}}}

    def check_config(self, merged: Mapping[str, Any]) -> None:
        from triagepilot.detectors.registry import ConfigError

        if merged["high_distinct_commands"] < merged["min_distinct_commands"]:
            raise ConfigError("config.high_distinct_commands must be at least min_distinct_commands")

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type != "process_start":
            return []
        hit = classify(norm_cmd(event))
        host = host_key(event)
        if hit is None or host is None:
            return []
        kind, attack = hit
        w = int(config["window_s"])
        items = state.append(f"cmds:{host}", stamp(event, kind=kind, attack=attack, user=user_name(event)), max_len=300, ttl_s=w)
        recent = window(items, epoch(event), w)
        first_of: dict[str, dict[str, Any]] = {}
        for it in recent:
            first_of.setdefault(it["kind"], it)
        n = len(first_of)
        if n < int(config["min_distinct_commands"]):
            return []
        level = "high" if n >= int(config["high_distinct_commands"]) else "medium"
        reported = state.get(f"reported:{host}")
        if reported == "high" or reported == level:
            return []  # already reported at this severity or a higher one inside this window
        state.set(f"reported:{host}", level, ttl_s=w)
        kinds = list(first_of)
        users = sorted({it["user"] for it in recent if it.get("user")})
        evidence = [i["id"] for i in first_of.values()]  # the first event of each kind (the 4688 / Sysmon 1 twin of it is the same command)
        limit = int(config["min_distinct_commands"] if level == "medium" else config["high_distinct_commands"])
        return [self.finding(
            severity=level, title=f"{n} different discovery commands on {host} within {w // 60 or 1} min",
            entity=EntityRef(kind="host", value=host), related=[EntityRef(kind="user", value=u) for u in users[:5]],
            evidence=evidence[:40], threshold=Threshold(name="distinct_discovery_commands", limit=limit, observed=n, unit=f"kinds in {w}s"),
            explanation=(f"Host {host} ran {n} different kinds of reconnaissance command within {w} seconds ({', '.join(kinds[:12])}"
                         f"{', ...' if len(kinds) > 12 else ''}). Each one is routine alone; together in this window they look like someone learning the machine and the network after getting in. "
                         f"The threshold is {limit} different kinds in {w} seconds."),
            first_seen=iso(min(it["t"] for it in recent)), last_seen=event.event_time, fingerprint_key="discovery",
            attack_ids=sorted({it["attack"] for it in first_of.values()}), details={"kinds": kinds, "users": users[:10], "window_s": w})]
