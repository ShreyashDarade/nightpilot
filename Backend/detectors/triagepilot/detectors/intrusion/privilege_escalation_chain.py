"""intrusion.privilege_escalation_chain: several DIFFERENT escalation steps on one host in a short time.

Stages (each is one kind; the detector counts distinct kinds on a host inside the window):
  uac_bypass            an auto-elevating Windows binary (fodhelper, eventvwr, computerdefaults, sdclt, wsreset, slui) starts a child other than itself, or the per-user registry keys those binaries read
                        (ms-settings / mscfile / exefile ``shell\\open\\command``, ``HKCU\\Environment\\windir``) are written, or ``cmstp /s /au`` runs.
  service_as_system     ``sc create|config ... binPath=`` (or New-Service) whose command is a shell/interpreter or a user-writable path: a service runs as SYSTEM.
  task_as_system        ``schtasks /create ... /ru system`` (or /rl highest with an interpreter): a task that runs as SYSTEM.
  pipe_impersonation    ``cmd /c echo ... > \\\\.\\pipe\\name``: the named-pipe impersonation trick used by getsystem.
  potato_tool           a command line or program name that is one of the *potato / PrintSpoofer family of local privilege escalation tools.

Why a chain: each step has legitimate uses (installers create services; admins schedule tasks); two different steps on one host within minutes is how an attacker climbs from a user to SYSTEM.
Severity: medium at ``min_stages`` distinct stages; high at 3 or more.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_PROCESS,
    SRC_REGISTRY,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    basename,
    epoch,
    field_of,
    norm_path,
    stamp,
    window,
)
from triagepilot.detectors.common import host_key, iso, norm_cmd, user_name
from triagepilot_schemas import NormalizedEvent

AUTO_ELEVATING = frozenset({"fodhelper.exe", "eventvwr.exe", "computerdefaults.exe", "sdclt.exe", "wsreset.exe", "slui.exe"})
UAC_REGISTRY = re.compile(r"\\software\\classes\\(ms-settings|mscfile|exefile|folder)\\shell\\open\\command|\\software\\classes\\ms-settings\\shell\\open\\command|^hkcu\\environment\\windir$|\\volatile environment\\windir$")
_INTERP = r"(cmd(\.exe)?|powershell(\.exe)?|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild)\b"
_WRITABLE = r"(\\users\\|\\appdata\\|\\temp\\|\\programdata\\|\\windows\\tasks\\|\\perflogs\\)"
CMD_STAGES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((k, re.compile(rx)) for k, rx in (
    ("service_as_system", rf"^sc\s+(\\\\\S+\s+)?(create|config)\b.*binpath=\s*\"?.*({_INTERP}|{_WRITABLE})|new-service\b.*-binarypathname.*({_INTERP}|{_WRITABLE})"),
    ("task_as_system", r"^schtasks\b.*\s/create\b.*\s/ru\s+\"?(nt authority\\)?system\b"),
    ("uac_bypass", r"^cmstp\b.*\s/s\b.*\s/au\b"),
    ("pipe_impersonation", r"echo\b.*>\s*\\\\\.\\pipe\\"),
    ("potato_tool", r"potato(\.exe|\b)|printspoofer|godpotato|sweetpotato|badpotato|efspotato|roguepotato|juicypotato|rottenpotato"),
))


def stage_of_process(event: NormalizedEvent) -> tuple[str, str] | None:
    """(stage, what was seen) for a process_start, or None."""
    norm = norm_cmd(event)
    for stage, rx in CMD_STAGES:
        if rx.search(norm):
            return stage, norm[:200]
    parent = basename(field_of(event, "parent_process"))
    child = basename(field_of(event, "process_name"))
    if parent in AUTO_ELEVATING and child and child != parent and child not in ("werfault.exe", "conhost.exe"):
        return "uac_bypass", f"{parent} started {child}"
    return None


class PrivilegeEscalationChain(Detector):
    id = "intrusion.privilege_escalation_chain"
    category = "intrusion"
    title = "Privilege escalation chain"
    description = ("Several different escalation steps on one host in a short time: a UAC bypass, a service or task that runs as SYSTEM, a named-pipe impersonation, "
                   "or a known local-privilege-escalation tool.")
    version = "1.0.0"
    proof_state = "not_yet_proven"
    proof_note = ('n=0. Active; no real chain found among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding): single stages occur in 20 captures but no capture has two different stages inside the window. Review of the same bug class as the credential_then_lateral false positive (2026-11-08, 21 distinct stage hits in 20 captures; no benign non-attack capture exists in the pools): no host or target is extracted by regex group position here (the host is the host named by the event itself), but 3 of the 15 uac_bypass process hits are the auto-elevating binary starting its own documented child from System32 (eventvwr.exe -> mmc.exe, slui.exe -> changepk.exe, sdclt.exe -> control.exe), which Windows also does in ordinary use; on a normal host one of those plus an unrelated service or task stage inside the window would report. Not tuned: all three events sit inside real UAC-bypass test captures, so there is no benign case to justify an exclusion. Production false-positive rate not measured.')
    attack_ids = ("T1548.002", "T1134", "T1543.003", "T1053.005", "T1068")
    required_sources = (SRC_PROCESS, SRC_REGISTRY)
    event_types = frozenset({"process_start", "registry_set"})
    default_config: Mapping[str, Any] = {"enabled": True, "window_s": 900, "min_stages": 2}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"},
        "window_s": {"type": "integer", "minimum": 60, "maximum": 7200, "description": "Time window in seconds"},
        "min_stages": {"type": "integer", "minimum": 2, "maximum": 5, "description": "Different escalation stages needed to fire"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        host = host_key(event)
        if host is None:
            return []
        if event.event_type == "registry_set":
            path = norm_path(field_of(event, "registry_path")).replace("\\registry\\user\\", "hku\\")
            if not UAC_REGISTRY.search(path):
                return []
            hit: tuple[str, str] | None = ("uac_bypass", f"registry write {path[-90:]}")
        elif event.event_type == "process_start":
            hit = stage_of_process(event)
        else:
            return []
        if hit is None:
            return []
        stage, what = hit
        w = int(config["window_s"])
        items = state.append(f"stages:{host}", stamp(event, stage=stage, what=what, user=user_name(event)), max_len=100, ttl_s=w)
        recent = window(items, epoch(event), w)
        first_of: dict[str, dict[str, Any]] = {}
        for it in recent:
            first_of.setdefault(it["stage"], it)
        n = len(first_of)
        if n < int(config["min_stages"]):
            return []
        level = "high" if n >= 3 else "medium"
        reported = state.get(f"reported:{host}")
        if reported == "high" or reported == level:
            return []
        state.set(f"reported:{host}", level, ttl_s=w)
        stages = list(first_of)
        users = sorted({it["user"] for it in recent if it.get("user")})
        return [self.finding(
            severity=level, title=f"{n} different privilege-escalation steps on {host}",
            entity=EntityRef(kind="host", value=host), related=[EntityRef(kind="user", value=u) for u in users[:5]],
            evidence=[i["id"] for i in first_of.values()],
            threshold=Threshold(name="distinct_escalation_stages", limit=int(config["min_stages"]), observed=n, unit=f"stages in {w}s"),
            explanation=(f"Host {host} showed {n} different privilege-escalation steps within {w} seconds: "
                         + "; ".join(f"{s.replace('_', ' ')} ({first_of[s]['what'][:80]})" for s in stages)
                         + ". Each step has legitimate uses; two or more different ones in a short window is how an attacker climbs from a normal user to SYSTEM."),
            first_seen=iso(min(it["t"] for it in recent)), last_seen=event.event_time, fingerprint_key="priv-esc-chain",
            details={"stages": stages, "seen": {s: first_of[s]["what"][:160] for s in stages}, "users": users[:10], "window_s": w})]
