"""intrusion.credential_then_lateral: a host steals credentials, then the SAME host starts moving sideways.

Credential theft (any one of): a process other than the listed system clients reads lsass.exe's memory (Sysmon 10, GrantedAccess includes PROCESS_VM_READ 0x10); a command that saves the SAM/SECURITY hives,
reads ntds.dit, dumps lsass through comsvcs MiniDump / procdump, or runs mimikatz modules; a ``lsass*.dmp`` file written (Sysmon 11).
Lateral movement (any one of, as a command run on that host): PsExec, wmic /node, winrs, sc or schtasks against a remote host, net use / copy to an admin share, PowerShell remoting or remote WMI, mstsc /v.

Why the ORDER and the SAME host matter: each half is common in administration (remote service control, hive backups); credential material taken and then used to reach another machine from the same box is
the signature of an intrusion expanding. Severity: high; critical when three or more different remote targets are reached in the window.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_FILES,
    SRC_PROCESS,
    SRC_PROCESS_ACCESS,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    basename,
    epoch,
    field_of,
    stamp,
    window,
)
from triagepilot.detectors.common import hex_mask, host_key, iso, norm_cmd, user_name
from triagepilot_schemas import NormalizedEvent

CREDENTIAL_CMDS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((k, re.compile(rx)) for k, rx in (
    ("registry hive save (SAM/SECURITY/SYSTEM)", r"^reg\s+save\s+hk(lm|ey_local_machine)\\(sam|security|system)\b"),
    ("ntds.dit access", r"ntds\.dit|^ntdsutil\b.*\b(ifm|ntds|snapshot)\b|^esentutl\b.*ntds"),
    ("lsass dump through comsvcs/procdump", r"comsvcs(\.dll)?\W+.*minidump|^procdump(64)?\b.*\blsass|\blsass\b.*\.dmp"),
    ("mimikatz-style module", r"mimikatz|sekurlsa::|lsadump::|kerberos::(list|golden|ptt)|privilege::debug"),
))
# the ONE capturing group of every pattern below is the target host, by name; every other group is non-capturing (a positional index once returned the share name or the verb instead of the host)
_HOST = r"\"?(?P<host>[\w.\-]+)"
LATERAL_CMDS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((k, re.compile(rx)) for k, rx in (
    ("psexec", rf"^psexec(?:64)?\b.*\\\\{_HOST}"),
    ("wmic /node", rf"^wmic\b.*/node:\s*{_HOST}"),
    ("winrs", rf"^winrs\b.*-r(?:emote)?:\s*{_HOST}"),
    ("sc against a remote host", rf"^sc\s+\\\\{_HOST}\s+(?:create|start|config)"),
    ("schtasks against a remote host", rf"^schtasks\b.*\s/s\s+{_HOST}"),
    ("remote admin share", rf"\\\\{_HOST}\\(?:admin\$|c\$|ipc\$|[a-z]\$)"),
    ("PowerShell remoting / remote WMI", rf"(?:invoke-command|enter-pssession|new-pssession|invoke-wmimethod|invoke-cimmethod)\b.*-computername\s+{_HOST}"),
    ("remote desktop", rf"^mstsc\b.*/v:\s*{_HOST}"),
))
_LSASS_DUMP_FILE = re.compile(r"lsass.*\.dmp$")


SELF_TARGETS = ("localhost", ".", "127.0.0.1", "::1", "%computername%", "$env:computername")


def lateral_target(norm: str, own_host: str | None = None) -> tuple[str, str] | None:
    """(kind, remote host) of the first lateral-movement pattern in a command; None when the target is the machine itself (loopback, its own name): that is not reaching another machine."""
    own = {own_host, own_host.split(".")[0]} if own_host else set()
    for kind, rx in LATERAL_CMDS:
        m = rx.search(norm)
        if m:
            target = m.group("host").lower().strip('"')
            if target not in SELF_TARGETS and target not in own:
                return kind, target
    return None


def credential_kind(norm: str) -> str | None:
    for kind, rx in CREDENTIAL_CMDS:
        if rx.search(norm):
            return kind
    return None


class CredentialThenLateral(Detector):
    id = "intrusion.credential_then_lateral"
    category = "intrusion"
    title = "Credential theft then lateral movement"
    description = ("A host shows credential theft (reading LSASS memory, saving the SAM/SECURITY hives, ntds.dit, an LSASS dump) and, within the window, the same host starts moving sideways "
                   "(PsExec, WMI/WinRM, a remote service or task, a copy to an admin share).")
    version = "1.0.1"
    proof_state = "not_yet_proven"
    proof_note = ('n=0. Active; no real chain found among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding): credential events occur in 34 captures and lateral commands in 10, but never in order on one host within an hour (the two captures with both have the lateral command first or on another host). 1 real false positive found on public data (impacket dcomexec, splunk-attack-data T1021.003) and fixed in 1.0.1: the lateral target was taken from the wrong regex group (the share "admin$", the verb of sc), so the loopback exclusion never matched, and the WMI provider host reading lsass at 0x1410 counted as credential theft. Known limit of that trust: it rests on a handful of captures with no benign non-attack source, so a credential read that really runs inside wmiprvse.exe from its system path at exactly 0x1410 would be missed (the public creddump run holds 19 such reads and it is not known whether they are background or part of the run). Production false-positive rate not measured.')
    attack_ids = ("T1003", "T1003.001", "T1003.002", "T1003.003", "T1021", "T1021.002", "T1021.006", "T1047", "T1569.002")
    required_sources = (SRC_PROCESS, SRC_PROCESS_ACCESS, SRC_FILES)
    event_types = frozenset({"process_start", "process_access", "file_create"})
    default_config: Mapping[str, Any] = {
        "enabled": True, "window_s": 3600, "critical_targets": 3,
        # system processes that legitimately read lsass memory (session manager, service control, CSRSS, logon); matched on the lower-case file name
        "trusted_lsass_readers": ["lsass.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "smss.exe", "msmpeng.exe", "mssense.exe", "senseir.exe", "vmtoolsd.exe"],
        "lsass_read_bit": 16,
        # system readers trusted ONLY from this exact full path with this exact GrantedAccess ("path@mask"): the WMI provider host queries process information at 0x1410, in real captures and in the public
        # impacket dcomexec data, in the course of ordinary WMI work. A tool called wmiprvse.exe from another folder, or the same binary with a wider mask, is still reported.
        # wsmprovhost.exe is NOT trusted: code run through PowerShell remoting lives inside it.
        "trusted_lsass_reader_masks": ["c:\\windows\\system32\\wbem\\wmiprvse.exe@0x1410", "c:\\windows\\syswow64\\wbem\\wmiprvse.exe@0x1410"]}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"},
        "window_s": {"type": "integer", "minimum": 60, "maximum": 86400, "description": "Seconds allowed between the credential event and the lateral movement"},
        "critical_targets": {"type": "integer", "minimum": 2, "maximum": 50, "description": "Different remote targets reached in the window that raise the severity to critical"},
        "trusted_lsass_readers": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200,
                                  "description": "File names (lower case) of processes allowed to read LSASS memory"},
        "lsass_read_bit": {"type": "integer", "minimum": 1, "maximum": 2097151, "description": "GrantedAccess bit that means 'can read the process memory' (PROCESS_VM_READ = 16)"},
        "trusted_lsass_reader_masks": {"type": "array", "items": {"type": "string", "pattern": "^[^@]+@0x[0-9a-fA-F]+$", "maxLength": 300}, "maxItems": 50,
                                       "description": "'full path@GrantedAccess' pairs (lower-case path, hex mask) allowed to read LSASS memory only with exactly that access"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        host = host_key(event)
        if host is None:
            return []
        w = int(config["window_s"])
        et = event.event_type
        if et == "process_access":
            target = basename(field_of(event, "target_image", "target_process"))
            src = basename(field_of(event, "source_image", "process_name"))
            mask = hex_mask(field_of(event, "granted_access"))
            full = str(field_of(event, "source_image", "process_name") or "").lower().replace("/", "\\")
            exact = {s.rsplit("@", 1)[0].lower() + "@" + hex(int(s.rsplit("@", 1)[1], 16)) for s in config["trusted_lsass_reader_masks"]}
            if (target == "lsass.exe" and mask is not None and mask & int(config["lsass_read_bit"]) and src not in set(config["trusted_lsass_readers"])
                    and f"{full}@{hex(mask)}" not in exact):
                state.append(f"cred:{host}", stamp(event, kind="lsass memory read", by=src, mask=hex(mask)), max_len=50, ttl_s=w)
            return []
        if et == "file_create":
            if _LSASS_DUMP_FILE.search(basename(field_of(event, "file_path"))):
                state.append(f"cred:{host}", stamp(event, kind="lsass dump file written", by=basename(field_of(event, "process_name"))), max_len=50, ttl_s=w)
            return []
        norm = norm_cmd(event)
        kind = credential_kind(norm)
        if kind:
            state.append(f"cred:{host}", stamp(event, kind=kind, by=norm.split(" ", 1)[0]), max_len=50, ttl_s=w)
        lat = lateral_target(norm, host)
        if lat is None:
            return []
        lkind, target = lat
        lateral = state.append(f"lat:{host}", stamp(event, kind=lkind, target=target, user=user_name(event)), max_len=100, ttl_s=w)
        now = epoch(event)
        creds = window(state.get(f"cred:{host}") or [], now, w)
        if not creds:
            return []
        lats = window(lateral, now, w)
        targets = sorted({x["target"] for x in lats})
        critical = len(targets) >= int(config["critical_targets"])
        level = "critical" if critical else "high"
        reported = state.get(f"reported:{host}")
        if reported == "critical" or reported == level:
            return []
        state.set(f"reported:{host}", level, ttl_s=w)
        ckinds = sorted({c["kind"] for c in creds})
        first = min(creds[0]["t"], lats[0]["t"])
        return [self.finding(
            severity=level, title=f"Credential theft followed by lateral movement from {host}",
            entity=EntityRef(kind="host", value=host), related=[EntityRef(kind="user", value=u) for u in sorted({x["user"] for x in lats if x.get("user")})[:5]],
            evidence=[c["id"] for c in creds[:10]] + [x["id"] for x in lats[:10]],
            threshold=Threshold(name="credential_event_then_lateral_event", limit=1, observed=len(lats), unit=f"lateral events within {w}s of a credential event"),
            explanation=(f"Host {host} showed credential theft ({'; '.join(ckinds)}) and then ran {len(lats)} lateral-movement command(s) ({', '.join(sorted({x['kind'] for x in lats}))}) "
                         f"against {len(targets)} remote target(s) ({', '.join(targets[:6])}) within {w} seconds. Each half is common in administration; taken together from one machine they match "
                         f"an intruder using stolen credentials to reach other machines."),
            first_seen=iso(first), last_seen=event.event_time, fingerprint_key="cred-then-lateral",
            details={"credential_events": ckinds, "lateral_kinds": sorted({x["kind"] for x in lats}), "targets": targets[:20], "window_s": w})]

