"""implant.injection_chain: a process opens ANOTHER process with rights to write its memory or start a thread in it, and then that target process talks to the network (or loads a module from a writable
path) within a short window.

Why the chain: opening a process with write/thread rights happens in debuggers, security tools and some installers. The injected code then has to DO something: call out to its operator (a network
connection by a process that normally does not, from the process that was just written to) or pull in a payload. Requiring both, for the same target process, within ``window_s``, is what separates
injection from the first step alone.

Stage 1 (Sysmon 10 process_access): the source did NOT create the target (a parent's full-access handle to the child it just started is the normal creation handle; the pairing uses Sysmon ProcessGuid and ParentProcessId from Sysmon 1), GrantedAccess has ``write_access_bits`` all set (default 0x2A = PROCESS_VM_OPERATION + PROCESS_VM_WRITE + PROCESS_CREATE_THREAD: allocate, write and start a thread, the classic injection; a handle that only writes, as the Task Scheduler/WMI host svchost.exe holds on jobs, is not enough), source and target are different processes, the source is not
one of ``trusted_sources`` (full paths, lower case).
Stage 2, same host, same target (matched by Sysmon ProcessGuid, else by image path), within ``window_s`` after stage 1: a network connection initiated by the target (not loopback; private destinations on
domain/admin ports do not count), OR an image load into the target of an UNSIGNED module (Sysmon 7 ``Signed`` false: the injected DLL) or one from ``writable_path_markers``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_IMAGE_LOAD,
    SRC_NETWORK,
    SRC_PROCESS,
    SRC_PROCESS_ACCESS,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    epoch,
    field_of,
    norm_path,
    stamp,
    window,
)
from triagepilot.detectors.common import REPEAT_AFTER_S_SCHEMA, hex_mask, host_key, is_private_ip, iso, once
from triagepilot_schemas import NormalizedEvent

TRUSTED_SOURCES = ["c:\\windows\\system32\\csrss.exe", "c:\\windows\\system32\\wininit.exe", "c:\\windows\\system32\\services.exe", "c:\\windows\\system32\\lsass.exe",
                   "c:\\windows\\system32\\smss.exe", "c:\\windows\\system32\\winlogon.exe",
                   "c:\\windows\\sysmon.exe", "c:\\windows\\sysmon64.exe",  # the Sysmon service itself, exact install path: it opens full-access handles to processes as part of watching them (added after the public Splunk attack_data lateral-movement file showed it, 2026-11-08)
                   "c:\\windows\\system32\\conhost.exe"]  # the console host holds a full-access handle to every process attached to its console (added after DEV showed it: disclosed in docs/audit/detectors_proof.txt)
# folders installers do not load code from (appdata/programdata are used by ordinary per-user installs: a Python or Teams under appdata loading its own DLLs is not a payload)
WRITABLE = ["\\users\\public\\", "\\temp\\", "\\windows\\tasks\\", "\\perflogs\\"]
# private destinations on domain / admin service ports are infrastructure traffic (RPC, SMB, LDAP, Kerberos, DNS, RDP), not an implant calling home
INFRA_PORTS = [53, 88, 123, 135, 137, 138, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5355]


class InjectionChain(Detector):
    id = "implant.injection_chain"
    category = "implant"
    title = "Process injection followed by network activity"
    description = ("One process opens another with write or thread-creation rights, and then that same target process calls out to the network or loads a module from a user-writable path "
                   "within minutes: code injected into a host process that now talks to its operator.")
    version = "1.0.2"
    proof_state = "proven_real_data"
    proof_note = ('Precision 4/7 on DEV: 7 findings on 7 captures among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding) = 4 real injections (Empire dll injection and psinject, mavinject, EVTX unmanaged PowerShell inject), 2 unconfirmed (svchost targets that then call out), 1 false (a launch handle where the capture has no Sysmon 1). Needs Sysmon process-creation events for the creation pairing. Second source of real data, never used to build it (public Splunk attack_data Sysmon files, 20 files): 1 finding, FALSE by role, fixed in 1.0.2: the Sysmon service itself (c:\\windows\\sysmon64.exe) opening a full-access handle to rundll32.exe before rundll32 called out; the Sysmon binary is now a trusted source by exact path. Precision on all real data is therefore 4/8 before that fix. Production false-positive rate not measured.')
    attack_ids = ("T1055", "T1055.001", "T1055.012", "T1071")
    required_sources = (SRC_PROCESS_ACCESS, SRC_NETWORK, SRC_IMAGE_LOAD, SRC_PROCESS)
    event_types = frozenset({"process_access", "network_conn", "image_load", "process_start"})
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 86400, "window_s": 300, "write_access_bits": 0x2A, "creation_grace_s": 120, "birth_window_s": 2, "infrastructure_ports": INFRA_PORTS, "trusted_sources": TRUSTED_SOURCES, "writable_path_markers": WRITABLE}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA,
        "window_s": {"type": "integer", "minimum": 10, "maximum": 3600, "description": "Seconds between the process access and the network connection or module load"},
        "write_access_bits": {"type": "integer", "minimum": 1, "maximum": 2097151, "description": "GrantedAccess bits that must all be set (PROCESS_VM_OPERATION 0x8 + PROCESS_VM_WRITE 0x20 + PROCESS_CREATE_THREAD 0x2 = 42: the classic CreateRemoteThread injection)"},
        "creation_grace_s": {"type": "integer", "minimum": 1, "maximum": 3600, "description": "How long after a process starts its parent's handle to it is treated as the creation handle (seconds)"},
        "birth_window_s": {"type": "integer", "minimum": 0, "maximum": 60, "description": "A handle to a process opened within this many seconds of its creation, by any source, is a launch-time handle (shell, service control, compatibility), not an injection"},
        "infrastructure_ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "maxItems": 200, "description": "Destination ports of domain/admin services; private destinations on these ports do not count as the target calling out"},
        "trusted_sources": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 300}, "maxItems": 200, "description": "Lower-case full paths of source processes that are never reported"},
        "writable_path_markers": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Lower-case path fragments treated as user-writable"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        host = host_key(event)
        if host is None:
            return []
        w = int(config["window_s"])
        et = event.event_type
        if et == "process_start":
            # remember who created each process (Sysmon 1): a parent holding a full-access handle to the child it JUST created is how every process starts, not injection
            guid = str(field_of(event, "process_guid") or "").lower()
            if guid:
                ts = epoch(event)
                state.set(f"born:{host}:{guid}", {"ppid": str(field_of(event, "parent_pid") or ""), "t": ts}, ttl_s=int(config["creation_grace_s"]))
                # a launch-time handle can be recorded a few milliseconds BEFORE the process-start event of the same moment: drop such pending accesses to this process
                pending = state.get(f"acc:{host}")
                if pending:
                    bw = float(config["birth_window_s"])
                    keep = [a for a in pending if not (a["guid"] == guid and abs(a["t"] - ts) <= bw)]
                    if len(keep) != len(pending):
                        state.set(f"acc:{host}", keep, ttl_s=w)
            return []
        if et == "process_access":
            src = norm_path(field_of(event, "source_image", "process_name"))
            tgt = norm_path(field_of(event, "target_image", "target_process"))
            mask = hex_mask(field_of(event, "granted_access"))
            bits = int(config["write_access_bits"])
            if not src or not tgt or src == tgt or mask is None or (mask & bits) != bits or src in set(config["trusted_sources"]):
                return []
            tgt_guid = str(field_of(event, "target_process_guid") or "").lower()
            born = state.get(f"born:{host}:{tgt_guid}") if tgt_guid else None
            if born and born["ppid"] and born["ppid"] == str(field_of(event, "source_pid") or ""):
                return []  # the source created this target moments ago: the creation handle, not an injection
            if born and abs(epoch(event) - born["t"]) <= float(config["birth_window_s"]):
                return []  # opened at the moment the process was created, by something other than its parent (shell, service control, compatibility service): a launch handle
            state.append(f"acc:{host}", stamp(event, src=src, tgt=tgt, guid=str(field_of(event, "target_process_guid") or "").lower(), mask=hex(mask)), max_len=200, ttl_s=w)
            return []
        accesses = state.get(f"acc:{host}")
        if not accesses:
            return []
        proc = norm_path(field_of(event, "process_name"))
        image = ""
        guid = str(field_of(event, "process_guid") or "").lower()
        now = epoch(event)
        if et == "network_conn":
            dest = field_of(event, "dest_ip", "dst_ip")
            if field_of(event, "initiated") is False or dest is None or str(dest) in ("::1", "127.0.0.1"):
                return []
            port = field_of(event, "dest_port")
            if is_private_ip(dest) and (str(dest).lower().startswith("fe80:") or (port is not None and int(port) in set(config["infrastructure_ports"]))):
                return []
            stage2 = f"connected to {dest}:{port}"
            related = [EntityRef(kind="ip", value=str(dest))]
            private = is_private_ip(dest)
        elif et == "image_load":
            image = norm_path(field_of(event, "image_loaded"))
            unsigned = field_of(event, "signed") is False
            if not unsigned and not any(m in image for m in config["writable_path_markers"]):
                return []
            stage2 = f"loaded {'the unsigned module ' if unsigned else ''}{image}{'' if unsigned else ' from a writable path'}"
            related, private = [], None
        else:
            return []
        for a in window(accesses, now, w):
            if image and image == a["tgt"]:
                continue  # the target loading its own executable is not an injected module
            if (a["guid"] and a["guid"] == guid) or (not a["guid"] and a["tgt"] == proc) or (not guid and a["tgt"] == proc):
                key = f"{a['src']}->{a['tgt']}"
                if not once(state, f"seen:{host}:{key}", int(config["repeat_after_s"])):
                    continue
                s, t = a["src"].rsplit("\\", 1)[-1], a["tgt"].rsplit("\\", 1)[-1]
                return [self.finding(
                    severity="high", title=f"{s} injected into {t} on {host}, which then {'called out' if et == 'network_conn' else 'loaded a payload'}",
                    entity=EntityRef(kind="host", value=host), related=[EntityRef(kind="process", value=a["src"]), EntityRef(kind="process", value=a["tgt"])] + related,
                    evidence=[a["id"], event.id],
                    threshold=Threshold(name="access_then_activity", limit=w, observed=round(now - a["t"], 1), unit="seconds between the process access and the target's activity"),
                    explanation=(f"On host {host}, {a['src']} opened {a['tgt']} with rights to write its memory (GrantedAccess {a['mask']}), and {round(now - a['t'])} seconds later "
                                 f"{a['tgt']} {stage2}. Writing into another process and then having it act is how injected code runs and reaches its operator. "
                                 f"The window is {w} seconds."),
                    first_seen=iso(a["t"]), last_seen=event.event_time, fingerprint_key=key,
                    details={"source": a["src"], "target": a["tgt"], "granted_access": a["mask"], "stage2": stage2, "destination_private": private})]
        return []
