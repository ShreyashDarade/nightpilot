"""implant.c2_pipe: a process creates or connects to a named pipe whose NAME is a known command-and-control default.

Implants talk to each other and to injected payloads over named pipes, and many ship with fixed or pattern-built pipe names (Cobalt Strike's SMB beacon ``\\MSSE-<n>-server``, ``\\msagent_<hex>``,
``\\postex_<hex>``, ``\\status_<hex>``, the Chrome-spoof ``\\mojo.5688.8052.<n>``, Covenant's ``\\gruntsvc``, and so on). The name lists below are taken from the SigmaHQ rules of the same release the product
ships (pipe_created_hktl_cobaltstrike.yml, pipe_created_hktl_cobaltstrike_re.yml, pipe_created_hktl_cobaltstrike_susp_pipe_pattern.yml, pipe_created_susp_malicious_namedpipes.yml), which cite the
original research; ``patterns`` are regular expressions (searched, case-insensitive) and ``exact_names`` are whole-name matches. Genuine Windows pipes with similar names (``\\wkssvc``, ``\\ntsvcs``,
``\\spoolss``, ``\\scerpc``, ``\\MsFteWds``) do NOT match, because the malleable-profile variants add a hex suffix the real names never have.

Sysmon 17 (created) and 18 (connected) both count. One finding per (host, pipe name) per day of event time.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_PIPES,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    basename,
    field_of,
)
from triagepilot.detectors.common import REPEAT_AFTER_S_SCHEMA, host_key, once
from triagepilot_schemas import NormalizedEvent

PATTERNS = [
    r"\\MSSE-\d+-server$", r"\\msagent_[0-9a-f]{2}", r"\\postex_[0-9a-f]{4}", r"\\postex_ssh_[0-9a-f]{4}", r"\\status_[0-9a-f]{2}",
    r"\\mojo\.5688\.8052\.(?:183894939787088877|35780273329370473)[0-9a-f]{0,2}", r"\\wkssvc_?[0-9a-f]{2}$", r"\\ntsvcs_?[0-9a-f]{2}$", r"\\DserNamePipe[0-9a-f]{2}", r"\\SearchTextHarvester[0-9a-f]{2}",
    r"\\mypipe-(?:f|h)[0-9a-f]{2}", r"\\windows\.update\.manager[0-9a-f]{2,3}", r"\\scerpc_?[0-9a-f]{2}$", r"\\PGMessagePipe[0-9a-f]{2}", r"\\MsFteWds[0-9a-f]{2}", r"\\f4c3[0-9a-f]{2}",
    r"\\fullduplex_[0-9a-f]{2}", r"\\msrpc_[0-9a-f]{4}", r"\\win\\msrpc_[0-9a-f]{2}", r"\\f53f[0-9a-f]{2}$", r"\\rpc_[0-9a-f]{2}$", r"\\spoolss_[0-9a-f]{2}", r"\\Winsock2\\CatalogChangeListener-[0-9a-f]{3}-0,",
    r"^\\Posh",
]
EXACT_NAMES = [
    "\\46a676ab7f179e511e30dd2dc41bd388", "\\583da945-62af-10e8-4902-a8f205c72b2e", "\\6e7645c4-32c5-4fe3-aabf-e94c2f4370e7", "\\9f81f59bc58452127884ce513865ed20", "\\adschemerpc", "\\ahexec",
    "\\AnonymousPipe", "\\bc31a7", "\\bc367", "\\bizkaz", "\\csexecsvc", "\\dce_3d", "\\e710f28d59aa529d6792ca6ff0ca1b34", "\\gruntsvc", "\\isapi_dg", "\\isapi_dg2", "\\isapi_http",
    "\\jaccdpqnvbrrxlaf", "\\lsassw", "\\NamePipe_MoreWindows", "\\pcheap_reuse", "\\rpchlp_3", "\\sdlrpc", "\\demoagent_11", "\\demoagent_22",
]


class C2Pipe(Detector):
    id = "implant.c2_pipe"
    category = "implant"
    title = "Command-and-control named pipe"
    description = ("A process creates or connects to a named pipe whose name matches the defaults of well-known attack frameworks (Cobalt Strike, Covenant, PsExec-style tools): "
                   "the channel used between injected payloads and implants.")
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ('n=2 captures: 4 findings, all 4 true (precision 4/4 on DEV): Cobalt Strike \\MSSE-1337-server, \\msagent_fedac123, \\postex_ssh_fedac123 and an EVTX remshell-over-named-pipe \\46a676ab... 0 other findings among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding), where the benign pipes (srvsvc, wkssvc, lsass, MsFteWds, PSHost) do not match. Production false-positive rate not measured.')
    attack_ids = ("T1055", "T1559", "T1570", "T1021.002")
    required_sources = (SRC_PIPES,)
    event_types = frozenset({"pipe_created"})
    default_config: Mapping[str, Any] = {"enabled": True, "repeat_after_s": 86400, "patterns": PATTERNS, "exact_names": EXACT_NAMES}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"}, "repeat_after_s": REPEAT_AFTER_S_SCHEMA,
        "patterns": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200,
                     "description": "Regular expressions (searched, case-insensitive) matched against the pipe name, which starts with a backslash"},
        "exact_names": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Whole pipe names (case-insensitive)"}}}

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type != "pipe_created":
            return []
        name = str(field_of(event, "pipe_name") or "")
        host = host_key(event)
        if not name or host is None or name.startswith("<"):
            return []
        low = name.lower()
        matched = next((f"exact name {x}" for x in config["exact_names"] if x.lower() == low), None)
        if matched is None:
            matched = next((f"pattern {p}" for p in config["patterns"] if re.search(p, name, re.IGNORECASE)), None)
        if matched is None or not once(state, f"seen:{host}:{low}", int(config["repeat_after_s"])):
            return []
        proc = basename(field_of(event, "process_name")) or "unknown process"
        action = "connected to" if field_of(event, "pipe_event") == "connected" else "created"
        return [self.finding(
            severity="high", title=f"Known C2 named pipe {name} on {host}", entity=EntityRef(kind="host", value=host),
            related=[EntityRef(kind="process", value=str(field_of(event, "process_name") or proc))], evidence=[event.id],
            threshold=Threshold(name="presence", limit=1, observed=1, unit="known malicious pipe name"),
            explanation=(f"On host {host}, {proc} {action} the named pipe {name}. That name matches {matched}, a default used by attack frameworks to link an implant to injected "
                         f"code or to other machines. Ordinary Windows pipes with similar names do not carry this suffix."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=low, details={"pipe": name, "process": proc, "matched": matched, "pipe_event": field_of(event, "pipe_event")})]
