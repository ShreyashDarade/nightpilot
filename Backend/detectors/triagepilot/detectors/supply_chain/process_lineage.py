"""Supply-chain detector: a DEVELOPER TOOL (git, node/npm/npx/yarn/pnpm, python/pip/uv, msbuild/dotnet, make, cargo, go) whose process tree starts something that a build never needs.

What it watches, and why each is worth an analyst's time:

* a script host, download tool or living-off-the-land binary started by a developer tool, or by anything that tool started (the lineage is followed through the process ids the sensor
  reports, for ``descendant_ttl_s``): ``curl``, ``wget``, ``bitsadmin``, ``certutil``, ``mshta``, ``wscript``, ``cscript``, ``rundll32``, ``regsvr32``, ``msiexec``, ``schtasks``... This is how a
  malicious ``postinstall`` script, build target or ``setup.py`` takes over a developer's machine: the package manager is the parent.
* a shell or PowerShell under a developer tool whose COMMAND LINE downloads and runs something, or is encoded (``powershell -enc ...``, ``iwr ... | iex``, ``curl ... | sh``). A plain shell under a
  build tool is NOT reported by default: ``npm run`` starts ``cmd.exe /d /s /c`` for every script and MSBuild writes a temporary ``tmp<hex>.exec.cmd`` for every ``Exec``; flagging those would drown the
  signal (``report_plain_shells`` turns them on at informational severity).
* a developer tool that opens an outbound connection it has no reason to: build tools that never need the network (``msbuild``, ``make``) to any external address; any other developer tool to a HOST
  NAME (when the sensor reports one) that is not on the package / source-control allow-list (``network_allow_suffixes``). Connections by IP only are not reported for tools that normally fetch.

Deterministic and pure (see ``triagepilot.detectors.base``): the lineage lives in the bound state, keyed by host and process id, with a time-to-live measured in event time. Needs process-creation telemetry
(Sysmon 1 / Security 4688 with the parent image) and, for the network rule, Sysmon 3.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_NETWORK,
    SRC_PROCESS,
    Detector,
    EntityRef,
    Finding,
    NormalizedEvent,
    StateStore,
    Threshold,
    basename,
    field_of,
    host_of,
    stamp,
    user_of,
)

_DEFAULT_DEV_TOOLS = ("git.exe", "git", "git-remote-https.exe", "git-remote-http.exe", "node.exe", "node", "npm.cmd", "npm", "npx.cmd", "npx", "yarn.cmd", "yarn", "pnpm.cmd", "pnpm",
                      "python.exe", "pythonw.exe", "python3.exe", "python", "python3", "pip.exe", "pip3.exe", "pip", "pip3", "uv.exe", "uv", "msbuild.exe", "dotnet.exe", "dotnet",
                      "make.exe", "make", "mingw32-make.exe", "cargo.exe", "cargo", "go.exe", "go")
_DEFAULT_NO_NETWORK_TOOLS = ("msbuild.exe", "make.exe", "mingw32-make.exe", "make")
_DEFAULT_SUSPECT_BINARIES = ("curl.exe", "curl", "wget.exe", "wget", "bitsadmin.exe", "certutil.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
                             "schtasks.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "odbcconf.exe", "forfiles.exe", "wmic.exe", "nc.exe", "ncat.exe", "netcat", "nc")
_DEFAULT_ALLOW = ("github.com", "githubusercontent.com", "githubassets.com", "gitlab.com", "bitbucket.org", "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org",
                  "crates.io", "rust-lang.org", "golang.org", "go.dev", "nuget.org", "microsoft.com", "visualstudio.com", "azureedge.net", "dot.net", "windows.net")
SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "wsl.exe", "bash", "sh", "zsh", "dash", "powershell", "pwsh"})

# the content that makes a shell under a developer tool a finding
_ENCODED = re.compile(r"(?i)\bpowershell(?:\.exe)?\b.{0,200}?\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")
_FETCH_EXEC = re.compile(r"(?i)(?:\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\biex\b|invoke-expression|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|"
                         r"start-bitstransfer|bitsadmin(?:\.exe)?\s+/transfer|certutil(?:\.exe)?\s[^\n]{0,200}-(?:urlcache|verifyctl)|\bcurl(?:\.exe)?\s[^\n]{0,300}https?://|\bwget\s[^\n]{0,300}https?://|"
                         r"frombase64string|\bmshta\b|regsvr32[^\n]{0,100}/i:https?://)")
_MSBUILD_WRAPPER = re.compile(r"(?i)\\tmp[0-9a-f]{20,}\.exec\.cmd\b")  # MSBuild's own temporary wrapper for an <Exec>: not content, the content is what it runs
_PLAIN = "plain_shell"

_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return True  # unknown text: never call it external
    return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified


class ProcessLineage(Detector):
    id = "supply_chain.process_lineage"
    category = "supply_chain"
    title = "Developer tool starts something a build never needs"
    description = ("A developer tool (git, npm/node, pip/python, msbuild/dotnet, make, cargo, go), or a process one of them started, launches a download tool, a script host or living-off-the-land "
                   "binary, a shell with a download-and-run or encoded command, or an outbound connection to an unexpected host. This is how a malicious install script, build target or "
                   "cloned project executes on a developer's machine.")
    version = "1.0.0"
    attack_ids = ("T1195.002", "T1059", "T1105", "T1127.001", "T1218")
    required_sources = (SRC_PROCESS, SRC_NETWORK)
    event_types = frozenset({"process_start", "network_conn"})
    default_config: Mapping[str, Any] = {
        "enabled": True, "dev_tools": list(_DEFAULT_DEV_TOOLS), "suspect_binaries": list(_DEFAULT_SUSPECT_BINARIES), "no_network_tools": list(_DEFAULT_NO_NETWORK_TOOLS),
        "network_allow_suffixes": list(_DEFAULT_ALLOW), "descendant_ttl_s": 3600, "max_depth": 6, "report_plain_shells": False, "report_network": True,
    }
    config_schema: Mapping[str, Any] = {
        "type": "object", "additionalProperties": False,
        "properties": {
            "enabled": {"type": "boolean"},
            "dev_tools": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 80}, "maxItems": 200},
            "suspect_binaries": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 80}, "maxItems": 200},
            "no_network_tools": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 80}, "maxItems": 100},
            "network_allow_suffixes": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 120}, "maxItems": 500},
            "descendant_ttl_s": {"type": "integer", "minimum": 60, "maximum": 86400},
            "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            "report_plain_shells": {"type": "boolean"},
            "report_network": {"type": "boolean"},
        },
    }
    proof_state = "proven_real_data"
    proof_note = ("n=6 captures: 19 findings, 19 true (precision 19/19 on non-TEST real captures from otrf-mordor-atomic and EVTX-ATTACK-SAMPLES; 18 distinct executions: one MSBuild-to-PowerShell execution is recorded by both Sysmon 1 and Security 4688 and raises a finding from each; the replay counts every finding, the API's 15-minute repeat window stores fewer): MSBuild launching encoded PowerShell (2 critical, "
                  "empire_msbuild), a python.exe chain starting rundll32 (7) and mshta (1), wmic WMI-subscription persistence (6) and schtasks create/run/delete (3); 0 false positives among the 378 "
                  "distinct captures / 15,152 process and network events it was run on (otrf-mordor, otrf-mordor-atomic, EVTX-ATTACK-SAMPLES, APT3; two recordings that are published twice as byte-identical files are counted once); not run on a TEST capture. Limitations: the python.exe parent in "
                  "the EVTX captures is the test authors' harness, not a malicious package (the process pattern is real, the supply-chain framing is not); needs Sysmon 1 for parent and process names (Security "
                  "4688 events carry command_line only); no capture holds git, npm or pip activity or a developer-tool network connection, so those paths and the network rule are not proven; plain shells "
                  "under build tools are quiet by design and python-started UAC-bypass binaries are not flagged (52 developer-tool process starts, 18 findings). Production false-positive rate not measured.")

    # ------------------------------------------------------------------------------------------------------------------ evaluate
    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type == "process_start":
            return self._process(event, state, config)
        if event.event_type == "network_conn" and config.get("report_network", True):
            return self._network(event, config)
        return []

    def _process(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        dev = {t.lower() for t in config["dev_tools"]}
        child_path = field_of(event, "process_name")
        child = basename(child_path)
        parent = basename(field_of(event, "parent_process"))
        host = host_of(event) or "unknown-host"
        pid, ppid = field_of(event, "pid"), field_of(event, "parent_pid")
        cmd = str(field_of(event, "command_line") or "")
        if not child:
            return []
        # the lineage: the parent is a developer tool, or a process we already saw under one
        root, depth, chain = None, 0, []
        if parent in dev:
            root, depth, chain = parent, 1, [{"image": parent, "pid": ppid}]
        elif ppid is not None:
            up = state.get(f"lin:{host}:{ppid}")
            if up and up.get("depth", 0) < int(config["max_depth"]):
                root, depth, chain = up["root"], up["depth"] + 1, up["chain"]
        if root is None:
            return []
        chain = [*chain, {"image": child, "pid": pid, "id": event.id}][-8:]
        if pid is not None:
            state.set(f"lin:{host}:{pid}", {"root": root, "depth": depth, "chain": chain}, ttl_s=int(config["descendant_ttl_s"]))
        level, why = self._classify(child, cmd, config)
        if level is None:
            return []
        if level == _PLAIN:
            if not config.get("report_plain_shells"):
                return []
            severity, why = "informational", "a shell started under a developer tool (normal for build scripts; reported because report_plain_shells is on)"
        else:
            severity = level
        direct = depth == 1
        via = "directly" if direct else f"through {depth - 1} intermediate process(es)"
        exp = (f"{root} started {child} {via} on {host}: {why}. Developer tools run install scripts and build steps automatically, so a download tool, script host or encoded command "
               f"launched from one is how a malicious package or project takes over a developer machine. Command line: {cmd[:300] or '(not recorded)'}")
        user = user_of(event)
        related = [EntityRef(kind="process", value=str(child_path or child))] + ([EntityRef(kind="user", value=user)] if user else [])
        return [self.finding(
            severity=severity, title=f"{root} started {child}", entity=EntityRef(kind="host", value=host), related=related, evidence=[c["id"] for c in chain if c.get("id")] or [event.id],
            threshold=Threshold(name="suspicious_child_of_developer_tool", limit=1, observed=_SEV[severity] + 1, unit="severity rank"), explanation=exp,
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=f"{root}>{child}", attack_ids=self._attack(root, child, cmd, why),
            details={"developer_tool": root, "child": child, "command_line": cmd[:500], "parent_command_line": str(field_of(event, "parent_command_line") or "")[:300],
                     "depth": depth, "chain": [c["image"] for c in chain], "stamp": stamp(event)},
        )]

    def _classify(self, child: str, cmd: str, config: Mapping[str, Any]) -> tuple[str | None, str]:
        """(severity | _PLAIN | None, plain-language reason) for a process started in a developer tool's tree."""
        if _ENCODED.search(cmd):
            return "critical", "its command line is an encoded PowerShell command"
        if re.search(r"(?i)\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", cmd) or re.search(r"(?i)(?:iwr|invoke-webrequest|downloadstring)[^\n]{0,300}(?:\biex\b|invoke-expression)", cmd):
            return "critical", "its command line downloads a script and runs it in one step"
        suspects = {s.lower() for s in config["suspect_binaries"]}
        if child in SHELLS:
            if _MSBUILD_WRAPPER.search(cmd):
                return _PLAIN, "MSBuild's temporary wrapper for an Exec task"
            if _FETCH_EXEC.search(cmd):
                return "high", "its command line fetches content from the network or runs a download cradle"
            return _PLAIN, "a shell"
        if child in suspects:
            if _FETCH_EXEC.search(cmd) or re.search(r"https?://", cmd, re.I):
                return "high", f"{child} is a download / proxy-execution tool and its command line names a remote location"
            return "medium", f"{child} is a download / script-host / proxy-execution binary that a build normally does not need"
        if child in {"powershell.exe", "pwsh.exe"} and _FETCH_EXEC.search(cmd):
            return "high", "PowerShell with a download cradle"
        return None, ""

    @staticmethod
    def _attack(root: str, child: str, cmd: str, why: str) -> list[str]:
        ids = ["T1195.002"]
        if child in SHELLS or "PowerShell" in why:
            ids.append("T1059.001" if "powershell" in child or "PowerShell" in why else "T1059")
        if "download" in why or "fetch" in why or "remote location" in why:
            ids.append("T1105")
        if child in {"rundll32.exe", "regsvr32.exe", "mshta.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "odbcconf.exe"}:
            ids.append("T1218")
        if root == "msbuild.exe":
            ids.append("T1127.001")  # MSBuild as a trusted developer utility that proxies execution
        return list(dict.fromkeys(ids))

    def _network(self, event: NormalizedEvent, config: Mapping[str, Any]) -> list[Finding]:
        proc_path = field_of(event, "process_name", "source_image")
        proc = basename(proc_path)
        dev = {t.lower() for t in config["dev_tools"]}
        if proc not in dev:
            return []
        dest_ip = str(field_of(event, "dest_ip", "dst_ip") or "")
        dest_host = str(field_of(event, "dest_host", "dest_hostname") or "").lower().rstrip(".")
        if not dest_ip or _private(dest_ip):
            return []
        never = proc in {t.lower() for t in config["no_network_tools"]}
        if dest_host:
            allowed = any(dest_host == s or dest_host.endswith("." + s) for s in (a.lower() for a in config["network_allow_suffixes"]))
            if allowed:
                return []
            severity, why = ("medium", "to a host that is not a package or source-control host") if not never else ("high", "although a build tool of this kind has no reason to use the network")
        elif never:
            severity, why = "medium", "although a build tool of this kind has no reason to use the network"
        else:
            return []  # only an address: git / npm / pip legitimately fetch, and an IP alone does not tell a package host from another
        host = host_of(event) or "unknown-host"
        port = field_of(event, "dest_port", "dst_port")
        target = dest_host or dest_ip
        exp = (f"{proc} on {host} opened an outbound connection to {target}{f':{port}' if port else ''} {why}. A developer tool talking to an unexpected host during an install "
               "or build can be a malicious script reporting in or fetching a second stage.")
        return [self.finding(
            severity=severity, title=f"{proc} connected to {target}", entity=EntityRef(kind="host", value=host),
            related=[EntityRef(kind="process", value=str(proc_path or proc)), EntityRef(kind="ip", value=dest_ip)] + ([EntityRef(kind="domain", value=dest_host)] if dest_host else []),
            evidence=[event.id], threshold=Threshold(name="developer_tool_outbound_connection", limit="allow-listed hosts only", observed=target), explanation=exp,
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=f"net:{proc}>{target}", attack_ids=["T1195.002", "T1071.001"],
            details={"developer_tool": proc, "destination_ip": dest_ip, "destination_host": dest_host, "port": port},
        )]
