"""implant.persistence: something sets itself up to survive a reboot, in a way that points at a script interpreter, an encoded command, a download, or a user-writable path.

Mechanisms watched (each produces one finding per host and target per day of event time):
  autostart registry   a Run / RunOnce / Policies\\Explorer\\Run value, an Image File Execution Options ``Debugger``, ``AppInit_DLLs``, a non-default Winlogon ``Userinit`` / ``Shell``, a user logon script
                       (``Environment\\UserInitMprLogonScript``), or a per-user COM server (``Software\\Classes\\CLSID\\{..}\\InprocServer32``) pointing at a writable path.
  startup folder       a file written to a Start Menu\\Programs\\Startup folder by a process that is not Explorer or an installer.
  scheduled task       ``schtasks /create`` (or Register-ScheduledTask) whose action is an interpreter, encoded, downloaded, or in a writable path.
  service              ``sc create|config binPath=`` whose command is an interpreter or in a writable path.
  WMI subscription     a command that creates an __EventFilter / CommandLineEventConsumer / ActiveScriptEventConsumer / __FilterToConsumerBinding.
  BITS job             ``bitsadmin /create ... /setnotifycmdline`` (a job that runs a command when it finishes).

Why not every autostart: installers add Run keys all day. A finding needs the autostart to point at something an installer does not use: an interpreter, an encoded command, a URL, or a writable folder written
by a program that itself runs from a writable folder or is an interpreter. Severity: high for interpreter+encoded/URL, IFEO/AppInit/Winlogon tampering, WMI subscriptions and non-.lnk startup files;
medium otherwise.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_FILES,
    SRC_PROCESS,
    SRC_REGISTRY,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    basename,
    field_of,
    norm_path,
)
from triagepilot.detectors.common import host_key, norm_cmd, once, user_name
from triagepilot_schemas import NormalizedEvent

# folders an installer does not use: a persistence entry that points here is suspicious by itself
# (per-user installer folders appdata and programdata are NOT here: see INSTALL_PATHS)
WRITABLE = ["\\users\\public\\", "\\temp\\", "\\windows\\tasks\\", "\\perflogs\\", "\\$recycle.bin\\", "\\windows\\debug\\"]
# folders legitimate per-user installers DO use (Teams, OneDrive, browser updaters): suspicious only when the program is NAMED LIKE A WINDOWS SYSTEM BINARY (masquerading)
INSTALL_PATHS = ["\\appdata\\", "\\programdata\\"]
MASQUERADE = ["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "explorer.exe", "winlogon.exe", "smss.exe", "spoolsv.exe", "taskhost.exe", "taskhostw.exe", "wininit.exe", "dwm.exe", "conhost.exe"]
INTERPRETERS = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "certutil.exe", "bitsadmin.exe"]
TRUSTED_WRITERS = ["explorer.exe", "msiexec.exe", "trustedinstaller.exe", "tiworker.exe", "setup.exe", "dism.exe"]

_INTERP_RX = re.compile(r"\b(powershell|pwsh|cmd(\.exe)?\s+/[ck]|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin)\b")
_ENCODED_RX = re.compile(r"-enc(odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|https?://|-w(indowstyle)?\s+hidden")
_RUN_KEY = re.compile(r"\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\(run|runonce|runservices|runservicesonce|policies\\explorer\\run)\\[^\\]+$")
_IFEO = re.compile(r"\\image file execution options\\[^\\]+\\debugger$")
_APPINIT = re.compile(r"\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls$")
_WINLOGON = re.compile(r"\\microsoft\\windows nt\\currentversion\\winlogon\\(userinit|shell)$")
_LOGON_SCRIPT = re.compile(r"\\environment\\userinitmprlogonscript$")
_COM = re.compile(r"\\software\\classes\\clsid\\\{[^}]+\}\\(inprocserver32|localserver32)\\(\(default\))?$")
_STARTUP_DIR = re.compile(r"\\start menu\\programs\\startup\\[^\\]+$")
_AUTO_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".ps1", ".wsf", ".jar", ".lnk"}
_SCHTASKS = re.compile(r"^schtasks\b.*\s/create\b")
_TR = re.compile(r"\s/tr\s+(\"(?:[^\"\\]|\\.)*\"|\S+)")
_SC = re.compile(r"^sc\s+(\\\\\S+\s+)?(create|config)\b.*binpath=\s*(.*)")
_REG_ADD_RUN = re.compile(r"^reg\s+add\b.*\\(run|runonce)\b.*\s/d\s+(\"(?:[^\"\\]|\\.)*\"|\S+)")
_WMI = re.compile(r"__eventfilter|commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding")
_WMI_REMOVE = re.compile(r"\s(delete|remove)(\s|$)|remove-wmiobject|remove-ciminstance")
_WMI_NAME = re.compile(r'name="([^"]+)"')
_REG_TASK = re.compile(r"(register-scheduledtask|new-scheduledtaskaction)\b(.*)")
_BITS = re.compile(r"^bitsadmin\b.*\s/setnotifycmdline\s+\S+\s+(.*)")


def suspicious(value: str, cfg: Mapping[str, Any]) -> tuple[bool, bool, str]:
    """(suspicious, strong, why) for a command/path an autostart points at: strong = interpreter AND (encoded/URL/hidden)."""
    v = value.lower().replace("\\\\", "\\")
    interpreters, writable = list(cfg["interpreters"]), list(cfg["writable_path_markers"])
    interp = bool(_INTERP_RX.search(v)) or any(i in v for i in interpreters)
    enc = bool(_ENCODED_RX.search(v))
    wr = next((m for m in writable if m in v), "")
    if interp and enc:
        return True, True, "an interpreter running an encoded, hidden or downloaded command"
    if interp:
        return True, False, "a script interpreter or proxy binary"
    if enc:
        return True, False, "an encoded, hidden or downloaded command"
    if wr:
        return True, False, f"a path installers do not use ({wr.strip(chr(92))})"
    where = next((m for m in cfg["install_path_markers"] if m in v), "")
    name = next((n for n in cfg["masquerade_names"] if basename(v.strip().strip('"').split(" ")[0]) == n or v.rstrip('" ').endswith(chr(92) + n)), "")
    if where and name:
        return True, False, f"a program named like the Windows binary {name} in a per-user folder ({where.strip(chr(92))})"
    return False, False, ""


class Persistence(Detector):
    id = "implant.persistence"
    category = "implant"
    title = "Persistence installed"
    description = ("A program sets itself up to survive a reboot in an unusual way: a Run key, startup-folder file, scheduled task, service, WMI subscription or BITS job that points at a "
                   "script interpreter, an encoded command, a download or a user-writable path.")
    version = "1.0.1"
    proof_state = "proven_real_data"
    proof_note = ('n=21 captures: 35 findings, all 35 true (precision 35/35 on DEV): IFEO, AppInit_DLLs, Winlogon, Run keys, startup folder, scheduled tasks, services, WMI, BITS. 0 false positives among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding) after two design corrections (a per-user app autostart; WMI cleanup commands). Repeat window (1.0.1): the same entry on the same host is reported once per repeat_after_s of event time (default 24 h, configurable 60 s to 30 days; was a fixed 24 h); the same real capture replayed again inside that window is silent by design. Production false-positive rate not measured.')
    attack_ids = ("T1547.001", "T1547.009", "T1053.005", "T1543.003", "T1546.003", "T1546.012", "T1546.015", "T1197")
    required_sources = (SRC_REGISTRY, SRC_FILES, SRC_PROCESS)
    event_types = frozenset({"registry_set", "file_create", "process_start"})
    default_config: Mapping[str, Any] = {"enabled": True, "writable_path_markers": WRITABLE, "install_path_markers": INSTALL_PATHS, "masquerade_names": MASQUERADE, "interpreters": INTERPRETERS,
                                         "trusted_writers": TRUSTED_WRITERS, "repeat_after_s": 86400}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"},
        "writable_path_markers": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Lower-case path fragments installers do not use: a persistence entry pointing here is suspicious by itself"},
        "install_path_markers": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Per-user installer folders: suspicious only for a program named like a Windows system binary"},
        "masquerade_names": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Windows system binary names that must not run from a per-user folder (lower-case)"},
        "interpreters": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Script interpreters / proxy binaries (lower-case file names)"},
        "trusted_writers": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Processes whose startup-folder writes are not reported"},
        "repeat_after_s": {"type": "integer", "minimum": 60, "maximum": 2592000, "description": "After a finding, the same persistence entry on the same host is reported again only once this many seconds of event time have passed (default 24 h, at most 30 days)"}}}

    def _hit(self, event: NormalizedEvent, config: Mapping[str, Any]) -> tuple[str, str, str, bool, str] | None:
        """(mechanism, target, why, strong, value) or None."""
        et = event.event_type
        if et == "registry_set":
            path = norm_path(field_of(event, "registry_path")).replace("\\registry\\user\\", "hku\\")
            value = str(field_of(event, "registry_value") or "")
            if _IFEO.search(path) and value.strip():
                return "IFEO debugger", path, "an Image File Execution Options debugger redirects the program's start", True, value
            if _APPINIT.search(path) and value.strip():
                return "AppInit_DLLs", path, "AppInit_DLLs makes every GUI process load the listed DLL", True, value
            m = _WINLOGON.search(path)
            if m:
                default = {"userinit": "userinit.exe", "shell": "explorer.exe"}[m.group(1)]
                parts = [p.strip().strip('"') for p in value.lower().split(",") if p.strip()]
                if any(basename(p) != default for p in parts):
                    return "Winlogon", path, f"the Winlogon {m.group(1)} value was changed from its default", True, value
                return None
            if _LOGON_SCRIPT.search(path) and value.strip():
                return "logon script", path, "a user logon script runs at every logon", False, value
            if _RUN_KEY.search(path) or _COM.search(path):
                ok, strong, why = suspicious(value, config)
                if ok:
                    return ("autostart registry" if _RUN_KEY.search(path) else "COM hijack"), path, f"{why}", strong, value
            return None
        if et == "file_create":
            path = norm_path(field_of(event, "file_path"))
            writer = basename(field_of(event, "process_name"))
            ext = "." + path.rsplit(".", 1)[-1] if "." in basename(path) else ""
            if _STARTUP_DIR.search(path) and ext in _AUTO_EXT and writer not in set(config["trusted_writers"]):
                return "startup folder", path, f"a {ext} file was written to a Startup folder by {writer or 'an unknown process'}", ext != ".lnk", path
            return None
        norm = norm_cmd(event)
        if _SCHTASKS.search(norm):
            m = _TR.search(norm)
            ok, strong, why = suspicious(m.group(1) if m else "", config)
            if ok:
                return "scheduled task", norm[:200], f"the task's action is {why}", strong, m.group(1) if m else ""
        m = _SC.search(norm)
        if m:
            ok, strong, why = suspicious(m.group(3), config)
            if ok:
                return "service", norm[:200], f"the service's command is {why}", strong, m.group(3)
        m = _REG_ADD_RUN.search(norm)
        if m:
            ok, strong, why = suspicious(m.group(2), config)
            if ok:
                return "autostart registry", norm[:200], f"the Run entry is {why}", strong, m.group(2)
        if _WMI.search(norm) and not _WMI_REMOVE.search(norm):
            name = _WMI_NAME.search(norm)
            return "WMI subscription", name.group(1) if name else norm[:120], "a WMI event filter/consumer pair runs a command on a trigger", True, norm
        m = _REG_TASK.search(norm)
        if m:
            ok, strong, why = suspicious(m.group(2), config)
            if ok:
                return "scheduled task", norm[:200], f"the task's action is {why}", strong, m.group(2)
        m = _BITS.search(norm)
        if m:
            ok, strong, why = suspicious(m.group(1), config)
            if ok:
                return "BITS job", norm[:200], f"the BITS job runs {why} when it completes", strong, m.group(1)
        return None

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type not in self.event_types:
            return []
        host = host_key(event)
        if host is None:
            return []
        hit = self._hit(event, config)
        if hit is None:
            return []
        mech, target, why, strong, value = hit
        key = f"{mech}|{target.lower()[:200]}"
        # one finding per host + persistence key per repeat_after_s of EVENT time; the "seen" key always carries this expiry (never open-ended), so a re-installed implant fires again afterwards
        if not once(state, f"seen:{host}:{key}", int(config["repeat_after_s"])):
            return []
        high = strong or mech in ("IFEO debugger", "AppInit_DLLs", "Winlogon", "WMI subscription")
        proc = str(field_of(event, "process_name") or "")
        user = user_name(event)
        return [self.finding(
            severity="high" if high else "medium", title=f"Persistence on {host}: {mech}", entity=EntityRef(kind="host", value=host),
            related=([EntityRef(kind="process", value=proc)] if proc else []) + ([EntityRef(kind="user", value=user)] if user else []), evidence=[event.id],
            threshold=Threshold(name="presence", limit=1, observed=1, unit=f"suspicious {mech}"),
            explanation=(f"On host {host}, a {mech} entry was set up that survives a reboot: {why}. Target: {target[:160]}. "
                         f"Legitimate installers rarely persist this way; attackers use it to keep access after a restart."),
            first_seen=event.event_time, last_seen=event.event_time, fingerprint_key=key,
            details={"mechanism": mech, "target": target[:300], "value": value[:300], "why": why})]
