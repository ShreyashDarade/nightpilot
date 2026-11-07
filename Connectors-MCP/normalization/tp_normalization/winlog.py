"""Raw Windows event JSON (no SIEM rule in front of it) -> NormalizedEvent, source ``winlog``.

A Wazuh alert always carries a rule; a raw Windows event does not. This source accepts the raw event as collectors emit it and produces the SAME normalized event the Wazuh
normalizer produces for the same event (event_type, ocsf class, fields, entities, extensions), by construction: the raw event is laid out the way Wazuh's
``windows_eventchannel`` decoder lays it out (``data.win.system.*`` and ``data.win.eventdata.*``, first letter of every name lower-cased) and handed to
``wazuh.normalize``. Every Sigma field mapping, every Sysmon/PowerShell extraction and every entity rule therefore applies unchanged, and a rule written against the
normalized fields matches whether the event arrived through Wazuh or raw.

What differs, deliberately:
  * ``source`` is ``winlog``. There is no detection and no rule: the title is a telemetry title ("Process creation (Windows Microsoft-Windows-Sysmon/Operational 1)"),
    severity is ``informational``, no ATT&CK technique is attached, and the ``rule_*`` / ``agent_id`` / ``manager`` / ``decoder`` / ``location`` fields Wazuh adds are
    not produced. An alert is made by a tenant's detection rules, never by this normalizer.
  * the machine the event is about is ``Computer`` (win.system.computer): there is no agent.

Shapes accepted (detected from the keys; anything else is refused with UNSUPPORTED_SHAPE, never guessed):
  nxlog       flat Logstash/nxlog JSON (OTRF Mordor, APT29 evals): EventID, Channel, Hostname, SourceName, RecordNumber, ... + the event's own fields
  winlogbeat6 winlogbeat 6.x: event_id, log_name, computer_name, source_name, record_number, event_data{...}
  ecs         winlogbeat 7+/Elastic Agent ECS: winlog.{channel,event_id,computer_name,provider_name,record_id,event_data{...}}, @timestamp
  eventchannel the JSON a Windows agent hands a Wazuh manager: {"Event": "<Event><System>..</System><EventData>..</EventData></Event>"}
  archive     a Wazuh archives.json record: data.win.system / data.win.eventdata, with or without a rule
The ECS shape is implemented from the field names winlogbeat documents; no native capture of it is available in this repo, so it is exercised only through the replay
tool's ECS layout.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import UTC
from typing import Any

from . import powershell, wazuh
from .core import NormalizeResult, ParseIssue, parse_timestamp

# winlog delegates to the Wazuh normalizer and the PowerShell extraction, so a change in either changes what it emits: the stamp names all three
# the stamp names the three parsers a winlog event passes through. It is stored in normalized_events.parser_version / raw_events.parser_version (varchar(128) since migration 0045; it was
# varchar(32), and this 41-character stamp made Postgres reject every normalized event on the live stack: SQLite in tests does not enforce lengths).
# 1.2.0: Security 4688 (a process was created) fills process_name / parent_process / pid / parent_pid / user like Sysmon 1 (it carried command_line only)
PARSER_VERSION = f"winlog-1.2.0+{wazuh.PARSER_VERSION}+{powershell.PARSER_VERSION}"
assert len(PARSER_VERSION) <= 128, PARSER_VERSION

# the canonical casing of the classic channels (nxlog writes some of them lower-case); the Windows rule sets and Sigma logsources key on these names
_CHANNELS = {"security": "Security", "system": "System", "application": "Application", "windows powershell": "Windows PowerShell"}

# header fields of the flat nxlog/Logstash records: everything else the record carries is the event's own data
_NXLOG_HEADER = frozenset({
    "@timestamp", "@version", "AccountName", "AccountType", "Channel", "Computer", "Domain", "EventID", "EventReceivedTime", "EventTime", "EventType", "ExecutionProcessID",
    "ExecutionThreadID", "Hostname", "Keywords", "Level", "Message", "Opcode", "ProcessID", "ProviderGuid", "ProviderName", "RecordNumber", "Severity", "SeverityValue",
    "SourceModuleName", "SourceModuleType", "SourceName", "Task", "ThreadID", "TimeCreated", "UserID", "Version", "port", "tags", "type",
})

_SYSMON = "Microsoft-Windows-Sysmon/Operational"
# what each event IS, in the words of the Windows documentation / Sysmon schema (used only for the telemetry title)
_NAMES: dict[tuple[str, str], str] = {
    **{(_SYSMON, k): v for k, v in {
        "1": "Process creation", "2": "File creation time changed", "3": "Network connection", "4": "Sysmon service state changed", "5": "Process terminated", "6": "Driver loaded",
        "7": "Image loaded", "8": "CreateRemoteThread", "9": "Raw disk access", "10": "Process access", "11": "File created", "12": "Registry object create/delete",
        "13": "Registry value set", "14": "Registry object renamed", "15": "File stream created", "16": "Sysmon configuration changed", "17": "Pipe created", "18": "Pipe connected",
        "19": "WMI filter", "20": "WMI consumer", "21": "WMI binding", "22": "DNS query", "23": "File delete archived", "24": "Clipboard changed", "25": "Process tampering",
        "26": "File delete logged", "27": "File block executable", "28": "File block shredding", "29": "File executable detected"}.items()},
    ("Security", "4624"): "Logon success", ("Security", "4625"): "Logon failure", ("Security", "4634"): "Logoff", ("Security", "4648"): "Explicit-credential logon",
    ("Security", "4662"): "Directory service object operation", ("Security", "4672"): "Special privileges assigned", ("Security", "4688"): "Process creation (Security)",
    ("Security", "4697"): "Service installed", ("Security", "4698"): "Scheduled task created", ("Security", "4720"): "Account created", ("Security", "4768"): "Kerberos TGT requested",
    ("Security", "4769"): "Kerberos service ticket", ("Security", "5140"): "Network share accessed", ("Security", "1102"): "Audit log cleared",
    ("Microsoft-Windows-PowerShell/Operational", "4103"): "PowerShell module logging", ("Microsoft-Windows-PowerShell/Operational", "4104"): "PowerShell script block",
    ("Windows PowerShell", "800"): "PowerShell pipeline execution", ("System", "7045"): "Service installed",
}


def _camel(k: str) -> str:
    return k[:1].lower() + k[1:] if k else k


def _scalar(v: Any) -> Any:  # noqa: ANN401
    return v if isinstance(v, (str, int, float, bool)) else json.dumps(v)


def _eventdata(items: Any) -> dict[str, Any]:  # noqa: ANN401
    """The decoder's EventData: names with the first letter lower-cased, empty values dropped (Wazuh's decoder skips content that is empty, "(NULL)" or "-": Windows writes "-"
    for "no value"), non-scalars as JSON text."""
    out: dict[str, Any] = {}
    for k, v in items:
        if v is None or (isinstance(v, str) and v.strip() in ("", "(NULL)", "-")):
            continue
        # the decoder also trims trailing whitespace, but it does so on text in which tabs, newlines and returns are already escape sequences: only literal trailing spaces go
        out[_camel(str(k))] = v.rstrip(" ") if isinstance(v, str) else _scalar(v)
    return out


def _channel(raw: Any) -> str:  # noqa: ANN401
    s = str(raw or "")
    return _CHANNELS.get(s.lower(), s)


def _opt(d: dict[str, Any], **pairs: Any) -> None:  # noqa: ANN401
    for k, v in pairs.items():
        if v not in (None, ""):
            d[k] = str(v)


def _from_nxlog(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
    system: dict[str, Any] = {}
    _opt(system, providerName=raw.get("SourceName") or raw.get("ProviderName"), providerGuid=raw.get("ProviderGuid"), eventID=raw.get("EventID"), version=raw.get("Version"),
         task=raw.get("Task"), opcode=raw.get("OpcodeValue"), keywords=raw.get("Keywords"), eventRecordID=raw.get("RecordNumber"), processID=raw.get("ExecutionProcessID"),
         threadID=raw.get("ThreadID"), channel=_channel(raw.get("Channel") or raw.get("channel")), computer=raw.get("Hostname") or raw.get("Computer"))
    ts = raw.get("@timestamp") or raw.get("TimeCreated") or str(raw.get("EventTime", "")).replace(" ", "T") or None
    return system, _eventdata((k, v) for k, v in raw.items() if k not in _NXLOG_HEADER), ts


def _from_winlogbeat6(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
    system: dict[str, Any] = {}
    _opt(system, providerName=raw.get("source_name"), providerGuid=raw.get("provider_guid"), eventID=raw.get("event_id"), version=raw.get("version"),
         eventRecordID=raw.get("record_number"), processID=raw.get("process_id"), threadID=raw.get("thread_id"), channel=_channel(raw.get("log_name")),
         computer=raw.get("computer_name") or (raw.get("host") or {}).get("name"))
    return system, _eventdata((raw.get("event_data") or {}).items()), raw.get("@timestamp")


def _from_ecs(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
    w = raw.get("winlog") or {}
    system: dict[str, Any] = {}
    _opt(system, providerName=w.get("provider_name"), providerGuid=w.get("provider_guid"), eventID=w.get("event_id") or (raw.get("event") or {}).get("code"),
         version=w.get("version"), task=w.get("task"), opcode=w.get("opcode"), eventRecordID=w.get("record_id"), channel=_channel(w.get("channel")),
         computer=w.get("computer_name") or (raw.get("host") or {}).get("name"), processID=(w.get("process") or {}).get("pid"),
         threadID=((w.get("process") or {}).get("thread") or {}).get("id"))
    return system, _eventdata((w.get("event_data") or {}).items()), raw.get("@timestamp")


def _from_xml(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
    text = raw["Event"]
    if "<!DOCTYPE" in text or "<!ENTITY" in text:  # no DTDs, no entity tricks
        raise ValueError("DTD in the event XML")
    ev = ET.fromstring(text)  # noqa: S314 - DTDs refused above; the expat in Python 3.11+ also bounds entity amplification
    ns = ev.tag[: ev.tag.index("}") + 1] if ev.tag.startswith("{") else ""
    system: dict[str, Any] = {}
    sysx = ev.find(f"{ns}System")
    ts = None
    for c in sysx if sysx is not None else []:
        tag = c.tag.replace(ns, "")
        if tag == "Provider":
            _opt(system, providerName=c.get("Name"), providerGuid=c.get("Guid"))
        elif tag == "TimeCreated":
            ts = c.get("SystemTime")
        elif tag == "Execution":
            _opt(system, processID=c.get("ProcessID"), threadID=c.get("ThreadID"))
        elif tag == "Channel":
            _opt(system, channel=_channel(c.text))
        elif tag == "EventID":
            _opt(system, eventID=(c.text or "").strip())
        elif tag == "Computer":
            _opt(system, computer=c.text)
        elif tag == "EventRecordID":
            _opt(system, eventRecordID=c.text)
        elif tag in ("Version", "Task", "Opcode", "Keywords"):
            _opt(system, **{tag[0].lower() + tag[1:]: c.text})
    data = ev.find(f"{ns}EventData")
    items = [(d.get("Name"), (d.text or "").strip()) for d in (data if data is not None else []) if d.get("Name")]
    return system, _eventdata(items), ts


def _from_archive(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
    win = (raw.get("data") or {}).get("win") or {}
    return dict(win.get("system") or {}), dict(win.get("eventdata") or {}), raw.get("timestamp") or raw.get("@timestamp")


def _message(raw: dict[str, Any], shape: str) -> str | None:
    """The event's rendered message text, where the shape carries one (Windows renders it from the event's template; a Wazuh archive keeps it in win.system.message)."""
    if shape == "nxlog":
        v = raw.get("Message")
    elif shape == "winlogbeat6":
        v = raw.get("message")
    elif shape == "ecs":
        v = raw.get("message")
    else:
        return None
    return v if isinstance(v, str) and v.strip() else None


def _shape(raw: dict[str, Any]) -> str | None:
    if isinstance(raw.get("Event"), str) and raw["Event"].lstrip().startswith("<"):
        return "eventchannel"
    if isinstance(raw.get("winlog"), dict):
        return "ecs"
    data = raw.get("data")
    if isinstance(data, dict) and isinstance(data.get("win"), dict):
        return "archive"
    if "event_id" in raw and "log_name" in raw:
        return "winlogbeat6"
    if "EventID" in raw:  # the channel is not required: an event without one still normalizes (it just cannot serve a channel-specific Sigma logsource)
        return "nxlog"
    return None


_READERS = {"nxlog": _from_nxlog, "winlogbeat6": _from_winlogbeat6, "ecs": _from_ecs, "eventchannel": _from_xml, "archive": _from_archive}
# The Wazuh normalizer derives auth_success / auth_failed from the rule GROUPS authentication_success / authentication_failed, the one rule-derived fact an event type needs.
# Which Security event ids Wazuh's own Windows rules (4.12.0 ruleset/rules/0580-win-security_rules.xml: rules 60105-60130 and 60106/60108) put in those groups:
_AUTH_SUCCESS = frozenset({"528", "540", "4624", "4778", "4779", "682", "683"})
_AUTH_FAILED = frozenset({"529", "530", "531", "532", "533", "534", "535", "536", "537", "539", "4625"})


def _auth_group(channel: str, eid: str, eventdata: dict[str, Any]) -> list[str]:
    if channel != "Security":
        return []
    if eid in _AUTH_SUCCESS:
        return ["authentication_success"]
    if eid in _AUTH_FAILED:
        return ["authentication_failed"]
    if eid == "4769":  # a Kerberos service ticket: success when its status is 0x0, a DC logon failure otherwise (rules 60106 / 60131)
        return ["authentication_success"] if str(eventdata.get("status", "0x0")).lower() in ("0x0", "0") else ["authentication_failed"]
    return []


def normalize(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:  # noqa: ANN401
    if not isinstance(raw, dict):
        return NormalizeResult("failed", issues=[ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    shape = _shape(raw)
    if shape is None and any(k in raw for k in ("@timestamp", "timestamp", "TimeCreated")):  # it is timestamped but names no Windows event
        return NormalizeResult("failed", issues=[ParseIssue("MISSING_REQUIRED_FIELD", "EventID", "a numeric Windows event id is required")])
    if shape is None:
        return NormalizeResult("failed", issues=[ParseIssue("UNSUPPORTED_SHAPE", "$", "not a recognised raw Windows event (nxlog, winlogbeat, ECS, eventchannel or archive)")])
    try:
        system, eventdata, ts = _READERS[shape](raw)
    except (ET.ParseError, ValueError, KeyError, TypeError) as e:
        return NormalizeResult("failed", issues=[ParseIssue("BAD_EVENT", "$", f"the {shape} event could not be read: {type(e).__name__}")])
    eid = str(system.get("eventID") or "").strip()
    if not eid.isdigit():
        return NormalizeResult("failed", issues=[ParseIssue("MISSING_REQUIRED_FIELD", "EventID", "a numeric Windows event id is required")])
    when = parse_timestamp(ts)
    if when is None:
        return NormalizeResult("failed", issues=[ParseIssue("MISSING_REQUIRED_FIELD" if ts is None else "BAD_TIMESTAMP", "timestamp", "the event time is missing or not ISO-8601 / epoch")])
    channel = str(system.get("channel") or "")
    text = _message(raw, shape)
    if text and "powershell" in channel.lower():  # PowerShell events carry parts of their content (classic data, script blocks) only in the rendered text; other events do not need it
        system.setdefault("message", text)
    label = _NAMES.get((channel, eid), f"Windows event {eid}")
    groups = ["windows", "winlog_telemetry", *_auth_group(channel, eid, eventdata)]
    record_id = system.get("eventRecordID")
    # the identity of the event (the API's dedupe key): host, log, record number, id and time. Captures and some collectors carry NO record number, and then distinct events of the
    # same type in the same millisecond (Sysmon 10 / Security 5156 bursts) would share one id and be dropped as "duplicates": the event's own content identifies it instead
    # (the same event sent twice, byte for byte, still has one id). The whole raw event is hashed, not the normalized fields: events that differ only in a field the
    # normalizer does not keep (a message text, a header the collector adds) are still different events.
    identity = f"{system.get('computer', '')}|{channel}|{record_id or ''}|{eid}|{when.astimezone(UTC).isoformat()}"
    if record_id in (None, ""):
        identity += "|" + hashlib.sha256(json.dumps(raw, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()
    native = hashlib.sha256(identity.encode()).hexdigest()[:32]
    doc = {
        "timestamp": when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000", "id": native,
        "rule": {"id": f"winlog-{eid}", "level": 0, "description": f"{label} (Windows {channel} {eid})", "groups": groups},
        "agent": {"id": "000"}, "manager": {"name": "winlog"}, "decoder": {"name": "winlog"}, "location": "winlog",  # not Wazuh's decoder: its values are raw, nothing to unescape
        "data": {"win": {"system": system, "eventdata": eventdata}},
    }
    res = wazuh.normalize(doc, tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id)
    if res.event is None:
        return res
    ev = res.event
    # none of this is a Wazuh rule, agent or decoder: do not present it as one
    drop = {"rule_id", "rule_level", "rule_groups", "rule_fired_times", "agent_id", "manager", "decoder", "location"}
    ev = ev.model_copy(update={"source": "winlog", "parser_version": PARSER_VERSION, "fields": {k: v for k, v in ev.fields.items() if k not in drop}, "attack_techniques": []})
    issues = [i for i in res.issues if i.code != "NO_ENTITIES"] + ([ParseIssue("NO_ENTITIES", "$", "no host/user/ip entities could be extracted")] if not ev.entities else [])
    return NormalizeResult("mapped" if not issues else "partial", ev, issues, native_alert_id=None, native_event_id=native)
