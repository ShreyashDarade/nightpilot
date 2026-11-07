"""Wazuh alert JSON -> NormalizedEvent."""

from __future__ import annotations

import re
from typing import Any

from triagepilot_schemas import Entity, NormalizedEvent
from triagepilot_schemas.models import SCHEMA_VERSION

from .core import (
    NormalizeResult,
    ParseIssue,
    add_entity,
    clean_techniques,
    clip,
    clip_tree,
    get_path,
    parse_timestamp,
    pop_path,
    snapshot_remaining,
)
from .endpoint import (
    SYSMON_EVENT_TYPES,
    CIDict,
    extract_sysmon,
    long_text,
    path_text,
    put_hashes,
    short_text,
    valid_dns_name,
    valid_hash,
    valid_port,
)

PARSER_VERSION = "wazuh-1.2.0"

_LEVEL_LABEL = [(15, "critical"), (12, "high"), (7, "medium"), (4, "low"), (0, "informational")]


def _level_label(level: Any) -> str | None:
    try:
        lv = int(level)
    except (TypeError, ValueError):
        return None
    for floor, label in _LEVEL_LABEL:
        if lv >= floor:
            return label
    return None


_SYSMON_GROUP = re.compile(r"^sysmon_event_?(\d+)$")


def _sysmon_id(groups: list[str], win_event_id: str | None, provider: str | None) -> str | None:
    """The Sysmon EventID when this is a Sysmon event (provider says so, or a sysmon_eventN group does), else None."""
    if provider and "sysmon" in provider.lower():
        return win_event_id
    for x in groups:
        m = _SYSMON_GROUP.match(x.lower())
        if m:
            return win_event_id if win_event_id in SYSMON_EVENT_TYPES else m.group(1)
    return None


def _event_type(groups: list[str], win_event_id: str | None, description: str, provider: str | None = None) -> tuple[str, int | None]:
    g = {x.lower() for x in groups}
    d = description.lower()
    if "authentication_failed" in g or "authentication_failures" in g or "failed" in d and "logon" in d:
        return "auth_failed", 3002
    if "authentication_success" in g or win_event_id == "4624":
        return "auth_success", 3002
    sid = _sysmon_id(groups, win_event_id, provider)
    if sid in SYSMON_EVENT_TYPES:  # Sysmon event ids keep their own types instead of collapsing to process_start / alert
        return SYSMON_EVENT_TYPES[sid]
    if win_event_id in {"1", "4688"} or "process" in g or "sysmon_event1" in g or "audit_command" in g:
        return "process_start", 1007
    if win_event_id == "3" or "sysmon_event3" in g or "network" in g:
        return "network_conn", 4001
    if "syscheck" in g or "ossec" in g and "file" in d:
        return "file_change", 1001
    if "web" in g or "web_scan" in g or "attack" in g and "http" in d:
        return "web_request", 4002
    if "phishing" in g or "email" in g:
        return "email_threat", 4009
    return "alert", None


def normalize(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return NormalizeResult(
            "failed", issues=[ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")]
        )
    issues: list[ParseIssue] = []
    rest = snapshot_remaining(raw)

    ts_raw = pop_path(rest, "timestamp")
    event_time = parse_timestamp(ts_raw)
    if ts_raw is None:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "timestamp", "timestamp is required"))
    elif event_time is None:
        issues.append(ParseIssue("BAD_TIMESTAMP", "timestamp", "timestamp is not ISO-8601 or epoch"))

    description = pop_path(rest, "rule.description")
    if not isinstance(description, str) or not description.strip():
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "rule.description", "rule.description is required"))
        description = ""

    if any(i.code in {"MISSING_REQUIRED_FIELD", "BAD_TIMESTAMP"} for i in issues):
        return NormalizeResult("failed", issues=issues, native_event_id=_s(raw.get("id")))

    rule_id = pop_path(rest, "rule.id")
    level = pop_path(rest, "rule.level")
    groups = pop_path(rest, "rule.groups") or []
    groups = [str(x) for x in groups] if isinstance(groups, list) else [str(groups)]
    firedtimes = pop_path(rest, "rule.firedtimes")
    pop_path(rest, "rule.mail")
    pop_path(rest, "rule.mitre.tactic")
    pop_path(rest, "rule.mitre.technique")
    techniques = clean_techniques(pop_path(rest, "rule.mitre.id"))

    native_id = _s(pop_path(rest, "id"))
    agent_name = pop_path(rest, "agent.name")
    agent_ip = pop_path(rest, "agent.ip")
    agent_id = pop_path(rest, "agent.id")
    manager = pop_path(rest, "manager.name")
    full_log = pop_path(rest, "full_log")
    location = pop_path(rest, "location")
    decoder = pop_path(rest, "decoder.name")
    pop_path(rest, "decoder.parent")

    data: dict[str, Any] = get_path(raw, "data", {}) or {}
    win_id = _s(get_path(data, "win.system.eventID"))
    entities: list[Entity] = []
    predecoder_host = get_path(rest, "predecoder.hostname")  # popped only when it becomes the host; otherwise it stays in extensions with the rest of predecoder
    if _is_manager_local(agent_id):
        # agent 000 is the manager itself (manager-local files, syslog forwarded to it): agent.name / agent.ip describe the MANAGER (its container id, its address), never the
        # machine the event is about, so the host comes from the syslog header instead and the manager's own identity is never a host entity
        local = _local_host(predecoder_host, agent_name, manager, full_log, get_path(data, "win.system.computer"))
        add_entity(entities, "host", local)
        if local and isinstance(predecoder_host, str) and local == predecoder_host.strip():
            pop_path(rest, "predecoder.hostname")
    else:
        add_entity(entities, "host", agent_name)
        add_entity(entities, "ip", agent_ip)

    fields: dict[str, Any] = {
        "rule_id": _s(rule_id),
        "rule_level": level,
        "rule_groups": groups,
    }
    if firedtimes is not None:
        fields["rule_fired_times"] = firedtimes
    if agent_id is not None:
        fields["agent_id"] = _s(agent_id)
    if manager:
        fields["manager"] = manager
    if decoder:
        fields["decoder"] = decoder
    if location:
        fields["location"] = location
    if full_log:
        fields["message"] = clip(full_log)

    consumed = []
    for src_path, field_name, ent_kind in [
        ("data.srcip", "src_ip", "ip"),
        ("data.dstip", "dst_ip", "ip"),
        ("data.srcuser", "src_user", "user"),
        ("data.dstuser", "user", "user"),
        ("data.win.eventdata.targetUserName", "user", "user"),
        ("data.win.eventdata.ipAddress", "src_ip", "ip"),
        ("data.url", "url", "url"),
        ("data.domain", "domain", "domain"),
        ("data.sender", "email_sender", None),
        ("data.subject", "email_subject", None),
    ]:
        val = pop_path(rest, src_path)
        consumed.append(src_path)
        if val is None:
            continue
        fields.setdefault(field_name, clip(val))
        if ent_kind:
            add_entity(entities, ent_kind, val)
    pop_path(rest, "data.win.system.eventID")
    if win_id:
        fields["win_event_id"] = win_id
    provider = short_text(get_path(rest, "data.win.system.providerName"))
    if provider:
        pop_path(rest, "data.win.system.providerName")
        fields["win_provider"] = provider

    # Sysmon / Windows event data (process, parent, command line, hashes, network, file, registry, DNS): case-insensitive keys, validated values, extensions keep the rest
    ed_raw = get_path(rest, "data.win.eventdata")
    if isinstance(ed_raw, dict):
        extract_sysmon(CIDict(ed_raw), fields, entities)
        if not ed_raw:
            pop_path(rest, "data.win.eventdata")
    _extract_syscheck(rest, fields, entities)
    _extract_audit(rest, fields, entities)
    for src_path, field_name in (("data.dstport", "dest_port"), ("data.srcport", "src_port")):
        port = valid_port(get_path(rest, src_path))
        if port is not None:
            pop_path(rest, src_path)
            fields.setdefault(field_name, port)
    path = path_text(get_path(rest, "data.path"))
    if path:  # a bare `data.path` (decoders for file-oriented logs)
        pop_path(rest, "data.path")
        fields.setdefault("file_path", path)

    event_type, ocsf = _event_type(groups, win_id, description, provider)
    if not entities:
        issues.append(ParseIssue("NO_ENTITIES", "$", "no host/user/ip entities could be extracted"))

    extensions = clip_tree(rest)
    status = "mapped" if not issues else "partial"
    ev = NormalizedEvent(
        id=event_id,
        tenant_id=tenant_id,
        raw_event_id=raw_event_id,
        source="wazuh",
        source_event_id=native_id,
        event_time=event_time,  # type: ignore[arg-type]
        event_type=event_type,
        ocsf_class_uid=ocsf,
        severity_native=_level_label(level) or (str(level) if level is not None else None),
        title=description.strip()[:300],
        entities=entities,
        fields={k: v for k, v in fields.items() if v is not None},
        extensions=extensions,
        attack_techniques=techniques,
        schema_version=SCHEMA_VERSION,
        parser_version=PARSER_VERSION,
    )
    # Wazuh ids are unique per firing, so they identify the *event*, not a stable alert.
    return NormalizeResult(status, ev, issues, native_alert_id=None, native_event_id=native_id)


def _s(v: Any) -> str | None:
    return None if v is None else str(v)


def _extract_syscheck(rest: dict[str, Any], fields: dict[str, Any], entities: list[Entity]) -> None:
    """Wazuh file integrity monitoring: `syscheck.path`, `.event`, `.sha256_after` / `.md5_after` / `.sha1_after`."""
    raw = get_path(rest, "syscheck")
    if not isinstance(raw, dict):
        return
    sc = CIDict(raw)
    path = sc.pop("path", check=path_text)
    if path:
        fields.setdefault("file_path", path)
    event = sc.pop("event", check=short_text)
    if event and event.lower() in {"added", "modified", "deleted"}:
        fields.setdefault("file_event", event.lower())
    hashes: dict[str, str] = {}
    for src, algo in (("sha256_after", "sha256"), ("md5_after", "md5"), ("sha1_after", "sha1")):
        v = sc.pop(src)
        h = valid_hash(v)
        if h and h[0] == algo:
            hashes[algo] = h[1]
        elif v is not None:
            sc.d.setdefault(src, v)
    put_hashes(fields, entities, hashes)
    if not raw:
        pop_path(rest, "syscheck")


def _extract_audit(rest: dict[str, Any], fields: dict[str, Any], entities: list[Entity]) -> None:
    """Linux auditd through Wazuh: `data.audit.exe` / `.cwd` / `.pid` / `.ppid`, `.file.name`, and `.execve.a0..aN` joined into a command line."""
    raw = get_path(rest, "data.audit")
    if not isinstance(raw, dict):
        return
    au = CIDict(raw)
    exe = au.pop("exe", check=short_text)
    if exe:
        fields.setdefault("process_name", exe)
        add_entity(entities, "process", exe)
    cwd = au.pop("cwd", check=short_text)
    if cwd:
        fields.setdefault("working_dir", cwd)
    for src, name in (("pid", "pid"), ("ppid", "parent_pid")):
        v = au.pop(src)
        if isinstance(v, str | int) and not isinstance(v, bool) and str(v).isdigit():
            fields.setdefault(name, int(v))
        elif v is not None:
            au.d.setdefault(src, v)
    file_obj = raw.get("file")
    if isinstance(file_obj, dict):
        name = path_text(file_obj.get("name"))
        if name:
            file_obj.pop("name")
            fields.setdefault("file_path", name)
            if not file_obj:
                raw.pop("file")
    execve = raw.get("execve")
    if isinstance(execve, dict):
        args = [(int(k[1:]), v) for k, v in execve.items() if isinstance(k, str) and re.fullmatch(r"a\d{1,3}", k) and isinstance(v, str) and v and "\x00" not in v]
        if args:
            for k in [k for k in execve if isinstance(k, str) and re.fullmatch(r"a\d{1,3}", k) and isinstance(execve[k], str)]:
                execve.pop(k)
            cmd = long_text(" ".join(v for _, v in sorted(args)))
            if cmd:
                fields.setdefault("command_line", cmd)
            if not execve:
                raw.pop("execve")
    if not raw:
        pop_path(rest, "data.audit")


def _is_manager_local(agent_id: Any) -> bool:
    """Wazuh agent id 000 (also written 0) is the manager's own agent: manager-local logs and agentless / syslog-forwarded sources."""
    text = _s(agent_id)
    return bool(text) and text.strip().isdigit() and int(text.strip()) == 0


_CONTAINER_ID = re.compile(r"^(?:[0-9a-f]{12}|[0-9a-f]{64})$")  # a Docker container id (short or full): what a containerised manager calls itself
_SYSLOG_HEADER = re.compile(r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S{1,253})\s")


def _local_host(predecoder_host: Any, agent_name: Any, manager: Any, full_log: Any, win_computer: Any = None) -> str | None:
    """The machine an agent-000 event is about: the Windows event's own `win.system.computer` (the machine that logged it, set by the eventchannel decoder when a Windows
    event reaches the manager through a collector rather than an enrolled agent), else `predecoder.hostname`, else the host in a syslog line header, else `agent.name`, never
    the manager's own name (the platform's Wazuh manager reports its container id there). A value that is not a plausible host name is skipped; no candidate means no host
    entity (the event still carries its source address and user)."""
    mgr = str(manager).strip().lower() if isinstance(manager, str) else None
    candidates: list[Any] = [win_computer, predecoder_host]
    if isinstance(full_log, str):
        m = _SYSLOG_HEADER.match(full_log)
        if m:
            candidates.append(m.group(1))
    candidates.append(agent_name)
    for cand in candidates:
        name = valid_dns_name(cand)
        if name and name.lower() != mgr and not _CONTAINER_ID.match(name):
            return name
    return None
