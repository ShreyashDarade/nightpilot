"""Wazuh alert JSON -> NormalizedEvent."""

from __future__ import annotations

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

PARSER_VERSION = "wazuh-1.0.0"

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


def _event_type(groups: list[str], win_event_id: str | None, description: str) -> tuple[str, int | None]:
    g = {x.lower() for x in groups}
    d = description.lower()
    if "authentication_failed" in g or "authentication_failures" in g or "failed" in d and "logon" in d:
        return "auth_failed", 3002
    if "authentication_success" in g or win_event_id == "4624":
        return "auth_success", 3002
    if win_event_id in {"1", "4688"} or "process" in g or "sysmon_event1" in g:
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
        ("data.win.eventdata.destinationIp", "dst_ip", "ip"),
        ("data.win.eventdata.parentImage", "parent_process", "process"),
        ("data.win.eventdata.image", "process_name", "process"),
        ("data.win.eventdata.commandLine", "command_line", None),
        ("data.win.eventdata.hashes", "hashes", None),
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
    hashes = fields.get("hashes")
    if isinstance(hashes, str):
        for part in hashes.split(","):
            if "SHA256=" in part.upper():
                add_entity(entities, "file_hash", part.split("=", 1)[1])

    event_type, ocsf = _event_type(groups, win_id, description)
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
