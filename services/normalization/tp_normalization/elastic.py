"""Elastic Security alert (ECS, nested or flat dotted) -> NormalizedEvent."""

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
from .endpoint import ecs_event_type, extract_ecs

PARSER_VERSION = "elastic-1.1.0"

_CATEGORY_TO_TYPE = {
    "authentication": ("auth_success", 3002),
    "process": ("process_start", 1007),
    "network": ("network_conn", 4001),
    "file": ("file_change", 1001),
    "web": ("web_request", 4002),
    "email": ("email_threat", 4009),
    "malware": ("malware_detected", 2004),
}


def _first(v: Any) -> Any:
    return v[0] if isinstance(v, list) and v else v


def _listify(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def normalize(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return NormalizeResult("failed", issues=[ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    issues: list[ParseIssue] = []
    rest = snapshot_remaining(raw)

    ts_raw = pop_path(rest, "@timestamp")
    if ts_raw is None:
        ts_raw = pop_path(rest, "kibana.alert.original_time")
    event_time = parse_timestamp(ts_raw)
    if ts_raw is None:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "@timestamp", "@timestamp is required"))
    elif event_time is None:
        issues.append(ParseIssue("BAD_TIMESTAMP", "@timestamp", "timestamp is not ISO-8601 or epoch"))

    title = pop_path(rest, "kibana.alert.rule.name") or pop_path(rest, "rule.name")
    if not isinstance(title, str) or not title.strip():
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "kibana.alert.rule.name", "rule name is required"))
        title = ""

    native_id = pop_path(rest, "kibana.alert.uuid")
    native_id = None if native_id is None else str(native_id)
    if any(i.code in {"MISSING_REQUIRED_FIELD", "BAD_TIMESTAMP"} for i in issues):
        return NormalizeResult("failed", issues=issues, native_alert_id=native_id)

    severity = pop_path(rest, "kibana.alert.severity")
    risk = pop_path(rest, "kibana.alert.risk_score")
    rule_uuid = pop_path(rest, "kibana.alert.rule.uuid") or pop_path(rest, "kibana.alert.rule.rule_id")
    pop_path(rest, "kibana.alert.rule.type")
    pop_path(rest, "kibana.alert.status")
    event_id_src = pop_path(rest, "event.id")
    categories = [c for c in _listify(pop_path(rest, "event.category")) if isinstance(c, str)]  # a non-string category is not a category (and must not crash the mapping)
    action = pop_path(rest, "event.action")
    outcome = pop_path(rest, "event.outcome")
    pop_path(rest, "event.kind")
    pop_path(rest, "event.dataset")
    techniques = clean_techniques(
        _listify(pop_path(rest, "threat.technique.id")) + _listify(pop_path(rest, "threat.technique.subtechnique.id"))
    )
    pop_path(rest, "threat.technique.name")
    pop_path(rest, "threat.tactic")
    pop_path(rest, "threat.framework")

    entities: list[Entity] = []
    fields: dict[str, Any] = {}
    if risk is not None:
        fields["source_risk_score"] = risk
    if rule_uuid:
        fields["rule_id"] = str(rule_uuid)
    if action:
        fields["action"] = _first(action)
    if outcome:
        fields["outcome"] = outcome
    if categories:
        fields["categories"] = categories

    for src_path, field_name, ent_kind in [
        ("host.name", "host", "host"),
        ("host.hostname", "host", "host"),
        ("host.ip", "host_ip", "ip"),
        ("user.name", "user", "user"),
        ("source.ip", "src_ip", "ip"),
        ("destination.domain", "domain", "domain"),
        ("url.full", "url", "url"),
        ("file.name", "file_name", None),
        ("message", "message", None),
    ]:
        val = _first(pop_path(rest, src_path))
        if val is None:
            continue
        fields.setdefault(field_name, clip(val))
        if ent_kind:
            add_entity(entities, ent_kind, val)

    # process / file / network / DNS / registry evidence (ECS, nested or flat), validated; whatever is not understood stays in `extensions`
    extract_ecs(rest, fields, entities)
    types = _listify(get_path(raw, "event.type"))
    event_type, ocsf = "alert", None
    rich = ecs_event_type(categories, types, has_dns="dns_query" in fields)
    if rich:
        event_type, ocsf = rich  # richer vocabulary: process_start/process_end, network_conn/dns_query, file_create/file_delete/file_change, registry_set/registry_change
    else:
        for cat in categories:
            if cat in _CATEGORY_TO_TYPE:
                event_type, ocsf = _CATEGORY_TO_TYPE[cat]
                break
    if event_type == "auth_success" and outcome == "failure":
        event_type = "auth_failed"
    if not entities:
        issues.append(ParseIssue("NO_ENTITIES", "$", "no host/user/ip entities could be extracted"))

    ev = NormalizedEvent(
        id=event_id,
        tenant_id=tenant_id,
        raw_event_id=raw_event_id,
        source="elastic",
        source_event_id=None if event_id_src is None else str(_first(event_id_src)),
        event_time=event_time,  # type: ignore[arg-type]
        event_type=event_type,
        ocsf_class_uid=ocsf,
        severity_native=None if severity is None else str(severity).lower(),
        title=title.strip()[:300],
        entities=entities,
        fields={k: v for k, v in fields.items() if v is not None},
        extensions=clip_tree(rest),
        attack_techniques=techniques,
        schema_version=SCHEMA_VERSION,
        parser_version=PARSER_VERSION,
    )
    return NormalizeResult("mapped" if not issues else "partial", ev, issues, native_alert_id=native_id,
                           native_event_id=ev.source_event_id)


__all__ = ["PARSER_VERSION", "get_path", "normalize"]
