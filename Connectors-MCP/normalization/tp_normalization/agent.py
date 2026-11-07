"""The `agent` source: what an AI agent (or the platform running it) did, as `agent_action` events the ai_agent detectors read.

POST /v1/ingest/events with `"source": "agent"`. Four raw shapes are understood (one object per event); everything the normalizer does not use is kept in `extensions`.

1. GENERIC RECORD (what an agent platform or a tool-call proxy should write). Keys, first present wins:
     time        timestamp | @timestamp | time | ts      (ISO-8601 or epoch seconds / milliseconds)             REQUIRED
     agent       agent | agent_id | agent_name | actor | identity   (the agent's registered name)             REQUIRED unless a docker/egress shape names it
     action      action | verb | event | operation        container_create, vm_create, shell_spawn, schedule_task, egress, http_request, or any verb
     tool        tool | tool_name        target  target | resource | object | path        server  server | mcp_server
     dest_host   dest_host | destination_host | host_name_requested     dest_ip   dest_ip | destination_ip     privileged  (bool)
     tool_hash, tool_description, tool_schema (kept as a compact JSON string), host (the machine: host | hostname | node), id (event id | event_id: makes duplicates dedupe)
   An API audit entry fits this shape: {"timestamp", "actor", "action": "auth.login", "result": "failure", ...}; a failed result is mapped to action `auth_failed`, the source address
   (`source_ip`) becomes an ip entity, and any `tp-decoy-...` marker found in the record is surfaced as `fields.decoy_marker` (the API's tripwire raises the decoy event itself).
2. DOCKER DAEMON EVENT (`docker events --format '{{json .}}'` or GET /events): {"Type": "container", "Action": "create" | "start" | "exec_create: /bin/sh -c ..." | "die" ..., "Actor":
   {"ID", "Attributes": {"name", "image", "<agent label>"}}, "time" | "timeNano"}. The agent is the container's label `tp.agent` / `ai.agent` / `agent` / `agent.id` / `agent.name` /
   `com.triagepilot.agent`; a container without one is reported without an agent (no user entity), because an event cannot be attributed to an agent it does not name. `create` -> action
   container_create, `exec_create` of a shell -> shell_spawn, other exec -> exec, anything else -> the daemon's own verb (`<Type>_<Action>` for non-container objects).
3. EGRESS GATEWAY ACCESS LINE (the SNI allow-list gateway's nginx log, `$remote_addr sni=$ssl_preread_server_name status=$status bytes=$bytes_sent`): an object whose `message` / `log` /
   `line` holds that text, plus the `@timestamp` / `timestamp` of the shipper and, when the shipper knows it, `agent`. Action `egress`, dest_host = the SNI name, `status` = the
   gateway's status: `200` when the connection was forwarded; anything else is a refusal or a failure (the real gateway logs a host that is not on its allow-list as `status=500`, "no host in upstream", not 403), so detectors key on "not 2xx", never on one refusal code.
4. A record with `Type` + `Actor` is shape 2, one with an access line is shape 3, everything else is shape 1.

Never raises on bad input: a record without a usable time, or with no agent in any shape that needs one for attribution, comes back `partial` or `failed` with the reason.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from triagepilot_schemas import Entity, NormalizedEvent
from triagepilot_schemas.models import SCHEMA_VERSION

from .core import (
    NormalizeResult,
    ParseIssue,
    add_entity,
    clip,
    clip_tree,
    parse_timestamp,
    pop_path,
    snapshot_remaining,
)

PARSER_VERSION = "agent-1.0.0"

_TIME = ("timestamp", "@timestamp", "time", "ts")
_AGENT = ("agent", "agent_id", "agent_name", "actor", "identity")
_DOCKER_AGENT_LABELS = ("tp.agent", "ai.agent", "agent", "agent.id", "agent.name", "com.triagepilot.agent")
_SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe", "pwsh.exe"}
_DECOY = re.compile(r"tp-decoy[\w.:-]*", re.I)
_EGRESS = re.compile(r"^(?P<client>\S+)\s+sni=(?P<sni>\S*)\s+status=(?P<status>\d{3})(?:\s+bytes=(?P<bytes>\d+))?")

PRODUCED_FIELDS = ("agent", "agent_id", "agent_name", "action", "tool", "target", "server", "dest_host", "dest_ip", "privileged", "tool_hash", "tool_description", "tool_schema",
                   "container_id", "container_image", "container_name", "exec_command", "status", "bytes", "src_ip", "result", "decoy_marker", "docker_type")


def _first(rest: dict[str, Any], names: tuple[str, ...]) -> Any:  # noqa: ANN401
    """Pop the first present key of `names` (all of them are consumed so none is left in extensions twice)."""
    value = None
    for n in names:
        v = pop_path(rest, n)
        if value in (None, "") and v not in (None, ""):
            value = v
    return value


def _time_issue(raw_time: Any) -> ParseIssue:  # noqa: ANN401
    missing = raw_time is None or raw_time == ""
    return ParseIssue("MISSING_REQUIRED_FIELD" if missing else "BAD_TIMESTAMP", "timestamp", "the event time is missing" if missing else "the event time is not ISO-8601 / epoch")


def _bool(v: Any) -> bool | None:  # noqa: ANN401
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false", "1", "0", "yes", "no"):
        return v.strip().lower() in ("true", "1", "yes")
    if isinstance(v, (int, float)) and v in (0, 1):
        return bool(v)
    return None


def _text(v: Any, limit: int = 500) -> str | None:  # noqa: ANN401
    if v is None or v == "":
        return None
    return clip(v if isinstance(v, str) else json.dumps(v, sort_keys=True, separators=(",", ":"), default=str), limit)


def _result(*, tenant_id: str, raw_event_id: str, event_id: str, when: Any, event_type: str, title: str, entities: list[Entity], fields: dict[str, Any], rest: dict[str, Any],
            native_id: str | None, issues: list[ParseIssue]) -> NormalizeResult:
    if not any(e.kind == "user" for e in entities) and not any(i.code == "NO_AGENT" for i in issues):
        issues.append(ParseIssue("NO_AGENT", "agent", "the record names no agent: it cannot be attributed to one"))
    ev = NormalizedEvent(id=event_id, tenant_id=tenant_id, raw_event_id=raw_event_id, source="agent", source_event_id=native_id, event_time=when, event_type=event_type, ocsf_class_uid=6003,
                         severity_native=None, title=title[:300], entities=entities, fields={k: v for k, v in fields.items() if v is not None}, extensions=clip_tree(rest),
                         attack_techniques=[], schema_version=SCHEMA_VERSION, parser_version=PARSER_VERSION)
    return NormalizeResult("mapped" if not issues else "partial", ev, issues, native_alert_id=None, native_event_id=native_id)


def _title(agent: str | None, action: str | None, target: str | None, dest: str | None) -> str:
    who = agent or "unattributed actor"
    what = action or "acted"
    where = target or dest
    return f"Agent {who}: {what}" + (f" {where}" if where else "")


def _docker(raw: dict[str, Any], rest: dict[str, Any], *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    kind = str(pop_path(rest, "Type") or "").lower()
    verb_full = str(pop_path(rest, "Action") or "")
    actor = pop_path(rest, "Actor") or {}
    attrs = actor.get("Attributes", {}) if isinstance(actor, dict) else {}
    cid = str(actor.get("ID") or "") if isinstance(actor, dict) else ""
    nano, secs = pop_path(rest, "timeNano"), pop_path(rest, "time")
    when = parse_timestamp((float(nano) / 1e9) if isinstance(nano, (int, float)) and nano else secs)
    issues: list[ParseIssue] = []
    if when is None:
        return NormalizeResult("failed", issues=[ParseIssue("MISSING_REQUIRED_FIELD", "time", "a docker event needs `time` or `timeNano`")])
    verb, _, cmd = verb_full.partition(":")
    verb, cmd = verb.strip(), cmd.strip()
    first = cmd.split()[0] if cmd.split() else ""
    base = first.rsplit("/", 1)[-1].lower()
    if kind == "container" and verb == "create":
        action = "container_create"
    elif kind == "container" and verb == "exec_create":
        action = "shell_spawn" if base in _SHELLS else "exec"
    elif kind == "container":
        action = verb or "container_event"
    else:
        action = f"{kind}_{verb}" if kind and verb else (verb or kind or "docker_event")
    agent = next((str(attrs[k]).strip() for k in _DOCKER_AGENT_LABELS if isinstance(attrs, dict) and str(attrs.get(k) or "").strip()), None)
    name = str(attrs.get("name") or "") if isinstance(attrs, dict) else ""
    fields: dict[str, Any] = {"agent": agent, "action": action, "target": name or cid[:12] or None, "container_id": cid or None, "container_name": name or None,
                              "container_image": attrs.get("image") if isinstance(attrs, dict) else None, "exec_command": _text(cmd, 1000), "docker_type": kind or None,
                              "privileged": _bool(attrs.get("privileged")) if isinstance(attrs, dict) else None}
    entities: list[Entity] = []
    add_entity(entities, "user", agent)
    native = hashlib.sha256(f"{cid}|{int(nano) if isinstance(nano, (int, float)) else secs}|{verb_full}".encode()).hexdigest()[:32] if cid else None
    return _result(tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, when=when, event_type="agent_action", title=_title(agent, action, name or cid[:12], None),
                   entities=entities, fields=fields, rest=rest, native_id=native, issues=issues)


def _egress(rest: dict[str, Any], line: str, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    m = _EGRESS.match(line.strip())
    raw_time = _first(rest, _TIME)
    when = parse_timestamp(raw_time)
    if m is None:
        return NormalizeResult("failed", issues=[ParseIssue("BAD_EVENT", "message", "an egress access line is `<client> sni=<name> status=<code> [bytes=<n>]`")])
    if when is None:
        return NormalizeResult("failed", issues=[_time_issue(raw_time)])
    agent = _first(rest, _AGENT)
    sni, status = m.group("sni"), int(m.group("status"))
    sni = "" if sni in ("-", "") else sni  # nginx writes `-` when the client sent no SNI: there is no host name to compare with an allow-list
    fields = {"agent": str(agent) if agent else None, "action": "egress", "dest_host": sni or None, "status": status, "bytes": int(m.group("bytes")) if m.group("bytes") else None,
              "src_ip": m.group("client")}
    entities: list[Entity] = []
    add_entity(entities, "user", agent)
    add_entity(entities, "ip", m.group("client"))
    add_entity(entities, "domain", sni)
    return _result(tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, when=when, event_type="agent_action",
                   title=f"Egress {'forwarded' if 200 <= status < 300 else 'refused or failed (status ' + str(status) + ')'}: {agent or m.group('client')} -> {sni or '(no SNI)'}",
                   entities=entities, fields=fields, rest=rest, native_id=None, issues=[])


def normalize(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:  # noqa: ANN401
    if not isinstance(raw, dict):
        return NormalizeResult("failed", issues=[ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    if isinstance(raw.get("Actor"), dict) and "Type" in raw:
        return _docker(raw, rest, tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id)
    for key in ("message", "log", "line"):
        text = raw.get(key)
        if isinstance(text, str) and _EGRESS.match(text.strip()):
            pop_path(rest, key)
            return _egress(rest, text, tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id)
    raw_time = _first(rest, _TIME)
    when = parse_timestamp(raw_time)
    if when is None:
        return NormalizeResult("failed", issues=[_time_issue(raw_time)])
    agent = _first(rest, _AGENT)
    action = _first(rest, ("action", "verb", "event", "operation"))
    result = _first(rest, ("result", "outcome", "status"))
    decoy = _DECOY.search(json.dumps(raw, default=str))
    text_action = str(action) if action else None
    if text_action and text_action.lower() in ("auth.login", "login", "authenticate", "auth") and str(result or "").lower() in ("failure", "failed", "denied", "error"):
        text_action = "auth_failed"
    tool = _first(rest, ("tool", "tool_name"))
    target = _first(rest, ("target", "resource", "object", "path"))
    dest_host = _first(rest, ("dest_host", "destination_host", "host_name_requested"))
    dest_ip = _first(rest, ("dest_ip", "destination_ip"))
    src_ip = _first(rest, ("source_ip", "src_ip", "client_ip"))
    server = _first(rest, ("server", "mcp_server"))
    schema = _first(rest, ("tool_schema",))
    host = _first(rest, ("host", "hostname", "node"))
    uid = _first(rest, ("id", "event_id"))
    fields: dict[str, Any] = {"agent": str(agent) if agent else None, "action": text_action, "tool": _text(tool, 200), "target": _text(target, 500), "server": _text(server, 200),
                              "dest_host": _text(dest_host, 300), "dest_ip": _text(dest_ip, 80), "privileged": _bool(_first(rest, ("privileged",))),
                              "tool_hash": _text(_first(rest, ("tool_hash",)), 200), "tool_description": _text(_first(rest, ("tool_description",)), 2000), "tool_schema": _text(schema, 4000),
                              "result": _text(result, 100), "src_ip": _text(src_ip, 80), "decoy_marker": decoy.group(0) if decoy else None}
    for alias in ("agent_id", "agent_name"):
        if agent and alias in raw:
            fields[alias] = str(raw[alias])
    entities: list[Entity] = []
    add_entity(entities, "user", agent)
    add_entity(entities, "host", host)
    add_entity(entities, "domain", dest_host)
    add_entity(entities, "ip", dest_ip)
    add_entity(entities, "ip", src_ip)
    return _result(tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, when=when, event_type="agent_action",
                   title=_title(str(agent) if agent else None, text_action, _text(target, 80), _text(dest_host, 80) or _text(dest_ip, 80)), entities=entities, fields=fields, rest=rest,
                   native_id=None if uid in (None, "") else str(uid)[:200], issues=[])
