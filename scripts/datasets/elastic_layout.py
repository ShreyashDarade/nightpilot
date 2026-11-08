"""Real captured Windows events as documents in the layout Elastic Security's detection engine stores alerts in.

TriagePilot's Elastic connector (type `elastic`, api `elasticsearch`) reads `.alerts-security.alerts-*` with a range on `@timestamp` and a sort on
(`@timestamp`, `kibana.alert.uuid`). The compose stack has no Elasticsearch/Kibana detection engine, so no document of that shape ever arrives by itself. This module
turns the SAME real events and the SAME rule table as the Wazuh direct mode (scripts/datasets/replay.py + windows_event_rules.json: selection, rule name, level) into
flat-dotted-key documents with the field names the engine writes (`kibana.alert.*`, ECS `host.*`, `user.*`, `process.*`, `source.*`, `event.*`, `winlog.*`), so the connector
and Connectors-MCP/normalization/triagepilot/normalization/elastic.py read them as they read a real deployment's alerts.

What it is: a LOADER with an Elastic-shaped output. Mode label: "real events in the engine's layout (no Kibana in the stack)".
What it is NOT:
  * no Kibana, no detection rule and no rule executor ran. Nothing here decided that an event is malicious. Like the Wazuh direct mode there is ONE rule per Windows event
    TYPE (rule id `tp-replay-<eventid>`), so an alert is "an event of that type", not a detection; it measures nothing about detection quality.
  * no `threat.*` / MITRE fields (the rule table carries no ATT&CK ids and none are invented); no `kibana.version`, no `kibana.alert.rule.parameters`.
  * every document says so: `replay: {dataset, original_timestamp, source_file, mode}` and the tags `replay` + dataset on the rule.
  * event content is only what the capture holds. ECS fields are filled from the capture's own fields (renamed, split on `DOMAIN\\user`, ports to integers, hex pids to
    integers, `Hashes` split); every capture field with no ECS home is kept under `winlog.event_data.<original name>` (as winlogbeat/Elastic Agent do). Nothing is made up
    except what the layout needs by definition: rule/alert ids (hashes of the capture file and line), severity and risk score (from the rule level), the alert reason text.
  * `@timestamp` is the (re-timed) event time, not a rule-execution time: there is no execution. `kibana.alert.original_time` equals it; the capture's own time is
    in `replay.original_timestamp`.

Elasticsearch needs the index mapped before the first bulk: with dynamic mapping `kibana.alert.uuid` becomes `text`, and the connector's sort on it then fails. Create the index
with `INDEX_BODY` (a PUT of `index_name(ts)`), or use it as the body of an index template for `.alerts-security.alerts-*`.
"""

from __future__ import annotations

import ipaddress
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay  # noqa: E402  - the shared selection and rule table; read-only use

MODE_LABEL = "real events in the engine's layout (no Kibana in the stack)"

# Elastic's severity enum is low / medium / high / critical (no "informational"). The label comes from the rule level with the SAME thresholds as the repo's own Wazuh
# normalizer (triagepilot.normalization.wazuh._LEVEL_LABEL: >=15 critical, >=12 high, >=7 medium, >=4 low, below that "informational"), so one rule level means the same severity
# whichever connector carried it; "informational" has no Elastic value and folds into low. Risk scores are Kibana's documented defaults per severity (21 / 47 / 73 / 99).
_SEVERITY = ((15, "critical", 99), (12, "high", 73), (7, "medium", 47), (0, "low", 21))

# Aliases of the engine are `.alerts-security.alerts-<space>`; the connector's default pattern is `.alerts-security.alerts-*`. The engine's own backing index
# (`.internal.alerts-security.alerts-default-000001`) does NOT match that pattern (only the alias does), so a stack without Kibana must write to a concrete index whose name
# does. It is named like the alias plus a day, the way the Wazuh replay writes `wazuh-alerts-4.x-<date>`: a rerun on the same day overwrites the same documents.
INDEX_PATTERN = ".alerts-security.alerts-*"
INDEX_BODY: dict = {
    "mappings": {
        "dynamic_templates": [{"strings_as_keyword": {"match_mapping_type": "string", "mapping": {"type": "keyword", "ignore_above": 8191}}}],
        "properties": {"@timestamp": {"type": "date"}, "kibana.alert.original_time": {"type": "date"}, "kibana.alert.uuid": {"type": "keyword"},
                       "kibana.alert.risk_score": {"type": "float"}, "message": {"type": "text"}},
    },
}

_SYSMON = "Microsoft-Windows-Sysmon/Operational"
# (channel, event id) -> (ECS event.category, ECS event.type), the vocabulary of the winlogbeat / Windows integration pipelines. Left out on purpose: Sysmon 8 (remote thread),
# 10 (process access) and 17 (pipe), 4662, 1102, 4104, 800. Their real category would be `process`, and the normalizer turns every `process` event into `process_start`,
# which would mislabel an access or a thread injection as a process creation; with no category they stay a plain `alert`, with the event id and `event.action` intact.
_ECS_KIND: dict[tuple[str, int], tuple[list[str], list[str]]] = {
    (_SYSMON, 1): (["process"], ["start"]), (_SYSMON, 3): (["network"], ["connection"]), (_SYSMON, 7): (["library"], ["start"]),
    (_SYSMON, 11): (["file"], ["creation"]), (_SYSMON, 12): (["registry"], ["change"]), (_SYSMON, 13): (["registry"], ["change"]),
    (_SYSMON, 22): (["network"], ["connection", "protocol", "info"]),
    ("Security", 4624): (["authentication"], ["start"]), ("Security", 4625): (["authentication"], ["start"]), ("Security", 4648): (["authentication"], ["start"]),
    ("Security", 4768): (["authentication"], ["start"]), ("Security", 4769): (["authentication"], ["start"]),
    ("Security", 4672): (["iam"], ["admin"]), ("Security", 4720): (["iam"], ["user", "creation"]),
    ("Security", 4688): (["process"], ["start"]), ("Security", 5140): (["network"], ["access"]),
    ("Security", 4697): (["configuration"], ["creation"]), ("Security", 4698): (["configuration"], ["creation"]), ("System", 7045): (["configuration"], ["creation"]),
}
_HASH_ALGOS = {"sha256": "sha256", "sha1": "sha1", "md5": "md5"}


def index_name(ts: datetime) -> str:
    """The concrete alerts index a document of time `ts` goes to: ``.alerts-security.alerts-default-YYYY.MM.DD`` (matches the connector's ``.alerts-security.alerts-*``)."""
    return f".alerts-security.alerts-default-{ts.astimezone(UTC):%Y.%m.%d}"


def _z(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _text(v: object) -> str | None:
    """A usable string from a capture value: not empty and not the Windows placeholder `-`."""
    if v is None or isinstance(v, (dict, list)):
        return None
    s = str(v).strip()
    return None if s in ("", "-") else s


def _ip(v: object) -> str | None:
    s = _text(v)
    if s is None:
        return None
    try:
        return str(ipaddress.ip_address(s.split("%", 1)[0]))
    except ValueError:
        return None


def _port(v: object) -> int | None:
    s = _text(v)
    try:
        p = int(s) if s is not None else None
    except ValueError:
        return None
    return p if p is not None and 0 <= p <= 65535 else None


def _num(v: object) -> int | None:
    """A decimal or `0x` hexadecimal id (Security 4688 writes pids as hex) as an integer."""
    s = _text(v)
    if s is None:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def _base(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def _hashes(text: str | None) -> dict[str, str]:
    """Sysmon `Hashes` ("SHA1=..,MD5=..,SHA256=..,IMPHASH=..") -> {algo: lower-case hex}; an entry with a wrong length is not taken (it stays in event_data)."""
    out: dict[str, str] = {}
    for part in (text or "").split(","):
        algo, _, val = part.partition("=")
        algo, val = algo.strip().lower(), val.strip().lower()
        want = {"sha256": 64, "sha1": 40, "md5": 32, "imphash": 32}.get(algo)
        if want == len(val) and all(c in "0123456789abcdef" for c in val):
            out.setdefault(algo, val)
    return out


class _Event:
    """Reads a capture event and remembers which fields were mapped to ECS, so the rest can be kept under `winlog.event_data` untouched."""

    def __init__(self, ev: dict) -> None:
        self.ev = ev
        self.used: set[str] = set()
        self.out: dict = {}

    def pick(self, *names: str, conv=_text):  # noqa: ANN001, ANN201
        for n in names:
            v = conv(self.ev.get(n))
            if v is not None:
                self.used.add(n)
                return v
        return None

    def put(self, key: str, value: object) -> None:
        if value is not None and value != "" and value != []:
            self.out.setdefault(key, value)

    def user(self, prefix: str, base: str = "user") -> None:
        """`<prefix>UserName/DomainName/UserSid` (Security events) -> user.name / user.domain / user.id."""
        self.put(f"{base}.name", self.pick(f"{prefix}UserName"))
        self.put(f"{base}.domain", self.pick(f"{prefix}DomainName"))
        self.put(f"{base}.id", self.pick(f"{prefix}UserSid"))

    def process(self, image: str, pid: tuple[str, ...], guid: tuple[str, ...]) -> None:
        exe = self.pick(image)
        if exe:
            self.put("process.executable", exe)
            self.put("process.name", _base(exe))
        self.put("process.pid", self.pick(*pid, conv=_num))
        self.put("process.entity_id", self.pick(*guid))

    def sysmon_user(self) -> None:
        """Sysmon `User` is `DOMAIN\\name` of the account the process runs as (the header's AccountName is the logging account, mapped to winlog.user instead)."""
        u = self.pick("User")
        if u:
            dom, sep, name = u.rpartition("\\")
            self.put("user.name", name)
            if sep:
                self.put("user.domain", dom)

    def hashes(self, prefix: str) -> None:
        h = _hashes(self.pick("Hashes"))
        for algo in _HASH_ALGOS:
            self.put(f"{prefix}.hash.{algo}", h.get(algo))
        self.put(f"{prefix}.pe.imphash", h.get("imphash"))

    def network_ips(self) -> None:
        self.put("source.ip", self.pick("SourceIp", "IpAddress", conv=_ip))
        self.put("source.port", self.pick("SourcePort", "IpPort", conv=_port))
        self.put("destination.ip", self.pick("DestinationIp", conv=_ip))
        self.put("destination.port", self.pick("DestinationPort", conv=_port))


def _map(e: _Event, chan: str, eid: int) -> None:  # noqa: C901, PLR0912, PLR0915 - one flat table-like function, one branch per event type
    if chan == _SYSMON:
        if eid in (8, 10):  # the acting process is the SOURCE; the target stays in event_data (ECS has no target-process fields)
            e.process("SourceImage", ("SourceProcessId", "ProcessId"), ("SourceProcessGuid", "SourceProcessGUID"))
            return
        e.process("Image", ("ProcessId",), ("ProcessGuid",))
        if eid == 1:
            e.sysmon_user()
            e.put("process.command_line", e.pick("CommandLine"))
            e.put("process.working_directory", e.pick("CurrentDirectory"))
            e.put("process.pe.original_file_name", e.pick("OriginalFileName"))
            e.put("process.pe.description", e.pick("Description"))
            e.put("process.pe.file_version", e.pick("FileVersion"))
            e.put("process.pe.product", e.pick("Product"))
            e.put("process.pe.company", e.pick("Company"))
            e.hashes("process")
            parent = e.pick("ParentImage")
            if parent:
                e.put("process.parent.executable", parent)
                e.put("process.parent.name", _base(parent))
            e.put("process.parent.command_line", e.pick("ParentCommandLine"))
            e.put("process.parent.pid", e.pick("ParentProcessId", conv=_num))
            e.put("process.parent.entity_id", e.pick("ParentProcessGuid"))
        elif eid == 3:
            e.sysmon_user()
            e.network_ips()
            e.put("destination.domain", e.pick("DestinationHostname"))
            e.put("source.domain", e.pick("SourceHostname"))
            e.put("network.transport", (e.pick("Protocol") or "").lower() or None)
            v6 = e.pick("SourceIsIpv6", conv=lambda v: _text(v).lower() if _text(v) else None)
            e.put("network.type", None if v6 is None else ("ipv6" if v6 == "true" else "ipv4"))
            ini = e.pick("Initiated", conv=lambda v: _text(v).lower() if _text(v) else None)
            e.put("network.direction", None if ini is None else ("egress" if ini == "true" else "ingress"))
        elif eid == 7:
            path = e.pick("ImageLoaded")
            if path:
                e.put("dll.path", path)
                e.put("dll.name", _base(path))
            e.hashes("dll")
            e.put("dll.pe.original_file_name", e.pick("OriginalFileName"))
            e.put("dll.pe.description", e.pick("Description"))
            e.put("dll.pe.file_version", e.pick("FileVersion"))
            e.put("dll.pe.product", e.pick("Product"))
            e.put("dll.pe.company", e.pick("Company"))
            e.put("dll.code_signature.subject_name", e.pick("Signature"))
            e.put("dll.code_signature.status", e.pick("SignatureStatus"))
        elif eid == 11:
            path = e.pick("TargetFilename")
            if path:
                e.put("file.path", path)
                e.put("file.name", _base(path))
        elif eid in (12, 13):
            e.put("registry.path", e.pick("TargetObject"))
            details = e.pick("Details") if eid == 13 else None
            e.put("registry.data.strings", [details] if details else None)
        elif eid == 22:
            e.put("dns.question.name", e.pick("QueryName"))
        return
    if chan == "Security":
        if eid in (4624, 4625):
            e.user("Target")
            e.network_ips()
            e.put("winlog.logon.type", e.pick("LogonType"))
            e.put("winlog.logon.id", e.pick("TargetLogonId"))
            e.put("process.executable", e.pick("ProcessName"))
            e.put("process.pid", e.pick("ProcessId", conv=_num))
            e.put("event.outcome", "success" if eid == 4624 else "failure")
        elif eid == 4648:
            e.user("Subject")  # who ran the logon; the credentials used are the TARGET user
            e.put("user.target.name", e.pick("TargetUserName"))
            e.put("user.target.domain", e.pick("TargetDomainName"))
            e.network_ips()
            e.put("process.executable", e.pick("ProcessName"))
            e.put("process.pid", e.pick("ProcessId", conv=_num))
        elif eid == 4688:
            # the account the new process runs as is the TARGET subject (the creator subject is often the machine account); fall back to the creator when it is blank
            e.user("Target")
            if "user.name" not in e.out:
                e.user("Subject")
            exe = e.pick("NewProcessName")
            if exe:
                e.put("process.executable", exe)
                e.put("process.name", _base(exe))
            e.put("process.command_line", e.pick("CommandLine"))
            e.put("process.pid", e.pick("NewProcessId", conv=_num))
            parent = e.pick("ParentProcessName")
            if parent:
                e.put("process.parent.executable", parent)
                e.put("process.parent.name", _base(parent))
            e.put("process.parent.pid", e.pick("ProcessId", conv=_num))
        elif eid in (4768, 4769):
            e.user("Target")
            e.network_ips()
            e.put("service.name", e.pick("ServiceName"))
            status = e.pick("Status")
            if status:
                e.put("event.outcome", "success" if _num(status) == 0 else "failure")
        else:  # 4672 4697 4698 4720 5140 1102 4662: the account that did it is the subject
            e.user("Subject")
            e.network_ips()
            e.put("service.name", e.pick("ServiceName") if eid == 4697 else None)
            if eid == 4720:
                e.put("user.target.name", e.pick("TargetUserName"))
                e.put("user.target.domain", e.pick("TargetDomainName"))
        return
    if eid == 7045:
        e.put("service.name", e.pick("ServiceName"))


def _severity(level: int) -> tuple[str, int]:
    for floor, name, risk in _SEVERITY:
        if level >= floor:
            return name, risk
    return "low", 21


def _convert(ev: dict, *, dataset: str, src: str, line: int, ts: datetime, original: str) -> tuple[dict, str, int] | None:
    base = replay.to_alert(ev, dataset=dataset, src=src, line=line, ts=ts, original=original)  # the shared selection AND rule: None means "not an interesting event"
    if base is None:
        return None
    wz, hex_id = base
    rule_id, level, rule_name = wz["rule"]["id"], int(wz["rule"]["level"]), wz["rule"]["description"]
    system = wz["data"]["win"]["system"]
    chan, eid = system["channel"], int(system["eventID"])
    what = replay.INTERESTING[(chan, eid)][0]
    doc_id = str(uuid.UUID(hex=hex_id))
    severity, risk = _severity(level)

    e = _Event(ev)
    _map(e, chan, eid)
    host = e.pick("Hostname", "Computer")
    cats, types = _ECS_KIND.get((chan, eid), ([], []))

    out: dict = {"@timestamp": _z(ts)}
    # --- the alert (what the detection engine adds)
    out.update({
        "kibana.alert.uuid": doc_id,
        "kibana.alert.rule.name": rule_name,
        "kibana.alert.rule.uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:triagepilot:replay-rule:{rule_id}")),
        "kibana.alert.rule.rule_id": rule_id,
        "kibana.alert.rule.type": "query",
        "kibana.alert.rule.category": "Custom Query Rule",
        "kibana.alert.rule.producer": "siem",
        "kibana.alert.rule.rule_type_id": "siem.queryRule",
        "kibana.alert.rule.description": f"{what}: an event of this Windows type loaded from a captured dataset; no Elastic detection rule ran",
        "kibana.alert.rule.tags": ["replay", dataset],
        "kibana.alert.rule.severity": severity,
        "kibana.alert.rule.risk_score": risk,
        "kibana.alert.severity": severity,
        "kibana.alert.risk_score": risk,
        "kibana.alert.status": "active",
        "kibana.alert.workflow_status": "open",
        "kibana.alert.depth": 1,
        "kibana.alert.original_time": _z(ts),
        "kibana.space_ids": ["default"],
        "event.kind": "signal",
    })
    # --- the event, ECS
    out["event.action"] = what
    out["event.code"] = str(eid)
    if cats:
        out["event.category"], out["event.type"] = list(cats), list(types)
    prov = e.pick("SourceName", "ProviderName")
    out["event.provider"] = prov or None
    if host:
        out["host.name"] = host
    for k, v in e.out.items():
        out.setdefault(k, v)
    sev_native = e.pick("Severity", conv=lambda v: _text(v).lower() if _text(v) else None)
    out["log.level"] = sev_native
    # --- the Windows header (winlogbeat / Elastic Agent `winlog.*`); the capture's collector (`host`, a WEC server) is the observer, not the host
    for key, names, conv in (("winlog.channel", ("Channel", "channel"), _text), ("winlog.provider_name", ("SourceName", "ProviderName"), _text),
                             ("winlog.provider_guid", ("ProviderGuid",), _text), ("winlog.record_id", ("RecordNumber",), _text), ("winlog.computer_name", ("Hostname", "Computer"), _text),
                             ("winlog.task", ("Task",), _text), ("winlog.opcode", ("Opcode",), _text), ("winlog.user.name", ("AccountName",), _text),
                             ("winlog.user.domain", ("Domain",), _text), ("winlog.user.identifier", ("UserID",), _text), ("winlog.user.type", ("AccountType",), _text),
                             ("winlog.process.pid", ("ExecutionProcessID",), _num), ("winlog.process.thread.id", ("ThreadID",), _num), ("observer.hostname", ("host",), _text)):
        out[key] = e.pick(*names, conv=conv)
    out["winlog.event_id"] = str(eid)
    msg = ev.get("Message")
    if isinstance(msg, str) and msg:
        out["message"] = msg[:2000]  # the same cap as the Wazuh replay's full_log
    # --- everything the capture holds that has no ECS home, under its own name
    mapped_elsewhere = replay._SKIP_FIELDS | e.used | {"host"}  # noqa: SLF001 - the shared list of header fields that are not event data
    for k, v in ev.items():
        if k in mapped_elsewhere or v in (None, ""):
            continue
        out[f"winlog.event_data.{str(k).replace('.', '_')}"] = v if isinstance(v, (str, int, float, bool)) else json.dumps(v)
    # --- the reason text the engine writes for an alert, from what the document really holds
    cat = f"{out['event.category'][0]} " if cats else ""
    with_proc = f" with process {out['process.name']}," if out.get("process.name") else ""
    by_user = f" by {out['user.name']}" if out.get("user.name") else ""
    on_host = f" on {host}" if host else ""
    out["kibana.alert.reason"] = f"{cat}event{with_proc}{by_user}{on_host} created {severity} alert {rule_name}."
    out["replay"] = {"dataset": dataset, "original_timestamp": original, "source_file": src, "mode": MODE_LABEL}
    return {k: v for k, v in out.items() if v is not None}, doc_id, level


def to_elastic_alert(ev: dict, *, dataset: str, src: str, line: int, ts: datetime, original: str) -> tuple[dict, str] | None:
    """One capture event as a detection-engine alert document and its id, or None where ``replay.to_alert`` returns None (the same selection and rule table).
    The id is the hash of (source file, line) that ``replay.to_alert`` uses, written as a UUID; it is also ``kibana.alert.uuid``. `ts` is the event time to write
    (already re-timed); `original` the capture's own time, kept in ``replay.original_timestamp``."""
    r = _convert(ev, dataset=dataset, src=src, line=line, ts=ts, original=original)
    return None if r is None else (r[0], r[1])


def elastic_alerts(dataset: str, per_set: int = 400, anchor: datetime | None = None, *, data: str | Path = "data/datasets") -> list[dict]:
    """The direct-mode alerts of ONE dataset as Elastic-layout documents: the same selection as ``replay.wazuh_alerts`` (the `per_set` highest-level alerts, then
    chronological), re-timed so the dataset's LAST event is `anchor` (default: now, UTC); the original timestamp stays in ``replay.original_timestamp``. `dataset` is a
    name as printed by the replay (``mordor:collection_host_msf_record_mic``) or any unique suffix (``msf_record_mic``). Raises ValueError if it names no dataset, more than
    one, or no parseable event. Deterministic for a given anchor. This is the DIRECT mapping (one rule per event type): see the module docstring before reading detection
    results from it."""
    root = Path(data)
    found = [(n, p) for n, p in replay.datasets(root) if n == dataset or n.split(":", 1)[-1] == dataset or n.endswith(dataset)]
    if len(found) != 1:
        raise ValueError(f"{dataset!r} matches {len(found)} datasets under {root}: {[n for n, _ in found] or 'none'}")
    name, path = found[0]
    evs = [(n, e, ts) for n, e in replay.read_events(path) if (ts := replay._ts_of(e)) is not None]  # noqa: SLF001 - same timestamp reading as the Wazuh mode
    if not evs:
        raise ValueError(f"{name}: no parseable events in {path.name}")
    shift = (anchor or datetime.now(UTC)) - max(x[2] for x in evs)
    built = [r for n, e, ts in evs if (r := _convert(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat()))]
    built.sort(key=lambda r: (-r[2], r[0]["@timestamp"]))
    return [r[0] for r in sorted(built[:per_set], key=lambda r: r[0]["@timestamp"])]


__all__ = ["INDEX_BODY", "INDEX_PATTERN", "MODE_LABEL", "elastic_alerts", "index_name", "to_elastic_alert"]
