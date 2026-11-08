"""Sigma rules: tag -> ATT&CK mapping and a validator the backend calls before it imports or exports a rule.

    from triagepilot.enrichment import validate_sigma, sigma_tags_to_attack
    result = validate_sigma(rule_dict_or_yaml_text)       # -> SigmaValidation (JSON-able via .to_dict())
    mapping = sigma_tags_to_attack(["attack.t1059.001", "attack.execution"])

What "valid" means here (a rule that passes can actually be evaluated against TriagePilot's normalized events):
  1. Structure: title, a logsource with at least one of category/product/service, a detection with a condition and at least one selection,
     a known `level` and `status` if present, tags as a list of strings. The condition may only name selections that exist.
  2. ATT&CK: every `attack.tNNNN[.NNN]` tag is a technique in the ATT&CK catalog (a sub-technique it does not list but whose parent it does is a
     WARNING with the parent applied; an unknown id is an ERROR), every `attack.<tactic>` tag is a real tactic, and a tactic tag that does
     not belong to a tagged technique is a warning. Group (`attack.gNNNN`) and software (`attack.sNNNN`) tags are accepted but not mapped.
  3. Logsource: the (category, product, service) triple must be served by a connector's normalizer (SUPPORTED_LOGSOURCES), so the rule has a
     source to run on.
  4. Fields: every field a detection selection tests (modifiers like `|contains` stripped) must map to a normalized field (FIELD_MAP) or to
     an entity of the normalized event; unmapped fields are ERRORS because the rule would silently never match.
The mapping tables are data, reviewed against the normalizers' field names; they are UNCALIBRATED coverage, not a claim that every Sigma rule
in the wild will import. Unsupported rules fail loudly with the reason, never silently.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .attack_data import TECHNIQUES, Technique, resolve, tactics

SIGMA_LEVELS = ("informational", "low", "medium", "high", "critical")
SIGMA_STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
_TECH_TAG = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$", re.I)
_GROUP_TAG = re.compile(r"^attack\.[gs]\d{4}$", re.I)
_TACTIC_TAG = re.compile(r"^attack\.([a-z_\-]+)$", re.I)


# ---------------------------------------------------------------- logsources -> the normalizer(s) that serve them
@dataclass(frozen=True)
class LogsourceSupport:
    normalizers: tuple[str, ...]  # keys of triagepilot.normalization.NORMALIZERS
    event_types: tuple[str, ...]  # normalized event_type values a rule on this logsource matches
    note: str = ""


# key: (category, product, service); None = not specified. Looked up from most to least specific. The event types are the ones the normalizers
# really emit (tests compare them with the normalizer sources). Logsources with NO connector are absent on purpose, so they fail validation
# instead of importing as a rule that can never match: network-wide DNS logs (only ENDPOINT DNS, Sysmon 22 / ECS, is served), identity-provider sign-in logs (Okta, Entra).
SUPPORTED_LOGSOURCES: dict[tuple[str | None, str | None, str | None], LogsourceSupport] = {
    ("process_creation", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("process_start",), "Sysmon event 1 / Security 4688 via Wazuh; Elastic Defend process events"),
    ("process_creation", "linux", None): LogsourceSupport(("wazuh", "elastic"), ("process_start",)),
    ("network_connection", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("network_conn",), "Sysmon event 3"),
    ("network_connection", "linux", None): LogsourceSupport(("wazuh", "elastic"), ("network_conn",)),
    ("file_event", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("file_change", "file_create", "file_delete"), "Sysmon events 11/23/26 via Wazuh; Elastic Defend file events"),
    ("file_event", "linux", None): LogsourceSupport(("wazuh", "elastic"), ("file_change", "file_create", "file_delete"), "Wazuh syscheck (FIM) and auditd; Elastic Defend file events"),
    ("process_access", "windows", None): LogsourceSupport(("wazuh",), ("process_access",), "Sysmon event 10 via Wazuh (LSASS access and similar)"),
    ("image_load", "windows", None): LogsourceSupport(("wazuh",), ("image_load",), "Sysmon event 7 via Wazuh"),
    ("dns_query", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("dns_query",), "Sysmon event 22 via Wazuh; ECS dns.question.name on Elastic network events"),
    ("registry_set", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("registry_set",), "Sysmon event 13 via Wazuh; ECS registry events"),
    ("registry_add", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("registry_set", "registry_change"), "Sysmon events 12/13; ECS registry events"),
    ("registry_delete", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("registry_change",), "Sysmon events 12/14; ECS registry deletions"),
    ("registry_event", "windows", None): LogsourceSupport(("wazuh", "elastic"), ("registry_set", "registry_change"), "Sysmon events 12/13/14; ECS registry events"),
    ("create_remote_thread", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("remote_thread",), "Sysmon event 8 via Wazuh (OCSF 1007 process activity)"),
    ("pipe_created", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("pipe_created",), "Sysmon events 17 (pipe created) and 18 (pipe connected) via Wazuh; fields.pipe_event says which (OCSF 1001)"),
    ("driver_load", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("driver_load",), "Sysmon event 6 via Wazuh (OCSF 1005 module activity)"),
    ("file_delete", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("file_delete",), "Sysmon events 23 (archived) and 26 (logged) via Wazuh"),
    ("file_change", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("file_time_changed",), "Sysmon event 2 (file creation time changed) via Wazuh"),
    ("create_stream_hash", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("file_stream_created",), "Sysmon event 15 (alternate data stream created) via Wazuh"),
    # PowerShell (triagepilot.normalization.powershell): the Sigma categories are the Windows channel + EventID pairs the SigmaHQ pipelines define. The event type does not carry the EventID, so the
    # classic categories (400 / 403 / 600 / 800) all select `powershell_classic`; `fields.win_event_id` tells them apart. No SigmaHQ rule uses ps_classic_script_start or the
    # (None, windows, powershell) service spelling today; both are served because the events exist and the same normalizer covers them.
    ("ps_script", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("powershell_script",), "PowerShell/Operational 4104 script block"),
    ("ps_module", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("powershell_module",), "PowerShell/Operational 4103 module / pipeline logging"),
    ("ps_classic_start", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("powershell_classic",), "Windows PowerShell 400 / 403 engine state changes"),
    ("ps_classic_provider_start", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("powershell_classic",), "Windows PowerShell 600 provider lifecycle (and 800 pipeline execution)"),
    ("ps_classic_script_start", "windows", None): LogsourceSupport(("wazuh", "winlog"), ("powershell_classic",), "Windows PowerShell 800 pipeline execution"),
    (None, "windows", "powershell"): LogsourceSupport(("wazuh", "winlog"), ("powershell_script", "powershell_module"), "PowerShell/Operational 4103 and 4104"),
    (None, "windows", "powershell-classic"): LogsourceSupport(("wazuh", "winlog"), ("powershell_classic",), "Windows PowerShell classic channel (400 / 403 / 600 / 800)"),
    (None, "windows", "security"): LogsourceSupport(("wazuh",), ("auth_success", "auth_failed", "process_start", "alert"), "Windows Security event ids (4624, 4688, ...) through Wazuh"),
    # Windows event-log channels served through the same windows_eventchannel decoder as Security: the normalizer is channel-agnostic, so each event is `alert` with win_event_id,
    # win_provider, win_channel and the event's own data fields (a rule is only importable when ALL its fields are mapped). Entries exist only for channels with real events in
    # the repo's captures (System, Application, BITS-Client, TaskScheduler, TerminalServices-LocalSessionManager, Windows Firewall, MSExchange Management); Windows Defender is
    # named by the task and served the same way but no capture holds a Defender event, so it is UNVERIFIED against real data.
    (None, "windows", "system"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "System log (7045 service install, 7036/7040 service state, ...) through Wazuh"),
    (None, "windows", "application"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Application log through Wazuh"),
    (None, "windows", "windefend"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Microsoft-Windows-Windows Defender/Operational through Wazuh (no real Defender event in the captures: unverified)"),
    (None, "windows", "bits-client"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Microsoft-Windows-Bits-Client/Operational through Wazuh"),
    (None, "windows", "taskscheduler"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Microsoft-Windows-TaskScheduler/Operational through Wazuh"),
    (None, "windows", "terminalservices-localsessionmanager"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational through Wazuh"),
    (None, "windows", "firewall-as"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall through Wazuh"),
    (None, "windows", "msexchange-management"): LogsourceSupport(("wazuh", "winlog"), ("alert",), "MSExchange Management log through Wazuh"),
    (None, "linux", "auth"): LogsourceSupport(("wazuh",), ("auth_success", "auth_failed")),
    (None, "linux", "auditd"): LogsourceSupport(("wazuh",), ("process_start", "file_change", "alert")),
    ("proxy", None, None): LogsourceSupport(("proxy",), ("proxy_request",)),
    ("webserver", None, None): LogsourceSupport(("proxy", "wazuh"), ("proxy_request", "web_request")),
    (None, "aws", "cloudtrail"): LogsourceSupport(("cloudtrail",), ("cloud_audit", "audit_log_deleted", "cross_org_data_access", "decoy_tripped")),
    (None, "kubernetes", "audit"): LogsourceSupport(("k8s_audit",), ("k8s_audit",)),
    (None, "falco", None): LogsourceSupport(("falco",), ("container_escape", "runtime_alert")),
}

# Sigma field (lower-cased, modifiers stripped) -> normalized field. A value starting with "entity:" refers to an entity of that kind.
FIELD_MAP: dict[str, str] = {
    # process
    "commandline": "fields.command_line", "image": "fields.process_name", "originalfilename": "fields.original_file_name", "processname": "fields.process_name",
    "parentimage": "fields.parent_process", "parentcommandline": "fields.parent_command_line", "currentdirectory": "fields.working_dir",
    "sourceimage": "fields.source_image", "targetimage": "fields.target_image", "grantedaccess": "fields.granted_access", "imageloaded": "fields.image_loaded",
    "signed": "fields.signed", "signature": "fields.signature", "processid": "fields.pid", "parentprocessid": "fields.parent_pid", "integritylevel": "fields.integrity_level",
    "user": "entity:user", "username": "entity:user", "targetusername": "entity:user", "subjectusername": "entity:user", "accountname": "entity:user",
    "computername": "entity:host", "hostname": "entity:host", "workstationname": "entity:host", "host": "entity:host",
    "hashes": "fields.hashes", "md5": "entity:file_hash", "sha1": "fields.hash_sha1", "sha256": "entity:file_hash", "imphash": "fields.hash_imphash",
    # windows events
    "eventid": "fields.win_event_id", "channel": "fields.win_channel", "provider_name": "fields.win_provider", "targetfilename": "fields.file_path", "targetobject": "fields.registry_path",
    "details": "fields.registry_value", "queryname": "fields.dns_query", "queryresults": "fields.dns_answer",
    "servicename": "fields.service_name", "taskname": "fields.task_name", "logontype": "fields.logon_type",
    # PowerShell (triagepilot.normalization.powershell). FIELD_MAP is global, so a name that means something else on another logsource cannot be remapped here without changing those rules:
    # `HostName` (PowerShell: the host PROGRAM, ConsoleHost) stays the machine (`entity:host`, as for every other Windows rule) and is NOT mapped to fields.host_name; `Path` and
    # `Data` mean other things on the zeek / appxdeployment / windefend and Application / MSExchange logsources, so _FIELD_SCOPE binds them to the PowerShell logsources only:
    # validate_sigma refuses them anywhere else, even if one of those logsources is served later.
    "scriptblocktext": "fields.script_block_text", "payload": "fields.payload", "contextinfo": "fields.context_info", "hostapplication": "fields.host_application",
    "engineversion": "fields.engine_version", "path": "fields.script_path", "data": "fields.data_text",
    # Sysmon 8 / 17 / 18 / 6 (create_remote_thread, pipe_created, driver_load) and the version-info resource of Sysmon 1 / 7
    "startaddress": "fields.start_address", "startfunction": "fields.start_function", "startmodule": "fields.start_module", "newthreadid": "fields.new_thread_id",
    "sourceprocessid": "fields.source_pid", "targetprocessid": "fields.target_pid", "sourceprocessguid": "fields.source_process_guid", "targetprocessguid": "fields.target_process_guid",
    "processguid": "fields.process_guid", "pipename": "fields.pipe_name", "signaturestatus": "fields.signature_status",
    "description": "fields.file_description", "product": "fields.product_name", "company": "fields.company", "fileversion": "fields.file_version", "calltrace": "fields.call_trace",
    # Windows Security / System events: services, shares, object access, credentials, logons
    "servicefilename": "fields.service_file_name", "imagepath": "fields.image_path", "sharename": "fields.share_name", "relativetargetname": "fields.relative_target_name",
    "objectname": "fields.object_name", "objecttype": "fields.object_type", "objectvaluename": "fields.object_value_name", "newvalue": "fields.new_value", "accessmask": "fields.access_mask",
    "application": "fields.application", "targetname": "fields.target_name", "authenticationpackagename": "fields.authentication_package_name",
    "logonprocessname": "fields.logon_process_name", "workstation": "fields.workstation",
    "servicestarttype": "fields.service_start_type", "servicetype": "fields.service_type", "starttype": "fields.start_type", "taskcontent": "fields.task_content",
    "taskcontentnew": "fields.task_content_new", "privilegelist": "fields.privilege_list", "objectserver": "fields.object_server", "accesslist": "fields.access_list",
    "properties": "fields.properties", "clientprocessid": "fields.client_process_id", "hivename": "fields.hive_name", "modifyingapplication": "fields.modifying_application",
    "origin": "fields.origin", "action": "fields.action", "filtername": "fields.filter_name", "samaccountname": "fields.sam_account_name",
    "subjectdomainname": "fields.subject_domain_name", "oldvalue": "fields.old_value", "hash": "fields.hashes",
    # network
    "sourceip": "fields.src_ip", "src_ip": "fields.src_ip", "destinationip": "fields.dest_ip", "dst_ip": "fields.dst_ip", "protocol": "fields.protocol", "initiated": "fields.initiated", "destinationport": "fields.dest_port",
    "sourceport": "fields.src_port", "destinationhostname": "fields.dest_host", "dest_host": "fields.dest_host",
    "cs-method": "fields.http_method", "c-uri": "fields.url_path", "cs-uri-stem": "fields.url_path", "cs-uri-query": "fields.url_query", "cs-host": "fields.dest_host",
    "sc-status": "fields.http_status", "cs-user-agent": "fields.user_agent", "c-ip": "fields.src_ip", "r-dns": "fields.dest_host", "query": "fields.dns_query", "answer": "fields.dns_answer",
    # cloudtrail
    "eventname": "fields.event_name", "eventsource": "fields.event_source", "sourceipaddress": "fields.src_ip", "useragent": "fields.user_agent", "awsregion": "fields.region",
    "useridentity.arn": "entity:user", "useridentity.type": "fields.principal_type", "requestparameters": "fields.request_parameters", "errorcode": "fields.error_code",
    "recipientaccountid": "entity:cloud_resource", "resource": "fields.resource",
    # kubernetes audit
    "verb": "fields.k8s.verb", "objectref.resource": "fields.k8s.resource", "objectref.namespace": "fields.k8s_namespace", "objectref.name": "fields.k8s.name",
    "user.username": "entity:user", "sourceips": "fields.src_ip", "responsestatus.code": "fields.http_status", "requesturi": "fields.url_path",
    # identity / cloud sign-ins
    "actor.alternateid": "entity:user", "client.ipaddress": "entity:ip", "outcome.result": "fields.outcome", "eventtype": "fields.event_name",
    "userprincipalname": "entity:user", "ipaddress": "entity:ip", "resultdescription": "fields.outcome",
    # generic keyword search target
    "message": "fields.message", "keywords": "fields.message", "title": "title",
}


# Sigma field names that FIELD_MAP binds for the logsources named here only (the category, or the service when there is none): `Path` and `Data` mean other things elsewhere
_FIELD_SCOPE: dict[str, frozenset[str]] = {
    "path": frozenset({"ps_script", "powershell"}),
    "data": frozenset({"ps_classic_start", "ps_classic_provider_start", "ps_classic_script_start", "powershell-classic"}),
}

_PRODUCED: dict[str, set[str]] = {}
# the source files that define what each normalizer emits ("endpoint" holds the process/file/network/registry/DNS fields shared by wazuh and elastic); every other normalizer
# (k8s_audit, proxy, falco, cloudtrail, ...) lives in infra.py
_NORMALIZER_MODULES = {"wazuh": ("wazuh", "endpoint", "powershell"), "winlog": ("winlog", "wazuh", "endpoint", "powershell"), "elastic": ("elastic", "endpoint")}


def produced_fields(normalizers: tuple[str, ...] | None = None) -> set[str] | None:
    """Top-level `fields` keys the named normalizers assign, read from their source (None if the normalization package is not installed).
    With no argument: the union over every normalizer. A rule on a field outside the set validates structurally but cannot match until a
    normalizer serving its logsource emits the field."""
    try:
        import triagepilot.normalization
    except ImportError:
        return None
    from triagepilot.normalization.core import assigned_field_names

    modules = sorted({m for n in normalizers for m in _NORMALIZER_MODULES.get(n, ("infra",))}) if normalizers else ["elastic", "endpoint", "infra", "wazuh"]
    found: set[str] = set()
    for mod in modules:
        if mod not in _PRODUCED:
            path = Path(triagepilot.normalization.__file__).parent / f"{mod}.py"
            _PRODUCED[mod] = assigned_field_names(path.read_text("utf-8") if path.exists() else "")
        found |= _PRODUCED[mod]
    return found


def _is_produced(target: str, normalizers: tuple[str, ...] | None) -> bool | None:
    """True/False whether the normalizers serving the rule's logsource emit this target; None if unknown (normalization package unavailable)."""
    if target.startswith("entity:") or target == "title":
        return True
    produced = produced_fields(normalizers)
    if produced is None:
        return None
    return target.removeprefix("fields.").split(".")[0] in produced


@dataclass
class TechniqueRef:
    id: str
    name: str
    tactics: tuple[str, ...]
    url: str
    exact: bool = True  # False when only the parent technique is in the catalog


@dataclass
class SigmaAttackMapping:
    techniques: list[TechniqueRef] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)  # union of the tagged tactics and the techniques' tactics
    groups_or_software: list[str] = field(default_factory=list)
    unknown_techniques: list[str] = field(default_factory=list)
    unknown_tags: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.unknown_techniques and not self.unknown_tags


def _tech_of(tag_id: str) -> Technique | None:
    return TECHNIQUES.get(tag_id)


def sigma_tags_to_attack(tags: list[str] | None) -> SigmaAttackMapping:
    """Map Sigma `attack.*` tags to catalog techniques and tactics. Non-attack tags (cve., detection., tlp.) are ignored."""
    m = SigmaAttackMapping()
    tagged_tactics: list[str] = []
    for raw in tags or []:
        tag = str(raw).strip()
        low = tag.lower()
        if not low.startswith("attack."):
            continue
        tm = _TECH_TAG.match(low)
        if tm:
            tid = f"T{tm.group(1)}" + (f".{tm.group(2)}" if tm.group(2) else "")
            t = _tech_of(tid)
            exact = True
            if t is None:  # an id the loaded ATT&CK release revoked: use its replacement and say so
                r = resolve(tid)
                if r.status == "revoked" and r.current_id in TECHNIQUES:
                    t = TECHNIQUES[r.current_id]
                    m.warnings.append(f"{tid} was revoked in the loaded ATT&CK release; mapped to its replacement {t.id}")
            if t is None and tm.group(2):  # a sub-technique we do not ship: fall back to its parent, with a warning
                t, exact = _tech_of(f"T{tm.group(1)}"), False
                if t is not None:
                    m.warnings.append(f"{tid} is not in the ATT&CK catalog; mapped to its parent {t.id}")
            if t is None:
                m.unknown_techniques.append(tid)
                continue
            if all(r.id != t.id for r in m.techniques):
                m.techniques.append(TechniqueRef(t.id, t.name, t.tactics, t.url, exact))
            continue
        if _GROUP_TAG.match(low):
            m.groups_or_software.append(tag)
            continue
        tc = _TACTIC_TAG.match(low)
        if tc:
            name = tc.group(1).replace("_", "-")
            if name in tactics():
                tagged_tactics.append(name)
                continue
        m.unknown_tags.append(tag)
    for tac in tagged_tactics:
        if m.techniques and not any(tac in t.tactics for t in m.techniques):
            m.warnings.append(f"tactic tag attack.{tac} does not belong to any of the tagged techniques")
    m.tactics = sorted({*tagged_tactics, *(x for t in m.techniques for x in t.tactics)}, key=tactics().index)
    return m


# ---------------------------------------------------------------- validation
@dataclass
class SigmaValidation:
    ok: bool
    errors: list[str]
    warnings: list[str]
    title: str | None = None
    rule_id: str | None = None
    level: str | None = None
    attack: SigmaAttackMapping = field(default_factory=SigmaAttackMapping)
    logsource: dict[str, str | None] = field(default_factory=dict)
    logsource_supported: bool = False
    normalizers: list[str] = field(default_factory=list)
    event_types: list[str] = field(default_factory=list)
    field_mapping: dict[str, str] = field(default_factory=dict)  # sigma field -> normalized field
    unmapped_fields: list[str] = field(default_factory=list)
    unproduced_fields: list[str] = field(default_factory=list)  # mapped, but no connector emits the target yet (the rule may never match)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load(rule: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(rule, dict):
        return rule, None
    if isinstance(rule, str | bytes):
        try:
            import yaml
        except ImportError:  # pragma: no cover - PyYAML is present in the backend image
            return None, "YAML text needs PyYAML installed; pass a dict instead"
        try:
            doc = yaml.safe_load(rule)  # safe_load: a rule file is untrusted input
        except yaml.YAMLError:
            return None, "the rule is not valid YAML"
        return (doc, None) if isinstance(doc, dict) else (None, "a Sigma rule must be a YAML mapping")
    return None, "a Sigma rule must be a mapping or YAML text"


def _lookup_logsource(ls: dict[str, str | None]) -> LogsourceSupport | None:
    cat, prod, svc = ls.get("category"), ls.get("product"), ls.get("service")
    for key in ((cat, prod, svc), (cat, prod, None), (cat, None, None), (None, prod, svc), (None, prod, None), (None, None, svc)):
        if key != (None, None, None) and key in SUPPORTED_LOGSOURCES:
            return SUPPORTED_LOGSOURCES[key]
    return None


def _selection_fields(sel: Any) -> list[str]:
    """Field names tested by one selection: a mapping (field|modifier: value), a list of mappings, or a list of keywords (searches the message)."""
    out: list[str] = []
    if isinstance(sel, dict):
        out += [str(k).split("|", 1)[0] for k in sel]
    elif isinstance(sel, list):
        for item in sel:
            if isinstance(item, dict):
                out += [str(k).split("|", 1)[0] for k in item]
            else:
                out.append("keywords")
    elif isinstance(sel, str):
        out.append("keywords")
    return out


_COND_WORDS = {"and", "or", "not", "of", "them", "all", "1", "any"}


def _condition_names(cond: str) -> list[str]:
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_*]*|\d+", cond)
    return [t for t in toks if t.lower() not in _COND_WORDS and not t.isdigit()]


def validate_sigma(rule: Any, *, strict: bool = False) -> SigmaValidation:
    """Validate one Sigma rule (a dict or YAML text). With strict=True, warnings are promoted to errors.
    Never raises on bad input: every problem is a message in the result."""
    errors: list[str] = []
    warnings: list[str] = []
    doc, err = _load(rule)
    if doc is None:
        return SigmaValidation(ok=False, errors=[err or "unreadable rule"], warnings=[])

    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title is required")
    level, status = doc.get("level"), doc.get("status")
    if level is not None and str(level).lower() not in SIGMA_LEVELS:
        errors.append(f"level {level!r} is not one of {', '.join(SIGMA_LEVELS)}")
    if status is not None and str(status).lower() not in SIGMA_STATUSES:
        errors.append(f"status {status!r} is not one of {', '.join(SIGMA_STATUSES)}")
    if status is not None and str(status).lower() in ("deprecated", "unsupported"):
        warnings.append(f"rule status is {status}")

    tags = doc.get("tags", [])
    if tags is not None and (not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)):
        errors.append("tags must be a list of strings")
        tags = []
    attack = sigma_tags_to_attack(tags)
    errors += [f"unknown ATT&CK technique {t} (not in the ATT&CK catalog)" for t in attack.unknown_techniques]
    errors += [f"unrecognised attack tag {t}" for t in attack.unknown_tags]
    warnings += attack.warnings
    if not attack.techniques and not attack.unknown_techniques:
        warnings.append("no ATT&CK technique tag: the rule cannot feed technique-based scoring or hunt suggestions")

    ls_raw = doc.get("logsource")
    ls: dict[str, str | None] = {}
    support: LogsourceSupport | None = None
    if not isinstance(ls_raw, dict) or not any(ls_raw.get(k) for k in ("category", "product", "service")):
        errors.append("logsource needs at least one of category, product or service")
    else:
        ls = {k: (str(ls_raw[k]).lower() if ls_raw.get(k) else None) for k in ("category", "product", "service")}
        support = _lookup_logsource(ls)
        if support is None:
            errors.append(f"logsource {ls} is not served by any connector (supported: {len(SUPPORTED_LOGSOURCES)} combinations, see SUPPORTED_LOGSOURCES)")

    det = doc.get("detection")
    mapping: dict[str, str] = {}
    unmapped: list[str] = []
    unproduced: list[str] = []
    if not isinstance(det, dict) or not det:
        errors.append("detection is required")
    else:
        cond = det.get("condition")
        conds = cond if isinstance(cond, list) else [cond]
        selections = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
        if not selections:
            errors.append("detection needs at least one selection")
        if not cond or not all(isinstance(c, str) and c.strip() for c in conds):
            errors.append("detection.condition is required (a string or a list of strings)")
        else:
            for c in conds:
                for name in _condition_names(c):
                    if "*" in name:
                        if not any(re.fullmatch(name.replace("*", ".*"), s) for s in selections):
                            errors.append(f"condition pattern {name!r} matches no selection")
                    elif name not in selections:
                        errors.append(f"condition refers to {name!r}, which is not a selection")
        for sel in selections.values():
            for f in _selection_fields(sel):
                target = FIELD_MAP.get(f.lower())
                if target is not None and f.lower() in _FIELD_SCOPE and (ls.get("category") or ls.get("service")) not in _FIELD_SCOPE[f.lower()]:
                    target = None  # the name means something else on this logsource: refused, never bound to the PowerShell field
                if target is None:
                    if f not in unmapped:
                        unmapped.append(f)
                else:
                    mapping[f] = target
                    if _is_produced(target, support.normalizers if support else None) is False and f not in unproduced:
                        unproduced.append(f)
        errors += [f"field {f!r} has no normalized equivalent, so the rule would never match" for f in unmapped]
        warnings += [f"field {f!r} maps to {mapping[f]}, which no connector emits yet: the rule may not match until one does" for f in unproduced]

    if strict and warnings:
        errors += [f"(strict) {w}" for w in warnings]
        warnings = []
    return SigmaValidation(
        ok=not errors, errors=errors, warnings=warnings, title=title if isinstance(title, str) else None, rule_id=str(doc["id"]) if doc.get("id") else None,
        level=str(level).lower() if level else None, attack=attack, logsource=ls, logsource_supported=support is not None,
        normalizers=list(support.normalizers) if support else [], event_types=list(support.event_types) if support else [], field_mapping=mapping, unmapped_fields=unmapped, unproduced_fields=unproduced,
    )
