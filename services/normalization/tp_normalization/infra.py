"""Infrastructure / agent-containment log normalizers (Phase 1.5): Kubernetes audit, package-registry proxy,
runtime sensor (Falco-shaped), CloudTrail-shaped cloud audit and the log-pipeline gap detector.

Field names follow the contract agreed with the AI plane (risk-policy-1.1 forced-Critical rules read them):
``src_zone``, ``dest_host``, ``url_path``, ``egress_allowlisted``, ``proxy``, ``k8s{verb,resource,role_ref,subject,namespace}``,
``cluster_admin_binding``, ``authorized_change``, ``log_source``, ``audit_log_tampered``, ``gap_seconds``,
``actor_org``/``target_org``/``resource``. Conservative by design: ``authorized_change`` is set ONLY when a change ticket
AND a known automation identity both match (absence means "unexpected"); ``egress_allowlisted`` is true only when both the
destination and the request path match the zone's approved pattern.
"""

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
    parse_timestamp,
    pop_path,
    snapshot_remaining,
)

PARSER_VERSION = "infra-1.0.0"

ZONE_TOKENS = ("sandbox", "eval", "ci")
APPROVED_EGRESS = {  # destinations a zone may talk to (via the package cache) - everything else is not allowlisted
    "sandbox": {"pkg-registry-cache.internal", "models.internal"},
    "eval": {"pkg-registry-cache.internal", "models.internal"},
    "ci": {"pkg-registry-cache.internal", "github.com", "registry.npmjs.org"},
}
AUTOMATION_PREFIXES = ("system:serviceaccount:gitops:", "system:serviceaccount:argocd:")
_TICKET = re.compile(r"^CHG-\d{3,}$")
_SUSPICIOUS_PATH = re.compile(r"(\.\./|%2e%2e|\?url=|[?&]target=|/admin|169\.254\.169\.254|metadata|/proc/|file://)", re.I)
_LOG_TAMPER_EVENTS = {"DeleteTrail", "StopLogging", "UpdateTrail", "PutEventSelectors", "DeleteLogGroup", "DeleteFlowLogs"}
_DATA_EVENTS = {"GetObject", "ListBucket", "CopyObject", "GetBucketAcl", "ListObjects", "ListObjectsV2"}


_STS_ARN = re.compile(r"^arn:(aws[a-z-]*):sts::(\d{12}):assumed-role/([\w+=,.@-]+)/([\w+=,.@-]+)$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_PROVIDER_ID = re.compile(r"^aws:///[a-z0-9-]+/(i-[0-9a-f]{8,17})$")


def role_arn_from_session(arn: Any) -> str | None:
    """Canonical IAM role ARN for an sts assumed-role session ARN (structural rewrite; never from free text)."""
    m = _STS_ARN.match(str(arn or ""))
    return f"arn:{m.group(1)}:iam::{m.group(2)}:role/{m.group(3)}" if m else None


def instance_from_session(arn: Any) -> str | None:
    """EC2 instance-profile sessions are named after the instance (assumed-role/<role>/i-0abc...)."""
    m = _STS_ARN.match(str(arn or ""))
    return m.group(4) if m and _INSTANCE_ID.match(m.group(4)) else None


def instance_from_provider_id(value: Any) -> str | None:
    """Bare instance id from a Kubernetes node ``spec.providerID`` (aws:///az/i-0abc...)."""
    m = _PROVIDER_ID.match(str(value or ""))
    return m.group(1) if m else None


def zone_of(*tokens: Any, explicit: Any = None) -> str | None:
    if isinstance(explicit, str) and explicit:
        return explicit.lower()
    text = " ".join(str(t).lower() for t in tokens if t)
    for zone in ZONE_TOKENS:
        if re.search(rf"(^|[^a-z]){zone}([^a-z]|$)", text):
            return zone
    return None


def _label(entities: list[Entity], kind: str, zone: str | None) -> None:
    if zone:
        for e in entities:
            if e.kind == kind and zone not in e.labels:
                e.labels = [*e.labels, zone]


def _fail(issues: list[ParseIssue]) -> NormalizeResult:
    return NormalizeResult("failed", issues=issues)


def _finish(
    *, source: str, tenant_id: str, raw_event_id: str, event_id: str, event_time: Any, event_type: str, title: str,
    entities: list[Entity], fields: dict[str, Any], rest: dict[str, Any], techniques: list[str], native_event_id: str | None,
    severity: str | None = None, ocsf: int | None = None, issues: list[ParseIssue] | None = None,
) -> NormalizeResult:
    issues = issues or []
    if not entities:
        issues.append(ParseIssue("NO_ENTITIES", "$", "no entities could be extracted"))
    ev = NormalizedEvent(
        id=event_id, tenant_id=tenant_id, raw_event_id=raw_event_id, source=source, source_event_id=native_event_id,
        event_time=event_time, event_type=event_type, ocsf_class_uid=ocsf, severity_native=severity, title=title[:300],
        entities=entities, fields={k: v for k, v in fields.items() if v is not None}, extensions=clip_tree(rest),
        attack_techniques=clean_techniques(techniques), schema_version=SCHEMA_VERSION, parser_version=PARSER_VERSION,
    )
    return NormalizeResult("mapped" if not issues else "partial", ev, issues, native_alert_id=None, native_event_id=native_event_id)


def _require_time(rest: dict[str, Any], *paths: str) -> tuple[Any, list[ParseIssue]]:
    raw = None
    for p in paths:
        v = pop_path(rest, p)
        if raw is None and v is not None:
            raw = v
    t = parse_timestamp(raw)
    if raw is None:
        return None, [ParseIssue("MISSING_REQUIRED_FIELD", paths[0], f"{paths[0]} is required")]
    if t is None:
        return None, [ParseIssue("BAD_TIMESTAMP", paths[0], "timestamp is not ISO-8601 or epoch")]
    return t, []


# ------------------------------------------------------------------ Kubernetes audit (audit.k8s.io/v1 Event)


def normalize_k8s_audit(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "stageTimestamp", "requestReceivedTimestamp")
    verb = pop_path(rest, "verb")
    if not isinstance(verb, str) or not verb:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "verb", "verb is required"))
    if issues:
        return _fail(issues)
    audit_id = pop_path(rest, "auditID")
    username = pop_path(rest, "user.username")
    pop_path(rest, "user.groups")
    resource = pop_path(rest, "objectRef.resource") or ""
    name = pop_path(rest, "objectRef.name")
    namespace = pop_path(rest, "objectRef.namespace") or ""
    pop_path(rest, "objectRef.apiGroup")
    pop_path(rest, "objectRef.apiVersion")
    uri = pop_path(rest, "requestURI")
    code = pop_path(rest, "responseStatus.code")
    for k in ("kind", "apiVersion", "level", "stage", "userAgent"):
        pop_path(rest, k)
    src_ips = pop_path(rest, "sourceIPs") or []
    role_ref = pop_path(rest, "requestObject.roleRef.name")
    pop_path(rest, "requestObject.roleRef")
    subjects = pop_path(rest, "requestObject.subjects")
    annotations = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else {}
    ticket = annotations.get("change.ticket") or annotations.get("triagepilot.io/change-ticket")
    pod_name = annotations.get("authentication.k8s.io/pod-name")
    irsa_role = annotations.get("eks.amazonaws.com/role-arn")  # API-server/ServiceAccount annotation (authoritative)
    pop_path(rest, "annotations")

    is_binding = resource in {"clusterrolebindings", "rolebindings"} and verb in {"create", "update", "patch"}
    cluster_admin = bool(is_binding and role_ref == "cluster-admin")
    zone = zone_of(namespace, username, explicit=annotations.get("zone"))
    k8s = {"verb": verb, "resource": resource, "role_ref": role_ref, "subject": username, "namespace": namespace}
    fields: dict[str, Any] = {
        "k8s": {k: v for k, v in k8s.items() if v}, "request_uri": clip(uri), "response_code": code, "src_zone": zone,
        "binding_subjects": subjects if isinstance(subjects, list) else None,
    }
    if cluster_admin:
        fields["cluster_admin_binding"] = True
    if ticket and _TICKET.match(str(ticket)) and isinstance(username, str) and username.startswith(AUTOMATION_PREFIXES):
        fields["authorized_change"] = True  # ticket AND known automation identity; otherwise stays absent ("unexpected")
    entities: list[Entity] = []
    add_entity(entities, "user", username)
    if isinstance(irsa_role, str) and _ROLE_ARN.match(irsa_role) and isinstance(username, str) and username.startswith("system:serviceaccount:"):
        add_entity(entities, "user", irsa_role)  # canonical cloud identity this service account assumes
    for ip in src_ips if isinstance(src_ips, list) else [src_ips]:
        add_entity(entities, "ip", ip)
    if resource:
        add_entity(entities, "cloud_resource", f"k8s:{resource}/{name}" if name else f"k8s:{resource}")
    if pod_name:  # the pod that made the call: lets correlation join API-server events to proxy/runtime events
        add_entity(entities, "host", pod_name)
    elif zone and isinstance(username, str):
        add_entity(entities, "host", username.rsplit(":", 1)[-1])
    _label(entities, "host", zone)
    title = (f"Kubernetes: {verb} {resource}{'/' + str(name) if name else ''} by {username}"
             if not cluster_admin else f"Kubernetes: ClusterRoleBinding to cluster-admin created by {username}")
    techniques = ["T1098"] if cluster_admin else (["T1078.004"] if verb in {"impersonate"} else [])
    return _finish(source="k8s_audit", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type="k8s_audit", title=title, entities=entities, fields=fields, rest=rest, techniques=techniques,
                   native_event_id=None if audit_id is None else str(audit_id), severity="critical" if cluster_admin else "informational", ocsf=6003)


# ------------------------------------------------------------------ package-registry / egress proxy


def normalize_proxy(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "@timestamp", "timestamp")
    host = pop_path(rest, "url.host") or pop_path(rest, "destination.host")
    if not host:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "url.host", "destination host is required"))
    if issues:
        return _fail(issues)
    path = pop_path(rest, "url.path") or "/"
    proxy = pop_path(rest, "proxy.name")
    client_ip = pop_path(rest, "client.ip")
    pod = pop_path(rest, "client.pod")
    namespace = pop_path(rest, "client.namespace")
    status = pop_path(rest, "http.response.status_code")
    method = pop_path(rest, "http.request.method")
    pop_path(rest, "destination.host")
    dest_ip = pop_path(rest, "destination.ip")
    uid = pop_path(rest, "event.id")
    zone = zone_of(namespace, pod, explicit=pop_path(rest, "client.zone"))
    anomalies = sorted({m.group(0).lower() for m in _SUSPICIOUS_PATH.finditer(str(path))})
    approved = APPROVED_EGRESS.get(zone or "", set())
    # true only if the destination is on the zone's approved list AND the path looks like a normal package fetch
    allowlisted = bool(zone and str(host).lower() in approved and not anomalies)
    fields: dict[str, Any] = {
        "src_zone": zone, "dest_host": str(host), "url_path": clip(path, 500), "egress_allowlisted": allowlisted,
        "proxy": proxy, "http_method": method, "http_status": status, "src_ip": client_ip, "dst_ip": dest_ip,
        "url_path_anomalies": anomalies or None,
    }
    entities: list[Entity] = []
    add_entity(entities, "host", pod)
    add_entity(entities, "ip", client_ip)
    add_entity(entities, "domain", host)
    add_entity(entities, "ip", dest_ip)
    _label(entities, "host", zone)
    techniques = ["T1190"] if anomalies else []
    title = f"Proxy request from {pod or client_ip} to {host}{path if len(str(path)) < 60 else str(path)[:57] + '...'}"
    if not allowlisted and zone:
        title = "Egress not allowlisted: " + title
    return _finish(source="proxy", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type="proxy_request", title=title, entities=entities, fields=fields, rest=rest, techniques=techniques,
                   native_event_id=None if uid is None else str(uid), severity="high" if (anomalies and zone) else "informational", ocsf=4002)


# ------------------------------------------------------------------ runtime sensor (Falco-shaped)

_ESCAPE_RULES = re.compile(r"(container escape|escape to host|mount host|nsenter|privileged container|release_agent|runc|cgroup)", re.I)


def normalize_falco(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "time", "timestamp")
    rule = pop_path(rest, "rule")
    if not isinstance(rule, str) or not rule:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "rule", "rule is required"))
    if issues:
        return _fail(issues)
    prio = pop_path(rest, "priority")
    output = pop_path(rest, "output")
    of = rest.pop("output_fields", None)
    of = of if isinstance(of, dict) else {}

    def f(key: str) -> Any:  # Falco output_fields use flat dotted keys ("k8s.pod.name")
        return of.pop(key, None)

    pod, namespace, node = f("k8s.pod.name"), f("k8s.ns.name"), pop_path(rest, "hostname")
    proc, cmd, user, cid = f("proc.name"), f("proc.cmdline"), f("user.name"), f("container.id")
    explicit_zone = f("zone")
    if of:  # keep any other sensor fields (FR-005)
        rest["output_fields"] = of
    uid = pop_path(rest, "uuid")
    zone = zone_of(namespace, pod, explicit=explicit_zone)
    escape = bool(_ESCAPE_RULES.search(rule) or _ESCAPE_RULES.search(str(output or "")))
    entities: list[Entity] = []
    add_entity(entities, "host", pod)
    add_entity(entities, "host", node)
    instance = instance_from_provider_id(of.pop("k8s.node.provider_id", None))  # authoritative node record, not free text
    add_entity(entities, "host", instance)
    add_entity(entities, "user", user)
    add_entity(entities, "process", proc)
    _label(entities, "host", zone)
    fields: dict[str, Any] = {"src_zone": zone, "rule": rule, "container_id": cid, "process_name": proc,
                              "command_line": clip(cmd), "k8s_namespace": namespace, "message": clip(output)}
    return _finish(source="falco", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type="container_escape" if escape else "runtime_alert", title=f"Runtime: {rule}", entities=entities,
                   fields=fields, rest=rest, techniques=["T1611"] if escape else [],
                   native_event_id=None if uid is None else str(uid), severity=str(prio).lower() if prio else None, ocsf=1007)


# ------------------------------------------------------------------ CloudTrail-shaped cloud audit


def normalize_cloudtrail(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "eventTime")
    name = pop_path(rest, "eventName")
    if not isinstance(name, str) or not name:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "eventName", "eventName is required"))
    if issues:
        return _fail(issues)
    source = pop_path(rest, "eventSource")
    actor_arn = pop_path(rest, "userIdentity.arn")
    actor_org = pop_path(rest, "userIdentity.accountId")
    principal_type = pop_path(rest, "userIdentity.type")  # Root | IAMUser | AssumedRole | AWSService | FederatedUser ...: structure, not a username
    target_org = pop_path(rest, "recipientAccountId")
    bucket = pop_path(rest, "requestParameters.bucketName")
    key = pop_path(rest, "requestParameters.key")
    pop_path(rest, "requestParameters")
    ip = pop_path(rest, "sourceIPAddress")
    uid = pop_path(rest, "eventID")
    pop_path(rest, "eventVersion")
    mfa_used = pop_path(rest, "additionalEventData.MFAUsed")  # console sign-in: "Yes" | "No"
    login_result = pop_path(rest, "responseElements.ConsoleLogin")  # "Success" | "Failure"
    resource = f"s3://{bucket}/{key}" if bucket and key else (f"s3://{bucket}" if bucket else None)
    entities: list[Entity] = []
    issuer = pop_path(rest, "userIdentity.sessionContext.sessionIssuer.arn")
    web_subject = pop_path(rest, "userIdentity.userName")
    add_entity(entities, "user", actor_arn)  # session ARN, kept as-is
    role = issuer if (isinstance(issuer, str) and _ROLE_ARN.match(issuer)) else role_arn_from_session(actor_arn)
    if role:
        add_entity(entities, "user", role)  # canonical role ARN: joins cloud activity to the workload that assumed it
    if name == "AssumeRoleWithWebIdentity" and isinstance(web_subject, str) and web_subject.startswith("system:serviceaccount:"):
        add_entity(entities, "user", web_subject)  # IRSA/OIDC subject: direct link to the Kubernetes service account
    instance = instance_from_session(actor_arn)
    if instance:
        add_entity(entities, "host", instance)  # node-role sessions are named after the instance id
    add_entity(entities, "ip", ip)
    if resource:
        add_entity(entities, "cloud_resource", resource)
    fields: dict[str, Any] = {"event_name": name, "event_source": source, "src_ip": ip, "resource": resource}
    if isinstance(principal_type, str) and re.fullmatch(r"[A-Za-z]{2,40}", principal_type):
        fields["principal_type"] = principal_type  # rules key on this (an AWS root session is type "Root"), never on the string "root" in a name
    techniques: list[str] = []
    event_type, title, severity = "cloud_audit", f"Cloud audit: {name}", "informational"
    if name in _LOG_TAMPER_EVENTS:
        event_type, title, severity = "audit_log_deleted", f"Audit logging disabled or deleted: {name}", "critical"
        fields.update(log_source="cloudtrail", audit_log_tampered=True)
        techniques = ["T1070", "T1562.008"]
    elif name in _DATA_EVENTS and actor_org and target_org and str(actor_org) != str(target_org):
        event_type, title, severity = "cross_org_data_access", f"Cross-organization data access: {name} on {resource}", "high"
        fields.update(actor_org=str(actor_org), target_org=str(target_org))
        techniques = ["T1530"]
    ocsf = 6003
    if name == "ConsoleLogin":  # a sign-in is an authentication event; rules need the MFA fact as a boolean, not buried in free text
        ocsf = 3002
        if login_result == "Failure":
            event_type, title, severity = "auth_failed", "AWS console sign-in failed", "low"
        else:
            event_type, title = "auth_success", f"AWS console sign-in ({fields.get('principal_type', 'unknown principal')})"
        if mfa_used in ("Yes", "No"):
            fields["mfa_enabled"] = mfa_used == "Yes"  # omitted when CloudTrail did not say: unknown is not "no MFA"
    return _finish(source="cloudtrail", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type=event_type, title=title, entities=entities, fields=fields, rest=rest, techniques=techniques,
                   native_event_id=None if uid is None else str(uid), severity=severity, ocsf=ocsf)


# ------------------------------------------------------------------ decoy tripwire (produced by the backend decoy service)


def normalize_decoy(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "timestamp")
    name = pop_path(rest, "decoy_name")
    if not name:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "decoy_name", "decoy_name is required"))
    if issues:
        return _fail(issues)
    uid = pop_path(rest, "decoy_id")
    kind = pop_path(rest, "decoy_kind")
    placement = pop_path(rest, "placement")
    observed = pop_path(rest, "observed_in")
    actor = pop_path(rest, "actor")
    entities: list[Entity] = []
    add_entity(entities, "cloud_resource", f"decoy:{name}")
    _label(entities, "cloud_resource", "decoy")
    for e in entities:
        if "decoy" not in e.labels:
            e.labels = [*e.labels, "decoy"]
    add_entity(entities, "user", actor)
    fields = {"decoy_tripped": True, "decoy_kind": kind, "placement": placement, "observed_in": observed}
    return _finish(source="decoy", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type="decoy_tripped", title=f"Decoy tripped: {name} ({kind})", entities=entities, fields=fields, rest=rest,
                   techniques=["T1552"], native_event_id=None if uid is None else f"{uid}:{t.isoformat()}", severity="critical", ocsf=6003)


# ------------------------------------------------------------------ log-pipeline gap detector


def normalize_log_pipeline(raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    if not isinstance(raw, dict):
        return _fail([ParseIssue("NOT_AN_OBJECT", "$", "event must be a JSON object")])
    rest = snapshot_remaining(raw)
    t, issues = _require_time(rest, "timestamp", "@timestamp")
    kind = pop_path(rest, "type")
    log_source = pop_path(rest, "log_source")
    if kind not in {"gap", "deleted"}:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "type", "type must be 'gap' or 'deleted'"))
    if not log_source:
        issues.append(ParseIssue("MISSING_REQUIRED_FIELD", "log_source", "log_source is required"))
    if issues:
        return _fail(issues)
    gap = pop_path(rest, "gap_seconds")
    uid = pop_path(rest, "id")
    host = pop_path(rest, "host")
    entities: list[Entity] = []
    add_entity(entities, "cloud_resource", f"log:{log_source}")
    add_entity(entities, "host", host)
    instance_raw = pop_path(rest, "instance_id")
    if isinstance(instance_raw, str) and _INSTANCE_ID.match(instance_raw):
        add_entity(entities, "host", instance_raw)  # the node (instance) the log pipeline runs on, if known
    fields: dict[str, Any] = {"log_source": str(log_source), "audit_log_tampered": True, "gap_seconds": gap if kind == "gap" else None}
    return _finish(source="log_pipeline", tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id, event_time=t,
                   event_type="audit_log_gap" if kind == "gap" else "audit_log_deleted",
                   title=f"Audit log {'gap' if kind == 'gap' else 'deleted'}: {log_source}" + (f" ({gap}s)" if kind == "gap" and gap else ""),
                   entities=entities, fields=fields, rest=rest, techniques=["T1070"], native_event_id=None if uid is None else str(uid),
                   severity="critical", ocsf=6003)
