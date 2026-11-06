"""Ticketing connectors (spec 10.1 "Ticketing / collaboration", FR-017): Jira Cloud (REST v3) and ServiceNow (Table API).

This module is the protocol layer only: manifests, request builders, response parsing and outcome classification. It does no I/O of its own
beyond the injected ``httpx.Client`` (the API hands it the SSRF-guarded one, TLS verification on) and it never logs, raises or returns anything that
contains a credential or a response body. Retries, the delivery log and idempotency bookkeeping live in the API (``ticketing_runtime``).

Wire shapes, checked against the vendors' published references (see ``known_limitations`` for what could not be checked):

* **Jira Cloud** (OpenAPI ``swagger-v3.v3.json``)
  * create ``POST /rest/api/3/issue`` ``{"fields": {project, summary, issuetype, description (ADF), labels, priority}}`` -> 201 ``{id, key, self}``;
    400 / 401 / 403 / 422 documented.
  * comment ``POST /rest/api/3/issue/{idOrKey}/comment`` ``{"body": ADF}`` -> 201 ``{id, ...}``; 400 / 401 / 404 / 413.
  * transitions ``GET .../transitions`` -> ``{"transitions": [{id, name, to}]}``; ``POST .../transitions`` ``{"transition": {"id"}}`` -> 204; 409 = a
    conflicting update (retryable).
  * lookup ``GET /rest/api/3/search/jql?jql=...&fields=key&maxResults=2`` -> ``{"issues": [{id, key}], "isLast"}`` (the old ``/rest/api/3/search`` is
    being removed). Search is eventually consistent ("recent updates might not be immediately visible").
  * auth: HTTP basic (``email:api_token``) or an OAuth 2.0 bearer token. 429 carries ``Retry-After`` in seconds (some transient 503s too).
  * Jira has NO idempotency key for issue creation: duplicates are prevented by storing the issue id and, before any re-create, looking the
    issue up by the label ``triagepilot-<key>`` that every created issue carries.
* **ServiceNow Table API**
  * create ``POST /api/now/table/{table}`` (name/value body) -> 201 ``{"result": {sys_id, number, ...}}``; update ``PATCH /api/now/table/{table}/{sys_id}``
    -> 200; query ``GET /api/now/table/{table}?sysparm_query=...&sysparm_fields=...&sysparm_limit=...`` -> 200 ``{"result": [...]}`` (empty array when none).
  * 429 when an inbound rate-limit rule denies a request, with ``Retry-After`` (seconds) and ``X-RateLimit-*``; error body
    ``{"error": {"message", "detail"}, "status": "failure"}``.
  * no idempotency key either: every created record carries ``correlation_id = <key>`` and a re-create is preceded by a query on it.
  * work notes are appended by PATCHing the journal field ``work_notes``.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

from .manifests import ConnectorManifest

TYPES = ("jira", "servicenow")
SEVERITIES = ("critical", "high", "medium", "low")
MAX_RETRY_AFTER_S = 3600.0
DEFAULT_TIMEOUT_S = 10.0
# The API's delivery runner backs off 30 s, 2 min, 10 min, 30 min, 2 h after attempts 1..5 (a Retry-After longer than that wins); a 6th failure is final.
BACKOFF_S = (30, 120, 600, 1800, 7200)
MAX_ATTEMPTS = len(BACKOFF_S) + 1
LABEL_PREFIX = "triagepilot-"
_SAFE_LABEL = re.compile(r"[^A-Za-z0-9_.-]")
_SN_IMPACT_URGENCY = ("1/1", "1/2", "1/3", "2/1", "2/2", "2/3", "3/1", "3/2", "3/3")

# ------------------------------------------------------------------ manifests

_RETRY = ("Every create, comment and transition is a queued delivery: attempted at most 6 times with backoff 30 s, 2 min, 10 min, 30 min, 2 h; "
          "429 and 503 honour Retry-After (capped at 1 h); 401/403/404/400/422 are final at once (no retry storm). Each attempt is a row in the "
          "delivery history; an admin can re-queue a dead delivery.")
_TRIGGER_FIELDS = (
    {"name": "on_case_created", "label": "Open a ticket when a case is created", "type": "boolean", "required": False, "default": True},
    {"name": "on_case_escalated", "label": "Open a ticket when a case's severity is raised to the threshold", "type": "boolean", "required": False, "default": True},
    {"name": "min_severity", "label": "Lowest case severity that opens a ticket automatically", "type": "enum", "required": False, "default": "high",
     "options": list(SEVERITIES), "help": "The create_ticket response action opens a ticket whatever the severity."},
    {"name": "sync_updates", "label": "Add case status and severity changes as comments", "type": "boolean", "required": False, "default": True},
    {"name": "sync_comments", "label": "Copy analyst comments to the ticket", "type": "boolean", "required": False, "default": False,
     "help": "Off by default: comments may hold details your ticket system's audience should not see."},
    {"name": "timeout_s", "label": "Request timeout (seconds)", "type": "integer", "required": False, "default": 10, "min": 1, "max": 60},
)

JIRA = ConnectorManifest(
    "jira", "1.0", title="Jira Cloud", category="ticketing",
    description="Opens a Jira issue for a case (on creation, escalation or an approved create_ticket action), stores its key and link on the case, "
                "adds case updates as comments and can move the issue through a workflow transition when the case closes.",
    supported_actions=("create_ticket",), capabilities=("actions", "tickets"),
    required_scopes=("Jira project permissions: Browse projects, Create issues, Add comments, Transition issues (classic scopes write:jira-work + read:jira-work for OAuth 2.0)",),
    egress_destinations=("customer Jira Cloud site (https://<site>.atlassian.net)",), required_config=("base_url", "project_key"),
    fields_collected=("sent, not collected: case title, severity, status, case id and console link, status/severity changes; analyst comments only with sync_comments",),
    supported_versions=("Jira Cloud platform REST API v3",),
    rate_limit="One request per delivery (two for a transition, three for a re-create after an unclear outcome). 429 and Retry-After are honoured.",
    retry_policy=_RETRY,
    licensing_note="Uses your Jira site and your licences; no Atlassian code is redistributed.",
    secret_label="API token", secret_format="email:api_token (auth=basic, an Atlassian account API token) or an OAuth 2.0 access token (auth=bearer)",
    known_limitations=(
        "Jira has no idempotency key for issue creation: duplicates are prevented by the stored issue id plus a label lookup before any re-create; "
        "Jira search is eventually consistent, so an issue created moments before a timed-out attempt may not be found yet (retries wait at least 30 s)",
        "Descriptions and comments are sent as plain-text Atlassian Document Format paragraphs",
        "The issue URL is <base_url>/browse/<key> (the site's browse convention; the API returns only the REST 'self' link)",
        "OAuth 2.0 (3LO) token refresh is not performed: a bearer token must be rotated before it expires",
        "Jira Server / Data Center (REST v2) is not supported",
        "Required custom fields on the create screen are not filled: configure the issue type so summary/description/priority suffice",
        "Closing runs the named transition; when it is no longer offered, an issue whose status has the same name counts as done, otherwise the "
        "delivery fails with transition_unavailable",
    ),
    config_fields=(
        {"name": "base_url", "label": "Jira site URL", "type": "url", "required": True, "help": "e.g. https://acme.atlassian.net"},
        {"name": "project_key", "label": "Project key", "type": "string", "required": True, "help": "e.g. SEC"},
        {"name": "issue_type", "label": "Issue type", "type": "string", "required": False, "default": "Task"},
        {"name": "auth", "label": "Authentication", "type": "enum", "required": False, "default": "basic", "options": ["basic", "bearer"]},
        {"name": "priority_critical", "label": "Jira priority for critical cases", "type": "string", "required": False, "default": "Highest"},
        {"name": "priority_high", "label": "Jira priority for high cases", "type": "string", "required": False, "default": "High"},
        {"name": "priority_medium", "label": "Jira priority for medium cases", "type": "string", "required": False, "default": "Medium"},
        {"name": "priority_low", "label": "Jira priority for low cases", "type": "string", "required": False, "default": "Low"},
        {"name": "close_transition", "label": "Transition to run when the case closes", "type": "string", "required": False, "default": "",
         "help": "Transition name, e.g. Done. Empty = leave the issue as it is."},
        *_TRIGGER_FIELDS,
    ),
)

SERVICENOW = ConnectorManifest(
    "servicenow", "1.0", title="ServiceNow", category="ticketing",
    description="Creates a ServiceNow record (an incident by default) for a case through the Table API, stores its number and link on the case, adds case "
                "updates as work notes and can resolve the record when the case closes.",
    supported_actions=("create_ticket",), capabilities=("actions", "tickets"),
    required_scopes=("A user with create/write on the target table (e.g. itil for incident) and read on it for the duplicate check",),
    egress_destinations=("customer ServiceNow instance (https://<instance>.service-now.com)",), required_config=("base_url",),
    fields_collected=("sent, not collected: case title, severity, status, case id and console link, status/severity changes; analyst comments only with sync_comments",),
    supported_versions=("ServiceNow Table API (/api/now/table), current releases",),
    rate_limit="One request per delivery (two for a re-create after an unclear outcome). Inbound rate-limit rules answer 429 + Retry-After, which is honoured.",
    retry_policy=_RETRY,
    licensing_note="Uses your ServiceNow instance and your licences.",
    secret_label="Credentials", secret_format="user:password (auth=basic, an integration user) or an OAuth access token (auth=bearer)",
    known_limitations=(
        "The Table API has no idempotency key: duplicates are prevented by the stored sys_id plus a correlation_id lookup before any re-create",
        "Priority is set through impact and urgency; the instance's priority lookup rules decide the resulting priority",
        "Resolving on close sets state, close_code and close_notes; instances with extra mandatory resolution fields (data policies) refuse it "
        "and the delivery is shown as failed",
        "correlation_id is the task-table field ServiceNow reserves for external ids; it is described in community and partner documentation, "
        "the Table API reference itself does not list per-table fields",
        "OAuth token refresh is not performed: a bearer token must be rotated before it expires",
    ),
    config_fields=(
        {"name": "base_url", "label": "Instance URL", "type": "url", "required": True, "help": "e.g. https://acme.service-now.com"},
        {"name": "table", "label": "Table", "type": "string", "required": False, "default": "incident"},
        {"name": "auth", "label": "Authentication", "type": "enum", "required": False, "default": "basic", "options": ["basic", "bearer"]},
        {"name": "assignment_group", "label": "Assignment group (sys_id or name)", "type": "string", "required": False, "default": ""},
        {"name": "category", "label": "Category", "type": "string", "required": False, "default": ""},
        {"name": "impact_urgency_critical", "label": "Impact/urgency for critical cases", "type": "enum", "required": False, "default": "1/1", "options": list(_SN_IMPACT_URGENCY)},
        {"name": "impact_urgency_high", "label": "Impact/urgency for high cases", "type": "enum", "required": False, "default": "1/2", "options": list(_SN_IMPACT_URGENCY)},
        {"name": "impact_urgency_medium", "label": "Impact/urgency for medium cases", "type": "enum", "required": False, "default": "2/2", "options": list(_SN_IMPACT_URGENCY)},
        {"name": "impact_urgency_low", "label": "Impact/urgency for low cases", "type": "enum", "required": False, "default": "3/3", "options": list(_SN_IMPACT_URGENCY)},
        {"name": "resolve_on_close", "label": "Resolve the record when the case closes", "type": "boolean", "required": False, "default": False},
        {"name": "resolved_state", "label": "Resolved state value", "type": "string", "required": False, "default": "6"},
        {"name": "close_code", "label": "Resolution code", "type": "string", "required": False, "default": "Solution provided"},
        *_TRIGGER_FIELDS,
    ),
)

MANIFESTS: dict[str, ConnectorManifest] = {"jira": JIRA, "servicenow": SERVICENOW}


def defaults(connector_type: str, config: dict[str, Any]) -> dict[str, Any]:
    """The config with every manifest default filled in (what the runtime actually uses)."""
    m = MANIFESTS[connector_type]
    out = {f["name"]: f.get("default") for f in m.config_fields if "default" in f}
    out.update({k: v for k, v in (config or {}).items() if v is not None})
    return out


# ------------------------------------------------------------------ what is sent


@dataclass
class TicketContent:
    """Everything that goes out. Built by the API from the case; never evidence content, never secrets."""

    title: str
    severity: str
    description: str
    idempotency_key: str


@dataclass
class Outcome:
    """The result of ONE request series to the ticket system. ``category`` is sanitized; nothing here contains a URL, a body or a credential.

    ``ambiguous`` = the request may have been applied although no success was seen (a timeout after sending, a 5xx, a 409 on create): before
    creating again the runtime must look the ticket up."""

    ok: bool
    http_status: int | None = None
    category: str | None = None
    permanent: bool = False
    retry_after_s: float | None = None
    ambiguous: bool = False
    external_id: str | None = None
    external_key: str | None = None
    url: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


class ConfigProblem(Exception):
    """Configuration that cannot work (no credential, malformed credential, missing setting). ``category`` is safe to show."""

    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category


def idempotency_label(key: str) -> str:
    return LABEL_PREFIX + _SAFE_LABEL.sub("-", key)[:200]


def _retry_after(resp: httpx.Response) -> float | None:
    ra = resp.headers.get("retry-after")
    if not ra:
        return None
    try:
        return max(0.0, min(float(ra), MAX_RETRY_AFTER_S))
    except ValueError:
        return None  # an HTTP-date form is not interpreted (the backoff floor still applies)


def classify_response(resp: httpx.Response, *, creating: bool = False) -> Outcome:
    """Map a non-2xx answer to a retry decision. 4xx are final except 408/425/429 (and 409, which on a create means "it may exist already")."""
    code = resp.status_code
    ra = _retry_after(resp)
    if code == 401:
        return Outcome(False, code, "auth_failed", permanent=True)
    if code == 403:
        return Outcome(False, code, "forbidden", permanent=True)
    if code == 404:
        return Outcome(False, code, "not_found", permanent=True)
    if code == 409:
        # Jira: "a conflicting update" (retryable). On a create, a conflict can only mean the record is (being) created already: look it up.
        return Outcome(False, code, "conflict", ambiguous=creating, retry_after_s=ra)
    if code == 429:
        return Outcome(False, code, "rate_limited", retry_after_s=ra)
    if code in (408, 425):
        return Outcome(False, code, "timeout", ambiguous=creating, retry_after_s=ra)
    if code == 413:
        return Outcome(False, code, "limit_reached", permanent=True)
    if 400 <= code < 500:
        return Outcome(False, code, "rejected", permanent=True)
    return Outcome(False, code, "unavailable", ambiguous=creating, retry_after_s=ra)


def classify_exception(e: Exception, *, creating: bool = False) -> Outcome:
    if getattr(e, "reason", None):  # the SSRF guard refused the destination: retrying cannot help
        return Outcome(False, None, "outbound_blocked", permanent=True)
    if isinstance(e, httpx.ConnectTimeout | httpx.ConnectError | httpx.PoolTimeout):
        return Outcome(False, None, "unavailable")  # nothing reached the destination
    if isinstance(e, httpx.TimeoutException | httpx.RemoteProtocolError | httpx.ReadError | httpx.WriteError):
        return Outcome(False, None, "timeout", ambiguous=creating)  # it may have been received
    if "ssl" in type(e).__name__.lower() or "certificate" in str(e).lower():
        return Outcome(False, None, "tls_error")
    return Outcome(False, None, "unavailable", ambiguous=creating)


def _auth_header(config: dict[str, Any], secret: str | None) -> dict[str, str]:
    if not secret:
        raise ConfigProblem("config_invalid", "No credential configured. Provide one (it is stored write-only).")
    mode = config.get("auth") or "basic"
    if mode == "bearer":
        return {"Authorization": f"Bearer {secret.strip()}"}
    if ":" not in secret:
        raise ConfigProblem("config_invalid", "The credential must be 'user:secret' for basic authentication.")
    return {"Authorization": "Basic " + base64.b64encode(secret.encode()).decode()}


def _base(config: dict[str, Any]) -> str:
    base = str(config.get("base_url") or "").rstrip("/")
    if not base:
        raise ConfigProblem("config_invalid", "Missing required setting 'base_url'.")
    return base


def _json(resp: httpx.Response) -> Any:  # noqa: ANN401
    try:
        return resp.json()
    except ValueError:
        return None


def _one_line(s: Any, limit: int) -> str:  # noqa: ANN401
    return re.sub(r"[\r\n\t]+", " ", str(s or "")).strip()[:limit]


class TicketSystem:
    """One configured destination. ``client`` is the guarded client; ``config`` already carries the manifest defaults."""

    kind = ""

    def __init__(self, client: httpx.Client, config: dict[str, Any], secret: str | None):
        self.client, self.config = client, config
        self.base = _base(config)
        self.headers = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "TriagePilot-Ticketing/1",
                        **_auth_header(config, secret)}
        self.timeout = float(config.get("timeout_s") or DEFAULT_TIMEOUT_S)

    def _send(self, method: str, path: str, *, creating: bool = False, **kw: Any) -> tuple[httpx.Response | None, Outcome | None]:  # noqa: ANN401
        try:
            resp = self.client.request(method, self.base + path, headers=self.headers, timeout=self.timeout, **kw)
        except Exception as e:  # noqa: BLE001 - every transport problem is classified, the message (which may echo a URL) is dropped
            return None, classify_exception(e, creating=creating)
        if 200 <= resp.status_code < 300:
            return resp, None
        return resp, classify_response(resp, creating=creating)

    # interface
    def create(self, t: TicketContent) -> Outcome: ...
    def find(self, idempotency_key: str) -> Outcome: ...
    def comment(self, external_id: str, text: str) -> Outcome: ...
    def close(self, external_id: str, note: str) -> Outcome: ...
    def test(self) -> tuple[bool, list[str]]: ...


# ------------------------------------------------------------------ Jira Cloud


def adf(text: str) -> dict[str, Any]:
    """Plain text as an Atlassian Document Format document: one paragraph per line, no marks (nothing is interpreted as markup)."""
    paras = [ln for ln in str(text).splitlines() if ln.strip()] or [" "]
    return {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": ln[:4000]}]} for ln in paras[:200]]}


class Jira(TicketSystem):
    kind = "jira"

    def _url(self, key: str | None) -> str | None:
        return f"{self.base}/browse/{key}" if key else None

    def create(self, t: TicketContent) -> Outcome:
        fields: dict[str, Any] = {
            "project": {"key": str(self.config.get("project_key") or "")},
            "summary": _one_line(t.title, 250) or "TriagePilot case",
            "issuetype": {"name": str(self.config.get("issue_type") or "Task")},
            "description": adf(t.description),
            "labels": ["triagepilot", idempotency_label(t.idempotency_key)],
        }
        prio = self.config.get(f"priority_{t.severity}")
        if prio:
            fields["priority"] = {"name": str(prio)}
        resp, bad = self._send("POST", "/rest/api/3/issue", creating=True, json={"fields": fields})
        if bad:
            return bad
        data = _json(resp)
        if not isinstance(data, dict) or not data.get("id") or not data.get("key"):
            return Outcome(False, resp.status_code, "malformed_response", ambiguous=True)
        return Outcome(True, resp.status_code, external_id=str(data["id"]), external_key=str(data["key"]), url=self._url(str(data["key"])))

    def find(self, idempotency_key: str) -> Outcome:
        jql = f'project = "{self.config.get("project_key")}" AND labels = "{idempotency_label(idempotency_key)}" ORDER BY created ASC'
        resp, bad = self._send("GET", "/rest/api/3/search/jql", params={"jql": jql, "fields": "key", "maxResults": 2})
        if bad:
            return bad
        data = _json(resp)
        if not isinstance(data, dict) or not isinstance(data.get("issues"), list):
            return Outcome(False, resp.status_code, "malformed_response")
        if not data["issues"]:
            return Outcome(False, resp.status_code, "not_found_by_lookup")
        first = data["issues"][0]
        if not isinstance(first, dict) or not first.get("id") or not first.get("key"):
            return Outcome(False, resp.status_code, "malformed_response")
        return Outcome(True, resp.status_code, external_id=str(first["id"]), external_key=str(first["key"]), url=self._url(str(first["key"])),
                       detail={"adopted": True, "matches": len(data["issues"])})

    def comment(self, external_id: str, text: str) -> Outcome:
        resp, bad = self._send("POST", f"/rest/api/3/issue/{quote(external_id, safe='')}/comment", json={"body": adf(text)})
        if bad:
            return bad
        data = _json(resp)
        return Outcome(True, resp.status_code, detail={"comment_id": str(data.get("id"))} if isinstance(data, dict) and data.get("id") else {})

    def close(self, external_id: str, note: str) -> Outcome:
        name = str(self.config.get("close_transition") or "").strip()
        if not name:
            return Outcome(True, None, detail={"skipped": "no close_transition configured"})
        path = f"/rest/api/3/issue/{quote(external_id, safe='')}/transitions"
        resp, bad = self._send("GET", path)
        if bad:
            return bad
        data = _json(resp)
        ts = data.get("transitions") if isinstance(data, dict) else None
        if not isinstance(ts, list):
            return Outcome(False, resp.status_code, "malformed_response")
        match = next((t for t in ts if isinstance(t, dict) and str(t.get("name", "")).lower() == name.lower()), None)
        if match is None or not match.get("id"):
            # Not offered: either an earlier (unanswered) attempt already moved the issue, or the name is wrong. A status named like the
            # transition ("Done" -> "Done") counts as done; anything else is final and shown in the history.
            resp, bad = self._send("GET", f"/rest/api/3/issue/{quote(external_id, safe='')}", params={"fields": "status"})
            if bad:
                return bad
            data = _json(resp)
            status = ((data or {}).get("fields") or {}).get("status") or {} if isinstance(data, dict) else {}
            if isinstance(status, dict) and str(status.get("name", "")).lower() == name.lower():
                return Outcome(True, resp.status_code, detail={"transition": name, "already": True})
            return Outcome(False, resp.status_code, "transition_unavailable", permanent=True)
        resp, bad = self._send("POST", path, json={"transition": {"id": str(match["id"])}})
        if bad:
            return bad
        if note:
            self.comment(external_id, note)  # best effort: the transition itself is what this delivery is about
        return Outcome(True, resp.status_code, detail={"transition": name})

    def test(self) -> tuple[bool, list[str]]:
        resp, bad = self._send("GET", "/rest/api/3/myself")
        if bad:
            return False, [_explain(bad, "Jira")]
        diag = ["Authenticated to Jira."]
        pk = str(self.config.get("project_key") or "")
        if not pk:
            return False, [*diag, "Missing required setting 'project_key'."]
        resp, bad = self._send("GET", f"/rest/api/3/project/{quote(pk, safe='')}")
        if bad:
            return False, [*diag, _explain(bad, f"Jira project {pk}")]
        return True, [*diag, f"Project {pk} is visible.", "Configuration is valid."]


# ------------------------------------------------------------------ ServiceNow


class ServiceNow(TicketSystem):
    kind = "servicenow"

    def __init__(self, client: httpx.Client, config: dict[str, Any], secret: str | None):
        super().__init__(client, config, secret)
        _ = self.table  # validate the table name up front (it becomes part of the request path)

    @property
    def table(self) -> str:
        t = str(self.config.get("table") or "incident")
        if not re.fullmatch(r"[a-z0-9_]{1,80}", t):
            raise ConfigProblem("config_invalid", "The table name must be a ServiceNow table name (lowercase letters, digits, underscore).")
        return t

    def _url(self, sys_id: str | None) -> str | None:
        return f"{self.base}/nav_to.do?uri={self.table}.do%3Fsys_id%3D{sys_id}" if sys_id else None

    def _record(self, resp: httpx.Response, *, single: bool = True) -> dict[str, Any] | None:
        data = _json(resp)
        res = data.get("result") if isinstance(data, dict) else None
        if single:
            return res if isinstance(res, dict) and res.get("sys_id") else None
        return res if isinstance(res, list) else None  # type: ignore[return-value]

    def create(self, t: TicketContent) -> Outcome:
        iu = str(self.config.get(f"impact_urgency_{t.severity}") or "2/2").split("/")
        body: dict[str, Any] = {
            "short_description": _one_line(t.title, 160) or "TriagePilot case",
            "description": str(t.description)[:4000],
            "impact": iu[0], "urgency": iu[1] if len(iu) > 1 else iu[0],
            "correlation_id": t.idempotency_key, "correlation_display": "TriagePilot",
        }
        for k in ("assignment_group", "category"):
            if self.config.get(k):
                body[k] = str(self.config[k])
        resp, bad = self._send("POST", f"/api/now/table/{self.table}", creating=True, params={"sysparm_fields": "sys_id,number"}, json=body)
        if bad:
            return bad
        rec = self._record(resp)
        if rec is None:
            return Outcome(False, resp.status_code, "malformed_response", ambiguous=True)
        return Outcome(True, resp.status_code, external_id=str(rec["sys_id"]), external_key=str(rec.get("number") or rec["sys_id"]), url=self._url(str(rec["sys_id"])))

    def find(self, idempotency_key: str) -> Outcome:
        resp, bad = self._send("GET", f"/api/now/table/{self.table}", params={
            "sysparm_query": f"correlation_id={idempotency_key}^ORDERBYsys_created_on", "sysparm_fields": "sys_id,number", "sysparm_limit": "2"})
        if bad:
            return bad
        rows = self._record(resp, single=False)
        if rows is None:
            return Outcome(False, resp.status_code, "malformed_response")
        rows = [r for r in rows if isinstance(r, dict) and r.get("sys_id")]
        if not rows:
            return Outcome(False, resp.status_code, "not_found_by_lookup")
        r = rows[0]
        return Outcome(True, resp.status_code, external_id=str(r["sys_id"]), external_key=str(r.get("number") or r["sys_id"]), url=self._url(str(r["sys_id"])),
                       detail={"adopted": True, "matches": len(rows)})

    def _patch(self, sys_id: str, body: dict[str, Any]) -> Outcome:
        resp, bad = self._send("PATCH", f"/api/now/table/{self.table}/{quote(sys_id, safe='')}", params={"sysparm_fields": "sys_id"}, json=body)
        if bad:
            return bad
        return Outcome(True, resp.status_code)

    def comment(self, external_id: str, text: str) -> Outcome:
        return self._patch(external_id, {"work_notes": str(text)[:4000]})

    def close(self, external_id: str, note: str) -> Outcome:
        if not self.config.get("resolve_on_close"):
            return Outcome(True, None, detail={"skipped": "resolve_on_close is off"})
        return self._patch(external_id, {"state": str(self.config.get("resolved_state") or "6"), "close_code": str(self.config.get("close_code") or ""),
                                         "close_notes": (note or "Closed in TriagePilot")[:4000]})

    def test(self) -> tuple[bool, list[str]]:
        resp, bad = self._send("GET", f"/api/now/table/{self.table}", params={"sysparm_limit": "1", "sysparm_fields": "sys_id"})
        if bad:
            return False, [_explain(bad, f"ServiceNow table {self.table}")]
        if self._record(resp, single=False) is None:
            return False, ["The instance answered, but not with a Table API result: check the instance URL."]
        return True, ["Authenticated to ServiceNow.", f"Table {self.table} is readable.", "Configuration is valid."]


SYSTEMS: dict[str, type[TicketSystem]] = {"jira": Jira, "servicenow": ServiceNow}


def system_for(connector_type: str, client: httpx.Client, config: dict[str, Any], secret: str | None) -> TicketSystem:
    return SYSTEMS[connector_type](client, defaults(connector_type, config), secret)


def _explain(o: Outcome, what: str) -> str:
    return {
        "auth_failed": f"{what} rejected the credential (HTTP 401). Check the user/e-mail and the token.",
        "forbidden": f"{what} refused access (HTTP 403). The account lacks a required permission.",
        "not_found": f"{what} was not found (HTTP 404), or the account cannot see it.",
        "rate_limited": f"{what} is rate limiting requests (HTTP 429). Try again later.",
        "outbound_blocked": "The destination is not allowed by the outbound policy (ask an administrator to allow-list it).",
        "timeout": f"{what} did not answer in time.",
        "unavailable": f"{what} could not be reached" + (f" (HTTP {o.http_status})." if o.http_status else "."),
        "tls_error": f"{what}: the TLS certificate could not be verified.",
    }.get(o.category or "", f"{what} answered unexpectedly" + (f" (HTTP {o.http_status})." if o.http_status else "."))


def test_connection(connector_type: str, client: httpx.Client, config: dict[str, Any], secret: str | None) -> tuple[bool, list[str]]:
    """Live, sanitized connection test (credential, permission, project/table)."""
    try:
        return system_for(connector_type, client, config, secret).test()
    except ConfigProblem as e:
        return False, [str(e)]


def backoff_s(attempts: int, retry_after_s: float | None) -> float:
    """Delay before the next attempt after ``attempts`` failures: the schedule, or the server's Retry-After when longer."""
    return max(float(BACKOFF_S[min(max(attempts, 1) - 1, len(BACKOFF_S) - 1)]), retry_after_s or 0.0)
