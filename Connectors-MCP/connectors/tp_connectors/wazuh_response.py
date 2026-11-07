"""Response connector that acts through a real Wazuh manager: block an IP, disable an account, isolate a host as Wazuh *active response*.

The manager's REST API (``PUT /active-response``) queues a command for the agent(s) it names; the agent runs the script from its
``active-response/bin``. This module is the client for that, in the same style as the pull connectors (``polling.py``): the caller injects the
``httpx.Client`` (the API gives it the SSRF-guarded one), nothing is logged or raised that contains a credential, and failures carry a
sanitized ``category``.

Honest status. The API only confirms that the command was *queued for the agent*, so ``execute`` returns ``status="sent"``, never "succeeded".
The effect is confirmed by ``confirm``, which reads the manager's own record of it: when an active-response script runs, the agent reports
back and the manager raises an ``active_response`` alert (rule group) into the Wazuh indexer. The product's "executed" state belongs after
``confirm`` returns ``confirmed=True``; a command nobody confirmed stays "sent" and shows as such.

Actions and what they run (the command names are configurable; defaults are the Wazuh stock scripts, plus ``isolate-host`` which Wazuh does not
ship and which lives in ``deploy/prod/wazuh/active-response/isolate-host.py``):

  block_ip         ``firewall-drop``    on the configured ``agent_ids`` (the enforcement points); alert.data.srcip = the IP
  disable_account  ``disable-account``  on the configured ``agent_ids`` (the hosts the account lives on); alert.data.dstuser = the account
  isolate_host     ``isolate-host``     on the agent whose name equals the target host (must be unique and active)

Which agents. ``agent_ids`` (the enforcement points) serve block_ip and disable_account. ``host_agent_ids`` ({agent name: agent id}) resolves an
isolate_host target to its agent WITHOUT listing agents, because the least-privilege API user that may only run active response cannot list them
(``GET /agents`` answers 200 with no items). An isolate_host target missing from the map falls back to a lookup by name, which needs ``agent:read``.
Whether an agent is Active is checked separately (``GET /agents?agents_list=<ids>``): when the user may not read agents (403, or no items) the action
is NOT refused, ``dry_run`` and ``execute`` carry the warning "agent state unverified (no agent:read)" and the manager's confirmation decides; when the
state is readable and an agent is not Active, ``ResponseError("agent_not_active")`` as before.

Undo. Wazuh 4.12's ``PUT /active-response`` delivers only ``add`` to a script, so the undo is sent as ``arguments: ["delete"]`` (``undo``), which the script
reads from ``parameters.extra_args``. Only ``isolate_host`` supports it: the stock firewall-drop and disable-account scripts ignore extra_args, so their
reversal stays with the manager's own active-response timeout and ``undo`` refuses them rather than pretend.

One object per action, always: ``validate_target`` (targets.py) refuses ranges, wildcards and anything but a single IP / host / account.
UNVERIFIED until the live proof (Wazuh agent container + manager API in the stack): the request body shape, the ``!isolate-host`` command form (the form lane T
proved on agent 001) with ``arguments``, and the confirmation query are written to the documented API and the 4.12 ruleset (rule 657 on the decoded
``active-response/bin/<script>: {json}`` line) and must be checked against the running manager, which is the point of the live test.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from .targets import SUPPORTED, TargetError, validate_target

# "!" = run the script of that name from the agent's active-response/bin directly (what lane T proved for isolate-host); the stock commands are declared in ossec.conf
DEFAULT_COMMANDS = {"block_ip": "firewall-drop", "disable_account": "disable-account", "isolate_host": "!isolate-host"}
UNDOABLE = frozenset({"isolate_host"})  # our script honours extra_args ["delete"]; the stock scripts do not
STATE_UNVERIFIED = "agent state unverified (no agent:read)"
CONNECTOR_NAME = "wazuh_response"


def parse_host_agent_ids(value: object) -> dict[str, str]:
    """The ``host_agent_ids`` setting as {host name: agent id}. Accepts the console's string form "web-01=003, db-02=005" or an already-built mapping.
    Raises ValueError (naming the offending entry, never anything else) when an entry is not ``name=id`` with a numeric agent id, or a name repeats."""
    if not value:
        return {}
    pairs = list(value.items()) if isinstance(value, Mapping) else [tuple(p.split("=", 1)) if "=" in p else (p, "") for p in str(value).split(",") if p.strip()]
    out: dict[str, str] = {}
    for raw_name, raw_id in pairs:
        name, agent_id = str(raw_name).strip(), str(raw_id).strip()
        if not name or not agent_id.isdigit():
            raise ValueError(f"host_agent_ids entry {name or '?'!r} must look like name=003 (a numeric Wazuh agent id)")
        if name.lower() in out:
            raise ValueError(f"host_agent_ids names {name!r} twice")
        out[name.lower()] = agent_id
    return out


class ResponseError(Exception):
    """A failure the caller must record. ``category`` is sanitized: it never contains a URL, response body or credential."""

    def __init__(self, category: str, *, detail: str = ""):
        super().__init__(category)
        self.category = category
        self.detail = detail  # a short, credential-free hint for logs (never the response body)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


class WazuhActiveResponse:
    name = CONNECTOR_NAME

    def __init__(
        self,
        client: httpx.Client,
        *,
        manager_url: str,
        username: str,
        password: str,
        indexer_url: str | None = None,
        agent_ids: Sequence[str] = (),
        host_agent_ids: Mapping[str, str] | None = None,
        commands: dict[str, str] | None = None,
        indexer_auth: tuple[str, str] | None = None,
    ) -> None:
        self._http = client
        self._manager = manager_url.rstrip("/")
        self._auth = (username, password)
        self._indexer = indexer_url.rstrip("/") if indexer_url else None
        self._indexer_auth = indexer_auth  # (user, password) for the indexer's security plugin; TLS trust comes from the client the caller passes in
        self._agent_ids = [str(a) for a in agent_ids]
        self._host_ids = {str(k).strip().lower(): str(v).strip() for k, v in (host_agent_ids or {}).items() if str(k).strip() and str(v).strip()}
        self._commands = {**DEFAULT_COMMANDS, **(commands or {})}
        self._token: str | None = None

    # ------------------------------------------------------------------------------------------------ plumbing
    def supports(self, action_type: str) -> bool:
        return action_type in SUPPORTED

    def _authenticate(self) -> str:
        try:
            r = self._http.post(f"{self._manager}/security/user/authenticate", params={"raw": "true"}, auth=self._auth)
        except httpx.HTTPError as e:
            raise ResponseError("unavailable", detail=type(e).__name__) from e
        if r.status_code in (401, 403):
            raise ResponseError("auth_failed")
        if r.status_code >= 400 or not r.text.strip():
            raise ResponseError("unavailable", detail=f"status {r.status_code}")
        self._token = r.text.strip()
        return self._token

    def _call(self, method: str, path: str, *, params: dict[str, Any] | None = None, json: dict[str, Any] | None = None) -> dict[str, Any]:
        for attempt in (0, 1):  # a token expires after 15 minutes: re-authenticate once on 401
            token = self._token or self._authenticate()
            try:
                r = self._http.request(method, f"{self._manager}{path}", params=params, json=json, headers={"Authorization": f"Bearer {token}"})
            except httpx.HTTPError as e:
                raise ResponseError("unavailable", detail=type(e).__name__) from e
            if r.status_code == 401 and attempt == 0:
                self._token = None
                continue
            if r.status_code in (401, 403):
                raise ResponseError("auth_failed")
            if r.status_code == 429:
                raise ResponseError("rate_limited")
            if r.status_code >= 500:
                raise ResponseError("unavailable", detail=f"status {r.status_code}")
            if r.status_code >= 400:
                raise ResponseError("rejected", detail=f"status {r.status_code}")
            try:
                body = r.json()
            except ValueError as e:
                raise ResponseError("malformed_response") from e
            if not isinstance(body, dict):
                raise ResponseError("malformed_response")
            return body
        raise ResponseError("auth_failed")

    def _agents(self, **filters: str) -> list[dict[str, Any]]:
        body = self._call("GET", "/agents", params={"select": "id,name,status", "limit": 500, **filters})
        items = (body.get("data") or {}).get("affected_items")
        if not isinstance(items, list):
            raise ResponseError("malformed_response")
        return [i for i in items if isinstance(i, dict) and i.get("id") is not None]

    def _ids_for(self, action_type: str, target: str) -> tuple[list[str], dict[str, str]]:
        """The agent ids this action runs on and, where known, their names. Resolved from configuration first, so no agent listing (agent:read) is needed.
        An empty set is an error, never a silent no-op."""
        if action_type == "isolate_host":
            if target.lower() in self._host_ids:
                return [self._host_ids[target.lower()]], {self._host_ids[target.lower()]: target}
            found = [a for a in self._agents(name=target) if str(a.get("name", "")).lower() == target.lower()]  # needs agent:read
            if len(found) != 1:
                raise ResponseError("no_agent" if not found else "ambiguous_agent", detail="the host is not in host_agent_ids" if not found else "")
            return [str(found[0]["id"])], {str(found[0]["id"]): str(found[0].get("name", ""))}
        if not self._agent_ids:
            raise ResponseError("no_agent", detail="no agent_ids configured for this connector")
        return list(dict.fromkeys(self._agent_ids)), {}

    def _agents_for(self, action_type: str, target: str) -> tuple[list[dict[str, Any]], list[str]]:
        """The agents this action runs on, as ``[{"id", "name"?}]``, plus the warnings. Whether they are Active is checked on its own: a refusal to
        list agents (403) or an empty answer means the state is UNVERIFIED (a warning, not a failure); a readable agent that is not Active is
        ``agent_not_active``."""
        ids, names = self._ids_for(action_type, target)
        warnings: list[str] = []
        try:
            states = {str(a["id"]): a for a in self._agents(agents_list=",".join(ids))}
        except ResponseError as e:
            if e.category != "auth_failed":  # 401/403 on the read: this user may not read agents, which the PUT may still allow
                raise
            states = {}
        if any(str(a.get("status")) != "active" for a in states.values()):
            raise ResponseError("agent_not_active")
        if any(i not in states for i in ids):
            warnings.append(STATE_UNVERIFIED)
        return [{"id": i, "name": (states.get(i) or {}).get("name") or names.get(i)} for i in ids], warnings

    # ------------------------------------------------------------------------------------------------ the connector interface
    def test(self) -> tuple[bool, list[str]]:
        """Live connection test: authenticate, read the agent summary. Diagnostics are sanitized."""
        try:
            self._authenticate()
            body = self._call("GET", "/agents/summary/status")
        except ResponseError as e:
            return False, [{"auth_failed": "The manager rejected the credentials.", "unavailable": "The Wazuh manager API is not reachable."}.get(e.category, f"Manager check failed: {e.category}.")]
        active = ((body.get("data") or {}).get("connection") or {}).get("active")
        diag = ["Manager API reachable and credentials accepted."]
        diag.append(f"{active} active agent(s)." if isinstance(active, int) else "Agent summary not available.")
        if not self._agent_ids:
            diag.append("No agent_ids configured: block_ip and disable_account will be refused until agents are named.")
        ok = True
        if self._indexer:  # confirmation reads the indexer: a connection test that ignores it would not tell the truth about "executed"
            try:
                r = self._http.get(f"{self._indexer}/", auth=self._indexer_auth)
                if r.status_code in (401, 403):
                    ok = False
                    diag.append("The indexer rejected the credentials.")
                elif r.status_code >= 400:
                    ok = False
                    diag.append("The indexer is not reachable.")
                else:
                    diag.append("Indexer reachable and credentials accepted.")
            except httpx.HTTPError:
                ok = False
                diag.append("The indexer is not reachable.")
        return ok, diag

    def dry_run(self, action_type: str, target: str) -> dict[str, Any]:
        """What would run and where. Read-only against the manager (agent lookup); nothing is sent to an agent."""
        target = validate_target(action_type, target)
        if not self.supports(action_type):
            raise TargetError("action type not supported by this connector")
        agents, state_warnings = self._agents_for(action_type, target)
        names = ", ".join(f"{a['name']} ({a['id']})" if a.get("name") else str(a["id"]) for a in agents)
        cmd = self._commands[action_type]
        effects = {
            "block_ip": f"Wazuh active response '{cmd}' drops traffic from {target} on agent(s): {names}.",
            "disable_account": f"Wazuh active response '{cmd}' locks account {target} on agent(s): {names}.",
            "isolate_host": f"Wazuh active response '{cmd}' cuts host {target} off the network except the Wazuh manager (agent {names}).",
        }
        warnings = [*state_warnings, "The command is queued for the agent; the effect is confirmed from the manager's active-response alert, not assumed."]
        if action_type == "isolate_host":
            warnings.append("Isolation interrupts user work and running jobs on the host.")
        return {"expected_effect": effects[action_type], "target_scope": {"kind": action_type, "target": target, "count": 1, "agents": [str(a["id"]) for a in agents]},
                "warnings": warnings}

    def _queue(self, action_type: str, target: str, ids: list[str], *, arguments: list[str], description: str) -> datetime:
        """One ``PUT /active-response``. Raises unless every named agent accepted it. Returns the time just before the request (the confirmation window starts there)."""
        data: dict[str, Any] = {"srcip": target} if action_type == "block_ip" else {"dstuser": target} if action_type == "disable_account" else {"hostname": target}
        sent_at = _now()
        body = {"command": self._commands[action_type], "arguments": arguments, "alert": {"data": data, "rule": {"id": "tp-response", "description": description}}}
        resp = self._call("PUT", "/active-response", params={"agents_list": ",".join(ids)}, json=body)
        affected = [str(i) for i in ((resp.get("data") or {}).get("affected_items") or [])]
        failed = (resp.get("data") or {}).get("failed_items") or []
        if not affected:  # provably nothing was queued: the caller may return the action to approved
            raise ResponseError("rejected", detail="no agent accepted the command")
        if failed or set(affected) != set(ids):
            raise ResponseError("rejected", detail=f"{len(affected)} of {len(ids)} agents accepted the command")  # some agents did: NOT provably unsent
        return sent_at

    def execute(self, action_type: str, target: str, idempotency_key: str) -> dict[str, Any]:
        """Queue the active-response command. Returns ``status="sent"`` (queued for the agent). The Wazuh API does not de-duplicate: the caller
        must not call twice for one idempotency key (the key is stamped into the command's alert for traceability)."""
        if not self.supports(action_type):
            raise TargetError("action type not supported by this connector")
        target = validate_target(action_type, target)
        agents, warnings = self._agents_for(action_type, target)
        ids = [str(a["id"]) for a in agents]
        sent_at = self._queue(action_type, target, ids, arguments=[], description=f"TriagePilot approved action {idempotency_key}")
        out: dict[str, Any] = {
            "connector": self.name, "action_type": action_type, "target": target, "status": "sent", "simulated": False, "effect": "add",
            "command": self._commands[action_type], "agents": ids, "idempotency_key": idempotency_key,
            "detail": f"command queued for {len(ids)} agent(s); effect not yet confirmed", "sent_at": _iso(sent_at), "confirmed": False,
        }
        if warnings:
            out["warnings"] = warnings
        return out

    def undo(self, sent: dict[str, Any], idempotency_key: str | None = None) -> dict[str, Any]:
        """Queue the reversal of an earlier ``execute`` (the dict it returned) as ``arguments: ["delete"]``. Only isolate_host: the script reads the
        argument and removes the isolation. The stock firewall-drop / disable-account scripts ignore arguments, so they are refused here instead of
        pretending to reverse. Returns the same shape as ``execute`` with ``effect="delete"``; confirm it with ``confirm`` like any other command.
        Like execute, it must be called once per undo (the key defaults to ``<original key>:undo``)."""
        action_type = str(sent.get("action_type"))
        if action_type not in UNDOABLE:
            raise TargetError(f"{action_type} cannot be undone through the Wazuh API (the stock script ignores arguments); it ends with the manager's active-response timeout")
        target = validate_target(action_type, str(sent["target"]))
        ids = [str(i) for i in sent["agents"]]
        _, state_warnings = self._agents_for(action_type, target)  # same Active check, same "unverified" handling
        key = idempotency_key or f"{sent.get('idempotency_key', 'action')}:undo"
        sent_at = self._queue(action_type, target, ids, arguments=["delete"], description=f"TriagePilot undo {key}")
        out: dict[str, Any] = {
            "connector": self.name, "action_type": action_type, "target": target, "status": "sent", "simulated": False, "effect": "delete", "undo_of": sent.get("idempotency_key"),
            "command": self._commands[action_type], "agents": ids, "idempotency_key": key,
            "detail": f"undo queued for {len(ids)} agent(s); effect not yet confirmed", "sent_at": _iso(sent_at), "confirmed": False,
        }
        if state_warnings:
            out["warnings"] = state_warnings
        return out

    # ------------------------------------------------------------------------------------------------ confirming the effect
    def confirm(self, sent: dict[str, Any], *, timeout_s: float = 30.0, poll_s: float = 2.0) -> dict[str, Any]:
        """Wait for the manager's own record that the agent ran the script: an ``active_response`` alert in the indexer, on one of the agents,
        after ``sent_at``, that names the target and carries the command that took effect (``add``, or ``delete`` for an undo). Returns
        ``{"confirmed": bool, "evidence": {...}}``; ``confirmed=False`` after the timeout means "sent, not confirmed" (the agent may be slow, or
        the script may have failed), never "failed" or "done".

        What the manager records: an active-response script appends ``<date> active-response/bin/<script>: {json}`` to the agent's
        active-responses.log; the agent ships it, decoder ``ar_log_json`` parses the JSON (``data.command``, ``data.parameters.*``) and rule 657 raises
        the alert (group ``active_response``) whose ``full_log`` is that line, so the target appears in it."""
        if self._indexer is None:
            raise ResponseError("no_indexer", detail="indexer_url not configured: the effect cannot be confirmed")
        query = {
            "size": 5, "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": [
                {"terms": {"agent.id": sent["agents"]}},
                {"term": {"rule.groups": "active_response"}},
                {"range": {"@timestamp": {"gte": sent["sent_at"]}}},
                {"match_phrase": {"data.command": sent.get("effect", "add")}},
                {"multi_match": {"query": sent["target"], "fields": ["full_log", "data.srcip", "data.dstuser"], "type": "phrase"}},
            ]}},
        }
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                r = self._http.post(f"{self._indexer}/wazuh-alerts-*/_search", json=query, auth=self._indexer_auth)
            except httpx.HTTPError as e:
                raise ResponseError("unavailable", detail=type(e).__name__) from e
            if r.status_code in (401, 403):  # the indexer refused the connector's credentials: say so, so the console can ("indexer credentials refused")
                raise ResponseError("auth_failed", detail="indexer")
            if r.status_code >= 400:
                raise ResponseError("unavailable", detail=f"status {r.status_code}")
            hits = ((r.json().get("hits") or {}).get("hits")) if r.headers.get("content-type", "").startswith("application/json") else None
            if hits is None:
                raise ResponseError("malformed_response")
            if hits:
                src = hits[0].get("_source") or {}
                return {"confirmed": True, "evidence": {"alert_id": src.get("id"), "rule_id": (src.get("rule") or {}).get("id"), "agent": (src.get("agent") or {}).get("id"),
                                                        "at": src.get("@timestamp")}}
            if time.monotonic() >= deadline:
                return {"confirmed": False, "evidence": {}}
            time.sleep(poll_s)
