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

One object per action, always: ``validate_target`` (targets.py) refuses ranges, wildcards and anything but a single IP / host / account.
UNVERIFIED until the live proof (Wazuh agent container + manager API in the stack): the request body shape and the confirmation query are
written to the documented API and must be checked against the running 4.12 manager, which is the point of the live test.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from .targets import SUPPORTED, TargetError, validate_target

DEFAULT_COMMANDS = {"block_ip": "firewall-drop", "disable_account": "disable-account", "isolate_host": "isolate-host"}
CONNECTOR_NAME = "wazuh_response"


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
        commands: dict[str, str] | None = None,
    ) -> None:
        self._http = client
        self._manager = manager_url.rstrip("/")
        self._auth = (username, password)
        self._indexer = indexer_url.rstrip("/") if indexer_url else None
        self._agent_ids = [str(a) for a in agent_ids]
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

    def _agents_for(self, action_type: str, target: str) -> list[dict[str, Any]]:
        """The agents this action runs on, all of which must be active. An empty or inactive set is an error, never a silent no-op."""
        if action_type == "isolate_host":
            found = [a for a in self._agents(name=target) if str(a.get("name", "")).lower() == target.lower()]
            if len(found) != 1:
                raise ResponseError("no_agent" if not found else "ambiguous_agent")
        else:
            if not self._agent_ids:
                raise ResponseError("no_agent", detail="no agent_ids configured for this connector")
            found = [a for a in self._agents(agents_list=",".join(self._agent_ids)) if str(a["id"]) in self._agent_ids]
            if len(found) != len(set(self._agent_ids)):
                raise ResponseError("no_agent", detail="a configured agent is not registered")
        inactive = [a for a in found if a.get("status") != "active"]
        if inactive:
            raise ResponseError("agent_not_active")
        return found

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
        return True, diag

    def dry_run(self, action_type: str, target: str) -> dict[str, Any]:
        """What would run and where. Read-only against the manager (agent lookup); nothing is sent to an agent."""
        target = validate_target(action_type, target)
        if not self.supports(action_type):
            raise TargetError("action type not supported by this connector")
        agents = self._agents_for(action_type, target)
        names = ", ".join(f"{a.get('name')} ({a['id']})" for a in agents)
        cmd = self._commands[action_type]
        effects = {
            "block_ip": f"Wazuh active response '{cmd}' drops traffic from {target} on agent(s): {names}.",
            "disable_account": f"Wazuh active response '{cmd}' locks account {target} on agent(s): {names}.",
            "isolate_host": f"Wazuh active response '{cmd}' cuts host {target} off the network except the Wazuh manager (agent {names}).",
        }
        warnings = ["The command is queued for the agent; the effect is confirmed from the manager's active-response alert, not assumed."]
        if action_type == "isolate_host":
            warnings.append("Isolation interrupts user work and running jobs on the host.")
        return {"expected_effect": effects[action_type], "target_scope": {"kind": action_type, "target": target, "count": 1, "agents": [str(a["id"]) for a in agents]},
                "warnings": warnings}

    def execute(self, action_type: str, target: str, idempotency_key: str) -> dict[str, Any]:
        """Queue the active-response command. Returns ``status="sent"`` (queued for the agent). The Wazuh API does not de-duplicate: the caller
        must not call twice for one idempotency key (the key is stamped into the command's alert for traceability)."""
        if not self.supports(action_type):
            raise TargetError("action type not supported by this connector")
        target = validate_target(action_type, target)
        agents = self._agents_for(action_type, target)
        ids = [str(a["id"]) for a in agents]
        data: dict[str, Any] = {"srcip": target} if action_type == "block_ip" else {"dstuser": target} if action_type == "disable_account" else {"hostname": target}
        sent_at = _now()
        body = {
            "command": self._commands[action_type],
            "arguments": [],
            "alert": {"data": data, "rule": {"id": "tp-response", "description": f"TriagePilot approved action {idempotency_key}"}},
        }
        resp = self._call("PUT", "/active-response", params={"agents_list": ",".join(ids)}, json=body)
        affected = [str(i) for i in ((resp.get("data") or {}).get("affected_items") or [])]
        failed = (resp.get("data") or {}).get("failed_items") or []
        if failed or set(affected) != set(ids):
            raise ResponseError("rejected", detail=f"{len(affected)} of {len(ids)} agents accepted the command")
        return {
            "connector": self.name, "action_type": action_type, "target": target, "status": "sent", "simulated": False,
            "command": self._commands[action_type], "agents": ids, "idempotency_key": idempotency_key,
            "detail": f"command queued for {len(ids)} agent(s); effect not yet confirmed", "sent_at": _iso(sent_at), "confirmed": False,
        }

    # ------------------------------------------------------------------------------------------------ confirming the effect
    def confirm(self, sent: dict[str, Any], *, timeout_s: float = 30.0, poll_s: float = 2.0) -> dict[str, Any]:
        """Wait for the manager's own record that the agent ran the script: an ``active_response`` alert in the indexer, on one of the agents,
        after ``sent_at``, that names the target. Returns ``{"confirmed": bool, "evidence": {...}}``; ``confirmed=False`` after the timeout
        means "sent, not confirmed" (the agent may be slow, or the script may have failed), never "failed" or "done"."""
        if self._indexer is None:
            raise ResponseError("no_indexer", detail="indexer_url not configured: the effect cannot be confirmed")
        query = {
            "size": 5, "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": [
                {"terms": {"agent.id": sent["agents"]}},
                {"term": {"rule.groups": "active_response"}},
                {"range": {"@timestamp": {"gte": sent["sent_at"]}}},
                {"multi_match": {"query": sent["target"], "fields": ["full_log", "data.srcip", "data.dstuser"], "type": "phrase"}},
            ]}},
        }
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                r = self._http.post(f"{self._indexer}/wazuh-alerts-*/_search", json=query)
            except httpx.HTTPError as e:
                raise ResponseError("unavailable", detail=type(e).__name__) from e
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
