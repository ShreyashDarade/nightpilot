"""``webhook_action``: send an APPROVED action, signed, to the customer's SOAR/EDR bridge and wait for the bridge's signed callback.

Contract (protocol ``triagepilot.action.v1``):

* Request  ``POST <connector url>``, JSON body ``{protocol, action_id, tenant_id, action_type, target, case_id, idempotency_key, approvals[], requested_at,
  callback_url, callback_expires_at}``. Headers ``X-TP-Timestamp`` (unix seconds), ``X-TP-Signature: sha256=<hex>`` = HMAC-SHA256(secret, ``<timestamp>.<body>``),
  ``X-TP-Idempotency-Key``. The bridge MUST treat the idempotency key as "do this at most once".
* Response  any 2xx = accepted; the action is now ``executing``. It is NEVER reported as executed because of this response.
* Callback  ``POST <callback_url>`` (``/v1/action-callbacks/<token>``), body ``{status: succeeded|failed, detail?, external_id?, idempotency_key?}``, signed with the
  same scheme. Only a valid callback moves the action to ``executed`` (or ``failed``). No callback before ``callback_ttl_s`` => ``failed`` (``callback_timeout``).

What is NOT done on purpose: the bridge's 2xx is not a success report, there is no polling fallback, and a bridge that never answers does not leave an action
"stuck executing" forever (the sweep fails it).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import net_guard
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import ActionRequestRow, ConnectorRow
from triagepilot_api.trust import secret_store

PROTOCOL = "triagepilot.action.v1"
SIGNATURE_WINDOW_S = 300
DEFAULT_TTL_S = 900
DEFAULT_TIMEOUT_S = 10.0
TOKEN_PREFIX = "tpcb"

_client_factory: Callable[[dict[str, Any]], httpx.Client] | None = None


def set_client_factory(factory: Callable[[dict[str, Any]], httpx.Client] | None) -> None:
    global _client_factory
    _client_factory = factory


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, timestamp: str | None, signature: str | None, body: bytes, now: float | None = None) -> bool:
    """Constant-time check of the signature AND that the timestamp is inside the replay window."""
    if not secret or not timestamp or not signature:
        return False
    try:
        age = abs((now if now is not None else time.time()) - float(timestamp))
    except ValueError:
        return False
    return age <= SIGNATURE_WINDOW_S and hmac.compare_digest(sign(secret, timestamp, body), signature)


@dataclass
class Target:
    kind: str  # webhook_action | wazuh_response
    row: ConnectorRow


RESPONSE_TYPES = ("webhook_action", "wazuh_response")
ALL_ACTIONS = ["isolate_host", "disable_account", "block_ip"]


def select_connector(db: Session, tenant_id: str, action_type: str) -> Target:
    """The tenant's response connector for this action: a signed webhook bridge first, then a Wazuh active-response connector. There is no simulator and no
    fallback: if the tenant HAS a connector for this action but it is paused, the action is refused (CONNECTOR_UNAVAILABLE) rather than handed to another one."""
    rows = list(db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.type.in_(RESPONSE_TYPES)).order_by(ConnectorRow.created_at)).scalars())
    for kind in RESPONSE_TYPES:
        mine = [r for r in rows if r.type == kind and action_type in ((r.config or {}).get("supported_actions") or ALL_ACTIONS)]
        if mine:
            live = [r for r in mine if not r.paused]
            if not live:
                raise ApiError("CONNECTOR_UNAVAILABLE", "the response connector is paused; resume it to execute this action")
            return Target(kind, live[0])
    raise ApiError("CONNECTOR_UNAVAILABLE", "no active response connector is configured")


def _client(config: dict[str, Any], timeout_s: float) -> httpx.Client:
    if _client_factory is not None:
        return _client_factory(config)
    return net_guard.guarded_client(timeout=timeout_s)


class NotDelivered(Exception):
    """The request provably never reached the bridge (blocked, refused, DNS, TLS handshake, bridge 5xx): the action stays approved."""


def dispatch(db: Session, row: ActionRequestRow, connector: ConnectorRow, *, case_id: str, public_base: str) -> dict[str, Any]:
    """Send the signed request. Returns what to store on the action (status executing, or failed when the bridge rejected it outright).
    Raises :class:`NotDelivered` when nothing reached the bridge."""
    cfg = dict(connector.config or {})
    secret = secret_store.get(db, row.tenant_id, connector.secret_ref)
    if not secret or not cfg.get("url"):
        raise NotDelivered("no signing secret or bridge URL is configured")
    ttl = int(cfg.get("callback_ttl_s") or DEFAULT_TTL_S)
    timeout_s = float(cfg.get("timeout_s") or DEFAULT_TIMEOUT_S)
    now = utcnow()
    token_secret = secrets.token_urlsafe(32)
    base = (get_settings().public_url or public_base).rstrip("/")
    callback_url = f"{base}/v1/action-callbacks/{TOKEN_PREFIX}.{row.tenant_id}.{row.id}.{token_secret}"
    expires = now + timedelta(seconds=ttl)
    body = json.dumps({
        "protocol": PROTOCOL, "type": "action.request", "action_id": row.id, "tenant_id": row.tenant_id, "action_type": row.action_type, "target": row.target, "case_id": case_id,
        "idempotency_key": row.execution_key,
        "approvals": [{"approver": a.get("approver"), "role": a.get("approver_role"), "at": a.get("at")} for a in row.approvals if a.get("decision") == "approve"],
        "requested_at": now.isoformat().replace("+00:00", "Z"), "callback_url": callback_url, "callback_expires_at": expires.isoformat().replace("+00:00", "Z"),
    }, separators=(",", ":"), sort_keys=True).encode()
    ts = str(int(time.time()))
    headers = {"Content-Type": "application/json", "X-TP-Timestamp": ts, "X-TP-Signature": sign(secret, ts, body), "X-TP-Idempotency-Key": row.execution_key,
               "X-TP-Event": "action.request", "User-Agent": "TriagePilot-Bridge/1"}
    dispatch_info: dict[str, Any] = {
        "connector_id": connector.id, "token_hash": hashlib.sha256(token_secret.encode()).hexdigest(), "dispatched_at": now.isoformat(),
        "callback_expires_at": expires.isoformat(), "attempts": int((row.dispatch or {}).get("attempts", 0)) + 1,
    }
    try:
        resp = _client(cfg, timeout_s).post(cfg["url"], content=body, headers=headers, timeout=timeout_s)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
        raise NotDelivered("the bridge could not be reached") from e
    except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.RemoteProtocolError, httpx.ReadError):
        # it MAY have received the request: the safe reading is "waiting for the callback" (a bridge deduplicates on the idempotency key)
        return {"status": "executing", "dispatch": dispatch_info, "result": {"connector": "webhook_action", "awaiting_callback": True, "bridge_status": None,
                                                                          "note": "no answer from the bridge; waiting for its callback"}}
    except Exception as e:  # noqa: BLE001 - the SSRF guard refusing the destination (its reason is a sanitized token) or any transport problem
        raise NotDelivered(f"the destination is not allowed ({getattr(e, 'reason', 'blocked')})" if getattr(e, "reason", None) else "the bridge could not be reached") from e
    if resp.status_code >= 500 or resp.status_code in (408, 425, 429):
        raise NotDelivered(f"the bridge answered HTTP {resp.status_code}")
    if resp.status_code >= 400:
        return {"status": "failed", "dispatch": dispatch_info, "result": {"connector": "webhook_action", "error": "bridge_rejected", "bridge_status": resp.status_code}}
    return {"status": "executing", "dispatch": dispatch_info, "result": {"connector": "webhook_action", "awaiting_callback": True, "bridge_status": resp.status_code}}


# ------------------------------------------------------------------ callback


def parse_token(token: str) -> tuple[str, str, str] | None:
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != TOKEN_PREFIX or not all(parts[1:]):
        return None
    return parts[1], parts[2], parts[3]


def token_matches(dispatch_info: dict[str, Any] | None, token_secret: str) -> bool:
    if not dispatch_info or not dispatch_info.get("token_hash"):
        return False
    return hmac.compare_digest(str(dispatch_info["token_hash"]), hashlib.sha256(token_secret.encode()).hexdigest())


def expired(dispatch_info: dict[str, Any] | None, now=None) -> bool:  # noqa: ANN001
    from datetime import datetime

    if not dispatch_info or not dispatch_info.get("callback_expires_at"):
        return False
    return (now or utcnow()) >= datetime.fromisoformat(str(dispatch_info["callback_expires_at"]))


def host_of(url: str | None) -> str:
    return (urlparse(url or "").hostname or "")[:120]


_ = new_id
