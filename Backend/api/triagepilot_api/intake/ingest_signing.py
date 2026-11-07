"""Signed push ingest (finding F9).

A tenant that stores a signing secret on a ``webhook`` connector turns on request signing for pushes to POST /v1/ingest/events: every request for a covered source must carry
``X-TP-Timestamp`` (unix seconds) and ``X-TP-Signature: sha256=<hex>`` = HMAC-SHA256(secret, "<timestamp>.<raw request body>"), the same scheme as the response bridge and the
notification webhooks (action_bridge.sign), inside the 300 s replay window. The bearer token is still required: the signature is an additional proof that the sender holds the
connector secret, so a leaked token alone no longer lets anyone inject events. The connector's optional ``config.sources`` (a list, or a comma separated string) limits which sources
it covers; absent = every pushed source. Several secrets (a rotation overlap, two senders) are accepted: any match passes. No secret stored = token-only, the unchanged behaviour.
Polling connectors do not go through this route and are not affected.
"""

from __future__ import annotations

from collections.abc import Mapping

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot_api.auth.request_context import RequestContext
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import ConnectorRow
from triagepilot_api.response import action_bridge
from triagepilot_api.trust import secret_store

TIMESTAMP_HEADER = "x-tp-timestamp"
SIGNATURE_HEADER = "x-tp-signature"


def _covered(config: Mapping | None, source: str) -> bool:
    raw = (config or {}).get("sources")
    if raw in (None, "", []):
        return True
    names = [p.strip() for p in raw.split(",")] if isinstance(raw, str) else [str(p).strip() for p in raw]
    return source in names


def signing_secrets(db: Session, tenant_id: str, source: str) -> list[str]:
    rows = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.type == "webhook", ConnectorRow.secret_ref.is_not(None))).scalars().all()
    return [s for r in rows if _covered(r.config, source) and (s := secret_store.get(db, tenant_id, r.secret_ref))]


def enforce(ctx: RequestContext, *, source: str, headers: Mapping[str, str], raw_body: bytes) -> bool:
    """Raise 401 when the tenant requires signatures for this source and the request has no valid one. True = a valid signature was checked; False = signing is not enabled.
    The refusal is audited through the request's deferred audits (written after the rollback, like every other denial)."""
    secrets = signing_secrets(ctx.db, ctx.tenant_id, source)
    if not secrets:
        return False
    ts, sig = headers.get(TIMESTAMP_HEADER), headers.get(SIGNATURE_HEADER)
    if any(action_bridge.verify_signature(s, ts, sig, raw_body) for s in secrets):
        return True
    reason = "missing" if not ts or not sig else "invalid or outside the replay window"
    ctx.deferred_audits.append(dict(action="ingest.signature_rejected", resource=f"source:{source[:40]}", result="denied", details={"reason": reason}))
    raise ApiError("AUTHENTICATION_REQUIRED", f"this source requires a signed request: X-TP-Timestamp and X-TP-Signature are {reason}")
