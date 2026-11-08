"""Decoy (honeytoken) tripwires and registered-agent scope checks (Phase 1.5).

* A decoy is a fake, self-describing marker planted somewhere an intruder or runaway agent would look. If the
  marker ever appears in an ingested payload it is tripped: an alert is created through the normal pipeline
  (``decoy`` source -> ``decoy_tripped`` event, labelled ``decoy``) so the AI plane's forced-Critical rule applies.
* A registered agent identity declares allowed scopes (glob patterns). Events attributable to that identity whose
  derived scope matches none of them are recorded as violations (out-of-scope detection, deterministic).
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.ingestion import BlobStore
from triagepilot.telemetry import utcnow
from triagepilot_api.db.models import AgentIdentityRow, AgentViolationRow, DecoyRow, RawEventRow
from triagepilot_api.trust import audit
from triagepilot_schemas import Entity, NormalizedEvent

DECOY_PREFIX = "tp-decoy"


def new_marker(kind: str) -> str:
    return f"{DECOY_PREFIX}-{kind.replace('_', '')}-{secrets.token_hex(8)}"


# ------------------------------------------------------------------ scopes


def scope_of(ev: NormalizedEvent) -> tuple[str, str, str]:
    """(action, resource, scope-string) for an event; scope strings are what allowed_scopes patterns match."""
    f = ev.fields
    if ev.source == "k8s_audit":
        k = f.get("k8s", {})
        verb, res = k.get("verb", "?"), k.get("resource", "?")
        return f"{verb} {res}", f"k8s:{res}", f"k8s:{verb}:{res}"
    if ev.source == "cloudtrail":
        svc = str(f.get("event_source", "aws")).split(".")[0]
        name = f.get("event_name", ev.event_type)
        return str(name), str(f.get("resource") or svc), f"aws:{svc}:{name}"
    if ev.source == "proxy":
        host = f.get("dest_host", "?")
        return f"egress {host}", str(f.get("url_path", "/")), f"egress:{host}"
    return ev.event_type, ev.title[:200], f"{ev.source}:{ev.event_type}"


def _identity_names(ev: NormalizedEvent) -> set[str]:
    names = {e.value.lower() for e in ev.entities if e.kind == "user"}
    subj = ev.fields.get("k8s", {}).get("subject")
    if subj:
        names.add(str(subj).lower())
    return names


def check_agent_scope(db: Session, tenant_id: str, ev: NormalizedEvent, alert_id: str, correlation_id: str) -> int:
    """Record out-of-scope actions by registered agent identities. Returns number of violations."""
    identities = _identities(db, tenant_id)
    if not identities:
        return 0
    names = _identity_names(ev)
    n = 0
    action, resource, scope = scope_of(ev)
    for ident in identities:
        if ident.name.lower() not in names:
            continue
        ident.last_seen = max(ident.last_seen, ev.event_time) if ident.last_seen else ev.event_time
        if any(fnmatchcase(scope, pat) for pat in ident.allowed_scopes):
            continue
        db.add(AgentViolationRow(
            tenant_id=tenant_id, identity_id=ident.id, at=ev.event_time, action=action[:200], resource=resource[:400],
            expected_scope=", ".join(ident.allowed_scopes) or "(no scopes declared)", alert_id=alert_id,
        ))
        audit.record(db, tenant_id=tenant_id, actor="system:agent-monitor", action="agent.out_of_scope",
                     resource=f"agent_identity:{ident.id}", correlation_id=correlation_id, result="denied",
                     details={"scope": scope, "alert_id": alert_id, "declared": ident.allowed_scopes[:10]})
        n += 1
    return n


def canonical_aliases(db: Session, tenant_id: str, ev: NormalizedEvent) -> list[Entity]:
    """Extra ``user`` entities for identities known under several names.

    Sourced ONLY from the admin-registered identity inventory (name + aliases), never from event text, so an attacker
    controlling a log field cannot manufacture a link between two identities.
    """
    identities = _identities(db, tenant_id)
    if not identities:
        return []
    names = _identity_names(ev)
    have = {e.value.lower() for e in ev.entities if e.kind == "user"}
    extra: list[Entity] = []
    for ident in identities:
        known = [ident.name, *ident.aliases]
        if names & {k.lower() for k in known}:
            for k in known:
                if k.lower() not in have:
                    have.add(k.lower())
                    extra.append(Entity(kind="user", value=k))
    return extra


# ------------------------------------------------------------------ decoys


def _cached(db: Session, key: tuple[str, str], load: Any) -> Any:  # noqa: ANN401
    """Per-transaction memo: a batch of events reads the tenant's identity/decoy lists ONCE, not once per event (the lists cannot change mid-request)."""
    cache = db.info.setdefault("tp_cache", {})
    if key not in cache:
        cache[key] = load()
    return cache[key]


def _identities(db: Session, tenant_id: str) -> list[AgentIdentityRow]:
    return _cached(db, ("identities", tenant_id), lambda: list(db.execute(select(AgentIdentityRow).where(AgentIdentityRow.tenant_id == tenant_id)).scalars().all()))


def tripped_decoys(db: Session, tenant_id: str, payload_text: str) -> list[DecoyRow]:
    armed = _cached(db, ("decoys", tenant_id), lambda: list(db.execute(select(DecoyRow).where(DecoyRow.tenant_id == tenant_id, DecoyRow.status == "armed")).scalars().all()))
    return [d for d in armed if d.status == "armed" and d.marker in payload_text]


def decoy_event_payload(decoy: DecoyRow, observed_source: str, actor: str | None, at: datetime) -> dict[str, Any]:
    return {
        "timestamp": at.isoformat().replace("+00:00", "Z"), "decoy_id": decoy.id, "decoy_name": decoy.name, "decoy_kind": decoy.kind,
        "placement": decoy.placement, "observed_in": observed_source, "actor": actor,
    }


def preserve_decoy_raw(db: Session, blobs: BlobStore, ids: Any, tenant_id: str, payload: dict[str, Any], correlation_id: str) -> RawEventRow:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ref, digest = blobs.put(tenant_id, data)
    raw = RawEventRow(
        id=ids.new("raw", tenant_id), tenant_id=tenant_id, source="decoy", received_at=utcnow(), payload_ref=ref, payload_hash=digest,
        size_bytes=len(data), mapping_status="pending", parse_issues=[], retention_class="raw_30d", correlation_id=correlation_id,
    )
    db.add(raw)
    db.flush()
    return raw
