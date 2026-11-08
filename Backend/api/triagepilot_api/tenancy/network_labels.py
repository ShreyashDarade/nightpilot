"""Tenant source-address labels (``shared_egress``, ``authorized_scanner``) for the auth-spray signal (risk-policy-1.5).

The risk engine matches the EXACT ip string of an event's source address against ``Entity(kind="ip", labels=[...])`` in the score context; it does no CIDR matching. So the
tenant's entries (an address or a CIDR) are expanded here, at score time, into one labelled ip entity per alert ip entity that falls inside an entry. Stored events are never
relabelled: a label applies to the next scoring of an alert, and removing one never re-fires an old alert. Entries are validated strictly (a typo in a label would silently
disable an exemption): the labels come from ``triagepilot.risk_engine.SOURCE_LABELS``, an address range may not be wider than /16 (IPv4) or /48 (IPv6), an entry may expire.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from triagepilot.telemetry import utcnow
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import TenantPolicyRow

MAX_ENTRIES = 200
MIN_PREFIX = {4: 16, 6: 48}
SPRAY_PACK = "spray-signal-1.5"


def source_labels() -> tuple[str, ...]:
    try:
        from triagepilot.risk_engine import SOURCE_LABELS

        return tuple(SOURCE_LABELS)
    except ImportError:
        return ("shared_egress", "authorized_scanner")


def _aware(d: datetime) -> datetime:
    from datetime import UTC

    return d if d.tzinfo else d.replace(tzinfo=UTC)


def normalize_entries(raw: list[dict[str, Any]], *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Validate a PUT body (VALIDATION_ERROR on the first problem; nothing is silently corrected) and return the stored form."""
    now = now or utcnow()
    allowed = source_labels()
    if len(raw) > MAX_ENTRIES:
        raise ApiError("VALIDATION_ERROR", f"at most {MAX_ENTRIES} entries")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for i, e in enumerate(raw):
        where = f"entries[{i}]"
        if e["label"] not in allowed:
            raise ApiError("VALIDATION_ERROR", f"{where}.label must be one of {', '.join(allowed)}", [{"allowed": list(allowed)}])
        try:
            net = ipaddress.ip_network(str(e["cidr"]).strip(), strict=False)
        except ValueError as exc:
            raise ApiError("VALIDATION_ERROR", f"{where}.cidr is not an address or CIDR") from exc
        if net.is_unspecified or net.is_multicast or net.prefixlen < MIN_PREFIX[net.version] or net.num_addresses == 0:
            raise ApiError("VALIDATION_ERROR", f"{where}.cidr is too wide: the widest accepted range is /{MIN_PREFIX[4]} (IPv4) or /{MIN_PREFIX[6]} (IPv6)")
        if net.network_address.is_unspecified:
            raise ApiError("VALIDATION_ERROR", f"{where}.cidr may not be an unspecified range")
        key = (str(net), e["label"])
        if key in seen:
            raise ApiError("VALIDATION_ERROR", f"{where} duplicates {key[0]} / {key[1]}")
        seen.add(key)
        exp = e.get("expires_at")
        if exp is not None and _aware(exp) <= now:
            raise ApiError("VALIDATION_ERROR", f"{where}.expires_at must be in the future")
        out.append({"cidr": str(net), "label": e["label"], "note": e.get("note"),
                    "expires_at": _aware(exp).isoformat().replace("+00:00", "Z") if exp is not None else None})
    return out


def compile_labels(entries: list[dict[str, Any]] | None, now: datetime | None = None) -> list[tuple[Any, str]]:
    """The entries that are in force at ``now``, as (network, label) pairs. An expired or malformed entry is skipped (never an error at score time)."""
    now = now or utcnow()
    out: list[tuple[Any, str]] = []
    for e in entries or []:
        try:
            exp = e.get("expires_at")
            if exp is not None and datetime.fromisoformat(str(exp).replace("Z", "+00:00")) <= now:
                continue
            out.append((ipaddress.ip_network(e["cidr"], strict=False), str(e["label"])))
        except (ValueError, KeyError, TypeError):
            continue
    return out


def labels_for(ip: str, compiled: list[tuple[Any, str]]) -> list[str]:
    """The labels of every entry containing ``ip`` (sorted, distinct)."""
    if not compiled:
        return []
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return []
    return sorted({label for net, label in compiled if net.version == addr.version and addr in net})


def policy_has_spray(policy: Any) -> bool:  # noqa: ANN401
    """Does this (resolved) policy carry the auth-spray rule? Only then do labels matter, so only then are they loaded."""
    return any("auth_spray" in r for r in getattr(policy, "min_priority_rules", []) or [])


def load_compiled(db: Session, tenant_id: str, now: datetime | None = None) -> list[tuple[Any, str]]:
    row = db.get(TenantPolicyRow, tenant_id)
    return compile_labels(row.network_labels if row else None, now)
