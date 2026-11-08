"""Indicator typing, verdict helper and the IntelLookup wrapper for /v1/intel/lookup (spec 4.7, 12.1).

The verdict is a DISPLAY AID. Public reputation is never proof of compromise (spec 2.2): it summarises what the offline
feeds say, with freshness and expiry applied, and nothing downstream may treat it as a finding. All data comes from the
local copies of the real feeds (see provider.py), so no customer telemetry leaves the deployment.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlparse

from triagepilot_schemas import IntelLookup, IntelObservation
from triagepilot_schemas.protocols import IntelProvider

from .provider import normalize_indicator

IndicatorType = Literal["ip", "domain", "url", "file_hash", "cve", "technique", "unknown"]
Verdict = Literal["known_malicious", "suspicious", "no_intel", "allowlisted"]

_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_URL = re.compile(r"^[a-z][a-z0-9+.\-]*://\S+$")
_HASH_LENGTHS = {32, 40, 64, 128}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9\-]{1,62}$")
KNOWN_MALICIOUS_AT = 0.7  # effective confidence (source confidence x freshness) at or above this -> known_malicious
SUSPICIOUS_AT = 0.35  # at or above this -> suspicious
FRESHNESS_TIERS = ((30, 1.0), (180, 0.85), (365, 0.7))  # (max age in days, factor); older -> 0.5, never seen -> 0.8
_KEV = re.compile(r"known.exploited|\bkev\b", re.I)

# Networks that are internal by construction. The RFC 5737 documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) are
# reserved, not internal, so they are deliberately NOT here.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10",
)]
_INTERNAL_SUFFIXES = (".internal", ".local", ".localhost", ".lan", ".corp", ".home.arpa", ".svc", ".cluster.local")


def infer_indicator_type(raw: str) -> IndicatorType:
    s = normalize_indicator(raw)
    if not s:
        return "unknown"
    if _TECH.match(s):
        return "technique"
    if _CVE.match(s):
        return "cve"
    if _URL.match(s):
        return "url"
    try:
        ipaddress.ip_address(s.strip("[]"))
        return "ip"
    except ValueError:
        pass
    if len(s) in _HASH_LENGTHS and re.fullmatch(r"[0-9a-f]+", s):
        return "file_hash"
    if _DOMAIN.match(s):
        return "domain"
    return "unknown"


def _host_of(s: str, t: IndicatorType) -> str:
    if t == "url":
        return (urlparse(s).hostname or "").lower()
    return s.strip("[]")


def is_allowlisted(indicator: str, indicator_type: IndicatorType | None = None, extra: Iterable[str] = ()) -> bool:
    """Internal address space / internal-only names, plus a caller-supplied allowlist (exact, `.suffix`, or `*.suffix`)."""
    s = normalize_indicator(indicator)
    t = indicator_type or infer_indicator_type(s)
    host = _host_of(s, t)
    try:
        ip = ipaddress.ip_address(host)
        if any(ip in net for net in _INTERNAL_NETS):
            return True
    except ValueError:
        if t in ("domain", "url") and host.endswith(_INTERNAL_SUFFIXES):
            return True
    for entry in extra:
        e = normalize_indicator(entry)
        if not e:
            continue
        if e in (s, host):
            return True
        suffix = e[1:] if e.startswith("*.") else e if e.startswith(".") else None
        if suffix and host.endswith(suffix):
            return True
    return False


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _freshness(o: IntelObservation, now: datetime) -> float:
    if o.last_seen is None:
        return 0.8
    age = (now - _aware(o.last_seen)).days
    return next((f for max_age, f in FRESHNESS_TIERS if age <= max_age), 0.5)


def valid_observations(observations: Iterable[IntelObservation], now: datetime) -> list[IntelObservation]:
    """Drop expired records and ATT&CK references (context, not reputation)."""
    return [
        o for o in observations
        if o.type != "technique" and not (o.expiry is not None and _aware(o.expiry) < now)
    ]


def verdict_for(
    observations: Iterable[IntelObservation], *, indicator_type: IndicatorType, now: datetime | None = None, allowlisted: bool = False,
) -> Verdict:
    """known_malicious >= 0.7 effective confidence, suspicious >= 0.35, else no_intel. Effective confidence is the
    source confidence scaled by freshness; expired records do not count. A CVE can at most be "suspicious" (a
    vulnerability is not malicious activity), and technique references are always "no_intel" (reference context)."""
    if allowlisted:
        return "allowlisted"
    now = _aware(now or datetime.now(UTC))
    if indicator_type == "technique":
        return "no_intel"
    live = valid_observations(observations, now)
    if not live:
        return "no_intel"
    best = max(o.confidence * _freshness(o, now) for o in live)
    if indicator_type == "cve":
        return "suspicious" if best >= SUSPICIOUS_AT or any(o.summary and _KEV.search(o.summary) for o in live) else "no_intel"
    return "known_malicious" if best >= KNOWN_MALICIOUS_AT else "suspicious" if best >= SUSPICIOUS_AT else "no_intel"


def lookup_indicator(
    provider: IntelProvider, indicator: str, *, allowlist: Iterable[str] = (), now: datetime | None = None,
) -> IntelLookup:
    """The /v1/intel/lookup payload minus sightings (the backend adds this tenant's sightings)."""
    s = normalize_indicator(indicator)
    t = infer_indicator_type(s)
    meta: Any = getattr(provider, "lookup_meta", None)
    obs, cached = meta(s) if callable(meta) else (provider.lookup(s), False)
    allow = is_allowlisted(s, t, allowlist)
    return IntelLookup(
        indicator=s, type=t, observations=list(obs), verdict=verdict_for(obs, indicator_type=t, now=now, allowlisted=allow),
        sources_checked=list(getattr(provider, "sources", []) or []), cached=bool(cached),
    )


def lookup_many(provider: IntelProvider, indicators: Iterable[str], **kw: Any) -> list[IntelLookup]:
    seen: dict[str, None] = {}
    for i in indicators:
        seen.setdefault(normalize_indicator(i), None)
    return [lookup_indicator(provider, i, **kw) for i in seen if i]
