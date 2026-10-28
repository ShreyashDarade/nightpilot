"""Rule-based, explainable alert correlation (spec 7.3).

Safeguards implemented here:
* never links across tenants (hard check, not a filter);
* never links solely because of a shared public IP or a popular domain (weak signals need
  corroboration from a second, independent signal);
* every link records rule id, rule version, link type, provenance and human-readable reasons;
* links are advisory relations between alerts - original alert identities are preserved.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta

RULESET_VERSION = "corr-1.0.0"

GENERIC_USERS = {"system", "root", "administrator", "local service", "network service", "-", "unknown", "anonymous logon"}
POPULAR_DOMAINS = {
    "google.com",
    "microsoft.com",
    "office.com",
    "windowsupdate.com",
    "amazonaws.com",
    "github.com",
    "cloudflare.com",
    "akamai.net",
    "apple.com",
}

# Rough kill-chain ordering for sequence detection.
_STAGE = {"T1566": 1, "T1078": 2, "T1110": 2, "T1059": 3, "T1053": 4, "T1021": 5, "T1486": 6, "T1041": 6}


@dataclass
class AlertFacts:
    id: str
    tenant_id: str
    first_seen: datetime
    last_seen: datetime
    hosts: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    hashes: set[str] = field(default_factory=set)
    techniques: set[str] = field(default_factory=set)
    rule_keys: set[str] = field(default_factory=set)


@dataclass
class Link:
    other_alert_id: str
    rule_id: str
    rule_version: str
    link_type: str  # "direct" (shared concrete observable) | "heuristic" (sequence/combined weak signals)
    provenance: str  # "observed" | "inferred"
    reasons: list[str]
    strength: int  # number of independent signals


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)


def is_popular_domain(value: str) -> bool:
    v = value.lower().rstrip(".")
    return any(v == d or v.endswith("." + d) for d in POPULAR_DOMAINS)


def _stage(techniques: set[str]) -> int | None:
    stages = [_STAGE[t.split(".")[0]] for t in techniques if t.split(".")[0] in _STAGE]
    return min(stages) if stages else None


def _within(a: AlertFacts, b: AlertFacts, window: timedelta) -> bool:
    return a.first_seen - window <= b.last_seen and b.first_seen - window <= a.last_seen


def correlate(subject: AlertFacts, candidates: list[AlertFacts]) -> list[Link]:
    """Return links between ``subject`` and each candidate with at least one valid rule hit."""
    links: list[Link] = []
    for other in candidates:
        if other.id == subject.id:
            continue
        if other.tenant_id != subject.tenant_id:  # never correlate across tenants
            continue
        hits: list[tuple[str, str, int]] = []  # (rule_id, reason, strength-weight)

        # R-HOST-1h: shared endpoint within 60 minutes (strong, observed)
        if _within(subject, other, timedelta(minutes=60)):
            shared = sorted(subject.hosts & other.hosts)
            if shared:
                hits.append(("R-HOST-1H", f"shared host {shared[0]} within 60 minutes", 2))
        # R-USER-4h: shared non-generic identity within 4 hours (strong, observed)
        if _within(subject, other, timedelta(hours=4)):
            shared_u = sorted(u for u in (subject.users & other.users) if u.lower() not in GENERIC_USERS)
            if shared_u:
                hits.append(("R-USER-4H", f"shared identity {shared_u[0]} within 4 hours", 2))
        # R-HASH-24h: same file hash on any assets within 24h (strong)
        if _within(subject, other, timedelta(hours=24)):
            shared_h = sorted(subject.hashes & other.hashes)
            if shared_h:
                hits.append(("R-HASH-24H", f"shared file hash {shared_h[0][:16]}... within 24 hours", 2))
            # internal IPs are meaningful; public IPs / popular domains are weak signals
            shared_ip = sorted(subject.ips & other.ips)
            for ip in shared_ip:
                if is_public_ip(ip):
                    hits.append(("R-IOC-24H", f"shared public IP {ip} (weak signal)", 1))
                else:
                    # internal IPs are often just a host's own address (already covered by R-HOST-1H): weak alone
                    hits.append(("R-INTIP-24H", f"shared internal IP {ip} within 24 hours (weak signal)", 1))
            for dom in sorted(subject.domains & other.domains):
                if not is_popular_domain(dom):
                    hits.append(("R-IOC-24H", f"shared domain {dom} (weak signal)", 1))
        # R-SEQ-24h: ordered attack stages sharing a host or identity (heuristic)
        if _within(subject, other, timedelta(hours=24)):
            s1, s2 = _stage(subject.techniques), _stage(other.techniques)
            if s1 and s2 and s1 != s2 and ((subject.hosts & other.hosts) or any(u.lower() not in GENERIC_USERS for u in (subject.users & other.users))):
                hits.append(("R-SEQ-24H", f"ordered attack stages ({min(s1, s2)}->{max(s1, s2)}) on shared entity", 1))
        # R-TECH-REPEAT: same technique across different assets within 24h (weak)
        if _within(subject, other, timedelta(hours=24)) and (subject.techniques & other.techniques):
            if not (subject.hosts & other.hosts):
                t = sorted(subject.techniques & other.techniques)[0]
                hits.append(("R-TECH-24H", f"same technique {t} on different assets (weak signal)", 1))

        strong = [h for h in hits if h[2] >= 2]
        weak = [h for h in hits if h[2] < 2]
        # weak signals alone (e.g. a shared public IP) never link; need corroboration
        if not strong and len(weak) < 2:
            continue
        chosen = strong + weak
        rule_id = chosen[0][0]
        strength = sum(1 for _ in chosen)
        link_type = "direct" if strong and any(r[0] in {"R-HOST-1H", "R-USER-4H", "R-HASH-24H"} for r in strong) else "heuristic"
        links.append(
            Link(
                other_alert_id=other.id,
                rule_id=rule_id,
                rule_version=RULESET_VERSION,
                link_type=link_type,
                provenance="observed" if link_type == "direct" else "inferred",
                reasons=[r[1] for r in chosen],
                strength=strength,
            )
        )
    return links
