"""Rule-based, explainable alert correlation (spec 7.3).

Safeguards implemented here:
* never links across tenants (hard check, not a filter);
* a link needs at least TWO independent signals (shared host, shared identity, shared hash, ordered attack
  stages on a shared entity, shared public IOC...): a lone shared host, identity, public IP or popular domain never
  links alone, which keeps routine noise on busy hosts from snowballing into giant incidents;
* shared infrastructure (popular domains, ``*.internal`` service names, a host's own internal address) is not a signal;
* every link records rule id, rule version, link type, provenance and human-readable reasons;
* links are advisory relations between alerts - original alert identities are preserved.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache

RULESET_VERSION = "corr-1.1.0"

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

# Rough kill-chain ordering for sequence detection (ordinal only; the AI plane's chain scorer owns real stage logic).
_STAGE = {
    "T1190": 1, "T1566": 1,  # initial access
    "T1078": 2, "T1110": 2,  # valid accounts / credential attack
    "T1059": 3,  # execution
    "T1053": 4, "T1611": 4,  # persistence / container escape
    "T1098": 5, "T1003": 5, "T1021": 5,  # privilege escalation / credential dumping / lateral movement
    "T1530": 6, "T1486": 6, "T1041": 6,  # collection / exfiltration / impact
    "T1070": 7, "T1562": 7,  # defense evasion (log tampering)
}
MIN_SIGNALS = 2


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
    link_type: str  # "direct" (shared concrete observable) | "heuristic" (sequence/weak signals only)
    provenance: str  # "observed" | "inferred"
    reasons: list[str]
    strength: int  # number of independent signals


_NON_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]


@lru_cache(maxsize=65536)  # a pure function of the string, called per shared address per candidate pair (230k calls per 1,000 events at 26k events/tenant, r9): the same few thousand addresses repeat
def is_public_ip(value: str) -> bool:
    """Routable address. RFC 5737 documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) count as public here:
    they stand in for internet addresses in samples and fixtures."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (any(ip in n for n in _NON_ROUTABLE if n.version == ip.version) or ip.is_multicast or ip.is_unspecified)


def is_popular_domain(value: str) -> bool:
    v = value.lower().rstrip(".")
    return any(v == d or v.endswith("." + d) for d in POPULAR_DOMAINS)


def is_shared_infrastructure(value: str) -> bool:
    v = value.lower().rstrip(".")
    return is_popular_domain(v) or v.endswith(".internal") or v.endswith(".svc") or v.endswith(".cluster.local")


def _stage(techniques: set[str]) -> int | None:
    stages = [_STAGE[t.split(".")[0]] for t in techniques if t.split(".")[0] in _STAGE]
    return min(stages) if stages else None


def _within(a: AlertFacts, b: AlertFacts, window: timedelta) -> bool:
    return a.first_seen - window <= b.last_seen and b.first_seen - window <= a.last_seen


def _real_users(a: set[str], b: set[str]) -> list[str]:
    return sorted(u for u in (a & b) if u.lower() not in GENERIC_USERS)


def correlate(subject: AlertFacts, candidates: list[AlertFacts]) -> list[Link]:
    """Return links between ``subject`` and each candidate with at least MIN_SIGNALS independent rule hits."""
    links: list[Link] = []
    for other in candidates:
        if other.id == subject.id:
            continue
        if other.tenant_id != subject.tenant_id:  # never correlate across tenants
            continue
        hits: list[tuple[str, str]] = []  # (rule_id, reason): each hit is one independent signal

        shared_hosts = sorted(subject.hosts & other.hosts)
        shared_users = _real_users(subject.users, other.users)
        # R-HOST-1h: shared endpoint within 60 minutes
        if shared_hosts and _within(subject, other, timedelta(minutes=60)):
            hits.append(("R-HOST-1H", f"shared host {shared_hosts[0]} within 60 minutes"))
        # R-USER-4h: shared non-generic identity within 4 hours
        if shared_users and _within(subject, other, timedelta(hours=4)):
            hits.append(("R-USER-4H", f"shared identity {shared_users[0]} within 4 hours"))
        if _within(subject, other, timedelta(hours=24)):
            # R-HASH-24h: the same file hash seen on any assets (one signal, but a very specific one: counts twice)
            shared_h = sorted(subject.hashes & other.hashes)
            if shared_h:
                hits.append(("R-HASH-24H", f"shared file hash {shared_h[0][:16]}... within 24 hours"))
                hits.append(("R-HASH-24H", "file hash is a specific observable"))
            # R-IOC-24h: shared PUBLIC ip / non-infrastructure domain (weak: needs corroboration)
            for ip in sorted(subject.ips & other.ips):
                if is_public_ip(ip):
                    hits.append(("R-IOC-24H", f"shared public IP {ip}"))
            for dom in sorted(subject.domains & other.domains):
                if not is_shared_infrastructure(dom):
                    hits.append(("R-IOC-24H", f"shared domain {dom}"))
            # R-SEQ-24h: ordered attack stages on a shared host or identity
            s1, s2 = _stage(subject.techniques), _stage(other.techniques)
            if s1 and s2 and s1 != s2 and (shared_hosts or shared_users):
                hits.append(("R-SEQ-24H", f"ordered attack stages ({min(s1, s2)}->{max(s1, s2)}) on a shared entity"))
            # R-TECH-24h: same technique on different assets (weak)
            if (subject.techniques & other.techniques) and not shared_hosts:
                hits.append(("R-TECH-24H", f"same technique {sorted(subject.techniques & other.techniques)[0]} on different assets"))

        if len(hits) < MIN_SIGNALS:
            continue
        rules = {h[0] for h in hits}
        observed_basis = bool(rules & {"R-HOST-1H", "R-USER-4H", "R-HASH-24H"})  # a shared concrete observable is present
        links.append(
            Link(
                other_alert_id=other.id,
                rule_id=hits[0][0],
                rule_version=RULESET_VERSION,
                link_type="direct" if observed_basis else "heuristic",
                provenance="observed" if observed_basis else "inferred",
                reasons=[h[1] for h in hits],
                strength=len(hits),
            )
        )
    return links
