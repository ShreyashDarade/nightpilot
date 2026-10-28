"""Intelligence service: indicator lookup joined with this tenant's sightings, ATT&CK stats, assets, vulnerabilities.

Only offline/cached intel sources are consulted: customer telemetry is never sent to a third party (spec 10.3).
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session
from tp_correlation import is_popular_domain, is_public_ip
from triagepilot_schemas import AssetRecord, IntelLookup, IntelObservation, TechniqueStat, VulnerabilityRecord

from . import ai_plane
from .db.models import AlertRow, AssetRow, NormalizedEventRow, VulnerabilityRow

_HASH = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$", re.I)
CACHE_TTL_S = 900
_cache: dict[str, tuple[float, list[IntelObservation]]] = {}
_lock = threading.Lock()
SOURCES = ["offline-intel-bundle", "tenant-sightings"]


def classify(indicator: str) -> str:
    v = indicator.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _CVE.match(v):
        return "cve"
    if _TECH.match(v):
        return "technique"
    if _HASH.match(v):
        return "file_hash"
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$", v):
        return "domain"
    return "unknown"


def provider_lookup(indicator: str) -> tuple[list[IntelObservation], bool]:
    """(observations, cached). Short TTL cache around the offline provider (no network I/O at all)."""
    key = indicator.strip().lower()
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL_S:
            return hit[1], True
    obs = list(ai_plane.get_intel_provider().lookup(indicator.strip()))
    with _lock:
        _cache[key] = (now, obs)
    return obs, False


def _is_allowlisted(indicator: str, kind: str) -> bool:
    if kind == "ip":
        return not is_public_ip(indicator)
    return kind == "domain" and (is_popular_domain(indicator) or indicator.lower().endswith(".internal"))


def sightings(db: Session, tenant_id: str, indicator: str) -> tuple[list[str], int, datetime | None, datetime | None]:
    v = indicator.strip().lower()
    esc = v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = db.execute(select(NormalizedEventRow.alert_id, NormalizedEventRow.event_time, NormalizedEventRow.entities).where(
        NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.search_text.like(f"%{esc}%", escape="\\")
    ).limit(5000)).all()
    alerts: set[str] = set()
    times: list[datetime] = []
    for alert_id, t, ents in rows:
        if any(str(e.get("value", "")).lower() == v for e in ents):
            if alert_id:
                alerts.add(alert_id)
            times.append(t)
    return sorted(alerts), len(times), (min(times) if times else None), (max(times) if times else None)


def build_lookup(db: Session, tenant_id: str, indicator: str) -> IntelLookup:
    kind = classify(indicator)
    obs, cached = provider_lookup(indicator)
    alert_ids, n, first, last = sightings(db, tenant_id, indicator)
    top = max((o.confidence for o in obs), default=0.0)
    if _is_allowlisted(indicator.strip(), kind) and not obs:
        verdict = "allowlisted"
    elif not obs:
        verdict = "no_intel"
    else:
        verdict = "known_malicious" if top >= 0.8 else "suspicious"
    return IntelLookup(
        indicator=indicator.strip(), type=kind, observations=obs, verdict=verdict,  # type: ignore[arg-type]
        sightings_alert_ids=alert_ids, sightings_event_count=n, first_sighted=first, last_sighted=last,
        sources_checked=sorted({*SOURCES, *(o.source for o in obs)}), cached=cached,
    )


def tenant_indicators(db: Session, tenant_id: str, limit: int = 400) -> list[str]:
    seen: dict[str, None] = {}
    for (ents,) in db.execute(select(AlertRow.entities).where(AlertRow.tenant_id == tenant_id).limit(3000)):
        for e in ents:
            if e["kind"] in {"ip", "domain", "url", "file_hash"} and not _is_allowlisted(e["value"], classify(e["value"])):
                seen.setdefault(e["value"], None)
                if len(seen) >= limit:
                    return list(seen)
    return list(seen)


# ---------------------------------------------------------------- ATT&CK


def attack_catalog() -> dict[str, dict[str, Any]]:
    try:
        from tp_enrichment import TECHNIQUES

        return {k: {"name": t.name, "tactic": t.tactic, "tactics": list(getattr(t, "tactics", ()) or (t.tactic,)), "summary": t.summary}
                for k, t in TECHNIQUES.items()}
    except ImportError:
        return {}


def technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def technique_stats(db: Session, tenant_id: str) -> list[TechniqueStat]:
    counts: dict[str, dict[str, Any]] = defaultdict(lambda: {"n": 0, "open": 0, "last": None})
    for techs, status, last in db.execute(select(AlertRow.attack_techniques, AlertRow.status, AlertRow.last_seen).where(
            AlertRow.tenant_id == tenant_id)):
        for t in set(techs):
            c = counts[t]
            c["n"] += 1
            c["open"] += int(status not in {"closed", "suppressed"})
            c["last"] = last if c["last"] is None else max(c["last"], last)
    catalog = attack_catalog()
    out = []
    for tid in sorted(set(catalog) | set(counts)):
        c = counts.get(tid, {"n": 0, "open": 0, "last": None})
        info = catalog.get(tid)
        out.append(TechniqueStat(
            technique=tid, name=info["name"] if info else f"{tid} (not in bundled ATT&CK subset)",
            tactics=info["tactics"] if info else [], description=info["summary"] if info else "",
            alert_count=c["n"], open_alert_count=c["open"], last_seen=c["last"], url=technique_url(tid),
        ))
    return out


# ---------------------------------------------------------------- assets & vulnerabilities


_OPEN_VULN = {"unpatched", "patch_available"}


def asset_out(a: AssetRow, open_alerts: int, open_vulns: int) -> AssetRecord:
    return AssetRecord(id=a.id, tenant_id=a.tenant_id, kind=a.kind, value=a.value, criticality=a.criticality,  # type: ignore[arg-type]
                       labels=list(a.labels), owner=a.owner, source=a.source, updated_at=a.updated_at,
                       open_alert_count=open_alerts, open_vulnerability_count=open_vulns)


def vuln_out(v: VulnerabilityRow, asset_value: str) -> VulnerabilityRecord:
    return VulnerabilityRecord(id=v.id, tenant_id=v.tenant_id, cve_id=v.cve_id, asset_id=v.asset_id, asset_value=asset_value,
                               cvss=v.cvss, exploited_status=v.exploited_status, patch_state=v.patch_state,  # type: ignore[arg-type]
                               observed_at=v.observed_at, summary=v.summary)


def open_alert_counts(db: Session, tenant_id: str) -> dict[tuple[str, str], int]:
    out: dict[tuple[str, str], int] = defaultdict(int)
    for ents, status in db.execute(select(AlertRow.entities, AlertRow.status).where(AlertRow.tenant_id == tenant_id)):
        if status in {"closed", "suppressed"}:
            continue
        for e in ents:
            out[(e["kind"], e["value"])] += 1
    return out


def open_vuln_counts(db: Session, tenant_id: str) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for asset_id, state in db.execute(select(VulnerabilityRow.asset_id, VulnerabilityRow.patch_state).where(
            VulnerabilityRow.tenant_id == tenant_id)):
        out[asset_id] += int(state in _OPEN_VULN)
    return out
