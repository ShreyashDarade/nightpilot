"""Intelligence service: indicator lookup joined with this tenant's sightings, ATT&CK stats, assets, vulnerabilities.

Only offline/cached intel sources are consulted: customer telemetry is never sent to a third party (spec 10.3).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import defaultdict
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any, NamedTuple

from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from triagepilot.correlation import is_popular_domain, is_public_ip
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import AlertRow, AssetRow, VulnerabilityRow
from triagepilot_api.investigations import ai_plane
from triagepilot_schemas import AssetRecord, IntelLookup, IntelObservation, TechniqueStat, VulnerabilityRecord

log = logging.getLogger("triagepilot.intel")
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


def _pg(db: Session) -> bool:
    return db.get_bind().dialect.name == "postgresql"


SIGHTINGS_CAP = 5000
"""The most sightings one lookup counts. A lookup reads at most this many of the tenant's most recent matching events (one more is read to learn whether there were more), so its cost is
bounded by the cap, not by how many events the tenant holds or how common the indicator is. When more exist the answer says so (``sightings_truncated``)."""

ENTITY_VALUES_INDEX = "ix_events_entity_values"
ENTITY_VALUES_FN = "tp_entity_values"  # migration 0052: IMMUTABLE sql function, the lowercased entity values of a row; the GIN index above is built on it
SIGHTINGS_FN = "tp_event_sightings"  # migration 0052: SECURITY DEFINER function (tenant, value, limit) -> (event_time, alert_id), newest first; it re-checks the tenant itself


class Sightings(NamedTuple):
    alert_ids: list[str]
    event_count: int
    first: datetime | None
    last: datetime | None
    truncated: bool  # more matching events exist than the ones counted (the counted ones are the most recent)


def sightings_window(db: Session, tenant_id: str, indicator: str, cap: int = SIGHTINGS_CAP) -> Sightings:
    """This tenant's sightings of the indicator as an ENTITY value (exact, case-insensitive match on an entity of an event): the alerts those events belong to, how many events, and when.

    ONE bounded query: ``ORDER BY event_time DESC LIMIT cap+1``. On PostgreSQL it is a call of ``tp_event_sightings(tenant, value, limit)`` (migration 0052), a SECURITY DEFINER function that
    matches ``tp_entity_values(entities) @> ARRAY[value]`` through the GIN index and re-checks the tenant itself. It has to be a function: the API role runs under row level security, and
    PostgreSQL does not use an index for a non-leakproof operator (LIKE, array ``@>``) in a plain query there, so the old ``search_text LIKE '%value%'`` (and the bare ``@>``) scanned the
    tenant's events for the API role (measured on a restored copy of tnt_scan_a, 559k events: 0.9-1.4 s old, 2.2-2.3 s bare ``@>``, 0.06-0.13 s through the function; warm cache, idle host).
    The function also clamps the limit (at most 10,001 rows). When more than ``cap`` events match, the answer covers the ``cap`` most recent ones: ``event_count`` is then ``cap`` ("at least"), ``first`` is the oldest of those, ``last`` the newest, and
    ``truncated`` is True."""
    v = indicator.strip().lower()
    params: dict[str, Any] = {"t": tenant_id, "v": v, "lim": cap + 1}
    if _pg(db):  # through the SECURITY DEFINER function of migration 0052 (see there: the API role's row level security keeps a bare query from using the index)
        sql = f"SELECT s.event_time, s.alert_id FROM {SIGHTINGS_FN}(:t, :v, :lim) s ORDER BY s.event_time DESC"
    else:  # SQLite (tests, local): the substring filter is a cheap prefilter for the exact entity check
        esc = v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params["pat"] = f"%{esc}%"
        sql = ("SELECT n.event_time, n.alert_id FROM normalized_events n WHERE n.tenant_id = :t AND n.search_text LIKE :pat ESCAPE '\\' "
               "AND EXISTS (SELECT 1 FROM json_each(n.entities) x WHERE lower(json_extract(x.value, '$.value')) = :v) ORDER BY n.event_time DESC LIMIT :lim")
    try:
        rows = db.execute(text(sql), params).all()
    except DBAPIError as exc:
        if _pg(db) and getattr(exc.orig, "sqlstate", getattr(exc.orig, "pgcode", None)) == "42501":  # insufficient_privilege: EXECUTE on the function was not granted to the application role
            log.error("indicator lookup: the application database role may not execute %s (migration 0052 grants it to triagepilot_app; was that role missing when it ran?): %s", SIGHTINGS_FN, exc.orig)
            raise ApiError("INTERNAL_ERROR", "Indicator lookup is not set up on this database: ask an administrator to run the application-role setup (migration 0052 grant)", status=500) from exc
        raise
    truncated = len(rows) > cap
    rows = rows[:cap]
    if not rows:
        return Sightings([], 0, None, None, False)
    times = [_dt(t) for t, _ in rows]  # newest first
    return Sightings(sorted({a for _, a in rows if a is not None}), len(rows), times[-1], times[0], truncated)


def sightings(db: Session, tenant_id: str, indicator: str) -> tuple[list[str], int, datetime | None, datetime | None]:
    """``sightings_window`` without the truncation flag: (alerts, event count, first, last)."""
    s = sightings_window(db, tenant_id, indicator)
    return s.alert_ids, s.event_count, s.first, s.last


def _dt(v: Any) -> datetime | None:  # noqa: ANN401
    """SQLite returns timestamps from a raw aggregate as text."""
    if v is None or isinstance(v, datetime):
        return v
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def build_lookup(db: Session, tenant_id: str, indicator: str) -> IntelLookup:
    kind = classify(indicator)
    obs, cached = provider_lookup(indicator)
    s = sightings_window(db, tenant_id, indicator, SIGHTINGS_CAP)
    top = max((o.confidence for o in obs), default=0.0)
    if _is_allowlisted(indicator.strip(), kind) and not obs:
        verdict = "allowlisted"
    elif not obs:
        verdict = "no_intel"
    else:
        verdict = "known_malicious" if top >= 0.8 else "suspicious"
    return IntelLookup(
        indicator=indicator.strip(), type=kind, observations=obs, verdict=verdict,  # type: ignore[arg-type]
        sightings_alert_ids=s.alert_ids, sightings_event_count=s.event_count, first_sighted=s.first, last_sighted=s.last, sightings_truncated=s.truncated,
        sources_checked=sorted({*SOURCES, *(o.source for o in obs)}), cached=cached,
    )


def tenant_indicators(db: Session, tenant_id: str, limit: int = 400) -> list[str]:
    """Distinct public indicators (ip, domain, url, file_hash) seen on this tenant's alerts: found by the database (distinct values only), then the allowlist is applied to those
    few hundred values instead of to every entity of 3,000 alerts."""
    if _pg(db):
        sql = ("SELECT DISTINCT e->>'value' FROM alerts a, jsonb_array_elements(a.entities) e WHERE a.tenant_id = :t AND e->>'kind' IN ('ip','domain','url','file_hash') "
               "ORDER BY 1 LIMIT 5000")
    else:
        sql = ("SELECT DISTINCT json_extract(e.value, '$.value') FROM alerts a, json_each(a.entities) e WHERE a.tenant_id = :t "
               "AND json_extract(e.value, '$.kind') IN ('ip','domain','url','file_hash') ORDER BY 1 LIMIT 5000")
    out: list[str] = []
    for (value,) in db.execute(text(sql), {"t": tenant_id}):
        if value is not None and not _is_allowlisted(value, classify(value)):
            out.append(value)
            if len(out) >= limit:
                break
    return out


# ---------------------------------------------------------------- ATT&CK


def attack_catalog() -> dict[str, dict[str, Any]]:
    try:
        from triagepilot.enrichment import TECHNIQUES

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
        if info:
            name, tactics, description, status, current, url_id = info["name"], info["tactics"], info["summary"], "current", tid, tid
        else:
            name, tactics, description, status, current, url_id = _unlisted(tid)
        out.append(TechniqueStat(
            technique=tid, name=name, tactics=tactics, description=description, alert_count=c["n"], open_alert_count=c["open"], last_seen=c["last"],
            url=technique_url(url_id), status=status, current_id=current if status in ("current", "revoked") else None,  # type: ignore[arg-type]
        ))
    return out


def _unlisted(tid: str) -> tuple[str, list[str], str, str, str | None, str]:
    """An id the catalog does not list, labelled by what the loaded ATT&CK release says about it: revoked ids name their replacement, deprecated ones say there is none, and only a
    genuinely unknown id is 'not in this ATT&CK release'. (name, tactics, description, status, current id, id for the link)"""
    try:
        from triagepilot.enrichment import attack_source, resolve

        r = resolve(tid)
        m = re.search(r"(\d+(?:\.\d+)*)", str(attack_source().version))  # the manifest's own text is "ATT&CK-v20.1 (collection ...)": keep only the number
        release = f"ATT&CK v{m.group(1)}" if m else "this ATT&CK release"
    except Exception:  # noqa: BLE001 - DatasetUnavailable or an enrichment package that is not installed: the id cannot be checked, which is not the same as unknown
        return f"{tid} (ATT&CK data unavailable: not checked)", [], "", "unavailable", None, tid
    if r.status == "revoked" and r.current_id:
        return (f"{tid} (revoked in {release}, now {r.current_id} {r.name})", list(r.tactics), f"{tid} was revoked; its replacement is {r.current_id}, {r.name}.", "revoked", r.current_id, r.current_id)
    if r.status == "deprecated":
        return f"{tid} (deprecated in {release}, no replacement)", [], f"{tid} was withdrawn from {release} without a replacement.", "deprecated", None, tid
    return f"{tid} (not in this ATT&CK release)", [], "", "unknown", None, tid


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


def open_alert_counts(db: Session, tenant_id: str, keys: Collection[tuple[str, str]] | None = None) -> dict[tuple[str, str], int]:
    """Open (not closed/suppressed) alerts per (kind, value) entity, counted in SQL. ``keys`` restricts the answer to the entities you are about to show (a page of assets): the
    database then only counts those, instead of every entity of every alert."""
    params: dict[str, Any] = {"t": tenant_id}
    value_filter = ""
    if keys is not None:
        values = sorted({v for _, v in keys})
        if not values:
            return {}
        names = []
        for i, v in enumerate(values):
            params[f"v{i}"] = v
            names.append(f":v{i}")
        value_filter = " AND {col} IN (" + ", ".join(names) + ")"
    if _pg(db):
        sql = ("SELECT e->>'kind', e->>'value', count(*) FROM alerts a, jsonb_array_elements(a.entities) e WHERE a.tenant_id = :t AND a.status NOT IN ('closed','suppressed')"
               + value_filter.format(col="(e->>'value')") + " GROUP BY 1, 2")
    else:
        sql = ("SELECT json_extract(e.value, '$.kind'), json_extract(e.value, '$.value'), count(*) FROM alerts a, json_each(a.entities) e WHERE a.tenant_id = :t "
               "AND a.status NOT IN ('closed','suppressed')" + value_filter.format(col="json_extract(e.value, '$.value')") + " GROUP BY 1, 2")
    out: dict[tuple[str, str], int] = defaultdict(int)
    wanted = set(keys) if keys is not None else None
    for kind, value, n in db.execute(text(sql), params):
        if wanted is None or (kind, value) in wanted:
            out[(kind, value)] += int(n)
    return out


def open_vuln_counts(db: Session, tenant_id: str) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for asset_id, state in db.execute(select(VulnerabilityRow.asset_id, VulnerabilityRow.patch_state).where(
            VulnerabilityRow.tenant_id == tenant_id)):
        out[asset_id] += int(state in _OPEN_VULN)
    return out
