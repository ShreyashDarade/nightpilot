"""Incident grouping + chain scoring + paging (Phase 1.5).

An incident is a connected component of alerts joined by *active* correlation links. The deterministic
chain scorer (``triagepilot.risk_engine.score_incident``, AI plane) turns the component into an IncidentScore which is
stored in full so it can be reproduced later. Paging is an in-app page record here; ``paged`` is set only
once a page row exists (page_required is only the decision).
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, defer

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.serializers import event_out
from triagepilot_api.db.models import AlertLinkRow, AlertRow, IncidentRow, NormalizedEventRow, PageRow
from triagepilot_api.trust import audit
from triagepilot_api.work import notifications
from triagepilot_schemas import (
    ChainEdge,
    IncidentAlertInput,
    IncidentInputs,
    IncidentScore,
    Priority,
    ScoreResult,
)

log = logging.getLogger("triagepilot.incidents")
_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PAGE_SLA = {"critical": timedelta(minutes=15), "high": timedelta(hours=1)}


def min_priority_ok(priority: str, minimum: str | None) -> bool:
    return minimum is None or _RANK[priority] >= _RANK[minimum]


_STAGES: Any = None  # triagepilot.risk_engine.chain.StageCache: each member alert's stage candidates, so only a new/changed alert is matched against the stage rules (per worker)


def _has_event_free_scoring() -> bool:
    try:
        from triagepilot.risk_engine.chain import StageCache

        return hasattr(StageCache, "is_cached")
    except ImportError:
        return False


def _stage_cache() -> Any:  # noqa: ANN401
    global _STAGES
    if _STAGES is None:
        from triagepilot.risk_engine.chain import StageCache  # type: ignore[import-not-found]

        _STAGES = StageCache()
    return _STAGES


# the columns of a member alert the incident build never reads (big JSON the row-to-object step would decode for every member of every touched component)
MEMBER_COLUMNS = (defer(AlertRow.score_state), defer(AlertRow.score_inputs), defer(AlertRow.search_text), defer(AlertRow.correlation_reasons), defer(AlertRow.priority_override))
_SCORES: OrderedDict[tuple[str, Any], Any] = OrderedDict()  # (alert id, its updated_at) -> the parsed ScoreResult: a member that did not change is not re-validated every chunk
_SCORES_MAX = 50_000


def _score_result(a: AlertRow) -> ScoreResult:
    key = (a.id, a.updated_at)
    got = _SCORES.get(key)
    if got is None:
        got = ScoreResult(**a.score)
        _SCORES[key] = got
        while len(_SCORES) > _SCORES_MAX:
            _SCORES.popitem(last=False)
    else:
        _SCORES.move_to_end(key)
    return got


EVENTS_PER_ALERT = 100  # events of one member alert that feed the chain scorer (first N in time order)


def _member_event_ids(db: Session, tenant_id: str, alert_ids: list[str]) -> dict[str, list[str]]:
    """alert id -> its first EVENTS_PER_ALERT event ids in event_time order: ONE query of ids only (no row-to-model work), the cache key the chain scorer uses."""
    from sqlalchemy import func

    rn = func.row_number().over(partition_by=NormalizedEventRow.alert_id, order_by=(NormalizedEventRow.event_time, NormalizedEventRow.id)).label("rn")
    sub = select(NormalizedEventRow.alert_id.label("alert_id"), NormalizedEventRow.id.label("id"), NormalizedEventRow.event_time.label("t"), rn).where(
        NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.alert_id.in_(alert_ids)).subquery()
    out: dict[str, list[str]] = {a: [] for a in alert_ids}
    for alert_id, eid in db.execute(select(sub.c.alert_id, sub.c.id).where(sub.c.rn <= EVENTS_PER_ALERT).order_by(sub.c.alert_id, sub.c.t, sub.c.id)):
        out[alert_id].append(eid)
    return out


def _load_events(db: Session, tenant_id: str, alert_id: str) -> list[Any]:
    evs = db.execute(
        select(NormalizedEventRow).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.alert_id == alert_id)
        .order_by(NormalizedEventRow.event_time, NormalizedEventRow.id).limit(EVENTS_PER_ALERT)
    ).scalars().all()
    return [event_out(e) for e in evs]


def _score_incident(inputs: IncidentInputs, event_ids: dict[str, list[str]] | None = None, load_events: Any = None) -> IncidentScore:  # noqa: ANN401
    try:
        from triagepilot.risk_engine import score_incident  # type: ignore[import-not-found]

        if event_ids is not None:
            return score_incident(inputs, cache=_stage_cache(), event_ids=event_ids, load_events=load_events)
        return score_incident(inputs, cache=_stage_cache())
    except ImportError:  # AI plane without chain scoring: conservative max-of-members fallback
        top = max(inputs.alerts, key=lambda a: a.score.score)
        pr = max((a.score.priority for a in inputs.alerts), key=lambda p: _RANK[p.value])
        return IncidentScore(
            incident_id=inputs.incident_id, score=top.score.score, priority=pr, completeness=top.score.completeness,
            stages_seen=[], chain=[], breakdown={"anchor": top.score.score}, page_required=pr == Priority.CRITICAL,
            page_reason="fallback scorer" if pr == Priority.CRITICAL else None, review_required=False,
            reason_codes=["fallback:no_chain_scorer"], policy_version="fallback-0", score_policy_version=top.score.policy_version,
            computed_at=utcnow(),
        )


def open_member_sets(db: Session, tenant_id: str) -> dict[str, set[str]]:
    """The open incidents' member lists only (ids, no score detail / edges / entities), read once per transaction and shared by correlation (component sizes) and
    ``refresh_incidents``; ``refresh_incidents`` drops the cache when it is done because it changes the lists."""
    key = ("tp_open_members", tenant_id)
    got = db.info.get(key)
    if got is None:
        got = db.info[key] = {iid: set(members) for iid, members in db.execute(
            select(IncidentRow.id, IncidentRow.alert_ids).where(IncidentRow.tenant_id == tenant_id, IncidentRow.status == "open"))}
    return got


def open_owner(db: Session, tenant_id: str) -> dict[str, tuple[str, int]]:
    """alert id -> (open incident id, its member count), built once per transaction from ``open_member_sets``."""
    key = ("tp_open_owner", tenant_id)
    got = db.info.get(key)
    if got is None:
        got = {}
        for iid, members in open_member_sets(db, tenant_id).items():
            for m in members:
                got[m] = (iid, len(members))
        db.info[key] = got
    return got


_IN = 400  # ids per IN (...) list


def _components(db: Session, tenant_id: str, seeds: set[str]) -> tuple[list[set[str]], dict[tuple[str, str], Any]]:
    """Connected components (through active links) containing any seed alert, and the link rows seen on the way (so nobody has to read them again).

    ONE breadth-first search from all seeds together: a query per round for the whole frontier (not per seed per round), a union-find to know which seeds meet. Correlation
    keeps a component within ``correlation_size_cap`` (``correlation_size_hard_cap`` for alerts with techniques / priority high+), so the bound here is only a backstop for
    components linked before the bounds existed: a component past it stops growing."""
    backstop = max(200, get_settings().correlation_size_hard_cap)
    parent: dict[str, str] = {}
    size: dict[str, int] = {}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for sd in seeds:
        parent[sd], size[sd] = sd, 1
    links: dict[tuple[str, str], Any] = {}
    frontier = sorted(seeds)
    warned: set[str] = set()
    while frontier:
        nxt: list[str] = []
        for i in range(0, len(frontier), _IN):
            chunk = frontier[i:i + _IN]
            for r in db.execute(  # the four columns the edges need, not an ORM entity per link
                select(AlertLinkRow.alert_id, AlertLinkRow.other_alert_id, AlertLinkRow.provenance, AlertLinkRow.reasons).where(
                    AlertLinkRow.tenant_id == tenant_id, AlertLinkRow.unlinked_at.is_(None),
                    AlertLinkRow.alert_id.in_(chunk) | AlertLinkRow.other_alert_id.in_(chunk))):
                if (r.alert_id, r.other_alert_id) in links:
                    continue
                links[(r.alert_id, r.other_alert_id)] = r
                for x in (r.alert_id, r.other_alert_id):
                    if x not in parent:
                        parent[x], size[x] = x, 1
                        nxt.append(x)
                ra, rb = find(r.alert_id), find(r.other_alert_id)
                if ra != rb:
                    parent[rb] = ra
                    size[ra] += size[rb]
        full = {find(x) for x in nxt if size[find(x)] > backstop}  # a component past the bound stops growing
        for root in full - warned:
            warned.add(root)
            log.warning("incident component of %s alerts truncated at the %s-alert bound (tenant %s)", size[root], backstop, tenant_id)
        frontier = sorted(x for x in nxt if find(x) not in full)
    groups: dict[str, set[str]] = {}
    for x in parent:
        groups.setdefault(find(x), set()).add(x)
    comps = sorted(groups.values(), key=lambda c: min(c & seeds) if c & seeds else "~")
    return [c for c in comps if c & seeds], links


_policy_tag: str | None = None


def _chain_policy_version() -> str:
    global _policy_tag
    if _policy_tag is None:
        try:
            from triagepilot.risk_engine.chain_policy import DEFAULT_CHAIN_POLICY

            _policy_tag = str(DEFAULT_CHAIN_POLICY.version)
        except Exception:  # noqa: BLE001
            _policy_tag = ""
    return _policy_tag


def edge_tuple(from_id: str, to_id: str, provenance: str, reasons: list[str]) -> tuple[str, str, str, str]:
    return (from_id, to_id, "observed" if provenance == "observed" else "inferred", "; ".join(reasons)[:300])


def member_digest(a: AlertRow, event_ids: list[str], batch_events: dict[str, list[Any]] | None, batch_hits: dict[str, list[Any]] | None = None) -> str | None:
    """``candidates_digest`` of what the chain scorer reads from this member's events: its stage candidates and exempt count, a hash of EXACTLY what ``score_incident`` uses, so two
    event lists with the same digest score the same whatever their ids. From the stage cache when it holds the member's current events; otherwise by ABSORBING the events this
    batch added into the entry the cache holds for the earlier ones (scanning only the new events, exact by construction); None when that cannot be shown (no cached entry, a late
    event, ...): the caller then falls back to the event ids."""
    if not _has_event_free_scoring():
        return None
    cache = _stage_cache()
    d = cache.digest_for(a.id, event_ids)
    if d is not None:
        return d
    new = (batch_events or {}).get(a.id)
    hits = (batch_hits or {}).get(a.id)  # what the deferred refresh buffered at accept time for this alert (``chain.EventHit``): the stage hits of its new events, no events needed
    if not new and not hits:
        return None
    if not new and not hasattr(cache, "absorb_hits"):
        return None
    new_ids = {e.id for e in new} if new else {h.event_id for h in hits}
    old = [x for x in event_ids if x not in new_ids]
    if len(old) + len(new_ids) != len(event_ids):
        return None  # some of the batch's events are beyond the scorer's window (or the buffer has a gap): the ids list decides
    got = cache.absorb(a.id, old, new, limit=EVENTS_PER_ALERT) if new else cache.absorb_hits(a.id, old, hits, limit=EVENTS_PER_ALERT)
    return got.digest if got is not None and tuple(event_ids) == tuple(got.event_ids) else None


def member_sig(a: AlertRow, edges: list[tuple[str, str, str, str]], event_ids: list[str], digest: str | None = None) -> str:
    """Everything the chain scorer reads about ONE member: its score (score, priority, reason codes, completeness: not the rest of the stored score, e.g. evidence ids, which change
    on events 2-5 and the scorer never reads), its first_seen, the ids of its first events and the links it has. It deliberately leaves out what the scorer never reads (last_seen,
    title, entities, occurrence count): a repeat occurrence that changes none of this does not change the incident's score."""
    import hashlib
    import json

    sc = a.score or {}
    # the events enter as the digest of their stage candidates when known (a repeat that shows no new stage then leaves the signature unchanged), else as their ids
    body = [[round(float(sc.get("score", 0.0)), 9), sc.get("priority"), sc.get("reason_codes"), sc.get("completeness")], a.first_seen.isoformat(), ["d", digest] if digest else ["i", event_ids], sorted(edges)]
    return hashlib.sha1(json.dumps(body, default=str).encode(), usedforsecurity=False).hexdigest()[:20]  # a change detector, not a security use


def chain_signature(sigs: dict[str, str]) -> str:
    """The whole component's chain signature: the chain policy and every member's signature (membership included)."""
    import hashlib
    import json

    return hashlib.sha1(json.dumps([_chain_policy_version(), sorted(sigs.items())]).encode(), usedforsecurity=False).hexdigest()  # change detector


def _merge_incident_entities(existing: list[dict[str, Any]], alerts: list[AlertRow]) -> list[dict[str, Any]]:
    have = {(e["kind"], e["value"].lower()) for e in existing}
    out = list(existing)
    for a in alerts:
        for e in a.entities:
            k = (e["kind"], e["value"].lower())
            if k not in have:
                have.add(k)
                out.append(e)
    return out


def _patch_unchanged(db: Session, tenant_id: str, touched: set[str], owner: dict[str, tuple[str, int]], flagged: set[str], now: datetime,
                     batch_events: dict[str, list[Any]] | None = None, batch_hits: dict[str, list[Any]] | None = None) -> tuple[set[str], list[str]]:
    """The repeat-occurrence fast path. An alert already in an open incident, with no link created or changed in this batch, belongs to the same component as before. When what
    the chain scorer reads about it (``member_sig``) equals what the incident was last scored with, the incident's score, stages, edges and title are exactly what they were:
    only its presentation moves (last_seen, the entities it lists), which is ONE UPDATE, without reading the component, its events or its links, and without scoring.
    Returns (the touched alerts that still need the full path, the incidents patched). Every touched alert of an incident takes the same route: one changed member sends the
    incident to the full path."""
    by_inc: dict[str, list[str]] = {}
    rest: set[str] = set()
    for aid in sorted(touched):
        got = owner.get(aid)
        if got is None or aid in flagged:
            rest.add(aid)
        else:
            by_inc.setdefault(got[0], []).append(aid)
    if not by_inc:
        return rest, []
    rows = {r.id: r for r in db.execute(select(IncidentRow.id, IncidentRow.member_sigs, IncidentRow.entities, IncidentRow.first_seen, IncidentRow.last_seen).where(
        IncidentRow.tenant_id == tenant_id, IncidentRow.id.in_(sorted(by_inc))))}
    eligible = {iid: ids for iid, ids in by_inc.items() if iid in rows and rows[iid].member_sigs is not None and all(a in rows[iid].member_sigs for a in ids)}
    for iid, ids in by_inc.items():
        if iid not in eligible:
            rest.update(ids)
    cand = sorted({a for ids in eligible.values() for a in ids})
    if not cand:
        return rest, []
    alerts: dict[str, AlertRow] = {}
    edges: dict[str, list[tuple[str, str, str, str]]] = {a: [] for a in cand}
    ids_of: dict[str, list[str]] = {}
    for i in range(0, len(cand), _IN):
        chunk = cand[i:i + _IN]
        for row in db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(chunk))).scalars():
            alerts[row.id] = row
        ids_of.update(_member_event_ids(db, tenant_id, chunk))
        for ln in db.execute(select(AlertLinkRow.alert_id, AlertLinkRow.other_alert_id, AlertLinkRow.provenance, AlertLinkRow.reasons).where(
                AlertLinkRow.tenant_id == tenant_id, AlertLinkRow.unlinked_at.is_(None), AlertLinkRow.alert_id.in_(chunk) | AlertLinkRow.other_alert_id.in_(chunk))):
            t = edge_tuple(ln.alert_id, ln.other_alert_id, ln.provenance, ln.reasons)
            for end in (ln.alert_id, ln.other_alert_id):
                if end in edges:
                    edges[end].append(t)
    patched: list[str] = []
    for iid, ids in eligible.items():
        stored = rows[iid].member_sigs
        if any(a not in alerts or member_sig(alerts[a], edges[a], ids_of.get(a, []), member_digest(alerts[a], ids_of.get(a, []), batch_events, batch_hits)) != stored[a] for a in ids):
            rest.update(ids)  # something the chain scorer reads changed: the full path rescoring this incident
            continue
        members = [alerts[a] for a in ids]
        entities = _merge_incident_entities(rows[iid].entities, members)
        last = max([rows[iid].last_seen, *[m.last_seen for m in members]])
        first = min([rows[iid].first_seen, *[m.first_seen for m in members]])
        if entities != rows[iid].entities or last != rows[iid].last_seen or first != rows[iid].first_seen:
            db.execute(update(IncidentRow).where(IncidentRow.tenant_id == tenant_id, IncidentRow.id == iid).values(entities=entities, last_seen=last, first_seen=first, updated_at=now))
            patched.append(iid)
    return rest, patched


def refresh_incidents(db: Session, tenant_id: str, touched: set[str], *, correlation_id: str = "-", batch_events: dict[str, list[Any]] | None = None,
                      link_flags: set[str] | None = None, covered: set[str] | None = None, batch_hits: dict[str, list[Any]] | None = None) -> list[str]:
    """Recompute incidents for components touching ``touched`` alerts. Returns ids of created/updated incidents.

    ``link_flags``: alerts that gained a link or whose link changed, when the refresh runs in another transaction than the correlation that made them (the debounced drain reads them
    from its dirty marks; the intake turn passes nothing and they come from the session). ``covered`` (an out-parameter): filled with every alert whose component this call handled
    (the seeds and the members of every component it recomputed), so the caller can clear their dirty marks. ``batch_hits``: alert id -> the stage hits (``chain.EventHit``) of the
    events it gained since its last refresh, for a refresh that runs after the turn that stored them (the digest then absorbs them without reading any event).

    A component whose inputs (see ``chain_signature`` and ``member_sig``) are the same as at its last scoring is left alone: same inputs give the same incident, so re-writing it (and its audit,
    page and notification checks) is pure cost. ``batch_events`` are the events a batch just stored: for an alert ALL of whose events are in it (created in the batch)
    they are used instead of reading them back."""
    if not touched:
        return []
    now = utcnow()
    changed: list[str] = []
    if covered is not None:
        covered.update(touched)
    # the open incidents' member lists only (ids, no score detail / edges / entities); full rows are loaded below for the few that overlap a touched component
    open_members = open_member_sets(db, tenant_id)
    flagged: set[str] = db.info.pop(("tp_link_changed", tenant_id), set()) | (link_flags or set())  # alerts that gained a link or whose link changed in this batch (correlate_batch)
    touched, patched = _patch_unchanged(db, tenant_id, touched, open_owner(db, tenant_id), flagged, now, batch_events, batch_hits)
    changed.extend(patched)
    if not touched:
        db.info.pop(("tp_open_members", tenant_id), None)
        db.info.pop(("tp_open_owner", tenant_id), None)
        return changed
    open_incidents: list[IncidentRow] = []
    comps, link_rows = _components(db, tenant_id, touched)
    wanted = [iid for iid, members in open_members.items() if any(members & comp for comp in comps)]
    if wanted:
        open_incidents = list(db.execute(select(IncidentRow).where(IncidentRow.tenant_id == tenant_id, IncidentRow.id.in_(wanted))).scalars())
    # Every component is walked ONCE and its members loaded ONCE for the whole chunk: one read of all the member alerts, the links found by the walk, one read of the member
    # events' ids. The work of a chunk is (components touched x their size), however many of the chunk's alerts fall in the same component.
    member_ids = sorted({a for comp in comps for a in comp})
    if covered is not None:
        covered.update(member_ids)
    alerts_by_id: dict[str, AlertRow] = {}
    for i in range(0, len(member_ids), _IN):
        for row in db.execute(select(AlertRow).options(*MEMBER_COLUMNS).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(member_ids[i:i + _IN]))).scalars():
            alerts_by_id[row.id] = row  # (an alert the session already holds keeps what it has)
    work: list[tuple[set[str], list[AlertRow], list[IncidentRow]]] = []
    for comp in comps:
        alerts = [alerts_by_id[a] for a in sorted(comp) if a in alerts_by_id]
        if not alerts:
            continue
        top = max(alerts, key=lambda a: (a.risk_score, a.fingerprint))  # (ties broken by data, not by the random id order)
        # the oldest open incident survives a merge. Incidents created in ONE refresh call share a created_at (``now`` is taken once), so the tie is broken by DATA (the smallest fingerprint
        # among the incident's members in this component), never by query or processing order, which a deferred drain changes (one pass covers several chunks' components)
        existing = sorted((i for i in open_incidents if set(i.alert_ids) & comp),
                          key=lambda i: (i.created_at, min((alerts_by_id[a].fingerprint for a in i.alert_ids if a in comp and a in alerts_by_id), default=""), i.id))
        if len(alerts) >= 2 or top.priority in {"critical", "high"} or existing:
            work.append((comp, alerts, existing))
    ids_all: dict[str, list[str]] = {}
    need = sorted({a.id for _c, als, _e in work for a in als})
    for i in range(0, len(need), _IN):
        ids_all.update(_member_event_ids(db, tenant_id, need[i:i + _IN]))
    comp_of = {a: n for n, (comp, _als, _ex) in enumerate(work) for a in comp}
    links_of: dict[int, list[Any]] = {}
    for (a, b), ln in link_rows.items():
        if a in comp_of and comp_of.get(b) == comp_of[a]:  # (a link out of a truncated component belongs to no component)
            links_of.setdefault(comp_of[a], []).append(ln)
    for n, (comp, alerts, existing) in enumerate(work):
        top = max(alerts, key=lambda a: (a.risk_score, a.fingerprint))  # (ties broken by data, not by the random id order)
        edges = [ChainEdge(from_alert_id=ln.alert_id, to_alert_id=ln.other_alert_id,
                           kind="observed" if ln.provenance == "observed" else "inferred", reason="; ".join(ln.reasons)[:300])
                 for ln in links_of.get(n, [])]
        inc = existing[0] if existing else None
        was_critical = bool(inc and inc.priority == "critical")
        inc_id = inc.id if inc else new_id("inc")
        ids = {a.id: ids_all.get(a.id, []) for a in alerts}
        by_member: dict[str, list[tuple[str, str, str, str]]] = {a.id: [] for a in alerts}
        for e in edges:
            t = (e.from_alert_id, e.to_alert_id, e.kind, e.reason)
            for end in (e.from_alert_id, e.to_alert_id):
                if end in by_member:
                    by_member[end].append(t)
        digests = {a.id: member_digest(a, ids[a.id], batch_events, batch_hits) for a in alerts}
        member_sigs = {a.id: member_sig(a, by_member[a.id], ids[a.id], digests[a.id]) for a in alerts}
        sig = chain_signature(member_sigs)
        ents_now = _merge_incident_entities([], alerts)
        if inc is not None and inc.input_sig == sig and inc.member_sigs == member_sigs and sorted(inc.alert_ids) == sorted(comp):
            # what the chain scorer reads is unchanged: the score, stages, edges and title stand; only the presentation (entities, times) can have moved
            title0 = top.title if len(alerts) == 1 else f"{top.title} (+{len(alerts) - 1} linked alerts)"
            if inc.entities != ents_now or inc.last_seen != max(a.last_seen for a in alerts) or inc.first_seen != min(a.first_seen for a in alerts) or inc.title != title0[:400]:
                inc.entities, inc.title = ents_now, title0[:400]
                inc.first_seen, inc.last_seen, inc.updated_at = min(a.first_seen for a in alerts), max(a.last_seen for a in alerts), now
                changed.append(inc.id)
            continue
        in_batch = {a.id: sorted(batch_events[a.id], key=lambda e: (e.event_time, e.id))[:EVENTS_PER_ALERT] for a in alerts
                    if batch_events and a.id in batch_events and a.occurrence_count == len(batch_events[a.id])}

        def events_of(aid: str, _in_batch: dict[str, list[Any]] = in_batch) -> list[Any]:  # (bound per component)
            return _in_batch[aid] if aid in _in_batch else _load_events(db, tenant_id, aid)

        cache = _stage_cache() if _has_event_free_scoring() else None
        alert_inputs = []
        for a in alerts:
            # an alert whose stage candidates are cached for exactly these event ids is scored WITHOUT loading its events (a new occurrence changes the ids: that alert, only, is loaded)
            lean = cache is not None and cache.is_cached(a.id, ids[a.id])
            alert_inputs.append(IncidentAlertInput(alert_id=a.id, score=_score_result(a), events=[] if lean else events_of(a.id),
                                                   first_seen=a.first_seen, last_seen=a.last_seen))
        inputs = IncidentInputs(tenant_id=tenant_id, incident_id=inc_id, alerts=alert_inputs, edges=edges)
        score = _score_incident(inputs, event_ids=ids if cache is not None else None, load_events=events_of if cache is not None else None)
        if _has_event_free_scoring() and any(d is None for d in digests.values()):
            cache_ = _stage_cache()
            post = {a.id: cache_.digest_for(a.id, ids[a.id]) for a in alerts}
            member_sigs = {a.id: member_sig(a, by_member[a.id], ids[a.id], post[a.id] or digests[a.id]) for a in alerts}  # (what the NEXT repeat will compare against)
            sig = chain_signature(member_sigs)
        ents = ents_now
        title = top.title if len(alerts) == 1 else f"{top.title} (+{len(alerts) - 1} linked alerts)"
        first = min(a.first_seen for a in alerts)
        last = max(a.last_seen for a in alerts)
        fields = dict(
            title=title[:400], priority=score.priority.value, score=score.score, stage_reached=score.stage_reached,
            stages_seen=list(score.stages_seen), alert_ids=sorted(comp), entities=ents,
            edges=[e.model_dump(mode="json") for e in edges], first_seen=first, last_seen=last,
            forced_by_rule=score.forced_by_rule, score_detail=score.model_dump(mode="json"), updated_at=now, input_sig=sig, member_sigs=member_sigs,
        )
        if inc is None:
            inc = IncidentRow(id=inc_id, tenant_id=tenant_id, status="open", paged=False, created_at=now,
                              score_history=[{"at": now.isoformat().replace("+00:00", "Z"), "score": score.score,
                                              "reason": "incident created"}], **fields)
            db.add(inc)
            open_incidents.append(inc)
            audit.record(db, tenant_id=tenant_id, actor="system:correlation", action="incident.create",
                         resource=f"incident:{inc.id}", correlation_id=correlation_id,
                         details={"alerts": len(comp), "priority": score.priority.value, "score": score.score})
        else:
            moved = abs(inc.score - score.score) >= 0.05 or inc.priority != score.priority.value
            for k, v in fields.items():
                setattr(inc, k, v)
            if moved:
                inc.score_history = [*inc.score_history, {
                    "at": now.isoformat().replace("+00:00", "Z"), "score": score.score,
                    "reason": f"rescored: {len(comp)} alerts, stage {score.stage_reached or 'none'}"}]
                audit.record(db, tenant_id=tenant_id, actor="system:correlation", action="incident.update",
                             resource=f"incident:{inc.id}", correlation_id=correlation_id,
                             details={"alerts": len(comp), "priority": score.priority.value, "score": score.score})
            for other in existing[1:]:  # components merged: older duplicates are folded into the first
                other.status, other.merged_into = "merged", inc.id
        db.flush()
        if inc.priority == "critical" and not was_critical:  # newly critical (created critical, or escalated to it)
            notify_critical(db, tenant_id, inc)
        _maybe_page(db, inc, score, now, correlation_id)
        changed.append(inc.id)
    db.info.pop(("tp_open_members", tenant_id), None)  # the member lists changed: the next reader re-reads them
    db.info.pop(("tp_open_owner", tenant_id), None)
    return changed


def notify_critical(db: Session, tenant_id: str, inc: IncidentRow) -> int:
    return notifications.emit(db, tenant_id, "incident.critical", {
        "incident_id": inc.id, "title": inc.title[:300], "priority": inc.priority, "score": round(inc.score, 3), "stage_reached": inc.stage_reached,
        "alert_count": len(inc.alert_ids), "path": f"/v1/incidents/{inc.id}"}, dedup_key=f"incident.critical:{inc.id}")


def _maybe_page(db: Session, inc: IncidentRow, score: IncidentScore, now: datetime, correlation_id: str) -> None:
    if not score.page_required or inc.paged:
        return
    prio = score.priority.value
    page = PageRow(
        id=new_id("page"), tenant_id=inc.tenant_id, incident_id=inc.id, priority=prio,
        reason=score.page_reason or f"{prio} incident: {inc.title}", created_at=now,
        sla_due_at=now + PAGE_SLA.get(prio, timedelta(hours=4)),
    )
    db.add(page)
    inc.paged = True  # set only now that a page record exists
    notifications.emit(db, inc.tenant_id, "page.created", notifications.page_data(page), dedup_key=f"page.created:{page.id}")
    audit.record(db, tenant_id=inc.tenant_id, actor="system:paging", action="page.create", resource=f"page:{page.id}",
                 correlation_id=correlation_id, details={"incident_id": inc.id, "priority": prio, "reason": page.reason[:200]})


def close_resolved_incidents(db: Session, tenant_id: str, alert_ids: list[str] | set[str], *, correlation_id: str = "-", actor: str = "system:correlation") -> int:
    """An incident whose member alerts are all closed/suppressed is itself closed (audited)."""
    ids = set(alert_ids)
    if not ids:
        return 0
    n = 0
    for inc in db.execute(select(IncidentRow).where(IncidentRow.tenant_id == tenant_id, IncidentRow.status == "open")).scalars():
        if not (set(inc.alert_ids) & ids):
            continue
        states = db.execute(select(AlertRow.status).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(inc.alert_ids))).scalars().all()
        if states and all(s in {"closed", "suppressed"} for s in states):
            inc.status, inc.updated_at = "closed", utcnow()
            audit.record(db, tenant_id=tenant_id, actor=actor, action="incident.close", resource=f"incident:{inc.id}",
                         correlation_id=correlation_id, details={"alerts": len(inc.alert_ids)})
            n += 1
    return n
