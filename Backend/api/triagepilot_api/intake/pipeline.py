"""Ingestion processing: raw payload -> normalized event -> dedup/fingerprint -> alert -> score -> correlate.

Pure orchestration over a caller-supplied tenant-bound session. Model calls never happen here.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from triagepilot.correlation import RULESET_VERSION, AlertFacts, correlate, event_dedup_key, fingerprint_for
from triagepilot.enrichment import DatasetUnavailable
from triagepilot.ingestion import BlobIntegrityError, BlobStore
from triagepilot.normalization import normalize
from triagepilot.telemetry import canonical_json, new_id, utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.serializers import event_out
from triagepilot_api.db.detector_models import FindingRow
from triagepilot_api.db.models import (
    AlertLinkRow,
    AlertRow,
    AssetRow,
    DeadLetterRow,
    EvidenceRow,
    NormalizedEventRow,
    RawEventRow,
)
from triagepilot_api.detection import agent_tripwires as agentic
from triagepilot_api.detection import correlation_bound, facts_cache, incident_refresh, rule_runtime
from triagepilot_api.detection import entity_postings as posting
from triagepilot_api.detection.correlation_bound import FanoutBound, is_routine, without_hubs
from triagepilot_api.detectors import runtime as detector_runtime
from triagepilot_api.detectors import state as detector_state
from triagepilot_api.intake import dispositions
from triagepilot_api.investigations import ai_plane
from triagepilot_api.tenancy import network_labels
from triagepilot_api.tenancy import scoring_policy as tenant_policy
from triagepilot_api.trust import audit
from triagepilot_schemas import Entity, NormalizedEvent, Priority, ScoreInputs

log = logging.getLogger("triagepilot.pipeline")

_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class IdFactory:
    def new(self, prefix: str, tenant_id: str) -> str:  # noqa: ARG002
        return new_id(prefix)


class SeqIds(IdFactory):
    """Deterministic ids for seed data / fixtures: ``al_acme_0007``."""

    def __init__(self) -> None:
        self.counters: dict[tuple[str, str], int] = {}

    def new(self, prefix: str, tenant_id: str) -> str:
        key = (prefix, tenant_id)
        self.counters[key] = self.counters.get(key, 0) + 1
        short = tenant_id.removeprefix("tnt_")
        return f"{prefix}_{short}_{self.counters[key]:04d}"


@dataclass
class ProcessOutcome:
    status: str  # accepted | duplicate | rejected
    alert_id: str | None = None
    created_alert: bool = False
    code: str | None = None
    message: str | None = None
    issues: list[dict[str, str]] = field(default_factory=list)
    touched: set[str] = field(default_factory=set)  # alert ids created/updated (incl. decoy-trip alerts)
    event: NormalizedEvent | None = None  # the normalized event just stored (a deferred batch feeds it to the alert's incremental score state)
    created_info: dict[str, Any] | None = None  # for a deferred batch: what finalize_alerts needs to audit the alert it created
    derived: list[tuple[str, NormalizedEvent, dict[str, Any] | None]] = field(default_factory=list)  # (rule alert id, its detection event, created_info when the alert is new)

    def merge_derived(self, created: dict[str, dict[str, Any]], arrived: dict[str, list[Any]]) -> int:
        """Fold the rule alerts of this event into a batch's bookkeeping; returns how many of them are new."""
        new = 0
        for alert_id, dev, info in self.derived:
            if info:
                created[alert_id] = info
                new += 1
            arrived.setdefault(alert_id, []).append(dev)
        return new


@dataclass
class Enrichment:
    scorer: Any
    policy: Any
    intel: Any

    @staticmethod
    def default() -> Enrichment:
        scorer, policy, _ = ai_plane.get_scorer()
        return Enrichment(scorer, policy, ai_plane.get_intel_provider())


# ------------------------------------------------------------------ helpers


def _primary_entity(entities: list[Entity]) -> Entity | None:
    for kind in ("host", "user", "ip"):
        for e in entities:
            if e.kind == kind:
                return e
    return entities[0] if entities else None


ENTITY_CAP = 64  # distinct entities one alert keeps (an alert grouping many users of one host / rule would otherwise grow without bound)


def _merge_entities(existing: list[dict[str, Any]], new: list[Entity], overflow: dict[str, int] | None = None) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    """The alert's entities plus the new ones, each (kind, value) once, at most ``ENTITY_CAP`` distinct (the first seen win). A new entity that does not fit is refused and
    counted per kind in the returned overflow (``alerts.entity_overflow``, also ``tp_alert_entity_overflow_total``), once per occurrence: a lower bound of the distinct
    ones refused, not a distinct count. Nothing else reads the cap as a limit: scoring state and the spray signal count from the EVENTS."""
    have = {(e["kind"], e["value"].lower()) for e in existing}
    out = list(existing)
    refused: dict[str, int] = {}
    for e in new:
        key = (e.kind, e.value.lower())
        if key in have:
            continue
        if len(out) >= ENTITY_CAP:
            refused[e.kind] = refused.get(e.kind, 0) + 1
            continue
        out.append(e.model_dump(mode="json"))
        have.add(key)
    if not refused:
        return out, overflow
    from triagepilot_api.core import metrics  # (lazy: metrics registers a collector that imports this module)

    merged = dict(overflow or {})
    for kind, n in refused.items():
        merged[kind] = merged.get(kind, 0) + n
        metrics.ENTITY_OVERFLOW.labels(kind).inc(n)
    return out, merged


def _search_text(title: str, entities: list[dict[str, Any]], techniques: list[str]) -> str:
    return " ".join([title, *[e["value"] for e in entities], *techniques]).lower()


def event_content_hash(ev: NormalizedEvent) -> str:
    return hashlib.sha256(canonical_json(ev.model_dump(mode="json")).encode("utf-8")).hexdigest()


def _field_text(ev: NormalizedEvent) -> str:
    """Searchable text from selected normalized fields (hunting ``text`` narrows within structured filters)."""
    parts: list[str] = [ev.event_type, ev.source]
    for k in ("process_name", "command_line", "parent_process", "dest_host", "url_path", "resource", "event_name", "rule", "file_path"):
        v = ev.fields.get(k)
        if v:
            parts.append(str(v)[:300])
    msg = ev.fields.get("message")
    if msg:
        parts.append(str(msg)[:400])
    k8s = ev.fields.get("k8s")
    if isinstance(k8s, dict):
        parts.append(" ".join(str(v) for v in k8s.values() if v))
    return " ".join(parts).lower()


def _snippet(ev: NormalizedEvent) -> str:
    bits = [ev.title]
    for k in ("host", "user", "src_ip", "dst_ip", "process_name", "command_line"):
        if ev.fields.get(k):
            bits.append(f"{k}={str(ev.fields[k])[:120]}")
    return "; ".join(bits)[:480]


def _is_public(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True  # domains, hashes, urls
    return not (ip.is_private or ip.is_loopback or ip.is_link_local)


# ------------------------------------------------------------------ scoring & correlation


MAX_REBUILD_EVENTS = 1000  # when the state has to be rebuilt from stored events: the first N (in arrival order)


def score_context(db: Session, enrich: Enrichment, alert: AlertRow, assets_by: dict[tuple[str, str], Any] | None = None,
                  net_labels: list[tuple[Any, str]] | None = None, intel_status: dict[str, Any] | None = None) -> tuple[list[Entity], list[Any]]:
    """The asset criticality and threat-intel matches a score of this alert uses (observed-only assets have no criticality: a missing input, never 0). ``net_labels``: the
    tenant's labelled address ranges in force (``network_labels.compile_labels``); every ip entity of the alert inside one is added as a labelled ip entity (no criticality).
    ``intel_status``: when the intel datasets are unavailable the alert is still scored (ingest must not stop), WITHOUT intel, and ``intel_status["unavailable"]`` is set so the
    caller records it on the alert: a score made without intel says so, it is never presented as "no matches"."""
    assets: list[Entity] = []
    intel = []
    seen_ind: set[str] = set()
    for e in alert.entities:
        ent = Entity(**e)
        if net_labels and ent.kind == "ip":
            labels = network_labels.labels_for(ent.value, net_labels)
            if labels:
                assets.append(Entity(kind="ip", value=ent.value, labels=labels))
        if ent.kind in {"host", "user"}:
            a = assets_by.get((ent.kind, ent.value)) if assets_by is not None else db.execute(
                select(AssetRow).where(
                    AssetRow.tenant_id == alert.tenant_id, AssetRow.kind == ent.kind, AssetRow.value == ent.value
                )
            ).scalar_one_or_none()
            if a and a.criticality is not None:  # observed-only assets have no criticality: missing input, never 0
                assets.append(Entity(kind=ent.kind, value=ent.value, criticality=a.criticality, labels=a.labels))
        elif ent.kind in {"ip", "domain", "file_hash", "url"} and _is_public(ent.value) and ent.value not in seen_ind:
            seen_ind.add(ent.value)
            if intel_status is not None and intel_status.get("unavailable"):
                continue  # one failure per alert is enough: the datasets do not come back mid-loop
            try:
                intel.extend(enrich.intel.lookup(ent.value))
            except DatasetUnavailable as exc:
                if intel_status is None:
                    raise  # a caller that cannot record it (a live-context read) gets the 503 from the central handler
                intel_status["unavailable"] = True
                log.error("scoring alert %s without threat intel: %s", alert.id, exc)
    return assets, intel


def score_alert(db: Session, enrich: Enrichment, alert: AlertRow, now: datetime, new_events: list[NormalizedEvent] | None = None,
                assets_by: dict[tuple[str, str], Any] | None = None, policy: Any = None, net_labels: list[tuple[Any, str]] | None = None) -> None:  # noqa: ANN401
    """Score the alert. With the AI plane's incremental ``AlertScoreState`` the cost of a new occurrence is flat: the stored state absorbs ONLY ``new_events``
    (O(1) each) and the asset/intel context is looked up; whatever the state cannot vouch for (no state yet, an old state version, the tenant's rules changed,
    ``new_events`` not known) is rebuilt once from the stored events. Results equal scoring all events from scratch."""
    policy = policy if policy is not None else tenant_policy.resolve(db, alert.tenant_id, enrich.policy)  # the default policy + this tenant's opted-in rule packs (none unless an admin enabled one)
    incremental = getattr(enrich.scorer, "__module__", "").startswith("triagepilot.risk_engine")
    state = None
    if incremental and alert.score_state and new_events is not None:
        try:
            from triagepilot.risk_engine import AlertScoreState, PolicyMismatch

            state = AlertScoreState.from_dict(alert.score_state)
            for e in new_events:
                state.add_event(e, policy)
        except ImportError:
            state = None
        except (ValueError, KeyError, TypeError, PolicyMismatch):  # stale state / different rules: rebuild below
            state = None
    events: list[NormalizedEvent] = []
    if state is None and incremental and new_events and alert.occurrence_count == len(new_events):
        events = sorted(new_events, key=lambda e: (e.event_time, e.id))  # the alert was created in this batch: its events ARE the new ones, no need to read them back
    elif state is None:
        rows = db.execute(
            select(NormalizedEventRow)
            .where(NormalizedEventRow.tenant_id == alert.tenant_id, NormalizedEventRow.alert_id == alert.id)
            .order_by(NormalizedEventRow.event_time)
            .limit(MAX_REBUILD_EVENTS if incremental else 200)
        ).scalars().all()
        events = [event_out(r) for r in rows]
    if net_labels is None:  # only a tenant whose policy has the spray rule has any use for the labels: nobody else pays for the lookup
        net_labels = network_labels.load_compiled(db, alert.tenant_id, now) if network_labels.policy_has_spray(policy) else []
    intel_status: dict[str, Any] = {}
    assets, intel = score_context(db, enrich, alert, assets_by, net_labels, intel_status)
    if incremental:
        if state is None:
            from triagepilot.risk_engine import AlertScoreState

            state = AlertScoreState.from_events(events, policy)
        result = state.score(policy, asset_context=assets, intel_matches=intel, computed_at=now)
        alert.score_state = state.to_dict()
    else:
        result = enrich.scorer(
            ScoreInputs(tenant_id=alert.tenant_id, alert_id=alert.id, events=events, asset_context=assets, intel_matches=intel), policy)
    alert.score = result.model_dump(mode="json")
    alert.score_inputs = {"asset_context": [a.model_dump(mode="json") for a in assets], "intel_matches": [i.model_dump(mode="json") for i in intel],
                          "intel_status": "unavailable" if intel_status.get("unavailable") else "ok", "occurrence_count": alert.occurrence_count, "recorded_at": now.isoformat().replace("+00:00", "Z")}
    alert.needs_review = "route:human_review" in result.reason_codes
    alert.risk_score = result.score
    override = alert.priority_override
    alert.priority = override["priority"] if override else result.priority.value
    alert.updated_at = now


def _facts(a: AlertRow) -> AlertFacts:
    by = lambda k: {e["value"].lower() if k != "ip" else e["value"] for e in a.entities if e["kind"] == k}  # noqa: E731
    return AlertFacts(
        id=a.id, tenant_id=a.tenant_id, first_seen=a.first_seen, last_seen=a.last_seen,
        hosts=by("host"), users=by("user"), ips=by("ip"), domains=by("domain"), hashes=by("file_hash"),
        techniques=set(a.attack_techniques), rule_keys={a.fingerprint},
    )


def correlate_alert(db: Session, alert: AlertRow, now: datetime) -> int:
    """One alert (the synchronous path): the batch path with a batch of one, so the same bounds apply."""
    return correlate_batch(db, [alert], now)


# ------------------------------------------------------------------ batch support (the intake consumer)


@dataclass
class BatchCtx:
    """What a batch of events can know up front, read in a handful of queries instead of several per event: the dedup keys already stored, the alerts of the batch's
    fingerprints, the assets already observed. ``process_raw(batch=ctx)`` then does no per-event SELECT and no per-event flush: the ORM writes the batch's rows in a few
    multi-row statements at the single flush the caller issues."""

    dedup_known: set[str] = field(default_factory=set)
    alerts: dict[str, AlertRow] = field(default_factory=dict)
    assets_have: set[tuple[str, str]] = field(default_factory=set)
    aliased: set[str] = field(default_factory=set)
    dirty_alerts: dict[str, AlertRow] = field(default_factory=dict)  # their search_text is recomputed once, after the whole batch
    pending_assets: list[dict[str, Any]] = field(default_factory=list)


def prepare_raw(blobs: BlobStore, ids: IdFactory, raw: RawEventRow, data: bytes | None = None) -> tuple[Any, Any] | None:
    """The part of processing that needs no database: read the stored payload and normalize it. Returns ``(payload, normalize result)`` or None when the payload cannot be
    read (the caller then lets ``process_raw`` record the failure). Safe to run outside any transaction."""
    try:
        payload = json.loads((data if data is not None else blobs.get(raw.payload_ref)).decode("utf-8"))
    except (KeyError, BlobIntegrityError, ValueError):
        return None
    return payload, normalize(raw.source, payload, tenant_id=raw.tenant_id, raw_event_id=raw.id, event_id=ids.new("evt", raw.tenant_id))


def preload_batch(db: Session, tenant_id: str, prepared: list[tuple[Any, Any]]) -> BatchCtx:
    ctx = BatchCtx()
    keys: set[str] = set()
    fps: set[str] = set()
    values: set[str] = set()
    for _payload, res in prepared:
        ev = res.event
        if ev is None:
            continue
        ev.entities = [*ev.entities, *agentic.canonical_aliases(db, tenant_id, ev)]  # registered identity aliases (authoritative), applied once
        ctx.aliased.add(ev.id)
        k = event_dedup_key(ev)
        if k:
            keys.add(k)
        fps.add(fingerprint_for(ev, res.native_alert_id).value)
        values.update(e.value for e in ev.entities if e.kind in {"host", "user", "cloud_resource"} and len(e.value) <= 300)

    def chunks(items: set[str]) -> Any:  # noqa: ANN401
        seq = sorted(items)
        for i in range(0, len(seq), 500):
            yield seq[i:i + 500]

    for c in chunks(keys):
        ctx.dedup_known.update(db.execute(select(NormalizedEventRow.dedup_key).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.dedup_key.in_(c))).scalars())
    for c in chunks(fps):
        for a in db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.fingerprint.in_(c))).scalars():
            ctx.alerts[a.fingerprint] = a
    for c in chunks(values):
        ctx.assets_have.update((a.kind, a.value) for a in db.execute(select(AssetRow).where(AssetRow.tenant_id == tenant_id, AssetRow.value.in_(c))).scalars())
    return ctx


def finish_batch(db: Session, ctx: BatchCtx) -> None:
    for alert in ctx.dirty_alerts.values():
        alert.search_text = _search_text(alert.title, alert.entities, alert.attack_techniques)
    for i in range(0, len(ctx.pending_assets), 500):
        insert_many_ignore(db, AssetRow, ctx.pending_assets[i:i + 500])
    if ctx.pending_assets:
        db.info.setdefault("tp_touched", set()).add((ctx.pending_assets[0]["tenant_id"], "assets"))
    db.flush()
    posting.flush(db)  # the entity posting rows of the batch's alerts (correlation reads its candidates from them)


# ------------------------------------------------------------------ main entry


def _store_under_alert(db: Session, batch: BatchCtx | None, ids: IdFactory, raw: RawEventRow, ev: NormalizedEvent, fp: Any, dedup: str | None, now: datetime,  # noqa: ANN401
                       *, detection: dict[str, Any] | None = None) -> tuple[AlertRow, bool]:
    """Store ``ev`` as a normalized event and its evidence under the alert of fingerprint ``fp``: the alert is created, or the event joins it (occurrence count, times, entities, techniques;
    a closed alert reopens). Used for the alert of the event's own source and for the alert of a production rule that matched it (``detection`` names the rule)."""
    tenant_id = raw.tenant_id
    alert = batch.alerts.get(fp.value) if batch is not None else db.execute(
        select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.fingerprint == fp.value)
    ).scalar_one_or_none()
    if alert is None and batch is not None and detection is not None:  # a rule's alert is not among the fingerprints the batch preloaded from the events' own sources
        alert = db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.fingerprint == fp.value)).scalar_one_or_none()
        if alert is not None:
            batch.alerts[fp.value] = alert
    created = alert is None
    if alert is None:
        prim = _primary_entity(ev.entities)
        ents, overflow = _merge_entities([], ev.entities)
        new_id_ = ids.new("al", tenant_id)
        # INSERT .. ON CONFLICT DO NOTHING on (tenant, fingerprint): two transactions creating the same alert at once (a poll and a backfill, two ingest calls) never
        # raise UniqueViolation; the loser waits for the winner's commit, finds the row and simply attaches its event to it.
        values = dict(
            id=new_id_, tenant_id=tenant_id, fingerprint=fp.value, fingerprint_basis=fp.basis,
            title=ev.title, priority="informational", risk_score=0.0, status="new", source=ev.source,
            primary_entity=prim.model_dump(mode="json") if prim else None, entities=ents, entity_overflow=overflow,
            first_seen=ev.event_time, last_seen=ev.event_time, occurrence_count=1, attack_techniques=list(ev.attack_techniques),
            score={}, correlation_reasons=[f"fingerprint {fp.value} ({fp.version}, basis: {fp.basis})"],
            search_text="", created_at=now, updated_at=now,
        )
        if detection is not None:
            values["detection"] = detection
        if batch is not None:
            # the consumer holds the tenant's ingest turn (an advisory lock every ingest path takes), so nobody else can create this fingerprint meanwhile: a plain ORM add,
            # written with the rest of the batch in one multi-row INSERT at the batch's single flush (no statement per new alert)
            alert = AlertRow(**values)
            db.add(alert)
            created = True
            batch.alerts[fp.value] = alert
        else:
            won = insert_ignore(db, AlertRow, values, conflict=["tenant_id", "fingerprint"])
            alert = db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.fingerprint == fp.value)).scalar_one()
            created = won and alert.id == new_id_
    if created:
        posting.note_new(db, alert, posting.keys_for(alert.entities, alert.attack_techniques))
    else:
        known_keys = posting.keys_for(alert.entities, alert.attack_techniques)
        alert.occurrence_count += 1  # (an alert another transaction created an instant ago counts this event as its second occurrence)
        alert.first_seen = min(alert.first_seen, ev.event_time)
        alert.last_seen = max(alert.last_seen, ev.event_time)
        alert.entities, alert.entity_overflow = _merge_entities(alert.entities, ev.entities, alert.entity_overflow)
        alert.attack_techniques = sorted(set(alert.attack_techniques) | set(ev.attack_techniques))
        if detection is not None:
            held = alert.detection or {}
            if detection.get("kind") == "detector" and held.get("kind") == "detector":
                # a detector's alert follows the MOST SEVERE finding it holds: a repeat at a lower severity (after the cool-down) does not demote it, a rise replaces the finding and the title
                if detector_runtime.SEVERITY_RANK.get(detection.get("severity"), 0) >= detector_runtime.SEVERITY_RANK.get(held.get("severity"), 0):
                    alert.detection = detection
                    if detector_runtime.SEVERITY_RANK.get(detection.get("severity"), 0) > detector_runtime.SEVERITY_RANK.get(held.get("severity"), 0):
                        alert.title = ev.title
            else:
                alert.detection = detection  # the version of the rule that fired last
        if alert.status == "closed":  # re-occurrence of a closed alert reopens triage
            alert.status = "triaging"
        posting.note_new(db, alert, posting.keys_for(alert.entities, alert.attack_techniques) - known_keys)  # only what this occurrence adds
        posting.note_touched(db, alert)  # first_seen / last_seen of its rows
    db.info.setdefault("tp_alerts_written", set()).add(alert.id)  # (facts_cache never caches the in-flight state of an alert this transaction wrote)
    if batch is not None:
        batch.dirty_alerts[alert.id] = alert
        if dedup:
            batch.dedup_known.add(dedup)
    else:
        alert.search_text = _search_text(alert.title, alert.entities, alert.attack_techniques)

    db.add(NormalizedEventRow(
        id=ev.id, tenant_id=tenant_id, raw_event_id=raw.id, alert_id=alert.id, source=ev.source,
        source_event_id=ev.source_event_id, dedup_key=dedup, event_time=ev.event_time, event_type=ev.event_type,
        ocsf_class_uid=ev.ocsf_class_uid, severity_native=ev.severity_native, title=ev.title,
        entities=[e.model_dump(mode="json") for e in ev.entities], fields=ev.fields, extensions=ev.extensions,
        attack_techniques=ev.attack_techniques, schema_version=ev.schema_version, parser_version=ev.parser_version,
        search_text=_search_text(ev.title, [e.model_dump() for e in ev.entities], ev.attack_techniques) + " " + _field_text(ev),
    ))
    db.add(EvidenceRow(
        id=ids.new("ev", tenant_id), tenant_id=tenant_id, source_type="event", source_ref=ev.id, title=ev.title,
        snippet=_snippet(ev), fields=ev.model_dump(mode="json"), observed_at=ev.event_time,
        hash=event_content_hash(ev), raw_event_id=raw.id, alert_id=alert.id, access_label="default",
        provenance="observed", created_at=now,
    ))
    if batch is None:
        db.flush()
        posting.flush(db)
    return alert, created


def _store_telemetry(db: Session, batch: BatchCtx | None, raw: RawEventRow, ev: NormalizedEvent, dedup: str | None) -> None:
    """A raw-log event (see ``dispositions``): stored and searchable, attached to no alert. If a production rule matches it, the rule's alert carries a finding that points back to it."""
    db.add(NormalizedEventRow(
        id=ev.id, tenant_id=raw.tenant_id, raw_event_id=raw.id, alert_id=None, source=ev.source,
        source_event_id=ev.source_event_id, dedup_key=dedup, event_time=ev.event_time, event_type=ev.event_type,
        ocsf_class_uid=ev.ocsf_class_uid, severity_native=ev.severity_native, title=ev.title,
        entities=[e.model_dump(mode="json") for e in ev.entities], fields=ev.fields, extensions=ev.extensions,
        attack_techniques=ev.attack_techniques, schema_version=ev.schema_version, parser_version=ev.parser_version,
        search_text=_search_text(ev.title, [e.model_dump() for e in ev.entities], ev.attack_techniques) + " " + _field_text(ev),
    ))
    if batch is not None:
        if dedup:
            batch.dedup_known.add(dedup)
    else:
        db.flush()


def _run_rules(db: Session, batch: BatchCtx | None, ids: IdFactory, raw: RawEventRow, ev: NormalizedEvent, now: datetime) -> list[tuple[AlertRow, bool, NormalizedEvent, dict[str, Any] | None]]:
    """The tenant's production rules against this event (see ``detection.rule_runtime``): every match is a detection event stored under the rule's own alert."""
    tenant_id = raw.tenant_id
    rs = rule_runtime.ruleset(db, tenant_id)
    hits = rule_runtime.evaluate(rs, ev)
    if rs.count:
        rule_runtime.note_event(db, tenant_id, ev.event_type, [r.id for r in hits])
    out: list[tuple[AlertRow, bool, NormalizedEvent, dict[str, Any] | None]] = []
    for rule in hits:
        dev = rule_runtime.detection_event(ev, rule, ids.new("evt", tenant_id))
        fp = rule_runtime.rule_fingerprint(rule, ev)
        dedup = f"{tenant_id}:sigma:{rule.id}:{rule.version}:{ev.id}"
        alert, created = _store_under_alert(db, batch, ids, raw, dev, fp, dedup, now, detection=rule_runtime.detection_meta(rule))
        out.append((alert, created, dev, {"fingerprint": fp.value, "source": ev.source, "rule_id": rule.id, "rule_version": rule.version} if created else None))
    return out


def after_finding(db: Session, tenant_id: str, row: Any, now: datetime) -> None:  # noqa: ANN401
    """What follows a NEW finding: a proposed response (never executed: two-person approval) and the notification rules. Each is isolated: a failure here is logged and never stops ingest."""
    try:
        from triagepilot_api.work import finding_notifications as fn
    except ImportError:
        return
    propose = getattr(fn, "propose_response", None)
    if propose is None:
        try:
            from triagepilot_api.work import finding_response

            propose = finding_response.propose_response
        except (ImportError, AttributeError):
            propose = None
    for name, call in (("propose_response", propose), ("notify_finding", getattr(fn, "notify_finding", None))):
        if call is None:
            continue
        try:
            result = call(db, tenant_id, row, now)
            if name == "propose_response" and result:
                row.proposed_action_id = result
        except Exception:  # noqa: BLE001
            log.exception("%s failed for finding %s", name, row.id)


FINDING_TITLE_MAX = 400  # findings.title is VARCHAR(400)


def _persist_finding(db: Session, ids: IdFactory, tenant_id: str, f: Any, fp: Any, alert_id: str | None, now: datetime) -> FindingRow | None:  # noqa: ANN401
    """Store one finding. The text columns are clipped to their column width (a detector's title can carry event text: a pipe name, a path, a host name), and the write runs in a SAVEPOINT: a finding that
    cannot be stored is logged and skipped, the batch it belongs to (and every other event of it) carries on."""
    row = FindingRow(id=ids.new("fnd", tenant_id), tenant_id=tenant_id, detector_id=f.detector_id[:64], detector_version=f.detector_version[:32], category=f.category, severity=f.severity,
                     title=f.title[:FINDING_TITLE_MAX], explanation=f.explanation, entity=f.entity.model_dump(), evidence_event_ids=list(f.evidence_event_ids),
                     threshold=f.threshold.model_dump(mode="json"), attack_ids=list(f.attack_ids), fingerprint=fp.value, alert_id=alert_id, created_at=now)
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except SQLAlchemyError:
        log.exception("finding of %s could not be stored (skipped, the batch carries on)", f.detector_id)
        return None
    return row


def _run_detectors(db: Session, batch: BatchCtx | None, ids: IdFactory, raw: RawEventRow, ev: NormalizedEvent, now: datetime) -> list[tuple[AlertRow, bool, NormalizedEvent, dict[str, Any] | None]]:
    """The tenant's enabled threat detectors against this event (see ``detectors.runtime``): a finding raises (or updates) the alert of its fingerprint, with the detector id, version and
    explanation; a NEW finding (not a repeat inside the cooldown) is stored, audited, may get a proposed response, and goes to the notification rules."""
    tenant_id = raw.tenant_id
    out: list[tuple[AlertRow, bool, NormalizedEvent, dict[str, Any] | None]] = []
    for f in detector_runtime.evaluate(db, tenant_id, ev):
        fp = detector_runtime.fingerprint(tenant_id, f)
        dev = detector_runtime.finding_event(ev, f, ids.new("evt", tenant_id))
        dedup = f"{tenant_id}:detector:{f.detector_id}:{fp.value}:{ev.id}"
        alert, created = _store_under_alert(db, batch, ids, raw, dev, fp, dedup, now, detection=detector_runtime.detection_meta(f))
        info: dict[str, Any] | None = {"fingerprint": fp.value, "source": ev.source, "detector_id": f.detector_id, "detector_version": f.detector_version} if created else None
        if detector_runtime.due(db, tenant_id, f, fp):
            row = _persist_finding(db, ids, tenant_id, f, fp, alert.id, now)
            if row is not None:
                audit.record(db, tenant_id=tenant_id, actor="system:detector", action="detector.finding", resource=f"finding:{row.id}", correlation_id="-",
                             details={"detector_id": f.detector_id, "detector_version": f.detector_version, "severity": f.severity, "alert_id": alert.id, "entity": f.entity.model_dump()})
                after_finding(db, tenant_id, row, now)
        out.append((alert, created, dev, info))
    return out


def _decoy_tripped_findings(db: Session, ids: IdFactory, raw: RawEventRow, ev: NormalizedEvent, decoy: Any, actor_name: str | None, alert_id: str | None, now: datetime) -> None:  # noqa: ANN401
    """A tripped decoy is also a ``decoy_tripped`` event for the detectors (the ai_agent decoy detector reads it): the marker as the raw payload carried it, the registered agent when the payload is
    attributable to one, and the id of the event that carried it as the evidence. Its findings are linked to the decoy alert that already exists (no second alert)."""
    tenant_id = raw.tenant_id
    agents = detector_runtime.agent_policies(db, tenant_id)
    fields: dict[str, Any] = {"decoy": decoy.marker, "decoy_id": decoy.id, "decoy_name": decoy.name, "decoy_kind": decoy.kind, "tripped_event_id": ev.id, "observed_in": raw.source}
    if actor_name and actor_name in agents:
        fields["agent"] = actor_name
    dev = NormalizedEvent(id=ev.id, tenant_id=tenant_id, raw_event_id=raw.id, source=raw.source, source_event_id=None, event_time=ev.event_time, event_type="decoy_tripped",
                          title=f"Decoy tripped: {decoy.name} ({decoy.marker})", entities=list(ev.entities), fields=fields, extensions={}, attack_techniques=[], parser_version=ev.parser_version)
    for f in detector_runtime.evaluate(db, tenant_id, dev):
        fp = detector_runtime.fingerprint(tenant_id, f)
        if not detector_runtime.due(db, tenant_id, f, fp):
            continue
        row = _persist_finding(db, ids, tenant_id, f, fp, alert_id, now)
        if row is None:
            continue
        audit.record(db, tenant_id=tenant_id, actor="system:detector", action="detector.finding", resource=f"finding:{row.id}", correlation_id="-",
                     details={"detector_id": f.detector_id, "detector_version": f.detector_version, "severity": f.severity, "alert_id": alert_id, "entity": f.entity.model_dump(), "via": "decoy_tripped"})
        after_finding(db, tenant_id, row, now)


def process_raw(
    db: Session, blobs: BlobStore, enrich: Enrichment, ids: IdFactory, raw: RawEventRow, *, actor: str = "system:ingest",
    correlation_id: str = "-", defer_scoring: bool = False, prepared: tuple[Any, Any] | None = None, batch: BatchCtx | None = None,
) -> ProcessOutcome:
    """``defer_scoring=True`` (batch ingest): the event is stored and attached to its alert, but scoring/correlation/``alert.create`` audit are left to
    :func:`finalize_alerts`, which runs ONCE per touched alert after the whole batch. 25 events of one alert are then scored once, over all of them, instead of 25
    times (each time re-reading up to 200 events): the result is the same, the work is O(alerts) instead of O(events x events)."""
    tenant_id = raw.tenant_id
    now = utcnow()
    if prepared is not None:
        payload, res = prepared
    else:
        try:
            payload = json.loads(blobs.get(raw.payload_ref).decode("utf-8"))
        except (KeyError, BlobIntegrityError, ValueError):
            return _fail(db, ids, raw, now, "BLOB_UNREADABLE", "stored payload could not be read or verified", [])

        event_id = ids.new("evt", tenant_id)
        try:
            res = normalize(raw.source, payload, tenant_id=tenant_id, raw_event_id=raw.id, event_id=event_id)
        except Exception as exc:  # noqa: BLE001 - a normalizer that raises must cost its own event only, never the batch (sync) or the queue (async): a failed row and a dead letter, like any refused event
            log.warning("normalizer for source %s raised %s on raw event %s", raw.source, type(exc).__name__, raw.id)
            return _fail(db, ids, raw, now, "NORMALIZER_ERROR", f"the {raw.source} normalizer raised {type(exc).__name__} on this event", [])
    raw.parser_version = (res.event.parser_version if res.event else raw.parser_version)
    raw.mapping_status = res.mapping_status
    raw.parse_issues = [i.as_dict() for i in res.issues]
    if res.event is None:
        first = res.issues[0] if res.issues else None
        return _fail(db, ids, raw, now, first.code if first else "PARSE_ERROR", first.message if first else "parse error",
                     raw.parse_issues)

    ev = res.event
    if batch is None or ev.id not in batch.aliased:
        ev.entities = [*ev.entities, *agentic.canonical_aliases(db, tenant_id, ev)]  # registered identity aliases (authoritative)
    dedup = event_dedup_key(ev)
    if dedup and ((dedup in batch.dedup_known) if batch is not None else db.execute(
        select(NormalizedEventRow.id).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.dedup_key == dedup)
    ).first()):
        raw.mapping_status = "duplicate"
        return ProcessOutcome("duplicate", code="DUPLICATE_EVENT", message="source event already ingested")

    disp = dispositions.disposition(raw.source)
    alert: AlertRow | None = None
    created = False
    fp = None
    if disp == dispositions.ALERT:
        fp = fingerprint_for(ev, res.native_alert_id)
        alert, created = _store_under_alert(db, batch, ids, raw, ev, fp, dedup, now)
    else:
        _store_telemetry(db, batch, raw, ev, dedup)
    derived = [*_run_rules(db, batch, ids, raw, ev, now), *_run_detectors(db, batch, ids, raw, ev, now)]
    if not defer_scoring:
        if alert is not None:
            score_alert(db, enrich, alert, now, new_events=[ev])
            correlate_alert(db, alert, now)
            if created:
                audit.record(
                    db, tenant_id=tenant_id, actor=actor, action="alert.create", resource=f"alert:{alert.id}",
                    correlation_id=correlation_id,
                    details={"fingerprint": fp.value, "priority": alert.priority, "score": alert.risk_score, "source": ev.source},
                )
        for r_alert, r_created, r_dev, r_info in derived:
            score_alert(db, enrich, r_alert, now, new_events=[r_dev])
            correlate_alert(db, r_alert, now)
            if r_created:
                audit.record(db, tenant_id=tenant_id, actor=actor, action="alert.create", resource=f"alert:{r_alert.id}", correlation_id=correlation_id,
                             details={**(r_info or {}), "priority": r_alert.priority, "score": r_alert.risk_score})
        rule_runtime.flush_stats(db, now)
        detector_state.flush(db, now)
    _observe_assets(db, tenant_id, ev, now, batch)
    touched = ({alert.id} if alert is not None else set()) | {d[0].id for d in derived}
    anchor_id = alert.id if alert is not None else (derived[0][0].id if derived else None)
    if anchor_id is not None:
        agentic.check_agent_scope(db, tenant_id, ev, anchor_id, correlation_id)
    if raw.source != "decoy":  # a planted marker appearing in ANY ingested payload trips its decoy
        payload_text = json.dumps(payload, ensure_ascii=False)
        for decoy in agentic.tripped_decoys(db, tenant_id, payload_text):
            actor_name = next((e.value for e in ev.entities if e.kind == "user"), None) or next(
                (e.value for e in ev.entities if e.kind == "ip"), None)
            dpay = agentic.decoy_event_payload(decoy, raw.source, actor_name, ev.event_time)
            draw = agentic.preserve_decoy_raw(db, blobs, ids, tenant_id, dpay, correlation_id)
            dout = process_raw(db, blobs, enrich, ids, draw, actor="system:decoy", correlation_id=correlation_id)
            decoy.status, decoy.tripped_at, decoy.tripped_by = "tripped", now, actor_name
            decoy.alert_id = dout.alert_id
            if dout.alert_id:
                touched.add(dout.alert_id)
            _decoy_tripped_findings(db, ids, raw, ev, decoy, actor_name, dout.alert_id, now)
            audit.record(db, tenant_id=tenant_id, actor="system:decoy", action="decoy.tripped", resource=f"decoy:{decoy.id}",
                         correlation_id=correlation_id, result="denied",
                         details={"observed_in": raw.source, "alert_id": dout.alert_id, "tripped_by": actor_name})
    return ProcessOutcome("accepted", alert_id=alert.id if alert is not None else None, created_alert=created, issues=raw.parse_issues, touched=touched,
                          created_info={"fingerprint": fp.value, "source": ev.source} if created and fp is not None else None, event=ev,
                          derived=[(a.id, dev, info) for a, _c, dev, info in derived])


CANDIDATE_CAP = 300  # linked-candidate cap per alert (the same bound the per-alert path had)


_KINDS = (("h", "hosts"), ("u", "users"), ("i", "ips"), ("d", "domains"), ("x", "hashes"), ("t", "techniques"))


def _candidate_index(db: Session, tenant: str, own: dict[str, AlertFacts], facts: dict[str, AlertFacts], lo: datetime, hi: datetime
                     ) -> tuple[dict[tuple[str, str], list[str]], dict[tuple[str, str, str], bool]]:
    """The entity index correlation works from, for the batch's alerts ``own`` (``facts`` is extended in place with the candidates' facts), read from the posting table.

    Host / user / ip keys are read in TWO steps: the K+1 most recent holders first (<= K holders = the list is complete and the key is no hub for anybody), and 301 only for a key
    some subject does not already know to be a hub. A capped list (ordered by last_seen) cannot always decide a subject's hub count (the holders inside ITS window, by first_seen): it
    can when it is complete, when 101 of its rows are inside the window, or when its oldest row ended before the window began; otherwise one exact COUNT decides (and is
    reported as a refetch). Domains, hashes and techniques are not capped by hubs: 301 rows."""
    from triagepilot_api.core import metrics

    k = get_settings().correlation_fanout_cap
    holders_of: dict[tuple[str, str], list[AlertFacts]] = {}
    for f in own.values():
        for kind, attr in _KINDS:
            for v in getattr(f, attr):
                holders_of.setdefault((kind, v), []).append(f)
    hubby = {key for key in holders_of if key[0] in correlation_bound.HUB_KINDS}
    # a hub key none of whose batch holders carries a technique needs no holder rows at all when it IS a hub for all of them: such a subject gets no candidates through a hub.
    # One bounded count over the holders whose first_seen lies in the INTERSECTION of the subjects' windows (a subset of each subject's own window) decides it: more than K there
    # is more than K in every window. A count that does not reach K + 1 decides nothing and the key takes the row path below, exactly as before.
    sure_hub: set[tuple[str, str]] = set()
    probes: dict[str, list[tuple[str, datetime, datetime]]] = {}
    for key in hubby:
        subjects = holders_of[key]
        if any(s.techniques for s in subjects):
            continue
        w = correlation_bound.window_of(key[0])
        first_lo, first_hi = max(s.first_seen for s in subjects) - w, min(s.last_seen for s in subjects) + w
        if first_lo <= first_hi:
            probes.setdefault(key[0], []).append((key[1], first_lo, first_hi))
    for kind, items in probes.items():
        counts = posting.hub_counts(db, tenant, kind, items, k + 1)
        sure_hub.update((kind, v) for v, n in counts.items() if n > k)
    metrics.CORR_HUB_PROBE.labels("hub").inc(len(sure_hub))
    metrics.CORR_HUB_PROBE.labels("rows").inc(len(hubby) - len(sure_hub))
    held = posting.candidate_rows(db, tenant, set(holders_of) - hubby, lo, hi, posting.ROWS_PER_KEY)
    held.update(posting.candidate_rows(db, tenant, hubby - sure_hub, lo, hi, k + 1))

    def inside(rows: list[tuple[str, datetime, datetime]], s: AlertFacts, kind: str) -> int:
        w = correlation_bound.window_of(kind)
        return sum(1 for _aid, fs, _ls in rows if s.first_seen - w <= fs <= s.last_seen + w)

    widen = [key for key in hubby if len(held.get(key, ())) > k and any(inside(held[key], s, key[0]) <= k for s in holders_of[key])]
    if widen:  # not a certain hub for everybody: the 301 most recent
        for key in widen:
            metrics.CORR_REFETCH.labels(correlation_bound.type_of(key[0])).inc()
        held.update(posting.candidate_rows(db, tenant, set(widen), lo, hi, posting.ROWS_PER_KEY))
    overrides: dict[tuple[str, str, str], bool] = {(key[0], key[1], s.id): True for key in sure_hub for s in holders_of[key]}  # (no holder rows to count: the probe decided)
    for key in widen:
        rows = held[key]
        if len(rows) < posting.ROWS_PER_KEY:
            continue  # complete
        w = correlation_bound.window_of(key[0])
        for s in holders_of[key]:
            if inside(rows, s, key[0]) > k or rows[-1][2] < s.first_seen - w:
                continue  # a hub for sure, or the list reaches back past the window: the list decides
            overrides[(key[0], key[1], s.id)] = posting.count_in_window(db, tenant, key, s.first_seen - w, s.last_seen + w) > k
            metrics.CORR_REFETCH.labels(correlation_bound.type_of(key[0])).inc()
    metrics.CORR_POSTING_ROWS.inc(sum(len(r) for r in held.values()))
    facts.update(facts_cache.load(db, tenant, {aid for rows in held.values() for aid, _fs, _ls in rows} - set(own), _facts))
    index: dict[tuple[str, str], list[str]] = {key: [aid for aid, _fs, _ls in rows if aid in facts] for key, rows in held.items()}
    for key, subjects in holders_of.items():  # (the batch's own alerts are always holders of their own entities, whatever the posting rows say)
        holders = index.setdefault(key, [])
        for sf in subjects:
            if sf.id not in holders:
                holders.append(sf.id)
    return index, overrides


def correlate_batch(db: Session, alerts: list[AlertRow], now: datetime) -> int:
    """Correlate every alert of a batch in one pass. The candidates are found through the entity posting table (``posting``): per entity of the batch, an indexed lookup of its
    most recent holders inside the widest 24 h window around the batch (the rules need at least one shared host/user/hash/IP/domain/technique to produce a link at all). Only the
    candidates' facts (the columns the rules read) are loaded, once. Existing links are read with one query. No read of the tenant's recent alerts, however many there are.
    The links produced are the same as the old pool read's for every pair the rules can link while no entity has more than 301 holders in the window (then: the 300 most recent
    holders sharing something, as before).

    Bounded (see ``correlation_bound``): a hub entity (held by more than K alerts inside its rule window) is not a candidate source for a routine alert, and a link that
    would grow a component past the size cap is refused when the alert being added is routine. Existing links are never touched."""
    if not alerts:
        return 0
    alerts = sorted(alerts, key=lambda a: (a.first_seen, a.fingerprint))  # whatever order the caller has: links (and the size cap that refuses some) follow the data, not random ids
    window = timedelta(hours=24)
    tenant = alerts[0].tenant_id
    lo = min(a.first_seen for a in alerts) - window
    hi = max(a.last_seen for a in alerts) + window
    facts: dict[str, AlertFacts] = {a.id: _facts(a) for a in alerts}  # the batch's own alerts: current in-memory state
    own = dict(facts)
    index, overrides = _candidate_index(db, tenant, own, facts, lo, hi)
    ids = [a.id for a in alerts]
    have: dict[tuple[str, str], AlertLinkRow] = {}
    for row in db.execute(select(AlertLinkRow).where(AlertLinkRow.tenant_id == tenant, (AlertLinkRow.alert_id.in_(ids)) | (AlertLinkRow.other_alert_id.in_(ids)))).scalars():
        have[(row.alert_id, row.other_alert_id)] = row
        have.setdefault((row.other_alert_id, row.alert_id), row)
    recency = {i: n for n, i in enumerate(sorted(facts, key=lambda i: (-facts[i].last_seen.timestamp(), min(facts[i].rule_keys))))}  # newest first, ties by fingerprint
    changed = 0
    new_links: list[dict[str, Any]] = []
    link_changed: set[str] = db.info.setdefault(("tp_link_changed", tenant), set())  # read by refresh_incidents: these alerts' incidents cannot take the repeat-occurrence fast path
    fanout = FanoutBound(tenant, facts, index, overrides)
    sizes = incident_refresh.sizes_for(db, tenant)  # (the persisted open incidents, plus what an unrefreshed deferred turn has linked since: see incident_refresh)
    refused = correlation_bound.REFUSED
    for a in alerts:
        f = facts[a.id]
        cand_ids: set[str] = set()
        routine = is_routine(f, a.priority)
        hubs: dict[str, set[str]] = {}  # the hub entities this ROUTINE alert holds: they do not count as a signal for it
        for kind, vals in (("h", f.hosts), ("u", f.users), ("i", f.ips), ("d", f.domains), ("x", f.hashes), ("t", f.techniques)):
            for v in vals:
                via = fanout.sources(f, kind, v)  # None: not a hub, every holder; a list: the hub's technique-bearing sources (none for a routine alert)
                if via is not None and routine:
                    hubs.setdefault(kind, set()).add(v)
                cand_ids.update(index.get((kind, v), ()) if via is None else via)
        cand_ids.discard(a.id)
        ranked = sorted(cand_ids, key=lambda i: (recency.get(i, -1), min(facts[i].rule_keys)))[:CANDIDATE_CAP]  # (ties by fingerprint: set order and ids are random)
        if len(refused):  # pairs a size cap refused before and still refuses (same persisted components and caps): no rule evaluation for them. AFTER the cap above, so which
            # candidates are considered is exactly what it was; a pair that has a link by now, or that this batch has already put into one component, is evaluated as usual
            ranked = [i for i in ranked if not ((why := refused.known(tenant, a.id, i, sizes.state(a.id, i))) and (why == "hard" or routine)
                                                and (a.id, i) not in have and not sizes.same_component(a.id, i))]
        for ln in correlate(without_hubs(f, hubs) if hubs else f, [facts[i] for i in ranked]):
            existing = have.get((a.id, ln.other_alert_id))
            if existing is None:
                if not sizes.allow(a.id, ln.other_alert_id, routine):
                    why = sizes.persisted_refusal(a.id, ln.other_alert_id, routine)
                    if why:  # (only a refusal the persisted sizes alone cause is remembered)
                        refused.add(tenant, a.id, ln.other_alert_id, sizes.state(a.id, ln.other_alert_id), why)
                    continue  # it would merge components past the size cap
                new_links.append(dict(tenant_id=tenant, alert_id=a.id, other_alert_id=ln.other_alert_id, rule_id=ln.rule_id, rule_version=RULESET_VERSION, link_type=ln.link_type,
                                      provenance=ln.provenance, reasons=ln.reasons, created_at=now))
                pending = SimpleNamespace(unlinked_at=None, reasons=ln.reasons)  # (a later alert of this batch may meet the same pair)
                have[(a.id, ln.other_alert_id)] = have[(ln.other_alert_id, a.id)] = pending
                changed += 1
                link_changed.update((a.id, ln.other_alert_id))
            elif existing.unlinked_at is None and existing.reasons != ln.reasons:
                existing.reasons = ln.reasons
                existing.rule_version = RULESET_VERSION
                link_changed.update((a.id, ln.other_alert_id))
    if new_links:  # ONE multi-row INSERT .. ON CONFLICT DO NOTHING per chunk (an ORM add per link was one statement each: 24 of them, 170 ms apiece, in a profiled batch)
        db.flush()
        insert_links(db, new_links)
        db.info.setdefault("tp_touched", set()).add((tenant, "alert_links"))
    return changed


def finalize_alerts(db: Session, enrich: Enrichment, tenant_id: str, created: dict[str, dict[str, Any]], touched: set[str], *, actor: str, correlation_id: str,
                    new_events: dict[str, list[NormalizedEvent]] | None = None) -> None:
    """Score and correlate every alert a deferred batch touched, once each, and write the ``alert.create`` audit for the ones it created."""
    now = utcnow()
    rule_runtime.flush_stats(db, now)  # the hit-rate counters of the batch, one upsert per key
    detector_state.flush(db, now)  # the detectors' state of the batch, one row per changed key
    scored: list[AlertRow] = []
    found = {a.id: a for a in db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(sorted(touched)))).scalars()} if touched else {}  # one query, not one per alert
    # a DETERMINISTIC order: the size cap refuses links in the order the alerts are correlated, so an order that follows the random ids made two identical streams build different
    # incidents. First seen, then the fingerprint (what the data says), never the id.
    alerts = sorted(found.values(), key=lambda a: (a.first_seen, a.fingerprint))
    policy = tenant_policy.resolve(db, tenant_id, enrich.policy)  # the tenant's rules, resolved ONCE for the batch
    values = sorted({e["value"] for a in alerts for e in a.entities if e["kind"] in {"host", "user"}})
    assets_by: dict[tuple[str, str], Any] = {}
    for i in range(0, len(values), 500):  # the asset criticality every touched alert needs, in a few queries instead of one per entity per alert
        for row in db.execute(select(AssetRow).where(AssetRow.tenant_id == tenant_id, AssetRow.value.in_(values[i:i + 500]))).scalars():
            assets_by[(row.kind, row.value)] = row
    net_labels = network_labels.load_compiled(db, tenant_id, now) if network_labels.policy_has_spray(policy) else []  # the tenant's labelled ranges, read once for the batch
    for alert in alerts:
        score_alert(db, enrich, alert, now, new_events=None if new_events is None else new_events.get(alert.id), assets_by=assets_by, policy=policy, net_labels=net_labels)
        scored.append(alert)
    db.flush()
    correlate_batch(db, scored, now)  # one pass for the whole batch
    db.flush()
    for alert in scored:
        aid = alert.id
        if aid in created:
            audit.record(db, tenant_id=tenant_id, actor=actor, action="alert.create", resource=f"alert:{aid}", correlation_id=correlation_id,
                         details={**created[aid], "priority": alert.priority, "score": alert.risk_score})
    db.flush()


def insert_ignore(db: Session, model: Any, values: dict[str, Any], conflict: list[str] | None = None) -> bool:  # noqa: ANN401
    """``INSERT .. ON CONFLICT DO NOTHING`` (Postgres and SQLite). Returns True when THIS statement inserted the row. On another database it falls back to a savepoint
    around a plain insert. Core-level, so the row is not in the session: read it back with a query when you need the object."""
    dialect = db.get_bind().dialect.name
    table = model.__table__
    if dialect in ("postgresql", "sqlite"):
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
        stmt = dialect_insert(table).values(**values)
        stmt = stmt.on_conflict_do_nothing(index_elements=conflict) if conflict else stmt.on_conflict_do_nothing()
        return db.execute(stmt.returning(table.c.id)).first() is not None  # RETURNING, not rowcount (a driver may report -1 or 0 for the row it did insert)
    try:
        with db.begin_nested():
            db.execute(table.insert().values(**values))
        return True
    except IntegrityError:
        return False


def insert_links(db: Session, links: list[dict[str, Any]]) -> None:
    """New alert links in ONE statement. Postgres: ``INSERT .. SELECT FROM unnest(arrays)`` (a handful of array parameters; a multi-VALUES statement with thousands of bound
    parameters took ~90 ms to parse and plan) with ON CONFLICT DO NOTHING; elsewhere chunked multi-row inserts."""
    if db.get_bind().dialect.name == "postgresql":
        import json

        from sqlalchemy import text

        cols = ["tenant_id", "alert_id", "other_alert_id", "rule_id", "rule_version", "link_type", "provenance"]
        params: dict[str, Any] = {c: [ln[c] for ln in links] for c in cols}
        params["reasons"] = [json.dumps(ln["reasons"]) for ln in links]
        params["created_at"] = [ln["created_at"] for ln in links]
        db.execute(text(
            "INSERT INTO alert_links (tenant_id, alert_id, other_alert_id, rule_id, rule_version, link_type, provenance, reasons, created_at) "
            "SELECT x.t, x.a, x.o, x.r, x.v, x.l, x.p, x.rs::jsonb, x.c FROM unnest(CAST(:tenant_id AS text[]), CAST(:alert_id AS text[]), CAST(:other_alert_id AS text[]), "
            "CAST(:rule_id AS text[]), CAST(:rule_version AS text[]), CAST(:link_type AS text[]), CAST(:provenance AS text[]), CAST(:reasons AS text[]), "
            "CAST(:created_at AS timestamptz[])) AS x(t, a, o, r, v, l, p, rs, c) ON CONFLICT DO NOTHING"), params)
        return
    for i in range(0, len(links), 500):
        insert_many_ignore(db, AlertLinkRow, links[i:i + 500])


def insert_many_ignore(db: Session, model: Any, rows: list[dict[str, Any]]) -> None:  # noqa: ANN401
    """Multi-row ``INSERT .. ON CONFLICT DO NOTHING`` without RETURNING (Postgres and SQLite); a plain insert on anything else."""
    table = model.__table__
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    else:
        db.execute(table.insert(), rows)
        return
    db.execute(dialect_insert(table).values(rows).on_conflict_do_nothing())


def _observe_assets(db: Session, tenant_id: str, ev: NormalizedEvent, now: datetime, batch: BatchCtx | None = None) -> None:
    """Entities become asset records (source 'observed', criticality unknown) so the Intelligence view lists them."""
    want = {(e.kind, e.value): e for e in ev.entities if e.kind in {"host", "user", "cloud_resource"} and len(e.value) <= 300}
    if not want:
        return
    seen: set[tuple[str, str, str]] = db.info.setdefault("tp_assets_seen", set())  # assets this transaction already knows exist: no query for them again
    todo = {k: e for k, e in want.items() if (tenant_id, *k) not in seen}
    if not todo:
        return
    have = batch.assets_have if batch is not None else {(a.kind, a.value) for a in db.execute(select(AssetRow).where(
        AssetRow.tenant_id == tenant_id, AssetRow.value.in_([v for _, v in todo]))).scalars()}
    for (kind, value), ent in todo.items():
        seen.add((tenant_id, kind, value))
        if (kind, value) in have:
            continue
        if batch is not None:
            batch.assets_have.add((kind, value))
        digest = hashlib.sha1(f"{tenant_id}|{kind}|{value}".encode(), usedforsecurity=False).hexdigest()[:16]  # noqa: S324 - an id, not a security use
        # the id is derived from (tenant, kind, value): a concurrent transaction observing the same asset must not fail on the primary key
        row = dict(id=f"as_{digest}", tenant_id=tenant_id, kind=kind, value=value, criticality=ent.criticality, labels=list(ent.labels), owner=None, source="observed", updated_at=now)
        if batch is not None:
            batch.pending_assets.append(row)  # written with the batch (one multi-row INSERT .. ON CONFLICT DO NOTHING)
        else:
            insert_ignore(db, AssetRow, row)


def _fail(db: Session, ids: IdFactory, raw: RawEventRow, now: datetime, code: str, message: str, issues: list[dict]) -> ProcessOutcome:
    raw.mapping_status = "failed"
    db.add(DeadLetterRow(
        id=ids.new("dlq", raw.tenant_id), tenant_id=raw.tenant_id, source=raw.source, raw_event_id=raw.id,
        reason_code=code, detail=message[:500], created_at=now,
    ))
    return ProcessOutcome("rejected", code=code, message=message, issues=issues)


def effective_priority(score_priority: str, override: dict[str, Any] | None) -> str:
    return override["priority"] if override else score_priority


_ = (Priority, _ORDER)
