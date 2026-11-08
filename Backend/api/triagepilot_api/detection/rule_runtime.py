"""The rule runtime: a tenant's PRODUCTION Sigma rules, evaluated against every event the intake normalizes.

Until this existed a rule that was imported, tested and promoted ran nowhere: ``status = "production"`` was a label. Now, after an event is normalized (and de-duplicated), the tenant's
production rules that serve the event's logsource are run against it; each match becomes a DETECTION EVENT (an OCSF Detection Finding, class 2004) that the pipeline stores under the
rule's own alert, so a hit goes through exactly the alert path everything else uses (scoring, correlation, audit) and the matched event stays where it was, attached as evidence.

* ``ruleset(db, tenant_id)`` compiles each production rule ONCE per rule version and caches it per tenant; the cache is checked against the rule table's signature (count, newest update,
  sum of versions) once per database session, so a promotion takes effect on the next batch of any process without a restart.
* ``RuleSet.candidates(event_type)`` is the prefilter: rules are indexed by the normalized event types their logsource is served by (``triagepilot.enrichment.sigma.SUPPORTED_LOGSOURCES``), so a
  process-creation event is tested only against process-creation rules.
* A rule that raises on an event is skipped for that event (logged once per rule and version), never an ingest failure.
* ``detection_event`` builds the finding; ``rule_fingerprint`` makes repeats of one rule on one entity increment the same alert's occurrence count.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from triagepilot.correlation import Fingerprint
from triagepilot_api.db.models import DetectionRuleRow
from triagepilot_api.detection import sigma_engine
from triagepilot_schemas import Entity, NormalizedEvent

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
log = logging.getLogger("triagepilot.rules")

RUNTIME_VERSION = "sigma-runtime-1"
LEVELS = ("informational", "low", "medium", "high", "critical")
_LEVEL_ALIASES = {"info": "informational", "informational": "informational", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
DETECTION_EVENT_TYPE = "detection"
DETECTION_OCSF_CLASS = 2004  # Detection Finding


@dataclass(frozen=True)
class ProdRule:
    id: str
    sigma_id: str
    title: str
    level: str  # one of LEVELS
    version: int
    techniques: tuple[str, ...]
    event_types: frozenset[str] | None  # None: the logsource names no event type, the rule is tried on every event
    predicate: Callable[[Any], bool] = field(compare=False, repr=False)
    required: Callable[[Any], bool] | None = field(default=None, compare=False, repr=False)  # necessary-condition prefilter (sigma_engine.Compiled.required); None = always run the predicate
    author: str = field(default='', compare=False)  # the rule's own author text (DRL 1.1 asks that an alert based on a rule keeps it); '' when the rule names none
    license: str = field(default='', compare=False)  # the rule's licence as written in the rule; '' when unspecified


@dataclass
class RuleSet:
    signature: tuple[Any, ...]
    rules: dict[str, ProdRule] = field(default_factory=dict)  # by rule id
    by_type: dict[str, list[ProdRule]] = field(default_factory=dict)
    untyped: list[ProdRule] = field(default_factory=list)
    count: int = 0
    skipped: dict[str, str] = field(default_factory=dict)  # rule id -> why the engine could not load it (a rule must never look active when it is not)

    def candidates(self, event_type: str) -> list[ProdRule]:
        typed = self.by_type.get(event_type, ())
        return [*typed, *self.untyped] if self.untyped else list(typed)


_EMPTY = RuleSet(signature=("empty",))
_cache: dict[str, RuleSet] = {}
_lock = threading.Lock()
_warned: set[tuple[str, int]] = set()


def _level(raw: str | None) -> str:
    return _LEVEL_ALIASES.get(str(raw or "").strip().lower(), "medium")


def _event_types(doc: dict[str, Any]) -> frozenset[str] | None:
    ls_raw = doc.get("logsource")
    if not isinstance(ls_raw, dict):
        return None
    try:
        from triagepilot.enrichment.sigma import _lookup_logsource

        support = _lookup_logsource({k: (str(ls_raw[k]).lower() if ls_raw.get(k) else None) for k in ("category", "product", "service")})
    except Exception:  # noqa: BLE001 - enrichment package unavailable: try the rule on every event rather than on none
        return None
    return frozenset(support.event_types) if support is not None and support.event_types else None


def _current_techniques(ids: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for tid in ids:
        try:
            from triagepilot.enrichment import resolve

            r = resolve(tid)
            current = r.current_id if r.status in ("current", "revoked") and r.current_id else tid
        except Exception:  # noqa: BLE001 - dataset unavailable: keep the id as stored
            current = tid
        if current not in out:
            out.append(current)
    return tuple(out)


def _signature(db: Session, tenant_id: str) -> tuple[Any, ...]:
    n, newest, versions = db.execute(select(func.count(), func.max(DetectionRuleRow.updated_at), func.coalesce(func.sum(DetectionRuleRow.version), 0)).where(
        DetectionRuleRow.tenant_id == tenant_id, DetectionRuleRow.status == "production")).one()
    return (int(n), str(newest), int(versions))


def _known(value: str | None, placeholder: str) -> str:
    """The text a rule really carries: the importer stores 'imported' / 'unspecified' when the rule names no author / licence, and that placeholder is not an attribution."""
    text = (value or '').strip()
    return '' if text.lower() == placeholder else text


def _compile(row: DetectionRuleRow) -> ProdRule:
    doc = yaml.load(row.yaml, Loader=_YAML_LOADER)  # noqa: S506 - SafeLoader (C implementation when libyaml is present): the cold build parses every production rule
    if not isinstance(doc, dict):
        raise sigma_engine.UnsupportedRule(["the stored rule is not a mapping"])
    compiled = sigma_engine.compile_rule(doc)
    return ProdRule(id=row.id, sigma_id=row.sigma_id, title=row.title, level=_level(row.level), version=row.version,
                    techniques=_current_techniques(list(row.techniques or [])), event_types=_event_types(doc), predicate=compiled.predicate,
                    required=compiled.required, author=_known(row.source, 'imported'), license=_known(row.license, 'unspecified'))


def ruleset(db: Session, tenant_id: str) -> RuleSet:
    """The tenant's compiled production rules. Checked against the table once per database session (``db.info``), compiled once per rule version per process."""
    memo = db.info.setdefault("tp_rulesets", {})
    if tenant_id in memo:
        return memo[tenant_id]
    sig = _signature(db, tenant_id)
    if sig[0] == 0:
        memo[tenant_id] = _EMPTY
        return _EMPTY
    with _lock:
        cached = _cache.get(tenant_id)
        if cached is not None and cached.signature == sig:
            memo[tenant_id] = cached
            return cached
    rs = RuleSet(signature=sig)
    for row in db.execute(select(DetectionRuleRow).where(DetectionRuleRow.tenant_id == tenant_id, DetectionRuleRow.status == "production").order_by(DetectionRuleRow.id)).scalars():
        try:
            rule = _compile(row)
        except Exception as exc:  # noqa: BLE001 - UnsupportedRule or a stored rule the current engine cannot load: reported, never silently active
            rs.skipped[row.id] = str(exc)[:200]
            log.warning("production rule %s v%s was not loaded: %s", row.id, row.version, str(exc)[:200])
            continue
        if rule.event_types is None:
            rs.untyped.append(rule)
        else:
            for et in rule.event_types:
                rs.by_type.setdefault(et, []).append(rule)
        rs.count += 1
        rs.rules[rule.id] = rule
    with _lock:
        _cache[tenant_id] = rs
    memo[tenant_id] = rs
    return rs


STATS_WINDOW_H = 24
MIN_EVALUATED = 200  # below this many evaluated events a hit rate means nothing


def note_event(db: Session, tenant_id: str, event_type: str, hit_rule_ids: list[str]) -> None:
    """Count one evaluated event (and its hits) for the hit-rate guard. Accumulated on the session and written once per batch by :func:`flush_stats`."""
    counts = db.info.setdefault("tp_rule_stats", {}).setdefault(tenant_id, {})
    k = f"seen:{event_type}"[:96]
    counts[k] = counts.get(k, 0) + 1
    for rid in hit_rule_ids:
        h = f"hit:{rid}"[:96]
        counts[h] = counts.get(h, 0) + 1


def flush_stats(db: Session, now: Any) -> None:  # noqa: ANN401 - datetime
    stats = db.info.pop("tp_rule_stats", None)
    if not stats:
        return
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    from triagepilot_api.db.models import DetectionStatRow

    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    bucket = now.replace(minute=0, second=0, microsecond=0)
    for tenant_id, counts in stats.items():
        for key, n in counts.items():
            stmt = insert(DetectionStatRow).values(tenant_id=tenant_id, key=key, bucket=bucket, count=n, updated_at=now)
            db.execute(stmt.on_conflict_do_update(index_elements=["tenant_id", "key", "bucket"], set_={"count": DetectionStatRow.count + n, "updated_at": now}))


def runtime_info(db: Session, tenant_id: str, rows: list[DetectionRuleRow], now: Any, threshold: float) -> dict[str, dict[str, Any]]:  # noqa: ANN401
    """For each rule row: is it really running (active | not_loaded | inactive), and its trailing 24 h hits, evaluated events, hit rate, last hit and the noisy flag."""
    from datetime import timedelta

    from triagepilot_api.db.models import DetectionStatRow

    rs = ruleset(db, tenant_id)
    since = now - timedelta(hours=STATS_WINDOW_H)
    seen: dict[str, int] = {}
    hits: dict[str, int] = {}
    last: dict[str, Any] = {}
    for key, total, newest in db.execute(select(DetectionStatRow.key, func.sum(DetectionStatRow.count), func.max(DetectionStatRow.updated_at)).where(
            DetectionStatRow.tenant_id == tenant_id, DetectionStatRow.bucket >= since.replace(minute=0, second=0, microsecond=0)).group_by(DetectionStatRow.key)):
        if key.startswith("seen:"):
            seen[key[5:]] = int(total)
        elif key.startswith("hit:"):
            hits[key[4:]] = int(total)
            last[key[4:]] = newest
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        info: dict[str, Any] = {"status": "inactive", "reason": None, "hits_24h": 0, "evaluated_24h": 0, "hit_rate_24h": None, "last_hit_at": None, "noisy": False, "noisy_threshold": threshold}
        if row.status == "production":
            rule = rs.rules.get(row.id)
            if rule is None:
                info.update(status="not_loaded", reason=rs.skipped.get(row.id) or "the runtime has not loaded this rule")
            else:
                evaluated = sum(seen.values()) if rule.event_types is None else sum(seen.get(t, 0) for t in rule.event_types)
                h = hits.get(row.id, 0)
                rate = (h / evaluated) if evaluated else None
                info.update(status="active", hits_24h=h, evaluated_24h=evaluated, hit_rate_24h=None if rate is None else round(rate, 4), last_hit_at=last.get(row.id),
                            noisy=bool(rate is not None and evaluated >= MIN_EVALUATED and rate > threshold))
        elif row.status == "disabled":
            d = getattr(row, "disabled", None) or {}
            info["reason"] = f"disabled by {d.get('by', 'a manager')}: {d.get('reason', 'no reason recorded')}"[:300]
        out[row.id] = info
    return out


def forget(tenant_id: str | None = None) -> None:
    """Drop cached rule sets (tests; a promotion is picked up by the signature check without this)."""
    with _lock:
        if tenant_id is None:
            _cache.clear()
        else:
            _cache.pop(tenant_id, None)


# Speed switches (on). ``evaluate(..., cache=False, prefilter=False)`` is the reference path the equivalence test compares against: every candidate rule's predicate, no shared
# field cache, no required-literal check. Both paths return the same rules in the same order.
FIELD_CACHE = True
PREFILTER = True


def evaluate(rs: RuleSet, ev: NormalizedEvent, *, cache: bool | None = None, prefilter: bool | None = None) -> list[ProdRule]:
    """The production rules that match this event. Detection events are never evaluated again (a rule cannot fire on another rule's finding).

    ``cache``: every mapped field is resolved once for the event and shared by all rules. ``prefilter``: a rule whose required literals are not all possible for this event is not
    run (it could not match); the result is identical either way. Both default to the module switches."""
    if ev.event_type == DETECTION_EVENT_TYPE or not rs.count:
        return []
    use_filter = PREFILTER if prefilter is None else prefilter
    view = sigma_engine.begin_event(ev) if (FIELD_CACHE if cache is None else cache) or use_filter else None
    hits: list[ProdRule] = []
    try:
        for rule in rs.candidates(ev.event_type):
            try:
                if use_filter and rule.required is not None and not rule.required(view):
                    continue
                if rule.predicate(ev):
                    hits.append(rule)
            except Exception as exc:  # noqa: BLE001 - one rule failing on one event never fails the ingest
                if (rule.id, rule.version) not in _warned and len(_warned) < 10_000:
                    _warned.add((rule.id, rule.version))
                    log.warning("production rule %s v%s raised %s on an event; skipped for it", rule.id, rule.version, type(exc).__name__)
    finally:
        if view is not None:
            sigma_engine.end_event()
    return hits


def _primary(entities: list[Entity]) -> Entity | None:
    for kind in ("host", "user", "ip"):
        for e in entities:
            if e.kind == kind:
                return e
    return entities[0] if entities else None


def rule_fingerprint(rule: ProdRule, ev: NormalizedEvent) -> Fingerprint:
    """One alert per (rule, primary entity): the same rule firing again on the same host increments that alert's occurrences. Tenant-scoped by the alert table's own unique key."""
    prim = _primary(ev.entities)
    key = "\x1f".join(("sigma", rule.sigma_id, prim.kind if prim else "-", (prim.value.lower() if prim else "-")))
    return Fingerprint(value="sg_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:37], basis="sigma_rule")


def detection_event(ev: NormalizedEvent, rule: ProdRule, event_id: str) -> NormalizedEvent:
    """The finding for one match: the rule's title and level, its ATT&CK ids, the matched event's entities and fields (so scoring, asset and intel context see what they always saw), and a
    ``sigma`` field that names the rule, its version, the runtime and the matched event."""
    fields = dict(ev.fields)
    fields["tp_rule_id"], fields["tp_rule_version"] = rule.id, rule.version  # read by the risk policy as corroboration (a rule of this tenant fired)
    fields["sigma"] = {"rule_id": rule.id, "sigma_id": rule.sigma_id, "rule_version": rule.version, "level": rule.level, "runtime_version": RUNTIME_VERSION, "rule_author": rule.author or None, "rule_license": rule.license or None,
                       "matched_event_id": ev.id, "matched_event_type": ev.event_type}
    return NormalizedEvent(
        id=event_id, tenant_id=ev.tenant_id, raw_event_id=ev.raw_event_id, source=ev.source, source_event_id=None, event_time=ev.event_time, event_type=DETECTION_EVENT_TYPE,
        ocsf_class_uid=DETECTION_OCSF_CLASS, severity_native=rule.level, title=rule.title, entities=list(ev.entities), fields=fields, extensions={},
        attack_techniques=list(rule.techniques), parser_version=f"{ev.parser_version}+{RUNTIME_VERSION}",
    )


def detection_meta(rule: ProdRule) -> dict[str, Any]:
    return {"kind": "sigma", "rule_id": rule.id, "sigma_id": rule.sigma_id, "rule_version": rule.version, "level": rule.level, "runtime_version": RUNTIME_VERSION,
            "rule_author": rule.author or None, "rule_license": rule.license or None}
