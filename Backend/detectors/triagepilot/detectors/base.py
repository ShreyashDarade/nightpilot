"""The detector contract: what a detector is, what it returns, and the tenant-scoped state it may keep.

A DETECTOR is deterministic, explainable behaviour logic over NORMALIZED events (``triagepilot_schemas.NormalizedEvent``): no model, no randomness, no wall clock.

    detector.evaluate(event, state, config) -> list[Finding]

* PURE given (event, state, config): the same events in the same order with the same config give the same findings, today or in a year. ``config`` is the tenant's merged settings (the detector's
  ``default_config`` plus the tenant's overrides); a detector instance is shared by every tenant and holds no configuration of its own.
* ``state`` is a ``StateStore`` already BOUND to (tenant, detector id) and to the event's time: ``now`` is the event's own timestamp, never the clock, so replays of old captures work and TTLs are
  measured in event time. A detector cannot read another tenant's or another detector's state: the binding is done by the caller.
* CHEAP on events it does not care about: check ``event.event_type`` first and return ``[]``. ``event_types`` (a frozenset, or None for "all") lets the caller skip a detector outright.

A ``Finding`` says what was seen (the evidence event ids), which threshold fired and by how much, who it is about (``entity``: a host, user, agent or repository), how severe it is, which ATT&CK
techniques it maps to, and a plain-English explanation an analyst can read without opening a rule. ``fingerprint_key`` is stable per (detector, entity, behaviour); the API hashes it with the detector
id so a repeat of the same behaviour updates the same alert instead of opening a new one (``Finding.fingerprint(tenant_id)`` is the same kind of hash, for callers without the API).

STATE STORE (bound; the API implements it on the ``detector_state`` table, ``InMemoryStateBackend`` here has the same semantics):

    get(key) -> Any | None                      a read-only view of the JSON value (dicts are read-only mappings, lists are tuples), or None if absent or expired
    set(key, value, ttl_s=None)                 store a JSON value; ttl_s counts from ``now`` (the event time), and a key never expires earlier than a newer event already made it (a late event cannot shorten it)
    incr(key, by=1, ttl_s=None) -> int          add to a number (a missing or expired key starts at 0), return the new value
    append(key, item, max_len, ttl_s=None) -> list   append a JSON item, keep only the newest ``max_len`` BY EVENT TIME (the oldest ``t`` is dropped, so a late event never evicts newer ones; state never grows without bound), return the resulting items in arrival order as a READ-ONLY tuple of read-only mappings (state is handed out without copying; a detector that needs to change something builds its own copy)

Every ``append``ed item should carry its own event time (the helper ``stamp`` does: ``{"t": epoch_seconds, "id": event_id, ...}``) so a detector can compute windows with ``window(items, now_ts, window_s)``.
Events normally arrive in non-decreasing event time per key; a late event is appended in arrival order and windows are always anchored at the event being evaluated.
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from triagepilot_schemas import NormalizedEvent

Category = Literal["intrusion", "implant", "supply_chain", "ai_agent"]
Severity = Literal["informational", "low", "medium", "high", "critical"]
ProofState = Literal["proven_real_data", "not_yet_proven"]
CATEGORIES: tuple[str, ...] = ("intrusion", "implant", "supply_chain", "ai_agent")
SEVERITIES: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")
ENTITY_KINDS: tuple[str, ...] = ("host", "user", "agent", "repository")  # what a finding may be ABOUT (the API contract); other entities go in ``related``


# ------------------------------------------------------------------------------------------------ what a detector needs to see
@dataclass(frozen=True)
class RequiredSource:
    """A kind of telemetry a detector cannot work without. ``event_types`` are the normalized ``event_type`` values that carry it, so the API can tell whether a tenant's connectors deliver it."""

    name: str  # stable id, e.g. "windows_process_creation"
    description: str  # plain English, for the console
    event_types: tuple[str, ...]  # normalized event_type values


SRC_PROCESS = RequiredSource("windows_process_creation", "Process creation (Sysmon 1 or Windows Security 4688)", ("process_start",))
SRC_NETWORK = RequiredSource("windows_network_connection", "Outbound network connections (Sysmon 3)", ("network_conn",))
SRC_PROCESS_ACCESS = RequiredSource("windows_process_access", "One process opening another (Sysmon 10)", ("process_access",))
SRC_PIPES = RequiredSource("windows_named_pipes", "Named pipes created or connected (Sysmon 17/18)", ("pipe_created",))
SRC_REGISTRY = RequiredSource("windows_registry", "Registry changes (Sysmon 12/13/14)", ("registry_set", "registry_change"))
SRC_FILES = RequiredSource("windows_file_creation", "File creation (Sysmon 11)", ("file_create",))
SRC_IMAGE_LOAD = RequiredSource("windows_image_load", "Modules loaded into a process (Sysmon 7)", ("image_load",))
SRC_AGENT = RequiredSource("ai_agent_telemetry", "Actions reported by an AI agent or its platform: the agent identity, the action, the target", ("agent_action", "decoy_tripped", "process_start", "network_conn"))


# ------------------------------------------------------------------------------------------------ what a detector returns
class EntityRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    kind: str  # host | user | agent | repository, and for related entities also process | ip | domain | file_hash ...
    value: str = Field(min_length=1)


class Threshold(BaseModel):
    """The threshold that fired: its name, the configured limit, what was observed, and the unit. A detector that fires on a single fact (a decoy was touched) uses ``name="presence"``, limit 1, observed 1."""

    name: str
    limit: float | int | str
    observed: float | int | str
    unit: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detector_id: str
    detector_version: str
    category: Category
    severity: Severity
    title: str
    explanation: str = Field(min_length=20)  # plain English: what happened, why it matters, which threshold
    entity: EntityRef  # who/what the finding is about: host | user | agent | repository
    related: list[EntityRef] = Field(default_factory=list)  # other entities involved (a process, a destination ip, the user on a host finding)
    evidence_event_ids: list[str] = Field(min_length=1)  # a finding with no evidence is not allowed
    threshold: Threshold
    attack_ids: list[str] = Field(default_factory=list)  # current ATT&CK ids
    first_seen: datetime
    last_seen: datetime
    fingerprint_key: str = ""  # stable per (detector, entity, behaviour): a destination, a pipe name, a persistence path
    details: dict[str, Any] = Field(default_factory=dict)  # small JSON-safe facts for the console (commands seen, intervals, hosts)

    @field_validator("title", "explanation")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v

    @field_validator("entity")
    @classmethod
    def _entity_kind(cls, v: EntityRef) -> EntityRef:
        if v.kind not in ENTITY_KINDS:
            raise ValueError(f"entity kind must be one of {ENTITY_KINDS}, not {v.kind!r} (put other entities in `related`)")
        return v

    def fingerprint(self, tenant_id: str) -> str:
        """One alert per (detector, entity, behaviour) in a tenant. The tenant id is passed in (a finding does not carry it: the API binds it)."""
        basis = "\x1f".join(("detector", tenant_id, self.detector_id, self.entity.kind, self.entity.value.lower(), self.fingerprint_key.lower()))
        return "dt_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:37]


# ------------------------------------------------------------------------------------------------ state
@runtime_checkable
class StateStore(Protocol):
    """State bound to one (tenant, detector) and to the current event time. See the module docstring for the semantics."""

    def get(self, key: str) -> Any | None: ...  # noqa: ANN401

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None: ...  # noqa: ANN401

    def incr(self, key: str, by: int = 1, ttl_s: int | None = None) -> int: ...

    def append(self, key: str, item: Any, max_len: int, ttl_s: int | None = None) -> Sequence[Any]: ...  # noqa: ANN401


def thaw(v: Any) -> Any:  # noqa: ANN401
    """A plain, mutable copy (dict / list) of a JSON value or of a frozen view of one: what the database stores."""
    if isinstance(v, Mapping):
        return {k: thaw(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [thaw(x) for x in v]
    return v


def freeze(v: Any) -> Any:  # noqa: ANN401
    """A read-only view of a JSON value: dicts become ``MappingProxyType`` over a private copy, lists become tuples, scalars are returned as they are. Built once when a value is written, so reading state
    copies nothing and a detector cannot change what the store holds."""
    if isinstance(v, Mapping):
        return MappingProxyType({k: freeze(x) for k, x in v.items()})
    if isinstance(v, (list, tuple)):
        return tuple(freeze(x) for x in v)
    return v


def expiry_at(now: datetime, ttl_s: int | None, old: datetime | None = None) -> datetime | None:
    """Expiry of a state key written at event time ``now``: ``now + ttl_s``, but never earlier than the expiry a newer event already gave it (a late event must not shorten a key's life); no ttl keeps ``old``."""
    if ttl_s is None:
        return old
    new = now + timedelta(seconds=ttl_s)
    return new if old is None or new >= old else old


def trim_drop(items: Sequence[Any], max_len: int) -> list[int]:
    """Indexes to drop so ``max_len`` items remain: the OLDEST BY EVENT TIME (``item["t"]``; ties drop the earlier arrival), so a late, older event can never evict newer ones. Items without a numeric ``t``
    fall back to dropping the oldest arrivals. In-order streams drop the first item, exactly as a plain bound would."""
    extra = len(items) - max_len
    if extra <= 0:
        return []
    try:
        ts = [i["t"] for i in items]
        if extra == 1:
            return [ts.index(min(ts))]
        return sorted(sorted(range(len(items)), key=lambda i: (ts[i], i))[:extra])
    except (TypeError, KeyError):
        return list(range(extra))


def trim_oldest(items: list[Any], max_len: int) -> list[Any]:
    """``items`` without the indexes ``trim_drop`` names; surviving items keep their arrival order."""
    drop = set(trim_drop(items, max_len))
    return [x for i, x in enumerate(items) if i not in drop] if drop else items


class InMemoryStateBackend:
    """The reference implementation of the state semantics (the API backs the same interface with Postgres). Thread-safe, bounded (``append`` keeps max_len), deterministic (nothing reads a clock). Values are
    stored FROZEN (read-only views) so ``get`` and ``append`` hand them out without copying."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.data: dict[tuple[str, str, str], tuple[Any, datetime | None]] = {}

    def bind(self, tenant_id: str, detector_id: str, now: datetime) -> StateStore:
        return _BoundState(self, tenant_id, detector_id, now)

    def forget_tenant(self, tenant_id: str) -> None:
        with self.lock:
            for k in [k for k in self.data if k[0] == tenant_id]:
                del self.data[k]

    def size(self) -> int:
        return len(self.data)


class _BoundState:
    def __init__(self, backend: InMemoryStateBackend, tenant_id: str, detector_id: str, now: datetime) -> None:
        self._b, self._scope, self._now = backend, (tenant_id, detector_id), now

    def _slot(self, key: str) -> tuple[Any, datetime | None] | None:
        hit = self._b.data.get((*self._scope, key))
        if hit is not None and hit[1] is not None and hit[1] <= self._now:
            del self._b.data[(*self._scope, key)]
            return None
        return hit

    def _expiry(self, ttl_s: int | None, old: datetime | None = None) -> datetime | None:
        return expiry_at(self._now, ttl_s, old)

    def get(self, key: str) -> Any | None:  # noqa: ANN401
        with self._b.lock:
            hit = self._slot(key)
            return hit[0] if hit is not None else None

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:  # noqa: ANN401
        with self._b.lock:
            hit = self._slot(key)
            self._b.data[(*self._scope, key)] = (freeze(value), self._expiry(ttl_s, hit[1] if hit is not None and ttl_s is not None else None))

    def incr(self, key: str, by: int = 1, ttl_s: int | None = None) -> int:
        with self._b.lock:
            hit = self._slot(key)
            n = (int(hit[0]) if hit is not None else 0) + by
            self._b.data[(*self._scope, key)] = (n, self._expiry(ttl_s, hit[1] if hit is not None else None))
            return n

    def append(self, key: str, item: Any, max_len: int, ttl_s: int | None = None) -> Sequence[Any]:  # noqa: ANN401
        with self._b.lock:
            hit = self._slot(key)
            items = [*hit[0], freeze(item)] if hit is not None else [freeze(item)]
            drop = trim_drop(items, max_len)
            if drop:
                gone = set(drop)
                items = [x for i, x in enumerate(items) if i not in gone]
            out = tuple(items)
            self._b.data[(*self._scope, key)] = (out, self._expiry(ttl_s, hit[1] if hit is not None else None))
            return out


# ------------------------------------------------------------------------------------------------ helpers detectors share
def epoch(event: NormalizedEvent) -> float:
    return event.event_time.timestamp()


def stamp(event: NormalizedEvent, **data: Any) -> dict[str, Any]:  # noqa: ANN401
    """A state item for ``append``: the event's time and id plus the facts the detector will need later."""
    return {"t": epoch(event), "id": event.id, **data}


def window(items: Iterable[Mapping[str, Any]], now_ts: float, window_s: float) -> list[Mapping[str, Any]]:
    """The items whose ``t`` lies in (now - window_s, now], in stored order. The items are returned as they are (state items are read-only views; nothing is copied)."""
    lo = now_ts - window_s
    return [i for i in items if lo < i["t"] <= now_ts]


def field_of(event: NormalizedEvent, *names: str) -> Any:  # noqa: ANN401
    """The first of ``names`` present in the event's fields (names as the normalizers write them: ``process_name``, ``command_line``, ``parent_process``, ``dest_ip``...); None if none is."""
    for n in names:
        v = event.fields.get(n)
        if v not in (None, ""):
            return v
    return None


def entity_values(event: NormalizedEvent, kind: str) -> list[str]:
    return [e.value for e in event.entities if e.kind == kind]


def host_of(event: NormalizedEvent) -> str | None:
    h = entity_values(event, "host")
    return h[0] if h else None


def user_of(event: NormalizedEvent) -> str | None:
    u = entity_values(event, "user")
    if u:
        return u[0]
    v = field_of(event, "user")
    return str(v) if v else None


def norm_path(path: Any) -> str:  # noqa: ANN401
    """Lower-case path with single backslashes (Wazuh-decoded paths may carry doubled ones)."""
    return str(path or "").replace("\\\\", "\\").replace("/", "\\").strip().lower()


def basename(path: Any) -> str:  # noqa: ANN401
    """The file name of a Windows or POSIX path, lower-cased."""
    return norm_path(path).rsplit("\\", 1)[-1]


# ------------------------------------------------------------------------------------------------ the detector
class Detector:
    """Base class for every detector. A subclass sets the class attributes and implements ``evaluate``; it holds NO per-tenant state and NO configuration (both arrive as arguments).

    Class attributes the API and console read: ``id`` ("<category>.<name>"), ``category``, ``title``, ``description`` (plain English), ``version`` (bump on any logic change: it is stamped on every
    finding), ``attack_ids``, ``required_sources``, ``event_types`` (None = every event), ``default_config`` (all tunables with defaults, including ``enabled``), ``config_schema`` (JSON Schema for
    those tunables) and ``proof_state`` / ``proof_note`` (what the console shows as proof: ``proven_real_data`` only when the detector has a recorded true positive on a real capture AND a measured
    false-positive count on real benign data; otherwise ``not_yet_proven`` with the note saying what is missing).
    """

    id: str = ""
    category: Category = "intrusion"
    title: str = ""
    description: str = ""
    version: str = "1.0.0"
    attack_ids: tuple[str, ...] = ()
    required_sources: tuple[RequiredSource, ...] = ()
    event_types: frozenset[str] | None = None
    default_config: Mapping[str, Any] = {"enabled": True}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {"enabled": {"type": "boolean"}}}
    proof_state: ProofState = "not_yet_proven"
    proof_note: str = "Active; no real-data proof recorded yet."

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError

    def finding(self, *, severity: Severity, title: str, entity: EntityRef, evidence: list[str], threshold: Threshold, explanation: str, first_seen: datetime, last_seen: datetime,
                fingerprint_key: str = "", related: list[EntityRef] | None = None, details: dict[str, Any] | None = None, attack_ids: Iterable[str] | None = None) -> Finding:
        """Build a finding with this detector's identity filled in."""
        return Finding(detector_id=self.id, detector_version=self.version, category=self.category, severity=severity, title=title, entity=entity, related=related or [],
                       evidence_event_ids=list(dict.fromkeys(evidence)), threshold=threshold, explanation=explanation, attack_ids=list(attack_ids if attack_ids is not None else self.attack_ids),
                       first_seen=first_seen, last_seen=last_seen, fingerprint_key=fingerprint_key, details=details or {})


def run_detectors(detectors: Iterable[Detector], event: NormalizedEvent, backend: InMemoryStateBackend, configs: Mapping[str, Mapping[str, Any]] | None = None) -> list[Finding]:
    """Feed one event to every detector in a fixed order (by id), each with its own bound state and merged config; skip a detector whose ``enabled`` is false or whose event types cannot match.
    The reference runner for tests and proofs: the API does the same with its own state store. A detector that raises is a defect in that detector: the exception propagates."""
    configs = configs or {}
    out: list[Finding] = []
    for d in sorted(detectors, key=lambda x: x.id):
        cfg = {**d.default_config, **configs.get(d.id, {})}
        if not cfg.get("enabled", True):
            continue
        if d.event_types is not None and event.event_type not in d.event_types:
            continue
        out.extend(d.evaluate(event, backend.bind(event.tenant_id, d.id, event.event_time), cfg))
    return out
