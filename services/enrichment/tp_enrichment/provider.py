"""IntelProvider implementations.

OfflineIntelProvider answers only from bundled local data: no network, so no customer telemetry can
leave the deployment (spec 10.3). Any future online provider must sit behind an explicit tenant
policy gate; none ships in Phase 1.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable

from triagepilot_schemas import IntelObservation
from triagepilot_schemas.protocols import IntelProvider

from .attack_data import ATTACK_LICENSE, ATTACK_SOURCE, TECHNIQUES, Technique
from .sample_iocs import sample_observations

_TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.I)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def normalize_indicator(raw: str) -> str:
    """Lowercase, trim, and undo common defanging (hxxp, [.], (.)). CVE and technique IDs uppercase."""
    s = (raw or "").strip()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    if _TECH_RE.match(s) or _CVE_RE.match(s):
        return s.upper()
    return s.lower()


def technique_info(technique_id: str) -> Technique | None:
    return TECHNIQUES.get(normalize_indicator(technique_id))


def technique_card(technique_id: str) -> dict[str, object] | None:
    """Display fields for /v1/intel/techniques (the backend adds this tenant's alert counts)."""
    t = technique_info(technique_id)
    if t is None:
        return None
    return {"technique": t.id, "name": t.name, "tactics": list(t.tactics), "description": t.summary, "url": t.url}


class OfflineIntelProvider:
    """Bundled ATT&CK subset + synthetic sample IOCs. Optionally extended with caller-supplied observations."""

    def __init__(self, extra: Iterable[IntelObservation] = ()) -> None:
        self._by_indicator: dict[str, list[IntelObservation]] = {}
        for o in [*sample_observations(), *extra]:
            self._by_indicator.setdefault(normalize_indicator(o.indicator), []).append(o)

    @property
    def sources(self) -> list[str]:
        """Every source this provider answers from (what `sources_checked` reports)."""
        return sorted({o.source for obs in self._by_indicator.values() for o in obs} | {ATTACK_SOURCE})

    def lookup(self, indicator: str) -> list[IntelObservation]:
        key = normalize_indicator(indicator)
        out = [o.model_copy(deep=True) for o in self._by_indicator.get(key, [])]
        tech = TECHNIQUES.get(key)
        if tech is not None:
            # Reference context, not reputation: low confidence so it never reads as a malicious verdict.
            out.append(
                IntelObservation(
                    indicator=tech.id,
                    type="technique",
                    source=ATTACK_SOURCE,
                    confidence=0.5,
                    tlp="clear",
                    summary=f"{tech.name} ({', '.join(tech.tactics)}): {tech.summary}",
                    license_ref=ATTACK_LICENSE,
                )
            )
        return out


class CachedIntelProvider:
    """TTL + LRU cache in front of any provider (spec 14.2: cache with documented TTL)."""

    def __init__(
        self,
        inner: IntelProvider,
        *,
        ttl_s: float = 900.0,
        max_entries: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._inner = inner
        self._ttl = ttl_s
        self._max = max_entries
        self._clock = clock
        self._cache: OrderedDict[str, tuple[float, list[IntelObservation]]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    @property
    def sources(self) -> list[str]:
        return list(getattr(self._inner, "sources", []) or [])

    def lookup(self, indicator: str) -> list[IntelObservation]:
        return self.lookup_meta(indicator)[0]

    def lookup_meta(self, indicator: str) -> tuple[list[IntelObservation], bool]:
        """Observations plus whether they were served from the cache."""
        key = normalize_indicator(indicator)
        now = self._clock()
        with self._lock:
            hit = self._cache.get(key)
            if hit and now - hit[0] < self._ttl:
                self._cache.move_to_end(key)
                self.hits += 1
                return [o.model_copy(deep=True) for o in hit[1]], True
            self.misses += 1
        result = self._inner.lookup(indicator)
        with self._lock:
            self._cache[key] = (now, [o.model_copy(deep=True) for o in result])
            self._cache.move_to_end(key)
            while len(self._cache) > self._max:
                self._cache.popitem(last=False)
        return result, False

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


def default_provider() -> IntelProvider:
    return CachedIntelProvider(OfflineIntelProvider())
