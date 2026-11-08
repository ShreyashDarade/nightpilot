"""IntelProvider implementations.

OfflineIntelProvider answers only from the real open-source datasets fetched into ``data/datasets`` (CISA KEV and MITRE ATT&CK): no
network at lookup time, so no customer telemetry can leave the deployment (spec 10.3). It holds no samples and no invented indicators:
an indicator no feed lists gets no observations (verdict ``no_intel``). If a dataset is missing or fails its checksum the constructor
raises ``DatasetUnavailable``. Any future online provider must sit behind an explicit tenant policy gate; none ships in Phase 1.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable

from triagepilot_schemas import IntelObservation
from triagepilot_schemas.protocols import IntelProvider

from .attack_data import ATTACK_LICENSE, ATTACK_SOURCE, TECHNIQUES, Technique, attack_source
from .kev import KEV_SOURCE, kev_observations, kev_source

_TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.I)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def normalize_indicator(raw: str) -> str:
    """Lowercase, trim, and undo common defanging (hxxp, [.], (.)). CVE and technique IDs uppercase; a host name's trailing root dot is dropped."""
    s = (raw or "").strip()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    if _TECH_RE.match(s) or _CVE_RE.match(s):
        return s.upper()
    s = s.lower()
    if s.endswith(".") and len(s) > 1 and "/" not in s and ":" not in s:  # DNS logs carry the root label ("host.example.com."): same name
        s = s.rstrip(".")
    return s


def technique_info(technique_id: str) -> Technique | None:
    return TECHNIQUES.get(normalize_indicator(technique_id))


def technique_card(technique_id: str) -> dict[str, object] | None:
    """Display fields for /v1/intel/techniques (the backend adds this tenant's alert counts)."""
    t = technique_info(technique_id)
    if t is None:
        return None
    return {"technique": t.id, "name": t.name, "tactics": list(t.tactics), "description": t.summary, "url": t.url}


class OfflineIntelProvider:
    """CISA KEV observations plus the MITRE ATT&CK technique reference, both read from the fetched real datasets."""

    def __init__(self) -> None:
        self._by_indicator: dict[str, list[IntelObservation]] = {}
        for o in kev_observations():
            self._by_indicator.setdefault(normalize_indicator(o.indicator), []).append(o)
        TECHNIQUES.get("T1059")  # load (and checksum-verify) the ATT&CK bundle now, so a missing dataset fails at construction

    @property
    def sources(self) -> list[str]:
        """Every source this provider answers from (what `sources_checked` reports)."""
        return sorted({KEV_SOURCE, ATTACK_SOURCE})

    @property
    def provenance(self) -> list[dict[str, str]]:
        """Where each source's data came from: upstream URL, release/catalog version and fetch time, as recorded in MANIFEST.json."""
        out = []
        for name, src in ((KEV_SOURCE, kev_source()), (ATTACK_SOURCE, attack_source())):
            out.append({"source": name, "dataset": src.name, "version": src.version, "url": src.urls[0], "fetched_at": src.fetched_at})
        return out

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
                    license_ref=f"{ATTACK_LICENSE}; {attack_source().version}",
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
