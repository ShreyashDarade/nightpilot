"""MITRE ATT&CK Enterprise techniques, read from the real STIX bundle fetched from mitre/cti (``data/datasets/mitre-cti``).

Nothing is bundled or paraphrased here: ids, names and tactics are the bundle's own, and the summary is the first sentence(s) of the
technique's own description with the citation markers removed. Revoked and deprecated techniques are left out (the bundle keeps them
for history); everything else, sub-techniques included, is served. Which ATT&CK release the answer comes from is
``attack_source().label`` (e.g. ``mitre-cti@ATT&CK-v20.1``), taken from MANIFEST.json together with the download URL.

The bundle is 49 MB of JSON, so it is parsed on first use (about two seconds) and only the fields below are kept. If the dataset is
missing or does not match its recorded checksum, first use raises ``DatasetUnavailable``; there is no fallback list.

ATT&CK v19+ replaced the "defense-evasion" tactic with "stealth" and "defense-impairment"; this module serves the tactics the bundle
carries, and ``TACTICS`` is the matrix's own order.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass
from typing import Literal

from .datasets import Source, source, verified_file

ATTACK_SOURCE = "mitre-attack"
ATTACK_LICENSE = "MITRE ATT&CK terms of use (CC BY 4.0), https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
_BUNDLE = "enterprise-attack.json"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    summary: str

    @property
    def tactic(self) -> str:
        """Primary (first) tactic; kept for callers that expect a single tactic."""
        return self.tactics[0]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    @property
    def parent_id(self) -> str | None:
        return self.id.split(".")[0] if "." in self.id else None


_CITATION = re.compile(r"\(Citation: [^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_TAG = re.compile(r"</?code>")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z<])")
_SUMMARY_MAX = 320


def _summary(description: str) -> str:
    """First sentence(s) of the technique's own description, up to ~320 characters, without citation markers or markup."""
    text = _TAG.sub("", _MD_LINK.sub(r"\1", _CITATION.sub("", description or "")))
    text = " ".join(text.split())
    out = ""
    for sentence in _SENTENCE_END.split(text):
        if out and len(out) + len(sentence) + 1 > _SUMMARY_MAX:
            break
        out = f"{out} {sentence}".strip()
        if len(out) >= 120:
            break
    return out[:_SUMMARY_MAX] if len(out) > _SUMMARY_MAX else out


@dataclass(frozen=True)
class Resolution:
    """What a technique id means in the loaded ATT&CK release. ``status``: ``current`` (listed as is), ``revoked`` (replaced; ``current_id`` is the
    replacement, ``revoked_from`` the id that was asked for), ``deprecated`` (withdrawn with no replacement), ``unknown`` (not in this release)."""

    requested_id: str
    status: Literal["current", "revoked", "deprecated", "unknown"]
    current_id: str | None
    name: str | None
    tactics: tuple[str, ...]
    revoked_from: str | None

    def as_dict(self) -> dict[str, object]:
        d = asdict(self)
        d["tactics"] = list(self.tactics)
        return d


@dataclass(frozen=True)
class _Catalog:
    source: Source
    techniques: dict[str, Technique]
    tactics: tuple[str, ...]
    replaced_by: dict[str, str]  # revoked technique id -> the id of its `revoked-by` target, exactly as the STIX relationships say
    deprecated: frozenset[str]  # ids withdrawn without a replacement


_catalog: _Catalog | None = None
_lock = threading.Lock()


def _load() -> _Catalog:
    global _catalog
    with _lock:
        if _catalog is not None:
            return _catalog
        src = source("mitre-cti")
        with verified_file(src, _BUNDLE).open("rb") as f:
            objects = json.load(f)["objects"]
        by_id = {o["id"]: o for o in objects if o.get("type") in ("x-mitre-tactic", "x-mitre-matrix")}
        matrix = next(o for o in by_id.values() if o["type"] == "x-mitre-matrix")
        tactics = tuple(by_id[r]["x_mitre_shortname"] for r in matrix["tactic_refs"])
        techniques: dict[str, Technique] = {}
        ext_of: dict[str, str] = {}  # STIX id -> ATT&CK id, for every attack-pattern including revoked ones
        for o in objects:
            if o.get("type") == "attack-pattern":
                e = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
                if e is not None:
                    ext_of[o["id"]] = e["external_id"]
        replaced_by = {
            ext_of[r["source_ref"]]: ext_of[r["target_ref"]]
            for r in objects
            if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by" and r.get("source_ref") in ext_of and r.get("target_ref") in ext_of
        }
        deprecated: set[str] = set()
        for o in objects:
            if o.get("type") != "attack-pattern":
                continue
            if o.get("x_mitre_deprecated") and not o.get("revoked") and o["id"] in ext_of:
                deprecated.add(ext_of[o["id"]])
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
            if ext is None:
                continue
            phases = tuple(p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack")
            techniques[ext["external_id"]] = Technique(ext["external_id"], o["name"], phases, _summary(o.get("description", "")))
        if not techniques:
            raise RuntimeError(f"{_BUNDLE} contains no ATT&CK techniques")
        _catalog = _Catalog(src, techniques, tactics, replaced_by, frozenset(deprecated))
        return _catalog


def attack_source() -> Source:
    """The mitre-cti source (URL, version, fetch time) the catalog was read from."""
    return _load().source


class _Techniques(Mapping[str, Technique]):
    """``TECHNIQUES``: a read-only mapping technique id -> Technique that loads the real bundle on first access."""

    def __getitem__(self, key: str) -> Technique:
        return _load().techniques[key]

    def __iter__(self) -> Iterator[str]:
        return iter(_load().techniques)

    def __len__(self) -> int:
        return len(_load().techniques)


TECHNIQUES: Mapping[str, Technique] = _Techniques()


def tactics() -> tuple[str, ...]:
    """The matrix's tactics in kill-chain order (``reconnaissance`` ... ``impact``)."""
    return _load().tactics


def __getattr__(name: str):  # module-level lazy constants, so importing the package never touches the dataset
    if name == "TACTICS":
        return tactics()
    if name == "ATTACK_VERSION":
        return attack_source().version
    raise AttributeError(name)


def resolve(technique_id: str) -> Resolution:
    """Map any technique id a SIEM, Wazuh rule or Sigma tag may carry onto the loaded ATT&CK release.

    A revoked id follows the bundle's own ``revoked-by`` relationships (through any chain) to the current technique, so ``T1562.001`` resolves to
    ``T1685`` with ``revoked_from="T1562.001"``. There is no hand-kept table: everything comes from the STIX bundle."""
    tid = (technique_id or "").strip().upper()
    c = _load()
    if tid in c.techniques:
        t = c.techniques[tid]
        return Resolution(tid, "current", t.id, t.name, t.tactics, None)
    seen = {tid}
    cur = tid
    while cur in c.replaced_by and c.replaced_by[cur] not in seen:
        cur = c.replaced_by[cur]
        seen.add(cur)
        if cur in c.techniques:
            t = c.techniques[cur]
            return Resolution(tid, "revoked", t.id, t.name, t.tactics, tid)
    if tid in c.deprecated or tid in c.replaced_by:
        return Resolution(tid, "deprecated", None, None, (), tid)
    return Resolution(tid, "unknown", None, None, (), None)


_revoked_index: dict[str, tuple[str, ...]] | None = None


def _revoked_by_current() -> dict[str, tuple[str, ...]]:
    """current technique id -> every revoked id that resolves to it, built once from the same ``revoked-by`` data as ``resolve``."""
    global _revoked_index
    with _lock:
        if _revoked_index is not None:
            return _revoked_index
    c = _load()
    grouped: dict[str, list[str]] = {}
    for old in c.replaced_by:
        r = resolve(old)
        if r.status == "revoked" and r.current_id:
            grouped.setdefault(r.current_id, []).append(old)
    index = {cur: tuple(sorted(olds)) for cur, olds in grouped.items()}
    with _lock:
        _revoked_index = index
    return index


def revoked_ids_for(current_id: str) -> tuple[str, ...]:
    """Every revoked ATT&CK id that now resolves to ``current_id`` (through any chain of ``revoked-by`` relationships), sorted; empty when none, or when the id
    is not a current technique. ``revoked_ids_for("T1685.005")`` is ``("T1070.001",)``: the ids an older rule, alert or report may still carry for it."""
    return _revoked_by_current().get((current_id or "").strip().upper(), ())


def aliases(technique_id: str) -> tuple[str, ...]:
    """Every id the same technique goes by in the loaded release: the current id first, then the revoked ids that resolve to it. Any member of the set gives the
    same answer, so a filter can match on ``aliases(x)`` whichever generation of ATT&CK the data was written against. A deprecated or unknown id is its own only alias."""
    tid = (technique_id or "").strip().upper()
    r = resolve(tid)
    if r.status in ("current", "revoked") and r.current_id:
        return (r.current_id, *revoked_ids_for(r.current_id))
    return (tid,)


def tactics_of(technique_id: str) -> tuple[str, ...]:
    """Tactics for a technique id. A revoked id uses its replacement's tactics (see ``resolve``); a sub-technique the catalog does not list falls
    back to its parent's."""
    r = resolve(technique_id)
    if r.current_id:
        return r.tactics
    parent = resolve(technique_id.split(".")[0])
    return parent.tactics if parent.current_id else ()
