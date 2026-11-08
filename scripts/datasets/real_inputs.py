"""Real inputs for tests, evals and scripts: the open-source datasets in ``data/datasets``, read exactly as fetched.

This is the one reader tests use when a check needs input data. It reads; it never generates, samples, edits or fabricates. Every
accessor goes through MANIFEST.json (``scripts/datasets/datasets.py fetch`` wrote it), verifies the sha256 of the downloaded file, and
raises ``DatasetUnavailable`` with the reason if a source is missing, so a test fails loudly instead of running on nothing.

    from real_inputs import mordor_events, kev_entries, sigma_rules, attack_techniques, observed_indicators

    for ev in mordor_events("credential_access_host_rdp_interactive_taskmanager_lsass_dump", event_ids={10}, channel="Microsoft-Windows-Sysmon/Operational"):
        ...                                   # ev is the dataset's own JSON object, unchanged

Sources and what they give: ``otrf-mordor`` (Windows Security/Sysmon/PowerShell telemetry of real attack runs), ``evtx-attack-json``
(8 EVTX-ATTACK-SAMPLES files converted by ``evtx_to_json.py``; derived from the checksummed .evtx files, not in the manifest),
``otrf-mordor-atomic`` (the other 147 atomic Windows sets of the same commit: ``atomic_sets`` / ``atomic_events``), ``evtx-attack-all`` (all 278 .evtx
of EVTX-ATTACK-SAMPLES, converted to ``evtx-attack-all-json`` whose sha256 the manifest records under ``derived``: ``evtx_all_sets`` / ``evtx_all_events``),
``cisa-kev`` (exploited CVEs), ``sigma`` (SigmaHQ rules), ``mitre-cti`` (ATT&CK STIX). ``observed_indicators`` lists the IPs, domains and
hashes that actually appear in the Mordor events, for checks on indicator handling.

To push events into a running stack the way a SIEM would, use ``replay.py`` (Wazuh indexer, read by TriagePilot's own connector); this module
only supplies the data and its provenance.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from xml.etree import ElementTree as ET  # noqa: S405 - only used on the checksum-verified bruteforce-capture file

from triagepilot.enrichment.datasets import (
    DatasetUnavailable,
    Source,
    datasets_dir,
    manifest,
    source,
    verified_file,
)

__all__ = [
    "DatasetUnavailable", "Source", "atomic_events", "atomic_pcap_sets", "atomic_sets", "attack_objects", "attack_techniques", "bruteforce_events", "compound_events",
    "compound_sets", "datasets_dir", "evtx_all_events", "evtx_all_sets", "evtx_events", "evtx_sets", "kev_entries", "manifest",
    "mordor_events", "mordor_sets", "observed_indicators", "provenance", "sigma_rule_paths", "sigma_rules", "source",
]

_MORDOR_PREFIX = "datasets_atomic_windows_"


def provenance(name: str) -> dict[str, str]:
    """Where a source came from, as the manifest records it: URL(s), upstream version, fetch time."""
    s = source(name)
    return {"dataset": name, "version": s.version, "urls": list(s.urls), "fetched_at": s.fetched_at}


# --------------------------------------------------------------------------------------------------- OTRF Mordor
def mordor_sets() -> dict[str, Path]:
    """Mordor set name -> its JSON-lines telemetry file. Sets whose archive holds no .json (pcap-only) are not listed; the archive itself is checksum-verified."""
    src = source("otrf-mordor")
    out: dict[str, Path] = {}
    for fname in sorted(src.files):
        if fname.endswith(".zip"):
            verified_file(src, fname)
            folder = src.directory / Path(fname).stem
            files = sorted(folder.glob("*.json")) if folder.is_dir() else []
            if files:
                out[Path(fname).stem.removeprefix(_MORDOR_PREFIX)] = files[0]
    if not out:
        raise DatasetUnavailable("otrf-mordor: no extracted .json telemetry on disk (re-run `datasets.py fetch --only otrf-mordor`)")
    return out


def _jsonl(path: Path) -> Iterator[dict]:
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue  # a truncated last line in the upstream file; skipped, not repaired
            if isinstance(d, dict):
                yield d


def _filtered(events: Iterable[dict], event_ids: set[int] | None, channel: str | None, limit: int | None) -> Iterator[dict]:
    n = 0
    for ev in events:
        if event_ids is not None and ev.get("EventID") not in event_ids:
            continue
        if channel is not None and (ev.get("Channel") or ev.get("channel")) != channel:
            continue
        yield ev
        n += 1
        if limit is not None and n >= limit:
            return


def mordor_events(name: str, *, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    sets = mordor_sets()
    if name not in sets:
        raise DatasetUnavailable(f"otrf-mordor has no telemetry set {name!r}; available: {sorted(sets)}")
    return _filtered(_jsonl(sets[name]), event_ids, channel, limit)


def compound_sets() -> dict[str, list[Path]]:
    """Multi-stage Mordor capture (``otrf-mordor-compound``: APT29 day 1/2, APT3 Empire, the GoldenSAML log families) -> its JSON-lines files.
    Each archive is checksum-verified. An archive the fetcher kept but did not extract (the manifest's ``not_extracted`` reason) is not listed."""
    src = source("otrf-mordor-compound")
    out: dict[str, list[Path]] = {}
    for fname in sorted(src.files):
        verified_file(src, fname)
        stem = fname[: -len(".tar.gz")] if fname.lower().endswith(".tar.gz") else Path(fname).stem
        folder = src.directory / stem
        files = sorted(folder.rglob("*.json")) if folder.is_dir() else []
        if files:
            out[stem] = files
    if not out:
        raise DatasetUnavailable("otrf-mordor-compound: no extracted .json telemetry on disk (run `datasets.py fetch --only otrf-mordor-compound`)")
    return out


def compound_events(name: str, *, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    sets = compound_sets()
    if name not in sets:
        raise DatasetUnavailable(f"otrf-mordor-compound has no telemetry set {name!r}; available: {sorted(sets)}")

    def _all() -> Iterator[dict]:
        for p in sets[name]:
            yield from _jsonl(p)

    return _filtered(_all(), event_ids, channel, limit)


# --------------------------------------------------------------------------------------------------- EVTX-ATTACK-SAMPLES
def evtx_sets() -> dict[str, Path]:
    src = source("evtx-attack")
    out: dict[str, Path] = {}
    for fname in sorted(src.files):
        verified_file(src, fname)
        j = datasets_dir() / "evtx-attack-json" / (Path(fname).stem + ".jsonl")
        if j.is_file():
            out[Path(fname).stem] = j
    if not out:
        raise DatasetUnavailable("evtx-attack-json: nothing converted (run `datasets.py evtx-to-json`)")
    return out


def evtx_events(name: str, *, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    sets = evtx_sets()
    if name not in sets:
        raise DatasetUnavailable(f"evtx-attack has no converted set {name!r}; available: {sorted(sets)}")
    return _filtered(_jsonl(sets[name]), event_ids, channel, limit)


# --------------------------------------------------------------------------------------------------- OTRF Security-Datasets: the other atomic Windows sets
def _atomic_folder(src: Source, fname: str) -> Path:
    return src.directory / src.files[fname].get("folder", Path(fname).stem)


def atomic_sets() -> dict[str, Path]:
    """Set name (the zip's short name, ``<stem>`` or ``<stem>__<folders>`` where the host and network capture share a stem) -> its JSON-lines telemetry file.
    Every archive is checksum-verified. Pcap-only sets (no .json: see ``atomic_pcap_sets``) and sets the fetcher did not extract (manifest ``not_extracted``)
    are not listed; macOS resource-fork files (``__MACOSX/._*.json``) are not telemetry and are ignored."""
    src = source("otrf-mordor-atomic")
    out: dict[str, Path] = {}
    for fname in sorted(src.files):
        verified_file(src, fname)
        folder = _atomic_folder(src, fname)
        files = sorted(p for p in folder.glob("*.json") if not p.name.startswith("._")) if folder.is_dir() else []
        if files:
            out[Path(fname).stem] = files[0]
    if not out:
        raise DatasetUnavailable("otrf-mordor-atomic: no extracted .json telemetry on disk (run `datasets.py fetch --only otrf-mordor-atomic`)")
    return out


def atomic_pcap_sets() -> dict[str, list[Path]]:
    """The sets whose archive holds network captures only (``.cap`` / ``.pcapng``, no JSON) -> their capture files."""
    src = source("otrf-mordor-atomic")
    with_json = set(atomic_sets())
    out: dict[str, list[Path]] = {}
    for fname in sorted(src.files):
        name = Path(fname).stem
        folder = _atomic_folder(src, fname)
        if name not in with_json and folder.is_dir():
            caps = sorted(p for p in folder.rglob("*") if p.is_file() and not p.name.startswith("._") and "__MACOSX" not in p.parts)
            if caps:
                out[name] = caps
    return out


def atomic_events(name: str, *, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    sets = atomic_sets()
    if name not in sets:
        raise DatasetUnavailable(f"otrf-mordor-atomic has no telemetry set {name!r}; available: {sorted(sets)}")
    return _filtered(_jsonl(sets[name]), event_ids, channel, limit)


# --------------------------------------------------------------------------------------------------- EVTX-ATTACK-SAMPLES, every file
def _evtx_all_derived() -> tuple[Source, Source]:
    """(the .evtx source, the converted-files view of its ``derived`` manifest record: same directory-and-sha256 check as any source)."""
    src = source("evtx-attack-all")
    derived = manifest().get("evtx-attack-all", {}).get("derived")
    if not derived or not derived.get("files"):
        raise DatasetUnavailable("evtx-attack-all-json: nothing converted/recorded (run scripts/datasets/evtx_to_json.py, see its docstring)")
    view = Source(name=derived["name"], directory=datasets_dir() / derived["name"], urls=src.urls, version=src.version, fetched_at=src.fetched_at,
                  files={f["file"]: f for f in derived["files"]})
    return src, view


def evtx_all_sets() -> dict[str, Path]:
    """.evtx name (without extension; folders joined by ``_``) -> its converted JSON-lines file. The .evtx and the converted file are both checksum-verified."""
    src, view = _evtx_all_derived()
    out: dict[str, Path] = {}
    for fname in sorted(src.files):
        verified_file(src, fname)
        j = Path(fname).stem + ".jsonl"
        if j in view.files:
            out[Path(fname).stem] = verified_file(view, j)
    if not out:
        raise DatasetUnavailable("evtx-attack-all-json: no converted file on disk")
    return out


def evtx_all_events(name: str, *, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    sets = evtx_all_sets()
    if name not in sets:
        raise DatasetUnavailable(f"evtx-attack-all has no converted set {name!r}; available: {sorted(sets)}")
    return _filtered(_jsonl(sets[name]), event_ids, channel, limit)


# --------------------------------------------------------------------------------------------------- Splunk attack_data password spray
_EVT = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def bruteforce_events(*, event_ids: set[int] | None = None, channel: str | None = None, limit: int | None = None) -> Iterator[dict]:
    """Events of the ``bruteforce-capture`` source (Splunk attack_data T1110.003 PurpleSharp NTLM spray: 4625/4776/4648/4624/...), in file order.

    The file is XML Windows events, one ``<Event>`` per record; each is flattened without changing a value: ``EventID`` (int), ``Channel``, ``Computer``,
    ``TimeCreated`` (the SystemTime string) plus every ``<Data Name=...>`` of EventData under its own name. The file's sha256 is verified first."""
    src = source("bruteforce-capture")
    text = verified_file(src, "windows-security.log").read_text(encoding="utf-8")

    def _all() -> Iterator[dict]:
        for m in re.finditer(r"<Event .*?</Event>", text, re.S):
            e = ET.fromstring(m.group(0))  # noqa: S314 - checksum-verified file pinned to one upstream commit; it holds no DTD or entity
            sysel = e.find(f"{_EVT}System")
            rec: dict = {"EventID": int(sysel.findtext(f"{_EVT}EventID")), "Channel": sysel.findtext(f"{_EVT}Channel"),
                         "Computer": sysel.findtext(f"{_EVT}Computer"), "TimeCreated": sysel.find(f"{_EVT}TimeCreated").get("SystemTime")}
            for d in e.iter(f"{_EVT}Data"):
                rec[d.get("Name")] = d.text or ""
            yield rec

    return _filtered(_all(), event_ids, channel, limit)


# --------------------------------------------------------------------------------------------------- CISA KEV
def kev_entries() -> list[dict]:
    """The catalog's vulnerability entries, unchanged."""
    src = source("cisa-kev")
    with verified_file(src, "known_exploited_vulnerabilities.json").open(encoding="utf-8") as f:
        return json.load(f)["vulnerabilities"]


# --------------------------------------------------------------------------------------------------- SigmaHQ
def sigma_rule_paths(*, under: str = "") -> list[Path]:
    """Rule files of the SigmaHQ release, optionally under a sub-folder such as ``rules/windows/process_creation``. The release zip is checksum-verified."""
    src = source("sigma")
    verified_file(src, "sigma_core.zip")
    base = src.directory / "rules" / under if under else src.directory / "rules"
    paths = sorted(base.rglob("*.yml"))
    if not paths:
        raise DatasetUnavailable(f"sigma: no rule files under {base}")
    return paths


def sigma_rules(*, under: str = "", limit: int | None = None) -> Iterator[tuple[Path, str]]:
    """(path, YAML text) for each rule, unchanged."""
    for p in sigma_rule_paths(under=under)[:limit]:
        yield p, p.read_text(encoding="utf-8")


# --------------------------------------------------------------------------------------------------- MITRE ATT&CK
def attack_objects(stix_type: str | None = None) -> list[dict]:
    """STIX objects from the ATT&CK Enterprise bundle (optionally one type, e.g. ``attack-pattern``), unchanged."""
    src = source("mitre-cti")
    with verified_file(src, "enterprise-attack.json").open(encoding="utf-8") as f:
        objs = json.load(f)["objects"]
    return [o for o in objs if stix_type is None or o.get("type") == stix_type]


def attack_techniques(*, include_revoked: bool = False) -> list[dict]:
    """``attack-pattern`` objects; revoked and deprecated ones are excluded unless asked for."""
    return [o for o in attack_objects("attack-pattern") if include_revoked or not (o.get("revoked") or o.get("x_mitre_deprecated"))]


# --------------------------------------------------------------------------------------------------- indicators that really occur in the telemetry
_SHA256 = re.compile(r"SHA256=([0-9A-Fa-f]{64})")
_MD5 = re.compile(r"MD5=([0-9A-Fa-f]{32})")


def observed_indicators(kind: str, *, set_names: Iterable[str] | None = None, limit: int = 50) -> list[str]:
    """Distinct indicator values that appear in the Mordor events, in first-seen order.

    kind: ``ip`` (Sysmon 3 DestinationIp/SourceIp), ``domain`` (Sysmon 22 QueryName), ``sha256`` / ``md5`` (the Sysmon ``Hashes`` field).
    Nothing is synthesised: each value is a field value copied from an event; the list is empty if the datasets hold none."""
    sets = mordor_sets()
    names = list(set_names) if set_names is not None else sorted(sets)
    seen: dict[str, None] = {}
    for name in names:
        for ev in mordor_events(name):
            vals: list[str] = []
            if kind == "ip":
                vals = [v for v in (ev.get("DestinationIp"), ev.get("SourceIp")) if v]
            elif kind == "domain" and ev.get("EventID") == 22:
                vals = [ev["QueryName"]] if ev.get("QueryName") else []
            elif kind in ("sha256", "md5") and ev.get("Hashes"):
                vals = (_SHA256 if kind == "sha256" else _MD5).findall(str(ev["Hashes"]))
            elif kind not in ("ip", "domain", "sha256", "md5"):
                raise ValueError(f"unknown indicator kind {kind!r}")
            for v in vals:
                seen.setdefault(v.lower() if kind != "ip" else v, None)
            if len(seen) >= limit:
                return list(seen)[:limit]
    return list(seen)
