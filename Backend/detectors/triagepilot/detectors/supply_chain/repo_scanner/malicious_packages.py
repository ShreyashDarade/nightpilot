"""Malicious-package lookup for the repository scanner, backed by the OpenSSF malicious-packages database (https://github.com/ossf/malicious-packages, OSV schema).

The database is pinned by commit in scripts/datasets/sources.lock.json (source `openssf-malicious-packages`, a zip of the whole repository, sha256-verified by
`datasets.py fetch --lock ... --only openssf-malicious-packages`). `build_index` reads that zip IN MEMORY, member by member (nothing is extracted, no package is ever downloaded or run;
only the OSV JSON metadata `osv/malicious/<ecosystem>/<package>/MAL-*.json` is parsed) and writes one compact, deterministic gzip JSON index. `MaliciousIndex.lookup` answers
"does the database list this package (at this version)?" and `findings_for` turns the answers into scanner findings.

Index format 1 (JSON, gzip with mtime 0, keys sorted, compact separators, so building twice gives identical bytes):

    {"format": 1, "version": "openssf-malicious-packages@<commit7>+index-<sha8>", "source": {"repo", "commit", "archive_sha256", "archive_bytes"}, "built": <advisories indexed>,
     "skipped": {"count": n, "reasons": {reason: n}}, "ecosystems": {name: package count},
     "packages": {ecosystem: {normalized_name: [[advisory_id, versions_or_null, modified], ...]}}}

`versions_or_null` is null when the record covers EVERY version (a range from introduced "0" that is never closed, which is how the database marks a package that is malicious as a
whole), otherwise a sorted list of strings: the record's explicit versions, plus one `range:<introduced>..<fixed>` (fixed excluded) or `range:<introduced>..=<last_affected>`
(included) string per bounded range (an unbounded one from a non-zero start is `range:<introduced>..`).

    python -m triagepilot.detectors.supply_chain.repo_scanner.malicious_packages build <archive.zip> <out.json.gz>
    python -m triagepilot.detectors.supply_chain.repo_scanner.malicious_packages info <index.json.gz>
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sys
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .findings import Dependency, ScanFinding, clip

INDEX_FORMAT = 1
SOURCE_REPO = "ossf/malicious-packages"
DATASET_NAME = "openssf-malicious-packages"
INDEX_FILE = "index.json.gz"
ADVISORY_URL = "https://osv.dev/vulnerability/{}"
_MEMBER = re.compile(r"^(?P<root>[^/]+)/osv/malicious/(?P<rest>.+/MAL-[^/]+\.json)$")
_COMMIT_DIR = re.compile(r"^malicious-packages-([0-9a-f]{40})$")
_PEP503 = re.compile(r"[-_.]+")

Match = Literal["exact", "range", "any_version", "possible"]


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------
# names and versions

def normalize_name(ecosystem: str, name: str) -> str:
    """The key a package is indexed and looked up under: PyPI per PEP 503; crates.io lowercase with `-` and `_` equivalent; Go exact (module paths are case-sensitive);
    npm, NuGet and every other ecosystem lowercase."""
    eco = ecosystem.casefold()
    name = name.strip()
    if eco == "pypi":
        return _PEP503.sub("-", name).lower()
    if eco == "crates.io":
        return name.lower().replace("_", "-")
    if eco == "go":
        return name
    return name.lower()


_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)$")


def _parse_version(v: str) -> tuple[int, ...] | None:
    """A release version as a tuple of integers without trailing zeros (so 1.0 == 1.0.0), or None when it is not a plain dotted-number version (pre-releases, tags, wildcards)."""
    m = _VERSION.match(v.strip())
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _in_range(spec: str, version: str) -> bool | None:
    """Is `version` inside the `range:` string? None when the two cannot be compared (a non-numeric version or bound)."""
    body = spec[len("range:"):]
    lo, _, hi = body.partition("..")
    inclusive = hi.startswith("=")
    hi = hi[1:] if inclusive else hi
    v = _parse_version(version)
    lo_t = _parse_version(lo)
    hi_t = _parse_version(hi) if hi else None
    if v is None or lo_t is None or (hi and hi_t is None):
        return None
    if v < lo_t:
        return False
    if hi_t is None:
        return True
    return v <= hi_t if inclusive else v < hi_t


def _same_version(a: str, b: str) -> bool:
    if a == b:
        return True
    pa, pb = _parse_version(a), _parse_version(b)
    return pa is not None and pa == pb


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------
# building the index

def _natural(advisory_id: str) -> tuple:
    return tuple(int(t) if t.isdigit() else t for t in re.split(r"(\d+)", advisory_id) if t != "")


def _ranges_to_strings(ranges: Any) -> tuple[bool, list[str]]:
    """(covers_all, range strings) for one affected entry's `ranges`. A range from introduced "0" that is never closed covers all versions; GIT ranges carry commits, not versions, and are ignored."""
    covers_all = False
    out: list[str] = []
    for rng in ranges or []:
        if not isinstance(rng, dict) or rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        start: str | None = None

        def close(end: str | None) -> None:
            nonlocal start, covers_all
            if start is None:
                return
            if end is None and start in ("0", "0.0.0"):
                covers_all = True
            else:
                out.append(f"range:{start}.." + (end or ""))
            start = None

        for ev in rng.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                close(None)  # an unclosed earlier start stays open-ended
                start = str(ev["introduced"])
            elif "fixed" in ev:
                close(str(ev["fixed"]))
            elif "last_affected" in ev:
                close("=" + str(ev["last_affected"]))
        close(None)
    return covers_all, out


def _record_entries(rec: dict) -> list[tuple[str, str, list[str] | None]]:
    """[(ecosystem, name, versions_or_null)] for every affected package of one OSV record; raises ValueError for a record that names no package."""
    affected = rec.get("affected")
    if not isinstance(affected, list) or not affected:
        raise ValueError("no affected[]")
    out: list[tuple[str, str, list[str] | None]] = []
    for a in affected:
        pkg = a.get("package") if isinstance(a, dict) else None
        if not isinstance(pkg, dict) or not isinstance(pkg.get("ecosystem"), str) or not isinstance(pkg.get("name"), str) or not pkg["ecosystem"] or not pkg["name"].strip():
            raise ValueError("affected[] without package.ecosystem and package.name")
        covers_all, ranges = _ranges_to_strings(a.get("ranges"))
        versions = [str(v) for v in a.get("versions") or [] if isinstance(v, (str, int, float))]
        if covers_all or (not versions and not ranges):
            vs: list[str] | None = None
        else:
            vs = sorted(set(versions) | set(ranges))
        out.append((pkg["ecosystem"], pkg["name"], vs))
    return out


def _merge(a: list[str] | None, b: list[str] | None) -> list[str] | None:
    return None if a is None or b is None else sorted(set(a) | set(b))


def build_index(archive: Path, out: Path) -> dict:
    """Read every `osv/malicious/**/MAL-*.json` of the zip (in memory, member by member) and write the gzip JSON index to `out`. Returns the index document (without `packages`'
    bulk being printed anywhere: callers use `info`). Records that cannot be read are skipped and counted in `skipped` with the reason."""
    archive, out = Path(archive), Path(out)
    h = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    archive_bytes = archive.stat().st_size
    packages: dict[str, dict[str, dict[str, list]]] = {}
    skipped: Counter[str] = Counter()
    built = 0
    commit = "unknown"
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            m = _MEMBER.match(info.filename)
            if not m:
                continue
            c = _COMMIT_DIR.match(m.group("root"))
            if c:
                commit = c.group(1)
            try:
                rec = json.loads(z.read(info))
                if not isinstance(rec, dict) or not isinstance(rec.get("id"), str) or not rec["id"]:
                    raise ValueError("record without an id")
                entries = _record_entries(rec)
            except zipfile.BadZipFile as e:
                skipped[f"unreadable zip member ({type(e).__name__})"] += 1
                continue
            except (json.JSONDecodeError, UnicodeDecodeError):
                skipped["not valid JSON"] += 1
                continue
            except ValueError as e:
                skipped[str(e)] += 1
                continue
            modified = rec.get("modified") if isinstance(rec.get("modified"), str) else ""
            built += 1
            for eco, name, vs in entries:
                key = normalize_name(eco, name)
                bucket = packages.setdefault(eco, {}).setdefault(key, {})
                if rec["id"] in bucket:  # the same advisory naming the same package twice: union
                    prev = bucket[rec["id"]]
                    prev[1] = _merge(prev[1], vs)
                    prev[2] = max(prev[2], modified)
                else:
                    bucket[rec["id"]] = [rec["id"], vs, modified]
    canon: dict[str, dict[str, list]] = {
        eco: {name: sorted(adv.values(), key=lambda e: _natural(e[0])) for name, adv in sorted(names.items())} for eco, names in sorted(packages.items())
    }
    content = json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    version = f"{DATASET_NAME}@{commit[:7]}+index-{hashlib.sha256(content).hexdigest()[:8]}"
    doc: dict[str, Any] = {
        "format": INDEX_FORMAT,
        "version": version,
        "source": {"repo": SOURCE_REPO, "commit": commit, "archive_sha256": h.hexdigest(), "archive_bytes": archive_bytes},
        "built": built,
        "skipped": {"count": sum(skipped.values()), "reasons": dict(sorted(skipped.items()))},
        "ecosystems": {eco: len(names) for eco, names in canon.items()},
        "packages": canon,
    }
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(buf.getvalue())
    return doc


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the lookup

@dataclass(frozen=True)
class Advisory:
    """One database record that applies to a looked-up package. `versions` is None when the record covers all versions (`all_versions` True); `match` says how the lookup
    connected it: exact (the version is listed), range (inside a listed range), any_version (the record covers every version), possible (the package has version-specific
    records but the version is unknown or cannot be compared)."""

    advisory_id: str
    ecosystem: str
    name: str
    versions: tuple[str, ...] | None
    all_versions: bool
    match: Match
    modified: str


class MaliciousIndex:
    def __init__(self, doc: dict) -> None:
        if doc.get("format") != INDEX_FORMAT:
            raise ValueError(f"unsupported malicious-package index format {doc.get('format')!r} (expected {INDEX_FORMAT})")
        self._packages: dict[str, dict[str, list]] = doc["packages"]
        self._eco_keys: dict[str, list[str]] = {}
        for k in self._packages:
            self._eco_keys.setdefault(k.casefold(), []).append(k)
        self.version: str = doc["version"]
        self.stats: dict[str, Any] = {k: doc[k] for k in ("format", "version", "source", "built", "skipped", "ecosystems") if k in doc}

    @classmethod
    def load(cls, path: Path) -> MaliciousIndex:
        with gzip.open(Path(path), "rb") as fh:
            return cls(json.loads(fh.read()))

    def _ecosystems(self, ecosystem: str) -> list[str]:
        want = ecosystem.casefold()
        keys = list(self._eco_keys.get(want, []))
        if ":" not in want:  # `VSCode` also covers the registry-qualified spellings such as `VSCode:https://open-vsx.org`
            keys += [k for cf, ks in self._eco_keys.items() if cf.startswith(want + ":") for k in ks]
        return keys

    def lookup(self, ecosystem: str, name: str, version: str | None) -> list[Advisory]:
        found: list[Advisory] = []
        for eco in self._ecosystems(ecosystem):
            entries = self._packages[eco].get(normalize_name(eco, name))
            for advisory_id, versions, modified in entries or []:
                adv = self._match(eco, name, advisory_id, versions, modified, version)
                if adv is not None:
                    found.append(adv)
        found.sort(key=lambda a: (_natural(a.advisory_id), a.ecosystem))
        return found

    @staticmethod
    def _match(eco: str, name: str, advisory_id: str, versions: list[str] | None, modified: str, version: str | None) -> Advisory | None:
        if versions is None:
            return Advisory(advisory_id, eco, name, None, True, "any_version", modified)
        listed = tuple(versions)
        if version is None or not version.strip():
            return Advisory(advisory_id, eco, name, listed, False, "possible", modified)
        best: Match | None = None
        for v in versions:
            if v.startswith("range:"):
                hit = _in_range(v, version)
                if hit:
                    best = best if best == "exact" else "range"
                elif hit is None and best is None:
                    best = "possible"
            elif _same_version(v, version):
                best = "exact"
                break
        return None if best is None else Advisory(advisory_id, eco, name, listed, False, best, modified)


def _datasets_candidates() -> list[Path]:
    env = os.environ.get("TP_DATASETS_DIR", "").strip()
    cands = [Path(env)] if env else []
    cands.append(Path("/app/datasets"))
    cands += [p / "data" / "datasets" for p in Path(__file__).resolve().parents]
    return cands


def default_index_path() -> Path | None:
    for c in _datasets_candidates():
        p = c / DATASET_NAME / INDEX_FILE
        if p.is_file():
            return p
    return None


def load_malicious_index(path: str | Path | None = None) -> MaliciousIndex | None:
    """The explicit path, else $TP_OSSF_INDEX, else `<datasets dir>/openssf-malicious-packages/index.json.gz`. None when no index is installed (never raises for a missing one);
    an index that exists but cannot be read raises, so a corrupt file is never mistaken for a clean database."""
    chosen: Path | None
    if path is not None:
        chosen = Path(path)
    elif os.environ.get("TP_OSSF_INDEX", "").strip():
        chosen = Path(os.environ["TP_OSSF_INDEX"].strip())
    else:
        chosen = default_index_path()
    if chosen is None or not chosen.is_file():
        return None
    return MaliciousIndex.load(chosen)


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------
# findings

def _finding(dep: Dependency, adv: Advisory, index: MaliciousIndex) -> ScanFinding:
    pkg_label = f"{dep.name} {dep.version}" if dep.version else dep.name
    if adv.match in ("exact", "range"):
        rule, severity = "SC-MAL-001", "critical"
        how = "lists exactly this version" if adv.match == "exact" else "lists a version range that contains this version"
        why = (f"{pkg_label} ({dep.ecosystem}) is in the OpenSSF malicious-packages database as {adv.advisory_id}: the record {how}. "
               "A package in that database contains code that was found to be malicious (credential theft, a backdoor, a dropper); installing it can run that code. Remove it and rotate secrets on any machine that installed it.")
    elif adv.match == "any_version":
        rule, severity = "SC-MAL-002", "critical"
        why = (f"{dep.name} ({dep.ecosystem}) is in the OpenSSF malicious-packages database as {adv.advisory_id}, which covers every version of the package, so the package itself is malicious "
               "(typically a typosquat, a dependency-confusion package or a hijacked name). Remove it and rotate secrets on any machine that installed it.")
    else:
        rule, severity = "SC-MAL-003", "high"
        if dep.version:
            why = (f"{pkg_label} ({dep.ecosystem}) has known-malicious versions in the OpenSSF malicious-packages database ({adv.advisory_id}) and this version could not be compared with them. "
                   "Check the record to see whether the version in use is affected.")
        else:
            why = (f"{dep.name} ({dep.ecosystem}) has known-malicious versions in the OpenSSF malicious-packages database ({adv.advisory_id}) but the manifest does not pin a version, "
                   "so a malicious one may be installed. Pin a version that is not listed in the record.")
    extra = {"package": {"ecosystem": dep.ecosystem, "name": dep.name, "version": dep.version, "advisory_id": adv.advisory_id},
             "advisory_url": ADVISORY_URL.format(adv.advisory_id), "db_version": index.version, "match": adv.match}
    return ScanFinding(rule_id=rule, severity=severity, category="malicious_package", file=dep.file, line=dep.line, snippet=clip(dep.spec or dep.name), explanation=why, extra=extra)


def _cmp_ok(op: str, v: tuple[int, ...], bound: tuple[int, ...]) -> bool:
    return {">=": v >= bound, ">": v > bound, "<=": v <= bound, "<": v < bound, "=": v == bound, "==": v == bound}[op]


def _range_allows(spec: str, version: str) -> bool | None:
    """Does a dependency requirement (npm `^1.2.3`, `~1.2`, `>=1 <2`, `1.x`, `||`; pip `>=1,<2`, `~=1.4`, `==1.2.*`) allow `version`? None when the requirement or the version cannot be
    read (a tag, a URL, a pre-release): the caller then stays conservative."""
    v = _parse_version(version)
    s = (spec or "").strip()
    if v is None or not s or s.lower() in ("latest", "next") or "://" in s or s.startswith(("git", "file:", "link:", "workspace:", "npm:")):
        return None
    if s in ("*", "x", "X"):
        return True
    result: bool | None = False
    for alt in s.split("||"):
        ok: bool | None = True
        for tok in re.split(r"[,\s]+", alt.strip()):
            if not tok:
                continue
            m = re.match(r"^(\^|~>|~=|~|>=|<=|>|<|==|=)?\s*v?(\d+(?:\.(?:\d+|x|X|\*))*)(?:\.(?:x|X|\*))?$", tok)
            if not m:
                ok = None
                break
            op, num = m.group(1) or "=", m.group(2)
            wild = bool(re.search(r"(x|X|\*)", num))
            nums = [int(p) for p in re.split(r"\.", num) if p.isdigit()]
            if not nums:
                ok = None
                break
            bound = tuple(nums)
            padded = tuple(list(bound) + [0] * (3 - len(bound)))
            if op in ("^",):
                upper = (bound[0] + 1,) if bound[0] > 0 else ((0, bound[1] + 1) if len(bound) > 1 else (1,))
                hit = (v >= _parse_version(".".join(map(str, padded))) and v < upper)  # type: ignore[operator]
            elif op in ("~", "~>", "~="):
                if op == "~":  # npm tilde: ~1.2.3 / ~1.2 -> <1.3, ~1 -> <2
                    upper = (bound[0], bound[1] + 1) if len(bound) > 1 else (bound[0] + 1,)
                else:  # PEP 440 compatible release / Ruby pessimistic: ~=1.4 -> <2, ~=1.4.2 -> <1.5
                    upper = (bound[0] + 1,) if len(bound) <= 2 else (bound[0], bound[1] + 1)
                hit = (v >= _parse_version(".".join(map(str, padded))) and v < upper)  # type: ignore[operator]
            elif wild or (op in ("=", "==") and len(bound) < 3):
                hit = tuple(v[: len(bound)]) == bound or (len(v) < len(bound) and tuple(list(v) + [0] * (len(bound) - len(v))) == bound)
            else:
                hit = _cmp_ok(op, v, _parse_version(".".join(map(str, bound))) or bound)  # type: ignore[arg-type]
            if not hit:
                ok = False
        if ok is None:
            result = None if result is False else result
        elif ok:
            return True
    return result


def findings_for(dependencies: list[Dependency], index: MaliciousIndex) -> list[ScanFinding]:
    """One finding per (dependency, advisory), ordered by file, line, ecosystem, name, then advisory id: SC-MAL-001 (this version, exact or in a listed range), SC-MAL-002 (the record
    covers all versions), SC-MAL-003 (the package has known-malicious versions and the manifest does not pin one, or the pin cannot be compared).

    SC-MAL-003 on an UNPINNED requirement is refined with what the repository itself says, so popular packages that were compromised for a few hours are not flagged forever: when a lock
    file in the same repository pins the package, the lock decides (the pinned versions are looked up; none listed -> an info finding saying so; a listed one has its own SC-MAL-001), and when
    the requirement's range can be read and allows NONE of the record's listed versions, there is no finding at all."""
    locked: dict[tuple[str, str], set[str]] = {}
    for d in dependencies:
        if d.version:
            locked.setdefault((d.ecosystem.lower(), normalize_name(d.ecosystem.lower(), d.name)), set()).add(d.version)
    out: list[tuple[tuple, ScanFinding]] = []
    for dep in dependencies:
        for adv in index.lookup(dep.ecosystem, dep.name, dep.version):
            key = (dep.file, dep.line, dep.ecosystem, dep.name, dep.version or "", _natural(adv.advisory_id))
            if adv.match == "possible" and not dep.version:
                pins = locked.get((dep.ecosystem.lower(), normalize_name(dep.ecosystem.lower(), dep.name)))
                if pins:
                    if any(index.lookup(dep.ecosystem, dep.name, p) for p in pins):
                        continue  # a pinned version is itself listed: its own critical finding covers it
                    f = _finding(dep, adv, index)
                    why = (f"{dep.name} ({dep.ecosystem}) has known-malicious versions in the OpenSSF malicious-packages database ({adv.advisory_id}); this repository's lock file pins "
                           f"{', '.join(sorted(pins)[:3])}, none of which is listed, so the lock keeps the malicious versions out. Without the lock a fresh install could resolve a listed one.")
                    out.append((key, ScanFinding(f.rule_id, "info", f.category, f.file, f.line, f.snippet, why, {**f.extra, "locked_versions": sorted(pins)[:5]})))
                    continue
                listed = [v for v in (adv.versions or ()) if not v.startswith("range:")]
                if listed and len(listed) == len(adv.versions or ()):
                    allows = [_range_allows(dep.spec, v) for v in listed]
                    if all(a is False for a in allows):
                        continue  # the requirement cannot resolve to any version the record lists
                    if any(a is True for a in allows):
                        f = _finding(dep, adv, index)
                        hit = [v for v, a in zip(listed, allows, strict=True) if a][:3]
                        out.append((key, ScanFinding(f.rule_id, "medium", f.category, f.file, f.line, f.snippet, f"{f.explanation} The requirement `{dep.spec}` allows the listed version(s) {', '.join(hit)}; "
                                                     "the repository has no lock file, so a fresh install resolves whatever is published at the time (a compromised release is usually pulled within hours).",
                                                     {**f.extra, "allowed_malicious_versions": hit})))
                        continue
            out.append((key, _finding(dep, adv, index)))
    out.sort(key=lambda kv: kv[0])
    return [f for _, f in out]


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------
# command line

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="malicious_packages", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the gzip JSON index from the pinned archive (read in memory, never extracted)")
    b.add_argument("archive", type=Path)
    b.add_argument("out", type=Path)
    i = sub.add_parser("info", help="print an index's version and stats")
    i.add_argument("index", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        doc = build_index(args.archive, args.out)
        print(f"{doc['version']}: {doc['built']} advisories, {doc['skipped']['count']} skipped, {args.out.stat().st_size} bytes -> {args.out}")
        return 0
    idx = MaliciousIndex.load(args.index)
    print(f"version: {idx.version}")
    print(json.dumps({k: v for k, v in idx.stats.items() if k != "version"}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
