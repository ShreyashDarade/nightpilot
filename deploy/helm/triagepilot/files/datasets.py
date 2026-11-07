#!/usr/bin/env python3
"""TriagePilot real-data tool: fetch open-source security datasets and record exactly where each came from.

    python scripts/datasets/datasets.py fetch [--only NAME ...] [--dest data/datasets]
    python scripts/datasets/datasets.py list  [--dest data/datasets]

stdlib only, so it runs on a laptop, in CI or in a bare python container. Every source is downloaded over HTTPS from its upstream
publisher; nothing is generated or sampled by us. `MANIFEST.json` in the destination records, per source: the URL(s), the upstream
version (release tag / commit sha / catalog version), the sha256 and size of each file, and the fetch time. A source that cannot be
fetched is recorded with its reason and a non-zero exit code is returned, so a gap is never silent.

Sources (what feeds which part of the product):
  mitre-cti        ATT&CK Enterprise STIX bundle (mitre/cti)                      -> technique/tactic knowledge
  sigma            SigmaHQ rule release (sigma_core)                              -> detections
  cisa-kev         CISA Known Exploited Vulnerabilities catalog (live JSON)       -> exploited-in-the-wild intel
  otrf-mordor      OTRF Security-Datasets (Mordor) attack telemetry, JSON lines   -> real Windows attack events
  evtx-attack      sbousseaden/EVTX-ATTACK-SAMPLES, .evtx per ATT&CK tactic       -> real Windows attack events (binary)
  otrf-mordor-meta OTRF Security-Datasets metadata YAML of each atomic set that has one -> the capture's documented technique mapping
  otrf-mordor-compound  OTRF multi-stage captures (APT29 day 1/2, APT3 Empire, GoldenSAML)  -> real multi-stage attack chains
  threathunter-playbook  three Threat Hunter Playbook notebooks (pinned commit)  -> the published hunting queries for three Mordor sets
  bruteforce-capture  Splunk attack_data T1110.003 PurpleSharp NTLM spray (pinned commit, Git LFS)  -> real password-spray Security events 4625/4776/4624
  abusech          URLhaus + ThreatFox IOCs; needs a free Auth-Key (env ABUSECH_AUTH_KEY, https://auth.abuse.ch/)

The three otrf-mordor-* / playbook sources read the commit the atomic Mordor sets were fetched at from MANIFEST.json (run `fetch --only otrf-mordor`
first), so every Mordor file in the store comes from one upstream commit.

Optional env: GITHUB_TOKEN (lifts the 60 requests/hour anonymous GitHub API limit), TP_DATASETS_MAX_MB (per file cap, default 12),
TP_DATASETS_MAX_EXTRACT_MB (uncompressed budget per compound fetch, default 1500; an archive over it is kept, not extracted, and the manifest says so),
TP_DATASETS_MIN_FREE_GB (an archive is not extracted if less than this stays free on the disk, default 20).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

UA = "triagepilot-datasets/1.0 (+security research; open data only)"
MAX_MB = float(os.environ.get("TP_DATASETS_MAX_MB", "12"))
MAX_EXTRACT_MB = float(os.environ.get("TP_DATASETS_MAX_EXTRACT_MB", "1500"))
MIN_FREE_GB = float(os.environ.get("TP_DATASETS_MIN_FREE_GB", "20"))
MORDOR_REPO = "OTRF/Security-Datasets"
# The metadata YAML of each atomic Mordor set, by the set's zip name. A YAML is accepted only when its own `files:` links name that zip, so a set is never
# paired with the description of a different capture (empire_dcom_shellwindows has no exact YAML at the pinned commit, so it gets none).
MORDOR_METADATA = {
    "msf_record_mic": "SDWIN-200609225055",
    "rdp_interactive_taskmanager_lsass_dump": "SDWIN-191027055035",
    "covenant_lolbin_wuauclt_createremotethread": "SDWIN-201012183248",
    "psh_python_webserver": "SDWIN-201029001615",
    "proxylogon_ssrf_rce_poc": "SDWIN-210314014019",
    "cmd_service_mod_fax": "SDWIN-201021204544",
    "empire_shell_samr_EnumDomainUsers": "SDWIN-190319021158",
}
# Multi-stage Mordor captures (path in the repo at the pinned commit). The GoldenSAML zips are four small log families of one intrusion.
MORDOR_COMPOUND = (
    "datasets/compound/apt29/day1/apt29_evals_day1_manual.zip",
    "datasets/compound/apt29/day2/apt29_evals_day2_manual.zip",
    "datasets/compound/windows/apt3/empire_apt3.tar.gz",
    "datasets/compound/GoldenSAMLADFSMailAccess/AADAuditEvents.Zip",
    "datasets/compound/GoldenSAMLADFSMailAccess/Microsoft365DefenderEvents.Zip",
    "datasets/compound/GoldenSAMLADFSMailAccess/OfficeActivityEvents.Zip",
    "datasets/compound/GoldenSAMLADFSMailAccess/WindowsEvents.Zip",
)
# The Playbook's own notebooks for three Mordor sets. They were removed from the default branch in 2022-09 (commit 34882f9 restructured the folders);
# this is the last commit that still holds them under docs/notebooks/windows/<tactic>/. Licence: MIT.
PLAYBOOK_REPO = "OTRF/ThreatHunter-Playbook"
PLAYBOOK_COMMIT = "f7a58156dbfc9b019f17f638b8c62d22e557d350"
PLAYBOOK_NOTEBOOKS = ("windows/09_collection/WIN-200609225055", "windows/06_credential_access/WIN-191030201010", "windows/05_defense_evasion/WIN-201012183248")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# one telemetry set per ATT&CK tactic folder, so the replay covers the kill chain rather than one technique
TACTICS = ("initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion", "credential_access",
           "discovery", "lateral_movement", "collection", "command_and_control", "exfiltration", "impact")


def http(url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: int = 120) -> bytes:
    h = {"User-Agent": UA, **(headers or {})}
    if "api.github.com" in url and os.environ.get("GITHUB_TOKEN"):
        h["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    last: Exception | None = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404, 410):  # retrying will not change these
                raise
            last = e
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
        time.sleep(2 * (attempt + 1))
    raise last or RuntimeError(url)


def jget(url: str, **kw) -> object:
    return json.loads(http(url, **kw))


def save(dest: Path, name: str, body: bytes) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    (dest / name).write_bytes(body)
    return {"file": name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def github_tree(repo: str) -> tuple[str, list[dict]]:
    meta = jget(f"https://api.github.com/repos/{repo}")
    branch = meta["default_branch"]
    commit = jget(f"https://api.github.com/repos/{repo}/commits/{branch}")["sha"]
    tree = jget(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1")
    return commit, [t for t in tree["tree"] if t["type"] == "blob"]


def pick_per_tactic(blobs: list[dict], suffix: str, limit: int) -> list[dict]:
    """The smallest-but-not-trivial file of each tactic folder (>= 20 KB), under the size cap; at most `limit` files."""
    chosen: list[dict] = []
    cap = int(MAX_MB * 1024 * 1024)
    for tactic in TACTICS:
        t = tactic.replace("_", "[ _-]?")
        pool = [b for b in blobs if b["path"].lower().endswith(suffix) and re.search(rf"(^|/){t}(/|$)", b["path"], re.I)
                and 20_000 <= b.get("size", 0) <= cap]
        pool.sort(key=lambda b: b["size"])
        if pool:
            chosen.append(pool[min(len(pool) - 1, len(pool) // 3)])  # not the tiniest: those are often near-empty
    return chosen[:limit]


# ------------------------------------------------------------------------------------------------------------ sources
def fetch_mitre(dest: Path) -> dict:
    rel = jget("https://api.github.com/repos/mitre/cti/releases/latest")
    tag = rel["tag_name"]
    url = f"https://raw.githubusercontent.com/mitre/cti/{tag}/enterprise-attack/enterprise-attack.json"
    f = save(dest, "enterprise-attack.json", http(url, timeout=300))
    bundle = json.loads((dest / "enterprise-attack.json").read_bytes())
    coll = next((o for o in bundle["objects"] if o.get("type") == "x-mitre-collection"), {})
    return {"urls": [url], "version": f"{tag} (collection {coll.get('x_mitre_version', '?')})", "files": [f],
            "note": f"{sum(1 for o in bundle['objects'] if o.get('type') == 'attack-pattern')} attack-patterns"}


def fetch_sigma(dest: Path) -> dict:
    rel = jget("https://api.github.com/repos/SigmaHQ/sigma/releases/latest")
    asset = next(a for a in rel["assets"] if a["name"] == "sigma_core.zip")
    f = save(dest, "sigma_core.zip", http(asset["browser_download_url"], timeout=300))
    with zipfile.ZipFile(dest / "sigma_core.zip") as z:
        z.extractall(dest / "rules")
    n = sum(1 for _ in (dest / "rules").rglob("*.yml"))
    return {"urls": [asset["browser_download_url"]], "version": rel["tag_name"], "files": [f], "note": f"{n} rule files extracted to rules/"}


def fetch_kev(dest: Path) -> dict:
    body = http(KEV_URL)
    doc = json.loads(body)
    f = save(dest, "known_exploited_vulnerabilities.json", body)
    return {"urls": [KEV_URL], "version": f"catalogVersion {doc.get('catalogVersion')} released {doc.get('dateReleased')}", "files": [f],
            "note": f"{doc.get('count', len(doc.get('vulnerabilities', [])))} vulnerabilities"}


def _fetch_github_files(dest: Path, repo: str, suffix: str, limit: int) -> dict:
    commit, blobs = github_tree(repo)
    files, urls = [], []
    for b in pick_per_tactic(blobs, suffix, limit):
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(b['path'])}"
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", b["path"])
        f = save(dest, name, http(url, timeout=300))
        files.append({**f, "upstream_path": b["path"]})
        urls.append(url)
    if not files:
        raise RuntimeError(f"no {suffix} file matched the tactic folders in {repo}@{commit[:10]} (repo layout changed?)")
    return {"urls": urls, "version": f"{repo}@{commit}", "files": files}


def fetch_mordor(dest: Path) -> dict:
    out = _fetch_github_files(dest, "OTRF/Security-Datasets", ".zip", 8)
    for f in out["files"]:  # the telemetry is a JSON-lines file inside each zip
        with zipfile.ZipFile(dest / f["file"]) as z:
            z.extractall(dest / Path(f["file"]).stem)
    return out


def fetch_evtx(dest: Path) -> dict:
    return _fetch_github_files(dest, "sbousseaden/EVTX-ATTACK-SAMPLES", ".evtx", 8)


def _raw_url(repo: str, commit: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(path)}"


def _mordor_pin(dest: Path) -> tuple[str, dict]:
    """The commit the atomic Mordor sets were fetched at (recorded in MANIFEST.json), so every Mordor file in the store comes from one commit."""
    mpath = dest.parent / "MANIFEST.json"
    entry = json.loads(mpath.read_text()).get("otrf-mordor") if mpath.exists() else None
    if not entry or entry.get("status") != "ok" or "@" not in str(entry.get("version", "")):
        raise RuntimeError("fetch otrf-mordor first: its pinned commit is recorded in MANIFEST.json")
    return entry["version"].split("@", 1)[1], entry


def fetch_mordor_meta(dest: Path) -> dict:
    commit, entry = _mordor_pin(dest)
    zips = {Path(f["upstream_path"]).stem: f["upstream_path"] for f in entry["files"] if str(f.get("upstream_path", "")).endswith(".zip")}
    files, urls = [], []
    for stem, sid in MORDOR_METADATA.items():
        up = zips.get(stem)
        if up is None:
            raise RuntimeError(f"{stem} is not among the fetched Mordor sets (re-fetch otrf-mordor)")
        path = f"datasets/atomic/_metadata/{sid}.yaml"
        url = _raw_url(MORDOR_REPO, commit, path)
        body = http(url)
        link = up.removeprefix("datasets/atomic/")  # e.g. windows/collection/host/msf_record_mic.zip
        if link.encode() not in body:
            raise RuntimeError(f"{sid}.yaml does not link {link}: refusing to pair it with {stem}")
        files.append({**save(dest, f"{sid}.yaml", body), "upstream_path": path, "describes": up})
        urls.append(url)
    return {"urls": urls, "version": f"{MORDOR_REPO}@{commit}", "files": files, "note": f"{len(files)} metadata files; each names its capture in its own files: links"}


def fetch_playbook(dest: Path) -> dict:
    files, urls = [], []
    for nb in PLAYBOOK_NOTEBOOKS:
        path = f"docs/notebooks/{nb}.ipynb"
        url = _raw_url(PLAYBOOK_REPO, PLAYBOOK_COMMIT, path)
        body = http(url)
        if not json.loads(body).get("cells"):
            raise RuntimeError(f"{path} is not a notebook")
        files.append({**save(dest, Path(nb).name + ".ipynb", body), "upstream_path": path})
        urls.append(url)
    return {"urls": urls, "version": f"{PLAYBOOK_REPO}@{PLAYBOOK_COMMIT}", "files": files,
            "note": "pinned: the notebooks left the default branch in 2022; this is the last commit that holds them (MIT)"}


def _safe_name(name: str) -> bool:
    p = Path(name.replace("\\", "/"))
    return not (p.is_absolute() or ".." in p.parts or name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name))


def _extract(archive: Path, out: Path, budget: int) -> tuple[int, str | None]:
    """Extract inside `out` only: names are checked (no absolute path, no ..), links are refused, and the uncompressed size must fit the budget and
    leave MIN_FREE_GB free. Returns (bytes extracted, why it was NOT extracted or None)."""
    def guard(total: int) -> str | None:
        if total > budget:
            return f"uncompressed {total / 1e6:.0f} MB exceeds the remaining extract budget {budget / 1e6:.0f} MB (TP_DATASETS_MAX_EXTRACT_MB)"
        free = shutil.disk_usage(archive.parent).free
        if free - total < MIN_FREE_GB * 1e9:
            return f"uncompressed {total / 1e6:.0f} MB would leave {(free - total) / 1e9:.1f} GB free, below TP_DATASETS_MIN_FREE_GB={MIN_FREE_GB:.0f}"
        return None

    def present(names_sizes: list[tuple[str, int]]) -> bool:  # already extracted by an earlier run: every member exists with its exact size
        return bool(names_sizes) and all((out / n).is_file() and (out / n).stat().st_size == s for n, s in names_sizes)

    if archive.name.lower().endswith(".tar.gz"):
        with tarfile.open(archive) as tf:
            members = tf.getmembers()
            if any(not _safe_name(m.name) or m.issym() or m.islnk() or m.isdev() for m in members):
                raise RuntimeError(f"{archive.name}: unsafe member (absolute or .. path, link or device)")
            files = [(m.name, m.size) for m in members if m.isfile()]
            total = sum(s for _, s in files)
            if present(files):
                return total, None
            if (why := guard(total)):
                return 0, why
            tf.extractall(out, members=members, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
            return total, None
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if any(not _safe_name(i.filename) for i in infos):
            raise RuntimeError(f"{archive.name}: unsafe member name")
        files = [(i.filename, i.file_size) for i in infos if not i.is_dir()]
        total = sum(i.file_size for i in infos)
        if present(files):
            return total, None
        if (why := guard(total)):
            return 0, why
        z.extractall(out)
        return total, None


def fetch_mordor_compound(dest: Path) -> dict:
    commit, _ = _mordor_pin(dest)
    files, urls, skipped = [], [], []
    budget = int(MAX_EXTRACT_MB * 1024 * 1024)
    for path in MORDOR_COMPOUND:
        url = _raw_url(MORDOR_REPO, commit, path)
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", path.removeprefix("datasets/compound/"))
        f = save(dest, name, http(url, timeout=600))
        stem = name[: -len(".tar.gz")] if name.lower().endswith(".tar.gz") else Path(name).stem
        extracted, why = _extract(dest / name, dest / stem, budget)
        budget -= extracted
        entry = {**f, "upstream_path": path, "extracted_bytes": extracted}
        if why:
            entry["not_extracted"] = why
            skipped.append(f"{name}: {why}")
        files.append(entry)
        urls.append(url)
    note = f"{len(files)} archives, {sum(e['extracted_bytes'] for e in files) / 1e6:.0f} MB extracted"
    if skipped:
        note += f"; NOT extracted: {'; '.join(skipped)}"
    return {"urls": urls, "version": f"{MORDOR_REPO}@{commit}", "files": files, "note": note}


# One password-spray capture from Splunk's attack_data (Apache-2.0): PurpleSharp spraying 50 domain users over NTLM from one host against a domain controller,
# recorded as XML Windows Security events (4625 / 4776 / 4624 ...). The repo stores datasets in Git LFS: the tree holds a 131-byte pointer whose sha256 `oid`
# is the checksum of the real file, served from media.githubusercontent.com at the same commit. Pinned to one commit (full sha) so the bytes never move.
SPLUNK_REPO = "splunk/attack_data"
SPLUNK_COMMIT = "c8af10d015d392fca97f9eb65181e9f06bc18e40"
SPLUNK_SPRAY_DIR = "datasets/attack_techniques/T1110.003/purplesharp_remote_spray_xml"


def _git_blob_sha1(body: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()  # noqa: S324 - git object id, not a security hash


def fetch_bruteforce_capture(dest: Path) -> dict:
    tree = jget(f"https://api.github.com/repos/{SPLUNK_REPO}/git/trees/{SPLUNK_COMMIT}?recursive=1")
    if tree.get("truncated"):
        raise RuntimeError("GitHub tree listing truncated: cannot verify blob ids")
    git_sha = {t["path"]: t["sha"] for t in tree["tree"] if t["type"] == "blob"}
    cap = int(MAX_MB * 1024 * 1024)
    files, urls = [], []
    for path, name in ((f"{SPLUNK_SPRAY_DIR}/windows-security.log", "windows-security.log"),
                       (f"{SPLUNK_SPRAY_DIR}/purplesharp_remote_spray_xml.yml", "purplesharp_remote_spray_xml.yml"),
                       ("LICENSE", "LICENSE")):
        if path not in git_sha:
            raise RuntimeError(f"{path} is not in {SPLUNK_REPO}@{SPLUNK_COMMIT[:10]} (repo layout changed?)")
        raw_url = _raw_url(SPLUNK_REPO, SPLUNK_COMMIT, path)
        raw = http(raw_url)
        if _git_blob_sha1(raw) != git_sha[path]:
            raise RuntimeError(f"{path}: git blob id of the download differs from the upstream tree")
        extra: dict = {"upstream_path": path, "upstream_git_blob_sha1": git_sha[path]}
        url, body = raw_url, raw
        if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
            ptr = dict(line.split(" ", 1) for line in raw.decode().splitlines() if " " in line)
            oid, size = ptr["oid"].removeprefix("sha256:"), int(ptr["size"])
            if size > cap:
                raise RuntimeError(f"{path}: {size / 1e6:.1f} MB exceeds TP_DATASETS_MAX_MB={MAX_MB:g}")
            url = f"https://media.githubusercontent.com/media/{SPLUNK_REPO}/{SPLUNK_COMMIT}/{urllib.parse.quote(path)}"
            body = http(url, timeout=300)
            if len(body) != size or hashlib.sha256(body).hexdigest() != oid:
                raise RuntimeError(f"{path}: download does not match its Git LFS pointer (size {size}, sha256 {oid})")
            extra.update(lfs_oid_sha256=oid, lfs_pointer_bytes=len(raw))
        files.append({**save(dest, name, body), **extra})
        urls.append(url)
    return {"urls": urls, "version": f"{SPLUNK_REPO}@{SPLUNK_COMMIT}", "files": files,
            "note": "Splunk attack_data T1110.003 purplesharp_remote_spray_xml: PurpleSharp NTLM password spray of 50 users (attack_range lab); Apache-2.0 (LICENSE saved); "
                    "sourcetype XmlWinEventLog:Security; ground truth is only the YAML's technique id, not per-event labels"}


def fetch_abusech(dest: Path) -> dict:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise RuntimeError("abuse.ch retired its unauthenticated downloads (410 Gone / 401); a free Auth-Key is required: "
                           "register at https://auth.abuse.ch/ and export ABUSECH_AUTH_KEY")
    hdr = {"Auth-Key": key}
    files, urls = [], []
    u1 = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    files.append(save(dest, "urlhaus_recent.json", http(u1, data=b"", headers=hdr)))
    u2 = "https://threatfox-api.abuse.ch/api/v1/"
    files.append(save(dest, "threatfox_recent.json", http(u2, data=json.dumps({"query": "get_iocs", "days": 3}).encode(),
                                                          headers={**hdr, "Content-Type": "application/json"})))
    urls += [u1, u2]
    return {"urls": urls, "version": "live API, fetched " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": files}


SOURCES = {"mitre-cti": fetch_mitre, "sigma": fetch_sigma, "cisa-kev": fetch_kev, "otrf-mordor": fetch_mordor,
           "evtx-attack": fetch_evtx, "otrf-mordor-meta": fetch_mordor_meta, "otrf-mordor-compound": fetch_mordor_compound,
           "threathunter-playbook": fetch_playbook, "bruteforce-capture": fetch_bruteforce_capture, "abusech": fetch_abusech}


def cmd_fetch(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    mpath = dest / "MANIFEST.json"
    manifest = json.loads(mpath.read_text()) if mpath.exists() else {}
    failed = 0
    for name in args.only or SOURCES:
        print(f"== {name}", flush=True)
        try:
            entry = SOURCES[name](dest / name)
            entry.update(status="ok", fetched_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            print(f"   ok  {entry['version']}  {len(entry['files'])} file(s), {sum(f['bytes'] for f in entry['files']) / 1e6:.1f} MB  {entry.get('note', '')}")
        except Exception as e:  # noqa: BLE001 - recorded, not hidden
            entry = {"status": "failed", "reason": f"{type(e).__name__}: {e}", "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            print(f"   FAILED  {entry['reason']}")
            failed += 1
        manifest[name] = entry
        mpath.write_text(json.dumps(manifest, indent=2))
    print(f"manifest: {mpath}")
    return 1 if failed else 0


def cmd_list(args: argparse.Namespace) -> int:
    mpath = Path(args.dest) / "MANIFEST.json"
    if not mpath.exists():
        print("nothing fetched yet: run `fetch`")
        return 1
    for name, e in json.loads(mpath.read_text()).items():
        if e["status"] == "ok":
            print(f"{name:12} ok      {e['version']}  ({len(e['files'])} files)  {e['urls'][0]}")
        else:
            print(f"{name:12} FAILED  {e['reason']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download the datasets and write MANIFEST.json")
    f.add_argument("--only", nargs="+", choices=list(SOURCES))
    f.add_argument("--dest", default="data/datasets")
    f.set_defaults(fn=cmd_fetch)
    lst = sub.add_parser("list", help="show what MANIFEST.json says is on disk")
    lst.add_argument("--dest", default="data/datasets")
    lst.set_defaults(fn=cmd_list)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
