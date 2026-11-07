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
  abusech          URLhaus + ThreatFox IOCs; needs a free Auth-Key (env ABUSECH_AUTH_KEY, https://auth.abuse.ch/)

Optional env: GITHUB_TOKEN (lifts the 60 requests/hour anonymous GitHub API limit), TP_DATASETS_MAX_MB (per file cap, default 12).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

UA = "triagepilot-datasets/1.0 (+security research; open data only)"
MAX_MB = float(os.environ.get("TP_DATASETS_MAX_MB", "12"))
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
           "evtx-attack": fetch_evtx, "abusech": fetch_abusech}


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
