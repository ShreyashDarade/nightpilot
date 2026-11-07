#!/usr/bin/env python3
"""Verify a datasets directory against its MANIFEST.json (lane T). Standard library only.

    python datasets_verify.py [DIR]          # default: data/datasets (compose) or /datasets (the Helm fetch job)

MANIFEST.json is written by scripts/datasets/datasets.py fetch: for every dataset it records the source URLs, the upstream version (a release tag or a
commit) and, per file, the byte size and sha256 of what was downloaded. This recomputes those hashes from the files on disk, so a corrupted download,
a truncated copy or a tampered file is caught before the API reads it. It is also the check for an OFFLINE import: fetch on a connected host, copy
the directory over, run this on the target.

Exit code 0 only when: MANIFEST.json exists; every dataset marked ok has at least one file that verifies; and no file that is present differs from its
recorded size or sha256. A file listed in the manifest but absent is reported (the fetcher deletes archives after extracting them), never ignored silently,
but it is not a failure by itself. A dataset the fetcher marked failed (for example abuse.ch without an Auth-Key) is reported and skipped.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else "data/datasets")
    manifest = root / "MANIFEST.json"
    if not manifest.is_file():
        print(f"FAIL: {manifest} not found")
        return 2
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    bad = 0
    for name, entry in doc.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("status") != "ok":
            print(f"skip {name}: status {entry.get('status')!r} ({str(entry.get('reason', ''))[:100]})")
            continue
        ok = absent = wrong = 0
        for f in entry.get("files") or []:
            p = root / name / f["file"]
            if not p.is_file():
                absent += 1
                continue
            if p.stat().st_size != f.get("bytes") or sha256(p) != f.get("sha256"):
                wrong += 1
                print(f"MISMATCH {name}/{f['file']}")
            else:
                ok += 1
        status = "OK" if ok and not wrong else "FAIL"
        if status == "FAIL":
            bad += 1
        print(f"{status:4} {name:14} verified {ok}, absent {absent}, mismatched {wrong}   version {entry.get('version')}")
    print("datasets verification:", "PASS" if not bad else f"FAIL ({bad} dataset(s))")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
