#!/usr/bin/env python3
"""Make a copy of data/datasets/otrf-mordor-atomic on the VM's OWN filesystem, with every archive member present, from the hash-verified zips.

    python3 vm_extract_atomic.py <source datasets dir> <destination dir>

  <source datasets dir>  the Windows-side data/datasets (it holds MANIFEST.json and otrf-mordor-atomic/); read only
  <destination dir>      a folder on the VM's ext4 (for example $HOME/tp-gate-data); the script creates <destination>/otrf-mordor-atomic

Why: Windows Defender silently deletes two pcap members of this pool seconds after they are written on the Windows side (covenant_copy~c8f131 and, intermittently, others), so the
pool test `test_every_archive_is_extracted_completely_and_counts_are_pinned` cannot pass there. Inside the VM the files are not touched.
Steps (idempotent): copy the tree (regular files only, nothing is followed), then for every manifest entry check the zip's sha256 against the manifest, extract every member that is missing or has the
wrong size (member names are validated: no absolute path, no `..`), and finally verify the same thing the pool test verifies (every member on disk with its exact size). Exit 0 only if all hold.
"""

import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path


def main() -> int:
    src_root, dst_root = Path(sys.argv[1]), Path(sys.argv[2])
    manifest = json.loads((src_root / "MANIFEST.json").read_text(encoding="utf-8"))["otrf-mordor-atomic"]
    src, dst = src_root / "otrf-mordor-atomic", dst_root / "otrf-mordor-atomic"
    dst.mkdir(parents=True, exist_ok=True)
    copied = 0
    for p in sorted(src.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        t = dst / p.relative_to(src)
        if t.exists() and t.stat().st_size == p.stat().st_size:
            continue
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, t)
        copied += 1
    print(f"copied {copied} files")
    extracted = 0
    for f in manifest["files"]:
        z = dst / f["file"]
        if hashlib.sha256(z.read_bytes()).hexdigest() != f["sha256"]:
            print("FAIL: zip does not match the manifest sha256:", f["file"])
            return 1
        with zipfile.ZipFile(z) as zf:
            for i in zf.infolist():
                if i.is_dir():
                    continue
                n = i.filename
                if n.startswith("/") or "\\" in n or ".." in n.split("/") or ":" in n:
                    print("FAIL: unsafe member name", n)
                    return 1
                out = dst / f["folder"] / n
                if out.exists() and out.stat().st_size == i.file_size:
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(i) as s, open(out, "wb") as d:
                    shutil.copyfileobj(s, d)
                extracted += 1
    print(f"extracted {extracted} missing or short members")
    bad = 0
    members = 0
    for f in manifest["files"]:
        with zipfile.ZipFile(dst / f["file"]) as zf:
            for i in zf.infolist():
                if i.is_dir():
                    continue
                members += 1
                out = dst / f["folder"] / i.filename
                if not out.exists() or out.stat().st_size != i.file_size:
                    bad += 1
                    print("MISSING OR WRONG SIZE:", f["folder"], i.filename)
    print(f"verified {members} members of {len(manifest['files'])} archives: {bad} bad")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
