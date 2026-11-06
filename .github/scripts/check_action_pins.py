"""Fail when a workflow `uses:` line is not pinned to a full 40-hex commit SHA (local `./` actions are exempt).

Run from the repository root:  python .github/scripts/check_action_pins.py
"""
import pathlib
import re
import sys

USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.M)
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
DOCKER = re.compile(r"^docker://\S+@sha256:[0-9a-f]{64}$")

bad = []
files = sorted(pathlib.Path(".github/workflows").glob("*.y*ml"))
count = 0
for f in files:
    for m in USES.finditer(f.read_text(encoding="utf-8")):
        ref = m.group(1).strip("\"'")
        count += 1
        if ref.startswith("./") or PINNED.match(ref) or DOCKER.match(ref):
            continue
        line = f.read_text(encoding="utf-8")[: m.start()].count("\n") + 1
        bad.append(f"{f.as_posix()}:{line}: {ref}")
print(f"{count} `uses:` references in {len(files)} workflow files, {len(bad)} not pinned to a commit SHA")
for b in bad:
    print("  NOT PINNED:", b)
sys.exit(1 if bad else 0)
