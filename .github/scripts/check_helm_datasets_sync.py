"""Fail when the Helm chart's copy of the datasets fetcher differs from the repository's.

Helm cannot read files outside the chart, so the datasets fetch Job ships its own copy of scripts/datasets/datasets.py
(deploy/helm/triagepilot/files/datasets.py). Two copies drift: this check keeps them byte-identical (line endings ignored), and checks that the
verifier the Job runs afterwards (files/datasets_verify.py) exists and imports only the standard library.

Run from the repository root:  python .github/scripts/check_helm_datasets_sync.py
"""
import ast
import pathlib
import sys

SRC = pathlib.Path("scripts/datasets/datasets.py")
COPY = pathlib.Path("deploy/helm/triagepilot/files/datasets.py")
VERIFY = pathlib.Path("deploy/helm/triagepilot/files/datasets_verify.py")


def text(p: pathlib.Path) -> bytes:
    return p.read_bytes().replace(b"\r\n", b"\n")


problems = []
for p in (SRC, COPY, VERIFY):
    if not p.is_file():
        problems.append(f"missing: {p.as_posix()}")
if not problems:
    if text(SRC) != text(COPY):
        a, b = text(SRC).decode("utf-8", "replace").splitlines(), text(COPY).decode("utf-8", "replace").splitlines()
        first = next((i + 1 for i, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)) + 1)
        problems.append(f"{COPY.as_posix()} differs from {SRC.as_posix()} (first difference at line {first}; {len(a)} vs {len(b)} lines): "
                        f"copy it over: cp {SRC.as_posix()} {COPY.as_posix()}")
    std = set(sys.stdlib_module_names)
    for node in ast.walk(ast.parse(VERIFY.read_text(encoding="utf-8"))):
        mods = [a.name.split(".")[0] for a in node.names] if isinstance(node, ast.Import) else [node.module.split(".")[0]] if isinstance(node, ast.ImportFrom) and node.module and node.level == 0 else []
        problems += [f"{VERIFY.as_posix()} imports non-standard-library module {m!r}" for m in mods if m not in std]
print(f"helm datasets copy: {len(text(SRC)) if SRC.is_file() else 0} bytes in the source, {len(text(COPY)) if COPY.is_file() else 0} in the chart; {len(problems)} problem(s)")
for pr in problems:
    print("  PROBLEM:", pr)
sys.exit(1 if problems else 0)
