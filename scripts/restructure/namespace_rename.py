"""Rename the tp_* import packages to one namespace, triagepilot.* (PEP 420: no triagepilot/__init__.py anywhere).

    tp_connectors -> triagepilot.connectors (directory Connectors-MCP/connectors/tp_connectors -> Connectors-MCP/connectors/triagepilot/connectors)

Usage (from the repo root, or --root <copy>):
    python scripts/restructure/namespace_rename.py plan  [--root R] [--map docs/audit/restructure/namespace-map.csv]
    python scripts/restructure/namespace_rename.py apply [--root R] [--map ...]     # moves directories, rewrites text, fixes import order
    python scripts/restructure/namespace_rename.py check [--root R]                 # leftovers of the old names (exit 1 if any)

What it does, in order:
  1. moves each package directory under a `triagepilot/` folder inside its project (git mv when R is a git checkout, else a plain move);
  2. rewrites every text file (imports, dotted references, `python -m` lines, comments, docs, tests): `tp_x` -> `triagepilot.x`;
     path-shaped references (`/tp_x`, `/ "tp_x"`, hatch `packages = ["tp_x"]`) become path form (`/triagepilot/x`, `"triagepilot" / "x"`, `"triagepilot/x"`);
  3. writes the per-file old -> new map (directory moves and every rewritten file with its replacement count);
  4. adds ruff's known-first-party for the namespace and re-sorts imports (`ruff check --select I --fix`) when ruff is available.
Only the 15 exact package names below are touched (word-boundary match), never other `tp_` names (metrics, headers, tokens).
KEEP lists the few string literals that are stored/exposed VALUES, not import names: they stay as they are.
Never rewritten: .git, .venv, node_modules, data/, uv.lock, caches, deploy/prod/out (generated scanner output), docs/ (local history).
"""
from __future__ import annotations

import argparse
import csv
import re
import shutil
import subprocess
import sys
from pathlib import Path

# old package name -> project directory that holds it (relative to the repo root)
PACKAGES: dict[str, str] = {
    "tp_investigations": "AI/investigations",
    "tp_model_gateway": "AI/model_gateway",
    "tp_retrieval": "AI/retrieval",
    "tp_actions": "Backend/actions",
    "tp_authz": "Backend/authz",
    "tp_cases": "Backend/cases",
    "tp_correlation": "Backend/correlation",
    "tp_ingestion": "Backend/ingestion",
    "tp_reporting": "Backend/reporting",
    "tp_risk_engine": "Backend/risk_engine",
    "tp_telemetry": "Backend/telemetry",
    "tp_connectors": "Connectors-MCP/connectors",
    "tp_enrichment": "Connectors-MCP/enrichment",
    "tp_normalization": "Connectors-MCP/normalization",
    "tp_detectors": "Backend/detectors",
}
NAMESPACE = "triagepilot"
NAMES = "|".join(sorted((p[3:] for p in PACKAGES), key=len, reverse=True))
RX = re.compile(rf"\btp_({NAMES})\b")
# a path-shaped use: preceded by a slash/backslash, e.g. Backend/authz/tp_authz/rbac.py
RX_PATH = re.compile(rf"(?<=[/\\])tp_({NAMES})\b")
# a name followed by a slash is a path in prose (`tp_risk_engine/policy.py`): it becomes the slash form `triagepilot/risk_engine/policy.py`, not the dotted module name followed by a slash
RX_SLASH = re.compile(rf"\btp_({NAMES})(?=/)")
# pathlib: ROOT / "Connectors-MCP" / "normalization" / "tp_normalization"
RX_PATHLIB = re.compile(rf"""(/\s*)(["'])tp_({NAMES})\2""")
# __import__("tp_x") returns the TOP package for a dotted name, so the submodule needs a fromlist: __import__("triagepilot.x", fromlist=["_"])
RX_DUNDER = re.compile(rf"""__import__\((["'])tp_({NAMES})\1\)""")
# hatch: packages = ["tp_x"]
RX_HATCH = re.compile(rf"""^(packages\s*=\s*\[\s*)(["'])tp_({NAMES})\2""", re.M)
# (file, exact literal) pairs that are persisted/visible values, not import names
KEEP: dict[str, tuple[str, ...]] = {
    "Backend/api/triagepilot_api/investigations/ai_plane.py": ('"tp_risk_engine"', '"tp_investigations"'),
}
# files that count parent folders from a renamed package's own file: the package is one folder deeper now (exact old text -> new text, asserted once when the file exists;
# the old text is matched BEFORE the name rewrite, the new text is final)
DEPTH_FIXES: dict[str, tuple[str, str]] = {
    "tests/ai/investigations/test_advisory.py": (
        "resolve().parents[3]  # repo root: AI/investigations/tp_investigations/<module>.py",
        "resolve().parents[4]  # repo root: AI/investigations/triagepilot/investigations/<module>.py"),
}
TEXT_SUFFIXES = {".py", ".toml", ".md", ".txt", ".ts", ".tsx", ".json", ".sh", ".yml", ".yaml", ".cfg", ".ini", ".example", ".worker", ".js", ".mjs", ".rego", ".tpl", ".ps1"}
TEXT_NAMES = {"Dockerfile", "Makefile"}
SKIP_DIRS = {".git", ".venv", "node_modules", "data", "__pycache__", ".ruff_cache", ".pytest_cache", ".mypy_cache", "dist", "build", ".hypothesis", ".idea", ".vscode", ".claude"}
SKIP_PREFIXES = ("deploy/prod/out/", "docs/")  # docs/ is local history (audit notes, plans, move maps): never rewritten
# the untracked, git-ignored one-off scripts (dc89f9c): nothing tracked needs them, so the rename does not edit them
SKIP_FILES = {"uv.lock", "scripts/restructure/namespace_rename.py", "scripts/bench_detector_overhead.py", "scripts/bench_rule_runtime.py", "scripts/detector_reference.py",
              "scripts/datasets/usecase_evidence.py", "scripts/datasets/supply_chain_proof.py", "scripts/datasets/detector_captures.py", "scripts/datasets/intrusion_chain_search.py",
              "scripts/datasets/normalizer_coverage.py", "scripts/live_proofs/intel_live.py", "scripts/live_proofs/rc1_checks.py"}


def is_text(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name in TEXT_NAMES or path.name.startswith("Dockerfile")


def iter_files(root: Path):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if rel in SKIP_FILES or rel.startswith(SKIP_PREFIXES):
            continue
        if is_text(p):
            yield p, rel


def rewrite(text: str, rel: str) -> tuple[str, int]:
    """Apply every rule; the keep-literals are shielded with placeholders while the rules run."""
    keeps = KEEP.get(rel, ())
    shield = {k: f"\x00KEEP{i}\x00" for i, k in enumerate(keeps)}
    for k, ph in shield.items():
        text = text.replace(k, ph)
    n = 0
    if rel in DEPTH_FIXES:
        old, new = DEPTH_FIXES[rel]
        if text.count(old) != 1:
            raise SystemExit(f"{rel}: expected exactly one {old!r}, found {text.count(old)}: nothing was written")
        text, c = text.replace(old, new), 1
        n += c
    text, c = RX_DUNDER.subn(lambda m: f'__import__({m.group(1)}{NAMESPACE}.{m.group(2)}{m.group(1)}, fromlist=[{m.group(1)}_{m.group(1)}])', text)
    n += c
    # the wheel / editable target is the NAMESPACE directory (PEP 420, no __init__.py): `packages = ["triagepilot/x"]` would make hatch treat `triagepilot/` as a source root and put
    # `<project>/triagepilot` on sys.path, so `import triagepilot` fails after `uv sync` (found on the real freeze, 2026-11-08); `["triagepilot"]` puts the project root on the path
    text, c = RX_HATCH.subn(lambda m: f'{m.group(1)}{m.group(2)}{NAMESPACE}{m.group(2)}', text)
    n += c
    text, c = RX_PATHLIB.subn(lambda m: f'{m.group(1)}{m.group(2)}{NAMESPACE}{m.group(2)} / {m.group(2)}{m.group(3)}{m.group(2)}', text)
    n += c
    text, c = RX_PATH.subn(lambda m: f"{NAMESPACE}/{m.group(1)}", text)
    n += c
    text, c = RX_SLASH.subn(lambda m: f"{NAMESPACE}/{m.group(1)}", text)
    n += c
    text, c = RX.subn(lambda m: f"{NAMESPACE}.{m.group(1)}", text)
    n += c
    for k, ph in shield.items():
        text = text.replace(ph, k)
    return text, n


def moves(root: Path) -> list[tuple[Path, Path]]:
    out = []
    for old, proj in PACKAGES.items():
        src = root / proj / old
        dst = root / proj / NAMESPACE / old[3:]
        out.append((src, dst))
    return out


def plan(root: Path) -> list[tuple[str, str, int]]:
    rows: list[tuple[str, str, int]] = []
    for src, dst in moves(root):
        rows.append((src.relative_to(root).as_posix(), dst.relative_to(root).as_posix(), -1))
    for p, rel in iter_files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        _, n = rewrite(text, rel)
        if n:
            rows.append((rel, rel, n))
    return rows


def write_map(rows, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["old", "new", "replacements (-1 = directory move)"])
        w.writerows(rows)


def git_tracked(root: Path, rel: str) -> bool:
    if not (root / ".git").exists():
        return False
    r = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", rel], capture_output=True)  # noqa: S603, S607
    return r.returncode == 0


def apply(root: Path) -> list[tuple[str, str, int]]:
    for src, dst in moves(root):
        if not src.is_dir():
            sys.exit(f"missing package directory {src} (already renamed?)")
        if dst.exists():
            sys.exit(f"target exists: {dst}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        init = dst.parent / "__init__.py"
        if init.exists():
            sys.exit(f"{init} must not exist: the namespace is PEP 420")
        rel = src.relative_to(root).as_posix()
        if git_tracked(root, rel):
            subprocess.run(["git", "-C", str(root), "mv", rel, dst.relative_to(root).as_posix()], check=True)  # noqa: S603, S607
        else:
            shutil.move(str(src), str(dst))
    rows = [(s.relative_to(root).as_posix(), d.relative_to(root).as_posix(), -1) for s, d in moves(root)]
    for p, rel in iter_files(root):
        try:
            raw = p.read_bytes()
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        new, n = rewrite(text, rel)
        if n:
            p.write_bytes(new.encode("utf-8"))  # bytes: line endings stay exactly as they were
            rows.append((rel, rel, n))
    return rows


def ruff_known_first_party(root: Path) -> bool:
    """Make ruff's import sorter treat the namespace (and the api/schemas packages) as first-party."""
    toml = root / "pyproject.toml"
    text = toml.read_text(encoding="utf-8")
    if "known-first-party" in text:
        return False
    block = '\n[tool.ruff.lint.isort]\nknown-first-party = ["triagepilot", "triagepilot_api", "triagepilot_schemas", "evals"]\n'
    anchor = "[tool.ruff.lint.per-file-ignores]"
    text = text.replace(anchor, block.lstrip("\n") + "\n" + anchor, 1) if anchor in text else text + block
    toml.write_text(text, encoding="utf-8", newline="")
    return True


def leftovers(root: Path) -> list[str]:
    out = []
    for p, rel in iter_files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        keeps = KEEP.get(rel, ())
        for i, line in enumerate(text.splitlines(), 1):
            if RX.search(line) and not any(k in line for k in keeps):
                out.append(f"{rel}:{i}: {line.strip()[:140]}")
    for old, proj in PACKAGES.items():
        if (root / proj / old).exists():
            out.append(f"directory still present: {proj}/{old}")
    for proj in {p for p in PACKAGES.values()}:
        if (root / proj / NAMESPACE / "__init__.py").exists():
            out.append(f"{proj}/{NAMESPACE}/__init__.py exists (the namespace must stay implicit)")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["plan", "apply", "check"])
    ap.add_argument("--root", default=".")
    ap.add_argument("--map", default="docs/audit/restructure/namespace-map.csv")
    ap.add_argument("--no-ruff", action="store_true", help="skip the ruff isort step")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    if a.mode == "check":
        left = leftovers(root)
        print("\n".join(left) if left else "no leftovers")
        return 1 if left else 0
    rows = plan(root) if a.mode == "plan" else apply(root)
    mp = Path(a.map) if Path(a.map).is_absolute() else root / a.map
    write_map(rows, mp)
    files = [r for r in rows if r[2] >= 0]
    print(f"{a.mode}: {len(PACKAGES)} directories, {len(files)} files, {sum(r[2] for r in files)} replacements; map: {mp}")
    if a.mode == "apply" and not a.no_ruff:
        added = ruff_known_first_party(root)
        print("pyproject.toml: added ruff known-first-party" if added else "pyproject.toml: known-first-party already set")
        # the interpreter running this script has ruff (the repo's venv): no `uv run`, which would sync an environment first
        r = subprocess.run([sys.executable, "-m", "ruff", "check", "--select", "I", "--fix", "--quiet", "."], cwd=root)  # noqa: S603
        print(f"ruff import sort exit code {r.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
