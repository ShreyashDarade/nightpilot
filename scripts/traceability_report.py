"""Requirement -> test traceability (release gate 1, spec 18.2.1).

    python scripts/traceability_report.py                # run the linked pytest nodes, check the web test names, write evals/reports/traceability.json, print the table
    python scripts/traceability_report.py --no-run       # only validate the links (nodes/titles exist, reasons present); no test run
    python scripts/traceability_report.py --strict        # exit 1 if any Must requirement has no passing linked test

Inputs (both reviewed by hand, in tests/traceability/):
  requirements.json  FR-001..FR-024 with priority, requirement and acceptance text, extracted from docs/spec/TriagePilot_spec.txt section 5
  links.json         per FR: the concrete tests that prove its ACCEPTANCE CRITERION, each with a one-line reason; a declared coverage rating
                     (strong | partial | weak | none), what is not proven, and who closes the gap

A link is either a pytest node id (`tests/backend/test_x.py::test_y`, `::Class::test`; a parametrised function may be linked by its base id and then ALL its
parameter cases must pass) or a web test (`web:vitest:<path>::<test title>` / `web:playwright:<path>::<test title>`), whose title must occur in that file. Web tests
are checked for EXISTENCE only (the Vitest and Playwright runs are their own CI jobs).

Output: evals/reports/traceability.json (per link: status passed | failed | skipped | missing, tests run), a hash of the inputs so a stale report is detectable, and a
summary. The contract test tests/contract/test_traceability.py fails when a Must requirement has no passing linked test.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRACE = ROOT / "tests" / "traceability"
REPORT = ROOT / "evals" / "reports" / "traceability.json"
WEB_KINDS = ("vitest", "playwright")


def load_inputs() -> tuple[list[dict], dict[str, dict]]:
    reqs = json.loads((TRACE / "requirements.json").read_text("utf-8"))["requirements"]
    links = json.loads((TRACE / "links.json").read_text("utf-8"))["links"]
    return reqs, links


def inputs_hash() -> str:
    h = hashlib.sha256()
    for name in ("requirements.json", "links.json"):
        h.update((TRACE / name).read_bytes())
    return h.hexdigest()[:16]


# ---------------------------------------------------------------- static checks: does the linked test exist


def _defs(path: Path) -> tuple[set[str], dict[str, set[str]]]:
    tree = ast.parse(path.read_text("utf-8"))
    funcs = {n.name for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
    classes = {n.name: {m.name for m in n.body if isinstance(m, ast.FunctionDef | ast.AsyncFunctionDef)} for n in tree.body if isinstance(n, ast.ClassDef)}
    return funcs, classes


def pytest_node_exists(node: str) -> str | None:
    """None if the node's file and function (and class) are defined; else the reason it does not exist."""
    base = re.sub(r"\[.*\]$", "", node)
    parts = base.split("::")
    path = ROOT / parts[0]
    if not path.is_file() or path.suffix != ".py":
        return f"file {parts[0]} does not exist"
    funcs, classes = _defs(path)
    if len(parts) == 2:
        return None if parts[1] in funcs else f"{parts[1]} is not a test function in {parts[0]}"
    if len(parts) == 3:
        return None if parts[1] in classes and parts[2] in classes[parts[1]] else f"{parts[1]}::{parts[2]} is not defined in {parts[0]}"
    return "unsupported node id shape"


def web_node_exists(node: str) -> str | None:
    """`web:<kind>:<path>::<title>`: the file exists and the title string occurs in it."""
    m = re.fullmatch(r"web:(vitest|playwright):([^:]+)::(.+)", node)
    if not m:
        return "web link must look like web:vitest:<path>::<title>"
    path = ROOT / m.group(2)
    if not path.is_file():
        return f"file {m.group(2)} does not exist"
    text = path.read_text("utf-8")
    title = m.group(3)
    return None if title in text else f"title {title!r} does not occur in {m.group(2)}"


def validate_links(reqs: list[dict], links: dict[str, dict]) -> list[str]:
    problems: list[str] = []
    ids = {r["id"] for r in reqs}
    for fr in links:
        if fr not in ids:
            problems.append(f"{fr}: not a requirement in requirements.json")
    for r in reqs:
        entry = links.get(r["id"])
        if entry is None:
            problems.append(f"{r['id']}: has no entry in links.json")
            continue
        if entry.get("coverage") not in ("strong", "partial", "weak", "none"):
            problems.append(f"{r['id']}: coverage must be strong|partial|weak|none")
        if entry.get("coverage") != "strong" and not entry.get("gap"):
            problems.append(f"{r['id']}: a {entry.get('coverage')} requirement must say what is not proven")
        if entry.get("coverage") != "strong" and entry.get("owner") not in ("backend", "frontend", "AI"):
            problems.append(f"{r['id']}: a {entry.get('coverage')} requirement must name its owner (backend|frontend|AI)")
        for link in entry.get("links", []):
            node, reason = link.get("node", ""), (link.get("reason") or "").strip()
            if len(reason) < 20:
                problems.append(f"{r['id']}: link {node} needs a reason (one line saying how it proves the acceptance criterion)")
            why = web_node_exists(node) if node.startswith("web:") else pytest_node_exists(node)
            if why:
                problems.append(f"{r['id']}: link {node}: {why}")
    return problems


# ---------------------------------------------------------------- running the linked pytest nodes


def run_pytest(nodes: list[str]) -> dict[str, str]:
    """{full test node id: PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS} for every test the linked nodes select."""
    if not nodes:
        return {}
    cmd = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-o", "addopts=", "-q", "--tb=no", "-rA", *nodes]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\s+(\S+)", line)
        if m:
            out[m.group(2)] = m.group(1)
    return out


def status_for(node: str, results: dict[str, str]) -> tuple[str, int]:
    base = re.sub(r"\[.*\]$", "", node)
    hits = [s for n, s in results.items() if n == node or re.sub(r"\[.*\]$", "", n) == base] if "[" not in node else [s for n, s in results.items() if n == node]
    if not hits:
        return "missing", 0
    if any(s in ("FAILED", "ERROR") for s in hits):
        return "failed", len(hits)
    if all(s == "SKIPPED" for s in hits):
        return "skipped", len(hits)
    return "passed", len(hits)


def build_report(run: bool) -> dict:
    reqs, links = load_inputs()
    problems = validate_links(reqs, links)
    pytest_nodes = sorted({lk["node"] for e in links.values() for lk in e.get("links", []) if not lk["node"].startswith("web:")})
    results = run_pytest(pytest_nodes) if run and not problems else {}
    rows = []
    for r in reqs:
        e = links.get(r["id"], {"links": [], "coverage": "none", "gap": "no entry", "owner": ""})
        out_links = []
        for lk in e.get("links", []):
            node = lk["node"]
            if node.startswith("web:"):
                status, n = ("exists" if not web_node_exists(node) else "missing"), 1
            elif run:
                status, n = status_for(node, results)
            else:
                status, n = "not_run", 0
            out_links.append({"node": node, "kind": "web" if node.startswith("web:") else "pytest", "reason": lk["reason"], "status": status, "tests_run": n})
        passing = [x for x in out_links if x["status"] == "passed"]
        rows.append({"id": r["id"], "priority": r["priority"], "capability": r["capability"], "coverage": e.get("coverage"), "gap": e.get("gap", ""), "owner": e.get("owner", ""),
                     "links": out_links, "passing_pytest_links": len(passing), "has_passing_link": bool(passing)})
    must = [r for r in rows if r["priority"] == "Must"]
    return {
        "created_at": datetime.now(UTC).isoformat(), "inputs_hash": inputs_hash(), "ran_tests": bool(run and not problems), "link_problems": problems,
        "summary": {
            "requirements": len(rows), "must": len(must), "must_with_passing_link": sum(r["has_passing_link"] for r in must),
            "must_without_passing_link": [r["id"] for r in must if not r["has_passing_link"]],
            "coverage": {k: sum(r["coverage"] == k for r in rows) for k in ("strong", "partial", "weak", "none")},
            "must_not_strong": [{"id": r["id"], "coverage": r["coverage"], "owner": r["owner"], "gap": r["gap"]} for r in must if r["coverage"] != "strong"],
            "failed_links": [f"{r['id']}: {x['node']}" for r in rows for x in r["links"] if x["status"] in ("failed", "missing", "skipped")],
        },
        "requirements": rows,
    }


def print_table(rep: dict) -> None:
    print(f"{'FR':7s} {'prio':7s} {'coverage':9s} {'links':>5s} {'passed':>6s} {'failed':>6s}  capability")
    for r in rep["requirements"]:
        lk = r["links"]
        print(f"{r['id']:7s} {r['priority']:7s} {r['coverage']:9s} {len(lk):5d} {sum(x['status'] == 'passed' for x in lk):6d} {sum(x['status'] in ('failed', 'missing') for x in lk):6d}  {r['capability']}")
    s = rep["summary"]
    print(f"\nMust requirements with a passing linked test: {s['must_with_passing_link']}/{s['must']}; coverage {s['coverage']}")
    if rep["link_problems"]:
        print("LINK PROBLEMS:", *rep["link_problems"], sep="\n  ")
    for g in s["must_not_strong"]:
        print(f"  gap {g['id']} ({g['coverage']}, owner {g['owner']}): {g['gap'][:160]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    rep = build_report(run=not a.no_run)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(rep, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print_table(rep)
    bad = bool(rep["link_problems"]) or (a.strict and rep["summary"]["must_without_passing_link"])
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
