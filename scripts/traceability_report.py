"""Requirement -> test traceability (release gate 1, spec 18.2.1).

    python scripts/traceability_report.py                # run the linked pytest nodes, check the web test names, write AI/evals/reports/traceability.json, print the table
    python scripts/traceability_report.py --no-run       # only validate the links (nodes/titles exist, reasons present); no test run
    python scripts/traceability_report.py --strict        # exit 1 if any Must requirement has no passing linked test

Inputs (both reviewed by hand, in tests/traceability/):
  requirements.json  FR-001..FR-024 with priority, requirement and acceptance text, extracted from docs/spec/TriagePilot_spec.txt section 5
  links.json         per FR: the concrete tests that prove its ACCEPTANCE CRITERION, each with a one-line reason; a declared coverage rating
                     (strong | partial | weak | none), what is not proven, and who closes the gap

A link is either a pytest node id (`tests/backend/test_x.py::test_y`, `::Class::test`; a parametrised function may be linked by its base id and then ALL its
parameter cases must pass) or a web test (`web:vitest:<path>::<test title>` / `web:playwright:<path>::<test title>`), whose title must occur in that file. Web tests
are checked for EXISTENCE only (the Vitest and Playwright runs are their own CI jobs).

LANES. A link may carry `"lane": "postgres"` when its test needs a real Postgres (row-level security, append-only triggers) and SKIPS on the default SQLite run. The default
run accepts a skip for those links only because every requirement also has at least one DEFAULT-lane test that passes (a link without a lane); `--postgres-admin-url <dsn>`
additionally runs the postgres-lane links against Postgres and records them as `postgres_lane` results, and then they must
pass. `--postgres-admin-url postgresql+psycopg://postgres:<pw>@127.0.0.1:<port>/postgres` (a superuser DSN of any Postgres 16 with pg_trgm) makes the script do all of it: it creates a
throwaway database, runs `alembic upgrade head`, lets the NON-owner role `triagepilot_app` log in (RLS and the audit/case-timeline append-only grants only bind a non-owner), runs the
postgres-lane nodes as that role, and drops the database. (The tests' fixtures seed with reset, so each run needs a fresh empty database.)

Output: AI/evals/reports/traceability.json (per link: status passed | failed | skipped | missing, tests run), a hash of the inputs so a stale report is detectable, and a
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
REPORT = ROOT / "AI" / "evals" / "reports" / "traceability.json"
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
            if link.get("lane", "default") not in ("default", "postgres"):
                problems.append(f"{r['id']}: link {node}: lane must be default or postgres")
            if len(reason) < 20:
                problems.append(f"{r['id']}: link {node} needs a reason (one line saying how it proves the acceptance criterion)")
            why = web_node_exists(node) if node.startswith("web:") else pytest_node_exists(node)
            if why:
                problems.append(f"{r['id']}: link {node}: {why}")
    return problems


# ---------------------------------------------------------------- running the linked pytest nodes


def _node_from_junit(classname: str, name: str) -> str:
    parts = classname.split(".")
    for i in range(len(parts), 0, -1):
        cand = "/".join(parts[:i]) + ".py"
        if (ROOT / cand).is_file():
            return "::".join([cand, *parts[i:], name])
    return f"{classname}::{name}"


def postgres_lane(admin_url: str, nodes: list[str]) -> dict[str, str]:
    """Run `nodes` against a throwaway migrated Postgres database as the non-owner app role; returns the same {node: state} map as run_pytest."""
    import os
    import secrets
    from urllib.parse import urlsplit, urlunsplit

    import psycopg

    split = urlsplit(admin_url.replace("postgresql+psycopg://", "postgresql://"))
    dbname = f"tp_trace_{secrets.token_hex(4)}"
    pw = secrets.token_urlsafe(12)
    dsn = lambda user, password, db: f"postgresql+psycopg://{user}:{password}@{split.hostname}:{split.port or 5432}/{db}"  # noqa: E731
    admin_dsn = urlunsplit(split)
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{dbname}"')
    try:
        owner_url = dsn(split.username, split.password, dbname)
        env = {**os.environ, "TP_ENV": "test", "TP_DATABASE_URL": owner_url, "TP_JWT_SECRET": "trace-jwt-secret-0123456789abcdef0123456789",
               "TP_RUN_TOKEN_SECRET": "trace-run-secret-0123456789abcdef0123456789", "TP_SECRETS_KEY": "trace-secrets-key-0123456789abcdef0123456789"}
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env, check=True, capture_output=True)
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(f"ALTER ROLE triagepilot_app LOGIN PASSWORD '{pw}'")
            conn.execute(f'GRANT CONNECT ON DATABASE "{dbname}" TO triagepilot_app')
        return run_pytest(nodes, {"TP_TEST_DATABASE_URL": dsn("triagepilot_app", pw, dbname)})
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


def run_pytest(nodes: list[str], env_extra: dict[str, str] | None = None) -> dict[str, str]:
    """{full test node id: passed|failed|skipped} for every test the linked nodes select (read from a junit xml: -rA output has no node id for a skip)."""
    import os
    import tempfile
    import xml.etree.ElementTree as ET

    if not nodes:
        return {}
    with tempfile.TemporaryDirectory() as td:
        xml_path = Path(td) / "junit.xml"
        cmd = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-o", "addopts=", "-q", "--tb=no", f"--junitxml={xml_path}", *nodes]
        subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, **(env_extra or {})})
        out: dict[str, str] = {}
        if xml_path.exists():
            for tc in ET.parse(xml_path).getroot().iter("testcase"):
                kids = {c.tag for c in tc}
                state = "failed" if kids & {"failure", "error"} else "skipped" if "skipped" in kids else "passed"
                out[_node_from_junit(tc.get("classname", ""), tc.get("name", ""))] = state
    return out


def status_for(node: str, results: dict[str, str]) -> tuple[str, int]:
    base = re.sub(r"\[.*\]$", "", node)
    hits = [s for n, s in results.items() if n == node] if "[" in node else [s for n, s in results.items() if re.sub(r"\[.*\]$", "", n) == base]
    if not hits:
        return "missing", 0
    if "failed" in hits:
        return "failed", len(hits)
    if all(s == "skipped" for s in hits):
        return "skipped", len(hits)
    return "passed", len(hits)


def build_report(run: bool, postgres_admin_url: str | None = None) -> dict:
    reqs, links = load_inputs()
    problems = validate_links(reqs, links)
    all_links = [lk for e in links.values() for lk in e.get("links", []) if not lk["node"].startswith("web:")]
    pytest_nodes = sorted({lk["node"] for lk in all_links})
    pg_nodes = sorted({lk["node"] for lk in all_links if lk.get("lane") == "postgres"})
    results = run_pytest(pytest_nodes) if run and not problems else {}
    postgres_url = postgres_admin_url
    pg_results = postgres_lane(postgres_admin_url, pg_nodes) if run and not problems and postgres_admin_url and pg_nodes else {}
    rows = []
    for r in reqs:
        e = links.get(r["id"], {"links": [], "coverage": "none", "gap": "no entry", "owner": ""})
        out_links = []
        for lk in e.get("links", []):
            node = lk["node"]
            lane = lk.get("lane", "default")
            pg = None
            if node.startswith("web:"):
                status, n = ("exists" if not web_node_exists(node) else "missing"), 1
            elif run:
                status, n = status_for(node, results)
                if lane == "postgres":
                    pg = status_for(node, pg_results)[0] if postgres_url else "not_run"
                    if status == "skipped":
                        status = "skipped_needs_postgres"  # expected on the default lane; the requirement's default-lane links carry the proof
            else:
                status, n = "not_run", 0
            entry = {"node": node, "kind": "web" if node.startswith("web:") else "pytest", "lane": lane, "reason": lk["reason"], "status": status, "tests_run": n}
            if lane == "postgres":
                entry["postgres_lane"] = pg
            out_links.append(entry)
        passing = [x for x in out_links if x["status"] == "passed" and x["lane"] == "default"]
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
            "failed_links": [f"{r['id']}: {x['node']}" for r in rows for x in r["links"] if x["status"] in ("failed", "missing", "skipped") or x.get("postgres_lane") in ("failed", "missing")],
            "postgres_lane": {"ran": bool(postgres_url), "links": sum(1 for r in rows for x in r["links"] if x["lane"] == "postgres"),
                              "passed": sum(1 for r in rows for x in r["links"] if x.get("postgres_lane") == "passed")},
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
    pg = s["postgres_lane"]
    print(f"Postgres lane: {pg['links']} links, {'ran, ' + str(pg['passed']) + ' passed' if pg['ran'] else 'not run on this report (use --postgres-admin-url)'}")
    for g in s["must_not_strong"]:
        print(f"  gap {g['id']} ({g['coverage']}, owner {g['owner']}): {g['gap'][:160]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--postgres-admin-url", help="superuser DSN of a Postgres 16: runs the postgres-lane links on a throwaway migrated database as the non-owner app role")
    a = ap.parse_args(argv)
    rep = build_report(run=not a.no_run, postgres_admin_url=a.postgres_admin_url)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(rep, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print_table(rep)
    bad = bool(rep["link_problems"]) or (a.strict and rep["summary"]["must_without_passing_link"])
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
