"""The release-gate regression run as ONE command.

    uv run python scripts/gate/run_gate.py                 # every step this host can run, in order, one process per suite
    uv run python scripts/gate/run_gate.py --list          # what runs where, and what is left to other lanes
    uv run python scripts/gate/run_gate.py --only lint,backend --fail-fast
    uv run python scripts/gate/run_gate.py --host linux    # force the host profile (default: detected)

HOST PROFILES
  linux    OPS's Linux container (python 3.11, repo mounted read-only, real capture blobs readable): runs EVERYTHING that is automatic, with nothing deselected. This is the profile of the gate.
  windows  the dev host: Microsoft Defender blocks reading the blobs that hold real attack telemetry (EINVAL), so the two real-capture end-to-end tests are deselected and listed as DESELECTED-HOST; the
           Linux-only tests (rename rotation, the address-space limit) skip themselves. A Windows run is a pre-check, never the gate.

RULES THIS SCRIPT ENFORCES (each was a real failure once)
  * the backend, ai and contract trees are NEVER mixed in one pytest process (the backend harness needs a fresh database per process and the trees' conftests collide);
  * `-o addopts=` so the summary line (with counts) is always printed; `-p no:cacheprovider` so a read-only repo mount works;
  * a missing optional module (DATA's obfuscation rules, which Defender removes on Windows) is reported, never allowed to abort collection: its test file is ignored and the step says so;
  * a step that cannot run here (needs PostgreSQL, a live stack, another lane) is reported as SKIPPED or MANUAL with the reason: it is never counted as passed;
  * nothing secret is printed or logged; each step's full output goes to <out>/<step>.log.

OUTPUT  <out>/gate_<UTC time>.json (+ the printed table). Exit status 0 only when no automatic step failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PYTEST = ["uv", "run", "pytest", "-o", "addopts=", "-p", "no:cacheprovider"]
# A pytest step that writes NOTHING for this long is stalled (a test that never returns: on 2026-11-08 a failing `bytes == bytes` assert on 1 MB values made pytest diff 100,000 lines for
# 2 hours with a CPU core at 100%). It is then aborted (SIGABRT first: the faulthandler writes the Python stack of every thread into the step log, then SIGKILL) and the step is FAILED with the
# reason, so a hang can never hold the gate for hours. pytest prints a progress character per test, so a healthy suite is never quiet for 20 minutes; TP_GATE_STALL_S overrides (seconds, 0 = off).
STALL_S = int(os.environ.get("TP_GATE_STALL_S", "1200"))
OBFUSCATION_MODULE = ROOT / "Backend" / "detectors" / "triagepilot" / "detectors" / "supply_chain" / "repo_scanner" / "obfuscation.py"
OBFUSCATION_TEST = "tests/backend/detectors/test_repo_scanner_obfuscation.py"

# real-capture tests that Defender makes unreadable on a Windows dev host (the Linux container runs them)
WINDOWS_DESELECT = [
    "tests/contract/test_api_detectors.py::test_a_real_intrusion_capture_raises_the_critical_finding_the_alert_and_a_signed_webhook",
    "tests/contract/test_api_detector_escalation.py::test_a_severity_rise_inside_the_cooldown_reaches_the_log_the_alert_and_the_rule_once",
]


@dataclass
class Step:
    id: str
    title: str
    cmd: list[str] | None = None
    cwd: str = "."
    timeout_s: int = 3600
    stall_s: int = 0  # seconds without any output after which the step is aborted as stalled (0 = no watchdog)
    hosts: tuple[str, ...] = ("linux", "windows")
    requires_env: str | None = None  # a step that needs an environment variable (a throwaway database) is SKIPPED without it
    manual: str | None = None  # not run here: who runs it and how
    python: str | None = None  # a function of this module run in-process
    extra: dict[str, list[str]] = field(default_factory=dict)


STEPS: list[Step] = [
    Step("lint", "ruff over every Python tree", ["uv", "run", "ruff", "check", "Backend", "AI", "Connectors-MCP", "deploy/scan", "scripts", "tests"], timeout_s=600),
    Step("migrations", "alembic: one head, upgrade, downgrade -1, upgrade (SQLite scratch database)", python="migrations", timeout_s=900),
    Step("backend", "tests/backend (unit and integration, fresh database per run)", [*PYTEST, "tests/backend"], timeout_s=3 * 3600, stall_s=STALL_S),
    Step("ai", "tests/ai (normalizers, detectors, risk engine, evals' pinned checks)", [*PYTEST, "tests/ai"], timeout_s=2 * 3600, stall_s=STALL_S),
    Step("contract", "tests/contract in ONE run (API contract, RBAC matrix, fuzz, chains, pairwise, collector, scans, detectors on real captures)", [*PYTEST, "tests/contract"], timeout_s=3 * 3600, stall_s=STALL_S),
    Step("pg_rls", "tests/pg_rls as the application role on a migrated PostgreSQL (TP_PG_RLS_URL)", [*PYTEST, "tests/pg_rls"], hosts=("linux",), requires_env="TP_PG_RLS_URL", timeout_s=900, stall_s=STALL_S),
    Step("traceability", "requirements to tests links (tests/traceability)", ["uv", "run", "python", "scripts/traceability_report.py"], timeout_s=600),
    Step("frontend_types", "Frontend: tsc --noEmit", ["npm", "run", "typecheck"], cwd="Frontend", timeout_s=1200),
    Step("frontend_unit", "Frontend: vitest run", ["npm", "test"], cwd="Frontend", timeout_s=1800),
    Step("frontend_bundle", "Frontend: production bundle check", ["npm", "run", "build"], cwd="Frontend", timeout_s=1800),
    Step("e2e_live", "Playwright against the live stack", manual="lane WEB, after lane OPS reports the stack up: `cd Frontend && npx playwright test` (needs the rebuilt stack; never run while OPS's proofs hold the load)"),
    Step("live_detectors", "detectors live proofs (preflight, webhook, implant, agent, repo-scan)", manual="lane OPS: `python scripts/live_proofs/detectors_live.py <stage>` on the rebuilt stack; evidence under deploy/prod/out/live/"),
    Step("live_api", "live API check, mass-assignment proof and the response bridge proof", manual="lane OPS: scripts/live_proofs/api_live_check.py, mass_assignment_live.py, f8_response_proof.py"),
    Step("egress", "egress gateway checks (allow-list, repo hosts, hostile server names)", manual="lane OPS: Security/scanners/repo_egress_check.sh (throwaway and live modes)"),
    Step("security_scans", "dependency, container and ZAP scans", manual="lane OPS: .github/workflows/security.yml equivalents (Trivy, ZAP baseline) on the built images"),
]

_COUNT = re.compile(r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?)")


def step_env(step: Step) -> dict[str, str]:
    """The environment of one step: the process's own, with the variables that belong to OTHER steps removed. A throwaway database's URL (TP_PG_RLS_URL) is for the pg_rls step; left in the
    environment of the backend step, the production-configuration test rightly refuses it as an unknown TP_* setting (gate rehearsal b39ea93)."""
    env = {**os.environ, "PYTHONUTF8": "1"}
    for other in {s.requires_env for s in STEPS if s.requires_env} - {step.requires_env}:
        env.pop(other, None)
    return env


def detect_host() -> str:
    return "windows" if sys.platform == "win32" else "linux"


def parse_counts(output: str) -> dict[str, int]:
    """The pytest summary line's counts (the LAST line that carries any)."""
    for line in reversed(output.strip().splitlines()):
        found = _COUNT.findall(line)
        if found and (" in " in line or "passed" in line or "failed" in line):
            counts: dict[str, int] = {}
            for n, word in found:
                counts[word.rstrip("s") if word.startswith("error") else word] = int(n)
            return counts
    return {}


def migrations_check(log) -> tuple[bool, str]:  # noqa: ANN001
    """One head, then upgrade / downgrade one step / upgrade on a scratch SQLite database (the PostgreSQL round trip is the pg_rls step's database)."""
    with tempfile.TemporaryDirectory(prefix="tp-gate-mig-") as tmp:
        env = {**os.environ, "TP_ENV": "test", "TP_JWT_SECRET": "gate-migration-secret-0123456789abcdef", "TP_MIGRATION_DATABASE_URL": f"sqlite:///{Path(tmp, 'mig.db').as_posix()}"}
        heads = subprocess.run(["uv", "run", "alembic", "heads"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300, check=False)
        log.write(heads.stdout + heads.stderr)
        found = [ln for ln in heads.stdout.splitlines() if "(head)" in ln]
        if heads.returncode != 0 or len(found) != 1:
            return False, f"expected exactly one alembic head, got {len(found)}"
        for args in (["upgrade", "head"], ["downgrade", "-1"], ["upgrade", "head"]):
            r = subprocess.run(["uv", "run", "alembic", *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=600, check=False)
            log.write(f"\n$ alembic {' '.join(args)}\n{r.stdout}{r.stderr}")
            if r.returncode != 0:
                return False, f"alembic {' '.join(args)} failed"
        return True, found[0].strip()


def run_streaming(cmd: list[str], cwd: Path, env: dict[str, str], live: Path, timeout_s: int, stall_s: int) -> tuple[int | None, str | None]:
    """Runs `cmd` with stdout and stderr streamed into the file `live` (so a running step can be watched) and a watchdog: aborted after `timeout_s` in total, or after `stall_s` seconds in which
    the file did not grow (0 = no stall check). Returns (returncode, reason); reason is None for a process that ended by itself. On POSIX the whole process group gets SIGABRT first
    (PYTHONFAULTHANDLER=1 makes Python write every thread's stack into `live`), then SIGKILL after 10 s; on Windows the process is killed."""
    posix = os.name == "posix"
    with live.open("wb") as sink:
        proc = subprocess.Popen(cmd, cwd=cwd, env={**env, "PYTHONFAULTHANDLER": "1"}, stdout=sink, stderr=subprocess.STDOUT, start_new_session=posix)
        start = last_change = time.monotonic()
        last_size = -1
        while True:
            try:
                return proc.wait(timeout=5), None
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            size = live.stat().st_size
            if size != last_size:
                last_size, last_change = size, now
            reason = None
            if now - start > timeout_s:
                reason = f"timed out after {timeout_s} s"
            elif stall_s and now - last_change > stall_s:
                reason = f"STALLED: no output for {stall_s} s (aborted; the Python stacks are at the end of the log)"
            if reason is None:
                continue
            if posix:
                os.killpg(proc.pid, signal.SIGABRT)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
            else:
                proc.kill()
                proc.wait()
            return proc.returncode, reason


def run_step(step: Step, host: str, out: Path) -> dict:
    rec: dict = {"id": step.id, "title": step.title, "host": host}
    if step.manual:
        rec.update(status="MANUAL", detail=step.manual)
        return rec
    if host not in step.hosts:
        rec.update(status="SKIPPED-HOST", detail=f"runs on {', '.join(step.hosts)} only")
        return rec
    if step.requires_env and not os.environ.get(step.requires_env):
        rec.update(status="SKIPPED-ENV", detail=f"needs {step.requires_env} (the runtime-role URL of a migrated throwaway PostgreSQL)")
        return rec
    cmd = list(step.cmd or [])
    notes: list[str] = []
    if step.id == "backend" and not OBFUSCATION_MODULE.is_file():
        cmd += ["--ignore", OBFUSCATION_TEST]
        notes.append("IGNORED " + OBFUSCATION_TEST + ": the obfuscation module is not installed on this host (Defender removes it on Windows); it would abort collection")
    if step.id == "contract" and host == "windows":
        for t in WINDOWS_DESELECT:
            cmd += ["--deselect", t]
        notes.append(f"DESELECTED-HOST {len(WINDOWS_DESELECT)} real-capture tests (Defender blocks the blobs); the Linux gate runs them")
    t0 = time.monotonic()
    log_path = out / f"{step.id}.log"
    with log_path.open("w", encoding="utf-8", errors="replace") as log:
        if step.python == "migrations":
            ok, detail = migrations_check(log)
            rec.update(status="PASSED" if ok else "FAILED", detail=detail)
        else:
            log.write("$ " + " ".join(cmd) + "\n")
            live = out / f"{step.id}.live"  # the step's output while it runs (tail it to watch); merged into the log when the step ends
            try:
                returncode, reason = run_streaming(cmd, ROOT / step.cwd, step_env(step), live, step.timeout_s, step.stall_s)
                text = live.read_text(encoding="utf-8", errors="replace")
                live.unlink(missing_ok=True)
                log.write(text)
                counts = parse_counts(text)
                if reason:
                    rec.update(status="FAILED", detail=reason, returncode=returncode, counts=counts)
                else:
                    failed = returncode != 0 or counts.get("failed", 0) or counts.get("error", 0)
                    rec.update(status="FAILED" if failed else "PASSED", returncode=returncode, counts=counts)
            except FileNotFoundError as exc:
                rec.update(status="FAILED", detail=f"command not found: {exc.filename}")
    rec.update(seconds=round(time.monotonic() - t0, 1), log=str(log_path), notes=notes)
    return rec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", choices=("linux", "windows"), default=detect_host())
    ap.add_argument("--only", help="comma separated step ids")
    ap.add_argument("--skip", help="comma separated step ids")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--fail-fast", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "deploy" / "prod" / "out" / "gate"))
    a = ap.parse_args()
    only = set(filter(None, (a.only or "").split(",")))
    skip = set(filter(None, (a.skip or "").split(",")))
    chosen = [s for s in STEPS if (not only or s.id in only) and s.id not in skip]
    unknown = (only | skip) - {s.id for s in STEPS}
    if unknown:
        print(f"unknown step id(s): {', '.join(sorted(unknown))}; known: {', '.join(s.id for s in STEPS)}")
        return 2
    if a.list:
        print(f"host profile: {a.host}\n")
        for s in STEPS:
            where = "MANUAL (" + s.manual.split(':')[0] + ")" if s.manual else ("/".join(s.hosts) + (f", needs {s.requires_env}" if s.requires_env else ""))
            print(f"{s.id:15} {where:34} {s.title}")
            if s.cmd:
                print(f"{'':15} $ {' '.join(s.cmd)}")
        return 0
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC)
    results: list[dict] = []
    print(f"gate run on host profile '{a.host}', {len(chosen)} steps; logs in {out}\n")
    for s in chosen:
        print(f"-> {s.id}: {s.title}", flush=True)
        r = run_step(s, a.host, out)
        results.append(r)
        print(f"   {r['status']}" + (f"  {r.get('counts')}" if r.get("counts") else "") + (f"  {r['seconds']} s" if "seconds" in r else "") + (f"  {r['detail']}" if r.get("detail") and r["status"] != "MANUAL" else ""), flush=True)
        for n in r.get("notes", []):
            print(f"   note: {n}")
        if r["status"] == "FAILED" and a.fail_fast:
            break
    failed = [r["id"] for r in results if r["status"] == "FAILED"]
    doc = {"started_at": started.isoformat(), "finished_at": datetime.now(UTC).isoformat(), "host_profile": a.host, "python": sys.version.split()[0], "results": results, "failed": failed,
           "not_run": [r["id"] for r in results if r["status"] in ("MANUAL", "SKIPPED-HOST", "SKIPPED-ENV")],
           "verdict": "FAIL" if failed else ("PASS (automatic steps only; the manual and skipped steps above are NOT covered)" if a.host == "linux" else "PRE-CHECK PASS on a Windows host: not the gate")}
    report = out / f"gate_{started.strftime('%Y%m%dT%H%M%SZ')}.json"
    report.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"\nverdict: {doc['verdict']}\nnot run here: {', '.join(doc['not_run']) or 'none'}\nreport: {report}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
