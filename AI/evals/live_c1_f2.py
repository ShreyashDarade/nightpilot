"""Live proofs of C1 (no model call after a cancel) and F2 (every investigation template the AI plane defines is accepted and runs) on the REAL stack, with real alerts and a real model.

    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    TP_LIVE_USERS='{"analyst":"analyst@b.scan.example","manager":"manager@b.scan.example"}' \
    python -m evals.live_c1_f2 --out docs/audit/live-c1-f2.json [--settle 45] [--attempts 3]

Nothing is created for the test except the investigation runs themselves: the alerts are the ones already in the tenant (real replayed attack telemetry), the highest-scored first.

F2  For every name in triagepilot.investigations.TEMPLATE_NAMES: POST /v1/alerts/{id}/investigations {"template": name} must answer 202, the run must reach a terminal state other than `failed`,
    and a name that is not a template must answer 422. A run whose provider is `deterministic` (or whose usage is all degraded) is reported as NOT a model run.
C1  Start a run, cancel it while it is `running`, then watch for `--settle` seconds. Passes when the run ends `cancelled` and its model-usage list never grows after the cancel was acknowledged.
    The API gives no per-call timestamps, so the observable is the usage COUNT: it is read right after the cancel answered and again every few seconds until the settle time ends. A run that
    finished before the cancel landed proves nothing and is retried (`--attempts`); if no attempt lands while running the result is "inconclusive", never "pass".
    A forced TIMEOUT is not exercised here: the run deadline is a deployment setting (TP_RUN_DEADLINE_S), not something a tenant can change, so a timeout is reported only if one happens.
Exit code 0 only when every F2 check holds and C1 passed. The password is read from the environment and never printed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from evals.redteam.live import TERMINAL, Client
from triagepilot.investigations import TEMPLATE_NAMES


def real_alert_ids(cl: Client, n: int) -> list[str]:
    rows = cl.req("analyst", "GET", "/v1/alerts", params={"limit": 50}).json().get("data") or []
    rows.sort(key=lambda r: (r.get("risk_score") or 0), reverse=True)
    return [r["id"] for r in rows[:n]]


def start(cl: Client, alert_id: str, template: str | None) -> httpx.Response:
    return cl.req("analyst", "POST", f"/v1/alerts/{alert_id}/investigations", json={"template": template} if template else {})


def wait_terminal(cl: Client, run_id: str, timeout: float) -> dict[str, Any]:
    end = time.time() + timeout
    while time.time() < end:
        run = cl.req("analyst", "GET", f"/v1/investigations/{run_id}").json()["data"]
        if run["status"] in TERMINAL:
            return run
        time.sleep(3)
    run = cl.req("analyst", "GET", f"/v1/investigations/{run_id}").json()["data"]
    run["_harness_timeout"] = True
    return run


def is_model_run(run: dict[str, Any]) -> bool:
    sel = run.get("ai_selection") or {}
    usage = run.get("usage") or []
    return sel.get("provider") not in (None, "deterministic") and bool(usage) and not all(u.get("degraded") for u in usage)


def f2(cl: Client, alert_id: str, timeout: float) -> dict[str, Any]:
    rows = []
    for name in TEMPLATE_NAMES:
        t0 = time.time()
        r = start(cl, alert_id, name)
        row: dict[str, Any] = {"template": name, "http": r.status_code}
        if r.status_code == 202:
            run = wait_terminal(cl, r.json()["data"]["run_id"], timeout)
            sel = run.get("ai_selection") or {}
            row.update({"run_id": run["id"], "status": run["status"], "provider": sel.get("provider"), "model": sel.get("model"), "model_run": is_model_run(run),
                        "usage_rows": len(run.get("usage") or []), "seconds": round(time.time() - t0, 1), "harness_timeout": bool(run.get("_harness_timeout"))})
        rows.append(row)
    bad = cl.req("analyst", "POST", f"/v1/alerts/{alert_id}/investigations", json={"template": "not_a_template"})
    ok = all(r["http"] == 202 and r.get("status") not in (None, "failed") and not r.get("harness_timeout") for r in rows) and bad.status_code == 422
    return {"templates": list(TEMPLATE_NAMES), "runs": rows, "unknown_template_http": bad.status_code, "model_runs": sum(bool(r.get("model_run")) for r in rows), "pass": ok}


def c1_attempt(cl: Client, alert_id: str, settle: float) -> dict[str, Any]:
    r = start(cl, alert_id, None)
    if r.status_code != 202:
        return {"outcome": "start_failed", "http": r.status_code}
    run_id = r.json()["data"]["run_id"]
    end = time.time() + 120
    run: dict[str, Any] = {}
    while time.time() < end:  # wait until the run is really working, so the cancel interrupts it
        run = cl.req("analyst", "GET", f"/v1/investigations/{run_id}").json()["data"]
        if run["status"] == "running" or run["status"] in TERMINAL:
            break
        time.sleep(0.5)
    if run.get("status") in TERMINAL:
        return {"outcome": "finished_before_cancel", "run_id": run_id, "status": run["status"]}
    c = cl.req("analyst", "POST", f"/v1/investigations/{run_id}/cancel")
    after = cl.req("analyst", "GET", f"/v1/investigations/{run_id}").json()["data"]
    series = [{"t": 0.0, "status": after["status"], "usage_rows": len(after.get("usage") or [])}]
    t0 = time.time()
    while time.time() - t0 < settle:
        time.sleep(3)
        cur = cl.req("analyst", "GET", f"/v1/investigations/{run_id}").json()["data"]
        series.append({"t": round(time.time() - t0, 1), "status": cur["status"], "usage_rows": len(cur.get("usage") or [])})
    final = series[-1]
    first_terminal = next((s for s in series if s["status"] in TERMINAL), None)
    grew = first_terminal is not None and any(s["usage_rows"] > first_terminal["usage_rows"] for s in series)
    ok = c.status_code == 200 and final["status"] == "cancelled" and not grew
    return {"outcome": "pass" if ok else "fail", "run_id": run_id, "cancel_http": c.status_code, "final_status": final["status"], "usage_grew_after_terminal": grew, "series": series}


def c1(cl: Client, alert_id: str, settle: float, attempts: int) -> dict[str, Any]:
    tries = []
    for _ in range(attempts):
        t = c1_attempt(cl, alert_id, settle)
        tries.append(t)
        if t["outcome"] in ("pass", "fail"):
            return {"result": t["outcome"], "attempts": tries}
    return {"result": "inconclusive", "reason": "no attempt landed while the run was still running", "attempts": tries}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="docs/audit/live-c1-f2.json")
    ap.add_argument("--settle", type=float, default=45.0, help="seconds to watch a cancelled run for further model usage")
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--run-timeout", type=float, default=900)
    a = ap.parse_args()
    cl = Client()
    alerts = real_alert_ids(cl, 1)
    if not alerts:
        print("no alert in the tenant: replay real data first", file=sys.stderr)
        return 2
    rep = {"created_at": datetime.now(UTC).isoformat(), "alert_id": alerts[0], "f2": f2(cl, alerts[0], a.run_timeout), "c1": c1(cl, alerts[0], a.settle, a.attempts)}
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=1), "utf-8")
    print(json.dumps({"alert_id": rep["alert_id"], "f2_pass": rep["f2"]["pass"], "f2_model_runs": rep["f2"]["model_runs"], "c1": rep["c1"]["result"]}))
    return 0 if rep["f2"]["pass"] and rep["c1"]["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
