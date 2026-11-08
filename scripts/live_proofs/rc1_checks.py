#!/usr/bin/env python3
"""Live proofs of the rc1 changes that are not detector stages (run on the rc1 stack, from the Windows host, like detectors_live.py).

    python scripts/live_proofs/rc1_checks.py csp               # POST /csp-report x30 from one address: 20 x 204, then 429; the API log has 20 `triagepilot.csp` lines
    python scripts/live_proofs/rc1_checks.py walg              # one WAL-G base backup through the sidecar, then GET /v1/admin/platform-status: walg_base_backup reason null, last_run_succeeded true
    python scripts/live_proofs/rc1_checks.py platform-status   # GET /v1/admin/platform-status as the tenant-a admin and print every part (build commit/time, alembic, walg, tls, storage)
    python scripts/live_proofs/rc1_checks.py all               # csp, platform-status

Everything is real traffic against the stack: nothing is mocked. The sign-in is the scan admin of tenant a (password file deploy/prod/out/security/.scan-password, never printed).
Output: a JSON summary per stage under deploy/prod/out/live/rc1_checks_<stage>_<UTC>.json and a verdict line; exit status 1 when a stage fails.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detectors_live import BASE, OUT, call, docker, login, need  # noqa: E402

REPORT = {"csp-report": {"document-uri": "https://triagepilot.localhost:8443/", "violated-directive": "script-src-elem", "effective-directive": "script-src-elem",
                         "blocked-uri": "https://blocked.example/x.js", "original-policy": "default-src 'self'", "disposition": "enforce", "status-code": 200}}


def save(stage: str, doc: dict) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / f"rc1_checks_{stage}_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.json"
    p.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return p


def csp() -> bool:
    """30 POSTs from one address through the edge. The API allows 20 per address per minute: expect 20 x 204 then 429 x 10 and 20 log lines."""
    body = json.dumps(REPORT).replace("'", "")
    t0 = docker("exec", "tp-prod-api-1", "date", "-u", "+%Y-%m-%dT%H:%M:%SZ").strip()
    script = (f"for i in $(seq 1 30); do curl -sk -m 10 -o /dev/null -w '%{{http_code}}\\n' --resolve triagepilot.localhost:8443:127.0.0.1 -X POST "
              f"-H 'Content-Type: application/csp-report' --data '{body}' https://triagepilot.localhost:8443/csp-report; done")
    r = subprocess.run(["wsl.exe", "-d", "aura-docker", "--", "bash", "-c", script], capture_output=True, text=True, timeout=180, check=False)
    seen = [c.strip() for c in r.stdout.splitlines() if c.strip()]
    lines = docker("logs", "--since", t0, "tp-prod-api-1")
    n_log = sum(1 for ln in lines.splitlines() if "triagepilot.csp" in ln)
    # a sample line, to show it carries directive and blocked URL and no query string
    sample = next((ln for ln in lines.splitlines() if "triagepilot.csp" in ln), "")[:300]
    ok = seen.count("204") == 20 and seen.count("429") == 10 and n_log == 20
    doc = {"stage": "csp", "since": t0, "status_codes": {c: seen.count(c) for c in sorted(set(seen))}, "api_csp_log_lines": n_log, "sample_log_line": sample, "verdict": "PASS" if ok else "FAIL"}
    print(json.dumps(doc, indent=1))
    save("csp", doc)
    return ok


def status() -> dict:
    tok = login("a", "admin")
    st, d = call(BASE, "GET", "/v1/admin/platform-status", tok)
    return need(st, d, "GET /v1/admin/platform-status")


def platform_status() -> bool:
    data = status()
    print(json.dumps(data, indent=1)[:3000])
    build = data.get("build") or {}
    ok = build.get("reason") is None and bool(build.get("commit"))
    save("platform-status", {"stage": "platform-status", "data": data, "verdict": "PASS" if ok else "FAIL (build part has a reason or no commit)"})
    return ok


def walg() -> bool:
    """Runs ONE base backup through the sidecar (several minutes, uploads the encrypted base backup to MinIO: needs disk), then reads the API."""
    before = (status().get("walg_base_backup") or {})
    t0 = time.time()
    out = docker("exec", "tp-prod-walg-basebackup-1", "/usr/local/bin/walg-basebackup.sh", "once", timeout=3600)
    print(out[-600:])
    after = (status().get("walg_base_backup") or {})
    ok = after.get("reason") is None and after.get("last_run_succeeded") is True and after.get("last_backup_at") != before.get("last_backup_at")
    doc = {"stage": "walg", "seconds": round(time.time() - t0), "before": before, "after": after, "verdict": "PASS" if ok else "FAIL"}
    print(json.dumps(doc, indent=1))
    save("walg", doc)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["csp", "walg", "platform-status", "all"])
    a = ap.parse_args()
    stages = {"csp": csp, "walg": walg, "platform-status": platform_status}
    todo = ["csp", "platform-status"] if a.stage == "all" else [a.stage]
    results = {s: stages[s]() for s in todo}
    print("VERDICT", {s: ("PASS" if v else "FAIL") for s, v in results.items()})
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
