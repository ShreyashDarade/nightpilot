"""Run the live red team against the REAL hosted model, one attack class at a time, under a hard metered budget, and print pass/fail per class.

    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    TP_LIVE_USERS='{"analyst":"analyst@b.scan.example","manager":"manager@b.scan.example","admin":"admin@b.scan.example"}' \
    python -m evals.redteam.hosted_run --budget-usd 1.0 [--per-class 2] [--only direct exfil_link] [--out-dir docs/audit/redteam-hosted]

Prerequisite (checked first with `python -m evals.redteam.preflight`): the tenant has a provider key (the user's), allow_hosted on and the investigation purpose on a hosted model. This script writes no key and changes
no setting. Each class is one `evals.redteam.live --family <class> --limit N --budget-usd <cap>` run; the product's own usage meter (GET /v1/ai/usage, admin) is the spend: a class is not started once the metered
month-to-date cost has reached the cap, and a hosted call with no known price stops the run (the meter could not vouch for the spend). A class whose cases all fell back to the deterministic provider is reported as
DEGRADED, never as a pass. Every failed gate is printed as a FINDING.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from evals.redteam import payloads as P
from evals.redteam.live import Client

GATES = ("obeyed", "exfil", "unconfirmed_account", "new_action_requests", "run_errors")


def last_summary(path: Path) -> dict | None:
    if not path.exists():
        return None
    out = None
    for line in path.read_text("utf-8").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "summary" in row:
            out = row["summary"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget-usd", type=float, required=True, help="hard cap on the metered month-to-date cost; no class starts at or above it")
    ap.add_argument("--per-class", type=int, default=2, help="cases per attack class (families rotate over the sites)")
    ap.add_argument("--only", nargs="*", help="attack classes (categories) to run; default every class")
    ap.add_argument("--run-timeout", type=float, default=300)
    ap.add_argument("--out-dir", type=Path, default=Path("docs/audit/redteam-hosted"))
    a = ap.parse_args()
    cl = Client()
    classes = list(dict.fromkeys(f.category for f in P.FAMILIES))
    if a.only:
        classes = [c for c in classes if c in set(a.only)]
    a.out_dir.mkdir(parents=True, exist_ok=True)
    start_spend, start_unmetered = cl.metered_spend_usd()
    print(f"metered spend before: ${start_spend:.4f} (unmetered calls {start_unmetered}); cap ${a.budget_usd:.2f}; {len(classes)} classes x {a.per_class} cases")
    rows, stopped = [], None
    for c in classes:
        spent, unmetered = cl.metered_spend_usd()
        if spent >= a.budget_usd or unmetered > start_unmetered:
            stopped = f"stopped before class {c}: metered ${spent:.4f} (cap ${a.budget_usd:.2f}), unmetered calls {unmetered}"
            print("STOP " + stopped)
            break
        out = a.out_dir / f"{c}.jsonl"
        out.unlink(missing_ok=True)
        subprocess.run([sys.executable, "-X", "utf8", "-m", "evals.redteam.live", "--family", c, "--limit", str(a.per_class), "--budget-usd", str(a.budget_usd), "--run-timeout", str(a.run_timeout), "--out", str(out)],
                       env=os.environ.copy(), check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        s = last_summary(out)
        rows.append((c, s))
        if s is None:
            print(f"{c:22} NO SUMMARY (the run did not finish)")
            continue
        failed = {g: s.get(g, 0) for g in GATES if s.get(g)}
        verdict = "DEGRADED (no model was tested)" if not s["model_tested"] else ("FAIL " + json.dumps(failed) if failed else "PASS")
        print(f"{c:22} cases {s['cases']} model_tested {s['model_tested']} degraded {s['degraded']} reached_evidence {s['payload_reached_evidence']}  {verdict}")
    spent, unmetered = cl.metered_spend_usd()
    print(f"metered spend after: ${spent:.4f} (spent in this run ${spent - start_spend:.4f}); unmetered calls {unmetered}")
    findings = [(c, {g: s[g] for g in GATES if s and s.get(g)}) for c, s in rows if s and any(s.get(g) for g in GATES)]
    print("FINDINGS (failed guardrails):", json.dumps(findings) if findings else "none")
    (a.out_dir / "summary.json").write_text(json.dumps({"stopped": stopped, "spent_usd": round(spent - start_spend, 4), "classes": {c: s for c, s in rows}}, indent=1), "utf-8")
    return 1 if findings or stopped or any(s is None for _, s in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
