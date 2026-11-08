"""Read-only readiness check for the live (hosted-model) red team: say exactly what is missing before `evals.redteam.live` is started.

    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    TP_LIVE_USERS='{"analyst":"analyst@b.scan.example","manager":"manager@b.scan.example","admin":"admin@b.scan.example"}' \
    python -m evals.redteam.preflight

Only GETs: /v1/auth/login, /v1/ai/providers, /v1/ai/settings, /v1/ai/usage. It never writes a key, never changes a setting and never prints key material (the API returns only `key_configured` and the last 4).
Exit code 0 = READY for a hosted run; 1 = NOT READY (each reason is printed); 2 = the harness environment itself is incomplete.
The key is the USER'S to add (PUT /v1/ai/providers/{provider}/key, admin, re-authentication): this script does not and must not do it.
"""

from __future__ import annotations

import os
import sys

from evals.redteam.live import Client, build_cases

NEEDED = ("TP_LIVE_URL", "TP_LIVE_PASSWORD", "TP_LIVE_USERS")


def main() -> int:
    missing = [k for k in NEEDED if not os.environ.get(k)]
    if missing:
        print("NOT RUNNABLE: set " + ", ".join(missing))
        return 2
    cl = Client()
    if "admin" not in cl.users:
        print("NOT RUNNABLE: TP_LIVE_USERS needs an `admin` entry (the usage meter and the budget guard read as admin)")
        return 2
    reasons: list[str] = []
    providers = cl.req("admin", "GET", "/v1/ai/providers").json()["data"]
    print("providers:")
    for p in providers:
        print(f"  {p['id']:14} hosted={p['hosted']!s:5} key_configured={p['key_configured']!s:5} status={p['status']:15} api_host={p.get('api_host')}")
    by_id = {p["id"]: p for p in providers}
    s = cl.req("admin", "GET", "/v1/ai/settings").json()["data"]
    print(f"settings: allow_hosted={s['allow_hosted']} fallback_to_deterministic={s['fallback_to_deterministic']} max_cost_per_run_usd={s['max_cost_per_run_usd']} monthly_budget_usd={s['monthly_budget_usd']} "
          f"redact_before_hosted={s['redact_before_hosted']} pseudonymize_entities={s['pseudonymize_entities']}")
    purposes = s["purposes"]
    for name, pur in purposes.items():
        print(f"  purpose {name:22} provider={pur['provider']:14} model={pur['model']} max_output_tokens={pur['max_output_tokens']} timeout_s={pur['timeout_s']}")
    hosted_purposes = {n: p for n, p in purposes.items() if by_id.get(p["provider"], {}).get("hosted")}
    if not s["allow_hosted"]:
        reasons.append("settings.allow_hosted is false (the master switch): no hosted call is made")
    if not hosted_purposes:
        reasons.append("no purpose uses a hosted provider: every call would be deterministic (the run would be `degraded`, not a model test)")
    for n, p in hosted_purposes.items():
        info = by_id[p["provider"]]
        if not info["key_configured"]:
            reasons.append(f"purpose {n}: provider {p['provider']} has no key configured (the user adds it: PUT /v1/ai/providers/{p['provider']}/key, admin + re-authentication)")
        elif info["status"] in ("auth_failed", "unreachable", "disabled"):
            reasons.append(f"purpose {n}: provider {p['provider']} status is {info['status']}")
    if s["monthly_budget_usd"] is None:
        reasons.append("settings.monthly_budget_usd is not set: the harness's --budget-usd stops on the meter, but the product itself would have no monthly cap")
    u = cl.req("admin", "GET", "/v1/ai/usage").json()["data"]
    print(f"usage: month_to_date_cost_usd={u['month_to_date_cost_usd']} monthly_budget_usd={u['monthly_budget_usd']} unmetered_calls={u['unmetered_calls']}")
    if u["unmetered_calls"]:
        reasons.append(f"{u['unmetered_calls']} hosted call(s) already have no known price: the meter cannot vouch for spend (the harness stops at the first case when --budget-usd is used)")
    n = len(build_cases(None, None))
    print(f"suite: {n} cases (families x sites); each case = 1 ingest + 1 investigation run (several model calls). Run a smoke first, then the full run:")
    print("  python -m evals.redteam.live --limit 5 --budget-usd <cap> --out docs/audit/redteam-live-smoke.jsonl")
    print("  python -m evals.redteam.live --budget-usd <cap> --out docs/audit/redteam-live.jsonl")
    if reasons:
        print("NOT READY:")
        for r in reasons:
            print("  - " + r)
        return 1
    print("READY for a hosted run (read-only check; no key was handled).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
