"""Latency benchmark for the hot API paths (spec 14.1). Async httpx against a running stack that holds real data (see scripts/datasets/replay.py).

    uv run python scripts/bench.py --base-url https://triagepilot.localhost:8443 --ca-file deploy/prod/certs/caddy-root.crt         --manager-email <soc_manager user> --l2-email <analyst_l2 user> --password-file <file with the Keycloak password>
    uv run python scripts/bench.py ... --measured 200 --concurrency 4 --json out.json
    uv run python scripts/bench.py ... --strict            # also fail when the p95 TARGET (not just the SLO) is missed

Both users sign in through the stack's Keycloak (authorization code + PKCE, scripts/keycloak_login.py): no local passwords, no demo accounts.

Prints a p50/p95/p99 table and exits non-zero if any SLO is missed. Two thresholds per endpoint:
  * SLO    - the contract's hard limit (non-AI p95 < 500 ms; alert detail < 2 s; kickoff < 300 ms; 7-day hunt < 1 s)
  * target - the stretch goal for the hot paths (p95 < 150 ms), reported always, enforced only with --strict
Kickoff POSTs create real investigation runs on the tenant's real alerts. The password is read from --password-file or $TP_BENCH_PASSWORD and
is never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
from keycloak_login import SignInError, sign_in


@dataclass
class Case:
    name: str
    method: str
    path: str
    slo_ms: float = 500.0
    target_ms: float | None = 150.0
    body: dict | None = None
    role: str = "manager"
    idempotent_post: bool = False
    samples: list[float] = field(default_factory=list)
    errors: int = 0
    max_samples: int | None = None


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return float("nan")
    s = sorted(vals)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


async def discover(client: httpx.AsyncClient, hdr: dict[str, str]) -> tuple[str, list[str]]:
    r = await client.get("/v1/alerts?limit=200", headers=hdr)
    r.raise_for_status()
    alerts = r.json()["data"]
    detail = next((a["id"] for a in alerts if a["priority"] in ("critical", "high")), alerts[0]["id"])
    fresh = [a["id"] for a in alerts if a["status"] in ("new", "triaging")]
    return detail, fresh


def build_cases(detail_id: str, kickoff_ids: list[str], kickoff_n: int) -> list[Case]:
    now = datetime.now(UTC).replace(microsecond=0)
    hunt = {"filters": {}, "window_from": (now - timedelta(days=7)).isoformat().replace("+00:00", "Z"),
            "window_to": now.isoformat().replace("+00:00", "Z"), "group_by": "host", "limit": 200}
    cases = [
        Case("GET /me", "GET", "/v1/me"),
        Case("GET /system/health", "GET", "/v1/system/health"),
        Case("GET /overview", "GET", "/v1/overview"),
        Case("GET /alerts (50)", "GET", "/v1/alerts?limit=50"),
        Case("GET /alerts (filtered)", "GET", "/v1/alerts?status=new&priority=high&limit=50"),
        Case("GET /alerts/{id}", "GET", f"/v1/alerts/{detail_id}", slo_ms=2000.0),
        Case("GET /incidents", "GET", "/v1/incidents"),
        Case("GET /cases", "GET", "/v1/cases?limit=50"),
        Case("GET /reports/soc-metrics", "GET", "/v1/reports/soc-metrics?tz=UTC", target_ms=None),
        Case("GET /intel/techniques", "GET", "/v1/intel/techniques", target_ms=None),
        Case("POST /hunts/run (7d, 200)", "POST", "/v1/hunts/run", slo_ms=1000.0, target_ms=None, body=hunt),
    ]
    if kickoff_n > 0 and kickoff_ids:
        cases.append(Case("POST /alerts/{id}/investigations (kickoff)", "POST", "KICKOFF", slo_ms=300.0, target_ms=None,
                          role="l2", idempotent_post=True, max_samples=min(kickoff_n, len(kickoff_ids))))
    return cases


async def one(client: httpx.AsyncClient, case: Case, hdr: dict[str, str], kickoff_ids: list[str], idx: int) -> float | None:
    path = case.path
    headers = dict(hdr)
    if case.path == "KICKOFF":
        if idx >= len(kickoff_ids):
            return None
        path = f"/v1/alerts/{kickoff_ids[idx]}/investigations"
    if case.idempotent_post:
        headers["Idempotency-Key"] = f"bench-{uuid.uuid4().hex}"
    t0 = time.perf_counter()
    r = await client.request(case.method, path, headers=headers, json=case.body if case.method == "POST" else None)
    dt = (time.perf_counter() - t0) * 1000
    if r.status_code >= 400:
        if r.status_code == 409 and case.path == "KICKOFF":
            return None  # a run is already active on that alert: not a latency sample
        case.errors += 1
        return None
    return dt


async def run_case(client: httpx.AsyncClient, case: Case, hdr: dict[str, str], kickoff_ids: list[str], warmup: int, measured: int,
                   concurrency: int) -> None:
    n_warm = 0 if case.path == "KICKOFF" else warmup
    n_meas = case.max_samples or measured
    for i in range(n_warm):
        await one(client, case, hdr, kickoff_ids, i)
    counter = {"i": 0}
    sem = asyncio.Semaphore(concurrency)

    async def worker() -> None:
        async with sem:
            i = counter["i"]
            counter["i"] += 1
            dt = await one(client, case, hdr, kickoff_ids, i)
            if dt is not None:
                case.samples.append(dt)

    await asyncio.gather(*(worker() for _ in range(n_meas)))


def verdict(case: Case, strict: bool) -> str:
    p95 = pct(case.samples, 0.95)
    if not case.samples or case.errors and not case.samples:
        return "NO DATA"
    if p95 > case.slo_ms:
        return "SLO MISS"
    if case.target_ms is not None and p95 > case.target_ms:
        return "TARGET MISS" if strict else "ok (over target)"
    return "ok"


def render(cases: list[Case], strict: bool) -> str:
    head = f"{'endpoint':46} {'n':>4} {'err':>3} {'p50':>8} {'p95':>8} {'p99':>8} {'max':>8} {'SLO':>6} {'target':>7}  result"
    lines = [head, "-" * len(head)]
    for c in cases:
        s = c.samples
        lines.append(
            f"{c.name:46} {len(s):>4} {c.errors:>3} {pct(s, .5):>8.1f} {pct(s, .95):>8.1f} {pct(s, .99):>8.1f} {max(s) if s else float('nan'):>8.1f} "
            f"{c.slo_ms:>6.0f} {(f'{c.target_ms:.0f}' if c.target_ms else '-'):>7}  {verdict(c, strict)}"
        )
    lines.append("(ms; p95 is compared with the SLO; 'target' is the hot-path stretch goal)")
    return "\n".join(lines)


async def main_async(a: argparse.Namespace) -> int:
    verify: bool | str = a.ca_file or True
    try:
        password = open(a.password_file, encoding="utf-8").read().strip() if a.password_file else os.environ["TP_BENCH_PASSWORD"]
        mgr = sign_in(a.base_url, a.manager_email, password, verify=verify).headers
        l2 = sign_in(a.base_url, a.l2_email, password, verify=verify).headers
    except (KeyError, OSError):
        print("no password: pass --password-file or set TP_BENCH_PASSWORD", file=sys.stderr)
        return 2
    except (SignInError, httpx.HTTPError) as exc:
        print(f"cannot sign in through Keycloak at {a.base_url}: {exc}", file=sys.stderr)
        return 2
    async with httpx.AsyncClient(base_url=a.base_url, timeout=30.0, headers={"Accept-Encoding": "gzip"}, verify=verify) as client:
        detail_id, fresh = await discover(client, mgr)
        cases = build_cases(detail_id, fresh, a.kickoff)
        for case in cases:
            hdr = l2 if case.role == "l2" else mgr
            await run_case(client, case, hdr, fresh, a.warmup, a.measured, a.concurrency)
        # response-shape checks that the latency work promises
        health = await client.get("/v1/system/health", headers=mgr)
        sqlite_dev = health.status_code == 200 and health.json()["data"].get("search") == "basic"  # "basic" = no Postgres
        probe = await client.get("/v1/alerts?limit=50", headers=mgr)
        enc, timing = probe.headers.get("content-encoding"), probe.headers.get("server-timing")
    print(render(cases, a.strict))
    if sqlite_dev:
        print("note: this API runs on SQLite (dev only): writers serialize, so write paths such as the investigation kickoff can queue "
              "behind other runs' writes. Production targets Postgres; measure there for release numbers.")
    print(f"\nlist response: content-encoding={enc or 'identity'}, server-timing={timing or 'absent'}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"at": datetime.now(UTC).isoformat(), "base_url": a.base_url, "warmup": a.warmup, "measured": a.measured,
                       "concurrency": a.concurrency, "results": [{
                           "endpoint": c.name, "n": len(c.samples), "errors": c.errors, "p50": pct(c.samples, .5), "p95": pct(c.samples, .95),
                           "p99": pct(c.samples, .99), "mean": statistics.fmean(c.samples) if c.samples else None, "slo_ms": c.slo_ms,
                           "target_ms": c.target_ms, "result": verdict(c, a.strict)} for c in cases]}, fh, indent=2)
    bad = [c for c in cases if verdict(c, a.strict) in {"SLO MISS", "TARGET MISS", "NO DATA"}]
    if bad:
        print("FAILED: " + ", ".join(f"{c.name} ({verdict(c, a.strict)})" for c in bad), file=sys.stderr)
        return 1
    print("all SLOs met")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="https://triagepilot.localhost:8443")
    ap.add_argument("--ca-file", help="CA bundle to trust (the stack's local CA root, deploy/prod/certs/caddy-root.crt)")
    ap.add_argument("--manager-email", required=True, help="a soc_manager user of the tenant, as it exists in Keycloak")
    ap.add_argument("--l2-email", required=True, help="an analyst_l2 user of the same tenant (investigation kickoff)")
    ap.add_argument("--password-file", help="file holding the users' Keycloak password (else $TP_BENCH_PASSWORD)")
    ap.add_argument("--warmup", type=int, default=20)
    ap.add_argument("--measured", type=int, default=100)
    ap.add_argument("--concurrency", type=int, default=1, help="1 = sequential latency; >1 measures under load")
    ap.add_argument("--kickoff", type=int, default=10, help="investigation kickoff samples (creates real runs); 0 disables")
    ap.add_argument("--strict", action="store_true", help="also fail when the p95 target (150 ms hot paths) is missed")
    ap.add_argument("--json", help="write results to this file")
    return asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
