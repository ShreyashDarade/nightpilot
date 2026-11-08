"""Summarise a k6 CSV run of scripts/loadtest/triagepilot.js (stdlib only).

    python scripts/loadtest/analyze.py deploy/prod/out/steady.csv --mode steady --steady 300 --burst 60 --recover 180 --batch 25 --eps 500
    python scripts/loadtest/analyze.py deploy/prod/out/step.csv --mode step --steps 100,200,300 --step-s 60 --batch 25

Per endpoint and phase: n, errors, p50/p95/p99 against the SLOs (spec 14.1 + docs/contracts/api.md Phase 3).
steady mode also reports the achieved ingest rate per phase, dropped iterations, and the queue-recovery time after the
2x burst: the first moment after the burst from which every 10 s window's ingest p95 is back within
max(1.5 x steady p95, steady p95 + 100 ms) for at least 30 s.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict

# endpoint -> (SLO p95 ms, hot-path target p95 ms or None, source)
SLO = {
    "POST /ingest/events": (10_000, None, "spec 14.1 ingest ack p95 < 10 s"),
    "GET /alerts/{id}": (2_000, None, "spec 14.1 alert detail p95 < 2 s"),
    "POST /alerts/{id}/investigations": (300, None, "api.md kickoff p95 < 300 ms (spec 14.1: < 5 s)"),
    "POST /hunts/run": (1_000, None, "api.md hunt p95 < 1 s"),
    "POST /reports": (500, None, "non-AI write p95 < 500 ms"),
    "GET /reports/soc-metrics": (500, None, "non-AI read p95 < 500 ms"),
}
HOT = {"GET /me", "GET /system/health", "GET /overview", "GET /alerts", "GET /alerts (filtered)", "GET /incidents", "GET /cases"}
for h in HOT:
    SLO[h] = (500, 150, "non-AI read p95 < 500 ms; hot-path target 150 ms")


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return float("nan")
    s = sorted(vals)
    k = (len(s) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def load(path: str):
    reqs, trends, dropped = [], defaultdict(list), defaultdict(float)
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            m, ts, v = row["metric_name"], float(row["timestamp"]), float(row["metric_value"])
            if m == "http_req_duration":
                reqs.append((ts, row.get("name") or row.get("url"), v, row.get("status", ""), row.get("expected_response") == "true",
                             row.get("scenario", "")))
            elif m == "dropped_iterations":
                dropped[row.get("scenario", "")] += v
            elif m in ("tp_report_ready_ms", "tp_investigation_complete_ms"):
                trends[m].append(v)
            elif m == "tp_ingest_lag_ms":
                # placed at the moment the probe event was SENT (the sample is recorded when its alert became visible)
                trends["lag"].append((ts - v / 1000.0, v))
    return reqs, trends, dropped


def table(rows, phase_label: str, fails: list[str] | None = None) -> list[str]:
    by = defaultdict(list)
    errs = defaultdict(int)
    for _, name, v, _status, ok, _ in rows:
        if name in ("POST /auth/login",):
            continue
        if ok:
            by[name].append(v)
        else:
            errs[name] += 1
    out = [f"\n### {phase_label}", "",
           "| endpoint | n | errors | p50 ms | p95 ms | p99 ms | SLO p95 | result |", "|---|---:|---:|---:|---:|---:|---|---|"]
    order = sorted(by.keys() | errs.keys(), key=lambda n: (n not in SLO, n))
    for name in order:
        vals = by.get(name, [])
        slo, target, _src = SLO.get(name, (None, None, ""))
        p95 = pct(vals, 0.95)
        if slo is None:
            res = "info"
        elif not vals:
            res = "NO DATA"
        elif p95 > slo:
            res = "**MISS**"
        elif target and p95 > target:
            res = "ok (over 150 ms target)"
        else:
            res = "ok"
        if fails is not None and slo is not None:
            phase = phase_label.split(" (")[0]
            if res in ("NO DATA", "**MISS**"):
                fails.append(f"{phase}: {name} {res.strip('*')} (p95 {p95:.0f} ms, SLO {slo} ms)")
            n_all = len(vals) + errs.get(name, 0)
            if n_all and errs.get(name, 0) / n_all > 0.01:
                fails.append(f"{phase}: {name} error rate {errs[name] / n_all:.1%} (> 1%)")
        out.append(f"| {name} | {len(vals)} | {errs.get(name, 0)} | {pct(vals, .5):.0f} | {p95:.0f} | {pct(vals, .99):.0f} | "
                   f"{f'< {slo} ms' if slo else '-'} | {res} |")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--mode", choices=["steady", "step", "reads"], default="steady")
    ap.add_argument("--steady", type=int, default=300)
    ap.add_argument("--burst", type=int, default=60)
    ap.add_argument("--recover", type=int, default=180)
    ap.add_argument("--ramp", type=int, default=20)
    ap.add_argument("--batch", type=int, default=25)
    ap.add_argument("--eps", type=int, default=500)
    ap.add_argument("--steps", default="100,200,300,400,500,600")
    ap.add_argument("--step-s", type=int, default=60)
    ap.add_argument("--json")
    ap.add_argument("--gate", action="store_true", help="exit 1 unless every release-gate-5 criterion passes (steady mode)")
    a = ap.parse_args()
    fails: list[str] = []
    reqs, trends, dropped = load(a.csv)
    if not reqs:
        print("no http_req_duration samples")
        return 1
    if a.mode == "reads":
        print("\n".join(table([r for r in reqs if r[5] == "reads"], "hot reads only")))
        return 0
    # k6 setup() requests come before the scenarios: anchor t0 at the first ingest request
    t0 = min(ts for ts, name, *_ in reqs if name == "POST /ingest/events") - 1
    lines: list[str] = []
    summary: dict = {"dropped_iterations": dict(dropped)}

    if a.mode == "step":
        steps = [int(x) for x in a.steps.split(",")]
        lines += ["| target eps | achieved eps | ingest p50 ms | p95 ms | p99 ms | errors | verdict |", "|---:|---:|---:|---:|---:|---:|---|"]
        summary["steps"] = []
        for i, eps in enumerate(steps):
            lo, hi = t0 + i * a.step_s + 10, t0 + (i + 1) * a.step_s   # skip the first 10 s of each step
            vals = [v for ts, n, v, st, ok, _ in reqs if n == "POST /ingest/events" and lo <= ts < hi and ok]
            errs = sum(1 for ts, n, v, st, ok, _ in reqs if n == "POST /ingest/events" and lo <= ts < hi and not ok)
            achieved = len(vals) * a.batch / max(1, hi - lo)
            p95 = pct(vals, .95)
            sustained = achieved >= 0.95 * eps and p95 < 10_000 and errs == 0
            lines.append(f"| {eps} | {achieved:.0f} | {pct(vals, .5):.0f} | {p95:.0f} | {pct(vals, .99):.0f} | {errs} | "
                         f"{'sustained' if sustained else 'NOT sustained'} |")
            summary["steps"].append({"target_eps": eps, "achieved_eps": round(achieved, 1), "p95_ms": round(p95, 1), "errors": errs,
                                     "sustained": sustained})
        lines.append(f"\ndropped iterations (VUs exhausted): {dict(dropped) or 0}")
    else:
        ramp_end = t0 + a.ramp
        burst_start = ramp_end + a.steady
        burst_end = burst_start + a.burst
        end = burst_end + a.recover
        phases = {"steady state": (ramp_end, burst_start), "2x burst": (burst_start, burst_end), "recovery": (burst_end, end + 30)}
        for label, (lo, hi) in phases.items():
            rows = [r for r in reqs if lo <= r[0] < hi]
            ing = [r for r in rows if r[1] == "POST /ingest/events" and r[4]]
            secs = max(1.0, min(hi, end) - lo)
            lines += table(rows, f"{label} ({secs:.0f} s): achieved ingest {len(ing) * a.batch / secs:.0f} events/s",
                           fails if label == "steady state" else None)
            summary[label] = {"achieved_eps": round(len(ing) * a.batch / secs, 1)}
        # queue recovery. "Lag" = time from sending an event until its alert is visible: the lag probe measures it end to end
        # (with async intake the ingest ack only means stored + queued). Without probe samples (old runs), fall back to the ack.
        lag = sorted(trends.pop("lag", []))
        if lag:
            series, label, win, need = lag, "end-to-end lag (lag probe: send -> alert visible)", 30, 2
        else:
            series = [(ts, v) for ts, n, v, st, ok, _ in reqs if n == "POST /ingest/events" and ok]
            label, win, need = "ingest ack latency (no lag probe samples)", 10, 3
        steady_vals = [v for ts, v in series if burst_start - 120 <= ts < burst_start]
        base = pct(steady_vals, .95)
        limit = max(1.5 * base, base + (2000 if lag else 100))
        windows = []
        t = burst_end
        while t < end:
            vals = [v for ts, v in series if t <= ts < t + win]
            windows.append((t - burst_end, pct(vals, .95) if vals else float("nan")))
            t += win
        rec = None
        for i in range(len(windows)):
            tail = windows[i:i + need]
            if len(tail) == need and all(not math.isnan(p) and p <= limit for _, p in tail):
                rec = windows[i][0]
                break
        burst_vals = [v for ts, v in series if burst_start <= ts < burst_end]
        ack = [v for ts, n, v, st, ok, _ in reqs if n == "POST /ingest/events" and ok and ramp_end <= ts < burst_start]
        lines.append("\n### Ingest ack and lag (spec 14.1: ack p95 < 10 s; back to normal lag within 30 min after a 2x burst)\n")
        lines.append(f"- ingest ack (steady): p50 {pct(ack, .5):.0f} ms, p95 {pct(ack, .95):.0f} ms, p99 {pct(ack, .99):.0f} ms")
        if lag:
            for ph, (lo, hi) in phases.items():
                pv = [v for ts, v in lag if lo <= ts < hi]
                lines.append(f"- end-to-end lag, {ph}: n={len(pv)} p50 {pct(pv, .5):.0f} ms, p95 {pct(pv, .95):.0f} ms, max {max(pv) if pv else float('nan'):.0f} ms")
                summary.setdefault(ph, {})["lag_p95_ms"] = pct(pv, .95)
        lines.append(f"- recovery measured on: {label}")
        lines.append(f"- steady p95 (last 120 s before the burst): {base:.0f} ms; 'normal lag' threshold: {limit:.0f} ms")
        lines.append(f"- burst p95 / max: {pct(burst_vals, .95):.0f} ms / {max(burst_vals) if burst_vals else float('nan'):.0f} ms")
        lines.append("- recovery time: " + (f"**{rec:.0f} s** after the burst ended" if rec is not None else
                                            f"NOT recovered within the {a.recover} s observation window"))
        lines.append(f"- p95 per {win} s window after the burst (s: ms): " +
                     ", ".join(f"{int(w)}: {p:.0f}" for w, p in windows[:20]))
        lines.append(f"- dropped iterations (VUs exhausted): {dict(dropped) or 0}")
        if ack and pct(ack, .95) > 10_000:
            fails.append(f"ingest ack p95 {pct(ack, .95):.0f} ms > 10 s (spec 14.1)")
        summary["recovery_seconds"] = rec
        steady_eps = summary["steady state"]["achieved_eps"]
        if steady_eps < 0.95 * a.eps:
            fails.append(f"steady state: achieved {steady_eps:.0f} events/s < 95% of the {a.eps} events/s target")
        if rec is None or rec > 1800:
            fails.append("queue recovery: not back to normal lag within the observation window (spec: 30 min)")
        n_ingest = sum(1 for r in reqs if r[1] == "POST /ingest/events")
        if dropped.get("ingest", 0) > 0.01 * max(1, n_ingest):
            fails.append(f"ingest: {dropped['ingest']:.0f} dropped iterations (the generator could not keep the schedule)")
        # `base` is the p95 of the series the recovery is measured on over the last 120 s before the burst: the END-TO-END lag (send -> alert visible) when lag-probe samples exist,
        # else the ingest ack latency. The old key name said "ingest" and was read as the ack latency; it stays as an alias for one release.
        summary["steady_e2e_lag_p95_ms_last120s" if lag else "steady_ingest_ack_p95_ms_last120s"] = base
        summary["steady_series"] = label
        summary["steady_ingest_p95_ms"] = base   # DEPRECATED alias of the key above (remove after the next release)
        for m, vals in trends.items():
            lines.append(f"- {m}: n={len(vals)} p50={pct(vals, .5):.0f} p95={pct(vals, .95):.0f} max={max(vals):.0f}")
            summary[m] = {"n": len(vals), "p50": pct(vals, .5), "p95": pct(vals, .95)}
        done = trends.get("tp_investigation_complete_ms", [])
        if not done or pct(done, .95) > 60_000:
            fails.append("investigation completion: p95 >= 60 s or no completed run (spec 14.1)")
    if a.mode == "steady":
        lines.append("\n### Release gate 5 (load): " + ("PASS" if not fails else "FAIL"))
        lines += [f"- {f}" for f in fails]
        summary["gate"] = {"pass": not fails, "failures": fails}
    print("\n".join(lines))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, default=str)
    return 1 if (a.gate and a.mode == "steady" and fails) else 0


if __name__ == "__main__":
    raise SystemExit(main())
