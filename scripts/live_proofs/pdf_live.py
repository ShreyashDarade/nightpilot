#!/usr/bin/env python3
"""Live proof of server-side PDF export on the RUNNING stack, through the public API over real HTTPS (lane T).

    uv run --no-project --with pypdf python scripts/live_proofs/pdf_live.py [--base https://triagepilot.localhost:8443] [--tenant a]

Uses the real replayed alerts (scripts/datasets/replay.py -> the product's wazuh connector -> /v1/alerts). It
  1. signs in as a scan admin, takes the highest-priority alerts the API shows,
  2. opens a case on them (POST /v1/cases),
  3. creates an `incident` report on that case plus an `executive` and a `soc_metrics` report (POST /v1/reports) and waits for them to be ready,
  4. exports each as PDF (GET /v1/reports/{id}/export?format=pdf) and checks: HTTP 200, application/pdf, %PDF- header, X-Export-SHA256 equals the body hash,
     and with pypdf: the page count and that the text of the case (its title, an alert title) is really in the PDF.
PDFs are written to deploy/prod/out/security/pdf/ (git-ignored). Exit code 0 only when every export passed its checks.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_check import CTX, ROOT, call, need  # noqa: E402  (patches *.localhost -> loopback for this process)

OUT = ROOT / "deploy/prod/out/security/pdf"
PRIORITY_ORDER = ["P1", "P2", "P3", "P4", "critical", "high", "medium", "low", "info"]


def get_bytes(base: str, path: str, token: str):
    req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {token}", "Accept": "application/pdf"})
    try:
        with urllib.request.urlopen(req, timeout=120, context=CTX) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://triagepilot.localhost:8443")
    ap.add_argument("--tenant", default="a", choices=["a", "b"])
    a = ap.parse_args()
    try:
        from pypdf import PdfReader
    except ImportError:
        print("pypdf is needed to check page count and text: run with `uv run --no-project --with pypdf python scripts/live_proofs/pdf_live.py`")
        return 2
    pw = (ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    st, d = call(a.base, "POST", "/v1/auth/login", body={"email": f"admin@{a.tenant}.scan.example", "password": pw})
    login = need(st, d, "login")
    token = login.get("access_token") or login["token"]
    st, d = call(a.base, "GET", "/v1/alerts?limit=200", token)
    alerts = need(st, d, "list alerts")
    print(f"alerts visible: {len(alerts)}; fields: {sorted(alerts[0].keys())[:14]}")
    prio_key = "priority" if "priority" in alerts[0] else "severity"
    alerts.sort(key=lambda r: PRIORITY_ORDER.index(r.get(prio_key)) if r.get(prio_key) in PRIORITY_ORDER else 99)
    pick = alerts[:3]
    sev = pick[0].get(prio_key) or "P3"
    title = f"PDF live proof {datetime.now(UTC).strftime('%Y-%m-%d %H:%M')}: {pick[0]['title'][:90]}"
    st, d = call(a.base, "POST", "/v1/cases", token, {"title": title, "severity": sev, "alert_ids": [x["id"] for x in pick], "tags": ["pdf-live-proof"]})
    case = need(st, d, "create case")
    print(f"case {case['id']} on {len(pick)} real alerts (priority {sev}): {case['title'][:100]}")
    now = datetime.now(UTC)
    params = {"window_from": (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "window_to": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "timezone": "UTC", "include_ai_summary": False}
    jobs = [("incident", {**params, "case_id": case["id"]}, "Incident report " + case["id"]), ("executive", params, "Executive report live proof"), ("soc_metrics", params, "SOC metrics live proof")]
    OUT.mkdir(parents=True, exist_ok=True)
    ok_all = True
    for rtype, p, rtitle in jobs:
        st, d = call(a.base, "POST", "/v1/reports", token, {"type": rtype, "title": rtitle, "params": p})
        rid = need(st, d, f"create {rtype} report")["report_id"]
        end, status = time.time() + 120, "?"
        while time.time() < end:
            st, d = call(a.base, "GET", f"/v1/reports/{rid}", token)
            status = need(st, d, "get report").get("status")
            if status in ("ready", "failed"):
                break
            time.sleep(2)
        if status != "ready":
            print(f"FAIL {rtype}: report {rid} is {status}")
            ok_all = False
            continue
        t0 = time.time()
        code, hdr, body = get_bytes(a.base, f"/v1/reports/{rid}/export?format=pdf", token)
        ms = round((time.time() - t0) * 1000)
        hdr = {k.lower(): v for k, v in hdr.items()}
        f = OUT / f"{rtype}-{rid}.pdf"
        if code != 200:
            print(f"FAIL {rtype}: export HTTP {code} {body[:200]!r}")
            ok_all = False
            continue
        f.write_bytes(body)
        reader = PdfReader(io.BytesIO(body))
        text = "\n".join((pg.extract_text() or "") for pg in reader.pages)
        checks = {
            "application/pdf": hdr.get("content-type", "").startswith("application/pdf"),
            "%PDF- header": body[:5] == b"%PDF-",
            "X-Export-SHA256 matches body": hdr.get("x-export-sha256") == hashlib.sha256(body).hexdigest(),
            "has pages": len(reader.pages) >= 1,
            "has text": len(text.strip()) > 100,
        }
        if rtype == "incident":
            checks["case id in text"] = case["id"] in text
            checks["real alert title in text"] = any(x["title"][:30] in text for x in pick)
        good = all(checks.values())
        ok_all &= good
        print(f"{'PASS' if good else 'FAIL'} {rtype:12} report {rid}: {len(body)} bytes, {len(reader.pages)} page(s), {len(text)} chars of text, {ms} ms -> {f.relative_to(ROOT)}")
        for k, v in checks.items():
            if not v:
                print(f"       failed check: {k}")
        sample = " ".join(text.split())[:260]
        print(f"       text: {sample}")
    print("PDF LIVE PROOF:", "PASS" if ok_all else "FAIL", f"(run {uuid.uuid4().hex[:8]})")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
