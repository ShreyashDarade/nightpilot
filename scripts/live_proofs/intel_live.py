#!/usr/bin/env python3
"""Live proof that threat intelligence comes from the REAL datasets mounted at /app/datasets (lane T), through the public API over HTTPS.

    python scripts/live_proofs/intel_live.py [--base https://triagepilot.localhost:8443] [--tenant a]

Datasets: data/datasets (scripts/datasets/datasets.py fetch; MANIFEST.json records url, version and sha256 of each). Checks:
  1. /v1/intel/lookup for a real CISA KEV CVE (taken from the fetched catalogue, newest-added first) -> an observation from the KEV source
  2. /v1/intel/lookup for a real IP address taken from the replayed OTRF Mordor telemetry -> no known-bad match (a lab address is not threat intel)
  3. /v1/intel/techniques -> the number of ATT&CK techniques the API knows (from the MITRE STIX bundle), and T1003.001's name and description
Exit code 0 only when every check holds. Stdlib only; no values from the dataset are printed beyond the indicator being asked about.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_check import ROOT, call, need  # noqa: E402

DS = ROOT / "data/datasets"


def real_kev_cve() -> str:
    kev = json.loads((DS / "cisa-kev/known_exploited_vulnerabilities.json").read_text(encoding="utf-8"))
    vulns = sorted(kev["vulnerabilities"], key=lambda v: v.get("dateAdded", ""), reverse=True)
    return vulns[0]["cveID"]


def real_mordor_ip() -> str:
    pat = re.compile(rb'"(?:SourceIp|DestinationIp|IpAddress)"\s*:\s*"((?:\d{1,3}\.){3}\d{1,3})"')
    for f in sorted((DS / "otrf-mordor").glob("*/*.json")):
        with f.open("rb") as fh:
            for line in fh:
                m = pat.search(line)
                if m:
                    ip = ipaddress.ip_address(m.group(1).decode())
                    if not ip.is_loopback and not ip.is_unspecified and not ip.is_link_local:
                        return str(ip)
    raise SystemExit("no IP address found in the Mordor telemetry")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://triagepilot.localhost:8443")
    ap.add_argument("--tenant", default="a", choices=["a", "b"])
    a = ap.parse_args()
    pw = (ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    st, d = call(a.base, "POST", "/v1/auth/login", body={"email": f"analyst@{a.tenant}.scan.example", "password": pw})
    login = need(st, d, "login")
    token = login.get("access_token") or login["token"]
    ok_all = True

    cve = real_kev_cve()
    st, d = call(a.base, "GET", f"/v1/intel/lookup?indicator={cve}", token)
    r = need(st, d, "lookup KEV CVE")
    kev_hit = [o for o in r["observations"] if "kev" in json.dumps(o).lower() or "cisa" in json.dumps(o).lower()]
    good = r["type"] == "cve" and r["verdict"] != "no_intel" and bool(kev_hit)
    ok_all &= good
    print(f"{'PASS' if good else 'FAIL'} KEV CVE {cve}: type={r['type']} verdict={r['verdict']} observations={len(r['observations'])} from KEV={len(kev_hit)} sources={r.get('sources_checked')}")
    if r["observations"]:
        print("       first observation:", json.dumps(r["observations"][0])[:300])

    ip = real_mordor_ip()
    st, d = call(a.base, "GET", f"/v1/intel/lookup?indicator={ip}", token)
    r = need(st, d, "lookup Mordor IP")
    good = r["type"] == "ip" and r["verdict"] in ("no_intel", "allowlisted") and not r["observations"]
    ok_all &= good
    print(f"{'PASS' if good else 'FAIL'} Mordor IP {ip}: type={r['type']} verdict={r['verdict']} observations={len(r['observations'])} (a lab address must NOT match threat intel)")

    st, d = call(a.base, "GET", "/v1/intel/techniques", token)
    rows = need(st, d, "techniques")
    good = len(rows) >= 700
    ok_all &= good
    print(f"{'PASS' if good else 'FAIL'} ATT&CK techniques known to the API: {len(rows)} (expected 706 from the STIX bundle)")
    t = next((x for x in rows if x["technique"] == "T1003.001"), None)
    good = t is not None and len(t.get("description", "")) > 80
    ok_all &= good
    print(f"{'PASS' if good else 'FAIL'} T1003.001: {t and t['name']!r} tactics={t and t['tactics']} description={((t or {}).get('description') or '')[:160]!r}")
    print("INTEL LIVE PROOF:", "PASS" if ok_all else "FAIL")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
