#!/usr/bin/env python3
"""Compares two runs of the live security scanners (ZAP baseline + API scan, Schemathesis) and prints ONLY what is new.

    python deploy/scan/security_compare.py <previous security dir> <new security dir>

Each directory holds what Security/scanners/run_all.sh writes: zap/baseline.json, zap/api.json, schemathesis/junit.xml.

A ZAP finding is the tuple (plugin id, method, URI with ids replaced by {id}, parameter); the risk code is kept for the report. A Schemathesis failure is the tuple (test name, first line of the
failure message). "New" = in the new run, not in the previous one. "Gone" = in the previous run only (shown as a count, with the first few). Nothing is judged here: whether a new finding is
a false positive is decided against Security/exceptions/triaged_false_positives.json and the evidence files, by a person. Exit status 0 always (this is a report); 2 when an input is missing.
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

_ID = re.compile(r"(?<=/)(?:[a-z]{2,6}_[0-9A-Z]{20,}|[0-9a-f]{8}-[0-9a-f-]{27}|\d{2,})(?=/|\?|$)")
RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def norm(uri: str) -> str:
    return _ID.sub("{id}", uri.split("#")[0])


def zap_keys(path: Path) -> dict[tuple, str]:
    if not path.is_file():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    out: dict[tuple, str] = {}
    for site in doc.get("site", []):
        for alert in site.get("alerts", []):
            risk = RISK.get(str(alert.get("riskcode")), "?")
            for ins in alert.get("instances") or [{}]:
                out[(alert.get("pluginid"), ins.get("method", ""), norm(ins.get("uri", "")), ins.get("param", ""))] = f"{risk}: {alert.get('name', alert.get('alert', ''))}"
    return out


def st_keys(path: Path) -> dict[tuple, str]:
    if not path.is_file():
        return {}
    out: dict[tuple, str] = {}
    for case in ET.parse(path).getroot().iter("testcase"):
        for child in case:
            if child.tag in ("failure", "error"):
                msg = (child.attrib.get("message") or (child.text or "")).strip().splitlines()
                first = (msg[0] if msg else "")[:160]
                out[(case.attrib.get("name", ""), first)] = child.tag
    return out


def section(title: str, prev: dict, new: dict, fmt) -> int:
    added = [k for k in new if k not in prev]
    gone = [k for k in prev if k not in new]
    print(f"\n== {title}: previous {len(prev)}, new run {len(new)}; NEW {len(added)}, gone {len(gone)}")
    for k in sorted(added, key=str)[:60]:
        print("   NEW  ", fmt(k, new[k]))
    if len(added) > 60:
        print(f"   ... and {len(added) - 60} more new")
    for k in sorted(gone, key=str)[:8]:
        print("   gone ", fmt(k, prev[k]))
    if len(gone) > 8:
        print(f"   ... and {len(gone) - 8} more gone")
    return len(added)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    prev, new = Path(sys.argv[1]), Path(sys.argv[2])
    for d in (prev, new):
        if not d.is_dir():
            print(f"no such directory: {d}", file=sys.stderr)
            return 2
    total = 0
    zf = lambda k, v: f"{v}  [{k[1]} {k[2]} param={k[3] or '-'} plugin {k[0]}]"  # noqa: E731
    total += section("ZAP baseline (the console)", zap_keys(prev / "zap/baseline.json"), zap_keys(new / "zap/baseline.json"), zf)
    total += section("ZAP API scan (OpenAPI)", zap_keys(prev / "zap/api.json"), zap_keys(new / "zap/api.json"), zf)
    total += section("Schemathesis failures", st_keys(prev / "schemathesis/junit.xml"), st_keys(new / "schemathesis/junit.xml"), lambda k, v: f"{v}: {k[0]}: {k[1]}")
    print(f"\nTOTAL NEW: {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
