"""Import the frozen, promotable Sigma subset into a measurement tenant THROUGH THE REAL API, test it there, and promote it with two people.

    # offline, no stack: the same fixture check the API runs (routes/detection/rules.py run_fixtures), on every promotable rule
    python -m evals.real_data.import_pack --dry-run [--fixtures AI/evals/reports/sigma_pack_fixtures.json] [--out docs/audit/sigma_pack_promotion.dryrun.json]

    # against the stack (a dedicated measurement tenant; three distinct signed-in users)
    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    TP_MEAS_USERS='{"author":"responder@...","requester":"manager@...","approver":"admin@..."}' \
    python -m evals.real_data.import_pack --apply --out AI/evals/reports/sigma_pack_promotion.json

What it does, per promotable rule of the frozen fixtures report (evals/real_data/rule_fixtures.py):
  1 builds the rule's Sigma YAML (the release's own text, unchanged) plus a `fixtures:` list: each REAL positive (`expect: match`) and negative (`expect: no_match`) is the capture's own JSON event, re-read by
    (file, physical line) and checked against the recorded sha256 before use; source `winlog`, the shape the runtime evaluates;
  2 --dry-run: runs those fixtures through the PRODUCT'S OWN check (rules.run_fixtures: the real normalizer plus the rule), so a rule whose fixtures do not pass there is never sent;
  3 --apply: POST /v1/rules (author), POST /v1/rules/{id}/test (author), POST /v1/rules/{id}/promote by the requester (records the request) and by the approver (a different person: approves).
The promotion API refuses the author, and refuses the requester approving; that is the product's two-person rule and it is exercised, not bypassed.
Nothing is selected by how a rule behaves on a TEST capture: the subset is the one frozen from the DEV and EVTX/atomics pools. The report records, per rule, every step's answer and the final counts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import yaml

from evals.real_data import rule_fixtures as F

FIXTURES_REPORT = F.REPORT
SCHEMA = "sigma-pack-promotion-1"
MAX_EVENT_BYTES = 64 * 1024  # the API's per-fixture limit (routes/detection/rules.py)
SIGMAHQ_RELEASE_PREFIX = "https://github.com/SigmaHQ/sigma/releases/download/"
SIGMAHQ_LICENSE = "DRL 1.1"  # the SigmaHQ Detection Rule License 1.1 that governs the rules of the SigmaHQ release


def pack_license() -> tuple[str, dict[str, Any]] | None:
    """(license, provenance) for the rules of the pack, decided by WHERE the pinned source came from, never by the rule text: the dataset manifest's entry for `sigma` must name only SigmaHQ release
    URLs (its version and URLs are returned as the provenance). Any other origin gives None, so the import sends no licence rather than a guessed one."""
    src = F.real_inputs.source("sigma")
    urls = list(src.urls)
    if urls and all(u.startswith(SIGMAHQ_RELEASE_PREFIX) for u in urls):
        return SIGMAHQ_LICENSE, {"dataset": "sigma", "version": src.version, "urls": urls}
    return None


def release_texts() -> dict[str, str]:
    """Sigma id -> the release file's own text, for the rules of the pack."""
    out: dict[str, str] = {}
    for path, text in F.real_inputs.sigma_rules():
        doc = yaml.safe_load(text)
        if isinstance(doc, dict):
            out[str(doc.get("id") or path)] = text
    return out


def locate(pool: str, dataset: str, filename: str) -> Path:
    for name, path in F.pool_files(pool):
        if name == dataset and path.name == filename:
            return path
    raise FileNotFoundError(f"{pool}/{dataset}/{filename}")


def raw_event(fx: dict[str, Any]) -> dict[str, Any]:
    """The capture's own event for a recorded fixture; refuses a line whose bytes are not the recorded sha256."""
    path = locate(fx["pool"], fx["dataset"], fx["file"])
    for n, line, event in F.numbered_lines(path):
        if n == fx["line"]:
            if hashlib.sha256(line).hexdigest() != fx["sha256"]:
                raise ValueError(f"{fx['file']}:{fx['line']} is not the recorded line (sha256 differs): the capture changed after the fixtures were generated")
            return event
    raise ValueError(f"{fx['file']}:{fx['line']} not found")


def build_yaml(rule_text: str, rule: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    fixtures: list[dict[str, Any]] = []
    for kind, expect in (("positives", "match"), ("negatives", "no_match")):
        for i, fx in enumerate(rule[kind], start=1):
            event = raw_event(fx)
            if len(yaml.safe_dump(event)) > MAX_EVENT_BYTES:
                continue  # over the API's per-fixture size: skipped, and the rule loses that fixture (reported through the counts)
            tag = "pos" if expect == "match" else "neg"
            fixtures.append({"name": f"{tag}-{i} {fx['dataset'][:40]} line {fx['line']}", "source": "winlog", "expect": expect, "event": event})
    text = rule_text if rule_text.endswith("\n") else rule_text + "\n"
    return text + yaml.safe_dump({"fixtures": fixtures}, sort_keys=False, allow_unicode=True), fixtures


def product_check(tenant: str, text: str) -> dict[str, Any]:
    """The API's own fixture test on this YAML: parse, validate the fixtures, run them through the real normalizer and the rule."""
    from triagepilot_api.routes.detection import rules as R

    doc = R._load(text)
    fixtures = R._parse_fixtures(doc.pop("fixtures", None))
    results = R.run_fixtures(tenant, doc, fixtures)
    has_pos, has_neg = any(f["expect"] == "match" for f in fixtures), any(f["expect"] == "no_match" for f in fixtures)
    return {"fixtures": len(fixtures), "passed": all(r["passed"] for r in results) and has_pos and has_neg, "results": results}


def dry_run(rep: dict[str, Any]) -> dict[str, Any]:
    texts = release_texts()
    rows, ok_ids = [], []
    for rule in rep["rules"]:
        if not rule["promotable"]:
            continue
        text, fixtures = build_yaml(texts[rule["id"]], rule)
        try:
            chk = product_check("tnt_measurement", text)
        except Exception as exc:  # noqa: BLE001 - one rule's failure is a row, not the end of the run
            rows.append({"id": rule["id"], "title": rule["title"], "ok": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
            continue
        rows.append({"id": rule["id"], "title": rule["title"], "ok": chk["passed"], "fixtures": chk["fixtures"], "failed": [r for r in chk["results"] if not r["passed"]]})
        if chk["passed"]:
            ok_ids.append(rule["id"])
    return {"schema": SCHEMA, "mode": "dry_run", "promotable_in_report": rep["promotable"]["count"], "pass_the_products_own_fixture_check": len(ok_ids),
            "ids_sha256": hashlib.sha256("\n".join(sorted(ok_ids)).encode()).hexdigest(), "rules": rows}


class Api:
    def __init__(self) -> None:
        import httpx

        self.http = httpx.Client(base_url=os.environ["TP_LIVE_URL"].rstrip("/"), verify=os.environ.get("TP_LIVE_VERIFY", "1") != "0", timeout=120)
        self.users: dict[str, str] = json.loads(os.environ["TP_MEAS_USERS"])
        self._password = os.environ["TP_LIVE_PASSWORD"]
        self._tok: dict[str, str] = {}

    def req(self, who: str, method: str, path: str, **kw: Any) -> Any:  # noqa: ANN401
        if who not in self._tok:
            r = self.http.post("/v1/auth/login", json={"email": self.users[who], "password": self._password})
            r.raise_for_status()
            self._tok[who] = r.json()["data"]["token"]
        return self.http.request(method, path, headers={"Authorization": f"Bearer {self._tok[who]}", **kw.pop("headers", {})}, **kw)


def backfill_license(rep: dict[str, Any]) -> dict[str, Any]:
    """For rules of the pack ALREADY imported without a licence: PUT /v1/rules/{id}/license (admin) with the licence and its basis. The API sets it only while the stored licence is still `unspecified`
    (409 otherwise: a licence a rule states is never overwritten), without a new version or a status change, and audits it with the basis. Needs the API image that has that route.
    The licence and basis come from pack_license() (the pinned SigmaHQ release in the dataset manifest); with no such provenance nothing is sent."""
    lic = pack_license()
    if lic is None:
        raise SystemExit("the pinned `sigma` source is not a SigmaHQ release (dataset manifest): no licence provenance, nothing sent")
    users = json.loads(os.environ["TP_MEAS_USERS"])
    api = Api()
    prov = lic[1]
    basis = f"dataset {prov['dataset']} {prov['version']}, SigmaHQ release URL {prov['urls'][0]}"[:500]
    r = api.req("approver", "GET", "/v1/rules")  # the admin of the measurement tenant (the same role the import uses for the second promotion approval)
    r.raise_for_status()
    stored = {x["sigma_id"]: x for x in r.json()["data"] if x.get("sigma_id")}
    rows: list[dict[str, Any]] = []
    for rule in rep["rules"]:
        if not rule["promotable"]:
            continue
        have = stored.get(rule["id"])
        if have is None:
            rows.append({"id": rule["id"], "result": "not_in_tenant"})
        elif have.get("license") != "unspecified":
            rows.append({"id": rule["id"], "rule_id": have["id"], "result": "already_has_a_licence", "license": have.get("license")})
        else:
            p = api.req("approver", "PUT", f"/v1/rules/{have['id']}/license", json={"license": lic[0], "basis": basis})
            rows.append({"id": rule["id"], "rule_id": have["id"], "result": "set" if p.status_code == 200 else "refused", "http": p.status_code, **({"error": p.text[:200]} if p.status_code != 200 else {})})
    counts: dict[str, int] = {}
    for x in rows:
        counts[x["result"]] = counts.get(x["result"], 0) + 1
    return {"schema": SCHEMA, "mode": "backfill_license", "run": uuid.uuid4().hex[:8], "license": lic[0], "basis": basis, "admin": users["approver"], "counts": counts, "set": counts.get("set", 0),
            "ids_sha256": hashlib.sha256("\n".join(sorted(x["id"] for x in rows if x["result"] == "set")).encode()).hexdigest(), "rules": rows}


def apply(rep: dict[str, Any], send_license: bool = True) -> dict[str, Any]:
    if len(set(json.loads(os.environ["TP_MEAS_USERS"]).values())) != 3:
        raise SystemExit("TP_MEAS_USERS needs three DIFFERENT users: author, requester, approver (the product's two-person rule)")
    api, texts, rows, promoted = Api(), release_texts(), [], []
    lic = pack_license() if send_license else None  # the rule TEXT is never touched, so the frozen pack hashes stay identical; the licence travels as its own request field
    for rule in rep["rules"]:
        if not rule["promotable"]:
            continue
        text, _ = build_yaml(texts[rule["id"]], rule)
        row: dict[str, Any] = {"id": rule["id"], "title": rule["title"]}
        body: dict[str, Any] = {"yaml": text}
        if lic:
            body["license"] = lic[0]
        r = api.req("author", "POST", "/v1/rules", json=body, headers={"Idempotency-Key": "imp-" + hashlib.sha256((text + "|" + (lic[0] if lic else "")).encode()).hexdigest()[:40]})
        row["import"] = r.status_code
        if r.status_code not in (200, 201):
            row["error"] = r.text[:300]
            rows.append(row)
            continue
        rid = r.json()["data"]["id"]
        t = api.req("author", "POST", f"/v1/rules/{rid}/test")
        row["test"] = {"http": t.status_code, "passed": bool((t.json().get("data") or {}).get("last_test", {}).get("passed")) if t.status_code == 200 else None}
        if row["test"]["passed"]:
            a = api.req("requester", "POST", f"/v1/rules/{rid}/promote")
            b = api.req("approver", "POST", f"/v1/rules/{rid}/promote")
            row["promote"] = {"request": a.status_code, "approve": b.status_code, "status": (b.json().get("data") or {}).get("status") if b.status_code == 200 else None}
            if row["promote"]["status"] == "production":
                promoted.append(rule["id"])
        rows.append(row)
    return {"schema": SCHEMA, "mode": "apply", "run": uuid.uuid4().hex[:8], "license_sent": lic[0] if lic else None, "license_provenance": lic[1] if lic else None, "imported": sum(1 for r in rows if r.get("import") in (200, 201)), "tested_ok": sum(1 for r in rows if (r.get("test") or {}).get("passed")),
            "in_production": len(promoted), "ids_sha256": hashlib.sha256("\n".join(sorted(promoted)).encode()).hexdigest(), "rules": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fixtures", type=Path, default=FIXTURES_REPORT)
    ap.add_argument("--out", type=Path, required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--dry-run", action="store_true")
    g.add_argument("--apply", action="store_true")
    g.add_argument("--backfill-license", action="store_true", help="set the licence of rules ALREADY imported without one (admin, PUT /v1/rules/{id}/license; only while the stored licence is `unspecified`)")
    ap.add_argument("--no-license", action="store_true", help="do not send the `license` field (an API without the optional field answers 422 to an unknown one)")
    ap.add_argument("--only", action="append", default=[], metavar="SIGMA_ID", help="import only these rules of the frozen subset (repeatable), for example the rule the 128 KiB limit refused")
    a = ap.parse_args(argv)
    rep = json.loads(a.fixtures.read_text("utf-8"))
    if a.only:
        unknown = set(a.only) - {r["id"] for r in rep["rules"] if r["promotable"]}
        if unknown:
            raise SystemExit(f"not promotable rules of the frozen subset: {sorted(unknown)}")
        rep["rules"] = [r for r in rep["rules"] if r["id"] in set(a.only)]
    out = dry_run(rep) if a.dry_run else backfill_license(rep) if a.backfill_license else apply(rep, send_license=not a.no_license)
    a.out.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", "utf-8")
    key = "pass_the_products_own_fixture_check" if a.dry_run else "set" if a.backfill_license else "in_production"
    print(f"{out['mode']}: {out[key]} rules; ids sha256 {out['ids_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
