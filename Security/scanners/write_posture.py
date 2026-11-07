#!/usr/bin/env python3
"""Writes the file behind GET /v1/admin/security-posture (setting TP_SECURITY_REPORT_FILE; the API only reads it).

    python Security/scanners/write_posture.py --tag r3-8c92564 --run-start 2026-11-07T08:00:00Z
    python Security/scanners/write_posture.py --validate deploy/prod/out/security/posture/posture.json

Schema (version 1), exactly what the API accepts:

    {"schema": 1,
     "security_exceptions": {"reported_at": ISO8601Z,
                             "items": [{"id", "title", "severity": critical|high|medium|low, "owner", "expires_at": ISO8601Z|null}]},
     "last_scan": {"scanned_at": ISO8601Z,
                   "tools": [{"name", "status": pass|fail, "findings": {"critical", "high", "medium", "low"}}]}}

A part with no data is OMITTED, never written as an empty list or as "pass": the API shows an omitted part as "not reported",
which is different from "zero open exceptions" or "no findings". `security_exceptions` is written only when the exceptions gate
(`build_security_exceptions.py --verify`) proves 0 open HIGH/CRITICAL findings for the given trivy reports; a tool is written only when
its output exists, is not older than --run-start and proves the tool ran. The API treats ONE malformed entry as making the whole
part "not reported", so the finished object is validated with the API's rules and the old file is left untouched on any violation.
The file is written atomically (temp file in the same directory, fsync, os.replace).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file() and (p / "uv.lock").is_file())
SECURITY_DIR = ROOT / "deploy" / "prod" / "out" / "security"
REGISTER = ROOT / "Security" / "exceptions" / "register.json"
GENERATOR = ROOT / "deploy" / "prod" / "bin" / "build_security_exceptions.py"
RUN_ALL = ROOT / "Security" / "scanners" / "run_all.sh"
PASSWORD_FILE = SECURITY_DIR / ".scan-password"
DEFAULT_OUT = SECURITY_DIR / "posture" / "posture.json"
ALLOWLIST = ROOT / "Security" / "exceptions" / "triaged_false_positives.json"

SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("pass", "fail")
FORBIDDEN = ("localhost", "tp-prod", "/mnt", "c:\\", "http://", "https://")
MAX_TEXT = 200
# tools that have no defensible severity mapping and are therefore never written
OMITTED_ON_PURPOSE = ("schemathesis", "promptfoo", "syft", "cosign", "tls")

Findings = dict[str, int]
Tool = dict[str, Any]


# ---------------------------------------------------------------- validation (the API's rules)
def _is_text(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= MAX_TEXT and value.isprintable()


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)", value):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v)]
    return []


def _scan_password() -> str:
    try:
        return PASSWORD_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def validate(doc: Any, raw_text: str | None = None) -> list[str]:
    """Every violation of the API rules (empty list = valid). Never includes the offending value of a secret."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["top level is not an object"]
    if doc.get("schema") != 1 or isinstance(doc.get("schema"), bool):
        errors.append("schema must be the integer 1")
    for key in doc:
        if key not in ("schema", "security_exceptions", "last_scan"):
            errors.append(f"unknown top-level key {key!r}")
    part = doc.get("security_exceptions")
    if "security_exceptions" in doc:
        if not isinstance(part, dict):
            errors.append("security_exceptions is not an object")
        else:
            if not _is_timestamp(part.get("reported_at")):
                errors.append("security_exceptions.reported_at is not an ISO 8601 UTC timestamp")
            items = part.get("items")
            if not isinstance(items, list):
                errors.append("security_exceptions.items is not a list")
            else:
                seen: set[str] = set()
                for i, item in enumerate(items):
                    where = f"security_exceptions.items[{i}]"
                    if not isinstance(item, dict):
                        errors.append(f"{where} is not an object")
                        continue
                    for field in ("id", "title", "owner"):
                        if not _is_text(item.get(field)):
                            errors.append(f"{where}.{field} must be a non-empty printable string of at most {MAX_TEXT} characters")
                    if item.get("severity") not in SEVERITIES:
                        errors.append(f"{where}.severity must be one of {'|'.join(SEVERITIES)}")
                    exp = item.get("expires_at")
                    if exp is not None and not _is_timestamp(exp):
                        errors.append(f"{where}.expires_at must be null or an ISO 8601 UTC timestamp")
                    if isinstance(item.get("id"), str):
                        if item["id"] in seen:
                            errors.append(f"{where}.id is a duplicate")
                        seen.add(item["id"])
    scan = doc.get("last_scan")
    if "last_scan" in doc:
        if not isinstance(scan, dict):
            errors.append("last_scan is not an object")
        else:
            if not _is_timestamp(scan.get("scanned_at")):
                errors.append("last_scan.scanned_at is not an ISO 8601 UTC timestamp")
            tools = scan.get("tools")
            if not isinstance(tools, list) or not tools:
                errors.append("last_scan.tools must be a non-empty list (omit last_scan when no tool ran)")
            else:
                names: set[str] = set()
                for i, tool in enumerate(tools):
                    where = f"last_scan.tools[{i}]"
                    if not isinstance(tool, dict):
                        errors.append(f"{where} is not an object")
                        continue
                    if not _is_text(tool.get("name")):
                        errors.append(f"{where}.name must be a non-empty printable string of at most {MAX_TEXT} characters")
                    elif tool["name"] in names:
                        errors.append(f"{where}.name is a duplicate")
                    else:
                        names.add(tool["name"])
                    if tool.get("status") not in STATUSES:
                        errors.append(f"{where}.status must be pass|fail")
                    findings = tool.get("findings")
                    if not isinstance(findings, dict) or set(findings) != set(SEVERITIES):
                        errors.append(f"{where}.findings must have exactly the keys {', '.join(SEVERITIES)}")
                    else:
                        for sev in SEVERITIES:
                            if not _is_count(findings[sev]):
                                errors.append(f"{where}.findings.{sev} must be a non-negative integer")
    texts = _strings(doc) + ([raw_text] if raw_text is not None else [])
    for needle in FORBIDDEN:
        if any(needle in t.lower() for t in texts):
            errors.append(f"contains the forbidden substring {needle!r}")
    password = _scan_password()
    if password and any(password in t for t in texts):
        errors.append("contains the scan password")
    return errors


# ---------------------------------------------------------------- helpers
def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def _json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _fresh(path: Path, run_start: float | None) -> bool:
    return path.is_file() and (run_start is None or path.stat().st_mtime >= run_start)


def _finding(critical: int = 0, high: int = 0, medium: int = 0, low: int = 0) -> Findings:
    return {"critical": critical, "high": high, "medium": medium, "low": low}


def _tool(name: str, findings: Findings, failed: bool) -> Tool:
    return {"name": name, "status": "fail" if failed else "pass", "findings": findings}


def _sum(a: Findings, b: Findings) -> Findings:
    return {k: a[k] + b[k] for k in SEVERITIES}


# ---------------------------------------------------------------- security_exceptions
def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def build_exceptions(reports: Path, tag: str = "") -> tuple[dict[str, Any] | None, str]:
    """(part, note). The part is None, with the reason in the note, unless the exceptions gate proves 0 open findings."""
    if not reports.is_dir():
        return None, f"reports directory {reports.name!r} does not exist"
    proc = subprocess.run(
        [sys.executable, str(GENERATOR), str(reports), "--verify", *(["--tag", tag] if tag else [])],
        capture_output=True, text=True, cwd=ROOT, check=False,
    )
    match = next((m for line in proc.stdout.splitlines() if (m := re.match(r"(\d+) open HIGH/CRITICAL finding", line))), None)
    if match is None:
        error = next((ln for ln in proc.stderr.splitlines() if ln.startswith("ERROR")), "") or f"exit {proc.returncode}"
        return None, f"the exceptions gate could not decide ({error.strip()[:160]})"
    if int(match.group(1)) != 0:
        return None, f"{match.group(1)} open HIGH/CRITICAL finding(s) not covered by the register: nothing may be reported as zero"
    register = _json_file(REGISTER)
    entries = register.get("exceptions") or []
    gen = _load_generator()
    signed = (register.get("approval") or {}).get("accepted_by")
    covers = isinstance(signed, dict) and signed.get("exception_set_sha256") == gen.exception_set_sha256(entries)
    owner = _text(signed.get("role")) if covers else ""
    items = []
    for e in entries:
        proposed = e.get("status") == "proposed"
        dates = [d for d in (e.get("review_by"), signed.get("review_by") if covers and not proposed else None) if d]
        title = f"{e['package']}: {_text(e.get('title')) or e['id']}"
        if proposed:
            title = f"(proposed) {title}"
        items.append({
            "id": f"{e['id']}|{e['package']}"[:MAX_TEXT],
            "title": title[:MAX_TEXT],
            "severity": str(e["severity"]).lower(),
            "owner": (owner if covers and not proposed else "") or "unassigned",
            "expires_at": f"{date.fromisoformat(min(dates)).isoformat()}T00:00:00Z" if dates else None,
        })
    live = [e for e in entries if e.get("status") != "proposed"]
    nxt = min((i["expires_at"][:10] for i in items if i["expires_at"]), default=None)
    ACCEPT_META.update(count=len(live), signed=covers, next_review=nxt)
    return {"reported_at": utc_now(), "items": items}, f"{len(items)} register entries, gate reports 0 open"


def _load_generator() -> Any:
    spec = importlib.util.spec_from_file_location("build_security_exceptions", GENERATOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------- triaged false positives
ALLOW: dict[str, list[dict[str, Any]]] = {}     # scanner -> valid entries (filled by main only when the exceptions part exists)
FP_APPLIED: dict[str, dict[str, Any]] = {}      # entry id -> {"entry", "instances", "severity"}: what was excluded from a pass/fail decision, for the output
FP_NOTES: dict[str, list[str]] = {}             # tool name -> human lines ("1 high = triaged false positive")
ACCEPT_META: dict[str, Any] = {}                # count / signed / next_review of the register, for the summary line


def load_allowlist() -> tuple[dict[str, list[dict[str, Any]]], list[str]]:
    """(entries by scanner, refusals). An entry without evidence (a missing or empty file in this repository), triager, dates or a positive max_instances is REFUSED and
    therefore not applied: its finding then counts as real."""
    refused: list[str] = []
    out: dict[str, list[dict[str, Any]]] = {}
    if not ALLOWLIST.is_file():
        return out, refused
    try:
        doc = json.loads(ALLOWLIST.read_text(encoding="utf-8"))
        entries = doc["entries"]
    except (ValueError, KeyError, OSError) as exc:
        return out, [f"{ALLOWLIST.name} is not readable ({exc})"]
    seen: set[str] = set()
    for e in entries:
        eid = str(e.get("id") or "?")
        problems = []
        if not _is_text(e.get("id")) or eid in seen:
            problems.append("id missing or duplicated")
        seen.add(eid)
        if e.get("scanner") not in ("zap", "nuclei"):
            problems.append("scanner must be zap or nuclei")
        if not isinstance(e.get("match"), dict) or not e["match"]:
            problems.append("match missing")
        if not isinstance(e.get("max_instances"), int) or isinstance(e.get("max_instances"), bool) or e["max_instances"] < 1:
            problems.append("max_instances must be a positive integer")
        for key in ("title", "triaged_by", "evidence"):
            if not _is_text(e.get(key)):
                problems.append(f"{key} missing")
        for key in ("date", "review_by"):
            try:
                date.fromisoformat(str(e.get(key)))
            except ValueError:
                problems.append(f"{key} is not a date")
        ev = ROOT / str(e.get("evidence") or "")
        if _is_text(e.get("evidence")) and not (ev.is_file() and ev.stat().st_size > 0):
            problems.append(f"evidence file {e.get('evidence')!r} is missing or empty")
        if problems:
            refused.append(f"allow-list entry {eid} REFUSED, not applied: {'; '.join(problems)}")
            continue
        out.setdefault(e["scanner"], []).append(e)
    return out, refused


def _fp_match(scanner: str, **found: str) -> dict[str, Any] | None:
    for e in ALLOW.get(scanner, []):
        if all(str(found.get(k)) == str(v) for k, v in e["match"].items()):
            return e
    return None


def _fp_apply(tool: str, entry: dict[str, Any], severity: str, instances: int) -> bool:
    """True when this finding is excluded from the pass/fail decision: it must be within the entry's max_instances (counted over everything the entry matched in this run)."""
    rec = FP_APPLIED.setdefault(entry["id"], {"entry": entry, "instances": 0, "severity": severity, "tool": tool})
    if rec["instances"] + instances > entry["max_instances"]:
        FP_NOTES.setdefault(tool, []).append(f"allow-list entry {entry['id']} NOT applied: {rec['instances'] + instances} instance(s) exceed its max_instances {entry['max_instances']}")
        return False
    rec["instances"] += instances
    return True


# ---------------------------------------------------------------- last_scan tools
class Omit(Exception):
    """A tool is left out: the message says why."""


def tool_trivy(reports: Path, tag: str, run_start: float | None) -> Tool:
    text = RUN_ALL.read_text(encoding="utf-8")
    found = re.search(r'IMG_NAMES=\$\{SCAN_IMAGES:-"([^"]+)"\}', text)
    if not found:
        raise Omit("cannot read the image list from run_all.sh")
    images = found.group(1).split()
    if (reports / "trivy-failures.txt").is_file() and (reports / "trivy-failures.txt").read_text(encoding="utf-8").strip():
        raise Omit("trivy-failures.txt records a failed scan")
    covered: dict[tuple[str, str], str] = {}
    try:
        for e in _json_file(REGISTER).get("exceptions") or []:
            if e.get("status") != "proposed":
                covered[(e["id"], e["package"])] = e["status"]
    except (OSError, ValueError) as exc:
        raise Omit(f"register unreadable ({exc})") from exc
    total, blocking = _finding(), 0
    for image in images:
        path = reports / f"trivy-{image}_{tag.replace('/', '_')}.json"
        if not _fresh(path, run_start):
            raise Omit(f"no current report for {image}:{tag}")
        try:
            data = _json_file(path)
        except ValueError as exc:
            raise Omit(f"unreadable report for {image}") from exc
        for result in data.get("Results") or []:
            for v in result.get("Vulnerabilities") or []:
                sev = v["Severity"]
                if sev not in ("CRITICAL", "HIGH"):
                    continue
                total[sev.lower()] += 1
                status = covered.get((v["VulnerabilityID"], v["PkgName"]))
                fixable = bool(v.get("FixedVersion"))
                accepted = status == "false_positive" or (status == "accepted_no_upstream_fix" and not fixable)
                if (sev == "CRITICAL" or fixable) and not accepted:
                    blocking += 1
    return _tool("trivy", total, blocking > 0)


def tool_pip_audit(sec: Path, run_start: float | None) -> Tool:
    path = sec / "pip-audit.json"
    if not _fresh(path, run_start):
        raise Omit("pip-audit.json missing or older than --run-start")
    try:
        deps = _json_file(path)["dependencies"]
    except (ValueError, KeyError) as exc:
        raise Omit("pip-audit.json is not a pip-audit report") from exc
    if not deps:
        raise Omit("pip-audit audited no packages")
    vulns = sum(len(d.get("vulns") or []) for d in deps)
    # pip-audit publishes no severity: an advisory is counted as high (never hidden), and any advisory fails (run_all.sh rule)
    return _tool("pip-audit", _finding(high=vulns), vulns > 0)


def tool_npm_audit(sec: Path, run_start: float | None) -> Tool:
    worst: Findings | None = None
    for name in ("npm-audit-prod.json", "npm-audit-all.json"):
        path = sec / name
        if not _fresh(path, run_start):
            raise Omit(f"{name} missing or older than --run-start")
        try:
            meta = _json_file(path)["metadata"]["vulnerabilities"]
        except (ValueError, KeyError, TypeError) as exc:
            raise Omit(f"{name} has no metadata.vulnerabilities (the audit did not run)") from exc
        current = _finding(meta.get("critical", 0), meta.get("high", 0), meta.get("moderate", 0), meta.get("low", 0))
        if worst is None or tuple(current[k] for k in SEVERITIES) > tuple(worst[k] for k in SEVERITIES):
            worst = current
    assert worst is not None
    return _tool("npm-audit", worst, worst["critical"] + worst["high"] > 0)


def tool_bandit(sec: Path, run_start: float | None) -> Tool:
    path = sec / "bandit.json"
    if not _fresh(path, run_start):
        raise Omit("bandit.json missing or older than --run-start")
    try:
        data = _json_file(path)
        counts = Counter(r["issue_severity"] for r in data["results"])
        incomplete = bool(data.get("errors"))
    except (ValueError, KeyError) as exc:
        raise Omit("bandit.json is not a bandit report") from exc
    # files bandit could not parse make the scan incomplete: never "pass" (run_all.sh fails it too)
    return _tool("bandit", _finding(0, counts["HIGH"], counts["MEDIUM"], counts["LOW"]), counts["HIGH"] > 0 or incomplete)


def tool_zap(sec: Path, run_start: float | None) -> Tool:
    total = _finding()
    excluded_high = 0
    for name in ("baseline.json", "api.json"):
        path = sec / "zap" / name
        if not _fresh(path, run_start):
            raise Omit(f"zap/{name} missing or older than --run-start (a half scan is not reported as pass)")
        try:
            sites = _json_file(path)["site"]
        except (ValueError, KeyError) as exc:
            raise Omit(f"zap/{name} is not a ZAP report") from exc
        for s in sites:
            for al in s.get("alerts") or []:
                code = al.get("riskcode")
                if code not in ("1", "2", "3"):
                    continue   # riskcode 0 = informational: dropped
                sev = {"3": "high", "2": "medium", "1": "low"}[code]
                total[sev] += 1   # type: ignore[literal-required]
                insts = al.get("instances") or []
                by_method = Counter(str(i.get("method")) for i in insts)
                entry = _fp_match("zap", alert=str(al.get("name")))
                if entry and sev == "high" and _fp_apply("zap", entry, sev, int(al.get("count") or 1)):
                    excluded_high += 1
                    continue
                # entries that also name a METHOD or an exact list of INSTANCES ("METHOD /path param") cover only those instances; the alert stays an open finding while any
                # other instance remains, and the report says how many
                name = str(al.get("name"))
                partial = [e for e in ALLOW.get("zap", []) if e["match"].get("alert") == name and ("method" in e["match"] or "instances" in e["match"])]
                if partial and sev == "high" and insts:
                    covered = 0
                    for e in partial:
                        if "instances" in e["match"]:
                            wanted = set(e["match"]["instances"])
                            n = sum(1 for x in insts if f"{x.get('method')} {re.sub(r'^https?://[^/]+', '', str(x.get('uri'))).split('?')[0]} {x.get('param')}" in wanted)
                        else:
                            n = by_method.get(str(e["match"]["method"]), 0)
                        if n and _fp_apply("zap", e, sev, n):
                            covered += n
                    if covered:
                        left = len(insts) - covered
                        if left <= 0:
                            excluded_high += 1
                        else:
                            FP_NOTES.setdefault("zap", []).append(
                                f"{name}: {covered} of {len(insts)} instance(s) triaged false positive; {left} instance(s) OPEN (not proven: unknown parent, baseline not accepted, or not replayed): the alert still counts as a high finding")
    if excluded_high:
        FP_NOTES.setdefault("zap", []).append(f"{excluded_high} high = triaged false positive")
    return _tool("zap", total, total["high"] - excluded_high > 0)


def tool_nuclei(sec: Path, run_start: float | None) -> Tool:
    path = sec / "nuclei.jsonl"
    if not _fresh(path, run_start):
        raise Omit("nuclei.jsonl missing or older than --run-start")
    counts: Counter[str] = Counter()
    per_template: Counter[tuple[str, str]] = Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                f = json.loads(line)
                sev = str(f["info"]["severity"]).lower()
                counts[sev] += 1
                per_template[(sev, str(f.get("template-id")))] += 1
            except (ValueError, KeyError, TypeError) as exc:
                raise Omit("nuclei.jsonl has a line that is not a nuclei finding") from exc
    if not counts:   # an empty file alone does not prove nuclei ran: run_all.sh also requires "templates loaded" in nuclei.err
        err = (sec / "nuclei.err")
        stats = err.read_text(encoding="utf-8", errors="replace") if err.is_file() else ""
        loaded = re.findall(r'"templates":"(\d+)"|[Tt]emplates loaded[^0-9]*(\d+)', stats)
        if "FTL" in stats or not any(int(a or b) > 0 for a, b in loaded):
            raise Omit("nuclei.jsonl is empty and nuclei.err does not show that templates ran")
    excluded = 0
    for (sev, tid), n in per_template.items():
        entry = _fp_match("nuclei", template_id=tid)
        if entry and sev in ("critical", "high") and _fp_apply("nuclei", entry, sev, n):
            excluded += n
    if excluded:
        FP_NOTES.setdefault("nuclei", []).append(f"{excluded} critical/high = triaged false positive")
    return _tool("nuclei", _finding(counts["critical"], counts["high"], counts["medium"], counts["low"]),
                 counts["critical"] + counts["high"] - excluded > 0)


def tool_gitleaks(sec: Path, run_start: float | None) -> Tool:
    path, log = sec / "gitleaks.json", sec / "gitleaks.log"
    if not _fresh(path, run_start) or not log.is_file():
        raise Omit("gitleaks.json/gitleaks.log missing or older than --run-start")
    if "commits scanned" not in log.read_text(encoding="utf-8", errors="replace"):
        raise Omit("gitleaks.log does not show a completed scan")
    try:
        leaks = _json_file(path)
    except ValueError as exc:
        raise Omit("gitleaks.json is not JSON") from exc
    if not isinstance(leaks, list):
        raise Omit("gitleaks.json is not a list of findings")
    # gitleaks rates nothing: a leaked secret is counted as high and fails
    return _tool("gitleaks", _finding(high=len(leaks)), len(leaks) > 0)


def build_scan(reports: Path, sec: Path, tag: str, run_start: float | None) -> tuple[list[Tool], list[str]]:
    plan: list[tuple[str, Callable[[], Tool]]] = [
        ("trivy", lambda: tool_trivy(reports, tag, run_start)),
        ("pip-audit", lambda: tool_pip_audit(sec, run_start)),
        ("npm-audit", lambda: tool_npm_audit(sec, run_start)),
        ("bandit", lambda: tool_bandit(sec, run_start)),
        ("zap", lambda: tool_zap(sec, run_start)),
        ("nuclei", lambda: tool_nuclei(sec, run_start)),
        ("gitleaks", lambda: tool_gitleaks(sec, run_start)),
    ]
    tools, notes = [], []
    for name, build in plan:
        try:
            tools.append(build())
        except (Omit, OSError) as exc:
            notes.append(f"{name} omitted: {exc}")
    return tools, notes


# ---------------------------------------------------------------- output
def write_atomic(out: Path, text: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def validate_file(path: Path) -> int:
    try:
        raw = path.read_text(encoding="utf-8")
        doc = json.loads(raw)
    except (OSError, ValueError) as exc:
        print(f"INVALID {path.name}: not readable JSON ({exc})")
        return 1
    errors = validate(doc, raw)
    for err in errors:
        print(f"VIOLATION {err}")
    print(f"{'INVALID' if errors else 'VALID'} {path.name}")
    return 1 if errors else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Write the security-posture JSON file the API serves (atomic, validated).")
    ap.add_argument("--tag", help="image tag of the trivy reports, e.g. r3-8c92564")
    ap.add_argument("--run-start", help="ISO 8601 UTC start of the scan run: outputs older than this are ignored")
    ap.add_argument("--reports", default=str(SECURITY_DIR), help="directory with the trivy-<image>_<tag>.json reports (default: the scan output dir)")
    ap.add_argument("--scan-dir", default=str(SECURITY_DIR), help="directory with the other tools' outputs (pip-audit.json, zap/, ...)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--scanned-at", help="ISO 8601 UTC time of the scan (default: now)")
    ap.add_argument("--validate", metavar="PATH", help="validate an existing file with the API rules and exit 0/1")
    a = ap.parse_args()
    if a.validate:
        return validate_file(Path(a.validate))
    if not a.tag:
        ap.error("--tag is required")
    run_start = None
    if a.run_start:
        try:
            run_start = parse_timestamp(a.run_start).timestamp()
        except ValueError:
            ap.error("--run-start is not an ISO 8601 timestamp")
    reports, sec, out = Path(a.reports), Path(a.scan_dir), Path(a.out)
    doc: dict[str, Any] = {"schema": 1}
    lines: list[str] = []

    part, note = build_exceptions(reports, a.tag)
    if part is None:
        lines.append(f"security_exceptions OMITTED: {note}")
    else:
        doc["security_exceptions"] = part
        by_sev = Counter(i["severity"] for i in part["items"])
        lines.append(f"security_exceptions: {len(part['items'])} items ({', '.join(f'{s} {by_sev[s]}' for s in SEVERITIES)}); {note}")

    if run_start is None:
        lines.append("no --run-start: existing output files are included whatever their age (stale outputs are possible)")
    allow, refusals = load_allowlist()
    lines += refusals
    if part is None:
        if any(allow.values()):
            lines.append("triaged false positives NOT applied: the security_exceptions part is omitted, so nothing could be shown next to them")
    else:
        ALLOW.update(allow)
    tools, notes = build_scan(reports, sec, a.tag, run_start)
    if part is not None:
        for rec in FP_APPLIED.values():
            e = rec["entry"]
            part["items"].append({
                "id": f"fp:{e['id']}"[:MAX_TEXT],
                "title": f"{rec['tool']}: {e['title']} - TRIAGED FALSE POSITIVE ({rec['instances']} instance(s)); evidence {e['evidence']}"[:MAX_TEXT],
                "severity": rec["severity"],
                "owner": str(e["triaged_by"])[:MAX_TEXT],
                "expires_at": f"{e['review_by']}T00:00:00Z",
            })
    if tools:
        doc["last_scan"] = {"scanned_at": a.scanned_at or utc_now(), "tools": tools}
        for t in tools:
            f = t["findings"]
            extra = "; " + "; ".join(FP_NOTES[t["name"]]) if FP_NOTES.get(t["name"]) else ""
            lines.append(f"tool {t['name']}: {t['status']} (critical {f['critical']}, high {f['high']}, medium {f['medium']}, low {f['low']}{extra})")
        if ACCEPT_META:
            lines.append(f"accepted exceptions: {ACCEPT_META['count']} ({'signed' if ACCEPT_META['signed'] else 'NOT signed'}, next review {ACCEPT_META['next_review']})")
    else:
        lines.append("last_scan OMITTED: no tool qualifies")
    lines += notes
    lines.append(f"left out on purpose (no defensible severity mapping): {', '.join(OMITTED_ON_PURPOSE)}")

    text = json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
    errors = validate(json.loads(text), text)
    print("\n".join(lines))
    if errors:
        for err in errors:
            print(f"VIOLATION {err}")
        print(f"REFUSED: {out.name} not written (existing file untouched)")
        return 1
    write_atomic(out, text)
    print(f"wrote {out.name} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
