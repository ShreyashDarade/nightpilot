"""The repository-scan job: fetch (git source: the archive of the commit HEAD points to; archive source: the uploaded bytes), scan with lane DATA's scanner, store the result.

* The state machine is queued -> fetching -> scanning -> completed | failed, each step committed on its own so ``GET /v1/scans/{id}`` shows progress.
* Hard caps: ``scan_max_mb`` for a download, ``scan_timeout_s`` for the whole job; the scanner enforces its own limits on files, ratio and size (it reads archives in memory, nothing is extracted).
* The scanner runs in a CHILD PROCESS (``scans.isolated``) that is killed at the time limit and, on Linux, held to ``scan_memory_mb``: a hostile repository can make the scan fail, never freeze the API.
  The stored report is capped (the most severe ``FINDINGS_CAP`` findings and an "N more" entry); its summary counts everything.
* Nothing from the repository is executed. A scan that cannot finish is ``failed`` with a short, credential-free reason; it never stays in a running state forever (jobs that were running when the process
  stopped are failed at the next listing, see ``fail_stale``).
* Medium-or-worse scan findings also become detector findings (category supply_chain, entity = the repository) so the notification rules and the hub see them.
"""

from __future__ import annotations

import hashlib
import logging
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.detector_models import FindingRow, ScanRow
from triagepilot_api.scans import fetch
from triagepilot_api.scans.isolated import ScanFailed, run_isolated
from triagepilot_api.trust import audit

log = logging.getLogger("triagepilot.scans")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
FINDING_CAP = 20  # scan findings of medium or worse that are also recorded as detector findings, per scan
DETECTOR_ID = "supply_chain.repo_scanner"
_executor: ThreadPoolExecutor | None = None
_lock = threading.Lock()
_uploads: dict[str, bytes] = {}  # scan id -> the uploaded archive, held in memory until its job starts (never written under a name the client chose)


def _pool() -> ThreadPoolExecutor:
    global _executor
    with _lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=max(1, get_settings().scan_workers), thread_name_prefix="repo-scan")
        return _executor


def submit(tenant_id: str, scan_id: str, upload: bytes | None = None) -> None:
    if upload is not None:
        _uploads[scan_id] = upload
    _pool().submit(run, tenant_id, scan_id)


def _set(tenant_id: str, scan_id: str, **values: Any) -> None:  # noqa: ANN401
    with tenant_session(tenant_id) as db:
        row = db.get(ScanRow, scan_id)
        if row is not None:
            for k, v in values.items():
                setattr(row, k, v)


def _fail(tenant_id: str, scan_id: str, message: str) -> None:
    log.info("scan %s failed: %s", scan_id, message)
    _set(tenant_id, scan_id, status="failed", error=message[:400], completed_at=utcnow())


def contract_finding(f: dict[str, Any]) -> dict[str, Any]:
    sev = str(f.get("severity", "informational")).lower()
    sev = "informational" if sev == "info" else sev
    pkg = f.get("package")
    return {"rule_id": str(f.get("rule_id", "")), "kind": str(f.get("kind", "")), "severity": sev if sev in SEVERITIES else "informational", "file": str(f.get("file", "")),
            "line": (int(f["line"]) if f.get("line") else None), "snippet": str(f.get("snippet", ""))[:200], "explanation": str(f.get("explanation", "")),
            "package": ({"ecosystem": str(pkg.get("ecosystem", "")), "name": str(pkg.get("name", "")), "version": pkg.get("version"), "advisory_id": str(pkg.get("advisory_id", ""))} if pkg else None)}


def summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    out = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        out[f["severity"]] += 1
    return out


def full_summary(doc: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, int]:
    """Severity counts of the WHOLE report (the stored list is capped): the scanner's own summary when it sent one, else the counts of the stored findings."""
    by = (doc.get("summary") or {}).get("by_severity")
    if not isinstance(by, dict):
        return summarize(findings)
    out = dict.fromkeys(SEVERITIES, 0)
    for k, v in by.items():
        key = "informational" if k == "info" else str(k).lower()
        if key in out and isinstance(v, int):
            out[key] += v
    return out


def run(tenant_id: str, scan_id: str) -> None:
    """The whole job. Never raises: every failure ends in a ``failed`` scan."""
    s = get_settings()
    deadline = time.monotonic() + s.scan_timeout_s
    try:
        with tenant_session(tenant_id, read_only=True) as db:
            row = db.get(ScanRow, scan_id)
            if row is None:
                return
            source = dict(row.source)
        with tempfile.TemporaryDirectory(prefix="tp-scan-") as tmp:
            path = Path(tmp) / "source.archive"
            commit = None
            _set(tenant_id, scan_id, status="fetching")
            if source["kind"] == "git":
                ref = fetch.parse_repo_url(source["value"])
                with fetch._client() as client:
                    commit = fetch.resolve_head(client, ref, deadline)
                    fetch.download_archive(client, ref, commit, path, s.scan_max_mb * 1024 * 1024, deadline)
                _set(tenant_id, scan_id, source={**source, "commit": commit})
            else:
                data = _uploads.pop(scan_id, None)
                if data is None:
                    _fail(tenant_id, scan_id, "the uploaded archive is no longer available (the service restarted before the scan started)")
                    return
                path.write_bytes(data)
            _set(tenant_id, scan_id, status="scanning")
            if time.monotonic() > deadline:
                _fail(tenant_id, scan_id, "the scan ran out of time before scanning")
                return
            try:
                doc = run_isolated(path, timeout_s=deadline - time.monotonic(), memory_mb=s.scan_memory_mb)
            except ScanFailed as exc:
                _fail(tenant_id, scan_id, f"the scan hit the time limit ({s.scan_timeout_s} s) and was stopped" if exc.reason == "time_limit" else exc.message)
                return
        findings = [contract_finding(f) for f in doc.get("findings", [])]
        done = utcnow()
        with tenant_session(tenant_id) as db:
            row = db.get(ScanRow, scan_id)
            if row is None:
                return
            row.files_scanned = int(doc.get("files_scanned", 0))
            row.malicious_packages_db_version = doc.get("malicious_packages_db_version")
            row.findings, row.summary = findings, full_summary(doc, findings)
            row.status, row.error, row.completed_at = "completed", None, done
            _record_findings(db, tenant_id, row, doc.get("scanner_version", "1"), findings, done)
            audit.record(db, tenant_id=tenant_id, actor="system:scan", action="scan.complete", resource=f"scan:{scan_id}", correlation_id="-",
                         details={"files_scanned": row.files_scanned, "summary": row.summary, "db_version": row.malicious_packages_db_version})
    except fetch.FetchError as exc:
        _fail(tenant_id, scan_id, exc.message)
    except Exception as exc:  # noqa: BLE001 - a job never leaves a scan running
        log.exception("scan %s crashed", scan_id)
        _fail(tenant_id, scan_id, f"the scan failed unexpectedly ({type(exc).__name__})")
    finally:
        _uploads.pop(scan_id, None)


def _record_findings(db: Session, tenant_id: str, scan: ScanRow, scanner_version: str, findings: list[dict[str, Any]], now: datetime) -> None:
    """Medium-or-worse scan findings become detector findings (supply_chain, entity = the repository): the hub counts them and the notification rules see them."""
    from triagepilot_api.intake.pipeline import after_finding

    value = str(scan.source.get("value", "repository"))[:300]
    ranked = sorted((f for f in findings if SEVERITIES.index(f["severity"]) >= SEVERITIES.index("medium")), key=lambda f: -SEVERITIES.index(f["severity"]))
    for f in ranked[:FINDING_CAP]:
        basis = "\x1f".join((tenant_id, scan.id, f["rule_id"], f["file"], str(f["line"])))
        row = FindingRow(id=new_id("fnd"), tenant_id=tenant_id, detector_id=DETECTOR_ID, detector_version=str(scanner_version)[:32], category="supply_chain", severity=f["severity"],
                         title=f"{f['kind'].replace('_', ' ')} in {f['file']}"[:400], explanation=(f["explanation"] or f"{f['kind']} found in {f['file']}")[:2000].ljust(20),
                         entity={"kind": "repository", "value": value}, evidence_event_ids=[f"scan:{scan.id}"],
                         threshold={"name": "scan_finding", "limit": "medium", "observed": f["severity"], "unit": None}, attack_ids=[],
                         fingerprint="sc_" + hashlib.sha256(basis.encode()).hexdigest()[:37], alert_id=None, created_at=now)
        db.add(row)
        db.flush()
        after_finding(db, tenant_id, row, now)


def fail_stale(db: Session, tenant_id: str, now: datetime) -> int:
    """Scans still queued/fetching/scanning long after any job could be running (a restart killed them) are failed, so the list never shows a scan that will never finish."""
    cutoff = now - timedelta(seconds=get_settings().scan_timeout_s * 2 + 60)
    rows = db.execute(select(ScanRow).where(ScanRow.tenant_id == tenant_id, ScanRow.status.in_(("queued", "fetching", "scanning")), ScanRow.created_at < cutoff)).scalars().all()
    for r in rows:
        r.status, r.error, r.completed_at = "failed", "the scan was interrupted (the service restarted)", now
    return len(rows)
