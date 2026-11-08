"""Full tenant export: one NDJSON file per data set + ``manifest.json`` with the SHA-256 and row count of every file, packed into ``export.zip``.

* Built in the background (``generate``), table by table with streamed reads, so a big tenant never sits in memory; progress is the share of data sets done.
* The manifest carries the tenant id, the time, per-file checksums and the audit chain head, so the recipient can verify every file and that the audit export ends where
  the live chain did. ``manifest_sha256`` (also returned by the API) pins the manifest itself.
* What is NOT exported, on purpose: anything secret (encrypted connector/AI/SMTP/S3/SCIM credentials, token hashes, signing/execution keys), sessions, and internal state used
  only for performance (``score_state``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import subprocess
import sys
import threading
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import iso_z, utcnow
from triagepilot.telemetry.audit_chain import canonical_json
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import (
    ActionRequestRow,
    AlertLinkRow,
    AlertRow,
    AssetRow,
    AuditChainRow,
    AuditEventRow,
    AuditHeadRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    ConnectorRow,
    DataExportRow,
    DetectionRuleRow,
    EvidenceRow,
    HuntExecutionRow,
    HuntRow,
    HuntVersionRow,
    IncidentRow,
    InvestigationRunRow,
    MembershipRow,
    NormalizedEventRow,
    PageRow,
    RawEventRow,
    ReportRow,
    UserRow,
)
from triagepilot_api.trust import audit
from triagepilot_api.trust.retention import export_dir

log = logging.getLogger("triagepilot.exports")

MAX_EXPORT_BYTES = 1024 * 1024 * 1024
EXCLUDED_COLUMNS = {"score_state", "dispatch", "secret_ref", "token_hash", "execution_key", "password_hash", "refresh_hash", "prev_refresh_hash", "oidc_subject", "oidc_issuer"}
TABLES: list[tuple[str, Any]] = [
    ("alerts", AlertRow), ("alert_links", AlertLinkRow), ("normalized_events", NormalizedEventRow), ("evidence", EvidenceRow), ("raw_events", RawEventRow),
    ("incidents", IncidentRow), ("pages", PageRow), ("cases", CaseRow), ("case_events", CaseEventRow), ("case_alerts", CaseAlertRow), ("action_requests", ActionRequestRow),
    ("investigation_runs", InvestigationRunRow), ("assets", AssetRow), ("hunts", HuntRow), ("hunt_versions", HuntVersionRow), ("hunt_executions", HuntExecutionRow),
    ("reports", ReportRow), ("connectors", ConnectorRow), ("detection_rules", DetectionRuleRow), ("audit_events", AuditEventRow),
]


def _columns(model: Any) -> list[Any]:  # noqa: ANN401
    return [c for c in model.__table__.columns if c.name not in EXCLUDED_COLUMNS]


def _write(path: Path, rows: Any) -> tuple[int, int, str]:
    h, n, size = hashlib.sha256(), 0, 0
    with path.open("wb") as fh:
        for r in rows:
            line = (canonical_json(r) + "\n").encode("utf-8")
            fh.write(line)
            h.update(line)
            n += 1
            size += len(line)
            if size > MAX_EXPORT_BYTES:
                raise ValueError("export too large")
    return n, size, h.hexdigest()


def _table_rows(db: Session, tenant_id: str, name: str, model: Any, store: Any):  # noqa: ANN001, ANN202, ANN401
    # Core rows of just the exported columns, streamed: no ORM entity per row, no per-column getattr loop (that was most of an export's CPU). Datetimes are written as
    # ISO-8601 Z by ``canonical_json`` itself.
    if name == "audit_events":  # an event's hash and link live in audit_chain (None here while the event is still unchained): ship them with the event, plus its chain position
        cols = [c for c in _columns(model) if c.name not in ("prev_hash", "hash")]
        stmt = (select(*cols, AuditChainRow.pos.label("pos"), AuditChainRow.prev_hash.label("prev_hash"), AuditChainRow.hash.label("hash")).outerjoin(AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)
                .where(AuditEventRow.tenant_id == tenant_id).order_by(AuditEventRow.seq))
    else:
        stmt = select(*_columns(model)).where(model.tenant_id == tenant_id)
        if hasattr(model, "seq"):
            stmt = stmt.order_by(model.seq)
    for row in db.execute(stmt.execution_options(yield_per=2000)):
        d = dict(row._mapping)
        if name == "raw_events":
            ref = d.get("payload_ref") or ""
            try:
                d["payload"] = store.get(ref).decode("utf-8") if ref.startswith("blob://") else None
            except (KeyError, ValueError):
                d["payload"] = None  # expired by retention, or unreadable: the hash in the row still proves what it was
        yield d


def _members(db: Session, tenant_id: str):  # noqa: ANN202
    for u, m in db.execute(select(UserRow, MembershipRow).join(MembershipRow, MembershipRow.user_id == UserRow.id).where(MembershipRow.tenant_id == tenant_id)
                           .order_by(UserRow.email)).all():
        yield {"user_id": u.id, "email": u.email, "display_name": u.display_name, "role": m.role, "status": "active" if u.status == "active" and m.status == "active" else "disabled",
               "source": u.source, "created_at": iso_z(u.created_at) if u.created_at else None}


def generate(tenant_id: str, export_id: str) -> str:
    """Build the export package. Returns the final status. Safe to call twice (a finished export is left alone)."""
    from triagepilot_api.core.runtime_services import blobs

    with tenant_session(tenant_id) as db:
        row = db.execute(select(DataExportRow).where(DataExportRow.tenant_id == tenant_id, DataExportRow.id == export_id).with_for_update()).scalar_one_or_none()
        if row is None or row.status != "queued":
            return row.status if row else "missing"
        row.status, row.progress = "running", 1
    out = export_dir(tenant_id, export_id)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    files: list[dict[str, Any]] = []
    try:
        store = blobs()
        plan = [(n, m) for n, m in TABLES] + [("members", None)]
        for i, (name, model) in enumerate(plan, start=1):
            with tenant_session(tenant_id, read_only=True) as db:
                rows = _members(db, tenant_id) if model is None else _table_rows(db, tenant_id, name, model, store)
                n, size, digest = _write(out / f"{name}.ndjson", rows)
            files.append({"name": f"{name}.ndjson", "rows": n, "bytes": size, "sha256": digest})
            with tenant_session(tenant_id) as db:
                db.execute(select(DataExportRow).where(DataExportRow.id == export_id).with_for_update()).scalar_one().progress = max(1, int(i * 95 / len(plan)))
        with tenant_session(tenant_id, read_only=True) as db:
            head = db.get(AuditHeadRow, tenant_id)
            chain = {"count": head.count, "last_hash": head.last_hash} if head else {"count": 0, "last_hash": None}
            chain["unchained_events"] = audit.pending_stats(db, tenant_id)[0]  # in audit_events.ndjson with hash null: the chainer had not linked them when this export was cut
        manifest = {"format": "triagepilot-export/1", "export_id": export_id, "tenant_id": tenant_id, "created_at": iso_z(utcnow()), "files": files, "audit_chain_head": chain,
                    "notes": ["secrets, credentials, sessions and token hashes are never exported", "raw_events payloads are included unless removed by retention (payload: null)"]}
        mtext = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        (out / "manifest.json").write_bytes(mtext)
        with zipfile.ZipFile(out / "export.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.write(out / "manifest.json", "manifest.json")
            for f in files:
                z.write(out / f["name"], f["name"])
        manifest_sha = hashlib.sha256(mtext).hexdigest()
        status, err = "ready", None
        listing = [*files, {"name": "manifest.json", "rows": 0, "bytes": len(mtext), "sha256": manifest_sha}]
    except Exception as e:  # noqa: BLE001
        log.error("export failed", exc_info=True)
        shutil.rmtree(out, ignore_errors=True)
        status, err, listing, manifest_sha = "failed", ("export too large" if "too large" in str(e) else "export failed"), [], None
    with tenant_session(tenant_id) as db:
        row = db.execute(select(DataExportRow).where(DataExportRow.id == export_id).with_for_update()).scalar_one()
        row.status, row.files, row.manifest_sha256, row.error, row.progress, row.finished_at = status, listing, manifest_sha, err, 100, utcnow()
    return status


def _inline() -> bool:
    s = get_settings()
    return s.export_runner == "inline" or (s.export_runner == "auto" and s.env == "test")


def start(tenant_id: str, export_id: str) -> None:
    """Run the export in a CHILD PROCESS (``python -m triagepilot_api.trust.tenant_export``): building a package is CPU-bound Python (JSON, hashing, zip) and, run on a thread of the API
    process, it holds the GIL against every other request (measured: one export froze the process for 26 s). Falls back to running inline if the process cannot be started."""
    if _inline():
        generate(tenant_id, export_id)
        return
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen([sys.executable, "-m", "triagepilot_api.trust.tenant_export", tenant_id, export_id], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,  # noqa: S603
                                stderr=subprocess.DEVNULL, close_fds=True, creationflags=flags)
    except OSError:
        log.warning("export process could not start; running inline", exc_info=True)
        generate(tenant_id, export_id)
        return
    threading.Thread(target=proc.wait, name=f"export-{export_id}", daemon=True).start()  # reaps the child; the child writes its own result to the database


STUCK_AFTER = timedelta(minutes=30)


def sweep_stuck(now: Any = None) -> int:  # noqa: ANN401
    """An export whose process died (host restart, OOM) would stay queued/running for ever: after 30 minutes it is marked failed so the admin can start another."""
    from triagepilot_api.db.base import system_session
    from triagepilot_api.db.models import TenantRow

    now = now or utcnow()
    n = 0
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    for tid in tenants:
        with tenant_session(tid) as db:
            for row in db.execute(select(DataExportRow).where(DataExportRow.tenant_id == tid, DataExportRow.status.in_(["queued", "running"]),
                                                              DataExportRow.created_at < now - STUCK_AFTER).with_for_update()).scalars():
                row.status, row.error, row.finished_at = "failed", "export interrupted", now
                shutil.rmtree(export_dir(tid, row.id), ignore_errors=True)
                n += 1
    return n


def zip_path(tenant_id: str, export_id: str) -> Path:
    return export_dir(tenant_id, export_id) / "export.zip"


def _main(argv: list[str]) -> int:
    from triagepilot_api.db.base import init_engine

    if len(argv) != 2:
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    init_engine(get_settings())
    return 0 if generate(argv[0], argv[1]) in ("ready", "missing") else 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
