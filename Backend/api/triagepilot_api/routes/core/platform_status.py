"""``GET /v1/admin/platform-status``: what an evaluator or operator wants to know about the RUNNING platform that no other endpoint reports. Read-only, administrators only (``admin:settings``).

Every part is read from a real source, never invented, and every part can say "not readable" with a reason from a fixed vocabulary (the reason never carries an exception text, a host
name, a path or a credential; the detail goes to the server log):

* ``build``       the version of the API package and the commit / build time the image was built from (``TP_BUILD_COMMIT`` / ``TP_BUILD_TIME`` build arguments baked into the image);
* ``migrations``  the Alembic revision the DATABASE is at, against the head revision of the migrations shipped in THIS image: ``up_to_date`` is true only when they are equal;
* ``archiver``    PostgreSQL's own ``pg_stat_archiver`` (continuous WAL archiving: archived and failed counts, the last archived and the last failed segment) and ``archive_mode``;
* ``dump_backup`` the scheduled encrypted dump's own metrics endpoint (the ``backup`` service serves Prometheus text on :9188; ``TP_BACKUP_STATUS_URL``): last success time, last run result, size;
* ``walg_base_backup`` the WAL-G base-backup sidecar's own record (``platform_status`` table, written with the owner database role after each run, read-only for the API): "not reported" until the
  sidecar has recorded a run (WAL-G's catalogue itself lives in the object store, which the API holds no credential for);
* ``tls``         the expiry of the certificate the public address (``TP_PUBLIC_URL``) really serves, read with a handshake (cached for five minutes);
* ``storage``     free and total space of the volume that holds the API's data (raw payloads), and the size of the database when it is PostgreSQL.
"""

from __future__ import annotations

import logging
import re
import shutil
import socket
import ssl
import threading
import time
import urllib.request
from datetime import UTC, datetime
from importlib import metadata
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import text

from triagepilot.authz import Permission
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import readiness
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.routes.helpers import ok

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])
log = logging.getLogger("triagepilot.platform_status")

Reason = Literal["not_configured", "not_postgresql", "unreachable", "unreadable", "not_migrated", "not_reported", "not_https", "built_without_it"]
REASON_TEXT: dict[str, str] = {
    "not_configured": "this deployment has not been told where to read it (a setting is unset)",
    "not_postgresql": "the database is not PostgreSQL, which is the only engine that reports this",
    "unreachable": "the source did not answer in time",
    "unreadable": "the source answered, but not with anything this endpoint can read",
    "not_migrated": "the database has no Alembic version record (it was not created by the migrations)",
    "not_reported": "nothing in this deployment reports it to the API",
    "not_https": "the public address is not an https address",
    "built_without_it": "the image was built without this build argument",
}
TLS_CACHE_S = 300.0
METRICS_MAX_BYTES = 64 * 1024
_NAME = re.compile(r"^(tp_backup_[a-z_]+)(?:\{[^}]*\})? ([0-9eE+.\-]+)$", re.M)


class Part(BaseModel):
    reason: Reason | None = None  # null = every field of the part was read; otherwise why some or all are null
    reason_text: str | None = None


class Build(Part):
    version: str | None = None  # the installed triagepilot-api package version
    commit: str | None = None  # the git commit the image was built from (full hash as given)
    built_at: str | None = None


class Migrations(Part):
    database_revision: str | None = None
    code_head: str | None = None
    up_to_date: bool | None = None


class Archiver(Part):
    archive_mode: str | None = None  # on | off | always
    archived_count: int | None = None
    failed_count: int | None = None
    last_archived_at: datetime | None = None
    last_archived_wal: str | None = None
    last_failed_at: datetime | None = None
    last_failed_wal: str | None = None


class DumpBackup(Part):
    last_success_at: datetime | None = None
    last_run_succeeded: bool | None = None
    size_bytes: int | None = None
    failures_total: int | None = None
    interval_s: int | None = None


class WalgBaseBackup(Part):
    last_backup_at: datetime | None = None  # the last base backup that SUCCEEDED
    last_run_at: datetime | None = None  # the last run, whatever its result
    last_run_succeeded: bool | None = None
    duration_s: int | None = None
    backup_name: str | None = None


class Tls(Part):
    host: str | None = None
    port: int | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    issuer: str | None = None


class Storage(Part):
    data_volume_total_bytes: int | None = None
    data_volume_free_bytes: int | None = None
    data_volume_free_percent: float | None = None
    database_bytes: int | None = None


class PlatformStatus(BaseModel):
    generated_at: datetime
    build: Build
    migrations: Migrations
    archiver: Archiver
    dump_backup: DumpBackup
    walg_base_backup: WalgBaseBackup
    tls: Tls
    storage: Storage


def _part(cls, reason: str | None = None, **fields):  # noqa: ANN001, ANN202
    return cls(reason=reason, reason_text=REASON_TEXT[reason] if reason else None, **fields)


# ------------------------------------------------------------------ build
def _build() -> Build:
    s = get_settings()
    try:
        version: str | None = metadata.version("triagepilot-api")
    except metadata.PackageNotFoundError:
        version = None
    commit, built = (s.build_commit or None), (s.build_time or None)
    return _part(Build, None if commit and built else "built_without_it", version=version, commit=commit, built_at=built)


# ------------------------------------------------------------------ migrations
def _migrations(ctx: RequestContext) -> Migrations:
    head = readiness.expected_head()
    try:
        current_rev = ctx.db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception:  # noqa: BLE001 - no version table (a database built from the models), or unreadable
        ctx.db.rollback()
        return _part(Migrations, "not_migrated", code_head=head)
    if head is None:
        return _part(Migrations, "not_reported", database_revision=current_rev)
    return _part(Migrations, None, database_revision=current_rev, code_head=head, up_to_date=current_rev == head)


# ------------------------------------------------------------------ archiver and database size (PostgreSQL only)
def _utc(v: Any) -> datetime | None:  # noqa: ANN401
    return v.astimezone(UTC) if isinstance(v, datetime) and v.tzinfo else v.replace(tzinfo=UTC) if isinstance(v, datetime) else None


def _archiver(ctx: RequestContext) -> Archiver:
    if ctx.db.get_bind().dialect.name != "postgresql":
        return _part(Archiver, "not_postgresql")
    try:
        row = ctx.db.execute(text("SELECT archived_count, failed_count, last_archived_time, last_archived_wal, last_failed_time, last_failed_wal FROM pg_stat_archiver")).one()
        mode = ctx.db.execute(text("SHOW archive_mode")).scalar()
    except Exception:  # noqa: BLE001
        log.warning("pg_stat_archiver not readable", exc_info=True)
        ctx.db.rollback()
        return _part(Archiver, "unreadable")
    return _part(Archiver, None, archive_mode=str(mode), archived_count=int(row[0]), failed_count=int(row[1]), last_archived_at=_utc(row[2]), last_archived_wal=row[3],
                 last_failed_at=_utc(row[4]), last_failed_wal=row[5])


def _database_bytes(ctx: RequestContext) -> int | None:
    if ctx.db.get_bind().dialect.name != "postgresql":
        return None
    try:
        return int(ctx.db.execute(text("SELECT pg_database_size(current_database())")).scalar_one())
    except Exception:  # noqa: BLE001
        log.warning("database size not readable", exc_info=True)
        ctx.db.rollback()
        return None


# ------------------------------------------------------------------ the base-backup sidecar's record
def _walg(ctx: RequestContext) -> WalgBaseBackup:
    from triagepilot_api.db.models import PlatformStatusRow

    try:
        row = ctx.db.get(PlatformStatusRow, "walg_base_backup")
    except Exception:  # noqa: BLE001 - the table does not exist yet (a database older than migration 0051)
        ctx.db.rollback()
        return _part(WalgBaseBackup, "not_reported")
    if row is None:
        return _part(WalgBaseBackup, "not_reported")
    v = row.value if isinstance(row.value, dict) else {}

    def when(name: str) -> datetime | None:
        raw = v.get(name)
        try:
            d = datetime.fromisoformat(raw.replace("Z", "+00:00")) if isinstance(raw, str) else None
        except ValueError:
            return None
        return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)

    ran, ok_flag = when("last_run_at"), v.get("last_run_succeeded")
    if ran is None or not isinstance(ok_flag, bool):
        return _part(WalgBaseBackup, "unreadable")
    name, took = v.get("backup_name"), v.get("duration_s")
    return _part(WalgBaseBackup, None, last_backup_at=when("last_success_at"), last_run_at=ran, last_run_succeeded=ok_flag, backup_name=name[:120] if isinstance(name, str) else None,
                 duration_s=took if isinstance(took, int) and not isinstance(took, bool) and took >= 0 else None)


# ------------------------------------------------------------------ the dump service's own metrics
def _dump_backup() -> DumpBackup:
    url = get_settings().backup_status_url
    if not url:
        return _part(DumpBackup, "not_configured")
    try:
        req = urllib.request.Request(url, headers={"Accept": "text/plain"})  # an operator-configured internal URL, not caller input
        with urllib.request.urlopen(req, timeout=2.0) as resp:  # noqa: S310
            raw = resp.read(METRICS_MAX_BYTES + 1)
    except Exception:  # noqa: BLE001
        log.warning("dump backup status not reachable", exc_info=True)
        return _part(DumpBackup, "unreachable")
    if len(raw) > METRICS_MAX_BYTES:
        return _part(DumpBackup, "unreadable")
    values = {m.group(1): m.group(2) for m in _NAME.finditer(raw.decode("utf-8", "replace"))}
    if "tp_backup_up" not in values and "tp_backup_last_run_success" not in values and "tp_backup_last_success_timestamp_seconds" not in values:
        return _part(DumpBackup, "unreadable")

    def num(name: str) -> float | None:
        try:
            return float(values[name])
        except (KeyError, ValueError):
            return None

    last = num("tp_backup_last_success_timestamp_seconds")
    ran = num("tp_backup_last_run_success")
    size, fails, every = num("tp_backup_size_bytes"), num("tp_backup_failures_total"), num("tp_backup_interval_seconds")
    complete = last is not None and ran is not None
    return _part(DumpBackup, None if complete else "unreadable", last_success_at=datetime.fromtimestamp(last, UTC) if last else None,
                 last_run_succeeded=None if ran is None else ran >= 1, size_bytes=None if size is None else int(size), failures_total=None if fails is None else int(fails),
                 interval_s=None if every is None else int(every))


# ------------------------------------------------------------------ the certificate the public address serves
_tls_cache: dict[str, tuple[float, Tls]] = {}
_tls_lock = threading.Lock()


def _tls() -> Tls:
    url = get_settings().public_url
    if not url:
        return _part(Tls, "not_configured")
    parts = urlparse(url)
    if parts.scheme != "https" or not parts.hostname:
        return _part(Tls, "not_https")
    host, port = parts.hostname, parts.port or 443
    key = f"{host}:{port}"
    with _tls_lock:
        hit = _tls_cache.get(key)
        if hit and time.monotonic() - hit[0] < TLS_CACHE_S:
            return hit[1]
    out = _read_certificate(host, port)
    with _tls_lock:
        _tls_cache[key] = (time.monotonic(), out)
    return out


def _read_certificate(host: str, port: int) -> Tls:
    from cryptography import x509

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the question is "when does it expire", not "is it trusted from here" (the edge may use its own CA)
    try:
        with socket.create_connection((host, port), timeout=3.0) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        log.warning("certificate of the public address not readable", exc_info=True)
        return _part(Tls, "unreachable", host=host, port=port)
    not_after = cert.not_valid_after_utc
    issuer = next((a.value for a in cert.issuer if a.oid == x509.NameOID.COMMON_NAME), None)
    return _part(Tls, None, host=host, port=port, not_after=not_after, days_remaining=int((not_after - datetime.now(UTC)).total_seconds() // 86400), issuer=str(issuer)[:120] if issuer else None)


# ------------------------------------------------------------------ the data volume
def _storage(ctx: RequestContext) -> Storage:
    db_bytes = _database_bytes(ctx)
    try:
        usage = shutil.disk_usage(get_settings().blob_dir)
    except OSError:
        log.warning("data volume not readable", exc_info=True)
        return _part(Storage, "unreadable", database_bytes=db_bytes)
    return _part(Storage, None, data_volume_total_bytes=usage.total, data_volume_free_bytes=usage.free, data_volume_free_percent=round(100.0 * usage.free / usage.total, 1) if usage.total else None,
                 database_bytes=db_bytes)


@router.get("/admin/platform-status", response_model=Envelope[PlatformStatus])
def platform_status(ctx: RequestContext = Depends(current)):
    """What the running platform reports about itself: the build, whether the database matches the migrations of this image, PostgreSQL's WAL archiver, the scheduled dump's last success, the
    expiry of the certificate the public address serves and the free space of the data volume. Every part is read from its real source; a part that cannot be read says why (a fixed reason, never an
    error text). The WAL-G base backup comes from the sidecar's own record and is `not_reported` until the sidecar has recorded a run."""
    ctx.require(Permission.ADMIN_SETTINGS, "platform_status")
    return ok(ctx, PlatformStatus(generated_at=datetime.now(UTC), build=_build(), migrations=_migrations(ctx), archiver=_archiver(ctx), dump_backup=_dump_backup(),
                                  walg_base_backup=_walg(ctx), tls=_tls(), storage=_storage(ctx)))
