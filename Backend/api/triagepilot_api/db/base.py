"""Engine/session management, UTC datetimes and the Postgres tenant GUC used by RLS."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Engine, create_engine, event, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator

from triagepilot_api.core.config import Settings, get_settings

JSONType = JSON().with_variant(JSONB(), "postgresql")


_WIDE_INT = re.compile(rb"[0-9]{19,}")  # a run this long may be an integer past 64 bits: orjson would turn it into a float without a word, the stdlib keeps it exact


def _json_loads(raw: str | bytes | memoryview) -> Any:  # noqa: ANN401
    """orjson parses 4-8x faster than ``json.loads``. Same values for everything Postgres stores EXCEPT very wide integers, so any document with a 19-digit run goes to the stdlib."""
    data = raw.encode() if isinstance(raw, str) else bytes(raw)
    if _WIDE_INT.search(data):
        return json.loads(data)
    try:
        import orjson
    except ImportError:
        return json.loads(data)
    try:
        return orjson.loads(data)
    except ValueError:
        return json.loads(data)


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC datetimes on every backend (SQLite drops tzinfo)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None
_ro_factory: sessionmaker[Session] | None = None


def make_engine(settings: Settings) -> Engine:
    url = settings.database_url
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    if settings.is_sqlite:
        path = url.split("///", 1)[-1]
        if path and path != ":memory:":
            from pathlib import Path

            Path(path).parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 10})

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _):  # noqa: ANN001
            dbapi_conn.isolation_level = None  # we emit BEGIN ourselves (see below)
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=10000")  # wait up to 10 s for the single writer instead of failing at once
            cur.execute("PRAGMA synchronous=NORMAL")  # safe with WAL (a power loss can drop the last commits, never corrupt); halves commit cost
            cur.execute("PRAGMA wal_autocheckpoint=2000")
            cur.close()

        @event.listens_for(engine, "begin")
        def _begin_immediate(conn):  # noqa: ANN001
            # Serialize writers so the per-tenant audit hash chain cannot fork on SQLite (dev/test). Read-only request
            # sessions (see session_factory(read_only=True)) start a plain deferred transaction: with WAL, readers then
            # neither block nor are blocked by the writer, so GETs stay fast while investigations are writing.
            if conn.get_execution_options().get("tp_read"):
                conn.exec_driver_sql("BEGIN")
            else:
                conn.exec_driver_sql("BEGIN IMMEDIATE")

        return engine
    return create_engine(
        url, json_deserializer=_json_loads,  # JSON/JSONB columns are parsed by orjson, not the stdlib: parsing was a fifth of a list request's CPU (gate r9: incident and alert lists carry KBs of JSON per row)
        pool_pre_ping=True, pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow, pool_recycle=settings.db_pool_recycle_s,
        pool_timeout=settings.db_pool_timeout_s,
        connect_args={"options": f"-c statement_timeout={int(settings.db_statement_timeout_ms)} -c lock_timeout={int(settings.db_lock_timeout_ms)} "
                                 f"-c idle_in_transaction_session_timeout={int(settings.db_idle_in_transaction_timeout_ms)}"},
    )


def init_engine(settings: Settings | None = None, engine: Engine | None = None) -> Engine:
    global _engine, _factory, _ro_factory
    settings = settings or get_settings()
    _engine = engine or make_engine(settings)
    _factory = sessionmaker(_engine, expire_on_commit=False, autoflush=False)
    _install_tenant_guc(_factory)
    _ro_factory = sessionmaker(_engine.execution_options(tp_read=True), expire_on_commit=False, autoflush=False)
    _install_tenant_guc(_ro_factory)

    @event.listens_for(_ro_factory, "before_flush")
    def _no_writes(session, flush_context, instances):  # noqa: ANN001, ARG001
        if session.new or session.dirty or session.deleted:
            raise RuntimeError("a read-only request session tried to write: the route must be marked as writing")
    from triagepilot_api.db import _perf_hooks

    _perf_hooks(_engine, _factory)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        init_engine()
    assert _engine is not None
    return _engine


def session_factory(read_only: bool = False) -> sessionmaker[Session]:
    if _factory is None:
        init_engine()
    assert _factory is not None and _ro_factory is not None
    return _ro_factory if read_only else _factory


def _install_tenant_guc(factory: sessionmaker[Session]) -> None:
    """On Postgres, bind ``app.tenant_id`` for the transaction so RLS policies can filter (defense in depth)."""

    @event.listens_for(factory, "after_begin")
    def _after_begin(session: Session, transaction: Any, connection: Any) -> None:  # noqa: ANN401
        if connection.dialect.name != "postgresql":
            return
        tid = session.info.get("tenant_id", "")
        connection.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid or ""})


@contextmanager
def tenant_session(tenant_id: str, read_only: bool = False) -> Iterator[Session]:
    """Session bound to one tenant. Commit on success, rollback on error. ``read_only`` sessions never take the SQLite
    writer lock and refuse to flush writes (use them for polling and lookups in background threads)."""
    session = session_factory(read_only=read_only)()
    session.info["tenant_id"] = tenant_id
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def system_session() -> Iterator[Session]:
    """No tenant bound: only for global tables (users, tenants, memberships)."""
    session = session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
