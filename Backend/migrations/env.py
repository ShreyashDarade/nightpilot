"""Alembic environment. Uses the app's models and TP_DATABASE_URL (migrations run as the schema owner)."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine, pool

from triagepilot_api.core.config import get_settings
from triagepilot_api.db import models  # noqa: F401  (register tables)
from triagepilot_api.db.base import Base

config = context.config
target_metadata = Base.metadata


# Postgres-only objects created by migration 0002 with raw SQL (pg_trgm GIN indexes, only when the extension exists): not declared on the models, not drift.
_PG_ONLY_INDEXES = {"ix_alerts_search_trgm", "ix_events_search_trgm"}


def _include_object(obj, name, type_, reflected, compare_to):  # noqa: ANN001
    return not (type_ == "index" and name in _PG_ONLY_INDEXES)


def _url() -> str:
    url = os.environ.get("TP_MIGRATION_DATABASE_URL") or get_settings().database_url
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    if url.startswith("sqlite") and ":memory:" not in url:
        from pathlib import Path

        Path(url.split("///", 1)[-1]).parent.mkdir(parents=True, exist_ok=True)
    return url


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=connection.dialect.name == "sqlite", include_object=_include_object)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
