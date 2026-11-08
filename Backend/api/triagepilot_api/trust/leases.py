"""Database lease: exactly one API process at a time runs a singleton background job (the report scheduler tick).

A lease is a row ``(name, holder, expires_at)``. A process may take it when it is free, expired, or already its own; holding it means
renewing before it expires. A crashed holder simply stops renewing and another process takes over once ``expires_at`` passes. Works on
SQLite and Postgres (the row is read ``FOR UPDATE``; on SQLite writers are already serialized).
"""

from __future__ import annotations

import os
import socket
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from triagepilot.telemetry import utcnow
from triagepilot_api.db.base import system_session
from triagepilot_api.db.models import LeaseRow

PROCESS_ID = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def try_acquire(name: str, holder: str = PROCESS_ID, ttl_s: float = 150.0) -> bool:
    """Take or renew the lease. True when ``holder`` now holds it."""
    now = utcnow()
    try:
        with system_session() as db:
            row = db.execute(select(LeaseRow).where(LeaseRow.name == name).with_for_update()).scalar_one_or_none()
            if row is None:
                db.add(LeaseRow(name=name, holder=holder, expires_at=now + timedelta(seconds=ttl_s), acquired_at=now))
                db.flush()
                return True
            if row.holder == holder or row.expires_at <= now:
                if row.holder != holder:
                    row.acquired_at = now
                row.holder, row.expires_at = holder, now + timedelta(seconds=ttl_s)
                return True
            return False
    except IntegrityError:  # two processes created the row at the same moment: the other one won
        return False


def release(name: str, holder: str = PROCESS_ID) -> None:
    """Hand the lease over immediately (clean shutdown) instead of making others wait for it to expire."""
    with system_session() as db:
        row = db.execute(select(LeaseRow).where(LeaseRow.name == name, LeaseRow.holder == holder).with_for_update()).scalar_one_or_none()
        if row is not None:
            row.expires_at = utcnow()


def tick_if_leader(name: str, job, holder: str = PROCESS_ID, ttl_s: float = 150.0) -> bool:  # noqa: ANN001
    """Run ``job()`` only when this process holds (or just took) the lease. Returns whether it ran."""
    if not try_acquire(name, holder, ttl_s):
        return False
    job()
    return True
