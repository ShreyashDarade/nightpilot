"""``/readyz``: is this instance fit to receive traffic? Unauthenticated and carries no data: only check names and ok/fail.

* ``db``         a round trip to the database
* ``migrations`` the database is at the Alembic head this build expects (a rolled-forward DB with an old API, or the reverse, is not ready)
* ``queue``      the intake queue answers
``/healthz`` stays a pure liveness probe (the process is up).
"""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path

from sqlalchemy import text

from triagepilot_api.core.config import get_settings
from triagepilot_api.core.runtime_services import queue
from triagepilot_api.db.base import get_engine

log = logging.getLogger("triagepilot.readiness")


@lru_cache
def expected_head() -> str | None:
    """The head revision of the migrations shipped with this build (None when they are not present, e.g. a slim image)."""
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        root = Path(__file__).resolve().parents[4]
        ini = root / "alembic.ini"
        if not ini.exists():
            return None
        cfg = Config(str(ini))
        cfg.set_main_option("script_location", str(root / "Backend" / "migrations"))
        return ScriptDirectory.from_config(cfg).get_current_head()
    except Exception:  # noqa: BLE001
        log.warning("could not determine the expected migration head", exc_info=True)
        return None


def check() -> tuple[bool, dict[str, str]]:
    checks: dict[str, str] = {}
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
            checks["db"] = "ok"
            head = expected_head()
            if head is None:
                checks["migrations"] = "skipped"
            else:
                try:
                    current = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                    checks["migrations"] = "ok" if current == head else "behind" if current else "missing"
                except Exception:  # noqa: BLE001 - no alembic_version table
                    # prod must have been migrated; dev/test databases are created from the models and have no version table
                    checks["migrations"] = "missing" if get_settings().env == "prod" else "skipped"
    except Exception:  # noqa: BLE001 - never leak driver text
        checks.setdefault("db", "fail")
        checks.setdefault("migrations", "unknown")
    try:
        checks["queue"] = "ok" if queue().ping() else "fail"
    except Exception:  # noqa: BLE001
        checks["queue"] = "fail"
    return all(v in ("ok", "skipped") for v in checks.values()), checks
