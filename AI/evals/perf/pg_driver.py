"""Builds the database and runs the ingest profile: ``python -m evals.perf.pg_driver <tag> <steps> [tree|repo] [KEY=VALUE ...]``.

A migrated, seeded Postgres template is built once (``--make-template``) and every run is a copy of it, so runs start from the same state and never touch each other. It needs a Postgres 16 whose
superuser password is known (default: the container below); the application role ``triagepilot_app`` is created by the migrations.

    docker run -d --name tp-prof-pg -e POSTGRES_PASSWORD=prof -e POSTGRES_DB=tp -p 127.0.0.1:55432:5432 postgres:16-alpine
    python -m evals.perf.pg_driver --make-template                 # alembic upgrade head + seed, into database tp_tpl_perf
    python -m evals.perf.pg_driver quiet 40 repo CHUNK_CYCLE=100,200,300 > chunk.txt
    python -m evals.perf.pg_driver lru 46 /path/to/exported/tree LRU_TOGGLE=1 PROFILE_STEPS=20,21
    python -m evals.perf.summarise chunk.txt

``tree`` is a directory holding ``apps``, ``services`` and ``packages`` of another commit (``git archive <ref> apps services packages | tar -x -C <dir>``); ``repo`` is this checkout. Each
KEY=VALUE is an environment option of ``evals/perf/ingest_profile.py`` (see its docstring). Environment: TP_PERF_PG (superuser URL of the server without a database, default
postgresql://postgres:prof@127.0.0.1:55432), TP_PERF_PG_HOST (host:port the application role connects to, default 127.0.0.1:55432), TP_PERF_TEMPLATE (default tp_tpl_perf).
Defaults of a run: 2 tenants at 50 eps each (event time in real-time spacing), batches of 500, adaptive write chunk (the production settings), 1,000 events per step.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[3]  # repository root (this file is AI/evals/perf/pg_driver.py)
PG = os.environ.get("TP_PERF_PG", "postgresql://postgres:prof@127.0.0.1:55432")
HOST = os.environ.get("TP_PERF_PG_HOST", "127.0.0.1:55432")
TEMPLATE = os.environ.get("TP_PERF_TEMPLATE", "tp_tpl_perf")
APP_PASSWORD = "perfapp"
# source roots of the workspace for the seeding subprocess: the repo, AI/ (home of `evals`) and every member under the four top-level folders
SRC_PATHS = [str(ROOT), str(ROOT / "AI"),
             *sorted(str(p.parent) for g in ("Backend", "AI", "Connectors-MCP", "Security") for p in (ROOT / g).glob("*/pyproject.toml") if p.parent.name != "evals")]


def admin(sql: str) -> None:
    with psycopg.connect(f"{PG}/postgres", autocommit=True) as c:
        c.execute(sql)  # type: ignore[arg-type]


def make_template() -> None:
    admin(f"DROP DATABASE IF EXISTS {TEMPLATE} WITH (FORCE)")
    admin(f"CREATE DATABASE {TEMPLATE}")
    host = PG.split("@", 1)[1] if "@" in PG else HOST
    cred = PG.split("://", 1)[1].split("@", 1)[0]
    env = {
        **os.environ,
        "TP_ENV": "test",
        "TP_DATABASE_URL": f"postgresql+psycopg://{cred}@{host}/{TEMPLATE}",
        "TP_JWT_SECRET": "perf-only-jwt-secret-0123456789abcdef0123456789",
        "TP_RUN_TOKEN_SECRET": "perf-only-run-secret-0123456789abcdef0123456789",
        "TP_SECRETS_KEY": "perf-only-secrets-master-key-0123456789abcdef0123456789",
    }
    subprocess.run(
        [sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )
    seed = "\n".join(
        [
            "import sys",
            f"sys.path[:0] = {SRC_PATHS!r}",
            "from datetime import UTC, datetime",
            "from triagepilot_api.seed import seed",
            "seed(anchor=datetime(2026, 10, 28, 12, 0, tzinfo=UTC), reset=True, history=False)",
        ]
    )
    subprocess.run(
        [sys.executable, "-W", "ignore", "-c", seed], cwd=ROOT, env=env, check=True, capture_output=True
    )
    with psycopg.connect(f"{PG}/{TEMPLATE}", autocommit=True) as c:
        c.execute("ANALYZE")
    admin(f"ALTER ROLE triagepilot_app PASSWORD '{APP_PASSWORD}'")
    print("template", TEMPLATE, "ready")


def run(tag: str, steps: str, tree: str, extra: dict[str, str]) -> int:
    db = f"tp_perf_{tag}".lower()
    admin(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
    admin(f"CREATE DATABASE {db} TEMPLATE {TEMPLATE}")
    admin(f"GRANT CONNECT ON DATABASE {db} TO triagepilot_app")
    env = {k: v for k, v in os.environ.items() if not k.startswith("TP_INTAKE_WRITE")}
    env.update(
        {
            "BATCH": "500",
            "NEW_FRAC": "0",
            "QUIET": "1",
            "SOURCES": "wazuh",
            "SPACING": "1",
            "SPACING_EPS": "50",
            "WARM": "80",
            "CURVE": steps,
            "CURVE_STEP": "1000",
            "TP_PROF_APP_DB": f"postgresql+psycopg://triagepilot_app:{APP_PASSWORD}@{HOST}/{db}",
        }
    )
    if tree != "repo":
        env["TP_PROF_TREE"] = tree
    env.update(extra)
    print(f"=== perf run tag={tag} steps={steps} x 1000, tree={tree}, extra={extra}", flush=True)
    r = subprocess.run(
        [sys.executable, "-W", "ignore", str(ROOT / "AI" / "evals" / "perf" / "ingest_profile.py"), "1000"],
        cwd=ROOT,
        env=env,
        stdout=sys.stdout,
        stderr=subprocess.STDOUT,
        text=True,
    )
    admin(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
    print("DONE", r.returncode, flush=True)
    return r.returncode


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--make-template":
        make_template()
        return 0
    if len(argv) < 3:
        print(__doc__)
        return 2
    return run(argv[0], argv[1], argv[2], dict(a.split("=", 1) for a in argv[3:]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
