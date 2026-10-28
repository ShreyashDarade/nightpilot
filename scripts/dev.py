"""One-command dev boot: secrets -> database (Docker Postgres if reachable, else SQLite) -> migrate -> seed -> uvicorn :8000.

    uv run python scripts/dev.py            # same as `make dev`
    uv run python scripts/dev.py --no-docker --no-seed --port 8000

Generated secrets are written to the git-ignored ``.env`` (never committed, never printed).
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"
COMPOSE = ROOT / "deploy" / "docker" / "docker-compose.yml"


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


def ensure_secrets() -> dict[str, str]:
    env = load_env()
    changed = False
    for key in ("TP_JWT_SECRET", "TP_RUN_TOKEN_SECRET", "TP_SECRETS_KEY", "TP_DB_PASSWORD", "TP_APP_DB_PASSWORD"):
        if not env.get(key):
            env[key] = secrets.token_urlsafe(36)
            changed = True
    if changed:
        ENV_FILE.write_text("\n".join(f"{k}={v}" for k, v in env.items()) + "\n", encoding="utf-8")
        print("generated dev secrets in .env (git-ignored)")
    return env


def docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def wait_for_postgres(env: dict[str, str], timeout: float = 60) -> bool:
    import psycopg

    dsn = f"postgresql://triagepilot:{env['TP_DB_PASSWORD']}@localhost:5432/triagepilot"
    end = time.time() + timeout
    while time.time() < end:
        try:
            with psycopg.connect(dsn, connect_timeout=2):
                return True
        except Exception:  # noqa: BLE001
            time.sleep(1)
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-docker", action="store_true", help="use SQLite instead of Docker Postgres/Redis")
    ap.add_argument("--no-seed", action="store_true")
    ap.add_argument("--reset", action="store_true", help="wipe and reseed demo data, then start the API")
    ap.add_argument("--reseed", action="store_true",
                    help="wipe and reseed demo data, then EXIT without starting the API (for repeatable e2e runs; "
                         "a running dev API on SQLite keeps serving the fresh data)")
    ap.add_argument("--no-history", action="store_true", help="with --reseed/--reset: skip the 14-day history (fastest)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-reload", action="store_true")
    args = ap.parse_args()

    env = ensure_secrets()
    run_env = {**os.environ, **env, "TP_ENV": os.environ.get("TP_ENV", "dev")}

    if not args.no_docker and docker_ready():
        print("starting postgres + redis (docker compose)...")
        subprocess.run(["docker", "compose", "-f", str(COMPOSE), "--env-file", str(ENV_FILE), "up", "-d", "postgres", "redis"], check=True)
        if not wait_for_postgres(env):
            print("postgres did not become ready", file=sys.stderr)
            return 1
        owner = f"postgresql://triagepilot:{env['TP_DB_PASSWORD']}@localhost:5432/triagepilot"
        run_env["TP_MIGRATION_DATABASE_URL"] = owner
        run_env["TP_DATABASE_URL"] = f"postgresql://triagepilot_app:{env['TP_APP_DB_PASSWORD']}@localhost:5432/triagepilot"
        run_env["TP_REDIS_URL"] = "redis://localhost:6379/0"
        backend = "postgres+redis (RLS enforced for the app role)"
    else:
        if not args.no_docker:
            print("docker is not available: falling back to SQLite (no RLS, in-process queue)")
        backend = "sqlite"
        run_env.pop("TP_DATABASE_URL", None)

    uv = ["uv", "run", "--no-sync"]
    print(f"database: {backend}; migrating...")
    subprocess.run([*uv, "alembic", "upgrade", "head"], cwd=ROOT, env=run_env, check=True)
    if not args.no_seed or args.reseed:
        reset = args.reset or args.reseed
        code = (
            "from triagepilot_api.config import get_settings;from triagepilot_api.db.base import init_engine;"
            "init_engine(get_settings());from triagepilot_api.seed import seed, seed_demo_case;"
            f"r=seed(reset={reset}, history={not args.no_history});print('seeded', r);"
            "seed_demo_case() if r else None"
        )
        started = time.time()
        subprocess.run([*uv, "python", "-c", code], cwd=ROOT, env=run_env, check=True)
        if args.reseed:
            print(f"reseeded in {time.time() - started:.0f}s (history={'off' if args.no_history else 'on'})")
            return 0
    cmd = [*uv, "uvicorn", "triagepilot_api.main:app", "--host", "127.0.0.1", "--port", str(args.port)]
    if not args.no_reload:
        cmd += ["--reload", "--reload-dir", str(ROOT / "apps"), "--reload-dir", str(ROOT / "services"), "--reload-dir", str(ROOT / "packages")]
    print(f"API on http://127.0.0.1:{args.port}  (docs: /docs, openapi: /openapi.json)")
    return subprocess.call(cmd, cwd=ROOT, env=run_env)


if __name__ == "__main__":
    sys.exit(main())
