"""Validate the environment for production BEFORE rolling it out (the same checks the API runs at boot with TP_ENV=prod).

    TP_ENV=prod uv run python scripts/check_config.py            # reads the process environment only
    uv run python scripts/check_config.py --env-file prod.env    # or an explicit env file (the repo .env is NOT read by default)

Prints every problem (names and reasons, never secret values) and exits 1 if there is any; exits 0 when the configuration is fit to boot.
With ``--database`` it also connects with TP_DATABASE_URL and refuses a database that contains the demo accounts.
"""

from __future__ import annotations

import argparse
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", help="read settings from this file as well as the environment")
    ap.add_argument("--database", action="store_true", help="also connect to the database and check for demo users")
    a = ap.parse_args()

    from triagepilot_api.core import prod_config
    from triagepilot_api.core.config import Settings

    settings = Settings(_env_file=a.env_file or None)
    problems = prod_config.validate(settings, os.environ)
    if settings.env != "prod":
        print(f"note: TP_ENV is '{settings.env}', so the strict production profile is not applied (set TP_ENV=prod to check it)")
    if a.database and not problems:
        from triagepilot_api.db.base import init_engine, system_session

        init_engine(settings)
        with system_session() as db:
            try:
                prod_config.assert_no_demo_users(db)
            except prod_config.ConfigError as e:
                problems += e.problems
    for p in problems:
        print(f"FAIL  {p}")
    if not problems:
        print("OK    configuration is fit to boot")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
