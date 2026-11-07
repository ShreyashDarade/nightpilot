"""Load-test fixture for the prod-shaped stack (run by deploy/prod/docker-compose.loadtest.yml, never in production).

Seeds the realistic demo dataset through the backend's own seed code (14 days of history per tenant), then turns the
seeded accounts into load-test accounts: each e-mail gets a `+load` tag and the documented demo password is replaced by
the random one in deploy/prod/secrets/loadtest_password. The API then boots in TP_ENV=prod, whose start-up check refuses
the demo accounts, with TP_LOCAL_LOGIN=1 (audited break-glass login) so k6 can authenticate without a browser.

Idempotent: a second run finds the tenants and renamed users and changes nothing.
"""

from __future__ import annotations

import os
import sys
import time


def main() -> int:
    from sqlalchemy import select
    from tp_authz import hash_password
    from triagepilot_api.core.config import get_settings
    from triagepilot_api.db.base import init_engine, system_session
    from triagepilot_api.db.models import UserRow
    from triagepilot_api.seed import seed, seed_demo_case

    settings = get_settings()
    if settings.env == "prod":
        print("refusing: the load-test seed runs with TP_ENV=dev against the load-test database only", file=sys.stderr)
        return 2
    password = os.environ["TP_LOADTEST_PASSWORD"]
    init_engine(settings)
    started = time.time()
    result = seed(reset=False, history=os.environ.get("TP_LOADTEST_HISTORY", "1") == "1")
    if result:
        seed_demo_case()
    print(f"seed: {result or 'already present'} in {time.time() - started:.0f}s")

    renamed = 0
    pw_hash = hash_password(password)
    with system_session() as db:
        for user in db.execute(select(UserRow)).scalars():
            local, _, domain = user.email.partition("@")
            if domain.endswith(".test") and "+load" not in local:
                user.email = f"{local}+load@{domain}"
                user.password_hash = pw_hash
                renamed += 1
    print(f"load-test accounts: {renamed} renamed to <name>+load@<domain> with the load-test password")
    return 0


if __name__ == "__main__":
    sys.exit(main())
