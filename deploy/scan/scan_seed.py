"""Scan-stack seeder (lane T). Runs INSIDE the api image on the real prod-shaped stack (the `scan-seed` one-shot of docker-compose.scan.yml).

Production refuses the demo seed (``seed.seed`` raises in prod) and ``demo`` accounts, so the scanners and the other lanes need accounts of
their own: two scan tenants x every role, each with a login that is NOT a demo account and a password that comes from a Docker secret file
(a random value `run_all.sh`/`stack.sh` generates per machine; it is never printed and never committed).

* tenants   tnt_scan_a, tnt_scan_b, created through the product's own bootstrap path (audited `tenant.bootstrap`)
* users     <role>@a.scan.example / <role>@b.scan.example for every role (viewer = customer_viewer, analyst = analyst_l1,
            responder = responder_l2, manager = soc_manager, admin, auditor); one membership each, in their own tenant only
* idempotent: re-running changes nothing that exists (an existing user keeps its row; its password hash is refreshed so the secret and the
  database never drift)
* local login must be on for these accounts to sign in (TP_LOCAL_LOGIN=1, the audited break-glass path; the override sets it for the scan run)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from sqlalchemy import select

from triagepilot.authz import PERMISSIONS_BY_ROLE, hash_password
from triagepilot.telemetry import utcnow
from triagepilot_api.db.base import system_session
from triagepilot_api.db.models import MembershipRow, UserRow
from triagepilot_api.tenancy.bootstrap import BootstrapError, bootstrap_tenant

TENANTS = {"a": ("tnt_scan_a", "Scan Tenant A"), "b": ("tnt_scan_b", "Scan Tenant B")}
# TP_SCAN_EXTRA_TENANTS=c,meas-a,meas-b (comma separated; none by default): extra tenants that are never created unless asked for.
#   c        a THROWAWAY tenant for tests that write data (e.g. the replay of POST/PUT/PATCH requests for the SQL-injection triage)
#   meas-a/b tnt_meas_a, tnt_meas_b: clean tenants for the one-shot detection measurement (no earlier replays, no promoted rules); accounts <role>@meas-a.scan.example
#   meas-c/d tnt_meas_c, tnt_meas_d: fresh replacements (accounts <role>@meas-c.scan.example, ...) after tnt_meas_a was damaged by the parser_version column-width bug
EXTRA = {"c": ("tnt_scan_c", "Scan Tenant C (throwaway)"), "meas-a": ("tnt_meas_a", "Measurement Tenant A"), "meas-b": ("tnt_meas_b", "Measurement Tenant B"),
         "meas-c": ("tnt_meas_c", "Measurement Tenant C (clean re-run of A)"), "meas-d": ("tnt_meas_d", "Measurement Tenant D (clean re-run of B)")}
for _k in os.environ.get("TP_SCAN_EXTRA_TENANTS", "").split(","):
    if _k.strip() in EXTRA:
        TENANTS[_k.strip()] = EXTRA[_k.strip()]
# TP_SCAN_EXTRA_USERS=a:manager2:soc_manager,... (none by default): ONE more account per entry, "<tenant key>:<name>:<role>", e.g. a second approver for the two-person rule promotion flow.
#   login <name>@<tenant key>.scan.example with the same scan password (the shared .scan-password secret; never printed). The tenant must be one of TENANTS; the role one of the product's roles.
EXTRA_USERS: list[tuple[str, str, str]] = []
for _e in os.environ.get("TP_SCAN_EXTRA_USERS", "").split(","):
    _p = _e.strip().split(":")
    if len(_p) == 3 and _p[0] in TENANTS and _p[2] in PERMISSIONS_BY_ROLE and _p[1].isalnum():
        EXTRA_USERS.append((_p[0], _p[1].lower(), _p[2]))
    elif _e.strip():
        print(f"scan-seed: ignoring TP_SCAN_EXTRA_USERS entry {_e.strip()!r} (want <tenant key>:<name>:<role>; tenant and role must exist)", file=sys.stderr)
SHORT = {"customer_viewer": "viewer", "analyst_l1": "analyst", "responder_l2": "responder", "soc_manager": "manager", "admin": "admin", "auditor": "auditor"}


def main() -> int:
    pw_file = Path(os.environ.get("SCAN_PASSWORD_FILE", "/run/secrets/scan_password"))
    password = pw_file.read_text().strip()
    if len(password) < 16:
        print("scan-seed: the scan password secret is missing or shorter than 16 characters", file=sys.stderr)
        return 2
    for _key, (tid, name) in TENANTS.items():
        try:
            r = bootstrap_tenant(tid, name)
        except BootstrapError as e:
            print(f"scan-seed: tenant {tid}: {e.message}", file=sys.stderr)
            return e.code
        print(f"scan-seed: tenant {tid}: {r.status}")
    pw_hash = hash_password(password)
    made = refreshed = 0
    with system_session() as db:
        for key, (tid, _name) in TENANTS.items():
            for role in PERMISSIONS_BY_ROLE:
                email = f"{SHORT.get(role, role)}@{key}.scan.example"
                uid = f"usr_scan_{key}_{SHORT.get(role, role)}"
                user = db.execute(select(UserRow).where(UserRow.email == email)).scalar_one_or_none()
                if user is None:
                    db.add(UserRow(id=uid, email=email, display_name=f"Scan {key.upper()} {SHORT.get(role, role)}", password_hash=pw_hash,
                                   default_tenant_id=tid, status="active", source="local", created_at=utcnow()))
                    db.flush()
                    made += 1
                else:
                    user.password_hash = pw_hash
                    refreshed += 1
                    uid = user.id
                has = db.execute(select(MembershipRow).where(MembershipRow.user_id == uid, MembershipRow.tenant_id == tid)).scalar_one_or_none()
                if has is None:
                    db.add(MembershipRow(user_id=uid, tenant_id=tid, role=role, status="active"))
                elif has.role != role:
                    has.role = role
        for key, short, role in EXTRA_USERS:
            tid = TENANTS[key][0]
            email, uid = f"{short}@{key}.scan.example", f"usr_scan_{key}_{short}"
            user = db.execute(select(UserRow).where(UserRow.email == email)).scalar_one_or_none()
            if user is None:
                db.add(UserRow(id=uid, email=email, display_name=f"Scan {key.upper()} {short}", password_hash=pw_hash, default_tenant_id=tid, status="active", source="local", created_at=utcnow()))
                db.flush()
                made += 1
            else:
                user.password_hash = pw_hash
                refreshed += 1
                uid = user.id
            has = db.execute(select(MembershipRow).where(MembershipRow.user_id == uid, MembershipRow.tenant_id == tid)).scalar_one_or_none()
            if has is None:
                db.add(MembershipRow(user_id=uid, tenant_id=tid, role=role, status="active"))
            elif has.role != role:
                has.role = role
            print(f"scan-seed: extra user {email} -> {role} in {tid}")
    print(f"scan-seed: users created {made}, refreshed {refreshed} ({len(TENANTS)} tenants x {len(PERMISSIONS_BY_ROLE)} roles + {len(EXTRA_USERS)} extra)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
