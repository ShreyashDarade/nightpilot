"""First-run bootstrap: create a tenant on a bare production database (``python -m triagepilot_api.tenancy.bootstrap``).

A freshly migrated database has no tenants, and OIDC sign-in can only grant access to tenants that EXIST (``identity.expand``): the first person to sign in is told
``no_mapped_groups`` and nothing works. Users do not need creating: an OIDC user is created at first sign-in from the groups in the ID token. What an operator has to supply is the
tenant, and the role map (``TP_OIDC_ROLE_MAP``) that says which IdP group is the tenant's administrator. This command creates the tenant and checks the role map.

* ``--tenant-id`` / ``--tenant-name`` (or ``TP_BOOTSTRAP_TENANT_ID`` / ``TP_BOOTSTRAP_TENANT_NAME``), optional ``--region`` / ``TP_BOOTSTRAP_REGION``.
* ``--admin-group`` / ``TP_BOOTSTRAP_ADMIN_GROUP``: the IdP group whose members administer the tenant. The command refuses (exit 3) unless ``TP_OIDC_ROLE_MAP`` maps that group to the
  role ``admin`` for the tenant (or for ``*``), and prints the entry to add. Without it the command only warns when no group is mapped to admin for the tenant.
* Idempotent: an identical tenant that already exists is left alone (exit 0, nothing written, no second audit event). It NEVER overwrites: an existing tenant with a different
  name, region or status is refused (exit 4) and not touched.
* Audited: the tenant row and one ``tenant.bootstrap`` audit event (actor ``system:bootstrap``) are written in ONE transaction.
* With no tenant given (neither flag nor environment) it does nothing and exits 0, so the compose one-shot can run on every ``up``.

Exit codes: 0 done or nothing to do, 2 invalid input, 3 the role map does not grant admin to ``--admin-group``, 4 conflicts with an existing tenant.
It never creates a user, a password, or a local-login path (``TP_LOCAL_LOGIN`` stays off).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field

from sqlalchemy.exc import IntegrityError

from triagepilot.telemetry import new_id
from triagepilot_api.auth.oidc import OidcError, parse_role_map
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import TenantRow
from triagepilot_api.trust import audit

TENANT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-]{2,63}")
RESERVED_IDS = {"global", "system", "platform", "none", "null", "*"}
DEFAULT_REGION = "ap-south-1"

EXIT_OK, EXIT_INVALID, EXIT_ROLE_MAP, EXIT_CONFLICT = 0, 2, 3, 4


class BootstrapError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


@dataclass
class Result:
    status: str  # created | exists | nothing_to_do
    tenant_id: str = ""
    notes: list[str] = field(default_factory=list)


def validate(tenant_id: str, name: str, region: str) -> None:
    if not TENANT_ID.fullmatch(tenant_id) or tenant_id.lower() in RESERVED_IDS:
        raise BootstrapError(EXIT_INVALID, f"tenant id {tenant_id!r} is not allowed: 3-64 characters of letters, digits, '_' and '-', starting with a letter or digit, and not a reserved word")
    if not name.strip() or len(name) > 200 or any(ord(c) < 32 for c in name):
        raise BootstrapError(EXIT_INVALID, "tenant name must be 1-200 printable characters")
    if not re.fullmatch(r"[A-Za-z0-9\-_.]{1,32}", region):
        raise BootstrapError(EXIT_INVALID, f"region {region!r} is not allowed (1-32 characters of letters, digits, '-', '_' and '.')")


def admin_groups_for(settings: Settings, tenant_id: str) -> set[str]:
    """The IdP groups the role map makes administrators of this tenant (directly or through the ``*`` wildcard)."""
    try:
        mapping = parse_role_map(settings.oidc_role_map)
    except OidcError as e:
        raise BootstrapError(EXIT_ROLE_MAP, f"TP_OIDC_ROLE_MAP is not valid ({e.reason}); fix it before bootstrapping") from None
    return {g for g, entries in mapping.items() for e in entries if e.get("role") == "admin" and e.get("tenant") in (tenant_id, "*")}


def role_map_entry(group: str, tenant_id: str) -> str:
    return json.dumps({group: {"role": "admin", "tenant": tenant_id}})


def bootstrap_tenant(tenant_id: str, name: str, *, region: str = DEFAULT_REGION, admin_group: str | None = None, settings: Settings | None = None) -> Result:
    s = settings or get_settings()
    tenant_id, name, region = tenant_id.strip(), name.strip(), region.strip()
    validate(tenant_id, name, region)
    groups = admin_groups_for(s, tenant_id)
    notes: list[str] = []
    if admin_group:
        if admin_group not in groups:
            raise BootstrapError(EXIT_ROLE_MAP, f"TP_OIDC_ROLE_MAP does not map the group {admin_group!r} to the role admin for tenant {tenant_id!r}. Add this entry to it and run again: "
                                                f"{role_map_entry(admin_group, tenant_id)[1:-1]}")
    elif not groups:
        notes.append(f"warning: no group in TP_OIDC_ROLE_MAP is mapped to the admin role for tenant {tenant_id!r}; nobody will be able to administer it after signing in. "
                     f"Add an entry such as {role_map_entry('<your-idp-admin-group>', tenant_id)}")
    with system_session() as db:
        existing = db.get(TenantRow, tenant_id)
        current = (existing.name, existing.region, existing.status) if existing is not None else None
    if current is not None:
        if current == (name, region, "active"):
            return Result("exists", tenant_id, [*notes, f"tenant {tenant_id!r} already exists with these settings: nothing changed"])
        raise BootstrapError(EXIT_CONFLICT, f"tenant {tenant_id!r} already exists as (name={current[0]!r}, region={current[1]!r}, status={current[2]!r}); refusing to overwrite it")
    try:
        with tenant_session(tenant_id) as db:  # the tenant row and its audit event commit together
            db.add(TenantRow(id=tenant_id, name=name, region=region, status="active"))
            db.flush()
            audit.record(db, tenant_id=tenant_id, actor="system:bootstrap", action="tenant.bootstrap", resource=f"tenant:{tenant_id}", correlation_id=new_id("req"),
                         details={"name": name, "region": region, "admin_group": admin_group or None, "admin_group_mapped": bool(admin_group and admin_group in groups)})
    except IntegrityError:  # another bootstrap created it between our check and our insert: it is theirs, judge it as above
        with system_session() as db:
            other = db.get(TenantRow, tenant_id)
            if other is not None and (other.name, other.region, other.status) == (name, region, "active"):
                return Result("exists", tenant_id, [*notes, f"tenant {tenant_id!r} was created by a concurrent run: nothing changed"])
        raise BootstrapError(EXIT_CONFLICT, f"tenant {tenant_id!r} was created concurrently with different settings; refusing to overwrite it") from None
    return Result("created", tenant_id, [*notes, f"tenant {tenant_id!r} created"])


def _arg_or_env(value: str | None, env: str) -> str | None:
    value = value if value is not None else os.environ.get(env)
    return value.strip() if value and value.strip() else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m triagepilot_api.tenancy.bootstrap", description="Create the first tenant of a production database (idempotent, never overwrites, audited).")
    p.add_argument("--tenant-id", help="env TP_BOOTSTRAP_TENANT_ID")
    p.add_argument("--tenant-name", help="env TP_BOOTSTRAP_TENANT_NAME")
    p.add_argument("--region", help=f"env TP_BOOTSTRAP_REGION (default {DEFAULT_REGION})")
    p.add_argument("--admin-group", help="env TP_BOOTSTRAP_ADMIN_GROUP: the IdP group whose members administer the tenant; must be mapped to admin in TP_OIDC_ROLE_MAP")
    args = p.parse_args(argv)
    tenant_id = _arg_or_env(args.tenant_id, "TP_BOOTSTRAP_TENANT_ID")
    name = _arg_or_env(args.tenant_name, "TP_BOOTSTRAP_TENANT_NAME")
    region = _arg_or_env(args.region, "TP_BOOTSTRAP_REGION") or DEFAULT_REGION
    group = _arg_or_env(args.admin_group, "TP_BOOTSTRAP_ADMIN_GROUP")
    if not tenant_id and not name:
        print("bootstrap: no tenant requested (set TP_BOOTSTRAP_TENANT_ID and TP_BOOTSTRAP_TENANT_NAME, or pass --tenant-id and --tenant-name): nothing to do")
        return EXIT_OK
    if not tenant_id or not name:
        print("bootstrap: both a tenant id and a tenant name are required", file=sys.stderr)
        return EXIT_INVALID
    try:
        result = bootstrap_tenant(tenant_id, name, region=region, admin_group=group)
    except BootstrapError as e:
        print(f"bootstrap: {e.message}", file=sys.stderr)
        return e.code
    for note in result.notes:
        print(f"bootstrap: {note}")
    if result.status == "created" and group:
        print(f"bootstrap: members of the IdP group {group!r} sign in as admin of {tenant_id!r} (no user or password is created: users appear at their first OIDC sign-in)")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
