"""Production profile: refuse to boot on an unsafe configuration.

With ``TP_ENV=prod`` the process validates its whole configuration before it serves a single request and fails fast, listing EVERY
problem at once (names and reasons only, never a secret value). It refuses:

* signing/encryption secrets that are missing, short, low-entropy, look like dev/test/example values, or are re-used across purposes
* a SQLite (or otherwise non-Postgres) database, an owner/superuser runtime role, or an obviously default database password
* ``TP_ENV`` values it does not know, seeding on start, an inline (test-only) run executor, a session TTL above one hour
* a CORS wildcard or non-https origin
* any TP_* variable the application does not read (typos and dead settings: Settings ignores extras, so they would silently do nothing)
* no way to sign in: neither OIDC nor ``TP_LOCAL_LOGIN=1`` (break-glass, audited) is configured
* demo users present in the database (checked at start, once the engine exists)

``scripts/check_config.py`` runs the same validation from a shell or CI so a bad deployment is caught before it is rolled out.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import select

from triagepilot.authz import verify_password
from triagepilot_api.core.config import Settings

DEMO_PASSWORD = "demo1234"  # noqa: S105 - the documented dev seed password, checked FOR so it is never accepted in prod
DEMO_EMAILS = {
    "l1@acme.test", "l2@acme.test", "manager@acme.test", "admin@northstar.test", "analyst@globex.test", "l2@globex.test",
    "manager@globex.test", "auditor@acme.test", "customer@acme.test", "admin@acme.test", "admin@globex.test", "auditor@globex.test", "customer@globex.test",
}
_WEAK = re.compile(r"(change[-_ ]?me|test[-_]only|dev[-_]only|not[-_]a[-_]real|example|demo|password|insecure|default|todo|xxxx|00000)", re.I)
_MIN_SECRET_LEN = 32
_KNOWN_ENVS = {"dev", "test", "prod"}


class ConfigError(Exception):
    """Raised at boot in prod. ``problems`` lists every violation (no secret values)."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("unsafe production configuration:\n  - " + "\n  - ".join(problems))


def secret_problem(name: str, value: str | None) -> str | None:
    if not value:
        return f"{name} is not set"
    if len(value) < _MIN_SECRET_LEN:
        return f"{name} is shorter than {_MIN_SECRET_LEN} characters"
    if len(set(value)) < 12:
        return f"{name} has too little variety to be random"
    if _WEAK.search(value):
        return f"{name} looks like a dev/test/example value"
    return None


# TP_* names the running application reads directly from the environment instead of through Settings (verified against the source by tests/contract/test_api_config_vars.py).
# Everything else the process sees under the TP_ prefix is a typo or a dead setting: Settings uses extra="ignore", so without this check it would be silently dropped (F7).
DIRECT_ENV_VARS = frozenset({
    "TP_BOOTSTRAP_TENANT_ID", "TP_BOOTSTRAP_TENANT_NAME", "TP_BOOTSTRAP_REGION", "TP_BOOTSTRAP_ADMIN_GROUP",  # bootstrap.py (first tenant)
    "TP_INTAKE_HEARTBEAT_FILE",  # intake_worker.py liveness file
    "TP_API_BASE",  # runs.py: where the containerised investigation worker calls back
    "TP_MIGRATION_DATABASE_URL",  # migrations/env.py: the owner role for alembic
    "TP_DATASETS_DIR", "TP_OSSF_INDEX",  # read by the repository scanner (triagepilot.detectors repo_scanner); scans/isolated.py passes them to the scan's child process
})


# Inputs of deploy/prod/with-secrets.sh (the entrypoint wrapper): it builds TP_DATABASE_URL / TP_MIGRATION_DATABASE_URL / TP_REDIS_URL from them and leaves them in the
# environment. They are not Settings fields but they are not dead either (checked against the script by tests/contract/test_api_config_vars.py).
WRAPPER_ENV_VARS = frozenset({"TP_DB_HOST", "TP_DB_PORT", "TP_DB_NAME", "TP_APP_DB_USER", "TP_DB_OWNER_USER", "TP_REDIS_HOST"})


def known_env_names() -> set[str]:
    """Every TP_ variable the application understands: each Settings field, its `<FIELD>_FILE` secret form, and the direct reads."""
    names = {"TP_" + f.upper() for f in Settings.model_fields}
    return names | {n + "_FILE" for n in names} | set(DIRECT_ENV_VARS) | set(WRAPPER_ENV_VARS)


def unknown_env(environ: Mapping[str, str]) -> list[str]:
    known = known_env_names()
    return sorted(k for k in environ if k.startswith("TP_") and k not in known)


def validate(s: Settings, environ: Mapping[str, str] | None = None) -> list[str]:
    """Every problem with this configuration for production ([] = fit to boot). Pure: no I/O. Pass ``environ`` to also reject unknown TP_* variables (names only)."""
    p: list[str] = []
    if s.env not in _KNOWN_ENVS:
        p.append(f"TP_ENV must be one of {sorted(_KNOWN_ENVS)}")
    if s.ingest_mode not in ("auto", "sync", "async"):
        p.append("TP_INGEST_MODE must be auto, sync or async")
    if s.audit_chain_mode not in ("deferred", "inline"):
        p.append("TP_AUDIT_CHAIN_MODE must be deferred or inline")
    if s.env != "prod":
        return p  # the strict profile only applies to prod; dev/test keep their conveniences
    if environ is not None and (unknown := unknown_env(environ)):
        p.append("unknown TP_* variable(s) set, ignored by the application (a typo or a setting that does nothing; SMTP, S3 and EDR/SIEM endpoints are per-tenant API configuration, not environment): " + ", ".join(unknown))
    if s.audit_chain_mode != "deferred":
        p.append("TP_AUDIT_CHAIN_MODE must be deferred in prod (inline chains inside every request's transaction under a per-tenant lock held through COMMIT: audited transactions of a tenant serialise)")
    if s.ingest_mode == "async" and s.queue_backend not in ("kafka", "redis"):
        p.append("TP_INGEST_MODE=async in prod needs a durable queue: set TP_QUEUE_BACKEND=kafka (Redpanda/Kafka) or redis (an in-process queue loses accepted events on restart)")
    secrets = {"TP_JWT_SECRET": s.jwt_secret, "TP_RUN_TOKEN_SECRET": s.run_token_secret}
    if s.secrets_provider == "env":
        secrets["TP_SECRETS_KEY"] = s.secrets_key
        for prev in (s.secrets_key_previous or "").split(","):
            if prev.strip() and (msg := secret_problem("TP_SECRETS_KEY_PREVIOUS entry", prev.strip())):
                p.append(msg)
    elif s.secrets_provider == "file":
        if not s.secrets_key_file or not Path(s.secrets_key_file).is_file():
            p.append("TP_SECRETS_KEY_FILE must point to a readable file (TP_SECRETS_PROVIDER=file)")
        else:
            first = next((ln.strip() for ln in Path(s.secrets_key_file).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")), "")
            if (msg := secret_problem("the key in TP_SECRETS_KEY_FILE", first)):
                p.append(msg)
    elif s.secrets_provider == "kms":
        if not s.kms_adapter or ":" not in s.kms_adapter:
            p.append("TP_KMS_ADAPTER must be 'package.module:Class' (TP_SECRETS_PROVIDER=kms)")
    else:
        p.append("TP_SECRETS_PROVIDER must be one of env, file, kms")
    for name, value in secrets.items():
        msg = secret_problem(name, value)
        if msg:
            p.append(msg)
    values = [v for v in secrets.values() if v]
    if len(set(values)) != len(values):
        p.append("TP_JWT_SECRET, TP_RUN_TOKEN_SECRET and TP_SECRETS_KEY must all be different")
    url = s.database_url
    if not url.startswith(("postgresql://", "postgresql+psycopg://", "postgres://")):
        p.append("TP_DATABASE_URL must be a PostgreSQL URL (SQLite is development only)")
    else:
        parsed = urlparse(url.replace("postgresql+psycopg://", "postgresql://", 1))
        if parsed.username in (None, "", "postgres", "triagepilot"):
            p.append("TP_DATABASE_URL must use the non-owner runtime role (e.g. triagepilot_app), not the owner/superuser: RLS would be bypassed")
        if not parsed.password:
            p.append("TP_DATABASE_URL has no password")
        elif _WEAK.search(parsed.password):
            p.append("TP_DATABASE_URL password looks like a default/dev value")
    if s.seed_on_start:
        p.append("TP_SEED_ON_START must be off (demo data is never created in prod)")
    if s.run_executor != "pool":
        p.append("TP_RUN_EXECUTOR must be 'pool' (inline execution is for tests)")
    if s.jwt_ttl_s > 3600:
        p.append("TP_JWT_TTL_S must be at most 3600 (short-lived access tokens)")
    if not s.cors_origins:
        p.append("TP_CORS_ORIGINS must list the console's https origin(s)")
    for origin in s.cors_origins:
        if "*" in origin:
            p.append("TP_CORS_ORIGINS must not contain a wildcard")
        elif not origin.lower().startswith("https://"):
            p.append(f"TP_CORS_ORIGINS entry '{origin[:60]}' must be https")
    if s.rate_limits:
        try:
            parsed = json.loads(s.rate_limits)
            if not isinstance(parsed, dict) or any(len(v) != 2 for cat in parsed.values() for v in cat.values()):
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            p.append('TP_RATE_LIMITS must be JSON like {"ingest": {"tenant": [1200, 60]}} ([count, window seconds])')
    if s.rate_limits_enabled is False:
        p.append("TP_RATE_LIMITS_ENABLED must not be false in prod")
    for cidr in (s.trusted_proxies or "").split(","):
        if cidr.strip():
            try:
                import ipaddress

                ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                p.append(f"TP_TRUSTED_PROXIES entry '{cidr.strip()[:40]}' is not an IP or CIDR")
    oidc = bool(s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri)
    if bool(s.oidc_issuer) != bool(s.oidc_client_id):
        p.append("TP_OIDC_ISSUER and TP_OIDC_CLIENT_ID must be set together")
    if s.oidc_issuer:
        if not s.oidc_issuer.lower().startswith("https://"):
            p.append("TP_OIDC_ISSUER must be https")
        if not s.oidc_redirect_uri:
            p.append("TP_OIDC_REDIRECT_URI is required with OIDC")
        if not s.oidc_role_map:
            p.append("TP_OIDC_ROLE_MAP is required with OIDC (groups -> role/tenant): without it nobody can be authorised")
        else:
            try:
                mapping = json.loads(s.oidc_role_map)
                if not isinstance(mapping, dict) or not mapping:
                    p.append("TP_OIDC_ROLE_MAP must be a non-empty JSON object")
                else:
                    from triagepilot_api.auth.oidc import OidcError, parse_role_map

                    try:
                        parse_role_map(s.oidc_role_map)  # every entry needs a known role and a tenant
                    except OidcError as e:
                        p.append(f"TP_OIDC_ROLE_MAP has an invalid entry ({e.reason})")
            except ValueError:
                p.append("TP_OIDC_ROLE_MAP is not valid JSON")
    if not oidc and not s.local_login:
        p.append("no way to sign in: configure OIDC (TP_OIDC_ISSUER/CLIENT_ID/REDIRECT_URI) or set TP_LOCAL_LOGIN=1 (audited break-glass)")
    return p


def assert_boot_safe(s: Settings, environ: Mapping[str, str] | None = None) -> None:
    problems = validate(s, os.environ if environ is None else environ)
    if problems:
        raise ConfigError(problems)


def demo_users_present(db) -> list[str]:  # noqa: ANN001
    """Demo accounts in the database: a known demo e-mail, or ANY account whose password is the documented demo one."""
    from triagepilot_api.db.models import UserRow

    found = []
    for user in db.execute(select(UserRow)).scalars():
        if user.email.lower() in DEMO_EMAILS or (user.password_hash and verify_password(DEMO_PASSWORD, user.password_hash)):
            found.append(user.email)
    return found


def assert_no_demo_users(db) -> None:  # noqa: ANN001
    found = demo_users_present(db)
    if found:
        raise ConfigError([f"{len(found)} demo user(s) exist in the database; prod must never contain the seeded demo accounts"])
