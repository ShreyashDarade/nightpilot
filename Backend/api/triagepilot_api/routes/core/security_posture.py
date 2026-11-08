"""``GET /v1/admin/security-posture``: a read-only account of how this deployment is configured, for the administrator (``admin:settings``; the auditor is refused).

Everything is computed live from the running configuration and the caller's tenant: no external call, no secret, no environment variable VALUE (setting NAMES only), no URL with
credentials (only the host of the OIDC issuer). Two parts are not knowable from inside the process (the open security exceptions and the last scan result); the operator publishes them
in a JSON file named by ``TP_SECURITY_REPORT_FILE`` and this endpoint re-reads it on every request (a file of at most 1 MiB, never followed through a symlink).

File schema (version 1)::

    {"schema": 1,
     "security_exceptions": {"reported_at": ISO, "items": [{"id": str, "title": str, "severity": "critical|high|medium|low", "owner": str, "expires_at": ISO | null}]},
     "last_scan": {"scanned_at": ISO, "tools": [{"name": str, "status": "pass|fail", "findings": {"critical": int, "high": int, "medium": int, "low": int}}]}}

A part that is omitted, a missing/unreadable/invalid/oversized file, or ANY malformed entry inside a part makes that WHOLE part ``not_reported`` (zeros, empty, null). The reason is logged
server side only. An empty ``items`` list with the part present means zero open exceptions.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot_api.auth import sessions
from triagepilot_api.auth import users_admin as ua
from triagepilot_api.auth.oidc import OidcError, parse_role_map
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import prod_config
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.db.models import AuditSinkRow, AuthSessionRow
from triagepilot_api.routes.helpers import ok
from triagepilot_schemas import SecurityPosture

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])
log = logging.getLogger("triagepilot.security_posture")

MAX_REPORT_BYTES = 1024 * 1024
SEVERITIES = ("critical", "high", "medium", "low")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_USERINFO = re.compile(r"(://)[^/\s'\"@]+@")
MFA_DETAIL = "MFA is enforced at your identity provider; TriagePilot cannot see whether it is switched on there."


# ---------------------------------------------------------------- the operator's report file


class _Bad(Exception):
    """A malformed report part; the message is logged, never returned."""


def _clean_str(v: Any, what: str, *, allow_empty: bool = False, limit: int = 1000) -> str:  # noqa: ANN401
    if not isinstance(v, str) or len(v) > limit or _CONTROL.search(v) or (not allow_empty and not v.strip()):
        raise _Bad(f"{what} is not a clean non-empty string")
    return v


def _iso(v: Any, what: str) -> datetime:  # noqa: ANN401
    if not isinstance(v, str) or len(v) > 64:
        raise _Bad(f"{what} is not an ISO timestamp")
    try:
        d = datetime.fromisoformat(v)
    except ValueError:
        raise _Bad(f"{what} is not an ISO timestamp") from None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _count(v: Any, what: str) -> int:  # noqa: ANN401
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise _Bad(f"{what} is not a non-negative integer")
    return v


def _zeros() -> dict[str, int]:
    return dict.fromkeys(SEVERITIES, 0)


def _empty_exceptions() -> dict[str, Any]:
    return {"state": "not_reported", "open_count": 0, "by_severity": _zeros(), "items": []}


def _empty_scan() -> dict[str, Any]:
    return {"state": "not_reported", "scanned_at": None, "tools": []}


def _read_report(path: str) -> dict[str, Any]:
    """The parsed file, or raises _Bad (unusable file). Never follows a symlink, never reads more than MAX_REPORT_BYTES."""
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode):
            raise _Bad("path is a symlink")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except OSError as e:
        raise _Bad(f"cannot open ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Bad("not a regular file")
        if st.st_size > MAX_REPORT_BYTES:
            raise _Bad("file is larger than the limit")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_REPORT_BYTES + 1)
    except OSError as e:
        raise _Bad(f"cannot read ({type(e).__name__})") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_REPORT_BYTES:
        raise _Bad("file is larger than the limit")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _Bad("not valid UTF-8 JSON") from None
    if not isinstance(doc, dict) or type(doc.get("schema")) is not int or doc["schema"] != 1:
        raise _Bad("not a schema 1 report")
    return doc


def _parse_exceptions(part: Any) -> dict[str, Any]:  # noqa: ANN401
    if not isinstance(part, dict) or not isinstance(part.get("items"), list):
        raise _Bad("security_exceptions has no items list")
    if part.get("reported_at") is not None:
        _iso(part["reported_at"], "reported_at")
    items, by = [], _zeros()
    for i, it in enumerate(part["items"]):
        if not isinstance(it, dict):
            raise _Bad(f"item {i} is not an object")
        sev = it.get("severity")
        if sev not in SEVERITIES:
            raise _Bad(f"item {i} has an unknown severity")
        if "expires_at" not in it:
            raise _Bad(f"item {i} has no expires_at (null when it does not expire)")
        exp = it["expires_at"]
        items.append({
            "id": _clean_str(it.get("id"), f"item {i} id", limit=200), "title": _clean_str(it.get("title"), f"item {i} title"), "severity": sev,
            "owner": _clean_str(it.get("owner"), f"item {i} owner", allow_empty=True), "expires_at": None if exp is None else _iso(exp, f"item {i} expires_at"),
        })
        by[sev] += 1
    return {"state": "reported", "open_count": len(items), "by_severity": by, "items": items}


def _parse_scan(part: Any) -> dict[str, Any]:  # noqa: ANN401
    if not isinstance(part, dict) or not isinstance(part.get("tools"), list):
        raise _Bad("last_scan has no tools list")
    scanned_at = _iso(part.get("scanned_at"), "scanned_at")
    tools = []
    for i, t in enumerate(part["tools"]):
        if not isinstance(t, dict) or t.get("status") not in ("pass", "fail") or not isinstance(t.get("findings"), dict):
            raise _Bad(f"tool {i} is malformed")
        findings = {sev: _count(t["findings"].get(sev), f"tool {i} findings.{sev}") for sev in SEVERITIES}
        tools.append({"name": _clean_str(t.get("name"), f"tool {i} name", limit=200), "status": t["status"], "findings": findings})
    return {"state": "reported", "scanned_at": scanned_at, "tools": tools}


def report_parts(path: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """(security_exceptions, last_scan) as the response carries them. Re-reads the file on every call; never raises."""
    exceptions, scan = _empty_exceptions(), _empty_scan()
    if not path:
        return exceptions, scan
    try:
        doc = _read_report(path)
    except _Bad as e:
        log.warning("security report file unusable: %s", e)
        return exceptions, scan
    for name, parse in (("security_exceptions", _parse_exceptions), ("last_scan", _parse_scan)):
        if name not in doc:
            continue  # omitted: that part is simply not reported
        try:
            parsed = parse(doc[name])
        except _Bad as e:
            log.warning("security report part %s rejected: %s", name, e)
            continue
        if name == "security_exceptions":
            exceptions = parsed
        else:
            scan = parsed
    return exceptions, scan


# ---------------------------------------------------------------- live configuration


def _check(cid: str, title: str, status: str, detail: str) -> dict[str, str]:
    return {"id": cid, "title": title, "status": status, "detail": detail}


def _prod_only(cid: str, title: str) -> dict[str, str]:
    return _check(cid, title, "not_applicable", "Only judged in the prod profile; this deployment runs a non-production profile.")


def _prod_problems(s: Settings) -> list[str]:
    """validate() messages carry setting NAMES and, for a bad CORS entry, the origin; a credential in an origin URL is masked, each message is capped."""
    return [_USERINFO.sub(r"\1***@", p)[:400] for p in prod_config.validate(s, os.environ)[:50]]


def _secret_names(s: Settings) -> list[str]:
    secrets = {"TP_JWT_SECRET": s.jwt_secret, "TP_RUN_TOKEN_SECRET": s.run_token_secret}
    if s.secrets_provider == "env":
        secrets["TP_SECRETS_KEY"] = s.secrets_key
    bad = [m for name, v in secrets.items() if (m := prod_config.secret_problem(name, v))]
    values = [v for v in secrets.values() if v]
    if len(set(values)) != len(values):
        bad.append("the signing and encryption secrets are not all different")
    return bad


def _plaintext_backends(s: Settings) -> list[str]:
    """Names (never URLs) of the configured backends whose connection carries no TLS."""
    out: list[str] = []
    if s.redis_url and not s.redis_url.lower().startswith("rediss://"):
        out.append("Redis (TP_REDIS_URL is redis://)")
    if s.kafka_bootstrap and s.kafka_security_protocol.upper() not in ("SSL", "SASL_SSL"):
        out.append(f"Kafka (TP_KAFKA_SECURITY_PROTOCOL is {s.kafka_security_protocol})")
    url = s.database_url or ""
    if url and not url.lower().startswith("sqlite") and not any(f"sslmode={m}" in url.lower() for m in ("require", "verify-ca", "verify-full")):
        out.append("the database (TP_DATABASE_URL has no sslmode=require/verify-ca/verify-full)")
    return out


def _deployment_checks(s: Settings, prod: bool) -> list[dict[str, str]]:
    """Warnings about how the process is run. Judged in the prod profile only; none of them is a failure (a lab stack legitimately runs without TLS between its own containers)."""
    titles = {"openapi_not_exposed": "The API schema and docs UI are not public", "uvicorn_reload_off": "The server does not auto-reload", "backends_use_tls": "Backend connections use TLS"}
    if not prod:
        return [_prod_only(cid, t) for cid, t in titles.items()]
    exposed = s.expose_openapi if s.expose_openapi is not None else s.env != "prod"
    reload_on = os.environ.get("UVICORN_RELOAD", "").strip().lower() in ("1", "true", "yes", "on")
    plain = _plaintext_backends(s)
    return [
        _check("openapi_not_exposed", titles["openapi_not_exposed"], "warn" if exposed else "pass",
               "TP_EXPOSE_OPENAPI makes /openapi.json and the docs UI readable by anyone who can reach the API." if exposed else "The schema and docs UI are not served in this profile."),
        _check("uvicorn_reload_off", titles["uvicorn_reload_off"], "warn" if reload_on else "pass",
               "UVICORN_RELOAD is on: the server restarts when a file changes, a development setting." if reload_on else "UVICORN_RELOAD is not set."),
        _check("backends_use_tls", titles["backends_use_tls"], "warn" if plain else "pass",
               "No TLS on: " + "; ".join(plain) + "." if plain else "Every configured backend connection (database, Redis, Kafka) uses TLS."),
    ]


def _checks(ctx: RequestContext, s: Settings, prod: bool, oidc_on: bool) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    https = bool(s.public_url and s.public_url.lower().startswith("https://"))
    out.append(_check("public_url_is_https", "Public URL is https", "pass" if https else "fail",
                      "TP_PUBLIC_URL is an https origin." if https else "TP_PUBLIC_URL is not set or is not https.") if prod else _prod_only("public_url_is_https", "Public URL is https"))
    if not prod:
        out.append(_prod_only("local_login_off", "Password login is off"))
    elif not s.local_login:
        out.append(_check("local_login_off", "Password login is off", "pass", "Password login is disabled; people sign in through the identity provider."))
    elif oidc_on:
        out.append(_check("local_login_off", "Password login is off", "warn", "TP_LOCAL_LOGIN is on next to OIDC: password login stays open as an audited break-glass path."))
    else:
        out.append(_check("local_login_off", "Password login is off", "fail", "TP_LOCAL_LOGIN is on and OIDC is not configured: password login is the only way to sign in."))
    origins = list(s.cors_origins)
    cors_ok = bool(origins) and all("*" not in o and o.lower().startswith("https://") for o in origins)
    out.append(_check("cors_explicit_origins", "CORS lists explicit https origins", "pass" if cors_ok else "fail",
                      f"TP_CORS_ORIGINS lists {len(origins)} explicit https origin(s)." if cors_ok else "TP_CORS_ORIGINS is empty, has a wildcard or has an origin that is not https.")
               if prod else _prod_only("cors_explicit_origins", "CORS lists explicit https origins"))
    if prod:
        weak = _secret_names(s)
        out.append(_check("secrets_not_defaults", "Secrets are not defaults", "fail" if weak else "pass",
                          "; ".join(weak) if weak else "The signing and encryption secrets are long, varied, distinct and not dev/test/example values."))
    else:
        out.append(_prod_only("secrets_not_defaults", "Secrets are not defaults"))
    out.append(_check("audit_chain_deferred", "Audit chain is linked outside the request", "pass" if s.audit_chain_mode == "deferred" else "fail",
                      "TP_AUDIT_CHAIN_MODE is deferred." if s.audit_chain_mode == "deferred" else "TP_AUDIT_CHAIN_MODE is inline: audited requests of a tenant serialise.")
               if prod else _prod_only("audit_chain_deferred", "Audit chain is linked outside the request"))
    if prod:
        demo = len(prod_config.demo_users_present(ctx.db))
        out.append(_check("demo_users_absent", "No demo accounts", "fail" if demo else "pass",
                          f"{demo} seeded demo account(s) exist in the database." if demo else "No seeded demo account exists in the database."))
    else:
        out.append(_prod_only("demo_users_absent", "No demo accounts"))
    sink = ctx.db.get(AuditSinkRow, ctx.tenant_id)
    if sink is None or not sink.enabled or sink.kind == "none":
        out.append(_check("audit_sink_configured", "Audit log is shipped to an external sink", "warn",
                          "This tenant has no enabled audit sink: the hash-chained audit log is kept only in this system."))
    elif sink.chain_error or (sink.consecutive_failures or 0) > 0:
        out.append(_check("audit_sink_configured", "Audit log is shipped to an external sink", "warn", f"An audit sink ({sink.kind}) is enabled but shipping is failing."))
    else:
        out.append(_check("audit_sink_configured", "Audit log is shipped to an external sink", "pass", f"An audit sink ({sink.kind}) is enabled."))
    out.extend(_deployment_checks(s, prod))  # appended after the original seven: the console renders ids it does not know generically
    return out


def _role_map_entries(raw: str | None) -> int:
    try:
        return sum(len(v) for v in parse_role_map(raw).values())
    except (OidcError, AttributeError, TypeError):
        return 0


def _issuer_host(issuer: str | None) -> str | None:
    if not issuer:
        return None
    try:
        return urlparse(issuer).hostname
    except ValueError:
        return None


def build(ctx: RequestContext, s: Settings) -> dict[str, Any]:
    now = sessions.utcnow()
    prod = s.env == "prod"
    oidc_on = bool(s.oidc_issuer)
    local_on = s.local_login if prod else True
    live = ctx.db.execute(select(func.count()).select_from(AuthSessionRow).where(AuthSessionRow.tenant_id == ctx.tenant_id, *sessions.live_clauses(now, s))).scalar_one()
    problems = _prod_problems(s) if prod else []
    exceptions, scan = report_parts(s.security_report_file)
    return {
        "generated_at": now,
        "profile": s.env if s.env in ("prod", "dev", "test") else "dev",
        "authentication": {
            "oidc_enabled": oidc_on, "oidc_issuer_host": _issuer_host(s.oidc_issuer), "local_login_enabled": local_on, "local_login_is_break_glass": prod and s.local_login,
            "password_min_length": ua.MIN_PASSWORD, "mfa": {"state": "delegated_to_idp", "detail": MFA_DETAIL}, "oidc_role_map_entries": _role_map_entries(s.oidc_role_map),
        },
        "sessions": {
            "access_token_ttl_s": s.jwt_ttl_s, "refresh_absolute_ttl_s": s.refresh_ttl_s, "refresh_idle_ttl_s": s.refresh_idle_s, "active_sessions_in_tenant": int(live),
            "reauth_required_for_approvals": s.require_reauth_for_approvals,
        },
        "prod_config": {"ok": not problems, "problems": problems},
        "checks": _checks(ctx, s, prod, oidc_on),
        "security_exceptions": exceptions,
        "last_scan": scan,
    }


@router.get("/admin/security-posture", response_model=Envelope[SecurityPosture])
def security_posture(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "security_posture")
    return ok(ctx, SecurityPosture(**build(ctx, get_settings())))
