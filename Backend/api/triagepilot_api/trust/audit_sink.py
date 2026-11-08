"""External audit sink: ship the tenant's hash-chained audit log to a syslog collector or an S3-compatible bucket, append-only, in order, and verify it.

* WHAT is shipped: every audit event exactly as hashed (``id, tenant_id, actor, action, resource, result, timestamp, correlation_id, source_ip, details, prev_hash,
  hash`` + ``seq``). Because ``prev_hash``/``hash`` travel with each event, the sink alone is enough to re-verify the chain offline.
* HOW: in order, in batches, from the sink's acknowledged watermark (``shipped_pos``, a CHAIN position, and ``shipped_hash``; ``seq`` is informational). Only events that are already in the chain are shipped. A batch must chain from the previous batch's last hash;
  if the local chain does not continue from what was already shipped, shipping STOPS (``chain_error``) rather than shipping a log with a hole.
  The watermark only moves after the destination acknowledged the batch, so a failure never skips events (at-least-once; replays are idempotent).
* S3 objects are named by sequence range (``<prefix>/<tenant>/<first_seq>-<last_seq>.jsonl``) and written with ``If-None-Match: *``: an object is never overwritten
  (append-only), and a re-sent batch that already exists is accepted only when its bytes are identical. Optional Object Lock retention (``retain_days``).
* Syslog: RFC 5424 messages, RFC 6587 octet-counted framing over TCP or TLS; one connection per batch.
* Every destination goes through the SSRF guard; secrets live in the encrypted secret store; nothing secret is audited or returned.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import re
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, quote, urlparse

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from triagepilot.telemetry import GENESIS_HASH, compute_audit_hash, new_id, utcnow
from triagepilot.telemetry.audit_chain import canonical_json
from triagepilot_api.core import metrics, net_guard
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import AuditChainRow, AuditEventRow, AuditSinkRow, TenantRow
from triagepilot_api.trust import audit, secret_store

log = logging.getLogger("triagepilot.audit_sink")

KINDS = ("none", "syslog", "s3")
BATCH_DEFAULT = 500
MAX_BATCHES_PER_TICK = 20
BACKOFF_BASE_S, BACKOFF_MAX_S = 30, 900
VERIFY_MAX_OBJECTS = 2000

_client_factory = None
_syslog_factory = None


def set_client_factory(factory) -> None:  # noqa: ANN001
    global _client_factory
    _client_factory = factory


def set_syslog_factory(factory) -> None:  # noqa: ANN001
    global _syslog_factory
    _syslog_factory = factory


class SinkError(Exception):
    def __init__(self, category: str, *, permanent: bool = False):
        super().__init__(category)
        self.category, self.permanent = category, permanent


# ------------------------------------------------------------------ events and batches


def event_dict(r: AuditEventRow, pos: int, prev_hash: str, hash_: str) -> dict[str, Any]:
    """One chained event as shipped: its fields exactly as hashed, its place in the chain (``pos``) and the link (``prev_hash``/``hash``). ``seq`` is the event's identity;
    the chain order is ``pos`` (a late-committing transaction can hold a lower seq than an event chained before it)."""
    from triagepilot.telemetry import iso_z

    return {"seq": r.seq, "pos": pos, "id": r.id, "tenant_id": r.tenant_id, "actor": r.actor, "action": r.action, "resource": r.resource, "result": r.result,
            "timestamp": iso_z(r.timestamp), "correlation_id": r.correlation_id, "source_ip": r.source_ip, "details": r.details, "prev_hash": prev_hash, "hash": hash_}


def to_jsonl(events: list[dict[str, Any]]) -> bytes:
    return ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")


def from_jsonl(data: bytes) -> list[dict[str, Any]]:
    out = []
    for line in data.decode("utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def object_key(config: dict[str, Any], tenant_id: str, first: int, last: int) -> str:
    """``p<first pos>-<last pos>``: named by CHAIN position. Objects shipped before the chain moved off the transaction path are named by seq range (digits only), which sorts before
    every ``p…`` name, and for them seq order equals chain order, so a listing in name order is the chain in order."""
    prefix = str(config.get("prefix") or "audit").strip("/")
    return f"{prefix}/{tenant_id}/p{first:012d}-{last:012d}.jsonl"


def object_prefix(config: dict[str, Any], tenant_id: str) -> str:
    return f"{str(config.get('prefix') or 'audit').strip('/')}/{tenant_id}/"


# ------------------------------------------------------------------ SigV4 + a small S3 client


def sigv4_headers(method: str, url: str, headers: dict[str, str], payload: bytes, *, access_key: str, secret_key: str, region: str, service: str = "s3",
                  now: datetime | None = None) -> dict[str, str]:
    """AWS Signature V4 (header form). Returns ``headers`` + ``Authorization``/``x-amz-date``/``x-amz-content-sha256``. Pure function (unit-tested with AWS's vectors)."""
    now = (now or datetime.now(UTC)).astimezone(UTC)
    amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    u = urlparse(url)
    payload_hash = hashlib.sha256(payload).hexdigest()
    hdrs = {k.lower(): v.strip() for k, v in headers.items()}
    hdrs["host"] = u.netloc
    hdrs["x-amz-date"] = amz_date
    if service == "s3":
        hdrs["x-amz-content-sha256"] = payload_hash
    signed = sorted(hdrs)
    canonical_query = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(parse_qsl(u.query, keep_blank_values=True))) if u.query else ""
    canonical_uri = quote(u.path or "/", safe="/-_.~")
    canonical = "\n".join([method, canonical_uri, canonical_query, "".join(f"{k}:{hdrs[k]}\n" for k in signed), ";".join(signed), payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])

    def h(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k = h(h(h(h(("AWS4" + secret_key).encode(), date), region), service), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    hdrs["authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={';'.join(signed)}, Signature={sig}"
    return hdrs


class S3:
    def __init__(self, config: dict[str, Any], access_key: str, secret_key: str):
        self.cfg, self.ak, self.sk = config, access_key, secret_key
        self.bucket = str(config["bucket"])
        self.region = str(config.get("region") or "us-east-1")
        self.endpoint = str(config.get("endpoint") or f"https://s3.{self.region}.amazonaws.com").rstrip("/")
        self.path_style = bool(config.get("path_style", bool(config.get("endpoint"))))

    def _url(self, key: str = "", query: str = "") -> str:
        u = urlparse(self.endpoint)
        if self.path_style:
            path = f"/{self.bucket}/{key}" if key else f"/{self.bucket}"
            host = u.netloc
        else:
            path = f"/{key}" if key else "/"
            host = f"{self.bucket}.{u.netloc}"
        return f"{u.scheme}://{host}{quote(path, safe='/-_.~')}" + (f"?{query}" if query else "")

    def _client(self, timeout: float) -> httpx.Client:
        if _client_factory is not None:
            return _client_factory()
        return net_guard.guarded_client(timeout=timeout)

    def request(self, method: str, key: str = "", *, body: bytes = b"", headers: dict[str, str] | None = None, query: str = "") -> httpx.Response:
        url = self._url(key, query)
        signed = sigv4_headers(method, url, headers or {}, body, access_key=self.ak, secret_key=self.sk, region=self.region)
        try:
            return self._client(20.0).request(method, url, content=body, headers={k: v for k, v in signed.items() if k != "host"}, timeout=20.0)
        except httpx.TimeoutException:
            raise SinkError("timeout") from None
        except Exception as e:  # noqa: BLE001
            if getattr(e, "reason", None):
                raise SinkError("outbound_blocked", permanent=True) from None
            raise SinkError("unavailable") from None

    def put_new(self, key: str, body: bytes) -> str:
        """Write-once. Returns 'created' or 'exists_same'; raises SinkError('conflict') when the key holds DIFFERENT bytes (tampering or a bug: never overwritten)."""
        hdrs = {"if-none-match": "*", "content-type": "application/x-ndjson"}
        days = self.cfg.get("retain_days")
        if days:
            hdrs["x-amz-object-lock-mode"] = "COMPLIANCE"
            hdrs["x-amz-object-lock-retain-until-date"] = (datetime.now(UTC) + timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = self.request("PUT", key, body=body, headers=hdrs)
        if r.status_code in (200, 201):
            return "created"
        if r.status_code in (409, 412):  # already there: only fine when identical
            got = self.request("GET", key)
            if got.status_code == 200 and got.content == body:
                return "exists_same"
            raise SinkError("conflict", permanent=True)
        raise _http_error(r.status_code)

    def get(self, key: str) -> bytes | None:
        r = self.request("GET", key)
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise _http_error(r.status_code)
        return r.content

    def list(self, prefix: str) -> list[str]:
        keys: list[str] = []
        token = ""
        for _ in range(100):
            q = f"list-type=2&prefix={quote(prefix, safe='')}" + (f"&continuation-token={quote(token, safe='')}" if token else "")
            r = self.request("GET", "", query=q)
            if r.status_code != 200:
                raise _http_error(r.status_code)
            text = r.text[: 8 * 1024 * 1024]  # bounded; and NO XML parser: three tags are read with fixed patterns (no entity expansion, no DTD, nothing to attack)
            keys += [html.unescape(k) for k in re.findall(r"<Key>([^<]{1,1024})</Key>", text)]
            trunc = re.search(r"<IsTruncated>\s*true\s*</IsTruncated>", text, re.I)
            nxt = re.search(r"<NextContinuationToken>([^<]{1,2048})</NextContinuationToken>", text)
            if trunc and nxt:
                token = html.unescape(nxt.group(1))
            else:
                break
        return sorted(keys)

    def ensure_bucket(self) -> None:  # tests / first-run helper (a real deployment creates its bucket with its own policy)
        r = self.request("PUT", "")
        if r.status_code not in (200, 409):
            raise _http_error(r.status_code)


def _http_error(code: int) -> SinkError:
    if code in (401, 403):
        return SinkError("auth_failed", permanent=True)
    if code == 404:
        return SinkError("bucket_missing", permanent=True)
    if code in (408, 429) or code >= 500:
        return SinkError("unavailable")
    return SinkError("rejected", permanent=True)


# ------------------------------------------------------------------ syslog


def _sd(v: str) -> str:
    return re.sub(r'(["\\\]])', r"\\\1", v)


def syslog_message(e: dict[str, Any], config: dict[str, Any], hostname: str) -> bytes:
    facility = int(config.get("facility", 10))  # authpriv
    severity = 4 if e["result"] in ("denied", "failure") else 6
    app = re.sub(r"[^A-Za-z0-9._-]", "", str(config.get("app_name") or "triagepilot"))[:48] or "triagepilot"
    sd = f'[tpaudit@32473 tenant="{_sd(e["tenant_id"])}" seq="{e["seq"]}" id="{_sd(e["id"])}" hash="{e["hash"]}" prev="{e["prev_hash"] or GENESIS_HASH}"]'
    body = canonical_json({k: v for k, v in e.items() if k != "seq"})
    msg = f"<{facility * 8 + severity}>1 {e['timestamp']} {hostname} {app} - {_sd(e['action'])[:32] or '-'} {sd} {body}".encode()
    return str(len(msg)).encode() + b" " + msg  # RFC 6587 octet counting


def send_syslog(config: dict[str, Any], events: list[dict[str, Any]]) -> None:
    host, port, proto = str(config["host"]), int(config.get("port") or (6514 if config.get("protocol", "tls") == "tls" else 514)), str(config.get("protocol") or "tls")
    try:
        target = net_guard.check_host(host, port, plain=(proto == "tcp"))
    except net_guard.OutboundBlocked:
        raise SinkError("outbound_blocked", permanent=True) from None
    hostname = re.sub(r"[^A-Za-z0-9.-]", "", socket.gethostname())[:64] or "-"
    payload = b"".join(syslog_message(e, config, hostname) for e in events)
    try:
        if _syslog_factory is not None:
            _syslog_factory(host, port, payload)
            return
        with socket.create_connection((target.ip, port), timeout=10) as raw:
            s: Any = raw
            if proto == "tls":
                s = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)  # a collector that closes the connection after reading everything has accepted the stream
            try:
                s.settimeout(3)
                while s.recv(4096):
                    pass
            except (TimeoutError, OSError):
                pass
    except ssl.SSLError:
        raise SinkError("tls_error") from None
    except TimeoutError:
        raise SinkError("timeout") from None
    except OSError:
        raise SinkError("unavailable") from None


# ------------------------------------------------------------------ configuration (validation is used by the route)


def validate_config(kind: str, cfg: dict[str, Any], *, ctx_audit=None) -> dict[str, Any]:  # noqa: ANN001
    from triagepilot_api.core.errors import ApiError

    cfg = dict(cfg or {})
    cfg.pop("secret_access_key", None)  # secrets are split off by the caller
    cfg = {k: v for k, v in cfg.items() if not k.endswith("_set")}
    if kind == "none":
        return {}
    allowed = {"syslog": {"host", "port", "protocol", "facility", "app_name"},
               "s3": {"endpoint", "region", "bucket", "prefix", "access_key_id", "path_style", "retain_days", "batch_size"}}[kind]
    unknown = sorted(set(cfg) - allowed)
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown setting(s) for a {kind} sink: {', '.join(unknown)}", [{"allowed": sorted(allowed)}])

    def blocked(reason: str, what: str) -> ApiError:
        return ApiError("VALIDATION_ERROR", f"the {what} is not allowed ({reason}); ask an administrator to allow-list it (TP_OUTBOUND_ALLOW)")

    if kind == "syslog":
        host = cfg.get("host")
        if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
            raise ApiError("VALIDATION_ERROR", "config.host must be a hostname or IP address")
        port = cfg.get("port", 6514)
        proto = cfg.get("protocol", "tls")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ApiError("VALIDATION_ERROR", "config.port must be between 1 and 65535")
        if proto not in ("tls", "tcp"):
            raise ApiError("VALIDATION_ERROR", "config.protocol must be tls or tcp (UDP cannot acknowledge delivery)")
        if "facility" in cfg and (isinstance(cfg["facility"], bool) or not isinstance(cfg["facility"], int) or not 0 <= cfg["facility"] <= 23):
            raise ApiError("VALIDATION_ERROR", "config.facility must be 0-23")
        try:
            net_guard.check_host(host, port, plain=(proto == "tcp"))
        except net_guard.OutboundBlocked as e:
            if e.reason != "unresolvable":
                if ctx_audit:
                    ctx_audit(e.reason, host)
                raise blocked(e.reason, "syslog collector") from None
        return cfg
    bucket = cfg.get("bucket")
    if not isinstance(bucket, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]", bucket):
        raise ApiError("VALIDATION_ERROR", "config.bucket must be a valid bucket name")
    if "endpoint" in cfg:
        ep = cfg["endpoint"]
        if not isinstance(ep, str) or urlparse(ep).scheme not in ("http", "https") or not urlparse(ep).hostname:
            raise ApiError("VALIDATION_ERROR", "config.endpoint must be an http(s) URL")
        try:
            net_guard.check_url(ep)
        except net_guard.OutboundBlocked as e:
            if e.reason != "unresolvable":
                if ctx_audit:
                    ctx_audit(e.reason, urlparse(ep).hostname or "")
                raise blocked(e.reason, "S3 endpoint") from None
    for k in ("region", "prefix", "access_key_id"):
        if k in cfg and (not isinstance(cfg[k], str) or not re.fullmatch(r"[A-Za-z0-9._/\-]{1,200}", cfg[k])):
            raise ApiError("VALIDATION_ERROR", f"config.{k} contains characters that are not allowed")
    if "retain_days" in cfg and (isinstance(cfg["retain_days"], bool) or not isinstance(cfg["retain_days"], int) or not 1 <= cfg["retain_days"] <= 36500):
        raise ApiError("VALIDATION_ERROR", "config.retain_days must be 1-36500")
    if "batch_size" in cfg and (isinstance(cfg["batch_size"], bool) or not isinstance(cfg["batch_size"], int) or not 1 <= cfg["batch_size"] <= 2000):
        raise ApiError("VALIDATION_ERROR", "config.batch_size must be 1-2000")
    if "path_style" in cfg and not isinstance(cfg["path_style"], bool):
        raise ApiError("VALIDATION_ERROR", "config.path_style must be true or false")
    return cfg


# ------------------------------------------------------------------ shipping


def lag_events(db: Session, tenant_id: str, shipped_pos: int) -> int:
    """Chained events the sink has not acknowledged yet (the unchained tail is the chain lag's business, not the sink's)."""
    return int(db.execute(select(func.count()).select_from(AuditChainRow).where(AuditChainRow.tenant_id == tenant_id, AuditChainRow.pos > shipped_pos)).scalar_one())


def status_of(row: AuditSinkRow | None) -> str:
    if row is None or row.kind == "none":
        return "disabled"
    if not row.enabled:
        return "disabled"
    if row.chain_error:
        return "chain_error"
    if row.consecutive_failures >= 3:
        return "failing"
    if row.consecutive_failures >= 1:
        return "degraded"
    return "ok"


def _send(kind: str, config: dict[str, Any], secret: str | None, tenant_id: str, events: list[dict[str, Any]]) -> None:
    if kind == "syslog":
        send_syslog(config, events)
    elif kind == "s3":
        if not secret or not config.get("access_key_id"):
            raise SinkError("config_invalid", permanent=True)
        S3(config, str(config["access_key_id"]), secret).put_new(object_key(config, tenant_id, events[0]["pos"], events[-1]["pos"]), to_jsonl(events))
    else:
        raise SinkError("config_invalid", permanent=True)


def ship_tenant(tenant_id: str, now: datetime | None = None, *, force: bool = False) -> dict[str, Any]:
    """Ship everything pending for one tenant (up to MAX_BATCHES_PER_TICK batches). Read -> network -> write; no lock is held while waiting for the sink."""
    now = now or utcnow()
    shipped_total, last_err = 0, None
    for _ in range(MAX_BATCHES_PER_TICK):
        with tenant_session(tenant_id, read_only=True) as db:
            sink = db.get(AuditSinkRow, tenant_id)
            if sink is None or sink.kind == "none" or not sink.enabled:
                return {"skipped": "disabled"}
            if sink.chain_error and not force:
                return {"skipped": "chain_error"}
            if not force and sink.next_attempt_at and sink.next_attempt_at > now:
                return {"skipped": "backoff", "shipped": shipped_total}
            kind, config = sink.kind, dict(sink.config or {})
            secret = secret_store.get(db, tenant_id, sink.secret_ref)
            wm_pos, wm_hash = int(sink.shipped_pos or 0), sink.shipped_hash
            size = int(config.get("batch_size") or BATCH_DEFAULT)
            rows = list(db.execute(select(AuditEventRow, AuditChainRow.pos, AuditChainRow.prev_hash, AuditChainRow.hash).join(AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)
                                   .where(AuditChainRow.tenant_id == tenant_id, AuditChainRow.pos > wm_pos).order_by(AuditChainRow.pos).limit(size)).all())  # chained events only
            events = [event_dict(r, pos, link_prev, link_hash) for r, pos, link_prev, link_hash in rows]
        if not events:
            _record(tenant_id, now, None, None, None, None, ok=True)
            return {"shipped": shipped_total, "caught_up": True}
        expected_prev = wm_hash or GENESIS_HASH
        if (events[0]["prev_hash"] or GENESIS_HASH) != expected_prev or events[0]["pos"] != wm_pos + 1:  # the local log does not continue from what the sink holds: do NOT ship around the hole
            _record(tenant_id, now, None, None, None, SinkError("chain_mismatch", permanent=True), ok=False, chain_error=f"pos {events[0]['pos']}")
            return {"error": "chain_mismatch", "shipped": shipped_total}
        try:
            _send(kind, config, secret, tenant_id, events)
        except SinkError as e:
            _record(tenant_id, now, None, None, None, e, ok=False)
            return {"error": e.category, "shipped": shipped_total}
        _record(tenant_id, now, events[-1]["pos"], events[-1]["seq"], events[-1]["hash"], None, ok=True)
        shipped_total += len(events)
        last_err = None
        if len(events) < size:
            return {"shipped": shipped_total, "caught_up": True}
    return {"shipped": shipped_total, "caught_up": False, "error": last_err}


def _record(tenant_id: str, now: datetime, pos: int | None, seq: int | None, hash_: str | None, err: SinkError | None, *, ok: bool, chain_error: str | None = None) -> None:
    with tenant_session(tenant_id) as db:
        row = db.execute(select(AuditSinkRow).where(AuditSinkRow.tenant_id == tenant_id).with_for_update()).scalar_one_or_none()
        if row is None:
            return
        prev_status = status_of(row)
        if ok:
            if pos is not None:
                row.shipped_pos, row.shipped_seq, row.shipped_hash, row.last_shipped_at = pos, seq or 0, hash_, now
            row.consecutive_failures, row.last_error_category, row.next_attempt_at = 0, None, None
        else:
            assert err is not None
            row.last_error_category, row.last_error_at = err.category, now
            if chain_error:
                row.chain_error = chain_error
            row.consecutive_failures += 1
            row.next_attempt_at = None if (err.permanent and not chain_error) and err.category in ("auth_failed", "config_invalid", "outbound_blocked") else \
                now + timedelta(seconds=min(BACKOFF_MAX_S, BACKOFF_BASE_S * 2 ** max(0, row.consecutive_failures - 1)))
        new_status = status_of(row)
        if new_status != prev_status and new_status in ("failing", "chain_error"):
            audit.record(db, tenant_id=tenant_id, actor="system:audit-sink", action="audit_sink.failing" if new_status == "failing" else "audit_sink.chain_error",
                         resource="audit_sink", correlation_id=new_id("req"), result="failure",
                         details={"category": row.last_error_category, "kind": row.kind, "failures": row.consecutive_failures, "at": chain_error})
        elif prev_status in ("failing", "degraded", "chain_error") and new_status == "ok":
            audit.record(db, tenant_id=tenant_id, actor="system:audit-sink", action="audit_sink.recovered", resource="audit_sink", correlation_id=new_id("req"),
                         details={"kind": row.kind})


def run_due(now: datetime | None = None, *, tenant_ids: list[str] | None = None) -> list[dict[str, Any]]:
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    out, worst = [], 0
    for tid in tenants:
        try:
            with tenant_session(tid, read_only=True) as db:
                sink = db.get(AuditSinkRow, tid)
                if sink is None or sink.kind == "none" or not sink.enabled:
                    continue
            res = ship_tenant(tid, now)
            with tenant_session(tid, read_only=True) as db:
                sink = db.get(AuditSinkRow, tid)
                lag = lag_events(db, tid, int(sink.shipped_pos or 0)) if sink else 0
                if sink and sink.last_shipped_at:
                    metrics.AUDIT_SINK_LAST_SHIPPED.set(sink.last_shipped_at.timestamp())
            worst = max(worst, lag)
            out.append({"tenant_id": tid, **res})
        except Exception:  # noqa: BLE001 - one tenant never stops the others
            log.error("audit sink shipping failed", exc_info=True)
    metrics.AUDIT_SINK_LAG.set(worst)
    return out


# ------------------------------------------------------------------ verification


@dataclass
class VerifyResult:
    ok: bool
    verified_through: str | None
    broken_at: str | None
    checked_events: int
    reason: str | None = None
    sink_checked: bool = False
    unchained: int = 0  # events stored but not yet in the chain (the tail the verification does not cover; ~1 s of writes when the chainer is healthy)
    chained_through_pos: int = 0  # the verification covers chain positions 1..this
    oldest_unchained_age_s: float = 0.0


def verify(db: Session, tenant_id: str) -> VerifyResult:
    """The chain check plus the honest statement of what it did not cover. Never ok=true over a tail nobody is chaining: an unchained event older than ``audit_chain_stall_s`` fails
    the verification (``chainer_stalled``)."""
    res = _verify(db, tenant_id)
    res.unchained, res.oldest_unchained_age_s = audit.pending_stats(db, tenant_id)
    res.chained_through_pos = int(db.execute(select(func.max(AuditChainRow.pos)).where(AuditChainRow.tenant_id == tenant_id)).scalar_one() or 0)
    if res.ok and res.unchained and res.oldest_unchained_age_s > get_settings().audit_chain_stall_s:
        res.ok, res.reason = False, "chainer_stalled"
    return res


def _verify(db: Session, tenant_id: str) -> VerifyResult:
    """1) the in-app chain is intact end to end (the chained prefix; the unchained tail is reported); 2) for an S3 sink, every shipped batch is present, chains from the previous
    one, hashes correctly and equals the in-app event (so a sink that was edited, or events deleted locally after shipping, are both caught)."""
    ok, bad, n = audit.verify_tenant_chain(db, tenant_id)
    sink = db.get(AuditSinkRow, tenant_id)
    last_local = db.execute(select(AuditChainRow.event_id).where(AuditChainRow.tenant_id == tenant_id).order_by(AuditChainRow.pos.desc()).limit(1)).scalar_one_or_none()
    if not ok:
        return VerifyResult(False, None, bad, n, "the in-app audit chain is broken")
    if sink is None or sink.kind != "s3" or not sink.enabled:
        why = "no external sink is configured" if sink is None or sink.kind == "none" else (
            "syslog collectors cannot be read back; verified the in-app chain and the shipped watermark" if sink.kind == "syslog" else "the sink is disabled")
        return VerifyResult(True, last_local, None, n, why, sink_checked=False)
    secret = secret_store.get(db, tenant_id, sink.secret_ref)
    cfg = dict(sink.config or {})
    if not secret or not cfg.get("access_key_id"):
        return VerifyResult(False, None, None, n, "sink credentials are missing")
    s3 = S3(cfg, str(cfg["access_key_id"]), secret)
    try:
        keys = s3.list(object_prefix(cfg, tenant_id))[:VERIFY_MAX_OBJECTS]
        ordered = [(seq, eid, h) for seq, eid, h in db.execute(select(AuditEventRow.seq, AuditEventRow.id, AuditChainRow.hash).join(AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)
                                                              .where(AuditChainRow.tenant_id == tenant_id, AuditChainRow.pos <= int(sink.shipped_pos or 0))
                                                              .order_by(AuditChainRow.pos)).all()]  # the shipped prefix in CHAIN order (seq is global and not chain order)
        prev, idx, through = GENESIS_HASH, 0, None
        for key in keys:
            body = s3.get(key)
            if body is None:
                return VerifyResult(False, through, ordered[idx][1] if idx < len(ordered) else None, idx, f"object disappeared: {key.rsplit('/', 1)[-1]}", True)
            for e in from_jsonl(body):
                if idx >= len(ordered):
                    return VerifyResult(False, through, str(e["id"]), idx, "the sink holds events the in-app log does not", True)
                want_seq, want_id, want_hash = ordered[idx]
                if e["seq"] != want_seq:  # the sink skipped (or reordered) an event the app logged
                    return VerifyResult(False, through, want_id, idx, f"gap in the sink before {e['id']}", True)
                if (e.get("prev_hash") or GENESIS_HASH) != prev or compute_audit_hash(prev, e) != e["hash"]:
                    return VerifyResult(False, through, str(e["id"]), idx, "hash chain broken in the sink", True)
                if (e["id"], e["hash"]) != (want_id, want_hash):
                    return VerifyResult(False, through, str(e["id"]), idx, "the sink and the in-app log disagree", True)
                prev, through, idx = e["hash"], e["id"], idx + 1
        if idx < len(ordered):  # the watermark says these were shipped, but the sink has no such objects
            return VerifyResult(False, through, ordered[idx][1], idx, "events the watermark says were shipped are not in the sink", True)
        checked = idx
    except SinkError as e:
        return VerifyResult(False, None, None, n, f"could not read the sink ({e.category})", True)
    return VerifyResult(True, through or last_local, None, checked, None, True)
