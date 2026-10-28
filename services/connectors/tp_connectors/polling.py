"""Pull connectors for Wazuh and Elastic Security: one search-poll engine, two source adapters.

Both products keep their alerts in an Elasticsearch-compatible index, so the engine speaks that query dialect (``_search`` with a
timestamp range, a stable two-field sort and ``search_after`` paging) and the adapters only differ in where to ask and how to
authenticate:

* **Wazuh**: the Wazuh indexer (OpenSearch), index pattern ``wazuh-alerts-*``. The manager API on :55000 does not serve alerts; when
  ``manager_url`` is set it is used for the version check and a token (re-authenticated once on 401) in ``test``.
* **Elastic Security**: Kibana's detection-engine search (``POST /api/detection_engine/signals/search``) or, with ``api: elasticsearch``,
  the alerts index directly (``.alerts-security.alerts-*``).

Behaviour the certification list (spec 10.4) asks for, all in :func:`poll`:

* paging with ``search_after``; a page that repeats the previous one stops the loop (no endless duplicate pages); duplicates across polls are
  harmless because ingest de-duplicates on the payload hash;
* a document without a usable timestamp or id, or that is not an object, is *rejected* (counted, never fatal, never moves the cursor past
  good data); documents dated in the future (clock drift) are excluded in the query itself, so they never block the cursor;
* a response that is not JSON / has no ``hits`` is ``malformed_response``: nothing is committed for that page;
* 401/403 => ``auth_failed`` (no retry storm; the runtime waits for a credential change), 429 and ``Retry-After`` => ``rate_limited``,
  connection errors / 5xx / timeouts => ``unavailable`` with exponential backoff;
* the cursor is a timestamp (+ the sort values when a backlog stopped mid-way), so it can always be rebuilt from the data: a lost or
  invalid cursor falls back to the look-back window. Backfill uses an explicit window and never touches the live cursor.

The engine does no I/O of its own beyond the injected ``httpx.Client`` (the API gives it the SSRF-guarded one) and never logs or raises
anything that contains a credential.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import httpx

OVERLAP_S = 120  # after a caught-up poll the next one re-reads this much, so late-indexed documents are not missed (ingest de-duplicates)
MAX_RETRY_AFTER_S = 3600.0
PAGE_SIZE_MAX = 1000


class SourceError(Exception):
    """A failure the runtime must record. ``category`` is sanitized (never contains a URL, body or credential)."""

    def __init__(self, category: str, *, retry_after_s: float | None = None, detail: str = ""):
        super().__init__(category)
        self.category = category
        self.retry_after_s = retry_after_s
        self.detail = detail


@dataclass
class Doc:
    id: str
    ts: datetime
    sort: list[Any]
    source: dict[str, Any]


@dataclass
class Reject:
    reason: str  # missing_timestamp | missing_id | not_an_object | timestamp_unparseable
    hint: str = ""  # sanitized (no payload content)


@dataclass
class PollConfig:
    page_size: int = 200
    max_pages: int = 10
    lookback_s: int = 3600
    drift_future_s: int = 300
    timeout_s: float = 15.0

    def bounded(self) -> PollConfig:
        return PollConfig(page_size=max(1, min(self.page_size, PAGE_SIZE_MAX)), max_pages=max(1, min(self.max_pages, 200)),
                          lookback_s=max(60, self.lookback_s), drift_future_s=max(0, self.drift_future_s), timeout_s=max(1.0, min(self.timeout_s, 120.0)))


@dataclass
class Cursor:
    ts: datetime | None = None  # timestamp of the newest document handed to ingest
    sort: list[Any] | None = None  # set only when the last poll stopped mid-backlog (resume exactly after this document)

    def as_json(self) -> dict[str, Any]:
        return {"ts": self.ts.isoformat() if self.ts else None, "sort": self.sort}

    @staticmethod
    def from_json(data: Any) -> Cursor:  # noqa: ANN401
        """Tolerant: anything unusable is an empty cursor (=> look-back window), never an exception."""
        if not isinstance(data, dict):
            return Cursor()
        ts = _parse_ts(data.get("ts"))
        sort = data.get("sort")
        return Cursor(ts, sort if isinstance(sort, list) and len(sort) == 2 else None)


@dataclass
class PageResult:
    docs: list[Doc]
    rejects: list[Reject]
    raw_hits: int
    last_sort: list[Any] | None = None  # sort values of the page's LAST hit, usable or not: paging continues after it


@dataclass
class PollOutcome:
    """What one :func:`poll` call produced. ``cursor`` is the cursor to persist AFTER ``docs`` were ingested."""

    docs: list[Doc] = field(default_factory=list)
    rejects: list[Reject] = field(default_factory=list)
    cursor: Cursor = field(default_factory=Cursor)
    caught_up: bool = False
    pages: int = 0
    error: SourceError | None = None  # set when the poll stopped early; docs fetched before the error are still valid


def _parse_ts(value: Any) -> datetime | None:  # noqa: ANN401
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        v = float(value) / (1000.0 if value > 1e12 else 1.0)
        try:
            return datetime.fromtimestamp(v, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":  # +0000 -> +00:00 (Wazuh)
            text = text[:-2] + ":" + text[-2:]
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


# ------------------------------------------------------------------ sources


class Source:
    """An Elasticsearch-compatible alert index. Subclasses say where it is, how to authenticate and which fields to sort on."""

    type = ""
    tiebreak_field = "_id"
    timestamp_field = "@timestamp"
    timestamp_fallbacks: tuple[str, ...] = ()  # used only when the primary field is absent from a document

    def __init__(self, config: dict[str, Any], secret: str | None):
        self.config = config
        self.secret = secret
        self.base_url = str(config.get("base_url") or "").rstrip("/")

    # -- request construction
    def headers(self) -> dict[str, str]:
        raise NotImplementedError

    def search_request(self, body: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        """(method, url, json) for a search."""
        raise NotImplementedError

    def doc_id(self, hit: dict[str, Any]) -> str | None:
        return None

    def query(self, since: datetime | None, until: datetime, size: int, after: list[Any] | None) -> dict[str, Any]:
        rng: dict[str, Any] = {"lte": _iso(until), "format": "strict_date_optional_time"}
        if since is not None:
            rng["gte"] = _iso(since)
        body: dict[str, Any] = {
            "size": size, "track_total_hits": False,
            "sort": [{self.timestamp_field: {"order": "asc", "unmapped_type": "date"}}, {self.tiebreak_field: {"order": "asc", "unmapped_type": "keyword"}}],
            "query": {"bool": {"filter": [{"range": {self.timestamp_field: rng}}]}},
        }
        if after:
            body["search_after"] = after
        return body

    # -- response handling
    def parse_page(self, body: Any) -> PageResult:  # noqa: ANN401
        hits = body.get("hits", {}).get("hits") if isinstance(body, dict) and isinstance(body.get("hits"), dict) else None
        if not isinstance(hits, list):
            raise SourceError("malformed_response", detail="no hits.hits array")
        docs: list[Doc] = []
        rejects: list[Reject] = []
        last_sort: list[Any] | None = None
        for h in hits:
            if not isinstance(h, dict) or not isinstance(h.get("_source"), dict):
                rejects.append(Reject("not_an_object"))
                continue
            src = h["_source"]
            sort = h.get("sort")
            if isinstance(sort, list) and len(sort) == 2:
                last_sort = sort
            raw_ts = _dig(src, self.timestamp_field)
            for alt in self.timestamp_fallbacks:
                if raw_ts in (None, ""):
                    raw_ts = _dig(src, alt)
            ts = _parse_ts(raw_ts)
            if ts is None:
                rejects.append(Reject("missing_timestamp" if raw_ts in (None, "") else "timestamp_unparseable"))
                continue
            did = self.doc_id(h) or (str(h["_id"]) if h.get("_id") else None)
            if not did or not isinstance(sort, list) or len(sort) != 2:
                rejects.append(Reject("missing_id"))
                continue
            docs.append(Doc(did, ts, sort, src))
        return PageResult(docs, rejects, len(hits), last_sort)

    def version_from(self, body: Any) -> str | None:  # noqa: ANN401
        v = body.get("version") if isinstance(body, dict) else None
        return str(v.get("number")) if isinstance(v, dict) and v.get("number") else None


def _dig(d: dict[str, Any], dotted: str) -> Any:  # noqa: ANN401
    if dotted in d:
        return d[dotted]
    cur: Any = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _auth_header(kind: str, secret: str | None) -> dict[str, str]:
    if not secret:
        raise SourceError("config_invalid", detail="no credential configured")
    if kind == "basic":
        user, sep, pw = secret.partition(":")
        if not sep or not user:
            raise SourceError("config_invalid", detail="basic credentials must be 'user:password'")
        return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
    if kind == "bearer":
        return {"Authorization": f"Bearer {secret}"}
    if kind == "api_key":
        return {"Authorization": f"ApiKey {secret}"}
    raise SourceError("config_invalid", detail="auth must be basic, bearer or api_key")


class WazuhSource(Source):
    type = "wazuh"
    timestamp_field = "@timestamp"
    timestamp_fallbacks = ("timestamp",)
    tiebreak_field = "id"  # Wazuh alert ids (e.g. 1700000000.12345) are keyword-mapped in the wazuh-alerts template

    def headers(self) -> dict[str, str]:
        return _auth_header(str(self.config.get("auth") or "basic"), self.secret)

    def index(self) -> str:
        return str(self.config.get("index") or "wazuh-alerts-*").strip("/")

    def search_request(self, body: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        return "POST", f"{self.base_url}/{self.index()}/_search", body

    def doc_id(self, hit: dict[str, Any]) -> str | None:
        v = (hit.get("_source") or {}).get("id") if isinstance(hit.get("_source"), dict) else None
        return str(v) if v else None


class ElasticSource(Source):
    type = "elastic"
    timestamp_field = "@timestamp"
    tiebreak_field = "kibana.alert.uuid"

    def headers(self) -> dict[str, str]:
        h = _auth_header(str(self.config.get("auth") or "api_key"), self.secret)
        if self.config.get("api", "kibana") == "kibana":
            h["kbn-xsrf"] = "triagepilot"  # Kibana refuses unsafe-method calls without it
        return h

    def search_request(self, body: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        if self.config.get("api", "kibana") == "elasticsearch":
            index = str(self.config.get("index") or ".alerts-security.alerts-*").strip("/")
            return "POST", f"{self.base_url}/{index}/_search", body
        space = str(self.config.get("space") or "").strip("/")
        prefix = f"/s/{space}" if space and space != "default" else ""
        return "POST", f"{self.base_url}{prefix}/api/detection_engine/signals/search", body

    def doc_id(self, hit: dict[str, Any]) -> str | None:
        src = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
        v = _dig(src, "kibana.alert.uuid") or hit.get("_id")
        return str(v) if v else None


SOURCES: dict[str, type[Source]] = {"wazuh": WazuhSource, "elastic": ElasticSource}


def source_for(connector_type: str, config: dict[str, Any], secret: str | None) -> Source:
    cls = SOURCES.get(connector_type)
    if cls is None:
        raise SourceError("config_invalid", detail="not a pull connector")
    return cls(config, secret)


def settings_from(config: dict[str, Any]) -> PollConfig:
    def num(key: str, default: float) -> float:
        try:
            return float(config.get(key, default))
        except (TypeError, ValueError):
            return default

    return PollConfig(page_size=int(num("page_size", 200)), max_pages=int(num("max_pages", 10)), lookback_s=int(num("lookback_s", 3600)),
                      drift_future_s=int(num("drift_future_s", 300)), timeout_s=num("timeout_s", 15.0)).bounded()


# ------------------------------------------------------------------ the engine


def _send(client: httpx.Client, source: Source, body: dict[str, Any], timeout_s: float) -> Any:  # noqa: ANN401
    method, url, payload = source.search_request(body)
    try:
        resp = client.request(method, url, json=payload, headers={**source.headers(), "Accept": "application/json"}, timeout=timeout_s)
    except httpx.TimeoutException:
        raise SourceError("timeout") from None
    except httpx.TransportError as e:
        raise SourceError("tls_error" if "certificate" in str(e).lower() or "ssl" in str(e).lower() else "unavailable") from None
    except SourceError:
        raise
    except Exception as e:  # noqa: BLE001 - e.g. the outbound guard refusing the destination: its reason is a sanitized token
        reason = getattr(e, "reason", None)
        raise SourceError("outbound_blocked" if reason else "unavailable", detail=str(reason or "")) from None
    if resp.status_code in (401, 403):
        raise SourceError("auth_failed" if resp.status_code == 401 else "forbidden")
    if resp.status_code == 429:
        raise SourceError("rate_limited", retry_after_s=_retry_after(resp))
    if resp.status_code >= 500:
        raise SourceError("unavailable", retry_after_s=_retry_after(resp))
    if resp.status_code >= 400:
        raise SourceError("bad_request", detail=f"HTTP {resp.status_code}")
    try:
        return resp.json()
    except (ValueError, json.JSONDecodeError):
        raise SourceError("malformed_response", detail="response is not JSON") from None


def _retry_after(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("retry-after")
    if raw is None:
        return None
    try:
        return max(0.0, min(float(raw), MAX_RETRY_AFTER_S))
    except ValueError:
        try:
            from email.utils import parsedate_to_datetime

            return max(0.0, min((parsedate_to_datetime(raw) - datetime.now(UTC)).total_seconds(), MAX_RETRY_AFTER_S))
        except (TypeError, ValueError):
            return None


def poll(source: Source, client: httpx.Client, cursor: Cursor, now: datetime, cfg: PollConfig, *, window: tuple[datetime, datetime] | None = None,
         on_page: Callable[[list[Doc]], None] | None = None) -> PollOutcome:
    """Fetch new documents. ``window`` (backfill) is an explicit [from, to] range that ignores and never produces a live cursor.

    ``on_page`` lets the caller commit each page as it arrives, so a failure on page 3 keeps pages 1-2 (and the cursor reflects exactly what was
    handed over)."""
    cfg = cfg.bounded()
    until = window[1] if window else now + timedelta(seconds=cfg.drift_future_s)  # future-dated documents are excluded by the query itself
    if window:
        since, after = window[0], None
    elif cursor.ts is None:
        since, after = now - timedelta(seconds=cfg.lookback_s), None  # first run or a lost cursor: bounded look-back
    elif cursor.sort:
        since, after = cursor.ts, list(cursor.sort)  # a backlog stopped mid-way: resume exactly after the last document
    else:
        since, after = cursor.ts - timedelta(seconds=OVERLAP_S), None  # caught up last time: small overlap for late-indexed documents
    out = PollOutcome(cursor=Cursor(cursor.ts, cursor.sort))
    last_sort_seen: list[Any] | None = None
    newest = cursor.ts
    recovered = False
    pages_done = 0
    while pages_done < cfg.max_pages:
        body = source.query(since, until, cfg.page_size, after)
        try:
            data = _send(client, source, body, cfg.timeout_s)
            page = source.parse_page(data)
        except SourceError as e:
            if e.category == "bad_request" and after and not recovered and not window and cursor.ts is not None:
                # the stored sort values no longer fit (index rolled over, mapping changed): rebuild from the timestamp, once
                recovered = True
                since, after = cursor.ts - timedelta(seconds=OVERLAP_S), None
                out.cursor = Cursor(cursor.ts, None)
                continue
            out.error = e
            return out
        pages_done += 1
        out.pages += 1
        out.rejects.extend(page.rejects)
        if page.raw_hits == 0:
            out.caught_up = True
            break
        if page.last_sort is not None and page.last_sort == last_sort_seen:  # the same page twice: stop, do not spin
            break
        last_sort_seen = page.last_sort
        if page.docs:
            if on_page is not None:
                on_page(page.docs)
            out.docs.extend(page.docs)
            newest = max(newest, page.docs[-1].ts) if newest else page.docs[-1].ts
            if not window:
                out.cursor = Cursor(newest, list(page.docs[-1].sort))
        if page.last_sort is None:  # nothing to page from (a page of unusable hits): stop rather than loop on bad data
            break
        after = list(page.last_sort)
        if page.raw_hits < cfg.page_size:
            out.caught_up = True
            break
    if out.caught_up and not window:
        out.cursor = Cursor(newest or now, None)  # caught up: next poll starts from the timestamp (with the overlap); nothing seen = from now
    return out


# ------------------------------------------------------------------ connection test


def test_connection(source: Source, client: httpx.Client, cfg: PollConfig) -> tuple[bool, list[str]]:
    """Sanitized, actionable diagnostics: credentials, read permission on the alert index, a sample query, version. Never echoes values."""
    diag: list[str] = []
    try:
        source.headers()
    except SourceError as e:
        return False, [f"Configuration problem: {e.detail or e.category}."]
    host = urlparse(source.base_url).hostname
    if not host:
        return False, ["base_url is not a valid URL."]
    try:
        data = _send(client, source, source.query(None, datetime.now(UTC) + timedelta(seconds=cfg.drift_future_s), 1, None), cfg.timeout_s)
        page = source.parse_page(data)
    except SourceError as e:
        msgs = {
            "auth_failed": "The credential was rejected (401). Check the user/API key, or rotate it.",
            "forbidden": "The credential is valid but lacks read access to the alerts index (403). Grant read on the alert index only.",
            "rate_limited": "The source is rate limiting this connector; try again shortly.",
            "unavailable": "The source did not answer (connection refused, timeout or 5xx).",
            "timeout": "The source did not answer in time.",
            "tls_error": "TLS verification failed. Install the CA certificate or fix the certificate chain.",
            "malformed_response": "The source answered with something that is not an Elasticsearch-style search response.",
            "bad_request": "The source rejected the query (check the index/api settings).",
            "outbound_blocked": "This destination is not permitted by the egress policy (TP_OUTBOUND_ALLOW).",
            "config_invalid": e.detail or "The connector configuration is incomplete.",
        }
        return False, [msgs.get(e.category, "The connection test failed.")]
    diag.append("Authenticated and read the alert index.")
    diag.append(f"Sample query returned {len(page.docs)} usable document(s)" + (f" and {len(page.rejects)} that could not be mapped." if page.rejects else "."))
    return True, diag
