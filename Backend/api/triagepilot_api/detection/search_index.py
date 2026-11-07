"""SearchIndex: where full-text lookups over alerts and normalized events are answered.

* ``SqlSearchIndex`` (default): the database IS the index (a case-insensitive substring match on ``search_text``). Nothing is mirrored, so it cannot drift.
* ``ElasticSearchIndex``: a derived mirror in Elasticsearch/OpenSearch (``wildcard`` field = the same substring semantics, so both backends give the same answers).
  The database stays the source of truth: every document can be rebuilt from it (``reindex_tenant``), a failed write is retried, and when the cluster is down or slow a
  search silently falls back to the database for that request (``/system/health`` then reports ``degraded``).

Both implement the same small contract (``SearchIndex``) and run the same test suite. A document is ``(id, text, ts)`` in a ``kind`` (``alert`` | ``event``); every
call carries the tenant id, and every query filters on it server-side, exactly like the SQL path.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
import time
from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx
from sqlalchemy import select

log = logging.getLogger("triagepilot.search")

KINDS = ("alert", "event")
MAX_TERM = 256
BULK_CHUNK = 500
DEFAULT_CAP = 5000  # more hits than this and the caller is better off with the database doing the whole query


class SearchUnavailable(Exception):
    """The backend did not answer (or answered with an error). Callers fall back to the database."""


@dataclass(frozen=True)
class SearchDoc:
    id: str
    text: str  # the lower-cased searchable text (``search_text`` of the row)
    ts: datetime | None = None


class SearchIndex(Protocol):
    name: str
    inline: bool  # True: the database answers (no separate store), so callers should simply keep their SQL ``LIKE``

    def index(self, tenant_id: str, kind: str, docs: Iterable[SearchDoc]) -> None: ...

    def delete(self, tenant_id: str, kind: str, ids: Iterable[str]) -> None: ...

    def search(self, tenant_id: str, kind: str, terms: Sequence[str], *, limit: int = DEFAULT_CAP, since: datetime | None = None,
               until: datetime | None = None) -> list[str]:
        """Ids of the documents whose text contains EVERY term (case-insensitive substring), newest first, at most ``limit``."""
        ...

    def count(self, tenant_id: str, kind: str) -> int: ...

    def drop_tenant(self, tenant_id: str) -> None: ...

    def flush(self) -> None: ...

    def ping(self) -> bool: ...


def _terms(terms: Sequence[str]) -> list[str]:
    out = [t.lower() for t in terms if t]
    if any(len(t) > MAX_TERM for t in out):
        raise ValueError("search term too long")
    return out


def _like(v: str) -> str:
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# ------------------------------------------------------------------ SQL (the database is the index)


class SqlSearchIndex:
    name = "sql"
    inline = True

    @staticmethod
    def _model(kind: str) -> tuple[Any, Any]:
        from triagepilot_api.db.models import AlertRow, NormalizedEventRow

        return (AlertRow, AlertRow.last_seen) if kind == "alert" else (NormalizedEventRow, NormalizedEventRow.event_time)

    def index(self, tenant_id: str, kind: str, docs: Iterable[SearchDoc]) -> None:
        return None  # the rows are the index

    def delete(self, tenant_id: str, kind: str, ids: Iterable[str]) -> None:
        return None

    def search(self, tenant_id: str, kind: str, terms: Sequence[str], *, limit: int = DEFAULT_CAP, since: datetime | None = None, until: datetime | None = None) -> list[str]:
        from triagepilot_api.db.base import tenant_session

        model, ts = self._model(kind)
        stmt = select(model.id).where(model.tenant_id == tenant_id)
        for t in _terms(terms):
            stmt = stmt.where(model.search_text.like(_like(t), escape="\\"))
        if since is not None:
            stmt = stmt.where(ts >= since)
        if until is not None:
            stmt = stmt.where(ts <= until)
        with tenant_session(tenant_id, read_only=True) as db:
            return list(db.execute(stmt.order_by(ts.desc(), model.id).limit(limit)).scalars())

    def count(self, tenant_id: str, kind: str) -> int:
        from sqlalchemy import func

        from triagepilot_api.db.base import tenant_session

        model, _ = self._model(kind)
        with tenant_session(tenant_id, read_only=True) as db:
            return int(db.execute(select(func.count()).select_from(model).where(model.tenant_id == tenant_id)).scalar_one())

    def drop_tenant(self, tenant_id: str) -> None:
        return None

    def flush(self) -> None:
        return None

    def ping(self) -> bool:
        return True


# ------------------------------------------------------------------ Elasticsearch / OpenSearch


def _escape_wildcard(v: str) -> str:
    return v.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _iso(d: datetime | None) -> str | None:
    return d.astimezone(UTC).isoformat().replace("+00:00", "Z") if d is not None else None


class ElasticSearchIndex:
    name = "elasticsearch"
    inline = False

    def __init__(self, url: str, *, prefix: str = "triagepilot", username: str | None = None, password: str | None = None, api_key: str | None = None,
                 ca_file: str | None = None, timeout_s: float = 3.0, client: httpx.Client | None = None,
                 transport: httpx.BaseTransport | None = None) -> None:
        headers = {"Content-Type": "application/json"}
        auth: tuple[str, str] | None = None
        if api_key:
            headers["Authorization"] = "ApiKey " + (api_key if ":" not in api_key else base64.b64encode(api_key.encode()).decode())
        elif username and password:
            auth = (username, password)
        self._prefix = prefix
        self._c = client or httpx.Client(base_url=url.rstrip("/"), headers=headers, auth=auth, timeout=timeout_s, verify=ca_file or True, follow_redirects=False,
                                      transport=transport)
        self._ready: set[str] = set()
        self._lock = threading.Lock()
        self._literal: bool | None = None

    # -- plumbing

    def _index(self, kind: str) -> str:
        return f"{self._prefix}-{'alerts' if kind == 'alert' else 'events'}"

    def _req(self, method: str, path: str, **kw: Any) -> dict[str, Any]:  # noqa: ANN401
        try:
            r = self._c.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise SearchUnavailable(type(e).__name__) from e
        if r.status_code >= 400:
            raise SearchUnavailable(f"http {r.status_code}")
        try:
            return r.json() if r.content else {}
        except ValueError as e:
            raise SearchUnavailable("bad response") from e

    def _ensure(self, kind: str) -> str:
        name = self._index(kind)
        if name in self._ready:
            return name
        with self._lock:
            try:
                r = self._c.head(f"/{name}")
            except httpx.HTTPError as e:
                raise SearchUnavailable(type(e).__name__) from e
            if r.status_code == 404:
                body = {"settings": {"number_of_shards": 1, "number_of_replicas": 0 if self._single_node() else 1},
                        "mappings": {"dynamic": "strict", "properties": {"tenant_id": {"type": "keyword"}, "doc_id": {"type": "keyword"}, "ts": {"type": "date"},
                                                                         "search_text": {"type": "wildcard"}}}}
                try:
                    r2 = self._c.put(f"/{name}", json=body)
                except httpx.HTTPError as e:
                    raise SearchUnavailable(type(e).__name__) from e
                if r2.status_code >= 400 and "already_exists" not in r2.text:  # another worker may have created it first
                    raise SearchUnavailable(f"http {r2.status_code}")
            elif r.status_code >= 400:
                raise SearchUnavailable(f"http {r.status_code}")
            self._ready.add(name)
        return name

    @property
    def literal_wildcards(self) -> bool:
        """Can the characters star, question mark and backslash inside a search term be matched literally? Elasticsearch's wildcard field honours the backslash escape; OpenSearch's does not, so there a term
        containing one of them is answered by the database instead (``search`` refuses it with ``ValueError``)."""
        if self._literal is None:
            try:
                self._literal = self._c.get("/").json().get("version", {}).get("distribution") != "opensearch"
            except (httpx.HTTPError, ValueError):
                return True  # unknown for now: assume Elasticsearch, ask again next time
        return self._literal

    def _single_node(self) -> bool:
        try:
            nodes = self._c.get("/_cat/nodes?format=json").json()
            return len(nodes) <= 1
        except (httpx.HTTPError, ValueError):
            return True

    # -- contract

    def index(self, tenant_id: str, kind: str, docs: Iterable[SearchDoc]) -> None:
        name = self._ensure(kind)
        batch: list[str] = []

        def send() -> None:
            if not batch:
                return
            out = self._req("POST", "/_bulk", content="\n".join(batch) + "\n", headers={"Content-Type": "application/x-ndjson"})
            if out.get("errors"):
                bad = [i for i in out.get("items", []) if next(iter(i.values())).get("error")]
                raise SearchUnavailable(f"bulk: {len(bad)} documents rejected")
            batch.clear()

        for d in docs:
            batch.append(json.dumps({"index": {"_index": name, "_id": f"{tenant_id}:{d.id}", "routing": tenant_id}}))
            batch.append(json.dumps({"tenant_id": tenant_id, "doc_id": d.id, "ts": _iso(d.ts), "search_text": d.text.lower()}))
            if len(batch) >= BULK_CHUNK * 2:
                send()
        send()

    def delete(self, tenant_id: str, kind: str, ids: Iterable[str]) -> None:
        name = self._ensure(kind)
        lines = [json.dumps({"delete": {"_index": name, "_id": f"{tenant_id}:{i}", "routing": tenant_id}}) for i in ids]
        for i in range(0, len(lines), BULK_CHUNK):
            self._req("POST", "/_bulk", content="\n".join(lines[i:i + BULK_CHUNK]) + "\n", headers={"Content-Type": "application/x-ndjson"})

    def search(self, tenant_id: str, kind: str, terms: Sequence[str], *, limit: int = DEFAULT_CAP, since: datetime | None = None, until: datetime | None = None) -> list[str]:
        name = self._ensure(kind)
        wanted = _terms(terms)
        if any(c in t for t in wanted for c in "*?\\") and not self.literal_wildcards:
            raise ValueError("wildcard characters in a term are not supported by this search backend")
        filt: list[dict[str, Any]] = [{"term": {"tenant_id": tenant_id}}]
        if since is not None or until is not None:
            filt.append({"range": {"ts": {k: _iso(v) for k, v in (("gte", since), ("lte", until)) if v is not None}}})
        must = [{"wildcard": {"search_text": {"value": f"*{_escape_wildcard(t)}*", "case_insensitive": True}}} for t in wanted]
        body = {"size": limit, "_source": ["doc_id"], "track_total_hits": False, "sort": [{"ts": {"order": "desc", "missing": "_last"}}, {"doc_id": "asc"}],
                "query": {"bool": {"filter": filt, "must": must}}}
        out = self._req("POST", f"/{name}/_search?routing={tenant_id}", json=body)
        return [h["_source"]["doc_id"] for h in out.get("hits", {}).get("hits", [])]

    def count(self, tenant_id: str, kind: str) -> int:
        name = self._ensure(kind)
        return int(self._req("POST", f"/{name}/_count?routing={tenant_id}", json={"query": {"term": {"tenant_id": tenant_id}}}).get("count", 0))

    def drop_tenant(self, tenant_id: str) -> None:
        for kind in KINDS:
            name = self._ensure(kind)
            self._req("POST", f"/{name}/_delete_by_query?refresh=true&routing={tenant_id}&conflicts=proceed", json={"query": {"term": {"tenant_id": tenant_id}}})

    def flush(self) -> None:
        for kind in KINDS:
            self._req("POST", f"/{self._ensure(kind)}/_refresh")

    def ping(self) -> bool:
        try:
            return self._c.get("/").status_code < 400
        except httpx.HTTPError:
            return False

    def close(self) -> None:
        self._c.close()


# ------------------------------------------------------------------ the API-facing wrapper: fallback, retry, health


class Searcher:
    """What the API talks to. Wraps a backend with the behaviour the product needs: a down cluster never fails a request (database fallback), a write that could not
    be delivered is retried by the background loop, and the state is visible in health and metrics."""

    BREAKER_S = 15.0
    RETRY_MAX = 50_000

    def __init__(self, backend: SearchIndex) -> None:
        self.backend = backend
        self._down_until = 0.0
        self._last_error: str | None = None
        self._retry: deque[tuple[str, str, str, SearchDoc | None]] = deque()  # (tenant, kind, id, doc) ; doc None = delete
        self._lock = threading.Lock()
        self.errors = 0
        self.fallbacks = 0

    @property
    def inline(self) -> bool:
        return self.backend.inline

    def state(self) -> str:
        if self.backend.inline:
            return "basic"
        return "degraded" if (time.monotonic() < self._down_until or self._retry) else "ok"

    def detail(self) -> dict[str, Any]:
        return {"backend": self.backend.name, "state": self.state(), "pending_writes": len(self._retry), "errors": self.errors, "fallbacks": self.fallbacks,
                "last_error": self._last_error}

    def _fail(self, e: Exception) -> None:
        self.errors += 1
        self._last_error = str(e)[:120]
        self._down_until = time.monotonic() + self.BREAKER_S
        log.warning("search backend error: %s", self._last_error)

    # -- reads

    def match_ids(self, tenant_id: str, kind: str, terms: Sequence[str], *, since: datetime | None = None, until: datetime | None = None,
                  cap: int = DEFAULT_CAP) -> list[str] | None:
        """Ids that match, or ``None`` = "ask the database" (inline backend, cluster unavailable, or more hits than ``cap``)."""
        if self.backend.inline or time.monotonic() < self._down_until:
            if not self.backend.inline:
                self.fallbacks += 1
            return None
        try:
            ids = self.backend.search(tenant_id, kind, terms, limit=cap + 1, since=since, until=until)
        except ValueError:  # a term the backend refuses (too long): the database answers
            return None
        except SearchUnavailable as e:
            self._fail(e)
            self.fallbacks += 1
            return None
        return None if len(ids) > cap else ids

    # -- writes (called after a transaction committed)

    def upsert(self, tenant_id: str, kind: str, docs: list[SearchDoc]) -> None:
        if self.backend.inline or not docs:
            return
        if time.monotonic() < self._down_until:  # the cluster is known to be down: queue without another failed call (and keep the real error)
            self._remember([(tenant_id, kind, d.id, d) for d in docs])
            return
        try:
            self.backend.index(tenant_id, kind, docs)
        except SearchUnavailable as e:
            self._fail(e)
            self._remember([(tenant_id, kind, d.id, d) for d in docs])

    def remove(self, tenant_id: str, kind: str, ids: list[str]) -> None:
        if self.backend.inline or not ids:
            return
        if time.monotonic() < self._down_until:
            self._remember([(tenant_id, kind, i, None) for i in ids])
            return
        try:
            self.backend.delete(tenant_id, kind, ids)
        except SearchUnavailable as e:
            self._fail(e)
            self._remember([(tenant_id, kind, i, None) for i in ids])

    def _remember(self, items: list[tuple[str, str, str, SearchDoc | None]]) -> None:
        with self._lock:
            self._retry.extend(items)
            while len(self._retry) > self.RETRY_MAX:  # a long outage: the oldest are dropped; ``reindex`` repairs (and health stays degraded until then)
                self._retry.popleft()

    def run_due(self) -> int:
        """Retry undelivered writes (the background loop calls this). Returns how many were delivered."""
        if self.backend.inline or not self._retry or time.monotonic() < self._down_until:
            return 0
        with self._lock:
            items = list(self._retry)
            self._retry.clear()
        latest: dict[tuple[str, str, str], SearchDoc | None] = {}
        for tenant, kind, i, doc in items:  # only the last word on a document counts
            latest[(tenant, kind, i)] = doc
        done = 0
        try:
            by: dict[tuple[str, str, bool], list[Any]] = {}
            for (tenant, kind, i), doc in latest.items():
                by.setdefault((tenant, kind, doc is None), []).append(i if doc is None else doc)
            for (tenant, kind, is_delete), group in by.items():
                (self.backend.delete if is_delete else self.backend.index)(tenant, kind, group)
                done += len(group)
        except SearchUnavailable as e:
            self._fail(e)
            self._remember([(t, k, i, d) for (t, k, i), d in latest.items()])
            return 0
        return done

    # -- rebuild from the database

    def reindex_tenant(self, db: Any, tenant_id: str) -> dict[str, int]:  # noqa: ANN401
        """Rebuild this tenant's index from the database (the source of truth): drop what the index has, stream everything back in. Safe to run any time."""
        from triagepilot_api.db.models import AlertRow, NormalizedEventRow

        if self.backend.inline:
            return {"alerts": 0, "events": 0}
        counts = {}
        self.backend.drop_tenant(tenant_id)
        for kind, model, ts_col, key in (("alert", AlertRow, AlertRow.last_seen, "alerts"), ("event", NormalizedEventRow, NormalizedEventRow.event_time, "events")):
            n = 0
            buf: list[SearchDoc] = []
            stmt = select(model.id, model.search_text, ts_col).where(model.tenant_id == tenant_id).execution_options(yield_per=1000)
            for rid, text_, ts in db.execute(stmt):
                buf.append(SearchDoc(rid, text_ or "", ts))
                n += 1
                if len(buf) >= BULK_CHUNK:
                    self.backend.index(tenant_id, kind, buf)
                    buf = []
            if buf:
                self.backend.index(tenant_id, kind, buf)
            counts[key] = n
        self.backend.flush()
        with self._lock:
            self._retry = deque(x for x in self._retry if x[0] != tenant_id)
        self._down_until = 0.0
        return counts


# ------------------------------------------------------------------ process singleton + session hook


_searcher: Searcher | None = None
_slock = threading.Lock()


def build(settings: Any) -> Searcher:  # noqa: ANN401
    if settings.search_backend == "elasticsearch":
        if not settings.elastic_url:
            raise ValueError("TP_SEARCH_BACKEND=elasticsearch needs TP_ELASTIC_URL")
        return Searcher(ElasticSearchIndex(settings.elastic_url, prefix=settings.search_index_prefix, username=settings.elastic_username, password=settings.elastic_password,
                                           api_key=settings.elastic_api_key, ca_file=settings.elastic_ca_file, timeout_s=settings.search_timeout_s))
    if settings.search_backend != "sql":
        raise ValueError(f"unknown search backend {settings.search_backend!r}")
    return Searcher(SqlSearchIndex())


def searcher() -> Searcher:
    global _searcher
    with _slock:
        if _searcher is None:
            from triagepilot_api.core.config import get_settings

            _searcher = build(get_settings())
        return _searcher


def set_searcher(s: Searcher | None) -> None:
    """Tests (and reindex tooling) swap the process searcher."""
    global _searcher
    with _slock:
        _searcher = s


def install(factory: Any) -> None:  # noqa: ANN401
    """Mirror alert/event changes into the index after the transaction that made them COMMITS (a rolled-back request leaves the index untouched)."""
    from sqlalchemy import event

    from triagepilot_api.db.models import AlertRow, NormalizedEventRow

    kinds = {AlertRow: "alert", NormalizedEventRow: "event"}

    @event.listens_for(factory, "after_flush")
    def _collect(session: Any, _ctx: Any) -> None:  # noqa: ANN401
        if searcher().inline:
            return
        pending = session.info.setdefault("tp_search", {})
        for obj in (*session.new, *session.dirty):
            kind = kinds.get(type(obj))
            if kind is not None and obj.search_text is not None:
                pending[(obj.tenant_id, kind, obj.id)] = SearchDoc(obj.id, obj.search_text, obj.last_seen if kind == "alert" else obj.event_time)

    @event.listens_for(factory, "after_commit")
    def _push(session: Any) -> None:  # noqa: ANN401
        pending = session.info.pop("tp_search", None)
        if not pending:
            return
        grouped: dict[tuple[str, str], list[SearchDoc]] = {}
        for (tenant, kind, _id), doc in pending.items():
            grouped.setdefault((tenant, kind), []).append(doc)
        s = searcher()
        for (tenant, kind), docs in grouped.items():
            s.upsert(tenant, kind, docs)

    @event.listens_for(factory, "after_rollback")
    def _drop(session: Any) -> None:  # noqa: ANN401
        session.info.pop("tp_search", None)


def _main(argv: list[str]) -> int:
    """``python -m triagepilot_api.detection.search_index reindex [--tenant ID]``: rebuild the search backend from the database (after an outage, a restore or a backend change)."""
    import argparse

    from sqlalchemy import select as _select

    from triagepilot_api.db.base import system_session, tenant_session
    from triagepilot_api.db.models import TenantRow

    ap = argparse.ArgumentParser(prog="triagepilot_api.detection.search_index")
    ap.add_argument("command", choices=["reindex", "status"])
    ap.add_argument("--tenant")
    args = ap.parse_args(argv)
    s = searcher()
    if s.inline:
        print("search backend is 'sql': the database is the index, nothing to do")
        return 0
    if args.command == "status":
        print(json.dumps({**s.detail(), "reachable": s.backend.ping()}))
        return 0
    with system_session() as sdb:
        tenants = [args.tenant] if args.tenant else list(sdb.execute(_select(TenantRow.id)).scalars())
    for tid in tenants:
        with tenant_session(tid, read_only=True) as db:
            print(tid, json.dumps(s.reindex_tenant(db, tid)))
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
