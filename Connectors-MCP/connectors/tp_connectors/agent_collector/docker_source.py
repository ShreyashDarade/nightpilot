"""Producer (a): Docker daemon events through a socket proxy.

Reads ``GET /events`` (a long-lived stream) of the proxy named by DOCKER_HOST=tcp://... The proxy is configured to allow the events section only, so the collector can read that one stream and
nothing else (it cannot list or inspect containers, read their environment or start anything). It never opens the daemon socket itself.

What is forwarded: container ``create`` / ``start`` / ``exec_create`` (configurable), by default only for containers that carry an agent label (``tp.agent`` and the other keys of the ``agent``
normalizer): a container that names no agent cannot be attributed to one. The forwarded record is the daemon's own event with an ALLOW-LISTED attribute set (real events carry compose host paths, config
hashes and every label of the container) and the exec command scrubbed of secrets; the verb prefix of ``Action`` and the first token of a command stay exactly as the daemon wrote them.

Resume: the cursor is the event's ``timeNano`` plus the keys of the events seen at exactly that nanosecond; on a restart the stream is opened with ``since`` = that time and the events already
shipped are skipped, so nothing is lost and nothing is sent twice (ingest also de-duplicates the byte-identical payload).
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from threading import Event
from typing import Any

import httpx

from .common import Emit, Item, SourceStatus
from .redact import redact_command

log = logging.getLogger("tp.agent_collector.docker")

NAME = "docker"
AGENT_LABELS = ("tp.agent", "ai.agent", "agent", "agent.id", "agent.name", "com.triagepilot.agent")  # the keys tp_normalization.agent reads
KEEP_ATTRIBUTES = ("name", "image", "com.docker.compose.service", *AGENT_LABELS)
MAX_BACKOFF_S = 30.0
READ_TIMEOUT_S = 30.0  # the stream is silent when nothing happens: a read timeout is a normal idle, the stream is reopened from the cursor


def _nano(event: dict[str, Any]) -> int | None:
    n = event.get("timeNano")
    if isinstance(n, int) and n > 0:
        return n
    t = event.get("time")
    return int(t) * 1_000_000_000 if isinstance(t, int) and t > 0 else None


def _since(nano: int) -> str:
    return f"{nano // 10**9}.{nano % 10**9:09d}"


def event_key(event: dict[str, Any]) -> str:
    actor = event.get("Actor") if isinstance(event.get("Actor"), dict) else {}
    return hashlib.sha256(f"{actor.get('ID', '')}|{_nano(event)}|{event.get('Action', '')}".encode()).hexdigest()[:24]


def forwardable(event: Any, *, scope: str, actions: tuple[str, ...]) -> bool:  # noqa: ANN401
    """Container events of the configured verbs, from a container that names an agent (scope labelled)."""
    if not isinstance(event, dict) or event.get("Type") != "container" or not isinstance(event.get("Actor"), dict):
        return False
    verb = str(event.get("Action") or "").partition(":")[0].strip()
    if verb not in actions:
        return False
    if scope == "all":
        return True
    attrs = event["Actor"].get("Attributes")
    return isinstance(attrs, dict) and any(str(attrs.get(k) or "").strip() for k in AGENT_LABELS)


def to_raw(event: dict[str, Any]) -> dict[str, Any]:
    """The record sent to intake: the daemon's event, minimised and scrubbed."""
    actor = event["Actor"]
    attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else {}
    action = str(event.get("Action") or "")
    verb, sep, cmd = action.partition(":")
    if sep:
        action = f"{verb}: {redact_command(cmd)}"  # exactly "<verb>: <command>"; the first token is untouched
    out: dict[str, Any] = {"Type": "container", "Action": action, "Actor": {"ID": str(actor.get("ID") or ""), "Attributes": {k: str(attrs[k]) for k in KEEP_ATTRIBUTES if k in attrs}},
                           "scope": event.get("scope", "local")}
    for k in ("time", "timeNano"):
        if event.get(k) is not None:
            out[k] = event[k]
    return out


class DockerSource:
    name = NAME

    def __init__(self, base_url: str, *, scope: str, actions: tuple[str, ...], lookback_s: int, cursor: Any,  # noqa: ANN401
                 client: httpx.Client | None = None, now: Callable[[], float] = time.time):
        self.status = SourceStatus(NAME)
        self._scope, self._actions, self._now = scope, actions, now
        self._client = client or httpx.Client(base_url=base_url, timeout=httpx.Timeout(10.0, read=READ_TIMEOUT_S))
        if isinstance(cursor, dict) and isinstance(cursor.get("nano"), int):
            self._nano, self._seen = int(cursor["nano"]), set(cursor.get("seen") or [])
        else:
            self._nano, self._seen = int((now() - lookback_s) * 1e9), set()  # first start: from now (or the configured look-back)

    def _lines(self) -> Iterator[str]:
        # type=container only: that is all the collector needs, and the proxy would serve nothing else anyway
        params = {"since": _since(self._nano), "filters": json.dumps({"type": ["container"]})}
        with self._client.stream("GET", "/events", params=params) as r:
            if r.status_code != 200:
                self.status.error(f"http_{r.status_code}")
                raise httpx.HTTPError("events refused")
            self.status.ok()
            yield from r.iter_lines()

    def run(self, emit: Emit, stop: Event) -> None:
        backoff = 1.0
        while not stop.is_set():
            try:
                for line in self._lines():
                    backoff = 1.0
                    if stop.is_set():
                        return
                    if not self._handle(line, emit):
                        return
            except httpx.ReadTimeout:
                self.status.ok()  # silent stream: nothing happened; reopen from the cursor
                continue
            except (httpx.HTTPError, OSError):
                self.status.error("stream_failed")
                stop.wait(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_S)
            else:
                stop.wait(1.0)  # the daemon closed the stream: reopen from the cursor

    def _handle(self, line: str, emit: Emit) -> bool:
        line = line.strip()
        if not line:
            return True
        try:
            event = json.loads(line)
        except ValueError:
            self.status.skip()
            return True
        nano = _nano(event) if isinstance(event, dict) else None
        if nano is None or nano < self._nano:
            self.status.skip()
            return True
        key = event_key(event)
        if nano == self._nano and key in self._seen:
            return True  # shipped before the restart
        if not forwardable(event, scope=self._scope, actions=self._actions):
            self._advance(nano, key)  # not ours to ship, but the stream position moves on
            return True
        raw = to_raw(event)
        when = datetime.fromtimestamp(nano / 1e9, UTC)
        self._advance(nano, key)
        item = Item(source=NAME, pos={"nano": self._nano, "seen": sorted(self._seen)}, raw=raw, size=len(json.dumps(raw, separators=(",", ":"))), event_time=when)
        self.status.read(when)
        return emit(item)

    def _advance(self, nano: int, key: str) -> None:
        if nano > self._nano:
            self._nano, self._seen = nano, set()
        self._seen.add(key)
