"""Producer (b): the egress gateway's ``sni`` access log.

The gateway (nginx stream) writes ``<client> sni=<server name> status=<code> bytes=<n> t=<iso time>`` per connection to a log file on a volume the collector mounts read-only. The collector follows
that file like ``tail -F``: it survives rotation (a new inode: the old file is read to its end first) and truncation, only hands out COMPLETE lines, and resumes from (inode, offset) after a restart.

Each line is sent as ``{"message": <the line>, "@timestamp": <t= or the read time>, "agent": <name>, "source_position": "<inode>:<end offset>"}``. The gateway only sees a client address, so the agent
name comes from the collector's own map of client addresses/CIDRs (``TP_COLLECTOR_EGRESS_CLIENTS``): a connection from an address that is not mapped (the API's own scan downloads, for one) is sent
WITHOUT an agent and the normalizer files it as unattributed telemetry. ``source_position`` makes two identical lines in the same second two distinct events (ingest de-duplicates on the payload) and
the same line, sent again after a restart, the same event.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

from .common import Emit, Item, SourceStatus

log = logging.getLogger("tp.agent_collector.egress")

NAME = "egress_gateway"
MAX_LINE = 2000
POLL_S = 0.5
_LINE = re.compile(r"^(?P<client>\S+)\s+sni=\S*\s+status=\d{3}")
_TIME = re.compile(r"\bt=(?P<t>\S+)\s*$")


def agent_for(client: str, clients: tuple[tuple[Any, str], ...]) -> str | None:
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return None
    return next((name for net, name in clients if ip.version == net.version and ip in net), None)


def parse_time(line: str, fallback: datetime) -> datetime:
    m = _TIME.search(line)
    if m:
        try:
            t = datetime.fromisoformat(m.group("t"))
            return t if t.tzinfo else t.replace(tzinfo=UTC)
        except ValueError:
            pass
    return fallback


def to_raw(line: str, *, clients: tuple[tuple[Any, str], ...], read_at: datetime, position: str) -> tuple[dict[str, Any], datetime] | None:
    m = _LINE.match(line)
    if m is None:
        return None
    when = parse_time(line, read_at)
    raw: dict[str, Any] = {"message": line, "@timestamp": when.isoformat(), "source_position": position}
    agent = agent_for(m.group("client"), clients)
    if agent:
        raw["agent"] = agent
    return raw, when


class EgressSource:
    name = NAME

    def __init__(self, path: str | Path, *, clients: tuple[tuple[Any, str], ...], start: str, cursor: Any,  # noqa: ANN401
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self.status = SourceStatus(NAME)
        self._path, self._clients, self._start, self._clock = Path(path), clients, start, clock
        self._cursor = cursor if isinstance(cursor, dict) and isinstance(cursor.get("ino"), int) and isinstance(cursor.get("offset"), int) else None

    def _open(self) -> tuple[Any, int]:
        fh = self._path.open("rb")
        st = os.fstat(fh.fileno())
        ino = st.st_ino
        if self._cursor is not None and self._cursor["ino"] == ino and self._cursor["offset"] <= st.st_size:
            fh.seek(self._cursor["offset"])
        elif self._cursor is None and self._start == "end":
            fh.seek(st.st_size)  # first start: only what happens from now on
        # a cursor from another file (rotated while the collector was down) or past the end (truncated): the new file from its start
        self._cursor = None
        return fh, ino

    def run(self, emit: Emit, stop: Event) -> None:
        fh: Any = None
        ino = 0
        pending = b""
        while not stop.is_set():
            try:
                if fh is None:
                    if not self._path.exists():
                        self.status.error("log_missing")
                        self._start = "beginning"  # a log that appears later is read from its first line
                        stop.wait(2.0)
                        continue
                    fh, ino = self._open()
                    pending = b""
                    self.status.ok()
                offset = fh.tell()
                chunk = fh.read(256 * 1024)
                if chunk:
                    cursor_off = offset - len(pending)  # where the unfinished line of the previous read starts in the file
                    lines = (pending + chunk).split(b"\n")
                    pending = lines.pop()  # the last piece has no newline yet: wait for the rest
                    for raw_line in lines:
                        cursor_off += len(raw_line) + 1  # the byte offset after this line (its newline included)
                        if not self._line(raw_line, ino, cursor_off, emit):
                            return
                    continue
                # at the end of the data we have: has the file been replaced or truncated?
                try:
                    st = self._path.stat()
                except OSError:
                    st = None
                if st is not None and st.st_ino != ino:
                    fh.close()
                    fh = None  # rotated: the old file is fully read (we were at its end), continue with the new one from the start
                    self._start = "beginning"
                elif st is not None and st.st_size < fh.tell():
                    fh.seek(0)  # truncated in place
                    pending = b""
                stop.wait(POLL_S)
            except OSError:
                self.status.error("read_failed")
                if fh is not None:
                    fh.close()
                    fh = None
                stop.wait(2.0)
        if fh is not None:
            fh.close()

    def _line(self, raw_line: bytes, ino: int, end_offset: int, emit: Emit) -> bool:
        text = raw_line.decode("utf-8", errors="replace").rstrip("\r").strip()[:MAX_LINE]
        if not text:
            return True
        built = to_raw(text, clients=self._clients, read_at=self._clock(), position=f"{ino}:{end_offset}")
        if built is None:
            self.status.skip()  # not an access line of the sni format
            return True
        raw, when = built
        self.status.read(when)
        return emit(Item(source=NAME, pos={"ino": ino, "offset": end_offset}, raw=raw, size=len(json.dumps(raw, separators=(",", ":"))), event_time=when))
