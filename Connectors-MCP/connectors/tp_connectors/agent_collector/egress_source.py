"""Producer (b): the egress gateway's ``sni`` access log.

The gateway (nginx stream) writes one line per connection to a log file on a volume the collector mounts read-only. Two line formats are understood:

* JSON, one object per line (what the gateway should write, ``log_format ... escape=json``): ``{"client": "...", "sni": "...", "status": 200, "bytes": 3887, "t": "<iso time>"}``. Structured, so a
  server name chosen by a hostile client cannot be mistaken for a field;
* the original text line ``<client> sni=<server name> status=<code> bytes=<n> t=<iso time>`` (``bytes`` and ``t`` optional), parsed from the RIGHT as one anchored pattern: a server name that contains
  spaces (nginx writes whatever the client sent) makes the line not match and the line is refused and counted, it is never read as a different status or host.

In both cases the server name must look like a host name (letters, digits, dot, dash, underscore, colon) or be empty / ``-``; anything else is refused. The collector builds the text line the ``agent``
normalizer reads from the validated fields.

The file is followed like ``tail -F``: it survives rotation (a new inode: the old file is read to its end first) and truncation, only hands out COMPLETE lines, never buffers more than ``MAX_LINE``
bytes of one line (a longer one is dropped up to its next newline and counted as skipped), and resumes from (inode, offset) after a restart. A cursor that does not fit the file is ignored.

Each line is sent as ``{"message": <text line>, "@timestamp": <t or the read time>, "agent": <name>, "source_position": "<inode>:<end offset>"}``. The gateway only sees a client address, so the agent
name comes from the collector's own map of client addresses/CIDRs (``TP_COLLECTOR_EGRESS_CLIENTS``): an unmapped address (the API's own scan downloads, say) is sent WITHOUT an agent and the normalizer
files it as unattributed telemetry. ``source_position`` makes two identical lines in the same second two distinct events and the same line, sent again after a restart, the same event.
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
MAX_LINE = 2000  # a line of this log is a few hundred bytes; nothing longer is buffered or parsed
POLL_S = 0.5
_TEXT = re.compile(r"^(?P<client>\S+) sni=(?P<sni>\S*) status=(?P<status>\d{3})(?: bytes=(?P<bytes>\d+))?(?: t=(?P<t>\S+))?$")
_HOST = re.compile(r"^[A-Za-z0-9._:-]{0,253}$")
_CLIENT = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")


def agent_for(client: str, clients: tuple[tuple[Any, str], ...]) -> str | None:
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return None
    return next((name for net, name in clients if ip.version == net.version and ip in net), None)


def parse_time(text: str | None, fallback: datetime) -> datetime:
    if text:
        try:
            t = datetime.fromisoformat(text)
            return t if t.tzinfo else t.replace(tzinfo=UTC)
        except ValueError:
            pass
    return fallback


def parse_line(text: str) -> dict[str, Any] | None:
    """The validated fields of one access line (JSON or text), or None when the line is not a well-formed access line."""
    if text.startswith("{"):
        try:
            d = json.loads(text)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        client, sni, status, size, when = d.get("client"), d.get("sni", ""), d.get("status"), d.get("bytes"), d.get("t")
        if not isinstance(client, str) or not isinstance(sni, str) or isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            return None
        if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
            return None
        if when is not None and not isinstance(when, str):
            return None
    else:
        m = _TEXT.match(text)
        if m is None:
            return None
        client, sni, status, size, when = m.group("client"), m.group("sni"), int(m.group("status")), (int(m.group("bytes")) if m.group("bytes") else None), m.group("t")
    if not _CLIENT.match(client) or not _HOST.match(sni):
        return None
    return {"client": client, "sni": sni, "status": status, "bytes": size, "t": when}


def to_raw(line: str, *, clients: tuple[tuple[Any, str], ...], read_at: datetime, position: str) -> tuple[dict[str, Any], datetime] | None:
    f = parse_line(line)
    if f is None:
        return None
    when = parse_time(f["t"], read_at)
    message = f"{f['client']} sni={f['sni'] or '-'} status={f['status']}" + (f" bytes={f['bytes']}" if f["bytes"] is not None else "") + (f" t={f['t']}" if f["t"] else "")
    raw: dict[str, Any] = {"message": message, "@timestamp": when.isoformat(), "source_position": position}
    agent = agent_for(f["client"], clients)
    if agent:
        raw["agent"] = agent
    return raw, when


class EgressSource:
    name = NAME

    def __init__(self, path: str | Path, *, clients: tuple[tuple[Any, str], ...], start: str, cursor: Any,  # noqa: ANN401
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self.status = SourceStatus(NAME)
        self._path, self._clients, self._start, self._clock = Path(path), clients, start, clock
        ok = isinstance(cursor, dict) and all(isinstance(cursor.get(k), int) and not isinstance(cursor.get(k), bool) for k in ("ino", "offset")) and cursor["offset"] >= 0
        if cursor is not None and not ok:
            log.warning("the stored egress cursor is not usable: starting from the configured position")
        self._cursor = {"ino": cursor["ino"], "offset": cursor["offset"]} if ok else None

    def _open(self) -> tuple[Any, int]:
        fh = self._path.open("rb")
        st = os.fstat(fh.fileno())
        ino = st.st_ino
        if self._cursor is not None and self._cursor["ino"] == ino and self._cursor["offset"] <= st.st_size:
            fh.seek(self._cursor["offset"])
        elif self._cursor is not None and self._cursor["ino"] == ino:
            log.warning("the stored egress cursor is past the end of the log: reading it from its start")
        elif self._cursor is None and self._start == "end":
            fh.seek(st.st_size)  # first start: only what happens from now on
        # a cursor from another file (rotated while the collector was down) or past the end (truncated): the new file from its start
        self._cursor = None
        return fh, ino

    def run(self, emit: Emit, stop: Event) -> None:
        fh: Any = None
        ino = 0
        buf = b""  # the unfinished line: never longer than MAX_LINE
        buf_pos = 0  # where `buf` starts in the file
        discarding = False  # inside a line that was too long: dropped up to its newline
        while not stop.is_set():
            try:
                if fh is None:
                    if not self._path.exists():
                        self.status.error("log_missing")
                        self._start = "beginning"  # a log that appears later is read from its first line
                        stop.wait(2.0)
                        continue
                    fh, ino = self._open()
                    buf, buf_pos, discarding = b"", fh.tell(), False
                    self.status.ok()
                chunk = fh.read(256 * 1024)
                if chunk:
                    data = chunk
                    while data:
                        nl = data.find(b"\n")
                        if discarding:
                            if nl < 0:
                                buf_pos += len(data)
                                data = b""
                            else:
                                buf_pos += nl + 1
                                data = data[nl + 1:]
                                discarding = False
                            continue
                        if nl < 0:
                            buf += data
                            data = b""
                            if len(buf) > MAX_LINE:  # no newline within the cap: not a line of this log
                                self.status.skip()
                                buf_pos += len(buf)
                                buf, discarding = b"", True
                            continue
                        line = buf + data[:nl]
                        end = buf_pos + len(line) + 1
                        data, buf, buf_pos = data[nl + 1:], b"", end
                        if len(line) > MAX_LINE:
                            self.status.skip()
                            continue
                        if not self._line(line, ino, end, emit):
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
                    buf, buf_pos, discarding = b"", 0, False
                stop.wait(POLL_S)
            except OSError:
                self.status.error("read_failed")
                if fh is not None:
                    fh.close()
                    fh = None
                self._cursor = None  # whatever it said, do not try it again
                stop.wait(2.0)
        if fh is not None:
            fh.close()

    def _line(self, raw_line: bytes, ino: int, end_offset: int, emit: Emit) -> bool:
        text = raw_line.decode("utf-8", errors="replace").rstrip("\r").strip()
        if not text:
            return True
        built = to_raw(text, clients=self._clients, read_at=self._clock(), position=f"{ino}:{end_offset}")
        if built is None:
            self.status.skip()  # not a well-formed access line (including a server name with spaces or other characters)
            return True
        raw, when = built
        self.status.read(when)
        return emit(Item(source=NAME, pos={"ino": ino, "offset": end_offset}, raw=raw, size=len(json.dumps(raw, separators=(",", ":"))), event_time=when))
