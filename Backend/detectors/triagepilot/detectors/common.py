"""Helpers the detector modules share (kept out of ``base``, which is the fixed contract).

What the real normalized events look like (probed on OTRF Mordor / APT3 captures through the ``winlog`` normalizer):

* ``process_start`` comes from BOTH Sysmon 1 (fields process_name, parent_process, command_line, parent_command_line, integrity_level, user entity) and Windows Security 4688 (command_line only: no
  process_name, no parent, often no user entity). The same process therefore appears twice. Every detector here keys on the COMMAND (the executable and arguments), never on a raw event count, so the
  duplicate adds nothing; evidence lists both ids.
* host names appear both short and fully qualified for the same machine (``WORKSTATION5`` / ``WORKSTATION5.theshire.local``): ``host_key`` folds them.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any

from triagepilot.detectors.base import StateStore, basename, entity_values, field_of, user_of
from triagepilot_schemas import NormalizedEvent

__all__ = ["bounded_key", "cmd_line", "exe_name", "glob_any", "host_key", "hex_mask", "iso", "is_private_ip", "norm_cmd", "once", "split_cmd", "user_name"]


def host_key(event: NormalizedEvent) -> str | None:
    """The event's host, lower-cased, short name for a DNS name (an IP address is kept whole); None if the event names no host."""
    hosts = entity_values(event, "host")
    if not hosts:
        return None
    h = hosts[0].strip().lower()
    if not h:
        return None
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        return h.split(".", 1)[0]


def user_name(event: NormalizedEvent) -> str | None:
    u = user_of(event)
    return u.strip() if u else None


def cmd_line(event: NormalizedEvent) -> str:
    return str(field_of(event, "command_line") or "")


def split_cmd(command_line: str) -> tuple[str, str]:
    """(program token, the rest) of a Windows command line; a quoted program may contain spaces."""
    s = command_line.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end], s[end + 1:].strip()
    parts = s.split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")


def exe_name(event: NormalizedEvent) -> str:
    """Lower-case executable name with extension: from process_name (Sysmon) else the first token of the command line (Security 4688)."""
    pn = field_of(event, "process_name")
    if pn:
        return basename(pn)
    return basename(split_cmd(cmd_line(event))[0])


def norm_cmd(event: NormalizedEvent) -> str:
    """'<program without .exe> <arguments>' in lower case, whichever event type carried it: ``net.exe user /domain`` -> ``net user /domain``."""
    first, rest = split_cmd(cmd_line(event))
    prog = exe_name(event)
    if basename(first) != prog and basename(first).removesuffix(".exe") != prog.removesuffix(".exe"):
        rest = cmd_line(event).strip()  # the command line starts with something else (a wrapper): match on the whole line
    return f"{prog.removesuffix('.exe')} {rest}".strip().lower()


def hex_mask(value: Any) -> int | None:  # noqa: ANN401
    """A Sysmon GrantedAccess value ('0x1410') as an int; None if it is not a number."""
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def is_private_ip(ip: Any) -> bool:  # noqa: ANN401
    """Loopback, link-local, RFC 1918 / unique-local, multicast, unspecified or reserved: not a routable internet address. Unparseable values count as private (not an address)."""
    try:
        a = ipaddress.ip_address(str(ip).strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved


def glob_any(value: str, patterns: Iterable[str]) -> bool:
    v = value.lower()
    return any(fnmatchcase(v, p.lower()) for p in patterns)


STATE_KEY_MAX = 200  # the API's detector_state key column (VARCHAR(200)); a longer key is cut there, so two keys that differ only in their tail would be the SAME key


def bounded_key(key: str, limit: int = STATE_KEY_MAX) -> str:
    """The key itself when it fits; otherwise its head plus a digest of the whole key, so keys built from event text (a command line, a pipe name, a decoy token) never collide by truncation."""
    if len(key) <= limit:
        return key
    return key[: limit - 25] + "~" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def once(state: StateStore, key: str, ttl_s: int) -> bool:
    """True the first time ``key`` is seen within ``ttl_s`` of event time, False afterwards: one finding per behaviour per period instead of one per repeated event."""
    key = bounded_key(key)
    if state.get(key) is not None:
        return False
    state.set(key, 1, ttl_s=ttl_s)
    return True


REPEAT_AFTER_S_SCHEMA: dict[str, object] = {"type": "integer", "minimum": 60, "maximum": 2592000,
                                            "description": "After a finding, the same behaviour is reported again only once this many seconds of event time have passed (at most 30 days)"}


def iso(ts: float) -> datetime:
    from datetime import UTC

    return datetime.fromtimestamp(ts, tz=UTC)

