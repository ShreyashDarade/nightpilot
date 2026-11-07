"""Secret redaction for what the collector forwards. Real healthcheck execs carry things like ``REDISCLI_AUTH=$(cat /run/secrets/redis_password) redis-cli ping``; the executable (the first token, which
the sandbox_spawn detector reads) is kept exactly as it is, the rest is scrubbed and capped."""

from __future__ import annotations

import re

MAX_COMMAND = 300
MARK = "<redacted>"
_SENSITIVE = r"[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|auth|api[_-]?key|private[_-]?key|credential|key)[A-Za-z0-9_.-]*"
_VALUE = r"""(?:\$\([^)]*\)|"[^"]*"|'[^']*'|\S+)"""
_ASSIGN = re.compile(rf"(?i)\b({_SENSITIVE})=({_VALUE})")
_FLAG = re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret|api-?key|auth|credential)s?[ =])(\S+)")
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_OPAQUE = re.compile(r"(?<![A-Za-z0-9_./-])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_./-])")


def redact_text(text: str) -> str:
    out = _ASSIGN.sub(lambda m: f"{m.group(1)}={MARK}", text)
    out = _FLAG.sub(lambda m: m.group(1) + MARK, out)
    out = _USERINFO.sub(lambda m: m.group(1) + MARK + "@", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)} {MARK}", out)
    return _OPAQUE.sub(MARK, out)


def redact_command(cmd: str) -> str:
    """The command line of an exec with its secrets scrubbed; the first token is untouched and in place."""
    cmd = cmd.strip()
    if not cmd:
        return ""
    first, sep, rest = cmd.partition(" ")
    out = first + (sep + redact_text(rest) if rest else "")
    return out if len(out) <= MAX_COMMAND else out[: MAX_COMMAND - 1] + "…"
