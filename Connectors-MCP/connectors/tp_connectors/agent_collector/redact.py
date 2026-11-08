"""Secret redaction for what the collector forwards. Real healthcheck execs carry things like ``REDISCLI_AUTH=$(cat /run/secrets/redis_password) redis-cli ping``; whole command lines and every attribute
value go through here. The executable (the first token, which the sandbox_spawn detector reads) is restored exactly as it was whenever it is a plain program name, so an assignment such as
``MYSQL_PWD=s3cr3t mysql`` is scrubbed while ``/bin/sh -c ...`` is untouched.

Shapes covered: ``KEY=value`` for names that look like credentials (PASSWORD, PASS, PWD, SECRET, TOKEN, KEY, AUTH, COOKIE, SESSION...), ``--password x`` style flags, ``curl -u user:pass`` / ``--user``,
``redis-cli -a pw``, ``mysql -ppw``, ``sshpass -p pw``, credential HTTP headers (Authorization, X-Api-Key, Cookie...), ``Bearer`` / ``Basic`` values, ``user:pass@`` in URLs, long opaque tokens, and the
``echo secret | docker login --password-stdin`` pipe. It is a scrubber for what a command line commonly carries, not a proof that no secret survives: the command text is capped and only its
executable matters to the detectors.
"""

from __future__ import annotations

import re

MAX_COMMAND = 300
MAX_VALUE = 256
MARK = "<redacted>"
_SENSITIVE = r"[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|pwd|pw|secret|token|auth|api[_-]?key|private[_-]?key|credential|cred|cookie|session|key)[A-Za-z0-9_.-]*"
_VALUE = r"""(?:\$\([^)]*\)|"[^"]*"|'[^']*'|\S+)"""
_ASSIGN = re.compile(rf"(?i)(?<![\w.-])({_SENSITIVE})=({_VALUE})")
_FLAG = re.compile(r"(?i)(--?(?:password|passwd|pass|pwd|token|secret|api-?key|auth|credential)s?[ =])(\S+)")
_USER_FLAG = re.compile(r"(?i)((?:^|\s)(?:-u|--user|--proxy-user)[ =]['\"]?)([^\s'\"]+:[^\s'\"]+)")  # curl -u user:pass: only a `user:password` value
_REDIS_A = re.compile(r"(?i)(\bredis-cli\b[^|;&\n]*?\s-a\s+)(\S+)")
_MYSQL_P = re.compile(r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^|;&\n]*?\s-p)(?=\S)(\S+)")  # `-phunter2` (a password attached to the flag; a bare `-p` prompts)
_SSHPASS = re.compile(r"(?i)(\bsshpass\b(?:\s+-\w+(?!\S))*\s+-p\s*)(\S+)")
_HEADER = re.compile(r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-amz-security-token|x-csrf-token|cookie|set-cookie)(\s*:\s*)[^'\"\n]+")
_STDIN_PIPE = re.compile(r"(?i)\b(echo|printf)(\s+(?:-\w+\s+)*)(?!-)(\S+)(\s*\|[^|\n]*--password-stdin)")
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_OPAQUE = re.compile(r"(?<![A-Za-z0-9_./-])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_./-])")
_PLAIN_PROGRAM = re.compile(r"^[\w./\\:+-]+$")


def redact_text(text: str) -> str:
    out = _STDIN_PIPE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}{m.group(4)}", text)
    out = _ASSIGN.sub(lambda m: f"{m.group(1)}={MARK}", out)
    out = _HEADER.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", out)
    out = _FLAG.sub(lambda m: m.group(1) + MARK, out)
    out = _USER_FLAG.sub(lambda m: m.group(1) + MARK, out)
    out = _REDIS_A.sub(lambda m: m.group(1) + MARK, out)
    out = _MYSQL_P.sub(lambda m: m.group(1) + MARK, out)
    out = _SSHPASS.sub(lambda m: m.group(1) + MARK, out)
    out = _USERINFO.sub(lambda m: m.group(1) + MARK + "@", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)} {MARK}", out)
    return _OPAQUE.sub(MARK, out)


def redact_value(value: str, limit: int = MAX_VALUE) -> str:
    """An attribute or label value: scrubbed, then capped (a label can carry anything and any length)."""
    out = redact_text(value)
    return out if len(out) <= limit else out[: limit - 1] + "…"


def redact_command(cmd: str) -> str:
    """The command line of an exec with its secrets scrubbed everywhere, the first token included; a plain program name in first place is put back exactly as the daemon reported it."""
    cmd = cmd.strip()
    if not cmd:
        return ""
    first, sep, rest = cmd.partition(" ")
    out = redact_text(cmd)
    if _PLAIN_PROGRAM.match(first) and "=" not in first and not out.startswith(first):
        out = first + (sep + redact_text(rest) if rest else "")  # a program path that only looked like an opaque token keeps its name
    return out if len(out) <= MAX_COMMAND else out[: MAX_COMMAND - 1] + "…"
