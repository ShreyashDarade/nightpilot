"""Keeping key material out of everything that leaves a provider adapter.

Provider error bodies can echo request headers or the key itself. Adapters therefore never copy provider text into an
exception, a log line, a usage record or `describe()`: they map a response to a fixed category, and the only provider
strings that survive are short machine tokens (`error.type`, `error.code`) that pass `machine_token`. `scrub` is the
second line of defence for anything that still has to carry free text.
"""

from __future__ import annotations

import re

REDACTED = "[redacted]"

# Shapes of credentials, for text we did not generate: vendor-prefixed keys, bearer tokens, and long opaque tokens.
_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"),
    re.compile(r"(?i)\b(?:x-api-key|api[-_ ]?key|authorization)\b\s*[:=]\s*\S+"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\b[A-Za-z0-9_\-]{32,}\b"),
)
_TOKEN = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")


def scrub(text: str, *secrets: str | None, limit: int = 200) -> str:
    """`text` with the exact secrets and anything key-shaped replaced, truncated to `limit` characters."""
    out = str(text)
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, REDACTED)
    for p in _PATTERNS:
        out = p.sub(REDACTED, out)
    return out[:limit]


def machine_token(value: object, *secrets: str | None) -> str | None:
    """A provider-supplied error type/code if it looks like a short identifier and is not a secret, else None."""
    if not isinstance(value, str) or not _TOKEN.match(value):
        return None
    if any(s and len(s) >= 4 and (s in value or value in s) for s in secrets):
        return None
    if value != scrub(value):  # key-shaped
        return None
    return value
