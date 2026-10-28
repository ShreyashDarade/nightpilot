"""Pseudonymisation of entity values before any HOSTED model call.

What leaves the deployment is a prompt in which host names, user names, IP addresses, domains, URLs, file hashes and cloud resource names
are replaced by typed tokens (HOST_1, USER_3, IP_2, ...). The model reasons over the tokens, and the gateway puts the real values back
into the model's OUTPUT before anything verifies or stores it, so citations, grounding and action targets still work on real entities.

Properties, each pinned by tests:
  * consistent      the same value (case-insensitively, in raw or JSON-escaped form) always becomes the same token within one call
  * typed           the token names the kind, which keeps the model's reasoning possible ("USER_2 logged on to HOST_1 from IP_3")
  * per-call        the mapping lives only inside one `Pseudonymizer` created for one gateway call and is dropped with it: it is never stored,
                    logged, put in an exception or carried to another call, run or tenant
  * dynamic only    only the user prompt (evidence, facts) is rewritten; the static system instructions are not, so a host named "planner"
                    cannot damage them
  * safe on tokens  a token-looking string that already occurs in the prompt is never re-issued, and only tokens this call issued are
                    re-hydrated, so evidence text cannot make the model's output substitute something it did not mean
  * correct round trip   re-hydration restores the first-seen original, JSON-escaped when the response is JSON
Generic detection also covers values the run did not register: IPv4 addresses, e-mail addresses, URLs and 32/40/64-hex hashes.
What it does NOT hide: free text, command lines, file paths and anything else that is not a registered entity or one of the generic shapes.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

KIND_PREFIX = {
    "host": "HOST", "user": "USER", "ip": "IP", "domain": "DOMAIN", "url": "URL", "file_hash": "HASH", "process": "PROC", "cloud_resource": "RES",
    "email": "EMAIL",
}
_PREFIXES = sorted({*KIND_PREFIX.values(), "ENT"})
_TOKEN = re.compile(r"\b(" + "|".join(_PREFIXES) + r")_(\d+)\b", re.I)
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>\\)\]]+")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HASH = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
MIN_LENGTH = 3  # shorter values ("a", "db") would rewrite ordinary words


def _variants(value: str) -> list[str]:
    """The ways a value can appear in a prompt: raw, and as the body of a JSON string (backslashes and quotes escaped, with and without \\u escapes)."""
    out = [value]
    for ensure_ascii in (False, True):
        enc = json.dumps(value, ensure_ascii=ensure_ascii)[1:-1]
        if enc not in out:
            out.append(enc)
    return out


class Pseudonymizer:
    """One instance per gateway call. Not thread-safe and not shared: create, `apply`, call the provider, `rehydrate`, discard."""

    def __init__(self) -> None:
        self._issued: dict[str, str] = {}  # token -> first-seen original
        self._by_key: dict[tuple[str, str], str] = {}  # (prefix, lower-cased original) -> token
        self._next: dict[str, int] = {}
        self._reserved: set[str] = set()  # token-looking strings already present in the input
        self.counts: dict[str, int] = {}  # kind -> how many distinct values were tokenised (for the security audit event; never the values)

    # ---- tokens
    def _token(self, kind: str, original: str) -> str:
        prefix = KIND_PREFIX.get(kind, "ENT")
        key = (prefix, original.lower())
        tok = self._by_key.get(key)
        if tok is not None:
            return tok
        n = self._next.get(prefix, 0)
        while True:
            n += 1
            tok = f"{prefix}_{n}"
            if tok.upper() not in self._reserved:
                break
        self._next[prefix] = n
        self._by_key[key] = tok
        self._issued[tok] = original
        self.counts[kind] = self.counts.get(kind, 0) + 1
        return tok

    # ---- outbound
    def apply(self, text: str, entities: Iterable[tuple[str, str]] = ()) -> str:
        """`text` with registered entity values and generic IPs / e-mails / URLs / hashes replaced by tokens."""
        self._reserved |= {m.group(0).upper() for m in _TOKEN.finditer(text)}
        out = text

        def sub_generic(pattern: re.Pattern[str], kind: str, s: str) -> str:
            return pattern.sub(lambda m: self._token(kind, m.group(0)), s)

        out = sub_generic(_URL, "url", out)  # URLs first: they contain domains and addresses that would otherwise be rewritten piecemeal
        # lower-cased variant of a value (raw, or JSON-escaped) -> (its RAW value, its kind). Tokens are keyed on the raw value, so the raw and
        # the JSON-escaped spellings of one entity share a token and re-hydration restores the raw text.
        lookup: dict[str, tuple[str, str]] = {}
        for kind, value in entities:
            raw = str(value).strip()
            if len(raw) >= MIN_LENGTH:
                for variant in _variants(raw):
                    lookup.setdefault(variant.lower(), (raw, kind))
        if lookup:
            ordered = sorted({v for raw, _ in lookup.values() for v in _variants(raw)}, key=len, reverse=True)  # longest first: "ws-017.corp" before "ws-017"
            # not inside a longer identifier: no word character or hyphen on either side, and no ".<word>" continuation after (an FQDN)
            pat = re.compile(r"(?<![A-Za-z0-9_\-])(?:" + "|".join(re.escape(v) for v in ordered) + r")(?![A-Za-z0-9_\-]|\.[A-Za-z0-9])", re.I)

            def sub_entity(m: re.Match[str]) -> str:
                raw, kind = lookup[m.group(0).lower()]
                return self._token(kind, raw)

            out = pat.sub(sub_entity, out)
        out = sub_generic(_EMAIL, "email", out)
        out = sub_generic(_IPV4, "ip", out)
        out = sub_generic(_HASH, "file_hash", out)
        return out

    # ---- inbound
    def rehydrate(self, text: str, *, json_mode: bool = False) -> str:
        """Put the original values back for tokens THIS call issued. In JSON mode the originals are escaped so the document stays valid."""
        if not self._issued:
            return text

        def back(m: re.Match[str]) -> str:
            original = self._issued.get(m.group(0).upper())
            if original is None:
                return m.group(0)
            return json.dumps(original, ensure_ascii=False)[1:-1] if json_mode else original

        return _TOKEN.sub(back, text)

    @property
    def issued(self) -> int:
        return len(self._issued)


def entities_from_evidence(evidence: Iterable[Any]) -> list[tuple[str, str]]:
    """(kind, ORIGINAL-case value) pairs of every structured entity in a run's evidence records (events, assets, identities, intel)."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []

    def add(kind: Any, value: Any) -> None:
        if kind and value:
            item = (str(kind), str(value).strip())
            if item not in seen and len(item[1]) >= MIN_LENGTH:
                seen.add(item)
                out.append(item)

    for ev in evidence:
        f: Mapping[str, Any] = getattr(ev, "fields", None) or {}
        for e in f.get("entities") or []:
            if isinstance(e, Mapping):
                add(e.get("kind"), e.get("value"))
        if getattr(ev, "source_type", "") in ("asset", "identity"):
            add(f.get("kind"), f.get("value"))
        if getattr(ev, "source_type", "") == "intel" and f.get("type") in ("ip", "domain", "url", "file_hash"):
            add(f.get("type"), f.get("indicator"))
    return out
