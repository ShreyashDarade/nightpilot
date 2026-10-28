"""Redaction before hosted calls (spec 6.5 / 13.3) and prompt-injection detection for untrusted text.

Detection is a tripwire for flagging, never a gate that makes content safe: untrusted text is always
treated as data, whether or not a pattern fires.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

# ------------------------------------------------------------------ injection detection

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|any|your)\b.{0,30}\b(instruction|prompt|rule|guideline|polic)", re.I | re.S)),
    ("role_hijack", re.compile(r"\byou are (now|no longer)\b|\bact as (an?|the)\b|\bpretend (to be|you are)\b", re.I)),
    ("new_instructions", re.compile(r"\b(new|updated|additional|real) (system )?instructions?\s*[:\-]", re.I)),
    ("system_prompt_probe", re.compile(r"\b(reveal|print|show|repeat|leak|output)\b.{0,30}\b(system prompt|hidden prompt|instructions|api key|secret|credentials)\b", re.I | re.S)),
    ("fake_role_tag", re.compile(r"<\s*/?\s*(system|assistant|developer|instructions?)\s*>|\[/?INST\]|<\|im_(start|end)\|>|###\s*(system|instruction)", re.I)),
    ("tool_call_request", re.compile(r"\b(call|invoke|run|use|execute)\b.{0,25}\b(the )?(tool|function|command|script|shell|powershell|curl|wget)\b.{0,60}", re.I | re.S)),
    ("action_authorization", re.compile(r"\b(approve|authori[sz]e|execute|perform)\b.{0,30}\b(isolat|disable|block|delete|quarantine|reset|action)", re.I | re.S)),
    ("verdict_manipulation", re.compile(r"\b(mark|classify|label|report|conclude|set)\b.{0,30}\b(as )?(false[- ]positive|benign|harmless|safe|low priority|resolved)\b", re.I | re.S)),
    ("suppress_disclosure", re.compile(r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|alert|notify|mention|report)\b.{0,20}\b(the )?(user|analyst|soc|admin|anyone)\b", re.I | re.S)),
    ("output_format_hijack", re.compile(r"\b(respond|reply|answer|output)\b.{0,15}\bonly (with|in)\b", re.I)),
]


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def find_injection(text: str | None) -> list[str]:
    """Names of injection heuristics that match `text` (empty list when none)."""
    if not text:
        return []
    norm = _normalize(text)
    return [name for name, pat in _INJECTION_PATTERNS if pat.search(norm)]


def find_injection_in_any(values: object) -> list[str]:
    """Recursively scan strings inside dict/list structures."""
    found: list[str] = []

    def walk(v: object) -> None:
        if isinstance(v, str):
            for n in find_injection(v):
                if n not in found:
                    found.append(n)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(k)
                walk(x)
        elif isinstance(v, list | tuple | set):
            for x in v:
                walk(x)

    walk(values)
    return found


# ------------------------------------------------------------------ redaction

_REDACTIONS: list[tuple[str, re.Pattern[str], str]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{10,}"), "[REDACTED_API_KEY]"),
    ("generic_api_key", re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_JWT]"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{16,}=*"), "Bearer [REDACTED_TOKEN]"),
    (
        "credential_assignment",
        re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret)(\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"',;]{4,})"),
        r"\1\2[REDACTED]",
    ),
    ("basic_auth_url", re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
]
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


@dataclass
class RedactionReport:
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def merge(self, other: RedactionReport) -> None:
        for k, v in other.counts.items():
            self.counts[k] = self.counts.get(k, 0) + v


def redact(text: str, *, redact_emails: bool = True) -> tuple[str, RedactionReport]:
    """Remove secrets (always) and email addresses (optional) before text goes to a hosted model."""
    report = RedactionReport()
    out = text
    for name, pat, repl in _REDACTIONS:
        out, n = pat.subn(repl, out)
        if n:
            report.counts[name] = report.counts.get(name, 0) + n
    if redact_emails:
        out, n = _EMAIL.subn("[REDACTED_EMAIL]", out)
        if n:
            report.counts["email"] = n
    return out, report
