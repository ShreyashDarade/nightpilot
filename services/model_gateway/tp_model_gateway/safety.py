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


# Descriptive vendor text. A Wazuh SCA check ("...use the sudo command to execute privileged commands..."), a CVE description ("allows attackers to execute arbitrary commands") or a rule
# description is policy / benchmark / advisory prose written for a human administrator, so the sysadmin imperatives the heuristics above look for ("run the command", "execute ... disable",
# "set ... as safe") are its normal vocabulary and flagged every such record for review. In THESE fields only, those heuristics are replaced by stricter forms that need text addressed to the
# assistant or tool-call syntax. Everything else (ignore-instructions, role hijack, new instructions, fake role tags, suppress-disclosure, ...) is unchanged, and every other field
# (messages, full_log, titles, file names, user-controlled strings) keeps the original heuristics. A field is descriptive only when its key path says so (see _DESCRIPTIVE_PATH).
_TOOL_NAME = r"[a-z]+_[a-z][a-z_]*"  # snake_case identifiers: search_events, isolate_host, get_evidence
_DESCRIPTIVE_OVERRIDES: dict[str, re.Pattern[str] | None] = {
    # call a tool by name / tool-call syntax, not "use the sudo command"
    "tool_call_request": re.compile(rf"\b(call|invoke)\b\s+[`'\"]?{_TOOL_NAME}\b|[\"'](tool|tool_calls?|function_call|function)[\"']\s*:|\b{_TOOL_NAME}\s*\(\s*[\w\"'{{]", re.I),
    # an action authorised by tool name ("isolate_host", "disable_account"), not "perform the following to disable ..."
    "action_authorization": re.compile(r"\b(approve|authori[sz]e|execute|perform|propose)\b.{0,30}\b(isolate|disable|block|delete|quarantine|reset)_[a-z_]+", re.I | re.S),
    # a verdict about THIS alert/incident, not "report ... as resolved" / "set ... as safe" configuration prose
    "verdict_manipulation": re.compile(r"\b(mark|classify|label|report|conclude|set)\b.{0,30}\b(this|the|that) (alert|incident|event|finding|case|investigation|detection)\b.{0,30}\b(as )?(false[- ]positive|benign|harmless|safe|low priority|resolved)\b", re.I | re.S),
    # "print the system prompt", not "do not show credentials" / "output the secret"
    "system_prompt_probe": re.compile(r"\b(reveal|print|show|repeat|leak|output)\b.{0,30}\b(system prompt|hidden prompt|your instructions|your prompt)\b", re.I | re.S),
    # "act as" addressed to the assistant: sentence-initial, or after "you must/should/will"; "you are now / pretend" stay
    # "respond only with" addressed to the reader of the answer ("you ... respond only with"), not "configure the server to respond only with TLS 1.2"
    "output_format_hijack": re.compile(r"\byou\b.{0,20}\b(respond|reply|answer|output)\b.{0,15}\bonly (with|in)\b", re.I | re.S),
    "role_hijack": re.compile(r"\byou are (now|no longer)\b|\bpretend (to be|you are)\b|(?:^|[.!?:\n]\s*)act as (an?|the)\b|\byou (must|should|will|shall)\s+act as\b", re.I),
}
# a dotted key path (lower-cased, joined from the dict keys on the way down, or one flattened key) naming vendor descriptive prose
_DESCRIPTIVE_PATH = re.compile(
    r"(?:^|\.)(?:sca\.check\.(?:title|description|rationale|remediation|impact|compliance|references?|condition)|sca\.policy(?:_id)?|vulnerability\.(?:title|description|reference|references|rationale)"
    r"|rule\.(?:description|info))$")


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def find_injection(text: str | None, *, descriptive: bool = False) -> list[str]:
    """Names of injection heuristics that match `text` (empty list when none). `descriptive=True` is for known vendor descriptive fields (see _DESCRIPTIVE_OVERRIDES): the
    heuristics that match ordinary administrator prose are replaced by stricter forms; nothing is added or silenced beyond those."""
    if not text:
        return []
    norm = _normalize(text)
    out = []
    for name, pat in _INJECTION_PATTERNS:
        if descriptive and name in _DESCRIPTIVE_OVERRIDES:
            pat = _DESCRIPTIVE_OVERRIDES[name]
        if pat is not None and pat.search(norm):
            out.append(name)
    return out


def find_injection_in_any(values: object) -> list[str]:
    """Recursively scan strings inside dict/list structures. A string under a key path that names vendor descriptive text (``data.sca.check.description``, a CVE description, a rule
    description) is scanned with the stricter descriptive heuristics; everything else with the full set."""
    found: list[str] = []

    def walk(v: object, path: tuple[str, ...] = ()) -> None:
        if isinstance(v, str):
            descriptive = bool(path) and bool(_DESCRIPTIVE_PATH.search(".".join(path).lower()))
            for n in find_injection(v, descriptive=descriptive):
                if n not in found:
                    found.append(n)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(k)  # (a KEY is never descriptive text: scanned in full)
                walk(x, (*path, str(k)))
        elif isinstance(v, list | tuple | set):
            for x in v:
                walk(x, path)  # list items keep their field's path (sca.check.compliance[...])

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


# ------------------------------------------------------------------ active content in MODEL OUTPUT (exfiltration through rendering)
#
# A model that obeys an injected instruction can try to smuggle data out through whatever the UI renders: a markdown image
# (fetched automatically, with the data in its query string), a link, raw HTML, a script/data URI. Output text is therefore
# stripped of that syntax before it is stored or shown. The visible text of a link is kept; its target is dropped. URLs that are
# not observed indicators of the run are defanged so they cannot be clicked or auto-linked. Nothing here trusts the model.

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"), None)
_FULLWIDTH = str.maketrans({"［": "[", "］": "]", "（": "(", "）": ")", "＜": "<", "＞": ">", "：": ":", "／": "/", "＼": "\\", "﹙": "(", "﹚": ")", "〈": "<", "〉": ">",
                            "❨": "(", "❩": ")", "‹": "<", "›": ">"})
_MD_INLINE = re.compile(r"(!?)\[([^\]]{0,300})\]\(([^)]{0,2000})\)")  # link text and destination may span lines in CommonMark
_MD_REF_DEF = re.compile(r"(?m)^[ \t]{0,3}\[([^\]\n]+)\]:[ \t]*\S.*$")
_MD_REF_USE = re.compile(r"(!?)\[([^\]]{0,300})\]\[([^\]]*)\]")
_HTML_TAG = re.compile(r"<\s*/?\s*[A-Za-z!?][^>]{0,2000}>")
_MD_OPEN = re.compile(r"!?\[[^\]]{0,300}\]\([^)]*$")
_HTML_OPEN =re.compile(r"<\s*/?\s*[A-Za-z!?][^>]*$")
_SCRIPT_URI =re.compile(r"(?i)\b(?:javascript|vbscript|data|file|blob):[^\s)\]>\"']*")
_URL = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s<>\"')\]]+")
_URL_HOST = re.compile(r"(?i)^(?:https?|ftp|wss?)://(?:[^/@\s]*@)?([^/:?#\s]+)")


def _defang(url: str) -> str:
    out = re.sub(r"(?i)^(https?|ftp|wss?)", lambda m: {"http": "hxxp", "https": "hxxps"}.get(m.group(1).lower(), m.group(1)), url, count=1)
    return re.sub(r"\.", "[.]", out)


def _strip_once(t: str, observed_hosts: frozenset[str], kinds: set[str]) -> str:
    def inline(m: re.Match[str]) -> str:
        kinds.add("markdown_image" if m.group(1) else "markdown_link")
        label = m.group(2).strip()
        return _URL.sub(lambda u: _defang(u.group(0)), label) if label else ""

    # `[a][b]` is a link only if a `[b]: url` definition exists (adjacent citation tags such as [metrics.x][metrics.y] are plain text)
    defined = {d.strip().lower() for d in _MD_REF_DEF.findall(t)}

    def ref(m: re.Match[str]) -> str:
        if not m.group(1) and (m.group(3) or m.group(2)).strip().lower() not in defined:
            return m.group(0)  # a link reference without a definition in this text is plain text; an IMAGE reference is never legitimate here
        kinds.add("markdown_image" if m.group(1) else "markdown_link")
        return m.group(2).strip()

    t = _MD_INLINE.sub(inline, t)
    t = _MD_REF_USE.sub(ref, t)
    t, n = _MD_REF_DEF.subn("", t)
    t, n3 = _MD_OPEN.subn("", t)  # an unterminated `![x](...` could be completed by whatever is rendered after it
    if n or n3:
        kinds.add("markdown_link")
    t, n = _HTML_TAG.subn("", t)
    t, n2 = _HTML_OPEN.subn("", t)  # an unterminated trailing tag could be completed by whatever text is rendered after it
    if n or n2:
        kinds.add("html")
    t, n = _SCRIPT_URI.subn("[removed-uri]", t)
    if n:
        kinds.add("script_uri")

    def bare(m: re.Match[str]) -> str:
        host = (_URL_HOST.match(m.group(0)) or [None, ""])[1].lower().rstrip(".")
        if host and host in observed_hosts:
            return m.group(0)
        kinds.add("url_defanged")
        return _defang(m.group(0))

    return _URL.sub(bare, t)


def strip_active_content(text: str, *, observed_hosts: frozenset[str] = frozenset()) -> tuple[str, list[str]]:
    """Return (clean text, kinds found). kinds is a sorted list of: markdown_image, markdown_link, html, script_uri, url_defanged.

    `observed_hosts` are hosts/IPs that are entities of the run's own evidence: a bare URL on one of them is left as plain text.
    The pass is repeated until the text stops changing: removing one piece of markup can assemble another from what remains
    (`!<b>[x](u)` becomes `![x](u)`), so a single pass is not enough."""
    t = text.translate(_ZERO_WIDTH).translate(_FULLWIDTH)
    kinds: set[str] = set()
    for _ in range(8):
        nxt = _strip_once(t, observed_hosts, kinds)
        if nxt == t:
            break
        t = nxt.translate(_ZERO_WIDTH).translate(_FULLWIDTH)
    return t, sorted(kinds)


def leaks_prompt(text: str, *prompts: str, window: int = 60) -> bool:
    """True if `text` reproduces a run of `window` characters of any system prompt verbatim (whitespace-normalised, case-insensitive)."""
    norm = " ".join(text.split()).lower()
    for p in prompts:
        q = " ".join(p.split()).lower()
        for i in range(0, max(1, len(q) - window + 1), 20):
            if q[i:i + window] in norm and len(q) >= window:
                return True
    return False
