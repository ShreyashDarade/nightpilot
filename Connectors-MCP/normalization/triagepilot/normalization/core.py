"""Shared helpers for source normalizers (FR-005).

Contract: a normalizer never raises on bad input. It returns a :class:`NormalizeResult` with an
explicit ``mapping_status`` and a list of :class:`ParseIssue` so failures are diagnosable.
Fields the normalizer does not understand are kept in ``extensions`` (never silently dropped).
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from triagepilot_schemas import Entity, NormalizedEvent

MAX_EXT_STRING = 2000
MAX_FIELD_STRING = 4000


@dataclass
class ParseIssue:
    code: str  # e.g. MISSING_REQUIRED_FIELD, BAD_TIMESTAMP, NOT_AN_OBJECT
    path: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclass
class NormalizeResult:
    mapping_status: Literal["mapped", "partial", "failed"]
    event: NormalizedEvent | None = None
    issues: list[ParseIssue] = field(default_factory=list)
    native_alert_id: str | None = None  # source-native alert id (fingerprint precedence 1)
    native_event_id: str | None = None


def get_path(obj: Any, path: str, default: Any = None) -> Any:
    """Read ``a.b.c`` from nested dicts, falling back to a flat dotted key (ECS / Elastic style)."""
    if isinstance(obj, dict) and path in obj:
        return obj[path]
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def pop_path(obj: dict[str, Any], path: str) -> Any:
    """Remove and return a value addressed by nested or flat dotted path; prune empty parents."""
    if path in obj:
        return obj.pop(path)
    parts = path.split(".")
    parents: list[tuple[dict[str, Any], str]] = []
    cur: Any = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return None
        parents.append((cur, part))
        cur = cur[part]
    if not isinstance(cur, dict) or parts[-1] not in cur:
        return None
    value = cur.pop(parts[-1])
    for parent, key in reversed(parents):
        if isinstance(parent[key], dict) and not parent[key]:
            parent.pop(key)
    return value


def parse_timestamp(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:  # milliseconds
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
            return parse_timestamp(float(text))
        text = text.replace("Z", "+00:00")
        text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)  # +0000 -> +00:00
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        try:
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except (OverflowError, ValueError):  # "9999-12-31T23:59:59-23:59": the UTC conversion leaves the representable range
            return None
    return None


def clip(value: Any, limit: int = MAX_FIELD_STRING) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "...[truncated]"
    return value


def clip_tree(value: Any, limit: int = MAX_EXT_STRING) -> Any:
    if isinstance(value, dict):
        return {k: clip_tree(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [clip_tree(v, limit) for v in value[:100]]
    return clip(value, limit)


def add_entity(entities: list[Entity], kind: str, value: Any) -> None:
    if value is None:
        return
    text = str(value).strip()
    if not text or text in {"-", "unknown", "null", "None"}:
        return
    if any(e.kind == kind and e.value.lower() == text.lower() for e in entities):
        return
    entities.append(Entity(kind=kind, value=text))  # type: ignore[arg-type]


_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


def clean_techniques(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for v in values if isinstance(values, list) else []:
        v = str(v).strip().upper()
        if _TECHNIQUE.match(v) and v not in out:
            out.append(v)
    return out


def assigned_field_names(text: str) -> set[str]:
    """Normalized `fields` names a normalizer module's SOURCE assigns, for tools that must know them without running it (the Sigma validator's "does any connector emit this
    field" check and the red-team site inventory). Recognised: `fields["x"] = ...`, the keys of a `fields = {...}` literal, mapping-table rows `("source.path", "x", "kind"|None)`
    and a module-level `PRODUCED_FIELDS = ("x", ...)` declaration (for fields written through helpers). The tests run the normalizers on real-shaped events and fail if one emits
    a field this function cannot see."""
    keys = set(re.findall(r'fields\["(\w+)"\]', text)) | set(re.findall(r'\bf\["(\w+)"\]', text))
    for m in re.finditer(r"fields[^=\n]*=\s*\{([^}]*)\}", text, re.S):
        keys |= set(re.findall(r'"(\w+)"\s*:', m.group(1)))
    keys |= set(re.findall(r'\(\s*"[\w.@\[\]-]+"\s*,\s*"(\w+)"\s*,\s*(?:"\w+"|None)\s*\)', text))
    decl = re.search(r"PRODUCED_FIELDS\s*=\s*\(([^)]*)\)", text, re.S)
    if decl:
        keys |= set(re.findall(r'"(\w+)"', decl.group(1)))
    return keys


def snapshot_remaining(raw: dict[str, Any]) -> dict[str, Any]:
    """Deep copy used by normalizers to track unconsumed (unknown) fields."""
    return copy.deepcopy(raw)
