"""Parse and validate model output against the versioned InvestigationResult schema (FR-010)."""

from __future__ import annotations

import json
import re

from pydantic import ValidationError

from triagepilot_schemas import SCHEMA_VERSION, InvestigationResult

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)


class OutputInvalid(ValueError):
    pass


def extract_json(text: str) -> object:
    s = _FENCE.sub("", text.strip())
    start = s.find("{")
    if start < 0:
        raise OutputInvalid("no JSON object found")
    try:
        obj, _ = json.JSONDecoder().raw_decode(s[start:])
    except json.JSONDecodeError as e:
        raise OutputInvalid(f"invalid JSON: {e.msg} at {e.pos}") from e
    return obj


def parse_result(text: str) -> InvestigationResult:
    obj = extract_json(text)
    if not isinstance(obj, dict):
        raise OutputInvalid("top-level JSON must be an object")
    obj = dict(obj)
    obj.pop("verifier", None)  # the verifier is ours; a model-supplied report is never trusted
    if obj.get("schema_version", SCHEMA_VERSION) != SCHEMA_VERSION:
        raise OutputInvalid(f"unsupported schema_version {obj.get('schema_version')!r}")
    try:
        return InvestigationResult.model_validate(obj)
    except ValidationError as e:
        msg = "; ".join(f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()[:5])
        raise OutputInvalid(msg) from e
