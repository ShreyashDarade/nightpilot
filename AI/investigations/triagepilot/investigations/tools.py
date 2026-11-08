"""Tool catalog with typed, validated arguments. The planner may only ever pick from here (spec 6.2)."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from triagepilot_schemas import Evidence
from triagepilot_schemas.protocols import EvidenceTools

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class ToolArgError(ValueError):
    pass


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class GetAlertEventsArgs(_Args):
    alert_id: str = Field(min_length=1, max_length=128)


# An entity name is an identifier (host, user, process, cloud resource), never a sentence. Evidence text is untrusted, so a planner that copies a
# log message into a tool argument must be refused: the value would be sent to the tool (and, for intel, possibly to an external service).
_IDENT_RE = re.compile(r"^[A-Za-z0-9_.\-@:/\\$ ]{1,128}$")  # letters, digits and the separators real host/user/resource names use (incl. DOMAIN\user)


def _check_identifier(v: str | None) -> str | None:
    if v is None:
        return v
    if not _IDENT_RE.match(v) or v.count(" ") > 2 or "  " in v:
        raise ValueError("not a plausible entity identifier")
    return v


class SearchEventsArgs(_Args):
    entity: str | None = Field(default=None, max_length=256)
    text: str | None = Field(default=None, max_length=256)
    window_minutes: int = Field(default=60, ge=1, le=1440)
    limit: int = Field(default=25, ge=1, le=50)

    @model_validator(mode="after")
    def _need_one(self) -> SearchEventsArgs:
        if not self.entity and not self.text:
            raise ValueError("entity or text required")
        _check_identifier(self.entity)
        return self


class AssetContextArgs(_Args):
    entity_value: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _identifier(self) -> AssetContextArgs:
        _check_identifier(self.entity_value)
        return self


class LookupIntelArgs(_Args):
    indicator: str = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def _is_an_indicator(self) -> LookupIntelArgs:
        from triagepilot.enrichment import infer_indicator_type

        if infer_indicator_type(self.indicator) == "unknown":  # prose, commands and payloads are not indicators
            raise ValueError("not a recognizable indicator (ip, domain, url, hash, CVE or ATT&CK id)")
        return self


class SearchKnowledgeArgs(_Args):
    query: str = Field(min_length=1, max_length=512)
    limit: int = Field(default=6, ge=1, le=8)


class GetEvidenceArgs(_Args):
    evidence_id: str = Field(min_length=1, max_length=128)


CATALOG: dict[str, tuple[type[_Args], str]] = {
    "get_alert_events": (GetAlertEventsArgs, "Fetch the events of the alert under investigation."),
    "search_events": (SearchEventsArgs, "Search neighbouring events by entity or text within a time window."),
    "get_asset_context": (AssetContextArgs, "Get asset/identity context for a host or user value."),
    "lookup_intel": (LookupIntelArgs, "Look up an indicator (ip, domain, url, hash, CVE, ATT&CK id) in threat intel."),
    "search_knowledge": (SearchKnowledgeArgs, "Search runbooks and approved prior cases."),
    "get_evidence": (GetEvidenceArgs, "Re-read an evidence record already in this run."),
}

# Planner-selectable tools. get_alert_events is fixed by code; get_evidence adds nothing the run doesn't have.
PLANNABLE = ("search_events", "get_asset_context", "lookup_intel", "search_knowledge")

# Argument fields that carry an entity/indicator the code requires to be grounded in the run's evidence.
GROUNDED_FIELDS = {
    "search_events": ("entity",),
    "get_asset_context": ("entity_value",),
    "lookup_intel": ("indicator",),
}


def validate_args(tool: str, raw: Any) -> _Args:
    if tool not in CATALOG:
        raise ToolArgError(f"unknown tool {tool!r}")
    if not isinstance(raw, dict):
        raise ToolArgError("arguments must be an object")
    clean = {k: (_CTRL.sub(" ", v) if isinstance(v, str) else v) for k, v in raw.items()}
    try:
        return CATALOG[tool][0](**clean)
    except ValidationError as e:
        raise ToolArgError("; ".join(f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()[:3])) from e


def invoke(tools: EvidenceTools, tool: str, args: _Args) -> list[Evidence]:
    """Call the backend's tenant-bound, read-only tool. Returns Evidence (never raw records)."""
    a = args.model_dump()
    if tool == "get_alert_events":
        return list(tools.get_alert_events(a["alert_id"]))
    if tool == "search_events":
        return list(tools.search_events(entity=a["entity"], text=a["text"], window_minutes=a["window_minutes"], limit=a["limit"]))
    if tool == "get_asset_context":
        return list(tools.get_asset_context(a["entity_value"]))
    if tool == "lookup_intel":
        return list(tools.lookup_intel(a["indicator"]))
    if tool == "search_knowledge":
        return list(tools.search_knowledge(a["query"], limit=a["limit"]))
    if tool == "get_evidence":
        ev = tools.get_evidence(a["evidence_id"])
        return [ev] if ev is not None else []
    raise ToolArgError(f"unknown tool {tool!r}")
