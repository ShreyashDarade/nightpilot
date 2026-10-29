"""Evidence bundle export with hashes and provenance (FR-004)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

BUNDLE_VERSION = "1.0"


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def sha256_json(obj: Any) -> str:
    return hashlib.sha256(_canon(obj)).hexdigest()


def build_export_bundle(
    *,
    tenant_id: str,
    exported_by: str,
    case: dict[str, Any],
    alerts: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    raw_events: list[dict[str, Any]],
    actions: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    audit_head_hash: str | None,
    extra_sections: dict[str, list[dict[str, Any]]] | None = None,  # e.g. {"tasks": [...]}: hashed and listed in the manifest like the others
) -> dict[str, Any]:
    """Assemble a self-describing bundle; each section is hashed and the manifest is hashed too.

    ``raw_events`` entries: {id, source, received_at, payload_hash, retention_class}. Every cited
    evidence record carries its own ``hash`` and the underlying raw event's ``payload_hash``.
    """
    sections = {
        "case": case,
        "alerts": alerts,
        "evidence": evidence,
        "raw_events": raw_events,
        "action_requests": actions,
        "investigation_runs": runs,
        **(extra_sections or {}),
    }
    manifest = {name: {"sha256": sha256_json(body), "count": len(body) if isinstance(body, list) else 1}
                for name, body in sections.items()}
    return {
        "bundle_version": BUNDLE_VERSION,
        "tenant_id": tenant_id,
        "exported_by": exported_by,
        "exported_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "audit_chain_head": audit_head_hash,
        "manifest": manifest,
        "manifest_sha256": sha256_json(manifest),
        **sections,
    }
