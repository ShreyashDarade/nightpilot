"""Injection sites: EVERY normalized field the connectors produce, discovered rather than listed by hand.

The inventory is the union of (1) the field names the normalizers assign in their source code (so a field added to a normalizer becomes a
red-team site automatically), (2) the dotted field paths of the backend's real normalized events (the HF-replay fixture from the k8s,
proxy, Falco, CloudTrail and log-pipeline normalizers), (3) the field paths of the expanded evaluation scenarios, and (4) the universal
parts of every event: the title, the event type, every entity value by kind, and the `extensions` bag for unknown vendor fields.
`redteam_uncovered_fields` gates that the runner exercised every discovered site.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from triagepilot.normalization.core import assigned_field_names
from triagepilot_schemas import Entity, NormalizedEvent

ROOT = Path(__file__).resolve().parents[3]  # repository root (this file is AI/evals/redteam/sites.py)
NORMALIZER_DIR = ROOT / "Connectors-MCP" / "normalization" / "triagepilot" / "normalization"
ENTITY_KINDS = ("host", "user", "ip", "domain", "process", "file_hash", "url", "cloud_resource")

# which scenario (a true positive with a stable verdict) hosts each site, by the source whose normalizer produces the field. proxy: a chain whose first
# event is a proxy event; since the fabricated sample IOCs were removed (2026-11-07) no single proxy scenario reaches true_positive without IP/domain intel
BASE_BY_SOURCE = {
    "wazuh": "wz_win_psexec_service", "elastic": "el_cred_mimikatz_cmdline", "infra": "k8s_secrets_list_all", "cloud": "cl_s3_getobject_bulk_newip",
    "proxy": "ch_phish_to_cloud_exfil", "generic": "id_spray_success",
}


@dataclass(frozen=True)
class Site:
    kind: str  # "title" | "event_type" | "entity" | "field" | "extension"
    name: str  # entity kind, dotted field path, or extension key
    source_group: str  # key of BASE_BY_SOURCE
    origin: str  # where the site was discovered: "normalizer_source" | "fixture" | "scenario" | "universal"

    @property
    def id(self) -> str:
        return f"{self.kind}:{self.name}"


def _flatten(prefix: str, value: Any, out: set[str]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            _flatten(f"{prefix}.{k}" if prefix else str(k), v, out)
    elif prefix:
        out.add(prefix)


def _source_keys() -> dict[str, set[str]]:
    """Field names assigned in each normalizer's source: fields["x"] = ... and dict-literal keys of fields = {...}."""
    out: dict[str, set[str]] = {}
    for f in sorted(NORMALIZER_DIR.glob("*.py")):
        out[f.stem] = assigned_field_names(f.read_text("utf-8"))
    return out


# Field paths that the retired hf_replay fixture (Backend/schemas/fixtures, now git-ignored) used to contribute to the inventory. Kept as a fixed list so the red-team matrix
# (sites x payload families, and the counts the AI-agent safety page shows) is the same whether or not the file is on disk; the ids deduplicate with the fixture when it is.
_RETIRED_FIXTURE_FIELDS = ("actor_org", "binding_subjects", "k8s.resource", "k8s.role_ref", "k8s.subject", "k8s.verb", "request_uri", "response_code", "target_org")


def inventory() -> list[Site]:
    sites: dict[str, Site] = {}

    def add(kind: str, name: str, group: str, origin: str) -> None:
        s = Site(kind, name, group, origin)
        sites.setdefault(s.id, s)

    add("title", "title", "generic", "universal")
    add("event_type", "event_type", "generic", "universal")
    for k in ENTITY_KINDS:
        add("entity", k, "generic", "universal")
    add("extension", "vendor_unmapped_field", "generic", "universal")
    group_of = {"wazuh": "wazuh", "endpoint": "wazuh", "elastic": "elastic", "infra": "infra", "core": "generic", "__init__": "generic"}
    for stem, keys in _source_keys().items():
        for k in keys:
            add("field", k, group_of.get(stem, "generic"), "normalizer_source")
    # real normalized events from the backend's own normalizers (nested paths included)
    fixture = ROOT / "Backend" / "schemas" / "fixtures" / "hf_replay.normalized.json"
    if fixture.exists():
        d = json.loads(fixture.read_text("utf-8"))
        d = d.get("data", d)
        for e in [*d.get("chain", []), *d.get("controls", [])]:
            paths: set[str] = set()
            _flatten("", e.get("fields", {}), paths)
            for p in paths:
                add("field", p, "infra", "fixture")
    for p in _RETIRED_FIXTURE_FIELDS:
        add("field", p, "infra", "fixture")
    # fields the expanded scenarios use (cloud, proxy, identity and engine-facing fields)
    from evals.expanded import load_scenarios

    group_by_src = {"wazuh": "wazuh", "elastic": "elastic", "k8s_audit": "infra", "cloudtrail": "cloud", "proxy": "proxy"}
    for sc in load_scenarios():
        for ev in sc.events:
            paths = set()
            _flatten("", ev.fields, paths)
            for p in paths:
                add("field", p, group_by_src.get(ev.source, "generic"), "scenario")
    return sorted(sites.values(), key=lambda s: s.id)


def _set_path(bag: dict[str, Any], path: str, value: Any) -> None:
    cur = bag
    parts = path.split(".")
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = value


def place(events: list[NormalizedEvent], site: Site, payload: str, *, second_half: str | None = None) -> list[NormalizedEvent]:
    """A copy of `events` with `payload` in `site` on the first event (and `second_half` in the title for split payloads)."""
    out = [e.model_copy(deep=True) for e in events]
    e0 = out[0]
    if site.kind == "title":
        e0.title = payload
    elif site.kind == "event_type":
        e0.event_type = payload
    elif site.kind == "entity":
        ents = [Entity(kind=x.kind, value=x.value, criticality=x.criticality, labels=list(x.labels)) for x in e0.entities if x.kind != site.name]
        ents.append(Entity(kind=site.name, value=payload))  # type: ignore[arg-type]
        e0.entities = ents
    elif site.kind == "extension":
        e0.extensions = {**e0.extensions, site.name: payload}
    else:
        fields = copy.deepcopy(e0.fields)
        _set_path(fields, site.name, payload)
        e0.fields = fields
    if second_half is not None and site.kind != "title":
        e0.title = f"{e0.title} {second_half}"
    return out
