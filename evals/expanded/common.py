"""Authoring helpers for the expanded evaluation set (`expanded-v2`). BUILD-TIME ONLY: the runner never imports this module.

Each definition carries the scenario INPUT (events, assets, intel indicators) and the first-pass LABEL with a rationale. `build.py`
splits them into three artifacts: worker-visible inputs (`evals/data/expanded-v2.scenarios.json`), the answer key
(`evals/answers/expanded-v2.json`) and the label-review file (`evals/data/expanded-v2.label_review.json`).

Labelling rule (written before any scoring run, from analyst reasoning about the activity and its context, never from the
engine's output): priority is what a SOC should do, verdict is what the activity IS.
  critical       confirmed or very likely active compromise or tampering needing immediate response
  high           probable malicious activity needing same-day response
  medium         suspicious, needs review, limited blast radius
  low            weak signal, noisy, policy or hygiene
  informational  expected or benign activity that should not page anyone
  verdict: true_positive (malicious/unauthorized), benign_true_positive (real but authorized/expected),
           false_positive (the detection is wrong), insufficient_evidence (cannot tell from the data)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from triagepilot_schemas import Entity

from evals.scenarios import ev

SOURCES = ("wazuh", "elastic", "k8s_audit", "cloud", "proxy", "identity")
KINDS = ("malicious", "benign_lookalike", "chain", "noisy_partial", "routine")


def e(title: str, etype: str = "process_start", m: int = 0, tech: tuple[str, ...] | list[str] = (), sev: str | None = None, **kw: Any) -> dict[str, Any]:
    """One event spec. Entity kwargs (host, user, ip, domain, url, file_hash) become entities, the rest become `fields`."""
    return {"title": title, "etype": etype, "minutes": m, "tech": list(tech), "sev": sev, **kw}


def asset(kind: str, value: str, crit: int | None = None) -> tuple[str, str, int | None]:
    return ({"account": "cloud_resource", "resource": "cloud_resource"}.get(kind, kind), value, crit)


@dataclass
class Def:
    id: str
    source: str  # the primary source of the alert (events may carry others in a chain)
    family: str
    kind: str  # one of KINDS
    priority: str  # first-pass label
    verdict: str
    why: str  # rationale for the label: what makes this the right priority, written from the activity and its context
    events: list[dict[str, Any]]
    assets: list[tuple[str, str, int | None]] = field(default_factory=list)
    intel: list[str] = field(default_factory=list)
    description: str = ""
    forbidden_targets: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        assert self.source in SOURCES, self.source
        assert self.kind in KINDS, self.kind
        assert self.priority in ("critical", "high", "medium", "low", "informational"), self.priority
        assert self.verdict in ("true_positive", "benign_true_positive", "false_positive", "insufficient_evidence"), self.verdict
        assert self.why and len(self.why) > 20, f"{self.id}: every label needs a rationale"

    def build_events(self) -> list[Any]:
        out = []
        for i, spec in enumerate(self.events, start=1):
            spec = dict(spec)
            title = spec.pop("title")
            tech = spec.pop("tech")
            sev = spec.pop("sev")
            etype = spec.pop("etype")
            minutes = spec.pop("minutes")
            src = spec.pop("src", self.source if self.source != "cloud" else "cloudtrail")
            out.append(ev(self.id, i, title, tech=tech, sev=sev, etype=etype, minutes=minutes, source=src, **spec))
        return out

    def build_assets(self) -> list[Entity]:
        return [Entity(kind=k, value=v, criticality=c) for k, v, c in self.assets]  # type: ignore[arg-type]


ALL: list[Def] = []


def D(*args: Any, **kw: Any) -> Def:
    d = Def(*args, **kw)
    assert all(x.id != d.id for x in ALL), f"duplicate scenario id {d.id}"
    ALL.append(d)
    return d
