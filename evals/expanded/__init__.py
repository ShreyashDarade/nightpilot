"""The expanded evaluation set (`expanded-v2`): >=150 labelled scenarios across Wazuh, Elastic, Kubernetes audit, cloud, proxy and identity.

This package's runtime surface is INPUT-ONLY: `load_scenarios()` reads the worker-visible inputs. Labels live in evals/answers/ and are
read only by the scoring phase (`evals.expanded.evaluate.grade`). The authoring modules (`common`, `defs_*`, `build`) are build-time only.
"""

from __future__ import annotations

import json
from pathlib import Path

from triagepilot_schemas import Entity, NormalizedEvent

from evals.scenarios import Scenario

DATASET = "expanded-v2"
SCENARIOS_PATH = Path(__file__).resolve().parents[1] / "data" / "expanded-v2.scenarios.json"


def load_scenarios() -> list[Scenario]:
    doc = json.loads(SCENARIOS_PATH.read_text("utf-8"))
    return [
        Scenario(
            id=s["id"], description=s["description"], events=[NormalizedEvent.model_validate(x) for x in s["events"]],
            assets=[Entity.model_validate(a) for a in s["assets"]], neighbors=[NormalizedEvent.model_validate(x) for x in s["neighbors"]],
            intel_indicators=list(s["intel_indicators"]),
        )
        for s in doc["scenarios"]
    ]
