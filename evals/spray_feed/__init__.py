"""`spray-feed-v1`: failed-authentication bursts shaped like a real feed (one event per failure), with labels written before risk-policy-1.5 existed.

Runtime surface is INPUT-ONLY: `load_scenarios()` regenerates the worker-visible inputs deterministically (`generate.py`, no labels in it). Labels, the dev/test split and the input
digests live in evals/answers/spray-feed-v1.json (written by `build.py`, read by the scoring phase only). `labels.py` and `build.py` are build-time only.
"""

from __future__ import annotations

from evals.scenarios import Scenario

DATASET = "spray-feed-v1"


def load_scenarios() -> list[Scenario]:
    from evals.spray_feed.generate import build_scenarios

    return build_scenarios()
