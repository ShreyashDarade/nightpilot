"""Versioned score policy (spec section 7.1 / 7.2).

Changing weights, thresholds or rules means a NEW policy version; historical scores keep the
version they were computed with.
"""

from __future__ import annotations

from triagepilot_schemas import Priority, ScorePolicy

POLICY_V1_VERSION = "risk-policy-1.0"

# Spec 7.1 starting weights. Weights need not sum to 1: the score divides by the weight actually observed.
V1_WEIGHTS: dict[str, float] = {
    "source_severity": 0.22,
    "asset_criticality": 0.18,
    "exploitability": 0.16,
    "threat_intel_confidence": 0.14,
    "behavioral_anomaly": 0.12,
    "exposure_scope": 0.10,
    "identity_risk": 0.08,
}

V1_THRESHOLDS: dict[Priority, float] = {
    Priority.CRITICAL: 85.0,
    Priority.HIGH: 70.0,
    Priority.MEDIUM: 45.0,
    Priority.LOW: 20.0,
    Priority.INFO: 0.0,
}

# Rule = conjunction of conditions; when all match, priority is raised to at least "min".
# Supported conditions: technique (prefix match, so T1059 covers T1059.001), event_type,
# field + equals, known_exploited, asset_criticality_gte, intel_confidence_gte, privileged_identity.
V1_MIN_PRIORITY_RULES: list[dict] = [
    {"id": "ransomware_technique", "technique": "T1486", "min": "critical"},
    {"id": "inhibit_recovery", "technique": "T1490", "min": "critical"},
    {"id": "ransomware_confirmed", "field": "ransomware_confirmed", "equals": True, "min": "critical"},
    {
        "id": "privileged_account_compromise",
        "field": "privileged_account_compromised",
        "equals": True,
        "min": "critical",
    },
    {
        "id": "kev_on_critical_asset",
        "known_exploited": True,
        "asset_criticality_gte": 80,
        "min": "critical",
    },
    {"id": "credential_dumping", "technique": "T1003", "min": "high"},
    {"id": "log_clearing", "technique": "T1070.001", "min": "high"},
]


def default_policy() -> ScorePolicy:
    return ScorePolicy(
        version=POLICY_V1_VERSION,
        weights=dict(V1_WEIGHTS),
        thresholds=dict(V1_THRESHOLDS),
        min_priority_rules=[dict(r) for r in V1_MIN_PRIORITY_RULES],
    )


DEFAULT_POLICY: ScorePolicy = default_policy()

PRIORITY_ORDER: list[Priority] = [
    Priority.INFO,
    Priority.LOW,
    Priority.MEDIUM,
    Priority.HIGH,
    Priority.CRITICAL,
]


def priority_rank(p: Priority) -> int:
    return PRIORITY_ORDER.index(p)
