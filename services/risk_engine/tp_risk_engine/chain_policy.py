"""Versioned chain-scoring policy. Constants are starting values chosen from kill-chain structure, not fitted to a
labelled set; like the 7.1 weights they need calibration against real incidents. Changing any of them means a new
version (historical incident scores keep theirs)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CHAIN_POLICY_VERSION = "chain-policy-1.0"

# stage -> (rank in the kill chain, bonus points when the stage is observed)
STAGES: dict[str, tuple[int, float]] = {
    "discovery": (1, 4.0),
    "initial_access": (2, 6.0),
    "execution": (3, 6.0),
    "persistence": (3, 6.0),
    "credential_access": (4, 8.0),
    "escape_attempt": (4, 12.0),
    "privilege_escalation": (5, 12.0),
    "lateral_movement": (5, 10.0),
    "defense_evasion": (6, 10.0),
    "collection": (6, 8.0),
    "decoy_access": (6, 12.0),
    "exfiltration": (7, 12.0),
    "impact": (7, 15.0),
}

# Event -> stage. Every matching rule contributes a stage; a rule is a (event-level) rules.py rule plus "stage".
# Technique rules also record which technique matched. ATT&CK IDs are prefix matches (T1059 covers T1059.001).
_TECH_STAGE = [
    ("discovery", ["T1595", "T1046", "T1087", "T1083", "T1082", "T1018", "T1069"]),
    ("initial_access", ["T1566", "T1190", "T1133"]),
    # command-and-control techniques have no stage of their own in the shared taxonomy; they count as execution
    ("execution", ["T1059", "T1204", "T1569", "T1071", "T1105", "T1219", "T1572"]),
    ("persistence", ["T1053", "T1547", "T1136", "T1574"]),
    ("credential_access", ["T1078", "T1110", "T1003", "T1558", "T1552", "T1556"]),
    ("escape_attempt", ["T1611"]),
    ("privilege_escalation", ["T1068", "T1548", "T1098"]),
    ("lateral_movement", ["T1021", "T1550", "T1570", "T1210"]),
    ("defense_evasion", ["T1055", "T1027", "T1218", "T1562", "T1070", "T1564"]),
    ("collection", ["T1530", "T1213", "T1005", "T1074"]),
    ("exfiltration", ["T1041", "T1567", "T1048"]),
    ("impact", ["T1486", "T1490", "T1496", "T1485"]),
]

STAGE_RULES: list[dict[str, Any]] = [
    *[{"technique": t, "stage": stage} for stage, techs in _TECH_STAGE for t in techs],
    {"event_type_in": ["container_escape", "sandbox_escape"], "stage": "escape_attempt"},
    {
        "event_type_in": ["network_conn", "dns_query", "proxy_request"],
        "any_of": [{"field_in": {"src_zone": ["sandbox", "ci", "eval"]}}, {"entity_label_in": ["sandbox", "ci", "eval"]}],
        "unless_any_field": ["egress_allowlisted"],
        "stage": "escape_attempt",
    },
    {"field": "cluster_admin_binding", "equals": True, "unless_any_field": ["authorized_change"], "stage": "privilege_escalation"},
    {"event_type_in": ["audit_log_deleted", "audit_log_gap"], "unless_any_field": ["authorized_change"], "stage": "defense_evasion"},
    {"field": "audit_log_tampered", "equals": True, "unless_any_field": ["authorized_change"], "stage": "defense_evasion"},
    {"event_type": "cross_org_data_access", "stage": "collection"},
    {"any_of": [{"event_type": "decoy_tripped"}, {"field": "decoy_tripped", "equals": True}], "stage": "decoy_access"},
    {"field": "impossible_travel", "equals": True, "stage": "credential_access"},
]

# Shape rules: minimum priority from the structure of the chain, independent of the numeric score.
#   min_stages: distinct stages; requires_any/and_any: at least one stage from each list; stages_all: all present.
#   confirmed_links: Critical shapes need >=1 observed/analyst-confirmed edge so heuristic-only links cannot page.
CHAIN_RULES: list[dict[str, Any]] = [
    {"id": "multi_stage_4", "min_stages": 4, "min": "high"},
    {"id": "multi_stage_5", "min_stages": 5, "min": "critical", "confirmed_links": True},
    {
        "id": "foothold_to_evasion_or_data",
        "min_stages": 4,
        "requires_any": ["privilege_escalation", "lateral_movement", "escape_attempt"],
        "and_any": ["defense_evasion", "collection", "exfiltration", "impact", "decoy_access"],
        "min": "critical",
        "confirmed_links": True,
    },
    {"id": "escape_then_privesc", "stages_all": ["escape_attempt", "privilege_escalation"], "min": "critical", "confirmed_links": True},
]

CHAIN_RULE_KEYS = {"id", "min", "min_stages", "requires_any", "and_any", "stages_all", "confirmed_links"}


@dataclass(frozen=True)
class ChainPolicy:
    version: str = CHAIN_POLICY_VERSION
    stages: dict[str, tuple[int, float]] = field(default_factory=lambda: dict(STAGES))
    stage_rules: list[dict[str, Any]] = field(default_factory=lambda: [dict(r) for r in STAGE_RULES])
    chain_rules: list[dict[str, Any]] = field(default_factory=lambda: [dict(r) for r in CHAIN_RULES])
    anchor_weight: float = 0.6  # share of the strongest member alert's score carried into the incident
    contribution_floor: float = 0.6  # a stage's bonus is scaled by floor + (1-floor) * alert_score/100: lows still count
    progression_per_stage: float = 6.0
    progression_cap: float = 30.0
    link_points: dict[str, tuple[float, float]] = field(  # edge kind -> (points per edge, cap)
        default_factory=lambda: {"observed": (3.0, 12.0), "inferred": (1.0, 4.0), "analyst_confirmed": (4.0, 8.0)}
    )


DEFAULT_CHAIN_POLICY = ChainPolicy()
