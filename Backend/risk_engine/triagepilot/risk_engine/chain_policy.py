"""Versioned chain-scoring policy.

CALIBRATION: every constant here (stage ranks and bonuses, anchor weight, progression and link points, shape-rule
thresholds) is an UNCALIBRATED starting value chosen from kill-chain structure, not fitted to real incidents or to
the synthetic eval set. They need design-partner calibration against historical incidents and false-page rates before
being treated as anything but defaults (same status as the spec 7.1 alert weights).

A policy is plain data (`to_dict` / `chain_policy_from_dict`, JSON-serializable and validated), has a version, and is
immutable once registered, so a tenant can later be given its own chain policy by storing a new version, without code
changes. Changing any constant means a new version; recorded incident scores keep the version they were computed with.

EXEMPTION FLAGS: `exempt_fields` (default `authorized_change`) remove an event from stage mapping. Like
`egress_allowlisted` in the alert rules, such a flag must be computed by the backend from trusted records (a matched
change ticket, an approved allowlist), never copied from source-supplied event content, or an attacker could write it
into a log line to make their own activity look sanctioned.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, get_args

from triagepilot_schemas import ChainStageName, Priority

CHAIN_POLICY_VERSION = "chain-policy-1.0"
CHAIN_POLICY_V1_1_VERSION = "chain-policy-1.1"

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
    exempt_fields: tuple[str, ...] = ("authorized_change",)  # an event with any of these set maps to no stage

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "stages": {k: [r, b] for k, (r, b) in self.stages.items()},
            "stage_rules": [dict(r) for r in self.stage_rules],
            "chain_rules": [dict(r) for r in self.chain_rules],
            "anchor_weight": self.anchor_weight,
            "contribution_floor": self.contribution_floor,
            "progression_per_stage": self.progression_per_stage,
            "progression_cap": self.progression_cap,
            "link_points": {k: [p, c] for k, (p, c) in self.link_points.items()},
            "exempt_fields": list(self.exempt_fields),
        }


DEFAULT_CHAIN_POLICY = ChainPolicy()


_STAGE_NAMES = set(get_args(ChainStageName))
_STAGE_RULE_KEYS = {
    "stage", "technique", "event_type", "event_type_in", "field", "equals", "field_in",
    "entity_label", "entity_label_in", "unless_any_field", "any_of",
}


def chain_policy_from_dict(data: dict[str, Any]) -> ChainPolicy:
    """Build a ChainPolicy from stored data (e.g. a tenant's policy). Raises ValueError listing every problem."""
    from .rules import validate_rule

    defaults = ChainPolicy()
    known = {
        "version", "stages", "stage_rules", "chain_rules", "anchor_weight", "contribution_floor",
        "progression_per_stage", "progression_cap", "link_points", "exempt_fields",
    }
    problems = [f"unknown key {k!r}" for k in data if k not in known]
    if not isinstance(data.get("version"), str) or not data.get("version"):
        problems.append("version is required")

    raw_stages = data.get("stages") or {k: list(v) for k, v in defaults.stages.items()}
    stages = {k: (int(v[0]), float(v[1])) for k, v in raw_stages.items()}
    for name, (rank, bonus) in stages.items():
        if name not in _STAGE_NAMES:
            problems.append(f"unknown stage {name!r}")
        if rank < 1 or bonus < 0:
            problems.append(f"stage {name!r}: rank must be >= 1 and bonus >= 0")

    stage_rules = [dict(r) for r in (data["stage_rules"] if data.get("stage_rules") is not None else defaults.stage_rules)]
    for i, r in enumerate(stage_rules):
        if r.get("stage") not in stages:
            problems.append(f"stage_rules[{i}]: stage {r.get('stage')!r} is not a configured stage")
        extra = set(r) - _STAGE_RULE_KEYS
        if extra:
            problems.append(f"stage_rules[{i}]: unknown keys {sorted(extra)}")
        else:
            body = {k: v for k, v in r.items() if k != "stage"}
            problems += [f"stage_rules[{i}]: {p}" for p in validate_rule({**body, "min": "low"})]

    chain_rules = [dict(r) for r in (data["chain_rules"] if data.get("chain_rules") is not None else defaults.chain_rules)]
    for i, r in enumerate(chain_rules):
        if set(r) - CHAIN_RULE_KEYS:
            problems.append(f"chain_rules[{i}]: unknown keys {sorted(set(r) - CHAIN_RULE_KEYS)}")
        try:
            Priority(r.get("min"))
        except ValueError:
            problems.append(f"chain_rules[{i}]: invalid min {r.get('min')!r}")
        for key in ("requires_any", "and_any", "stages_all"):
            bad = [x for x in r.get(key, []) if x not in stages]
            if bad:
                problems.append(f"chain_rules[{i}]: {key} references unknown stages {bad}")

    raw_links = data.get("link_points") or {k: list(v) for k, v in defaults.link_points.items()}
    link_points = {k: (float(v[0]), float(v[1])) for k, v in raw_links.items()}
    scalars = {k: float(data[k]) for k in ("anchor_weight", "contribution_floor", "progression_per_stage", "progression_cap") if k in data}
    if not 0 <= scalars.get("contribution_floor", defaults.contribution_floor) <= 1:
        problems.append("contribution_floor must be within 0..1")
    if problems:
        raise ValueError("invalid chain policy: " + "; ".join(problems))
    return ChainPolicy(
        version=data["version"], stages=stages, stage_rules=stage_rules, chain_rules=chain_rules, link_points=link_points,
        exempt_fields=tuple(data.get("exempt_fields", defaults.exempt_fields)), **scalars,
    )


CHAIN_POLICIES: dict[str, ChainPolicy] = {CHAIN_POLICY_VERSION: DEFAULT_CHAIN_POLICY}


def register_chain_policy(policy: ChainPolicy) -> None:
    """Make a (tenant) policy retrievable by version. Versions are immutable: re-registering different content fails."""
    existing = CHAIN_POLICIES.get(policy.version)
    if existing is not None and existing.to_dict() != policy.to_dict():
        raise ValueError(f"chain policy version {policy.version!r} already registered with different content")
    CHAIN_POLICIES[policy.version] = policy


def chain_policy_v1_1() -> ChainPolicy:
    """1.0 with ATT&CK as the loaded release defines it (NOT the default until adopted; 1.0 is untouched so recorded incident scores reproduce).

    Two things change, both derived from the release through triagepilot.enrichment.resolve() (no copied table):
      * ids: every technique rule whose id the release revoked gets a twin rule on the replacement id, so `T1562` (revoked, now `T1685`) keeps mapping for sensors that already emit the new
        ids. A twin is a separate rule on purpose: a technique rule records WHICH technique matched, and that stays true.
      * stage: the release split the "defense evasion" tactic into "stealth" and "defense impairment" (ChainStageName carries both beside the readable legacy name). Each rule that 1.0
        sent to defense_evasion goes to the stage(s) that the technique's current tactics name; the audit-log rules (event types, no technique) are log clearing, which the release places by T1070.001's
        current tactic. Both new stages keep the old stage's rank and bonus. Consequence, stated: a chain that held one defense_evasion stage can now hold two distinct stages (stealth and defense_impairment),
        so min_stages shapes can fire on it. An unknown/deprecated id in the policy raises instead of being silently dropped.
    """
    from triagepilot.enrichment import resolve

    from .attack_ids import aliases

    legacy = "defense_evasion"
    new_stages = ("stealth", "defense_impairment")

    def stages_for(technique: str) -> list[str]:
        found = [t.replace("-", "_") for t in resolve(technique).tactics if t.replace("-", "_") in new_stages]
        if not found:
            raise ValueError(f"{technique} is a defense_evasion rule in chain-policy-1.0 but the loaded ATT&CK release gives it no stealth or defense-impairment tactic")
        return found

    rules: list[dict[str, Any]] = []
    for r in DEFAULT_CHAIN_POLICY.stage_rules:
        if r.get("stage") != legacy:
            rules.append(dict(r))
            if "technique" in r:
                rules.extend({**r, "technique": alias} for alias in aliases(r["technique"])[1:])
            continue
        if "technique" in r:
            for alias in aliases(r["technique"]):
                rules.extend({**r, "technique": alias, "stage": st} for st in stages_for(alias))
        else:  # audit_log_deleted / audit_log_tampered: log clearing
            rules.extend({**r, "stage": st} for st in stages_for("T1070.001"))
    base = DEFAULT_CHAIN_POLICY
    rank, bonus = base.stages[legacy]
    stages = {k: v for k, v in base.stages.items() if k != legacy} | {st: (rank, bonus) for st in new_stages}
    chain_rules = []
    for cr in base.chain_rules:
        cr = dict(cr)
        for key in ("requires_any", "and_any", "stages_all"):
            if legacy in cr.get(key, []):
                cr[key] = [x for x in cr[key] if x != legacy] + (list(new_stages) if key != "stages_all" else [])
        chain_rules.append(cr)
    return ChainPolicy(version=CHAIN_POLICY_V1_1_VERSION, stages=stages, stage_rules=rules, chain_rules=chain_rules, anchor_weight=base.anchor_weight,
                       contribution_floor=base.contribution_floor, progression_per_stage=base.progression_per_stage, progression_cap=base.progression_cap,
                       link_points=dict(base.link_points), exempt_fields=base.exempt_fields)


def get_chain_policy(version: str) -> ChainPolicy:
    """The exact policy a recorded incident score was computed with."""
    if version == CHAIN_POLICY_V1_1_VERSION and version not in CHAIN_POLICIES:
        register_chain_policy(chain_policy_v1_1())  # built on first use: it needs the ATT&CK release, which is not loaded at import
    return CHAIN_POLICIES[version]
