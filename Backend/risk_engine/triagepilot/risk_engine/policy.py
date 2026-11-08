"""Versioned score policy (spec section 7.1 / 7.2).

Changing weights, thresholds or rules means a NEW policy version; historical scores keep the
version they were computed with.
"""

from __future__ import annotations

from triagepilot_schemas import Priority, ScorePolicy

POLICY_V1_VERSION = "risk-policy-1.0"
POLICY_V1_1_VERSION = "risk-policy-1.1"
POLICY_V1_2_VERSION = "risk-policy-1.2"
POLICY_V1_3_VERSION = "risk-policy-1.3"
POLICY_V1_4_VERSION = "risk-policy-1.4"
POLICY_V1_5_VERSION = "risk-policy-1.5"
POLICY_V1_6_VERSION = "risk-policy-1.6"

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
# Event-level conditions must all hold on the SAME event: technique (prefix match, so T1059 covers T1059.001),
# event_type, event_type_in, field + equals, field_in {field: [values]}, entity_label, entity_label_in,
# unless_any_field [fields] (exemption: the rule does not fire on an event where any of these is set), and
# any_of [sub-rules of event-level conditions] (OR). Alert-level conditions: known_exploited,
# asset_criticality_gte, intel_confidence_gte, privileged_identity. Unknown keys make a rule invalid (never fires).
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

# Phase 1.5 forced-Critical rules (docs/design/AGENTIC_THREATS.md). Field names are the shared convention with the
# backend's normalizers: src_zone, egress_allowlisted, cluster_admin_binding, k8s.{verb,role_ref}, audit_log_tampered,
# authorized_change, decoy_tripped, entity labels sandbox/ci/eval/decoy.
V1_1_EXTRA_RULES: list[dict] = [
    {
        "id": "k8s_cluster_admin_binding",
        "any_of": [
            {"field": "cluster_admin_binding", "equals": True},
            {"field": "k8s.role_ref", "equals": "cluster-admin", "field_in": {"k8s.verb": ["create", "update", "patch"]}},
        ],
        "unless_any_field": ["authorized_change"],
        "min": "critical",
    },
    {
        "id": "audit_log_tamper",
        "any_of": [
            {"event_type_in": ["audit_log_deleted", "audit_log_gap"]},
            {"field": "audit_log_tampered", "equals": True},
        ],
        "unless_any_field": ["authorized_change"],
        "min": "critical",
    },
    {
        "id": "decoy_touched",
        "any_of": [
            {"event_type": "decoy_tripped"},
            {"field": "decoy_tripped", "equals": True},
            {"entity_label": "decoy"},
        ],
        "min": "critical",
    },
    {
        "id": "sandbox_egress",
        "event_type_in": ["network_conn", "dns_query", "proxy_request"],
        "any_of": [
            {"field_in": {"src_zone": ["sandbox", "ci", "eval"]}},
            {"entity_label_in": ["sandbox", "ci", "eval"]},
        ],
        "unless_any_field": ["egress_allowlisted"],
        "min": "critical",
    },
]

# Phase 1.5 part 2: a registered non-human identity acting outside its declared scope (triagepilot.risk_engine.agent_scope).
# The field is computed by the backend from detect_out_of_scope(); privilege/audit/cross-org violations are Critical via
# the forced rules above, everything else is at least High.
V1_2_EXTRA_RULES: list[dict] = [
    {"id": "agent_out_of_scope", "field": "agent_out_of_scope", "equals": True, "min": "high"},
]


def policy_v1_0() -> ScorePolicy:
    """Frozen: the policy scores were computed with at M1. Never edit; add a new version instead."""
    return ScorePolicy(
        version=POLICY_V1_VERSION,
        weights=dict(V1_WEIGHTS),
        thresholds=dict(V1_THRESHOLDS),
        min_priority_rules=[dict(r) for r in V1_MIN_PRIORITY_RULES],
    )


def policy_v1_1() -> ScorePolicy:
    """Same weights and thresholds as 1.0; adds the forced-Critical rules."""
    return ScorePolicy(
        version=POLICY_V1_1_VERSION,
        weights=dict(V1_WEIGHTS),
        thresholds=dict(V1_THRESHOLDS),
        min_priority_rules=[*[dict(r) for r in V1_MIN_PRIORITY_RULES], *[dict(r) for r in V1_1_EXTRA_RULES]],
    )


def policy_v1_2() -> ScorePolicy:
    """1.1 plus the out-of-scope-agent rule. Same weights and thresholds."""
    p = policy_v1_1()
    return ScorePolicy(
        version=POLICY_V1_2_VERSION, weights=p.weights, thresholds=p.thresholds,
        min_priority_rules=[*p.min_priority_rules, *[dict(r) for r in V1_2_EXTRA_RULES]],
    )


# risk-policy-1.3 (the DEFAULT since 2026-10-28, adopted by the supervisor; 1.0-1.2 stay frozen and retrievable): calibrated on the DEV split of the expanded-v2 set only; evaluated once on the held-out test split.
# See evals/reports/calibration_expanded-v2.json for the sweep, the selection rule and before/after with confidence intervals.
#   * thresholds: High 70 -> 57.5. Chosen by the rule "maximise the High class F1 on dev, ties to the higher threshold".
#     Analyst-High single-stage alerts cluster at 53-69 under 1.2, so most were Medium (High recall 0.49 on the whole set).
#   * dcsync: a directory-replication (DCSync) event is domain compromise, so at least Critical (T1003 alone only forces High).
V1_3_HIGH_THRESHOLD = 57.5
V1_3_EXTRA_RULES: list[dict] = [
    {"id": "dcsync_domain_compromise", "technique": "T1003.006", "min": "critical"},
]


def policy_v1_3() -> ScorePolicy:
    """1.2 with the calibrated High threshold and the DCSync rule. Weights and the other thresholds are unchanged."""
    p = policy_v1_2()
    th = dict(p.thresholds)
    th[Priority.HIGH] = V1_3_HIGH_THRESHOLD
    return ScorePolicy(
        version=POLICY_V1_3_VERSION, weights=p.weights, thresholds=th,
        min_priority_rules=[*p.min_priority_rules, *[dict(r) for r in V1_3_EXTRA_RULES]],
    )


# risk-policy-1.4 (the DEFAULT since 2026-10-29, adopted by the supervisor as "1.4a"; 1.0-1.3 stay frozen and retrievable). Everything in it was pre-registered and is test-clean:
# see evals/expanded/calibrate14.py for the procedure, the dev-only tuning of the completeness guard and the single test evaluation.
#   * completeness guard (ScorePolicy.high_requires_completeness = 0.3): a High/Critical that comes only from the score on too little observed input is capped at Medium
#     and routed to a human. Forced rules still apply. The value was selected on the DEV split.
#   * dampening (ScorePolicy.dampening_rules): a structured CAP at Medium, never a suppression and never applied to Critical, for (a) an alert whose events ALL carry a
#     well-formed change-ticket id and (b) LSASS access by a signed process of an allow-listed security vendor. Both are skipped on a known-exploited vulnerability or a
#     known-malicious intel match, and both route the alert to a human. Conditions are structured fields only, never text.
#     KNOWN LIMIT (accepted by the supervisor): the ticket id is only checked for FORMAT, not looked up in a change system, so a field an attacker controls could carry
#     one. The mitigation is that the alert still lands at Medium (never lower), is routed to the human-review queue and is never silent.
#   * one forced rule, aws_root_console_login_no_mfa, motivated by the DEV scenario cl_root_login_no_mfa.
# The two rules motivated by held-out TEST misses are NOT in the default: they ship as the opt-in rule pack below.
V1_4_COMPLETENESS_GUARD: float | None = 0.3  # selected on the DEV split only (ties to the lowest of 0.3-0.6); evals/expanded/calibrate14.py
V1_4_VENDOR_PROCESSES = ["MsMpEng.exe", "MsSense.exe", "CSFalconService.exe", "SentinelAgent.exe", "elastic-endpoint.exe"]
V1_4_EXTRA_RULES: list[dict] = [
    {   # motivated by DEV scenario cl_root_login_no_mfa: the AWS root account bypasses every IAM control, and without MFA a stolen password is a full takeover
        "id": "aws_root_console_login_no_mfa", "event_type": "auth_success",
        "field_in": {"event_source": ["signin.amazonaws.com"], "mfa_enabled": [False]},
        # root is the structured CloudTrail principal type (fields.principal_type == "Root", emitted by the CloudTrail normalizer). A username fallback ("root") applies
        # ONLY to sensors that do not emit principal_type: when the field is present it decides. Only the fallback branch is exercised by the evaluation data.
        "any_of": [{"field_in_ci": {"principal_type": ["Root"]}}, {"entity_in": {"user": ["root"]}, "unless_any_field": ["principal_type"]}],
        "unless_any_field": ["authorized_change"], "min": "critical",
    },
]
V1_4_DAMPENING_RULES: list[dict] = [
    {"id": "authorized_change", "when": {"all_events": {"field_ticket_id": "change_ticket"}}, "unless": {"known_exploited": True, "intel_confidence_gte": 0.5}, "max_priority": "medium"},
    {"id": "signed_vendor_lsass_access", "when": {"all_events": {"technique": "T1003.001", "field": "binary_signed", "equals": True, "field_in_ci": {"process_name": V1_4_VENDOR_PROCESSES}}},
     "unless": {"known_exploited": True, "intel_confidence_gte": 0.5}, "max_priority": "medium"},
]

# OPT-IN rule packs: extra forced rules a tenant can enable on top of a base policy. NOT part of any default.
CANDIDATE_CRITICAL_PACK = "candidate-critical-rules-2026-10"
RULE_PACKS: dict[str, dict] = {
    CANDIDATE_CRITICAL_PACK: {
        "status": "candidate: NOT yet validated on held-out data",
        "why": ("Both rules were written after the held-out test misses of risk-policy-1.3 were known (wz_fim_webshell, ch_web_to_db, ch_k8s_to_cloud), and neither fires on any dev "
                "scenario, so there is no clean evidence for them. On the test split they lift Critical recall from 0.70 to 1.00, which is NOT held-out evidence. They are justified only by "
                "security reasoning, so a tenant that wants them must opt in knowingly. Report: evals/reports/calibration_policy-1.4.json."),
        "rules": [
            {   # a web shell is attacker code execution on a server
                "id": "webshell_on_server", "technique": "T1505.003", "unless_any_field": ["authorized_change"], "min": "critical",
            },
            {   # secrets read inside the cluster, then cloud valid-account use, from a known-malicious address
                "id": "k8s_secret_theft_to_cloud", "all_of": [{"technique": "T1552.007"}, {"technique": "T1078.004"}], "intel_confidence_gte": 0.7, "min": "critical",
            },
        ],
    },
}


def with_rule_pack(policy: ScorePolicy, pack_id: str) -> ScorePolicy:
    """`policy` plus an opt-in rule pack, as a distinct recorded version (`<version>+<pack>`) so scores computed with it reproduce. Raises KeyError for an unknown pack."""
    pack = RULE_PACKS[pack_id]
    have = {r.get("id") for r in policy.min_priority_rules}
    extra = [dict(r) for r in pack["rules"] if r["id"] not in have]
    return policy.model_copy(update={"version": f"{policy.version}+{pack_id}", "min_priority_rules": [*policy.min_priority_rules, *extra]}, deep=True)


def policy_v1_4(*, guard: float | None = V1_4_COMPLETENESS_GUARD, rules: list[dict] | None = None, dampening: list[dict] | None = None) -> ScorePolicy:
    """1.3 plus the completeness guard, the dampening rules and the new forced rules. The keyword arguments exist for the calibration sweep and variants."""
    p = policy_v1_3()
    return ScorePolicy(
        version=POLICY_V1_4_VERSION, weights=p.weights, thresholds=p.thresholds,
        min_priority_rules=[*p.min_priority_rules, *[dict(r) for r in (V1_4_EXTRA_RULES if rules is None else rules)]],
        high_requires_completeness=guard,
        dampening_rules=[dict(r) for r in (V1_4_DAMPENING_RULES if dampening is None else dampening)],
    )


# risk-policy-1.5 (NOT the default until the supervisor adopts it; 1.4 stays frozen so every stored score reproduces): the ATT&CK v20 matrix revoked ids the rules key on.
#   * every rule technique that the loaded ATT&CK release revoked also matches its replacement (derived through triagepilot.enrichment.resolve(), no copied table): log_clearing keys on
#     T1070.001, which the release revoked in favour of T1685.005, so 1.4 silently stops forcing High for sensors that already emit the new id.
#   * a technique an alert carries that the release reports as unknown or deprecated is listed in `missing_inputs` and `reason_codes` (`unresolved_technique:<id>:<status>`); it never scores silently.
# Weights, thresholds, guard and dampening are exactly 1.4's, so any score difference between 1.4 and 1.5 comes from the technique ids and nothing else.
def policy_v1_5() -> ScorePolicy:
    from .attack_ids import with_current_technique_ids

    p = policy_v1_4()
    return ScorePolicy(
        version=POLICY_V1_5_VERSION, weights=p.weights, thresholds=p.thresholds,
        min_priority_rules=[with_current_technique_ids(r) for r in p.min_priority_rules],
        high_requires_completeness=p.high_requires_completeness, dampening_rules=[dict(r) for r in p.dampening_rules],
    )


# risk-policy-1.6 (NOT the default until the supervisor decides; 1.4 and 1.5 stay frozen so every stored score reproduces). Built on 1.5 (same weights, thresholds, guard, dampening and forced rules,
# ATT&CK ids resolved as in 1.5). Three engine changes, specified and frozen in docs/audit/plan-AI.txt (UPDATE 12) before any measurement:
#   (a) a missing component contributes the neutral prior NEUTRAL_PRIOR at its FULL weight (the denominator is every weight), so one input can no longer be rescaled to a full-scale score;
#   (b) a score-derived High or Critical needs an INDEPENDENT corroborating component, otherwise it is capped at Medium (`uncorroborated_source_severity`) and routed to human review;
#   (c) the technique-derived behavioural anomaly is lowered when one identical structured pattern makes up nearly all of a large alert (`repeated_pattern:<P>`).
# The behaviour is selected by the policy VERSION (like 1.5's technique resolution), so no schema field is added and older policies are unchanged bit for bit.
NEUTRAL_PRIOR = 50.0  # midpoint of the 0-100 component scale: "no information"; one uniform value, no per-component number to tune
REPEAT_MIN_EVENTS = 10  # a judgement, not swept: the order of magnitude of common SIEM frequency conditions (Wazuh's own frequency rules use 8-10)
REPEAT_SHARE = 0.9  # "essentially all identical"
REPEAT_ANOMALY_CAP = 20.0


def policy_v1_6() -> ScorePolicy:
    p = policy_v1_5()
    return ScorePolicy(
        version=POLICY_V1_6_VERSION, weights=p.weights, thresholds=p.thresholds, min_priority_rules=[dict(r) for r in p.min_priority_rules],
        high_requires_completeness=p.high_requires_completeness, dampening_rules=[dict(r) for r in p.dampening_rules],
    )


def is_v1_6(policy: ScorePolicy) -> bool:
    """True for risk-policy-1.6 (a rule-pack suffix does not change it): neutral priors, the corroboration cap and repetition-aware anomaly apply."""
    return policy.version.split("+")[0] == POLICY_V1_6_VERSION


def resolves_techniques(policy: ScorePolicy) -> bool:
    """True for policy versions that report technique ids the ATT&CK release cannot place (1.5 and later; a rule-pack suffix does not change it)."""
    return policy.version.split("+")[0] in _RESOLVING_VERSIONS


_RESOLVING_VERSIONS = {POLICY_V1_5_VERSION, POLICY_V1_6_VERSION}


def default_policy() -> ScorePolicy:
    return policy_v1_4()


POLICIES: dict[str, ScorePolicy] = {
    POLICY_V1_VERSION: policy_v1_0(),
    POLICY_V1_1_VERSION: policy_v1_1(),
    POLICY_V1_2_VERSION: policy_v1_2(),
    POLICY_V1_3_VERSION: policy_v1_3(),  # the default since 2026-10-28
    POLICY_V1_4_VERSION: policy_v1_4(),  # the default since 2026-10-29
    f"{POLICY_V1_4_VERSION}+{CANDIDATE_CRITICAL_PACK}": with_rule_pack(policy_v1_4(), CANDIDATE_CRITICAL_PACK),  # opt-in, unvalidated pack
}


def get_policy(version: str) -> ScorePolicy:
    """Look up a recorded policy version so an old score can be reproduced (FR-007). A version with opt-in rule packs is `<base>+<pack>[+<pack>...]`, packs in the order they
    were applied (`with_rule_pack` records exactly that), so any combination a tenant ever scored with can be rebuilt. Raises KeyError for an unknown base or pack."""
    if version in POLICIES:
        return POLICIES[version].model_copy(deep=True)
    base, *packs = version.split("+")
    builders = {POLICY_V1_5_VERSION: policy_v1_5, POLICY_V1_6_VERSION: policy_v1_6}
    if base in builders and base not in POLICIES:
        POLICIES[base] = builders[base]()  # built on first use: they need the ATT&CK release (triagepilot.enrichment), which is not loaded at import
        if not packs:
            return POLICIES[base].model_copy(deep=True)
    policy = POLICIES[base].model_copy(deep=True)
    for pack in packs:
        policy = with_rule_pack(policy, pack)
    if not packs:
        raise KeyError(version)
    return policy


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


# OPT-IN candidate pack (2026-10-30), NOT part of any default: a Medium floor for password spraying / credential stuffing that only exists ACROSS the events of an alert (a feed sends one
# event per failed logon, so no single event carries the count). Needs the alerts to hold the users rolled up (fp2 grouping); under today's per-user fingerprint it can never fire.
# History: the thresholds were tuned on the SYNTHETIC spray-feed-v1 dev set (a generator, now retired: no synthetic data is kept). The one evaluation on REAL data is evals/real_data/spray_real.py on a Splunk attack_data
# password spray (report evals/reports/real_data_spray.json): the default policies leave every alert of the spray at Informational or Low, this pack raises one alert to Medium.
SPRAY_SIGNAL_PACK = "spray-signal-1.5"
from .spray import SOURCE_LABELS as SPRAY_SOURCE_LABELS  # noqa: E402 - the one list of labels a tenant may put on a source address

RULE_PACKS[SPRAY_SIGNAL_PACK] = {
    "status": "candidate: thresholds tuned on a synthetic dev set (retired), evaluated on one real spray capture (one alert reached Medium); one author wrote the rule; no human review",
    "why": ("A spray (many accounts from one address) or distributed guessing (one account from many addresses) is invisible to an event-level rule when each failure is its own event. "
            "The rule raises the alert to AT LEAST Medium and never to High (High needs a success, which is a different alert: spray_then_success is a separate work item). "
            "Addresses a tenant labels shared_egress / authorized_scanner are exempt for the per-address condition."),
    "rules": [
        {"id": "password_spray_or_stuffing", "min": "medium",
         "auth_spray": {"users_per_ip": 10, "ips_per_user": 10, "failures_per_user": 20, "suppress_labels": list(SPRAY_SOURCE_LABELS)}},
    ],
}
POLICIES[f"{POLICY_V1_4_VERSION}+{SPRAY_SIGNAL_PACK}"] = with_rule_pack(policy_v1_4(), SPRAY_SIGNAL_PACK)

