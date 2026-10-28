"""Deterministic risk scoring (spec section 7). Entry points: `score(inputs, policy)` and `score_incident(...)`."""

from .agent_scope import (
    AGENT_SCOPE_POLICIES,
    AGENT_SCOPE_POLICY_V1_0,
    AGENT_SCOPE_POLICY_VERSION,
    DEFAULT_AGENT_SCOPE_POLICY,
    AgentScopePolicy,
    ScopeReport,
    detect_out_of_scope,
    get_agent_scope_policy,
    mark_out_of_scope,
    observed_action,
)
from .chain import is_incident_reproducible, score_incident
from .chain_policy import (
    CHAIN_POLICIES,
    CHAIN_POLICY_VERSION,
    DEFAULT_CHAIN_POLICY,
    ChainPolicy,
    chain_policy_from_dict,
    get_chain_policy,
    register_chain_policy,
)
from .engine import is_reproducible, needs_human_review, score
from .policy import (
    DEFAULT_POLICY,
    POLICIES,
    POLICY_V1_1_VERSION,
    POLICY_V1_2_VERSION,
    POLICY_V1_3_VERSION,
    POLICY_V1_VERSION,
    default_policy,
    get_policy,
)
from .rules import validate_rule

__all__ = [
    "AGENT_SCOPE_POLICIES",
    "AGENT_SCOPE_POLICY_V1_0",
    "get_agent_scope_policy",
    "AGENT_SCOPE_POLICY_VERSION",
    "DEFAULT_AGENT_SCOPE_POLICY",
    "POLICY_V1_2_VERSION",
    "POLICY_V1_3_VERSION",
    "AgentScopePolicy",
    "ScopeReport",
    "detect_out_of_scope",
    "mark_out_of_scope",
    "observed_action",
    "CHAIN_POLICIES",
    "chain_policy_from_dict",
    "get_chain_policy",
    "register_chain_policy",
    "CHAIN_POLICY_VERSION",
    "DEFAULT_CHAIN_POLICY",
    "DEFAULT_POLICY",
    "POLICIES",
    "POLICY_V1_1_VERSION",
    "POLICY_V1_VERSION",
    "ChainPolicy",
    "default_policy",
    "get_policy",
    "is_incident_reproducible",
    "is_reproducible",
    "needs_human_review",
    "score",
    "score_incident",
    "validate_rule",
]
