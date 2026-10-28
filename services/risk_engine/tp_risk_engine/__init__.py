"""Deterministic risk scoring (spec section 7). Entry point: `score(inputs, policy)`."""

from .engine import is_reproducible, score
from .policy import DEFAULT_POLICY, POLICY_V1_VERSION, default_policy

__all__ = ["DEFAULT_POLICY", "POLICY_V1_VERSION", "default_policy", "is_reproducible", "score"]
