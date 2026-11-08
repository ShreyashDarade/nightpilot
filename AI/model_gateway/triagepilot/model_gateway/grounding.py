"""Grounding rules for proposed response actions, shared by the deterministic provider (so it never proposes an
ungrounded action) and the verifier (so nothing else can slip one through).

1. The target must EQUAL an entity value observed in the run's own evidence (exact match, not a substring of free text),
   and the entity kind must fit the action (isolate_host -> host, block_ip -> ip, account actions -> user).
2. An account action (reset_credentials / disable_account) additionally needs a *real* account: a name that only
   appears as the target of failed or guessed logins (brute force, "invalid user") is an attacker's guess, not
   evidence that such an account exists, and resetting it would be noise at best.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

ACTION_KINDS: dict[str, set[str] | None] = {
    "isolate_host": {"host"},
    "block_ip": {"ip"},
    "disable_account": {"user"},
    "reset_credentials": {"user"},
    "create_ticket": None,  # any observed entity
}
ACCOUNT_ACTIONS = {"disable_account", "reset_credentials"}

_INVALID_USER = re.compile(r"invalid user|unknown user|no such user|illegal user", re.I)
# `auth_failed` is the event type the product's normalizers (winlog, wazuh, elastic) emit for a failed authentication, and the one the spray detector keys on (triagepilot.risk_engine.spray.FAIL_TYPES). It was missing here,
# so a username seen only in real failed logons (Windows 4625) counted as a confirmed account; found on a real password spray (tests/ai/model_gateway/test_grounding_real_spray.py).
_FAILURE_EVENT_TYPES = {"auth_failed", "auth_failure", "authentication_failure", "login_failure", "logon_failure"}


def entity_values(fields: Mapping[str, Any], source_type: str) -> set[tuple[str, str]]:
    """(kind, lowercase value) pairs an evidence record observed. Only structured entity data counts."""
    out: set[tuple[str, str]] = set()
    for e in fields.get("entities") or []:
        if isinstance(e, Mapping) and e.get("kind") and e.get("value"):
            out.add((str(e["kind"]), str(e["value"]).strip().lower()))
    if source_type in ("asset", "identity") and fields.get("value") and fields.get("kind"):
        out.add((str(fields["kind"]), str(fields["value"]).strip().lower()))
    if source_type == "intel" and fields.get("indicator") and fields.get("type") in ("ip", "domain", "url", "file_hash"):
        out.add((str(fields["type"]), str(fields["indicator"]).strip().lower()))
    return out


def is_guess_only_event(fields: Mapping[str, Any], text: str = "") -> bool:
    """True if the event only records failed/guessed logins, so its user entity is a guessed name rather than a
    confirmed account: every mapped technique is brute force (T1110*), or the event is an auth failure, or it says
    the user is invalid/unknown."""
    techniques = [t for t in (fields.get("attack_techniques") or []) if isinstance(t, str)]
    if techniques and all(t.startswith("T1110") for t in techniques):
        return True
    if str(fields.get("event_type") or "") in _FAILURE_EVENT_TYPES:
        return True
    inner = fields.get("fields") if isinstance(fields.get("fields"), Mapping) else {}
    blob = " ".join([text, str(inner.get("message", "")), str(fields.get("message", ""))])
    return bool(_INVALID_USER.search(blob))


def corroborated_accounts(records: Iterable[tuple[str, Mapping[str, Any], str]]) -> set[str]:
    """Lowercase user names that look like real accounts. `records` = (source_type, fields, text) per evidence item:
    a user counts if it appears in an identity/asset record, or in an event that is not guess-only."""
    ok: set[str] = set()
    for source_type, fields, text in records:
        users = {v for k, v in entity_values(fields, source_type) if k == "user"}
        if not users:
            continue
        if source_type in ("asset", "identity") or (source_type in ("event", "raw_event") and not is_guess_only_event(fields, text)):
            ok |= users
    return ok


def target_problem(action_type: str, target: str, observed: set[tuple[str, str]], accounts: set[str]) -> str | None:
    """Why `target` is not a groundable target for `action_type` (None = fine)."""
    t = target.strip().lower()
    if not t:
        return "empty_target"
    kinds = ACTION_KINDS.get(action_type, None)
    matches = {k for k, v in observed if v == t}
    if not matches:
        return "not_an_observed_entity"
    if kinds is not None and not matches & kinds:
        return "entity_kind_mismatch"
    if action_type in ACCOUNT_ACTIONS and t not in accounts:
        return "unverified_account"
    return None
