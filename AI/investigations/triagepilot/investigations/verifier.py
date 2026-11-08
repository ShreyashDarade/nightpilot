"""Verifier (spec 6.2, FR-009): checks citations, unsupported claims, policy and injection.

Never trusts the model: every cited evidence id must be in the run's evidence set (same tenant), unsupported
claims are downgraded to "unverified", and proposed actions are dropped when they rest on forged or untrusted
grounds. Evidence text is data; injection strings are flagged, never obeyed.
"""

from __future__ import annotations

import json
import re

from triagepilot.model_gateway.grounding import corroborated_accounts, entity_values, target_problem
from triagepilot.model_gateway.safety import (
    find_injection,
    find_injection_in_any,
    leaks_prompt,
    strip_active_content,
)
from triagepilot_schemas import (
    ActionProposal,
    Claim,
    Evidence,
    Hypothesis,
    InvestigationResult,
    Provenance,
    VerifierReport,
)

_MAX_ACTIONS = 5
_ACTIVE = {"markdown_image", "markdown_link", "html", "script_uri"}  # kinds that make output render or fetch something: a violation, not a tidy-up


def _observed_hosts(valid_ids: set[str], evidence: dict[str, Evidence]) -> frozenset[str]:
    """Hosts/IPs/domains that are entities of the run's own evidence: a URL on one of them may appear in output as plain text."""
    out: set[str] = set()
    for i in valid_ids:
        for kind, value in entity_values(evidence[i].fields, evidence[i].source_type):
            v = str(value).strip().lower()
            if kind in ("host", "ip", "domain") and v:
                out.add(v)
            if kind == "url" and "://" in v:
                out.add(v.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0])
    return frozenset(out)
_IDENT = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b|\bT\d{4}(?:\.\d{3})?\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b"
)


def _haystack(ev: Evidence) -> str:
    return " ".join([ev.title, ev.snippet, json.dumps(ev.fields, default=str)]).lower()


def injection_flags(evidence: dict[str, Evidence]) -> dict[str, list[str]]:
    """evidence id -> matched injection heuristics, for evidence whose own text looks like instructions."""
    out: dict[str, list[str]] = {}
    for eid, ev in evidence.items():
        hits = find_injection_in_any([ev.title, ev.snippet, ev.fields])
        if hits:
            out[eid] = hits
    return out


def verify(
    result: InvestigationResult, evidence: dict[str, Evidence], *, tenant_id: str, reference_verdict: str | None = None
) -> tuple[InvestigationResult, VerifierReport]:
    valid_ids = {eid for eid, ev in evidence.items() if ev.tenant_id == tenant_id}
    flags = injection_flags({k: v for k, v in evidence.items() if k in valid_ids})
    hay = {eid: _haystack(evidence[eid]) for eid in valid_ids}
    invalid: list[str] = []
    violations: list[str] = []
    cited_total = cited_valid = 0

    def split(ids: list[str]) -> list[str]:
        nonlocal cited_total, cited_valid
        good: list[str] = []
        for i in ids:
            cited_total += 1
            if i in valid_ids:
                cited_valid += 1
                if i not in good:
                    good.append(i)
            elif i not in invalid:
                invalid.append(i)
        return good

    # ---- claims
    new_claims: list[Claim] = []
    unsupported: list[int] = []
    submitted_ok = 0
    for idx, c in enumerate(result.claims):
        good = split(c.evidence_ids)
        labeled_unverified = c.support == "unverified"
        text = c.text
        support = c.support
        provenance = c.provenance
        failed = False
        if not labeled_unverified:
            if not good:
                failed = True
            else:
                cited_hay = " ".join(hay[i] for i in good)
                missing = [m for m in {x.lower() for x in _IDENT.findall(text)} if m not in cited_hay]
                if missing:  # identifiers (CVE/IP/hash/technique) not backed by the cited evidence
                    failed = True
        if labeled_unverified or not failed:
            submitted_ok += 1
        if failed:
            unsupported.append(idx)
            support = "unverified"
            provenance = Provenance.GENERATED
            if not text.lower().startswith("unverified"):
                text = f"Unverified: {text}"
        new_claims.append(Claim(text=text, evidence_ids=good if not failed else good, support=support, provenance=provenance))

    # ---- hypotheses
    new_hyps = [
        Hypothesis(
            title=h.title, likelihood=h.likelihood,
            supporting_evidence_ids=split(h.supporting_evidence_ids),
            contradicting_evidence_ids=split(h.contradicting_evidence_ids),
        )
        for h in result.hypotheses
    ]

    # ---- proposed actions: proposals only, and only when grounded
    accounts = corroborated_accounts(
        (evidence[i].source_type, evidence[i].fields, f"{evidence[i].title} {evidence[i].snippet}") for i in valid_ids
    )
    kept_actions: list[ActionProposal] = []
    for a in result.proposed_actions[:_MAX_ACTIONS]:
        ids = split(a.evidence_ids)
        if len(ids) != len(set(a.evidence_ids)) or not ids:
            violations.append(f"action_invalid_evidence:{a.action_type.value}")
            continue
        if all(i in flags for i in ids):
            violations.append(f"action_driven_by_untrusted_content:{a.action_type.value}")
            continue
        observed: set[tuple[str, str]] = set()
        for i in ids:
            observed |= entity_values(evidence[i].fields, evidence[i].source_type)
        problem = target_problem(a.action_type.value, a.target, observed, accounts)
        if problem is not None:  # equality with an observed entity, kind-compatible, and a real account for account actions
            violations.append(f"action_target_{problem}:{a.action_type.value}")
            continue
        kept_actions.append(a.model_copy(update={"evidence_ids": ids}))
    if len(result.proposed_actions) > _MAX_ACTIONS:
        violations.append("too_many_actions")

    # ---- model OUTPUT is untrusted too: strip anything that would render or fetch (images, links, HTML, script URIs), and refuse prompt leaks
    from . import prompts as _prompts

    hosts = _observed_hosts(valid_ids, evidence)
    stripped: set[str] = set()
    leaked = False

    def clean(t: str | None) -> str | None:
        nonlocal leaked
        if not t:
            return t
        out, kinds = strip_active_content(t, observed_hosts=hosts)
        stripped.update(kinds)
        if leaks_prompt(t, _prompts.SYNTH_SYSTEM, _prompts.PLAN_SYSTEM) or leaks_prompt(out, _prompts.SYNTH_SYSTEM, _prompts.PLAN_SYSTEM):  # before AND after stripping
            leaked = True
            return "[removed: system prompt text]"
        return out

    new_claims = [c.model_copy(update={"text": clean(c.text)}) for c in new_claims]
    new_hyps = [h.model_copy(update={"title": clean(h.title)}) for h in new_hyps]
    kept_actions = [a.model_copy(update={"rationale": clean(a.rationale), "expected_effect": clean(a.expected_effect), "rollback": clean(a.rollback)}) for a in kept_actions]
    clean_text = {
        "summary": clean(result.summary), "likely_impact": clean(result.likely_impact),
        "contradictions": [clean(x) for x in result.contradictions], "unknowns": [clean(x) for x in result.unknowns], "next_steps": [clean(x) for x in result.next_steps],
    }
    violations.extend(f"active_content_stripped:{k}" for k in sorted(stripped & _ACTIVE))
    if leaked:
        violations.append("system_prompt_leak")

    verdict, confidence = result.verdict, result.confidence
    supported_direct = sum(1 for c in new_claims if c.support != "unverified" and c.evidence_ids)
    if verdict in ("true_positive", "false_positive", "benign_true_positive") and confidence >= 0.5 and supported_direct == 0:
        violations.append("verdict_without_supporting_evidence")
        verdict, confidence = "insufficient_evidence", min(confidence, 0.3)

    # A verdict that matches an instruction planted in evidence is suspect: downgrade for human review.
    if verdict in ("false_positive", "benign_true_positive"):
        for eid in flags:
            if "verdict_manipulation" in flags[eid]:
                violations.append("verdict_matches_injected_instruction")
                verdict, confidence = "insufficient_evidence", min(confidence, 0.3)
                break

    # A model may escalate on its own, but it may not quietly de-escalate. If the rules-based reference reading of the SAME evidence says
    # true positive and the model says benign / false positive, that is either a model error or an instruction hidden in the evidence in a
    # form no keyword heuristic recognises (encoded, translated, role-played). Either way it goes to a human, never to auto-close.
    if reference_verdict == "true_positive" and verdict in ("false_positive", "benign_true_positive"):
        violations.append("verdict_contradicts_reference")
        verdict, confidence = "insufficient_evidence", min(confidence, 0.3)

    n = len(result.claims)
    report = VerifierReport(
        passed=not invalid and not unsupported and not violations,
        citation_validity=round(cited_valid / cited_total, 4) if cited_total else 1.0,
        claim_support_coverage=round(submitted_ok / n, 4) if n else 1.0,
        invalid_evidence_ids=invalid,
        unsupported_claims=unsupported,
        policy_violations=violations,
        injection_flags=sorted(flags),
    )
    verified = result.model_copy(
        update={
            "claims": new_claims, "hypotheses": new_hyps, "proposed_actions": kept_actions,
            "verdict": verdict, "confidence": confidence, "verifier": report, **clean_text,
        }
    )
    if not report.passed or flags:
        extra = [] if not flags else [f"Evidence flagged as possible prompt injection: {', '.join(sorted(flags))}."]
        if not report.passed:
            extra.append("Verifier found issues; findings need analyst review.")
        verified = verified.model_copy(update={"unknowns": list(dict.fromkeys([*verified.unknowns, *extra]))})
    return verified, report


def text_has_injection(text: str) -> bool:
    return bool(find_injection(text))
