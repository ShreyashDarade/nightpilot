"""Deterministic "provider": rules and templates that produce a valid, evidence-cited InvestigationResult
with no LLM (spec 1: the product must work without generative AI; FR-015).

Rules only look at structured fields (ids, entities, techniques, scores). Free text from evidence is quoted
only when it carries no injection markers, so untrusted log content cannot steer the output.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime
from typing import Any

from triagepilot_schemas import (
    ActionProposal,
    ActionType,
    Claim,
    Hypothesis,
    InvestigationResult,
    Provenance,
    RiskLevel,
    SupportLabel,
)

from .grounding import corroborated_accounts, entity_values, is_guess_only_event, target_problem
from .safety import find_injection, find_injection_in_any
from .types import LLMRequest, LLMResponse, ProviderError

DETERMINISTIC_MODEL = "rules-v1"

_TACTIC_OF = {
    "T1566": "initial-access", "T1190": "initial-access", "T1133": "initial-access",
    "T1078": "defense-evasion", "T1204": "execution", "T1059": "execution", "T1569": "execution",
    "T1053": "persistence", "T1547": "persistence", "T1136": "persistence", "T1098": "persistence",
    "T1548": "privilege-escalation", "T1055": "defense-evasion", "T1027": "defense-evasion",
    "T1218": "defense-evasion", "T1562": "defense-evasion", "T1070": "defense-evasion",
    "T1003": "credential-access", "T1110": "credential-access", "T1558": "credential-access",
    "T1552": "credential-access", "T1556": "credential-access", "T1087": "discovery", "T1083": "discovery",
    "T1021": "lateral-movement", "T1550": "lateral-movement", "T1570": "lateral-movement",
    "T1105": "command-and-control", "T1071": "command-and-control", "T1219": "command-and-control",
    "T1041": "exfiltration", "T1567": "exfiltration", "T1530": "collection",
    "T1486": "impact", "T1490": "impact", "T1496": "impact",
}
_CRED_TECH = ("T1003", "T1110", "T1558", "T1552", "T1556", "T1078", "T1550")
_RANSOM_TECH = ("T1486", "T1490")
_LATERAL_TECH = ("T1021", "T1570", "T1550")
_BENIGN_KEYS = ("allowlisted", "known_scanner", "scheduled_maintenance", "authorized_scan", "benign", "change_ticket")
_TICKET = re.compile(r"^[A-Za-z]{2,10}-\d{1,8}$")


def _is_marker(flat: dict, key: str) -> bool:
    """A benign marker counts only in its proper form: a real ticket id for change_ticket, a true flag for the rest. Any other non-empty value
    (a sentence in a log field, say) is untrusted text and must not talk the verdict into 'benign'."""
    v = flat.get(key)
    if key == "change_ticket":
        return isinstance(v, str) and bool(_TICKET.match(v.strip()))
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "1")) or (isinstance(v, int) and not isinstance(v, bool) and v == 1)

_NEXT_STEPS = {
    "T1566": "Identify other recipients of the phishing message and purge it from mailboxes.",
    "T1059.001": "Review PowerShell script-block logs (event 4104) on the affected host for the decoded command.",
    "T1059": "Review process command lines and parent processes on the affected host.",
    "T1003": "Treat accounts that logged on to the host as exposed; plan credential resets.",
    "T1021": "Review authentication logs on destination hosts for the same account and source.",
    "T1486": "Confirm backups are isolated and identify the scope of encrypted files.",
    "T1110": "Check whether any of the guessed accounts later authenticated successfully.",
    "T1078": "Verify the account's recent sign-ins with its owner and review MFA status.",
}


def _tactic(tech: str) -> str:
    return _TACTIC_OF.get(tech.split(".")[0], "unknown")


# ------------------------------------------------------------------ evidence views


def _parse_dt(v: Any) -> datetime | None:
    if isinstance(v, datetime):
        return v
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _fmt_dt(v: Any) -> str:
    d = _parse_dt(v)
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else "unknown time"


def _entities(ev: dict[str, Any]) -> list[tuple[str, str]]:
    ents = (ev.get("fields") or {}).get("entities") or []
    out: list[tuple[str, str]] = []
    for e in ents:
        if isinstance(e, dict) and e.get("kind") and e.get("value"):
            out.append((str(e["kind"]), str(e["value"])))
    return out


def _flat(ev: dict[str, Any]) -> dict[str, Any]:
    f = dict(ev.get("fields") or {})
    inner = f.get("fields")
    if isinstance(inner, dict):
        for k, v in inner.items():
            f.setdefault(k, v)
    return f


def _techniques(ev: dict[str, Any]) -> list[str]:
    f = ev.get("fields") or {}
    t = f.get("attack_techniques") or []
    return [str(x) for x in t if isinstance(x, str)]


def _safe_text(text: Any, limit: int = 140) -> str:
    s = " ".join(str(text or "").split())
    if find_injection(s):
        return "[withheld: suspected prompt injection]"
    return s[:limit]


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


class _Facts:
    """Everything the rules need, derived from the evidence list."""

    def __init__(self, evidence: list[dict[str, Any]]) -> None:
        self.all = evidence
        self.events = [e for e in evidence if e.get("source_type") in ("event", "raw_event")]
        self.intel = [e for e in evidence if e.get("source_type") == "intel"]
        self.assets = [e for e in evidence if e.get("source_type") in ("asset", "identity")]
        self.vulns = [e for e in evidence if e.get("source_type") == "vulnerability"]
        self.runbooks = [e for e in evidence if e.get("source_type") == "runbook"]
        self.priors = [e for e in evidence if e.get("source_type") == "prior_case"]
        self.injected = [e["id"] for e in evidence if find_injection_in_any([e.get("title"), e.get("snippet"), e.get("fields")])]
        self.events.sort(key=lambda e: _parse_dt(e.get("observed_at")) or datetime.min)

        self.techniques: list[str] = []
        for e in self.events:
            for t in _techniques(e):
                if t not in self.techniques:
                    self.techniques.append(t)
        # technique-type intel only adds reference context
        self.event_entities: dict[tuple[str, str], list[str]] = {}
        for e in self.events:
            for ent in _entities(e):
                self.event_entities.setdefault(ent, []).append(e["id"])

        self.strong_intel: list[dict[str, Any]] = []
        self.weak_intel: list[dict[str, Any]] = []
        for i in self.intel:
            f = i.get("fields") or {}
            if f.get("type") == "technique" or f.get("expired"):
                continue
            c = _num(f.get("confidence"))
            if c is None:
                continue
            (self.strong_intel if c >= 0.7 else self.weak_intel).append(i)

        self.benign_markers = sorted({k for e in self.events for k in _BENIGN_KEYS if _is_marker(_flat(e), k)})
        self.known_exploited = any(_flat(e).get(k) for e in self.events for k in ("known_exploited", "kev")) or any(
            "known exploited" in str(v.get("snippet", "")).lower() for v in self.vulns
        )
        self.severities = [str(_flat(e).get("severity_native") or (e.get("fields") or {}).get("severity_native") or "").lower() for e in self.events]


def _points(f: _Facts) -> int:
    p = 0
    p += 2 if f.strong_intel else (1 if f.weak_intel else 0)
    n_tech = len(f.techniques)
    p += 2 if n_tech >= 3 else (1 if n_tech >= 2 else 0)
    p += 1 if any(s in ("high", "critical") or (s.isdigit() and int(s) >= 10) for s in f.severities) else 0
    p += 2 if f.known_exploited else 0
    p += 2 if any(t.startswith(_CRED_TECH + _RANSOM_TECH) for t in f.techniques) else 0
    p += 1 if any(t.startswith(_LATERAL_TECH) for t in f.techniques) else 0
    p += 1 if len(f.events) >= 3 else 0
    p += 1 if any((_num(_flat(e).get("anomaly_score")) or 0) >= 0.7 for e in f.events) else 0
    return p


# ------------------------------------------------------------------ plan


def plan(payload: dict[str, Any]) -> dict[str, Any]:
    allowed = set(payload.get("allowed_tools") or [])
    left = int(payload.get("steps_left", 0))
    called = {(c.get("tool"), json.dumps(c.get("args", {}), sort_keys=True)) for c in payload.get("already_called", [])}
    entities = [(e["kind"], e["value"]) for e in payload.get("entities", []) if isinstance(e, dict)]
    techniques = list(payload.get("techniques", []))
    title = str(payload.get("title", ""))
    kinds = list(payload.get("entity_kinds") or [])  # the template's entity kinds go first, so a small step budget is spent on what the playbook cares about
    if kinds:
        entities.sort(key=lambda kv: kinds.index(kv[0]) if kv[0] in kinds else len(kinds))

    steps: list[dict[str, Any]] = []

    def add(tool: str, args: dict[str, Any], why: str) -> None:
        key = (tool, json.dumps(args, sort_keys=True))
        if tool in allowed and key not in called and not any((s["tool"], json.dumps(s["args"], sort_keys=True)) == key for s in steps):
            steps.append({"tool": tool, "args": args, "rationale": why})

    for kind, val in entities:
        if kind in ("ip", "domain", "url", "file_hash"):
            add("lookup_intel", {"indicator": val}, f"Check known threat intel for {kind} {val}")
    add("search_knowledge", {"query": " ".join([title, *techniques[:4]]).strip() or "triage runbook", "limit": 4}, "Find relevant runbooks")
    for kind, val in entities:
        if kind in ("host", "user"):
            add("get_asset_context", {"entity_value": val}, f"Get asset/identity context for {kind} {val}")
    for kind, val in entities:
        if kind in ("host", "user"):
            add("search_events", {"entity": val, "window_minutes": 240, "limit": 25}, f"Look for neighboring events on {val}")
    for t in techniques[:2]:
        add("lookup_intel", {"indicator": t}, f"Get ATT&CK context for {t}")
    first = list(payload.get("tools_first") or [])  # the playbook's tool order, applied BEFORE the budget truncates the plan
    if first:
        steps.sort(key=lambda st: first.index(st["tool"]) if st["tool"] in first else len(first))
    return {"steps": steps[: max(left, 0)]}


# ------------------------------------------------------------------ synthesize


def synthesize(payload: dict[str, Any]) -> InvestigationResult:
    evidence: list[dict[str, Any]] = list(payload.get("evidence", []))
    f = _Facts(evidence)
    claims: list[Claim] = []
    unknowns: list[str] = []
    contradictions: list[str] = []

    # 1. Direct claims: what the alert's events say.
    for e in f.events[:8]:
        ents = ", ".join(f"{k} {v}" for k, v in _entities(e)[:3])
        text = f"{_safe_text(e.get('title'))} ({(e.get('fields') or {}).get('event_type', 'event')}) was observed at {_fmt_dt(e.get('observed_at'))}"
        claims.append(Claim(text=text + (f" involving {ents}." if ents else "."), evidence_ids=[e["id"]], support=SupportLabel.DIRECT, provenance=Provenance.OBSERVED))

    # 2. Technique chain (inferred from mapped events).
    tech_events = [e for e in f.events if _techniques(e)]
    tactics = list(dict.fromkeys(_tactic(t) for t in f.techniques))
    if tech_events and len(f.techniques) >= 2:
        claims.append(
            Claim(
                text=f"Events map to ATT&CK techniques {', '.join(f.techniques[:6])} spanning {' -> '.join(tactics[:6])}, consistent with a multi-stage sequence.",
                evidence_ids=[e["id"] for e in tech_events],
                support=SupportLabel.CORROBORATING,
                provenance=Provenance.INFERRED,
            )
        )

    # 3. Intel, stating reputation is not proof.
    for i in f.intel:
        fl = i.get("fields") or {}
        if fl.get("type") == "technique":
            continue
        ind = str(fl.get("indicator", ""))
        conf = _num(fl.get("confidence"))
        seen_in_events = any(v == ind for (_, v) in f.event_entities)
        expired = bool(fl.get("expired"))
        if expired:
            text = f"Intel for {ind} from {fl.get('source', 'unknown source')} has expired and is not used as a signal."
        else:
            text = f"{ind} is listed by {fl.get('source', 'an intel source')} with confidence {conf if conf is not None else 'unknown'} (last seen {_fmt_dt(fl.get('last_seen'))}); reputation alone is not proof of compromise."
        claims.append(Claim(text=text, evidence_ids=[i["id"]], support=SupportLabel.CORROBORATING if seen_in_events and not expired else SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))
    for i in f.intel:
        fl = i.get("fields") or {}
        if fl.get("type") == "technique":
            claims.append(Claim(text=f"ATT&CK reference: {_safe_text(i.get('snippet'), 160)}", evidence_ids=[i["id"]], support=SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))

    # 4. Assets, vulns, runbooks, prior cases.
    for a in f.assets[:4]:
        crit = (a.get("fields") or {}).get("criticality")
        claims.append(Claim(text=f"{_safe_text(a.get('title'))}" + (f" has recorded criticality {crit}." if crit is not None else "."), evidence_ids=[a["id"]], support=SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))
    for v in f.vulns[:3]:
        claims.append(Claim(text=f"Vulnerability context: {_safe_text(v.get('title'))}.", evidence_ids=[v["id"]], support=SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))
    for r in f.runbooks[:3]:
        claims.append(Claim(text=f"Runbook '{_safe_text(r.get('title'), 80)}' is relevant to this alert.", evidence_ids=[r["id"]], support=SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))
    for p in f.priors[:2]:
        claims.append(Claim(text=f"A prior case may be related: {_safe_text(p.get('title'), 100)}.", evidence_ids=[p["id"]], support=SupportLabel.CONTEXTUAL, provenance=Provenance.OBSERVED))

    # 5. Injection notices (cited to the offending evidence).
    for eid in f.injected:
        claims.append(Claim(text=f"Evidence {eid} contains text resembling instructions to an automated analyzer; it was treated as untrusted data and its content was not acted on.", evidence_ids=[eid], support=SupportLabel.DIRECT, provenance=Provenance.OBSERVED))

    # ---------------- verdict
    pts = _points(f)
    if not f.events:
        verdict, conf = "insufficient_evidence", 0.2
        unknowns.append("No alert events were retrievable, so nothing can be confirmed.")
    elif f.benign_markers and pts < 4:
        verdict, conf = "benign_true_positive", 0.6
        contradictions.append(f"Events carry markers consistent with authorized activity ({', '.join(f.benign_markers)}); confirm with the owner.")
    elif pts >= 3:
        verdict, conf = "true_positive", min(0.9, 0.5 + 0.07 * pts)
    else:
        verdict, conf = "insufficient_evidence", min(0.5, 0.3 + 0.05 * pts)
    if f.benign_markers and f.strong_intel:
        contradictions.append("Strong threat-intel match conflicts with benign-activity markers on the same alert; analyst resolution needed.")
    if any((i.get("fields") or {}).get("expired") for i in f.intel):
        contradictions.append("Some intel matches are expired; they were excluded from the verdict.")

    # ---------------- unknowns
    if not f.assets:
        unknowns.append("No asset or identity context was found for the involved entities.")
    if not f.intel:
        unknowns.append("No threat-intel matches were found for the observed indicators (absence is not proof of benign).")
    if len(f.events) <= 1:
        unknowns.append("No neighboring events were found to corroborate or contradict the alert.")
    for note in payload.get("unavailable", []):
        unknowns.append(f"Evidence source unavailable: {_safe_text(note, 100)}")
    if f.injected:
        unknowns.append("Some evidence was flagged as suspected prompt injection; review the raw records.")

    # ---------------- hypotheses
    hyps: list[Hypothesis] = []
    ev_with = lambda prefixes: [e["id"] for e in f.events if any(t.startswith(prefixes) for t in _techniques(e))]  # noqa: E731
    if any(t.startswith(("T1566", "T1078")) for t in f.techniques):
        hyps.append(Hypothesis(title="Credential theft followed by account misuse", likelihood="likely" if pts >= 4 else "possible", supporting_evidence_ids=ev_with(("T1566", "T1078", "T1110"))[:6]))
    if any(t.startswith(_RANSOM_TECH) or t.startswith("T1003") for t in f.techniques):
        hyps.append(Hypothesis(title="Ransomware precursor / pre-encryption activity", likelihood="likely" if any(t.startswith(_RANSOM_TECH) for t in f.techniques) else "possible", supporting_evidence_ids=ev_with(_RANSOM_TECH + ("T1003",))[:6]))
    if any(t.startswith("T1059") for t in f.techniques):
        hyps.append(Hypothesis(title="Malicious script execution (PowerShell/command shell)", likelihood="likely" if pts >= 3 else "possible", supporting_evidence_ids=ev_with(("T1059",))[:6]))
    if any(t.startswith(_LATERAL_TECH) for t in f.techniques):
        hyps.append(Hypothesis(title="Lateral movement to additional hosts", likelihood="possible", supporting_evidence_ids=ev_with(_LATERAL_TECH)[:6]))
    hyps.append(
        Hypothesis(
            title="Benign administrative or expected activity",
            likelihood="possible" if f.benign_markers else ("unlikely" if pts >= 4 else "possible"),
            supporting_evidence_ids=[e["id"] for e in f.events if any(_is_marker(_flat(e), k) for k in _BENIGN_KEYS)][:4],
            contradicting_evidence_ids=[i["id"] for i in f.strong_intel][:4],
        )
    )

    # ---------------- actions (proposals only)
    actions = _propose_actions(f) if verdict == "true_positive" else []

    next_steps: list[str] = []
    for t in f.techniques:
        for key in (t, t.split(".")[0]):
            if key in _NEXT_STEPS and _NEXT_STEPS[key] not in next_steps:
                next_steps.append(_NEXT_STEPS[key])
                break
    for r in f.runbooks[:2]:
        next_steps.append(f"Follow runbook: {_safe_text(r.get('title'), 80)}.")
    if verdict == "insufficient_evidence":
        next_steps.append("Collect the missing context listed under unknowns before deciding.")
    next_steps = next_steps[:8] or ["Review neighboring events for the host and user within one hour of the alert."]

    impact = None
    if any(t.startswith(_RANSOM_TECH) for t in f.techniques):
        impact = "Possible data encryption and loss of availability on affected systems."
    elif any(t.startswith(_CRED_TECH) for t in f.techniques):
        impact = "Possible credential compromise and account takeover."
    elif verdict == "true_positive":
        impact = "Possible unauthorized activity on the affected assets; scope not yet determined."

    summary = _summary(f, verdict, conf, pts)
    return InvestigationResult(
        verdict=verdict,  # type: ignore[arg-type]
        confidence=round(conf, 2),
        summary=summary,
        claims=claims,
        hypotheses=hyps,
        contradictions=contradictions,
        unknowns=list(dict.fromkeys(unknowns)),
        likely_impact=impact,
        next_steps=next_steps,
        proposed_actions=actions,
        attack_techniques=f.techniques,
    )


def _summary(f: _Facts, verdict: str, conf: float, pts: int) -> str:
    n = len(f.events)
    if verdict == "insufficient_evidence" and not f.events:
        return "No alert events could be retrieved, so no verdict can be given."
    parts = [f"Reviewed {n} event(s)", f"{len(f.intel)} intel record(s)", f"{len(f.assets)} asset/identity record(s)"]
    base = f"{', '.join(parts)}. "
    if verdict == "true_positive":
        tt = f" Techniques observed: {', '.join(f.techniques[:5])}." if f.techniques else ""
        return base + f"The evidence supports a likely true positive (confidence {conf:.2f}).{tt}"
    if verdict == "benign_true_positive":
        return base + f"The activity looks like an authorized or expected action (markers: {', '.join(f.benign_markers)}); confirm with the owner."
    return base + f"The evidence is not sufficient for a confident verdict (confidence {conf:.2f}); see unknowns."


def _first_entity(f: _Facts, kind: str, tech_prefixes: tuple[str, ...] | None = None) -> tuple[str, list[str]] | None:
    for (k, v), ids in f.event_entities.items():
        if k != kind:
            continue
        if tech_prefixes:
            ids = [e["id"] for e in f.events if e["id"] in ids and any(t.startswith(tech_prefixes) for t in _techniques(e))] or []
            if not ids:
                continue
        return v, ids
    return None


def _propose_actions(f: _Facts) -> list[ActionProposal]:
    out: list[ActionProposal] = []
    risky = _CRED_TECH + _RANSOM_TECH + _LATERAL_TECH
    host = _first_entity(f, "host", risky) or (_first_entity(f, "host") if f.strong_intel and any(t.startswith(risky) for t in f.techniques) else None)
    if host and any(t.startswith(_RANSOM_TECH + _LATERAL_TECH + ("T1003",)) for t in f.techniques):
        out.append(
            ActionProposal(
                action_type=ActionType.ISOLATE_HOST, target=host[0],
                rationale="Technique chain indicates credential access, lateral movement or ransomware staging on this host.",
                evidence_ids=host[1][:5], risk_level=RiskLevel.HIGH,
                expected_effect="Host loses network connectivity except to the management channel; running workloads on it are interrupted.",
                rollback="Release the host from isolation via the EDR console or the rollback action.",
            )
        )
    c2 = next(((i, (i.get("fields") or {}).get("indicator")) for i in f.strong_intel if (i.get("fields") or {}).get("type") == "ip"), None)
    if c2:
        ids = [c2[0]["id"], *f.event_entities.get(("ip", c2[1]), [])][:5]
        out.append(
            ActionProposal(
                action_type=ActionType.BLOCK_IP, target=str(c2[1]),
                rationale="IP is matched by threat intel with confidence >= 0.7 and appears in the alert's events.",
                evidence_ids=ids, risk_level=RiskLevel.MEDIUM,
                expected_effect="Outbound and inbound traffic to this address is blocked at the perimeter.",
                rollback="Remove the address from the blocklist.",
            )
        )
    user = _first_account(f)
    if user:
        out.append(
            ActionProposal(
                action_type=ActionType.RESET_CREDENTIALS, target=user[0],
                rationale="Credential-access or valid-account misuse techniques involve this account.",
                evidence_ids=user[1][:5], risk_level=RiskLevel.MEDIUM,
                expected_effect="User must sign in again and set a new password; active sessions are revoked.",
                rollback="Not reversible; the user sets a new password.",
            )
        )
    return _grounded(out, f)[:3]


def _text(e: dict[str, Any]) -> str:
    return f"{e.get('title', '')} {e.get('snippet', '')}"


def _first_account(f: _Facts) -> tuple[str, list[str]] | None:
    """A user worth a credential action: a real account (not just a guessed login name) that credential-access or
    valid-account techniques involve, with the non-guess-only events that show it."""
    accounts = corroborated_accounts((e.get("source_type", ""), e.get("fields") or {}, _text(e)) for e in f.all)
    for (kind, value), ids in f.event_entities.items():
        if kind != "user" or value.lower() not in accounts:
            continue
        good = [
            e["id"] for e in f.events
            if e["id"] in ids and any(t.startswith(_CRED_TECH) for t in _techniques(e))
            and not is_guess_only_event(e.get("fields") or {}, _text(e))
        ]
        if good:
            return value, good[:5]
    return None


def _grounded(actions: list[ActionProposal], f: _Facts) -> list[ActionProposal]:
    """Last line of defence inside the provider: every target must equal an entity observed in the cited evidence and
    fit the action (same rule the verifier enforces on anything a model proposes)."""
    by_id = {e["id"]: e for e in f.all}
    accounts = corroborated_accounts((e.get("source_type", ""), e.get("fields") or {}, _text(e)) for e in f.all)
    kept = []
    for a in actions:
        observed: set[tuple[str, str]] = set()
        for i in a.evidence_ids:
            ev = by_id.get(i)
            if ev:
                observed |= entity_values(ev.get("fields") or {}, ev.get("source_type", ""))
        if target_problem(a.action_type.value, a.target, observed, accounts) is None:
            kept.append(a)
    return kept


# ------------------------------------------------------------------ provider


class DeterministicProvider:
    """Implements the Provider interface with rules; never fails, never leaves the process."""

    name = "deterministic"
    model = DETERMINISTIC_MODEL
    is_hosted = False

    def complete(self, req: LLMRequest, *, timeout_s: float) -> LLMResponse:
        t0 = time.monotonic()
        if req.task == "plan":
            body: Any = plan(req.payload)
        elif req.task in ("synthesize", "repair"):
            body = synthesize(req.payload).model_dump(mode="json")
        elif req.task == "rank":  # identity order: the deterministic default keeps templates as ranked by code
            body = {"order": list(range(len(req.payload.get("items", []))))}
        else:
            raise ProviderError("bad_request", f"deterministic provider cannot handle task {req.task!r}", retryable=False)
        return LLMResponse(
            text=json.dumps(body), provider=self.name, model=self.model,
            latency_ms=int((time.monotonic() - t0) * 1000),
        )
