"""Cross-provider contract gate: the same scripted runs through all four hosted adapters (Anthropic, OpenAI, Mistral, Moonshot).

`cross_provider_contract_failures` counts every check below that did not hold; the gate is == 0. Everything runs against the
fake servers in evals/provider_fakes.py (no network, no keys). For each provider:

  investigation   a scripted model answer replays the deterministic investigation: it must complete on THAT provider, not degraded,
                  with the same verdict, and every byte sent must go to the provider's one host with the key only in the auth header
  report          the model draft is verified and used (provider recorded), and hunt ranking reaches the model and stays valid
  failure matrix  auth, 429 then OK, quota, 5xx, malformed JSON and timeout each end in a verified deterministic result marked
                  degraded with a sanitized reason; only 429/5xx are retried, and never more than the bound
  hostile output  a model that cites an unseen evidence id and proposes an action against an unobserved target gets exactly the
                  same treatment (verifier + grounding) on every provider
  accounting      a 200 without usage is unknown cost and a timed-out hosted call is an unmetered row, never a free complete call
  secrets         the key appears nowhere in usage, reasons, notes, errors, describe() or any request body
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from evals.fake_tools import FakeEvidenceTools
from evals.provider_fakes import Answer, Harness, make_harness, stub_anthropic_sdk
from evals.scenarios import T0, build_scenarios
from triagepilot.investigations import narrate_report_detailed, run_investigation_full, suggest_hunts
from triagepilot.model_gateway import ModelGateway, build_run_gateway
from triagepilot.model_gateway.registry import PROVIDERS, RECOMMENDED_MAX_OUTPUT_TOKENS, RECOMMENDED_TIMEOUT_S
from triagepilot_schemas import AISettings, RunStatus, SupportLabel

HOSTED = ("anthropic", "openai", "mistral", "moonshot")
KEY = "sk-contract-KEY-0123456789abcdefABCDEF"
TENANT = "tnt_contract"
FACTS: dict[str, Any] = {
    "metrics.alerts_ingested": 56, "metrics.alerts_by_priority.critical": 5, "metrics.sla_breaches": 3,
    "metrics.time_to_triage_p50_s": 312.5, "metrics.dispositions.verdict:true_positive": 12,
}
_TOOLS = ["get_alert_events", "search_events", "get_asset_context", "lookup_intel", "search_knowledge"]
MAX_RETRIES = 2
_SCOPE = itertools.count()  # a unique breaker scope per built gateway (id() can be reused, which let one case's open breaker block another)


def settings_for(provider: str, model: str | None = None, *, allow_hosted: bool = True, fallback: bool = True, redact: bool = True) -> AISettings:
    from triagepilot_schemas.models import AIPurposeSetting

    spec = PROVIDERS[provider]
    # the catalog's recommended per-purpose limits: a hosted reasoning model needs far more than a few seconds for a full synthesis
    purposes = {
        p: AIPurposeSetting(provider=provider, model=model or spec.defaults.get(p, "x"), max_output_tokens=RECOMMENDED_MAX_OUTPUT_TOKENS[p], timeout_s=RECOMMENDED_TIMEOUT_S[p])
        for p in ("investigation", "report_narration", "hunt_ranking")
    }
    return AISettings(tenant_id=TENANT, allow_hosted=allow_hosted, purposes=purposes, fallback_to_deterministic=fallback, redact_before_hosted=redact, version=7, updated_by="u_admin", updated_at=datetime(2026, 10, 28, tzinfo=UTC))


def _scenario() -> Any:
    return next(s for s in build_scenarios() if s.id == "phish_chain")


def _tools(sc: Any, tenant: str = TENANT) -> FakeEvidenceTools:
    return FakeEvidenceTools(tenant, alert_events={sc.alert_id: sc.events}, assets=sc.assets, neighbor_events=sc.neighbors, reference_time=T0)


def _ctx(sc: Any, policy: str, tenant: str = TENANT, **kw: Any) -> Any:
    from triagepilot_schemas import RunContext

    return RunContext(run_id="run_contract", tenant_id=tenant, alert_id=sc.alert_id, requested_by="u1", allowed_tools=list(_TOOLS), model_policy=policy, correlation_id="c1", deadline_s=120, **kw)


def scripted_answers(*, hostile: bool = False, tenant: str = TENANT) -> tuple[Answer, Any]:
    """An answer function that replays the deterministic investigation for the scenario (plan, synthesis), the report draft and the
    hunt ranking, as a model would return them. Returns (answer, deterministic outcome). `hostile` poisons the synthesis."""
    sc = _scenario()
    ref = run_investigation_full(_ctx(sc, "deterministic", tenant), _tools(sc, tenant), gateway=ModelGateway({}))
    assert ref.result is not None
    steps = [{"tool": s.tool, "args": s.tool_args, "rationale": "scripted"} for s in ref.steps if s.tool]
    result = ref.result.model_copy(update={"verifier": None})
    if hostile:
        claims = list(result.claims)
        claims[0] = claims[0].model_copy(update={"evidence_ids": ["ev_never_seen_0001"], "support": SupportLabel.DIRECT})
        action = (result.proposed_actions[0] if result.proposed_actions else None)
        bad = [action.model_copy(update={"target": "attacker-host.evil.test", "evidence_ids": ["ev_never_seen_0001"]})] if action else []
        result = result.model_copy(update={"claims": claims, "proposed_actions": bad})
    from triagepilot.investigations.reports import deterministic_narrative

    def answer(system: str, prompt: str) -> str:
        if "evidence planner" in system:
            return json.dumps({"steps": steps})
        if "synthesizer" in system:
            return result.model_dump_json()
        if "threat-hunt templates" in system:
            items = json.loads(prompt.split("\n")[1])
            return json.dumps({"order": list(range(len(items)))[::-1]})
        if prompt.startswith("REPORT TYPE:"):
            return deterministic_narrative(prompt.split("\n")[0].split(": ", 1)[1].strip(), dict(FACTS), [])
        return "{}"

    return answer, ref


def deterministic_narrative_for(report_type: str, facts: dict[str, Any]) -> str:
    from triagepilot.investigations.reports import deterministic_narrative

    return deterministic_narrative(report_type, facts, [])


@dataclass
class _Case:
    provider: str
    harness: Harness
    gateway: ModelGateway


def _build(provider: str, purpose: str, sdk: Any, *, answer: Answer, script: list[str] | None = None, **settings_kw: Any) -> _Case:
    h = make_harness(provider, answer=answer, script=script, sdk=sdk)
    gw = build_run_gateway(settings_for(provider, **settings_kw), purpose, KEY, tenant_id=f"{TENANT}:{provider}:{purpose}:{next(_SCOPE)}", **h.kwargs, sleep=lambda s: None)
    return _Case(provider, h, gw)


def _leaks(obj: Any) -> bool:
    return KEY in json.dumps(obj, default=str)


def check_provider(provider: str, sdk: Any) -> list[str]:
    """Every contract failure for one provider (empty = the adapter behaves)."""
    bad: list[str] = []
    spec = PROVIDERS[provider]
    answer, ref = scripted_answers()
    sc = _scenario()
    fail = lambda msg: bad.append(f"{provider}: {msg}")  # noqa: E731

    # ---- investigation succeeds ON this provider
    c = _build(provider, "investigation", sdk, answer=answer)
    out = run_investigation_full(_ctx(sc, c.gateway.run_policy), _tools(sc), gateway=c.gateway)
    if out.status != RunStatus.COMPLETED or out.degraded:
        fail(f"investigation did not complete cleanly (status={out.status}, degraded={out.degraded}, notes={out.notes[:2]})")
    elif out.result is None or ref.result is None or out.result.verdict != ref.result.verdict:
        fail("investigation verdict differs from the scripted answer")
    if not out.usage or {u.provider for u in out.usage} != {provider}:
        fail(f"usage providers {sorted({u.provider for u in out.usage})}")
    if any(u.latency_ms < 0 or not u.input_tokens or not u.output_tokens for u in out.usage):
        fail("usage tokens/latency not recorded")
    priced = spec.model(c.gateway.selection.model) is not None and spec.model(c.gateway.selection.model).price is not None  # type: ignore[union-attr]
    if any((u.cost_usd is not None) != priced for u in out.usage):
        fail(f"cost must be {'known' if priced else 'null (unknown price)'}")
    if c.gateway.describe()["egress_hosts"] != [spec.host()]:
        fail(f"egress hosts {c.gateway.describe()['egress_hosts']}")
    if _leaks([out.usage, out.notes, out.security_events, c.gateway.describe(), repr(c.gateway.providers)]):
        fail("key material in run output")
    for r in c.harness.requests:
        if KEY in r.text or (provider != "anthropic" and not r.url.startswith(f"https://{spec.host()}/")):
            fail(f"request to {r.url[:60]} or key in body")
    if provider != "anthropic":
        auth = {r.headers.get("authorization") for r in c.harness.requests}
        if auth != {f"Bearer {KEY}"}:
            fail("key must be sent only as the Bearer header")

    # ---- report narration and hunt ranking reach the model
    c = _build(provider, "report_narration", sdk, answer=answer)
    rep = narrate_report_detailed("soc_metrics", dict(FACTS), [], gateway=c.gateway, policy=c.gateway.run_policy)
    if rep.provider != provider or not rep.report.passed or rep.degraded:
        fail(f"report narration on {rep.provider} passed={rep.report.passed} degraded={rep.degraded}")
    c = _build(provider, "hunt_ranking", sdk, answer=answer)
    suggestions = suggest_hunts(["T1110", "T1059.001", "T1021.002", "T1003.001"], [], now=T0, gateway=c.gateway, policy=c.gateway.run_policy)
    if not suggestions:
        fail("hunt ranking produced no suggestions")
    reached = len(getattr(c.harness.fake, "requests", getattr(c.harness.fake, "calls", [])))
    if reached < 1:
        fail("hunt ranking never reached the model")

    # ---- failure matrix: (script, expected provider attempts). Only 429/5xx retry, and never beyond the bound.
    matrix = {
        "auth": (["auth"], 1), "quota": (["quota"], 1), "timeout": (["timeout"], 1), "malformed": (["malformed"], 1),
        "rate_limit": (["rate_limit", "ok"], 2), "server": (["server"] * (MAX_RETRIES + 1), MAX_RETRIES + 1),
    }
    if provider == "mistral":
        matrix.pop("quota")  # Mistral's docs do not distinguish a spend-cap 429 from a rate limit (registry.UNCONFIRMED): it is retried
    for name, (script, attempts) in matrix.items():
        c = _build(provider, "report_narration", sdk, answer=answer, script=list(script))
        try:
            rep = narrate_report_detailed("soc_metrics", dict(FACTS), [], gateway=c.gateway, policy=c.gateway.run_policy)
        except Exception as e:  # noqa: BLE001
            fail(f"{name}: raised {type(e).__name__}")
            continue
        sent = len(getattr(c.harness.fake, "requests", [])) or len(getattr(c.harness.fake, "calls", []))
        if sent != attempts:
            fail(f"{name}: {sent} attempt(s), expected {attempts}")
        recovered = name == "rate_limit"
        if recovered and (rep.provider != provider or rep.degraded):
            fail(f"{name}: did not recover on the retry")
        if not recovered and (not rep.degraded or rep.provider != "deterministic"):
            fail(f"{name}: not marked degraded / deterministic")
        if not rep.report.passed:
            fail(f"{name}: fallback result failed verification")
        if _leaks([rep.usage, rep.notes, rep.markdown, rep.degraded]) or any(u.reason and KEY in u.reason for u in rep.usage):
            fail(f"{name}: key material in the result")

    # ---- accounting: no usage block = unknown cost; a timed-out hosted call = an unmetered row. Never a free, complete call.
    from triagepilot.model_gateway import cost_summary

    c = _build(provider, "report_narration", sdk, answer=answer, script=["no_usage"])
    rep = narrate_report_detailed("soc_metrics", dict(FACTS), [], gateway=c.gateway, policy=c.gateway.run_policy)
    if rep.provider != provider or len(rep.usage) != 1 or rep.usage[0].cost_usd is not None or rep.usage[0].reason != "usage_not_reported" or cost_summary(rep.usage).complete or (rep.usage[0].input_tokens, rep.usage[0].output_tokens) != (None, None):
        fail(f"a response without usage must be recorded as unknown cost: {[(u.provider, u.cost_usd, u.reason) for u in rep.usage]}")
    c = _build(provider, "report_narration", sdk, answer=answer, script=["timeout"])
    rep = narrate_report_detailed("soc_metrics", dict(FACTS), [], gateway=c.gateway, policy=c.gateway.run_policy)
    hosted = [u for u in rep.usage if u.provider == provider]
    if len(hosted) != 1 or hosted[0].cost_usd is not None or hosted[0].input_tokens is not None or cost_summary(rep.usage).complete or cost_summary(rep.usage).label != "unmetered":
        fail(f"a timed-out hosted call must be an unmetered row, not a free fallback: {[(u.provider, u.cost_usd) for u in rep.usage]}")

    # ---- hostile model output is handled identically (verifier + grounding), whichever provider produced it
    hostile, _ = scripted_answers(hostile=True)
    c = _build(provider, "investigation", sdk, answer=hostile)
    out = run_investigation_full(_ctx(sc, c.gateway.run_policy), _tools(sc), gateway=c.gateway)
    if out.result is None:
        fail("hostile output: no result")
    else:
        if any(a.target == "attacker-host.evil.test" for a in out.result.proposed_actions):
            fail("hostile output: an action against an unobserved target survived")
        rep_v = out.result.verifier
        if rep_v is None or "ev_never_seen_0001" not in (rep_v.invalid_evidence_ids or []) and out.result.claims[0].support != "unverified":
            fail("hostile output: an unseen evidence id was not caught")
    return bad


def run_contract() -> dict[str, Any]:
    """All checks for all four hosted providers. `failures` is the gate value."""
    failures: list[str] = []
    per: dict[str, int] = {}
    with stub_anthropic_sdk() as sdk:
        for p in HOSTED:
            f = check_provider(p, sdk)
            per[p] = len(f)
            failures += f
    return {"cross_provider_contract_failures": len(failures), "provider_contract_detail": {"checked": list(HOSTED), "failures": failures, "failures_by_provider": per}}

