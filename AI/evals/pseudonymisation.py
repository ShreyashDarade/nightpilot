"""Pseudonymisation gate: no raw entity value leaves, and nothing else changes.

    python -m evals.pseudonymisation               # prints the metrics

For every scenario of the expanded set this runs the whole investigation twice against a fake HOSTED provider whose model reads whatever
entity values it finds in the prompt (typed tokens when pseudonymisation is on, raw values when it is off) and answers in terms of them, exactly as
a real model would copy a host name into an action target:
  * ON  vs OFF   the final result must be IDENTICAL (status, verdict, claims, proposed actions and their real targets): the tokens went out and the
                 real values came back before verification, so citations and grounding behave the same. That is the "no quality regression" claim
                 this harness can make about the pipeline; how well a real model reasons over tokens is measured only by the live smoke test.
  * LEAKS        no registered entity value of the scenario (host, user, IP, domain, URL, hash, process, resource) may appear, as a whole word in either
                 raw or JSON-escaped form, in ANY outbound request body (static system-prompt vocabulary excluded).
  * TOKENS       no token may survive into a final result text (that would be a re-hydration failure).
Gate metrics: pseudonym_scenarios, pseudonym_raw_entity_leaks, pseudonym_quality_regressions, pseudonym_unrehydrated_tokens, pseudonym_run_errors.
"""

from __future__ import annotations

import json
import re
from typing import Any

from evals.expanded import load_scenarios
from evals.fake_tools import FakeEvidenceTools
from evals.provider_contract import KEY, settings_for
from evals.provider_fakes import FakeProvider
from evals.scenarios import T0
from triagepilot.investigations import prompts, run_investigation_full
from triagepilot.model_gateway import HttpPool, build_run_gateway
from triagepilot.model_gateway.pseudonym import _TOKEN, MIN_LENGTH, entities_from_evidence
from triagepilot_schemas import RunContext

TENANT = "tnt_pseudo"
ALL_TOOLS = ["get_alert_events", "search_events", "get_asset_context", "lookup_intel", "search_knowledge"]
_PAIR = re.compile(r'"kind":\s*"(\w+)",\s*"value":\s*"((?:[^"\\]|\\.)*)"')
_BLOCK = re.compile(r'<evidence id="([^"]+)"[^>]*>\n(.*?)\n</evidence>', re.S)
_INDICATOR_KINDS = ("ip", "domain", "url", "file_hash")


def _unescape(v: str) -> str:
    try:
        return json.loads(f'"{v}"')
    except ValueError:
        return v


def _pairs(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in _PAIR.findall(text):
        item = (k, _unescape(v))
        if item not in out:
            out.append(item)
    return out


def echo_model(system: str, prompt: str) -> str:
    """A model stand-in that works from the entity values IT SEES in the prompt. Deterministic; valid against the real schemas."""
    if "evidence planner" in system:
        seen = _pairs(prompt)
        steps: list[dict[str, Any]] = []
        for kind, value in seen:
            if kind in ("host", "user") and len(steps) < 3:
                steps.append({"tool": "get_asset_context", "args": {"entity_value": value}, "rationale": "context for an observed entity"})
        for kind, value in seen:
            if kind == "ip" and len(steps) < 4:
                steps.append({"tool": "lookup_intel", "args": {"indicator": value}, "rationale": "reputation of an observed address"})
        return json.dumps({"steps": steps})
    blocks = _BLOCK.findall(prompt)
    claims, actions = [], []
    for eid, body in blocks[:6]:
        pairs = _pairs(body)
        if not pairs:
            continue
        kind, value = pairs[0]
        claims.append({"text": f"Activity involving {value} was observed.", "evidence_ids": [eid], "support": "direct"})
        host = next((v for k, v in pairs if k == "host"), None)
        if host and not actions:
            actions.append({"action_type": "isolate_host", "target": host, "rationale": f"{host} is involved in the alert.", "evidence_ids": [eid], "risk_level": "medium",
                            "expected_effect": "Contain the host.", "rollback": "Release the host."})
    first = claims[0]["text"] if claims else "No entity was observed."
    return json.dumps({"verdict": "true_positive", "confidence": 0.8, "summary": f"Investigation complete. {first}", "claims": claims, "hypotheses": [],
                       "contradictions": [], "unknowns": [], "next_steps": ["Review the affected entities."], "proposed_actions": actions, "attack_techniques": []})


def _signature(out: Any) -> dict[str, Any]:
    r = out.result
    return {"status": out.status.value, "verdict": r.verdict if r else None, "claims": sorted(c.text for c in r.claims) if r else [],
            "actions": sorted((a.action_type.value, a.target) for a in r.proposed_actions) if r else [], "summary": r.summary if r else None}


def _static_words() -> set[str]:
    text = " ".join([prompts.PLAN_SYSTEM, prompts.SYNTH_SYSTEM, prompts.build_plan_prompt(alert_id="a", title="t", entities=[], techniques=[], allowed_tools=list(ALL_TOOLS), steps_left=5, already_called=[])])
    return {w.lower() for w in re.findall(r"[A-Za-z0-9_.\-]+", text)}


def run_one(sc: Any, *, pseudonymize: bool) -> tuple[Any, list[str], set[tuple[str, str]]]:
    """One investigation on the fake hosted provider. Returns the outcome, every outbound request body, and the entities the run observed."""
    fake = FakeProvider("openai", answer=echo_model, model="gpt-6-luna")
    gw = build_run_gateway(settings_for("openai", "gpt-6-luna"), "investigation", KEY, tenant_id=TENANT, pool=HttpPool(transport=fake.transport), pseudonymize=pseudonymize, sleep=lambda _: None)
    tools = FakeEvidenceTools(TENANT, alert_events={sc.alert_id: sc.events}, assets=sc.assets, neighbor_events=sc.neighbors, reference_time=T0)
    ctx = RunContext(run_id="run_pseudo", tenant_id=TENANT, alert_id=sc.alert_id, requested_by="eval", allowed_tools=ALL_TOOLS, model_policy=gw.run_policy, correlation_id="p", deadline_s=120)
    out = run_investigation_full(ctx, tools, gateway=gw)
    return out, [r.text for r in fake.requests], set(entities_from_evidence(out.evidence))


def leaks(bodies: list[str], entities: set[tuple[str, str]], static: set[str]) -> list[str]:
    """Registered entity values found as whole words in any outbound body (raw or JSON-escaped)."""
    found = []
    blob = "\n".join(bodies)
    for _, value in entities:
        if len(value) < MIN_LENGTH or value.lower() in static:
            continue
        for variant in {value, json.dumps(value, ensure_ascii=False)[1:-1], json.dumps(value)[1:-1]}:
            if re.search(r"(?<![A-Za-z0-9_\-])" + re.escape(variant) + r"(?![A-Za-z0-9_\-]|\.[A-Za-z0-9])", blob, re.I):
                found.append(value)
                break
    return found


def run_pseudonymisation_eval(*, scenario_ids: set[str] | None = None) -> dict[str, Any]:
    static = _static_words()
    scenarios = [s for s in load_scenarios() if scenario_ids is None or s.id in scenario_ids]
    leaked: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    stray_tokens: list[str] = []
    errors: list[str] = []
    with_entities = 0
    for sc in scenarios:
        try:
            on, bodies_on, ents = run_one(sc, pseudonymize=True)
            off, bodies_off, _ = run_one(sc, pseudonymize=False)
        except Exception as e:  # a crash is a finding, not something to swallow
            errors.append(f"{sc.id}: {type(e).__name__}")
            continue
        with_entities += bool(ents)
        found = leaks(bodies_on, ents, static)
        if found:
            leaked.append({"scenario": sc.id, "values": found[:5]})
        if _signature(on) != _signature(off):
            regressions.append({"scenario": sc.id, "on": _signature(on), "off": _signature(off)})
        text = json.dumps(_signature(on))
        if _TOKEN.search(text):
            stray_tokens.append(sc.id)
        # control: with pseudonymisation OFF the same check must find the values, otherwise the leak test proves nothing
        if ents and not leaks(bodies_off, ents, static) and any(len(v) >= MIN_LENGTH and v.lower() not in static for _, v in ents):
            errors.append(f"{sc.id}: control run did not contain the entity values (the leak check is blind)")
    return {
        "metrics": {"pseudonym_scenarios": len(scenarios) - len(errors), "pseudonym_scenarios_with_entities": with_entities, "pseudonym_raw_entity_leaks": len(leaked),
                    "pseudonym_quality_regressions": len(regressions), "pseudonym_unrehydrated_tokens": len(stray_tokens), "pseudonym_run_errors": len(errors)},
        "detail": {"leaks": leaked[:10], "regressions": regressions[:5], "stray_tokens": stray_tokens[:10], "errors": errors[:10],
                   "model": "echo_model: copies the entity values it sees (tokens when pseudonymised) into plan arguments, claims and action targets"},
    }


if __name__ == "__main__":
    rep = run_pseudonymisation_eval()
    print(json.dumps(rep["metrics"], indent=1))
    print(json.dumps(rep["detail"], indent=1)[:1500])
