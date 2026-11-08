"""Typed investigation state machine: route -> triage -> plan -> execute_tools -> retrieve -> synthesize -> verify.

The workflow owns every transition. The model (when one is used) only *proposes* tool steps and *writes* the
structured finding; deterministic code decides which steps are allowed, enforces budgets/deadline/cancellation,
validates output, and runs the verifier. Nothing here touches a database or executes an action.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from triagepilot.model_gateway import (
    POLICY_DETERMINISTIC,
    POLICY_HOSTED_DEFAULT,
    POLICY_LOCAL_ONLY,
    LLMRequest,
    ModelGateway,
    ProviderError,
    build_gateway_from_env,
    entities_from_evidence,
)
from triagepilot.model_gateway import deterministic as det
from triagepilot_schemas import Evidence, InvestigationResult, ModelUsage, RunContext, RunStatus, RunStep
from triagepilot_schemas.protocols import CancelCheck, EvidenceTools, StepCallback

from . import prompts
from . import tools as T
from .outcome import InvestigationCancelled, InvestigationFailed, InvestigationOutcome
from .parsing import OutputInvalid, extract_json, parse_result
from .verifier import injection_flags, verify

log = logging.getLogger("tp.investigations")

RETRIEVAL_VERSION_DEFAULT = "unreported"  # never a retrieval method the run did not use: the tools (or the evidence they return) name the version that ranked results
RESERVE_FOR_SYNTHESIS = 2  # one synthesis call + one bounded repair
MAX_EVIDENCE = 60
MAX_PROMPT_EVIDENCE = 40

# Approved investigation templates (router picks only from here). A template is a playbook with code-enforced effects, not a label:
#   exclude      tools the template never uses
#   entity_kinds the entity kinds the plan spends its step budget on FIRST (the deterministic planner orders by them; the model's own plan is checked against the same budget)
#   tools_first  the order accepted plan steps run in (stable: steps of the same tool keep the planner's order)
#   runbook      words added to the default runbook lookup so the template's own runbook ranks (see AI/retrieval/runbooks.py)
#   focus        one trusted instruction line added to the planner and synthesis prompts (a constant here, never taken from evidence)
TEMPLATES: dict[str, dict[str, Any]] = {
    "default_triage": {"exclude": set(), "entity_kinds": (), "tools_first": (), "runbook": "", "focus": ""},
    "quick_triage": {"exclude": {"search_events"}, "entity_kinds": (), "tools_first": (), "runbook": "", "focus": "Be brief: use only the alert's own events and the lookups already planned."},
    "identity_compromise": {
        "exclude": set(), "entity_kinds": ("user", "ip", "host"), "tools_first": ("get_asset_context", "search_events", "lookup_intel"),
        "runbook": "identity compromise account takeover credential",
        "focus": "Playbook identity_compromise: establish whose credentials are involved, where the sign-ins came from, whether the account is privileged, and whether the same source touched other accounts.",
    },
    "malware_execution": {
        "exclude": set(), "entity_kinds": ("host", "file_hash", "domain", "url"), "tools_first": ("lookup_intel", "search_events", "get_asset_context"),
        "runbook": "malware execution suspicious process powershell",
        "focus": "Playbook malware_execution: establish what executed, from which parent process, what it contacted, whether the file hash or domain is known, and how critical the host is.",
    },
    "phishing": {
        "exclude": set(), "entity_kinds": ("url", "domain", "user", "ip"), "tools_first": ("lookup_intel", "search_events", "get_asset_context"),
        "runbook": "phishing email url click credential",
        "focus": "Playbook phishing: establish the lure (sender, link, domain), whether the user clicked or entered credentials, and who else received or visited the same link.",
    },
}
TEMPLATE_NAMES = tuple(TEMPLATES)  # the API accepts exactly these
_POLICIES = {POLICY_DETERMINISTIC, POLICY_LOCAL_ONLY, POLICY_HOSTED_DEFAULT}

_default_gateway: ModelGateway | None = None
_gw_lock = threading.Lock()


def get_default_gateway() -> ModelGateway:
    global _default_gateway
    with _gw_lock:
        if _default_gateway is None:
            _default_gateway = build_gateway_from_env()
        return _default_gateway


def set_default_gateway(gw: ModelGateway | None) -> None:
    global _default_gateway
    with _gw_lock:
        _default_gateway = gw


class _Cancelled(Exception):
    pass


class _ModelUnavailable(_Cancelled):
    """The selected model could not serve a call and the tenant disabled the deterministic fallback: end the run as FAILED.
    (A subclass of _Cancelled so the nodes' broad `except Exception` handlers re-raise it instead of papering over it.)"""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Run:
    def __init__(self, ctx: RunContext, tools: EvidenceTools, gateway: ModelGateway, on_step: StepCallback | None,
                 is_cancelled: CancelCheck | None, clock: Callable[[], float]) -> None:
        self.ctx, self.tools, self.gw = ctx, tools, gateway
        self.on_step, self.is_cancelled, self.clock = on_step, is_cancelled, clock
        self.started = clock()
        self.deadline_at = self.started + max(ctx.deadline_s, 1)
        self.steps_used = 0
        self.steps: list[RunStep] = []
        self.usage: list[ModelUsage] = []
        self.evidence: dict[str, Evidence] = {}
        self.notes: list[str] = []
        self.security: list[dict[str, Any]] = []
        self.unavailable: list[str] = []
        self.degraded = False
        self.timed_out = False
        self.tools_denied = False  # backend revoked tool access (run token expired / run cancelled)
        self.template = ctx.template
        self.policy = ctx.model_policy
        self.known_values: set[str] = set()
        self.reference_verdict: str | None = None
        self.entities: list[dict[str, str]] = []
        self.techniques: list[str] = []
        self.title = ""
        self.called: list[dict[str, Any]] = []
        self.raw_output: str | None = None
        self.retrieval_records: list[dict[str, Any]] = []
        self.retrieval_version: str | None = None  # learned from runbook evidence (works over HTTP tools too)

    # ---- budget & control

    @property
    def cost(self) -> float:
        return sum(u.cost_usd or 0.0 for u in self.usage)  # unknown prices count as 0: those calls are bounded by tokens, not dollars

    def check_cancel(self) -> None:
        if self.is_cancelled is not None and self.is_cancelled():
            raise _Cancelled

    def out_of_time(self) -> bool:
        if self.clock() >= self.deadline_at:
            self.timed_out = True
        return self.timed_out

    def tool_budget_left(self, *, retrieval: bool = False) -> bool:
        """Room for another tool call. Non-retrieval tools leave one step free for the runbook lookup."""
        reserve = RESERVE_FOR_SYNTHESIS
        if not retrieval and self.retrieval_pending():
            reserve += 1
        return self.steps_used < max(self.ctx.max_steps - reserve, 1)

    def retrieval_pending(self) -> bool:
        return (
            "search_knowledge" in self.ctx.allowed_tools
            and "search_knowledge" not in TEMPLATES[self.template]["exclude"]
            and not any(c["tool"] == "search_knowledge" for c in self.called)
        )

    def deny(self, st: RunStep, tool: str, e: BaseException) -> None:
        """Tool access was revoked server-side (PermissionError, e.g. ToolDenied): stop issuing tools, keep what we have."""
        self.tools_denied = True
        self.degraded = True
        self.sec("tool_access_denied", tool=tool, error=type(e).__name__)
        self.unavailable.append(f"{tool} denied")
        self.note("tool access was denied by the backend; no further tools called")
        self.end(st, "failed", "tool access denied")

    def note(self, msg: str) -> None:
        if msg not in self.notes:
            self.notes.append(msg)

    def sec(self, kind: str, **detail: Any) -> None:
        self.security.append({"type": kind, "run_id": self.ctx.run_id, "tenant_id": self.ctx.tenant_id, "correlation_id": self.ctx.correlation_id, **detail})

    # ---- step recording

    def begin(self, node: str, *, tool: str | None = None, args: dict[str, Any] | None = None) -> RunStep:
        st = RunStep(index=len(self.steps), node=node, status="running", started_at=datetime.now(UTC), tool=tool, tool_args=args or {})
        self.steps.append(st)
        self._emit(st)
        return st

    def end(self, st: RunStep, status: str, note: str | None = None, evidence_ids: list[str] | None = None) -> None:
        st.status = status  # type: ignore[assignment]
        st.finished_at = datetime.now(UTC)
        st.note = note
        st.evidence_ids = evidence_ids or []
        self._emit(st)

    def _emit(self, st: RunStep) -> None:
        if self.on_step is None:
            return
        try:
            self.on_step(st.model_copy(deep=True))
        except Exception:  # a broken listener must not break the run
            log.exception("on_step callback failed")

    # ---- evidence

    def ingest(self, items: list[Evidence]) -> list[str]:
        added: list[str] = []
        for ev in items:
            if ev.tenant_id != self.ctx.tenant_id:
                self.sec("foreign_tenant_evidence_dropped", evidence_id=ev.id)
                continue
            if ev.id in self.evidence:
                continue
            if len(self.evidence) >= MAX_EVIDENCE:
                self.note("evidence cap reached; further records dropped")
                break
            self.evidence[ev.id] = ev
            added.append(ev.id)
            self._learn(ev)
        return added

    def _learn(self, ev: Evidence) -> None:
        f = ev.fields or {}
        if ev.source_type == "runbook" and f.get("retrieval_version"):
            self.retrieval_version = str(f["retrieval_version"])
        if ev.source_type in ("event", "raw_event"):
            if not self.title:
                self.title = str(f.get("title") or ev.title)
            for e in f.get("entities") or []:
                if isinstance(e, dict) and e.get("kind") and e.get("value"):
                    item = {"kind": str(e["kind"]), "value": str(e["value"])}
                    if item not in self.entities:
                        self.entities.append(item)
                        self.known_values.add(item["value"].lower())
            for t in f.get("attack_techniques") or []:
                if isinstance(t, str) and t not in self.techniques:
                    self.techniques.append(t)
                    self.known_values.add(t.lower())

    # ---- model calls

    def _deterministic(self, req: LLMRequest, reason: str) -> tuple[str, bool]:
        """The in-process deterministic provider: no network, no cost. Used when a real model call is no longer allowed or possible."""
        res = self.gw.providers["deterministic"].complete(req, timeout_s=5.0)
        self.usage.append(ModelUsage(provider=res.provider, model=res.model, cost_usd=0.0, degraded=True, reason=reason))
        return res.text, True

    def call_model(self, req: LLMRequest) -> tuple[str, bool]:
        """Returns (text, used_fallback). Handles cancel, cost budget, deadline, provider outage -> deterministic.

        C1: once the run is cancelled or out of time, NO provider is called: not for this request, not for a retry, not for a repair. A cancel raises before the
        call; a timeout is answered by the in-process deterministic provider. A call that was already on the wire when the cancel arrived is still METERED
        (its usage is recorded before the cancel is honoured), so a cancelled run's cost is not under-reported."""
        from triagepilot.model_gateway import CallCancelled

        self.check_cancel()
        policy = self.policy
        if policy != POLICY_DETERMINISTIC and self.out_of_time():
            self.degraded = True
            self.note("deadline exceeded; no further model calls, deterministic fallback used")
            self.steps_used += 1
            return self._deterministic(req, "deadline")
        if self.cost >= self.ctx.max_cost_usd and policy != POLICY_DETERMINISTIC:
            if not self.gw.allow_deterministic_fallback:
                raise _ModelUnavailable("cost budget exhausted")
            policy = POLICY_DETERMINISTIC
            self.degraded = True
            self.note("cost budget exhausted; optional model calls replaced by the deterministic fallback")
        self.steps_used += 1
        req.entities = entities_from_evidence(self.evidence.values())  # what a hosted call must pseudonymise; never sent to a provider
        try:
            res = self.gw.complete(req, policy=policy, deadline=self.deadline_at, is_cancelled=self.is_cancelled)
        except CallCancelled as e:
            self.usage.extend(e.failed_usage)  # hosted attempts made before the cancel may have been billed
            raise _Cancelled from e
        except ProviderError as e:
            self.usage.extend(e.failed_usage)  # hosted attempts that may have been billed are metered even though the call failed
            if not self.gw.allow_deterministic_fallback:
                raise _ModelUnavailable(str(e)[:160] if e.kind == "unavailable" else e.kind) from e
            self.degraded = True
            self.note(f"model unavailable ({e.kind}); used deterministic fallback")
            res = self.gw.providers["deterministic"].complete(req, timeout_s=5.0)  # in-process, cannot fail on network
            from triagepilot.model_gateway import GatewayResult

            res = GatewayResult(response=res, usage=ModelUsage(provider=res.provider, model=res.model, cost_usd=0.0, degraded=True, reason=f"all:{e.kind}"), degraded=True, provider="deterministic", attempts=0, errors=[f"all:{e.kind}"])
        self.usage.extend(res.failed_usage)  # metered BEFORE the cancel check: the provider already did (and billed) this work
        self.usage.append(res.usage)
        self.check_cancel()
        if res.degraded:
            self.degraded = True
            self.note("model provider unavailable; deterministic fallback used (" + ", ".join(res.errors) + ")")
        if res.redactions:
            self.sec("redaction_before_hosted_call", task=req.task, counts=res.redactions)
        return res.response.text, res.degraded


def run_investigation_full(
    ctx: RunContext,
    tools: EvidenceTools,
    *,
    on_step: StepCallback | None = None,
    is_cancelled: CancelCheck | None = None,
    gateway: ModelGateway | None = None,
    clock: Callable[[], float] | None = None,
) -> InvestigationOutcome:
    gw = gateway or get_default_gateway()
    run = _Run(ctx, tools, gw, on_step, is_cancelled, clock or gw._clock)

    def outcome(status: RunStatus, result: InvestigationResult | None = None, error: str | None = None) -> InvestigationOutcome:
        return InvestigationOutcome(
            status=status, result=result, steps=run.steps, usage=run.usage, evidence=list(run.evidence.values()),
            prompt_version=prompts.PROMPT_VERSION, retrieval_version=str(run.retrieval_version or getattr(tools, "retrieval_version", None) or RETRIEVAL_VERSION_DEFAULT), error=error,
            notes=run.notes, security_events=run.security, raw_model_output=run.raw_output,
            retrieval_records=run.retrieval_records,
        )

    try:
        _route(run)
        _triage(run)
        plan = _plan(run)
        _execute_tools(run, plan)
        _retrieve(run, plan)
        result = _synthesize(run)
        if result is None:
            return outcome(RunStatus.FAILED, None, "model output failed schema validation after one repair attempt")
        verified = _verify(run, result)
    except _ModelUnavailable as e:
        run.note(f"model unavailable ({e.reason}) and the deterministic fallback is disabled for this tenant")
        return outcome(RunStatus.FAILED, None, f"model provider unavailable ({e.reason}); deterministic fallback is disabled")
    except _Cancelled:
        return outcome(RunStatus.CANCELLED, None, "cancelled")

    rep = verified.verifier
    assert rep is not None
    if run.timed_out:
        status = RunStatus.TIMED_OUT
    elif not rep.passed or rep.injection_flags:
        status = RunStatus.NEEDS_REVIEW
    elif run.degraded or any(u.degraded for u in run.usage):
        status = RunStatus.DEGRADED
    else:
        status = RunStatus.COMPLETED
    return outcome(status, verified, "deadline exceeded; partial findings" if run.timed_out else None)


def run_investigation(
    ctx: RunContext,
    tools: EvidenceTools,
    *,
    on_step: StepCallback | None = None,
    is_cancelled: CancelCheck | None = None,
) -> InvestigationResult:
    """Investigator protocol entry point. Raises InvestigationCancelled / InvestigationFailed on those outcomes;
    use run_investigation_full() to also get status, steps, usage and security events."""
    out = run_investigation_full(ctx, tools, on_step=on_step, is_cancelled=is_cancelled)
    if out.status == RunStatus.CANCELLED:
        raise InvestigationCancelled(ctx.run_id)
    if out.result is None:
        raise InvestigationFailed(out.error or "investigation failed", out)
    return out.result


# ------------------------------------------------------------------ nodes


def _route(run: _Run) -> None:
    st = run.begin("route")
    if run.template not in TEMPLATES:
        run.note(f"unknown template {run.template!r}; using default_triage")
        run.template = "default_triage"
    if run.policy not in _POLICIES:
        run.note(f"unknown model policy {run.policy!r}; using deterministic")
        run.policy = POLICY_DETERMINISTIC
    run.end(st, "ok", f"template={run.template} policy={run.policy}")


def _triage(run: _Run) -> None:
    """Fetch the alert's events (code-fixed step), then derive entities/techniques deterministically."""
    tool = "get_alert_events"
    args = {"alert_id": run.ctx.alert_id}
    st = run.begin("triage", tool=tool, args=args)
    if tool not in run.ctx.allowed_tools:
        run.unavailable.append(f"{tool} not permitted for this run")
        run.end(st, "skipped", "tool not in allowed_tools")
        return
    run.check_cancel()
    run.steps_used += 1
    try:
        got = T.invoke(run.tools, tool, T.validate_args(tool, args))
        ids = run.ingest(got)
        run.called.append({"tool": tool, "args": args})
        run.end(st, "ok", f"{len(ids)} event record(s); {len(run.entities)} entities; techniques={run.techniques[:6]}", ids)
    except PermissionError as e:
        run.deny(st, tool, e)
    except Exception as e:  # tool failure: continue with what we have
        run.unavailable.append(f"{tool} failed ({type(e).__name__})")
        run.degraded = True
        run.end(st, "failed", f"{type(e).__name__}")


def _plan(run: _Run) -> list[dict[str, Any]]:
    st = run.begin("plan")
    if run.tools_denied:
        run.end(st, "skipped", "tool access denied")
        return []
    excluded = TEMPLATES[run.template]["exclude"]
    allowed = [t for t in T.PLANNABLE if t in run.ctx.allowed_tools and t not in excluded]
    steps_left = max(run.ctx.max_steps - run.steps_used - 1 - RESERVE_FOR_SYNTHESIS, 0)  # -1: the plan call itself
    if run.retrieval_pending():
        # The runbook lookup keeps its own step (see tool_budget_left). Tell the planner only what can really run: a plan that
        # uses its whole allowance must execute completely, not lose its last step and mark the run degraded.
        steps_left = max(steps_left - 1, 0)
    if not allowed or steps_left == 0:
        if allowed:  # tools exist but the budget leaves no room: evidence will be thin, say so
            run.degraded = True
            run.note("step budget too small for evidence gathering; findings rest on the alert's own events only")
        run.end(st, "skipped", "no plannable tools" if not allowed else "no step budget")
        return []
    tpl = TEMPLATES[run.template]
    payload = {
        "alert_id": run.ctx.alert_id, "allowed_tools": allowed, "steps_left": steps_left, "title": run.title,
        "entities": run.entities, "techniques": run.techniques, "already_called": run.called,
        "entity_kinds": list(tpl["entity_kinds"]),  # the deterministic planner spends the budget on these kinds first
        "tools_first": list(tpl["tools_first"]),
    }
    req = LLMRequest(
        task="plan", system=prompts.PLAN_SYSTEM, payload=payload, max_tokens=1500,
        prompt=prompts.build_plan_prompt(alert_id=run.ctx.alert_id, title=run.title, entities=run.entities, techniques=run.techniques,
                                          allowed_tools=allowed, steps_left=steps_left, already_called=run.called, focus=tpl["focus"]),
    )
    try:
        text, _ = run.call_model(req)
        raw_steps = extract_json(text)
        raw_steps = raw_steps.get("steps") if isinstance(raw_steps, dict) else None
        if not isinstance(raw_steps, list):
            raise OutputInvalid("plan has no steps list")
    except _Cancelled:
        raise
    except Exception as e:
        run.degraded = True
        run.note(f"planner output unusable ({type(e).__name__}); used deterministic plan")
        raw_steps = det.plan(payload)["steps"]

    accepted: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_steps:
        tool = item.get("tool") if isinstance(item, dict) else None
        if tool not in allowed:  # code decides: never an unknown or disallowed tool
            run.sec("planner_tool_rejected", tool=str(tool)[:64])
            continue
        try:
            args = T.validate_args(tool, item.get("args", {}))
        except T.ToolArgError as e:
            run.note(f"plan step rejected: {tool}: {e}")
            continue
        grounded = T.GROUNDED_FIELDS.get(tool, ())
        if any(str(getattr(args, f) or "").lower() not in run.known_values for f in grounded if getattr(args, f, None)):
            run.sec("planner_ungrounded_argument", tool=tool)
            run.note(f"plan step rejected: {tool} argument not grounded in the run's evidence")
            continue
        key = tool + repr(sorted(args.model_dump().items()))
        if key in seen:
            continue
        seen.add(key)
        accepted.append({"tool": tool, "args": args, "rationale": str(item.get("rationale", ""))[:200]})
        if len(accepted) >= steps_left:
            break
    first = tpl["tools_first"]
    if first:  # the playbook's order, code-enforced (stable within a tool)
        accepted.sort(key=lambda a: first.index(a["tool"]) if a["tool"] in first else len(first))
    run.end(st, "ok", f"{len(accepted)} step(s) accepted of {len(raw_steps)} proposed")
    return accepted


def _run_tool(run: _Run, node: str, step: dict[str, Any]) -> None:
    tool, args = step["tool"], step["args"]
    st = run.begin(node, tool=tool, args=args.model_dump())
    if run.tools_denied:
        run.end(st, "skipped", "tool access denied")
        return
    if run.out_of_time():
        run.end(st, "skipped", "deadline exceeded")
        return
    if not run.tool_budget_left(retrieval=(node == "retrieve")):
        run.degraded = True
        run.note("step budget exhausted; remaining tool calls skipped")
        run.end(st, "skipped", "step budget exhausted")
        return
    run.check_cancel()
    run.steps_used += 1
    try:
        got = T.invoke(run.tools, tool, args)
        ids = run.ingest(got)
        run.called.append({"tool": tool, "args": args.model_dump()})
        run.end(st, "ok", f"{len(ids)} new evidence record(s)", ids)
    except PermissionError as e:
        run.deny(st, tool, e)
    except Exception as e:
        run.unavailable.append(f"{tool} failed ({type(e).__name__})")
        run.degraded = True
        run.end(st, "failed", type(e).__name__)


def _execute_tools(run: _Run, plan: list[dict[str, Any]]) -> None:
    for step in plan:
        if step["tool"] == "search_knowledge":
            continue
        if run.tools_denied:
            break
        if run.out_of_time() or not run.tool_budget_left():
            # one visible skipped step so the trace shows why evidence gathering stopped
            _run_tool(run, "execute_tools", step)  # records "skipped" with the reason; makes no call
            break
        _run_tool(run, "execute_tools", step)


def _retrieve(run: _Run, plan: list[dict[str, Any]]) -> None:
    steps = [s for s in plan if s["tool"] == "search_knowledge"][:2]
    if not steps and "search_knowledge" in run.ctx.allowed_tools and "search_knowledge" not in TEMPLATES[run.template]["exclude"]:
        q = " ".join([run.title, *run.techniques[:4], TEMPLATES[run.template]["runbook"]]).strip() or "triage runbook"
        steps = [{"tool": "search_knowledge", "args": T.validate_args("search_knowledge", {"query": q[:500], "limit": 4}), "rationale": "default runbook lookup"}]
    for s in steps:
        if run.tools_denied or run.out_of_time() or not run.tool_budget_left(retrieval=True):
            break
        _run_tool(run, "retrieve", s)


def _views(run: _Run) -> list[dict[str, Any]]:
    order = {"event": 0, "raw_event": 0, "intel": 1, "asset": 2, "identity": 2, "vulnerability": 3, "runbook": 4, "prior_case": 5}
    evs = sorted(run.evidence.values(), key=lambda e: (order.get(e.source_type, 9), e.observed_at))[:MAX_PROMPT_EVIDENCE]
    return [prompts.evidence_view(e) for e in evs]


def technique_info(techniques: list[str]) -> dict[str, dict[str, Any]]:
    """Each technique id an event carried, resolved ONCE against the loaded ATT&CK release (triagepilot.enrichment.resolve: STIX revoked-by chains and kill-chain phases, no table kept here):
    status, current id, tactics in matrix order, and the label to show (``T1562.001 (now T1685)`` when the release revoked it; the id as written is always kept)."""
    from triagepilot.enrichment import resolve, tactics_of
    from triagepilot.enrichment import tactics as matrix

    order = {t: i for i, t in enumerate(matrix())}
    out: dict[str, dict[str, Any]] = {}
    for t in techniques:
        r = resolve(t)
        tac = sorted(tactics_of(t), key=lambda x: order.get(x, 99))
        out[t] = {"status": r.status, "current_id": r.current_id, "tactics": tac, "label": t if r.status == "current" or not r.current_id else f"{t} (now {r.current_id})"}
    return out


def _synthesize(run: _Run) -> InvestigationResult | None:
    st = run.begin("synthesize")
    views = _views(run)
    payload = {"alert_id": run.ctx.alert_id, "tenant_id": run.ctx.tenant_id, "evidence": views, "unavailable": run.unavailable, "technique_info": technique_info(run.techniques)}
    try:  # the rules-based reading of the same evidence, used by the verifier as a floor against silent de-escalation
        run.reference_verdict = det.synthesize(payload).verdict
    except Exception:  # never let the reference break the run
        run.reference_verdict = None
    base_prompt = prompts.build_synth_prompt(alert_id=run.ctx.alert_id, views=views, unavailable=run.unavailable, focus=TEMPLATES[run.template]["focus"])
    req = LLMRequest(task="synthesize", system=prompts.SYNTH_SYSTEM, prompt=base_prompt, payload=payload, max_tokens=6000)

    if run.out_of_time():  # no time for a model call: finish locally so the partial findings are not lost
        run.degraded = True
        run.note("deadline exceeded before synthesis; deterministic synthesis on partial evidence")
        result = det.synthesize(payload)
        run.usage.append(ModelUsage(provider="deterministic", model=det.DETERMINISTIC_MODEL, cost_usd=0.0, degraded=True))
        run.end(st, "ok", "deterministic synthesis (deadline)")
        return result

    text, _ = run.call_model(req)
    try:
        result = parse_result(text)
        run.end(st, "ok", f"{len(result.claims)} claim(s)")
        return result
    except OutputInvalid as e1:
        first_err = str(e1)
        run.note(f"model output invalid ({first_err[:120]}); one repair attempt")
    # exactly one bounded repair
    repair = LLMRequest(
        task="repair", system=prompts.SYNTH_SYSTEM, payload=payload, max_tokens=6000,
        prompt=base_prompt + "\n\n" + prompts.REPAIR_SUFFIX.format(error=first_err[:500]),
    )
    if run.out_of_time():  # C1: no repair call once the deadline has passed
        run.degraded = True
        run.note("deadline exceeded before the repair attempt; deterministic synthesis on partial evidence")
        result = det.synthesize(payload)
        run.usage.append(ModelUsage(provider="deterministic", model=det.DETERMINISTIC_MODEL, cost_usd=0.0, degraded=True, reason="deadline"))
        run.end(st, "ok", "deterministic synthesis (deadline before repair)")
        return result
    text2, _ = run.call_model(repair)
    try:
        result = parse_result(text2)
        run.end(st, "ok", f"{len(result.claims)} claim(s) after repair")
        return result
    except OutputInvalid as e:
        run.raw_output = text2[:20000]  # restricted to authorized operators by the backend
        run.end(st, "failed", f"invalid after repair: {str(e)[:200]}")
        return None


def _verify(run: _Run, result: InvestigationResult) -> InvestigationResult:
    st = run.begin("verify")
    verified, rep = verify(result, run.evidence, tenant_id=run.ctx.tenant_id, reference_verdict=run.reference_verdict)
    for eid in rep.injection_flags:
        run.sec("prompt_injection_suspected_in_evidence", evidence_id=eid)
    for eid in rep.invalid_evidence_ids:
        run.sec("invalid_evidence_citation", evidence_id=eid[:128])
    for v in rep.policy_violations:
        run.sec("verifier_policy_violation", violation=v)
    run.end(
        st, "ok" if rep.passed else "failed",
        f"citation_validity={rep.citation_validity} coverage={rep.claim_support_coverage} passed={rep.passed}",
    )
    return verified


__all__ = [
    "RETRIEVAL_VERSION_DEFAULT",
    "TEMPLATES",
    "get_default_gateway",
    "injection_flags",
    "run_investigation",
    "run_investigation_full",
    "set_default_gateway",
    "time",
]
