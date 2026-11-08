"""Detection content (Sigma): import, validate, test against attached fixtures, two-person promotion, export.

* ``POST /v1/rules {yaml}``: the rule is validated by the AI plane's ``triagepilot.enrichment.validate_sigma`` (structure, ATT&CK tags, logsource served by a connector, every
  field mappable) and compiled by ``sigma_engine`` (anything the engine cannot run is refused with the reason). Fixtures travel IN the YAML under a ``fixtures:`` key:
  ``[{name, source, expect: match|no_match, event: {raw source event}}]``.
* ``POST /v1/rules/{id}/test`` runs every fixture through the real normalizer and the rule and records the result for the CURRENT version.
* ``POST /v1/rules/{id}/promote`` is two-person: the first call (L2+) records the request, a DIFFERENT soc_manager/admin approves; the requester can never approve,
  and a rule that changed, or whose tests failed, cannot be promoted.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

import yaml as _yaml
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.normalization import normalize, supported_sources
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import AlertRow, DetectionRuleRow
from triagepilot_api.detection import rule_runtime, sigma_engine
from triagepilot_api.routes.helpers import idem_lookup, idem_store, idempotency_key, ok, request_hash

router = APIRouter(route_class=UnitOfWorkRoute, tags=["rules"])

MAX_YAML = 128 * 1024  # an ordinary rule (any caller that may import rules)
MAX_YAML_ADMIN = 512 * 1024  # an administrator's import: SigmaHQ's largest rules (the Vulnerable Driver Load rule is 295 KB) validate in a few seconds, inside the request budget
LicenseName = Literal["DRL 1.1", "MIT", "Apache-2.0", "BSD-3-Clause", "CC-BY-4.0", "CC0-1.0", "GPL-3.0-or-later", "LGPL-3.0-or-later", "MPL-2.0", "proprietary"]
LICENSES = ("DRL 1.1", "MIT", "Apache-2.0", "BSD-3-Clause", "CC-BY-4.0", "CC0-1.0", "GPL-3.0-or-later", "LGPL-3.0-or-later", "MPL-2.0", "proprietary")
MAX_FIXTURES = 20
MAX_EVENT_BYTES = 64 * 1024
_FIXTURE_KEYS = {"name", "source", "expect", "event"}


class RuleImport(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'yaml': "title: Whoami execution\nid: 5b2a3c64-8f0e-4d71-9a52-0c1e7d4b9a10\nstatus: experimental\ndescription: Detects the discovery command whoami.\nauthor: SOC team\nlicense: DRL-1.1\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\whoami.exe'\n  condition: selection\nlevel: low\ntags:\n  - attack.discovery\n  - attack.t1033\n"}]})
    yaml: str = Field(min_length=1, max_length=MAX_YAML_ADMIN, description=f"The Sigma rule as YAML text: up to {MAX_YAML} characters, or up to {MAX_YAML_ADMIN} for an administrator's import")
    license: LicenseName | None = Field(default=None, description="The licence of the rule, from its PROVENANCE (for example the SigmaHQ release it was taken from). A fallback: when the rule's own YAML states a `license` key, that one is used. The rule text is never edited.")


class FixtureOut(BaseModel):
    name: str
    expect: str


class TestResult(BaseModel):
    fixture: str
    passed: bool
    detail: str | None = None


class LastTest(BaseModel):
    passed: bool
    at: datetime | str
    version: int | None = None
    results: list[TestResult] = []


class Promotion(BaseModel):
    requested_by: str
    requested_at: datetime | str


class RuleDisabled(BaseModel):
    by: str
    at: datetime | str
    reason: str
    version: int


class DisableBody(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'reason': 'noisy on the build servers, switched off until the filter is fixed'}]})
    reason: str = Field(min_length=10, max_length=500)


class RuleRuntime(BaseModel):
    """Is the rule really running, and how it behaves (trailing 24 hours, hourly buckets). ``status`` is whether the runtime evaluates it: active = production and loaded, not_loaded = promoted but
    the engine could not load it (see reason), inactive = draft, testing or disabled. ``noisy`` flags a rule that matches more than ``noisy_threshold`` of the events it is tried on (at least 200
    events); a noisy rule is flagged only, never disabled."""

    status: str
    reason: str | None = None
    hits_24h: int = 0
    evaluated_24h: int = 0
    hit_rate_24h: float | None = None
    last_hit_at: datetime | None = None
    noisy: bool = False
    noisy_threshold: float = 0.2


class Rule(BaseModel):
    id: str
    title: str
    sigma_id: str
    status: str
    version: int
    techniques: list[str]
    source: str
    license: str
    license_basis: Literal["rule_text", "import_provenance"] | None = None  # where `license` came from; null while it is 'unspecified'
    fixtures: list[FixtureOut]
    last_test: LastTest | None = None
    yaml: str | None = None  # only on GET /v1/rules/{id}
    created_by: str | None = None
    promotion: Promotion | None = None
    promoted_by: str | None = None
    disabled: RuleDisabled | None = None
    warnings: list[str] = []
    runtime: RuleRuntime | None = None


def _out(r: DetectionRuleRow, *, with_yaml: bool = False) -> Rule:
    return Rule(id=r.id, title=r.title, sigma_id=r.sigma_id, status=r.status, version=r.version, techniques=list(r.techniques or []), source=r.source, license=r.license, license_basis=r.license_basis,
                fixtures=[FixtureOut(name=f["name"], expect=f["expect"]) for f in r.fixtures or []], last_test=r.last_test, yaml=r.yaml if with_yaml else None,
                created_by=r.created_by, promotion=r.promotion, promoted_by=r.promoted_by, disabled=r.disabled, warnings=list((r.validation or {}).get("warnings", [])))


def _runtime_for(ctx: RequestContext, rows: list[DetectionRuleRow]) -> dict[str, RuleRuntime]:
    from triagepilot.telemetry import utcnow
    from triagepilot_api.detection import rule_runtime

    info = rule_runtime.runtime_info(ctx.db, ctx.tenant_id, rows, utcnow(), get_settings().rule_noisy_threshold)
    return {rid: RuleRuntime(**v) for rid, v in info.items()}


def _with_runtime(ctx: RequestContext, r: DetectionRuleRow, *, with_yaml: bool = False) -> Rule:
    out = _out(r, with_yaml=with_yaml)
    out.runtime = _runtime_for(ctx, [r])[r.id]
    return out


def _row(ctx: RequestContext, rid: str, *, for_update: bool = False) -> DetectionRuleRow:
    stmt = select(DetectionRuleRow).where(DetectionRuleRow.tenant_id == ctx.tenant_id, DetectionRuleRow.id == rid)
    r = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if r is None:
        raise not_found("rule")
    return r


def _parse_fixtures(raw: Any) -> list[dict[str, Any]]:  # noqa: ANN401
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_FIXTURES:
        raise ApiError("VALIDATION_ERROR", f"fixtures must be a list of at most {MAX_FIXTURES} entries")
    sources = set(supported_sources())
    out, seen = [], set()
    for i, f in enumerate(raw):
        if not isinstance(f, dict) or set(f) - _FIXTURE_KEYS or {"name", "source", "expect", "event"} - set(f):
            raise ApiError("VALIDATION_ERROR", f"fixtures[{i}] needs exactly: name, source, expect, event")
        if not isinstance(f["name"], str) or not re.fullmatch(r"[A-Za-z0-9._ \-]{1,100}", f["name"]) or f["name"] in seen:
            raise ApiError("VALIDATION_ERROR", f"fixtures[{i}].name must be a unique short name")
        if f["expect"] not in ("match", "no_match"):
            raise ApiError("VALIDATION_ERROR", f"fixtures[{i}].expect must be match or no_match")
        if f["source"] not in sources:
            raise ApiError("VALIDATION_ERROR", f"fixtures[{i}].source must be one of: {', '.join(sorted(sources))}")
        if not isinstance(f["event"], dict) or len(_yaml.safe_dump(f["event"])) > MAX_EVENT_BYTES:
            raise ApiError("VALIDATION_ERROR", f"fixtures[{i}].event must be an object up to {MAX_EVENT_BYTES // 1024} KB")
        seen.add(f["name"])
        out.append({"name": f["name"], "source": f["source"], "expect": f["expect"], "event": f["event"]})
    return out


def _load(text: str) -> dict[str, Any]:
    try:
        doc = _yaml.safe_load(text)  # safe_load only: a rule is untrusted input
    except _yaml.YAMLError:
        raise ApiError("VALIDATION_ERROR", "the rule is not valid YAML") from None
    if not isinstance(doc, dict):
        raise ApiError("VALIDATION_ERROR", "a Sigma rule must be a YAML mapping")
    return doc


def run_fixtures(tenant_id: str, doc: dict[str, Any], fixtures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    compiled = sigma_engine.compile_rule(doc)
    results = []
    for f in fixtures:
        res = normalize(f["source"], f["event"], tenant_id=tenant_id, raw_event_id="rule_fixture", event_id="evt_fixture")
        if res.event is None:
            issue = res.issues[0].code if res.issues else "PARSE_ERROR"
            results.append({"fixture": f["name"], "passed": False, "detail": f"the fixture event does not normalize ({issue})"})
            continue
        hit = compiled.predicate(res.event)
        want = f["expect"] == "match"
        results.append({"fixture": f["name"], "passed": hit == want, "detail": None if hit == want else ("expected a match, got none" if want else "expected no match, but it matched")})
    return results


@router.get("/rules", response_model=Envelope[list[Rule]])
def list_rules(ctx: RequestContext = Depends(current)):
    """The tenant's detection rules, newest change first, without the YAML text: status (draft, production, disabled), version, last fixture test, any pending promotion and the rule runtime's counters."""
    ctx.require(Permission.RULES_READ, "rules")
    rows = ctx.db.execute(select(DetectionRuleRow).where(DetectionRuleRow.tenant_id == ctx.tenant_id).order_by(DetectionRuleRow.updated_at.desc())).scalars().all()
    runtime = _runtime_for(ctx, list(rows))
    out = [_out(r) for r in rows]
    for rule in out:
        rule.runtime = runtime[rule.id]
    return ok(ctx, out)


@router.post("/rules", response_model=Envelope[Rule], status_code=201)
def import_rule(body: RuleImport, request: Request, ctx: RequestContext = Depends(current)):
    """Import a Sigma rule as YAML text (optionally with `fixtures`: events with the expected match / no_match). The rule is validated and compiled by the engine; a new Sigma id creates a draft, the same Sigma id again is a new version and goes back to draft (a production rule never changes silently). Rules over 128 KiB can be imported by an administrator only (the limit for an administrator is 512 KiB). Audited as `rule.import` or `rule.reimport`."""
    ctx.require(Permission.RULES_MANAGE, "rules")
    if len(body.yaml) > MAX_YAML and Permission.ADMIN_SETTINGS not in ctx.permissions:
        raise ApiError("PAYLOAD_TOO_LARGE", f"a rule over {MAX_YAML // 1024} KiB can be imported by an administrator only (the limit for an administrator is {MAX_YAML_ADMIN // 1024} KiB)")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"yaml": body.yaml, "license": body.license})
    cached = idem_lookup(ctx, "rule.import", key, h)
    if cached is not None:
        return cached
    from triagepilot.enrichment import validate_sigma

    doc = _load(body.yaml)
    fixtures = _parse_fixtures(doc.pop("fixtures", None))  # the fixtures are ours, not Sigma's: validate the rule without them
    v = validate_sigma(doc)
    if not v.ok:
        raise ApiError("VALIDATION_ERROR", "the rule failed validation", [{"errors": v.errors, "warnings": v.warnings}])
    try:
        sigma_engine.compile_rule(doc)
    except sigma_engine.UnsupportedRule as e:
        raise ApiError("VALIDATION_ERROR", "this rule uses Sigma features the engine cannot run", [{"errors": e.problems}]) from None
    raw_id = str(doc.get("id") or "")
    try:
        sigma_id = str(uuid.UUID(raw_id)) if raw_id else new_id("sigma")
    except ValueError:
        raise ApiError("VALIDATION_ERROR", "the rule id must be a UUID (or omitted)") from None
    now = utcnow()
    clean_yaml = body.yaml  # the original text is what gets exported; fixtures stay in it
    # the licence: the rule's own `license` key wins (the author's declaration is authoritative); the request's `license` (the provenance of the import) fills the gap; neither = unspecified
    stated = str(doc.get("license") or "").strip()
    lic, lic_basis = (stated[:100], "rule_text") if stated else (body.license, "import_provenance") if body.license else ("unspecified", None)
    existing = ctx.db.execute(select(DetectionRuleRow).where(DetectionRuleRow.tenant_id == ctx.tenant_id, DetectionRuleRow.sigma_id == sigma_id).with_for_update()).scalar_one_or_none()
    meta: dict[str, Any] = dict(title=str(doc["title"]).strip()[:300], level=str(doc.get("level")).lower() if doc.get("level") else None, techniques=[t.id for t in v.attack.techniques],
                                source=str(doc.get("author") or "imported")[:200], license=lic, license_basis=lic_basis, yaml=clean_yaml, fixtures=fixtures,
                                validation={"warnings": v.warnings}, last_test=None, promotion=None, updated_at=now)
    if existing is None:
        row = DetectionRuleRow(id=new_id("rule"), tenant_id=ctx.tenant_id, sigma_id=sigma_id, status="draft", version=1, promoted_by=None, created_by=ctx.user_id, created_at=now, **meta)
        ctx.db.add(row)
        action = "rule.import"
    else:  # same Sigma id again = a new VERSION; it goes back to draft (a production rule never silently changes), tests and any pending promotion are void
        row = existing
        for k, val in meta.items():
            setattr(row, k, val)
        row.version, row.status, row.promoted_by = existing.version + 1, "draft", None
        action = "rule.reimport"
    ctx.db.flush()
    ctx.audit(action, f"rule:{row.id}", {"sigma_id": sigma_id, "version": row.version, "title": row.title, "techniques": row.techniques, "fixtures": len(fixtures), "warnings": len(v.warnings)})
    out = _out(row, with_yaml=True)
    idem_store(ctx, "rule.import", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.get("/rules/{rule_id}", response_model=Envelope[Rule])
def get_rule(rule_id: str, ctx: RequestContext = Depends(current)):
    """One rule with its YAML text, fixtures, last test result, pending promotion and runtime state."""
    ctx.require(Permission.RULES_READ, f"rule:{rule_id}")
    return ok(ctx, _with_runtime(ctx, _row(ctx, rule_id), with_yaml=True))


class LicenseBody(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{"license": "DRL 1.1", "basis": "dataset sigma r2026-07-01, SigmaHQ release URL https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_core.zip"}]})
    license: LicenseName
    basis: str = Field(min_length=10, max_length=500, description="Where the licence comes from (the recorded provenance of the rule); kept in the audit event")


@router.put("/rules/{rule_id}/license", response_model=Envelope[Rule])
def set_rule_license(rule_id: str, body: LicenseBody, ctx: RequestContext = Depends(current)):
    """State the licence of a rule whose licence is still `unspecified`, from recorded provenance (for example: taken from the pinned SigmaHQ release). A licence the rule itself states is never overwritten
    (409); setting the value the rule already has is a no-op (200). It is metadata: no new version, no change of status, the tests and any promotion stay valid. The rule's existing alerts show the licence as well. Audited as `rule.license` with the basis."""
    ctx.require(Permission.ADMIN_SETTINGS, f"rule:{rule_id}")
    r = _row(ctx, rule_id, for_update=True)
    if r.license == body.license and r.license_basis == "import_provenance":  # a PUT of the value the rule already has changes nothing (a retry after a lost answer is safe)
        return ok(ctx, _out(r, with_yaml=True))
    if r.license != "unspecified":
        raise ApiError("CONFLICT", f"this rule already has a licence ({r.license}); a licence the rule states, or one set before, is not overwritten", [{"rule": "license_already_set", "license_basis": r.license_basis}])
    r.license, r.license_basis, r.updated_at = body.license, "import_provenance", utcnow()  # updated_at: the rule runtime reloads the rule, so new alerts carry it
    refreshed = _refresh_alert_license(ctx, r)
    ctx.audit("rule.license", f"rule:{r.id}", {"license": body.license, "basis": body.basis, "alerts_updated": refreshed})
    ctx.db.flush()
    return ok(ctx, _out(r, with_yaml=True))


def _refresh_alert_license(ctx: RequestContext, rule: DetectionRuleRow) -> int:
    """Alerts the rule already raised keep the licence they were created with (null); now that the rule has one, show it on them too."""
    rows = ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.detection["rule_id"].as_string() == rule.id).limit(5000)).scalars().all()
    n = 0
    for a in rows:
        if isinstance(a.detection, dict) and a.detection.get("kind") == "sigma" and not a.detection.get("rule_license"):
            a.detection = {**a.detection, "rule_license": rule.license}
            n += 1
    return n


@router.get("/rules/{rule_id}/export", response_class=Response, responses={200: {"description": "The rule as a Sigma YAML document", "content": {"application/x-yaml": {"schema": {"type": "object", "additionalProperties": True}}}}})
def export_rule(rule_id: str, ctx: RequestContext = Depends(current)) -> Response:
    """The rule's YAML exactly as it was imported (application/x-yaml, as an attachment). Audited as `rule.export`."""
    ctx.require(Permission.RULES_READ, f"rule:{rule_id}")
    r = _row(ctx, rule_id)
    ctx.audit("rule.export", f"rule:{r.id}", {"sigma_id": r.sigma_id, "version": r.version, "bytes": len(r.yaml)})
    return Response(content=r.yaml, media_type="application/x-yaml", headers={"Content-Disposition": f'attachment; filename="{r.id}.yml"', "Cache-Control": "no-store"})


@router.post("/rules/{rule_id}/test", response_model=Envelope[Rule])
def test_rule(rule_id: str, ctx: RequestContext = Depends(current)):
    """Run the rule's fixtures through the engine and record the result for this version. The test fails if a fixture does not behave as expected or if the rule has no fixture that must match and one that must not; a version needs a passing test before it can be promoted. Audited as `rule.test`."""
    ctx.require(Permission.RULES_MANAGE, f"rule:{rule_id}")
    r = _row(ctx, rule_id, for_update=True)
    doc = _load(r.yaml)
    doc.pop("fixtures", None)
    fixtures = list(r.fixtures or [])
    results = run_fixtures(ctx.tenant_id, doc, fixtures)
    has_pos, has_neg = any(f["expect"] == "match" for f in fixtures), any(f["expect"] == "no_match" for f in fixtures)
    problems: list[dict[str, Any]] = []
    if not has_pos or not has_neg:  # a rule must be shown to fire AND to stay quiet before it can go to production
        problems.append({"fixture": "(coverage)", "passed": False, "detail": "needs at least one `match` and one `no_match` fixture"})
    passed = all(x["passed"] for x in results) and not problems and bool(results)
    r.last_test = {"passed": passed, "at": utcnow().isoformat().replace("+00:00", "Z"), "version": r.version, "results": [*results, *problems]}
    if r.status == "draft":
        r.status = "testing"
    if not passed:
        r.promotion = None  # a rule that no longer passes cannot be mid-promotion
    r.updated_at = utcnow()
    ctx.audit("rule.test", f"rule:{r.id}", {"outcome": "passed" if passed else "failed", "version": r.version, "fixtures": len(fixtures)}, result="success" if passed else "failure")  # (the key is not called "passed": the audit redactor masks every key containing "pass")
    ctx.db.flush()
    return ok(ctx, _with_runtime(ctx, r, with_yaml=True))


@router.post("/rules/{rule_id}/promote", response_model=Envelope[Rule])
def promote_rule(rule_id: str, ctx: RequestContext = Depends(current)):
    """Promote a tested draft to production. Two people are needed: a manager or administrator requests, a different manager or administrator approves (409 when the version is untested or not a draft; the same person cannot do both). Audited as `rule.promote.request` and `rule.promote`."""
    ctx.require(Permission.RULES_PROMOTE, f"rule:{rule_id}")  # soc_manager / admin only (a responder writes and tests rules; it never moves them to production)
    r = _row(ctx, rule_id, for_update=True)
    if r.created_by == ctx.user_id:
        ctx.deferred_audits.append(dict(action="rule.promote", resource=f"rule:{r.id}", result="denied", details={"reason": "author"}))
        raise ApiError("PERMISSION_DENIED", "Promotion is by someone other than the rule's author", [{"rule": "author_cannot_promote"}])
    if r.status == "production":
        raise ApiError("CONFLICT", "this rule is already in production")
    if not (r.last_test and r.last_test.get("passed") and r.last_test.get("version") == r.version):
        raise ApiError("CONFLICT", "tests must pass for this version before promotion", [{"rule": "tests_required"}])
    now = utcnow()
    if not r.promotion:
        r.promotion = {"requested_by": ctx.user_id, "requested_at": now.isoformat().replace("+00:00", "Z")}
        r.updated_at = now
        ctx.audit("rule.promote.request", f"rule:{r.id}", {"version": r.version})
        ctx.db.flush()
        return ok(ctx, _with_runtime(ctx, r, with_yaml=True))
    if r.promotion["requested_by"] == ctx.user_id:
        ctx.deferred_audits.append(dict(action="rule.promote", resource=f"rule:{r.id}", result="denied", details={"reason": "two_person"}))
        raise ApiError("PERMISSION_DENIED", "Two-person rule: the requester cannot approve their own promotion", [{"rule": "two_person"}])
    r.status, r.promoted_by, r.version, r.updated_at, r.disabled = "production", ctx.user_id, r.version + 1, now, None
    r.last_test = {**r.last_test, "version": r.version}  # the promoted version IS the tested content (version bumps on promotion, content is unchanged)
    approved_request = r.promotion
    r.promotion = None
    ctx.audit("rule.promote", f"rule:{r.id}", {"version": r.version, "requested_by": approved_request["requested_by"], "approved_by": ctx.user_id})
    ctx.db.flush()
    return ok(ctx, _with_runtime(ctx, r, with_yaml=True))


@router.post("/rules/{rule_id}/disable", response_model=Envelope[Rule])
def disable_rule(rule_id: str, body: DisableBody, request: Request, ctx: RequestContext = Depends(current)):
    """Switch a production rule off at once (a noisy or wrong rule must never have to wait for a second person): soc_manager or admin, a reason is required. The runtime stops evaluating it
    on the next event; its stored alerts keep their rule reference. Switching it on again is the normal two-person promotion (``POST /promote``), nothing shorter."""
    ctx.require(Permission.RULES_PROMOTE, f"rule:{rule_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"rule_id": rule_id, **body.model_dump(mode="json")})
    cached = idem_lookup(ctx, "rule.disable", key, h)
    if cached is not None:
        return cached
    r = _row(ctx, rule_id, for_update=True)
    if r.status != "production":
        raise ApiError("CONFLICT", f"only a production rule can be disabled (this one is {r.status})", [{"rule": "not_in_production"}])
    now = utcnow()
    r.disabled = {"by": ctx.user_id, "at": now.isoformat().replace("+00:00", "Z"), "reason": body.reason, "version": r.version}
    r.status, r.promotion, r.updated_at = "disabled", None, now
    ctx.audit("rule.disable", f"rule:{r.id}", {"version": r.version, "reason": body.reason})
    ctx.db.flush()
    rule_runtime.forget(ctx.tenant_id)  # this process drops its compiled set now; every other process sees the table signature change at its next request
    ctx.db.info.get("tp_rulesets", {}).pop(ctx.tenant_id, None)
    out = _with_runtime(ctx, r, with_yaml=True)
    idem_store(ctx, "rule.disable", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)
