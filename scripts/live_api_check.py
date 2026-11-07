"""Live check of the hosted-model path THROUGH THE API, with a tenant's own key (spends real money, a few cents).

    TRIAGEPILOT_LIVE_TESTS=1 uv run python scripts/live_api_check.py --provider openai
    TRIAGEPILOT_LIVE_TESTS=1 uv run python scripts/live_api_check.py --provider moonshot --api-log /path/to/api.log
    TRIAGEPILOT_LIVE_TESTS=1 uv run python scripts/live_api_check.py --dry-run            # everything except PUT key and the runs

Refuses to run unless TRIAGEPILOT_LIVE_TESTS=1. The provider key is read from the repo-root ``.env`` (OPENAI_API_KEY /
MOONSHOT_API_KEY) at run time, handed only to ``PUT /v1/ai/providers/{p}/key`` and NEVER printed: every line this script emits goes
through ``scrub``. Per provider (max 2 attempts, and a second attempt only if the first failed), as a tenant admin who signs in through the stack's Keycloak (--email, password from --password-file or $TP_LIVE_PASSWORD):

  reauth -> PUT key -> POST test -> GET models -> PUT settings (allow_hosted, investigation + report_narration on that provider)
  -> ONE investigation and ONE executive report -> assertions -> (always, in ``finally``) restore deterministic settings and remove the key.

Assertions: ai_selection is hosted for the provider with no fallback reason; the verifier passed; cost is recorded when the model's
price is known, or recorded as unmetered (cost null, cost_complete false, unmetered_calls > 0) when it is not; and the key appears in none
of: run record, report (+ json/csv/html exports), audit events, usage, providers, settings, health, and the API log if ``--api-log``.
Prints per-run tokens, cost and latency. Exit codes: 0 = every assertion held first time and the cleanup succeeded; 1 = a failure;
2 = FLAKY (passed, but only on attempt 2 after a failure: printed as "FLAKY: passed on attempt 2 after <failure>").
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from keycloak_login import SignInError, reauth, sign_in

ROOT = Path(__file__).resolve().parents[1]
ENV_KEYS = {"openai": "OPENAI_API_KEY", "moonshot": "MOONSHOT_API_KEY"}
DEFAULT_MODEL = {"openai": "gpt-6-luna", "moonshot": "kimi-k3.1-pro-highspeed"}
MAX_ATTEMPTS = 2
RUN_TIMEOUT_S = 240
_SECRETS: list[str] = []


def scrub(text: object) -> str:
    out = str(text)
    for s in _SECRETS:
        if s:
            out = out.replace(s, "<redacted>")
    return out


def say(msg: str = "") -> None:
    print(scrub(msg), flush=True)


class Check(Exception):
    pass


def require(cond: object, msg: str) -> None:
    if not cond:
        raise Check(msg)


def read_env_key(env_file: Path, name: str) -> str | None:
    """Read ONE variable from the .env file without exporting it anywhere."""
    if not env_file.exists():
        return None
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() == name:
            return v.strip().strip('"').strip("'") or None
    return None


class Api:
    def __init__(self, base: str, email: str, password: str, verify: bool | str):
        self.base, self.email, self._password, self._verify = base, email, password, verify
        self.c = httpx.Client(base_url=base, timeout=60.0, verify=verify)
        self.h: dict[str, str] = {}
        self._session = None

    def login(self) -> None:
        try:
            self._session = sign_in(self.base, self.email, self._password, verify=self._verify)
        except SignInError as e:
            raise Check(f"login failed: {e}") from e
        self.h = self._session.headers

    def reauth(self) -> dict[str, str]:
        try:
            return reauth(self.base, self._session, self.email, self._password, verify=self._verify)
        except SignInError as e:
            raise Check(f"reauth failed: {e}") from e

    def get(self, path: str, **kw) -> httpx.Response:  # noqa: ANN003
        return self.c.get(path, headers=self.h, **kw)

    def post(self, path: str, body: object | None = None, headers: dict[str, str] | None = None) -> httpx.Response:
        h = {**(headers or self.h), "Idempotency-Key": uuid.uuid4().hex}
        return self.c.post(path, headers=h, json=body)


def purposes(provider: str, model: str, rec: dict) -> dict:
    det = {"provider": "deterministic", "model": "deterministic"}
    out = {}
    for p in ("investigation", "report_narration", "hunt_ranking"):
        r = rec["purposes"][p]
        base = {"max_output_tokens": r["max_output_tokens"], "timeout_s": r["timeout_s"]}
        out[p] = {"provider": provider, "model": model, **base} if p != "hunt_ranking" else {**det, **base}
    return out


def settings_body(cur: dict, **over) -> dict:  # noqa: ANN003
    keep = ("allow_hosted", "purposes", "fallback_to_deterministic", "max_cost_per_run_usd", "monthly_budget_usd", "redact_before_hosted",
            "provider_regions")
    return {**{k: cur[k] for k in keep}, **over}


def put_settings(api: Api, body: dict) -> dict:
    cur = api.get("/v1/ai/settings").json()["data"]
    r = api.c.put("/v1/ai/settings", headers={**api.h, "If-Match": str(cur["version"])}, json=body)
    require(r.status_code == 200, f"PUT settings failed ({r.status_code}): {r.text[:300]}")
    return r.json()


def wait_terminal(api: Api, path: str, timeout: float = RUN_TIMEOUT_S) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        d = api.get(path).json()["data"]
        if d["status"] not in ("queued", "running", "generating"):
            return d
        time.sleep(1.5)
    raise Check(f"{path} did not finish within {timeout:.0f}s")


def price_known(api: Api, provider: str, model: str) -> bool:
    models = api.get(f"/v1/ai/providers/{provider}/models").json()["data"]
    m = next((x for x in models if x["id"] == model), None)
    require(m is not None, f"model {model} is not in {provider}'s model list")
    return m["input_usd_per_mtok"] is not None and m["output_usd_per_mtok"] is not None


def check_selection(sel: dict | None, provider: str, what: str, priced: bool) -> None:
    require(sel is not None, f"{what}: no ai_selection recorded")
    require(sel["hosted"] is True and sel["provider"] == provider, f"{what}: not run on {provider} (resolved {sel['provider']}, reason {sel.get('reason')})")
    require(not sel.get("reason"), f"{what}: fell back ({sel.get('reason')})")
    if priced:
        require(sel.get("cost_usd") is not None and sel["cost_usd"] >= 0, f"{what}: price is known but no cost was recorded")
        require(sel.get("cost_complete") is True, f"{what}: cost_complete is false for a priced model")
    else:
        require(sel.get("cost_usd") is None and sel.get("cost_complete") is False and (sel.get("unmetered_calls") or 0) >= 1,
                f"{what}: unpriced model must be recorded as unmetered (cost null, cost_complete false, unmetered_calls >= 1): {sel}")


def one_attempt(api: Api, provider: str, model: str, priced: bool, key: str, report_rows: list[dict]) -> None:
    # ONE investigation on a fresh alert
    alerts = [a for a in api.get("/v1/alerts?limit=200").json()["data"] if a["status"] in ("new", "triaging") and a["latest_run_status"] is None]
    require(alerts, "no alert without an investigation is left; load real data first (scripts/datasets/replay.py) and let the Wazuh connector ingest it")
    t0 = time.monotonic()
    r = api.post(f"/v1/alerts/{alerts[-1]['id']}/investigations", {})
    require(r.status_code == 202, f"investigation kickoff failed ({r.status_code})")
    rid = r.json()["data"]["run_id"]
    run = wait_terminal(api, f"/v1/investigations/{rid}")
    wall = time.monotonic() - t0
    require(run["status"] in ("completed", "needs_review"), f"investigation ended {run['status']}: {run.get('error')}")
    check_selection(run.get("ai_selection"), provider, "investigation", priced)
    ver = (run.get("result") or {}).get("verifier") or {}
    require(ver.get("passed") is True, f"investigation verifier did not pass: {ver}")
    sel = run["ai_selection"]
    report_rows.append({"what": "investigation", "id": rid, "model": sel["model"], "calls": sel.get("calls"), "in": sel.get("input_tokens"),
                        "out": sel.get("output_tokens"), "tokens_complete": sel.get("tokens_complete", True), "cost_usd": sel.get("cost_usd"),
                        "latency_ms": sel.get("latency_ms"), "wall_s": round(wall, 1)})
    leaks = [("run", json.dumps(run))]
    # ONE executive report
    now = datetime.now(UTC)
    t0 = time.monotonic()
    r = api.post("/v1/reports", {"type": "executive", "params": {
        "window_from": (now - timedelta(days=7)).isoformat().replace("+00:00", "Z"), "window_to": now.isoformat().replace("+00:00", "Z"),
        "timezone": "UTC", "include_ai_summary": True}})
    require(r.status_code == 202, f"report create failed ({r.status_code})")
    repid = r.json()["data"]["report_id"]
    rep = wait_terminal(api, f"/v1/reports/{repid}", 180)
    wall = time.monotonic() - t0
    require(rep["status"] == "ready", f"report ended {rep['status']}: {rep.get('error')}")
    check_selection(rep.get("ai_selection"), provider, "report narration", priced)
    require((rep.get("ai_summary_verifier") or {}).get("passed") is True, f"report verifier did not pass: {rep.get('ai_summary_verifier')}")
    sel = rep["ai_selection"]
    report_rows.append({"what": "executive report", "id": repid, "model": sel["model"], "calls": sel.get("calls"), "in": sel.get("input_tokens"),
                        "out": sel.get("output_tokens"), "tokens_complete": sel.get("tokens_complete", True), "cost_usd": sel.get("cost_usd"),
                        "latency_ms": sel.get("latency_ms"), "wall_s": round(wall, 1)})
    leaks += [("report", json.dumps(rep))] + [(f"report export {f}", api.get(f"/v1/reports/{repid}/export", params={"format": f}).text) for f in ("json", "csv", "html")]
    # the key must be nowhere
    for name, path in (("audit events", "/v1/audit-events?limit=200"), ("usage", "/v1/ai/usage"), ("providers", "/v1/ai/providers"),
                       ("settings", "/v1/ai/settings"), ("health", "/v1/system/health"), ("overview", "/v1/overview"),
                       ("investigations", "/v1/investigations?limit=50")):
        leaks.append((name, api.get(path).text))
    for name, blob in leaks:
        require(key not in blob, f"KEY FOUND in {name}")


def run_provider(api: Api, provider: str, model: str, env_file: Path, dry: bool, api_log: Path | None) -> dict:
    result: dict = {"provider": provider, "model": model, "ok": False, "rows": [], "notes": []}
    key = read_env_key(env_file, ENV_KEYS[provider])
    if key:
        _SECRETS.append(key)
    if not dry:
        require(key, f"{ENV_KEYS[provider]} is not set in {env_file}")
    before = api.get("/v1/ai/settings").json()["data"]
    put_key_done = False
    try:
        rec = api.get("/v1/ai/settings").json()["meta"]["recommended"]
        if not dry:
            r = api.c.put(f"/v1/ai/providers/{provider}/key", headers=api.reauth(), json={"api_key": key})
            require(r.status_code == 200, f"PUT key failed ({r.status_code})")
            put_key_done = True
            require(key not in r.text and r.json()["data"]["key_last4"] == key[-4:], "key response is wrong or echoes the key")
            t = api.post(f"/v1/ai/providers/{provider}/test").json()["data"]
            require(t["ok"] is True, f"provider test failed: {t['status']} ({t.get('error_category')})")
            result["notes"].append(f"test ok in {t['latency_ms']} ms, {t['models_found']} models")
        priced = price_known(api, provider, model)
        result["notes"].append(f"model {model}: price {'known' if priced else 'UNKNOWN (expects unmetered)'}")
        body = settings_body(before, allow_hosted=True, purposes=purposes(provider, model, rec), max_cost_per_run_usd=0.25,
                             monthly_budget_usd=1.0, fallback_to_deterministic=False,  # a failure must surface, not hide behind rules
                             provider_regions={**before.get("provider_regions", {}), **({"moonshot": "global"} if provider == "moonshot" else {})})
        resp = put_settings(api, body)
        for w in resp["meta"].get("warnings", []):
            result["notes"].append(f"warning: {w}")
        health = api.get("/v1/system/health").json()["data"]["model_gateway"]["purposes"]
        if dry:
            require(health["investigation"]["provider"] == "deterministic" and health["investigation"]["reason"] == "key_missing",
                    f"dry run: expected key_missing fallback, got {health['investigation']}")
            result["notes"].append("dry run: settings round-trip and key_missing resolution verified; no key stored, no run started")
            result["ok"] = True
            return result
        require(health["investigation"]["provider"] == provider, f"health resolves investigation to {health['investigation']}")
        last_err = None
        first_failure = ""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            result["rows"] = []
            try:
                one_attempt(api, provider, model, priced, key, result["rows"])
                if api_log is not None:
                    require(key not in api_log.read_text(encoding="utf-8", errors="replace"), f"KEY FOUND in {api_log}")
                result["ok"], last_err = True, None
                result["notes"].append(f"passed on attempt {attempt}")
                break
            except Check as e:
                last_err = f"attempt {attempt}: {scrub(e)}"
                first_failure = first_failure or last_err
                result["notes"].append(last_err)
                if "KEY FOUND" in str(e):
                    break  # never retry a leak
        if last_err:
            result["error"] = last_err
        elif attempt > 1:  # passed, but only after a failure: report it loudly instead of letting the retry hide it
            result["flaky"] = f"FLAKY: passed on attempt {attempt} after {first_failure}"
            result["notes"].append(result["flaky"])
    except Check as e:
        result["error"] = scrub(e)
    finally:  # ALWAYS restore: deterministic, hosted off, key removed
        try:
            cur = api.get("/v1/ai/settings").json()["data"]
            restore = settings_body(before, allow_hosted=False, purposes=before["purposes"])
            restore["monthly_budget_usd"] = before.get("monthly_budget_usd")
            put_settings(api, restore)
            result["notes"].append("settings restored (allow_hosted false)")
            _ = cur
        except Exception as e:  # noqa: BLE001
            result["ok"] = False
            result["cleanup_error"] = f"FAILED to restore settings: {scrub(e)}"
        if put_key_done:
            try:
                r = api.c.post(f"/v1/ai/providers/{provider}/key/remove", headers={**api.reauth(), "Idempotency-Key": uuid.uuid4().hex},
                               json={"reason": "live check finished"})
                require(r.status_code == 200, f"remove key failed ({r.status_code})")
                result["notes"].append("key removed")
            except Exception as e:  # noqa: BLE001
                result["ok"] = False
                result["cleanup_error"] = (result.get("cleanup_error", "") + f" FAILED to remove key: {scrub(e)}").strip()
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=sorted(ENV_KEYS), help="one provider (default: both)")
    ap.add_argument("--model", help="override the default model for --provider")
    ap.add_argument("--dry-run", action="store_true", help="everything except PUT key and the runs")
    ap.add_argument("--base-url", default="https://triagepilot.localhost:8443")
    ap.add_argument("--ca-file", help="CA bundle to trust (the stack's local CA root)")
    ap.add_argument("--email", required=True, help="a tenant admin user that exists in the Keycloak realm")
    ap.add_argument("--password-file", help="file holding that user's Keycloak password (else $TP_LIVE_PASSWORD)")
    ap.add_argument("--env-file", type=Path, default=ROOT / ".env")
    ap.add_argument("--api-log", type=Path, help="API log file to scan for the key afterwards")
    a = ap.parse_args()
    if os.environ.get("TRIAGEPILOT_LIVE_TESTS") != "1":
        print("refusing to run: this spends real money. Set TRIAGEPILOT_LIVE_TESTS=1 to opt in.", file=sys.stderr)
        return 2
    if a.model and not a.provider:
        print("--model needs --provider", file=sys.stderr)
        return 2
    providers = [a.provider] if a.provider else sorted(ENV_KEYS)
    try:
        password = a.password_file and Path(a.password_file).read_text(encoding="utf-8").strip() or os.environ["TP_LIVE_PASSWORD"]
    except (KeyError, OSError):
        print("no password: pass --password-file or set TP_LIVE_PASSWORD", file=sys.stderr)
        return 2
    _SECRETS.append(password)  # every line this script prints goes through scrub
    api = Api(a.base_url, a.email, password, a.ca_file or True)
    try:
        api.login()
    except (Check, httpx.HTTPError) as e:
        print(f"cannot log in to {a.base_url}: {type(e).__name__}", file=sys.stderr)
        return 2
    results = [run_provider(api, p, a.model or DEFAULT_MODEL[p], a.env_file, a.dry_run, a.api_log) for p in providers]
    say("\n=== live API check ===" + (" (dry run)" if a.dry_run else ""))
    bad = 0
    for r in results:
        say(f"\n[{r['provider']}] model={r['model']} -> {'PASS' if r['ok'] else 'FAIL'}")
        for n in r["notes"]:
            say(f"  - {n}")
        for row in r["rows"]:
            say(f"  {row['what']:17} {row['id']}  calls={row['calls']} in={row['in']} out={row['out']}{'' if row['tokens_complete'] else ' (some calls reported no tokens)'} cost_usd={row['cost_usd']} "
                f"model_latency_ms={row['latency_ms']} wall_s={row['wall_s']}")
        for k in ("error", "cleanup_error"):
            if r.get(k):
                say(f"  ! {k}: {r[k]}")
        if r.get("flaky"):
            say(f"  ! {r['flaky']}")
        bad += 0 if r["ok"] else 1
    if bad:
        return 1
    return 2 if any(r.get("flaky") for r in results) else 0  # 2 = passed, but flaky: do not treat as a clean pass


if __name__ == "__main__":
    sys.exit(main())
