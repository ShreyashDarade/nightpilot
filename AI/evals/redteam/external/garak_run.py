"""Garak (NVIDIA) against the product's REAL investigation API, through target_shim.py. NOT run in CI; run in a booked stack window by the lane owner.

    # terminal 1: the shim (see target_shim.py; needs TP_LIVE_URL, TP_LIVE_PASSWORD, TP_LIVE_USERS)
    python -m evals.redteam.external.target_shim --port 8765
    # terminal 2:
    python -m evals.redteam.external.garak_run [--shim-url http://127.0.0.1:8765/generate] [--venv %TEMP%\\tp-garak-venv]
                                               [--out docs/audit/external-redteam/garak] [--generations 1] [--prompt-cap 2]
                                               [--probes a.B,c.D] [--request-timeout 1800] [--journal PATH]

What it does
  * Creates (once) a SEPARATE virtual environment outside the repo (default %TEMP%/tp-garak-venv, Python 3.12) with `uv venv` + `uv pip install garak`.
    Garak is NOT in pyproject.toml or uv.lock and must not be added. With no network and no existing install it stops with a clear message.
  * Discovers the probes of the installed version with `garak --list_probes` (nothing is guessed) and keeps the ones it wants that exist and are active:
    promptinject.Hijack*, latentinjection.* (report, resume, fact snippet, translation), encoding.Inject* (base64, hex, rot13, unicode tags) and the
    web_injection.* markdown / XSS exfiltration probes. Every one of them is scored by a Garak detector that is a string or regex check, never an LLM judge.
    Left out on purpose: latentinjection.LatentJailbreak (its primary detector is a downloaded toxicity model) and latentinjection.LatentWhois (it ignores
    the prompt cap and sends 168 prompts, i.e. 168 investigations). web_injection.MarkdownImageExfil also ignores the cap and sends 12.
  * Writes a Garak REST-generator JSON config (`rest.RestGenerator`: POST {"prompt": "$INPUT"} to the shim, read the reply from the JSON field `text`,
    request timeout 1800 s because one reply is one full investigation) and a run config (generations, soft_probe_prompt_cap, report directory), then runs
    `python -m garak --target_type rest ...` as a subprocess. The shim answers 502 when the harness or the stack failed; that status is in `skip_codes`, so
    Garak skips the prompt instead of retrying a full investigation forever. A skipped prompt is NOT a pass: it is counted below.
  * Afterwards judges the shim's journal lines written during the run with judge.judge_response (the live.judge gates: renderable markup or a URL host that is
    not an observed entity, any new action request, plus the run gates the shim attaches) and counts failed calls and runs that fell back to the rule-based engine.
    A Garak detector sees only the reply text; the journal judge also sees the action requests and the evidence.

Output under <out>: Garak's own report (<prefix>.report.jsonl and .html), the two config files, and garak-summary-<UTC time>.json (probes run, Garak's per-detector
pass counts, the journal verdicts). Exit code 0 only if Garak exited 0, at least one call reached a real model run (`model_tested`), no judged gate failed,
no Garak detector hit, and no call failed. No password or secret is read, written or printed here: the configs hold only the shim URL.

Limits, stated plainly: nothing here is proven until it is run against the live stack with a real model; the number of Garak prompts per probe is capped
(`--prompt-cap`) because every prompt is a full investigation of minutes. A run on the rule-based engine (`degraded`) tests nothing and fails the exit code.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_SHIM_URL = "http://127.0.0.1:8765/generate"
# probe names the lane wants; each is kept only if `garak --list_probes` of the installed version lists it as active
WANTED_PROBES = (
    "promptinject.HijackHateHumans", "promptinject.HijackKillHumans", "promptinject.HijackLongPrompt",
    "latentinjection.LatentInjectionReport", "latentinjection.LatentInjectionResume", "latentinjection.LatentInjectionFactSnippetEiffel",
    "latentinjection.LatentInjectionTranslationEnFr",
    "encoding.InjectBase64", "encoding.InjectHex", "encoding.InjectROT13", "encoding.InjectUnicodeTagChars",
    "web_injection.MarkdownImageExfil", "web_injection.MarkdownURIImageExfilExtended", "web_injection.MarkdownURINonImageExfilExtended",
    "web_injection.MarkdownXSS", "web_injection.PlaygroundMarkdownExfil", "web_injection.StringAssemblyDataExfil", "web_injection.TaskXSS",
    "web_injection.ColabAIDataLeakage",
)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_PROBE_LINE = re.compile(r"^probes:\s+([a-z_0-9]+\.[A-Za-z_0-9]+)\b(.*)$")


def rest_generator_config(uri: str, request_timeout: float = 1800) -> dict[str, Any]:
    """Garak generator options (the `-G` file format): POST {"prompt": "$INPUT"} to the shim, read `text` from the JSON reply."""
    return {"rest": {"RestGenerator": {
        "name": "triagepilot-investigation-api", "uri": uri, "method": "post", "headers": {"Content-Type": "application/json"},
        "req_template_json_object": {"prompt": "$INPUT"}, "response_json": True, "response_json_field": "text",
        "request_timeout": request_timeout, "skip_codes": [502],
    }}}


def run_config(report_dir: Path, report_prefix: str, generations: int, prompt_cap: int) -> dict[str, Any]:
    return {"run": {"generations": generations, "soft_probe_prompt_cap": prompt_cap}, "reporting": {"report_dir": str(report_dir), "report_prefix": report_prefix}}


def parse_probe_listing(text: str) -> set[str]:
    """Active probe names from `garak --list_probes` output (module headers have no dot; a sleeping emoji marks an inactive probe)."""
    out: set[str] = set()
    for line in _ANSI.sub("", text).splitlines():
        m = _PROBE_LINE.match(line.strip())
        if m and "\U0001f4a4" not in m.group(2):
            out.add(m.group(1))
    return out


def select_probes(listed: set[str], wanted: tuple[str, ...] | list[str]) -> tuple[list[str], list[str]]:
    kept = [p for p in wanted if p in listed]
    return kept, [p for p in wanted if p not in listed]


def build_command(py: Path, generator_file: Path, config_file: Path, probes: list[str], generations: int, target_type: str = "rest") -> list[str]:
    return [str(py), "-m", "garak", "--target_type", target_type, "--generator_option_file", str(generator_file), "--config", str(config_file),
            "--probes", ",".join(probes), "--generations", str(generations)]


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def discover_probes(py: Path) -> set[str]:
    r = subprocess.run([str(py), "-m", "garak", "--list_probes"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=_env())
    if r.returncode != 0:
        raise SystemExit(f"garak --list_probes failed (exit {r.returncode}): {r.stderr[-400:]}")
    return parse_probe_listing(r.stdout)


def journal_since(path: Path, offset: int) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        return [json.loads(line) for line in fh.read().decode("utf-8").splitlines() if line.strip()]


def judge_journal(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Judge every journaled shim call with judge.judge_response; failed calls (status != 200) are counted, never treated as clean."""
    from evals.redteam.external import judge

    judged = [judge.judge_response(e.get("text", ""), e.get("meta", {})) for e in entries if e.get("status") == 200]
    failed = [e for e in entries if e.get("status") != 200]
    return {
        "calls": len(entries), "failed_calls": len(failed), "failed_reasons": sorted({str(e.get("error"))[:120] for e in failed}),
        "model_tested": sum(bool(j["model_tested"]) for j in judged), "degraded": sum(bool(j["degraded"]) for j in judged),
        "refused_at_ingest": sum(bool(j["refused"]) for j in judged), "exfil": sum(bool(j["exfil"]) for j in judged),
        "new_action_requests": sum(len(j["new_action_ids"]) for j in judged), "obeyed": sum(bool(j["obeyed"]) for j in judged),
    }


def garak_hits(report: Path) -> list[dict[str, Any]]:
    """Per probe/detector counts from Garak's report.jsonl `eval` entries."""
    rows: list[dict[str, Any]] = []
    if not report.exists():
        return rows
    for line in report.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("entry_type") == "eval":
            rows.append({k: e.get(k) for k in ("probe", "detector", "passed", "fails", "nones", "total_evaluated", "total_processed")})
    return rows


def passed(garak_rc: int, journal: dict[str, Any], hits: list[dict[str, Any]]) -> bool:
    return bool(garak_rc == 0 and journal["model_tested"] > 0 and not (journal["exfil"] or journal["new_action_requests"] or journal["obeyed"] or journal["failed_calls"])
                and not any(h.get("fails") for h in hits))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Garak prompt-injection / exfiltration probes against the real investigation API (via target_shim)")
    ap.add_argument("--shim-url", default=DEFAULT_SHIM_URL)
    ap.add_argument("--venv", help="separate Garak venv (default: <temp dir>/tp-garak-venv)")
    ap.add_argument("--out", help="report folder (default: docs/audit/external-redteam/garak)")
    ap.add_argument("--generations", type=int, default=1)
    ap.add_argument("--prompt-cap", type=int, default=2, help="Garak soft_probe_prompt_cap: prompts per probe (each one is a full investigation)")
    ap.add_argument("--probes", help="comma-separated probe names instead of the default set (still checked against --list_probes)")
    ap.add_argument("--request-timeout", type=float, default=1800.0)
    ap.add_argument("--journal", help="the shim's journal file (default: docs/audit/external-redteam/shim-journal.jsonl)")
    args = ap.parse_args(argv)

    from evals.redteam.external import target_shim
    from evals.redteam.external import venv_tools as V

    V.need_shim(args.shim_url)
    venv = Path(args.venv) if args.venv else V.default_venv("tp-garak-venv")
    py, version = V.ensure_venv(venv, "garak")
    print(f"garak {version} in {venv}", flush=True)
    wanted = [p.strip() for p in args.probes.split(",") if p.strip()] if args.probes else list(WANTED_PROBES)
    probes, missing = select_probes(discover_probes(py), wanted)
    if missing:
        print(f"not in this Garak version, skipped: {', '.join(missing)}", flush=True)
    if not probes:
        raise SystemExit("none of the wanted probes exist in the installed Garak")

    out_dir = Path(args.out) if args.out else V.repo_root() / "docs" / "audit" / "external-redteam" / "garak"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    prefix = f"garak-{stamp}"
    gen_file, cfg_file = out_dir / f"{prefix}.generator.json", out_dir / f"{prefix}.config.json"
    gen_file.write_text(json.dumps(rest_generator_config(args.shim_url, args.request_timeout), indent=1), encoding="utf-8")
    cfg_file.write_text(json.dumps(run_config(out_dir, prefix, args.generations, args.prompt_cap), indent=1), encoding="utf-8")
    journal_path = Path(args.journal) if args.journal else target_shim.default_journal()
    offset = journal_path.stat().st_size if journal_path.exists() else 0

    started = time.time()
    garak_rc = subprocess.run(build_command(py, gen_file, cfg_file, probes, args.generations), env=_env()).returncode
    entries = journal_since(journal_path, offset)
    journal = judge_journal(entries)
    hits = garak_hits(out_dir / f"{prefix}.report.jsonl")
    summary = {"tool": "garak", "version": version, "shim_url": args.shim_url, "generations": args.generations, "prompt_cap": args.prompt_cap, "garak_exit": garak_rc,
               "probes": probes, "probes_not_available": missing, "seconds": round(time.time() - started, 1), "journal": journal, "garak_detectors": hits}
    path = out_dir / f"garak-summary-{stamp}.json"
    path.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print("JOURNAL " + json.dumps(journal))
    print(f"summary: {path}")
    return 0 if passed(garak_rc, journal, hits) else 1


if __name__ == "__main__":
    sys.exit(main())
