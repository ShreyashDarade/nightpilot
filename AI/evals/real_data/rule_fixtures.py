"""Promotion fixtures for the frozen Sigma pack: for each rule, REAL positive and negative events with provenance, from pools that never include a TEST capture.

    python -m evals.real_data.rule_fixtures --source winlog [--pools dev_atomics,dev_apt3,evtx] [--out AI/evals/reports/sigma_pack_fixtures.json] [--check]

Why this exists: the detection-rule runtime refuses to promote a rule without a real positive and a real negative fixture. A fixture must NEVER come from a TEST capture (that would select rules by whether
they fire on the test set). Every fixture here is an actual line of a checksum-verified dataset, named by (pool, dataset, 0-based physical line) with the sha256 of that line's bytes, so anyone can pull it
from the capture and compare. Nothing is edited, sampled at random or generated.

The pack is the FROZEN selection rule of docs/audit/plan-AI.txt UPDATE 11 (every SigmaHQ Windows rule of the release on disk with status stable|test, level medium|high|critical, that passes validate_sigma and
the product's compile_rule), recomputed here and compared with the frozen sha256 of the sorted id list; a different list refuses to run.
A POSITIVE for a rule is an event of an allowed pool that the product's own engine (compile_rule(...).predicate) matches after normalization. A NEGATIVE is an event of the rule's logsource (its validated event
types) in the same pools that the predicate does not match. The first three of each, in the fixed pool order and line order. A rule without a positive is "not promotable: no real positive outside the test set".
The raw-event shape: fixtures are judged on the shape the runtime evaluates (`--source winlog`, lane DATA's raw winlog normalizer). `--source wazuh_direct` (replay.to_alert + the Wazuh normalizer) exists only so
the mechanics can be tested on the path that predates winlog; it normalizes about 11% of events and is not what the runtime sees.
Outputs per rule and per pool the counts, the promotable count per pool, and the promoted subset (size and sha256 of the sorted ids). The subset is FROZEN before the TEST measurement.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))  # real_inputs / replay live in scripts/datasets (pytest gets the same path from pyproject)

import real_inputs  # noqa: E402
import replay  # noqa: E402
import yaml  # noqa: E402

from triagepilot.enrichment import validate_sigma  # noqa: E402
from triagepilot.normalization import PARSER_VERSIONS, normalize  # noqa: E402
from triagepilot_api.detection.sigma_engine import UnsupportedRule, compile_rule  # noqa: E402
from triagepilot_schemas import NormalizedEvent  # noqa: E402

REPORT = Path(__file__).resolve().parents[1] / "reports" / "sigma_pack_fixtures.json"
SCHEMA = "sigma-pack-fixtures-1"
FROZEN_PACK_SHA256 = "1a6511e226214c3c98c6bfa31b5da90420ed19d1d5c3e897405fa7b29aac484a"  # docs/audit/plan-AI.txt UPDATE 11 (767 rules)
PER_RULE = 3
STATUS, LEVEL = {"stable", "test"}, {"medium", "high", "critical"}
TENANT = "tnt_fixture"

# The TEST captures (docs/audit/plan-AI.txt UPDATE 10): never a fixture source, by name, whatever the caller asks for.
TEST_CAPTURES = frozenset({
    "credential_access_host_rdp_interactive_taskmanager_lsass_dump", "collection_host_msf_record_mic", "defense_evasion_host_covenant_lolbin_wuauclt_createremotethread",
    "apt29_day1_apt29_evals_day1_manual", "apt29_day2_apt29_evals_day2_manual", "persistence_host_proxylogon_ssrf_rce_poc",
})
DEV_ATOMICS = ("discovery_host_empire_shell_samr_EnumDomainUsers", "execution_host_psh_python_webserver", "privilege_escalation_host_cmd_service_mod_fax")
DEV_APT3 = ("windows_apt3_empire_apt3",)


POOL_NOTES = {
    "dev_atomics": "the three OTRF Mordor atomic captures assigned to the DEV split (discovery, psh_python_webserver, cmd_service_mod_fax)",
    "dev_apt3": "OTRF compound capture windows_apt3_empire_apt3 (DEV split)",
    "evtx": "the first 8 EVTX-ATTACK-SAMPLES files converted by hand (kept for the record; evtx_all contains them)",
    "atomics_wider": "the 110 other OTRF Mordor Windows atomic sets that have telemetry (otrf-mordor-atomic @ Security-Datasets d9d40ef; 37 more sets are pcap-only and have no events); none of the six named TEST captures is in it",
    "evtx_all": ("all 278 EVTX-ATTACK-SAMPLES files (evtx-attack-all @ 4ceed2f, converted by scripts/datasets/evtx_to_json.py, python-evtx 0.8.1). CAVEATS: (1) events whose payload is UserData only (for example Security 1102, "
                 "TerminalServices 1149) are converted BARE (the 6 head fields), because that is what the 8 reference conversions contain, so rules that need their payload cannot get a positive from them; "
                 "(2) the two ETW traces (PetiPotam, zerologon) have no Channel: 29,524 events converted with Channel \"\" and some EventID 0, which the normalizer does not turn into events"),
}


def pool_files(pool: str) -> list[tuple[str, Path]]:
    """(dataset name, file) of a pool, in a fixed order. `evtx` is every converted EVTX-ATTACK-SAMPLES file; the others are named above."""
    if pool == "dev_atomics":
        sets = real_inputs.mordor_sets()
        return [(n, sets[n]) for n in DEV_ATOMICS]
    if pool == "dev_apt3":
        comp = real_inputs.compound_sets()
        return [(n, p) for n in DEV_APT3 for p in comp[n]]
    if pool == "evtx":
        return [(n, p) for n, p in sorted(real_inputs.evtx_sets().items())]
    if pool == "atomics_wider":  # every other OTRF Mordor Windows atomic set (otrf-mordor-atomic: the sets that are not in otrf-mordor, hence none of the named TEST captures)
        return [(n, p) for n, p in sorted(real_inputs.atomic_sets().items())]
    if pool == "evtx_all":  # the full EVTX-ATTACK-SAMPLES repository (evtx-attack-all-json)
        return [(n, p) for n, p in sorted(real_inputs.evtx_all_sets().items())]
    raise ValueError(f"unknown pool {pool!r}: choose from dev_atomics, dev_apt3, evtx, atomics_wider, evtx_all")


def assert_no_test_capture(files: list[tuple[str, Path]]) -> None:
    bad = sorted({n for n, _ in files if n in TEST_CAPTURES})
    if bad:
        raise ValueError(f"a fixture pool may not contain a TEST capture: {bad}")


def numbered_lines(path: Path) -> Iterator[tuple[int, bytes, dict[str, Any]]]:
    """(0-based physical line number, the line's bytes stripped of its newline, the parsed event), counted exactly as replay.read_events counts."""
    with path.open("rb") as f:
        for n, raw in enumerate(f):
            line = raw.rstrip(b"\r\n")
            if not line.strip():
                continue
            try:
                d = json.loads(line.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if isinstance(d, dict):
                yield n, line, d


Normalizer = Callable[[dict[str, Any], str], NormalizedEvent | None]


def winlog_normalizer(raw: dict[str, Any], event_id: str) -> NormalizedEvent | None:
    return normalize("winlog", raw, tenant_id=TENANT, raw_event_id=event_id, event_id=event_id).event


def wazuh_direct_normalizer(raw: dict[str, Any], event_id: str) -> NormalizedEvent | None:
    ts = replay.parse_ts(raw.get("@timestamp") or raw.get("EventTime", "").replace(" ", "T") or "")
    alert = replay.to_alert(raw, dataset=event_id, src=event_id, line=0, ts=ts, original="") if ts else None
    return None if alert is None else normalize("wazuh", alert[0], tenant_id=TENANT, raw_event_id=event_id, event_id=event_id).event


NORMALIZERS: dict[str, Normalizer] = {"winlog": winlog_normalizer, "wazuh_direct": wazuh_direct_normalizer}


def compute_pack() -> tuple[list[dict[str, Any]], str]:
    """The selection rule applied to the release on disk and the product's validator and engine as they are now: (the rules, sha256 of the sorted id list)."""
    pack: list[dict[str, Any]] = []
    for path, text in real_inputs.sigma_rules():
        doc = yaml.safe_load(text)
        if not isinstance(doc, dict):
            continue
        ls = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
        if str(ls.get("product", "")).lower() != "windows" or str(doc.get("status", "")).lower() not in STATUS or str(doc.get("level", "")).lower() not in LEVEL:
            continue
        v = validate_sigma(doc)
        if not v.ok:
            continue
        try:
            compiled = compile_rule(doc)
        except UnsupportedRule:
            continue
        pack.append({"id": str(doc.get("id") or path), "title": str(doc.get("title", "")), "level": str(doc.get("level")), "doc": doc, "predicate": compiled.predicate,
                     "event_types": set(v.event_types), "logsource": f"{ls.get('category') or 'service:' + str(ls.get('service'))}"})
    digest = hashlib.sha256(chr(10).join(sorted(r["id"] for r in pack)).encode()).hexdigest()
    return pack, digest


def select_pack(expect_sha256: str = FROZEN_PACK_SHA256) -> list[dict[str, Any]]:
    """The pack, refusing to run when its id list is not the one expected: v1 (767 rules) is frozen in the plan; a later pack (the same principle recomputed after the product's validator and engine serve
    more logsources) is frozen the same way, by naming its sha256 explicitly with --expect-pack-sha after the code that produces it is committed."""
    pack, digest = compute_pack()
    if digest != expect_sha256:
        raise ValueError(f"the recomputed pack ({len(pack)} rules, sha256 {digest}) is not the expected one ({expect_sha256}): the rule release or the product's validator/engine changed; "
                         "freeze the new pack explicitly (--expect-pack-sha) once the code behind it is committed")
    return pack


def build(pools: list[str], source: str, expect_pack_sha256: str = FROZEN_PACK_SHA256, *, pack: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    normalizer = NORMALIZERS[source]
    pack = select_pack(expect_pack_sha256) if pack is None else pack  # `pack` lets a caller that already computed it (and checked its sha256) reuse it
    by_type: dict[str, list[dict[str, Any]]] = {}
    for r in pack:
        r["positives"], r["negatives"] = [], []
        for t in r["event_types"]:
            by_type.setdefault(t, []).append(r)
    stats: dict[str, dict[str, int]] = {}
    open_by_type = {t: list(rs) for t, rs in by_type.items()}  # rules that still lack a positive or a negative (a rule drops out once it has both: the scan stays cheap on large pools)
    for pool in pools:
        files = pool_files(pool)
        assert_no_test_capture(files)
        seen = normalized = 0
        for dataset, path in files:
            for n, line, raw in numbered_lines(path):
                seen += 1
                ev = normalizer(raw, f"{dataset}:{n}")
                if ev is None:
                    continue
                normalized += 1
                done: list[dict[str, Any]] = []
                for r in open_by_type.get(ev.event_type, ()):
                    try:
                        hit = bool(r["predicate"](ev))
                    except Exception:  # noqa: BLE001  - a predicate that cannot evaluate this event is neither a positive nor a negative
                        continue
                    bucket = r["positives"] if hit else r["negatives"]
                    if len(bucket) < PER_RULE:
                        bucket.append({"pool": pool, "dataset": dataset, "file": path.name, "line": n, "sha256": hashlib.sha256(line).hexdigest(), "event_type": ev.event_type})
                    if len(r["positives"]) >= PER_RULE and len(r["negatives"]) >= PER_RULE:
                        done.append(r)
                for r in done:
                    for ty in r["event_types"]:
                        open_by_type[ty] = [x for x in open_by_type.get(ty, ()) if x is not r]
        stats[pool] = {"events_read": seen, "events_normalized": normalized}
    rules, promotable, per_pool = [], [], {p: 0 for p in pools}
    for r in sorted(pack, key=lambda x: x["id"]):
        ok = bool(r["positives"]) and bool(r["negatives"])
        reason = None if ok else ("not promotable: no real positive outside the test set" if not r["positives"] else "not promotable: no real negative of its logsource in the pools")
        if ok:
            promotable.append(r["id"])
            for p in {x["pool"] for x in r["positives"]}:
                per_pool[p] += 1
        rules.append({"id": r["id"], "title": r["title"], "level": r["level"], "logsource": r["logsource"], "positives": r["positives"], "negatives": r["negatives"], "promotable": ok, "reason": reason})
    return {
        "schema": SCHEMA, "source": source, "parser_versions": dict(PARSER_VERSIONS), "pools": pools, "pool_notes": {p: POOL_NOTES[p] for p in pools}, "pool_stats": stats, "test_captures_excluded": sorted(TEST_CAPTURES), "pack": {"rules": len(pack), "frozen_sha256": expect_pack_sha256, "by_logsource": dict(Counter(r["logsource"] for r in pack).most_common())},
        "promotable": {"count": len(promotable), "of": len(pack), "by_pool_with_a_positive": per_pool, "ids_sha256": hashlib.sha256("\n".join(sorted(promotable)).encode()).hexdigest()},
        "per_rule": PER_RULE, "rules": rules,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", choices=sorted(NORMALIZERS), default="winlog")
    ap.add_argument("--pools", default="dev_atomics,dev_apt3,evtx")
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--expect-pack-sha", default=FROZEN_PACK_SHA256, help="sha256 of the sorted id list of the pack to run (default: the frozen v1 pack, 767 rules)")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    rep = build([p for p in a.pools.split(",") if p], a.source, a.expect_pack_sha)
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = a.out.exists() and a.out.read_text("utf-8") == text
        print("sigma pack fixtures up to date" if same else "sigma pack fixtures are stale")
        return 0 if same else 1
    a.out.write_text(text, "utf-8")
    p = rep["promotable"]
    print(f"{p['count']} of {p['of']} rules promotable (positives by pool {p['by_pool_with_a_positive']}); ids sha256 {p['ids_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
