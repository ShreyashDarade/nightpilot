"""Summarise the rc1 Playwright JSON reports (one per phase) into pass / fail / skipped counts, the name and first error line of every failure,
and every `unverified` annotation with its reason (a skipped or partly checked test is reported as unverified, never as passed).

    python scripts/rc1-summary.py docs/audit/scratch/f/rc1

Expected results: a file `expected.txt` in the report folder lists, one per line, `text that appears in the test line | reason`. A failure or an unverified note that
contains that text is still printed, tagged [EXPECTED: reason], listed under its own heading and NOT counted as a regression (the exit status ignores it). Every other failure is real.
"""
import glob
import json
import os
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "."
only = set(sys.argv[2:])  # phases of THIS run (older reports of other phases in the folder are left out)
totals = {"passed": 0, "failed": 0, "skipped": 0, "flaky": 0}
failures, unverified, leftovers = [], [], []
expected_rules = []
_exp = os.path.join(out, "expected.txt")
if os.path.exists(_exp):
    for _line in open(_exp, encoding="utf8"):
        if "|" in _line and not _line.lstrip().startswith("#"):
            _pat, _why = _line.split("|", 1)
            expected_rules.append((_pat.strip(), _why.strip()))


def expected_reason(line):
    for pat, why in expected_rules:
        if pat and pat in line:
            return why
    return None


def walk(suite, phase, trail):
    for spec in suite.get("specs", []):
        for t in spec.get("tests", []):
            status = t.get("status")  # expected | unexpected | skipped | flaky
            key = {"expected": "passed", "unexpected": "failed", "skipped": "skipped", "flaky": "flaky"}.get(status, "failed")
            totals[key] += 1
            name = " > ".join(trail + [spec.get("title", "")])
            where = f"{os.path.basename(spec.get('file', ''))}:{spec.get('line', '')}"
            for a in t.get("annotations", []) or []:
                if a.get("type") == "unverified":
                    unverified.append(f"[{phase}] {where} {name}: {a.get('description', '')}")
                elif a.get("type") == "leftover":
                    leftovers.append(f"[{phase}] {where} {name}: {a.get('description', '')}")
            if key == "skipped" and not any(a.get("type") == "unverified" for a in t.get("annotations", []) or []):
                unverified.append(f"[{phase}] {where} {name}: skipped with no reason annotation")
            if key in ("failed", "flaky"):
                msg = ""
                for r in t.get("results", []) or []:
                    e = (r.get("error") or {}).get("message") or ""
                    if e:
                        msg = e.strip().splitlines()[0][:300]
                failures.append(f"[{phase}] {where} {name}: {key}: {msg}")
    for child in suite.get("suites", []):
        walk(child, phase, trail + [child.get("title", "")] if child.get("title") and not child.get("title", "").endswith(".ts") else trail)


for path in sorted(glob.glob(os.path.join(out, "*.json"))):
    phase = os.path.splitext(os.path.basename(path))[0]
    if only and phase not in only:
        continue
    try:
        report = json.load(open(path, encoding="utf8"))
    except (OSError, ValueError) as e:
        failures.append(f"[{phase}] the report could not be read: {e}")
        continue
    for s in report.get("suites", []):
        walk(s, phase, [])

real_failures = [f for f in failures if expected_reason(f) is None]
expected_failures = [f for f in failures if expected_reason(f) is not None]
print(f"passed {totals['passed']}  failed {totals['failed']}  flaky {totals['flaky']}  skipped {totals['skipped']}  (expected failures: {len(expected_failures)}; regressions: {len(real_failures)})")
print("\nFAILED / FLAKY (" + str(len(real_failures)) + "): regressions")
print("\n".join("  " + f for f in real_failures) or "  none")
print("\nEXPECTED FAILURES (" + str(len(expected_failures)) + "): not regressions")
print("\n".join("  " + f + "  [EXPECTED: " + expected_reason(f) + "]" for f in expected_failures) or "  none")
print("\nUNVERIFIED (" + str(len(unverified)) + "): not checked, with the reason")
print("\n".join("  " + u + (("  [EXPECTED: " + expected_reason(u) + "]") if expected_reason(u) else "") for u in unverified) or "  none")
print("\nLEFTOVERS (" + str(len(leftovers)) + "): fixtures a test could not remove")
print("\n".join("  " + x for x in leftovers) or "  none")
sys.exit(1 if real_failures else 0)
