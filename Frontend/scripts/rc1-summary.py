"""Summarise the rc1 Playwright JSON reports (one per phase) into pass / fail / skipped counts, the name and first error line of every failure,
and every `unverified` annotation with its reason (a skipped or partly checked test is reported as unverified, never as passed).

    python scripts/rc1-summary.py docs/audit/scratch/f/rc1
"""
import glob
import json
import os
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "."
totals = {"passed": 0, "failed": 0, "skipped": 0, "flaky": 0}
failures, unverified, leftovers = [], [], []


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
    try:
        report = json.load(open(path, encoding="utf8"))
    except (OSError, ValueError) as e:
        failures.append(f"[{phase}] the report could not be read: {e}")
        continue
    for s in report.get("suites", []):
        walk(s, phase, [])

print(f"passed {totals['passed']}  failed {totals['failed']}  flaky {totals['flaky']}  skipped {totals['skipped']}")
print("\nFAILED / FLAKY (" + str(len(failures)) + ")")
print("\n".join("  " + f for f in failures) or "  none")
print("\nUNVERIFIED (" + str(len(unverified)) + "): not checked, with the reason")
print("\n".join("  " + u for u in unverified) or "  none")
print("\nLEFTOVERS (" + str(len(leftovers)) + "): fixtures a test could not remove")
print("\n".join("  " + x for x in leftovers) or "  none")
sys.exit(1 if totals["failed"] or totals["flaky"] else 0)
