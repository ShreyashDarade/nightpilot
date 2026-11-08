"""Render the detector reference from the registry, so it cannot drift from the code.

    python scripts/detector_reference.py                       # writes docs/audit/detector-reference.md
    python scripts/detector_reference.py --out some.md         # elsewhere
    python scripts/detector_reference.py --check docs/audit/detector-reference.md   # exit 1 if the file differs from what the code renders now

Everything comes from Backend/detectors/tp_detectors: each detector's id, category, title, description, version, ATT&CK ids, required sources, event types, default_config, config_schema,
proof_state and proof_note, plus the module docstring (severity logic) and the field names the module's code reads (found by parsing its source, not by hand).
Sections that are prose in the code and not structured data are EXTRACTED, and the heading says so: "Severity logic" = the docstring sentences that mention severity or levels; "Known limits" = the
proof_note sentences that state a limit, a disclosure or what is not proven. The full proof_note is always printed under "Proof".
"""

from __future__ import annotations

import argparse
import ast
import importlib
import inspect
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in ("Backend/detectors", "Backend/schemas", "Backend/normalization"):
    sp = str(ROOT / p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

from tp_detectors import REGISTRY  # noqa: E402

CATEGORY_TITLES = {"implant": "Implant", "intrusion": "Intrusion", "supply_chain": "Supply chain", "ai_agent": "AI agent"}
LIMIT_WORDS = re.compile(r"(?i)\b(not (yet )?(proven|measured|tested|detected|replayed|run)|n=\d|borderline|caveat|limit|disclosure|staged|false positive|unconfirmed|inherent|trust on first use|"
                         r"only (one|two|three)|depends|not a real|no real|never|missed|cannot|can't|without)\b")
FIELD_FUNCS = {"field_of", "get"}


def sentences(text: str) -> list[str]:
    flat = re.sub(r"\s+", " ", text).strip()
    return [s.strip() for s in re.split(r"(?<=[.;])\s+(?=[A-Z0-9(])", flat) if s.strip()]


def module_of(det: Any) -> Any:  # noqa: ANN401
    return importlib.import_module(type(det).__module__)


def severity_logic(det: Any) -> list[str]:  # noqa: ANN401
    doc = inspect.getdoc(module_of(det)) or ""
    out = [s for s in sentences(doc) if re.search(r"(?i)\bseverity\b|\bmedium\b|\bhigh\b|\bcritical\b|\blow\b", s)]
    # findings that pick a level inside evaluate(): show the literal level choices from the source
    src = inspect.getsource(type(det))
    levels = sorted(set(re.findall(r'severity="(\w+)"', src)) | set(re.findall(r'level\s*=\s*"(\w+)"', src)) | set(re.findall(r'"(critical|high|medium|low)"\s+if', src)))
    if levels:
        out.append("Levels the code can set: " + ", ".join(levels) + ".")
    return out or ["(the module states no severity rule; see the code)"]


def fields_read(det: Any) -> list[str]:  # noqa: ANN401
    """Names the detector's module reads from an event: field_of(event, "a", "b") and event.fields.get("a") string arguments."""
    names: set[str] = set()
    tree = ast.parse(inspect.getsource(module_of(det)))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        if name == "field_of":
            names.update(a.value for a in node.args[1:] if isinstance(a, ast.Constant) and isinstance(a.value, str))
        elif name == "get" and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Attribute) and fn.value.attr == "fields":
            names.update(a.value for a in node.args[:1] if isinstance(a, ast.Constant) and isinstance(a.value, str))
        elif name == "entity_values":
            names.update(f"entity:{a.value}" for a in node.args[1:2] if isinstance(a, ast.Constant) and isinstance(a.value, str))
    return sorted(names)


def setting_rows(det: Any) -> list[str]:  # noqa: ANN401
    props = det.config_schema.get("properties", {})
    rows = ["| Setting | Type | Default | Range / shape | What it does |", "|---|---|---|---|---|"]
    for key, spec in props.items():
        default = det.default_config.get(key, "—")
        typ = spec.get("type", "?")
        if typ in ("integer", "number"):
            rng = f"{spec.get('minimum', '…')} to {spec.get('maximum', '…')}"
            shown = f"{default}"
        elif typ == "boolean":
            rng, shown = "true / false", f"{default}"
        elif typ == "array":
            it = spec.get("items", {})
            rng = f"list of {it.get('type', 'values')}" + (f", at most {spec['maxItems']}" if "maxItems" in spec else "")
            shown = f"{len(default)} entries" if isinstance(default, (list, tuple)) else f"{default}"
        elif typ == "object":
            rng, shown = "object", (f"{len(default)} keys" if isinstance(default, dict) else f"{default}")
        else:
            rng, shown = typ, f"{default}"
        rows.append(f"| `{key}` | {typ} | {shown} | {rng} | {str(spec.get('description', '')).replace('|', '/')} |")
    return rows


def render() -> str:
    out = ["# Detector reference", "",
           "Generated by `scripts/detector_reference.py` from the detector registry (`Backend/detectors/tp_detectors`). Do not edit by hand: change the detector and run the script again.", "",
           "Sections marked *(extracted)* are prose in the code (module docstring, proof note), picked out by sentence; the full text is under **Proof**.", ""]
    out += ["| Detector | Category | Version | Proof state |", "|---|---|---|---|"]
    for det in sorted(REGISTRY.values(), key=lambda d: (d.category, d.id)):
        out.append(f"| [`{det.id}`](#{det.id.replace('.', '').replace('_', '-')}) | {CATEGORY_TITLES.get(det.category, det.category)} | {det.version} | {det.proof_state} |")
    out.append("")
    for det in sorted(REGISTRY.values(), key=lambda d: (d.category, d.id)):
        notes = det.proof_note
        ids = sorted(set(re.findall(r"fnd_[0-9A-Z]{20,}", notes)))
        limits = [s for s in sentences(notes) if LIMIT_WORDS.search(s)]
        flat_note = re.sub(r"\s+", " ", notes).strip()
        out += [f"## {det.id}", "", f"**{det.title}** · category `{det.category}` · version {det.version} · {det.proof_state}", "", "### What it detects", "", det.description, "",
                "### What it needs", "",
                f"- Sources: {'; '.join(f'`{s.name}` ({s.description})' for s in det.required_sources) or '—'}",
                f"- Event types: {', '.join(f'`{e}`' for e in sorted(det.event_types)) if det.event_types else 'any'}",
                f"- Event fields and entities its code reads *(extracted from the source)*: {', '.join(f'`{f}`' for f in fields_read(det)) or '—'}",
                f"- ATT&CK: {', '.join(det.attack_ids) or '—'}", "", "### Settings", "", *setting_rows(det), "",
                "### Severity logic *(extracted)*", "", *[f"- {s}" for s in severity_logic(det)], "",
                "### Known limits *(extracted)*", "", *([f"- {s}" for s in limits] or ["- (the proof note states none; see Proof)"]), "",
                "### Proof", "", f"State: **{det.proof_state}**.", f"Finding ids named in the note: {', '.join(f'`{i}`' for i in ids) if ids else 'none'}.", "", f"> {flat_note}", ""]
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=ROOT / "docs/audit/detector-reference.md")
    ap.add_argument("--check", type=Path, help="compare this file with what the code renders now; exit 1 on a difference")
    a = ap.parse_args()
    text = render()
    if a.check:
        same = a.check.exists() and a.check.read_text("utf-8") == text
        print("detector reference is up to date" if same else f"DIFFERENT: {a.check} does not match the registry; run scripts/detector_reference.py")
        return 0 if same else 1
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(text, "utf-8", newline="\n")
    print(f"{len(REGISTRY)} detectors -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
