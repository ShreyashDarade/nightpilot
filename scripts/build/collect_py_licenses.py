#!/usr/bin/env python3
"""Collect the licence TEXTS of every third-party Python package installed in this environment into one file, and fail if a package has none.

    python collect_py_licenses.py --out THIRD_PARTY_LICENSES_PY.txt [--closure NAMES.txt] [--allow-missing NAME ...]

Run it with the interpreter of the virtualenv that ships (the API and worker Dockerfiles run `/app/.venv/bin/python` right after `uv sync --frozen --all-packages --no-dev`), so the packages it
sees are exactly the production packages. Our own workspace packages (names starting `triagepilot`, proprietary) are skipped. For each distribution the licence files are taken from its dist-info
directory (files named LICENSE*/LICENCE*/COPYING*/NOTICE*/COPYRIGHT*/UNLICENSE*, anything under a `licenses/` folder, and every file the metadata lists as `License-File`); when the dist-info has none,
from the top-level package directories next to it. A package with no licence text makes the script print the list and exit 1 without writing the output: a build must not ship a package whose licence
it cannot reproduce. `--supplements DIR` points at a directory with `supplements.json`: for a package whose wheel ships no licence text, the upstream LICENSE recorded there (checked against its sha256
at run time and labelled as supplied) is used instead. `--allow-missing NAME` names an exception explicitly (there is none by default). `--closure FILE` (one distribution name per line) restricts the run to those names: it is how the
script is tested on a workstation venv that also holds dev tools; the images do not use it.

The output starts with a notice for the packages under copyleft terms (LGPL, MPL), saying they are shipped unmodified, imported as separate libraries (dynamic loading), with the upstream source
location taken from each package's own metadata.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as md
import json
import re
import sys
from pathlib import Path

LICENCE_NAME = re.compile(r"^(?:licen[cs]e|copying|notice|copyright|unlicense)(?:[.\-_].*)?$", re.I)
MAX_FILE_BYTES = 512 * 1024
OURS_PREFIX = "triagepilot"
COPYLEFT = re.compile(r"LGPL|MPL|GPL", re.I)


def canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def licence_files(dist: md.Distribution) -> list[tuple[str, str]]:
    """[(path inside the distribution, text)] for the licence files of one installed distribution; identical texts are listed once."""
    found: dict[str, Path] = {}
    files = list(dist.files or [])
    declared = {Path(x).name.lower() for x in (dist.metadata.get_all("License-File") or [])}
    for f in files:
        parts = [p.lower() for p in f.parts]
        in_dist_info = len(f.parts) > 1 and f.parts[0].lower().endswith((".dist-info", ".egg-info"))
        if not in_dist_info:
            continue
        name = f.name
        if LICENCE_NAME.match(name) or "licenses" in parts[:-1] or "licences" in parts[:-1] or name.lower() in declared:
            found[str(f)] = Path(dist.locate_file(f))
    if not found:  # no licence in the dist-info: look in the package's own top-level directories
        tops = {f.parts[0] for f in files if len(f.parts) > 1 and not f.parts[0].lower().endswith((".dist-info", ".egg-info", ".libs", "__pycache__"))}
        for f in files:
            if len(f.parts) == 2 and f.parts[0] in tops and LICENCE_NAME.match(f.name):
                found[str(f)] = Path(dist.locate_file(f))
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for rel, path in sorted(found.items()):
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if text and text not in seen:
            seen.add(text)
            out.append((rel.replace("\\", "/"), text))
    return out


def load_supplements(folder: Path) -> dict[str, tuple[str, str]]:
    """{canonical name: (label, text)}: upstream licence texts for packages whose wheel ships none; every file is checked against its recorded sha256."""
    spec = json.loads((folder / "supplements.json").read_text(encoding="utf-8"))
    out: dict[str, tuple[str, str]] = {}
    for name, e in (spec.get("packages") or {}).items():
        raw = (folder / e["file"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != e["sha256"]:
            raise SystemExit(f"FAILED: licence supplement {e['file']} does not match its recorded sha256")
        out[canon(name)] = (f"SUPPLIED by TriagePilot: upstream LICENSE ({e['source']}), because the installed package ships no licence text", raw.decode("utf-8", errors="replace").strip())
    return out


def licence_label(meta) -> str:
    expr = meta.get("License-Expression")
    if expr:
        return expr
    lic = (meta.get("License") or "").strip()
    if lic and "\n" not in lic and len(lic) < 120:
        return lic
    cls = [c.split("::")[-1].strip() for c in (meta.get_all("Classifier") or []) if c.startswith("License ::")]
    return "; ".join(cls) if cls else "(not declared)"


def source_url(meta) -> str:
    urls = {}
    for entry in meta.get_all("Project-URL") or []:
        label, _, url = entry.partition(",")
        urls.setdefault(label.strip().lower(), url.strip())
    for label in ("source", "source code", "repository", "code", "homepage", "home"):  # the source repository first: it is what a source offer points at
        if label in urls:
            return urls[label]
    return (meta.get("Home-page") or "").strip() or "(not declared)"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--closure", help="file with one distribution name per line: restrict the run to these (tests on a workstation venv)")
    ap.add_argument("--supplements", help="directory with supplements.json and the licence files it lists, for packages whose wheel ships none")
    ap.add_argument("--allow-missing", nargs="*", default=[], help="distribution names allowed to have no licence text (explicit exceptions)")
    a = ap.parse_args(argv)
    want = None
    if a.closure:
        want = {canon(x.strip()) for x in Path(a.closure).read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")}
    allowed = {canon(x) for x in a.allow_missing}
    dists: dict[str, md.Distribution] = {}
    for d in md.distributions():
        name = d.metadata.get("Name") or ""
        key = canon(name)
        if not key or key.startswith(OURS_PREFIX) or (want is not None and key not in want):
            continue
        dists.setdefault(key, d)
    if want is not None and (absent := sorted(want - set(dists))):
        print("closure names not installed here (not collected): " + ", ".join(absent), file=sys.stderr)
    supplements = load_supplements(Path(a.supplements)) if a.supplements else {}
    entries, missing = [], []
    for key in sorted(dists):
        d = dists[key]
        files = licence_files(d)
        if not files and key in supplements:
            files = [supplements[key]]
        if not files and key not in allowed:
            missing.append(f"{d.metadata.get('Name')} {d.version}")
        entries.append((d, files))
    if missing:
        print(f"FAILED: {len(missing)} production package(s) have no licence text; the build must not ship them:", file=sys.stderr)
        for m in missing:
            print("  - " + m, file=sys.stderr)
        return 1
    copyleft = [(d, licence_label(d.metadata)) for d, _ in entries if COPYLEFT.search(licence_label(d.metadata))]
    lines = ["THIRD-PARTY PYTHON LICENCES (generated at image build time by collect_py_licenses.py)",
             f"{len(entries)} packages. Python {sys.version.split()[0]}. Each section reproduces the licence file(s) shipped in the package itself. TriagePilot's own packages (proprietary) are not listed.", ""]
    if copyleft:
        lines += ["NOTICE ON PACKAGES UNDER COPYLEFT LICENCES", "These packages are shipped UNMODIFIED, as separate libraries that the application imports at run time (dynamic loading); the virtualenv in this image is a normal one, so a",
                  "package can be replaced by installing another build of it. Their source code is available from the upstream locations below.", ""]
        for d, lab in copyleft:
            lines.append(f"  {d.metadata.get('Name')} {d.version}  [{lab}]  source: {source_url(d.metadata)}")
        lines.append("")
    for d, files in entries:
        lines += ["=" * 100, f"{d.metadata.get('Name')} {d.version}", f"Licence metadata: {licence_label(d.metadata)}", f"Project: {source_url(d.metadata)}", "=" * 100]
        if not files:
            lines += ["(no licence text in the package: allowed by --allow-missing)", ""]
        for rel, text in files:
            lines += [f"---- {rel} ----", text, ""]
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {a.out}: {len(entries)} packages, {sum(len(f) for _, f in entries)} licence texts, {len(copyleft)} under copyleft licences")
    return 0


if __name__ == "__main__":
    sys.exit(main())
