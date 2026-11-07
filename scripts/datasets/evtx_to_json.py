#!/usr/bin/env python3
"""Convert Windows .evtx files to flat JSON lines (one event per line): the converter behind ``data/datasets/evtx-attack-json`` and ``evtx-attack-all-json``.

The binary parser is `python-evtx` (Willi Ballenthin, Apache-2.0), pinned and run on demand, so the project gains no dependency. The first run needs the
network to fetch it; ``uv`` caches it afterwards:

    uv run --with python-evtx==0.8.1 python scripts/datasets/evtx_to_json.py \\
        --src data/datasets/evtx-attack-all --out data/datasets/evtx-attack-all-json --manifest data/datasets/MANIFEST.json --source evtx-attack-all

    # proof that this converter reproduces the 8 files made earlier: event count, dict equality, key order and then the file bytes; exit code 1 on any difference
    uv run --with python-evtx==0.8.1 python scripts/datasets/evtx_to_json.py \\
        --src data/datasets/evtx-attack --out <scratch dir> --compare data/datasets/evtx-attack-json --crlf

Each .evtx record becomes one flat object, always in this key order:

    EventID      int, from System/EventID
    Channel      System/Channel
    Hostname     System/Computer
    SourceName   System/Provider@Name
    TimeCreated  System/TimeCreated@SystemTime as ISO 8601 with microseconds and +00:00 (``2019-05-18T17:50:36.858385+00:00``)
    @timestamp   the same value
    then every ``<Data Name="X">value</Data>`` of EventData under its own name X with the string value as stored; a ``<Data>``
    without a Name carries no field name and is not emitted; a Data with an empty value is not emitted either (``<Data Name="RuleName"></Data>`` gives no
    RuleName key); ``<Binary>`` is not emitted; an element that repeats a name keeps its last value (none does in the 278 samples). A UserData-only event
    (1102 log cleared, 1149 ... : 137 of the 7,840 non-ETW events) keeps only the 6 head fields, exactly as the 8 reference files do (one of them has
    such events); ``--userdata`` is an opt-in extension that adds each non-empty leaf element under the UserData wrapper as a field (local tag name).
    A record with no Channel (the two ETW traces) gets "".

Nothing else is added, dropped, parsed or normalised: the values are the XML text python-evtx renders for the record. The converter reads records in file
order. A record python-evtx cannot render stops that file (the error is reported with the number of events converted before it); other files go on.
Files are written as ASCII JSON (``ensure_ascii``, so ``\\u00ae`` for the registered sign), LF line ends (``--crlf`` for the Windows-written earlier files).
The derived files are not sources: their sha256 is recorded in MANIFEST.json under the parent source's ``derived`` key when ``--manifest`` is given.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET  # noqa: S405 - the XML is rendered by python-evtx from a checksum-verified file; it has no DTD or entity

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PARSER = "python-evtx==0.8.1"


def _iso(system_time: str) -> str:
    """``2019-05-18 17:50:36.858385+00:00`` -> ``2019-05-18T17:50:36.858385+00:00`` (microseconds always present, offset always +00:00)."""
    s = system_time.strip().replace("Z", "+00:00")
    return datetime.fromisoformat(s).isoformat(timespec="microseconds")


def record_to_event(xml: str, userdata: bool = False) -> dict:
    root = ET.fromstring(xml)  # noqa: S314 - see the import
    system = root.find(f"{NS}System")
    ev: dict = {
        "EventID": int((system.findtext(f"{NS}EventID") or "0").strip()),
        "Channel": system.findtext(f"{NS}Channel") or "",
        "Hostname": system.findtext(f"{NS}Computer") or "",
        "SourceName": (system.find(f"{NS}Provider").get("Name") or "") if system.find(f"{NS}Provider") is not None else "",
    }
    ts = _iso(system.find(f"{NS}TimeCreated").get("SystemTime"))
    ev["TimeCreated"] = ts
    ev["@timestamp"] = ts
    data_root = root.find(f"{NS}EventData")
    if data_root is not None:
        for d in data_root.iter(f"{NS}Data"):
            name = d.get("Name")
            if name and d.text:
                ev[name] = d.text
    elif userdata:
        # Opt-in extension (--userdata), NOT what the 8 reference files do: events of manifest-based providers (1102 log cleared, TerminalServices 1149 ...)
        # carry <UserData><Wrapper xmlns=...><Field>text</Field>... instead of EventData. Each non-empty leaf element under the single wrapper becomes a
        # field under its local tag name (namespace dropped), in document order.
        user = root.find(f"{NS}UserData")
        wrapper = next(iter(user), None) if user is not None else None
        if wrapper is not None:
            for el in wrapper.iter():
                if el is not wrapper and len(el) == 0 and el.text:
                    ev[el.tag.rsplit("}", 1)[-1]] = el.text
    return ev


def convert_file(evtx_path: Path, userdata: bool = False) -> tuple[list[dict], str | None]:
    """(events in file order, error text or None). On an error the events converted before it are returned."""
    from Evtx.Evtx import Evtx  # python-evtx: run through `uv run --with python-evtx==...`

    events: list[dict] = []
    try:
        with Evtx(str(evtx_path)) as log:
            for rec in log.records():
                events.append(record_to_event(rec.xml(), userdata))
    except Exception as e:  # noqa: BLE001 - reported per file, the rest of the set goes on
        return events, f"{type(e).__name__}: {e}"
    return events, None


def write_jsonl(path: Path, events: list[dict], newline: str = "\n") -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(e, ensure_ascii=True) + newline for e in events).encode("ascii")
    path.write_bytes(body)
    return {"file": path.name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def family(channel: str) -> str:
    c = channel.lower()
    if "sysmon" in c:
        return "Sysmon"
    if c == "security":
        return "Security"
    if "powershell" in c:
        return "PowerShell"
    return "other"


def compare(events: list[dict], reference: Path) -> list[str]:
    """Differences between converted events and a reference .jsonl: count, dict equality and key order, per event."""
    ref = [json.loads(line) for line in reference.read_text(encoding="utf-8").splitlines() if line.strip()]
    diffs: list[str] = []
    if len(ref) != len(events):
        diffs.append(f"event count {len(events)} != reference {len(ref)}")
    for i, (a, b) in enumerate(zip(events, ref, strict=False)):
        if a != b:
            diffs.append(f"event {i}: values differ in {sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))}")
        elif list(a) != list(b):
            diffs.append(f"event {i}: key order differs: {list(a)} vs {list(b)}")
    return diffs


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--src", required=True, help="folder of .evtx files")
    p.add_argument("--out", required=True, help="folder for the <name>.jsonl files")
    p.add_argument("--compare", help="folder of reference <name>.jsonl files: report differences (events compared, dict equality, key order)")
    p.add_argument("--manifest", help="MANIFEST.json to record the outputs' sha256 in (needs --source)")
    p.add_argument("--source", help="manifest entry of the .evtx source, e.g. evtx-attack-all")
    p.add_argument("--crlf", action="store_true", help="end lines with CRLF (the 8 files in evtx-attack-json were written that way, on Windows); default LF")
    p.add_argument("--userdata", action="store_true", help="also emit the fields of UserData-only events (the 8 reference files do not: those events keep only the 6 head fields)")
    p.add_argument("--only", nargs="+", help="convert only these .evtx file names")
    a = p.parse_args(argv)
    src, out = Path(a.src), Path(a.out)
    names = sorted(a.only) if a.only else sorted(f.name for f in src.glob("*.evtx"))
    outputs: list[dict] = []
    failures: list[dict] = []
    per_family: dict[str, int] = {}
    compared = 0
    diffs_all: dict[str, list[str]] = {}
    for n in names:
        events, err = convert_file(src / n, a.userdata)
        if err:
            failures.append({"file": n, "events_before_error": len(events), "error": err[:300]})
            print(f"FAIL {n}: {err[:200]} ({len(events)} events before it)")
            if not events:
                continue
        rec = write_jsonl(out / (Path(n).stem + ".jsonl"), events, "\r\n" if a.crlf else "\n")
        outputs.append({**rec, "evtx": n, "events": len(events)})
        for e in events:
            per_family[family(e["Channel"])] = per_family.get(family(e["Channel"]), 0) + 1
        if a.compare:
            compared += len(events)
            ref = Path(a.compare) / (Path(n).stem + ".jsonl")
            d = compare(events, ref)
            if (out / ref.name).read_bytes() != ref.read_bytes():
                d.append("file bytes differ" + ("" if a.crlf else " (expected without --crlf: the reference ends lines with CRLF)"))
            if d:
                diffs_all[n] = d
    total = sum(o["events"] for o in outputs)
    print(json.dumps({"evtx_files": len(names), "converted": len(outputs), "failed": failures, "events": total, "by_family": per_family,
                      **({"events_compared": compared, "files_with_differences": diffs_all} if a.compare else {})}, indent=1))
    if a.manifest and a.source and outputs:
        mpath = Path(a.manifest)
        doc = json.loads(mpath.read_text())
        doc[a.source]["derived"] = {
            "name": out.name, "tool": "scripts/datasets/evtx_to_json.py", "parser": PARSER, "converted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "events": total, "failed": failures,
            "files": [{k: o[k] for k in ("file", "bytes", "sha256", "evtx", "events")} for o in outputs],
        }
        mpath.write_text(json.dumps(doc, indent=2))
    return 1 if (diffs_all or failures) else 0


if __name__ == "__main__":
    sys.exit(main())
