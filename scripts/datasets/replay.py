#!/usr/bin/env python3
"""Replay real attack telemetry into the stack the way a SIEM would hold it, so TriagePilot's own Wazuh connector pulls it.

    # inside the stack's backend network (the indexer is not published); see deploy/scan/stack.sh `replay`
    python replay.py --data /data/datasets --indexer http://wazuh-indexer:9200 [--per-set 400] [--no-retime] [--dry-run]

Input (fetched by scripts/datasets/datasets.py, unmodified upstream data):
  otrf-mordor/*/*.json   OTRF Security-Datasets (Mordor): Windows Security + Sysmon + PowerShell events, JSON lines
  evtx-attack-json/*.jsonl  sbousseaden/EVTX-ATTACK-SAMPLES converted from .evtx by `datasets.py evtx-to-json` (optional)

What it does, and what it does NOT do:
  * each event becomes ONE Wazuh-format alert document (`rule`, `agent`, `data.win.system`, `data.win.eventdata` with Wazuh's camelCase
    field names), written to `wazuh-alerts-4.x-<date>` in the Wazuh indexer. TriagePilot's Wazuh connector (type `wazuh`) then reads it exactly
    as it reads a real manager's alerts. The event content is the real dataset's; nothing is invented.
  * Wazuh's own ruleset did not decode these events (the manager never saw them), so `rule.*` is assigned HERE from the Windows event id
    (id `tp-replay-<eventid>`, group `replay`), and every document carries `replay: {dataset, original_timestamp, source_file}`. This is
    stated in the documents so nobody mistakes it for a manager-raised detection. The detections come from TriagePilot's own Sigma engine.
  * `--retime` (default) shifts each dataset so its LAST event is `now`: the connector's look-back window and "no future documents" rule
    treat it as live. The original timestamp is kept in `replay.original_timestamp`.
  * idempotent: document ids are a hash of (dataset file, line), so a second run overwrites the same documents.

READ THIS BEFORE QUOTING NUMBERS FROM DIRECT MODE (the default). It is a loader, not a detector, and what it does to the data limits what can be concluded:
  * ONE rule id per Windows event TYPE: every Sysmon 1 on a host is `tp-replay-1`, every Security 4688 is `tp-replay-4688`. TriagePilot groups alerts by rule and
    host, so an alert is "all events of that type on that host", and the few attacker events sit inside hundreds of benign ones of the same type. Direct replay
    cannot show whether an attacker event was detected; any per-alert or per-attack-event metric computed on it measures this bucketing.
  * only the event types in windows_event_rules.json get an alert at all. Everything else is dropped (e.g. Security 4656/4663/4657 object access, which carry
    most of a credential-dumping or collection attack); the run prints, per dataset, the unmapped event types and how many events they hold.
  * channel names are compared exactly: events logged as `security` (lower case, which the nxlog capture does for some hosts) never match `Security`.
  * no `rule.mitre`: the replayed alerts carry no ATT&CK ids unless TriagePilot's own Sigma engine adds them.
For detection that is decided per event by real rules use `--through-wazuh`: the raw events go through a real Wazuh manager, whose own decoder and ruleset
produce `rule.id`, `rule.level` and `rule.mitre.id`.

THROUGH WAZUH (`--through-wazuh inject|readback`). The captured events are rebuilt in the format a Windows agent hands the manager (what Wazuh 4.12's
`windows_eventchannel` decoder reads: `{"Event": "<Event><System>...</System><EventData><Data Name=..>..</Data></EventData></Event>"}`, the shape in Wazuh's own
decoder unit test), nothing dropped or renamed except that the header fields of the capture format become the <System> block. Each event also gets three
<Data> fields that say what it is (`tpReplayDataset`, `tpReplaySource`, `tpReplayOriginalTime`), so a replayed alert can always be told from a real one.
Formats understood: the nxlog/Logstash flat records of the atomic and APT29 captures, and winlogbeat-6 records (APT3). The GoldenSAML captures are Azure cloud logs,
not Windows events, and are reported as skipped. EVTX sets are not sent yet.
  inject    send the events into the manager's analysis queue (`docker exec -i <manager> python3`, unix socket queue/sockets/queue, message `f:EventChannel:<json>`):
            analysisd decodes them, raises alerts, Filebeat ships them to the indexer, the Wazuh connector reads them like any other alert. NOT idempotent: every run
            raises new alerts. The events are attributed to the manager (agent 000) with the machine they are about in `win.system.computer`. Writes a run record
            `<--run-dir>/<run-id>.json`. With `--dry-run` it builds the payloads, reports counts and sends nothing.
  readback  count what the indexer holds for a run: alerts out per dataset, with rule.mitre.id, level histogram, top rules (`--run-id`, `--indexer`).
  export    write every alert of a run, verbatim, to <run-dir>/<run-id>.alerts.jsonl (+ .alerts.manifest.json with counts per dataset, zeros included, and the sha256).
  A failed inject leaves its record behind with the offset to continue from: `--run-id R --resume-from N --only <dataset>` sends the rest, on the same timeline.
Why not the manager's logtest API: in Wazuh 4.12.0 it decodes an eventchannel event with the generic JSON decoder (logtest.c never calls the Windows decoder), so
no Windows rule can match; only the real analysis queue runs the real decoder and rules.
Events whose payload would exceed the queue message limit are NOT truncated: they are counted as `oversize` and reported. Whether a given event raises an
alert is up to the manager's ruleset (an event no rule matches raises none), so alerts out is normally fewer than events in.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

_RULES = json.loads((Path(__file__).with_name("windows_event_rules.json")).read_text(encoding="utf-8"))
# Windows (channel, event id) -> (what it is, wazuh rule level). Only events a SOC rule would look at; the rest are skipped.
INTERESTING: dict[tuple[str, int], tuple[str, int]] = {(ch, eid): (what, lvl) for ch, eid, what, lvl in _RULES["interesting"]}
_SKIP_FIELDS = frozenset(_RULES["skip_fields"])


def camel(k: str) -> str:
    return k[:1].lower() + k[1:] if k else k


def parse_ts(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)
    except (ValueError, AttributeError):
        return None


def read_events(path: Path):
    with path.open(encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                yield n, d


def to_alert(ev: dict, *, dataset: str, src: str, line: int, ts: datetime, original: str) -> dict | None:
    chan = ev.get("Channel") or ev.get("channel") or ""
    try:
        eid = int(ev.get("EventID"))
    except (TypeError, ValueError):
        return None
    meta = INTERESTING.get((chan, eid))
    if meta is None:
        return None
    what, level = meta
    host = ev.get("Hostname") or ev.get("Computer") or "unknown-host"
    system = {"eventID": str(eid), "channel": chan, "computer": host, "providerName": ev.get("SourceName") or ev.get("ProviderName") or "",
              "systemTime": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"}
    skip = _SKIP_FIELDS
    eventdata = {camel(k): (v if isinstance(v, (str, int, float, bool)) else json.dumps(v)) for k, v in ev.items() if k not in skip and v not in (None, "")}
    doc_id = hashlib.sha256(f"{src}:{line}".encode()).hexdigest()[:32]
    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
        "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",  # added by the manager's Filebeat on every real wazuh-alerts document; the connector pages on it
        "id": doc_id,
        "agent": {"id": "000", "name": host},
        "manager": {"name": "tp-replay"},
        "rule": {"id": f"tp-replay-{eid}", "level": level, "description": f"{what} (Windows {chan} {eid}) from {dataset}", "groups": ["windows", "replay", dataset],
                 "firedtimes": 1, "mail": False},
        "decoder": {"name": "tp_replay"},  # honest: Wazuh's decoder never saw these events, and the values are the capture's own (a real decoder JSON-escapes them: wazuh.py undoes that for decoder windows_eventchannel only)
        "location": "EventChannel",
        "data": {"win": {"system": system, "eventdata": eventdata}},
        "full_log": (ev.get("Message") or "")[:2000],
        "replay": {"dataset": dataset, "original_timestamp": original, "source_file": src},
    }, doc_id


def datasets(root: Path):
    for p in sorted((root / "otrf-mordor").glob("*/*.json")):
        yield "mordor:" + p.parent.name.replace("datasets_atomic_windows_", ""), p
    for p in sorted((root / "evtx-attack-json").glob("*.jsonl")):
        yield "evtx:" + p.stem, p


INDEXER_ACCESS: dict = {"auth": None, "ctx": None}  # set from --indexer-user/--indexer-password-file/--indexer-ca-file; the password is only ever sent, never printed


def _indexer_open(req: urllib.request.Request, timeout: float):
    """urlopen for the Wazuh indexer: HTTPS verified against --indexer-ca-file and basic credentials from --indexer-password-file, when given (the security plugin on)."""
    if INDEXER_ACCESS["auth"]:
        req.add_header("Authorization", f"Basic {INDEXER_ACCESS['auth']}")
    return urllib.request.urlopen(req, timeout=timeout, context=INDEXER_ACCESS["ctx"])  # noqa: S310 - the indexer URL is the operator's


def bulk(indexer: str, docs: list[tuple[str, str, dict]]) -> int:
    body = "".join(json.dumps({"index": {"_index": idx, "_id": did}}) + "\n" + json.dumps(d) + "\n" for idx, did, d in docs).encode()
    req = urllib.request.Request(indexer.rstrip("/") + "/_bulk", data=body, headers={"Content-Type": "application/x-ndjson"}, method="POST")
    with _indexer_open(req, 120) as r:
        out = json.loads(r.read())
    if out.get("errors"):
        bad = [i for i in out["items"] if next(iter(i.values())).get("error")]
        raise RuntimeError(f"{len(bad)} bulk errors, first: {next(iter(bad[0].values()))['error']}")
    return len(docs)


def _ts_of(e: dict) -> datetime | None:
    return parse_ts(e.get("@timestamp") or e.get("TimeCreated") or e.get("EventTime", "").replace(" ", "T"))


def coverage(evs: list) -> dict:
    """What direct mode cannot see in `evs` ([(line, event, ts)]): event types (channel/id) with no mapping, and how many of them are only a channel-case mismatch."""
    unmapped: Counter = Counter()
    case_only: Counter = Counter()
    for _, e, _ in evs:
        chan = e.get("Channel") or e.get("channel") or ""
        try:
            eid = int(e.get("EventID"))
        except (TypeError, ValueError):
            unmapped["?/?"] += 1
            continue
        if (chan, eid) in INTERESTING:
            continue
        unmapped[f"{chan}/{eid}"] += 1
        if any(k[1] == eid and k[0].lower() == chan.lower() for k in INTERESTING):
            case_only[f"{chan}/{eid}"] += 1
    return {"unmapped_event_types": len(unmapped), "unmapped_events": sum(unmapped.values()), "top_unmapped": dict(unmapped.most_common(8)),
            "channel_case_mismatch_events": sum(case_only.values())}


def wazuh_alerts(dataset: str, per_set: int = 400, anchor: datetime | None = None, *, data: str | Path = "data/datasets") -> list[dict]:
    """The direct-mode alerts of ONE dataset as Wazuh-shaped dicts: the same selection (the `per_set` highest-level alerts, then chronological) and the same
    ``to_alert`` mapping as the command line, re-timed so the dataset's LAST event is `anchor` (default: now). The original timestamp stays in
    ``replay.original_timestamp``; the order is deterministic (document ids are a hash of file and line). `dataset` is a name as printed by the replay
    (``mordor:collection_host_msf_record_mic``) or any unique suffix of it (``msf_record_mic``). Raises ValueError if it names no dataset, more than one, or no parseable event.
    This is the DIRECT mapping (one rule id per event type): see the module docstring before reading detection results from it."""
    root = Path(data)
    found = [(n, p) for n, p in datasets(root) if n == dataset or n.split(":", 1)[-1] == dataset or n.endswith(dataset)]
    if len(found) != 1:
        raise ValueError(f"{dataset!r} matches {len(found)} datasets under {root}: {[n for n, _ in found] or 'none'}")
    name, path = found[0]
    evs = [(n, e, ts) for n, e in read_events(path) if (ts := _ts_of(e)) is not None]
    if not evs:
        raise ValueError(f"{name}: no parseable events in {path.name}")
    shift = (anchor or datetime.now(UTC)) - max(x[2] for x in evs)
    built = [r for n, e, ts in evs if (r := to_alert(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat()))]
    built.sort(key=lambda r: (-r[0]["rule"]["level"], r[0]["timestamp"]))
    return [r[0] for r in sorted(built[:per_set], key=lambda r: r[0]["timestamp"])]


# ------------------------------------------------------------------------------------------------ through a real Wazuh manager
CHANNELS = {"security": "Security", "system": "System", "application": "Application", "windows powershell": "Windows PowerShell"}  # nxlog lower-cases the classic logs on some hosts
MAX_PAYLOAD = 60000  # bytes of JSON per analysis-queue message (the manager's limit is 64 KB with the "f:EventChannel:" prefix); larger events are reported, never cut
# Wazuh's XML reader (src/os_xml, XML_MAXSIZE) fails the WHOLE event with "String overflow" when one element's content reaches this many bytes, counted on the JSON-escaped
# text it is handed (a backslash or a quote counts twice). A real agent hits the same limit. Such an event is reported as `tag_overflow`, never cut and never sent.
XML_MAXSIZE = 20480
QUEUE_PREFIX = "f:EventChannel:"  # <queue char>:<location>:<log>; 'f' = WIN_EVT_MQ routes to the eventchannel decoder (Wazuh src/headers/mq_op.h, analysisd.c)
_BAD_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
INJECTOR = r"""
import errno, json, socket, sys, time
eps = float(sys.argv[1])
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try:
    s.connect("/var/ossec/queue/sockets/queue")
except OSError as e:
    k = errno.errorcode.get(e.errno, str(e.errno))
    print(json.dumps({"received": 0, "sent": 0, "errors": {k: 1}, "first_error": {"message_index": 0, "error": "CONNECT_" + k, "bytes": 0}, "final": True}), flush=True)
    sys.exit(4)
n = ok = 0
errs, first, run_fail = {}, None, 0
t0 = time.monotonic()


def report(final):
    # progress for the sender; never any message content, only counts, the first error's kind, its position and size
    print(json.dumps({"received": n, "sent": ok, "errors": errs, "first_error": first, "final": final}), flush=True)


for line in sys.stdin.buffer:
    line = line.rstrip(b"\n")
    if not line:
        continue
    n += 1
    err = None
    for _ in range(400):
        try:
            s.send(line)
            ok += 1
            run_fail = 0
            break
        except OSError as e:
            if e.errno in (errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK):
                time.sleep(0.05)
                continue
            err = errno.errorcode.get(e.errno, str(e.errno))
            break
    else:
        err = "QUEUE_STAYED_FULL"
    if err:
        errs[err] = errs.get(err, 0) + 1
        run_fail += 1
        first = first or {"message_index": n, "error": err, "bytes": len(line)}
        if run_fail >= 100:  # the socket is gone: stop, say why, let the sender resume from here
            report(True)
            sys.exit(3)
    if n % 1000 == 0:
        report(False)
    if eps > 0:
        wait = t0 + n / eps - time.monotonic()  # one reading of the clock: a second one between the check and the sleep can go negative
        if wait > 0:
            time.sleep(wait)
report(True)
"""


def _t(v: object) -> str:
    """XML text the way Windows renders it: only & < > are escaped (quotes stay as they are)."""
    return _xml_escape(_BAD_XML.sub("", str(v)))


def _a(v: object) -> str:
    """An attribute value inside single quotes (Windows writes attributes with ', which survive the JSON-escaping Wazuh applies before it reads the XML)."""
    return _xml_escape(_BAD_XML.sub("", str(v)), {"'": "&apos;"})


def _flat(ev: dict) -> dict:
    """Winlogbeat-6 records (the APT3 capture: event_id, log_name, computer_name, event_data{...}) renamed to the nxlog-style header names used below; their
    event_data fields stay exactly as they are. Other records are returned unchanged. `_Level` / Keywords are derived from winlogbeat's own level and keywords."""
    if not ("event_id" in ev and "log_name" in ev):
        return ev
    kw = (ev.get("keywords") or [""])[0] if isinstance(ev.get("keywords"), list) else ""
    flat: dict = {"EventID": ev.get("event_id"), "Channel": ev.get("log_name"), "SourceName": ev.get("source_name"), "ProviderGuid": ev.get("provider_guid"),
                  "Hostname": ev.get("computer_name") or (ev.get("host") or {}).get("name"), "Version": ev.get("version"), "RecordNumber": ev.get("record_number"),
                  "ExecutionProcessID": ev.get("process_id"), "ThreadID": ev.get("thread_id"), "UserID": (ev.get("user") or {}).get("identifier"),
                  "@timestamp": ev.get("@timestamp"), "_Level": {"Critical": 1, "Error": 2, "Warning": 3, "Information": 4, "Verbose": 5}.get(str(ev.get("level")), 4)}
    if kw in ("Audit Success", "Audit Failure"):
        flat["Keywords"] = 0x8020000000000000 if kw == "Audit Success" else 0x8010000000000000
    flat.update(ev.get("event_data") or {})
    return flat


def to_eventchannel(ev: dict, *, dataset: str, src: str, line: int, ts: datetime, original: str) -> tuple[str, dict] | None:
    """One capture event as the JSON a Windows agent gives the manager: ``{"Event": "<Event><System>..</System><EventData>..</EventData></Event>"}``. The capture's
    header fields (provider, ids, keywords, host, times) become <System>; every other field becomes a <Data Name=..> in its original order and spelling. Returns
    (json text, {line, channel, event_id, host}) or None when the event has no usable EventID. Understands the nxlog/Logstash flat records of the atomic and APT29
    captures and winlogbeat-6 records (APT3); the GoldenSAML captures are Azure cloud logs, not Windows events, and are not supported."""
    ev = _flat(ev)
    try:
        eid = int(ev.get("EventID"))
    except (TypeError, ValueError):
        return None
    chan_raw = str(ev.get("Channel") or ev.get("channel") or "")
    chan = CHANNELS.get(chan_raw.lower(), chan_raw)
    provider = str(ev.get("SourceName") or ev.get("ProviderName") or "")
    host = str(ev.get("Hostname") or ev.get("Computer") or "")
    # the capture's nxlog severity (1 debug .. 5 critical) -> a Windows level; Security audit events are always level 0 (audit success/failure comes from Keywords)
    level = 0 if provider == "Microsoft-Windows-Security-Auditing" else ev["_Level"] if "_Level" in ev else {5: 1, 4: 2, 3: 3, 2: 4, 1: 5}.get(ev.get("SeverityValue"), 4)
    sysx = [f"<Provider Name='{_a(provider)}'" + (f" Guid='{_a(ev['ProviderGuid'])}'" if ev.get("ProviderGuid") else "") + "/>", f"<EventID>{eid}</EventID>"]
    if ev.get("Version") is not None:
        sysx.append(f"<Version>{_t(ev['Version'])}</Version>")
    sysx.append(f"<Level>{level}</Level>")
    if ev.get("Task") is not None:
        sysx.append(f"<Task>{_t(ev['Task'])}</Task>")
    if ev.get("OpcodeValue") is not None:
        sysx.append(f"<Opcode>{_t(ev['OpcodeValue'])}</Opcode>")
    try:
        sysx.append(f"<Keywords>0x{int(ev['Keywords']) & 0xFFFFFFFFFFFFFFFF:x}</Keywords>")
    except (KeyError, TypeError, ValueError):
        pass
    sysx.append(f"<TimeCreated SystemTime='{ts.strftime('%Y-%m-%dT%H:%M:%S.%f')}0Z'/>")
    if ev.get("RecordNumber") is not None:
        sysx.append(f"<EventRecordID>{_t(ev['RecordNumber'])}</EventRecordID>")
    if ev.get("ExecutionProcessID") is not None or ev.get("ThreadID") is not None:
        sysx.append(f"<Execution ProcessID='{_a(ev.get('ExecutionProcessID', 0))}' ThreadID='{_a(ev.get('ThreadID', 0))}'/>")
    sysx.append(f"<Channel>{_t(chan)}</Channel>")
    sysx.append(f"<Computer>{_t(host)}</Computer>")
    if ev.get("UserID"):
        sysx.append(f"<Security UserID='{_a(ev['UserID'])}'/>")
    data = [(k, v if isinstance(v, (str, int, float, bool)) else json.dumps(v)) for k, v in ev.items() if k not in _SKIP_FIELDS and not k.startswith("_") and v not in (None, "")]
    data += [("tpReplayDataset", dataset), ("tpReplaySource", f"{src}:{line}"), ("tpReplayOriginalTime", original)]
    if chan != chan_raw:
        data.append(("tpReplayChannelOriginal", chan_raw))
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>" + "".join(sysx) + "</System><EventData>"
           + "".join(f"<Data Name='{_a(k)}'>{_t(v)}</Data>" for k, v in data) + "</EventData></Event>")
    meta = {"line": line, "channel": chan, "event_id": eid, "host": host}
    widest = max(((len(json.dumps(_t(v), ensure_ascii=False)[1:-1].encode()), k) for k, v in data), default=(0, ""))
    if widest[0] >= XML_MAXSIZE:  # the manager's reader would reject the whole event
        meta["tag_overflow"] = {"field": widest[1], "bytes": widest[0]}
    return json.dumps({"Event": xml}, separators=(",", ":")), meta


def _through_sets(root: Path, only: list[str] | None, compound: bool):
    sets = [(n, p) for n, p in datasets(root) if n.startswith("mordor:")]
    if compound:
        sets += [("compound:" + p.parent.name, p) for p in sorted((root / "otrf-mordor-compound").glob("*/*.json"))]
    return [(n, p) for n, p in sets if not only or any(o in n for o in only)]


def _prepared(name: str, path: Path, *, retime: bool, limit: int | None, anchor: datetime | None = None):
    """[(payload, meta)] for one dataset in chronological order (ties by line), plus the oversize list. Same files and event timing as direct mode, but EVERY event."""
    evs = sorted(((n, e, ts) for n, e in read_events(path) if (ts := _ts_of(e)) is not None), key=lambda x: (x[2], x[0]))
    if limit:
        evs = evs[:limit]
    shift = ((anchor or (datetime.now(UTC) - timedelta(seconds=30))) - max(x[2] for x in evs)) if (evs and retime) else timedelta(0)
    out, oversize = [], []
    for n, e, ts in evs:
        r = to_eventchannel(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat())
        if r is None:
            continue
        if len(r[0].encode()) > MAX_PAYLOAD:
            oversize.append({**r[1], "reason": "payload"})
        elif r[1].get("tag_overflow"):
            oversize.append({**r[1], "reason": "tag_overflow"})
        else:
            out.append(r)
    return out, oversize


def _save(a: argparse.Namespace, record: dict) -> Path:
    d = Path(a.run_dir)
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{record['run_id']}.json"
    f.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return f


def _inject(a: argparse.Namespace, sets: list) -> int:
    """Send each dataset into the manager's analysis queue. The run record is written BEFORE the first message and after every dataset and every failure, so a run that dies
    leaves the exact offset to resume from (`--resume-from N`: skip the first N sendable events of the ONE selected dataset, keeping the run's id and its re-timing anchor)."""
    resume = a.resume_from or 0
    rec_path = Path(a.run_dir) / f"{a.run_id}.json" if a.run_id else None
    if resume:
        if not (a.run_id and rec_path and rec_path.is_file()):
            print("--resume-from needs --run-id of an existing run record", file=sys.stderr)
            return 2
        if len(sets) != 1:
            print(f"--resume-from applies to ONE dataset; {len(sets)} are selected (use --only)", file=sys.stderr)
            return 2
        record = json.loads(rec_path.read_text(encoding="utf-8"))
    else:
        run_id = a.run_id or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        record = {"run_id": run_id, "started_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()), "anchor": (datetime.now(UTC) - timedelta(seconds=30)).isoformat(),
                  "tag_field": "data.win.eventdata.tpReplayDataset", "datasets": {}}
    anchor = datetime.fromisoformat(record["anchor"])
    for name, path in sets:
        events, oversize = _prepared(name, path, retime=not a.no_retime, limit=a.limit, anchor=anchor)
        if not events and not oversize:
            print(f"{name:62} SKIPPED: no event with a timestamp and an EventID in a supported format (nxlog flat or winlogbeat 6)", file=sys.stderr)
            continue
        why = dict(Counter(m["reason"] for m in oversize))
        if a.dry_run:
            print(f"{name:62} would send {len(events):>7}  not sendable {len(oversize)} {why or ''}", flush=True)
            continue
        info = record["datasets"].setdefault(name, {"events": len(events), "sent": 0, "oversize": len(oversize), "oversize_reasons": why, "segments": [],
                                                   "oversize_events": [{k: m[k] for k in ("line", "channel", "event_id", "reason", "tag_overflow") if k in m} for m in oversize][:50]})
        if resume > len(events):
            print(f"--resume-from {resume} is beyond the {len(events)} sendable events of {name}", file=sys.stderr)
            return 2
        seg = {"from": resume, "writer_wrote": 0, "receiver": None, "state": "running", "error": None, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        info["segments"].append(seg)
        _save(a, record)  # intent first: a crash from here on still leaves a record
        proc = subprocess.Popen([a.docker, "exec", "-i", a.manager_container, a.manager_python, "-c", INJECTOR, str(a.eps)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # noqa: S603
        assert proc.stdin is not None and proc.stdout is not None
        last: dict = {}

        def _drain(out=proc.stdout, last=last):
            for raw in out:
                try:
                    last.update(json.loads(raw))
                except ValueError:
                    pass

        t = threading.Thread(target=_drain, daemon=True)
        t.start()
        wrote, failure = 0, None
        try:
            for payload, _ in events[resume:]:
                proc.stdin.write((QUEUE_PREFIX + payload + "\n").encode())
                wrote += 1
            proc.stdin.close()
        except (BrokenPipeError, OSError) as e:
            failure = f"{type(e).__name__} after {wrote} events written"
        code = proc.wait()
        t.join(timeout=10)
        seg.update(writer_wrote=wrote, receiver=last or None, state="complete" if (code == 0 and not failure) else "failed")
        if seg["state"] == "failed":
            seg["error"] = failure or f"the receiver in {a.manager_container} exited with code {code}"
            handled = (last or {}).get("received", 0)
            seg["resume_from"] = resume + handled  # the receiver handled this many messages of the segment: nothing before it needs sending again
        info["sent"] = sum(((x.get("receiver") or {}).get("sent", 0)) for x in info["segments"])
        _save(a, record)
        shown = f"sent {info['sent']:>7} of {len(events)}  not sendable {len(oversize)} {why or ''}"
        if seg["state"] == "failed":
            print(f"{name:62} FAILED after {info['sent']} sent: {seg['error']}; receiver said {last}. Resume with: --run-id {record['run_id']} --resume-from {seg['resume_from']} --only {name.split(':', 1)[1]}",
                  file=sys.stderr, flush=True)
            return 1
        print(f"{name:62} {shown}" + (f"  receiver errors {last.get('errors')}" if (last or {}).get("errors") else ""), flush=True)
    if a.dry_run:
        return 0
    f = _save(a, record)
    print(json.dumps({"mode": "through-wazuh inject", "run_id": record["run_id"], "record": str(f), "at": record["started_at"],
                      "next": f"replay.py --through-wazuh readback --run-id {record['run_id']} --indexer <url>"}))
    return 0


def _search(indexer: str, body: dict) -> dict:
    req = urllib.request.Request(indexer.rstrip("/") + "/wazuh-alerts-*/_search", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with _indexer_open(req, 120) as r:
        return json.loads(r.read())


def _readback(a: argparse.Namespace) -> int:
    rec = json.loads((Path(a.run_dir) / f"{a.run_id}.json").read_text(encoding="utf-8"))
    summary = {}
    for name, info in rec["datasets"].items():
        query = {"bool": {"filter": [{"match_phrase": {rec["tag_field"]: name}}, {"range": {"@timestamp": {"gte": rec["started_at"]}}}]}}
        body = {"size": 0, "track_total_hits": True, "query": query, "aggs": {"levels": {"terms": {"field": "rule.level", "size": 20}},
                                                                                "rules": {"terms": {"field": "rule.id", "size": 12}},
                                                                                "mitre": {"terms": {"field": "rule.mitre.id", "size": 20}},
                                                                                "with_mitre": {"filter": {"exists": {"field": "rule.mitre.id"}}}}}
        deadline, last, r = time.monotonic() + a.settle_s, -1, {}
        while True:  # Filebeat ships in batches: wait until the count has stopped moving
            r = _search(a.indexer, body)
            n = r["hits"]["total"]["value"]
            if n == last or time.monotonic() >= deadline:
                break
            last = n
            time.sleep(5)
        ag = r.get("aggregations", {})
        summary[name] = {"events_sent": info["sent"], "alerts_out": n, "alerts_with_mitre": ag.get("with_mitre", {}).get("doc_count", 0),
                         "levels": {str(b["key"]): b["doc_count"] for b in ag.get("levels", {}).get("buckets", [])},
                         "top_rules": {str(b["key"]): b["doc_count"] for b in ag.get("rules", {}).get("buckets", [])},
                         "mitre_ids": {str(b["key"]): b["doc_count"] for b in ag.get("mitre", {}).get("buckets", [])}}
        print(f"{name:62} sent {info['sent']:>7}  alerts out {n:>7}  with mitre {summary[name]['alerts_with_mitre']:>7}", flush=True)
    print(json.dumps({"mode": "through-wazuh readback", "run_id": a.run_id, "datasets": summary, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    return 0


def _post(indexer: str, path: str, body: dict, method: str = "POST") -> dict:
    req = urllib.request.Request(indexer.rstrip("/") + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method=method)
    with _indexer_open(req, 300) as r:
        return json.loads(r.read())


def _export(a: argparse.Namespace) -> int:
    """`--through-wazuh export --run-id R`: every `wazuh-alerts-*` document tagged for the run, VERBATIM, to `<run-dir>/<R>.alerts.jsonl` (one `{"_index", "_id", "_source"}` per line,
    the whole _source untouched) plus `<R>.alerts.manifest.json` (counts per dataset, zero included, the query, the export time and the file's sha256). Paged with the scroll API, so
    nothing is lost at 10,000 hits. The join key back to the capture is `data.win.eventdata.tpReplaySource` ("<file>:<line>"), which survives as written; computer, channel and
    eventRecordID also survive in `data.win.system`."""
    rec = json.loads((Path(a.run_dir) / f"{a.run_id}.json").read_text(encoding="utf-8"))
    rows: list[tuple[str, dict]] = []
    counts, queries = {}, {}
    for name in rec["datasets"]:
        query = {"bool": {"filter": [{"match_phrase": {rec["tag_field"]: name}}, {"range": {"@timestamp": {"gte": rec["started_at"]}}}]}}
        queries[name] = query
        deadline, last = time.monotonic() + a.settle_s, -1
        while True:  # Filebeat ships in batches: wait until the count has stopped moving
            n = _post(a.indexer, "/wazuh-alerts-*/_search", {"size": 0, "track_total_hits": True, "query": query})["hits"]["total"]["value"]
            if n == last or time.monotonic() >= deadline:
                break
            last = n
            time.sleep(5)
        page = _post(a.indexer, "/wazuh-alerts-*/_search?scroll=2m", {"size": 2000, "sort": ["_doc"], "query": query})
        got = 0
        while page["hits"]["hits"]:
            for h in page["hits"]["hits"]:
                rows.append((name, h))
                got += 1
            page = _post(a.indexer, "/_search/scroll", {"scroll": "2m", "scroll_id": page["_scroll_id"]})
        _post(a.indexer, "/_search/scroll", {"scroll_id": page["_scroll_id"]}, method="DELETE")
        counts[name] = got
        print(f"{name:62} exported {got:>7} alerts", flush=True)
    rows.sort(key=lambda r: (r[0], str(r[1]["_source"].get("@timestamp")), r[1]["_id"]))  # a deterministic file, whatever order the scroll returned
    body = "".join(json.dumps({"_index": h["_index"], "_id": h["_id"], "_source": h["_source"]}, ensure_ascii=False) + "\n" for _, h in rows).encode("utf-8")
    out = Path(a.run_dir) / f"{a.run_id}.alerts.jsonl"
    out.write_bytes(body)
    manifest = {"run_id": a.run_id, "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "indexer": a.indexer, "index_pattern": "wazuh-alerts-*", "tag_field": rec["tag_field"],
                "started_at": rec["started_at"], "queries": queries, "alerts_per_dataset": counts, "events_sent_per_dataset": {n: i.get("sent") for n, i in rec["datasets"].items()},
                "total_alerts": sum(counts.values()), "file": out.name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "format": "one JSON object per line: {_index, _id, _source}; _source is the indexer document exactly as stored"}
    (Path(a.run_dir) / f"{a.run_id}.alerts.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"mode": "through-wazuh export", "run_id": a.run_id, "total_alerts": manifest["total_alerts"], "file": str(out), "sha256": manifest["sha256"]}))
    return 0


def _es(base: str, method: str, path: str, body: bytes | None, auth: str | None, ctype: str = "application/json") -> tuple[int, bytes]:
    headers = {"Content-Type": ctype}
    if auth:
        headers["Authorization"] = f"Basic {auth}"
    req = urllib.request.Request(base.rstrip("/") + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def elastic_replay(a: argparse.Namespace) -> int:
    """`--elastic URL`: the same real events and the same selection as the Wazuh direct mode, as documents in the layout Elastic Security's detection engine stores alerts in
    (scripts/datasets/elastic_layout.py), written to `.alerts-security.alerts-default-<date>` in Elasticsearch, which TriagePilot's Elastic connector reads. Label:
    "real events in the engine's layout (no Kibana in the stack)". Like direct mode it is a loader, not a detector (one rule per Windows event type)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))  # `python -I` does not put the script's folder on the path
    import elastic_layout as el

    if a.no_retime:
        print("--elastic always re-times the last event of each dataset to now (the connector's look-back window); --no-retime is not supported with it", file=sys.stderr)
        return 2
    pw = Path(a.elastic_password_file).read_text(encoding="utf-8").strip() if a.elastic_password_file else ""
    auth = base64.b64encode(f"{a.elastic_user}:{pw}".encode()).decode() if (a.elastic_user and pw) else None
    root, anchor = Path(a.data), datetime.now(UTC) - timedelta(seconds=30)
    total, per_dataset, indexes = 0, {}, set()
    for name, _ in datasets(root):
        try:
            docs = el.elastic_alerts(name, a.per_set, anchor, data=root)
        except ValueError as e:
            print(f"{name:70} SKIPPED, {e}", file=sys.stderr)
            continue
        by_index: dict[str, list[dict]] = {}
        for d in docs:
            by_index.setdefault(el.index_name(parse_ts(d["@timestamp"])), []).append(d)
        per_dataset[name] = len(docs)
        print(f"{name:70} {el.MODE_LABEL}: {len(docs)} documents")
        if a.dry_run:
            continue
        for idx, items in by_index.items():
            if idx not in indexes:  # the mapping must exist before the first bulk (kibana.alert.uuid has to be a keyword for the connector's sort)
                if _es(a.elastic, "HEAD", f"/{idx}", None, auth)[0] == 404:
                    code, body = _es(a.elastic, "PUT", f"/{idx}", json.dumps(el.INDEX_BODY).encode(), auth)
                    if code >= 300:
                        print(f"creating {idx} failed: HTTP {code} {body[:200]!r}", file=sys.stderr)
                        return 1
                indexes.add(idx)
            for i in range(0, len(items), 500):
                chunk = items[i:i + 500]
                nd = "".join(json.dumps({"index": {"_index": idx, "_id": d["kibana.alert.uuid"]}}) + "\n" + json.dumps(d) + "\n" for d in chunk).encode()
                code, body = _es(a.elastic, "POST", "/_bulk", nd, auth, "application/x-ndjson")
                out = json.loads(body) if code < 300 else {"errors": True, "items": []}
                if code >= 300 or out.get("errors"):
                    bad = [next(iter(x.values())).get("error") for x in out.get("items", []) if next(iter(x.values())).get("error")]
                    print(f"bulk into {idx} failed: HTTP {code}, first error: {bad[:1] or body[:200]!r}", file=sys.stderr)
                    return 1
                total += len(chunk)
    if not a.dry_run:
        for idx in indexes:
            _es(a.elastic, "POST", f"/{idx}/_refresh", None, auth)
    print(json.dumps({"mode": "elastic", "label": el.MODE_LABEL, "caveat": "one rule per event type; not a detection-quality measure", "indexed_total": total,
                      "datasets": per_dataset, "indexes": sorted(indexes), "elastic": a.elastic, "dry_run": a.dry_run, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    return 0


# ----------------------------------------------------------------------------------------------------------- --to-ingest
# The raw captured events go to TriagePilot's own ingest (POST /v1/ingest/events, source winlog): the product's normalizer, rule runtime and risk engine decide.
MAX_INGEST_EVENT_BYTES = 256 * 1024     # triagepilot.ingestion.envelope.MAX_EVENT_BYTES: a larger event is refused by the API, so it is counted as oversize here, never cut
MAX_INGEST_REQUEST_BYTES = 6 * 1024 * 1024   # under the API's 8 MiB request limit
TOKEN_REFRESH_S = 600                    # access tokens live 15 minutes (TP_JWT_TTL_S=900)


def _ingest_sets(root: Path, a: argparse.Namespace) -> list[tuple[str, Path]]:
    """The same captures as --through-wazuh (Mordor, plus --compound), and on request the wider pools: --evtx (the 8 converted EVTX files), --atomic (otrf-mordor-atomic),
    --evtx-all (all 278 converted EVTX-ATTACK-SAMPLES files). Names: `mordor:`, `compound:`, `evtx:`, `atomic:`, `evtx-all:`."""
    sets = _through_sets(root, None, a.compound)
    if a.evtx:
        sets += [(n, p) for n, p in datasets(root) if n.startswith("evtx:")]
    if a.atomic:
        sets += [("atomic:" + p.parent.name, p) for p in sorted((root / "otrf-mordor-atomic").glob("*/*.json")) if "__MACOSX" not in p.parts]
    if a.evtx_all:
        sets += [("evtx-all:" + p.stem, p) for p in sorted((root / "evtx-attack-all-json").glob("*.jsonl"))]
    return [(n, p) for n, p in sets if not a.only or any(o in n for o in a.only)]


class RawFeed:
    """The events of one capture for --to-ingest, in chronological order (ties by line), streamed from disk: a first pass indexes (time, line, byte offset) of every event (about 100 bytes
    each, so a 600,000-event capture needs ~60 MB, not the gigabytes the events themselves occupy), the events are then read back one by one as they are sent. Each event is the capture's
    own record, unchanged except for what is listed here. `@timestamp` is the re-timed time (the same shift as --through-wazuh: the dataset's LAST event lands on the anchor); four tag fields
    say what it is and make every alert joinable to its capture line: tpReplayDataset, tpReplaySource (`<file>:<line>`, the 0-based line of the capture file), tpReplayOriginalTime,
    tpReplayRun. winlogbeat-6 records carry the tags inside their `event_data`, as those records keep every Windows field there. An event whose JSON exceeds the API's per-event limit is
    NOT sent and is listed in `oversize` (filled while iterating)."""

    def __init__(self, name: str, path: Path, *, run_id: str, retime: bool, limit: int | None, anchor: datetime):
        self.name, self.path, self.run_id = name, path, run_id
        self.oversize: list[dict] = []
        index: list[tuple[datetime, int, int]] = []
        with path.open("rb") as fh:
            offset = 0
            for n, line in enumerate(fh):
                size = len(line)
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    try:
                        e = json.loads(text)
                    except ValueError:
                        e = None
                    if isinstance(e, dict) and (ts := _ts_of(e)) is not None:
                        index.append((ts, n, offset))
                offset += size
        index.sort(key=lambda x: (x[0], x[1]))
        if limit:
            index = index[:limit]
        self.index = index
        self.shift = (anchor - max(x[0] for x in index)) if (index and retime) else timedelta(0)

    def __len__(self) -> int:
        return len(self.index)

    def iter_events(self, skip: int = 0):
        """Yield the SENDABLE events in order, after skipping the first `skip` sendable ones (the resume offset counts sendable events, as it always did)."""
        skipped = 0
        with self.path.open("rb") as fh:
            for ts, n, offset in self.index:
                fh.seek(offset)
                e = json.loads(fh.readline().decode("utf-8", errors="replace"))
                raw = dict(e)
                raw["@timestamp"] = (ts + self.shift).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                tags = {"tpReplayDataset": self.name, "tpReplaySource": f"{self.path.name}:{n}", "tpReplayOriginalTime": ts.isoformat(), "tpReplayRun": self.run_id}
                if "event_id" in raw and "log_name" in raw:
                    raw["event_data"] = {**(raw.get("event_data") or {}), **tags}
                else:
                    raw.update(tags)
                size = len(json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode())
                if size > MAX_INGEST_EVENT_BYTES:
                    if not any(o["line"] == n for o in self.oversize):
                        self.oversize.append({"line": n, "bytes": size, "reason": "event_bytes"})
                    continue
                if skipped < skip:
                    skipped += 1
                    continue
                yield raw


class _IngestClient:
    """Minimal HTTPS client for the API: verified TLS (--ingest-ca-file, host name checked), a bearer token from --ingest-token-file or a local sign-in
    (--ingest-email + --ingest-password-file: POST /v1/auth/login, re-done every 10 minutes and on a 401). Secrets are only read from files and only sent."""

    def __init__(self, a: argparse.Namespace):
        self.base = a.to_ingest.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=a.ingest_ca_file) if a.ingest_ca_file else None
        self.token_file, self.email, self.pw_file = a.ingest_token_file, a.ingest_email, a.ingest_password_file
        self.token, self.token_at = "", 0.0
        self.busy_waits = 0   # how often the API answered SERVICE_BUSY and the same batch was sent again

    def _open(self, req: urllib.request.Request, timeout: float = 120):
        return urllib.request.urlopen(req, timeout=timeout, context=self.ctx)  # noqa: S310 - the API URL is the operator's

    def login(self) -> None:
        if self.token_file:
            self.token = Path(self.token_file).read_text(encoding="utf-8").strip()
        else:
            pw = Path(self.pw_file).read_text(encoding="utf-8").strip()
            req = urllib.request.Request(self.base + "/v1/auth/login", data=json.dumps({"email": self.email, "password": pw}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            try:
                with self._open(req, 30) as r:
                    self.token = json.loads(r.read())["data"]["token"]
            except urllib.error.HTTPError as e:
                raise RuntimeError(f"sign-in as {self.email}: HTTP {e.code} {e.read()[:200].decode('utf-8', 'replace')}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError) as e:
                raise RuntimeError(f"sign-in as {self.email} at {self.base}: {type(e).__name__}: {e}") from None
        self.token_at = time.monotonic()

    def post_events(self, source: str, events: list[dict], key: str) -> tuple[int, dict]:
        """One batch. Returns (HTTP status, data). 429 honours Retry-After; 5xx / network errors back off (1, 2, 4, 8, 16 s) and then raise; a 401 signs in again once."""
        body = json.dumps({"source": source, "events": events}, separators=(",", ":"), ensure_ascii=False).encode()
        delay, relogin, busy = 1.0, True, 0
        for attempt in range(200):
            if not self.token or time.monotonic() - self.token_at > TOKEN_REFRESH_S:
                self.login()
            req = urllib.request.Request(self.base + "/v1/ingest/events", data=body, method="POST",
                                         headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}", "Idempotency-Key": key})
            try:
                with self._open(req) as r:
                    return r.status, json.loads(r.read())["data"]
            except urllib.error.HTTPError as e:
                payload = e.read()[:400].decode("utf-8", "replace")
                if e.code == 401 and relogin and (self.token_file or self.pw_file):
                    relogin = False
                    self.login()
                    continue
                if e.code == 429:
                    time.sleep(min(float(e.headers.get("Retry-After") or 2), 30))
                    continue
                if e.code == 503 and "SERVICE_BUSY" in payload and busy < 90:  # the API's own backpressure ("intake is behind; retry shortly"): wait for the queue to drain and send the SAME batch again
                    busy += 1
                    self.busy_waits += 1
                    time.sleep(min(float(e.headers.get("Retry-After") or 10), 30))
                    continue
                if e.code >= 500 and attempt < 5:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"HTTP {e.code} {payload}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt >= 5:
                    raise RuntimeError(f"{type(e).__name__}: {e}") from None
                time.sleep(delay)
                delay *= 2
        raise RuntimeError("gave up after 200 attempts (rate limited or intake busy?)")


def _call(client: _IngestClient, method: str, path: str, body: dict | None = None) -> dict:
    """One JSON request to the API with the client's token (429 honours Retry-After, 5xx / network errors back off, a 401 signs in again once). Returns the whole envelope."""
    data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode() if body is not None else None
    delay, relogin = 1.0, True
    for attempt in range(40):
        if not client.token or time.monotonic() - client.token_at > TOKEN_REFRESH_S:
            client.login()
        headers = {"Authorization": f"Bearer {client.token}", **({"Content-Type": "application/json"} if data is not None else {})}
        try:
            with client._open(urllib.request.Request(client.base + path, data=data, method=method, headers=headers)) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 401 and relogin:
                relogin = False
                client.login()
                continue
            if e.code == 429:
                time.sleep(min(float(e.headers.get("Retry-After") or 2), 30))
                continue
            if e.code >= 500 and attempt < 5:
                time.sleep(delay)
                delay *= 2
                continue
            raise RuntimeError(f"{method} {path}: HTTP {e.code} {e.read()[:300].decode('utf-8', 'replace')}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt >= 5:
                raise RuntimeError(f"{method} {path}: {type(e).__name__}: {e}") from None
            time.sleep(delay)
            delay *= 2
    raise RuntimeError(f"{method} {path}: gave up after 40 attempts")


def _tag(obj: object, key: str) -> str | None:
    """The value of a tag field anywhere inside a normalized event (the winlog normalizer files unknown fields under extensions; the nesting is its business), case-insensitive."""
    low = key.lower()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == low and isinstance(v, (str, int, float)):
                return str(v)
        for v in obj.values():
            r = _tag(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _tag(v, key)
            if r is not None:
                return r
    return None


def to_ingest_export(a: argparse.Namespace) -> int:
    """After a --to-ingest run: for every alert of the tenant, the capture lines that raised it. Pages GET /v1/alerts, reads each alert's findings (GET /v1/alerts/{id}/events:
    the rule id/version and the matched event's raw_event_id), resolves the matched events through POST /v1/events/lookup (500 ids per call) and reads the capture tags the feed
    put on them (tpReplaySource = `<file>:<0-based line>`, tpReplayDataset, tpReplayRun). Writes `<run-dir>/<run-id>.rule-alerts.jsonl`, one row per (alert, matched capture line),
    and `<run-id>.rule-alerts.manifest.json` with the counts per capture (zeros included) and the sha256 of the jsonl. Only rows whose tpReplayRun is this run are kept (the
    others are counted); the tenant is the signed-in user's, so use the measurement tenant the run fed."""
    rec_path = Path(a.run_dir) / f"{a.run_id}.ingest.json"
    if not rec_path.is_file():
        print(f"no ingest run record {rec_path}: run --to-ingest with --run-id {a.run_id} first", file=sys.stderr)
        return 2
    record = json.loads(rec_path.read_text(encoding="utf-8"))
    client = _IngestClient(a)
    alerts, cursor = [], None
    while True:
        env = _call(client, "GET", "/v1/alerts?limit=200" + (f"&cursor={cursor}" if cursor else ""))
        alerts += env["data"]
        cursor = (env.get("meta") or {}).get("next_cursor")
        if not cursor:
            break
    findings: list[dict] = []   # {alert, finding}
    for al in alerts:
        for ev in _call(client, "GET", f"/v1/alerts/{al['id']}/events")["data"]:
            if ev.get("event_type") == "detection" and (ev.get("fields") or {}).get("tp_rule_id"):
                findings.append({"alert": al, "finding": ev})
    raw_ids = sorted({f["finding"]["raw_event_id"] for f in findings if f["finding"].get("raw_event_id")})
    matched: dict[str, dict] = {}
    for i in range(0, len(raw_ids), 500):
        for ev in _call(client, "POST", "/v1/events/lookup", {"raw_event_ids": raw_ids[i:i + 500]})["data"]:
            if ev.get("event_type") != "detection":
                matched[ev["raw_event_id"]] = ev
    rows, other_run, untagged = [], 0, 0
    for f in findings:
        al, fd = f["alert"], f["finding"]
        ev = matched.get(fd.get("raw_event_id"))
        src = _tag(ev, "tpReplaySource") if ev else None
        if not src:
            untagged += 1
            continue
        if _tag(ev, "tpReplayRun") != a.run_id:
            other_run += 1
            continue
        file_, _, line = src.rpartition(":")
        det = al.get("detection") or {}
        rows.append({"alert_id": al["id"], "rule_id": (fd.get("fields") or {}).get("tp_rule_id"), "rule_version": (fd.get("fields") or {}).get("tp_rule_version") or det.get("rule_version"),
                     "rule_title": det.get("rule_title") or al.get("title"), "level": det.get("level"), "alert_priority": al.get("priority"), "alert_status": al.get("status"),
                     "finding_event_id": fd.get("id"), "matched_raw_event_id": fd.get("raw_event_id"), "matched_source_event_id": ev.get("source_event_id"),
                     "matched_event_time": ev.get("event_time"), "capture_dataset": _tag(ev, "tpReplayDataset"), "capture_file": file_, "capture_line": int(line),
                     "original_time": _tag(ev, "tpReplayOriginalTime"), "run_id": a.run_id})
    rows.sort(key=lambda r: (r["capture_dataset"] or "", r["capture_line"], r["alert_id"], r["rule_id"] or ""))
    out = Path(a.run_dir) / f"{a.run_id}.rule-alerts.jsonl"
    out.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8", newline="\n")
    per = {name: {"events_sent": info.get("sent", 0), "events_accepted": info.get("accepted", 0), "rows": 0, "alerts": set(), "rules": set()} for name, info in record["datasets"].items()}
    for r in rows:
        d = per.setdefault(r["capture_dataset"], {"events_sent": 0, "events_accepted": 0, "rows": 0, "alerts": set(), "rules": set()})
        d["rows"] += 1
        d["alerts"].add(r["alert_id"])
        d["rules"].add(r["rule_id"])
    disclosure = []   # every interruption of the feed, so a reader of the export knows what happened to the run
    for dname, info in record["datasets"].items():
        segs = info.get("segments") or []
        for i, sg in enumerate(segs):
            if sg.get("state") == "failed":
                nxt = segs[i + 1] if i + 1 < len(segs) else None
                disclosure.append({"dataset": dname, "stopped_at_event": sg.get("resume_from"), "error": str(sg.get("error"))[:200], "eps_before": sg.get("eps"),
                                   "eps_note": sg.get("eps_note"), "resumed_at_event": nxt.get("from") if nxt else None, "eps_after": nxt.get("eps") if nxt else None,
                                   "busy_waits_after_resume": nxt.get("busy_waits") if nxt else None})
    manifest = {"run_id": a.run_id, "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "api": a.to_ingest, "ingest_record": str(rec_path), "file": out.name,
                "sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "rows": len(rows), "alerts_in_tenant": len(alerts), "findings_in_tenant": len(findings),
                "findings_of_other_runs": other_run, "findings_without_capture_tag": untagged, "feed_interruptions": disclosure, "notes": list(a.export_note or []),
                "per_capture": {n: {**{k: v for k, v in d.items() if k not in ("alerts", "rules")}, "alerts": len(d["alerts"]), "rules": len(d["rules"])} for n, d in sorted(per.items())},
                "format": "one JSON object per line: one per (rule alert, matched capture line); capture_line is the 0-based physical line of capture_file; alert_id is the product's alert"}
    (Path(a.run_dir) / f"{a.run_id}.rule-alerts.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"mode": "to-ingest export", "run_id": a.run_id, "rows": len(rows), "alerts": len({r['alert_id'] for r in rows}), "sha256": manifest["sha256"], "file": str(out)}))
    return 0


def _batches(events, size: int):
    """Slices of at most `size` events (any iterable) whose JSON stays under the request limit; yields (start index, slice)."""
    start, cur, cur_bytes = 0, [], 0
    for i, e in enumerate(events):
        n = len(json.dumps(e, separators=(",", ":"), ensure_ascii=False).encode()) + 1
        if cur and (len(cur) >= size or cur_bytes + n > MAX_INGEST_REQUEST_BYTES):
            yield start, cur
            start, cur, cur_bytes = i, [], 0
        cur.append(e)
        cur_bytes += n
    if cur:
        yield start, cur


def to_ingest(a: argparse.Namespace) -> int:
    """Feed the selected captures to POST /v1/ingest/events as `--ingest-source` (default winlog). Deterministic: the order is chronological (ties by line), the re-timing
    anchor and the batch Idempotency-Keys derive from the run id, so the same run id sent again is answered as duplicates, never as new alerts. The run record
    `<--run-dir>/<run-id>.ingest.json` keeps, per dataset, events / sent / accepted / duplicates / rejected (with the API's code and message), oversize, and the offset to
    `--resume-from` after a failure. Needs INGEST_WRITE permission for the signed-in user's tenant: use a dedicated measurement tenant."""
    if not (a.ingest_token_file or (a.ingest_email and a.ingest_password_file)):
        print("--to-ingest needs --ingest-token-file, or --ingest-email with --ingest-password-file", file=sys.stderr)
        return 2
    if a.ingest_export:
        if not a.run_id:
            print("--ingest-export needs --run-id of the feed", file=sys.stderr)
            return 2
        return to_ingest_export(a)
    sets = _ingest_sets(Path(a.data), a)
    if not sets:
        print(f"no captures under {a.data} match the selection (--only/--compound/--evtx/--atomic/--evtx-all)", file=sys.stderr)
        return 2
    resume = a.resume_from or 0
    rec_path = Path(a.run_dir) / f"{a.run_id}.ingest.json" if a.run_id else None
    if resume:
        if not (rec_path and rec_path.is_file()):
            print("--resume-from needs the --run-id of an existing ingest run record", file=sys.stderr)
            return 2
        if len(sets) != 1:
            print(f"--resume-from applies to ONE dataset; {len(sets)} are selected (use --only)", file=sys.stderr)
            return 2
        record = json.loads(rec_path.read_text(encoding="utf-8"))
    else:
        run_id = a.run_id or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        rec_path = Path(a.run_dir) / f"{run_id}.ingest.json"
        record = {"mode": "to-ingest", "run_id": run_id, "source": a.ingest_source, "api": a.to_ingest, "started_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
                  "anchor": (datetime.now(UTC) - timedelta(seconds=30)).isoformat(), "join_fields": ["tpReplayDataset", "tpReplaySource", "tpReplayOriginalTime", "tpReplayRun"],
                  "selection": {"only": a.only, "compound": a.compound, "evtx": a.evtx, "atomic": a.atomic, "evtx_all": a.evtx_all, "limit": a.limit}, "datasets": {}}
    run_id, anchor = record["run_id"], datetime.fromisoformat(record["anchor"])
    client = None if a.dry_run else _IngestClient(a)
    rec_path.parent.mkdir(parents=True, exist_ok=True)
    for name, path in sets:
        feed = RawFeed(name, path, run_id=run_id, retime=not a.no_retime, limit=a.limit, anchor=anchor)
        if not len(feed):
            print(f"{name:62} SKIPPED: no event with a parseable timestamp", file=sys.stderr)
            continue
        if a.dry_run:
            sendable = sum(1 for _ in feed.iter_events())
            print(f"{name:62} would send {sendable:>7}  oversize {len(feed.oversize)}", flush=True)
            continue
        info = record["datasets"].setdefault(name, {"events": len(feed), "sent": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "rejected_samples": [], "queued_batches": 0,
                                                   "oversize": 0, "oversize_events": [], "segments": []})
        if resume > len(feed):
            print(f"--resume-from {resume} is beyond the {len(feed)} events of {name}", file=sys.stderr)
            return 2
        seg = {"from": resume, "state": "running", "error": None, "eps": a.eps, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        busy0 = client.busy_waits
        info["segments"].append(seg)
        rec_path.write_text(json.dumps(record, indent=2), encoding="utf-8")  # intent first: a crash leaves the offset
        t0, sent = time.monotonic(), 0
        try:
            for start, batch in _batches(feed.iter_events(skip=resume), a.ingest_batch):
                at = resume + start
                key = hashlib.sha256(f"{run_id}|{name}|{at}|{len(batch)}".encode()).hexdigest()[:48]
                status, data = client.post_events(a.ingest_source, batch, key)
                sent += len(batch)
                info["sent"] += len(batch)
                info["accepted"] += int(data.get("accepted", 0))
                info["duplicates"] += int(data.get("duplicates", 0))
                info["queued_batches"] += 1 if data.get("queued") else 0
                for r in data.get("rejected") or []:
                    info["rejected"] += 1
                    if len(info["rejected_samples"]) < 20:
                        info["rejected_samples"].append({"line_index": at + int(r.get("index", 0)), "code": r.get("code"), "message": str(r.get("message"))[:160]})
                seg["resume_from"] = at + len(batch)
                if info["rejected"] and not info["accepted"] and not info["duplicates"] and info["sent"] >= 300:  # nothing at all is accepted: a wrong source or credential, not data: stop and say what the API said
                    raise RuntimeError(f"the API rejected every event of the first {info['sent']}: {info['rejected_samples'][:2]}")
                if a.eps and a.eps > 0:
                    wait = t0 + sent / a.eps - time.monotonic()
                    if wait > 0:
                        time.sleep(wait)
            seg["state"] = "complete"
        except RuntimeError as e:
            seg.update(state="failed", error=str(e)[:300])
        seg["busy_waits"] = client.busy_waits - busy0
        info["oversize"], info["oversize_events"] = len(feed.oversize), feed.oversize[:50]
        rec_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        if seg["state"] == "failed":
            print(f"{name:62} FAILED after {info['sent']} sent: {seg['error']}. Resume with: --run-id {run_id} --resume-from {seg.get('resume_from', resume)} --only {name.split(':', 1)[1]}", file=sys.stderr, flush=True)
            return 1
        print(f"{name:62} sent {info['sent']:>7} of {len(feed)}  accepted {info['accepted']}  duplicates {info['duplicates']}  rejected {info['rejected']}  oversize {len(feed.oversize)}", flush=True)
        resume = 0
    if a.dry_run:
        return 0
    print(json.dumps({"mode": "to-ingest", "run_id": run_id, "record": str(rec_path), "source": a.ingest_source, "at": record["started_at"], "join": "alert evidence events carry tpReplaySource = <file>:<line>"}))
    return 0


def through_wazuh(a: argparse.Namespace) -> int:
    root = Path(a.data)
    if a.through_wazuh in ("readback", "export"):
        if not a.run_id:
            print(f"{a.through_wazuh} needs --run-id (printed by inject)", file=sys.stderr)
            return 2
        return _readback(a) if a.through_wazuh == "readback" else _export(a)
    sets = _through_sets(root, a.only, a.compound)
    if not sets:
        print(f"no Mordor sets under {root} match; evtx sets are not sent through Wazuh yet (their records are converted JSON, not eventchannel XML)", file=sys.stderr)
        return 2
    return _inject(a, sets)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--indexer", default="http://wazuh-indexer:9200")
    ap.add_argument("--per-set", type=int, default=400, help="max alerts per dataset file (the highest-level ones first, then chronological)")
    ap.add_argument("--no-retime", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--indexer-user", help="Wazuh indexer: basic-auth user (the security plugin on)")
    ap.add_argument("--indexer-password-file", help="Wazuh indexer: file holding that user's password (read, never printed)")
    ap.add_argument("--indexer-ca-file", help="Wazuh indexer: CA bundle that signed its certificate (use with an https:// --indexer)")
    ap.add_argument("--elastic", metavar="URL", help="write the same events as Elastic detection-engine alert documents to this Elasticsearch (see elastic_layout.py) instead of Wazuh")
    ap.add_argument("--elastic-user", help="--elastic: user that may create the alerts index and write to it (a lab-only user; never the connector's read-only one)")
    ap.add_argument("--elastic-password-file", help="--elastic: file holding that user's password")
    ap.add_argument("--through-wazuh", choices=("inject", "readback", "export"), help="send the raw events through a real Wazuh manager instead of writing alerts directly")
    ap.add_argument("--only", nargs="+", help="through-wazuh: only datasets whose name contains one of these")
    ap.add_argument("--compound", action="store_true", help="through-wazuh: also the multi-stage captures (otrf-mordor-compound; large)")
    ap.add_argument("--limit", type=int, help="through-wazuh: only the first N events (chronological) of each dataset")
    ap.add_argument("--manager-container", default="tp-prod-wazuh-manager-1", help="inject: the manager container to `docker exec` into")
    ap.add_argument("--manager-python", default="/var/ossec/framework/python/bin/python3", help="inject: python inside the manager container")
    ap.add_argument("--docker", default="docker", help="inject: docker CLI")
    ap.add_argument("--eps", type=float, default=200.0, help="inject: events per second into the analysis queue (0 = as fast as it accepts)")
    ap.add_argument("--resume-from", type=int, metavar="N", help="inject: continue the run named by --run-id at the N-th sendable event of the ONE dataset selected (its failure message prints N)")
    ap.add_argument("--run-id", help="inject: name of this run (default: timestamp); readback: the run to read")
    ap.add_argument("--run-dir", default="data/replay", help="inject/readback: where run records live")
    ap.add_argument("--settle-s", type=float, default=90.0, help="readback: how long to wait for the alert count to stop moving")
    ap.add_argument("--to-ingest", metavar="API_URL", help="send the raw events to TriagePilot's ingest (POST /v1/ingest/events) at this API URL, e.g. https://triagepilot.localhost:8443; same selection and re-timing as --through-wazuh")
    ap.add_argument("--ingest-source", default="winlog", help="--to-ingest: the ingest `source` (default winlog: raw Windows events)")
    ap.add_argument("--ingest-email", help="--to-ingest: sign in as this user (POST /v1/auth/login) with --ingest-password-file; a user of the measurement tenant that may write ingest")
    ap.add_argument("--ingest-password-file", help="--to-ingest: file holding that user's password (read, never printed)")
    ap.add_argument("--ingest-token-file", help="--to-ingest: file holding a bearer token instead of email + password")
    ap.add_argument("--ingest-ca-file", help="--to-ingest: CA bundle for the API's HTTPS certificate (host name verified); default: the system store")
    ap.add_argument("--ingest-resolve", metavar="HOST=IP", help="--to-ingest: connect to HOST at IP (like curl --resolve): for a name the machine cannot resolve, e.g. triagepilot.localhost=127.0.0.1; TLS still verifies the certificate for HOST")
    ap.add_argument("--ingest-batch", type=int, default=100, help="--to-ingest: events per request (the API takes at most 500)")
    ap.add_argument("--ingest-export", action="store_true", help="--to-ingest with --run-id: write <run-dir>/<run-id>.rule-alerts.jsonl (+ .manifest.json with sha256): every rule alert of the tenant joined to the capture lines that raised it")
    ap.add_argument("--export-note", action="append", metavar="TEXT", help="--ingest-export: a disclosure line copied into the manifest's `notes` (repeatable), e.g. what happened to an earlier attempt")
    ap.add_argument("--evtx", action="store_true", help="--to-ingest: also the 8 converted EVTX files (evtx-attack-json)")
    ap.add_argument("--atomic", action="store_true", help="--to-ingest: also the otrf-mordor-atomic sets")
    ap.add_argument("--evtx-all", action="store_true", help="--to-ingest: also all converted EVTX-ATTACK-SAMPLES files (evtx-attack-all-json)")
    a = ap.parse_args(argv)
    if a.to_ingest:
        if a.ingest_resolve:
            host, _, ip = a.ingest_resolve.partition("=")
            if not (host and ip):
                print("--ingest-resolve needs HOST=IP", file=sys.stderr)
                return 2
            _real_getaddrinfo = socket.getaddrinfo
            socket.getaddrinfo = lambda h, *args, **kw: _real_getaddrinfo(ip if h == host else h, *args, **kw)
        if not 1 <= a.ingest_batch <= 500:
            print("--ingest-batch must be 1..500", file=sys.stderr)
            return 2
        return to_ingest(a)
    if a.indexer_password_file or a.indexer_user:
        pw = Path(a.indexer_password_file).read_text(encoding="utf-8").strip() if a.indexer_password_file else ""
        if not (a.indexer_user and pw):
            print("--indexer-user and --indexer-password-file go together", file=sys.stderr)
            return 2
        INDEXER_ACCESS["auth"] = base64.b64encode(f"{a.indexer_user}:{pw}".encode()).decode()
    if a.indexer_ca_file:
        INDEXER_ACCESS["ctx"] = ssl.create_default_context(cafile=a.indexer_ca_file)
    if a.elastic:
        return elastic_replay(a)
    if a.through_wazuh:
        return through_wazuh(a)
    root, now, total = Path(a.data), datetime.now(UTC), 0
    sets = list(datasets(root))
    if not sets:
        print(f"no datasets under {root}: run scripts/datasets/datasets.py fetch first", file=sys.stderr)
        return 2
    summary, skipped = {}, []
    for d in sorted((root / "otrf-mordor").glob("*/")) if (root / "otrf-mordor").is_dir() else []:
        if d.is_dir() and not any(d.glob("*.json")):  # the archive was extracted but the data file is gone (endpoint protection removed it)
            print(f"{'mordor:' + d.name.replace('datasets_atomic_windows_', ''):70} SKIPPED, no .json telemetry in the extracted directory (a pcap-only set, or the file was removed after extraction)", file=sys.stderr)
            skipped.append(d.name)
    for name, path in sets:
        try:
            evs = [(n, e, parse_ts(e.get("@timestamp") or e.get("TimeCreated") or e.get("EventTime", "").replace(" ", "T"))) for n, e in read_events(path)]
        except OSError as e:  # e.g. endpoint protection on the machine that holds the data blocks a file full of attack tooling strings: say so, do not hide it
            print(f"{name:70} SKIPPED, unreadable: {e}", file=sys.stderr)
            skipped.append(name)
            continue
        evs = [x for x in evs if x[2] is not None]
        if not evs:
            print(f"{name:70} SKIPPED, no parseable events in {path.name} ({path.stat().st_size} bytes)", file=sys.stderr)
            skipped.append(name)
            continue
        last = max(x[2] for x in evs)
        shift = timedelta(0) if a.no_retime else (now - timedelta(seconds=30)) - last
        built = []
        for n, e, ts in evs:
            r = to_alert(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat())
            if r:
                built.append(r)
        built.sort(key=lambda r: (-r[0]["rule"]["level"], r[0]["timestamp"]))
        keep = sorted(built[: a.per_set], key=lambda r: r[0]["timestamp"])
        docs = [(f"wazuh-alerts-4.x-{r[0]['timestamp'][:10].replace('-', '.')}", r[1], r[0]) for r in keep]
        cov = coverage(evs)
        summary[name] = {"events_in_file": len(evs), "alerts_built": len(built), "indexed": 0 if a.dry_run else len(docs), **cov}
        if not a.dry_run:
            for i in range(0, len(docs), 500):
                total += bulk(a.indexer, docs[i:i + 500])
        print(f"{name:70} file {len(evs):6}  alerts {len(built):6}  -> {len(docs)}")
        print(f"{'':70} unmapped: {cov['unmapped_events']} events in {cov['unmapped_event_types']} types get NO alert"
              + (f" ({cov['channel_case_mismatch_events']} only because of channel-name case)" if cov["channel_case_mismatch_events"] else "")
              + f"; top: {', '.join(f'{k} x{v}' for k, v in list(cov['top_unmapped'].items())[:4])}")
    if not a.dry_run:
        _indexer_open(urllib.request.Request(a.indexer.rstrip("/") + "/wazuh-alerts-*/_refresh", method="POST"), 60).read()
    print("NOTE direct mode assigns ONE rule id per Windows event type (tp-replay-<id>) and drops unmapped types: it loads events, it does not measure detection. "
          "Use --through-wazuh for per-event detection by Wazuh's own rules.", file=sys.stderr)
    print(json.dumps({"mode": "direct", "caveat": "one rule id per event type; unmapped event types raise no alert; not a detection-quality measure; use --through-wazuh",
                      "indexed_total": total, "datasets": len(summary), "per_dataset": summary, "skipped_unreadable": skipped, "indexer": a.indexer,
                      "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
