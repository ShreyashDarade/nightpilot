"""implant.beaconing: one process on one host calls the same RARE destination again and again, at regular intervals.

An implant checks in with its operator on a timer ("sleep 60 s, 20 % jitter"). The tell is the REGULARITY: the gaps between connections to one destination have a small coefficient of variation
(standard deviation / mean), over at least ``min_connections`` connections spanning at least ``min_span_s``, to a destination few machines call (``rare_max_hosts``). Human and application traffic has
bursty, widely varying gaps; heavily shared services (a domain controller, a proxy) are called by many hosts and are not rare.

What is counted, precisely:
* one network connection event (Sysmon 3, ``initiated`` not false) per (host, process, destination ip, port); connections closer together than ``min_interval_s`` are one check-in (retries, parallel sockets);
* a destination is rare when no more than ``rare_max_hosts`` distinct hosts called it inside ``window_s`` (as seen by this tenant's telemetry);
* private (RFC 1918) destinations are included (lab and pivot C2 are private), except domain/infrastructure chatter: the ``infrastructure_processes`` list (names, plus well-known telemetry and management agents by FULL IMAGE PATH: see ``AGENT_IMAGES``), and ``infrastructure_ports`` for private targets.
Findings: medium; high when at least 20 connections with jitter at or under 0.10. One finding per key per window (re-emitted only if the severity rises).
"""

from __future__ import annotations

import statistics
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import (
    SRC_NETWORK,
    Detector,
    EntityRef,
    Finding,
    StateStore,
    Threshold,
    basename,
    epoch,
    field_of,
    stamp,
    window,
)
from triagepilot.detectors.common import bounded_key, glob_any, host_key, is_private_ip, iso, user_name
from triagepilot_schemas import NormalizedEvent

INFRA_PROCESSES = ["system", "lsass.exe", "dns.exe", "services.exe", "wininit.exe", "dfsr.exe", "dfssvc.exe", "ismserv.exe", "microsoft.activedirectory.webservices.exe", "ntoskrnl.exe"]
# Well-known telemetry and management agents beacon to their server by design, so out of the box every customer would be paged on them. They are matched by FULL IMAGE PATH (lower case; ``*`` only stands for a
# version folder), never by name alone, so an implant that copies an agent's file name into a user-writable folder is still reported. Paths are the vendors' documented install locations (Splunk Universal Forwarder
# and its Stream app, Wazuh agent, osquery, Elastic Agent / Endpoint / Winlogbeat, Microsoft Defender platform folder and Defender for Endpoint sensor, CrowdStrike Falcon, SentinelOne). A tenant can edit or clear the list.
AGENT_IMAGES = [
    r"c:\program files\splunkuniversalforwarder\bin\splunkd.exe",
    r"c:\program files\splunkuniversalforwarder\etc\apps\splunk_ta_stream\windows_x86_64\bin\streamfwd.exe",
    r"c:\program files (x86)\ossec-agent\wazuh-agent.exe",
    r"c:\program files\osquery\osqueryd\osqueryd.exe",
    r"c:\program files\elastic\agent\elastic-agent.exe",
    r"c:\program files\elastic\agent\data\elastic-agent-*\components\*.exe",
    r"c:\program files\elastic\endpoint\elastic-endpoint.exe",
    r"c:\program files\winlogbeat\winlogbeat.exe",
    r"c:\programdata\microsoft\windows defender\platform\*\msmpeng.exe",
    r"c:\program files\windows defender\msmpeng.exe",
    r"c:\program files\windows defender advanced threat protection\mssense.exe",
    r"c:\program files\crowdstrike\csfalconservice.exe",
    r"c:\program files\sentinelone\sentinel agent *\sentinelagent.exe",
]
INFRA_PORTS = [53, 88, 123, 135, 137, 138, 139, 389, 445, 464, 636, 3268, 3269, 5355]


class Beaconing(Detector):
    id = "implant.beaconing"
    category = "implant"
    title = "Beaconing to a rare destination"
    description = ("One process on one host calls the same rare destination again and again at regular intervals with little jitter: the heartbeat of a command-and-control implant.")
    version = "1.0.2"
    proof_state = "proven_real_data"
    proof_note = ('n=1 and borderline (Empire C2 in APT3: powershell.exe on HR001 to 10.0.10.106:443, 134 connections, mean gap 6.0 s), jitter 0.249 vs limit 0.25; threshold unchanged. '
                  'Before 1.0.1 the verdict depended on arrival order (a real in-process ingest fired, the live stack did not; shuffled batches 0 of 30 fired): fixed by ending the window at the newest connection and sorting by event time, and by making the state store trim by event time and never shorten a key\'s expiry for a late event. '
                  'After the fix: 30 of 30 shuffled-batch runs fire (jitter 0.243-0.247), all 2,262 single-event deletions still fire, the real-ingest replay fires. Precision 1/1 on DEV; 0 false positives among 390 distinct real DEV/non-TEST captures (912,166 events; two files the public sets publish twice, byte for byte, are counted once, and neither holds a finding), unchanged by the fix. A second source of real data (public Splunk attack_data Sysmon files, 20 files, never used to build it) gave 4 more findings, ALL false by role: streamfwd.exe (the Splunk Stream forwarder, a monitoring agent) calling the lab Splunk server 10.0.1.12:8000 every ~6-7 s from win-dc-128 and win-host-987 (jitter 0.2477 vs the 0.25 limit); the destination read as rare because each file holds only one or two hosts. Precision on all real data was therefore 1/5 before 1.0.2. 1.0.2 ships a small default list of well-known telemetry and management agents (Splunk forwarder and Stream, Wazuh, osquery, Elastic Agent and Endpoint, Winlogbeat, Defender, CrowdStrike, SentinelOne) in infrastructure_processes, matched by FULL IMAGE PATH from the vendors documented install locations (not taken from the captures; the Splunk path happens to match the files), so the four Splunk findings no longer fire while a copy of an agent file name in a user-writable folder still does; the tenant can edit or clear the list. Agents not on the list, or installed elsewhere, still read as beacons.'
                  'When it first fires depends on which connections have arrived (a late-delivered feed can fire earlier or later than time order); that is inherent, the verdict on the same set of connections is not. '
                  'Only one capture is long enough to hold the required check-ins. Production false-positive rate not measured.')
    attack_ids = ("T1071", "T1071.001", "T1573", "T1095", "T1571")
    required_sources = (SRC_NETWORK,)
    event_types = frozenset({"network_conn"})
    default_config: Mapping[str, Any] = {"enabled": True, "min_connections": 8, "min_span_s": 120, "max_cv": 0.25, "min_interval_s": 5, "max_interval_s": 7200, "rare_max_hosts": 2,
                                         "window_s": 14400, "infrastructure_processes": INFRA_PROCESSES + AGENT_IMAGES, "infrastructure_ports": INFRA_PORTS}
    config_schema: Mapping[str, Any] = {"type": "object", "additionalProperties": False, "properties": {
        "enabled": {"type": "boolean", "description": "Run this detector for the tenant"},
        "min_connections": {"type": "integer", "minimum": 5, "maximum": 200, "description": "Connections to one destination needed to judge regularity"},
        "min_span_s": {"type": "integer", "minimum": 30, "maximum": 86400, "description": "Minimum time between the first and last connection, in seconds"},
        "max_cv": {"type": "number", "minimum": 0.01, "maximum": 1.0, "description": "Largest allowed jitter: standard deviation of the gaps divided by their mean"},
        "min_interval_s": {"type": "integer", "minimum": 1, "maximum": 3600, "description": "Connections closer than this are one check-in; also the smallest typical gap"},
        "max_interval_s": {"type": "integer", "minimum": 10, "maximum": 86400, "description": "Largest typical gap in seconds"},
        "rare_max_hosts": {"type": "integer", "minimum": 1, "maximum": 50, "description": "A destination is rare when no more hosts than this called it"},
        "window_s": {"type": "integer", "minimum": 300, "maximum": 172800, "description": "How far back connections are remembered, in seconds"},
        "infrastructure_processes": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200}, "maxItems": 200, "description": "Lower-case process names whose traffic is infrastructure chatter; an entry containing a backslash is a FULL image path (lower case, * allowed for a version folder) matched against the process image path, so a copy of the name elsewhere is not exempt"},
        "infrastructure_ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "maxItems": 200, "description": "Destination ports of domain/infrastructure services (private destinations only)"}}}

    def check_config(self, merged: Mapping[str, Any]) -> None:
        from triagepilot.detectors.registry import ConfigError

        if merged["min_interval_s"] > merged["max_interval_s"]:
            raise ConfigError("config.min_interval_s must not exceed max_interval_s")

    def evaluate(self, event: NormalizedEvent, state: StateStore, config: Mapping[str, Any]) -> list[Finding]:
        if event.event_type != "network_conn" or field_of(event, "initiated") is False:
            return []
        host = host_key(event)
        dest = field_of(event, "dest_ip", "dst_ip")
        if host is None or dest is None:
            return []
        dest, port = str(dest), field_of(event, "dest_port")
        proc = basename(field_of(event, "process_name")) or "unknown"
        private = is_private_ip(dest)
        image = str(field_of(event, "process_name") or "").lower().replace("/", "\\")
        infra = config["infrastructure_processes"]
        if proc in {x for x in infra if "\\" not in x} or (("\\" in image) and glob_any(image, [x for x in infra if "\\" in x])) or (private and port is not None and int(port) in set(config["infrastructure_ports"])):
            return []
        if dest in ("::1", "127.0.0.1") or dest.startswith(("fe80:", "ff0", "224.", "239.", "255.", "0.")):
            return []
        w = int(config["window_s"])
        key = f"{host}|{proc}|{dest}|{port}"
        calls = state.append(bounded_key(f"conn:{key}"), stamp(event), max_len=400, ttl_s=w)
        hosts_seen = state.append(f"dest:{dest}", {"t": epoch(event), "h": host}, max_len=200, ttl_s=w)
        if len(calls) < int(config["min_connections"]):
            return []
        # check-ins: collapse connections closer together than min_interval_s
        # ORDER-INDEPENDENT: real sources deliver events out of order (collectors, batching, Wazuh), so the window ends at the NEWEST connection seen for this key (not at the current event, which may be a
        # late one) and the connections are sorted by event time before the gaps are taken; the verdict then depends on which connections are known, never on the order they arrived in
        mi = float(config["min_interval_s"])
        times: list[float] = []
        ids: list[str] = []
        newest = max(c["t"] for c in calls)
        for it in sorted(window(calls, newest, w), key=lambda c: (c["t"], c["id"])):
            if not times or it["t"] - times[-1] >= mi:
                times.append(it["t"])
                ids.append(it["id"])
        n = len(times)
        if n < int(config["min_connections"]) or times[-1] - times[0] < float(config["min_span_s"]):
            return []
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        mean = statistics.fmean(gaps)
        if not float(config["min_interval_s"]) <= mean <= float(config["max_interval_s"]):
            return []
        cv = statistics.pstdev(gaps) / mean
        if cv > float(config["max_cv"]):
            return []
        callers = len({h["h"] for h in window(hosts_seen, max(h["t"] for h in hosts_seen), w)})
        if callers > int(config["rare_max_hosts"]):
            return []
        level = "high" if n >= 20 and cv <= 0.10 else "medium"
        reported = state.get(bounded_key(f"reported:{key}"))
        if reported == "high" or reported == level:
            return []
        state.set(bounded_key(f"reported:{key}"), level, ttl_s=w)
        pick = ids if len(ids) <= 20 else ids[:10] + ids[-10:]
        user = user_name(event)
        return [self.finding(
            severity=level, title=f"{proc} on {host} calls {dest}:{port} every ~{mean:.0f}s",
            entity=EntityRef(kind="host", value=host),
            related=[EntityRef(kind="process", value=str(field_of(event, "process_name") or proc)), EntityRef(kind="ip", value=dest)] + ([EntityRef(kind="user", value=user)] if user else []),
            evidence=pick, threshold=Threshold(name="jitter_cv", limit=float(config["max_cv"]), observed=round(cv, 3), unit="stddev/mean of gaps"),
            explanation=(f"On host {host}, {proc} connected to {dest}:{port} {n} times over {times[-1] - times[0]:.0f} seconds with gaps averaging {mean:.0f} s and a jitter of {cv:.2f} "
                         f"(the limit is {float(config['max_cv']):.2f}); only {callers} host(s) called this destination. Regular check-ins to a rarely-used destination are how an implant "
                         f"reports to its operator."),
            first_seen=iso(times[0]), last_seen=iso(times[-1]), fingerprint_key=f"{proc}|{dest}:{port}",
            details={"connections": n, "mean_gap_s": round(mean, 2), "min_gap_s": round(min(gaps), 2), "max_gap_s": round(max(gaps), 2), "cv": round(cv, 4), "hosts_calling_destination": callers,
                     "destination_private": private})]
