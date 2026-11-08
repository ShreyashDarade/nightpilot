"""~14 days of realistic SOC history per tenant, recorded THROUGH THE REAL API on a simulated clock.

Nothing here writes status columns directly: every alert is ingested, investigated (b3's real workflow), triaged,
closed/suppressed or escalated to a case; cases move open -> in_progress -> contained -> resolved -> closed with
closure reasons; response actions are proposed, then approved or rejected (separation of duties) or left pending until
they expire. They are NEVER executed: executing needs a real response connector, and a seeder must not invent one or its
effect (the simulated mock connector was removed in migration 0039). Critical incidents page and are acknowledged. Audit events, timelines and the hash chain are therefore
produced by the normal code paths with consistent (simulated) timestamps. Recent items are left mid-lifecycle and a
few high-severity cases are deliberately left open so SLA breaches exist.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient

from triagepilot.telemetry import set_clock
from triagepilot_api.seed.tenant_profiles import PROFILES, TenantProfile

PASSWORD = "demo1234"

ACTORS = {
    "tnt_acme": {"l1": "l1@acme.test", "l2": "l2@acme.test", "mgr": "manager@acme.test", "l2_id": "usr_l2_acme"},
    "tnt_globex": {"l1": "analyst@globex.test", "l2": "l2@globex.test", "mgr": "manager@globex.test", "l2_id": "usr_l2_globex"},
}

_SOURCES = ["198.51.100.17", "198.51.100.61", "203.0.113.88", "203.0.113.140", "192.0.2.71"]


def _wz(t: datetime, rule_id: str, level: int, desc: str, groups: list[str], host: str, ip: str, techniques: list[str] | None = None,
        data: dict | None = None, full_log: str | None = None) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "id": f"{int(t.timestamp())}.{rule_id}{host[-3:]}",
        "rule": {"level": level, "description": desc, "id": rule_id, "groups": groups, "firedtimes": 1},
        "agent": {"id": "099", "name": host, "ip": ip}, "manager": {"name": "wazuh-hist"}, "decoder": {"name": groups[0]}, "location": "history",
    }
    if techniques:
        ev["rule"]["mitre"] = {"id": techniques, "tactic": ["t"], "technique": ["t"]}
    if data:
        ev["data"] = data
    if full_log:
        ev["full_log"] = full_log
    return ev


def _es(t: datetime, name: str, severity: str, risk: int, category: list[str], host: str, uid: str, techniques: list[str] | None = None,
        extra: dict | None = None) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "@timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "kibana.alert.rule.name": name, "kibana.alert.severity": severity,
        "kibana.alert.risk_score": risk, "kibana.alert.uuid": uid, "event": {"category": category, "kind": "signal"}, "host": {"name": host},
    }
    if techniques:
        ev["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": techniques}}
    ev.update(extra or {})
    return ev


# template: (key, kind, source, builder(t, host, user, n, rng) -> raw event)
def _templates() -> list[tuple[str, str, str, Callable[..., dict[str, Any]]]]:
    return [
        ("ps_office", "tp", "wazuh", lambda t, h, u, n, r: _wz(
            t, "H9101", 12, "Encoded PowerShell command spawned by Office document", ["sysmon_event1", "process"], h, "10.31.0.11", ["T1059.001"],
            {"win": {"system": {"eventID": "1"}, "eventdata": {"image": "powershell.exe", "parentImage": "WINWORD.EXE",
                                                               "commandLine": "powershell -nop -w hidden -enc SQBFAFgA", "targetUserName": u}}})),
        ("malware", "tp", "elastic", lambda t, h, u, n, r: _es(
            t, "Malware Prevention Alert: trojan quarantined", "high", 73, ["malware"], h, f"hist-malware-{n}", ["T1204"],
            {"user": {"name": u}, "file": {"name": "invoice_scan.exe", "hash": {"sha256": f"{n:064x}"[-64:]}}})),
        ("bruteforce", "tp", "wazuh", lambda t, h, u, n, r: _wz(
            t, "H9103", 10, "Multiple failed logons followed by a successful logon", ["authentication_success", "windows"], h, "10.31.0.12", ["T1110"],
            {"dstuser": u, "srcip": r.choice(_SOURCES)})),
        ("exfil", "tp", "elastic", lambda t, h, u, n, r: _es(
            t, "Potential data exfiltration: unusual outbound volume", "high", 73, ["network"], h, f"hist-exfil-{n}", ["T1041"],
            {"user": {"name": u}, "destination": {"ip": r.choice(_SOURCES)}})),
        ("portscan", "fp", "wazuh", lambda t, h, u, n, r: _wz(
            t, "H9201", 6, "Port scan detected from internal host", ["network", "ids"], h, "10.31.0.13", ["T1046"], {"srcip": "10.9.1.5"})),
        ("dns_rare", "fp", "elastic", lambda t, h, u, n, r: _es(
            t, "Suspicious DNS query to rare domain", "low", 33, ["network"], h, f"hist-dns-{n}", ["T1071.004"],
            {"dns": {"question": {"name": "cdn-update.example"}}})),
        ("fim", "fp", "wazuh", lambda t, h, u, n, r: _wz(
            t, "H9203", 7, "Integrity checksum changed during patch window", ["syscheck", "ossec"], h, "10.31.0.14", ["T1565.001"], {"path": "/usr/bin/sshd"})),
        ("new_admin", "benign", "elastic", lambda t, h, u, n, r: _es(
            t, "New local administrator account created", "high", 73, ["iam"], h, f"hist-admin-{n}", ["T1136.001"], {"user": {"name": u}})),
        ("logon_fail", "benign", "wazuh", lambda t, h, u, n, r: _wz(
            t, "H9205", 5, "Windows logon failure", ["authentication_failed", "windows"], h, "10.31.0.15", ["T1110"],
            {"dstuser": u, "srcip": "10.9.2.20"})),
        ("sched_task", "benign", "elastic", lambda t, h, u, n, r: _es(
            t, "Scheduled task created by non-admin", "low", 33, ["process"], h, f"hist-task-{n}", ["T1053.005"], {"user": {"name": u}})),
    ]


_TITLES = {
    "ps_office": "Encoded PowerShell command spawned by Office document", "malware": "Malware Prevention Alert: trojan quarantined",
    "bruteforce": "Multiple failed logons followed by a successful logon", "exfil": "Potential data exfiltration: unusual outbound volume",
    "portscan": "Port scan detected from internal host", "dns_rare": "Suspicious DNS query to rare domain",
    "fim": "Integrity checksum changed during patch window", "new_admin": "New local administrator account created",
    "logon_fail": "Windows logon failure", "sched_task": "Scheduled task created by non-admin",
    "ransom": "Ransomware Behavior Detected: Mass File Encryption",
}
_CLOSURE = {
    "tp": ["true_positive: confirmed compromise, host reimaged and credentials reset",
           "true_positive: contained by isolation, no lateral movement found",
           "true_positive: malware removed, user retrained"],
    "benign": ["benign_true_positive: authorized IT change confirmed with the owner", "benign_true_positive: approved red-team exercise"],
    "fp": ["false_positive: approved vulnerability scanner", "false_positive: known CDN domain, tuning rule"],
}


class _Runner:
    def __init__(self, client: TestClient, tenant: str, profile: TenantProfile, anchor: datetime, rng: random.Random, cur: list[datetime]):
        self.c, self.tenant, self.p, self.anchor, self.rng, self.cur = client, tenant, profile, anchor, rng, cur
        self.tasks: list[tuple[datetime, int, Callable[[], None]]] = []
        self.seq = 0
        a = ACTORS[tenant]
        self.h = {k: self._login(a[k]) for k in ("l1", "l2", "mgr")}
        self.l2_id = a["l2_id"]
        self.alert_ids: dict[str, str] = {}
        self.stats = {"alerts": 0, "runs": 0, "cases": 0, "closed_cases": 0, "actions": 0, "approved": 0, "rejected": 0}  # (no "executed": the seed never executes an action)

    def _login(self, email: str) -> dict[str, str]:
        r = self.c.post("/v1/auth/login", json={"email": email, "password": PASSWORD})
        if r.status_code != 200:
            raise RuntimeError(f"history login failed for {email}: {r.status_code}")
        return {"Authorization": f"Bearer {r.json()['data']['token']}"}

    def call(self, who: str, method: str, path: str, expect: tuple[int, ...] = (200, 201, 202), **kw: Any) -> Any:
        headers = dict(self.h[who])
        if method == "POST" and "idem" not in kw.pop("_noidem", {}):
            headers["Idempotency-Key"] = f"hist-{self.tenant}-{self.seq}"
            self.seq += 1
        r = self.c.request(method, path, headers=headers, **kw)
        if r.status_code not in expect:
            raise RuntimeError(f"history {method} {path} -> {r.status_code} {r.text[:240]}")
        return r.json().get("data") if r.content else None

    def at(self, t: datetime, fn: Callable[[], None]) -> None:
        self.seq += 1
        self.tasks.append((t, self.seq, fn))

    def run(self) -> None:
        """Run tasks in simulated-time order; tasks may schedule follow-ups (processed in order too)."""
        import heapq

        heap = [(t, s, i) for i, (t, s, _fn) in enumerate(self.tasks)]
        fns = {i: fn for i, (_t, _s, fn) in enumerate(self.tasks)}
        heapq.heapify(heap)
        seen = len(self.tasks)
        while heap:
            t, _s, i = heapq.heappop(heap)
            if t < self.anchor - timedelta(minutes=45):  # recent work stays mid-lifecycle
                self.cur[0] = t
                fns[i]()
            for j in range(seen, len(self.tasks)):  # follow-ups scheduled by the task that just ran
                tj, sj, fnj = self.tasks[j]
                fns[j] = fnj
                heapq.heappush(heap, (tj, sj, j))
            seen = len(self.tasks)

    # ---------------------------------------------------------------- lifecycle building blocks
    def find_alert(self, host: str, title: str) -> str | None:
        rows = self.call("l1", "GET", f"/v1/alerts?q={host}&limit=200")
        for a in rows:
            if a["title"] == title and a["id"] not in self.alert_ids.values():
                return a["id"]
        return None

    def schedule_alert(self, key: str, kind: str, source: str, build: Callable[..., dict[str, Any]], t: datetime, host: str, user: str,
                       n: int, no_close: bool, forced_priority: str | None = None) -> None:
        title = _TITLES[key]
        tag = f"{key}:{host}:{n}"

        def ingest() -> None:
            raw = build(t, host, user, n, self.rng)
            res = self.call("mgr", "POST", "/v1/ingest/events", json={"source": source, "events": [raw]})
            if res["accepted"] != 1:
                raise RuntimeError(f"history ingest rejected: {res}")
            self.stats["alerts"] += 1
            aid = self.find_alert(host, title)
            if aid:
                self.alert_ids[tag] = aid

        self.at(t, ingest)
        triage_t = t + timedelta(minutes=self.rng.randint(4, 110))
        investigate = self.rng.random() < 0.9

        def triage() -> None:
            aid = self.alert_ids.get(tag)
            if not aid or not investigate:
                return
            run = self.call("l1", "POST", f"/v1/alerts/{aid}/investigations", json={})
            self.stats["runs"] += 1
            self.tags_run[tag] = run["run_id"]

        self.at(triage_t, triage)
        self.at(triage_t + timedelta(minutes=3), lambda: self.feedback(tag))
        dispose_t = triage_t + timedelta(minutes=self.rng.randint(15, 90))
        if kind == "fp":
            if self.rng.random() < 0.2:  # escalated, then closed as a false positive after review
                self.at(dispose_t, lambda: self.escalate(tag, "fp", dispose_t, no_close, forced_priority))
            else:
                self.at(dispose_t, lambda: self.close_alert(tag, suppress=self.rng.random() < 0.25))
        elif kind == "benign":
            if self.rng.random() < 0.7:
                self.at(dispose_t, lambda: self.close_alert(tag, suppress=False))
            else:
                self.at(dispose_t, lambda: self.escalate(tag, "benign", dispose_t, no_close, forced_priority))
        else:
            self.at(dispose_t, lambda: self.escalate(tag, "tp", dispose_t, no_close, forced_priority))

    tags_run: dict[str, str] = {}
    pending_forced = 0

    def feedback(self, tag: str) -> None:
        rid = self.tags_run.get(tag)
        if not rid or self.rng.random() > 0.45:
            return
        rating = self.rng.choices(["useful", "incomplete", "incorrect"], weights=[7, 2, 1])[0]
        self.call("l1", "POST", f"/v1/investigations/{rid}/feedback", json={"rating": rating, "categories": [] if rating == "useful" else ["missing_context"]})

    def close_alert(self, tag: str, suppress: bool) -> None:
        aid = self.alert_ids.get(tag)
        if aid:
            self.call("l1", "PATCH", f"/v1/alerts/{aid}", json={"status": "suppressed" if suppress else "closed"})

    def escalate(self, tag: str, outcome: str, t0: datetime, no_close: bool, forced_priority: str | None) -> None:
        aid = self.alert_ids.get(tag)
        if not aid:
            return
        alert = self.call("l1", "GET", f"/v1/alerts/{aid}")
        sev = forced_priority or ("critical" if alert["priority"] == "critical" else "high" if alert["priority"] in {"high"} else "medium")
        host = next((e["value"] for e in alert["entities"] if e["kind"] == "host"), None)
        case = self.call("l1", "POST", "/v1/cases", json={"title": f"{alert['title']} on {host or 'unknown host'}", "severity": sev,
                                                          "alert_ids": [aid], "tags": ["history", outcome], "owner_id": self.l2_id})
        cid = case["id"]
        self.stats["cases"] += 1
        self.call("l1", "POST", f"/v1/cases/{cid}/comments", json={"body": "Escalating after investigation: " + alert["title"]})
        self.at(t0 + timedelta(hours=1), lambda: self.call("l2", "PATCH", f"/v1/cases/{cid}", json={"status": "in_progress"}))
        if outcome == "tp" and host and self.rng.random() < 0.65:
            self.at(t0 + timedelta(hours=2), lambda: self.propose(cid, host, t0))
        if no_close:
            return
        step = 0.0
        for status in ("contained", "resolved"):
            step += self.rng.uniform(0.4, 1.3)
            self.at(t0 + timedelta(days=step), lambda s=status: self.call("l2", "PATCH", f"/v1/cases/{cid}", json={"status": s}))
        step += self.rng.uniform(0.3, 1.0)
        reason = self.rng.choice(_CLOSURE[outcome])
        self.at(t0 + timedelta(days=step), lambda: self.close_case(cid, reason))

    def close_case(self, cid: str, reason: str) -> None:
        self.call("l2", "PATCH", f"/v1/cases/{cid}", json={"status": "closed", "closure_reason": reason})
        self.stats["closed_cases"] += 1

    def propose(self, cid: str, host: str, t0: datetime) -> None:
        case = self.call("l2", "GET", f"/v1/cases/{cid}")
        if case["status"] == "closed" or not case["evidence_ids"]:
            return
        act = self.call("l2", "POST", f"/v1/cases/{cid}/action-requests", json={
            "action_type": "isolate_host", "target": host, "rationale": "Investigation confirms malicious activity on this host.",
            "evidence_ids": case["evidence_ids"][:2], "risk_level": "medium",
            "expected_effect": f"{host} is network-isolated except the EDR channel.", "rollback": "Release isolation from the EDR console."})
        self.stats["actions"] += 1
        roll = self.rng.random()
        self.pending_forced += 1
        if self.pending_forced == 2 or roll < 0.08:
            return  # left pending: expires unattended (at least one per tenant)
        decide_t = t0 + timedelta(hours=3)
        if roll < 0.75:
            self.at(decide_t, lambda: self.approve_and_execute(act["id"]))
        else:
            self.at(decide_t, lambda: self.reject(act["id"]))

    def approve_and_execute(self, aid: str) -> None:
        """Approve and stop there: executing needs a real response connector (a signed bridge or Wazuh active response), and a seeder must not invent one or its effect."""
        self.call("mgr", "POST", f"/v1/action-requests/{aid}/approvals", json={"decision": "approve", "reason": "Evidence reviewed; isolation is proportionate."})
        self.stats["approved"] += 1

    def reject(self, aid: str) -> None:
        self.call("mgr", "POST", f"/v1/action-requests/{aid}/approvals", json={"decision": "reject", "reason": "Not enough evidence for a disruptive action yet."})
        self.stats["rejected"] += 1

    def ack_pages(self) -> None:
        for p in self.call("l1", "GET", "/v1/pages"):
            if not p["acked_at"]:
                self.call("l1", "POST", f"/v1/pages/{p['id']}/ack", json={"note": "Acknowledged; investigating."})


def seed_history(anchor: datetime, days: int = 14, seed: int = 11) -> dict[str, dict[str, int]]:
    from triagepilot_api.core.config import get_settings
    from triagepilot_api.main import app

    get_settings().run_executor = "sync"  # the history needs each investigation finished before the next step (and the simulated clock)
    client = TestClient(app)
    cur = [anchor - timedelta(days=days + 1)]
    set_clock(lambda: cur[0])
    out: dict[str, dict[str, int]] = {}
    try:
        for tenant, profile in PROFILES.items():
            rng = random.Random(f"{seed}:{tenant}")
            r = _Runner(client, tenant, profile, anchor, rng, cur)
            r.tags_run = {}
            templates = _templates()
            avoid_h = {profile.victim_host, profile.lateral_target, profile.dc}
            hosts = [h for h, _c, _l in profile.hosts if h not in avoid_h]
            users = [u for u, _c in profile.users if u != profile.victim_user]
            used: set[tuple[str, str]] = set()
            n = 0
            breach_left = 2  # high-severity TP cases deliberately never closed: SLA breaches
            tp = [t for t in templates if t[1] == "tp"]
            other = [t for t in templates if t[1] != "tp"]
            for d in range(days, 0, -1):
                day0 = anchor - timedelta(days=d)
                for _ in range(rng.randint(3, 5)):
                    tmpl = rng.choice(tp) if rng.random() < 0.42 else rng.choice(other)
                    key, kind, source, build = tmpl
                    for _try in range(30):
                        host = rng.choice(hosts)
                        if (key, host) not in used:
                            used.add((key, host))
                            break
                    else:
                        continue
                    n += 1
                    t = day0 + timedelta(hours=rng.uniform(6.0, 21.0))
                    no_close = kind == "tp" and d >= 8 and breach_left > 0 and rng.random() < 0.5
                    if no_close:
                        breach_left -= 1
                    r.schedule_alert(key, kind, source, build, t, host, rng.choice(users), n, no_close)
            # one critical ransomware detection mid-window: forced Critical -> incident + page, acknowledged within minutes
            rt = anchor - timedelta(days=6, hours=-1)
            rhost = next(h for h, c, _ in profile.hosts if c >= 80 and h not in avoid_h)
            tag = f"ransom:{rhost}:0"

            def ingest_ransom(rt=rt, rhost=rhost, tag=tag, r=r, profile=profile) -> None:
                raw = _es(rt, _TITLES["ransom"], "critical", 99, ["malware", "file"], rhost, f"hist-ransom-{profile.short}", ["T1486"],
                          {"user": {"name": "svc-backup" if "acme" in profile.short else "svc-hl7"}, "message": "1,240 files renamed with .locked extension in 90s"})
                res = r.call("mgr", "POST", "/v1/ingest/events", json={"source": "elastic", "events": [raw]})
                if res["accepted"] != 1:
                    raise RuntimeError("ransom ingest rejected")
                aid = r.find_alert(rhost, _TITLES["ransom"])
                if aid:
                    r.alert_ids[tag] = aid
                    r.stats["alerts"] += 1

            r.at(rt, ingest_ransom)
            r.at(rt + timedelta(minutes=12), r.ack_pages)
            r.at(rt + timedelta(minutes=20), lambda tag=tag, r=r: r.tags_run.__setitem__(tag, r.call("l1", "POST", f"/v1/alerts/{r.alert_ids[tag]}/investigations", json={})["run_id"]) if tag in r.alert_ids else None)
            r.at(rt + timedelta(minutes=45), lambda tag=tag, r=r, rt=rt: r.escalate(tag, "tp", rt + timedelta(minutes=45), False, "critical"))
            r.run()
            out[tenant] = dict(r.stats)
    finally:
        set_clock(None)
    return out
