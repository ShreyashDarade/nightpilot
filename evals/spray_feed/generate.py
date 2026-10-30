"""Deterministic generator for `spray-feed-v1`: failed-authentication bursts shaped like a REAL feed (one Wazuh event per failure, through the real normalizer), not like the
pre-aggregated single events of expanded-v2. INPUTS ONLY: nothing here knows a label, a split or an expected priority (those live in labels.py / evals/answers/).

Each scenario is ONE alert's events: the failures of one (rule, event type, host) group over its window, i.e. what an fp2 alert (users rolled up) would hold. Every event is a Wazuh
sshd rule 5710 ("non-existent user", level 5) or Windows rule 60122 (level 5) as it arrives from the manager, plus Wazuh's own level-10 frequency rule 5712 where a family says so.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

from tp_normalization import normalize
from triagepilot_schemas import Entity, NormalizedEvent

from evals.scenarios import Scenario

TENANT = "tnt_acme"
T0 = datetime(2026, 10, 28, 8, 0, tzinfo=UTC)

_SSH_NAMES = ["admin", "test", "oracle", "ubuntu", "postgres", "git", "ftp", "guest", "user", "mysql", "jenkins", "tomcat", "deploy", "backup", "support", "pi", "hadoop", "nagios", "zabbix",
              "www", "dev", "demo", "operator", "service", "info", "sales", "hr", "ops", "elastic", "kafka", "redis", "mongo", "vagrant", "ansible", "docker", "nginx", "apache", "samba", "mail", "webmaster",
              "root2", "temp", "student", "default", "monitor", "azureuser", "ec2-user", "centos", "debian", "fedora", "gitlab", "grafana", "minecraft", "steam", "bitnami", "odoo", "plex", "teamspeak", "ts3", "vnc"]
_FIRST = ["alex", "blair", "casey", "dana", "eli", "fran", "gus", "hana", "ivan", "jules", "kai", "lena", "milo", "nora", "omar", "pia", "quin", "rhea", "sam", "tara", "uma", "vik", "wren", "xena", "yusuf", "zoe"]
_LAST = ["adams", "brooks", "chen", "diaz", "evans", "fox", "garcia", "hill", "iyer", "jones", "khan", "lopez", "moore", "nash", "ortiz", "patel", "quinn", "reyes", "singh", "tran", "usman", "vega", "wong", "xu", "young", "zhao"]


def _ssh_user(i: int) -> str:
    return _SSH_NAMES[i] if i < len(_SSH_NAMES) else f"user{i:03d}"


def _staff(i: int) -> str:
    return f"{_FIRST[i % 26]}.{_LAST[(i // 26 + i) % 26]}{i // 676 or ''}"


def _ssh_doc(n: int, t: datetime, host: str, user: str, ip: str, *, rule: str = "5710") -> dict[str, Any]:
    desc, level = {"5710": ("sshd: Attempt to login using a non-existent user", 5), "5712": ("sshd: brute force trying to get access to the system. Non existent user.", 10)}[rule]
    groups = ["syslog", "sshd", "invalid_login", "authentication_failed"] if rule == "5710" else ["syslog", "sshd", "authentication_failures"]
    return {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "id": f"{n}", "rule": {"level": level, "id": rule, "description": desc, "groups": groups, "firedtimes": 1},
            "agent": {"id": "012", "name": host, "ip": "10.0.0.5"}, "decoder": {"name": "sshd"}, "location": "/var/log/auth.log",
            "data": {"srcip": ip, "srcuser": user}, "full_log": f"sshd[2214]: Failed password for invalid user {user} from {ip} port 52114 ssh2"}


def _win_doc(n: int, t: datetime, host: str, user: str, ip: str) -> dict[str, Any]:
    return {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "id": f"{n}",
            "rule": {"level": 5, "id": "60122", "description": "Logon failure - Unknown user or bad password.", "groups": ["windows", "windows_security", "authentication_failed"], "firedtimes": 1},
            "agent": {"id": "013", "name": host, "ip": "10.0.0.6"}, "decoder": {"name": "windows_eventchannel"}, "location": "EventChannel",
            "data": {"win": {"system": {"eventID": "4625", "providerName": "Microsoft-Windows-Security-Auditing"}, "eventdata": {"targetUserName": user, "ipAddress": ip, "logonType": "3"}}},
            "full_log": f"Logon failure for {user} from {ip}"}


class _B:
    """Collects raw documents for one scenario, then normalizes them with the real Wazuh normalizer."""

    def __init__(self, sid: str) -> None:
        self.sid, self.docs = sid, []

    def ssh(self, t: datetime, host: str, user: str, ip: str, rule: str = "5710") -> None:
        self.docs.append(_ssh_doc(len(self.docs) + 1, t, host, user, ip, rule=rule))

    def win(self, t: datetime, host: str, user: str, ip: str) -> None:
        self.docs.append(_win_doc(len(self.docs) + 1, t, host, user, ip))

    def events(self) -> list[NormalizedEvent]:
        out = []
        for i, doc in enumerate(sorted(self.docs, key=lambda d: (d["timestamp"], int(d["id"]))), start=1):
            r = normalize("wazuh", doc, tenant_id=TENANT, raw_event_id=f"raw_{self.sid}_{i:04d}", event_id=f"{self.sid}_e{i:04d}")
            assert r.event is not None, (self.sid, r.issues)
            out.append(r.event)
        return out


def _spray(sid: str, *, host: str, ip: str, n_users: int, step_s: float, kind: str = "ssh", repeats: int = 1, freq_at: tuple[int, ...] = ()) -> _B:
    b = _B(sid)
    for i in range(n_users * repeats):
        t = T0 + timedelta(seconds=i * step_s)
        u = _ssh_user(i % n_users) if kind == "ssh" else _staff(i % n_users)
        (b.ssh if kind == "ssh" else b.win)(t, host, u, ip)
        if i in freq_at:  # Wazuh's own frequency rule fires inside the burst
            b.ssh(t + timedelta(seconds=1), host, u, ip, rule="5712")
    return b


def _single_user_many_ips(sid: str, *, host: str, user: str, n_ips: int, per_ip: int, step_s: float) -> _B:
    b = _B(sid)
    for k in range(n_ips * per_ip):
        b.win(T0 + timedelta(seconds=k * step_s), host, user, f"192.0.2.{20 + k % n_ips}" if n_ips < 200 else "192.0.2.1")
    return b


def _one_ip_many_staff(sid: str, *, host: str, ip: str, n_users: int, per_user: int, span_s: float) -> _B:
    b, total = _B(sid), n_users * per_user
    for k in range(total):
        b.win(T0 + timedelta(seconds=span_s * k / total), host, _staff(k % n_users), ip)
    return b


def _gate_noise(sid: str, seed: int) -> _B:
    """The load generator's auth failures on one host over ten minutes: users user0-49, addresses 203.0.113.0-249, ~42 events (0.07/s)."""
    rng, b = random.Random(f"{sid}:{seed}"), _B(sid)
    t = T0
    for _ in range(42):
        t += timedelta(seconds=rng.expovariate(0.07))
        b.ssh(t, "lt-host-12", f"user{rng.randrange(50)}", f"203.0.113.{rng.randrange(250)}")
    return b


def _builders() -> dict[str, tuple[_B, list[Entity]]]:
    dc = Entity(kind="host", value="dc-01", criticality=90)
    shared = lambda ip: Entity(kind="ip", value=ip, labels=["shared_egress"])  # noqa: E731
    scanner = Entity(kind="ip", value="10.9.9.9", labels=["authorized_scanner"])
    out: dict[str, tuple[_B, list[Entity]]] = {
        "sp_ssh_spray_12": (_spray("sp_ssh_spray_12", host="web-01", ip="198.51.100.21", n_users=12, step_s=20), []),
        "sp_ssh_spray_20": (_spray("sp_ssh_spray_20", host="web-02", ip="198.51.100.22", n_users=20, step_s=5), []),
        "sp_ssh_spray_40": (_spray("sp_ssh_spray_40", host="web-03", ip="198.51.100.23", n_users=40, step_s=3), []),
        "sp_ssh_spray_60_freq": (_spray("sp_ssh_spray_60_freq", host="web-04", ip="198.51.100.24", n_users=60, step_s=2, freq_at=(8, 40)), []),
        "sp_win_spray_15": (_spray("sp_win_spray_15", host="dc-01", ip="192.0.2.31", n_users=15, step_s=30, kind="win"), [dc]),
        "sp_win_spray_30": (_spray("sp_win_spray_30", host="srv-app-02", ip="192.0.2.32", n_users=30, step_s=10, kind="win"), []),
        "sp_single_user_30ips": (_single_user_many_ips("sp_single_user_30ips", host="vpn-01", user="finance.gwen", n_ips=30, per_ip=2, step_s=15), []),
        "sp_single_user_12ips": (_single_user_many_ips("sp_single_user_12ips", host="app-04", user="svc-ftp", n_ips=12, per_ip=2, step_s=20), []),
        "sp_ssh_spray_slow_12": (_spray("sp_ssh_spray_slow_12", host="web-05", ip="198.51.100.25", n_users=12, step_s=900), []),
        "sp_ssh_single_user_25": (_spray("sp_ssh_single_user_25", host="web-06", ip="198.51.100.26", n_users=1, repeats=25, step_s=12), []),
        "sp_ssh_few_users_3": (_spray("sp_ssh_few_users_3", host="web-07", ip="198.51.100.27", n_users=3, step_s=20), []),
        "sp_ssh_few_users_4": (_spray("sp_ssh_few_users_4", host="web-08", ip="198.51.100.28", n_users=4, step_s=20), []),
        "sp_nat_office_unlabelled": (_one_ip_many_staff("sp_nat_office_unlabelled", host="dc-02", ip="203.0.113.10", n_users=120, per_user=2, span_s=1200), []),
        "sp_nat_office_labelled": (_one_ip_many_staff("sp_nat_office_labelled", host="dc-02", ip="203.0.113.10", n_users=120, per_user=2, span_s=1200), [shared("203.0.113.10")]),
        "sp_vpn_wave_unlabelled": (_one_ip_many_staff("sp_vpn_wave_unlabelled", host="vpn-03", ip="203.0.113.20", n_users=80, per_user=3, span_s=1500), []),
        "sp_vpn_wave_labelled": (_one_ip_many_staff("sp_vpn_wave_labelled", host="vpn-03", ip="203.0.113.20", n_users=80, per_user=3, span_s=1500), [shared("203.0.113.20")]),
        "sp_scanner_unlabelled": (_spray("sp_scanner_unlabelled", host="web-09", ip="10.9.9.9", n_users=15, step_s=8), []),
        "sp_scanner_labelled": (_spray("sp_scanner_labelled", host="web-09", ip="10.9.9.9", n_users=15, step_s=8), [scanner]),
        "sp_service_retry": (_spray("sp_service_retry", host="app-09", ip="10.4.4.4", n_users=1, repeats=120, step_s=30, kind="win"), []),
        "sp_typo_4": (_spray("sp_typo_4", host="app-07", ip="10.0.8.14", n_users=1, repeats=4, step_s=15, kind="win"), []),
    }
    b = _B("sp_stuffing_distributed_40")
    for i in range(40):
        b.win(T0 + timedelta(seconds=i * 12), "vpn-02", _staff(i), f"192.0.2.{100 + i}")
    out["sp_stuffing_distributed_40"] = (b, [])
    b = _B("sp_sso_outage")
    for i in range(150):
        b.win(T0 + timedelta(seconds=i * 1.2), "idp-01", _staff(i), f"10.30.{i // 250}.{i % 250 + 1}")
    out["sp_sso_outage"] = (b, [])
    for k in range(1, 5):
        out[f"sp_gate_noise_{k}"] = (_gate_noise(f"sp_gate_noise_{k}", k), [])
    return out


def build_scenarios() -> list[Scenario]:
    return [Scenario(sid, f"{len(b.docs)} failed-authentication events on one (rule, host) group", b.events(), assets=assets) for sid, (b, assets) in sorted(_builders().items())]
