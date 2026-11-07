"""Bounded per-alert aggregates for the password-spray / credential-stuffing rule (the OPT-IN pack `spray-signal-1.5`; no default policy uses it).

A feed delivers one event per failed authentication, so "many accounts from one address" is only visible ACROSS the events of an alert. This module keeps just enough to answer it in
O(1) per event and in bounded memory (the state is persisted beside the alert row):
  * time is cut into 15-minute buckets (aligned to the epoch); the window is 4 consecutive buckets = one aligned hour; no sliding, so a burst split across an hour boundary needs
    its larger half to qualify (a documented limit, shown by the boundary tests in tests/ai/risk_engine/test_spray_signal.py);
  * per source address: the set of failing accounts per bucket (crc32 hashes, at most MAX_HASHES), the 8 busiest addresses kept (the one with the fewest accounts is evicted);
  * per account: the set of source addresses and the failure count per bucket, the 8 busiest accounts kept;
  * a hit is STICKY (monotone, like a forced-rule flag), so order of arrival does not matter beyond the bounded history: late data older than KEEP_BUCKETS (2 h) behind the newest is
    evaluated against what remains.
Rule config (`{"auth_spray": {...}}` on a min_priority rule): users_per_ip, ips_per_user, failures_per_user, suppress_labels. An address whose entity carries one of `suppress_labels`
(a tenant's shared-egress / authorized-scanner list) never counts toward the per-address hit.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from triagepilot_schemas import Entity, NormalizedEvent

from .components import _first

BUCKET_S = 900
WINDOW_BUCKETS = 4
KEEP_BUCKETS = 8
MAX_KEYS = 8
MAX_HASHES = 32
MAX_LABELS = 4
FAIL_TYPES = {"auth_failed", "auth_failure"}
SOURCE_LABELS = ("shared_egress", "authorized_scanner")  # the labels a tenant may put on a source address (cidr); the API validates against THIS list, never its own copy
CONFIG_KEYS = {"users_per_ip", "ips_per_user", "failures_per_user", "suppress_labels"}
DEFAULTS: dict[str, Any] = {"users_per_ip": 10, "ips_per_user": 10, "failures_per_user": 20, "suppress_labels": []}


def validate_config(cfg: Any) -> list[str]:
    if not isinstance(cfg, dict):
        return ["'auth_spray' must be an object"]
    problems = [f"unknown auth_spray key {k!r}" for k in cfg if k not in CONFIG_KEYS]
    for k in ("users_per_ip", "ips_per_user", "failures_per_user"):
        v = cfg.get(k, DEFAULTS[k])
        if isinstance(v, bool) or not isinstance(v, int) or not 2 <= v <= MAX_HASHES * 4:
            problems.append(f"auth_spray.{k} must be an integer between 2 and {MAX_HASHES * 4}")
        elif k != "failures_per_user" and v > MAX_HASHES:
            problems.append(f"auth_spray.{k} cannot exceed the {MAX_HASHES} accounts/addresses kept per window")
    sl = cfg.get("suppress_labels", [])
    if not isinstance(sl, list) or not all(isinstance(x, str) for x in sl):
        problems.append("auth_spray.suppress_labels must be a list of strings")
    return problems


def _h(value: str) -> int:
    return zlib.crc32(value.strip().lower().encode("utf-8", "replace")) & 0xFFFFFFFF


def _bucket(t: datetime) -> int:
    return int(t.timestamp()) // BUCKET_S


def source_ip(ev: NormalizedEvent) -> str | None:
    v = _first(ev, "src_ip", "source_ip", "source.ip")
    return v.strip() if isinstance(v, str) and v.strip() else None


def account(ev: NormalizedEvent) -> str | None:
    v = _first(ev, "src_user", "user", "user_name", "user.name")
    if isinstance(v, str) and v.strip():
        return v.strip()
    for ent in ev.entities:
        if ent.kind == "user" and ent.value.strip():
            return ent.value.strip()
    return None


def _peak(buckets: dict[int, Any], b: int, size: Any) -> int:
    """Largest `size(union of the buckets)` over the aligned-or-not windows of WINDOW_BUCKETS consecutive buckets that contain bucket `b`."""
    best = 0
    for start in range(b - WINDOW_BUCKETS + 1, b + 1):
        members = [buckets[k] for k in range(start, start + WINDOW_BUCKETS) if k in buckets]
        best = max(best, size(members))
    return best


def _union_len(sets: list[set[int]]) -> int:
    return len(set().union(*sets)) if sets else 0


def _sum_counts(counts: list[int]) -> int:
    return sum(counts)


class SprayAgg:
    """The aggregates of one alert for one `auth_spray` rule config."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self.cfg = {**DEFAULTS, **(cfg or {})}
        self.tick = 0
        self.ips: dict[str, dict[str, Any]] = {}  # ip -> {"b": {bucket: set(user hash)}, "peak": int, "t": tick, "l": [labels], "hit": bool}
        self.users: dict[str, dict[str, Any]] = {}  # user -> {"ip": {bucket: set(ip hash)}, "n": {bucket: failures}, "peak": int, "t": tick}
        self.user_hit = False

    # ------------------------------------------------------------------ feeding
    def add(self, ev: NormalizedEvent) -> None:
        if ev.event_type not in FAIL_TYPES:
            return
        ip, user = source_ip(ev), account(ev)
        if ip is None and user is None:
            return
        self.tick += 1
        b = _bucket(ev.event_time)
        if ip is not None and user is not None:
            self._add_ip(ip, user, b, ev.entities)
            self._add_user(user, ip, b)
        elif ip is not None:
            self._add_ip(ip, None, b, ev.entities)

    def _labels_of(self, ip: str, entities: Iterable[Entity]) -> set[str]:
        return {lbl.lower() for ent in entities if ent.kind == "ip" and ent.value.strip() == ip for lbl in ent.labels}

    def _add_ip(self, ip: str, user: str | None, b: int, entities: Iterable[Entity]) -> None:
        rec = self.ips.get(ip)
        if rec is None:
            if len(self.ips) >= MAX_KEYS:
                del self.ips[min(self.ips, key=lambda k: (self.ips[k]["peak"], self.ips[k]["t"]))]
            rec = self.ips[ip] = {"b": {}, "peak": 0, "t": 0, "l": [], "hit": False}
        rec["t"] = self.tick
        for lbl in sorted(self._labels_of(ip, entities)):
            if lbl not in rec["l"] and len(rec["l"]) < MAX_LABELS:
                rec["l"].append(lbl)
        if user is not None:
            s = rec["b"].setdefault(b, set())
            if len(s) < MAX_HASHES:
                s.add(_h(user))
            for k in sorted(rec["b"])[:-KEEP_BUCKETS]:
                del rec["b"][k]
            rec["peak"] = max(rec["peak"], _peak(rec["b"], b, _union_len))
            if rec["peak"] >= int(self.cfg["users_per_ip"]):
                rec["hit"] = True

    def _add_user(self, user: str, ip: str, b: int) -> None:
        rec = self.users.get(user)
        if rec is None:
            if len(self.users) >= MAX_KEYS:
                del self.users[min(self.users, key=lambda k: (self.users[k]["peak"], self.users[k]["t"]))]
            rec = self.users[user] = {"ip": {}, "n": {}, "peak": 0, "t": 0}
        rec["t"] = self.tick
        s = rec["ip"].setdefault(b, set())
        if len(s) < MAX_HASHES:
            s.add(_h(ip))
        rec["n"][b] = rec["n"].get(b, 0) + 1
        for k in sorted(rec["ip"])[:-KEEP_BUCKETS]:
            del rec["ip"][k]
        for k in sorted(rec["n"])[:-KEEP_BUCKETS]:
            del rec["n"][k]
        ips = _peak(rec["ip"], b, _union_len)
        rec["peak"] = max(rec["peak"], ips)
        if ips >= int(self.cfg["ips_per_user"]) and _peak(rec["n"], b, _sum_counts) >= int(self.cfg["failures_per_user"]):
            self.user_hit = True

    # ------------------------------------------------------------------ the verdict
    def matches(self, ip_labels: dict[str, set[str]] | None = None) -> bool:
        """True if one account was tried from enough addresses, or some NOT-suppressed address tried enough accounts. `ip_labels` adds the labels the asset context holds per address."""
        if self.user_hit:
            return True
        suppress = {x.lower() for x in self.cfg.get("suppress_labels", [])}
        for ip, rec in self.ips.items():
            if rec["hit"] and not ((set(rec["l"]) | (ip_labels or {}).get(ip, set())) & suppress):
                return True
        return False

    def peaks(self) -> dict[str, int]:
        """For reason codes and reports: the largest distinct-account count behind any one address, and distinct-address count behind any one account."""
        return {"users_per_ip": max((r["peak"] for r in self.ips.values()), default=0), "ips_per_user": max((r["peak"] for r in self.users.values()), default=0)}

    # ------------------------------------------------------------------ persistence
    def to_dict(self) -> dict[str, Any]:
        return {
            "cfg": self.cfg, "tick": self.tick, "user_hit": self.user_hit,
            "ips": {ip: {"b": {str(k): sorted(v) for k, v in r["b"].items()}, "peak": r["peak"], "t": r["t"], "l": list(r["l"]), "hit": r["hit"]} for ip, r in self.ips.items()},
            "users": {u: {"ip": {str(k): sorted(v) for k, v in r["ip"].items()}, "n": {str(k): v for k, v in r["n"].items()}, "peak": r["peak"], "t": r["t"]} for u, r in self.users.items()},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SprayAgg:
        agg = cls(d["cfg"])
        agg.tick, agg.user_hit = int(d["tick"]), bool(d["user_hit"])
        agg.ips = {ip: {"b": {int(k): set(v) for k, v in r["b"].items()}, "peak": int(r["peak"]), "t": int(r["t"]), "l": list(r["l"]), "hit": bool(r["hit"])} for ip, r in d["ips"].items()}
        agg.users = {u: {"ip": {int(k): set(v) for k, v in r["ip"].items()}, "n": {int(k): int(v) for k, v in r["n"].items()}, "peak": int(r["peak"]), "t": int(r["t"])} for u, r in d["users"].items()}
        return agg
