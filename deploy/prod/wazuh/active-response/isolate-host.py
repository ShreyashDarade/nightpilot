#!/usr/bin/env python3
"""Wazuh active-response script `isolate-host` (Wazuh ships none): cut this host off the network except its Wazuh manager, and undo it exactly.

Install on the agent as /var/ossec/active-response/bin/isolate-host (mode 750, owner root:wazuh) and declare it on the manager with
ossec-commands.xml next to this file. TriagePilot's `wazuh_response` connector queues it with `PUT /active-response` (command `!isolate-host`: the
script by name, the form proven on a live agent) for the agent whose name is the action's target host.

Protocol (Wazuh 4.x, JSON on stdin): {"version":1,"origin":{...},"command":"add"|"delete","parameters":{"extra_args":[...],"alert":{...},...}}.
Wazuh 4.12's `PUT /active-response` only ever delivers "add" to a script, so TriagePilot asks for the reversal as arguments ["delete"] (they arrive in
parameters.extra_args); the manager's own timeout can still send "delete". Either way the effective command is "delete".

Log, in the stock active-response format (what makes the manager raise its alert): every line of /var/ossec/logs/active-responses.log is
`YYYY/MM/DD HH:MM:SS active-response/bin/isolate-host: {json}`. Wazuh's decoder ar_log_json parses the JSON and rule 657 ("Active response:
<program> - <command>", group active_response) fires on the single RECORD line, written only after the firewall change succeeded: it is the stock input
message with the effective `command`, `parameters.program` and `"result":"applied"`. Status lines (`{"program":"isolate-host","message":...}`) carry no
`command`, so they raise no alert; a failure writes only a status line, so no alert exists for an effect that did not happen.

What isolation keeps, so the host can always be un-isolated remotely: loopback; the manager address on 1514 (agent events, tcp+udp) and 1515
(enrollment, tcp) outbound, with the manager's replies; and, only when ossec.conf names the manager by hostname, DNS (53) to the resolvers in
/etc/resolv.conf. Everything else is dropped, IPv4 and IPv6.

Reversibility: all rules live in the chain TP_ISOLATE or TP_ISOLATE_B (per family), entered by one jump from INPUT and one from OUTPUT. Nothing else is touched, so
`delete` (remove the jumps, flush and delete the chain) restores the pre-isolation firewall exactly. The chain is complete before the jumps are
inserted, so there is never a moment of half-applied isolation.

Idempotent: `add` on an isolated host builds the other chain beside the live one, switches the jumps over and removes the old one (no instant without isolation), leaving exactly one jump per hook; `delete` on a host that is not isolated changes nothing.

Safety: iptables is called by absolute path with an argument list (no shell); the command and the manager address are validated before anything is
changed; if the manager address cannot be determined the script refuses and changes nothing. Every step is logged to
/var/ossec/logs/active-responses.log, which is also what makes the manager raise its `active_response` alert.

Needs: python3, iptables (nft-backed is fine; ip6tables optional), and <server><address> in /var/ossec/etc/ossec.conf.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time

LOG = "/var/ossec/logs/active-responses.log"
OSSEC_CONF = "/var/ossec/etc/ossec.conf"
RESOLV_CONF = "/etc/resolv.conf"
CHAINS = ("TP_ISOLATE", "TP_ISOLATE_B")  # a repeated add builds the other one and switches over: no rename, no gap
HOSTNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
BINARIES = {4: ("/usr/sbin/iptables", "/sbin/iptables"), 6: ("/usr/sbin/ip6tables", "/sbin/ip6tables")}


def _line(payload: dict) -> None:
    """One line in the stock active-response format: `YYYY/MM/DD HH:MM:SS active-response/bin/isolate-host: {json}` (decoder ar_log_json)."""
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/isolate-host: {json.dumps(payload, separators=(',', ':'))}\n")


def log(msg: str) -> None:
    """A status line: JSON without a `command`, so the manager decodes it (rule 650, level 0) but raises no alert."""
    _line({"program": "isolate-host", "message": msg})


def record(msg: dict, command: str) -> None:
    """The record that makes the manager raise its active_response alert (rule 657): the input message as received, with the command that took effect."""
    params = msg.get("parameters") if isinstance(msg.get("parameters"), dict) else {}
    _line({**msg, "command": command, "parameters": {**params, "program": "isolate-host"}, "result": "applied"})


def binary(family: int) -> str | None:
    return next((p for p in BINARIES[family] if os.access(p, os.X_OK)), None)


class Fw:
    """One address family's firewall, driven only through its absolute-path binary."""

    def __init__(self, family: int):
        self.family, self.bin = family, binary(family)

    def run(self, *args: str, check: bool = True) -> int:
        return subprocess.run([self.bin, *args], check=check, capture_output=True).returncode  # list form, no shell

    def exists(self, chain: str) -> bool:
        return self.run("-n", "-L", chain, check=False) == 0

    def jumped(self, chain: str) -> bool:
        return any(self.run("-C", hook, "-j", chain, check=False) == 0 for hook in ("INPUT", "OUTPUT"))


def manager() -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, bool]:
    """The manager's address and whether ossec.conf names it by hostname (then DNS must stay reachable)."""
    m = re.search(r"<server>.*?<address>\s*([^<\s]+)\s*</address>", open(OSSEC_CONF, encoding="utf-8").read(), re.S)
    if not m:
        raise RuntimeError("no <server><address> in ossec.conf")
    value = m.group(1)
    try:
        return ipaddress.ip_address(value), False
    except ValueError:
        pass
    if not HOSTNAME.match(value):
        raise RuntimeError("manager address is neither an IP nor a valid host name")
    return ipaddress.ip_address(socket.gethostbyname(value)), True


def resolvers() -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    out = []
    for line in open(RESOLV_CONF, encoding="utf-8"):
        parts = line.split()
        if len(parts) == 2 and parts[0] == "nameserver":
            try:
                out.append(ipaddress.ip_address(parts[1].split("%")[0]))
            except ValueError:
                continue
    return out


def drop_chain(fw: Fw, name: str) -> None:
    """Remove every jump to `name`, then flush and delete it. No-op if it does not exist."""
    for hook in ("INPUT", "OUTPUT"):
        while fw.run("-C", hook, "-j", name, check=False) == 0:
            fw.run("-D", hook, "-j", name)
    if fw.exists(name):
        fw.run("-F", name)
        fw.run("-X", name)


def build(fw: Fw, chain: str, mgr, by_name: bool, dns) -> None:
    """Create `chain` with the complete rule set. Nothing points at it yet, so it affects no traffic until the jumps are inserted."""
    drop_chain(fw, chain)  # a leftover from an interrupted run
    fw.run("-N", chain)
    fw.run("-A", chain, "-i", "lo", "-j", "ACCEPT")
    fw.run("-A", chain, "-o", "lo", "-j", "ACCEPT")
    if mgr.version == fw.family:
        m = str(mgr)
        fw.run("-A", chain, "-d", m, "-p", "tcp", "--dport", "1514", "-j", "ACCEPT")
        fw.run("-A", chain, "-d", m, "-p", "udp", "--dport", "1514", "-j", "ACCEPT")
        fw.run("-A", chain, "-d", m, "-p", "tcp", "--dport", "1515", "-j", "ACCEPT")
        fw.run("-A", chain, "-s", m, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    if by_name:
        for r in (x for x in dns if x.version == fw.family):
            for proto in ("udp", "tcp"):
                fw.run("-A", chain, "-d", str(r), "-p", proto, "--dport", "53", "-j", "ACCEPT")
            fw.run("-A", chain, "-s", str(r), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    fw.run("-A", chain, "-j", "DROP")


def apply(fw: Fw, mgr, by_name: bool, dns) -> None:
    """Build the chain that is not live, insert one jump per hook to it, and only then remove the old chain: the host is isolated at every instant
    (flushing a live chain would let traffic fall through), and there is exactly one jump per hook afterwards."""
    live = next((c for c in CHAINS if fw.jumped(c)), None) or next((c for c in CHAINS if fw.exists(c)), None)
    nxt = CHAINS[0] if live is None else CHAINS[1] if live == CHAINS[0] else CHAINS[0]
    build(fw, nxt, mgr, by_name, dns)
    for hook in ("INPUT", "OUTPUT"):
        fw.run("-I", hook, "1", "-j", nxt)  # both chains drop everything not allowed, so overlapping them for an instant is safe
    if live is not None:
        drop_chain(fw, live)


def add() -> None:
    mgr, by_name = manager()  # first: if the manager cannot be determined nothing has been changed
    dns = resolvers() if by_name else []
    fws = [Fw(4)] + ([Fw(6)] if binary(6) else [])
    if fws[0].bin is None:
        raise RuntimeError("iptables not found")
    for fw in fws:
        apply(fw, mgr, by_name, dns)
    log(f"host isolated; reachable: loopback and the Wazuh manager {mgr} (1514/1515)" + (", DNS resolvers" if by_name else ""))


def delete() -> None:
    changed = False
    for fam in (4, 6):
        if binary(fam) is None:
            continue
        fw = Fw(fam)
        for chain in CHAINS:
            if fw.exists(chain) or fw.jumped(chain):
                changed = True
                drop_chain(fw, chain)
    log("isolation removed" if changed else "not isolated, nothing changed")


def main() -> int:
    try:
        msg = json.loads(sys.stdin.readline())
        cmd = msg["command"]
    except (ValueError, KeyError, TypeError):
        log("unreadable input")
        return 1
    params = msg.get("parameters") if isinstance(msg.get("parameters"), dict) else {}
    extra = params.get("extra_args")
    if cmd == "add" and isinstance(extra, list) and "delete" in extra:  # the API only delivers "add": the reversal arrives as arguments ["delete"]
        cmd = "delete"
    if cmd not in ("add", "delete"):
        log("refused: unknown command")
        return 1
    try:
        (add if cmd == "add" else delete)()
    except (subprocess.CalledProcessError, OSError, RuntimeError, ValueError, socket.gaierror) as e:
        log(f"failed: {type(e).__name__}")
        return 1
    record(msg, cmd)  # only after the change succeeded: an alert for this line means the effect happened
    return 0


if __name__ == "__main__":
    sys.exit(main())
