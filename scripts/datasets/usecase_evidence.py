#!/usr/bin/env python3
"""What the REAL captures contain for two protection use cases (docs/audit/USECASES_PLAN.txt): nothing is staged, generated or sampled.

  UC3  developer-tool parent -> shell / PowerShell / downloader / script host (git, node/npm, python/pip, msbuild, dotnet, make, ... spawning cmd, powershell, curl, ...),
       and any developer-tool command line at all (`git clone`, `npm install`, `pip install`, ...). Reports counts, captures and 0-based capture lines.
  UC2  RAT / implant behaviour per capture: C2 named pipes, process injection, persistence (run keys, services, scheduled tasks, WMI), payload download (certutil, bitsadmin,
       curl, PowerShell download cradles, encoded PowerShell), plus what the capture's own name and the OTRF metadata say (Empire, Covenant, Cobalt Strike, Metasploit).

    python scripts/datasets/usecase_evidence.py [--data data/datasets] [--out data/replay/usecase-evidence.json] [--samples 5]

The held-out TEST captures of the detection measurement (anything named lsass, msf_record_mic, wuauclt, proxylogon, apt29 day 1/2) are NEVER opened here: they are not a source of
proof data (docs/audit/plan-AI.txt, pre-registration). Pools read: otrf-mordor, otrf-mordor-atomic, evtx-attack-all-json (and the 8 evtx-attack-json files, which are inside
it), the APT3 compound capture. A pool that is not on disk is reported as missing, not skipped silently. Signals are read from the event's own fields (Sysmon 1/3/8/10/13/17/18,
Security 4688/4698, System 7045, PowerShell command lines); a signal is evidence of BEHAVIOUR in the capture, not a verdict on whether an attack happened.
"""

from __future__ import annotations

import argparse
import json
import ntpath
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from replay import _flat  # noqa: E402 - winlogbeat-6 records flattened to the nxlog-style names the rest of the pools use

TEST_NAMES = ("lsass", "msf_record_mic", "wuauclt", "proxylogon", "apt29_day1", "apt29_day2")
DEV_PARENTS = {"git.exe", "git-remote-https.exe", "git-remote-http.exe", "node.exe", "npm.cmd", "npm.exe", "npx.cmd", "yarn.cmd", "pnpm.cmd", "python.exe", "pythonw.exe", "python3.exe",
               "pip.exe", "pip3.exe", "msbuild.exe", "dotnet.exe", "make.exe", "mingw32-make.exe", "cargo.exe", "go.exe", "mvn.cmd", "gradle.bat", "devenv.exe", "code.exe", "cmake.exe", "nuget.exe"}
DEV_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "curl.exe", "wget.exe", "bitsadmin.exe", "certutil.exe", "rundll32.exe",
                "regsvr32.exe", "bash.exe", "sh.exe", "wsl.exe", "msiexec.exe", "schtasks.exe", "reg.exe", "net.exe", "whoami.exe", "nslookup.exe", "ping.exe"}
DEV_CMDLINE = re.compile(r"(?i)\b(git(?:\.exe)?\s+(?:clone|pull|submodule)|npm(?:\.cmd)?\s+(?:install|i|run|ci)\b|npx\s|yarn\s+(?:add|install)|pip3?(?:\.exe)?\s+install|python3?(?:\.exe)?\s+-m\s+pip|msbuild(?:\.exe)?\s|dotnet(?:\.exe)?\s+(?:build|restore|run)|cargo\s+(?:build|run)|make(?:\.exe)?\s|setup\.py|postinstall)")
PIPE_C2 = re.compile(r"(?i)\\(msagent_[0-9a-f]+|msse-\d+-server|postex_[0-9a-f]+|postex_ssh_[0-9a-f]+|status_\d+|mojo\.\d+\.\d+\.\d+|ntsvcs_[0-9a-f]+|scerpc_[0-9a-f]+|win_svc|wkssvc_[0-9a-f]+|spoolss_[0-9a-f]+|DserNamePipe|PSEXESVC|paexec|remcom|csexec|MSSE)")
DOWNLOAD = re.compile(r"(?i)(certutil(?:\.exe)?\b.*-(?:urlcache|verifyctl)|bitsadmin(?:\.exe)?\b.*/transfer|\bcurl(?:\.exe)?\s+.*https?://|\bwget\s+.*https?://|invoke-webrequest|\biwr\b.*http|downloadstring|downloadfile|net\.webclient|start-bitstransfer)")
ENCODED_PS = re.compile(r"(?i)powershell(?:\.exe)?\b.*\s-(?:e|enc|ec|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")
RUNKEY = re.compile(r"(?i)\\(?:CurrentVersion\\Run(?:Once)?|Winlogon\\(?:Shell|Userinit)|Image File Execution Options|Environment\\UserInitMprLogonScript)\b")
NAME_FAMILY = {"empire": "Empire", "covenant": "Covenant", "cobaltstrike": "Cobalt Strike", "cobalt": "Cobalt Strike", "aptsimulator": "APT simulator", "meterpreter": "Metasploit",
               "msf_": "Metasploit", "metasploit": "Metasploit", "sharpsc": "Covenant/SharpSC", "grunt": "Covenant", "wmi": "WMI", "psexec": "PsExec"}
LOLBINS_NET = {"rundll32.exe", "regsvr32.exe", "mshta.exe", "powershell.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe"}


def base(path: object) -> str:
    return ntpath.basename(str(path or "")).lower()


def captures(data: Path):
    """(pool, capture name, [files]) for every non-TEST capture on disk; pools that are absent are returned with an empty list so the report says so."""
    out: list[tuple[str, str, list[Path]]] = []
    for pool in ("otrf-mordor", "otrf-mordor-atomic"):
        root = data / pool
        files = sorted(p for p in root.glob("*/*.json") if "__MACOSX" not in p.parts) if root.is_dir() else []
        if not files:
            out.append((pool, "(pool missing)", []))
        for p in files:
            out.append((pool, re.sub(r"_\d{4}-\d\d-\d\d.*$", "", p.stem), [p]))
    root = data / "evtx-attack-all-json"
    files = sorted(root.glob("*.jsonl")) if root.is_dir() else []
    if not files:
        out.append(("evtx-attack-all-json", "(pool missing)", []))
    out += [("evtx-attack-all-json", p.stem, [p]) for p in files]
    apt3 = sorted((data / "otrf-mordor-compound" / "windows_apt3_empire_apt3").glob("*.json")) if (data / "otrf-mordor-compound").is_dir() else []
    out += [("otrf-mordor-compound", "windows_apt3_empire_apt3", apt3)] if apt3 else [("otrf-mordor-compound", "(apt3 missing)", [])]
    return out


def scan(files: list[Path], samples: int) -> dict:
    sig: Counter = Counter()
    ex: dict[str, list] = defaultdict(list)
    pairs: Counter = Counter()
    events = 0

    def hit(key: str, path: Path, line: int, what: str) -> None:
        sig[key] += 1
        if len(ex[key]) < samples:
            ex[key].append({"file": path.name, "line": line, "what": what[:200]})

    for path in files:
        with path.open(encoding="utf-8", errors="replace") as f:
            for n, raw in enumerate(f):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(e, dict):
                    continue
                events += 1
                e = _flat(e)
                try:
                    eid = int(e.get("EventID"))
                except (TypeError, ValueError):
                    continue
                chan = str(e.get("Channel") or "").lower()
                cmd = str(e.get("CommandLine") or "")
                if (eid == 1 and "sysmon" in chan) or (eid == 4688 and chan == "security"):
                    child = base(e.get("Image") or e.get("NewProcessName"))
                    parent = base(e.get("ParentImage") or e.get("ParentProcessName"))
                    if parent in DEV_PARENTS and child in DEV_CHILDREN:
                        pairs[f"{parent} -> {child}"] += 1
                        hit("uc3_devtool_parent_spawns_shell_or_downloader", path, n, f"{parent} -> {child}: {cmd}")
                    if child in DEV_PARENTS and DEV_CMDLINE.search(cmd):
                        hit("uc3_devtool_process_started", path, n, f"{child}: {cmd}")
                    if DEV_CMDLINE.search(cmd) and child not in DEV_PARENTS:
                        hit("uc3_devtool_command_line", path, n, f"{child}: {cmd}")
                    if DOWNLOAD.search(cmd):
                        hit("uc2_payload_download", path, n, f"{child}: {cmd}")
                    if ENCODED_PS.search(cmd):
                        hit("uc2_encoded_powershell", path, n, f"{child}: {cmd}")
                    if child == "schtasks.exe" and re.search(r"(?i)/create", cmd):
                        hit("uc2_persistence_scheduled_task_cmd", path, n, cmd)
                    if child == "sc.exe" and re.search(r"(?i)\bcreate\b", cmd):
                        hit("uc2_persistence_service_cmd", path, n, cmd)
                elif eid in (17, 18) and "sysmon" in chan:
                    pipe = str(e.get("PipeName") or "")
                    if PIPE_C2.search(pipe):
                        hit("uc2_c2_or_lateral_named_pipe", path, n, f"{base(e.get('Image'))} {pipe}")
                elif eid == 8 and "sysmon" in chan:
                    hit("uc2_process_injection_createremotethread", path, n, f"{base(e.get('SourceImage'))} -> {base(e.get('TargetImage'))}")
                elif eid == 13 and "sysmon" in chan and RUNKEY.search(str(e.get("TargetObject") or "")):
                    hit("uc2_persistence_registry_autorun", path, n, f"{base(e.get('Image'))} {e.get('TargetObject')}")
                elif eid == 7045 and chan == "system":
                    hit("uc2_persistence_service_installed", path, n, f"{e.get('ServiceName')} {e.get('ImagePath')}")
                elif eid == 4698 and chan == "security":
                    hit("uc2_persistence_scheduled_task_created", path, n, str(e.get("TaskName") or ""))
                elif eid in (19, 20, 21) and "sysmon" in chan:
                    hit("uc2_persistence_wmi_subscription", path, n, f"{e.get('EventNamespace')} {e.get('Name')}")
                elif eid == 3 and "sysmon" in chan and base(e.get("Image")) in LOLBINS_NET and str(e.get("Initiated")).lower() == "true" and not str(e.get("DestinationIp", "")).startswith(("10.", "127.", "192.168.", "172.", "fe80", "::1")):
                    hit("uc2_lolbin_outbound_connection_external", path, n, f"{base(e.get('Image'))} -> {e.get('DestinationIp')}:{e.get('DestinationPort')}")
    return {"events": events, "signals": dict(sig), "examples": dict(ex), "uc3_pairs": dict(pairs)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--out", default="data/replay/usecase-evidence.json")
    ap.add_argument("--samples", type=int, default=5)
    a = ap.parse_args(argv)
    data = Path(a.data)
    t0 = time.time()
    report: dict = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "excluded_test_captures": list(TEST_NAMES), "captures": {}, "pools_missing": [], "pools": {}}
    totals: Counter = Counter()
    pair_totals: Counter = Counter()
    for pool, name, files in captures(data):
        if not files:
            report["pools_missing"].append(f"{pool}: {name}")
            continue
        if any(t in name.lower() or any(t in f.name.lower() for f in files) for t in TEST_NAMES):
            report["captures"][f"{pool}:{name}"] = {"excluded": "held-out TEST capture: not opened"}
            continue
        r = scan(files, a.samples)
        fam = sorted({v for k, v in NAME_FAMILY.items() if k in name.lower()})
        r["name_hints"] = fam
        r["pool"] = pool
        r["files"] = [f.name for f in files]
        totals.update(r["signals"])
        pair_totals.update(r["uc3_pairs"])
        report["captures"][f"{pool}:{name}"] = r
        report["pools"][pool] = report["pools"].get(pool, 0) + r["events"]
    # UC2 tags: a capture is tagged when its own events show RAT / implant behaviour (a signal), and carries the family its name says (a hint, not a finding)
    tagged = []
    for key, c in report["captures"].items():
        if "excluded" in c:
            continue
        behaviours = {k[4:]: v for k, v in c["signals"].items() if k.startswith("uc2_")}
        if behaviours or c["name_hints"]:
            tagged.append({"capture": key, "files": c["files"], "events": c["events"], "family_by_name": c["name_hints"], "behaviours": behaviours,
                           "distinct_behaviours": len(behaviours), "first_lines": {k[4:]: [(e["file"], e["line"]) for e in v[:2]] for k, v in c["examples"].items() if k.startswith("uc2_")}})
    tagged.sort(key=lambda t: (-t["distinct_behaviours"], t["capture"]))
    report["uc2_tagged_captures"] = tagged
    report["totals"] = dict(totals)
    report["uc3_pair_totals"] = dict(pair_totals)
    report["seconds"] = int(time.time() - t0)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    uc3 = {k: v for k, v in totals.items() if k.startswith("uc3")}
    print(json.dumps({"out": str(out), "captures_scanned": len([c for c in report["captures"].values() if "excluded" not in c]), "excluded": len([c for c in report["captures"].values() if "excluded" in c]),
                      "events_scanned": sum(report["pools"].values()), "pools_missing": report["pools_missing"], "uc3_totals": uc3, "uc3_pairs": dict(pair_totals), "uc2_tagged_captures": len(tagged), "uc2_with_behaviour": len([t for t in tagged if t["behaviours"]]), "seconds": report["seconds"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
