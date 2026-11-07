"""The OTRF Threat Hunter Playbook hunt queries for three Mordor captures, translated MECHANICALLY into Python predicates. They define "the attacker's events" for step 2.

Source of truth: the three notebooks pinned by lane DATA in data/datasets/threathunter-playbook (OTRF/ThreatHunter-Playbook at commit f7a58156dbfc9b019f17f638b8c62d22e557d350, MIT).
Every analytic below stores the sha256 of the notebook cell it translates; `verify_notebooks()` recomputes it from the notebook on disk, so a changed notebook (or a translation of text that
is no longer there) fails loudly. The label of every event found this way is

    "analytic-defined: OTRF Threat Hunter Playbook <notebook id> analytic <n> @ f7a58156"

It is independent of TriagePilot's engine and of the Sigma rules (the Playbook's analytics were written by the dataset authors to find exactly this attack), so it is not circular.

TRANSLATION RULES (applied literally; nothing is tuned toward a result):
  * The notebooks run Spark SQL over the dataset's own JSON, column names as in the JSON. Column names are case-INsensitive in Spark; the JSON's spelling is used here.
  * `=` on a string is exact and case-SENSITIVE; `LIKE` is case-SENSITIVE (only `lower(...)` makes a test case-insensitive); `RLIKE` is a Java regular expression found ANYWHERE in the value.
    `col IN (a, b)` is membership. `Channel = "Microsoft-Windows-Sysmon/Operational"` is an exact string, so the Security log appears as `Security` or `security` exactly where the notebook says.
  * A NULL (absent) column never satisfies a comparison, and never joins.
  * Joins are INNER joins on equality; the events an analytic RETURNS are the rows of the table its SELECT list takes columns from (named per analytic).
  * An analytic that returns ZERO events on its capture is reported as such ("returns 0 rows as published"); the predicate is not adjusted to make it match.
The one escaping step worth stating: analytic II of WIN-200609225055 writes `'.*consentstore\\\\\\\\microphone.*'` inside a Python '''...''' string inside a Spark SQL string. Python turns the
seven backslashes before `m` into four (three escaped pairs and the unknown escape `\\m`, kept as is); Spark's SQL string parser turns four into two; as a regular expression, two backslashes are
ONE literal backslash. So the pattern means `consentstore` + `\\` + `microphone`, a registry or object path. See `_MIC_PATH`.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import real_inputs

PLAYBOOK_SOURCE = "threathunter-playbook"
PLAYBOOK_COMMIT = "f7a58156dbfc9b019f17f638b8c62d22e557d350"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
Event = dict[str, Any]


def _s(ev: Event, key: str) -> str | None:
    v = ev.get(key)
    return None if v is None else str(v)


def like_suffix(value: str | None, suffix: str) -> bool:
    """`col LIKE '%suffix'` (case-sensitive; a NULL column is False)."""
    return value is not None and value.endswith(suffix)


def rlike(value: str | None, pattern: str) -> bool:
    """`col RLIKE 'pattern'`: a Java regex found anywhere in the value (Python's `re.search` agrees for the constructs used here)."""
    return value is not None and re.search(pattern, value) is not None


def lower(value: str | None) -> str | None:
    return None if value is None else value.lower()


def eid(ev: Event) -> int | None:
    try:
        return int(ev.get("EventID"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------------------------------------ analytics: each is a predicate over ONE event
# The LSASS notebook writes `".*lsass.*\.dmp"` and `".*dbgcore\.dll.*"` inside a Python '''...''' string that Spark SQL then parses as a string literal. Python keeps `\.` (an unknown escape),
# and Spark's literal parser DROPS the backslash of an escape it does not know, so the regular expression Spark runs is `.*lsass.*.dmp` (the dot matches any character). The patterns below are
# Spark's. `tests/ai/evals/test_real_data_step2.py` also evaluates the strict "literal dot" reading and requires the same events, so the uncertainty about this rule does not matter here.
_LSASS_DMP = r".*lsass.*.dmp"
_DBGCORE = r".*dbgcore.dll.*"
_DBGHELP = r".*dbghelp.dll.*"
_LSASS_DMP_LITERAL, _DBGCORE_LITERAL, _DBGHELP_LITERAL = r".*lsass.*\.dmp", r".*dbgcore\.dll.*", r".*dbghelp\.dll.*"


# WIN-191030201010  Remote Interactive Task Manager LSASS Dump (T1003.001)
def lsass_i(ev: Event) -> bool:  # cell 15: taskmgr creating files named like lsass*.dmp (Sysmon 11)
    return (ev.get("Channel") == SYSMON and eid(ev) == 11 and like_suffix(_s(ev, "Image"), "taskmgr.exe") and rlike(lower(_s(ev, "TargetFilename")), _LSASS_DMP))


def _dump_calls(ev: Event) -> bool:  # the CallTrace test shared by analytics II-V
    ct = lower(_s(ev, "CallTrace"))
    return rlike(ct, _DBGCORE) or rlike(ct, _DBGHELP)


def lsass_ii(ev: Event) -> bool:  # cell 18: task manager accessing lsass with dbgcore/dbghelp in the call trace (Sysmon 10)
    return (ev.get("Channel") == SYSMON and eid(ev) == 10 and like_suffix(lower(_s(ev, "SourceImage")), "taskmgr.exe") and like_suffix(lower(_s(ev, "TargetImage")), "lsass.exe") and _dump_calls(ev))


def lsass_iii(ev: Event) -> bool:  # cell 21: ANY process accessing lsass with dbgcore/dbghelp in the call trace (Sysmon 10)
    return ev.get("Channel") == SYSMON and eid(ev) == 10 and like_suffix(lower(_s(ev, "TargetImage")), "lsass.exe") and _dump_calls(ev)


# WIN-200609225055  Access to Microphone Device (T1123)
_MIC_PATH = r".*consentstore\\microphone.*"  # regex text: `consentstore`, ONE literal backslash, `microphone` (see the module docstring)


def mic_i(ev: Event) -> bool:  # cell 15: registry create / set / rename under ...ConsentStore\microphone (Sysmon 12, 13, 14)
    return ev.get("Channel") == SYSMON and eid(ev) in (12, 13, 14) and rlike(lower(_s(ev, "TargetObject")), _MIC_PATH)


def mic_ii(ev: Event) -> bool:  # cell 18: object access to ...ConsentStore\microphone (Security 4656, 4663, 4657); `lower(Channel) = 'security'`
    return lower(_s(ev, "Channel")) == "security" and eid(ev) in (4656, 4663, 4657) and rlike(lower(_s(ev, "ObjectName")), _MIC_PATH)


# WIN-201012183248  Wuauclt CreateRemoteThread Execution (T1218)
def wua_i(ev: Event) -> bool:  # cell 15: wuauclt loading a DLL as an update deployment provider (Sysmon 1)
    cmd = _s(ev, "CommandLine")
    return (ev.get("Channel") == SYSMON and eid(ev) == 1 and like_suffix(_s(ev, "Image"), "wuauclt.exe")
            and cmd is not None and re.fullmatch(r".*wuauclt.*UpdateDeploymentProvider.*\.dll.*RunHandlerComServer", cmd, re.DOTALL) is not None)  # LIKE '%wuauclt%UpdateDeploymentProvider%.dll%RunHandlerComServer'


def wua_ii(ev: Event) -> bool:  # cell 18: unsigned DLLs loaded by wuauclt (Sysmon 7); Signed = 'false' is a string compare
    return ev.get("Channel") == SYSMON and eid(ev) == 7 and like_suffix(_s(ev, "Image"), "wuauclt.exe") and _s(ev, "Signed") == "false"


def wua_iii(ev: Event) -> bool:  # cell 21: wuauclt creating a thread in another process (Sysmon 8)
    return ev.get("Channel") == SYSMON and eid(ev) == 8 and like_suffix(_s(ev, "SourceImage"), "wuauclt.exe")


@dataclass(frozen=True)
class Analytic:
    notebook: str  # the Playbook notebook id
    n: str  # analytic number as the notebook names it
    cell: int  # code cell index in the .ipynb
    cell_sha256: str  # sha256 of the cell's source text (the translation is of exactly this text)
    describes: str
    returns: Callable[[Event], bool] | None  # a per-event predicate; None for analytics that need a join (see JOINS)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# sha256 of each translated cell's source text, taken from the pinned notebooks (verify_notebooks recomputes them)
ANALYTICS: tuple[Analytic, ...] = (
    Analytic("WIN-191030201010", "I", 15, "9764be1010aa1dcad51ea0873c96ea706547c28fcb9f4df6accd2f54d9c69c60", "taskmgr.exe creating lsass*.dmp (Sysmon 11)", lsass_i),
    Analytic("WIN-191030201010", "II", 18, "5b01d4afcdc31633211e7bca21d99ff009a782caaff584aeb3022e1592480bf4", "taskmgr.exe accessing lsass with dbgcore/dbghelp (Sysmon 10)", lsass_ii),
    Analytic("WIN-191030201010", "III", 21, "cd2b3c006d46a77f9913b302f473f43dabdb0c0d8b43bb57d9c77b249d94a307", "any process accessing lsass with dbgcore/dbghelp (Sysmon 10)", lsass_iii),
    Analytic("WIN-191030201010", "IV", 24, "dc4bb26363f001c9053e21ec8848f0e133c235dedf3362ea8db82f1a949089ea", "process creation (Sysmon 1) of the processes found by III", None),
    Analytic("WIN-191030201010", "V", 27, "625860c8f51a8f2fd1f85b81b464467aae8890bcc6ee27c9022c6ce7a8e2acfd", "RDP logon events (Security 4778) in the logon session of IV's processes", None),
    Analytic("WIN-200609225055", "I", 15, "dbb9d115ac09dc4f7645a2e1331409cef4e21ee0c23840bcf04e7e5a319aa597", "registry changes under ConsentStore\\microphone (Sysmon 12, 13, 14)", mic_i),
    Analytic("WIN-200609225055", "II", 18, "83373c94847fa6eaf5c8ebae87e69d92291ca3191540e713df7b0d873d44939f", "object access to ConsentStore\\microphone (Security 4656, 4663, 4657)", mic_ii),
    Analytic("WIN-201012183248", "I", 15, "322740643e66f54e49df42aaab728ec032415c1a5994f03dec95b10e4a637360", "wuauclt.exe /UpdateDeploymentProvider <dll> /RunHandlerComServer (Sysmon 1)", wua_i),
    Analytic("WIN-201012183248", "II", 18, "7c3a8831e79c0c307c33403e87112637724f11ba8094bb4b4e2495046d3c2646", "unsigned DLLs loaded by wuauclt.exe (Sysmon 7)", wua_ii),
    Analytic("WIN-201012183248", "III", 21, "330f95ad824fb047b7e005dc1e7b1523542358269be0a9c7c42476301c87d575", "wuauclt.exe CreateRemoteThread (Sysmon 8)", wua_iii),
    Analytic("WIN-201012183248", "IV", 24, "6f47c1384e286efe52ff25041aaa981a1ac6b2e0a9ba211532c6fddf709f8885", "DLL loads (Sysmon 7) of files that were created (Sysmon 11)", None),
    Analytic("WIN-201012183248", "V", 27, "0ad018134c5d3f8bdd0ae274cbce2cdd6620d051e213587eca85ab94ef390f05", "thread creation (Sysmon 8) by a wuauclt process that loaded a freshly created DLL", None),
)

CAPTURE_OF = {  # notebook id -> real_inputs capture name
    "WIN-191030201010": "credential_access_host_rdp_interactive_taskmanager_lsass_dump",
    "WIN-200609225055": "collection_host_msf_record_mic",
    "WIN-201012183248": "defense_evasion_host_covenant_lolbin_wuauclt_createremotethread",
}


def notebook_path(notebook: str) -> Path:
    return real_inputs.datasets_dir() / PLAYBOOK_SOURCE / f"{notebook}.ipynb"


def cell_source(notebook: str, cell: int) -> str:
    nb = json.loads(notebook_path(notebook).read_text("utf-8"))
    return "".join(nb["cells"][cell]["source"])


def verify_notebooks() -> dict[str, Any]:
    """Checksum-verify the pinned notebooks through the manifest and return, per analytic, the sha256 of the cell this module translates (computed now, from disk)."""
    src = real_inputs.source(PLAYBOOK_SOURCE)
    for name in sorted(src.files):
        real_inputs.verified_file(src, name)
    if PLAYBOOK_COMMIT not in src.version:
        raise real_inputs.DatasetUnavailable(f"{PLAYBOOK_SOURCE}: manifest version {src.version!r} does not name the pinned commit {PLAYBOOK_COMMIT}")
    out: dict[str, Any] = {}
    for a in ANALYTICS:
        text = cell_source(a.notebook, a.cell)
        if "spark.sql" not in text:
            raise ValueError(f"{a.notebook} cell {a.cell} is not an analytic query (the notebook changed)")
        out[f"{a.notebook}/{a.n}"] = {"cell": a.cell, "cell_sha256": _sha(text)}
    return out


# ------------------------------------------------------------------------------------------------ joins (analytics IV and V of the LSASS notebook, IV and V of wuauclt)
def attacker_lines(notebook: str, events: Iterable[Event]) -> dict[str, set[int]]:
    """analytic number -> the 0-based line numbers (position in the dataset file) of the events the analytic returns."""
    evs = list(events)
    out: dict[str, set[int]] = {a.n: set() for a in ANALYTICS if a.notebook == notebook}
    for a in (x for x in ANALYTICS if x.notebook == notebook and x.returns is not None):
        out[a.n] = {i for i, e in enumerate(evs) if a.returns(e)}  # type: ignore[misc]
    if notebook == "WIN-191030201010":
        sources = {_s(evs[i], "SourceProcessGUID") for i in out["III"]} - {None}  # III's access events; join o.ProcessGuid = a.SourceProcessGUID
        iv = {i for i, e in enumerate(evs) if e.get("Channel") == SYSMON and eid(e) == 1 and _s(e, "ProcessGuid") in sources}
        out["IV"] = iv
        logons = {_s(evs[i], "LogonId") for i in iv} - {None}  # V joins o.LogonID = a.LogonId on the Security 4778 events (`lower(o.Channel) = "security"`)
        out["V"] = {i for i, e in enumerate(evs) if lower(_s(e, "Channel")) == "security" and eid(e) == 4778 and _s(e, "LogonID") in logons}
    if notebook == "WIN-201012183248":
        created = {_s(e, "TargetFilename") for e in evs if e.get("Channel") == SYSMON and eid(e) == 11} - {None}  # IV: ImageLoaded = a.TargetFilename
        iv = {i for i, e in enumerate(evs) if e.get("Channel") == SYSMON and eid(e) == 7 and like_suffix(_s(e, "Image"), "wuauclt.exe") and _s(e, "ImageLoaded") in created}
        out["IV"] = iv
        guids = {_s(evs[i], "ProcessGuid") for i in iv} - {None}  # V: d.SourceProcessGuid = c.ProcessGuid, wuauclt thread creation
        out["V"] = {i for i, e in enumerate(evs) if e.get("Channel") == SYSMON and eid(e) == 8 and like_suffix(_s(e, "SourceImage"), "wuauclt.exe") and _s(e, "SourceProcessGuid") in guids}
    return out
