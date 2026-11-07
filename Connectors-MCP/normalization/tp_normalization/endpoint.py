"""Endpoint-telemetry fields shared by the Wazuh (Sysmon, syscheck, auditd) and Elastic (ECS) normalizers.

Goal: Sigma process / network / file / registry / DNS rules and investigations get REAL evidence (the process that ran, with its command line and parent, the file
it touched, the address it connected to, the name it resolved, the registry key it set) in a small set of normalized fields, whichever sensor produced the event.

Normalized fields written here (each only when the source carried a valid value):
  process_name, command_line, parent_process, parent_command_line, working_dir, pid, parent_pid, original_file_name, integrity_level, target_process, granted_access,
  image_loaded, signed, signature, file_path, hashes (raw Sysmon string), hash_sha256, hash_md5, hash_sha1, hash_imphash, dest_ip, dst_ip, dest_port, src_ip, src_port,
  dest_host, protocol, initiated, dns_query, dns_answer, registry_path, registry_value, registry_action, file_event
plus the rows of SYSMON_EXTRA_FIELDS (create_remote_thread, pipe, driver and Windows Security / System event data: source_image, target_image, start_address, pipe_name, pipe_event,
signature_status, file_description, product_name, company, call_trace, object_name, share_name, service_file_name, ...)
plus ENTITIES: process (the executable), file_hash (md5 / sha256), domain (a resolved or contacted name), ip, user.

Every value is UNTRUSTED TEXT from a log. Rules applied to all of it:
  * only scalars are taken (a dict or list where a string belongs is left in `extensions`, never promoted to a field);
  * TEXT (paths, command lines, registry values) is KEPT: control characters become U+FFFD, and a value past its cap keeps its head AND its tail around a visible
    `...[truncated]...` marker (a rule that tests how a path ends must not be defeated by padding it, which dropping the field would also do). Typed values must be valid or they
    are not promoted: ports 0-65535, IPs must parse, hashes hex of an exact length, DNS names must look like names, identifiers (user, protocol, hostname) no control characters
    and at most 512 characters; a value that fails stays in `extensions` untouched, so nothing is lost and nothing hostile becomes a typed field or entity;
  * free text (command lines, paths, registry values) is kept as text, clipped, and is never interpreted here (the verifier, the prompt builder and the pseudonymiser treat it as data).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from triagepilot_schemas import Entity

from .core import add_entity, clip

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # free text may hold tab and newline
_CTRL_SHORT = re.compile(r"[\x00-\x1f\x7f]")  # an identifier may not
_HEX = {32: "md5", 40: "sha1", 64: "sha256"}
_HEXRE = re.compile(r"^[0-9a-fA-F]+$")
_DNS = re.compile(r"^[A-Za-z0-9_*]([A-Za-z0-9_\-*.]{0,251}[A-Za-z0-9_\-.])?$")
MAX_SHORT = 512  # identifiers (process path, user, hostname) beyond this are not identifiers
SCALARS = (str, int, float, bool)

# every field name this module can write; read by source discovery (sigma.produced_fields and the red-team site inventory) and checked against real output by the tests
PRODUCED_FIELDS = (
    "process_name", "command_line", "parent_process", "parent_command_line", "working_dir", "pid", "parent_pid", "original_file_name", "integrity_level", "target_process",
    "granted_access", "image_loaded", "signed", "signature", "file_path", "hashes", "hash_sha256", "hash_md5", "hash_sha1", "hash_imphash", "dest_ip", "dst_ip", "dest_port",
    "src_ip", "src_port", "dest_host", "protocol", "initiated", "dns_query", "dns_answer", "registry_path", "registry_value", "registry_action", "file_event", "win_provider",
    "service_name", "task_name", "logon_type", "sha256",
)


def scalar(v: Any) -> Any:
    """The value if it is a scalar (list of one scalar allowed, as ECS arrays often are), else None. Booleans stay booleans."""
    if isinstance(v, list) and len(v) == 1:
        v = v[0]
    return v if isinstance(v, SCALARS) else None


def short_text(v: Any, limit: int = MAX_SHORT) -> str | None:
    """A short identifier: non-empty, no control characters, within the limit."""
    v = scalar(v)
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    if not s or len(s) > limit or _CTRL_SHORT.search(s):
        return None
    return s


def _shorten(s: str, limit: int) -> str:
    """Over-long values keep their HEAD and their TAIL with a visible marker between: a rule that tests how a path or command line ENDS (`Image|endswith: \\x.exe`) must not be
    defeated by padding the value past the cap, and dropping the field would defeat it just the same."""
    if len(s) <= limit:
        return s
    head = limit * 2 // 3
    return f"{s[:head]}...[truncated]...{s[-(limit - head):]}"


def _sanitize(s: str, controls: re.Pattern[str]) -> str:
    """Control characters are replaced by U+FFFD (visible) instead of rejecting the value: a log line with a NUL in a path must still reach the rules and the analyst, and
    must not smuggle an escape sequence into a terminal or a prompt."""
    return controls.sub("\ufffd", s)


def long_text(v: Any, limit: int = 4000) -> str | None:
    """Free text (a command line, a registry value, a DNS answer): scalar only, control characters (other than tab/newline) replaced, head+tail kept past `limit`. Never interpreted."""
    v = scalar(v)
    if v is None or isinstance(v, bool):
        return None
    s = str(v)
    if not s.strip():
        return None
    return _shorten(_sanitize(s, _CTRL), limit)


def path_text(v: Any, limit: int = 2048) -> str | None:
    """A file or process path: like `long_text` with the stricter control-character rule of an identifier and a smaller cap (head and tail are both kept)."""
    v = scalar(v)
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    if not s:
        return None
    return _shorten(_sanitize(s, _CTRL_SHORT), limit)


def valid_ip(v: Any) -> str | None:
    s = short_text(v, 64)
    if s is None:
        return None
    try:
        return str(ipaddress.ip_address(s.split("%", 1)[0]))
    except ValueError:
        return None


def valid_port(v: Any) -> int | None:
    v = scalar(v)
    if isinstance(v, bool) or v is None:
        return None
    try:
        p = int(str(v).strip())
    except ValueError:
        return None
    return p if 0 <= p <= 65535 else None


def valid_dns_name(v: Any) -> str | None:
    s = short_text(v, 253)
    return s if s is not None and _DNS.match(s) else None


def valid_hash(v: Any) -> tuple[str, str] | None:
    """(algorithm, lower-case hex) for an md5 / sha1 / sha256, else None."""
    s = short_text(v, 64)
    if s is None or not _HEXRE.match(s) or len(s) not in _HEX:
        return None
    return _HEX[len(s)], s.lower()


def parse_hashes(text: Any) -> dict[str, str]:
    """A Sysmon `Hashes` string ("SHA256=..,MD5=..,IMPHASH=..") -> {"sha256":.., "md5":.., "sha1":.., "imphash":..}; invalid entries are ignored."""
    s = short_text(text, 1024)
    out: dict[str, str] = {}
    if s is None:
        return out
    for part in re.split(r"[,;]", s):
        if "=" not in part:
            continue
        algo, _, val = part.partition("=")
        algo, val = algo.strip().lower(), val.strip()
        if algo in ("sha256", "sha1", "md5") and valid_hash(val) and _HEX[len(val)] == algo:
            out.setdefault(algo, val.lower())
        elif algo == "imphash" and len(val) == 32 and _HEXRE.match(val):
            out.setdefault("imphash", val.lower())
    return out


class CIDict:
    """Case-insensitive POP access to a dict (Sysmon field names arrive as `image`, `Image` or `IMAGE` depending on the decoder). Pops only valid scalars, so an
    oddly-typed value stays in the event's extensions."""

    def __init__(self, d: dict[str, Any] | None) -> None:
        self.d = d if isinstance(d, dict) else {}

    def pop(self, *names: str, check: Any = scalar) -> Any:
        wanted = {n.lower() for n in names}
        for k in list(self.d):
            if isinstance(k, str) and k.lower() in wanted:
                val = check(self.d[k])
                if val is not None:
                    del self.d[k]
                    return val
        return None

    def empty(self) -> bool:
        return not self.d


def put_hashes(fields: dict[str, Any], entities: list[Entity], hashes: dict[str, str]) -> None:
    """Hash fields and file_hash entities (sha256 and md5 are the indicators intel can look up; sha1 is kept as a field)."""
    if "sha256" in hashes:
        fields.setdefault("hash_sha256", hashes["sha256"])
        add_entity(entities, "file_hash", hashes["sha256"])
    if "md5" in hashes:
        fields.setdefault("hash_md5", hashes["md5"])
        add_entity(entities, "file_hash", hashes["md5"])
    if "sha1" in hashes:
        fields.setdefault("hash_sha1", hashes["sha1"])
    if "imphash" in hashes:
        fields.setdefault("hash_imphash", hashes["imphash"])


def put_dns(fields: dict[str, Any], entities: list[Entity], name: str | None) -> None:
    if name:
        fields.setdefault("dns_query", name.rstrip("."))
        add_entity(entities, "domain", name.rstrip("."))


def as_bool(v: Any) -> bool | None:
    v = scalar(v)
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    return None


def as_int(v: Any) -> int | None:
    v = scalar(v)
    if isinstance(v, bool) or v is None:
        return None
    try:
        return int(str(v).strip(), 10)
    except ValueError:
        return None


# ---------------------------------------------------------------- Sysmon (Wazuh `data.win.eventdata`)

# Sysmon EventID -> (normalized event_type, OCSF class). Event types are the richer vocabulary; anything not listed keeps the caller's earlier mapping.
SYSMON_EVENT_TYPES: dict[str, tuple[str, int | None]] = {
    "1": ("process_start", 1007), "3": ("network_conn", 4001), "7": ("image_load", 1005), "8": ("remote_thread", 1007), "10": ("process_access", 1007),
    "11": ("file_create", 1001), "12": ("registry_change", None), "13": ("registry_set", None), "14": ("registry_change", None), "22": ("dns_query", 4003),
    "23": ("file_delete", 1001), "26": ("file_delete", 1001),
    # OCSF classes of the categories added for the Sigma Windows rule sets: a driver load is a kernel-module load, so it shares Module Activity (1005) with an image load; a named
    # pipe is an object of the file system (OCSF's `file` type_id 2 is "Named Pipe"), so pipe create / connect are File System Activity (1001); a file creation-time change and a
    # file stream creation are file activities too (1001); CreateRemoteThread keeps Process Activity (1007, its "inject" activity)
    "2": ("file_time_changed", 1001), "6": ("driver_load", 1005), "15": ("file_stream_created", 1001), "17": ("pipe_created", 1001), "18": ("pipe_created", 1001),
}

# Extra Sysmon / Windows event fields: (Wazuh data.win.eventdata name, normalized field, kind). Written as rows so source discovery (core.assigned_field_names) sees them; each is taken
# only when the event really carries it, and only as a valid scalar of its kind (anything else stays in `extensions`). Sysmon 8: start_*, new_thread_id, source/target pid and guid;
# Sysmon 7 / 1: file_description, product_name, company, file_version, signature_status (the file's version-info resource, not the rule's description); Sysmon 10: call_trace;
# Sysmon 6: signature_status; Sysmon 17/18: pipe_name, process_guid; Security 4697 / 5140 / 5145 / 4656 / 4663 / 4657 / 4698 / 4702 / 4720 / 4738 / 5156 / 5379 / 5447 / 4776 / 4611 / 4624,
# System 7045 and 16, Windows Firewall 2004: the rest (every one of them is carried by a real event in the repo's captures).
SYSMON_EXTRA_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("startAddress", "start_address", "short"), ("startFunction", "start_function", "short"), ("startModule", "start_module", "path"), ("newThreadId", "new_thread_id", "int"),
    ("sourceProcessId", "source_pid", "int"), ("targetProcessId", "target_pid", "int"), ("sourceProcessGuid", "source_process_guid", "short"),
    ("targetProcessGuid", "target_process_guid", "short"), ("processGuid", "process_guid", "short"), ("pipeName", "pipe_name", "path"),
    ("signatureStatus", "signature_status", "short"), ("description", "file_description", "text"), ("product", "product_name", "text"), ("company", "company", "text"),
    ("fileVersion", "file_version", "text"), ("callTrace", "call_trace", "text"), ("serviceFileName", "service_file_name", "text"), ("imagePath", "image_path", "text"),
    ("shareName", "share_name", "short"), ("relativeTargetName", "relative_target_name", "path"), ("objectName", "object_name", "path"), ("objectType", "object_type", "short"),
    ("objectValueName", "object_value_name", "path"), ("newValue", "new_value", "text"), ("accessMask", "access_mask", "short"), ("application", "application", "path"),
    ("targetName", "target_name", "text"), ("authenticationPackageName", "authentication_package_name", "short"), ("logonProcessName", "logon_process_name", "short"),
    ("workstation", "workstation", "short"), ("serviceStartType", "service_start_type", "short"), ("serviceType", "service_type", "short"), ("startType", "start_type", "short"),
    ("taskContent", "task_content", "text"), ("taskContentNew", "task_content_new", "text"), ("privilegeList", "privilege_list", "text"), ("objectServer", "object_server", "short"),
    ("accessList", "access_list", "text"), ("properties", "properties", "text"), ("clientProcessId", "client_process_id", "int"), ("hiveName", "hive_name", "path"),
    ("modifyingApplication", "modifying_application", "path"), ("origin", "origin", "short"), ("action", "action", "short"), ("filterName", "filter_name", "short"),
    ("samAccountName", "sam_account_name", "short"), ("subjectDomainName", "subject_domain_name", "short"), ("oldValue", "old_value", "text"),
)


_KIND_CHECKS = {"path": path_text, "text": long_text, "short": short_text, "int": as_int}
_PIPE_EVENTS = {"createpipe": "created", "connectpipe": "connected"}


def _hex_int(v: Any) -> int | None:
    """A Windows hexadecimal id (`0x1554`, as Security 4688 writes process ids) as an int; None for anything else (a plain decimal id is not this function's business)."""
    v = scalar(v)
    if isinstance(v, bool) or not isinstance(v, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", v.strip()):
        return None
    return int(v.strip(), 16)


def _extract_process_audit(ed: CIDict, fields: dict[str, Any], entities: list[Entity], new_process: str) -> None:
    """Windows Security 4688 (a process was created): `NewProcessName` is the process (Sysmon's Image), `ParentProcessName` its parent (Sysmon's ParentImage; Windows 10 / Server 2016+),
    `NewProcessId` its pid and `ProcessId` the CREATOR's pid (hexadecimal in this event, unlike Sysmon's decimal ProcessId), SubjectDomain\\SubjectUserName, the account that started it.
    The Sigma names (Image, ParentImage, User) and the detectors read process_name / parent_process / pid / parent_pid / user, so 4688 is mapped to the same fields Sysmon 1 fills."""
    fields.setdefault("process_name", new_process)
    add_entity(entities, "process", new_process)
    parent = ed.pop("parentProcessName", check=path_text)
    if parent:
        fields.setdefault("parent_process", parent)
        add_entity(entities, "process", parent)
    for src, name in (("newProcessId", "pid"), ("processId", "parent_pid")):
        n = ed.pop(src, check=_hex_int)  # CIDict.pop returns what `check` returned: the int
        if n is not None:
            fields.setdefault(name, n)
    account = ed.pop("subjectUserName", check=short_text)
    domain = ed.pop("subjectDomainName", check=short_text)
    if account:
        user = f"{domain}\\{account}" if domain and domain not in ("-", "") else account
        fields.setdefault("user", user)
        add_entity(entities, "user", user)


def extract_sysmon(ed: CIDict, fields: dict[str, Any], entities: list[Entity]) -> None:
    """Fields of a Sysmon event from a Wazuh `data.win.eventdata` object. Existing fields keep their names; everything here is additive."""
    new_process = ed.pop("newProcessName", check=path_text)  # Security 4688 carries the process under another name: read it first, before the generic loop sees its hexadecimal ids
    if new_process:
        _extract_process_audit(ed, fields, entities, new_process)
    source_image = ed.pop("sourceImage", check=path_text)  # Sysmon 8 / 10: the process that created the thread / opened the handle (also the event's process_name, as before)
    image = ed.pop("image", check=path_text) or source_image
    if source_image:
        fields["source_image"] = source_image
    if image:
        fields.setdefault("process_name", image)
        add_entity(entities, "process", image)
    parent = ed.pop("parentImage", check=path_text)
    if parent:
        fields.setdefault("parent_process", parent)
        add_entity(entities, "process", parent)
    for src, name in (("commandLine", "command_line"), ("parentCommandLine", "parent_command_line")):
        v = long_text(ed.pop(src, check=long_text))
        if v:
            fields.setdefault(name, v)
    wd = ed.pop("currentDirectory", check=path_text)
    if wd:
        fields.setdefault("working_dir", wd)
    for src, name in (("originalFileName", "original_file_name"), ("integrityLevel", "integrity_level"), ("grantedAccess", "granted_access"),
                      ("protocol", "protocol"), ("signature", "signature"), ("serviceName", "service_name"), ("taskName", "task_name"), ("logonType", "logon_type")):
        v = ed.pop(src, check=short_text)
        if v:
            fields.setdefault(name, v)
    for src, name in (("processId", "pid"), ("parentProcessId", "parent_pid")):
        n = as_int(ed.pop(src, check=as_int))
        if n is not None:
            fields.setdefault(name, n)
    target = ed.pop("targetImage", check=path_text)
    if target:
        fields.setdefault("target_process", target)
        fields["target_image"] = target  # the Sigma name for the same value (Sysmon 8 and 10)
        add_entity(entities, "process", target)
    loaded = ed.pop("imageLoaded", check=path_text)
    if loaded:
        fields.setdefault("image_loaded", loaded)
    for src, name in (("signed", "signed"), ("initiated", "initiated")):
        b = as_bool(ed.pop(src, check=as_bool))
        if b is not None:
            fields.setdefault(name, b)
    path = ed.pop("targetFilename", check=path_text)
    if path:
        fields.setdefault("file_path", path)

    raw_hashes = ed.pop("hashes", "hash", check=long_text)  # Sysmon 15 calls it `Hash`: same "ALGO=hex" text
    if raw_hashes:
        fields.setdefault("hashes", clip(raw_hashes))
        put_hashes(fields, entities, parse_hashes(raw_hashes))

    dst = valid_ip(ed.pop("destinationIp", check=valid_ip))
    if dst:
        fields.setdefault("dst_ip", dst)
        fields.setdefault("dest_ip", dst)
        add_entity(entities, "ip", dst)
    src_ip = valid_ip(ed.pop("sourceIp", check=valid_ip))
    if src_ip:
        fields.setdefault("src_ip", src_ip)
        add_entity(entities, "ip", src_ip)
    for src, name in (("destinationPort", "dest_port"), ("sourcePort", "src_port")):
        p = valid_port(ed.pop(src, check=valid_port))
        if p is not None:
            fields.setdefault(name, p)
    dhost = valid_dns_name(ed.pop("destinationHostname", check=valid_dns_name))
    if dhost:
        fields.setdefault("dest_host", dhost)
        add_entity(entities, "domain", dhost)

    put_dns(fields, entities, valid_dns_name(ed.pop("queryName", check=valid_dns_name)))
    answer = long_text(ed.pop("queryResults", check=long_text))
    if answer:
        fields.setdefault("dns_answer", answer)

    reg = ed.pop("targetObject", check=path_text)
    if reg:
        fields.setdefault("registry_path", reg)
    val = long_text(ed.pop("details", check=long_text))
    if val and reg:
        fields.setdefault("registry_value", val)
    elif val:
        ed.d.setdefault("details", val)  # `details` alone is not a registry value: keep it where it was
    action = ed.pop("eventType", check=short_text) if reg else None
    if action:
        fields.setdefault("registry_action", action)

    for src, name, kind in SYSMON_EXTRA_FIELDS:
        check = _KIND_CHECKS[kind]
        v = ed.pop(src, check=check)
        if v is not None:
            fields.setdefault(name, v)
    if fields.get("pipe_name") is not None:  # Sysmon 17 (CreatePipe) / 18 (ConnectPipe): whether the pipe was created or connected to
        kind_raw = ed.pop("eventType", check=short_text)
        pipe_event = _PIPE_EVENTS.get(kind_raw.lower()) if kind_raw else None
        if pipe_event:
            fields["pipe_event"] = pipe_event
        elif kind_raw:
            ed.d.setdefault("eventType", kind_raw)  # not a pipe verb we know: keep it where it was

    user = ed.pop("user", check=short_text)
    if user:
        fields.setdefault("user", user)
        add_entity(entities, "user", user)


# ---------------------------------------------------------------- Elastic ECS (nested or flat dotted keys)


def _pop_scalar(rest: dict[str, Any], path: str, check: Any = scalar) -> Any:
    """Pop an ECS value only when it is acceptable (a list of one scalar is fine); anything else stays in `extensions`."""
    from .core import get_path, pop_path

    val = check(get_path(rest, path))
    if val is not None:
        pop_path(rest, path)
    return val


def _args_line(rest: dict[str, Any], path: str) -> str | None:
    """`process.args` (an array: argv) joined into a command line when no `command_line` exists."""
    from .core import get_path, pop_path

    args = get_path(rest, path)
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args) or len(args) > 200:
        return None
    line = long_text(" ".join(args))
    if line:
        pop_path(rest, path)
    return line


def extract_ecs(rest: dict[str, Any], fields: dict[str, Any], entities: list[Entity]) -> None:
    """ECS process / file / network / DNS / registry fields into the normalized names. Additive to the normalizer's earlier mappings (which keep their names)."""
    exe = _pop_scalar(rest, "process.executable", path_text)
    name = short_text(_pop_scalar(rest, "process.name", short_text))
    if exe or name:
        fields.setdefault("process_name", exe or name)  # the full path when the sensor has it (Sigma `Image|endswith: \x.exe` needs it), else the bare name
        add_entity(entities, "process", name or (exe or "").replace("\\", "/").rsplit("/", 1)[-1])
    cmd = long_text(_pop_scalar(rest, "process.command_line", long_text)) or _args_line(rest, "process.args")
    if cmd:
        fields.setdefault("command_line", cmd)
    pexe = _pop_scalar(rest, "process.parent.executable", path_text)
    pname = short_text(_pop_scalar(rest, "process.parent.name", short_text))
    if pexe or pname:
        fields.setdefault("parent_process", pexe or pname)
        add_entity(entities, "process", pname or (pexe or "").replace("\\", "/").rsplit("/", 1)[-1])
    pcmd = long_text(_pop_scalar(rest, "process.parent.command_line", long_text)) or _args_line(rest, "process.parent.args")
    if pcmd:
        fields.setdefault("parent_command_line", pcmd)
    for path, fname in (("process.pid", "pid"), ("process.parent.pid", "parent_pid")):
        n = as_int(_pop_scalar(rest, path, as_int))
        if n is not None:
            fields.setdefault(fname, n)
    wd = _pop_scalar(rest, "process.working_directory", path_text)
    if wd:
        fields.setdefault("working_dir", wd)
    ofn = short_text(_pop_scalar(rest, "process.pe.original_file_name", short_text))
    if ofn:
        fields.setdefault("original_file_name", ofn)
    fpath = _pop_scalar(rest, "file.path", path_text)
    if fpath:
        fields.setdefault("file_path", fpath)
    hashes: dict[str, str] = {}
    for base in ("process.hash", "file.hash"):
        for algo in ("sha256", "sha1", "md5"):
            h = _pop_scalar(rest, f"{base}.{algo}", valid_hash)
            if h and h[0] == algo:
                hashes.setdefault(algo, h[1])
    put_hashes(fields, entities, hashes)
    if "sha256" in hashes:
        fields.setdefault("sha256", hashes["sha256"])  # the name the Elastic normalizer has always used

    dst = valid_ip(_pop_scalar(rest, "destination.ip", valid_ip))
    if dst:
        fields.setdefault("dest_ip", dst)
        fields.setdefault("dst_ip", dst)
        add_entity(entities, "ip", dst)
    for path, fname in (("destination.port", "dest_port"), ("source.port", "src_port")):
        p = valid_port(_pop_scalar(rest, path, valid_port))
        if p is not None:
            fields.setdefault(fname, p)
    proto = short_text(_pop_scalar(rest, "network.transport", short_text), 16)
    if proto:
        fields.setdefault("protocol", proto.lower())

    dns = valid_dns_name(_pop_scalar(rest, "dns.question.name", valid_dns_name))
    put_dns(fields, entities, dns)
    if dns:
        fields.setdefault("domain", dns.rstrip("."))  # the name the Elastic normalizer has always used
    resolved = rest.get("dns", {}).get("resolved_ip") if isinstance(rest.get("dns"), dict) else None
    if isinstance(resolved, list) and resolved and all(isinstance(x, str) and valid_ip(x) for x in resolved):
        fields.setdefault("dns_answer", ";".join(resolved[:50]))
        rest["dns"].pop("resolved_ip")
        if not rest["dns"]:
            rest.pop("dns")

    reg = _pop_scalar(rest, "registry.path", path_text)
    if reg:
        fields.setdefault("registry_path", reg)
    strings = _args_line(rest, "registry.data.strings") if reg else None
    if strings:
        fields.setdefault("registry_value", strings)


def ecs_event_type(categories: list[Any], types: list[Any], *, has_dns: bool) -> tuple[str, int | None] | None:
    """The richer event type for ECS `event.category` + `event.type`, or None when no endpoint category applies (the caller's earlier mapping decides)."""
    cats = [str(c).lower() for c in categories]
    typ = {str(t).lower() for t in types}
    for cat in cats:
        if cat == "process":
            return ("process_end", 1007) if "end" in typ and "start" not in typ else ("process_start", 1007)
        if cat == "network":
            return ("dns_query", 4003) if has_dns else ("network_conn", 4001)
        if cat == "file":
            return ("file_create", 1001) if "creation" in typ else ("file_delete", 1001) if "deletion" in typ else ("file_change", 1001)
        if cat == "registry":
            return ("registry_change", None) if "deletion" in typ else ("registry_set", None)
    return None
