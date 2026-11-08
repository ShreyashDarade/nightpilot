"""PowerShell events (script block, module / pipeline logging, classic engine and provider logs) -> normalized fields, shared by the Wazuh and the raw-Windows (winlog) normalizers.

    from triagepilot.normalization.powershell import extract_powershell
    res = extract_powershell(system, CIDict(eventdata), message=text)     # None when the event is not one of the PowerShell events below
    if res: event_type, ocsf_class, fields, entities = res                # a NamedTuple: res.event_type, res.ocsf_class, res.fields, res.entities

``system`` is the decoder's ``data.win.system`` object (``channel``, ``eventID``, ``providerName`` ... first letter lower-cased) and ``eventdata`` the decoder's
``data.win.eventdata`` object (the event's named ``<Data>`` items, first letter lower-cased). ``extract_powershell`` POPS the keys it uses out of the CIDict (like
``endpoint.extract_sysmon``), so what it did not use stays in the event's extensions; it never raises. ``message`` is the event's rendered text when the caller has it
(Wazuh ``data.win.system.message``, or the nxlog/Logstash ``Message``): the classic events need it (they carry their values only as text), and 4104 / 4103 use it only for the
fields their record lacks (545 of the 1,130 real 4104 records in the APT29 captures carry the rendered message but no ScriptBlockText / ScriptBlockId / MessageNumber, so those
are read back out of the message; a message that does not match the Windows layout in full, such as one cut at a length cap, yields nothing).

Events handled (channel + EventID; the channel is compared case-insensitively, nxlog writes ``Windows PowerShell`` in either case):

  Microsoft-Windows-PowerShell/Operational
    4104 script block   -> event_type ``powershell_script``  fields script_block_text, script_path (``Path``), script_block_id, message_number, message_total
    4103 module logging -> event_type ``powershell_module``  fields payload (``Payload``), context_info (``ContextInfo``), user_data (``UserData``), and what the
                           ContextInfo text states: host_application, host_name, host_version, engine_version, command_name, user
  Windows PowerShell (the classic channel)
    400 / 403 engine state changed, 600 provider lifecycle, 800 pipeline execution
                        -> event_type ``powershell_classic`` fields data_text (the event's text, Sigma's ``Data``), host_application, host_name, host_version,
                           engine_version, and for 800 the ``UserId`` as user

Where the classic fields come from: the event carries them only as TEXT (``Details: \\tHostName=ConsoleHost \\tHostVersion=5.1... \\tHostApplication=powershell
\\tEngineVersion=5.1...``): in the OTRF captures that text is the record's ``Message`` and the record has no separate fields. The text is read from, in order, ``system.message``
(the decoder's rendered message), the ``message`` argument (a caller's full_log, ignored when it is a JSON dump), then the unnamed ``<Data>`` items: ``eventdata.data`` (a string
or a list) and ``eventdata.param1..N`` (how winlogbeat names them: the APT3 capture holds 400/403/600/800 as ``param1`` / ``param2`` values plus the Details text in ``param3``).
Only keys that are present with a non-empty value become fields: ``EngineVersion=`` empty (as in every 600 event) yields no engine_version. How a LIVE Wazuh manager lays the
unnamed ``<Data>`` elements of these classic events into ``data.win.eventdata`` was not observable offline (the repo's captures reach the manager only as replayed records),
so ``data`` / ``param1..N`` / ``system.message`` are supported defensively and exercised only through the replayed shapes the captures give.

Every value is untrusted log text: scalars only, CR LF line breaks written as LF, other control characters replaced, and over-long values keep head AND tail around a visible marker (``long_text``). Script, payload
and context text use SCRIPT_TEXT_CAP (16,000) instead of the 4,000 of a command line: 91 of the 1,130 real script blocks in the APT29 captures are longer than 4,000
characters (up to 10,051), and a rule that looks for a string inside a long block must not lose it to the head/tail cut. The text is never interpreted here.

OCSF: there is no PowerShell class in the OCSF schema versions the other normalizers map to. All of these are code executed by (or the lifecycle of) a PowerShell host
process, so they take Process Activity (1007), the class the Sysmon process, remote-thread and process-access events already use.
"""

from __future__ import annotations

import re
from typing import Any, NamedTuple

from triagepilot_schemas import Entity

from .core import add_entity
from .endpoint import CIDict, as_int, long_text, path_text, short_text

PARSER_VERSION = "powershell-1.0.0"  # the PowerShell extraction's own version; part of the version stamped on a winlog event (a Wazuh event is stamped with the wazuh version)
SCRIPT_TEXT_CAP = 16000
CR, LF = chr(13), chr(10)

OPERATIONAL = "microsoft-windows-powershell/operational"
CLASSIC = "windows powershell"

# (lower-cased channel, EventID) -> (normalized event_type, OCSF class). 1007 = Process Activity (see the module docstring)
POWERSHELL_EVENT_TYPES: dict[tuple[str, str], tuple[str, int | None]] = {
    (OPERATIONAL, "4104"): ("powershell_script", 1007),
    (OPERATIONAL, "4103"): ("powershell_module", 1007),
    (CLASSIC, "400"): ("powershell_classic", 1007),
    (CLASSIC, "403"): ("powershell_classic", 1007),
    (CLASSIC, "600"): ("powershell_classic", 1007),
    (CLASSIC, "800"): ("powershell_classic", 1007),
}
# the providers of the two channels: used only when the event carries no channel
_PROVIDER_CHANNEL = {"microsoft-windows-powershell": OPERATIONAL, "powershell": CLASSIC}

# every field name this module can write; read by source discovery (sigma.produced_fields and the red-team site inventory) and checked against real output by the tests
PRODUCED_FIELDS = (
    "script_block_text", "script_path", "script_block_id", "message_number", "message_total", "payload", "context_info", "user_data", "host_application", "host_name",
    "host_version", "engine_version", "command_name", "data_text", "user",
)


class PowerShellEvent(NamedTuple):
    event_type: str
    ocsf_class: int | None
    fields: dict[str, Any]
    entities: list[Entity]


def _nl(v: Any) -> Any:  # noqa: ANN401
    """Windows writes every line break of these messages as CR LF; ``long_text`` would turn each CR into U+FFFD, so line breaks become plain LF first (a lone CR too)."""
    return v.replace(CR + LF, LF).replace(CR, LF) if isinstance(v, str) else v


def _script_text(v: Any) -> str | None:  # noqa: ANN401
    return long_text(_nl(v), SCRIPT_TEXT_CAP)


def _s(v: Any) -> str | None:  # noqa: ANN401
    return None if v is None else str(v).strip() or None


def powershell_kind(system: Any) -> tuple[str, int | None] | None:  # noqa: ANN401
    """(event_type, OCSF class) when ``system`` (``data.win.system``) is one of the PowerShell events handled here, else None."""
    if not isinstance(system, dict):
        return None
    sys_ci = {str(k).lower(): v for k, v in system.items()}
    eid = _s(sys_ci.get("eventid"))
    channel = (_s(sys_ci.get("channel")) or "").lower() or _PROVIDER_CHANNEL.get((_s(sys_ci.get("providername")) or "").lower(), "")
    return POWERSHELL_EVENT_TYPES.get((channel, eid or ""))


def _lines(text: str, names: dict[str, str]) -> dict[str, str]:
    """``Name = value`` / ``Name=value`` lines of an event's text -> {field: value}: FIRST occurrence of each name, line-anchored (a name inside a command line's own text does not
    count), empty values dropped. ``names`` maps the text's key (any case) to the field it becomes."""
    out: dict[str, str] = {}
    for m in re.finditer(r"^[ \t]*([A-Za-z][A-Za-z ]{1,30}?)[ \t]*=[ \t]*(.*?)[ \t\r]*$", text, re.M):
        field = names.get(m.group(1).lower())
        if field and field not in out and m.group(2):
            out[field] = m.group(2)
    return out


# classic text ("\tHostName=ConsoleHost") and 4103 ContextInfo ("        Host Name = ConsoleHost") use different key spellings
_CLASSIC_KEYS = {"hostname": "host_name", "hostversion": "host_version", "hostapplication": "host_application", "engineversion": "engine_version", "userid": "user"}
_CONTEXT_KEYS = {"host name": "host_name", "host version": "host_version", "host application": "host_application", "engine version": "engine_version", "command name": "command_name", "user": "user"}


def _put_text(fields: dict[str, Any], parsed: dict[str, str]) -> None:
    for name, value in parsed.items():
        text = long_text(value, SCRIPT_TEXT_CAP) if name == "host_application" else short_text(value)  # HostApplication is the whole command line (an encoded one runs to thousands of characters)
        if text:
            fields.setdefault(name, text)


def _rendered_text(system: dict[str, Any], message: Any) -> str | None:  # noqa: ANN401
    """The event's rendered message, line breaks as LF: the decoder's ``system.message``, else a caller's message that is not a JSON dump (a Wazuh full_log of an eventchannel
    event is one), else None."""
    sys_ci = {str(k).lower(): v for k, v in system.items()}
    for cand in (sys_ci.get("message"), message if isinstance(message, str) and not message.lstrip().startswith("{") else None):
        if isinstance(cand, str) and cand.strip():
            return _nl(cand)
    return None


# What Windows renders for the two Operational events (read off the real records: the structured fields are the pieces of this text). Used ONLY for a field the record
# does not carry itself: 545 of the 1,130 real 4104 records and 54 of the 64,500 4103 records in the APT29 captures hold the message but none of their named fields. A message
# that does not match in full (a truncated one) yields nothing: a prefix of a script is never presented as the script.
_SCRIPT_MESSAGE = re.compile(r"\ACreating Scriptblock text \((\d+) of (\d+)\):\n(.*)\n\nScriptBlock ID: ([0-9A-Fa-f-]{8,64})\nPath:[ \t]*([^\n]*)\n?\Z", re.S)
_MODULE_MESSAGE = re.compile(r"\A(.*)\n\nContext:\n(.*?)\n\nUser Data:\n(.*)\Z", re.S)


_PARAM = re.compile(r"^param(\d+)$", re.I)


def _unnamed_data(ed: CIDict) -> str | None:
    """The unnamed ``<Data>`` items of a classic event, consumed from ``ed``: ``data`` (one string, or a list of strings), and ``param1..N`` as winlogbeat names them (the APT3
    capture: ``param1`` / ``param2`` the event's values, ``param3`` the Details text), joined by line breaks in numeric order."""
    parts: list[tuple[int, str]] = []
    for key in [k for k in ed.d if isinstance(k, str) and (k.lower() == "data" or _PARAM.match(k))]:
        got = ed.pop(key, check=_data_text)
        if got:
            m = _PARAM.match(key)
            parts.append((int(m.group(1)) if m else 0, got))
    return LF.join(text for _, text in sorted(parts, key=lambda p: p[0])) or None


def _data_text(v: Any) -> str | None:  # noqa: ANN401
    if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
        v = LF.join(v)
    return v if isinstance(v, str) and v.strip() else None


def extract_powershell(system: Any, ed: CIDict, message: Any = None) -> PowerShellEvent | None:  # noqa: ANN401
    """Normalize one PowerShell event (see the module docstring). Returns None when ``system`` is not a handled PowerShell event, so the caller keeps its own mapping."""
    kind = powershell_kind(system)
    if kind is None:
        return None
    event_type, ocsf = kind
    sys_ci = {str(k).lower(): v for k, v in system.items()}
    eid = _s(sys_ci.get("eventid")) or ""
    fields: dict[str, Any] = {}
    entities: list[Entity] = []

    rendered = _rendered_text(system, message)
    if event_type == "powershell_script":
        text = ed.pop("scriptBlockText", check=_script_text)
        path = ed.pop("path", check=path_text)
        block_id = ed.pop("scriptBlockId", check=short_text)
        number = as_int(ed.pop("messageNumber", check=as_int))
        total = as_int(ed.pop("messageTotal", check=as_int))
        m = _SCRIPT_MESSAGE.match(rendered) if rendered and text is None else None  # the record has no ScriptBlockText: read the message
        if m:
            text = _script_text(m.group(3))
            number = number if number is not None else int(m.group(1))
            total = total if total is not None else int(m.group(2))
            block_id = block_id or short_text(m.group(4))
            path = path or path_text(m.group(5))
        for name, value in (("script_block_text", text), ("script_path", path), ("script_block_id", block_id), ("message_number", number), ("message_total", total)):
            if value is not None and value != "":
                fields[name] = value
    elif event_type == "powershell_module":
        payload = ed.pop("payload", check=_script_text)
        context = ed.pop("contextInfo", check=_script_text)
        user_data = ed.pop("userData", check=_script_text)
        m = _MODULE_MESSAGE.match(rendered) if rendered and payload is None and context is None else None
        if m:
            payload, context = _script_text(m.group(1)), _script_text(m.group(2))
            user_data = user_data or _script_text(m.group(3))
        for name, value in (("payload", payload), ("context_info", context), ("user_data", user_data)):
            if value:
                fields[name] = value
        if context:
            _put_text(fields, _lines(_nl(context), _CONTEXT_KEYS))
    else:  # powershell_classic: 400 / 403 / 600 / 800 carry their values only as text
        unnamed = _unnamed_data(ed)  # consumed whatever the text's source, so the same text is not also left in extensions
        text = rendered or unnamed
        if text:
            capped = _script_text(text)
            if capped:
                fields["data_text"] = capped
            parsed = _lines(_nl(text), _CLASSIC_KEYS)
            if eid != "800":  # UserId is a context line of the pipeline-execution event only
                parsed.pop("user", None)
            _put_text(fields, parsed)
    user = fields.get("user")
    if user:
        add_entity(entities, "user", user)
    return PowerShellEvent(event_type, ocsf, fields, entities)
