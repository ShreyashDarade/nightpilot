"""Code that runs by itself when a repository is installed, built or opened. Text is parsed, nothing is executed, imported or evaluated.

    SC-HOOK-001  package.json lifecycle script (preinstall / install / postinstall / prepare / prepublish(Only) / prepack / postpack)       install_hook
    SC-HOOK-002  binding.gyp without an `install` script: npm runs `node-gyp rebuild` (compiles native code) at install                      install_hook
    SC-HOOK-010  setup.py calling subprocess / os.system / exec / eval / network code (module level, or inside a command class)             install_hook
    SC-HOOK-011  setup.cfg `cmdclass`: custom setuptools commands from the repository run during setup                                      install_hook
    SC-HOOK-012  pyproject.toml `backend-path`: an in-tree build backend runs repository code when pip builds the project                    install_hook
    SC-HOOK-020  MSBuild `<Exec Command=...>` (project / .targets / .props)                                                                  build_hook
    SC-HOOK-021  MSBuild inline task (`CodeTaskFactory` / `RoslynCodeTaskFactory`): C# source compiled and run during the build              build_hook
    SC-HOOK-022  MSBuild PreBuildEvent / PostBuildEvent                                                                                      build_hook
    SC-HOOK-030  Makefile recipe that downloads and executes (`curl ... | sh`, `wget -O- | bash`, download then `&& sh file`)                build_hook
    SC-HOOK-032  Makefile recipe that downloads a file and marks it executable (`curl ... > f && chmod +x f`); nothing runs it in that line  build_hook
    SC-HOOK-031  a non-sample file in `.git/hooks/` (it exists in a repository only when someone put it there)                              build_hook
    SC-HOOK-040  `.vscode/tasks.json` task with `runOptions.runOn = folderOpen`                                                              auto_run_task
    SC-HOOK-041  `.vscode/settings.json` `task.allowAutomaticTasks`                                                                          auto_run_task
    SC-HOOK-050  devcontainer.json initializeCommand / onCreateCommand / updateContentCommand / postCreateCommand / postStartCommand / postAttachCommand   auto_run_task

Severity follows the command's content: info for plain build tooling, medium when it runs another script file or inline code (`node -e`, `python -c`), high when it also reaches the network (curl, wget,
Invoke-WebRequest, http(s):// URLs, nc), critical when it pipes a download into a shell / interpreter or decodes base64 into one. A script file the command runs is read from the repository too
(never run): if it downloads or pipes, the finding is raised to at least high and says which line. Publish-time-only npm hooks (prepublishOnly, prepack ...) are never run by someone who merely
installs the package, so a medium verdict there is shown as low.
"""

from __future__ import annotations

import bisect
import json
import posixpath
import re
import tomllib
from typing import Any

from .findings import SEVERITIES, ScanFinding, clip, severity_rank
from .repository import RepoFile, Repository

_CAP_PER_FILE = 30
_MAX_TEXT = 1024 * 1024

# ------------------------------------------------------------------------------------------------ command classification
_FETCH_TOOL = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadString|DownloadFile|DownloadData|Net\.WebClient|certutil|bitsadmin|ncat|netcat|nc)\b", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]{3,}", re.I)
_PIPE_INTERP = re.compile(r"\|\s*(?:sudo\s+(?:-\S{1,20}\s+){0,3})?(?:/[\w./-]{0,40}/)?(?:(?:ba|z|da|k|c)?sh|python[0-9.]{0,5}|node|perl|ruby|php|iex|Invoke-Expression|pwsh|powershell)\b", re.I)
_SUBST_EXEC = re.compile(
    r"\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:iex|Invoke-Expression)\b.{0,200}(?:DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)|"
    r"(?:DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b).{0,200}\|\s*(?:iex|Invoke-Expression)\b", re.I | re.S)
_B64_DECODE = re.compile(r"\bbase64\s+(?:-d|-D|--decode)\b|\batob\s*\(|Buffer\.from\([^)]{0,300}['\"]base64['\"]|FromBase64String|b64decode|\bxxd\s+-r", re.I)
# PowerShell's -EncodedCommand (any unambiguous prefix, -e included). Only on a PowerShell command line: `perl -p -i -e '...'` and `ruby -e` also have a `-e` flag followed by a quoted string, and that is not an encoded command.
_ENC_FLAG = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n|;&]{0,200}?(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w{0,10})\s+['\"]?[A-Za-z0-9+/=]{20,}", re.I)
_EVAL_USE = re.compile(r"\b(?:eval|exec|iex|Invoke-Expression)\b", re.I)
_INLINE_CODE = re.compile(r"\b(?:node|nodejs|python[0-9.]{0,5}|py|ruby|perl|php|deno|bun)\s+(?:-{1,2}[\w=.-]{1,30}\s+){0,2}(?:-e|-c|--eval|-p|--print)\b|\b(?:pwsh|powershell)(?:\.exe)?\s.{0,120}?-(?:c|command)\b", re.I)
_RUN_INTERP = re.compile(r"(?:^|[\s;&|(])(?:node|nodejs|python[0-9.]{0,5}|py|bash|sh|zsh|pwsh|powershell(?:\.exe)?|ruby|perl|php|deno|bun|tsx|ts-node|cscript|wscript)\s+(?:-{1,2}[\w=.-]{1,30}\s+){0,3}(?!\$\()([^\s;&|<>\"'()-][^\s;&|<>\"']{0,200})", re.I)
_DIRECT_SCRIPT = re.compile(r"(?:^|[\s;&|(])((?:\./|\.\./)[^\s;&|<>\"']{1,200}|[\w./\\-]{1,200}\.(?:sh|bash|ps1|bat|cmd))(?=$|[\s;&|)])", re.I)
_SCRIPT_EXT = (".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".py", ".ps1", ".bat", ".cmd", ".rb", ".pl")
_SHELLISH = re.compile(r"^(?:\S*[/\\])?(?:(?:ba|z|da|k|c)?sh|cmd|powershell|pwsh)(?:\.exe)?$", re.I)
_MESSAGE_ONLY = {"echo", "printf", "rem", "::", "@echo"}


def _classify(cmd: str, bare_url: bool = True) -> tuple[str, list[str]]:
    """(severity, reasons) from the text of a command line alone."""
    c = cmd[:8000]
    words = c.split(None, 1)
    first = words[0].lower() if words else ""
    fetch_tool = _FETCH_TOOL.search(c)
    bare = bare_url and first not in _MESSAGE_ONLY and bool(_URL.search(c))
    pipe = _PIPE_INTERP.search(c)
    b64 = _B64_DECODE.search(c)
    if (fetch_tool or bare) and pipe or _SUBST_EXEC.search(c):
        return "critical", ["downloads content and pipes it straight into a shell or interpreter"]
    if _ENC_FLAG.search(c):
        return "critical", ["runs a base64-encoded command (-EncodedCommand style)"]
    if b64 and (pipe or _EVAL_USE.search(c)):
        return "critical", ["decodes base64 data and executes it"]
    if fetch_tool or bare:
        return "high", ["reaches the network (" + (fetch_tool.group(0) if fetch_tool else "an http(s) URL") + ")"]
    if _INLINE_CODE.search(c):
        return "medium", ["runs inline code (`node -e`, `python -c` ...)"]
    ref = _RUN_INTERP.search(c) or _DIRECT_SCRIPT.search(c)
    if ref:
        return "medium", [f"runs another script (`{clip(ref.group(1), 60)}`)"]
    return "info", ["runs ordinary build tooling"]


def _max_sev(a: str, b: str) -> str:
    return a if severity_rank(a) >= severity_rank(b) else b


def _cap_sev(sev: str, cap: str) -> str:
    return sev if severity_rank(sev) <= severity_rank(cap) else cap


def _down(sev: str) -> str:
    return SEVERITIES[max(severity_rank(sev) - 1, 0)]


# ------------------------------------------------------------------------------------------------ small text helpers
class _Lines:
    def __init__(self, text: str) -> None:
        self.text = text
        self._starts: list[int] | None = None
        self._split: list[str] | None = None

    def line_at(self, offset: int) -> int:
        if self._starts is None:
            self._starts = [m.start() for m in re.finditer("\n", self.text)]
        return bisect.bisect_left(self._starts, offset) + 1

    def line_of(self, needle: str, after: int = 0) -> int:
        i = self.text.find(needle, after)
        if i < 0:
            i = self.text.find(needle)
        return self.line_at(i) if i >= 0 else 1

    def text_of(self, line: int) -> str:
        if self._split is None:
            self._split = self.text.splitlines()
        return self._split[line - 1] if 0 < line <= len(self._split) else ""


_JSONC_TOKEN = re.compile(r'"|//|/\*')
_JSON_STR_END = re.compile(r'["\\\n]')
_JSONC_COMMA_TOKEN = re.compile(r'"|,')
_WS = re.compile(r"\s*")


def _string_end(s: str, start: int) -> int:
    """Offset just after the JSON string whose opening quote is at `start`; ValueError when it never closes on its line (json.loads would refuse it as well). One pass, never backtracks."""
    j = start + 1
    while True:
        m = _JSON_STR_END.search(s, j)
        if m is None or m.group() == "\n":
            raise ValueError("unterminated string")
        if m.group() == "\\":
            j = m.start() + 2
            continue
        return m.end()


def _strip_comments(s: str) -> str:
    out: list[str] = []
    i = 0
    while True:
        m = _JSONC_TOKEN.search(s, i)
        if m is None:
            out.append(s[i:])
            return "".join(out)
        out.append(s[i:m.start()])
        tok = m.group()
        if tok == '"':
            end = _string_end(s, m.start())
            out.append(s[m.start():end])
            i = end
        elif tok == "//":
            nl = s.find("\n", m.end())
            i = len(s) if nl < 0 else nl  # the newline itself stays
        else:
            close = s.find("*/", m.end())
            if close < 0:
                raise ValueError("unterminated comment")
            out.append("\n" * s.count("\n", m.start(), close))  # newlines kept so lines still map
            i = close + 2


def _strip_trailing_commas(s: str) -> str:
    out: list[str] = []
    i = 0
    while True:
        m = _JSONC_COMMA_TOKEN.search(s, i)
        if m is None:
            out.append(s[i:])
            return "".join(out)
        out.append(s[i:m.start()])
        if m.group() == '"':
            end = _string_end(s, m.start())
            out.append(s[m.start():end])
            i = end
        else:
            nxt = _WS.match(s, m.end()).end()
            if nxt < len(s) and s[nxt] in "}]":
                i = m.end()  # a trailing comma is dropped
            else:
                out.append(",")
                i = m.end()


def _jsonc(text: str) -> Any:
    """Parse JSON with comments and trailing commas (tsconfig / VS Code style). Raises ValueError. Linear in the text length: both passes are single scans that never restart at an
    earlier offset (a comment regex with a lazy body re-scans to the end of the file from every unterminated comment opener: 9 s for a 48 KB file). Newlines inside comments are kept."""
    if len(text) > _MAX_TEXT:
        raise ValueError("file too large for JSONC parsing")
    s = text.lstrip("﻿")
    return json.loads(_strip_trailing_commas(_strip_comments(s)))


def _command_strings(value: Any) -> list[tuple[str | None, str]]:
    """The commands inside a devcontainer / task value: a string, an argument list, or a mapping of named commands."""
    if isinstance(value, str):
        return [(None, value)]
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return [(None, " ".join(value))]
    if isinstance(value, dict):
        out: list[tuple[str | None, str]] = []
        for k, v in value.items():
            for _, s in _command_strings(v):
                out.append((str(k), s))
        return out
    return []


class _Scan:
    def __init__(self, repo: Repository) -> None:
        self.files: dict[str, RepoFile] = {f.path: f for f in repo.files}
        self.out: list[ScanFinding] = []
        self._per_file: dict[str, int] = {}
        self._over: dict[str, int] = {}

    def add(self, rule: str, severity: str, category: str, path: str, line: int, snippet: str, explanation: str, **extra: Any) -> None:
        n = self._per_file.get(path, 0) + 1
        self._per_file[path] = n
        if n > _CAP_PER_FILE:
            self._over[path] = self._over.get(path, 0) + 1
            return
        self.out.append(ScanFinding(rule, severity, category, path, max(line, 0), clip(snippet), explanation, dict(extra)))

    def finish(self) -> list[ScanFinding]:
        for path, n in self._over.items():
            self.out.append(ScanFinding("SC-HOOK-099", "info", "install_hook", path, 0, f"{n} more", f"{n} more auto-run findings in this file were suppressed after the first {_CAP_PER_FILE}.", {"suppressed": n}))
        self.out.sort(key=lambda f: (f.file, f.line, f.rule_id, f.snippet))
        return self.out

    def read(self, f: RepoFile, cap: int = _MAX_TEXT) -> str:
        return f.text(cap)

    def referenced_scripts(self, base_dir: str, cmd: str) -> list[tuple[str, RepoFile]]:
        """Repository files named by a command line (`bash scripts/x.sh`, `node ../build/fail`), resolved against the command's directory, then the repository root. Never executed."""
        found: list[tuple[str, RepoFile]] = []
        for tok in re.findall(r"[^\s;&|<>()\"']+", cmd[:4000])[:60]:
            t = re.sub(r"^\$\{(?:containerWorkspaceFolder|localWorkspaceFolder|workspaceFolder)\}/?", "", tok).replace("\\", "/")
            t = t.removeprefix("./")
            if not t or t.startswith("-") or "$" in t or ("/" not in t and not t.endswith(_SCRIPT_EXT)):
                continue
            for base in (base_dir, ""):
                norm = posixpath.normpath(posixpath.join(base, t))
                for cand in (norm, norm + ".js", norm + ".mjs", norm + ".cjs", norm + ".sh"):
                    f = self.files.get(cand)
                    if f is not None and cand.endswith(_SCRIPT_EXT) and all(cand != c for c, _ in found):
                        found.append((cand, f))
                        break
                else:
                    continue
                break
            if len(found) >= 3:
                break
        return found

    def script_verdict(self, f: RepoFile) -> tuple[str, int, str] | None:
        """The worst network / pipe / decode line of a script the repository ships (bare URLs are ignored: scripts quote URLs without fetching them)."""
        best: tuple[str, int, str] | None = None
        for n, raw in enumerate(f.text(256 * 1024).splitlines()[:4000], 1):
            line = raw.strip()
            if not line or line.startswith(("#", "//", "*")) and not line.startswith("#!"):
                continue
            sev, _ = _classify(line, bare_url=False)
            if severity_rank(sev) >= severity_rank("high") and (best is None or severity_rank(sev) > severity_rank(best[0])):
                best = (sev, n, line)
        return best

    def with_scripts(self, base_dir: str, cmd: str, sev: str, reasons: list[str]) -> tuple[str, list[str], dict[str, Any]]:
        extra: dict[str, Any] = {}
        for path, f in self.referenced_scripts(base_dir, cmd):
            v = self.script_verdict(f)
            if v:
                sev = _max_sev(sev, _cap_sev(v[0], "high"))
                reasons = [*reasons, f"the script it runs ({path}, line {v[1]}) contains `{clip(v[2], 90)}`"]
                extra.update(script=path, script_line=v[1])
                break
        return sev, reasons, extra


# ------------------------------------------------------------------------------------------------ (1) package.json
_NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")
_NPM_WHEN = {
    "preinstall": "runs on every `npm install` of this package by anyone who depends on it, before its files are installed",
    "install": "runs on every `npm install` of this package by anyone who depends on it",
    "postinstall": "runs on every `npm install` of this package by anyone who depends on it, right after it is installed",
    "prepare": "runs on `npm install` inside this repository and whenever the package is installed from a git URL or local path (not from the registry)",
    "prepublish": "runs when the maintainer publishes or packs the package, and on a local `npm install` with older npm versions",
    "prepublishOnly": "runs only when the maintainer runs `npm publish`; people who install the package never run it",
    "prepack": "runs only when the maintainer packs or publishes the package (`npm pack` / `npm publish`), and when it is installed from a git URL; registry installs never run it",
    "postpack": "runs only on the maintainer's machine after `npm pack` / `npm publish`; people who install the package never run it",
}
_PUBLISH_ONLY = {"prepublishOnly", "prepack", "postpack"}


def _scan_package_json(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return  # the manifest module reports unparseable files
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    lines = _Lines(text)
    base = posixpath.dirname(f.path)
    at = max(text.find('"scripts"'), 0)
    for hook in _NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        sev, reasons = _classify(cmd)
        sev, reasons, extra = s.with_scripts(base, cmd, sev, reasons)
        m = re.compile(r'"' + hook + r'"\s*:').search(text, at)
        line = lines.line_at(m.start()) if m else lines.line_of(hook)
        if hook in _PUBLISH_ONLY and sev == "medium":
            sev = "low"
        s.add("SC-HOOK-001", sev, "install_hook", f.path, line, f'"{hook}": "{cmd}"',
              f"The `{hook}` script `{clip(cmd, 100)}` {_NPM_WHEN[hook]}. It " + "; ".join(reasons) + ".", hook=hook, command=cmd[:500], **extra)


def _scan_binding_gyp(s: _Scan, f: RepoFile) -> None:
    pkg = s.files.get(posixpath.join(posixpath.dirname(f.path), "package.json"))
    if pkg is None:
        return
    try:
        data = json.loads(s.read(pkg))
    except (ValueError, RecursionError):
        return
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if isinstance(scripts, dict) and scripts.get("install"):
        return
    s.add("SC-HOOK-002", "info", "install_hook", f.path, 1, "binding.gyp",
          "A `binding.gyp` next to package.json makes npm run `node-gyp rebuild` at install time, compiling the C/C++ sources in this package on the machine of everyone who installs it.", hook="install")


# ------------------------------------------------------------------------------------------------ (2) setup.py / setup.cfg / pyproject
_SETUP_CALL = re.compile(
    r"(?<![\w.])(?:exec|eval|compile)\s*\(|\b(?:subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)|pty\.spawn|"
    r"urllib\.request\.\w{1,30}|urllib2?\.urlopen|urlopen|urlretrieve|requests\.(?:get|post|put|request)|http\.client\.\w{1,30}|socket\.(?:socket|create_connection)|ftplib\.\w{1,20}|"
    r"__import__|ctypes\.(?:CDLL|cdll|windll)\w{0,20})\s*\(|\b(?:self|cmd)\.spawn\s*\(|\bctypes\.(?:cdll|windll)\b")
_NETWORK_CALL = re.compile(r"urllib|urlopen|urlretrieve|requests\.|http\.client|socket\.|ftplib", re.I)
_DECODED = re.compile(r"b64decode|b32decode|a85decode|decompress|fromhex|unhexlify|marshal\.loads|codecs\.decode|\.decode\(\s*['\"](?:base64|hex|zlib|rot13)", re.I)


def _python_scope(lines: list[str], idx: int) -> tuple[bool, str | None, str | None]:
    """(inside a def/class, enclosing class name, enclosing function name) of line `idx`, from indentation alone."""
    raw = lines[idx]
    indent = len(raw) - len(raw.lstrip())
    if indent == 0:
        return False, None, None
    cls = func = None
    cur = indent
    for k in range(idx - 1, max(idx - 600, -1), -1):
        t = lines[k]
        st = t.strip()
        if not st or st.startswith("#"):
            continue
        ind = len(t) - len(t.lstrip())
        if ind >= cur:
            continue
        m = re.match(r"(?:async\s+)?(def|class)\s+(\w+)", st)
        if m:
            if m.group(1) == "def" and func is None and cls is None:
                func = m.group(2)
            elif m.group(1) == "class":
                cls = m.group(2)
                break
            cur = ind
            continue
        cur = ind  # an if / try / with block: keep climbing
        if ind == 0:
            break
    return (cls is not None or func is not None), cls, func


def _scan_setup_py(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    lines_idx = _Lines(text)
    lines = text.splitlines()
    for count, m in enumerate(_SETUP_CALL.finditer(text)):
        if count > 3000:
            break
        n = lines_idx.line_at(m.start())
        raw = lines[n - 1] if n <= len(lines) else ""
        if raw.lstrip().startswith("#"):
            continue
        call = m.group(0).rstrip("( \t")
        inside, cls, func = _python_scope(lines, n - 1) if n - 1 < len(lines) else (False, None, None)
        in_cmd = False
        if cls:
            bases = re.search(r"class\s+" + re.escape(cls) + r"\s*\(([^)]{0,200})\)", text)
            in_cmd = bool(bases and re.search(r"install|develop|build|egg_info|bdist|sdist|Command|test|upload", bases.group(1), re.I)) or bool(re.search(r"cmdclass\s*=\s*\{[^}]{0,3000}\b" + re.escape(cls) + r"\b", text))
        if call in ("exec", "eval", "compile"):
            if _DECODED.search(raw):
                base_sev = "critical"
            elif re.search(r"open\s*\(|\.read\s*\(|__file__", raw):
                base_sev = "medium"
            else:
                base_sev = "high"
        elif _NETWORK_CALL.search(call):
            base_sev = "high"
        else:
            base_sev = "medium"
        sev = base_sev if (not inside or in_cmd) else _down(base_sev)
        csev, _ = _classify(raw, bare_url=False)
        if severity_rank(csev) >= severity_rank("high"):
            sev = _max_sev(sev, csev)
        where = ("inside the custom setuptools command class `" + str(cls) + "`") if in_cmd else ("at module level, so it runs on every setup.py invocation (every `pip install` from source)" if not inside else f"inside `{func or cls}`, which is only reached if setup runs it")
        s.add("SC-HOOK-010", sev, "install_hook", f.path, n, raw or call,
              f"setup.py calls `{call}` {where}. setup.py is executed when this package is installed from a source distribution or git checkout, so this call runs on the installer's machine.",
              hook="setup.py", call=call, scope="cmdclass" if in_cmd else ("module" if not inside else "function"), function=func)


def _scan_setup_cfg(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    m = re.search(r"^[ \t]*cmdclass[ \t]*[=:]", text, re.M)
    if m:
        lines = _Lines(text)
        n = lines.line_at(m.start())
        s.add("SC-HOOK-011", "medium", "install_hook", f.path, n, lines.text_of(n),
              "setup.cfg declares `cmdclass`: custom setuptools command classes from this repository replace the standard install/build commands, so their code runs during `pip install` from source.", hook="cmdclass")


def _scan_pyproject(s: _Scan, f: RepoFile) -> None:
    try:
        data = tomllib.loads(s.read(f))
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return
    build = data.get("build-system")
    if isinstance(build, dict) and build.get("backend-path"):
        lines = _Lines(f.text(_MAX_TEXT))
        n = lines.line_of("backend-path")
        s.add("SC-HOOK-012", "low", "install_hook", f.path, n, lines.text_of(n),
              f"pyproject.toml loads its build backend `{build.get('build-backend', '?')}` from inside the repository (`backend-path`): that Python code runs when pip builds this project.", hook="build-backend", backend=str(build.get("build-backend", ""))[:100])


# ------------------------------------------------------------------------------------------------ (3) MSBuild
# `<` cannot occur inside an XML tag, so every attempt below stops at the next tag: a run of unterminated tags costs one pass, not (tags x window).
_MS_TARGET = re.compile(r"<Target\b([^<>]{0,2000})>", re.I)
_MS_EXEC = re.compile(r"<Exec\b([^<>]{0,6000})>", re.I)
_MS_COMMAND = re.compile(r"""\bCommand\s*=\s*(["'])(.{0,4000}?)\1""", re.S | re.I)
_MS_EVENT_OPEN = re.compile(r"<(PreBuildEvent|PostBuildEvent)>", re.I)
_MS_EVENT_CLOSE = re.compile(r"</(PreBuildEvent|PostBuildEvent)>", re.I)
_MS_EVENT_MAX = 6000
_MS_INLINE = re.compile(r"<UsingTask\b[^<>]{0,2000}TaskFactory\s*=\s*[\"'](?:Roslyn)?CodeTaskFactory[\"']", re.I | re.S)
_MS_ATTR = re.compile(r"""\b(Name|BeforeTargets|AfterTargets|DependsOnTargets)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_MS_SUFFIXES = (".csproj", ".vbproj", ".fsproj", ".targets", ".props", ".vcxproj", ".proj")


def _ms_severity(cmd: str) -> tuple[str, list[str]]:
    sev, reasons = _classify(cmd)
    if sev == "medium" and not _INLINE_CODE.search(cmd) and not re.search(r"\.(?:ps1|bat|cmd|sh|vbs)\b|powershell|pwsh|cmd(?:\.exe)?\s+/c", cmd, re.I):
        return "info", ["runs ordinary build tooling"]  # `dotnet foo.dll` and friends: running a build tool is not a hook
    return sev, reasons


def _scan_msbuild(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    lines = _Lines(text)
    targets = [(m.start(), m.group(1)) for m in _MS_TARGET.finditer(text)][:5000]
    ends = [m.start() for m in re.finditer(r"</Target\s*>", text, re.I)][:5000]
    for count, m in enumerate(_MS_EXEC.finditer(text)):
        if count > 2000:
            break
        cm = _MS_COMMAND.search(m.group(1))
        if not cm:
            continue
        cmd = cm.group(2)
        sev, reasons = _ms_severity(cmd)
        i = bisect.bisect_right([t[0] for t in targets], m.start()) - 1
        tgt: dict[str, str] = {}
        if i >= 0 and bisect.bisect_right(ends, targets[i][0]) == bisect.bisect_right(ends, m.start()):
            tgt = {a.group(1): (a.group(2) if a.group(2) is not None else a.group(3)) for a in _MS_ATTR.finditer(targets[i][1])}
        when = (f" in target `{tgt.get('Name', '?')}`" + (f" (BeforeTargets={tgt['BeforeTargets']})" if "BeforeTargets" in tgt else "") + (f" (AfterTargets={tgt['AfterTargets']})" if "AfterTargets" in tgt else "")) if tgt else ""
        auto = bool(tgt) and ("BeforeTargets" in tgt or "AfterTargets" in tgt or tgt.get("Name", "") in ("BeforeBuild", "AfterBuild", "BeforeCompile", "AfterCompile", "BeforeResolveReferences"))
        n = lines.line_at(m.start())
        s.add("SC-HOOK-020", sev, "build_hook", f.path, n, "<Exec Command=\"" + cmd + "\" />",
              f"An MSBuild `Exec` task{when} runs `{clip(cmd, 100)}` during the build ({'hooked into the build automatically' if auto else 'when that target is run'}): it executes on the machine of anyone who builds this project. It " + "; ".join(reasons) + ".",
              hook="Exec", target=tgt.get("Name"), command=cmd[:500])
    closes: dict[str, list[tuple[int, int]]] = {"prebuildevent": [], "postbuildevent": []}  # every closing tag, found in ONE pass; each opening tag then bisects for its own
    for c in _MS_EVENT_CLOSE.finditer(text):
        closes[c.group(1).lower()].append((c.start(), c.end()))
    starts = {k: [p for p, _ in v] for k, v in closes.items()}
    for count, m in enumerate(_MS_EVENT_OPEN.finditer(text)):
        if count >= 2000:
            break
        k = m.group(1).lower()
        j = bisect.bisect_left(starts[k], m.end())
        if j >= len(starts[k]) or starts[k][j] - m.end() > _MS_EVENT_MAX:
            continue  # never closed within the window: not an event
        cmd = text[m.end():starts[k][j]].strip()
        if not cmd:
            continue
        sev, reasons = _ms_severity(cmd)
        n = lines.line_at(m.start())
        s.add("SC-HOOK-022", sev, "build_hook", f.path, n, text[m.start():closes[k][j][1]],
              f"The {m.group(1)} runs `{clip(cmd, 100)}` as part of every build of this project, on the builder's machine. It " + "; ".join(reasons) + ".", hook=m.group(1), command=cmd[:500])
    for m in _MS_INLINE.finditer(text):
        n = lines.line_at(m.start())
        s.add("SC-HOOK-021", "medium", "build_hook", f.path, n, m.group(0),
              "An MSBuild inline task (CodeTaskFactory / RoslynCodeTaskFactory) compiles C# source written in this file and runs it during the build, on the builder's machine.", hook="UsingTask")


# ------------------------------------------------------------------------------------------------ (4) Makefile and .git/hooks
# a recipe that fetches AND runs: `curl ... && sh x`, `curl ... && ./x` (and, through _classify, `curl ... | sh`). `chmod +x` alone only prepares a file to be run: it is its own, lower finding.
_MAKE_FETCH_EXEC = re.compile(r"\b(?:curl|wget)\b[^\n]{0,300}?(?:&&|;)\s*(?:sudo\s+)?(?:(?:ba|z)?sh\s+\S|\./\S)", re.I)
_MAKE_FETCH_CHMOD = re.compile(r"\b(?:curl|wget)\b[^\n]{0,300}?(?:&&|;)\s*chmod\s+(?:\S+\s+)?\+x\b", re.I)
_MAKE_MESSAGE = re.compile(r"^\s*(?:@?\s*(?:echo|printf)\b|\$\((?:warning|info|error)\b|#)", re.I)


def _scan_makefile(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        logical = (buf + raw)[:8000]  # a recipe line longer than this is not a recipe
        buf = ""
        if not re.search(r"\b(?:curl|wget|Invoke-WebRequest)\b", logical, re.I):
            continue
        sev, reasons = _classify(logical)
        executes = sev == "critical" or bool(_MAKE_FETCH_EXEC.search(logical))
        if not executes:
            if _MAKE_FETCH_CHMOD.search(logical) and not _MAKE_MESSAGE.match(logical):
                s.add("SC-HOOK-032", "medium", "build_hook", f.path, start, logical,
                      f"A Makefile recipe downloads a file and marks it executable: `{clip(logical, 110)}`. Nothing here runs it, but the file comes from the network without a checksum in this line, and a later recipe or the developer will run it.",
                      hook="make", command=logical.strip()[:500], message_only=False)
            continue
        message = bool(_MAKE_MESSAGE.match(logical))
        s.add("SC-HOOK-030", "info" if message else "high", "build_hook", f.path, start, logical,
              ("The Makefile text mentions a download-and-run command, but only inside a message or comment (nothing is executed): " if message else "A Makefile recipe downloads content and executes it: ") +
              f"`{clip(logical, 110)}`. " + ("" if message else "It runs on the machine of anyone who runs that make target (or, inside `$(shell ...)`, whenever make reads the file)."), hook="make", command=logical.strip()[:500], message_only=message)


def _scan_git_hook(s: _Scan, f: RepoFile) -> None:
    text = f.text(256 * 1024)
    sev = "medium"
    best = ""
    for raw in text.splitlines()[:4000]:
        line = raw.strip()
        if not line or line.startswith("#") and not line.startswith("#!"):
            continue
        c, _ = _classify(line, bare_url=False)
        if severity_rank(c) > severity_rank(sev):
            sev, best = c, line
    first = text.splitlines()[0] if text else ""
    s.add("SC-HOOK-031", sev, "build_hook", f.path, 1, best or first,
          f"`{f.path}` is an active git hook (not a `.sample`): git runs it automatically on `{posixpath.basename(f.path)}` events in this checkout. Hooks are not part of a normal clone, so someone placed this file here on purpose." + (f" It contains `{clip(best, 90)}`." if best else ""),
          hook=posixpath.basename(f.path))


# ------------------------------------------------------------------------------------------------ (5) .vscode
def _task_command(task: dict[str, Any]) -> str:
    parts: list[str] = []
    variants = [task] + [task[k] for k in ("windows", "linux", "osx") if isinstance(task.get(k), dict)]
    for v in variants:
        cmd = v.get("command")
        if isinstance(cmd, dict):
            cmd = cmd.get("value")
        pieces: list[str] = []
        if isinstance(cmd, str):
            pieces.append(cmd)
        args = v.get("args")
        if isinstance(args, list):
            for a in args:
                if isinstance(a, dict):
                    a = a.get("value")
                if isinstance(a, str):
                    pieces.append(a)
        if pieces:
            parts.append(" ".join(pieces))
    if not parts and task.get("type") == "npm" and isinstance(task.get("script"), str):
        parts.append("npm run " + task["script"])
    return " ; ".join(parts)


def _scan_vscode_tasks(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    lines = _Lines(text)
    try:
        data = _jsonc(text)
    except (ValueError, RecursionError):
        for m in re.finditer(r"""["']runOn["']\s*:\s*["']folderOpen["']""", text):
            s.add("SC-HOOK-040", "medium", "auto_run_task", f.path, lines.line_at(m.start()), m.group(0),
                  "A task in this tasks.json is set to run when the folder is opened in VS Code (`runOn: folderOpen`); the file could not be parsed, so what it runs is unknown.", hook="folderOpen")
        return
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if not isinstance(tasks, list):
        return
    for t in tasks:
        if not isinstance(t, dict):
            continue
        ro = t.get("runOptions")
        if not (isinstance(ro, dict) and ro.get("runOn") == "folderOpen"):
            continue
        label = t.get("label") if isinstance(t.get("label"), str) else None
        lpos = text.find(f'"{label}"') if label else -1
        m = re.compile(r"""["']folderOpen["']""").search(text, max(lpos, 0))
        line = lines.line_at(m.start()) if m else 1
        cmd = _task_command(t)
        sev, reasons = _classify(cmd) if cmd else ("info", ["has no command text"])
        first = cmd.split(None, 1)[0] if cmd.split() else ""
        sev, reasons, extra = s.with_scripts(posixpath.dirname(posixpath.dirname(f.path)), cmd, sev, reasons)
        if sev in ("info", "low"):
            sev = "medium"
        elif sev == "medium" and _SHELLISH.match(first):
            sev = "high"
        s.add("SC-HOOK-040", sev, "auto_run_task", f.path, line, cmd or json.dumps(t)[:200],
              f"The VS Code task `{label or '?'}` is set to run automatically when this folder is opened (`runOn: folderOpen`): `{clip(cmd, 100)}`. VS Code asks the user to allow automatic tasks once per workspace, and after that it runs on every open. It " + "; ".join(reasons) + ".",
              hook="folderOpen", label=label, command=cmd[:500], **extra)


def _scan_vscode_settings(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    try:
        data = _jsonc(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict) or "task.allowAutomaticTasks" not in data:
        return
    value = data["task.allowAutomaticTasks"]
    lines = _Lines(text)
    n = lines.line_of('"task.allowAutomaticTasks"')
    s.add("SC-HOOK-041", "medium" if value == "on" else "info", "auto_run_task", f.path, n, lines.text_of(n),
          f"`task.allowAutomaticTasks` is `{value}` in the workspace settings: " + ("tasks marked `runOn: folderOpen` run without asking when anyone opens this folder." if value == "on" else "it controls whether folder-open tasks run; this value does not switch the prompt off."), hook="task.allowAutomaticTasks", value=str(value))


# ------------------------------------------------------------------------------------------------ (6) devcontainer
_DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand")
_DEVCONTAINER_WHEN = {
    "initializeCommand": "runs on the HOST machine (not in the container) every time the dev container is built or started",
    "onCreateCommand": "runs once, when the dev container is first created",
    "updateContentCommand": "runs when the dev container is created and whenever its content is updated",
    "postCreateCommand": "runs once after the dev container is created",
    "postStartCommand": "runs every time the dev container starts",
    "postAttachCommand": "runs every time a tool attaches to the dev container",
}


def _scan_devcontainer(s: _Scan, f: RepoFile) -> None:
    text = s.read(f)
    try:
        data = _jsonc(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    lines = _Lines(text)
    for key in _DEVCONTAINER_KEYS:
        if key not in data:
            continue
        m = re.compile(r'"' + key + r'"\s*:').search(text)
        line = lines.line_at(m.start()) if m else 1
        for name, cmd in _command_strings(data[key]):
            if not cmd.strip():
                continue
            sev, reasons = _classify(cmd)
            sev, reasons, extra = s.with_scripts("", cmd, sev, reasons)
            if key == "initializeCommand" and sev == "info":
                sev = "low"
            label = f"{key}.{name}" if name else key
            s.add("SC-HOOK-050", sev, "auto_run_task", f.path, line, f'"{key}": "{cmd}"',
                  f"The dev container `{label}` command `{clip(cmd, 100)}` {_DEVCONTAINER_WHEN[key]}, as soon as someone opens the repository in a dev container / Codespace. It " + "; ".join(reasons) + ".",
                  hook=key, command=cmd[:500], **extra)


# ------------------------------------------------------------------------------------------------ dispatch
def scan_install_hooks(repo: Repository) -> list[ScanFinding]:
    """Findings for code that runs automatically at install, build or open time. Reads text only; never raises on a damaged file; deterministic order."""
    s = _Scan(repo)
    for f in repo.files:
        path = f.path
        base = posixpath.basename(path)
        low = base.lower()
        try:
            if low == "package.json":
                _scan_package_json(s, f)
            elif low == "binding.gyp":
                _scan_binding_gyp(s, f)
            elif low == "setup.py":
                _scan_setup_py(s, f)
            elif low == "setup.cfg":
                _scan_setup_cfg(s, f)
            elif low == "pyproject.toml":
                _scan_pyproject(s, f)
            elif low.endswith(_MS_SUFFIXES):
                _scan_msbuild(s, f)
            elif low in ("makefile", "gnumakefile") or low.endswith(".mk"):
                _scan_makefile(s, f)
            if path.startswith(".git/hooks/") and not low.endswith(".sample"):
                _scan_git_hook(s, f)
            if path == ".vscode/tasks.json" or path.endswith("/.vscode/tasks.json"):
                _scan_vscode_tasks(s, f)
            elif path == ".vscode/settings.json" or path.endswith("/.vscode/settings.json"):
                _scan_vscode_settings(s, f)
            if low == ".devcontainer.json" or (low == "devcontainer.json" and (path.startswith(".devcontainer/") or "/.devcontainer/" in path)):
                _scan_devcontainer(s, f)
        except Exception as e:  # one damaged file must not hide the findings of the others
            s.out.append(ScanFinding("SC-HOOK-098", "info", "install_hook", path, 0, path, f"{path} could not be fully scanned for auto-run code ({type(e).__name__}).", {"error": type(e).__name__}))
    return s.finish()
