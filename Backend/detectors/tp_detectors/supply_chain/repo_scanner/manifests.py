"""Static reading of dependency manifests and lock files: which packages does this repository name, and does any manifest pull one from somewhere other than the official registry?

Text only: nothing in the repository is executed, imported or evaluated. Formats: npm (package.json, package-lock.json / npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml), Python (requirements*.txt, pyproject.toml,
poetry.lock, Pipfile, Pipfile.lock, setup.py, setup.cfg), Go (go.mod, go.sum), Rust (Cargo.toml, Cargo.lock) and .NET (packages.config, *.csproj / *.fsproj / *.vbproj, Directory.Packages.props, Directory.Build.props/targets).

Findings (category ``manifest``, never above ``medium``; they say how a package is sourced, not that it is bad):

    SC-MAN-001  a dependency comes from a git URL, an http(s) tarball or a local path instead of a registry
    SC-MAN-002  a wildcard / `latest` / floating version
    SC-MAN-003  a lock file resolves a package from outside the official registries (or over plain http)
    SC-MAN-004  a `replace` directive (Go) or `[patch]` entry (Cargo) redirects a module to another path
    SC-MAN-005  a manifest that could not be parsed (info: which file and why; a refused XML DOCTYPE/ENTITY is reported here too)
    SC-MAN-006  a package index other than the official one is configured (pip --index-url / --extra-index-url / --find-links, Pipfile [[source]])

`parse_dependencies` never raises: every parser runs behind one guard and a failure becomes an SC-MAN-005 finding.
"""

from __future__ import annotations

import bisect
import configparser
import html
import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from .findings import Dependency, ScanFinding, clip
from .repository import RepoFile, Repository

R_SOURCE, R_WILDCARD, R_RESOLVED, R_REPLACE, R_UNPARSED, R_INDEX = (f"SC-MAN-00{i}" for i in range(1, 7))

_CAP_PER_FILE = 50  # findings of one rule in one file before the rest is summarised (a lock file can name thousands of packages)
_NPM_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$")
_NUGET_EXACT = re.compile(r"^\[?(\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)\]?$")
_CARGO_EXACT = re.compile(r"^=\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$")
_PEP440_PIN = re.compile(r"^===?\s*([A-Za-z0-9][A-Za-z0-9.!+_\-]*)$")
_PEP508 = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?)\s*(?:\[(?P<extras>[^\]]{0,200})\])?\s*"
    r"(?P<spec>\(?\s*[<>=!~][^;@#]{0,300}?)?\s*(?:@\s*(?P<url>[^\s;]{1,2000}))?\s*(?:;\s*(?P<marker>.{0,500}))?$"
)
_VCS_PREFIX = re.compile(r"^(?:git|hg|svn|bzr)\+", re.I)
def _is_git_url(url: str) -> bool:
    low = url.lower().split("#", 1)[0]
    return bool(_VCS_PREFIX.match(url)) or low.startswith(("git://", "git@", "ssh://git@")) or low.rstrip("/").endswith(".git")


_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]{1,15}://")
_NPM_REGISTRY_PREFIXES = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
_PYPI_HOST = re.compile(r"^https://(?:[\w.-]+\.)?(?:pypi\.org|pythonhosted\.org|pypi\.python\.org)(?:[:/]|$)", re.I)
_CARGO_REGISTRY_SOURCES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
_NUGET_ORG = re.compile(r"^https://(?:api|www)\.nuget\.org/", re.I)
_CSPROJ_EXT = (".csproj", ".fsproj", ".vbproj")
_MSBUILD_PROPS = {"directory.packages.props", "directory.build.props", "directory.build.targets"}
_REQ_FILE = re.compile(r"^(?:.+[-_.])?requirements(?:[-_.].+)?\.(?:txt|in)$", re.I)


# a TOML / INI `key =` or `key:` line (quoted or bare); the key is everything before the first quote / blank / `=` / `:` that ends it, like the per-key pattern this replaces
_KEY_LINE = re.compile(r"""^[ \t]*["']?([^\s"'=:]+(?:[ \t]+[^\s"'=:]+)*)["']?[ \t]*[=:]""", re.M)
# an XML attribute that names a package (`Include`, `Update`, `id`), double- or single-quoted
_PKG_ATTR = re.compile(r"""\b(Include|Update|id)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)


def _attr_offsets(text: str, attrs: tuple[str, ...]) -> dict[str, list[int]]:
    """Name -> the offsets of every `Include="name"` / `Update="name"` / `id="name"` in the text, built in ONE pass (a regex compiled and searched per element was 105 s for 589 KB)."""
    want = {a.lower() for a in attrs}
    out: dict[str, list[int]] = {}
    for m in _PKG_ATTR.finditer(text):
        if m.group(1).lower() in want:
            val = m.group(2) if m.group(2) is not None else m.group(3)
            out.setdefault(html.unescape(val) if "&" in val else val, []).append(m.start())
    return out


def _next_offset(offsets: dict[str, list[int]], cursor: dict[str, int], name: str) -> int:
    """The next unused occurrence of `name` in document order (elements are visited in document order), else its first one, else -1."""
    offs = offsets.get(name)
    if not offs:
        return -1
    j = bisect.bisect_left(offs, cursor.get(name, 0))
    p = offs[j] if j < len(offs) else offs[0]
    cursor[name] = p + 1
    return p


class _Unparseable(Exception):
    """A manifest that is not valid for its format; the message says why and is safe to show."""


class _Ctx:
    """One manifest being read: its text, the dependencies and findings it yields, and helpers to find 1-based lines in the text."""

    def __init__(self, index: _RepoIndex, f: RepoFile, text: str) -> None:
        self.index, self.f, self.path, self.text = index, f, f.path, text
        self.dir = posixpath.dirname(f.path)
        self.deps: list[Dependency] = []
        self.findings: list[ScanFinding] = []
        self._nl: list[int] | None = None
        self._keys: dict[str, list[int]] | None = None
        self._lines: list[str] | None = None
        self._rule_counts: dict[str, int] = {}

    def line_at(self, offset: int) -> int:
        if self._nl is None:
            self._nl = [m.start() for m in re.finditer("\n", self.text)]
        return bisect.bisect_left(self._nl, offset) + 1

    def pos(self, needle: str, after: int = 0) -> int:
        """Offset of `needle` at or after `after`, else anywhere, else -1."""
        i = self.text.find(needle, after)
        return i if i >= 0 else self.text.find(needle)

    def line_of(self, needle: str, after: int = 0) -> int:
        i = self.pos(needle, after)
        return self.line_at(i) if i >= 0 else 0

    def key_line(self, key: str, after: int = 0) -> int:
        """Line of a TOML / INI style `key =` (quoted or bare) at or after `after`; falls back to the first occurrence of the text."""
        if self._keys is None:  # ONE pass over the text for every key: a pattern compiled and searched per key was 37 s for a 398 KB pyproject.toml
            self._keys = {}
            for m in _KEY_LINE.finditer(self.text):
                self._keys.setdefault(m.group(1), []).append(m.start())
        offs = self._keys.get(key)
        if offs:
            j = bisect.bisect_left(offs, after)
            return self.line_at(offs[j] if j < len(offs) else offs[0])
        return self.line_of(key, after)

    def line_text(self, line: int) -> str:
        if self._lines is None:  # split once: splitting per call was quadratic (8,000 git dependencies = 5 s)
            self._lines = self.text.splitlines()
        return self._lines[line - 1] if 0 < line <= len(self._lines) else ""

    def dep(self, ecosystem: str, name: str, version: str | None, spec: str, line: int, kind: str = "direct") -> None:
        self.deps.append(Dependency(ecosystem, name, version, spec, self.path, line, kind))

    def find(self, rule: str, severity: str, line: int, snippet: str, explanation: str, **extra: Any) -> None:
        n = self._rule_counts.get(rule, 0) + 1
        self._rule_counts[rule] = n
        if n > _CAP_PER_FILE:
            return
        self.findings.append(ScanFinding(rule, severity, "manifest", self.path, line, clip(snippet), explanation, dict(extra)))

    def flush_caps(self) -> None:
        for rule, n in self._rule_counts.items():
            if n > _CAP_PER_FILE:
                self.findings.append(ScanFinding(rule, "info", "manifest", self.path, 0, f"{n - _CAP_PER_FILE} more", f"{n} findings of rule {rule} in this file; the first {_CAP_PER_FILE} are listed, {n - _CAP_PER_FILE} more were suppressed to keep the report readable.", {"suppressed": n - _CAP_PER_FILE}))


class _RepoIndex:
    """Directory prefixes of the repository, to tell a local-path dependency that stays inside the repository from one that points outside it."""

    def __init__(self, repo: Repository) -> None:
        self.dirs: set[str] = {""}
        for f in repo.files:
            parts = f.path.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                self.dirs.add("/".join(parts[:i]))

    def inside(self, base_dir: str, rel: str) -> bool:
        target = posixpath.normpath(posixpath.join(base_dir, rel.replace("\\", "/")))
        target = "" if target == "." else target
        return not target.startswith("..") and not target.startswith("/") and target in self.dirs


# ------------------------------------------------------------------------------------------------ shared finding helpers
def _local_path(ctx: _Ctx, name: str, rel: str, line: int, snippet: str, fmt: str) -> None:
    inside = not re.match(r"^(?:[A-Za-z]:|[/~\\])", rel) and ctx.index.inside(ctx.dir, rel)
    ctx.find(R_SOURCE, "info" if inside else "low", line, snippet,
             f"`{name}` is taken from the local path `{rel}` ({fmt}), not from a registry; " + ("the path is inside this repository (a workspace / vendored package)." if inside else "the path is outside this repository or cannot be resolved, so what it installs is not part of what was scanned."),
             package=name, source_kind="path", path=rel, inside_repository=inside)


def _remote_source(ctx: _Ctx, name: str, url: str, kind: str, line: int, snippet: str, fmt: str) -> None:
    what = "a git repository" if kind == "git" else "a direct http(s) archive URL"
    ctx.find(R_SOURCE, "medium", line, snippet,
             f"`{name}` is installed from {what} ({clip(url, 120)}, {fmt}) instead of a registry: the content is whatever that address serves at install time and is not covered by registry malware screening or advisories.",
             package=name, source_kind=kind, url=url)


def _wildcard(ctx: _Ctx, name: str, spec: str, line: int, snippet: str) -> None:
    ctx.find(R_WILDCARD, "low", line, snippet,
             f"`{name}` is allowed to resolve to any version (`{spec or '*'}`): the next install can pull a release published after this repository was reviewed.", package=name, spec=spec)


def _outside_registry(ctx: _Ctx, name: str, url: str, line: int, registry: str) -> None:
    insecure = url.lower().startswith("http://")
    ctx.find(R_RESOLVED, "medium", line, f"{name} -> {url}",
             f"The lock file resolves `{name}` from {clip(url, 120)}, " + ("over unencrypted http" if insecure else f"which is not {registry}") + ": installs fetch the package from that address, not from the official registry.",
             package=name, resolved=url[:300], insecure_http=insecure)


# ------------------------------------------------------------------------------------------------ npm
def _npm_source_kind(spec: str) -> str | None:
    s = spec.strip()
    low = s.lower()
    if low.startswith(("workspace:", "npm:", "catalog:")):
        return None
    if low.startswith(("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "ssh://")) or low.endswith(".git") or re.match(r"^[A-Za-z0-9][\w.\-]{0,100}/[\w.\-]{1,100}(?:#[\w./\-]{1,100})?$", s):
        return "git"
    if low.startswith(("http://", "https://")):
        return "url"
    if low.startswith(("file:", "link:", "portal:", "./", "../", "/", "~/")):
        return "path"
    return None


def _npm_spec(ctx: _Ctx, name: str, spec: str, line: int) -> str | None:
    """Findings for one npm requirement; returns the exact version when the spec is one."""
    snippet = f'"{name}": "{spec}"'
    kind = _npm_source_kind(spec)
    if kind == "path":
        rel = re.sub(r"^(?:file|link|portal):", "", spec.strip(), flags=re.I)
        _local_path(ctx, name, rel, line, snippet, "npm")
    elif kind:
        _remote_source(ctx, name, spec.strip(), kind, line, snippet, "npm")
    elif spec.strip().lower() in ("", "*", "x", "latest", ">=0", ">=0.0.0"):
        _wildcard(ctx, name, spec, line, snippet)
    m = _NPM_EXACT.match(spec.strip())
    return m.group(1) if m and not kind else None


def _npm_alias(spec: str) -> tuple[str, str] | None:
    """`npm:eslint@^7.7.0` -> (`eslint`, `^7.7.0`); `npm:@scope/pkg@1.0.0` -> (`@scope/pkg`, `1.0.0`). The key of such a dependency is only a local alias: the package that is installed is the one after `npm:`."""
    s = spec.strip()
    if not s.lower().startswith("npm:"):
        return None
    name, rng = _split_name_version(s[4:])
    return (name, rng) if name else None


def _is_local_npm_spec(spec: str) -> bool:
    """A dependency that is a directory or a workspace package (`link:`, `file:`, `portal:`, `workspace:`): its key is not a registry package name, so it must not be looked up as one."""
    return bool(re.match(r"\s*(?:link|file|portal|workspace):", spec, re.I))


def _parse_package_json(ctx: _Ctx) -> None:
    data = _load_json(ctx)
    if not isinstance(data, dict):
        raise _Unparseable("top level is not a JSON object")
    for section, dkind in (("dependencies", "direct"), ("devDependencies", "dev"), ("optionalDependencies", "direct"), ("peerDependencies", "direct")):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        start = ctx.pos(f'"{section}"')
        cursor = max(start, 0)
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            p = ctx.text.find(f'"{name}"', cursor)
            if p >= 0:
                cursor = p + len(name) + 2
            line = ctx.line_at(p) if p >= 0 else ctx.line_of(f'"{name}"')
            version = _npm_spec(ctx, name, spec, line)
            if _is_local_npm_spec(spec):
                continue  # reported as a local source above; not a registry package
            alias = _npm_alias(spec)
            if alias:  # `"eslint-v7": "npm:eslint@^7.7.0"`: the dependency is `eslint`, the key is an alias
                m = _NPM_EXACT.match(alias[1].strip())
                ctx.dep("npm", alias[0], m.group(1) if m else None, spec, line, dkind)
                continue
            ctx.dep("npm", name, version, spec, line, dkind)


_LOCK_KEY = re.compile(r'^[ \t]*"((?:[^"\\\n]|\\.){1,500})"[ \t]*:[ \t]*\{', re.M)


def _parse_package_lock(ctx: _Ctx) -> None:
    data = _load_json(ctx)
    if not isinstance(data, dict):
        raise _Unparseable("top level is not a JSON object")
    offsets: dict[str, list[int]] = {}
    for m in _LOCK_KEY.finditer(ctx.text):
        offsets.setdefault(m.group(1), []).append(m.start())

    def emit(name: str, entry: dict[str, Any], line: int) -> None:
        version = entry.get("version")
        resolved = entry.get("resolved")
        if not isinstance(version, str):
            return
        alias = _npm_alias(version)
        if alias:  # lockfile v1 writes an aliased package as `"version": "npm:real@1.2.3"`
            name, version = alias
        elif _is_local_npm_spec(version):
            return
        ctx.dep("npm", name, version if _NPM_EXACT.match(version) else None, version, line, "dev" if entry.get("dev") else "locked")
        if isinstance(resolved, str) and resolved and not resolved.startswith(_NPM_REGISTRY_PREFIXES) and not entry.get("link"):
            _outside_registry(ctx, name, resolved, line, "registry.npmjs.org / registry.yarnpkg.com")

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for key, entry in packages.items():
            if not key or not isinstance(entry, dict) or entry.get("link"):
                continue
            name = entry.get("name") if isinstance(entry.get("name"), str) else key.rsplit("node_modules/", 1)[-1]
            offs = offsets.get(key)
            emit(name, entry, ctx.line_at(offs[0]) if offs else 0)
        return
    deps = data.get("dependencies")
    if isinstance(deps, dict):  # lockfileVersion 1: nested, in file order, so the n-th `"name": {` is the n-th entry of that name
        used: dict[str, int] = {}

        def walk(d: dict[str, Any], depth: int) -> None:
            if depth > 60:
                raise _Unparseable("dependency tree nested deeper than 60 levels")
            for name, entry in d.items():
                if not isinstance(entry, dict):
                    continue
                offs = offsets.get(name, [])
                i = used.get(name, 0)
                used[name] = i + 1
                emit(name, entry, ctx.line_at(offs[i]) if i < len(offs) else 0)
                if isinstance(entry.get("dependencies"), dict):
                    walk(entry["dependencies"], depth + 1)

        walk(deps, 0)
        return
    if "lockfileVersion" not in data:
        raise _Unparseable("no `packages` or `dependencies` map and no lockfileVersion")


def _split_name_version(spec: str) -> tuple[str, str]:
    """`@scope/name@^1.0.0` -> (`@scope/name`, `^1.0.0`)."""
    i = spec.find("@", 1)
    return (spec[:i], spec[i + 1:]) if i > 0 else (spec, "")


def _parse_yarn_lock(ctx: _Ctx) -> None:
    header_line = 0
    names: list[str] = []
    specs: list[str] = []
    version: str | None = None
    resolved: str | None = None

    def flush() -> None:
        nonlocal names, specs, version, resolved
        if names and version is not None:
            name = names[0]
            rng = _split_name_version(specs[0])[1] if specs else ""
            alias = _npm_alias(rng)
            if alias:  # `"eslint-v7@npm:eslint@^7.7.0":` is a local alias of `eslint`
                name = alias[0]
            elif _is_local_npm_spec(rng):  # `"pkg@link:./scripts/x":` is a directory, not a registry package
                names, specs, version, resolved = [], [], None, None
                return
            ctx.dep("npm", name, version if _NPM_EXACT.match(version) else None, ", ".join(specs)[:300], header_line, "locked")
            if resolved and not resolved.startswith(_NPM_REGISTRY_PREFIXES):
                _outside_registry(ctx, name, resolved, header_line, "registry.npmjs.org / registry.yarnpkg.com")
        names, specs, version, resolved = [], [], None, None

    seen_block = False
    for n, raw in enumerate(ctx.text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            flush()
            if raw.rstrip().endswith(":") and not raw.startswith("__metadata"):
                seen_block = True
                header_line = n
                parts = [p.strip().strip('"') for p in raw.rstrip()[:-1].split(",")]
                specs = [p for p in parts if p]
                names = [_split_name_version(p)[0] for p in specs[:1]]
            continue
        s = raw.strip()
        if names:
            m = re.match(r'^version:?\s+"?([^"\s]+)"?$', s)
            if m:
                version = m.group(1)
                continue
            m = re.match(r'^resolved:?\s+"?([^"\s]+)"?$', s)
            if m:
                resolved = m.group(1).split("#", 1)[0]
    flush()
    if not seen_block and ctx.text.strip() and "# yarn lockfile" not in ctx.text and "__metadata" not in ctx.text:
        raise _Unparseable("no package blocks found")


def _pnpm_key(key: str) -> tuple[str, str] | None:
    k = key.strip().strip("'\"").lstrip("/")
    k = re.sub(r"\(.*$", "", k)  # peer-dependency suffix of lockfile v6+
    if not k:
        return None
    i = k.rfind("@")
    if i > 0:
        return k[:i], k[i + 1:]
    j = k.rfind("/")  # lockfile v5: name/version
    if j > 0:
        return k[:j], k[j + 1:]
    return None


def _parse_pnpm_lock(ctx: _Ctx) -> None:
    section = ""
    current: tuple[str, str, int] | None = None
    found = False
    for n, raw in enumerate(ctx.text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            section = raw.split(":", 1)[0].strip()
            current = None
            continue
        if section != "packages":
            continue
        if indent == 2 and raw.rstrip().endswith(":"):
            nv = _pnpm_key(raw.rstrip()[:-1])
            current = (nv[0], nv[1], n) if nv else None
            if nv:
                found = True
                ctx.dep("npm", nv[0], nv[1] if _NPM_EXACT.match(nv[1]) else None, nv[1], n, "locked")
            continue
        if current and indent >= 4:
            m = re.search(r"tarball:\s*([^\s,}]+)", raw)
            if m and not m.group(1).startswith(_NPM_REGISTRY_PREFIXES):
                _outside_registry(ctx, current[0], m.group(1), n, "registry.npmjs.org")
            elif current and re.search(r"\b(?:repo|type):\s*(?:git|https?://\S+\.git)", raw) and "commit:" in raw:
                _outside_registry(ctx, current[0], "git repository", n, "registry.npmjs.org")
    if not found and re.search(r"^packages:\s*$", ctx.text, re.M):
        raise _Unparseable("`packages:` section has no readable entries")


# ------------------------------------------------------------------------------------------------ Python
def _parse_req(text: str) -> tuple[str, str, str, str, str] | None:
    """(name, extras, specifier, url, marker) of a PEP 508 requirement, or None when the text is not one."""
    if len(text) > 3000:
        return None
    m = _PEP508.match(text)
    if not m:
        return None
    spec = (m.group("spec") or "").strip().strip("()").replace(" ", "")
    return m.group("name"), (m.group("extras") or "").replace(" ", ""), spec, m.group("url") or "", (m.group("marker") or "").strip()


def _pinned(spec: str) -> str | None:
    m = _PEP440_PIN.match(spec)
    return m.group(1) if m and "*" not in spec and "," not in spec else None


def _py_requirement(ctx: _Ctx, raw: str, line: int, kind: str = "direct") -> None:
    parsed = _parse_req(raw.strip())
    if not parsed:
        return
    name, extras, spec, url, marker = parsed
    full = (f"[{extras}]" if extras else "") + (url or spec) + (f"; {marker}" if marker else "")
    if url:
        if _is_git_url(url):
            _remote_source(ctx, name, url, "git", line, raw, "PEP 508 direct reference")
        elif url.lower().startswith(("http://", "https://")):
            _remote_source(ctx, name, url, "url", line, raw, "PEP 508 direct reference")
        elif url.lower().startswith("file:"):
            _local_path(ctx, name, url[5:].lstrip("/") if not url.startswith("file:///") else url[7:], line, raw, "PEP 508 direct reference")
        ctx.dep("PyPI", name, None, full, line, kind)
        return
    ctx.dep("PyPI", name, _pinned(spec), full, line, kind)


def _index_option(ctx: _Ctx, opt: str, url: str, line: int, raw: str) -> None:
    if _PYPI_HOST.match(url):
        return
    sev = "medium" if opt in ("--extra-index-url", "--find-links", "-f") else "low"
    ctx.find(R_INDEX, sev, line, raw,
             f"`{opt}` points package resolution at {clip(url, 100)}, not the official PyPI: " + ("with an extra index pip picks the highest version found on ANY index, which is how dependency-confusion attacks work." if opt == "--extra-index-url" else "packages are fetched from that address."),
             option=opt, url=url[:300])


def _parse_requirements_txt(ctx: _Ctx) -> None:
    logical: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(ctx.text.splitlines(), 1):
        if not buf:
            start = n
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        logical.append((start, buf))
        buf = ""
    if buf:
        logical.append((start, buf))
    for n, raw in logical:
        line = re.sub(r"(?:^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        opt_split = re.split(r"\s+--(?:hash|no-binary|only-binary|global-option|install-option|config-settings)\b", line, maxsplit=1)[0].strip()
        low = opt_split.lower()
        if low.startswith(("-r ", "-r=", "--requirement", "-c ", "--constraint")):
            continue
        m = re.match(r"^(--index-url|--extra-index-url|--find-links|-i|-f)[=\s]\s*(\S+)", opt_split)
        if m:
            _index_option(ctx, m.group(1), m.group(2), n, raw)
            continue
        if opt_split.startswith("-") and not low.startswith(("-e ", "-e=", "--editable")):
            continue
        editable = low.startswith(("-e ", "-e=", "--editable"))
        target = re.sub(r"^(?:-e|--editable)[=\s]\s*", "", opt_split).strip() if editable else opt_split
        if _VCS_PREFIX.match(target) or _URL_SCHEME.match(target):
            egg = re.search(r"[#&]egg=([A-Za-z0-9._\-]+)", target)
            name = egg.group(1) if egg else (re.sub(r"\.git$", "", target.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]) or target[:60])
            url = target
            if target.lower().startswith("file:"):
                _local_path(ctx, name, target[5:], n, raw, "requirements.txt")
            else:
                _remote_source(ctx, name, url, "git" if _is_git_url(target) else "url", n, raw, "requirements.txt")
            ctx.dep("PyPI", name, None, url[:300], n, "direct")
            continue
        if target.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\/]", target) or (editable and not _parse_req(target)):
            path = re.sub(r"\[[^\]]*\]$", "", target.split("#", 1)[0].strip())
            name = path.rstrip("/\\").rsplit("/", 1)[-1] or path
            _local_path(ctx, name, path, n, raw, "requirements.txt -e" if editable else "requirements.txt")
            ctx.dep("PyPI", name, None, path[:300], n, "direct")
            continue
        _py_requirement(ctx, target, n)


def _parse_toml(ctx: _Ctx) -> dict[str, Any]:
    try:
        data = tomllib.loads(ctx.text)
    except tomllib.TOMLDecodeError as e:
        raise _Unparseable(f"not valid TOML ({e})") from None
    except (ValueError, RecursionError) as e:
        raise _Unparseable(f"not valid TOML ({type(e).__name__})") from None
    return data


def _load_json(ctx: _Ctx) -> Any:
    try:
        return json.loads(ctx.text)
    except json.JSONDecodeError as e:
        raise _Unparseable(f"not valid JSON (line {e.lineno}, column {e.colno}: {e.msg})") from None
    except RecursionError:
        raise _Unparseable("JSON nested too deeply") from None


def _requirement_list(ctx: _Ctx, items: Any, after: int, kind: str, what: str) -> None:
    if items is None:
        return
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise _Unparseable(f"{what} is not a list of requirement strings")
    cursor = max(after, 0)
    for item in items:
        i = ctx.text.find(item, cursor)
        if i >= 0:
            cursor = i + 1
            line = ctx.line_at(i)
        else:
            line = ctx.line_of(item)
        _py_requirement(ctx, item, line, kind)


_DEV_EXTRAS = {"dev", "test", "tests", "testing", "lint", "docs", "doc", "typing", "types", "format", "style", "ci", "coverage", "tox", "nox"}


def _poetry_table(ctx: _Ctx, table: Any, after: int, kind: str, what: str) -> None:
    if table is None:
        return
    if not isinstance(table, dict):
        raise _Unparseable(f"{what} is not a table")
    for name, val in table.items():
        if name.lower() == "python":
            continue
        line = ctx.key_line(name, after)
        for v in (val if isinstance(val, list) else [val]):
            if isinstance(v, str):
                spec, extra = v, {}
            elif isinstance(v, dict):
                spec = v.get("version") if isinstance(v.get("version"), str) else ""
                extra = v
            else:
                continue
            if "git" in extra and isinstance(extra["git"], str):
                _remote_source(ctx, name, extra["git"], "git", line, ctx.line_text(line), "pyproject.toml / Pipfile")
                spec = spec or extra["git"]
            elif isinstance(extra.get("url"), str):
                _remote_source(ctx, name, extra["url"], "url", line, ctx.line_text(line), "pyproject.toml / Pipfile")
                spec = spec or extra["url"]
            elif isinstance(extra.get("path"), str):
                _local_path(ctx, name, extra["path"], line, ctx.line_text(line), "pyproject.toml / Pipfile")
                spec = spec or extra["path"]
            elif isinstance(extra.get("file"), str):
                _local_path(ctx, name, extra["file"], line, ctx.line_text(line), "Pipfile")
                spec = spec or extra["file"]
            elif spec.strip() in ("*", "", "latest"):
                _wildcard(ctx, name, spec, line, f'{name} = "{spec}"')
            exact = None
            m = re.match(r"^(?:==\s*)?(\d+(?:\.\d+)*(?:[.\-+]?[A-Za-z0-9]+)*)$", spec.strip())
            if m and "*" not in spec:
                exact = m.group(1)
            ctx.dep("PyPI", name, exact, spec, line, kind)


def _parse_pyproject(ctx: _Ctx) -> None:
    data = _parse_toml(ctx)
    project = data.get("project")
    if isinstance(project, dict):
        at = ctx.pos("[project]")
        _requirement_list(ctx, project.get("dependencies"), at, "direct", "project.dependencies")
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            oat = ctx.pos("[project.optional-dependencies]")
            for extra, items in opt.items():
                _requirement_list(ctx, items, oat, "dev" if str(extra).lower() in _DEV_EXTRAS else "direct", f"project.optional-dependencies.{extra}")
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        gat = ctx.pos("[dependency-groups]")
        for gname, items in groups.items():
            if isinstance(items, list):
                _requirement_list(ctx, [i for i in items if isinstance(i, str)], gat, "dev", f"dependency-groups.{gname}")
    build = data.get("build-system")
    if isinstance(build, dict) and build.get("requires") is not None:
        _requirement_list(ctx, build.get("requires"), ctx.pos("[build-system]"), "direct", "build-system.requires")
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        _poetry_table(ctx, poetry.get("dependencies"), ctx.pos("[tool.poetry.dependencies]"), "direct", "tool.poetry.dependencies")
        _poetry_table(ctx, poetry.get("dev-dependencies"), ctx.pos("[tool.poetry.dev-dependencies]"), "dev", "tool.poetry.dev-dependencies")
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for gname, g in groups.items():
                if isinstance(g, dict):
                    _poetry_table(ctx, g.get("dependencies"), ctx.pos(f"[tool.poetry.group.{gname}.dependencies]"), "dev", f"tool.poetry.group.{gname}.dependencies")


def _parse_poetry_lock(ctx: _Ctx) -> None:
    data = _parse_toml(ctx)
    pkgs = data.get("package")
    if pkgs is None:
        return
    if not isinstance(pkgs, list):
        raise _Unparseable("`package` is not an array of tables")
    lines: dict[str, list[int]] = {}
    for m in re.finditer(r'^name\s*=\s*"([^"\n]{1,200})"', ctx.text, re.M):
        lines.setdefault(m.group(1), []).append(ctx.line_at(m.start()))
    used: dict[str, int] = {}
    for p in pkgs:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            continue
        name = p["name"]
        i = used.get(name, 0)
        used[name] = i + 1
        line = lines.get(name, [0] * (i + 1))[i] if i < len(lines.get(name, [])) else 0
        version = p.get("version") if isinstance(p.get("version"), str) else None
        ctx.dep("PyPI", name, version, version or "", line, "dev" if p.get("category") == "dev" else "locked")
        src = p.get("source")
        if isinstance(src, dict):
            stype, url = src.get("type"), str(src.get("url", ""))
            if stype in ("git", "url", "directory", "file") or (stype == "legacy" and not _PYPI_HOST.match(url)):
                _outside_registry(ctx, name, f"{stype}: {url}", line, "PyPI")


def _parse_pipfile(ctx: _Ctx) -> None:
    data = _parse_toml(ctx)
    _poetry_table(ctx, data.get("packages"), ctx.pos("[packages]"), "direct", "packages")
    _poetry_table(ctx, data.get("dev-packages"), ctx.pos("[dev-packages]"), "dev", "dev-packages")
    sources = data.get("source")
    if isinstance(sources, list):
        for s in sources:
            if isinstance(s, dict) and isinstance(s.get("url"), str) and not _PYPI_HOST.match(s["url"]):
                ctx.find(R_INDEX, "medium", ctx.line_of(s["url"]), f"[[source]] url = {s['url']}", f"The Pipfile resolves packages from {clip(s['url'], 100)}, not the official PyPI.", url=s["url"][:300])


def _parse_pipfile_lock(ctx: _Ctx) -> None:
    data = _load_json(ctx)
    if not isinstance(data, dict):
        raise _Unparseable("top level is not a JSON object")
    for section, kind in (("default", "locked"), ("develop", "dev")):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        cursor = max(ctx.pos(f'"{section}"'), 0)
        for name, e in entries.items():
            if not isinstance(e, dict):
                continue
            p = ctx.text.find(f'"{name}"', cursor)
            if p >= 0:
                cursor = p + 1
            line = ctx.line_at(p) if p >= 0 else 0
            ver = e.get("version")
            ctx.dep("PyPI", name, ver[2:] if isinstance(ver, str) and ver.startswith("==") else None, ver if isinstance(ver, str) else "", line, kind)
            for key in ("git", "file", "path", "url"):
                if isinstance(e.get(key), str):
                    _outside_registry(ctx, name, f"{key}: {e[key]}", line, "PyPI")


def _parse_setup_py(ctx: _Ctx) -> None:
    for kw, kind in (("install_requires", "direct"), ("setup_requires", "direct"), ("tests_require", "dev")):
        for m in re.finditer(r"\b" + kw + r"\s*=\s*\[", ctx.text):
            for k, tok in enumerate(re.finditer(r"""(['"])([^'"\n]{1,300})\1|\]""", ctx.text[m.end():m.end() + 20000])):
                if tok.group(0) == "]" or k > 2000:
                    break
                _py_requirement(ctx, tok.group(2), ctx.line_at(m.end() + tok.start()), kind)


def _parse_setup_cfg(ctx: _Ctx) -> None:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read_string(ctx.text)
    except configparser.Error as e:
        raise _Unparseable(f"not valid INI ({type(e).__name__})") from None
    if not cp.has_section("options"):
        return
    for kw, kind in (("install_requires", "direct"), ("setup_requires", "direct"), ("tests_require", "dev")):
        value = cp.get("options", kw, fallback="")
        after = ctx.pos(kw)
        for item in value.splitlines():
            item = item.strip()
            if not item or item.startswith("#"):
                continue
            _py_requirement(ctx, item, ctx.line_of(item, max(after, 0)), kind)


# ------------------------------------------------------------------------------------------------ Go
def _parse_go_mod(ctx: _Ctx) -> None:
    block = ""
    for n, raw in enumerate(ctx.text.splitlines(), 1):
        comment = raw.split("//", 1)[1].strip() if "//" in raw else ""
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = ""
                continue
            directive, body = block, line
        else:
            m = re.match(r"^(\w+)\s*\($", line)
            if m:
                block = m.group(1)
                continue
            m = re.match(r"^(\w+)\s+(.+)$", line)
            if not m:
                continue
            directive, body = m.group(1), m.group(2)
        if directive == "require":
            parts = body.split()
            if len(parts) >= 2:
                ctx.dep("Go", parts[0], parts[1], parts[1], n, "locked" if "indirect" in comment else "direct")
        elif directive == "replace":
            sides = body.split("=>")
            if len(sides) == 2 and sides[0].split() and sides[1].split():
                old, new = sides[0].split()[0], sides[1].split()
                target = new[0]
                local = target.startswith(("./", "../", "/")) or re.match(r"^[A-Za-z]:[\/]", target) is not None
                if local:
                    inside = not target.startswith("/") and ctx.index.inside(ctx.dir, target)
                    ctx.find(R_REPLACE, "low" if inside else "medium", n, raw, f"`replace {old} => {target}` swaps the module `{old}` for a directory on disk: builds use whatever is in that path, not the module published under that name" + (" (the path is inside this repository)." if inside else "."), module=old, target=target, local_path=True)
                else:
                    ctx.find(R_REPLACE, "low", n, raw, f"`replace {old} => {' '.join(new)}` swaps the module `{old}` for `{target}`: builds use that module instead of the one named in `require`.", module=old, target=target, local_path=False)


def _parse_go_sum(ctx: _Ctx) -> None:
    seen: set[tuple[str, str]] = set()
    for n, raw in enumerate(ctx.text.splitlines(), 1):
        parts = raw.split()
        if len(parts) != 3 or not parts[2].startswith("h1:"):
            if raw.strip():
                raise _Unparseable(f"line {n} is not `module version hash`")
            continue
        version = parts[1].removesuffix("/go.mod")
        if (parts[0], version) not in seen:
            seen.add((parts[0], version))
            ctx.dep("Go", parts[0], version, version, n, "locked")


# ------------------------------------------------------------------------------------------------ Rust
def _cargo_dep_table(ctx: _Ctx, table: Any, after: int, kind: str, what: str) -> None:
    if not isinstance(table, dict):
        raise _Unparseable(f"{what} is not a table")
    for key, val in table.items():
        line = ctx.key_line(key, after)
        name, spec, extra = key, "", {}
        if isinstance(val, str):
            spec = val
        elif isinstance(val, dict):
            extra = val
            if isinstance(val.get("package"), str):
                name = val["package"]
            spec = val["version"] if isinstance(val.get("version"), str) else ("workspace" if val.get("workspace") else "")
        else:
            continue
        snippet = ctx.line_text(line) or key
        if isinstance(extra.get("git"), str):
            _remote_source(ctx, name, extra["git"], "git", line, snippet, "Cargo.toml")
            spec = spec or extra["git"]
        elif isinstance(extra.get("path"), str):
            _local_path(ctx, name, extra["path"], line, snippet, "Cargo.toml")
            spec = spec or extra["path"]
        elif spec.strip() == "*":
            _wildcard(ctx, name, spec, line, snippet)
        m = _CARGO_EXACT.match(spec.strip())
        ctx.dep("crates.io", name, m.group(1) if m else None, spec, line, kind)


def _parse_cargo_toml(ctx: _Ctx) -> None:
    data = _parse_toml(ctx)

    def tables(d: dict[str, Any], prefix: str) -> None:
        for sect, kind in (("dependencies", "direct"), ("build-dependencies", "direct"), ("dev-dependencies", "dev")):
            if sect in d:
                _cargo_dep_table(ctx, d[sect], max(ctx.pos(f"[{prefix}{sect}]"), 0), kind, prefix + sect)

    tables(data, "")
    ws = data.get("workspace")
    if isinstance(ws, dict) and "dependencies" in ws:
        _cargo_dep_table(ctx, ws["dependencies"], max(ctx.pos("[workspace.dependencies]"), 0), "direct", "workspace.dependencies")
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, d in target.items():
            if isinstance(d, dict):
                tables(d, f"target.'{cfg}'.")
    patch = data.get("patch")
    if isinstance(patch, dict):
        for registry, entries in patch.items():
            if not isinstance(entries, dict):
                continue
            after = max(ctx.pos(f"[patch.{registry}]"), 0)
            for key, val in entries.items():
                if isinstance(val, dict) and (isinstance(val.get("path"), str) or isinstance(val.get("git"), str)):
                    target_s = val.get("path") or val.get("git")
                    local = isinstance(val.get("path"), str)
                    inside = local and ctx.index.inside(ctx.dir, val["path"])
                    ctx.find(R_REPLACE, "low" if inside or not local else "medium", ctx.key_line(key, after), ctx.line_text(ctx.key_line(key, after)),
                             f"`[patch.{registry}]` redirects the crate `{key}` to " + ("a directory " + ("inside this repository" if inside else "outside what was scanned") if local else "a git repository") + f" (`{target_s}`): every crate in the build that depends on `{key}` gets that code instead of the registry release.",
                             module=key, target=target_s, local_path=local, inside_repository=bool(inside))


def _parse_cargo_lock(ctx: _Ctx) -> None:
    data = _parse_toml(ctx)
    pkgs = data.get("package")
    if pkgs is None:
        return
    if not isinstance(pkgs, list):
        raise _Unparseable("`package` is not an array of tables")
    lines: dict[str, list[int]] = {}
    for m in re.finditer(r'^name\s*=\s*"([^"\n]{1,200})"', ctx.text, re.M):
        lines.setdefault(m.group(1), []).append(ctx.line_at(m.start()))
    used: dict[str, int] = {}
    for p in pkgs:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            continue
        name = p["name"]
        i = used.get(name, 0)
        used[name] = i + 1
        line = lines[name][i] if i < len(lines.get(name, [])) else 0
        version = p.get("version") if isinstance(p.get("version"), str) else None
        ctx.dep("crates.io", name, version, version or "", line, "locked")
        src = p.get("source")
        if isinstance(src, str) and not src.startswith(_CARGO_REGISTRY_SOURCES):
            _outside_registry(ctx, name, src, line, "crates.io")


# ------------------------------------------------------------------------------------------------ .NET
def _xml_root(f: RepoFile, ctx: _Ctx) -> ET.Element:
    data = f.read()
    if b"\x00" in data[:4096]:
        raise _Unparseable("not UTF-8 text (NUL bytes / UTF-16); not parsed")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", ctx.text, re.I):
        raise _Unparseable("contains a DOCTYPE/ENTITY declaration; refused to parse (entity-expansion risk)")
    try:
        return ET.fromstring(data)
    except ET.ParseError as e:
        raise _Unparseable(f"not valid XML ({e})") from None
    except RecursionError:
        raise _Unparseable("XML nested too deeply") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _nuget_version(ctx: _Ctx, name: str, version: str, line: int, snippet: str) -> str | None:
    v = version.strip()
    if "*" in v:
        _wildcard(ctx, name, v, line, snippet)
        return None
    m = _NUGET_EXACT.match(v)
    return m.group(1) if m else None


def _parse_packages_config(ctx: _Ctx, f: RepoFile) -> None:
    root = _xml_root(f, ctx)
    offsets = _attr_offsets(ctx.text, ("id",))
    cursor: dict[str, int] = {}
    for el in root.iter():
        if _local(el.tag) != "package" or "id" not in el.attrib:
            continue
        name, version = el.attrib["id"], el.attrib.get("version", "")
        p = _next_offset(offsets, cursor, name)
        line = ctx.line_at(p) if p >= 0 else 0
        ctx.dep("NuGet", name, _nuget_version(ctx, name, version, line, f'<package id="{name}" version="{version}"/>'), version, line, "dev" if el.attrib.get("developmentDependency", "").lower() == "true" else "direct")


def _parse_msbuild_project(ctx: _Ctx, f: RepoFile) -> None:
    root = _xml_root(f, ctx)
    offsets = _attr_offsets(ctx.text, ("Include", "Update"))
    cursor: dict[str, int] = {}
    for el in root.iter():
        tag = _local(el.tag)
        if tag not in ("PackageReference", "PackageVersion", "GlobalPackageReference"):
            continue
        name = el.attrib.get("Include") or el.attrib.get("Update")
        if not name:
            continue
        version = el.attrib.get("Version") or el.attrib.get("VersionOverride")
        if version is None:
            for child in el:
                if _local(child.tag) == "Version" and child.text:
                    version = child.text
        p = _next_offset(offsets, cursor, name)
        line = ctx.line_at(p) if p >= 0 else 0
        priv = el.attrib.get("PrivateAssets", "").lower() == "all" or tag == "GlobalPackageReference"
        ver = _nuget_version(ctx, name, version, line, f'{tag} Include="{name}" Version="{version}"') if version else None
        ctx.dep("NuGet", name, ver, version or "", line, "dev" if priv and not version else "direct")


# ------------------------------------------------------------------------------------------------ dispatch
def _parser_for(path: str) -> Callable[..., None] | None:
    base = posixpath.basename(path)
    low = base.lower()
    simple: dict[str, Callable[..., None]] = {
        "package.json": _parse_package_json, "package-lock.json": _parse_package_lock, "npm-shrinkwrap.json": _parse_package_lock,
        "yarn.lock": _parse_yarn_lock, "pnpm-lock.yaml": _parse_pnpm_lock, "pyproject.toml": _parse_pyproject, "poetry.lock": _parse_poetry_lock,
        "pipfile": _parse_pipfile, "pipfile.lock": _parse_pipfile_lock, "setup.py": _parse_setup_py, "setup.cfg": _parse_setup_cfg,
        "go.mod": _parse_go_mod, "go.sum": _parse_go_sum, "cargo.toml": _parse_cargo_toml, "cargo.lock": _parse_cargo_lock,
        "packages.config": _parse_packages_config,
    }
    if low in simple:
        return simple[low]
    if low.endswith(_CSPROJ_EXT) or low in _MSBUILD_PROPS:
        return _parse_msbuild_project
    if _REQ_FILE.match(base) or (low.endswith((".txt", ".in")) and "/requirements/" in "/" + path.lower()):
        return _parse_requirements_txt
    return None


_XML_PARSERS = (_parse_packages_config, _parse_msbuild_project)


def parse_dependencies(repo: Repository) -> tuple[list[Dependency], list[ScanFinding]]:
    """Every dependency named by a manifest or lock file in the repository, plus the manifest findings. Never raises; deterministic order."""
    index = _RepoIndex(repo)
    deps: list[Dependency] = []
    findings: list[ScanFinding] = []
    for f in repo.files:
        if "node_modules" in f.path.split("/")[:-1]:
            continue  # an installed package's own package.json is read for its install scripts only; its dependencies are not this repository's manifest
        parser = _parser_for(f.path)
        if parser is None:
            continue
        try:
            ctx = _Ctx(index, f, f.text())
        except Exception as e:  # unreadable archive member
            findings.append(ScanFinding(R_UNPARSED, "info", "manifest", f.path, 0, f.path, f"{f.path} could not be read ({type(e).__name__}); its dependencies are not listed.", {}))
            continue
        try:
            if parser in _XML_PARSERS:
                parser(ctx, f)
            else:
                parser(ctx)
        except _Unparseable as e:
            reason = str(e)
            cut = " The file is larger than the read limit and was cut, which is the likely cause." if f.truncated else ""
            ctx.findings.append(ScanFinding(R_UNPARSED, "info", "manifest", f.path, 0, clip(ctx.text[:80]), f"{posixpath.basename(f.path)} could not be parsed: {reason}. Its dependencies are not listed.{cut}", {"reason": reason, "truncated": f.truncated}))
        except Exception as e:  # a parser bug must never take the scan down
            ctx.findings.append(ScanFinding(R_UNPARSED, "info", "manifest", f.path, 0, clip(ctx.text[:80]), f"{posixpath.basename(f.path)} could not be parsed ({type(e).__name__}). Its dependencies are not listed.", {"reason": type(e).__name__, "truncated": f.truncated}))
        ctx.flush_caps()
        deps.extend(ctx.deps)
        findings.extend(ctx.findings)
    deps.sort(key=lambda d: (d.file, d.line, d.ecosystem, d.name, d.version or "", d.kind))
    findings.sort(key=lambda x: (x.file, x.line, x.rule_id, x.snippet))
    return deps, findings
