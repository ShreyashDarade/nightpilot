"""A read-only view of a repository (a local checkout or an archive) that NEVER executes anything it contains and never writes it to disk.

* a directory is walked without following symlinks; every real path is checked to stay inside the root, so a link cannot lead the scan out of the checkout;
* a zip / tar / tar.gz archive is read in memory, member by member: nothing is extracted, so there is no extraction path to traverse. Member names are validated anyway (absolute
  paths, drive letters, `..`, NUL bytes and backslash tricks are refused and reported), link / device / FIFO members are refused, and the caps below stop zip bombs;
* every cap is enforced and every refusal is REPORTED in `Repository.skipped` (the scanner turns them into findings): a file that was not read is never silently treated as clean.

The scanner modules only call `RepoFile.read()` / `RepoFile.text()`, which return at most `limits.max_file_bytes` bytes.
"""

from __future__ import annotations

import io
import os
import posixpath
import stat
import tarfile
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path


class RepositoryError(Exception):
    """The input cannot be opened as a repository (missing, unknown format, over a hard limit). The message is safe to show."""


@dataclass(frozen=True)
class Limits:
    max_archive_bytes: int = 256 * 1024 * 1024        # the archive file itself
    max_files: int = 50_000                            # entries considered (more are refused, reported)
    max_file_bytes: int = 2 * 1024 * 1024              # bytes read from one file for scanning (a larger file is read up to this and flagged truncated)
    max_total_bytes: int = 1024 * 1024 * 1024          # declared uncompressed size of all archive members
    max_ratio: int = 200                               # declared uncompressed / compressed size of one member (zip bomb guard)
    max_loaded_bytes: int = 192 * 1024 * 1024          # bytes held in memory for tar members (tar has no random access); beyond it members are listed, not read
    max_path_len: int = 400
    max_depth: int = 40


@dataclass(frozen=True)
class Skipped:
    path: str
    reason: str   # unsafe_path | link | special | too_many_files | total_size | ratio | not_read_budget | unreadable | secret_dir


@dataclass
class RepoFile:
    path: str                      # posix, relative to the repository root, no leading ./
    size: int                      # declared (archive) or on-disk size
    _reader: Callable[[int], bytes] = field(repr=False, default=lambda n: b"")
    truncated: bool = False        # size > max_file_bytes: read() returns only the first max_file_bytes

    def read(self, cap: int | None = None) -> bytes:
        return self._reader(cap if cap is not None else self.size)

    def text(self, cap: int | None = None) -> str:
        return self.read(cap).decode("utf-8", errors="replace")


@dataclass
class Repository:
    source: str
    kind: str                      # directory | zip | tar
    files: list[RepoFile] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)

    def by_name(self, *names: str) -> Iterator[RepoFile]:
        want = {n.lower() for n in names}
        for f in self.files:
            if posixpath.basename(f.path).lower() in want:
                yield f

    def matching(self, predicate: Callable[[str], bool]) -> Iterator[RepoFile]:
        for f in self.files:
            if predicate(f.path):
                yield f


# directories whose content is never scanned (build output, vendored trees and VCS internals): scanned separately where they matter (.git/hooks)
_SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".tox", ".venv", "venv", ".mypy_cache", ".pytest_cache", "dist-info", ".idea"}
_KEEP_UNDER_GIT = (".git/hooks/", ".git/config")


def _clean_member(name: str, limits: Limits) -> str | None:
    """The safe relative posix path of an archive member, or None when the name is unsafe."""
    if not name or "\x00" in name or "\\" in name or name.startswith(("/", "~")):
        return None
    if len(name) > limits.max_path_len or (len(name) >= 2 and name[1] == ":"):
        return None
    norm = posixpath.normpath(name)
    parts = norm.split("/")
    if norm.startswith("/") or ".." in parts or len(parts) > limits.max_depth:
        return None
    return "" if norm == "." else norm


def _skippable(rel: str) -> bool:
    parts = rel.split("/")
    if rel.startswith(_KEEP_UNDER_GIT):
        return False
    return any(p in _SKIP_DIRS for p in parts[:-1]) or parts[0] in _SKIP_DIRS and not rel.startswith(_KEEP_UNDER_GIT)


def _strip_top(entries: list[str]) -> str:
    """The single top-level folder every entry lives in (GitHub / `git archive` style), to strip; '' when there is none."""
    tops = {e.split("/", 1)[0] for e in entries if e}
    if len(tops) == 1:
        top = next(iter(tops))
        # the folder's own directory entry (`name/`, cleaned to `name`) has no slash left; it must not stop the stripping
        if all("/" in e or e == top for e in entries if e):
            return top + "/"
    return ""


def _open_directory(root: Path, limits: Limits) -> Repository:
    repo = Repository(source=str(root), kind="directory", limits=limits)
    real_root = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}".lstrip("/")
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                repo.skipped.append(Skipped(rel, "link"))
            elif d in _SKIP_DIRS and not (d == ".git"):
                continue
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}".lstrip("/")
            full = os.path.join(dirpath, fn)
            if rel.startswith(".git/") and not rel.startswith(_KEEP_UNDER_GIT):
                continue
            if len(repo.files) >= limits.max_files:
                repo.skipped.append(Skipped(rel, "too_many_files"))
                continue
            try:
                st = os.lstat(full)
            except OSError:
                repo.skipped.append(Skipped(rel, "unreadable"))
                continue
            if stat.S_ISLNK(st.st_mode):
                repo.skipped.append(Skipped(rel, "link"))
                continue
            if not stat.S_ISREG(st.st_mode):
                repo.skipped.append(Skipped(rel, "special"))
                continue
            if os.path.commonpath([real_root, os.path.realpath(full)]) != real_root:
                repo.skipped.append(Skipped(rel, "unsafe_path"))
                continue

            def reader(n: int, full=full, cap=limits.max_file_bytes) -> bytes:
                with open(full, "rb") as fh:
                    return fh.read(min(n, cap))

            repo.files.append(RepoFile(rel, st.st_size, reader, truncated=st.st_size > limits.max_file_bytes))
    return repo


def _open_zip(src: Path | io.BytesIO, limits: Limits, name: str | None = None) -> Repository:
    repo = Repository(source=name or str(src), kind="zip", limits=limits)
    try:
        zf = zipfile.ZipFile(src)
    except (zipfile.BadZipFile, OSError) as e:
        raise RepositoryError(f"not a readable zip archive: {type(e).__name__}") from None
    infos = zf.infolist()
    cleaned = {i.filename: _clean_member(i.filename.rstrip("/"), limits) for i in infos}
    top = _strip_top([c for c in cleaned.values() if c])
    total = 0
    for info in infos:
        raw_name = info.filename
        rel = cleaned[raw_name]
        if rel is None:
            repo.skipped.append(Skipped(raw_name[:200], "unsafe_path"))
            continue
        if info.is_dir() or rel == "":
            continue
        rel = rel[len(top):] if top and rel.startswith(top) else rel
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            repo.skipped.append(Skipped(rel, "link"))
            continue
        if mode and not stat.S_ISREG(mode):
            repo.skipped.append(Skipped(rel, "special"))
            continue
        if _skippable(rel):
            continue
        if len(repo.files) >= limits.max_files:
            repo.skipped.append(Skipped(rel, "too_many_files"))
            continue
        total += info.file_size
        if total > limits.max_total_bytes:
            repo.skipped.append(Skipped(rel, "total_size"))
            continue
        if info.compress_size and info.file_size / max(info.compress_size, 1) > limits.max_ratio and info.file_size > 1024 * 1024:
            repo.skipped.append(Skipped(rel, "ratio"))
            continue

        def reader(n: int, info=info, cap=limits.max_file_bytes) -> bytes:
            with zf.open(info) as fh:
                return fh.read(min(n, cap))  # never more than the cap, whatever the header declared

        repo.files.append(RepoFile(rel, info.file_size, reader, truncated=info.file_size > limits.max_file_bytes))
    return repo


def _open_tar(path: Path, limits: Limits) -> Repository:
    repo = Repository(source=str(path), kind="tar", limits=limits)
    try:
        tf = tarfile.open(path, mode="r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise RepositoryError(f"not a readable tar archive: {type(e).__name__}") from None
    with tf:
        members = []
        for m in tf:
            members.append(m)
            if len(members) > limits.max_files * 2:
                break
        cleaned = {m.name: _clean_member(m.name.rstrip("/"), limits) for m in members}
        top = _strip_top([c for c in cleaned.values() if c])
        total = loaded = 0
        for m in members:
            rel = cleaned[m.name]
            if rel is None:
                repo.skipped.append(Skipped(m.name[:200], "unsafe_path"))
                continue
            if m.isdir() or rel == "":
                continue
            rel = rel[len(top):] if top and rel.startswith(top) else rel
            if m.issym() or m.islnk():
                repo.skipped.append(Skipped(rel, "link"))
                continue
            if not m.isreg():
                repo.skipped.append(Skipped(rel, "special"))
                continue
            if _skippable(rel):
                continue
            if len(repo.files) >= limits.max_files:
                repo.skipped.append(Skipped(rel, "too_many_files"))
                continue
            total += m.size
            if total > limits.max_total_bytes:
                repo.skipped.append(Skipped(rel, "total_size"))
                continue
            take = min(m.size, limits.max_file_bytes)
            if loaded + take > limits.max_loaded_bytes:
                repo.skipped.append(Skipped(rel, "not_read_budget"))
                continue
            fh = tf.extractfile(m)  # a file object over the archive stream: nothing is written to disk
            data = fh.read(take) if fh else b""
            loaded += len(data)
            repo.files.append(RepoFile(rel, m.size, (lambda n, d=data: d[:n]), truncated=m.size > limits.max_file_bytes))
    return repo


def open_repository(path: str | Path, limits: Limits | None = None) -> Repository:
    """Open a checkout directory or a .zip / .tar / .tar.gz / .tgz archive. Raises RepositoryError for anything else or for an archive over `max_archive_bytes`."""
    limits = limits or Limits()
    p = Path(path)
    if not p.exists():
        raise RepositoryError("path does not exist")
    if p.is_dir():
        return _open_directory(p, limits)
    if p.stat().st_size > limits.max_archive_bytes:
        raise RepositoryError(f"archive is larger than {limits.max_archive_bytes} bytes")
    with p.open("rb") as fh:
        head = fh.read(4)
    if head[:2] == b"PK":
        return _open_zip(p, limits)
    if head[:2] == b"\x1f\x8b" or tarfile.is_tarfile(p):
        return _open_tar(p, limits)
    raise RepositoryError("not a directory, zip or tar archive")


def open_bytes(data: bytes, name: str = "upload", limits: Limits | None = None) -> Repository:
    """The same for a ZIP archive that is already in memory (an upload): it is written nowhere, only read through a BytesIO. Other formats must be written to a file first."""
    limits = limits or Limits()
    if len(data) > limits.max_archive_bytes:
        raise RepositoryError(f"archive is larger than {limits.max_archive_bytes} bytes")
    if data[:2] != b"PK":
        raise RepositoryError("only zip archives can be opened from memory")
    return _open_zip(io.BytesIO(data), limits, name)
