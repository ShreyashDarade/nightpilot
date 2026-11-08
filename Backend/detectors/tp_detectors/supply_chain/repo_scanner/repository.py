"""A read-only view of a repository (a local checkout or an archive) that NEVER executes anything it contains and never writes it to disk.

* a directory is walked without following symlinks; every real path is checked to stay inside the root, so a link cannot lead the scan out of the checkout;
* a zip / tar / tar.gz archive is read in memory, member by member: nothing is extracted, so there is no extraction path to traverse. Member names are validated anyway (absolute
  paths, drive letters, `..`, NUL bytes and backslash tricks are refused and reported), link / device / FIFO members are refused, and the caps below stop zip bombs;
* every cap is enforced and every refusal is REPORTED in `Repository.skipped` (the scanner turns them into findings): a file that was not read is never silently treated as clean.
  The list itself is capped (`Limits.max_skipped`); what does not fit is COUNTED per reason in `Repository.skipped_more`, so a hostile archive cannot grow the report without bound;
* a tar stream is read ONCE, in order, through a reader that counts the bytes it hands out and stops the scan at `Limits.max_total_bytes` (a tar.gz that inflates to terabytes is cut
  off, not inflated); a zip's entry count and central-directory size are read from its end-of-central-directory record BEFORE `zipfile` builds one object per entry.

The scanner modules only call `RepoFile.read()` / `RepoFile.text()`, which return at most `limits.max_file_bytes` bytes.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import posixpath
import stat
import struct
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
    max_total_bytes: int = 1024 * 1024 * 1024          # declared uncompressed size of all archive members (a tar stream is cut off when this many bytes were inflated)
    max_ratio: int = 200                               # declared uncompressed / compressed size of one member (zip bomb guard)
    max_loaded_bytes: int = 192 * 1024 * 1024          # bytes held in memory for tar members (tar has no random access); beyond it members are listed, not read
    max_path_len: int = 400
    max_depth: int = 40
    max_entries: int = 60_000                          # entries an archive may LIST (directories and links included); more and the archive is refused before any entry is built
    max_central_directory_bytes: int = 32 * 1024 * 1024  # a zip's central directory (names + headers of every entry)
    max_skipped: int = 1_000                           # skipped entries listed one by one; the rest are counted per reason
    max_vendored_manifests: int = 5_000                # node_modules/*/package.json files read (install scripts of installed packages)


@dataclass(frozen=True)
class Skipped:
    path: str
    reason: str   # unsafe_path | link | link_inside | special | too_many_files | total_size | ratio | not_read_budget | unreadable | excluded_dir


# reasons that mean part of the repository was NOT looked at for a reason that could hide something (an excluded vendored directory is a documented scope decision, not a gap)
INCOMPLETE_REASONS = frozenset({"unsafe_path", "link", "special", "too_many_files", "total_size", "ratio", "not_read_budget", "unreadable"})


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
    skipped_more: dict[str, int] = field(default_factory=dict)   # reason -> how many further entries were skipped beyond `limits.max_skipped`
    limits: Limits = field(default_factory=Limits)
    _excluded: set[str] = field(default_factory=set, repr=False)

    def skip(self, path: str, reason: str) -> None:
        if len(self.skipped) < self.limits.max_skipped:
            self.skipped.append(Skipped(path[:200], reason))
        else:
            self.skipped_more[reason] = self.skipped_more.get(reason, 0) + 1

    def exclude(self, directory: str) -> None:
        """Record an excluded directory once, however many of its files were passed over."""
        if directory not in self._excluded:
            self._excluded.add(directory)
            self.skip(directory, "excluded_dir")

    def by_name(self, *names: str) -> Iterator[RepoFile]:
        want = {n.lower() for n in names}
        for f in self.files:
            if posixpath.basename(f.path).lower() in want:
                yield f

    def matching(self, predicate: Callable[[str], bool]) -> Iterator[RepoFile]:
        for f in self.files:
            if predicate(f.path):
                yield f


# directories whose content is never scanned (build output, vendored trees and VCS internals): scanned separately where they matter (.git/hooks, node_modules/*/package.json)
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


def _is_vendored_manifest(rel: str) -> bool:
    """`node_modules/<pkg>/package.json` or `node_modules/@scope/<pkg>/package.json`: the install scripts of an installed package are code that already ran (or will run) on a machine."""
    parts = rel.split("/")
    if parts[-1] != "package.json" or "node_modules" not in parts[:-1]:
        return False
    k = len(parts) - 1 - max(i for i, p in enumerate(parts[:-1]) if p == "node_modules")  # parts after the LAST node_modules, package.json included
    if k == 2:
        return not parts[-2].startswith("@")
    return k == 3 and parts[-3].startswith("@")


def _link_stays_inside(link_rel: str, target: str) -> bool:
    """True when a link at `link_rel` (repository-relative, posix) points at a path that stays inside the repository: relative, no drive letter / NUL / backslash / `~`, and the normalised
    result does not climb above the root. Nothing is followed: the link itself is never read as a file, and its target (if it is in the repository) is scanned as the file it is."""
    if not target or len(target) > 1024 or "\x00" in target or "\\" in target or target.startswith(("/", "~")) or (len(target) >= 2 and target[1] == ":"):
        return False
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(link_rel), target))
    return resolved != ".." and not resolved.startswith(("../", "/"))


def _excluded_prefix(rel: str) -> str | None:
    """The first excluded directory on the path of `rel` (as a path, e.g. `web/node_modules`), or None when the file is in scope. Hooks under `.git` and `node_modules/*/package.json` are kept."""
    if rel.startswith(_KEEP_UNDER_GIT) or _is_vendored_manifest(rel):
        return None
    parts = rel.split("/")
    for i, p in enumerate(parts[:-1]):
        if p in _SKIP_DIRS:
            return "/".join(parts[: i + 1])
    return None


def _strip_top(entries: list[str]) -> str:
    """The single top-level folder every entry lives in (GitHub / `git archive` style), to strip; '' when there is none."""
    tops = {e.split("/", 1)[0] for e in entries if e}
    if len(tops) == 1:
        top = next(iter(tops))
        # the folder's own directory entry (`name/`, cleaned to `name`) has no slash left; it must not stop the stripping
        if all("/" in e or e == top for e in entries if e):
            return top + "/"
    return ""


def _is_regular_zip_member(mode: int) -> tuple[bool, str | None]:
    """(keep, skip reason) for the Unix mode a zip member declares. A member whose mode carries NO file-type bits (e.g. 0o600, what `ZipFile.writestr(str)` writes, or 0) is a regular file."""
    kind = stat.S_IFMT(mode)
    if kind == 0 or stat.S_ISREG(kind):
        return True, None
    return False, "link" if stat.S_ISLNK(mode) else "special"


def _dir_link_reason(rel: str, full: str) -> str:
    try:
        return "link_inside" if _link_stays_inside(rel, os.readlink(full)) else "link"
    except OSError:
        return "link"


def _open_directory(root: Path, limits: Limits) -> Repository:
    repo = Repository(source=str(root), kind="directory", limits=limits)
    real_root = os.path.realpath(root)
    vendored = 0

    def add(rel: str, full: str) -> bool:
        try:
            st = os.lstat(full)
        except OSError:
            repo.skip(rel, "unreadable")
            return False
        if stat.S_ISLNK(st.st_mode):
            repo.skip(rel, _dir_link_reason(rel, full))
            return False
        if not stat.S_ISREG(st.st_mode):
            repo.skip(rel, "special")
            return False
        if os.path.commonpath([real_root, os.path.realpath(full)]) != real_root:
            repo.skip(rel, "unsafe_path")
            return False

        def reader(n: int, full=full, cap=limits.max_file_bytes) -> bytes:
            with open(full, "rb") as fh:
                return fh.read(min(n, cap))

        repo.files.append(RepoFile(rel, st.st_size, reader, truncated=st.st_size > limits.max_file_bytes))
        return True

    def read_vendored(nm_rel: str, nm_full: str) -> None:
        """Only the `package.json` of each installed package: its install scripts. Nothing else under node_modules is read."""
        nonlocal vendored
        try:
            names = sorted(os.listdir(nm_full))
        except OSError:
            repo.skip(nm_rel, "unreadable")
            return
        for name in names:
            scoped = name.startswith("@")
            for pkg in (sorted(os.listdir(os.path.join(nm_full, name))) if scoped and os.path.isdir(os.path.join(nm_full, name)) and not os.path.islink(os.path.join(nm_full, name)) else [None]):
                parts = [name] if pkg is None else [name, pkg]
                rel = "/".join([nm_rel, *parts, "package.json"]).lstrip("/")
                full = os.path.join(nm_full, *parts, "package.json")
                if not os.path.lexists(full):
                    continue
                if vendored >= limits.max_vendored_manifests:
                    repo.skip(rel, "too_many_files")
                    continue
                if add(rel, full):
                    vendored += 1

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}".lstrip("/")
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                repo.skip(rel, _dir_link_reason(rel, full))
            elif d in _SKIP_DIRS and d != ".git":
                repo.exclude(rel)
                if d == "node_modules":
                    read_vendored(rel, full)
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}".lstrip("/")
            if rel.startswith(".git/") and not rel.startswith(_KEEP_UNDER_GIT):
                repo.exclude(".git")
                continue
            if len(repo.files) >= limits.max_files:
                repo.skip(rel, "too_many_files")
                continue
            add(rel, os.path.join(dirpath, fn))
    return repo


# ------------------------------------------------------------------------------------------------ zip
def _zip_directory_size(src: Path | io.BytesIO) -> tuple[int, int] | None:
    """(entry count, central directory size) from the end-of-central-directory record, zip64 included, WITHOUT building any entry; None when no record is found (zipfile then refuses it)."""
    fh = src if isinstance(src, io.BytesIO) else None
    own = None
    try:
        if fh is None:
            own = fh = Path(src).open("rb")
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        tail = min(size, 65_535 + 22)
        fh.seek(size - tail)
        buf = fh.read(tail)
        pos = buf.rfind(b"PK\x05\x06")
        if pos < 0 or len(buf) - pos < 22:
            return None
        _sig, _d, _dcd, _n_disk, total, cd_size, _cd_off, _clen = struct.unpack("<4s4H2LH", buf[pos:pos + 22])
        if (total == 0xFFFF or cd_size == 0xFFFFFFFF) and pos >= 20 and buf[pos - 20:pos - 16] == b"PK\x06\x07":
            _s, _disk, z64_off, _disks = struct.unpack("<4sLQL", buf[pos - 20:pos])
            fh.seek(z64_off)
            rec = fh.read(56)
            if len(rec) == 56 and rec[:4] == b"PK\x06\x06":
                _s, _sz, _vm, _vn, _dn, _dc, _nd, total, cd_size, _off = struct.unpack("<4sQ2H2L4Q", rec)
        return total, cd_size
    except (OSError, struct.error):
        return None
    finally:
        if own is not None:
            own.close()


def _open_zip(src: Path | io.BytesIO, limits: Limits, name: str | None = None) -> Repository:
    repo = Repository(source=name or str(src), kind="zip", limits=limits)
    sizes = _zip_directory_size(src)  # the cheap check first: zipfile builds one ZipInfo per entry (150,000 entries = 267 MiB and 20 s) before anything could be capped
    if sizes is not None:
        entries, cd_bytes = sizes
        if entries > limits.max_entries:
            raise RepositoryError(f"zip archive lists {entries} entries (limit {limits.max_entries}): refused before reading them")
        if cd_bytes > limits.max_central_directory_bytes:
            raise RepositoryError(f"zip central directory is {cd_bytes} bytes (limit {limits.max_central_directory_bytes}): refused before reading it")
    try:
        zf = zipfile.ZipFile(src)
    except (zipfile.BadZipFile, OSError) as e:
        raise RepositoryError(f"not a readable zip archive: {type(e).__name__}") from None
    infos = zf.infolist()
    cleaned = {i.filename: _clean_member(i.filename.rstrip("/"), limits) for i in infos}
    top = _strip_top([c for c in cleaned.values() if c])
    total = 0
    vendored = 0
    for info in infos:
        raw_name = info.filename
        rel = cleaned[raw_name]
        if rel is None:
            repo.skip(raw_name, "unsafe_path")
            continue
        if info.is_dir() or rel == "":
            continue
        rel = rel[len(top):] if top and rel.startswith(top) else rel
        keep, why = _is_regular_zip_member((info.external_attr >> 16) & 0xFFFF)
        if not keep:
            if why == "link":
                try:
                    with zf.open(info) as fh:
                        target = fh.read(1025).decode("utf-8", errors="replace")  # a zip symlink's content IS its target
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    target = ""
                repo.skip(rel, "link_inside" if _link_stays_inside(rel, target) else "link")
            else:
                repo.skip(rel, why or "special")
            continue
        excluded = _excluded_prefix(rel)
        if excluded is not None:
            repo.exclude(excluded)
            continue
        if _is_vendored_manifest(rel):
            if vendored >= limits.max_vendored_manifests:
                repo.skip(rel, "too_many_files")
                continue
            vendored += 1
            repo.exclude(rel.split("/node_modules/")[0] + "/node_modules" if "/node_modules/" in rel else "node_modules")
        elif rel.startswith(".git/") and not rel.startswith(_KEEP_UNDER_GIT):
            repo.exclude(".git")
            continue
        if len(repo.files) >= limits.max_files:
            repo.skip(rel, "too_many_files")
            continue
        total += info.file_size
        if total > limits.max_total_bytes:
            repo.skip(rel, "total_size")
            continue
        if info.compress_size and info.file_size / max(info.compress_size, 1) > limits.max_ratio and info.file_size > 1024 * 1024:
            repo.skip(rel, "ratio")
            continue

        def reader(n: int, info=info, cap=limits.max_file_bytes) -> bytes:
            with zf.open(info) as fh:
                return fh.read(min(n, cap))  # never more than the cap, whatever the header declared

        repo.files.append(RepoFile(rel, info.file_size, reader, truncated=info.file_size > limits.max_file_bytes))
    return repo


# ------------------------------------------------------------------------------------------------ tar
class _BudgetExceeded(Exception):
    """The decompressed tar stream is larger than the scan allows."""


class _CountingReader(io.RawIOBase):
    """Hands out the (already decompressed) bytes of a tar stream and counts them. Raises `_BudgetExceeded` as soon as more than `limit` bytes were produced, or when ONE read asks for more
    than `max_read` bytes (a tar header that claims a gigabyte extended-header block must not be allocated). tarfile only needs forward reads in stream mode."""

    def __init__(self, source: io.BufferedIOBase | gzip.GzipFile | bz2.BZ2File | lzma.LZMAFile, limit: int, max_read: int = 8 * 1024 * 1024) -> None:
        self._src, self._limit, self._max_read, self.count = source, limit, max_read, 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0 or size > self._max_read:
            raise _BudgetExceeded("a single read larger than the per-read cap")
        data = self._src.read(size)
        self.count += len(data)
        if self.count > self._limit:
            raise _BudgetExceeded("decompressed size over the limit")
        return data

    def readinto(self, b) -> int:  # noqa: ANN001
        data = self.read(len(b))
        b[: len(data)] = data
        return len(data)


def _decompressor(raw: io.BufferedReader):  # noqa: ANN202
    head = raw.peek(6)[:6]
    if head[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=raw)
    if head[:3] == b"BZh":
        return bz2.BZ2File(raw)
    if head[:6] == b"\xfd7zXZ\x00":
        return lzma.LZMAFile(raw)
    return raw


def _open_tar(path: Path, limits: Limits) -> Repository:
    repo = Repository(source=str(path), kind="tar", limits=limits)
    limit = limits.max_total_bytes + limits.max_total_bytes // 8 + 1024 * 1024  # member data plus 512-byte headers and padding
    collected: list[tuple[str, RepoFile]] = []
    links: list[tuple[str, str, bool]] = []
    cut: str | None = None
    try:
        with path.open("rb") as raw:
            stream = _CountingReader(_decompressor(raw), limit)
            try:
                tf = tarfile.open(fileobj=stream, mode="r|")  # type: ignore[call-overload]
            except (tarfile.TarError, OSError, EOFError, _BudgetExceeded) as e:
                raise RepositoryError(f"not a readable tar archive: {type(e).__name__}") from None
            total = loaded = listed = 0
            with tf:
                try:
                    for m in tf:
                        listed += 1
                        if listed > limits.max_entries:
                            cut = f"the archive lists more than {limits.max_entries} entries: the rest was not read"
                            break
                        rel = _clean_member(m.name.rstrip("/"), limits)
                        if rel is None:
                            repo.skip(m.name, "unsafe_path")
                            continue
                        if m.isdir() or rel == "":
                            continue
                        if m.issym() or m.islnk():
                            links.append((rel, m.linkname, m.islnk()))  # classified once the top folder is known
                            continue
                        if not m.isreg():
                            repo.skip(rel, "special")
                            continue
                        # the top folder is stripped after the whole listing is known; the excluded-directory test works on the path without it, so it is applied then too
                        total += m.size
                        if total > limits.max_total_bytes:
                            repo.skip(rel, "total_size")
                            continue
                        take = min(m.size, limits.max_file_bytes)
                        if loaded + take > limits.max_loaded_bytes or len(collected) >= limits.max_files:
                            repo.skip(rel, "not_read_budget" if loaded + take > limits.max_loaded_bytes else "too_many_files")
                            continue
                        fh = tf.extractfile(m)  # reads from the stream, in order: nothing is written to disk
                        data = fh.read(take) if fh else b""
                        loaded += len(data)
                        collected.append((rel, RepoFile(rel, m.size, (lambda n, d=data: d[:n]), truncated=m.size > limits.max_file_bytes)))
                except _BudgetExceeded as e:
                    cut = f"the archive inflates past the scan limit ({e}): the rest was not read"
                except (tarfile.TarError, EOFError, OSError) as e:
                    cut = f"the archive is damaged or truncated ({type(e).__name__}): the rest was not read"
    except RepositoryError:
        raise
    except (tarfile.TarError, OSError, EOFError) as e:
        raise RepositoryError(f"not a readable tar archive: {type(e).__name__}") from None
    if cut is not None:
        repo.skip(cut, "total_size")
    top = _strip_top([rel for rel, _ in collected] + [rel for rel, _, _ in links])
    for rel, target, hard in links:
        stripped = rel[len(top):] if top and rel.startswith(top) else rel
        if hard:  # a hard link names another member by its archive path
            target = target[len(top):] if top and target.startswith(top) else target
            repo.skip(stripped, "link_inside" if _link_stays_inside("x", target) else "link")
        else:
            repo.skip(stripped, "link_inside" if _link_stays_inside(stripped, target) else "link")
    vendored = 0
    for rel, rf in collected:
        stripped = rel[len(top):] if top and rel.startswith(top) else rel
        excluded = _excluded_prefix(stripped)
        if excluded is not None:
            repo.exclude(excluded)
            continue
        if _is_vendored_manifest(stripped):
            if vendored >= limits.max_vendored_manifests:
                repo.skip(stripped, "too_many_files")
                continue
            vendored += 1
        elif stripped.startswith(".git/") and not stripped.startswith(_KEEP_UNDER_GIT):
            repo.exclude(".git")
            continue
        rf.path = stripped
        repo.files.append(rf)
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
    if head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00" or tarfile.is_tarfile(p):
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
