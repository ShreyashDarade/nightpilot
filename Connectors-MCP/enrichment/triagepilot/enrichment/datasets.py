"""Locate and verify the real open-source datasets (``data/datasets``) that the enrichment layer answers from.

``scripts/datasets/datasets.py fetch`` downloads each source unmodified from its upstream publisher and records, per source, the URL(s),
the upstream version, and the sha256 of every file in ``MANIFEST.json``. This module is the single reader of that manifest: it finds the
directory, checks a file's sha256 against the manifest before anything parses it, and tells every consumer which source and version an
answer came from. Nothing here generates, samples or edits data. A missing source, a missing file or a checksum mismatch raises
``DatasetUnavailable``; callers must surface that, never substitute data.

Where the directory is looked for, in order: ``$TP_DATASETS_DIR``; ``/app/datasets`` (the container mount); ``data/datasets`` in the
nearest parent of this file that has one (a source checkout).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path


class DatasetUnavailable(RuntimeError):
    """A required real dataset is missing or does not match its recorded checksum."""


@dataclass(frozen=True)
class Source:
    name: str
    directory: Path
    urls: tuple[str, ...]
    version: str
    fetched_at: str
    files: dict[str, dict]  # file name -> {"bytes", "sha256", ...} exactly as the manifest records it

    @property
    def label(self) -> str:
        """Short provenance label for observations and reports: ``name@version``."""
        return f"{self.name}@{self.version}"


def datasets_dir() -> Path:
    env = os.environ.get("TP_DATASETS_DIR", "").strip()
    candidates = [Path(env)] if env else []
    candidates.append(Path("/app/datasets"))
    candidates += [p / "data" / "datasets" for p in Path(__file__).resolve().parents]
    for c in candidates:
        if (c / "MANIFEST.json").is_file():
            return c
    raise DatasetUnavailable(
        "no dataset directory with a MANIFEST.json (looked at $TP_DATASETS_DIR, /app/datasets, data/datasets): "
        "run `python scripts/datasets/datasets.py fetch`, or mount the fetched directory at /app/datasets"
    )


def manifest(root: Path | None = None) -> dict:
    root = root or datasets_dir()
    return json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))


def source(name: str, root: Path | None = None) -> Source:
    root = root or datasets_dir()
    entry = manifest(root).get(name)
    if not entry or entry.get("status") != "ok":
        why = entry.get("reason", "not fetched") if entry else "not in MANIFEST.json"
        raise DatasetUnavailable(f"dataset {name!r} is unavailable: {why}")
    return Source(
        name=name, directory=root / name, urls=tuple(entry["urls"]), version=str(entry["version"]),
        fetched_at=str(entry.get("fetched_at", "")), files={f["file"]: f for f in entry["files"]},
    )


_verified: dict[tuple[str, int, int], str] = {}
_lock = threading.Lock()


def verified_file(src: Source, file_name: str) -> Path:
    """The path of ``file_name`` in ``src``, after checking its size and sha256 against the manifest (once per file version)."""
    rec = src.files.get(file_name)
    if rec is None:
        raise DatasetUnavailable(f"{src.name}: {file_name!r} is not recorded in MANIFEST.json")
    path = src.directory / file_name
    try:
        st = path.stat()
    except OSError as e:
        raise DatasetUnavailable(f"{src.name}: {path} is missing ({e.__class__.__name__})") from e
    if st.st_size != rec["bytes"]:
        raise DatasetUnavailable(f"{src.name}: {file_name} is {st.st_size} bytes, the manifest says {rec['bytes']}")
    key = (str(path), st.st_size, st.st_mtime_ns)
    with _lock:
        if key in _verified:
            return path
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != rec["sha256"]:
        raise DatasetUnavailable(f"{src.name}: {file_name} sha256 does not match MANIFEST.json (file changed after fetch)")
    with _lock:
        _verified[key] = h.hexdigest()
    return path
