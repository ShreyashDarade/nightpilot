"""Per-source cursors on disk: written atomically (a uniquely named temp file created with mode 0600, fsync, rename) only AFTER the API accepted the events they cover, so a restart neither loses nor
repeats work. A cursor file larger than ``MAX_FILE_BYTES`` (the collector writes a few hundred bytes), unreadable, or not what the collector wrote is ignored with a log line: every source then starts
from its configured start position. The producers validate what they read from it as well (types, ranges, sizes)."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger("tp.agent_collector")

MAX_FILE_BYTES = 64 * 1024


class CursorStore:
    def __init__(self, directory: Path):
        self._dir = directory
        self._path = directory / "cursors.json"
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        self._data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            if self._path.stat().st_size > MAX_FILE_BYTES:
                log.warning("cursor file is larger than %d bytes: ignored, every source starts from its configured position", MAX_FILE_BYTES)
                return {}
            doc = json.loads(self._path.read_text(encoding="utf-8"))
            sources = doc.get("sources") if isinstance(doc, dict) else None
            return dict(sources) if isinstance(sources, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError):
            log.warning("cursor file unreadable: starting every source from its configured start position")
            return {}

    def get(self, name: str) -> Any:  # noqa: ANN401
        with self._lock:
            return json.loads(json.dumps(self._data.get(name)))

    def commit(self, positions: dict[str, Any]) -> None:
        if not positions:
            return
        with self._lock:
            self._data.update(positions)
            fd, tmp = tempfile.mkstemp(dir=self._dir, prefix="cursors.", suffix=".tmp")  # unique name, created 0600 (owner only), never a name another process could have planted
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump({"version": 1, "sources": self._data}, fh, separators=(",", ":"))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self._path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
