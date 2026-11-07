"""Per-source cursors on disk: written atomically (temp file, fsync, rename) only AFTER the API accepted the events they cover, so a restart neither loses nor repeats work."""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger("tp.agent_collector")


class CursorStore:
    def __init__(self, directory: Path):
        self._path = directory / "cursors.json"
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        self._data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            doc = json.loads(self._path.read_text(encoding="utf-8"))
            sources = doc.get("sources") if isinstance(doc, dict) else None
            return dict(sources) if isinstance(sources, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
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
            tmp = self._path.with_suffix(".tmp")
            with tmp.open("w", encoding="utf-8") as fh:
                json.dump({"version": 1, "sources": self._data}, fh, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
