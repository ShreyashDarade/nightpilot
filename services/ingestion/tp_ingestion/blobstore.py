"""Hash-addressed raw payload storage (spec 9.2 object storage; FR-004).

``BlobStore`` is the S3-shaped interface. Phase 1 ships a local-filesystem implementation.
Blobs are addressed by the sha256 of their bytes, so stored content can always be verified.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from pathlib import Path
from typing import Protocol

_HASH = re.compile(r"^[0-9a-f]{64}$")


class BlobIntegrityError(Exception):
    pass


class BlobStore(Protocol):
    def put(self, tenant_id: str, data: bytes) -> tuple[str, str]:
        """Store bytes; return ``(blob_ref, sha256)``. Idempotent for identical content."""

    def get(self, blob_ref: str) -> bytes:
        """Return bytes, verifying the hash. Raises KeyError when absent, BlobIntegrityError if corrupted."""

    def exists(self, blob_ref: str) -> bool: ...


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LocalBlobStore:
    """``<root>/<tenant>/<aa>/<sha256>`` - tenant is part of the path so tenants never share blobs."""

    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, tenant_id: str, digest: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", tenant_id) or not _HASH.match(digest):
            raise ValueError("invalid blob address")
        return self.root / tenant_id / digest[:2] / digest

    def put(self, tenant_id: str, data: bytes) -> tuple[str, str]:
        """Write-once, hash-addressed. A handful of system calls (this is on the ingest request path, once per event): an ``os.stat`` instead of the ``Path`` object
        machinery, the directory created only when it is missing, a temporary name made from the digest instead of ``tempfile.mkstemp``'s random search, and the
        atomic ``os.replace``. The temporary name is unique per writer, so two writers of the same content never share a half-written file."""
        digest = sha256_hex(data)
        path = self._path(tenant_id, digest)
        target = os.fspath(path)
        if not os.path.exists(target):
            folder = os.path.dirname(target)
            tmp = f"{target}.{os.getpid()}.{threading.get_ident()}.tmp"
            try:
                try:
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
                except FileNotFoundError:
                    os.makedirs(folder, exist_ok=True)
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, target)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return f"blob://{tenant_id}/{digest}", digest

    def _parse(self, blob_ref: str) -> tuple[str, str]:
        m = re.fullmatch(r"blob://([A-Za-z0-9_\-]{1,64})/([0-9a-f]{64})", blob_ref)
        if not m:
            raise KeyError("invalid blob ref")
        return m.group(1), m.group(2)

    def get(self, blob_ref: str) -> bytes:
        tenant_id, digest = self._parse(blob_ref)
        path = self._path(tenant_id, digest)
        if not path.exists():
            raise KeyError("blob not found")
        data = path.read_bytes()
        if sha256_hex(data) != digest:
            raise BlobIntegrityError("stored blob does not match its hash")
        return data

    def delete(self, blob_ref: str) -> bool:
        """Remove the blob file (retention). Returns whether a file was removed. The caller makes sure no live record still points at it."""
        try:
            tenant_id, digest = self._parse(blob_ref)
        except KeyError:
            return False
        path = self._path(tenant_id, digest)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        return True

    def exists(self, blob_ref: str) -> bool:
        try:
            tenant_id, digest = self._parse(blob_ref)
        except KeyError:
            return False
        return self._path(tenant_id, digest).exists()
