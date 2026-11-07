"""Fetching a repository for a scan: the ARCHIVE of one commit of a public repository, over HTTPS, through the SSRF guard (and in the deployed stack through the egress gateway, which only knows the
repository hosts). No git binary, no clone, no submodules, no hooks: nothing from the repository is ever executed here, the bytes are only written to a temporary file and handed to the scanner.

* ``parse_repo_url``: https only, no credentials, no query or fragment, a host from ``scan_repo_hosts`` (github.com, gitlab.com), a path of the shape owner/repo.
* ``resolve_head``: the commit HEAD points to, from the repository's own smart-HTTP advertisement (``info/refs?service=git-upload-pack``), so the scan names exactly the commit it scanned.
* ``download_archive``: streams the tarball of that commit to a file, stopping at the size cap or the deadline.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from triagepilot_api.core import net_guard
from triagepilot_api.core.config import get_settings


class FetchError(Exception):
    """A scan source that cannot be fetched; ``message`` is safe to show (never a credential, never a response body)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class RepoRef:
    host: str
    path: str  # owner/repo (gitlab: group/subgroup/repo)

    @property
    def canonical(self) -> str:
        return f"https://{self.host}/{self.path}"

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REDIRECT_HOSTS = {"github.com", "codeload.github.com", "gitlab.com"}


def allowed_hosts() -> set[str]:
    return {h.strip().lower() for h in get_settings().scan_repo_hosts.split(",") if h.strip()}


def parse_repo_url(url: str) -> RepoRef:
    if not isinstance(url, str) or len(url) > 300 or any(ord(c) < 33 or ord(c) > 126 for c in url):
        raise FetchError("the repository URL is not valid")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.port or parts.query or parts.fragment:
        raise FetchError("only a plain https repository URL is accepted (no credentials, port, query or fragment)")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts():
        raise FetchError(f"repository host not allowed (allowed: {', '.join(sorted(allowed_hosts()))})")
    segs = [s for s in parts.path.split("/") if s]
    if segs and segs[-1].endswith(".git"):
        segs[-1] = segs[-1][:-4]
    limit = 2 if host == "github.com" else 6
    if len(segs) < 2 or len(segs) > limit or not all(_SEGMENT.match(s) and s not in (".", "..") for s in segs):
        raise FetchError("the URL must name a repository: https://<host>/<owner>/<repository>")
    return RepoRef(host=host, path="/".join(segs))


def _client() -> httpx.Client:
    return net_guard.guarded_client(timeout=30.0, headers={"User-Agent": "triagepilot-repo-scan/1", "Accept": "*/*"})


def _get(client: httpx.Client, url: str, deadline: float, *, stream: bool = False):  # noqa: ANN202
    """GET with at most three redirects, each re-validated by the guard and kept inside the repository hosts."""
    for _ in range(4):
        if time.monotonic() > deadline:
            raise FetchError("the scan ran out of time while fetching the repository")
        try:
            req = client.build_request("GET", url)
            resp = client.send(req, stream=stream)
        except net_guard.OutboundBlocked as exc:
            raise FetchError(f"the repository host is not reachable from this deployment ({exc.reason})") from None
        except httpx.HTTPError as exc:
            raise FetchError(f"the repository could not be fetched ({type(exc).__name__})") from None
        if resp.status_code in (301, 302, 303, 307, 308):
            target = resp.headers.get("location", "")
            resp.close()
            nxt = httpx.URL(url).join(target)
            if nxt.scheme != "https" or (nxt.host or "").lower() not in _REDIRECT_HOSTS:
                raise FetchError("the repository redirected somewhere that is not a repository host")
            url = str(nxt)
            continue
        return resp
    raise FetchError("too many redirects while fetching the repository")


def _pkt_lines(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i + 4 <= len(data):
        try:
            n = int(data[i:i + 4], 16)
        except ValueError:
            break
        if n == 0:
            i += 4
            continue
        if n < 4 or i + n > len(data):
            break
        out.append(data[i + 4:i + n])
        i += n
    return out


def resolve_head(client: httpx.Client, ref: RepoRef, deadline: float) -> str:
    url = f"{ref.canonical}.git/info/refs?service=git-upload-pack"
    resp = _get(client, url, deadline)
    if resp.status_code in (401, 403, 404):
        raise FetchError("the repository was not found or is not public")
    if resp.status_code != 200 or len(resp.content) > 4 * 1024 * 1024:
        raise FetchError(f"the repository host answered {resp.status_code} to the ref listing")
    head = None
    fallback = None
    for line in _pkt_lines(resp.content):
        text = line.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
        parts = text.split(" ", 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
            if parts[1] == "HEAD":
                head = parts[0]
            elif parts[1] in ("refs/heads/main", "refs/heads/master") and fallback is None:
                fallback = parts[0]
    sha = head or fallback
    if sha is None:
        raise FetchError("the repository has no HEAD commit to scan")
    return sha


def archive_url(ref: RepoRef, sha: str) -> str:
    if ref.host == "github.com":
        return f"https://codeload.github.com/{ref.path}/tar.gz/{sha}"
    return f"https://{ref.host}/{ref.path}/-/archive/{sha}/{ref.name}-{sha}.tar.gz"


def download_archive(client: httpx.Client, ref: RepoRef, sha: str, dest: Path, max_bytes: int, deadline: float) -> int:
    resp = _get(client, archive_url(ref, sha), deadline, stream=True)
    try:
        if resp.status_code in (401, 403, 404):
            raise FetchError("the repository archive was not found or is not public")
        if resp.status_code != 200:
            raise FetchError(f"the repository host answered {resp.status_code} to the archive request")
        declared = resp.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise FetchError(f"the repository archive is larger than the {max_bytes // (1024 * 1024)} MB cap")
        written = 0
        with dest.open("wb") as fh:
            for chunk in resp.iter_bytes(64 * 1024):
                written += len(chunk)
                if written > max_bytes:
                    raise FetchError(f"the repository archive is larger than the {max_bytes // (1024 * 1024)} MB cap")
                if time.monotonic() > deadline:
                    raise FetchError("the scan ran out of time while downloading the repository")
                fh.write(chunk)
        return written
    except httpx.HTTPError as exc:
        raise FetchError(f"the repository could not be downloaded ({type(exc).__name__})") from None
    finally:
        resp.close()
