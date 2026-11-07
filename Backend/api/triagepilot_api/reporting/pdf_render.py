"""Server-side PDF from the SAME print HTML as the html export, rendered by headless Chromium (or Chrome/Edge: any Chromium with ``--print-to-pdf``).

The renderer is treated as an untrusted, resource-hungry subprocess:

* the page is local (a file in a private temp directory) and a Content-Security-Policy meta tag (``default-src 'none'``) is injected, so scripts, fonts,
  images, frames and every network fetch are refused; DNS is disabled for the process (``--host-resolver-rules``) as a second layer;
* a throw-away profile directory, no extensions/sync/background networking, a hard wall-clock timeout (the process tree is killed), an output-size cap,
  and a concurrency limit so a burst of exports cannot exhaust the host;
* ``--no-sandbox`` is OFF unless explicitly configured (``TP_CHROMIUM_NO_SANDBOX=1``, needed when the container runs as root without user namespaces);
* a missing/failed renderer is a 503 ``RENDERER_UNAVAILABLE`` (the other export formats keep working), never a stack trace.

Remote mode: with ``TP_PDF_RENDERER_URL`` the same HTML (same CSP) is posted to a Gotenberg-compatible sidecar (``POST /forms/chromium/convert/html``, multipart ``files``
= ``index.html``, basic auth) and the returned PDF is checked like a local one. A refusal carries the sidecar's ``Gotenberg-Trace`` id so the operator can find the request in
the sidecar's log. The sidecar address is operator configuration (not tenant input), so it is not run through the tenant SSRF guard; its credentials are never logged or returned.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

import httpx

from triagepilot_api.core.config import get_settings

log = logging.getLogger("triagepilot.pdf")

CSP = "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:\">"
MAX_PDF_BYTES = 25 * 1024 * 1024
_CANDIDATES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge", "microsoft-edge")
_WIN = (r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
_sem: threading.BoundedSemaphore | None = None
_sem_lock = threading.Lock()


class RendererUnavailable(Exception):
    """No usable Chromium, it timed out, crashed or produced nothing. ``reason`` is a sanitized token."""

    def __init__(self, reason: str, trace: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.trace = trace  # the remote renderer's request id (Gotenberg-Trace), safe to show: it identifies a request in THEIR log, nothing else


def find_chromium() -> str | None:
    configured = get_settings().chromium_path
    if configured:
        return configured if Path(configured).is_file() else None
    for name in _CANDIDATES:
        hit = shutil.which(name)
        if hit:
            return hit
    for p in _WIN:
        if os.name == "nt" and Path(p).is_file():
            return p
    return None


def available() -> bool:
    return bool(get_settings().pdf_renderer_url) or find_chromium() is not None


_remote_transport: httpx.BaseTransport | None = None


def set_remote_transport(transport: httpx.BaseTransport | None) -> None:
    """Tests inject an in-process sidecar here."""
    global _remote_transport
    _remote_transport = transport


def _render_remote(html: str) -> bytes:
    s = get_settings()
    base = (s.pdf_renderer_url or "").rstrip("/")
    auth = (s.pdf_renderer_user, s.pdf_renderer_password or "") if s.pdf_renderer_user else None
    try:
        with httpx.Client(timeout=s.pdf_timeout_s, auth=auth, transport=_remote_transport, follow_redirects=False) as c:
            r = c.post(f"{base}/forms/chromium/convert/html", files={"files": ("index.html", _locked_down(html).encode("utf-8"), "text/html")})
    except httpx.TimeoutException:
        raise RendererUnavailable("timeout") from None
    except httpx.HTTPError:
        raise RendererUnavailable("unreachable") from None  # (the exception text can carry the sidecar's address and credentials in the URL: never passed on)
    trace = r.headers.get("Gotenberg-Trace")
    if trace is not None and not re.fullmatch(r"[A-Za-z0-9._:-]{1,80}", trace):
        trace = None
    if r.status_code != 200:
        log.warning("pdf sidecar answered %s (trace %s)", r.status_code, trace)
        raise RendererUnavailable(f"renderer_http_{r.status_code}", trace)
    data = r.content
    if len(data) > MAX_PDF_BYTES:
        raise RendererUnavailable("too_large", trace)
    if not data.startswith(b"%PDF-"):
        raise RendererUnavailable("not_a_pdf", trace)
    return data


def _semaphore() -> threading.BoundedSemaphore:
    global _sem
    with _sem_lock:
        if _sem is None:
            _sem = threading.BoundedSemaphore(max(1, get_settings().pdf_max_concurrency))
        return _sem


def _locked_down(html: str) -> str:
    """Make sure the page carries our CSP whatever the caller produced (the exporter escapes everything, this is the second layer)."""
    if re.search(r"http-equiv=['\"]?content-security-policy", html, re.I):
        return html
    if "<head>" in html:
        return html.replace("<head>", "<head>" + CSP, 1)
    return CSP + html


def render_pdf(html: str) -> bytes:
    s = get_settings()
    if s.pdf_renderer_url:
        sem = _semaphore()
        if not sem.acquire(timeout=get_settings().pdf_queue_wait_s):
            raise RendererUnavailable("busy")
        try:
            return _render_remote(html)
        finally:
            sem.release()
    exe = find_chromium()
    if exe is None:
        raise RendererUnavailable("no_chromium")
    sem = _semaphore()
    if not sem.acquire(timeout=get_settings().pdf_queue_wait_s):
        raise RendererUnavailable("busy")
    tmp = Path(tempfile.mkdtemp(prefix="tp-pdf-"))
    try:
        src, out, profile = tmp / "report.html", tmp / "report.pdf", tmp / "profile"
        src.write_text(_locked_down(html), encoding="utf-8")
        args = [exe, "--headless=new", "--disable-gpu", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-component-update",
                "--no-first-run", "--no-default-browser-check", "--mute-audio", "--hide-scrollbars", "--host-resolver-rules=MAP * ~NOTFOUND",
                f"--user-data-dir={profile}", "--no-pdf-header-footer", f"--print-to-pdf={out}"]
        if s.chromium_no_sandbox:
            args.append("--no-sandbox")
        args.append(src.as_uri())
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, timeout=s.pdf_timeout_s, check=False, creationflags=flags)  # noqa: S603
        except subprocess.TimeoutExpired:
            raise RendererUnavailable("timeout") from None
        except OSError:
            raise RendererUnavailable("cannot_start") from None
        if not out.is_file() or out.stat().st_size == 0:
            log.warning("pdf renderer produced no output (exit %s)", proc.returncode)  # stderr can hold paths: never logged or returned
            raise RendererUnavailable("no_output")
        if out.stat().st_size > MAX_PDF_BYTES:
            raise RendererUnavailable("too_large")
        data = out.read_bytes()
        if not data.startswith(b"%PDF-"):
            raise RendererUnavailable("not_a_pdf")
        return data
    finally:
        sem.release()
        shutil.rmtree(tmp, ignore_errors=True)
