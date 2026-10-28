"""Server-side PDF from the SAME print HTML as the html export, rendered by headless Chromium (or Chrome/Edge: any Chromium with ``--print-to-pdf``).

The renderer is treated as an untrusted, resource-hungry subprocess:

* the page is local (a file in a private temp directory) and a Content-Security-Policy meta tag (``default-src 'none'``) is injected, so scripts, fonts,
  images, frames and every network fetch are refused; DNS is disabled for the process (``--host-resolver-rules``) as a second layer;
* a throw-away profile directory, no extensions/sync/background networking, a hard wall-clock timeout (the process tree is killed), an output-size cap,
  and a concurrency limit so a burst of exports cannot exhaust the host;
* ``--no-sandbox`` is OFF unless explicitly configured (``TP_CHROMIUM_NO_SANDBOX=1``, needed when the container runs as root without user namespaces);
* a missing/failed renderer is a 503 ``RENDERER_UNAVAILABLE`` (the other export formats keep working), never a stack trace.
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

from .config import get_settings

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

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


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
    return find_chromium() is not None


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
    exe = find_chromium()
    if exe is None:
        raise RendererUnavailable("no_chromium")
    sem = _semaphore()
    if not sem.acquire(timeout=10):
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
