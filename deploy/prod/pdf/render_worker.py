"""The one place WeasyPrint is called (lane T): HTML bytes in, PDF bytes out, with nothing allowed to load.

render_service.py imports this module ONCE at boot (WeasyPrint's import costs ~4 s: cffi parses the Pango bindings), warms the font cache with a self-test render,
and then runs every request in a forked child of that warm process, so a request pays milliseconds, not seconds, for the interpreter and the libraries,
and still gets a process of its own that is killed at the deadline.

Nothing is fetched: the only URL scheme the document may use is ``data:`` (inline images/fonts); every other reference (http, https, file, ftp, relative
paths) is refused by WeasyPrint's own URLFetcher (allowed_protocols) and the render continues without that resource. No redirects, no base URL.
"""

from __future__ import annotations

from weasyprint import HTML
from weasyprint.urls import URLFetcher

_FETCHER = URLFetcher(allowed_protocols={"data"}, allow_redirects=False, timeout=1)


def to_pdf(html: bytes) -> bytes:
    return HTML(string=html.decode("utf-8", errors="replace"), url_fetcher=_FETCHER).write_pdf()
