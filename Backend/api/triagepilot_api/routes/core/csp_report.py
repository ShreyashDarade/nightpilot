"""``POST /csp-report``: where a browser sends a Content-Security-Policy violation report (the policy's ``report-uri`` / ``report-to``). No login (a browser sends it unprompted), so it is bounded
on every side:

* per client IP (``csp`` rate-limit category, default 20 a minute) and for the whole API (default 300 a minute): a flood can neither fill the log nor push real violations out of it. Over the
  per-IP limit the answer is 429; over the global limit the report is dropped with the usual 204 (nothing tells an attacker which cap they hit) and counted;
* the body is read up to 16 KiB; what is logged is a handful of fields, each cut to 120 characters, reduced to printable ASCII (no log injection), with the query string and fragment of every URL
  removed (a URL in a report can carry a token);
* the metric label is a known CSP directive name or ``other`` (no unbounded cardinality);
* admission control sheds this path first when the process is busy (``core.admission.TIER2_PREFIXES``).
Both report formats are read: the classic ``{"csp-report": {...}}`` of ``report-uri`` and the Reporting API list of ``report-to``.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from fastapi import APIRouter, Depends, Request, Response

from triagepilot_api.core import metrics
from triagepilot_api.core.rate_limit import check, limit_ip

MAX_REPORT_BYTES = 16 * 1024
FIELD_CHARS = 120
DIRECTIVES = frozenset({
    "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src", "object-src",
    "frame-src", "child-src", "worker-src", "manifest-src", "base-uri", "form-action", "frame-ancestors", "navigate-to", "upgrade-insecure-requests", "require-trusted-types-for", "trusted-types",
    "sandbox", "report-uri", "report-to"})
_NOT_PRINTABLE = re.compile(r"[^\x20-\x7e]")
log = logging.getLogger("triagepilot.csp")

router = APIRouter(tags=["security"], include_in_schema=False)


def _text(value: Any) -> str:  # noqa: ANN401
    return _NOT_PRINTABLE.sub("?", str(value if value is not None else ""))[:FIELD_CHARS]


def _url(value: Any) -> str:  # noqa: ANN401
    """A URL without its query string and fragment (they can carry tokens), or a keyword such as ``inline`` / ``eval`` unchanged."""
    return _text(re.split(r"[?#]", str(value or ""), maxsplit=1)[0])


def parse(raw: bytes) -> dict[str, str] | None:
    """The fields worth logging from either report format, or None when the body is not a CSP report."""
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    body: Any = None
    if isinstance(doc, dict) and isinstance(doc.get("csp-report"), dict):
        r = doc["csp-report"]
        body = {"directive": r.get("effective-directive") or r.get("violated-directive"), "blocked": r.get("blocked-uri"), "document": r.get("document-uri"), "source": r.get("source-file"),
                "line": r.get("line-number"), "disposition": r.get("disposition")}
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict) and item.get("type") == "csp-violation" and isinstance(item.get("body"), dict):
                r = item["body"]
                body = {"directive": r.get("effectiveDirective") or r.get("violatedDirective"), "blocked": r.get("blockedURL"), "document": r.get("documentURL"), "source": r.get("sourceFile"),
                        "line": r.get("lineNumber"), "disposition": r.get("disposition")}
                break
    if body is None:
        return None
    directive = _text(body["directive"]).split(" ", 1)[0].lower()
    return {"directive": directive if directive in DIRECTIVES else "other", "blocked": _url(body["blocked"]), "document": _url(body["document"]), "source": _url(body["source"]),
            "line": _text(body["line"])[:10], "disposition": _text(body["disposition"])[:10]}


@router.post("/csp-report", status_code=204, dependencies=[Depends(limit_ip("csp"))])
async def csp_report(request: Request) -> Response:
    raw = await request.body()
    if len(raw) > MAX_REPORT_BYTES:
        return Response(status_code=413)
    fields = parse(raw)
    if fields is None:
        metrics.CSP_REPORTS.labels("unreadable").inc()
        return Response(status_code=204)
    decision = check("csp", "tenant", "all")  # the whole API shares one budget: many addresses together cannot flood the log either
    if decision is not None and not decision.allowed:
        metrics.CSP_REPORTS.labels("dropped").inc()
        return Response(status_code=204)
    metrics.CSP_REPORTS.labels(fields["directive"]).inc()
    log.warning("csp violation directive=%s blocked=%s document=%s source=%s line=%s disposition=%s", fields["directive"], fields["blocked"], fields["document"], fields["source"],
                fields["line"], fields["disposition"])
    return Response(status_code=204)
