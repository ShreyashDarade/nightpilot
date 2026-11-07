"""CISA Known Exploited Vulnerabilities (KEV) as intel observations, read from the real catalog in ``data/datasets/cisa-kev``.

One observation per catalog entry, keyed by CVE id. Every field comes from the entry itself; the only value we choose is
``KEV_CONFIDENCE``, a policy constant: CISA lists a CVE here only on evidence of active exploitation, so the listing is treated as
authoritative. ``verdict_for`` still caps a CVE at "suspicious" (a vulnerability is not malicious activity) and recognises the
"Known Exploited Vulnerability" summary prefix below.

Provenance on every observation: ``source`` is ``cisa-kev`` and ``license_ref`` carries the download URL and the catalog version from
MANIFEST.json. A missing or tampered file raises ``DatasetUnavailable``; there is no sample fallback.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from triagepilot_schemas import IntelObservation

from .datasets import Source, source, verified_file

KEV_SOURCE = "cisa-kev"
KEV_CONFIDENCE = 0.95
_FILE = "known_exploited_vulnerabilities.json"


def kev_source() -> Source:
    return source("cisa-kev")


def _date(value: str | None) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC) if value else None
    except ValueError:
        return None


def kev_observations() -> list[IntelObservation]:
    src = kev_source()
    with verified_file(src, _FILE).open(encoding="utf-8") as f:
        catalog = json.load(f)
    lic = f"CISA Known Exploited Vulnerabilities catalog (U.S. Government data), {src.urls[0]}, {src.version}"
    out: list[IntelObservation] = []
    for v in catalog["vulnerabilities"]:
        ransomware = v.get("knownRansomwareCampaignUse")
        summary = f"Known Exploited Vulnerability (CISA KEV): {v.get('vulnerabilityName', v['cveID'])}. {v.get('shortDescription', '')}".strip()
        if ransomware == "Known":
            summary += " Used in ransomware campaigns."
        out.append(
            IntelObservation(
                indicator=v["cveID"], type="cve", source=KEV_SOURCE, confidence=KEV_CONFIDENCE, first_seen=_date(v.get("dateAdded")),
                tlp="clear", summary=summary, license_ref=lic,
            )
        )
    return out
