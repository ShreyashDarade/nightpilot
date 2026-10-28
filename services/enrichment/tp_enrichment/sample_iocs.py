"""Synthetic sample IOCs for the offline demo.

Everything here is fabricated for testing: IPs are RFC 5737 documentation ranges, domains use
reserved/example-style names, hashes are made up. They are NOT real threat intelligence.
"""

from __future__ import annotations

from datetime import UTC, datetime

from triagepilot_schemas import IntelObservation

SAMPLE_SOURCE_NOTE = "synthetic sample data for the TriagePilot offline demo"


def _d(y: int, m: int, d: int) -> datetime:
    return datetime(y, m, d, tzinfo=UTC)


def sample_observations() -> list[IntelObservation]:
    lic = "synthetic-demo (no third-party data)"
    return [
        IntelObservation(
            indicator="203.0.113.45", type="ip", source="demo-feed-alpha", confidence=0.9,
            first_seen=_d(2026, 9, 1), last_seen=_d(2026, 10, 25), expiry=_d(2027, 1, 1), tlp="green",
            summary="Sample C2 server used by a phishing-to-ransomware chain (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="203.0.113.45", type="ip", source="demo-feed-beta", confidence=0.7,
            first_seen=_d(2026, 9, 10), last_seen=_d(2026, 10, 20), expiry=_d(2027, 1, 1), tlp="clear",
            summary="Second independent report of the same sample C2 address (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="198.51.100.77", type="ip", source="demo-feed-alpha", confidence=0.55,
            first_seen=_d(2026, 7, 1), last_seen=_d(2026, 9, 30), expiry=_d(2026, 12, 31), tlp="clear",
            summary="Sample password-spraying source (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="198.51.100.200", type="ip", source="demo-feed-alpha", confidence=0.8,
            first_seen=_d(2025, 1, 1), last_seen=_d(2025, 3, 1), expiry=_d(2025, 6, 1), tlp="clear",
            summary="Expired sample indicator; kept to exercise freshness handling (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="login-secure-acme.example", type="domain", source="demo-feed-alpha", confidence=0.85,
            first_seen=_d(2026, 10, 1), last_seen=_d(2026, 10, 24), expiry=_d(2027, 1, 1), tlp="amber",
            summary="Sample credential-harvesting lookalike domain (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="update-cdn.example", type="domain", source="demo-feed-beta", confidence=0.6,
            first_seen=_d(2026, 8, 1), last_seen=_d(2026, 10, 1), expiry=_d(2027, 2, 1), tlp="clear",
            summary="Sample payload-staging domain (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="http://update-cdn.example/stage2.ps1", type="url", source="demo-feed-beta", confidence=0.75,
            first_seen=_d(2026, 10, 2), last_seen=_d(2026, 10, 22), expiry=_d(2027, 1, 1), tlp="clear",
            summary="Sample PowerShell stager URL (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", type="file_hash",
            source="demo-feed-alpha", confidence=0.95, first_seen=_d(2026, 9, 15), last_seen=_d(2026, 10, 23),
            expiry=_d(2027, 3, 1), tlp="clear",
            summary="Sample ransomware dropper hash (synthetic, not a real file).", license_ref=lic,
        ),
        # Aligned with the backend's seed data (documentation ranges / example domains; all synthetic).
        IntelObservation(
            indicator="198.51.100.23", type="ip", source="demo-feed-alpha", confidence=0.85,
            first_seen=_d(2026, 9, 20), last_seen=_d(2026, 10, 27), expiry=_d(2027, 1, 1), tlp="green",
            summary="Sample command-and-control address seen in the seeded phishing chain (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="203.0.113.77", type="ip", source="demo-feed-beta", confidence=0.65,
            first_seen=_d(2026, 9, 5), last_seen=_d(2026, 10, 15), expiry=_d(2027, 1, 1), tlp="clear",
            summary="Sample suspicious external address (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="198.51.100.99", type="ip", source="demo-feed-alpha", confidence=0.6,
            first_seen=_d(2026, 8, 12), last_seen=_d(2026, 10, 10), expiry=_d(2027, 1, 1), tlp="clear",
            summary="Sample scanning source (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="192.0.2.44", type="ip", source="demo-feed-beta", confidence=0.5,
            first_seen=_d(2026, 10, 1), last_seen=_d(2026, 10, 27), expiry=_d(2027, 1, 1), tlp="clear",
            summary="Sample source of malformed web requests (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="login-acme-secure.example", type="domain", source="demo-feed-alpha", confidence=0.88,
            first_seen=_d(2026, 10, 10), last_seen=_d(2026, 10, 27), expiry=_d(2027, 1, 1), tlp="amber",
            summary="Sample credential-harvesting lookalike of a customer login page (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="login-globex-secure.example", type="domain", source="demo-feed-alpha", confidence=0.88,
            first_seen=_d(2026, 10, 10), last_seen=_d(2026, 10, 27), expiry=_d(2027, 1, 1), tlp="amber",
            summary="Sample credential-harvesting lookalike of a customer login page (synthetic).", license_ref=lic,
        ),
        IntelObservation(
            indicator="CVE-2026-0001", type="cve", source="demo-feed-gamma", confidence=0.9,
            first_seen=_d(2026, 8, 1), last_seen=_d(2026, 10, 20), expiry=None, tlp="clear",
            summary="Sample CVE listed as known exploited (synthetic identifier).", license_ref=lic,
        ),
    ]
