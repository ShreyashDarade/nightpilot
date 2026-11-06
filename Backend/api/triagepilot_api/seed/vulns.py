"""Seeded vulnerability + saved-hunt data (fictional exposure on the seeded hosts; CVE facts paraphrased, not authoritative)."""

from __future__ import annotations

# (host, cve, cvss, exploited_status, patch_state, days_ago, summary)
VULNS: dict[str, list[tuple[str, str, float, str, str, int, str]]] = {
    "tnt_acme": [
        ("acme-dc-01", "CVE-2020-1472", 10.0, "known_exploited", "patch_available", 2,
         "Netlogon privilege escalation (Zerologon) allowing domain controller takeover; enforcement-mode patch pending."),
        ("acme-web-01", "CVE-2021-44228", 10.0, "known_exploited", "mitigated", 40,
         "Log4j JNDI remote code execution; mitigated by removing the vulnerable class, upgrade scheduled."),
        ("acme-web-01", "CVE-2024-6387", 8.1, "poc_available", "patch_available", 6,
         "OpenSSH signal handler race (regreSSHion) with public proof-of-concept; patch available."),
        ("acme-mail-01", "CVE-2023-23397", 9.8, "known_exploited", "patched", 90,
         "Outlook NTLM credential leak via crafted reminder; patched."),
        ("acme-fs-02", "CVE-2021-34527", 8.8, "known_exploited", "mitigated", 55,
         "Print spooler remote code execution (PrintNightmare); spooler disabled on this server."),
        ("acme-fs-02", "CVE-2020-0796", 10.0, "poc_available", "unpatched", 14, "SMBv3 compression remote code execution (SMBGhost)."),
        ("acme-vpn-01", "CVE-2023-4966", 9.4, "known_exploited", "patched", 70, "Session token disclosure on the VPN gateway (Citrix Bleed class); patched."),
        ("acme-db-01", "CVE-2022-1292", 9.8, "none_known", "patch_available", 21, "OpenSSL c_rehash command injection; no known exploitation."),
        ("acme-pos-07", "CVE-2019-0708", 9.8, "known_exploited", "unpatched", 120, "RDP remote code execution (BlueKeep) on a legacy point-of-sale terminal."),
    ],
    "tnt_globex": [
        ("glx-ehr-01", "CVE-2022-22965", 9.8, "known_exploited", "patch_available", 3,
         "Spring Framework data binding remote code execution (Spring4Shell) on the EHR application tier."),
        ("glx-ad-01", "CVE-2020-1472", 10.0, "known_exploited", "patched", 100, "Netlogon privilege escalation (Zerologon); patched and enforced."),
        ("glx-ad-01", "CVE-2021-42278", 8.8, "poc_available", "patched", 60, "Domain controller name impersonation (noPac chain); patched."),
        ("glx-pacs-01", "CVE-2017-0144", 8.1, "known_exploited", "unpatched", 200, "SMBv1 remote code execution (EternalBlue) on a legacy imaging server."),
        ("glx-web-01", "CVE-2021-44228", 10.0, "known_exploited", "patched", 45, "Log4j JNDI remote code execution; upgraded."),
        ("glx-lab-03", "CVE-2023-44487", 7.5, "none_known", "patch_available", 12, "HTTP/2 rapid reset denial of service; vendor patch available."),
        ("glx-vpn-01", "CVE-2023-4966", 9.4, "known_exploited", "patched", 65, "Session token disclosure on the VPN gateway; patched."),
        ("glx-mail-01", "CVE-2022-41082", 8.8, "known_exploited", "mitigated", 80, "Exchange remote code execution (ProxyNotShell); URL-rewrite mitigation applied."),
    ],
}

_Q = {"group_by": "host", "limit": 200}
# (name, description, query, window_relative, params, techniques)
HUNTS: list[tuple[str, str, dict, str, list[dict], list[str]]] = [
    ("PowerShell execution", "Encoded or hidden PowerShell across all hosts.",
     {"filters": {"technique": "T1059.001"}, "text": None, **_Q}, "7d", [], ["T1059.001"]),
    ("Everything one account touched", "All events involving a user. Parameter: user.",
     {"filters": {"user": "{{user}}"}, "text": None, "group_by": "event_type", "limit": 200}, "7d",
     [{"name": "user", "description": "Account name, e.g. a username from an alert", "default": "bob.smith"}], []),
    ("Egress through the package proxy", "Requests via the package-registry cache, including non-allowlisted paths.",
     {"filters": {"event_type": "proxy_request"}, "text": "pkg-registry", "group_by": "host", "limit": 200}, "7d", [], ["T1190"]),
]
