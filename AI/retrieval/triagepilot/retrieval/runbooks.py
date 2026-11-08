"""Bundled sample runbooks (tenant_id="global"). Written for the demo; generic IR guidance, not vendor docs."""

from __future__ import annotations

from .text import Document

_RUNBOOKS: list[tuple[str, str, list[str], str]] = [
    (
        "rb_phishing_triage",
        "Phishing email triage",
        ["T1566", "T1566.001", "T1566.002"],
        """# Phishing email triage
Use when an alert reports a suspicious email, attachment, link, or a user who clicked a link.

## Identify
Find the message and every recipient. Record sender, reply-to, subject, attachment hashes and URLs.
Check whether the sender domain is a lookalike of a company domain.

## Scope
Search mail and proxy logs for the same URL, domain or attachment hash across all users. Note who clicked or opened.

## Contain
Purge the message from mailboxes, block the URL/domain, and reset credentials for users who entered a password.
Treat a clicked credential-harvesting link as a credential exposure until proven otherwise.

## Follow up
Check for sign-ins from new locations for exposed accounts and for new inbox rules or MFA changes.""",
    ),
    (
        "rb_suspicious_powershell",
        "Suspicious PowerShell execution",
        ["T1059.001", "T1027", "T1105"],
        """# Suspicious PowerShell execution
Use for encoded commands, download cradles, hidden windows or PowerShell spawned by Office applications.

## Collect
Gather the full command line, parent process, user and host. Retrieve PowerShell script-block logs (event 4104)
to decode obfuscated or base64 content.

## Assess
Check downloaded URLs and domains against threat intel. A script that downloads and runs a payload from a
rarely seen domain is high risk. Administrators running signed maintenance scripts from a known path are lower risk.

## Contain
If malicious: isolate the host after approval, block the download domain, and collect the dropped files.

## Follow up
Look for persistence (scheduled tasks, run keys) and credential access on the same host in the next hour.""",
    ),
    (
        "rb_credential_dumping",
        "Credential dumping (LSASS and credential stores)",
        ["T1003", "T1003.001", "T1558.003"],
        """# Credential dumping
Use when a process reads LSASS memory, exports registry hives, or requests many service tickets.

## Verify
Confirm the accessing process, its signer and parent. Security and backup tools may legitimately read LSASS;
unknown or renamed binaries, and tools launched from temp folders, are suspicious.

## Scope
List every account that logged on to the host recently; those credentials should be treated as exposed.
Look for the same account authenticating to other hosts shortly afterward.

## Contain
Isolate the host after approval. Reset exposed credentials, starting with privileged accounts, and revoke sessions.

## Follow up
Hunt for pass-the-hash and remote service creation using the exposed accounts.""",
    ),
    (
        "rb_lateral_movement",
        "Lateral movement over SMB, RDP and WinRM",
        ["T1021", "T1021.001", "T1021.002", "T1021.006", "T1550.002", "T1570"],
        """# Lateral movement
Use when one account or source host authenticates to many hosts, or admin shares and remote services are used.

## Establish the path
Build the sequence: source host, account, destination hosts and times. Note service creation (event 7045),
admin share writes and new remote logons.

## Assess
Movement by a service account at unusual hours, or from a workstation to servers, is high risk. Expected
administration from a jump host is lower risk; confirm with the owning team.

## Contain
Disable or reset the account after approval and isolate the source host. Block the lateral tools or ports at the segment.

## Follow up
Check each destination host for dropped tools, new services and scheduled tasks.""",
    ),
    (
        "rb_ransomware_precursors",
        "Ransomware precursors and impact",
        ["T1486", "T1490", "T1562.001", "T1070.001"],
        """# Ransomware precursors
Use for shadow-copy deletion, backup tampering, security tools disabled, mass file renames, or encrypted file extensions.

## Act quickly
Treat confirmed encryption or recovery inhibition as critical. Isolate affected hosts after approval and
protect backups by disconnecting them from the network.

## Scope
Identify patient zero and the accounts used. Check for credential dumping and lateral movement before encryption.
Find the extent of encrypted files and shares.

## Communicate
Notify the incident commander and follow the customer's notification policy. Preserve evidence and logs.

## Recover
Restore from clean, isolated backups only after the intrusion path is closed.""",
    ),
    (
        "rb_brute_force_spraying",
        "Brute force and password spraying",
        ["T1110", "T1110.003", "T1078"],
        """# Brute force and password spraying
Use for bursts of failed logons, many accounts failing from one source, or a success after many failures.

## Differentiate
Brute force hits one account many times; password spraying tries one password across many accounts.
Check whether the source IP is a known scanner or appears in threat intel.

## Assess
A successful logon from the same source after failures is a likely compromise. Check MFA status and
whether the account is privileged.

## Contain
Block the source after approval, force a credential reset for any account that succeeded, and review its recent activity.

## Follow up
Review sign-ins from new locations and any mailbox rules or token grants created after the success.""",
    ),
    (
        "rb_identity_compromise",
        "Impossible travel and identity compromise",
        ["T1078", "T1078.004", "T1556", "T1098"],
        """# Identity compromise
Use for impossible-travel alerts, sign-ins without MFA, new MFA methods, or unusual privilege changes.

## Verify
Compare the two sign-in locations, devices and user agents. VPN or corporate egress points can explain apparent
travel. Contact the user through a separate channel.

## Assess
Privileged accounts, new MFA registrations and token grants following a risky sign-in raise severity.

## Contain
Revoke sessions and tokens, reset the password after approval, and require MFA re-registration if tampered.

## Follow up
Audit actions taken during the suspicious session, including mailbox rules, file downloads and role changes.""",
    ),
]


def _current_ids(techniques: list[str]) -> list[str]:
    """Each technique as the loaded ATT&CK release names it (triagepilot.enrichment.resolve(): revoked ids follow the bundle's revoked-by chain; no table is kept here).
    A bundled runbook must not cite an id the release cannot place, so that raises instead of shipping a stale reference."""
    from triagepilot.enrichment import resolve

    out: list[str] = []
    for t in techniques:
        r = resolve(t)
        if r.status in ("unknown", "deprecated") or not r.current_id:
            raise ValueError(f"bundled runbook cites {t!r}, which the loaded ATT&CK release reports as {r.status}")
        if r.current_id not in out:
            out.append(r.current_id)
    return out


def bundled_runbooks() -> list[Document]:
    return [
        Document(
            id=doc_id, tenant_id="global", title=title, text=text, kind="runbook",
            metadata={"techniques": _current_ids(techniques), "techniques_as_written": list(techniques), "source": "bundled-runbooks"}, version="1",
        )
        for doc_id, title, techniques, text in _RUNBOOKS
    ]
