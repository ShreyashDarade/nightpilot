"""Small bundled subset of MITRE ATT&CK Enterprise techniques (id, name, tactic, short summary).

Names and IDs follow ATT&CK (https://attack.mitre.org, CC BY 4.0 terms); the summaries here are our own
short paraphrases for offline context. This is a reference snapshot, not a complete matrix.
"""

from __future__ import annotations

from dataclasses import dataclass

ATTACK_VERSION = "bundled-subset-1"
ATTACK_SOURCE = "mitre-attack-bundled"
ATTACK_LICENSE = "MITRE ATT&CK terms of use (CC BY 4.0); subset snapshot"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    summary: str


_T = [
    ("T1566", "Phishing", "initial-access", "Messages with malicious attachments or links used to gain a foothold."),
    ("T1566.001", "Spearphishing Attachment", "initial-access", "Phishing email carrying a malicious file that the user opens."),
    ("T1566.002", "Spearphishing Link", "initial-access", "Phishing email with a link to a credential-harvesting or payload site."),
    ("T1190", "Exploit Public-Facing Application", "initial-access", "Exploiting a flaw in an internet-exposed service."),
    ("T1133", "External Remote Services", "initial-access", "Using VPN/RDP/remote gateways exposed to the internet."),
    ("T1078", "Valid Accounts", "defense-evasion", "Use of legitimate credentials, often stolen, to access systems."),
    ("T1078.004", "Cloud Accounts", "defense-evasion", "Use of valid cloud identity accounts to access cloud resources."),
    ("T1204.002", "Malicious File", "execution", "User is lured into running a malicious file."),
    ("T1059", "Command and Scripting Interpreter", "execution", "Abuse of shells and scripting engines to run commands."),
    ("T1059.001", "PowerShell", "execution", "PowerShell used to run commands, download payloads or load code in memory."),
    ("T1059.003", "Windows Command Shell", "execution", "cmd.exe used to run commands and batch scripts."),
    ("T1569.002", "Service Execution", "execution", "Running a payload by creating or starting a Windows service."),
    ("T1053.005", "Scheduled Task", "persistence", "Scheduled tasks used to run code at a time or on a trigger."),
    ("T1547.001", "Registry Run Keys / Startup Folder", "persistence", "Autostart entries used to persist across logons."),
    ("T1136", "Create Account", "persistence", "New local, domain or cloud account created to keep access."),
    ("T1098", "Account Manipulation", "persistence", "Changes to accounts (roles, keys, credentials) to keep or widen access."),
    ("T1548", "Abuse Elevation Control Mechanism", "privilege-escalation", "Bypassing UAC/sudo-style controls to gain higher privileges."),
    ("T1055", "Process Injection", "defense-evasion", "Running code inside another process to evade detection or gain privileges."),
    ("T1027", "Obfuscated Files or Information", "defense-evasion", "Encoding or packing content to hinder analysis."),
    ("T1218", "System Binary Proxy Execution", "defense-evasion", "Signed system binaries abused to run malicious content."),
    ("T1562.001", "Disable or Modify Tools", "defense-evasion", "Security tooling disabled or tampered with."),
    ("T1070.001", "Clear Windows Event Logs", "defense-evasion", "Event logs cleared to remove traces."),
    ("T1574", "Hijack Execution Flow", "persistence", "Hijacking how programs load or run (DLL search order, paths)."),
    ("T1003", "OS Credential Dumping", "credential-access", "Extracting credential material from the OS or its stores."),
    ("T1003.001", "LSASS Memory", "credential-access", "Reading LSASS process memory to obtain credentials."),
    ("T1110", "Brute Force", "credential-access", "Guessing passwords or keys against an account."),
    ("T1110.003", "Password Spraying", "credential-access", "One or few passwords tried against many accounts."),
    ("T1558.003", "Kerberoasting", "credential-access", "Requesting service tickets to crack service-account passwords offline."),
    ("T1552.001", "Credentials In Files", "credential-access", "Searching files for stored credentials."),
    ("T1556", "Modify Authentication Process", "credential-access", "Altering authentication mechanisms to obtain or bypass credentials."),
    ("T1087", "Account Discovery", "discovery", "Enumerating accounts on a system or domain."),
    ("T1083", "File and Directory Discovery", "discovery", "Enumerating files and folders."),
    ("T1021", "Remote Services", "lateral-movement", "Legitimate remote access services used to move between hosts."),
    ("T1021.001", "Remote Desktop Protocol", "lateral-movement", "RDP sessions used to move to other hosts."),
    ("T1021.002", "SMB/Windows Admin Shares", "lateral-movement", "Admin shares over SMB used to copy and run content remotely."),
    ("T1021.006", "Windows Remote Management", "lateral-movement", "WinRM used to run commands on remote hosts."),
    ("T1550.002", "Pass the Hash", "lateral-movement", "Authenticating with a captured NTLM hash instead of a password."),
    ("T1570", "Lateral Tool Transfer", "lateral-movement", "Copying tools or files between hosts inside the environment."),
    ("T1105", "Ingress Tool Transfer", "command-and-control", "Tools or payloads downloaded onto a compromised host."),
    ("T1071.001", "Web Protocols", "command-and-control", "C2 traffic blended into HTTP/HTTPS."),
    ("T1219", "Remote Access Software", "command-and-control", "Legitimate remote-access tools abused for control of a host."),
    ("T1041", "Exfiltration Over C2 Channel", "exfiltration", "Data sent out over the existing command-and-control channel."),
    ("T1567", "Exfiltration Over Web Service", "exfiltration", "Data sent to external web services."),
    ("T1530", "Data from Cloud Storage", "collection", "Accessing data in cloud object storage."),
    ("T1486", "Data Encrypted for Impact", "impact", "Files encrypted to disrupt availability, typically ransomware."),
    ("T1490", "Inhibit System Recovery", "impact", "Backups, shadow copies or recovery options removed or disabled."),
    ("T1496", "Resource Hijacking", "impact", "Compute resources abused, for example cryptocurrency mining."),
]

TECHNIQUES: dict[str, Technique] = {t[0]: Technique(*t) for t in _T}
