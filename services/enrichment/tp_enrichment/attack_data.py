"""Bundled subset of MITRE ATT&CK Enterprise techniques (id, name, tactics, short summary), with reference URLs.

Names and IDs follow ATT&CK (https://attack.mitre.org, CC BY 4.0 terms); the summaries are our own short paraphrases for
offline context. This is a reference snapshot, not the full matrix. Coverage is enforced by a test: every technique
referenced by the backend's seed data, the fixtures, the risk rules and the chain policy must be present here (with the
parent of every sub-technique we ship).
"""

from __future__ import annotations

from dataclasses import dataclass

ATTACK_VERSION = "bundled-subset-3"
ATTACK_SOURCE = "mitre-attack-bundled"
ATTACK_LICENSE = "MITRE ATT&CK terms of use (CC BY 4.0); subset snapshot"

TACTICS = (
    "reconnaissance", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
)


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    summary: str

    @property
    def tactic(self) -> str:
        """Primary (first) tactic; kept for callers that expect a single tactic."""
        return self.tactics[0]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    @property
    def parent_id(self) -> str | None:
        return self.id.split(".")[0] if "." in self.id else None


_IA, _EX, _PE, _PR, _DE, _CA = "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "credential-access"
_DI, _LM, _CO, _C2, _EF, _IM, _RC = "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact", "reconnaissance"
_VALID_ACCOUNT = (_DE, _PE, _PR, _IA)

_T: list[tuple[str, str, tuple[str, ...], str]] = [
    ("T1595", "Active Scanning", (_RC,), "Probing target infrastructure for open services and weaknesses."),
    ("T1566", "Phishing", (_IA,), "Messages with malicious attachments or links used to gain a foothold."),
    ("T1566.001", "Spearphishing Attachment", (_IA,), "Phishing email carrying a malicious file that the user opens."),
    ("T1566.002", "Spearphishing Link", (_IA,), "Phishing email with a link to a credential-harvesting or payload site."),
    ("T1190", "Exploit Public-Facing Application", (_IA,), "Exploiting a flaw in an internet-exposed service."),
    ("T1133", "External Remote Services", (_IA, _PE), "Using VPN/RDP/remote gateways exposed to the internet."),
    ("T1078", "Valid Accounts", _VALID_ACCOUNT, "Use of legitimate credentials, often stolen, to access systems."),
    ("T1078.004", "Cloud Accounts", _VALID_ACCOUNT, "Use of valid cloud identity accounts to access cloud resources."),
    ("T1204", "User Execution", (_EX,), "Relying on a user to run attacker-supplied content."),
    ("T1204.002", "Malicious File", (_EX,), "User is lured into running a malicious file."),
    ("T1059", "Command and Scripting Interpreter", (_EX,), "Abuse of shells and scripting engines to run commands."),
    ("T1059.001", "PowerShell", (_EX,), "PowerShell used to run commands, download payloads or load code in memory."),
    ("T1059.003", "Windows Command Shell", (_EX,), "cmd.exe used to run commands and batch scripts."),
    ("T1569", "System Services", (_EX,), "Abusing the service manager to run code."),
    ("T1569.002", "Service Execution", (_EX,), "Running a payload by creating or starting a Windows service."),
    ("T1053", "Scheduled Task/Job", (_EX, _PE, _PR), "Scheduling code to run at a time or on a trigger."),
    ("T1053.005", "Scheduled Task", (_EX, _PE, _PR), "Windows scheduled tasks used to run code at a time or on a trigger."),
    ("T1547", "Boot or Logon Autostart Execution", (_PE, _PR), "Configuring the system to run code at boot or logon."),
    ("T1547.001", "Registry Run Keys / Startup Folder", (_PE, _PR), "Autostart entries used to persist across logons."),
    ("T1136", "Create Account", (_PE,), "New local, domain or cloud account created to keep access."),
    ("T1136.001", "Local Account", (_PE,), "A local account created to keep access to a host."),
    ("T1098", "Account Manipulation", (_PE, _PR), "Changes to accounts (roles, keys, credentials) to keep or widen access."),
    ("T1548", "Abuse Elevation Control Mechanism", (_PR, _DE), "Bypassing UAC/sudo-style controls to gain higher privileges."),
    ("T1548.003", "Sudo and Sudo Caching", (_PR, _DE), "Abusing sudo configuration or cached credentials to run commands as another user."),
    ("T1068", "Exploitation for Privilege Escalation", (_PR,), "Exploiting a software flaw to gain higher privileges."),
    ("T1611", "Escape to Host", (_PR,), "Breaking out of a container or sandbox to reach the underlying host."),
    ("T1055", "Process Injection", (_DE, _PR), "Running code inside another process to evade detection or gain privileges."),
    ("T1027", "Obfuscated Files or Information", (_DE,), "Encoding or packing content to hinder analysis."),
    ("T1036", "Masquerading", (_DE,), "Making malicious content look legitimate by name, location or metadata."),
    ("T1014", "Rootkit", (_DE,), "Hiding the presence of malware or activity from the operating system."),
    ("T1218", "System Binary Proxy Execution", (_DE,), "Signed system binaries abused to run malicious content."),
    ("T1564", "Hide Artifacts", (_DE,), "Concealing files, processes or other artifacts from view."),
    ("T1562", "Impair Defenses", (_DE,), "Disabling or weakening security tooling and logging."),
    ("T1562.001", "Disable or Modify Tools", (_DE,), "Security tooling disabled or tampered with."),
    ("T1562.008", "Disable or Modify Cloud Logs", (_DE,), "Cloud audit logging stopped, deleted or filtered to hide activity."),
    ("T1070", "Indicator Removal", (_DE,), "Deleting or altering logs and other evidence of activity."),
    ("T1070.001", "Clear Windows Event Logs", (_DE,), "Event logs cleared to remove traces."),
    ("T1574", "Hijack Execution Flow", (_PE, _PR, _DE), "Hijacking how programs load or run (DLL search order, paths)."),
    ("T1003", "OS Credential Dumping", (_CA,), "Extracting credential material from the OS or its stores."),
    ("T1003.001", "LSASS Memory", (_CA,), "Reading LSASS process memory to obtain credentials."),
    ("T1110", "Brute Force", (_CA,), "Guessing passwords or keys against an account."),
    ("T1110.003", "Password Spraying", (_CA,), "One or few passwords tried against many accounts."),
    ("T1558", "Steal or Forge Kerberos Tickets", (_CA,), "Stealing or forging Kerberos tickets to authenticate as others."),
    ("T1558.003", "Kerberoasting", (_CA,), "Requesting service tickets to crack service-account passwords offline."),
    ("T1552", "Unsecured Credentials", (_CA,), "Finding credentials stored insecurely."),
    ("T1552.001", "Credentials In Files", (_CA,), "Searching files for stored credentials."),
    ("T1556", "Modify Authentication Process", (_CA, _DE, _PE), "Altering authentication mechanisms to obtain or bypass credentials."),
    ("T1087", "Account Discovery", (_DI,), "Enumerating accounts on a system or domain."),
    ("T1083", "File and Directory Discovery", (_DI,), "Enumerating files and folders."),
    ("T1082", "System Information Discovery", (_DI,), "Collecting details about the operating system and hardware."),
    ("T1018", "Remote System Discovery", (_DI,), "Listing other hosts reachable from a system."),
    ("T1046", "Network Service Discovery", (_DI,), "Scanning for services listening on remote hosts."),
    ("T1069", "Permission Groups Discovery", (_DI,), "Enumerating groups and roles to find privileged accounts."),
    ("T1021", "Remote Services", (_LM,), "Legitimate remote access services used to move between hosts."),
    ("T1021.001", "Remote Desktop Protocol", (_LM,), "RDP sessions used to move to other hosts."),
    ("T1021.002", "SMB/Windows Admin Shares", (_LM,), "Admin shares over SMB used to copy and run content remotely."),
    ("T1021.006", "Windows Remote Management", (_LM,), "WinRM used to run commands on remote hosts."),
    ("T1210", "Exploitation of Remote Services", (_LM,), "Exploiting a flaw in a remote service to reach another host."),
    ("T1550", "Use Alternate Authentication Material", (_DE, _LM), "Authenticating with captured hashes, tickets or tokens instead of passwords."),
    ("T1550.002", "Pass the Hash", (_DE, _LM), "Authenticating with a captured NTLM hash instead of a password."),
    ("T1570", "Lateral Tool Transfer", (_LM,), "Copying tools or files between hosts inside the environment."),
    ("T1105", "Ingress Tool Transfer", (_C2,), "Tools or payloads downloaded onto a compromised host."),
    ("T1071", "Application Layer Protocol", (_C2,), "Command-and-control traffic carried over common application protocols."),
    ("T1071.001", "Web Protocols", (_C2,), "C2 traffic blended into HTTP/HTTPS."),
    ("T1071.004", "DNS", (_C2,), "C2 traffic carried in DNS queries and responses."),
    ("T1571", "Non-Standard Port", (_C2,), "Using unusual ports for a protocol to evade simple filtering."),
    ("T1572", "Protocol Tunneling", (_C2,), "Wrapping one protocol inside another to hide or bypass controls."),
    ("T1219", "Remote Access Software", (_C2,), "Legitimate remote-access tools abused for control of a host."),
    ("T1005", "Data from Local System", (_CO,), "Collecting files from the compromised system."),
    ("T1074", "Data Staged", (_CO,), "Gathering data in one place before exfiltration."),
    ("T1213", "Data from Information Repositories", (_CO,), "Pulling data from wikis, ticketing systems or code repositories."),
    ("T1530", "Data from Cloud Storage", (_CO,), "Accessing data in cloud object storage."),
    ("T1041", "Exfiltration Over C2 Channel", (_EF,), "Data sent out over the existing command-and-control channel."),
    ("T1048", "Exfiltration Over Alternative Protocol", (_EF,), "Data sent out over a protocol other than the C2 channel."),
    ("T1567", "Exfiltration Over Web Service", (_EF,), "Data sent to external web services."),
    ("T1485", "Data Destruction", (_IM,), "Deleting or overwriting data to disrupt availability."),
    ("T1486", "Data Encrypted for Impact", (_IM,), "Files encrypted to disrupt availability, typically ransomware."),
    ("T1490", "Inhibit System Recovery", (_IM,), "Backups, shadow copies or recovery options removed or disabled."),
    ("T1496", "Resource Hijacking", (_IM,), "Compute resources abused, for example cryptocurrency mining."),
    ("T1565", "Data Manipulation", (_IM,), "Altering data to affect integrity or decisions."),
    ("T1565.001", "Stored Data Manipulation", (_IM,), "Altering data at rest to affect integrity."),
    ("T1003.006", "OS Credential Dumping: DCSync", (_CA,), "Abusing directory replication to pull password hashes from a domain controller."),
    ("T1098.001", "Account Manipulation: Additional Cloud Credentials", (_PE, _PR), "Adding keys or secrets to a cloud account to keep access."),
    ("T1098.003", "Account Manipulation: Additional Cloud Roles", (_PE, _PR), "Granting extra cloud roles or policies to widen access."),
    ("T1098.004", "Account Manipulation: SSH Authorized Keys", (_PE, _PR), "Adding SSH public keys to an account for persistent login."),
    ("T1098.005", "Account Manipulation: Device Registration", (_PE, _PR), "Registering an attacker-controlled device to pass multi-factor checks."),
    ("T1505", "Server Software Component", (_PE,), "Abusing extensible server software to keep access."),
    ("T1505.003", "Server Software Component: Web Shell", (_PE,), "A script on a web server that gives the attacker remote command execution."),
    ("T1053.003", "Scheduled Task/Job: Cron", (_EX, _PE, _PR), "Using cron to run code on a schedule on Linux or macOS."),
    ("T1052", "Exfiltration Over Physical Medium", (_EF,), "Data taken out on removable media."),
    ("T1052.001", "Exfiltration Over Physical Medium: Exfiltration over USB", (_EF,), "Data copied to a USB device."),
    ("T1574.002", "Hijack Execution Flow: DLL Side-Loading", (_PE, _PR, _DE), "A trusted program made to load an attacker's library."),
    ("T1047", "Windows Management Instrumentation", (_EX,), "WMI used to run commands locally or on remote hosts."),
    ("T1113", "Screen Capture", (_CO,), "Capturing what is shown on a screen."),
    ("T1555", "Credentials from Password Stores", (_CA,), "Reading credentials from stores kept by the system or applications."),
    ("T1555.003", "Credentials from Password Stores: Credentials from Web Browsers", (_CA,), "Reading saved logins from browser stores."),
    ("T1621", "Multi-Factor Authentication Request Generation", (_CA,), "Repeated MFA prompts sent until the user approves one."),
    ("T1078.002", "Valid Accounts: Domain Accounts", _VALID_ACCOUNT, "Using stolen domain accounts."),
    ("T1078.003", "Valid Accounts: Local Accounts", _VALID_ACCOUNT, "Using stolen local accounts."),
    ("T1136.003", "Create Account: Cloud Account", (_PE,), "Creating an account in a cloud or identity service."),
    ("T1528", "Steal Application Access Token", (_CA,), "Stealing OAuth or API tokens to act as a user or application."),
    ("T1114", "Email Collection", (_CO,), "Collecting email from mailboxes or servers."),
    ("T1114.003", "Email Collection: Email Forwarding Rule", (_CO,), "Rules that forward a mailbox's mail to another address."),
    ("T1550.001", "Use Alternate Authentication Material: Application Access Token", (_DE, _LM), "Using stolen application tokens to authenticate."),
    ("T1110.001", "Brute Force: Password Guessing", (_CA,), "Guessing passwords for a known account."),
    ("T1056", "Input Capture", (_CO, _CA), "Capturing what a user types or submits."),
    ("T1056.003", "Input Capture: Web Portal Capture", (_CO, _CA), "A fake login page that captures submitted credentials."),
    ("T1059.004", "Command and Scripting Interpreter: Unix Shell", (_EX,), "Running commands through a Unix shell."),
    ("T1609", "Container Administration Command", (_EX,), "Running commands inside a container through the container's administration interface."),
    ("T1610", "Deploy Container", (_DE, _EX), "Starting a container to run code or evade controls."),
    ("T1552.007", "Unsecured Credentials: Container API", (_CA,), "Credentials read from a container platform's API, such as secrets."),
    ("T1039", "Data from Network Shared Drive", (_CO,), "Collecting files from shared network drives."),
    ("T1567.002", "Exfiltration Over Web Service: Exfiltration to Cloud Storage", (_EF,), "Data uploaded to a cloud storage service."),
    ("T1087.004", "Account Discovery: Cloud Account", (_DI,), "Listing accounts in a cloud tenant."),
    ("T1195", "Supply Chain Compromise", (_IA,), "Tampering with products or delivery channels before they reach the victim."),
    ("T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain", (_IA,), "Tampering with software or its build and update path."),
    ("T1578", "Modify Cloud Compute Infrastructure", (_DE,), "Creating or changing cloud compute resources to evade defences."),
    ("T1578.002", "Modify Cloud Compute Infrastructure: Create Cloud Instance", (_DE,), "Launching new cloud instances, often in unused regions."),
    ("T1568", "Dynamic Resolution", (_C2,), "Command-and-control addresses computed or changed on the fly."),
    ("T1568.002", "Dynamic Resolution: Domain Generation Algorithms", (_C2,), "Algorithmically generated domains used for control traffic."),
    ("T1189", "Drive-by Compromise", (_IA,), "Compromise through a victim visiting a web page."),
    ("T1090", "Proxy", (_C2,), "Routing control traffic through intermediaries."),
    ("T1090.003", "Proxy: Multi-hop Proxy", (_C2,), "Chaining several proxies, such as Tor, to hide the source."),
    ("T1132", "Data Encoding", (_C2,), "Encoding control traffic to make it harder to inspect."),
    ("T1132.001", "Data Encoding: Standard Encoding", (_C2,), "Using standard encodings such as base64 in control traffic."),
]

TECHNIQUES: dict[str, Technique] = {t[0]: Technique(*t) for t in _T}


def tactics_of(technique_id: str) -> tuple[str, ...]:
    """Tactics for a technique id; a sub-technique we do not list falls back to its parent's tactics."""
    t = TECHNIQUES.get(technique_id) or TECHNIQUES.get(technique_id.split(".")[0])
    return t.tactics if t else ()
