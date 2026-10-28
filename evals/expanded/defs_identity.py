"""Expanded set, part 3: identity (IdP sign-ins and directory changes), multi-source chains, and noisy / partial data."""

from __future__ import annotations

from evals.expanded.common import D, asset, e

C2 = "203.0.113.45"
SPRAY = "198.51.100.77"
STAGE = "update-cdn.example"
PHISH = "login-secure-acme.example"

# =============================================================== IDENTITY
D("id_travel_admin_nomfa", "identity", "impossible_travel", "malicious", "high", "true_positive",
  "A privileged administrator signed in from two countries ten minutes apart, the second without MFA.",
  [e("Impossible travel for administrator account", "auth_success", 0, ["T1078.004"], "high", user="admin-jdoe", ip=C2, impossible_travel=True, mfa_enabled=False, privileged=True)],
  [asset("user", "admin-jdoe", 85)], [C2])
D("id_travel_vpn_user", "identity", "impossible_travel", "benign_lookalike", "informational", "false_positive",
  "A standard user whose corporate VPN exit changed country mid-session: two sign-ins both with MFA from the company VPN provider's ranges.",
  [e("Impossible travel", "auth_success", 0, sev="medium", user="ned", ip="198.18.40.2", impossible_travel=True, mfa_enabled=True, privileged=False, vpn_exit=True)],
  [asset("user", "ned", 25)])
D("id_travel_exec_trip", "identity", "impossible_travel", "benign_lookalike", "low", "benign_true_positive",
  "An executive's login from a new country with MFA, matching a calendar-recorded business trip.",
  [e("Sign-in from new country", "auth_success", 0, sev="medium", user="exec-olga", ip="192.0.2.160", mfa_enabled=True, impossible_travel=False, anomaly_score=0.5, change_ticket="TRAVEL-912")],
  [asset("user", "exec-olga", 70)])
D("id_mfa_fatigue", "identity", "mfa", "malicious", "high", "true_positive",
  "Twenty-one MFA push denials in nine minutes followed by an approval and a sign-in from a residential proxy: MFA fatigue succeeded.",
  [e("MFA push denied (x21)", "auth_failed", 0, ["T1621"], "medium", user="pat", ip="192.0.2.161", failed_auth_count=21, mfa_enabled=True),
   e("MFA push approved; sign-in", "auth_success_after_failures", 9, ["T1078", "T1621"], "high", user="pat", ip="192.0.2.161", mfa_enabled=True, anomaly_score=0.8)],
  [asset("user", "pat", 45)])
D("id_mfa_single_deny", "identity", "mfa", "routine", "informational", "false_positive",
  "A single denied push the user explains as an accidental tap; no follow-up.",
  [e("MFA push denied", "auth_failed", 0, sev="low", user="quinn", ip="10.0.8.20", failed_auth_count=1, mfa_enabled=True)],
  [asset("user", "quinn", 25)])
D("id_spray_success", "identity", "password_spray", "malicious", "high", "true_positive",
  "Forty accounts failed from one address and one then logged in without MFA: a spray hit.",
  [e("Many accounts failed logon from one IP", "auth_failed", 0, ["T1110.003"], "medium", ip=SPRAY, failed_auth_count=40),
   e("Successful logon after repeated failures", "auth_success_after_failures", 12, ["T1078"], "high", user="svc-backup", ip=SPRAY, mfa_enabled=False)],
  [asset("user", "svc-backup", 60)], [SPRAY])
D("id_spray_all_failed", "identity", "password_spray", "malicious", "medium", "true_positive",
  "A spray of 35 accounts with zero successes: hostile but contained.",
  [e("Many accounts failed logon from one IP", "auth_failed", 0, ["T1110.003"], "medium", ip=SPRAY, failed_auth_count=35)], [], [SPRAY])
D("id_lockout_forgot", "identity", "lockout", "routine", "informational", "false_positive",
  "One user locked out after Monday morning password changes on three devices.",
  [e("Account locked out", "account_lockout", 0, sev="low", user="ross", ip="10.0.9.4", failed_auth_count=5)], [asset("user", "ross", 20)])
D("id_new_device_admin", "identity", "device", "malicious", "medium", "insufficient_evidence",
  "A new device registered for an admin account from a new network; could be a laptop refresh.",
  [e("New device registered for MFA", "device_registration", 0, ["T1098.005"], "medium", user="admin-ktan", ip="192.0.2.162", privileged=True, mfa_enabled=True)],
  [asset("user", "admin-ktan", 80)])
D("id_ca_policy_disabled", "identity", "policy", "malicious", "high", "true_positive",
  "The conditional-access policy requiring MFA for admins was disabled by an admin session from an unusual IP.",
  [e("Conditional access policy disabled", "policy_change", 0, ["T1556"], "high", user="admin-ktan", ip="192.0.2.162", privileged=True)],
  [asset("account", "tenant-policies", 95)])
D("id_ca_policy_change_ticket", "identity", "policy", "benign_lookalike", "informational", "benign_true_positive",
  "The same policy edited by the identity team to add a trusted location, with an approved change.",
  [e("Conditional access policy updated", "policy_change", 0, sev="medium", user="idm-lead", ip="10.0.2.12", privileged=True, change_ticket="CHG-2400", authorized_change=True)],
  [asset("account", "tenant-policies", 95)])
D("id_legacy_auth", "identity", "protocol", "malicious", "medium", "insufficient_evidence",
  "Legacy IMAP basic-auth sign-in for a user that has MFA enforced: a downgrade path attackers use.",
  [e("Legacy authentication sign-in", "auth_success", 0, ["T1078"], "medium", user="rita", ip="192.0.2.163", mfa_enabled=False)], [asset("user", "rita", 35)])
D("id_service_account_interactive", "identity", "service_account", "malicious", "medium", "insufficient_evidence",
  "A service account signed in interactively from a workstation: either a person using a shared credential or an intruder.",
  [e("Interactive sign-in by service account", "auth_success", 0, ["T1078.003"], "medium", user="svc-erp", host="ws-401", ip="10.0.12.40", privileged=False)],
  [asset("user", "svc-erp", 55)])
D("id_leaked_credentials", "identity", "credentials", "malicious", "high", "true_positive",
  "The identity provider flagged the user's credentials as found in a breach dump and a sign-in followed from a new device.",
  [e("User credentials leaked", "identity_risk", 0, ["T1078"], "high", user="sue", anomaly_score=0.7),
   e("Sign-in from new device", "auth_success", 20, ["T1078"], "medium", user="sue", ip="192.0.2.164", mfa_enabled=False)],
  [asset("user", "sue", 40)])
D("id_guest_privileged", "identity", "directory", "malicious", "high", "true_positive",
  "An external guest invited and immediately assigned Global Administrator by a compromised owner account.",
  [e("Guest user invited", "directory_change", 0, ["T1136.003"], "medium", user="owner-tl", ip="192.0.2.165"),
   e("Role assigned: Global Administrator", "role_assignment", 2, ["T1098.003"], "high", user="owner-tl", ip="192.0.2.165", privileged=True)],
  [asset("account", "tenant-roles", 95)])
D("id_pim_approved", "identity", "directory", "benign_lookalike", "informational", "benign_true_positive",
  "Just-in-time privileged role activated through PIM with an approval and ticket.",
  [e("Role activated via PIM", "role_assignment", 0, sev="low", user="adm-sys1", ip="10.0.2.30", privileged=True, change_ticket="CHG-2410", authorized_change=True, mfa_enabled=True)],
  [asset("user", "adm-sys1", 70)])
D("id_role_outside_pim", "identity", "directory", "malicious", "high", "true_positive",
  "A permanent privileged role granted directly, bypassing PIM, by an account that is not a role admin.",
  [e("Role assigned directly (bypass PIM)", "role_assignment", 0, ["T1098.003"], "high", user="dev-anna", ip="192.0.2.91", privileged=True)],
  [asset("account", "tenant-roles", 90)])
D("id_oauth_consent_risky", "identity", "oauth", "malicious", "high", "true_positive",
  "A user granted Mail.ReadWrite and offline_access to an unverified multi-tenant app registered yesterday.",
  [e("OAuth consent granted to unverified app", "consent_grant", 0, ["T1528"], "high", user="tina", ip="192.0.2.166", app_verified=False, scopes=["Mail.ReadWrite", "offline_access"])],
  [asset("user", "tina", 45)])
D("id_oauth_consent_known", "identity", "oauth", "benign_lookalike", "informational", "benign_true_positive",
  "Consent to the company's verified calendar integration.",
  [e("OAuth consent granted", "consent_grant", 0, sev="low", user="uno", ip="10.0.9.9", app_verified=True, scopes=["Calendars.Read"])], [asset("user", "uno", 25)])
D("id_mailbox_forward_external", "identity", "mailbox", "malicious", "high", "true_positive",
  "An inbox rule forwarding all mail to an external address and deleting the originals, created from a new location.",
  [e("Inbox rule: forward to external, delete original", "mailbox_rule", 0, ["T1114.003"], "high", user="vera", ip="192.0.2.167", external_forward=True)],
  [asset("user", "vera", 50)])
D("id_token_theft_anomaly", "identity", "token", "malicious", "high", "true_positive",
  "A refresh token replayed from a datacenter ASN seconds after the legitimate session from a corporate laptop.",
  [e("Anomalous token: replay from new ASN", "auth_success", 0, ["T1528", "T1550.001"], "high", user="wen", ip="192.0.2.168", anomaly_score=0.92, mfa_enabled=True)],
  [asset("user", "wen", 55)])
D("id_signin_risky_remediated", "identity", "risk", "routine", "low", "benign_true_positive",
  "A risky sign-in the user self-remediated with a password reset and MFA, closed by the IdP.",
  [e("Risky sign-in remediated", "identity_risk", 0, sev="medium", user="xavi", ip="203.0.113.201", mfa_enabled=True, anomaly_score=0.4)], [asset("user", "xavi", 30)])
D("id_admin_hours_normal", "identity", "baseline", "routine", "informational", "false_positive",
  "An administrator signing in during their usual working hours from the office, with MFA.",
  [e("Administrator sign-in", "auth_success", 0, sev="low", user="admin-lee", ip="10.0.2.40", mfa_enabled=True, privileged=True)], [asset("user", "admin-lee", 70)])
D("id_brute_single_user_many_ips", "identity", "password_spray", "malicious", "medium", "true_positive",
  "Slow-and-low attempts against one account from 30 addresses in a botnet pattern; none succeeded.",
  [e("Failed logons from many sources for one user", "auth_failed", 0, ["T1110.001"], "medium", user="finance-gwen", failed_auth_count=60, source_count=30)],
  [asset("user", "finance-gwen", 50)])
D("id_partial_user_only", "identity", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "A sign-in event with only a username and a 'failure' flag: no IP, no device, no result code.",
  [e("Sign-in event", "auth_failed", 0, sev="low", user="zed")])

# =============================================================== MULTI-STAGE CHAINS (cross-source)
D("ch_phish_to_cloud_exfil", "proxy", "chain_phish_cloud", "chain", "critical", "true_positive",
  "Phishing credential capture, a cloud console login from the attacker's address, access-key creation, then bulk S3 reads: complete takeover with data theft.",
  [e("Credential form POST to lookalike domain", "proxy_request", 0, ["T1566.002", "T1056.003"], "high", host="ws-501", user="alice", domain=PHISH, http_method="POST", src="proxy"),
   e("ConsoleLogin from new address", "auth_success", 25, ["T1078.004"], "high", user="alice", ip=C2, mfa_enabled=False, impossible_travel=True, src="cloudtrail"),
   e("CreateAccessKey", "cloud_audit", 28, ["T1098.001"], "high", user="alice", ip=C2, event_name="CreateAccessKey", src="cloudtrail"),
   e("GetObject bulk (903 objects)", "cloud_audit", 40, ["T1530", "T1567"], "critical", user="alice", ip=C2, event_name="GetObject", resource="customer-data-prod", anomaly_score=0.95, src="cloudtrail")],
  [asset("user", "alice", 60), asset("resource", "customer-data-prod", 92)], [PHISH, C2])
D("ch_k8s_to_cloud", "k8s_audit", "chain_k8s_cloud", "chain", "critical", "true_positive",
  "A shell in a production pod, a secrets sweep, then use of the harvested cloud credentials from outside: container breakout to cloud.",
  [e("Terminal shell in container", "process_start", 0, ["T1059.004", "T1609"], "high", host="node-09", user="root", container_id="c-9982", src="wazuh"),
   e("secrets list all namespaces", "k8s_audit", 4, ["T1552.007"], "high", user="system:serviceaccount:default:web", ip="10.20.7.3", k8s={"verb": "list", "resource": "secrets"}, src="k8s_audit"),
   e("AssumeRole with harvested credentials", "cloud_audit", 12, ["T1078.004"], "high", user="arn:aws:sts::111122223333:assumed-role/app/x", ip=C2, event_name="AssumeRole", src="cloudtrail")],
  [asset("host", "node-09", 80), asset("account", "111122223333", 95)], [C2])
D("ch_spray_mailbox_forward", "identity", "chain_identity_mail", "chain", "high", "true_positive",
  "A spray hit, then an inbox rule forwarding mail externally: business-email-compromise setup, contained to one mailbox so far.",
  [e("Successful logon after repeated failures", "auth_success_after_failures", 0, ["T1078", "T1110.003"], "high", user="vera", ip=SPRAY, mfa_enabled=False, failed_auth_count=40),
   e("Inbox rule: forward to external", "mailbox_rule", 6, ["T1114.003"], "high", user="vera", ip=SPRAY, external_forward=True)],
  [asset("user", "vera", 50)], [SPRAY])
D("ch_endpoint_ransom_full", "elastic", "chain_ransom", "chain", "critical", "true_positive",
  "Macro execution, credential dumping, lateral movement to the file server and encryption with shadow-copy deletion: ransomware campaign in progress.",
  [e("Suspicious Office child process", "process_start", 0, ["T1204.002", "T1059.001"], "high", host="ws-510", user="gus", source_risk_score=73),
   e("Credentials read from LSASS", "process_access", 10, ["T1003.001"], "critical", host="ws-510", user="gus", source_risk_score=99),
   e("Remote service creation over admin share", "service_install", 22, ["T1021.002"], "high", host="fs-07", user="gus", source_risk_score=73),
   e("Volume shadow copies deleted", "process_start", 35, ["T1490"], "critical", host="fs-07", user="gus", source_risk_score=99),
   e("Mass file encryption", "file_change", 36, ["T1486"], "critical", host="fs-07", user="gus", source_risk_score=99)],
  [asset("host", "ws-510", 40), asset("host", "fs-07", 85)])
D("ch_web_to_db", "wazuh", "chain_web_db", "chain", "critical", "true_positive",
  "A web shell, a database credential file read, then a bulk dump to an external IP: breach of the production database.",
  [e("New file in web root", "file_change", 0, ["T1505.003"], "high", host="web-07", user="www-data", rule_level=12),
   e("Database credential file read", "file_change", 5, ["T1552.001"], "high", host="web-07", user="www-data", rule_level=10),
   e("Bulk database export", "db_query", 9, ["T1213"], "critical", host="db-prod-05", user="app_rw", rule_level=12),
   e("Large outbound transfer", "network_conn", 12, ["T1041"], "critical", host="web-07", ip=C2, bytes_out=2_500_000_000, rule_level=13)],
  [asset("host", "web-07", 80), asset("host", "db-prod-05", 95)], [C2])
D("ch_insider_exfil", "proxy", "chain_insider", "chain", "high", "true_positive",
  "A departing employee's account bulk-downloads shares, then uploads to personal storage: policy-violating exfiltration, scoped to one user.",
  [e("Bulk file read on shares", "file_change", 0, ["T1039"], "medium", host="ws-520", user="leaver-hal", anomaly_score=0.8, src="elastic"),
   e("Large upload to file-sharing site", "proxy_request", 20, ["T1567.002"], "high", host="ws-520", user="leaver-hal", domain="files-share.example", bytes_out=900_000_000)],
  [asset("user", "leaver-hal", 40), asset("host", "ws-520", 30)])
D("ch_cloud_privesc", "cloud", "chain_iam", "chain", "high", "true_positive",
  "A developer key lists IAM, creates a new role with admin, and assumes it: privilege escalation in the cloud account.",
  [e("ListUsers/ListRoles", "cloud_audit", 0, ["T1087.004"], "low", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="ListRoles"),
   e("CreateRole + AttachRolePolicy AdministratorAccess", "cloud_audit", 3, ["T1098.003"], "high", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="AttachRolePolicy"),
   e("AssumeRole into new admin role", "cloud_audit", 4, ["T1078.004"], "high", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="AssumeRole")],
  [asset("account", "111122223333", 90)])
D("ch_benign_deploy_burst", "k8s_audit", "chain_benign", "chain", "informational", "benign_true_positive",
  "A pipeline deploy touches RBAC, secrets and pods in sequence, exactly the shape of an attack but authorised end to end.",
  [e("serviceaccounts create", "k8s_audit", 0, sev="low", user="system:serviceaccount:ci:deployer", ip="10.20.3.3", k8s={"verb": "create", "resource": "serviceaccounts"}, authorized_change=True, change_ticket="CHG-2420"),
   e("rolebindings create", "k8s_audit", 1, sev="low", user="system:serviceaccount:ci:deployer", ip="10.20.3.3", k8s={"verb": "create", "resource": "rolebindings"}, authorized_change=True, change_ticket="CHG-2420"),
   e("secrets create", "k8s_audit", 2, sev="low", user="system:serviceaccount:ci:deployer", ip="10.20.3.3", k8s={"verb": "create", "resource": "secrets"}, authorized_change=True, change_ticket="CHG-2420"),
   e("deployments create", "k8s_audit", 3, sev="low", user="system:serviceaccount:ci:deployer", ip="10.20.3.3", k8s={"verb": "create", "resource": "deployments"}, authorized_change=True, change_ticket="CHG-2420")],
  [asset("host", "k8s-stg-cluster", 40)])
D("ch_vuln_scan_then_login", "wazuh", "chain_benign", "chain", "informational", "benign_true_positive",
  "The authorised scanner probes a server and then logs in with the scan credential: looks like recon plus access but is the scheduled credentialed scan.",
  [e("Port scan from internal scanner", "network_conn", 0, sev="low", ip="10.0.5.20", known_scanner=True, authorized_scan=True, host="app-31"),
   e("Successful logon by scan account", "auth_success", 3, sev="low", user="svc-scan", ip="10.0.5.20", host="app-31", authorized_scan=True, mfa_enabled=False)],
  [asset("host", "app-31", 50)])
D("ch_supply_chain_ci", "proxy", "chain_supply", "chain", "high", "true_positive",
  "A CI runner downloads a build step from a newly seen domain, then pushes a modified artifact and contacts C2: poisoned pipeline.",
  [e("CI runner fetched script from newly seen domain", "proxy_request", 0, ["T1195.002"], "medium", host="ci-runner-20", domain=STAGE, src_zone="ci", egress_allowlisted=True),
   e("Artifact signed by CI key differs from source build", "artifact_check", 8, ["T1195.002"], "high", host="ci-runner-20", src="elastic", source_risk_score=73),
   e("Outbound beacon from CI runner", "network_conn", 12, ["T1071.001"], "high", host="ci-runner-20", ip=C2, src_zone="ci", egress_allowlisted=True)],
  [asset("host", "ci-runner-20", 60)], [STAGE, C2])
D("ch_lateral_dc", "elastic", "chain_lateral", "chain", "critical", "true_positive",
  "Kerberoasting, a service-account logon to a domain controller, then a DCSync: domain compromise.",
  [e("Kerberoasting - suspicious TGS volume", "auth_success", 0, ["T1558.003"], "medium", host="ws-530", user="svc-sql", source_risk_score=47),
   e("Service account logon to domain controller", "auth_success", 20, ["T1078.002"], "high", host="dc-01", user="svc-sql", source_risk_score=73),
   e("Directory replication request from non-DC (DCSync)", "directory_access", 24, ["T1003.006"], "critical", host="dc-01", user="svc-sql", source_risk_score=99)],
  [asset("host", "dc-01", 98), asset("host", "ws-530", 40)])
D("ch_two_unrelated_lows", "wazuh", "chain_benign", "chain", "low", "false_positive",
  "A failed login and a USB mount on the same laptop a day apart: not related, nothing to chain.",
  [e("Failed logon", "auth_failed", 0, sev="low", host="lt-077", user="una", failed_auth_count=1, rule_level=3),
   e("USB storage device mounted", "device_event", 600, sev="low", host="lt-077", user="una", rule_level=4)],
  [asset("host", "lt-077", 20)])

# =============================================================== NOISY / PARTIAL (more)
D("np_noevents_like", "wazuh", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "An alert with a title but zero retrievable detail beyond one empty event.",
  [e("Alert with no usable data", "alert", 0)])
D("np_contradictory_severity", "elastic", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "Native severity critical but rule risk score 5 and no entities: the source contradicts itself and offers nothing to verify.",
  [e("Endpoint alert", "alert", 0, sev="critical", source_risk_score=5)])
D("np_duplicate_flood", "wazuh", "noisy_partial", "noisy_partial", "informational", "false_positive",
  "The same 'file changed' rule firing 30 times in a minute on a log directory: a noisy rule on a rotating log.",
  [e("Integrity checksum changed: /var/log/app.log", "file_change", 0, sev="low", host="app-40", rule_level=7, rule_fired_times=30)], [asset("host", "app-40", 40)])
D("np_unknown_source_field_set", "proxy", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "A proxy event whose parsed fields are mostly vendor-specific extras the pipeline did not map.",
  [e("Proxy event", "proxy_request", 0, sev="medium", host="ws-540", vendor_a="x", vendor_b=7)], [asset("host", "ws-540", 30)])
D("np_late_arriving_pair", "identity", "noisy_partial", "noisy_partial", "medium", "insufficient_evidence",
  "A successful sign-in whose preceding failure burst arrived later and is not in the data: cannot tell spray from normal.",
  [e("Successful sign-in", "auth_success", 0, sev="medium", user="ziv", ip=SPRAY)], [asset("user", "ziv", 40)], [SPRAY])
D("np_expired_intel_ip", "proxy", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "Traffic to an address whose only intel record expired a year ago.",
  [e("Outbound connection to rarely seen IP", "network_conn", 0, ["T1071.001"], "medium", host="ws-550", ip="198.51.100.200")], [asset("host", "ws-550", 40)], ["198.51.100.200"])
