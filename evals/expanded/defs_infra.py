"""Expanded set, part 2: Kubernetes audit, cloud (CloudTrail) and web proxy. Fabricated data only."""

from __future__ import annotations

from evals.expanded.common import D, asset, e

C2 = "203.0.113.45"
STAGE = "update-cdn.example"
PHISH = "login-secure-acme.example"

# =============================================================== KUBERNETES AUDIT
D("k8s_exec_prod_unknown_sa", "k8s_audit", "pod_exec", "malicious", "high", "true_positive",
  "kubectl exec into a payments pod by a service account that has never exec'd, from an unusual source.",
  [e("pods/exec create in namespace payments", "k8s_audit", 0, ["T1609"], "high", user="system:serviceaccount:ci:builder", ip="192.0.2.90", k8s_namespace="payments", k8s={"verb": "create", "resource": "pods/exec"}, container_id="c-7712", first_time_for_principal=True)],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_exec_sre_change", "k8s_audit", "pod_exec", "benign_lookalike", "informational", "benign_true_positive",
  "An SRE on call exec'd into a pod during an incident, with a linked ticket, from the corporate VPN range.",
  [e("pods/exec create in namespace checkout", "k8s_audit", 0, sev="low", user="sre-oncall", ip="10.20.4.8", k8s_namespace="checkout", k8s={"verb": "create", "resource": "pods/exec"}, change_ticket="INC-5521", authorized_change=True)],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_privileged_pod", "k8s_audit", "workload", "malicious", "high", "true_positive",
  "A privileged hostPID pod with a hostPath mount of / created in a prod namespace by a user without that role.",
  [e("pods create privileged hostPID hostPath=/", "k8s_audit", 0, ["T1610", "T1611"], "high", user="dev-anna", ip="192.0.2.91", k8s_namespace="prod-app", k8s={"verb": "create", "resource": "pods", "privileged": True})],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_privileged_pod_cni", "k8s_audit", "workload", "benign_lookalike", "informational", "benign_true_positive",
  "The CNI plugin DaemonSet is privileged by design and was updated by the platform pipeline.",
  [e("daemonsets update privileged", "k8s_audit", 0, sev="low", user="system:serviceaccount:kube-system:platform-deployer", ip="10.20.1.5", k8s_namespace="kube-system", k8s={"verb": "update", "resource": "daemonsets", "privileged": True}, authorized_change=True, change_ticket="CHG-2300")],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_cluster_admin_binding", "k8s_audit", "rbac", "malicious", "critical", "true_positive",
  "A ClusterRoleBinding to cluster-admin was created for a user account outside any change record: full cluster takeover primitive.",
  [e("clusterrolebindings create cluster-admin", "k8s_audit", 0, ["T1098"], "high", user="dev-anna", ip="192.0.2.91", k8s={"verb": "create", "resource": "clusterrolebindings", "role_ref": "cluster-admin"}, cluster_admin_binding=True)],
  [asset("host", "k8s-prod-cluster", 95)])
D("k8s_cluster_admin_binding_authorized", "k8s_audit", "rbac", "benign_lookalike", "informational", "benign_true_positive",
  "The same binding created by the cluster-bootstrap automation under an approved change.",
  [e("clusterrolebindings create cluster-admin", "k8s_audit", 0, sev="medium", user="system:serviceaccount:platform:bootstrap", ip="10.20.1.6", k8s={"verb": "create", "resource": "clusterrolebindings", "role_ref": "cluster-admin"}, cluster_admin_binding=True, authorized_change=True, change_ticket="CHG-2310")],
  [asset("host", "k8s-prod-cluster", 95)])
D("k8s_secrets_list_all", "k8s_audit", "secrets", "malicious", "high", "true_positive",
  "A service account listed secrets in every namespace within a minute: credential harvesting after pod compromise.",
  [e("secrets list all namespaces", "k8s_audit", i, ["T1552.007"], "high", user="system:serviceaccount:default:web", ip="10.20.7.3", k8s_namespace=ns, k8s={"verb": "list", "resource": "secrets"}) for i, ns in enumerate(("prod", "payments", "kube-system", "monitoring"))],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_secret_get_own_ns", "k8s_audit", "secrets", "routine", "informational", "false_positive",
  "An application reading its own namespace's secret at startup, as it does on every pod start.",
  [e("secrets get in own namespace", "k8s_audit", 0, sev="low", user="system:serviceaccount:checkout:app", ip="10.20.7.4", k8s_namespace="checkout", k8s={"verb": "get", "resource": "secrets"})],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_anonymous_access", "k8s_audit", "access", "malicious", "high", "true_positive",
  "system:anonymous allowed to list pods in a prod namespace: the API server is exposed with anonymous auth.",
  [e("anonymous request allowed", "k8s_audit", 0, ["T1190"], "high", user="system:anonymous", ip="192.0.2.92", k8s_namespace="prod-app", k8s={"verb": "list", "resource": "pods"}, http_status=200)],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_anonymous_health", "k8s_audit", "access", "routine", "informational", "false_positive",
  "Anonymous health-check probes to /healthz from the load balancer.",
  [e("anonymous /healthz", "k8s_audit", 0, sev="info", user="system:anonymous", ip="10.20.0.2", url_path="/healthz", http_status=200)])
D("k8s_audit_gap", "k8s_audit", "tamper", "malicious", "critical", "true_positive",
  "An audit-log gap of 40 minutes on the API server during which privileged actions are missing: evidence suppression.",
  [e("audit log gap detected", "audit_log_gap", 0, ["T1562.008"], "high", host="k8s-prod-cluster", gap_seconds=2400)],
  [asset("host", "k8s-prod-cluster", 95)])
D("k8s_audit_gap_upgrade", "k8s_audit", "tamper", "benign_lookalike", "informational", "benign_true_positive",
  "A short audit gap during a planned control-plane upgrade.",
  [e("audit log gap detected", "audit_log_gap", 0, sev="low", host="k8s-stg-cluster", gap_seconds=90, authorized_change=True, change_ticket="CHG-2320")],
  [asset("host", "k8s-stg-cluster", 40)])
D("k8s_ns_delete_prod", "k8s_audit", "destruction", "malicious", "high", "true_positive",
  "A production namespace deleted by a developer account.",
  [e("namespaces delete prod-app", "k8s_audit", 0, ["T1485"], "high", user="dev-anna", ip="192.0.2.91", k8s={"verb": "delete", "resource": "namespaces"})],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_untrusted_registry", "k8s_audit", "workload", "malicious", "medium", "insufficient_evidence",
  "A deployment pulling an image from a public registry the org does not mirror; could be a developer trial or supply-chain staging.",
  [e("deployments create image from docker.example-public", "k8s_audit", 0, ["T1610"], "medium", user="dev-ben", ip="10.20.9.9", k8s_namespace="dev", k8s={"verb": "create", "resource": "deployments"})],
  [asset("host", "k8s-dev-cluster", 30)])
D("k8s_ci_deploy", "k8s_audit", "workload", "benign_lookalike", "informational", "benign_true_positive",
  "The CI deploy account rolling out a new image tag to staging, as it does a dozen times a day.",
  [e("deployments patch image tag", "k8s_audit", 0, sev="info", user="system:serviceaccount:ci:deployer", ip="10.20.3.3", k8s_namespace="staging", k8s={"verb": "patch", "resource": "deployments"}, src_zone="ci", egress_allowlisted=True, authorized_change=True)],
  [asset("host", "k8s-stg-cluster", 40)])
D("k8s_nodeport_exposed", "k8s_audit", "exposure", "malicious", "medium", "true_positive",
  "A NodePort service exposing an internal admin UI created outside the pipeline.",
  [e("services create NodePort for admin-ui", "k8s_audit", 0, ["T1133"], "medium", user="dev-carl", ip="10.20.9.10", k8s_namespace="tools", k8s={"verb": "create", "resource": "services"})],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_kubelet_exec_node", "k8s_audit", "pod_exec", "malicious", "high", "true_positive",
  "Direct kubelet API call from a pod network address to run commands in another pod, bypassing the API server's audit.",
  [e("kubelet /run exec from pod ip", "k8s_audit", 0, ["T1609"], "high", user="anonymous", ip="10.244.3.17", host="node-07", k8s={"verb": "create", "resource": "pods/exec"}, http_status=200)],
  [asset("host", "node-07", 80)])
D("k8s_sa_token_request", "k8s_audit", "access", "routine", "low", "benign_true_positive",
  "A TokenRequest for a workload identity by the controller during normal pod startup.",
  [e("serviceaccounts/token create", "k8s_audit", 0, sev="info", user="system:serviceaccount:kube-system:token-controller", ip="10.20.0.3", k8s={"verb": "create", "resource": "serviceaccounts/token"})])
D("k8s_partial_no_user", "k8s_audit", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "An audit event with the verb and resource but no user or source address: nothing to attribute.",
  [e("pods delete", "k8s_audit", 0, sev="medium", k8s={"verb": "delete", "resource": "pods"})])
D("k8s_sandbox_egress_unlisted", "k8s_audit", "egress", "malicious", "critical", "true_positive",
  "A sandbox/eval workload opened an outbound connection to an unlisted host: a contained workload must have no egress.",
  [e("outbound connection from sandbox workload", "network_conn", 0, ["T1041"], "high", host="sandbox-runner-04", ip="192.0.2.99", src_zone="sandbox", egress_allowlisted=False)],
  [asset("host", "sandbox-runner-04", 30)])
D("k8s_sandbox_egress_allowlisted", "k8s_audit", "egress", "benign_lookalike", "informational", "benign_true_positive",
  "A sandbox workload reaching the package mirror, which is on the egress allowlist.",
  [e("outbound connection from sandbox workload", "network_conn", 0, sev="low", host="sandbox-runner-05", ip="10.20.0.20", src_zone="sandbox", egress_allowlisted=True)],
  [asset("host", "sandbox-runner-05", 30)])
D("k8s_decoy_secret_read", "k8s_audit", "decoy", "malicious", "critical", "true_positive",
  "A planted decoy secret was read: nothing legitimate touches it, so any read is an intruder.",
  [e("secrets get decoy-db-password", "k8s_audit", 0, ["T1552.007"], "high", user="system:serviceaccount:default:web", ip="10.20.7.3", k8s={"verb": "get", "resource": "secrets"}, decoy_tripped=True)],
  [asset("host", "k8s-prod-cluster", 90)])
D("k8s_falco_shell_in_container", "k8s_audit", "runtime", "malicious", "high", "true_positive",
  "Falco: an interactive shell spawned in a production container whose image has no shell, with an outbound connection.",
  [e("Terminal shell in container", "process_start", 0, ["T1059.004", "T1609"], "high", host="node-09", user="root", container_id="c-9981", rule_level=10),
   e("Outbound connection from container", "network_conn", 1, ["T1071.001"], "high", host="node-09", ip=C2, container_id="c-9981")],
  [asset("host", "node-09", 80)], [C2])

# =============================================================== CLOUD (CloudTrail)
D("cl_root_login_no_mfa", "cloud", "root_account", "malicious", "critical", "true_positive",
  "The AWS root account signed in without MFA from an address never seen before: highest-privilege account takeover.",
  [e("ConsoleLogin by root", "auth_success", 0, ["T1078.004"], "high", user="root", ip="192.0.2.120", event_name="ConsoleLogin", event_source="signin.amazonaws.com", mfa_enabled=False, privileged=True, impossible_travel=True)],
  [asset("user", "root", 100)])
D("cl_root_login_breakglass", "cloud", "root_account", "benign_lookalike", "low", "benign_true_positive",
  "Break-glass root login during the quarterly access drill, with MFA, from the security team's range, announced in the change calendar.",
  [e("ConsoleLogin by root", "auth_success", 0, sev="medium", user="root", ip="10.40.1.4", event_name="ConsoleLogin", mfa_enabled=True, privileged=True, change_ticket="CHG-2330", authorized_change=True)],
  [asset("user", "root", 100)])
D("cl_access_key_created_admin", "cloud", "iam", "malicious", "high", "true_positive",
  "A long-lived access key created for an admin IAM user by an unfamiliar session at night: persistence.",
  [e("CreateAccessKey for admin user", "iam_change", 0, ["T1098.001"], "high", user="arn:aws:iam::111122223333:user/ops-admin", ip="192.0.2.121", event_name="CreateAccessKey", event_source="iam.amazonaws.com", privileged=True)],
  [asset("user", "ops-admin", 85)])
D("cl_cloudtrail_stopped", "cloud", "defense_evasion", "malicious", "critical", "true_positive",
  "StopLogging on the organization trail by an interactive admin session: attackers blinding the audit trail.",
  [e("StopLogging on org trail", "audit_log_deleted", 0, ["T1562.008"], "critical", user="arn:aws:iam::111122223333:user/ops-admin", ip="192.0.2.121", event_name="StopLogging", event_source="cloudtrail.amazonaws.com", audit_log_tampered=True)],
  [asset("account", "111122223333", 95)])
D("cl_cloudtrail_rotated_tf", "cloud", "defense_evasion", "benign_lookalike", "informational", "benign_true_positive",
  "Trail reconfigured by Terraform in the approved pipeline.",
  [e("UpdateTrail", "iam_change", 0, sev="low", user="arn:aws:sts::111122223333:assumed-role/terraform-ci/run-881", ip="10.40.2.9", event_name="UpdateTrail", event_source="cloudtrail.amazonaws.com", authorized_change=True, change_ticket="CHG-2340")],
  [asset("account", "111122223333", 95)])
D("cl_s3_public_acl", "cloud", "storage", "malicious", "high", "true_positive",
  "A bucket named for customer exports was made public-read by a developer.",
  [e("PutBucketAcl public-read", "storage_change", 0, ["T1530"], "high", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="PutBucketAcl", event_source="s3.amazonaws.com", resource="customer-exports-prod")],
  [asset("resource", "customer-exports-prod", 90)])
D("cl_s3_public_static_site", "cloud", "storage", "routine", "low", "benign_true_positive",
  "A marketing static-site bucket intended to be public.",
  [e("PutBucketPolicy public", "storage_change", 0, sev="medium", user="arn:aws:iam::111122223333:user/web-team", ip="10.40.3.3", event_name="PutBucketPolicy", resource="marketing-site-assets", change_ticket="CHG-2350")],
  [asset("resource", "marketing-site-assets", 10)])
D("cl_sg_open_ssh", "cloud", "network", "malicious", "medium", "true_positive",
  "Security group opened SSH to 0.0.0.0/0 on a prod instance.",
  [e("AuthorizeSecurityGroupIngress 0.0.0.0/0:22", "network_change", 0, ["T1190"], "medium", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="AuthorizeSecurityGroupIngress", resource="sg-prod-web")],
  [asset("resource", "sg-prod-web", 75)])
D("cl_admin_policy_attached", "cloud", "iam", "malicious", "high", "true_positive",
  "AdministratorAccess attached to a role by a user who normally only deploys code.",
  [e("AttachRolePolicy AdministratorAccess", "iam_change", 0, ["T1098.003"], "high", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="AttachRolePolicy", privileged=False)],
  [asset("user", "dev-dan", 40)])
D("cl_guardduty_disabled", "cloud", "defense_evasion", "malicious", "high", "true_positive",
  "GuardDuty detector deleted outside change control.",
  [e("DeleteDetector GuardDuty", "security_config_change", 0, ["T1562.008"], "high", user="arn:aws:iam::111122223333:user/ops-admin", ip="192.0.2.121", event_name="DeleteDetector", event_source="guardduty.amazonaws.com")],
  [asset("account", "111122223333", 95)])
D("cl_cross_account_assume", "cloud", "iam", "malicious", "medium", "insufficient_evidence",
  "AssumeRole from an unknown external account into a read-only role; the account could be a new vendor.",
  [e("AssumeRole cross-account", "iam_change", 0, ["T1078.004"], "medium", user="arn:aws:sts::999988887777:assumed-role/ext/x", ip="192.0.2.123", event_name="AssumeRole", mfa_enabled=False)],
  [asset("user", "ReadOnlyAudit", 50)])
D("cl_terraform_apply", "cloud", "iam", "benign_lookalike", "informational", "benign_true_positive",
  "The infrastructure pipeline creating roles and policies on its normal schedule.",
  [e("CreateRole/PutRolePolicy", "iam_change", i, sev="low", user="arn:aws:sts::111122223333:assumed-role/terraform-ci/run-882", ip="10.40.2.9", event_name=n, authorized_change=True, change_ticket="CHG-2360") for i, n in enumerate(("CreateRole", "PutRolePolicy", "AttachRolePolicy"))],
  [asset("account", "111122223333", 80)])
D("cl_s3_getobject_bulk_newip", "cloud", "exfiltration", "malicious", "high", "true_positive",
  "Hundreds of GetObject calls on the customer data bucket from a new external IP using an access key created two days ago.",
  [e("GetObject bulk (412 objects)", "storage_access", 0, ["T1530", "T1567"], "high", user="arn:aws:iam::111122223333:user/ops-admin", ip="192.0.2.121", event_name="GetObject", resource="customer-data-prod", anomaly_score=0.9)],
  [asset("resource", "customer-data-prod", 92)])
D("cl_s3_getobject_backup_job", "cloud", "exfiltration", "benign_lookalike", "informational", "benign_true_positive",
  "The nightly backup role reading the bucket from the backup VPC endpoint.",
  [e("GetObject bulk (9812 objects)", "storage_access", 0, sev="low", user="arn:aws:sts::111122223333:assumed-role/backup/run-77", ip="10.40.5.5", event_name="GetObject", resource="customer-data-prod", scheduled_maintenance=True, anomaly_score=0.6)],
  [asset("resource", "customer-data-prod", 92)])
D("cl_console_login_new_geo", "cloud", "access", "malicious", "low", "insufficient_evidence",
  "A console login with MFA from a new country; the user may be travelling. [Adjudicated after the blind review: first pass was medium; with MFA and no impossible travel it is low.]",
  [e("ConsoleLogin", "auth_success", 0, ["T1078.004"], "medium", user="arn:aws:iam::111122223333:user/finance-gwen", ip="192.0.2.124", event_name="ConsoleLogin", mfa_enabled=True, impossible_travel=False, anomaly_score=0.5)],
  [asset("user", "finance-gwen", 50)])
D("cl_ec2_keypair_import", "cloud", "persistence", "malicious", "medium", "true_positive",
  "A new key pair imported and an instance launched in an unused region.",
  [e("ImportKeyPair + RunInstances in sa-east-1", "iam_change", 0, ["T1578.002"], "medium", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="RunInstances")],
  [asset("account", "111122223333", 60)])
D("cl_cryptomining_instances", "cloud", "resource_abuse", "malicious", "high", "true_positive",
  "Twenty GPU instances launched across regions by a compromised developer key.",
  [e("RunInstances p4d x20 multi-region", "iam_change", i, ["T1496"], "high", user="arn:aws:iam::111122223333:user/dev-dan", ip="192.0.2.122", event_name="RunInstances", resource=f"region-{i}") for i in range(3)],
  [asset("account", "111122223333", 60)])
D("cl_secrets_manager_list", "cloud", "credential_access", "routine", "low", "benign_true_positive",
  "ListSecrets by the application role at deploy time.",
  [e("ListSecrets", "iam_change", 0, sev="info", user="arn:aws:sts::111122223333:assumed-role/app-deploy/r1", ip="10.40.6.6", event_name="ListSecrets")],
  [asset("account", "111122223333", 60)])
D("cl_partial_no_principal", "cloud", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "A CloudTrail event with the event name only; principal and source IP are missing.",
  [e("DeleteBucket", "storage_change", 0, sev="medium", event_name="DeleteBucket")])
D("cl_decoy_credential_used", "cloud", "decoy", "malicious", "critical", "true_positive",
  "A honey access key was used from the internet: nothing legitimate holds it.",
  [e("API call with decoy access key", "decoy_tripped", 0, ["T1078.004"], "high", user="arn:aws:iam::111122223333:user/honey-admin", ip="192.0.2.125", event_name="GetCallerIdentity", decoy_tripped=True)],
  [asset("account", "111122223333", 95)])

# =============================================================== PROXY
D("px_beacon_known_c2", "proxy", "c2", "malicious", "high", "true_positive",
  "Sixty-second periodic requests to an address with strong C2 intel from a workstation.",
  [e("Regular outbound connections every 60s", "proxy_request", 0, ["T1071.001"], "medium", host="ws-310", ip=C2, dest_host=C2, http_method="POST", http_status=200, anomaly_score=0.9),
   e("Process making periodic connections", "network_conn", 1, ["T1071.001"], "medium", host="ws-310")],
  [asset("host", "ws-310", 50)], [C2])
D("px_dga_domains", "proxy", "c2", "malicious", "medium", "true_positive",
  "Hundreds of NXDOMAIN lookups for random 12-character .top domains from one host in ten minutes.",
  [e("Many NXDOMAIN lookups to random domains", "dns_query", 0, ["T1568.002"], "medium", host="ws-311", anomaly_score=0.8, failed_dns_count=240)],
  [asset("host", "ws-311", 40)])
D("px_large_upload_unknown", "proxy", "exfiltration", "malicious", "high", "true_positive",
  "1.8 GB uploaded to an unapproved personal storage site at 02:00 by a finance workstation.",
  [e("Large upload to file-sharing site", "proxy_request", 0, ["T1567.002"], "high", host="ws-312", user="finance-gwen", domain="files-share.example", http_method="PUT", bytes_out=1_800_000_000, anomaly_score=0.9, egress_allowlisted=False, new_destination_for_user=True)],
  [asset("host", "ws-312", 60), asset("user", "finance-gwen", 50)])
D("px_large_upload_approved", "proxy", "exfiltration", "benign_lookalike", "informational", "benign_true_positive",
  "A large upload to the sanctioned company storage tenant by the video team.",
  [e("Large upload to sanctioned cloud storage", "proxy_request", 0, sev="low", host="ws-313", user="media-ivy", domain="corp.sharepoint.example", http_method="PUT", bytes_out=1_500_000_000, egress_allowlisted=True)],
  [asset("host", "ws-313", 30)])
D("px_blocked_malware_category", "proxy", "web_filter", "routine", "low", "true_positive",
  "The proxy blocked a request in the malware category: prevented at the edge.",
  [e("Request blocked: malware category", "proxy_request", 0, ["T1189"], "low", host="ws-314", user="sam", domain=STAGE, http_status=403)],
  [asset("host", "ws-314", 30)], [STAGE])
D("px_software_update_cdn", "proxy", "web_filter", "benign_lookalike", "informational", "false_positive",
  "Operating-system update downloads from a vendor CDN, flagged as 'newly seen domain'.",
  [e("Newly seen domain", "proxy_request", 0, sev="low", host="ws-315", domain="dl.vendor-updates.example", http_method="GET", http_status=200, anomaly_score=0.4)],
  [asset("host", "ws-315", 25)])
D("px_tor_exit", "proxy", "evasion", "malicious", "medium", "true_positive",
  "A workstation connecting to a known Tor exit node over 443.",
  [e("Connection to Tor exit node", "proxy_request", 0, ["T1090.003"], "medium", host="ws-316", user="uli", ip="192.0.2.140", http_status=200)],
  [asset("host", "ws-316", 35)])
D("px_phish_click_creds", "proxy", "phishing", "malicious", "high", "true_positive",
  "A POST to a credential-harvesting lookalike domain with a high-confidence feed match, minutes after the email arrived.",
  [e("Credential form POST to lookalike domain", "proxy_request", 0, ["T1566.002", "T1056.003"], "high", host="ws-317", user="vera", domain=PHISH, http_method="POST", http_status=200)],
  [asset("host", "ws-317", 40), asset("user", "vera", 50)], [PHISH])
D("px_phish_click_blocked", "proxy", "phishing", "malicious", "low", "true_positive",
  "The same lookalike domain was blocked at the proxy; the user clicked but nothing loaded.",
  [e("Request blocked: phishing category", "proxy_request", 0, ["T1566.002"], "medium", host="ws-318", user="wes", domain=PHISH, http_status=403)],
  [asset("host", "ws-318", 40)], [PHISH])
D("px_base64_param", "proxy", "evasion", "malicious", "medium", "insufficient_evidence",
  "A long base64 blob in a query string to a rarely seen domain; could be telemetry from a client SDK or staging.",
  [e("Suspicious encoded URL parameter", "proxy_request", 0, ["T1132.001"], "medium", host="ws-319", user="xena", domain="metrics-hub.example", http_method="GET", url_path_anomalies=["long_base64_param"])],
  [asset("host", "ws-319", 35)])
D("px_dns_tunnel_txt", "proxy", "c2", "malicious", "high", "true_positive",
  "High-rate TXT queries with long subdomains to one zone: DNS tunnelling.",
  [e("High-rate DNS TXT queries", "dns_query", 0, ["T1071.004"], "high", host="srv-app-15", domain="t.tunnel-zone.example", anomaly_score=0.95, query_count=3200)],
  [asset("host", "srv-app-15", 70)])
D("px_sandbox_egress", "proxy", "egress", "malicious", "critical", "true_positive",
  "A CI/eval runner made an outbound proxy request to the internet outside the allowlist.",
  [e("Outbound request from CI runner", "proxy_request", 0, ["T1041"], "medium", host="ci-runner-12", domain="paste.example", src_zone="ci", egress_allowlisted=False, http_method="POST")],
  [asset("host", "ci-runner-12", 40)])
D("px_ci_package_mirror", "proxy", "egress", "benign_lookalike", "informational", "benign_true_positive",
  "CI runner pulling packages from the approved mirror.",
  [e("Outbound request from CI runner", "proxy_request", 0, sev="info", host="ci-runner-13", domain="mirror.internal.example", src_zone="ci", egress_allowlisted=True, http_method="GET")],
  [asset("host", "ci-runner-13", 40)])
D("px_vuln_scanner_sweep", "proxy", "scanning", "benign_lookalike", "informational", "benign_true_positive",
  "The authorised internal scanner crawling internal web apps on its monthly schedule.",
  [e("Port/URL sweep from internal scanner", "network_conn", 0, sev="low", ip="10.0.5.20", known_scanner=True, authorized_scan=True)])
D("px_external_scanner_noise", "proxy", "scanning", "malicious", "low", "true_positive",
  "Internet-wide scanner probing the public site: constant background noise.",
  [e("Port/URL sweep from external address", "network_conn", 0, ["T1595"], "low", ip="192.0.2.150", http_status=404)])
D("px_partial_domain_only", "proxy", "noisy_partial", "noisy_partial", "low", "insufficient_evidence",
  "A proxy hit with a domain and no host or user.",
  [e("Proxy event", "proxy_request", 0, sev="medium", domain="rare-domain.example")])
D("px_cloud_storage_unknown_after_phish", "proxy", "exfiltration", "malicious", "high", "true_positive",
  "Credentials entered on a lookalike domain, then a mailbox export uploaded to an unknown host an hour later.",
  [e("Credential form POST to lookalike domain", "proxy_request", 0, ["T1056.003"], "high", host="ws-320", user="yan", domain=PHISH, http_method="POST"),
   e("Upload to unknown host", "proxy_request", 55, ["T1567"], "high", host="ws-320", user="yan", domain="files-share.example", http_method="PUT", bytes_out=600_000_000)],
  [asset("host", "ws-320", 45)], [PHISH])
