"""Adjudication of the blind second-pass review (BUILD-TIME ONLY). Every boundary disagreement is recorded with a decision and a reason.

Rule fixed before adjudicating:
  * the reviewer found a real mistake in the first pass            -> ADOPT the reviewer's label
  * the first-pass rationale used a fact that the scenario INPUT lacked -> CLARIFY the input (add the field), keep the label, flag it for re-review
  * a genuine judgement call, or a label that depends on an org policy the reviewer could not see -> CONTESTED: keep the label, report metrics
    with and without contested scenarios
  * priority differences that do not cross the High boundary, and verdict differences                 -> MINOR: keep, recorded in the review file
"""

from __future__ import annotations

ADOPTED = {
    "wz_linux_cron_unknown": ("high", "true_positive",
                              "The blind reviewer was right: the cron job pipes a script from update-cdn.example, which the feed lists at confidence 0.6; the first pass overlooked the intel match."),
    "cl_console_login_new_geo": ("low", "insufficient_evidence",
                                 "Partially adopted: an MFA-protected console login with no impossible travel and a moderate anomaly score is low, not medium; verdict stays insufficient_evidence (new country alone does not show travel)."),
}

CLARIFIED = {
    "k8s_exec_prod_unknown_sa": "The first-pass rationale relied on the service account never having exec'd before, which the input did not say. Added first_time_for_principal=true; label unchanged; NOT re-reviewed blind.",
    "px_large_upload_unknown": "The first-pass rationale called the destination unapproved, which the input did not say. Added egress_allowlisted=false and new_destination_for_user=true; label unchanged; NOT re-reviewed blind.",
}

CONTESTED = {
    "wz_agent_disconnect_many_dc": "Three domain-controller agents going silent in sequence: reviewer says high (defence evasion), first pass medium (network fault or maintenance cannot be ruled out). Judgement call.",
    "cl_sg_open_ssh": "SSH opened to the world on a prod security group with no ticket: reviewer high, first pass medium (an exposure, not activity). Judgement call.",
    "cl_ec2_keypair_import": "Key pair import plus an instance launch in an unused region: reviewer high (resource abuse), first pass medium (could be a developer test). Judgement call.",
    "k8s_sandbox_egress_unlisted": "First pass is critical because a contained sandbox workload must have no egress (a product policy encoded as a forced rule); the reviewer, who could not see that policy, said medium. Policy-dependent label.",
}


def decision(sid: str, first: tuple[str, str], blind: tuple[str, str]) -> tuple[str, str]:
    """(status, resolution) for the review file."""
    if sid in ADOPTED:
        return "adopted_reviewer", ADOPTED[sid][2]
    if sid in CLARIFIED:
        return "input_clarified", CLARIFIED[sid]
    if sid in CONTESTED:
        return "contested", CONTESTED[sid]
    if first == blind:
        return "agree", "Both passes gave the same priority and verdict."
    if first[0] == blind[0]:
        return "minor_verdict_difference", "Same priority; the verdict differs (most are false_positive vs benign_true_positive, which are close in meaning). First pass kept."
    return "minor_priority_difference", "Priorities differ without crossing the High boundary; first pass kept (affects per-class metrics only)."


# ---------------------------------------------------------------- third pass: "blind-reviewer-3 (AI, independent context)", 30 scenarios, 5 per source, chosen by hash
# Run by the supervisor under opaque case ids with only events, assets, neighbours and intel (evals/answers/blind-review-3/). It is an AI
# reviewer, not a human: NO human has reviewed this set. Same adjudication rules as above. Note that this reviewer saw all 30 cases together, and
# in at least one case (case_04, case_14) used information from ANOTHER case, which a per-alert analyst would not have.
THIRD_REVIEWER = "blind-reviewer-3 (AI, independent context)"

ADOPTED_3 = {
    "k8s_sa_token_request": ("informational", "benign_true_positive",
                             "Adopted: a control-plane token controller creating a service-account token is routine; informational, not low. The reviewer was confident (high) and did not mark it contested."),
    "el_host_isolated_by_edr": ("informational", "benign_true_positive",
                                "Adopted: the event is a SOC response-action record (soc-l2 isolating a host), not detected activity; informational. The reviewer was confident (high)."),
    "wz_usb_mount": ("low", "insufficient_evidence",
                     "Verdict adopted: the key called it benign_true_positive (authorised), but nothing in the input says USB use is authorised; with no policy context or file-copy evidence the honest verdict is insufficient_evidence. Priority stays low."),
    "id_legacy_auth": ("medium", "insufficient_evidence",
                       "Verdict adopted: the first-pass rationale said MFA was enforced for the user, which the input does not state (only mfa_enabled=false). Legacy-protocol sign-in warrants review (medium) but malicious intent is not shown, so insufficient_evidence."),
}

CONTESTED_3 = {
    "el_office_child_cmd": "Crosses the High boundary. Word spawning a shell is a classic initial-execution signal (reviewer: high, conf medium) but there is no command line, network or follow-on activity (key: medium). Genuinely arguable; key kept.",
    "np_late_arriving_pair": "Crosses the High boundary. A successful sign-in from an address the feed lists at confidence 0.55 as a spray source (reviewer: high/true_positive) versus the key's medium/insufficient_evidence because MFA, prior failures and follow-on activity are all absent. Arguable; key kept. The first-pass note about a late-arriving failure burst described something not visible in the input.",
    "ch_cloud_privesc": "Both labels are in the High-or-above group; this affects Critical recall only. Privilege escalation to AdministratorAccess within minutes with no ticket (reviewer: critical, conf high), but the reviewer also drew on another case involving the same identity, which a per-alert analyst would not have. Key (high) kept.",
    "px_blocked_malware_category": "Key low (the proxy block worked) versus reviewer medium (check what started the request). The reviewer used another case's context. Arguable; key kept.",
    "px_phish_click_blocked": "Key low (blocked, nothing loaded) versus reviewer medium (a click on an intel-listed credential-phishing domain: check other recipients). The reviewer itself said low is arguable. Key kept.",
    "px_external_scanner_noise": "Key low versus reviewer informational for routine internet scanning (reviewer itself noted some analysts would say low). Key kept.",
}

MINOR_3 = {
    "el_installer_spawns_cmd": "Verdict wording only (false_positive vs benign_true_positive) on an authorised install; key kept.",
    "id_travel_vpn_user": "Informational vs low for a VPN-explained geo jump, and false_positive vs benign_true_positive; key kept.",
    "k8s_cluster_admin_binding_authorized": "Informational vs low: a sanctioned cluster-admin grant under a ticket still merits a glance; key kept (it does not page either way).",
}

ALL_CONTESTED = {**CONTESTED, **CONTESTED_3}
