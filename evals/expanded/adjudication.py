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
