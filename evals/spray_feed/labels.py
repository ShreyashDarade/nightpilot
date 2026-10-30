"""Labels for `spray-feed-v1`. BUILD-TIME ONLY: the runner never imports this module; the answer key it produces lives in evals/answers/.

WRITTEN BEFORE risk-policy-1.5 existed and before any of these scenarios was scored. Every label comes from analyst reasoning about the activity and its context (what a SOC should do
with this alert), never from an engine's output, and uses the same rule as expanded-v2 (evals/expanded/common.py):
  medium         suspicious, needs review, limited blast radius          low   weak signal, noisy, hygiene          informational  expected or benign, must not page anyone
  verdict: true_positive (hostile) | benign_true_positive (real but authorized / expected) | false_positive (the detection is wrong / not a security event)
Priority is judged for ONE alert: the failed authentications of one (rule, event type, host) group (what an fp2 fingerprint would hold, users rolled up). A success after the failures
(spray_then_success) is a separate alert and is OUT OF SCOPE for v1, so no label here goes above medium.

`known_limit` marks a positive that a 1 h per-source-address window cannot see BY DESIGN (it needs a per-host baseline); it is reported separately and is not part of the acceptance bar.
`allowlist` says the scenario's source address carries the tenant's shared-egress / authorized-scanner label; the same activity is also present WITHOUT the label.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Label:
    family: str
    priority: str
    verdict: str
    why: str
    known_limit: str | None = None


LABELS: dict[str, Label] = {
    # ------------------------------------------------------------------ hostile: one address trying many accounts
    "sp_ssh_spray_12": Label("ssh_spray", "medium", "true_positive",
                             "Twelve different login names guessed from one internet address in four minutes is password spraying, not a typo. No account is confirmed, so contained: review and block."),
    "sp_ssh_spray_20": Label("ssh_spray", "medium", "true_positive", "Twenty names from one internet address in under two minutes: automated spraying against a public SSH host; no foothold, review and block."),
    "sp_ssh_spray_40": Label("ssh_spray", "medium", "true_positive", "Forty names from one address in two minutes: the textbook spray. Hostile but contained, same call as the identity spray without a success (expanded-v2 id_spray_all_failed)."),
    "sp_ssh_spray_60_freq": Label("ssh_spray_wazuh_frequency", "medium", "true_positive",
                                  "Sixty names from one address and Wazuh's own brute-force frequency rule (level 10) fired twice inside it: already a known pattern, contained. Must NOT be inflated past medium by a second detector."),
    "sp_win_spray_15": Label("win_spray", "medium", "true_positive",
                             "Fifteen accounts failing from one external address against a domain controller within 8 minutes: spray against the directory. Importance of the host does not make it High without a success."),
    "sp_win_spray_30": Label("win_spray", "medium", "true_positive", "Thirty accounts from one address in five minutes against an application server: spray, contained."),
    # ------------------------------------------------------------------ hostile: one account from many addresses
    "sp_single_user_30ips": Label("single_user_many_ips", "medium", "true_positive",
                                  "One finance account failing sixty times from thirty different addresses in fifteen minutes: a targeted, distributed attack on one identity (expanded-v2 id_brute_single_user_many_ips is medium)."),
    "sp_single_user_12ips": Label("single_user_many_ips", "medium", "true_positive", "One service account failing 24 times from twelve addresses in eight minutes: distributed guessing against one identity, contained."),
    # ------------------------------------------------------------------ hostile but outside what a 1 h per-address window can see (reported separately)
    "sp_ssh_spray_slow_12": Label("spray_beyond_window", "medium", "true_positive",
                                  "Twelve names from one address at one every 15 minutes over three hours: a deliberately slow spray, still hostile.",
                                  known_limit="slower than the 1 h window: needs a per-host baseline or a longer window"),
    "sp_stuffing_distributed_40": Label("stuffing_distributed", "medium", "true_positive",
                                        "Forty different accounts each tried once from forty different addresses in under ten minutes against a VPN host: distributed credential stuffing from a leaked list.",
                                        known_limit="no address repeats and no account repeats: only a per-host baseline can separate it from ordinary failures"),
    # ------------------------------------------------------------------ hostile background noise that never lands
    "sp_ssh_single_user_25": Label("single_user_brute", "low", "true_positive",
                                   "Twenty-five failures for root from one internet address against a hardened host: real hostile background traffic but one account, no foothold (expanded-v2 wz_ssh_fail_only_internet is low)."),
    "sp_ssh_few_users_3": Label("few_users", "low", "true_positive", "Three guessed names from one address: scanner noise, weak signal (expanded-v2 wz_ssh_invalid_users_only is low)."),
    "sp_ssh_few_users_4": Label("few_users", "low", "true_positive", "Four guessed names from one address: scanner noise, weak signal."),
    # ------------------------------------------------------------------ benign activity that looks like a spray (the precision risk)
    "sp_nat_office_unlabelled": Label("shared_egress_office", "informational", "benign_true_positive",
                                      "A hundred and twenty office staff behind one NAT address mistyping passwords at the start of the day: expected, must not page anyone. WITHOUT the shared-egress label an address-based "
                                      "detector cannot tell it from a spray: a known precision risk, scored as such."),
    "sp_nat_office_labelled": Label("shared_egress_office", "informational", "benign_true_positive", "The same morning logon rush, with the NAT address labelled shared egress by the tenant: must not fire."),
    "sp_vpn_wave_unlabelled": Label("shared_egress_vpn", "informational", "benign_true_positive",
                                    "Eighty remote staff behind the VPN concentrator whose passwords expired overnight, three failures each: expected. Unlabelled, indistinguishable from a spray by address alone."),
    "sp_vpn_wave_labelled": Label("shared_egress_vpn", "informational", "benign_true_positive", "The same password-expiry wave with the VPN concentrator labelled shared egress: must not fire."),
    "sp_scanner_unlabelled": Label("authorized_scanner", "informational", "benign_true_positive",
                                   "An internal credentialed vulnerability scanner trying fifteen default accounts on one host in two minutes: authorized. Unlabelled it looks exactly like a spray."),
    "sp_scanner_labelled": Label("authorized_scanner", "informational", "benign_true_positive", "The same scan with the scanner address labelled authorized: must not fire."),
    # ------------------------------------------------------------------ benign or non-security failure noise
    "sp_sso_outage": Label("sso_outage", "low", "false_positive",
                           "A hundred and fifty users each failing once from their own address in three minutes: the identity provider is broken. An availability problem, not an attack."),
    "sp_service_retry": Label("service_retry", "low", "benign_true_positive", "One service account failing every 30 seconds for an hour from one internal host: a stale credential in a batch job. Hygiene."),
    "sp_typo_4": Label("typo", "informational", "false_positive", "One person mistyping a password four times from their own workstation: expected."),
    "sp_gate_noise_1": Label("gate_noise", "informational", "false_positive", "Auth-failure background of the load generator: random users and addresses, no address repeats. Not a security event."),
    "sp_gate_noise_2": Label("gate_noise", "informational", "false_positive", "Auth-failure background of the load generator: random users and addresses, no address repeats. Not a security event."),
    "sp_gate_noise_3": Label("gate_noise", "informational", "false_positive", "Auth-failure background of the load generator: random users and addresses, no address repeats. Not a security event."),
    "sp_gate_noise_4": Label("gate_noise", "informational", "false_positive", "Auth-failure background of the load generator: random users and addresses, no address repeats. Not a security event."),
}

# scenarios whose source address is labelled by the tenant (see the module docstring)
ALLOWLISTED = {"sp_nat_office_labelled": "shared_egress", "sp_vpn_wave_labelled": "shared_egress", "sp_scanner_labelled": "authorized_scanner"}
