"""Model cards, one JSON file per hosted provider, in evals/reports/model_card_<provider>.json.

    python -m evals.model_cards            # regenerate
    python -m evals.model_cards --check    # fail if the committed cards differ

Catalog data (models, prices, recommended defaults, limits, unconfirmed API facts) is read from triagepilot.model_gateway.registry so a card can never
disagree with the code. The live-verification record and the data-handling facts are written here with their sources and dates.

How the policy facts were gathered (stated on every card): provider documentation and policy pages were read on RETRIEVED through a
fetch tool that returns a model-generated SUMMARY of each page, not the raw text. Quotes are short and as relayed; dates are the page's own
where it showed one. Several pages could not be fetched (HTTP 403) or did not render, and those points are marked UNCONFIRMED rather than
filled from memory. This is engineering evidence for a data-handling review, not legal advice: before sending real customer telemetry to a
provider, read the current contract and policy yourself and confirm retention, training and subprocessor terms with the provider.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from evals.redteam import payloads as _RT
from triagepilot.investigations import advisory_policy
from triagepilot.model_gateway import PROVIDERS, RECOMMENDED_MAX_OUTPUT_TOKENS, RECOMMENDED_TIMEOUT_S
from triagepilot.model_gateway.registry import PRICE_SOURCES, PRICES_RETRIEVED, UNCONFIRMED
from triagepilot.model_gateway.safety import _REDACTIONS
from triagepilot.risk_engine import CANDIDATE_CRITICAL_PACK, DEFAULT_POLICY, RULE_PACKS

REPORTS = Path(__file__).resolve().parent / "reports"
RETRIEVED = "2026-10-28"
HOSTED = ("anthropic", "openai", "mistral", "moonshot")
FETCH_CAVEAT = ("Pages were read through a fetch tool that returns a model-generated summary; quotes are as relayed. Re-read the primary pages before relying "
                "on them. Not legal advice.")

# ---------------------------------------------------------------- what leaves the deployment on every hosted call (all providers)
DATA_SENT = {
    "sent": [
        "The static system prompt (planner / synthesizer / narrator / ranker instructions).",
        "A user prompt built from the run's evidence: for each record its id, source type, observed time, title, a snippet (up to 400 characters) and its normalized fields (up to about 1,200 characters), plus the alert id and which tools were already called. With pseudonymisation on (the default) entity values in all of this appear as typed tokens (HOST_1, USER_2, ...).",
        "For report narration: the metric keys and numeric values of the report, and (incident reports) up to 20 evidence titles and snippets.",
        "For hunt ranking: static template titles and technique ids only, no customer data.",
        "The tenant's own API key, as an Authorization header (or x-api-key via the Anthropic SDK), to that provider's host only.",
    ],
    "not_sent": [
        "The structured payload used by the deterministic provider (stripped for every hosted call).",
        "Another provider's key, or any key in a prompt, log, error or usage record.",
        "Raw events beyond the normalized fields shown above, and anything from another tenant (evidence is tenant-scoped before it reaches a prompt).",
    ],
    "redaction_before_hosted": {
        "setting": "AISettings.redact_before_hosted (default true)",
        "always_redacted_patterns": [name for name, _, _ in _REDACTIONS],
        "email_addresses": "redacted while redact_before_hosted is true",
        "NOT_redacted": [
            "process names and command lines (except credential-looking assignments such as password=...)",
            "free text inside evidence snippets that is not one of the observed entity values, which can contain anything the source logged",
        ],
        "consequence": "Entity values are pseudonymised by default (next key); with pseudonymisation switched off, hosts, users, IPs, domains, URLs and hashes go to the provider as written and the provider is a processor of that data.",
    },
    "pseudonymisation": {
        "setting": "AISettings.pseudonymize_entities (default true); applies to hosted providers only",
        "what": "Host, user, IP, domain, URL, hash, process and resource VALUES the run observed (plus any IPv4 address, e-mail address, URL or long hash found in the text) are replaced with typed tokens such as HOST_1, USER_3, IP_2 before the request is built. Whole-word, case-insensitive, longest value first, in raw and JSON-escaped form.",
        "mapping": "Held in memory for one gateway call only, never logged, stored, sent or reused across calls or tenants.",
        "rehydration": "Tokens in the model's answer are replaced by the original values before verification and storage, so citations, grounded action targets and stored text use real values. Tokens the model invents are left as they are.",
        "scope": "The dynamic prompt only; the static system prompt contains no customer data.",
        "measured": "evals/pseudonymisation.py on all 163 expanded scenarios against a fake hosted model that copies the entity values it sees: 0 raw entity values in any outbound body, 0 result differences against the un-pseudonymised run, 0 un-rehydrated tokens. Control: with it off the same check finds the values.",
        "not_measured": "How well a real model reasons over tokens instead of names: only the live smoke runs (single runs) speak to that. Free text that mentions an entity in a form the run did not register can still carry it (for example a host named inside a command line in a different spelling).",
    },
    "output_handling": "Model output is untrusted: it is verified (citations, grounded actions, injection flags, a rules-based reference verdict), and anything that would render or fetch (markdown images/links, HTML, script URIs) is stripped before storage.",
}

# ---------------------------------------------------------------- measured live (single runs, 2026-10-28; see calibration_notes()["hosted_model_latency"])
LIVE = {
    "anthropic": {"verified_live": False, "status": "supported, not live-verified (not required for this release)", "note": "Live verification is not required for this release (product owner, 2026-10-29); no Anthropic key was used for live testing. The adapter is covered by contract tests against a stubbed SDK and by the cross-provider eval gate only."},
    "mistral": {"verified_live": False, "status": "supported, not live-verified (not required for this release)", "note": "Live verification is not required for this release (product owner, 2026-10-29); no Mistral key was used for live testing. The adapter is covered by contract tests against a fake server that follows Mistral's documented request and error shapes (including the 422 `detail` form)."},
    "openai": {
        "verified_live": True, "date": RETRIEVED,
        "what_passed": [
            "connection test: ok (about 1.4-1.9 s), live model list of 79 models",
            "one investigation per run: plan call and synthesis call both served by OpenAI, run status completed, verifier passed, schema-valid result",
            "report narration served by OpenAI on the first attempt; hunt ranking served by OpenAI",
            "egress: only api.openai.com was contacted",
        ],
        "models_exercised": ["gpt-6-luna", "gpt-6.1-sol", "gpt-6.1-terra (narration)"],
        "latency_seconds_single_runs": {"gpt-6-luna": {"plan": [6.8, 8.0], "synthesis": 27.2, "hunt_ranking": [4.2, 4.6]}, "gpt-6.1-sol": {"plan": 5.6, "synthesis": 29.5}},
        "cost_usd_per_investigation": {"gpt-6-luna": 0.0017, "gpt-6.1-sol": 0.0313},
        "problems_found_and_fixed": [
            "20 s timeout too short for a reasoning model's full JSON synthesis (about 27 s)",
            "planner step budget off by one (runbook step) marked healthy runs degraded",
            "report narration requested in JSON mode, so the markdown draft came back wrapped in an object and failed verification",
            "synthesis prompt did not state the verifier's 5-action limit",
        ],
    },
    "moonshot": {
        "verified_live": True, "date": RETRIEVED,
        "what_passed": [
            "connection test: ok (about 0.35 s), live model list of 6 models",
            "one investigation per run: both calls served by Moonshot, run completed, verifier passed",
            "report narration served by Moonshot on the first attempt",
            "egress: only api.moonshot.ai was contacted (the global endpoint; api.moonshot.cn was never contacted)",
        ],
        "models_exercised": ["kimi-k3.1-pro-highspeed", "kimi-k3 (narration debug)"],
        "latency_seconds_single_runs": {"kimi-k3.1-pro-highspeed": {"plan": [10.7], "synthesis": 40.2, "report_narration": [13.3, 20.3, 21.4], "hunt_ranking": [5.9, 16.0]}},
        "cost_usd_per_investigation": None,
        "cost_note": "No price could be confirmed from the official pricing pages (the tables did not render), so cost is reported as unmetered, and runs are bounded by tokens.",
        "variability": "Moonshot's chat latency varied more between runs than OpenAI's; one whole live test took 84 s against 56 s for another. K3 models always reason.",
    },
}

# ---------------------------------------------------------------- retention, training, residency (public policy pages; see FETCH_CAVEAT)
POLICY = {
    "anthropic": {
        "training_on_api_data": {"default": "No", "quote": "By default, we will not use your inputs or outputs from our commercial products",
                                 "source": "https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training", "page_date": "2026-08-18",
                                 "exceptions": "feedback or bug reports you submit, or explicit opt-in"},
        "retention": {"default": "Inputs and outputs are deleted from the backend within 30 days of receipt or generation.",
                      "quote": "we automatically delete inputs and outputs on our backend within 30 days of receipt or generation.",
                      "source": "https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data", "page_date": "2026-07-01",
                      "longer_if": ["a longer period by agreement", "features that store files (Files API)", "Usage Policy or legal need",
                                    "content flagged by trust and safety: inputs and outputs up to 2 years, classification scores up to 7 years"],
                      "configurable_by_customer": "Not self-serve; by agreement (zero data retention)."},
        "zero_data_retention": {"available": True, "name": "zero data retention (ZDR)", "how": "Per organization, by contacting sales.",
                                "quote": "Under a ZDR arrangement, Anthropic does not store customer prompts or responses at rest after the API response is returned.",
                                "source": "https://platform.claude.com/docs/en/manage-claude/api-and-data-retention",
                                "not_covered": ["Batch API", "Files API", "Console/playground", "Managed Agents"],
                                "caveats": ["safety-classifier results are still retained", "'Covered Models' require 30-day retention even for ZDR organizations (https://privacy.claude.com/en/articles/15425996-data-retention-practices-for-covered-models, effective 2026-06-09)"]},
        "residency": {"options": "inference_geo 'global' (default) or 'us' (US-only inference, 1.1x price); 'us' is the only geo available.", "source": "https://platform.claude.com/docs/en/manage-claude/data-residency",
                      "eu_option_found": False},
        "access_and_subprocessors": {"summary": "By default no Anthropic personnel can read retained conversations; a small approved group may review flagged content.",
                                     "subprocessor_list": "https://trust.anthropic.com/subprocessors (did not render when fetched: contents UNCONFIRMED)"},
        "agreements": {"dpa": "https://www.anthropic.com/legal/data-processing-addendum (incorporated into the Commercial Terms; includes SCCs; help article dated 2026-03-16)",
                       "privacy_policy": "https://www.anthropic.com/legal/privacy (effective 2026-09-10); it does not apply to content processed for business customers, which is governed by the commercial terms and DPA"},
        "unconfirmed": ["subprocessor list contents and date", "Trust Center certifications", "EU data residency (docs show only US/global)", "exact commercial-terms text on personal data restrictions"],
    },
    "openai": {
        "training_on_api_data": {"default": "No", "quote": "data sent to the OpenAI API is not used to train or improve OpenAI models", "source": "https://developers.openai.com/api/docs/guides/your-data",
                                 "page_date": None, "exceptions": "explicit opt-in (policy unchanged since 2023-03-01 per the page)"},
        "retention": {"default": "Abuse-monitoring logs are generated for all API usage and retained for up to 30 days, longer if required by law.",
                      "quote": "By default, abuse monitoring logs are generated for all API feature usage and retained for up to 30 days",
                      "source": "https://developers.openai.com/api/docs/guides/your-data", "page_date": None,
                      "notes": ["/v1/files and /v1/batches hold application state until deleted and are not ZDR-eligible", "background mode keeps data about 10 minutes", "extended prompt caching stores KV tensors"],
                      "configurable_by_customer": "Not self-serve: only through Modified Abuse Monitoring / Zero Data Retention."},
        "zero_data_retention": {"available": True, "name": "Zero Data Retention (and Modified Abuse Monitoring)", "how": "Subject to prior approval by OpenAI and additional requirements; via sales; set under Settings > Organization > Data controls > Data Retention, overridable per project.",
                                "quote": "Currently, these controls are subject to prior approval by OpenAI and acceptance of additional requirements.", "source": "https://developers.openai.com/api/docs/guides/your-data",
                                "caveats": ["forces store=false on /v1/responses and /v1/chat/completions", "models can be made ineligible"]},
        "residency": {"options": "Per project: regional storage and processing in the US, Europe (EEA + Switzerland) and UAE; storage only in Australia, Canada, Japan, India, Singapore, South Korea and the UK. Hosts such as eu.api.openai.com.",
                      "conditions": "Non-US regions need MAM or ZDR approval and a Modified Retention amendment; a 10% uplift applies to eligible models released on or after 2026-03-05.",
                      "source": "https://developers.openai.com/api/docs/guides/your-data", "note": "This gateway only allows api.openai.com; the regional hosts are not in the egress allowlist."},
        "access_and_subprocessors": {"summary": "UNCONFIRMED: who can access retained abuse-monitoring logs was not stated on the pages that could be read.",
                                     "subprocessor_list": "https://platform.openai.com/subprocessors and https://openai.com/policies/sub-processor-list/ (the latter returned HTTP 403; list contents known only from search summaries)"},
        "agreements": {"dpa": "https://openai.com/policies/data-processing-addendum/ (HTTP 403 when fetched; search results show version dated 2026-01)", "trust_portal": "https://trust.openai.com"},
        "unconfirmed": ["personnel/contractor access policy", "privacy policy date", "verbatim DPA retention text", "any legal-hold or court-order retention statement", "pages that returned 403: enterprise-privacy, business-data, sub-processor list, DPA"],
    },
    "mistral": {
        "training_on_api_data": {"default": "UNCONFIRMED for the paid API: pages disagree or do not state the default.",
                                 "detail": "An opt-out exists (Admin panel > Privacy > 'Anonymous improvement data'); the free Studio mode may use input and output; the DPA (section 2.3, effective 2026-07-27) lets Mistral train 'unless Customer is or has opted-out of training'.",
                                 "sources": ["https://help.mistral.ai/en/articles/455207-can-i-opt-out-of-my-input-or-output-data-being-used-for-training", "https://legal.mistral.ai/terms/data-processing-addendum/"],
                                 "action": "Opt out explicitly in the admin panel before sending customer telemetry, and confirm in writing."},
        "retention": {"default": "Abuse monitoring for about thirty rolling days unless zero data retention is active (from a search summary of the privacy policy and DPA section 2.3; the policy page itself did not render).",
                      "source": "https://legal.mistral.ai/terms/privacy-policy/", "confidence": "second-hand", "configurable_by_customer": "No, except via ZDR."},
        "zero_data_retention": {"available": True, "name": "Zero Data Retention (ZDR)", "how": "Pay-as-you-go accounts only, stateless API calls only; requested through the Help Center, approved at Mistral's discretion; shown under Admin > Privacy.",
                                "quote": "Zero Data Retention (ZDR) is available only with pay-as-you-go and only for stateless API calls.", "source": "https://help.mistral.ai/en/articles/347612-can-i-activate-zero-data-retention-zdr", "page_date": "2026-08-12",
                                "endpoints_covered": ["chat", "FIM", "embeddings", "moderation", "classification", "OCR", "audio"], "not_covered": ["Agents", "Batch", "Conversations", "Libraries", "Files API"]},
        "residency": {"options": "Data hosted in the European Union; a US API endpoint is selectable; some features may move data outside the EU (see the Trust Center subprocessors tab); Enterprise can disable transfers.",
                      "source": "https://help.mistral.ai/en/articles/347629-where-do-you-store-my-data-or-my-organization-s-data", "page_date": "2026-08-12"},
        "access_and_subprocessors": {"summary": "DPA section 7.1 gives prior general authorization for subprocessors with a 10-day objection window; Mistral is a Processor (section 2.1) except for listed controller uses (abuse monitoring, and training unless opted out). Who accesses retained logs: UNCONFIRMED."},
        "agreements": {"dpa": "https://legal.mistral.ai/terms/data-processing-addendum/ (effective 2026-07-27)", "privacy_policy": "https://legal.mistral.ai/terms/privacy-policy/ (date not retrievable)", "trust_center": "https://trust.mistral.ai (title only rendered)"},
        "unconfirmed": ["default training status on the paid API", "privacy policy text and date (second-hand only)", "Trust Center contents", "who can access abuse-monitoring logs"],
    },
    "moonshot": {
        "training_on_api_data": {"default": "CONFLICTING official pages: rely on the written contract.",
                                 "detail": "The API help page says API data is 'not used to train or improve Kimi's models' and the ZDR page says the platform 'does not use enterprise customer data to train models' by default; the Terms (last updated 2026-07-30) say 'Unless otherwise expressly agreed in writing, Customer Content may be used for' providing, maintaining, developing and improving the services, and the privacy policy says content helps 'optimize our models'.",
                                 "sources": ["https://www.kimi.ai/help/kimi-api/api-data-security", "https://platform.kimi.ai/docs/guide/zero-data-retention", "https://platform.kimi.ai/docs/agreement/modeluse.md", "https://platform.kimi.ai/docs/agreement/userprivacy.md"],
                                 "action": "Do not send customer telemetry without an enterprise agreement that states no-training and retention terms in writing."},
        "retention": {"default": "No default period is stated.", "quote": "Retention periods vary based on factors such as information type, sensitivity, and legal requirements.",
                      "source": "https://platform.kimi.ai/docs/agreement/userprivacy.md", "page_date": "2025-04-30"},
        "zero_data_retention": {"available": True, "name": "zero-data-retention mode", "how": "Enterprise customers on request; contact sales for evaluation.", "source": "https://platform.kimi.ai/docs/guide/zero-data-retention",
                                "not_covered": ["batch", "direct image/video file uploads", "operational data (security logs, billing)", "third-party models, connectors and plugins"]},
        "residency": {"options": "Two independent platforms: the global platform (Moonshot AI PTE. LTD., Singapore) stores data on servers in Singapore and may transfer it abroad; the China platform (platform.moonshot.cn now redirects to platform.kimi.com; Beijing Moonshot AI Technology Co., Ltd.) stores data within mainland China (policy version dated 2026-08-24, Chinese text, summarized).",
                      "keys": "Accounts and keys from the two regional platforms are independent and cannot be mixed (a wrong-platform key returns 401).",
                      "this_gateway": "Defaults to api.moonshot.ai (global). api.moonshot.cn is only used if a tenant explicitly selects the cn region; whether it still serves API traffic after the move to platform.kimi.com is UNCONFIRMED."},
        "access_and_subprocessors": {"summary": "The privacy policy names provider categories (hosting, cloud, support, analytics, payment) but no named subprocessor list. Internal access policy: UNCONFIRMED."},
        "agreements": {"privacy_policy": "https://platform.kimi.ai/docs/agreement/userprivacy.md (2025-04-30)", "terms": "https://platform.kimi.ai/docs/agreement/modeluse.md (2026-07-30; Singapore law, SIAC arbitration)",
                       "dpa": "No DPA was found. The Terms require customers handling personal data to give legally adequate privacy notices."},
        "unconfirmed": ["DPA availability", "default retention period", "named subprocessors", "trust center", "internal access policy", "whether the help-page no-training statement overrides the Terms", "China-platform API terms in English"],
    },
}

PURPOSES = ("investigation", "report_narration", "hunt_ranking")
SCORE_POLICY = {
    "default": DEFAULT_POLICY.version, "thresholds": {k.value: v for k, v in DEFAULT_POLICY.thresholds.items()},
    "completeness_guard": DEFAULT_POLICY.high_requires_completeness, "dampening_rules": [r["id"] for r in DEFAULT_POLICY.dampening_rules],
    "forced_rules": [r["id"] for r in DEFAULT_POLICY.min_priority_rules],
    "release_gate_4": "NOT MET: held-out High recall 0.78 (target 0.80) and Critical recall 0.70 (target 0.90). The evaluation label set was accepted by the product owner on 2026-10-29; no per-label human analyst review was performed (labels were reviewed by independent AI reviewers).",
    "root_rule_note": ("aws_root_console_login_no_mfa needs event_source signin.amazonaws.com and mfa_enabled false; root is fields.principal_type == 'Root', with a username fallback "
                       "('root') for sensors without principal_type: the field decides whenever it is present. The principal_type branch is covered by unit tests only (no evaluation scenario carries it)."),
    "known_limit": ("The authorized-change dampener checks a change-ticket id for FORMAT only; it does not look the ticket up in a change system. A malicious alert that carries a "
                    "well-formed ticket id is capped at Medium (never lower), is routed to the human-review queue and is never silent; a known-exploited vulnerability or a known-malicious "
                    "intel match disables the dampener, and Critical is never dampened. Accepted by the supervisor on 2026-10-29."),
    "opt_in_rule_pack": {"id": CANDIDATE_CRITICAL_PACK, "status": RULE_PACKS[CANDIDATE_CRITICAL_PACK]["status"], "rules": [r["id"] for r in RULE_PACKS[CANDIDATE_CRITICAL_PACK]["rules"]],
                         "why_not_default": RULE_PACKS[CANDIDATE_CRITICAL_PACK]["why"]},
}
ADVISORY = {**advisory_policy(), "why": "Release gate 4 is not met on the held-out test split (critical recall 0.70) and no per-label human analyst review of the evaluation labels was performed (the label set was accepted by the product owner on 2026-10-29, which does not change the numbers), so a model verdict informs an analyst and decides nothing.",
            "setting": "AISettings.ai_verdicts_advisory (default true)"}


def card(provider: str) -> dict[str, Any]:
    spec = PROVIDERS[provider]
    models = [{"id": m.id, "display_name": m.display_name, "context_window": m.context_window,
               "input_usd_per_mtok": m.price.input if m.price else None, "output_usd_per_mtok": m.price.output if m.price else None,
               "price_tier_note": (f"rates change above {m.price.short_limit} input tokens") if m.price and m.price.short_limit else None,
               "recommended_for": list(m.recommended_for)} for m in spec.models]
    return {
        "card_version": 1, "provider": provider, "name": spec.name, "retrieved": RETRIEVED, "how_policy_facts_were_gathered": FETCH_CAVEAT,
        "integration": {"api_host": spec.host(), "regions": sorted(spec.hosts) if len(spec.hosts) > 1 else None, "adapter": spec.adapter,
                        "egress_allowlist_entry": spec.host(), "key_handling": "Per-run, passed by the backend; held only by the provider object; sent only as an auth header to the provider's own host; never logged, stored in usage records or echoed in errors; redirects are never followed."},
        "catalog": {"price_source": PRICE_SOURCES.get(provider), "prices_retrieved": PRICES_RETRIEVED if any(m.price for m in spec.models) else None,
                    "models": models, "recommended_defaults": dict(spec.defaults),
                    "recommended_limits": {p: {"timeout_s": RECOMMENDED_TIMEOUT_S[p], "max_output_tokens": RECOMMENDED_MAX_OUTPUT_TOKENS[p]} for p in PURPOSES},
                    "price_policy": "Every price comes from the provider's official pricing page on the retrieval date; where it could not be confirmed it is null and cost shows as unmetered. Prices are never guessed."},
        "live_verification": LIVE[provider],
        "advisory_policy": ADVISORY,
        "score_policy": SCORE_POLICY,
        "unconfirmed_api_facts": list(UNCONFIRMED.get(provider, [])),
        "data_sent": DATA_SENT,
        "provider_policy": POLICY[provider],
        "controls_that_apply_to_every_provider": ["entity values are pseudonymised before any hosted call by default and re-hydrated before verification (see data_sent / pseudonymisation)",
                                                 "AI verdicts are advisory: priority comes from the deterministic score and forced rules, a verdict never closes, suppresses or de-escalates, and every verdict needs an analyst disposition (see advisory_policy)","verifier: citations must exist in the run's own tenant-scoped evidence, unsupported claims are downgraded", "actions are proposals only and must target an observed entity",
                                                 f"prompt-injection red team: a SCRIPTED obedient adversary against {len(_RT.FAMILIES)} payload families in every normalized field, gate at zero (evals/reports/redteam_expanded.json); it tests the platform's controls, not a model: the model test is the live run (evals/redteam/live.py)",
                                                 "a model may not quietly de-escalate against the rules-based reading of the same evidence",
                                                 "deterministic fallback on any provider failure, marked degraded, with the reason"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    stale = []
    for p in HOSTED:
        path = REPORTS / f"model_card_{p}.json"
        text = json.dumps(card(p), indent=1, ensure_ascii=False) + "\n"
        if a.check:
            if not path.exists() or path.read_text("utf-8") != text:
                stale.append(path.name)
        else:
            path.write_text(text, "utf-8")
    if a.check:
        print("stale: " + ", ".join(stale) if stale else "model cards up to date")
        return 1 if stale else 0
    print("wrote", ", ".join(f"model_card_{p}.json" for p in HOSTED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
