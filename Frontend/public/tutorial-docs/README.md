# TriagePilot developer tutorials

Five hands-on tutorials. Every request example was run against the real release stack of the lab (the same images as the release) with `curl` over real HTTP, as the lab's scan accounts, and every output shown is the real answer (tokens and secrets are placeholders or redacted: `$TP_TOKEN`, `$TP_SIGNING_SECRET`, `$TP_WEBHOOK_SECRET`, `$TP_COLLECTOR_PASSWORD`). Reads were made on the lab tenant `tnt_scan_a`; every request that creates something was made on its throwaway tenant `tnt_scan_c`. A block that was not re-run on the release stack says so where it appears.

1. [Sign in and call the API](01-sign-in-and-call-the-api.md): tokens, the answer envelope, errors, paging, `Idempotency-Key`.
2. [Send events (and sign them)](02-send-events-and-signed-ingest.md): `POST /v1/ingest/events`, the response, signed ingest (HMAC recipe in shell and Python).
3. [Receive and verify a webhook](03-receive-and-verify-webhooks.md): signature, 300 s window, delivery-id idempotency, a verifier you can run.
4. [Set up the agent-telemetry collector](04-set-up-the-agent-collector.md): the `ingest_service` account, agent registration, configuration, health.
5. [Query findings and detectors](05-query-findings-and-detectors.md): filters (`since`, `min_severity`, `category`), paging, tuning a detector.

Scripts (Python standard library only): [`scripts/signed_ingest.py`](scripts/signed_ingest.py), [`scripts/webhook_verifier.py`](scripts/webhook_verifier.py), [`scripts/docker_events_replay.py`](scripts/docker_events_replay.py) (a development stand-in for the Docker socket proxy).

How these were proven: with `curl` and OpenSSL on 2026-11-08 against the lab's release stack, as the scan accounts (`<role>@a.scan.example`, `<role>@c.scan.example`). The events sent in tutorial 2 are real Wazuh alerts from a replay of a public capture (the MITRE ATT&CK Evaluations APT29 day-1 data set), read back from the lab and sent to the throwaway tenant; the webhook deliveries in tutorial 3 were captured by the lab's own webhook sink while the lab's notification rule fired. Not re-run on the release stack, and marked where they appear: the Python `signed_ingest.py` run (tutorial 2), the verifier's refusal cases and the second `X-TriagePilot-*` signature header (tutorial 3), and the collector's own `/status` and failure outputs (tutorial 4).
