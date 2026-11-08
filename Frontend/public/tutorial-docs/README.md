# TriagePilot developer tutorials

Five hands-on tutorials. Every request example was run against a real TriagePilot API process (the same code as the API image) over real HTTP with `curl` and Python, and every output shown is the real answer (tokens and secrets are placeholders: `$TP_TOKEN`, `$TP_SIGNING_SECRET`, `$TP_WEBHOOK_SECRET`, `$TP_COLLECTOR_PASSWORD`). The raw outputs of each run are in [`proof/`](proof/).

1. [Sign in and call the API](01-sign-in-and-call-the-api.md): tokens, the answer envelope, errors, paging, `Idempotency-Key`.
2. [Send events (and sign them)](02-send-events-and-signed-ingest.md): `POST /v1/ingest/events`, the response, signed ingest (HMAC recipe in shell and Python).
3. [Receive and verify a webhook](03-receive-and-verify-webhooks.md): signature, 300 s window, delivery-id idempotency, a verifier you can run.
4. [Set up the agent-telemetry collector](04-set-up-the-agent-collector.md): the `ingest_service` account, agent registration, configuration, health.
5. [Query findings and detectors](05-query-findings-and-detectors.md): filters (`since`, `min_severity`, `category`), paging, tuning a detector.

Scripts (Python standard library only): [`scripts/signed_ingest.py`](scripts/signed_ingest.py), [`scripts/webhook_verifier.py`](scripts/webhook_verifier.py), [`scripts/docker_events_replay.py`](scripts/docker_events_replay.py) (a development stand-in for the Docker socket proxy).

How these were proven: the API ran locally with a demo tenant (so ids, names and times in the outputs are the demo's), in `TP_ENV=test` so that password sign-in works the way it does for service accounts in production with `TP_LOCAL_LOGIN=1`. The Docker events and the gateway log lines are real recordings from a running stack; the webhook receiver is the verifier script itself, called by the real notifier.
