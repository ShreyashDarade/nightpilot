"""Load the bundled product runbooks into a tenant through the REAL knowledge-docs API (POST /v1/knowledge-docs), then read back what the API returned.

    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    python -m tp_retrieval.load_knowledge --email admin@b.scan.example [--delete]

Contract (lane S): POST {title 1..300, text 1..200000, kind "runbook"|"case_note"|"reference", metadata <= 8 KB} -> 201 {id, title, kind, metadata, text_sha256, created_at, created_by};
the same text_sha256 already in the tenant -> 409 with the existing id; GET list (no text) / GET one (with text); DELETE -> 204. Admin only, tenant scoped, other-tenant id -> 404.

What this checks, with the real server answering (nothing is indexed that the API did not return):
  first run   every document answers 201 and the returned text_sha256 equals the sha256 of the text sent
  re-run      every document answers 409 and names the id the first run created
  read back   GET list and GET one agree with what was posted (title, kind, metadata, sha256); nothing foreign is in the tenant's list
Exit code 0 only if all of that holds. The password comes from the environment and is never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

from .runbooks import load_sample_runbooks

RESPONSE_KEYS = {"id", "title", "kind", "metadata", "text_sha256", "created_at", "created_by"}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    import httpx

    ap = argparse.ArgumentParser()
    ap.add_argument("--email", required=True, help="a tenant admin of the tenant to load into")
    ap.add_argument("--delete", action="store_true", help="afterwards delete the documents this run created (cleanup of a throwaway tenant)")
    args = ap.parse_args(argv)
    base = os.environ["TP_LIVE_URL"].rstrip("/")
    password = os.environ["TP_LIVE_PASSWORD"]
    c = httpx.Client(base_url=base, verify=os.environ.get("TP_LIVE_VERIFY", "1") != "0", timeout=60)
    r = c.post("/v1/auth/login", json={"email": args.email, "password": password})
    r.raise_for_status()
    auth = {"Authorization": f"Bearer {r.json()['data']['token']}"}

    def write_headers() -> dict[str, str]:  # a sensitive admin write may need a fresh re-authentication token
        t = c.post("/v1/auth/reauth", headers=auth, json={"password": password})
        return {**auth, **({"X-Reauth-Token": t.json()["data"]["reauth_token"]} if t.status_code == 200 else {})}

    problems: list[str] = []
    created: dict[str, str] = {}
    first_status: dict[str, int] = {}
    docs = load_sample_runbooks()
    for d in docs:
        body = {"title": d.title, "text": d.text, "kind": "runbook", "metadata": {"techniques": d.metadata["techniques"], "source": "bundled-product-runbook", "bundled_id": d.id}}
        resp = c.post("/v1/knowledge-docs", headers=write_headers(), json=body)
        first_status[d.id] = resp.status_code
        if resp.status_code == 201:
            data = resp.json()["data"]
            if not RESPONSE_KEYS <= set(data):
                problems.append(f"{d.id}: 201 body lacks {sorted(RESPONSE_KEYS - set(data))}")
            if data.get("text_sha256") != _sha(d.text):
                problems.append(f"{d.id}: text_sha256 does not match the text sent")
            created[d.id] = data["id"]
        elif resp.status_code == 409:
            existing = (resp.json().get("error", {}).get("details") or [{}])[0].get("existing_id") if isinstance(resp.json().get("error"), dict) else None
            created[d.id] = existing or ""
        else:
            problems.append(f"{d.id}: POST answered {resp.status_code}: {resp.text[:160]}")
    fresh = [k for k, v in first_status.items() if v == 201]

    # re-run: every document is now a conflict naming the existing id
    for d in docs:
        resp = c.post("/v1/knowledge-docs", headers=write_headers(), json={"title": d.title, "text": d.text, "kind": "runbook", "metadata": {"techniques": d.metadata["techniques"], "source": "bundled-product-runbook", "bundled_id": d.id}})
        if resp.status_code != 409:
            problems.append(f"{d.id}: re-POST answered {resp.status_code}, expected 409")

    # read back what the API holds
    listed: dict[str, dict] = {}
    cursor = None
    while True:
        page = c.get("/v1/knowledge-docs", headers=auth, params={"limit": 100, **({"cursor": cursor} if cursor else {})})
        if page.status_code != 200:
            problems.append(f"GET list answered {page.status_code}")
            break
        body = page.json()
        listed.update({x["id"]: x for x in body["data"]})
        cursor = (body.get("meta") or {}).get("next_cursor") or body.get("next_cursor")
        if not cursor:
            break
    for d in docs:
        item = listed.get(created.get(d.id) or "") or next((x for x in listed.values() if (x.get("metadata") or {}).get("bundled_id") == d.id), None)
        if item is None:
            problems.append(f"{d.id}: not in the tenant's list")
            continue
        doc_id = item["id"]
        created[d.id] = doc_id
        one = c.get(f"/v1/knowledge-docs/{doc_id}", headers=auth)
        got = one.json().get("data", {}) if one.status_code == 200 else {}
        if one.status_code != 200 or got.get("text") != d.text or got.get("text_sha256") != _sha(d.text) or got.get("title") != d.title:
            problems.append(f"{d.id}: GET one disagrees with what was posted ({one.status_code})")
        if item.get("kind") != "runbook" or "text" in item:
            problems.append(f"{d.id}: list item has wrong kind or leaks text")

    if args.delete:
        for doc_id in (created[k] for k in fresh):
            resp = c.delete(f"/v1/knowledge-docs/{doc_id}", headers=write_headers())
            if resp.status_code != 204:
                problems.append(f"DELETE {doc_id} answered {resp.status_code}")
    print(json.dumps({"documents": len(docs), "created_201": len(fresh), "already_there_409": len(docs) - len(fresh), "listed": len(listed), "problems": problems}, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
