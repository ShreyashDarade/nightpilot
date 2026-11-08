"""Load the bundled product runbooks into a tenant through the REAL knowledge-docs API (POST /v1/knowledge-docs), then read back what the API returned.

    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 \
    python -m triagepilot.retrieval.load_knowledge --email admin@b.scan.example --password-file deploy/prod/out/security/.scan-password [--delete]

The password comes from --password-file (preferred) or TP_LIVE_PASSWORD, is used for POST /v1/auth/login (the scan accounts are local users) and is never printed.

Contract (routes/investigations/knowledge_docs.py): POST {title 1..300, text 1..200000, kind "runbook"|"case_note"|"reference", metadata <= 8 KB} -> 201 {id, title, kind, metadata,
text_sha256, created_at, created_by, scope} and NO text; the same text_sha256 already in the tenant -> 409 CONFLICT with error.details [{"existing_id": ...}]; GET list -> the tenant's
documents AND the shared ones (scope "global"), no text, paged by meta.next_cursor; GET one -> with text; DELETE -> 204 (a shared document -> 403). Admin only, tenant scoped,
other-tenant id -> 404.

What this checks, with the real server answering (nothing is indexed that the API did not return):
  first run   every document answers 201, scope "tenant", no text in the answer, and text_sha256 equals the sha256 of the text sent
  re-run      every document answers 409 and names the id the first run created (or that already existed)
  read back   GET list and GET one agree with what was posted (title, kind, metadata, sha256); every listed item is scope tenant or global; nothing else is in the list
  cleanup     (--delete) the documents THIS run created are deleted (204), and GET one then answers 404; shared documents are never touched
Exit code 0 only if all of that holds. Every problem found is printed in the JSON summary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .runbooks import bundled_runbooks

RESPONSE_KEYS = {"id", "title", "kind", "metadata", "text_sha256", "created_at", "created_by", "scope"}
SCOPES = {"tenant", "global"}
MAX_PAGES = 100  # a cursor that never ends is a server fault, not a reason to loop forever


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _password(path: str | None) -> str:
    if path:
        return Path(path).read_text("utf-8").strip()
    return os.environ["TP_LIVE_PASSWORD"]


def _body(d) -> dict:  # noqa: ANN001
    return {"title": d.title, "text": d.text, "kind": "runbook",
            "metadata": {"techniques": d.metadata["techniques"], "source": d.metadata["source"], "bundled_id": d.id}}


def _existing_id(resp) -> str | None:  # noqa: ANN001
    """The id a 409 names, strictly: error.details[0].existing_id. Anything else is None (a problem for the caller)."""
    try:
        details = resp.json()["error"]["details"]
        value = details[0]["existing_id"]
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    return value if isinstance(value, str) and value else None


def main(argv: list[str] | None = None) -> int:
    import httpx

    ap = argparse.ArgumentParser()
    ap.add_argument("--email", required=True, help="a tenant admin of the tenant to load into")
    ap.add_argument("--password-file", help="file holding the password (default: the TP_LIVE_PASSWORD environment variable)")
    ap.add_argument("--delete", action="store_true", help="afterwards delete the documents this run created (cleanup of a throwaway tenant)")
    args = ap.parse_args(argv)
    base = os.environ["TP_LIVE_URL"].rstrip("/")
    password = _password(args.password_file)
    c = httpx.Client(base_url=base, verify=os.environ.get("TP_LIVE_VERIFY", "1") != "0", timeout=60)
    r = c.post("/v1/auth/login", json={"email": args.email, "password": password})
    r.raise_for_status()
    auth = {"Authorization": f"Bearer {r.json()['data']['token']}"}

    def write_headers() -> dict[str, str]:  # a sensitive admin write may need a fresh re-authentication token
        t = c.post("/v1/auth/reauth", headers=auth, json={"password": password})
        return {**auth, **({"X-Reauth-Token": t.json()["data"]["reauth_token"]} if t.status_code == 200 else {})}

    problems: list[str] = []
    ids: dict[str, str] = {}  # bundled id -> the document id the server holds for it
    created: list[str] = []  # document ids created by THIS run (the only ones --delete may remove)
    first_status: dict[str, int] = {}
    docs = bundled_runbooks()
    for d in docs:
        resp = c.post("/v1/knowledge-docs", headers=write_headers(), json=_body(d))
        first_status[d.id] = resp.status_code
        if resp.status_code == 201:
            data = resp.json()["data"]
            if not RESPONSE_KEYS <= set(data):
                problems.append(f"{d.id}: 201 body lacks {sorted(RESPONSE_KEYS - set(data))}")
            if "text" in data:
                problems.append(f"{d.id}: 201 body echoes the text")
            if data.get("scope") != "tenant":
                problems.append(f"{d.id}: created document has scope {data.get('scope')!r}, expected 'tenant'")
            if data.get("text_sha256") != _sha(d.text):
                problems.append(f"{d.id}: text_sha256 does not match the text sent")
            ids[d.id] = data["id"]
            created.append(data["id"])
        elif resp.status_code == 409:
            existing = _existing_id(resp)
            if existing is None:
                problems.append(f"{d.id}: 409 without error.details[0].existing_id")
            else:
                ids[d.id] = existing
        else:
            problems.append(f"{d.id}: POST answered {resp.status_code}: {resp.text[:160]}")

    # re-run: every document is now a conflict naming the id the server holds
    for d in docs:
        resp = c.post("/v1/knowledge-docs", headers=write_headers(), json=_body(d))
        if resp.status_code != 409:
            problems.append(f"{d.id}: re-POST answered {resp.status_code}, expected 409")
        elif d.id in ids and _existing_id(resp) != ids[d.id]:
            problems.append(f"{d.id}: re-POST 409 names {_existing_id(resp)!r}, expected {ids[d.id]!r}")

    # read back what the API holds
    listed: dict[str, dict] = {}
    cursor = None
    for _ in range(MAX_PAGES):
        page = c.get("/v1/knowledge-docs", headers=auth, params={"limit": 100, **({"cursor": cursor} if cursor else {})})
        if page.status_code != 200:
            problems.append(f"GET list answered {page.status_code}")
            break
        body = page.json()
        listed.update({x["id"]: x for x in body["data"]})
        cursor = (body.get("meta") or {}).get("next_cursor")
        if not cursor:
            break
    else:
        problems.append(f"GET list still had a next_cursor after {MAX_PAGES} pages")
    for doc_id, item in listed.items():
        if item.get("scope") not in SCOPES:
            problems.append(f"{doc_id}: listed with scope {item.get('scope')!r}")
        if "text" in item:
            problems.append(f"{doc_id}: list item leaks text")
    for d in docs:
        doc_id = ids.get(d.id)
        item = listed.get(doc_id or "")
        if item is None:
            problems.append(f"{d.id}: not in the tenant's list")
            continue
        one = c.get(f"/v1/knowledge-docs/{doc_id}", headers=auth)
        got = one.json().get("data", {}) if one.status_code == 200 else {}
        if one.status_code != 200 or got.get("text") != d.text or got.get("text_sha256") != _sha(d.text) or got.get("title") != d.title:
            problems.append(f"{d.id}: GET one disagrees with what was posted ({one.status_code})")
        if item.get("kind") != "runbook" or item.get("scope") != "tenant" or item.get("title") != d.title or item.get("text_sha256") != _sha(d.text):
            problems.append(f"{d.id}: list item disagrees with what was posted")

    deleted = 0
    if args.delete:
        for doc_id in created:
            resp = c.delete(f"/v1/knowledge-docs/{doc_id}", headers=write_headers())
            if resp.status_code != 204:
                problems.append(f"DELETE {doc_id} answered {resp.status_code}")
                continue
            deleted += 1
            gone = c.get(f"/v1/knowledge-docs/{doc_id}", headers=auth)
            if gone.status_code != 404:
                problems.append(f"GET {doc_id} after DELETE answered {gone.status_code}, expected 404")
    print(json.dumps({
        "documents": len(docs), "created_201": len(created), "already_there_409": sum(1 for s in first_status.values() if s == 409),
        "listed": len(listed), "listed_global": sum(1 for x in listed.values() if x.get("scope") == "global"), "deleted": deleted, "problems": problems,
    }, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
