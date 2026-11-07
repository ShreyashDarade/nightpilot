"""Proof that the Wazuh indexer's security plugin does what deploy/prod/docker-compose.indexer-security.yml says. Runs INSIDE a throwaway container on the
`siem` network (see indexer_security_check.sh); every check is a real HTTPS request to the running indexer, nothing is read from a config file.
usage: python -I indexer_security_check.py <host> <ca.pem> <secrets-dir>
Prints PASS/FAIL per check; the exit code is the number of failed checks. Passwords come from the secret files and are never printed. No default or
guessed credentials are tried: the "wrong password" check uses a random string."""
import base64
import http.client
import json
import secrets
import socket
import ssl
import sys
import time

HOST, CA, SDIR = sys.argv[1], sys.argv[2], sys.argv[3]
fails = 0


def pw(name: str) -> str:
    with open(f"{SDIR}/{name}", encoding="utf-8") as f:
        return f.read().strip()


CTX = ssl.create_default_context(cafile=CA)   # verifies the chain AND the host name


def call(method: str, path: str, user: str | None = None, password: str | None = None, body: dict | None = None, ctx: ssl.SSLContext | None = None) -> tuple[int, dict | str]:
    c = http.client.HTTPSConnection(HOST, 9200, context=ctx or CTX, timeout=30)
    h = {"Content-Type": "application/json"}
    if user is not None:
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    raw = r.read().decode("utf-8", "replace")
    c.close()
    try:
        return r.status, json.loads(raw)
    except ValueError:
        return r.status, raw[:200]


def check(label: str, ok: bool, detail: str = "") -> None:
    global fails
    if ok:
        print(f"PASS  {label}")
    else:
        fails += 1
        print(f"FAIL  {label}{': ' + detail if detail else ''}")


def deny(status: int) -> bool:
    return status in (401, 403)


ADMIN = ("admin", pw("wazuh_indexer_admin_password"))
READER = ("tp-reader", pw("wazuh_indexer_reader_password"))
WRITER = ("tp-filebeat", pw("wazuh_indexer_writer_password"))
DAY = time.strftime("%Y.%m.%d", time.gmtime())
IDX = f"wazuh-alerts-4.x-idxcheck-{DAY}"

print("== transport and authentication")
s, _ = call("GET", "/")
check("HTTPS with the private CA, host name verified, no credentials -> 401", s == 401, f"got {s}")
try:
    call("GET", "/", ctx=ssl.create_default_context())   # system trust store: must not trust the private CA
    check("the system trust store refuses the indexer's certificate", False, "connection succeeded")
except ssl.SSLError:
    check("the system trust store refuses the indexer's certificate", True)
try:
    c = http.client.HTTPConnection(HOST, 9200, timeout=10)
    c.request("GET", "/")
    r = c.getresponse()
    check("plain HTTP on 9200 gets no answer from the API", r.status not in (200, 401, 403), f"HTTP {r.status}")
except (http.client.HTTPException, ConnectionError, socket.timeout, OSError):
    check("plain HTTP on 9200 gets no answer from the API", True)
s, _ = call("GET", "/", "admin", secrets.token_hex(16))
check("admin with a random wrong password -> 401", s == 401, f"got {s}")
s, _ = call("GET", "/_cluster/health", *ADMIN)
check("admin with its generated password -> 200", s == 200, f"got {s}")

print("== the account list: only the three accounts of this stack exist")
s, users = call("GET", "/_plugins/_security/api/internalusers", *ADMIN)
names = sorted(users) if isinstance(users, dict) else []
check("internal users are exactly admin, tp-filebeat, tp-reader (the image's demo accounts are gone)", s == 200 and names == ["admin", "tp-filebeat", "tp-reader"], f"HTTP {s} {names}")

print("== tp-reader (TriagePilot connector): read wazuh-alerts-* only")
s, _ = call("GET", "/", *READER)
check("reader: GET / (version) allowed", s == 200, f"got {s}")
s, _ = call("POST", "/wazuh-alerts-*/_search", *READER, body={"size": 1, "query": {"match_all": {}}})
check("reader: search wazuh-alerts-* allowed", s == 200, f"got {s}")
s, _ = call("POST", f"/{IDX}/_doc", *READER, body={"x": 1})
check("reader: write refused", deny(s), f"got {s}")
s, _ = call("POST", "/some-other-index/_search", *READER, body={"size": 1})
check("reader: search another index refused", deny(s), f"got {s}")
s, _ = call("GET", "/_cluster/settings", *READER)
check("reader: cluster settings refused", deny(s), f"got {s}")
s, _ = call("GET", "/_plugins/_security/api/internalusers", *READER)
check("reader: security API refused", deny(s), f"got {s}")

print("== tp-filebeat (manager Filebeat and replay): write wazuh-* only")
s, r = call("POST", f"/{IDX}/_doc?refresh=true", *WRITER, body={"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "rule": {"id": "idxcheck"}})
check("writer: index a document into wazuh-alerts-*", s in (200, 201), f"got {s} {str(r)[:120]}")
s, r = call("POST", "/wazuh-alerts-*/_search", *WRITER, body={"size": 1, "query": {"term": {"rule.id": "idxcheck"}}})
check("writer: read it back", s == 200 and isinstance(r, dict) and r.get("hits", {}).get("total", {}).get("value", 0) >= 1, f"got {s}")
s, _ = call("PUT", "/_index_template/tp-idxcheck", *WRITER, body={"index_patterns": ["wazuh-idxcheck-*"], "template": {"settings": {"number_of_shards": 1}}})
check("writer: manage index templates (Filebeat loads one)", s == 200, f"got {s}")
s, _ = call("DELETE", "/_index_template/tp-idxcheck", *WRITER)
check("writer: remove its test template", s == 200, f"got {s}")
s, _ = call("POST", "/some-other-index/_doc", *WRITER, body={"x": 1})
check("writer: write to a non-wazuh index refused", deny(s), f"got {s}")
s, _ = call("DELETE", f"/{IDX}", *WRITER)
check("writer: delete an index refused", deny(s), f"got {s}")
s, _ = call("GET", "/_plugins/_security/api/internalusers", *WRITER)
check("writer: security API refused", deny(s), f"got {s}")

print("== cleanup (as admin)")
s, _ = call("DELETE", f"/{IDX}", *ADMIN)
check("admin: remove the test index", s in (200, 404), f"got {s}")
print(f"indexer security check: {fails} failed")
sys.exit(fails)
