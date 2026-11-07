#!/var/ossec/framework/python/bin/python3
"""One-shot manager setup for TriagePilot's Wazuh active response (lane T). Run by the `wazuh-setup` compose service with the manager's own Python.

Idempotent: every step checks before it changes anything, and the manager is restarted only when its configuration actually changed.

  1. ossec.conf: merges the `isolate-host` <command> (active-response/ossec-commands.xml) as an extra <ossec_config> block.
  2. ossec.conf + etc/authd.pass: agent enrollment requires a password (`<use_password>yes`), taken from the wazuh_authd_password secret.
     Before this, any container on the backend network could register itself as an agent.
  3. validates the configuration with the manager's own parser (`wazuh-analysisd -t`, `wazuh-remoted -t`, `wazuh-authd -t`) before restarting (a bad file is
     restored and the manager keeps running on the old one), then restarts the manager through the API and waits until it answers again.
  4. API RBAC: a policy that allows ONLY `active-response:command` on agents, a role holding it, and the user `tp-ar` (password from the wazuh_ar_password
     secret) linked to that role. The user cannot read agents' data, manage users, change the configuration or restart the manager.

Credentials come from files (Docker secrets) and are never printed. Exit code 0 only when the final state was verified.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONF = "/var/ossec/etc/ossec.conf"
AUTHD = "/var/ossec/etc/authd.pass"
COMMANDS = os.environ.get("TP_AR_COMMANDS_XML", "/opt/tp/ossec-commands.xml")
BASE = os.environ.get("WAZUH_API_URL", "https://wazuh-manager:55000")
ADMIN_USER = os.environ.get("API_USERNAME", "wazuh-wui")
AR_USER = os.environ.get("TP_AR_USER", "tp-ar")
ROLE = "tp-active-response"
POLICY = "tp-active-response-only"
CTX = ssl._create_unverified_context()  # the manager's API certificate is self-signed and the call never leaves the backend network


def secret(env: str) -> str:
    with open(os.environ[env], encoding="utf-8") as f:
        return f.read().strip()


def api(method: str, path: str, token: str | None = None, body: dict | None = None, basic: tuple[str, str] | None = None, raw: bool = False):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            payload = r.read()
            return r.status, (payload.decode() if raw else json.loads(payload or b"{}"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def admin_token() -> str:
    st, tok = api("POST", "/security/user/authenticate?raw=true", basic=(ADMIN_USER, secret("API_PASSWORD_FILE")), raw=True)
    if st != 200:
        sys.exit(f"setup: cannot authenticate to the manager API as {ADMIN_USER} (HTTP {st})")
    return tok.strip()


def wait_api(seconds: int = 240) -> str:
    end = time.time() + seconds
    while time.time() < end:
        try:
            st, tok = api("POST", "/security/user/authenticate?raw=true", basic=(ADMIN_USER, secret("API_PASSWORD_FILE")), raw=True)
            if st == 200:
                return tok.strip()
        except OSError:
            pass
        time.sleep(3)
    sys.exit("setup: the manager API did not come back")


def ensure_conf() -> bool:
    changed = False
    text = open(CONF, encoding="utf-8").read()
    orig = text
    if "<name>isolate-host</name>" not in text:
        block = open(COMMANDS, encoding="utf-8").read()
        text = text.rstrip() + "\n\n<ossec_config>\n" + block.strip() + "\n</ossec_config>\n"
        print("setup: added the isolate-host command to ossec.conf")
    if "<use_password>no</use_password>" in text:
        text = text.replace("<use_password>no</use_password>", "<use_password>yes</use_password>", 1)
        print("setup: agent enrollment now requires a password")
    if text != orig:
        shutil.copy2(CONF, CONF + ".tp-before-setup")
        with open(CONF, "w", encoding="utf-8") as f:
            f.write(text)
        changed = True
    want = secret("TP_AUTHD_PASSWORD_FILE")
    have = open(AUTHD, encoding="utf-8").read().strip() if os.path.exists(AUTHD) else None
    if have != want:
        fd = os.open(AUTHD, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(want + "\n")
        try:
            shutil.chown(AUTHD, "root", "wazuh")
        except (LookupError, PermissionError):
            pass
        print("setup: wrote etc/authd.pass")
        changed = True
    return changed


def validate_or_restore() -> None:
    """The manager's own parser, run here on the shared etc volume (`wazuh-analysisd -t` and `wazuh-remoted -t` exit 0 only when the configuration loads).
    The API's /manager/configuration/validation answers with a timeout while the manager is busy, so it is not used as the gate."""
    import subprocess

    problems = []
    for daemon in ("wazuh-analysisd", "wazuh-remoted", "wazuh-authd"):
        exe = f"/var/ossec/bin/{daemon}"
        if not os.path.exists(exe):
            continue
        p = subprocess.run([exe, "-t"], capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
        if p.returncode != 0:
            problems.append(f"{daemon} -t exit {p.returncode}: {(p.stderr or p.stdout).strip()[-300:]}")
    if problems:
        backup = CONF + ".tp-before-setup"
        if os.path.exists(backup):
            shutil.copy2(backup, CONF)
        sys.exit("setup: the new configuration did not validate (" + " | ".join(problems) + "); the previous ossec.conf was restored and the manager NOT restarted")
    print("setup: the manager's own parser accepts the new configuration")


def ensure_rbac(token: str) -> None:
    def first(path: str, key: str, value: str, retries: int = 1):
        for attempt in range(retries):
            st, doc = api("GET", f"{path}?limit=500", token)
            for it in (doc.get("data") or {}).get("affected_items") or []:
                if it.get(key) == value:
                    return it
            if attempt + 1 < retries:
                time.sleep(2)  # the RBAC database can lag a moment behind a create, right after a manager restart
        return None

    def created(path: str, key: str, value: str) -> dict:
        it = first(path, key, value, retries=8)
        if it is None:
            sys.exit(f"setup: {value!r} was created but cannot be read back from {path}")
        return it

    want = {"actions": ["active-response:command"], "resources": ["agent:id:*"], "effect": "allow"}
    # Wazuh refuses a second policy with identical content (error 4009), and ships one: reuse any policy that is exactly this, else create ours
    pol = None
    st, doc = api("GET", "/security/policies?limit=500", token)
    for it in (doc.get("data") or {}).get("affected_items") or []:
        if it.get("policy") == want:
            pol = it
            break
    if pol is None:
        st, doc = api("POST", "/security/policies", token, {"name": POLICY, "policy": want})
        if st != 200 or (doc.get("data") or {}).get("total_failed_items"):
            sys.exit(f"setup: cannot create the policy (HTTP {st}: {json.dumps((doc.get('data') or {}).get('failed_items'))[:200]})")
        pol = created("/security/policies", "name", POLICY)
        print("setup: created the active-response-only policy")
    else:
        print(f"setup: using the existing policy {pol.get('name')!r} (exactly: active-response:command on agent:id:*)")
    role = first("/security/roles", "name", ROLE)
    if role is None:
        st, _ = api("POST", "/security/roles", token, {"name": ROLE})
        if st != 200:
            sys.exit(f"setup: cannot create the role (HTTP {st})")
        role = created("/security/roles", "name", ROLE)
        print("setup: created the role")
    if pol["id"] not in (role.get("policies") or []):
        st, _ = api("POST", f"/security/roles/{role['id']}/policies?policy_ids={pol['id']}", token)
        if st != 200:
            sys.exit(f"setup: cannot attach the policy to the role (HTTP {st})")
    user = first("/security/users", "username", AR_USER)
    pw = secret("TP_AR_PASSWORD_FILE")
    if user is None:
        st, doc = api("POST", "/security/users", token, {"username": AR_USER, "password": pw})
        if st != 200:
            sys.exit(f"setup: cannot create the user {AR_USER} (HTTP {st}: {(doc.get('detail') or doc.get('title') or '')[:160]})")
        user = created("/security/users", "username", AR_USER)
        print(f"setup: created the user {AR_USER}")
    else:
        api("PUT", f"/security/users/{user['id']}", token, {"password": pw})  # keeps the account and the secret file in step
    if role["id"] not in (user.get("roles") or []):
        st, _ = api("POST", f"/security/users/{user['id']}/roles?role_ids={role['id']}", token)
        if st != 200:
            sys.exit(f"setup: cannot link the role to {AR_USER} (HTTP {st})")
    # only the one role: remove any other (a default role must not leak in)
    user = first("/security/users", "username", AR_USER)
    extra = [r for r in (user.get("roles") or []) if r != role["id"]]
    if extra:
        api("DELETE", f"/security/users/{user['id']}/roles?role_ids={','.join(str(x) for x in extra)}", token)


def verify() -> bool:
    """What the restricted user may and may not do, shown with status codes only."""
    st, tok = api("POST", "/security/user/authenticate?raw=true", basic=(AR_USER, secret("TP_AR_PASSWORD_FILE")), raw=True)
    if st != 200:
        print(f"setup: VERIFY FAIL: {AR_USER} cannot log in (HTTP {st})")
        return False
    t = tok.strip()

    def outcome(method: str, path: str) -> str:
        """'refused' when the API says 403, or answers 200 with nothing visible (Wazuh filters a list by what the user may see); else what it returned."""
        st, doc = api(method, path, t)
        if st == 403:
            return "403"
        data = doc.get("data") or {}
        if st == 200 and data.get("total_affected_items", -1) == 0:
            return "200 with 0 visible items"
        return f"{st} WITH ACCESS ({data.get('total_affected_items')} items)"

    denied = {
        "GET /security/users": outcome("GET", "/security/users"),
        "GET /agents": outcome("GET", "/agents?limit=1"),
        "GET /rules": outcome("GET", "/rules?limit=1"),
        "GET /manager/configuration": outcome("GET", "/manager/configuration"),
        "GET /syscheck/000": outcome("GET", "/syscheck/000"),
        "PUT /manager/restart": outcome("PUT", "/manager/restart"),
    }
    print("setup: restricted user, everything below must be refused or empty:", json.dumps(denied))
    ok = all(v == "403" or v.startswith("200 with 0") for v in denied.values())
    st, doc = api("GET", "/security/users/me/policies", t)
    pol = (doc.get("data") or {})
    print("setup: restricted user's effective policies:", json.dumps(pol)[:400])
    print("setup: VERIFY", "OK" if ok else "FAIL")
    return ok


def main() -> int:
    changed = ensure_conf()
    token = admin_token()
    if changed:
        validate_or_restore()
        st, _ = api("PUT", "/manager/restart", token)
        print(f"setup: manager restart requested (HTTP {st})")
        time.sleep(5)
        token = wait_api()
    ensure_rbac(token)
    return 0 if verify() else 1


if __name__ == "__main__":
    sys.exit(main())
