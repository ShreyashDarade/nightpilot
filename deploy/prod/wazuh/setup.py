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

  5. `tp-ar` also gets `agent:read` on ONE agent (agent:id:<TP_AR_AGENT_ID>, default 001) so the executor can check that its target is Active; it still cannot list other agents.
  6. a second restricted user `tp-logtest` (only when TP_LOGTEST_PASSWORD_FILE is set): `logtest:run` and nothing else, for lane DATA's --through-wazuh. It is NOT tp-ar and has no
     active-response right.
  7. TLS of the manager API: the shipped certificate is self-signed with CN=wazuh.com and SAN localhost only, so a client cannot verify the host name `wazuh-manager`. This step creates
     (once) a small private CA and issues a leaf certificate with SAN DNS:wazuh-manager, DNS:localhost (re-issued when the SAN is missing, the certificate is not signed by that CA, or it
     expires within 30 days). Only the PUBLIC CA certificate is exported, to $TP_CA_OUT/manager-api-ca.pem; keys never leave the volume. The final check connects with that PEM
     (host name verification on, no skip-verify) and also proves that a different trust store refuses the same server.

Credentials come from files (Docker secrets) and are never printed. Exit code 0 only when the final state was verified.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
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
POLICY_READ = "tp-agent-read-one"
AGENT_ID = os.environ.get("TP_AR_AGENT_ID", "001")
LOGTEST_USER = "tp-logtest"
LOGTEST_ROLE = "tp-logtest-only"
LOGTEST_POLICY = "tp-logtest-run"
SSL_DIR = "/var/ossec/api/configuration/ssl"
CA_OUT = os.environ.get("TP_CA_OUT", "/out")
MANAGER_HOST = "wazuh-manager"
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


def _find(token: str, path: str, key: str, value: str, retries: int = 1):
    for attempt in range(retries):
        st, doc = api("GET", f"{path}?limit=500", token)
        for it in (doc.get("data") or {}).get("affected_items") or []:
            if it.get(key) == value:
                return it
        if attempt + 1 < retries:
            time.sleep(2)  # the RBAC database can lag a moment behind a create, right after a manager restart
    return None


def _created(token: str, path: str, key: str, value: str) -> dict:
    it = _find(token, path, key, value, retries=8)
    if it is None:
        sys.exit(f"setup: {value!r} was created but cannot be read back from {path}")
    return it


def ensure_policy(token: str, name: str, want: dict) -> dict:
    """Wazuh refuses a second policy with identical content (error 4009) and ships some: reuse any policy that is exactly `want`, else create ours."""
    st, doc = api("GET", "/security/policies?limit=500", token)
    for it in (doc.get("data") or {}).get("affected_items") or []:
        if it.get("policy") == want:
            print(f"setup: using the existing policy {it.get('name')!r} for {json.dumps(want)}")
            return it
    st, doc = api("POST", "/security/policies", token, {"name": name, "policy": want})
    if st != 200 or (doc.get("data") or {}).get("total_failed_items"):
        sys.exit(f"setup: cannot create the policy {name} (HTTP {st}: {json.dumps((doc.get('data') or {}).get('failed_items'))[:200]})")
    print(f"setup: created the policy {name}")
    return _created(token, "/security/policies", "name", name)


def ensure_user_role(token: str, username: str, password_env: str, role_name: str, policies: list[dict]) -> None:
    """A user with exactly one role, and that role with exactly these policies (extras are detached, so a default policy cannot leak in)."""
    ids = [p["id"] for p in policies]
    role = _find(token, "/security/roles", "name", role_name)
    if role is None:
        st, _ = api("POST", "/security/roles", token, {"name": role_name})
        if st != 200:
            sys.exit(f"setup: cannot create the role {role_name} (HTTP {st})")
        role = _created(token, "/security/roles", "name", role_name)
        print(f"setup: created the role {role_name}")
    missing = [i for i in ids if i not in (role.get("policies") or [])]
    if missing:
        st, _ = api("POST", f"/security/roles/{role['id']}/policies?policy_ids={','.join(str(i) for i in missing)}", token)
        if st != 200:
            sys.exit(f"setup: cannot attach policies to {role_name} (HTTP {st})")
    extra_pol = [i for i in (role.get("policies") or []) if i not in ids]
    if extra_pol:
        api("DELETE", f"/security/roles/{role['id']}/policies?policy_ids={','.join(str(i) for i in extra_pol)}", token)
        print(f"setup: detached {len(extra_pol)} unexpected policy(ies) from {role_name}")
    user = _find(token, "/security/users", "username", username)
    pw = secret(password_env)
    if user is None:
        st, doc = api("POST", "/security/users", token, {"username": username, "password": pw})
        if st != 200:
            sys.exit(f"setup: cannot create the user {username} (HTTP {st}: {(doc.get('detail') or doc.get('title') or '')[:160]})")
        user = _created(token, "/security/users", "username", username)
        print(f"setup: created the user {username}")
    else:
        api("PUT", f"/security/users/{user['id']}", token, {"password": pw})  # keeps the account and the secret file in step
    if role["id"] not in (user.get("roles") or []):
        st, _ = api("POST", f"/security/users/{user['id']}/roles?role_ids={role['id']}", token)
        if st != 200:
            sys.exit(f"setup: cannot link the role to {username} (HTTP {st})")
    user = _find(token, "/security/users", "username", username)
    extra = [r for r in (user.get("roles") or []) if r != role["id"]]
    if extra:
        api("DELETE", f"/security/users/{user['id']}/roles?role_ids={','.join(str(x) for x in extra)}", token)


def ensure_rbac(token: str) -> None:
    ar = ensure_policy(token, POLICY, {"actions": ["active-response:command"], "resources": ["agent:id:*"], "effect": "allow"})
    rd = ensure_policy(token, POLICY_READ, {"actions": ["agent:read"], "resources": [f"agent:id:{AGENT_ID}"], "effect": "allow"})
    ensure_user_role(token, AR_USER, "TP_AR_PASSWORD_FILE", ROLE, [ar, rd])
    if os.environ.get("TP_LOGTEST_PASSWORD_FILE"):
        lt = ensure_policy(token, LOGTEST_POLICY, {"actions": ["logtest:run"], "resources": ["*:*:*"], "effect": "allow"})
        ensure_user_role(token, LOGTEST_USER, "TP_LOGTEST_PASSWORD_FILE", LOGTEST_ROLE, [lt])


# ---------------------------------------------------------------- TLS of the manager API


def _openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60, check=False)  # noqa: S603,S607


def _leaf_ok(crt: str, ca_crt: str) -> bool:
    """SAN holds DNS:wazuh-manager, the certificate chains to our CA, and it does not expire within 30 days."""
    if not (os.path.exists(crt) and os.path.exists(ca_crt)):
        return False
    san = _openssl("x509", "-in", crt, "-noout", "-ext", "subjectAltName").stdout
    return (f"DNS:{MANAGER_HOST}" in san
            and _openssl("verify", "-CAfile", ca_crt, crt).returncode == 0
            and _openssl("x509", "-in", crt, "-noout", "-checkend", str(30 * 86400)).returncode == 0)


def ensure_tls() -> bool:
    """Issue the private CA + leaf when needed; export the public CA certificate. Returns True when the served certificate changed (the manager must restart)."""
    ca_crt, ca_key = f"{SSL_DIR}/tp-ca.crt", f"{SSL_DIR}/tp-ca.key"
    srv_crt, srv_key = f"{SSL_DIR}/server.crt", f"{SSL_DIR}/server.key"
    changed = False
    if not _leaf_ok(srv_crt, ca_crt):
        with tempfile.TemporaryDirectory() as tmp:
            ca_missing = not (os.path.exists(ca_crt) and os.path.exists(ca_key))
            if ca_missing or _openssl("x509", "-in", ca_crt, "-noout", "-checkend", str(90 * 86400)).returncode != 0:
                r = _openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", ca_key, "-out", ca_crt, "-days", "1825",
                             "-subj", "/O=TriagePilot lab/CN=TriagePilot lab Wazuh API CA",
                             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
                if r.returncode != 0:
                    sys.exit(f"setup: cannot create the CA: {r.stderr.strip()[-200:]}")
                os.chmod(ca_key, 0o400)
                print("setup: created the private CA for the manager API")
            ext = os.path.join(tmp, "leaf.ext")
            with open(ext, "w", encoding="utf-8") as f:
                f.write(f"subjectAltName=DNS:{MANAGER_HOST},DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
                        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
            key, csr, crt = (os.path.join(tmp, n) for n in ("leaf.key", "leaf.csr", "leaf.crt"))
            for args in (("req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", f"/O=TriagePilot lab/CN={MANAGER_HOST}"),
                         ("x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-CAserial", os.path.join(tmp, "ca.srl"),
                          "-out", crt, "-days", "825", "-extfile", ext)):
                r = _openssl(*args)
                if r.returncode != 0:
                    sys.exit(f"setup: openssl {args[0]} failed: {r.stderr.strip()[-200:]}")
            for src, dst in ((key, srv_key), (crt, srv_crt)):
                with open(src, "rb") as f:
                    data = f.read()
                if dst == srv_crt:
                    with open(ca_crt, "rb") as f:
                        data += f.read()  # leaf first, then the CA: a client that trusts the CA verifies either way
                if os.path.exists(dst):
                    os.chmod(dst, 0o600)
                with open(dst, "wb") as f:
                    f.write(data)
                os.chmod(dst, 0o400)
                try:
                    shutil.chown(dst, "wazuh", "wazuh")
                except (LookupError, PermissionError):
                    pass
        print(f"setup: issued a manager API certificate with SAN DNS:{MANAGER_HOST}")
        changed = True
    os.makedirs(CA_OUT, exist_ok=True)
    with open(ca_crt, encoding="utf-8") as f:
        pem = f.read()
    if "PRIVATE KEY" in pem:  # only the public certificate may be exported
        sys.exit("setup: refusing to export a file that contains a private key")
    out = os.path.join(CA_OUT, "manager-api-ca.pem")
    cur = open(out, encoding="utf-8").read() if os.path.exists(out) else None
    if cur != pem:
        with open(out, "w", encoding="utf-8") as f:
            f.write(pem)
        os.chmod(out, 0o644)
        print(f"setup: exported the public CA certificate ({len(pem)} bytes)")
    return changed


def _handshake(cafile: str | None) -> str:
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    try:
        with socket.create_connection((MANAGER_HOST, 55000), timeout=15) as s, ctx.wrap_socket(s, server_hostname=MANAGER_HOST):
            return "verified"
    except ssl.SSLCertVerificationError as e:
        return f"refused ({e.verify_message})"
    except OSError as e:
        return f"error {type(e).__name__}"


def verify_tls() -> bool:
    good = _handshake(os.path.join(CA_OUT, "manager-api-ca.pem"))
    bad = _handshake(None)
    print(f"setup: TLS with the exported CA, host name {MANAGER_HOST}, no skip-verify: {good}; with the default trust store (must refuse): {bad}")
    return good == "verified" and bad.startswith("refused")


def verify() -> bool:
    """What the restricted users may and may not do, shown with status codes only."""
    ok = True

    def login(user: str, env: str) -> str | None:
        st, tok = api("POST", "/security/user/authenticate?raw=true", basic=(user, secret(env)), raw=True)
        if st != 200:
            print(f"setup: VERIFY FAIL: {user} cannot log in (HTTP {st})")
            return None
        return tok.strip()

    def outcome(t: str, method: str, path: str) -> str:
        """'403', or '200 with 0 visible items' (Wazuh filters a list by what the user may see); anything else shows what was returned."""
        st, doc = api(method, path, t)
        if st == 403:
            return "403"
        data = doc.get("data") or {}
        if st == 200 and data.get("total_affected_items", -1) == 0:
            return "200 with 0 visible items"
        return f"{st} WITH ACCESS ({data.get('total_affected_items')} items)"

    t = login(AR_USER, "TP_AR_PASSWORD_FILE")
    if t is None:
        return False
    denied = {
        "GET /security/users": outcome(t, "GET", "/security/users"),
        "GET /rules": outcome(t, "GET", "/rules?limit=1"),
        "GET /manager/configuration": outcome(t, "GET", "/manager/configuration"),
        "GET /syscheck/000": outcome(t, "GET", "/syscheck/000"),
        "PUT /manager/restart": outcome(t, "PUT", "/manager/restart"),
        "GET /agents?agents_list=000": outcome(t, "GET", "/agents?agents_list=000"),
    }
    print(f"setup: {AR_USER}, everything below must be refused or empty:", json.dumps(denied))
    ok &= all(v == "403" or v.startswith("200 with 0") for v in denied.values())
    st, one = api("GET", f"/agents?agents_list={AGENT_ID}", t)
    items = (one.get("data") or {}).get("affected_items") or []
    st2, allv = api("GET", "/agents?limit=500", t)
    seen = sorted(i.get("id") for i in (allv.get("data") or {}).get("affected_items") or [])
    good_one = st == 200 and [i.get("id") for i in items] == [AGENT_ID]
    good_all = st2 == 200 and seen in ([AGENT_ID], [])
    print(f"setup: {AR_USER} agent:read: agents_list={AGENT_ID} -> {len(items)} item(s) {[i.get('id') for i in items]}; GET /agents (all) shows ids {seen}")
    ok &= good_one and good_all
    st, doc = api("GET", "/security/users/me/policies", t)
    print(f"setup: {AR_USER} effective policies:", json.dumps(doc.get("data") or {})[:300])

    if os.environ.get("TP_LOGTEST_PASSWORD_FILE"):
        lt = login(LOGTEST_USER, "TP_LOGTEST_PASSWORD_FILE")
        if lt is None:
            return False
        den = {k: outcome(lt, m, p) for k, m, p in (("GET /agents", "GET", "/agents?limit=1"), ("GET /security/users", "GET", "/security/users"),
                                                       ("GET /manager/configuration", "GET", "/manager/configuration"),
                                                       ("PUT /manager/restart", "PUT", "/manager/restart"))}
        st, doc = api("GET", "/security/users/me/policies", lt)
        pol = doc.get("data") or {}
        only_logtest = {k for k in pol if k != "rbac_mode"} == {"logtest:run"}
        print(f"setup: {LOGTEST_USER}: refused/empty {json.dumps(den)}; effective policies {json.dumps(pol)[:200]}; logtest:run only: {only_logtest}")
        ok &= all(v == "403" or v.startswith("200 with 0") for v in den.values()) and only_logtest
    ok &= verify_tls()
    print("setup: VERIFY", "OK" if ok else "FAIL")
    return ok


def main() -> int:
    changed = ensure_conf()
    changed = ensure_tls() or changed
    token = wait_api(180)   # not admin_token(): the API listens (401) before its authentication backend answers, so an immediate sign-in can get HTTP 500 right after a start (seen after the vhdx compaction restart)
    if changed:
        validate_or_restore()
        st, _ = api("PUT", "/manager/restart", token)
        print(f"setup: manager restart requested (HTTP {st})")
        time.sleep(5)
        token = wait_api()
    ensure_rbac(token)
    # After a manager start the API signs the restricted users in (200) but answers 401 to their tokens for the first minute or two (seen: failures 23 s and 50 s after the start, success at 130 s),
    # so a verify that FAILS is repeated until the API has settled: bounded polling (up to 30 x 10 s), never a fixed sleep, and a real failure still ends in exit 1 with the last result printed.
    for attempt in range(1, 31):
        if verify():
            return 0
        print(f"setup: verify attempt {attempt} failed; the manager API may still be settling after a start: trying again in 10 s")
        time.sleep(10)
    return 1


if __name__ == "__main__":
    sys.exit(main())
