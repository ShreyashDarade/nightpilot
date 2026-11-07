"""Real connection attempts for the repository-scan egress path (runs INSIDE a container that sits on the network under test; stdlib only).
usage: python -I repo_egress_probe.py allowed <host> | denied-sni <gateway-host> <sni> | resolves <host> | not-resolves <host> | rate <url> <max-MB/s>
Prints one line per check, "PASS ..." or "FAIL ...", exit code 1 on FAIL. Nothing here sends credentials; the only traffic is the TLS handshake and one public GET."""
import http.client
import socket
import ssl
import sys
import time

mode = sys.argv[1]


def result(ok: bool, text: str) -> None:
    print(("PASS  " if ok else "FAIL  ") + text)
    sys.exit(0 if ok else 1)


if mode == "resolves":
    try:
        ip = socket.gethostbyname(sys.argv[2])
        result(True, f"{sys.argv[2]} resolves to {ip} (the egress gateway's address on this network)")
    except OSError as e:
        result(False, f"{sys.argv[2]} does not resolve ({e})")
elif mode == "not-resolves":
    try:
        ip = socket.gethostbyname(sys.argv[2])
        result(False, f"{sys.argv[2]} resolves to {ip}, it must not on this network")
    except OSError:
        result(True, f"{sys.argv[2]} does not resolve on this network")
elif mode == "allowed":
    host = sys.argv[2]
    try:
        ctx = ssl.create_default_context()   # real certificate chain and host name verification: the gateway is a TLS passthrough, so this is the real site's certificate
        with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            c = http.client.HTTPSConnection(host, 443, timeout=20, context=ctx)
            c.request("HEAD", "/", headers={"User-Agent": "tp-egress-probe"})
            status = c.getresponse().status
            result(status < 500, f"TLS to {host} through the gateway: verified certificate (issued to {dict(x[0] for x in t.getpeercert()['subject']).get('commonName')}), HEAD / -> HTTP {status}")
    except (OSError, ssl.SSLError) as e:
        result(False, f"TLS to {host} through the gateway failed: {type(e).__name__} {e}")
elif mode == "denied-sni":
    gw, sni = sys.argv[2], sys.argv[3]
    try:
        with socket.create_connection((gw, 443), timeout=10) as s:
            ctx = ssl.create_default_context()
            try:
                ctx.wrap_socket(s, server_hostname=sni)
                result(False, f"the gateway completed a TLS handshake for the non-allow-listed name {sni}")
            except (ssl.SSLError, ConnectionError, OSError) as e:
                result(True, f"the gateway refuses SNI {sni}: {type(e).__name__}")
    except OSError as e:
        result(True, f"the gateway refuses the connection for {sni}: {type(e).__name__}")
elif mode == "rate":
    url, cap = sys.argv[2], float(sys.argv[3])
    import urllib.request
    t0, n = time.time(), 0
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "tp-egress-probe"}), timeout=60) as r:
        while time.time() - t0 < 12:   # twelve seconds of a real download is enough to see the cap
            b = r.read(65536)
            if not b:
                break
            n += len(b)
    mbs = n / (time.time() - t0) / 1e6
    result(mbs <= cap, f"download from {url.split('/')[2]}: {n / 1e6:.1f} MB in {time.time() - t0:.1f} s = {mbs:.2f} MB/s (cap {cap} MB/s)")
else:
    print("unknown mode")
    sys.exit(2)
