"""Connection probe used by siem_isolation_check.sh (runs inside throwaway containers on the stack's networks; standard library only).

    python siem_isolation_probe.py tcp:HOST:PORT http:HOST:PORT:/path ...

Prints one line per target: `<target> -> open | closed (<reason>) | HTTP <code> | no connection (<reason>)`. Status codes and reasons only, never a response body.
"""

import socket
import sys
import urllib.error
import urllib.request

for spec in sys.argv[1:]:
    kind, _, rest = spec.partition(":")
    host, _, rest = rest.partition(":")
    port, _, path = rest.partition(":")
    if kind == "tcp":
        try:
            socket.create_connection((host, int(port)), timeout=5).close()
            out = "open"
        except OSError as e:
            out = f"closed ({type(e).__name__})"
    else:
        try:
            url = "http://" + host + ":" + port + (path or "/")
            out = f"HTTP {urllib.request.urlopen(url, timeout=8).status}"
        except urllib.error.HTTPError as e:
            out = f"HTTP {e.code}"
        except OSError as e:
            out = f"no connection ({type(e).__name__})"
    print(f"{spec} -> {out}")
