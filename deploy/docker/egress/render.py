"""Render nginx.conf for the egress gateway from the AI plane's allowed host list (stdlib only)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

hosts = [h.strip() for h in os.environ.get("TP_EGRESS_HOSTS", "").split(",") if h.strip()]
blocks = []
for i, host in enumerate(hosts):
    name, _, port = host.partition(":")
    scheme = "http" if port and port not in {"443", ""} and name in {"ollama", "host.docker.internal"} else "https"
    port = port or "443"
    blocks.append(
        f"""  server {{
    listen {9000 + i};
    location / {{
      proxy_pass {scheme}://{name}:{port};
      proxy_set_header Host {name};
      proxy_ssl_server_name on;
      proxy_ssl_verify on;
      proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
      client_max_body_size 4m;
    }}
  }}"""
    )
tpl = Path(sys.argv[1]).read_text()
Path(sys.argv[2]).write_text(tpl.replace("${PROVIDER_SERVERS}", "\n".join(blocks)))
print(f"rendered {len(hosts)} allowlisted upstream(s): {', '.join(hosts) or '(none: deterministic provider needs zero egress)'}")
