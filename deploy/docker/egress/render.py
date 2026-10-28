"""Render nginx.conf for the egress gateway (stdlib only; runs inside the nginx container).

Allowlist = the fixed set of supported model-provider hosts (kept equal to tp_model_gateway.SUPPORTED_HOSTS by a test)
+ api.moonshot.cn only when TP_EGRESS_MOONSHOT_CN=1 (a tenant selected the cn region) + any extra hosts in TP_EGRESS_HOSTS
(for example a configured Ollama endpoint, ``ollama:11434``, forwarded as plain HTTP on 9000+n).

Provider hosts are forwarded as TCP passthrough keyed on the TLS SNI name: the worker resolves e.g. api.openai.com to this
gateway (network alias on the internal network), connects on 443, and the gateway forwards ONLY if the SNI is allowlisted.
Nothing is decrypted here, and an unlisted name gets no upstream, so the connection is refused.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

SUPPORTED = ["api.anthropic.com", "api.mistral.ai", "api.moonshot.ai", "api.openai.com"]  # == tp_model_gateway.SUPPORTED_HOSTS
MOONSHOT_CN = "api.moonshot.cn"


def hosts_from_env(env: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """(tls provider hosts, extra http upstreams)."""
    env = env if env is not None else dict(os.environ)
    tls = list(SUPPORTED)
    if env.get("TP_EGRESS_MOONSHOT_CN", "").strip() in {"1", "true", "yes"}:
        tls.append(MOONSHOT_CN)
    extra = [h.strip() for h in env.get("TP_EGRESS_HOSTS", "").split(",") if h.strip() and h.strip() not in tls]
    return sorted(set(tls)), extra


def render(template: str, env: dict[str, str] | None = None) -> tuple[str, list[str]]:
    tls, extra = hosts_from_env(env)
    http_blocks = []
    for i, host in enumerate(extra):
        name, _, port = host.partition(":")
        scheme = "http" if name in {"ollama", "host.docker.internal"} else "https"
        port = port or ("11434" if scheme == "http" else "443")
        http_blocks.append(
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
    resolver = " ".join((env if env is not None else os.environ).get("TP_EGRESS_RESOLVER", "1.1.1.1 8.8.8.8").split())
    sni_map = "\n".join(f"    {h} {h}:443;" for h in tls)
    out = (template.replace("${PROVIDER_SERVERS}", "\n".join(http_blocks)).replace("${SNI_ALLOWLIST}", sni_map).replace("${RESOLVER}", resolver))
    return out, [*tls, *extra]


if __name__ == "__main__":
    text, allowed = render(Path(sys.argv[1]).read_text())
    Path(sys.argv[2]).write_text(text)
    print(f"rendered {len(allowed)} allowlisted upstream(s): {', '.join(allowed)}")
