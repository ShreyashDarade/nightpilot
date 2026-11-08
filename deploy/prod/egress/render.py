"""Render nginx.conf for the egress gateway (stdlib only; runs inside the nginx container).

Allowlist = the fixed set of supported model-provider hosts (kept equal to triagepilot.model_gateway.SUPPORTED_HOSTS by a test)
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

SUPPORTED = ["api.anthropic.com", "api.mistral.ai", "api.moonshot.ai", "api.openai.com"]  # == triagepilot.model_gateway.SUPPORTED_HOSTS
MOONSHOT_CN = "api.moonshot.cn"
# Repository scans (the detectors' repo scanner): source hosts the scan job may download from, through THIS gateway only. Same SNI passthrough as the providers.
# TP_EGRESS_REPO_HOSTS: unset = this default list; set (comma separated) = exactly that list; set to the empty string = no repository host at all.
REPO_HOSTS = ["github.com", "codeload.github.com", "gitlab.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"]
REPO_RATE_DEFAULT = "4m"    # nginx rate: bytes per second per connection (4 MB/s): with the scan job's time cap this bounds what one connection can pull
MAX_CONNS_DEFAULT = "64"    # at most this many simultaneous connections per source address through the gateway (all upstreams)


def hosts_from_env(env: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """(tls provider hosts, extra http upstreams)."""
    env = env if env is not None else dict(os.environ)
    tls = list(SUPPORTED)
    if env.get("TP_EGRESS_MOONSHOT_CN", "").strip() in {"1", "true", "yes"}:
        tls.append(MOONSHOT_CN)
    extra = [h.strip() for h in env.get("TP_EGRESS_HOSTS", "").split(",") if h.strip() and h.strip() not in tls]
    return sorted(set(tls)), extra


def repo_hosts_from_env(env: dict[str, str] | None = None) -> list[str]:
    env = env if env is not None else dict(os.environ)
    raw = env.get("TP_EGRESS_REPO_HOSTS")
    if raw is None:
        return list(REPO_HOSTS)
    return sorted({h.strip().lower() for h in raw.split(",") if h.strip()})


def _nginx_number(label: str, value: str) -> str:
    """These go into nginx.conf: nothing but digits and an optional k/m/g suffix (never anything that could add a directive)."""
    body = value[:-1] if value and value[-1] in "kKmMgG" else value
    if not value or not body.isdigit():
        raise SystemExit(f"{label}={value!r} is not a number with an optional k/m/g suffix")
    return value


def render(template: str, env: dict[str, str] | None = None) -> tuple[str, list[str]]:
    tls, extra = hosts_from_env(env)
    repo = [h for h in repo_hosts_from_env(env) if h not in tls]
    e = env if env is not None else os.environ
    rate = _nginx_number("TP_EGRESS_REPO_RATE", (e.get("TP_EGRESS_REPO_RATE") or REPO_RATE_DEFAULT).strip())
    conns = _nginx_number("TP_EGRESS_MAX_CONNS", (e.get("TP_EGRESS_MAX_CONNS") or MAX_CONNS_DEFAULT).strip())
    # proxy_download_rate takes a variable only as a plain number of bytes per second (the k/m suffix is parsed at config time, not at run time): convert here
    rate = str(int(rate[:-1]) * {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[rate[-1].lower()] if rate[-1] in "kKmMgG" else int(rate))
    for h in repo:   # a host name goes into nginx.conf too
        if not all(c.isalnum() or c in ".-" for c in h) or h.startswith(("-", ".")):
            raise SystemExit(f"TP_EGRESS_REPO_HOSTS: {h!r} is not a plain host name")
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
    # the same lines also go to a file for the agent collector (read-only mount there) when the directory is mounted writable; the entrypoint rotates it by size
    log_dir = (e.get("TP_EGRESS_LOG_DIR") or "/var/log/egress").strip()
    file_log = f"  access_log {log_dir}/sni.log sni_json;\n" if os.path.isdir(log_dir) and os.access(log_dir, os.W_OK) and all(c.isalnum() or c in "/._-" for c in log_dir) else ""
    resolver = " ".join((env if env is not None else os.environ).get("TP_EGRESS_RESOLVER", "1.1.1.1 8.8.8.8").split())
    sni_map = "\n".join(f"    {h} {h}:443;" for h in [*tls, *repo])
    repo_rate = "\n".join(f"    {h} {rate};" for h in repo)
    out = (template.replace("${PROVIDER_SERVERS}", "\n".join(http_blocks)).replace("${SNI_ALLOWLIST}", sni_map).replace("${RESOLVER}", resolver).replace("${SNI_FILE_LOG}", file_log)
           .replace("${REPO_RATE}", repo_rate).replace("${MAX_CONNS}", conns))
    return out, [*tls, *repo, *extra]


if __name__ == "__main__":
    text, allowed = render(Path(sys.argv[1]).read_text())
    Path(sys.argv[2]).write_text(text)
    print(f"rendered {len(allowed)} allowlisted upstream(s): {', '.join(allowed)}")
