"""The local Ollama endpoint, asked for real: the models it has (``GET {TP_OLLAMA_URL}/api/tags``) and whether it answers at all (the provider test).

Both go through the SSRF guard (the host must be allowed by TP_OUTBOUND_ALLOW like every other destination), with a short timeout, and fail with a category that is safe to show: never a URL,
a response body or a stack trace. The last probe of each tenant is remembered for a few minutes so the provider list can show 'ok' or 'unreachable' without calling Ollama on every page load.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
from triagepilot_schemas import AIModelInfo

from triagepilot_api.core import net_guard
from triagepilot_api.core.config import get_settings

TIMEOUT_S = 5.0
MAX_MODELS = 200
REMEMBER_S = 300.0


@dataclass
class Probe:
    ok: bool
    status: str  # ok | unreachable | bad_response
    category: str | None  # not_configured | destination_not_allowed | connect | timeout | http_<status> | malformed
    latency_ms: int | None
    models: list[AIModelInfo]
    at: datetime


_last: dict[str, tuple[float, Probe]] = {}
_lock = threading.Lock()


def _fail(status: str, category: str, started: float | None = None) -> Probe:
    ms = int((time.monotonic() - started) * 1000) if started is not None else None
    return Probe(False, status, category, ms, [], datetime.now(UTC))


def probe() -> Probe:
    """One real GET /api/tags. Never raises."""
    base = get_settings().ollama_url
    if not base:
        return _fail("unreachable", "not_configured")
    started = time.monotonic()
    url = base.rstrip("/") + "/api/tags"
    client = None
    try:
        client = net_guard.guarded_client(timeout=TIMEOUT_S)
        resp = client.get(url)
    except net_guard.OutboundBlocked:
        return _fail("unreachable", "destination_not_allowed", started)
    except httpx.TimeoutException:
        return _fail("unreachable", "timeout", started)
    except httpx.HTTPError:
        return _fail("unreachable", "connect", started)
    except Exception:  # noqa: BLE001 - any other transport failure is 'unreachable'; the reason stays out of the answer
        return _fail("unreachable", "connect", started)
    finally:
        if client is not None:
            client.close()
    latency = int((time.monotonic() - started) * 1000)
    if resp.status_code != 200:
        return _fail("bad_response", f"http_{resp.status_code}", started)
    try:
        items = resp.json().get("models")
        if not isinstance(items, list):
            raise ValueError
        models = []
        for item in items[:MAX_MODELS]:
            name = str(item["name"])[:200]
            details = item.get("details") or {}
            label = name + (f" ({details['parameter_size']})" if isinstance(details, dict) and details.get("parameter_size") else "")
            models.append(AIModelInfo(id=name, display_name=label[:200], supports_json=True, source="provider_api"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return _fail("bad_response", "malformed", started)
    return Probe(True, "ok", None, latency, models, datetime.now(UTC))


def remember(tenant_id: str, result: Probe) -> None:
    with _lock:
        _last[tenant_id] = (time.monotonic(), result)


def last(tenant_id: str) -> Probe | None:
    """The tenant's last probe if it is recent enough to show, else None (the console then says 'untested')."""
    with _lock:
        hit = _last.get(tenant_id)
    return hit[1] if hit and time.monotonic() - hit[0] < REMEMBER_S else None
