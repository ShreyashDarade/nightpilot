"""Create and reuse the separate virtual environments the external tools run in (outside the repo workspace, never in pyproject.toml or uv.lock).

Standard library only: garak_run.py and pyrit_run.py import this from the project venv AND from the tool venv.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

PYTHON_VERSION = "3.12"  # Garak and PyRIT both support it; the project venv runs a newer Python that some of their dependencies have no wheels for
INDEX_HOST = ("pypi.org", 443)


def default_venv(name: str) -> Path:
    return Path(tempfile.gettempdir()) / name


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def installed_version(venv: Path, package: str) -> str | None:
    py = venv_python(venv)
    if not py.exists():
        return None
    r = subprocess.run([str(py), "-I", "-c", f"import importlib.metadata as m; print(m.version({package!r}))"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


def _need_network() -> None:
    try:
        socket.create_connection(INDEX_HOST, timeout=8).close()
    except OSError as exc:
        raise SystemExit(f"no network: cannot reach {INDEX_HOST[0]} ({type(exc).__name__}); the tool is not installed in this venv, so it cannot be installed now") from None


def ensure_venv(venv: Path, package: str) -> tuple[Path, str]:
    """The venv's python and the installed version of `package`, creating the venv and installing the package (uv) when needed."""
    version = installed_version(venv, package)
    if version:
        return venv_python(venv), version
    uv = shutil.which("uv")
    if not uv:
        raise SystemExit("uv is not on PATH: it is needed to create the tool venv")
    _need_network()
    venv.parent.mkdir(parents=True, exist_ok=True)
    if not venv_python(venv).exists():
        print(f"creating {venv} (python {PYTHON_VERSION})", flush=True)
        subprocess.run([uv, "venv", "--python", PYTHON_VERSION, str(venv)], check=True)
    print(f"installing {package} into {venv}", flush=True)
    subprocess.run([uv, "pip", "install", "--python", str(venv_python(venv)), package], check=True)
    version = installed_version(venv, package)
    if not version:
        raise SystemExit(f"{package} did not install into {venv}")
    return venv_python(venv), version


def shim_is_up(url: str) -> bool:
    """True when the shim answers GET /health (it does not touch the stack)."""
    import urllib.request

    base = url.rsplit("/generate", 1)[0]
    try:
        with urllib.request.urlopen(base + "/health", timeout=5) as r:
            return r.status == 200
    except OSError:
        return False


def need_shim(url: str) -> None:
    if not shim_is_up(url):
        raise SystemExit(f"the target shim is not answering at {url}: start it first (python -m evals.redteam.external.target_shim) with TP_LIVE_URL, TP_LIVE_PASSWORD and TP_LIVE_USERS set")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[4]

