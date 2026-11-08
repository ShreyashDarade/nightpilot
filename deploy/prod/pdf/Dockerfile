# PDF render service: WeasyPrint behind a small HTTP front end. No browser engine (this replaces the Gotenberg/Chromium sidecar).
# Python dependencies are installed from a hash-pinned requirements file (requirements.in -> requirements.txt via `uv pip compile --generate-hashes`);
# system libraries are Pango (+ HarfBuzz subset, fontconfig) and two font families, all brought to the current Debian security updates at build time.
# pip, setuptools and wheel are removed from the final image (nothing installs packages at run time; their vendored copies are a scanner finding).
ARG PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.11.18-slim-trixie@sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79

FROM ${PYTHON_IMAGE} AS build
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.txt \
 && (/opt/venv/bin/python -m pip uninstall -y pip setuptools >/dev/null 2>&1 || true)

FROM ${PYTHON_IMAGE}
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fontconfig fonts-dejavu-core fonts-liberation \
 && rm -rf /var/lib/apt/lists/* \
 && (pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true) \
 && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.11/site-packages/pip* /usr/local/lib/python3.11/site-packages/setuptools* \
           /usr/local/lib/python3.11/site-packages/wheel* /usr/local/lib/python3.11/ensurepip \
 && groupadd --gid 1001 pdf && useradd --uid 1001 --gid 1001 --no-create-home --shell /usr/sbin/nologin pdf
COPY --from=build /opt/venv /opt/venv
COPY render_service.py render_worker.py /opt/tp/
# bytecode is compiled here, once, so the read-only root never needs to write it
RUN python -m compileall -q /opt/venv/lib /opt/tp
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 XDG_CACHE_HOME=/tmp HOME=/tmp
USER 1001
EXPOSE 3000
ENTRYPOINT ["python", "-I", "/opt/tp/render_service.py"]
