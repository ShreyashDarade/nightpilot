# Investigation worker image. Built WITH network (build stage), run WITHOUT it (internal network only).
# Runtime image has: no pip, no npm, no curl/wget, no shell tooling beyond busybox-less python, non-root, read-only rootfs.
ARG PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.11.18-slim-trixie@sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79
FROM ${PYTHON_IMAGE} AS build
ENV PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy
RUN pip install --no-cache-dir uv==0.13.6
WORKDIR /app
COPY pyproject.toml uv.lock ./
# only the Python workspace packages: Frontend (and its node_modules), Backend/migrations and AI/evals never enter this image
COPY Backend/api Backend/api
COPY Backend/schemas Backend/schemas
COPY Backend/telemetry Backend/telemetry
COPY Backend/risk_engine Backend/risk_engine
COPY Backend/correlation Backend/correlation
COPY Backend/ingestion Backend/ingestion
COPY Backend/cases Backend/cases
COPY Backend/reporting Backend/reporting
COPY Backend/actions Backend/actions
COPY AI/model_gateway AI/model_gateway
COPY AI/investigations AI/investigations
COPY AI/retrieval AI/retrieval
COPY Connectors-MCP/connectors Connectors-MCP/connectors
COPY Connectors-MCP/normalization Connectors-MCP/normalization
COPY Connectors-MCP/enrichment Connectors-MCP/enrichment
COPY Backend/authz Backend/authz
# Backend/detectors is a uv workspace member: `uv sync --all-packages` needs it present
COPY Backend/detectors Backend/detectors
# AI/evals is a uv workspace member (a dev/CI tool, never shipped): uv needs its pyproject.toml to resolve the workspace,
# but the package itself is skipped by --no-install-package and none of its code enters the image
COPY AI/evals/pyproject.toml AI/evals/pyproject.toml
RUN uv sync --frozen --all-packages --no-dev --no-install-package triagepilot-evals
# third-party licence texts of the production packages, reproduced in the image (/app/THIRD_PARTY_LICENSES_PY.txt); the build FAILS if a package has no licence text
COPY scripts/build/collect_py_licenses.py /opt/licensetool/collect_py_licenses.py
COPY scripts/build/licence_supplements /opt/licensetool/licence_supplements
RUN /app/.venv/bin/python /opt/licensetool/collect_py_licenses.py --out /app/THIRD_PARTY_LICENSES_PY.txt --supplements /opt/licensetool/licence_supplements
# optional, build-time only: pre-fetch the local embedding model so nothing is downloaded at run time
# RUN /app/.venv/bin/python -m triagepilot.retrieval.prefetch --out /opt/models/minilm

FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH"
# OS security updates at build time, then remove package managers so runtime installs are impossible even if egress existed
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && (pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true) \
 && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.11/site-packages/pip* /usr/local/lib/python3.11/site-packages/setuptools* \
           /usr/local/lib/python3.11/site-packages/wheel* /usr/local/lib/python3.11/ensurepip \
 && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin worker
COPY --from=build /app /app
USER worker
WORKDIR /app
EXPOSE 9000
CMD ["python", "-m", "triagepilot_api.investigations.contained_worker"]
