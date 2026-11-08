# API image (also used by the migrate / config-check jobs). Two stages: dependencies are resolved with uv in the build
# stage; the runtime stage gets only the virtualenv and the Python workspace (no Frontend, no node_modules, no evals, no uv/pip).
# PYTHON_IMAGE: the prod compose passes a pinned tag from the ECR Public mirror of the Docker official image (no Docker Hub rate limit)
ARG PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.11.18-slim-trixie@sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79
FROM ${PYTHON_IMAGE} AS build
ENV PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy
RUN pip install --no-cache-dir uv==0.13.6
WORKDIR /app
COPY pyproject.toml uv.lock alembic.ini ./
COPY Backend/api Backend/api
COPY Backend/schemas Backend/schemas
COPY Backend/telemetry Backend/telemetry
COPY Backend/risk_engine Backend/risk_engine
COPY Backend/correlation Backend/correlation
COPY Backend/ingestion Backend/ingestion
COPY Backend/cases Backend/cases
COPY Backend/reporting Backend/reporting
COPY Backend/actions Backend/actions
COPY Backend/migrations Backend/migrations
COPY AI/model_gateway AI/model_gateway
COPY AI/investigations AI/investigations
COPY AI/retrieval AI/retrieval
COPY Connectors-MCP/connectors Connectors-MCP/connectors
COPY Connectors-MCP/normalization Connectors-MCP/normalization
COPY Connectors-MCP/enrichment Connectors-MCP/enrichment
COPY Backend/authz Backend/authz
# Backend/detectors is a uv workspace member (threat detectors): `uv sync --all-packages` needs it present, and the intake pipeline imports it
COPY Backend/detectors Backend/detectors
# AI/evals is a uv workspace member (a dev/CI tool, never shipped): uv needs its pyproject.toml to resolve the workspace,
# but the package itself is skipped by --no-install-package and none of its code enters the image
COPY AI/evals/pyproject.toml AI/evals/pyproject.toml
RUN uv sync --frozen --all-packages --no-dev --no-install-package triagepilot-evals
# the committed red-team result: the only evals file the API reads (the AI-agent-safety page, guardrail red_team); the path is also set explicitly below
COPY AI/evals/reports/redteam_expanded.json AI/evals/reports/redteam_expanded.json
# third-party licence texts of the production packages, reproduced in the image (/app/THIRD_PARTY_LICENSES_PY.txt); the build FAILS if a package has no licence text
COPY scripts/build/collect_py_licenses.py /opt/licensetool/collect_py_licenses.py
COPY scripts/build/licence_supplements /opt/licensetool/licence_supplements
RUN /app/.venv/bin/python /opt/licensetool/collect_py_licenses.py --out /app/THIRD_PARTY_LICENSES_PY.txt --supplements /opt/licensetool/licence_supplements

FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH"
# what the image was built from, shown by GET /v1/admin/platform-status (the build script passes the commit it exports with `git archive`)
ARG TP_BUILD_COMMIT=
ARG TP_BUILD_TIME=
ENV TP_BUILD_COMMIT=$TP_BUILD_COMMIT TP_BUILD_TIME=$TP_BUILD_TIME
ENV TP_REDTEAM_REPORT=/app/AI/evals/reports/redteam_expanded.json
# OS security updates at build time; no package managers for Python at run time
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && (pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true) \
 && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.11/site-packages/pip* /usr/local/lib/python3.11/site-packages/setuptools* \
           /usr/local/lib/python3.11/site-packages/wheel* /usr/local/lib/python3.11/ensurepip \
 && useradd --uid 10001 --create-home app
COPY --from=build /app /app
RUN mkdir -p /app/data /state && chown -R app /app/data /state   # /state: the agent collector's cursor volume (compose profile agent)
USER app
WORKDIR /app
EXPOSE 8000
CMD ["uvicorn", "triagepilot_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
