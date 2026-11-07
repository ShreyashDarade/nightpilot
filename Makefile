.PHONY: dev test lint migrate db-up db-down capture

dev:            ## boot DB (docker if available), migrate, run API on :8000 (empty database: data comes from scripts/datasets)
	uv run python scripts/dev.py

test:           ## backend + AI tests
	uv run pytest

lint:
	uv run ruff check Backend AI Connectors-MCP deploy/scan scripts tests

capture:        ## capture real responses from a running stack and check them against /openapi.json (needs --email etc.)
	uv run python scripts/capture_live_responses.py $(ARGS)

migrate:
	uv run alembic upgrade head

db-up:
	docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d postgres redis

db-down:
	docker compose -f deploy/docker/docker-compose.yml --env-file .env down
