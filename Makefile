.PHONY: dev test lint fixtures migrate seed db-up db-down

dev:            ## boot DB (docker if available), migrate, seed, run API on :8000
	uv run python scripts/dev.py

test:           ## backend + AI tests
	uv run pytest

lint:
	uv run ruff check Backend AI Connectors-MCP Security scripts tests

fixtures:       ## regenerate Backend/schemas/fixtures from the real API
	uv run python scripts/export_fixtures.py

migrate:
	uv run alembic upgrade head

db-up:
	docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d postgres redis

db-down:
	docker compose -f deploy/docker/docker-compose.yml --env-file .env down
