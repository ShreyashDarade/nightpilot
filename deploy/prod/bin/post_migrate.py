"""Run by the migrate job after `alembic upgrade head` (schema owner): grants the runtime role read access to
alembic_version, which the API's /readyz compares with the head this build ships. Idempotent.
Deployment-side workaround until a migration grants it (requested from the backend)."""
import os

import sqlalchemy as sa

url = os.environ["TP_MIGRATION_DATABASE_URL"].replace("postgresql://", "postgresql+psycopg://", 1)
with sa.create_engine(url).begin() as conn:
    conn.execute(sa.text("GRANT SELECT ON alembic_version TO triagepilot_app"))
    head = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
print(f"post-migrate: database at {head}; runtime role can read alembic_version")
