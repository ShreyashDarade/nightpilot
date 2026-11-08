"""Raise stored per-purpose model timeouts below the re-measured recommendations (live runs: narration ~30 s on K3, ranking 16 s)

Revision ID: 0011
Revises: 0010
"""
import json

import sqlalchemy as sa
from alembic import op

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None

RECOMMENDED = {"investigation": 75, "report_narration": 60, "hunt_ranking": 30}  # == triagepilot.model_gateway.RECOMMENDED_TIMEOUT_S at this revision


def upgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT tenant_id, settings, version FROM ai_settings")).fetchall()
    for tenant_id, settings, version in rows:
        data = json.loads(settings) if isinstance(settings, str) else dict(settings or {})
        changed = False
        for purpose, minimum in RECOMMENDED.items():
            cfg = (data.get("purposes") or {}).get(purpose)
            if cfg is not None and int(cfg.get("timeout_s", 0)) < minimum:
                cfg["timeout_s"] = minimum
                changed = True
        if changed:  # a new version so an open settings screen reloads instead of overwriting the bump
            conn.execute(sa.text("UPDATE ai_settings SET settings = :s, version = :v, updated_by = 'system:migration-0011' WHERE tenant_id = :t"),
                         {"s": json.dumps(data), "v": int(version) + 1, "t": tenant_id})


def downgrade() -> None:
    pass  # a raised timeout is harmless; there is nothing to restore
