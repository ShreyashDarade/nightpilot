"""alert_entities: the posting table correlation reads its candidates from (one row per alert x entity/technique), backfilled from the alerts

Revision ID: 0035
Revises: 0034
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0035'
down_revision = '0034'
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')
_KIND = {"host": "h", "user": "u", "ip": "i", "domain": "d", "file_hash": "x"}


def _keys(entities, techniques):
    out = set()
    for e in entities or []:
        k = _KIND.get(e.get("kind"))
        if k:
            v = str(e.get("value", ""))
            out.add((k, v if k == "i" else v.lower()))
    for t in techniques or []:
        out.add(("t", str(t)))
    return out


def upgrade() -> None:
    op.create_table(
        'alert_entities',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('alert_id', sa.String(length=64), sa.ForeignKey('alerts.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(length=1), nullable=False),
        sa.Column('value', sa.String(length=300), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'alert_id', 'kind', 'value'),
        postgresql_with={'fillfactor': '70'},  # every repeat occurrence updates last_seen (an indexed column): leave room on the page
    )
    op.create_index('ix_alert_entities_lookup', 'alert_entities', ['tenant_id', 'kind', 'value', 'last_seen'], postgresql_with={'fillfactor': '70'})
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE alert_entities ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE alert_entities FORCE ROW LEVEL SECURITY")
        op.execute("DROP POLICY IF EXISTS tenant_isolation ON alert_entities")
        op.execute("CREATE POLICY tenant_isolation ON alert_entities USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
        op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON alert_entities TO triagepilot_app")
    # backfill: every existing alert (the owner role runs the migration: RLS does not apply to it)
    alerts = sa.table('alerts', sa.column('tenant_id', sa.String), sa.column('id', sa.String), sa.column('entities', _JSON), sa.column('attack_techniques', _JSON),
                      sa.column('first_seen', sa.DateTime(timezone=True)), sa.column('last_seen', sa.DateTime(timezone=True)))
    target = sa.table('alert_entities', sa.column('tenant_id', sa.String), sa.column('alert_id', sa.String), sa.column('kind', sa.String), sa.column('value', sa.String),
                      sa.column('first_seen', sa.DateTime(timezone=True)), sa.column('last_seen', sa.DateTime(timezone=True)))
    last_id = ""
    while True:
        rows = bind.execute(sa.select(alerts).where(alerts.c.id > last_id).order_by(alerts.c.id).limit(2000)).all()
        if not rows:
            break
        last_id = rows[-1].id
        batch = [dict(tenant_id=r.tenant_id, alert_id=r.id, kind=k, value=v[:300], first_seen=r.first_seen, last_seen=r.last_seen) for r in rows for (k, v) in _keys(r.entities, r.attack_techniques)]
        for i in range(0, len(batch), 5000):
            bind.execute(sa.insert(target), batch[i:i + 5000])


def downgrade() -> None:
    op.drop_table('alert_entities')
