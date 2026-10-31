"""audit chain off the transaction path: audit_chain (append-only links), audit_pending (the unchained tail), audit_events.hash nullable, audit_sinks.shipped_pos

Until now every audited transaction locked its tenant's ``audit_heads`` row for the rest of the transaction INCLUDING the commit (gate r8: 300 statements waiting 0.8 s each on that
lock). From now on a request only INSERTs its events (plus a pending marker); a leader process links them into ``audit_chain`` within about a second. Existing events keep their hashes:
they are copied into ``audit_chain`` here (position = their rank by seq, which is the order they were chained in), so ONE chain covers the whole history and the head
(``audit_heads``) continues from where it was. A sink's watermark moves from an event seq to a chain position.

Rolling upgrade is not supported: stop the old API processes before running this (an old process would chain at commit with the head lock while the new chainer does the same, which is
safe, but its events would not be in audit_chain).

Revision ID: 0037
Revises: 0036
"""
import sqlalchemy as sa
from alembic import op

revision = '0037'
down_revision = '0036'
branch_labels = None
depends_on = None


def _is_pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        'audit_chain',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('pos', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=False, nullable=False),
        sa.Column('event_id', sa.String(length=64), nullable=False),
        sa.Column('prev_hash', sa.String(length=64), nullable=False),
        sa.Column('hash', sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'pos'),
        sa.UniqueConstraint('event_id'),
    )
    op.create_table(
        'audit_pending',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('event_id', sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'event_id'),
    )
    with op.batch_alter_table('audit_events', schema=None) as batch_op:
        batch_op.alter_column('hash', existing_type=sa.String(length=64), nullable=True)
    with op.batch_alter_table('audit_sinks', schema=None) as batch_op:
        batch_op.add_column(sa.Column('shipped_pos', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), nullable=False, server_default='0'))
    if _is_pg():
        for t in ("audit_chain", "audit_pending"):
            op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
            op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
        # the chain is append-only exactly like the events it links
        op.execute("DROP TRIGGER IF EXISTS audit_chain_append_only ON audit_chain")
        op.execute("CREATE TRIGGER audit_chain_append_only BEFORE UPDATE OR DELETE ON audit_chain FOR EACH ROW EXECUTE FUNCTION tp_forbid_mutation()")
        op.execute("DROP TRIGGER IF EXISTS audit_chain_no_truncate ON audit_chain")
        op.execute("CREATE TRIGGER audit_chain_no_truncate BEFORE TRUNCATE ON audit_chain FOR EACH STATEMENT EXECUTE FUNCTION tp_forbid_mutation()")
        op.execute("REVOKE ALL ON audit_chain, audit_pending FROM triagepilot_app")
        op.execute("GRANT SELECT, INSERT ON audit_chain TO triagepilot_app")
        op.execute("GRANT SELECT, INSERT, DELETE ON audit_pending TO triagepilot_app")
    # backfill, one tenant at a time (RLS is forced on these tables even for their owner, so the tenant is set the way the app sets it; a superuser owner bypasses it anyway)
    tenants = {r[0] for r in bind.execute(sa.text("SELECT id FROM tenants"))}
    if _is_pg():
        tenants |= {r[0] for r in bind.execute(sa.text("SELECT tenant_id FROM audit_heads"))}
    for tid in sorted(tenants):
        if _is_pg():
            bind.execute(sa.text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
        bind.execute(sa.text(
            "INSERT INTO audit_chain (tenant_id, pos, event_id, prev_hash, hash) "
            "SELECT tenant_id, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY seq), id, COALESCE(prev_hash, :genesis), hash FROM audit_events "
            "WHERE tenant_id = :t AND hash IS NOT NULL"), {"t": tid, "genesis": "0" * 64})
        # a sink that shipped up to event seq S resumes after the chain position of that event (its rank among this tenant's events), so nothing is re-shipped or skipped
        bind.execute(sa.text(
            "UPDATE audit_sinks SET shipped_pos = (SELECT COUNT(*) FROM audit_events e WHERE e.tenant_id = audit_sinks.tenant_id AND e.seq <= audit_sinks.shipped_seq) "
            "WHERE tenant_id = :t AND shipped_seq > 0"), {"t": tid})
    if _is_pg():
        bind.execute(sa.text("SELECT set_config('app.tenant_id', '', true)"))


def downgrade() -> None:
    # events written since this revision have no hash on the event row (it lives in audit_chain): the column stays nullable, the tables go
    with op.batch_alter_table('audit_sinks', schema=None) as batch_op:
        batch_op.drop_column('shipped_pos')
    op.drop_table('audit_pending')
    op.drop_table('audit_chain')
