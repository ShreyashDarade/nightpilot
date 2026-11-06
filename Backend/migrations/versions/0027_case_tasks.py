"""case_tasks (FR-011): tasks on a case, tenant scoped (RLS)

Revision ID: 0027
Revises: 0026
"""
import sqlalchemy as sa
from alembic import op

revision = '0027'
down_revision = '0026'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'case_tasks',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('case_id', sa.String(length=64), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('assignee_id', sa.String(length=64), nullable=True),
        sa.Column('due_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_by', sa.String(length=64), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completion_note', sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_case_tasks_tenant_id', 'case_tasks', ['tenant_id'])
    op.create_index('ix_case_tasks_case_id', 'case_tasks', ['case_id'])
    op.create_index('ix_case_tasks_case', 'case_tasks', ['tenant_id', 'case_id', 'created_at'])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE case_tasks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE case_tasks FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON case_tasks")
    op.execute("CREATE POLICY tenant_isolation ON case_tasks USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON case_tasks TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('case_tasks')
