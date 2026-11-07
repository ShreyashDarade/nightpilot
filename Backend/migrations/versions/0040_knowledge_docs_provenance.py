"""knowledge_docs: who added a document, when, and a hash of its text (unique per tenant)

The knowledge documents API (POST/GET/DELETE /v1/knowledge-docs) refuses a second copy of the same text in a tenant (409, naming the existing id) and shows who added each
document and when, so the table gains ``text_sha256`` (SHA-256 of the UTF-8 text), ``created_at`` and ``created_by`` with a unique (tenant_id, text_sha256).

Existing rows are backfilled: the hash from their text, ``created_at`` = the time of this migration, ``created_by`` = ``system:migration-0040``. Two existing rows with identical
text in one tenant (the new rule did not exist) cannot both carry the same hash: the later one keeps its row and gets the hash of its text plus its own id, so nothing is deleted and
the unique constraint holds; only newly added documents are checked against the plain text hash.

Revision ID: 0040
Revises: 0039
"""
import hashlib
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = '0040'
down_revision = '0039'
branch_labels = None
depends_on = None

ACTOR = "system:migration-0040"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def upgrade() -> None:
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    with op.batch_alter_table('knowledge_docs', schema=None) as batch:
        batch.add_column(sa.Column('text_sha256', sa.String(length=64), nullable=True))
        batch.add_column(sa.Column('created_at', sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column('created_by', sa.String(length=64), nullable=True))
    now = datetime.now(UTC)
    stamp = now if pg else now.replace(tzinfo=None)
    tenants = [r[0] for r in bind.execute(sa.text("SELECT id FROM tenants")).fetchall()] + ["global"]
    for tid in tenants:
        if pg:  # row level security is forced on this table: act as the tenant (or the shared scope), for this transaction only
            bind.execute(sa.text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
        seen: set[str] = set()
        for doc_id, text in bind.execute(sa.text("SELECT id, text FROM knowledge_docs WHERE tenant_id = :t ORDER BY id"), {"t": tid}).fetchall():
            digest = _sha(text)
            if digest in seen:
                digest = _sha(text + "\x00duplicate:" + doc_id)
            seen.add(digest)
            bind.execute(sa.text("UPDATE knowledge_docs SET text_sha256 = :h, created_at = :c, created_by = :a WHERE id = :i AND tenant_id = :t"),
                         {"h": digest, "c": stamp, "a": ACTOR, "i": doc_id, "t": tid})
    with op.batch_alter_table('knowledge_docs', schema=None) as batch:
        batch.alter_column('text_sha256', existing_type=sa.String(length=64), nullable=False)
        batch.alter_column('created_at', existing_type=sa.DateTime(timezone=True), nullable=False)
        batch.create_unique_constraint('uq_knowledge_docs_tenant_sha', ['tenant_id', 'text_sha256'])


def downgrade() -> None:
    with op.batch_alter_table('knowledge_docs', schema=None) as batch:
        batch.drop_constraint('uq_knowledge_docs_tenant_sha', type_='unique')
        batch.drop_column('created_by')
        batch.drop_column('created_at')
        batch.drop_column('text_sha256')
