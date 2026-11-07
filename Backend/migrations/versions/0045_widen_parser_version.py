"""raw_events.parser_version and normalized_events.parser_version: varchar(32) -> varchar(128)

The parser stamp names every parser a normalized event passed through ('winlog-1.1.0+wazuh-1.3.0+powershell-1.0.0' is 41 characters) and a detection event appends the runtime that produced it
('...+sigma-runtime-1', '...+detectors-runtime-1'). 32 characters failed every insert of such an event. Widening a varchar is a metadata-only change on PostgreSQL (no table rewrite, no lock beyond a
moment) and is skipped for a column that is already 128 or wider (the current width is read from information_schema first: ALTER ... TYPE would otherwise NARROW a wider column), so applying it twice, or after a manual ALTER, is harmless. SQLite does not enforce varchar lengths: nothing to do there.

Revision ID: 0045
Revises: 0044
"""
import sqlalchemy as sa
from alembic import op

revision = '0045'
down_revision = '0044'
branch_labels = None
depends_on = None

_COLUMNS = (("raw_events", "parser_version"), ("normalized_events", "parser_version"))


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    conn = op.get_bind()
    for table, column in _COLUMNS:
        width = conn.execute(sa.text("SELECT character_maximum_length FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = :t AND column_name = :c"),
                             {"t": table, "c": column}).scalar()
        if width is not None and width >= 128:  # already wide enough (a manual ALTER, an earlier run, a wider column): never narrow
            continue
        op.execute(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE varchar(128)")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    # narrowing fails if a longer stamp is already stored: trim nothing silently, let PostgreSQL refuse
    for table, column in _COLUMNS:
        op.execute(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE varchar(32)")
