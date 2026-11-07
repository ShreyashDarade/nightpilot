"""remove the simulated EDR connector: its rows, state and jobs (one audit event per tenant that had any)

``mock_edr`` executed nothing and reported success. The type is gone from the API (the connector-type list, the ConnectorType literal and the executors); a row of that type
left in a database would be a connector nothing can run, shown in the console as if it were a response path. Response actions run through ``webhook_action`` (a signed
bridge) or ``wazuh_response`` (Wazuh active response, confirmed by the manager's own alert) only.

Actions that an old simulated run marked executed keep their stored result (``"simulated": true``): they are history and say what they were.

Every tenant that had such rows gets ONE audit event (``connector.removed_by_migration``: type, count, ids). The event is inserted as a pending one, exactly like a request's
event, so the chainer links it into the tenant's chain (the migration never touches the chain or its head).

Downgrade does not re-create the rows: a simulator is not restored.

Revision ID: 0039
Revises: 0038
"""
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = '0039'
down_revision = '0038'
branch_labels = None
depends_on = None

ACTOR = "system:migration-0039"


def upgrade() -> None:
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    tenants = [r[0] for r in bind.execute(sa.text("SELECT id FROM tenants")).fetchall()]
    for tid in tenants:
        if pg:  # row level security is forced on these tables: act as the tenant, for this transaction only
            bind.execute(sa.text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
        ids = [r[0] for r in bind.execute(sa.text("SELECT id FROM connectors WHERE tenant_id = :t AND type = 'mock_edr' ORDER BY id"), {"t": tid}).fetchall()]
        if not ids:
            continue
        for table in ("connector_jobs", "connector_state"):
            bind.execute(sa.text(f"DELETE FROM {table} WHERE tenant_id = :t AND connector_id IN (SELECT id FROM connectors WHERE tenant_id = :t AND type = 'mock_edr')"), {"t": tid})
        bind.execute(sa.text("DELETE FROM connectors WHERE tenant_id = :t AND type = 'mock_edr'"), {"t": tid})
        event_id = f"aud_mig0039_{tid}"[:64]
        now = datetime.now(UTC)
        stamp = now if pg else now.replace(tzinfo=None)
        bind.execute(
            sa.text("INSERT INTO audit_events (id, tenant_id, actor, action, resource, result, timestamp, correlation_id, source_ip, details) "
                    "VALUES (:id, :t, :actor, 'connector.removed_by_migration', 'connectors', 'success', :ts, 'migration-0039', NULL, :details)")
            .bindparams(sa.bindparam("details", type_=sa.JSON())),
            {"id": event_id, "t": tid, "actor": ACTOR, "ts": stamp, "details": {"type": "mock_edr", "count": len(ids), "connector_ids": ids[:200]}},
        )
        bind.execute(sa.text("INSERT INTO audit_pending (tenant_id, event_id) VALUES (:t, :id)"), {"t": tid, "id": event_id})


def downgrade() -> None:
    pass  # a simulator is not restored

