"""Rule alerts keep the author and licence of the rule (Sigma Detection Rule License 1.1)

DRL 1.1 asks that an alert or message based on a rule's match keeps the rule's author. New alerts carry ``rule_author`` / ``rule_license`` in their ``detection`` block (rule_runtime.detection_meta);
this data migration fills the same two keys into the alerts the rule runtime raised before, from the rule they came from (``detection_rules.source`` = the rule's author text, ``license`` = its
licence as written). The importer's placeholders ('imported' = no author, 'unspecified' = no licence) are stored as null, never as an attribution. Idempotent (an alert that already has the
keys is left alone); no schema change; downgrade removes the two keys.

Revision ID: 0049
Revises: 0048
"""
import json

import sqlalchemy as sa
from alembic import op

revision = '0049'
down_revision = '0048'
branch_labels = None
depends_on = None


def _known(value, placeholder):
    text = (value or "").strip()
    return None if not text or text.lower() == placeholder else text


def _decode(raw):
    if isinstance(raw, (dict, type(None))):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _each_tenant(bind):
    pg = bind.dialect.name == "postgresql"
    for (tid,) in bind.execute(sa.text("SELECT id FROM tenants")).fetchall():
        if pg:  # row level security is forced on these tables: act as the tenant, for this transaction only
            bind.execute(sa.text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
        yield tid


def upgrade() -> None:
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    kind = "detection->>'kind'" if pg else "json_extract(detection, '$.kind')"
    for tid in _each_tenant(bind):
        rules = {rid: (_known(src, "imported"), _known(lic, "unspecified")) for rid, src, lic in bind.execute(
            sa.text("SELECT id, source, license FROM detection_rules WHERE tenant_id = :t"), {"t": tid}).fetchall()}
        rows = bind.execute(sa.text(f"SELECT id, detection FROM alerts WHERE tenant_id = :t AND {kind} = 'sigma'"), {"t": tid}).fetchall()
        for alert_id, raw in rows:
            det = _decode(raw)
            if not isinstance(det, dict) or "rule_author" in det:
                continue
            author, lic = rules.get(det.get("rule_id"), (None, None))
            det = {**det, "rule_author": author, "rule_license": lic}
            bind.execute(sa.text("UPDATE alerts SET detection = CAST(:d AS JSONB) WHERE id = :i AND tenant_id = :t" if pg else "UPDATE alerts SET detection = :d WHERE id = :i AND tenant_id = :t"),
                         {"d": json.dumps(det), "i": alert_id, "t": tid})


def downgrade() -> None:
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    kind = "detection->>'kind'" if pg else "json_extract(detection, '$.kind')"
    for tid in _each_tenant(bind):
        for alert_id, raw in bind.execute(sa.text(f"SELECT id, detection FROM alerts WHERE tenant_id = :t AND {kind} = 'sigma'"), {"t": tid}).fetchall():
            det = _decode(raw)
            if isinstance(det, dict) and ("rule_author" in det or "rule_license" in det):
                det = {k: v for k, v in det.items() if k not in ("rule_author", "rule_license")}
                bind.execute(sa.text("UPDATE alerts SET detection = CAST(:d AS JSONB) WHERE id = :i AND tenant_id = :t" if pg else "UPDATE alerts SET detection = :d WHERE id = :i AND tenant_id = :t"),
                             {"d": json.dumps(det), "i": alert_id, "t": tid})
