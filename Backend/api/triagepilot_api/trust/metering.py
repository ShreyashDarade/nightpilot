"""Usage metering: what a tenant consumed in a window (billing/capacity). Counted from records that retention does NOT remove, so a month's figures stay stable.

* ``ingest_events``: raw events received (every accepted event is one raw row, kept as metadata even after its payload expires).
* ``analyzed_alerts``: distinct alerts that had an investigation run started.
* ``model_tokens``: input + output tokens the providers reported (an unreported call counts 0: unknown tokens are never invented).
* ``storage_bytes``: payload bytes still held (raw events not yet expired) + finished export packages. A snapshot as of now, not a window figure.
* ``connector_count``: connectors configured now.
"""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Date, cast, func, select, type_coerce
from sqlalchemy.orm import Session

from triagepilot_api.db.models import (
    AIUsageRow,
    ConnectorRow,
    DataExportRow,
    InvestigationRunRow,
    RawEventRow,
)

MAX_WINDOW_DAYS = 366


def _day(db: Session, col: Any) -> Any:  # noqa: ANN401
    if db.get_bind().dialect.name == "postgresql":
        return cast(func.timezone("UTC", col), Date)
    return type_coerce(func.strftime("%Y-%m-%d", col), Date)  # SQLite stores UTC text


def _daily(rows: Any) -> dict[str, int]:  # noqa: ANN401
    return {str(d)[:10]: int(n or 0) for d, n in rows}


def usage(db: Session, tenant_id: str, start: datetime, end: datetime) -> dict[str, Any]:
    d_raw, d_run, d_ai = _day(db, RawEventRow.received_at), _day(db, InvestigationRunRow.created_at), _day(db, AIUsageRow.ts)
    ingest = _daily(db.execute(select(d_raw, func.count()).where(RawEventRow.tenant_id == tenant_id, RawEventRow.received_at >= start, RawEventRow.received_at < end).group_by(d_raw)))
    analyzed = _daily(db.execute(select(d_run, func.count(func.distinct(InvestigationRunRow.alert_id))).where(
        InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.created_at >= start, InvestigationRunRow.created_at < end).group_by(d_run)))
    tokens = _daily(db.execute(select(d_ai, func.sum(func.coalesce(AIUsageRow.input_tokens, 0) + func.coalesce(AIUsageRow.output_tokens, 0))).where(
        AIUsageRow.tenant_id == tenant_id, AIUsageRow.ts >= start, AIUsageRow.ts < end).group_by(d_ai)))
    daily = []
    day = start.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    while day < end:
        k = day.strftime("%Y-%m-%d")
        daily.append({"day": k, "ingest_events": ingest.get(k, 0), "analyzed_alerts": analyzed.get(k, 0), "model_tokens": tokens.get(k, 0)})
        day += timedelta(days=1)
    storage = int(db.execute(select(func.coalesce(func.sum(RawEventRow.size_bytes), 0)).where(RawEventRow.tenant_id == tenant_id, RawEventRow.retention_class != "expired")).scalar_one())
    for files in db.execute(select(DataExportRow.files).where(DataExportRow.tenant_id == tenant_id, DataExportRow.status == "ready")).scalars():
        storage += sum(int(f.get("bytes", 0)) for f in files or [])
    return {
        "from": start.isoformat().replace("+00:00", "Z"), "to": end.isoformat().replace("+00:00", "Z"),
        "ingest_events": sum(x["ingest_events"] for x in daily), "analyzed_alerts": sum(x["analyzed_alerts"] for x in daily), "model_tokens": sum(x["model_tokens"] for x in daily),
        "storage_bytes": storage, "connector_count": int(db.execute(select(func.count()).select_from(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id)).scalar_one()),
        "daily": daily,
    }


def to_csv(m: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["day", "ingest_events", "analyzed_alerts", "model_tokens"])
    for d in m["daily"]:
        w.writerow([d["day"], d["ingest_events"], d["analyzed_alerts"], d["model_tokens"]])
    w.writerow(["total", m["ingest_events"], m["analyzed_alerts"], m["model_tokens"]])
    return buf.getvalue()
