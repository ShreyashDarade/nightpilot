"""Which intake-queue partition a tenant lives on.

Kafka's default (a hash of the key) put two busy tenants on the SAME partition of three (gate r6: one consumer at 89% CPU, the other idle). Per-tenant ordering and one
consumer per tenant need a tenant on one partition; throughput needs distinct tenants on distinct partitions, so the assignment is explicit: the first time a tenant is
seen it gets the least-loaded partition (ties: the lowest), recorded in ``tenant_partitions`` and cached in memory. It is stable (a tenant never moves), distinct tenants
get distinct partitions until there are more tenants than partitions, and raising the partition count only affects tenants assigned afterwards.

The caller (``KafkaQueue``) takes the number modulo the topic's real partition count, so a stale or larger value is harmless. Consumers use the round-robin assignor, so
the partitions of two busy tenants land on different consumers of the group.
"""

from __future__ import annotations

import threading

from sqlalchemy import func, select, text

from triagepilot.telemetry import utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session
from triagepilot_api.db.models import TenantPartitionRow

_cache: dict[str, int] = {}
_lock = threading.Lock()


def partition_of(tenant_id: str) -> int:
    got = _cache.get(tenant_id)
    if got is not None:
        return got
    with _lock:
        got = _cache.get(tenant_id)
        if got is None:
            got = _cache[tenant_id] = assign(tenant_id)
    return got


def assign(tenant_id: str, partitions: int | None = None) -> int:
    """The tenant's partition: the recorded one, else the least-loaded partition (recorded now). Safe to call from several processes at once."""
    n = max(1, partitions or get_settings().kafka_partitions)
    with system_session() as db:
        row = db.get(TenantPartitionRow, tenant_id)
        if row is not None:
            return row.partition
        if db.get_bind().dialect.name == "postgresql":  # one assignment at a time: two tenants must not both take the same "least loaded" partition
            db.execute(text("SELECT pg_advisory_xact_lock(hashtext('tenant_partitions'))"))
            row = db.get(TenantPartitionRow, tenant_id)
            if row is not None:
                return row.partition
        load = dict(db.execute(select(TenantPartitionRow.partition, func.count()).group_by(TenantPartitionRow.partition)).all())
        best = min(range(n), key=lambda p: (load.get(p % n, 0) + sum(c for q, c in load.items() if q >= n and q % n == p), p))
        db.add(TenantPartitionRow(tenant_id=tenant_id, partition=best, assigned_at=utcnow()))
        return best


def reset_for_tests() -> None:
    _cache.clear()
