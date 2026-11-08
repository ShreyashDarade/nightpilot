"""Rebuild the soc-metrics rollups (``metric_rollups``) from the source rows.

    uv run python scripts/rebuild_rollups.py                 # every tenant
    uv run python scripts/rebuild_rollups.py --tenant tnt_acme
    uv run python scripts/rebuild_rollups.py --verify        # rebuild, then compare rollup vs live metrics (last 14 days, UTC) and exit 1 on a mismatch

Rollups are maintained automatically on the write path, so this is only needed after a migration/restore, a bulk load that bypassed
the ORM, or to repair a bucket. It is idempotent and safe while the API is running (each bucket is locked and recomputed from
committed rows). A tenant that was never built is also built lazily on its first metrics read.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import timedelta

from sqlalchemy import select

from triagepilot.telemetry import utcnow


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tenant", help="one tenant id (default: all)")
    ap.add_argument("--verify", action="store_true", help="after rebuilding, compare rollup and live metrics for the last 14 days")
    a = ap.parse_args()

    from triagepilot_api.core.config import get_settings
    from triagepilot_api.db.base import init_engine, system_session, tenant_session
    from triagepilot_api.db.models import TenantRow
    from triagepilot_api.reporting import calculations as reporting_calc
    from triagepilot_api.reporting import rollups

    init_engine(get_settings())
    with system_session() as db:
        tenants = [a.tenant] if a.tenant else list(db.execute(select(TenantRow.id)).scalars())
    bad = 0
    for t in tenants:
        t0 = time.perf_counter()
        res = rollups.build_tenant(t)
        print(f"{t}: {res['buckets']} buckets rebuilt in {time.perf_counter() - t0:.1f}s")
        if a.verify:
            wt = utcnow()
            wf = wt - timedelta(days=14)
            with tenant_session(t) as db:
                same = (reporting_calc.compute_metrics(db, t, wf, wt, "UTC").model_dump(mode="json")
                        == reporting_calc.compute_metrics_live(db, t, wf, wt, "UTC").model_dump(mode="json"))
            print(f"{t}: rollup == live: {same}")
            bad += 0 if same else 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
