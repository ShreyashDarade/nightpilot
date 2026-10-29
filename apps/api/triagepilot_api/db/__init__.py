

def _perf_hooks(engine, factory) -> None:  # noqa: ANN001
    """Server-Timing DB accounting and cache invalidation on committed writes (see triagepilot_api.perf)."""
    from .. import perf

    perf.install_engine_timing(engine)
    perf.install_write_tracking(factory)
    from .. import rollups

    rollups.install(factory)
    from .. import audit, search_index

    search_index.install(factory)  # after commit: mirror alert/event text into the search backend (no-op for the SQL backend)
    audit.install(factory)  # last: chains every audit event queued during the request, then the transaction commits
