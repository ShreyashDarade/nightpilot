

def _perf_hooks(engine, factory) -> None:  # noqa: ANN001
    """Server-Timing DB accounting and cache invalidation on committed writes (see triagepilot_api.core.latency)."""
    from triagepilot_api.core import latency as perf

    perf.install_engine_timing(engine)
    perf.install_write_tracking(factory)
    from triagepilot_api.reporting import rollups

    rollups.install(factory)
    from triagepilot_api.detection import search_index
    from triagepilot_api.trust import audit

    search_index.install(factory)  # after commit: mirror alert/event text into the search backend (no-op for the SQL backend)
    audit.install(factory)  # last: chains every audit event queued during the request, then the transaction commits
