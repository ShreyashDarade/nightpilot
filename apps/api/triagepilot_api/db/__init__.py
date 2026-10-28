

def _perf_hooks(engine, factory) -> None:  # noqa: ANN001
    """Server-Timing DB accounting and cache invalidation on committed writes (see triagepilot_api.perf)."""
    from .. import perf

    perf.install_engine_timing(engine)
    perf.install_write_tracking(factory)
    from .. import rollups

    rollups.install(factory)
