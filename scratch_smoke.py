import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
for p in [ROOT, ROOT / "packages" / "schemas", *sorted((ROOT / "services").glob("*"))]:
    sys.path.insert(0, str(p))

from evals.fake_tools import FakeEvidenceTools
from evals.scenarios import build_scenarios
from tp_investigations import run_investigation_full
from triagepilot_schemas import RunContext

for sc in build_scenarios():
    tools = FakeEvidenceTools("tnt_acme", alert_events={sc.alert_id: sc.events}, assets=sc.assets, neighbor_events=sc.neighbors)
    ctx = RunContext(run_id="run_1", tenant_id="tnt_acme", alert_id=sc.alert_id, requested_by="u1",
                     allowed_tools=["get_alert_events", "search_events", "get_asset_context", "lookup_intel", "search_knowledge"],
                     model_policy="deterministic", correlation_id="c1")
    out = run_investigation_full(ctx, tools)
    r = out.result
    print(f"{sc.id:24s} {out.status.value:12s} verdict={r.verdict if r else None} conf={r.confidence if r else None} "
          f"claims={len(r.claims) if r else 0} actions={[a.action_type.value+':'+a.target for a in r.proposed_actions] if r else []} "
          f"ver={r.verifier.passed if r and r.verifier else None} steps={len(out.steps)}")
    if out.error or (r and r.verifier and not r.verifier.passed):
        print("   ", out.error, r.verifier if r else None, out.notes)
