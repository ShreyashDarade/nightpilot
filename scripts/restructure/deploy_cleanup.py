#!/usr/bin/env python3
"""deploy/ + .github/ reorganisation (docs/audit/plan-deploy-github-cleanup.txt, Tier 1; Tier 2 renames n1/n2 optional).

    python scripts/restructure/deploy_cleanup.py plan   [--root DIR]   print what would change, write nothing
    python scripts/restructure/deploy_cleanup.py apply  [--root DIR]   do it (git mv when DIR has a .git and the source is tracked)
    python scripts/restructure/deploy_cleanup.py check  [--root DIR]   zero-old-paths proof (plan 6.4 step 2); exit 1 on hits

Options: --map CSV (default docs/audit/restructure/move-map-deploy.csv, relative to --root), --keep-post-migrate (skip the
post_migrate deletion and its compose/helm edits), --tier2 n1,n2 (n1 = keycloak realm.json, n2 = prometheus alerts.yml / alerts_test.yml).

Safety: every reference edit is an EXACT-STRING substitution with an EXPECTED COUNT. All substitutions are computed in memory first;
if any move source is missing, any destination exists, or any count differs, the script aborts BEFORE writing anything (exit 2).
Files are rewritten as bytes: line endings and the final newline are preserved. Nothing under docs/, deploy/prod/out, deploy/prod/secrets
or any .env is ever edited, and the Prometheus names tp_*, image names tp-prod-*, TP_* variables and Grafana uids are never matched.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_MAP = "docs/audit/restructure/move-map-deploy.csv"
SELF = "scripts/restructure/deploy_cleanup.py"

# Owner lanes for the final report (first matching prefix wins).
OWNERS: list[tuple[str, str]] = [
    ("Backend/", "API"),
    ("deploy/", "OPS"),
    (".github/", "OPS"),
    ("Security/", "T/security"),
    ("README.md", "supervisor"),
    ("Makefile", "supervisor"),
    ("THIRD_PARTY_NOTICES.txt", "supervisor"),
    (".env.example", "supervisor"),
    (".dockerignore", "supervisor"),
    ("scripts/", "scripts (unassigned)"),
    ("tests/", "local tests (git-ignored)"),
]

# Never edited, whatever a substitution says.
FORBIDDEN_PREFIXES = ("docs/", "deploy/prod/out/", "deploy/prod/secrets/", "deploy/prod/certs/", "data/")


@dataclass
class Sub:
    old: str
    new: str
    count: int = 1


@dataclass
class Edit:
    path: str  # FINAL path (after the moves)
    subs: list[Sub]
    optional: bool = False


@dataclass
class Plan:
    moves: list[tuple[str, str]] = field(default_factory=list)
    deletes: list[str] = field(default_factory=list)
    edits: list[Edit] = field(default_factory=list)


def owner_of(path: str) -> str:
    for prefix, owner in OWNERS:
        if path == prefix or path.startswith(prefix):
            return owner
    return "other"


# ---------------------------------------------------------------------------------------------------- the plan itself
def build_plan(keep_post_migrate: bool, tier2: set[str]) -> Plan:
    p = Plan()
    p.moves = [
        ("deploy/docker/docker-compose.yml", "deploy/dev/docker-compose.yml"),
        ("deploy/docker/Dockerfile.api", "deploy/prod/api/Dockerfile"),
        ("deploy/docker/Dockerfile.api.dockerignore", "deploy/prod/api/Dockerfile.dockerignore"),
        ("deploy/docker/Dockerfile.worker", "deploy/prod/worker/Dockerfile"),
        ("deploy/docker/Dockerfile.worker.dockerignore", "deploy/prod/worker/Dockerfile.dockerignore"),
        ("deploy/docker/Dockerfile.egress", "deploy/prod/egress/Dockerfile"),
        ("deploy/docker/egress/nginx.conf.template", "deploy/prod/egress/nginx.conf.template"),
        ("deploy/docker/egress/render.py", "deploy/prod/egress/render.py"),
        ("deploy/docker/initdb/01-app-role.sh", "deploy/prod/postgres/01-app-role.sh"),
        ("deploy/docker/verify_worker_isolation.sh", "Security/scanners/worker_isolation_check.sh"),
        ("deploy/prod/bin/build_security_exceptions.py", "Security/exceptions/build_register.py"),
        ("deploy/prod/bin/connector_e2e.py", "scripts/live_proofs/connector_e2e.py"),
        ("deploy/prod/bin/migrations_roundtrip.sh", "scripts/migrations_roundtrip.sh"),
        ("deploy/prod/bin/with-secrets.sh", "deploy/prod/with-secrets.sh"),
    ]
    if not keep_post_migrate:
        p.deletes = ["deploy/prod/bin/post_migrate.py", "deploy/helm/triagepilot/files/post_migrate.py"]
    if "n1" in tier2:
        p.moves.append(("deploy/prod/keycloak/realm-triagepilot.json", "deploy/prod/keycloak/realm.json"))
    if "n2" in tier2:
        pm = "deploy/prod/observability/prometheus"
        p.moves.append((f"{pm}/rules/triagepilot.yml", f"{pm}/rules/alerts.yml"))
        p.moves.append((f"{pm}/tests/triagepilot_test.yml", f"{pm}/tests/alerts_test.yml"))

    e = p.edits.append
    wsh = "with-secrets.sh:/opt/tp/with-secrets.sh:ro"

    # ---- prod compose (plan 6.2: 3 dockerfile paths, the with-secrets mounts, 1 initdb mount, post_migrate)
    pc = [
        Sub("(bin/with-secrets.sh, or the image's own", "(with-secrets.sh, or the image's own"),
        Sub("dockerfile: deploy/docker/Dockerfile.api\n", "dockerfile: deploy/prod/api/Dockerfile\n"),
        Sub("dockerfile: deploy/docker/Dockerfile.worker\n", "dockerfile: deploy/prod/worker/Dockerfile\n"),
        Sub("dockerfile: deploy/docker/Dockerfile.egress\n", "dockerfile: deploy/prod/egress/Dockerfile\n"),
    ]
    if keep_post_migrate:
        pc.append(Sub(f'volumes: ["./bin/{wsh}", "./bin/post_migrate.py', f'volumes: ["./{wsh}", "./bin/post_migrate.py'))
    else:
        pc.append(Sub('"alembic upgrade head && python /opt/tp/post_migrate.py"]', '"alembic upgrade head"]'))
        pc.append(Sub(f'volumes: ["./bin/{wsh}", "./bin/post_migrate.py:/opt/tp/post_migrate.py:ro"]', f'volumes: ["./{wsh}"]'))
    pc.append(Sub(f"- ./bin/{wsh}", f"- ./{wsh}", 7))
    pc.append(Sub("- ../docker/initdb/01-app-role.sh:/docker-entrypoint-initdb.d/01-app-role.sh:ro",
                  "- ./postgres/01-app-role.sh:/docker-entrypoint-initdb.d/01-app-role.sh:ro"))
    if "n1" in tier2:
        pc.append(Sub("- ./keycloak/realm-triagepilot.json:/opt/keycloak/data/import/realm-triagepilot.json:ro",
                      "- ./keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro"))
    e(Edit("deploy/prod/docker-compose.yml", pc))

    # ---- dev compose (moved)
    e(Edit("deploy/dev/docker-compose.yml", [
        Sub("- ./initdb:/docker-entrypoint-initdb.d:ro",
            "- ../prod/postgres/01-app-role.sh:/docker-entrypoint-initdb.d/01-app-role.sh:ro"),
        Sub("dockerfile: deploy/docker/Dockerfile.api}", "dockerfile: deploy/prod/api/Dockerfile}", 2),
        Sub("dockerfile: deploy/docker/Dockerfile.worker}", "dockerfile: deploy/prod/worker/Dockerfile}"),
        Sub("- ./egress:/templates:ro", "- ../prod/egress:/templates:ro"),
    ]))
    # ---- scan overlay (its relative paths resolve against deploy/prod, the first compose file)
    e(Edit("deploy/scan/docker-compose.scan.yml", [Sub(f"- ./bin/{wsh}", f"- ./{wsh}")]))

    # ---- moved Docker files
    e(Edit("deploy/prod/egress/Dockerfile", [Sub(
        "COPY deploy/docker/egress/nginx.conf.template deploy/docker/egress/render.py /templates/",
        "COPY deploy/prod/egress/nginx.conf.template deploy/prod/egress/render.py /templates/")]))
    e(Edit("deploy/prod/egress/nginx.conf.template", [Sub("deploy/docker/egress/render.py", "deploy/prod/egress/render.py")]))
    e(Edit("deploy/prod/api/Dockerfile.dockerignore", [Sub("for deploy/docker/Dockerfile.api. Allow-list", "for deploy/prod/api/Dockerfile. Allow-list")]))
    e(Edit("deploy/prod/worker/Dockerfile.dockerignore", [Sub("for deploy/docker/Dockerfile.worker. Allow-list", "for deploy/prod/worker/Dockerfile. Allow-list")]))

    # ---- root .dockerignore (comments + allow entry, plan 2.5). Column of the "(" is kept.
    e(Edit(".dockerignore", [
        Sub("(deploy/prod/docker-compose.yml, deploy/docker/docker-compose.yml):", "(deploy/prod/docker-compose.yml, deploy/dev/docker-compose.yml):"),
        Sub("#   api, worker   deploy/docker/Dockerfile.api, Dockerfile.worker  (Python",
            "#   api, worker   deploy/prod/{api,worker}/Dockerfile              (Python"),
        Sub("#   egress        deploy/docker/Dockerfile.egress                  (deploy/docker/egress/nginx.conf.template, render.py)",
            "#   egress        deploy/prod/egress/Dockerfile                    (deploy/prod/egress/nginx.conf.template, render.py)"),
        Sub("!deploy/docker/egress/**", "!deploy/prod/egress/nginx.conf.template\n!deploy/prod/egress/render.py"),
    ]))

    # ---- Helm chart
    h = "deploy/helm/triagepilot/templates"
    e(Edit(f"{h}/egress-gateway.yaml", [Sub("deploy/docker/Dockerfile.egress", "deploy/prod/egress/Dockerfile")]))
    # added 2026-11-08 (lane OPS's Helm change e6fc5e5 names the Dockerfiles in comments)
    e(Edit(f"{h}/api.yaml", [Sub("(Dockerfile.api: useradd --uid 10001)", "(api/Dockerfile: useradd --uid 10001)")]))
    e(Edit(f"{h}/worker.yaml", [Sub("(Dockerfile.worker: useradd --uid 10002)", "(worker/Dockerfile: useradd --uid 10002)")]))
    e(Edit(f"{h}/networkpolicy.yaml", [Sub("(deploy/docker + deploy/prod):", "(deploy/dev + deploy/prod):")]))
    if not keep_post_migrate:
        e(Edit(f"{h}/migrate-job.yaml", [
            Sub('"alembic upgrade head && python /opt/tp/post_migrate.py"]', '"alembic upgrade head"]'),
            Sub("            - {name: ops, mountPath: /opt/tp, readOnly: true}\n", ""),
            Sub("        - name: ops\n          configMap: {name: {{ $fn }}-ops}\n", ""),
        ]))
        e(Edit(f"{h}/configmap.yaml", [Sub(
            '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ include "tp.fullname" . }}-ops\n'
            '  labels: {{- include "tp.labels" . | nindent 4 }}\ndata:\n  post_migrate.py: |\n'
            '{{ .Files.Get "files/post_migrate.py" | indent 4 }}\n', "")]))

    # ---- .github
    e(Edit(".github/workflows/deploy.yml", [
        Sub('SKIP="pip npm bandit gitleaks tls"', 'SKIP="pip npm bandit gitleaks"'),
        Sub("python3 deploy/prod/bin/build_security_exceptions.py", "python3 Security/exceptions/build_register.py"),
        Sub("sh deploy/docker/verify_worker_isolation.sh", "sh Security/scanners/worker_isolation_check.sh"),
        Sub("sh deploy/prod/bin/migrations_roundtrip.sh", "sh scripts/migrations_roundtrip.sh"),
        *([Sub("test rules triagepilot_test.yml", "test rules alerts_test.yml")] if "n2" in tier2 else []),
    ]))
    e(Edit(".github/workflows/security.yml", [Sub('SKIP="trivy tls"', 'SKIP="trivy"')]))
    e(Edit(".github/workflows/ci.yml", [
        Sub("ruff check Backend AI Connectors-MCP Security deploy/scan scripts\n", "ruff check Backend AI Connectors-MCP Security deploy scripts\n"),
        Sub("      - name: Eval gates (deterministic provider, no network)\n        run: uv run python -m evals.runner --strict\n", ""),
        Sub("      - name: Lint the AI plane\n        run: uv run ruff check AI Connectors-MCP\n", ""),
    ]))
    blk = "    schedule:\n      interval: weekly\n      day: tuesday\n"

    def dep(eco: str, directory: str) -> str:
        return f"  - package-ecosystem: {eco}\n    directory: {directory}\n{blk}"

    e(Edit(".github/dependabot.yml", [
        Sub("(ci.yml, security.yml)", "(ci.yml, deploy.yml, security.yml)"),
        Sub(dep("docker", "/deploy/docker"), dep("docker", "/deploy/prod/api") + dep("docker", "/deploy/prod/worker") + dep("docker", "/deploy/prod/egress")),
        Sub(f"    directory: /deploy/prod/backup\n{blk}", f"    directory: /deploy/prod/backup\n{blk}" + dep("docker", "/deploy/prod/wazuh/agent")),
        Sub(dep("docker-compose", "/deploy/docker"), dep("docker-compose", "/deploy/dev")),
        Sub(f"    directory: /deploy/prod\n{blk}", f"    directory: /deploy/prod\n{blk}" + dep("docker-compose", "/deploy/scan")),
    ]))

    # ---- scripts, Makefile
    e(Edit("Makefile", [
        Sub("ruff check Backend AI Connectors-MCP deploy/scan scripts tests", "ruff check Backend AI Connectors-MCP Security deploy scripts tests"),
        Sub("-f deploy/docker/docker-compose.yml", "-f deploy/dev/docker-compose.yml", 2),
    ]))
    e(Edit("scripts/dev.py", [Sub('ROOT / "deploy" / "docker" / "docker-compose.yml"', 'ROOT / "deploy" / "dev" / "docker-compose.yml"')]))
    e(Edit("Security/scanners/repo_egress_check.sh", [Sub('E="$ROOT/deploy/docker/egress"', 'E="$ROOT/deploy/prod/egress"')]))  # added after the plan was written: the egress template moves with its Dockerfile
    # added 2026-11-08 (OPS's rehearsal scripts are newer than the plan): the app-role init script and the register builder move
    e(Edit("deploy/scan/gate_rehearsal.sh", [Sub('$D/deploy/docker/initdb/01-app-role.sh:', '$D/deploy/prod/postgres/01-app-role.sh:')]))
    e(Edit("deploy/scan/rc1_build.sh", [Sub('deploy/prod/bin/build_security_exceptions.py "$OUTD"', 'Security/exceptions/build_register.py "$OUTD"'),
                                        Sub('# build_security_exceptions.py --verify for that image', '# Security/exceptions/build_register.py --verify for that image')]))
    e(Edit("scripts/restore_drill.sh", [Sub('INITDB="$ROOT/deploy/docker/initdb/01-app-role.sh"', 'INITDB="$ROOT/deploy/prod/postgres/01-app-role.sh"')]))
    e(Edit("scripts/migrations_roundtrip.sh", [
        Sub("#   sh deploy/prod/bin/migrations_roundtrip.sh ", "#   sh scripts/migrations_roundtrip.sh "),
        Sub('ROOT=$(cd "$(dirname "$0")/../../.." && pwd)', 'ROOT=$(cd "$(dirname "$0")/.." && pwd)'),
        Sub('INITDB="$ROOT/deploy/docker/initdb/01-app-role.sh"', 'INITDB="$ROOT/deploy/prod/postgres/01-app-role.sh"'),
        # plan 2.3: the grant that post_migrate.py used to make is migration 0021's job now; prove it (separate block)
        Sub('step "   alembic check (models vs migrations)"\n',
            'step "   app role can read alembic_version"   # /readyz compares it with the head; granted by migration 0021 (replaces a deployment-side step)\n'
            "priv=$(sql \"select has_table_privilege('triagepilot_app','alembic_version','SELECT')\" | tr -d '\\r')\n"
            'if [ "$priv" = t ]; then echo "ok"; else echo "FAILED (has_table_privilege = \'$priv\')"; fail=1; fi\n'
            'step "   alembic check (models vs migrations)"\n'),
    ]))
    e(Edit("scripts/live_proofs/connector_e2e.py", [Sub("-v deploy/prod/bin/connector_e2e.py:/e2e.py:ro", "-v scripts/live_proofs/connector_e2e.py:/e2e.py:ro")]))

    # ---- Security
    e(Edit("Security/scanners/write_posture.py", [
        Sub("(`build_security_exceptions.py --verify`)", "(`build_register.py --verify`)"),
        Sub('GENERATOR = ROOT / "deploy" / "prod" / "bin" / "build_security_exceptions.py"', 'GENERATOR = ROOT / "Security" / "exceptions" / "build_register.py"'),
        Sub('spec_from_file_location("build_security_exceptions", GENERATOR)', 'spec_from_file_location("build_register", GENERATOR)'),
    ]))
    e(Edit("Security/scanners/worker_isolation_check.sh", [
        Sub("deploy/docker/docker-compose.yml", "deploy/dev/docker-compose.yml", 2),
        Sub("sh deploy/docker/verify_worker_isolation.sh", "sh Security/scanners/worker_isolation_check.sh", 2),
    ]))
    # The same text, character for character, in the generator and in the register (so regeneration does not diff).
    enforced = Sub("deploy/prod/bin/build_security_exceptions.py --verify: the effective review date",
                   "Security/exceptions/build_register.py --verify: the effective review date")
    e(Edit("Security/exceptions/register.json", [enforced]))
    e(Edit("Security/exceptions/build_register.py", [
        Sub("python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/trivy-final        # trivy JSON reports",
            "python Security/exceptions/build_register.py deploy/prod/out/security         # trivy JSON reports"),
        Sub("python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/trivy-final --check #",
            "python Security/exceptions/build_register.py deploy/prod/out/security --check #"),
        # not in the plan: the default --out was computed from the old depth (deploy/prod/bin -> three levels up)
        Sub('os.path.join(os.path.dirname(__file__), "..", "..", "..", "Security", "exceptions", "register.json")',
            'os.path.join(os.path.dirname(__file__), "register.json")'),
        enforced,
    ]))

    # ---- Backend comments (API lane; comment text only)
    e(Edit("Backend/api/triagepilot_api/core/prod_config.py", [Sub("# Inputs of deploy/prod/bin/with-secrets.sh", "# Inputs of deploy/prod/with-secrets.sh")]))
    e(Edit("Backend/migrations/versions/0002_postgres_hardening.py", [Sub("(created by deploy/docker/initdb;", "(created by deploy/prod/postgres/01-app-role.sh;")]))

    # ---- root files
    e(Edit(".env.example", [Sub("(see deploy/docker, AGENTIC_THREATS Phase 1)", "(see deploy/dev, AGENTIC_THREATS Phase 1)")]))
    readme = [
        Sub("deploy/           compose, API/worker images, egress gateway, production stack, Helm chart",
            "deploy/           dev, prod (compose + every image), scan (lab overlay), helm"),
        Sub("-f deploy/docker/docker-compose.yml", "-f deploy/dev/docker-compose.yml"),
        Sub("sh deploy/docker/verify_worker_isolation.sh", "sh Security/scanners/worker_isolation_check.sh", 2),
        Sub("`deploy/docker/verify_worker_isolation.sh`", "`Security/scanners/worker_isolation_check.sh`"),
        Sub("sh deploy/prod/bin/migrations_roundtrip.sh   # upgrade", "sh scripts/migrations_roundtrip.sh           # upgrade"),
        Sub("python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/security --verify",
            "python Security/exceptions/build_register.py deploy/prod/out/security --verify"),
        Sub("python deploy/prod/bin/connector_e2e.py      # SIEM", "python scripts/live_proofs/connector_e2e.py  # SIEM"),
        Sub("`deploy/prod/bin/with-secrets.sh`", "`deploy/prod/with-secrets.sh`"),
        # not in the plan: bare generator name (README:603)
        Sub("(`build_security_exceptions.py --verify`)", "(`build_register.py --verify`)"),
    ]
    if "n1" in tier2:
        readme.append(Sub("deploy/prod/keycloak/realm-triagepilot.json", "deploy/prod/keycloak/realm.json"))
    if "n2" in tier2:
        readme.append(Sub("test rules triagepilot_test.yml", "test rules alerts_test.yml"))
    e(Edit("README.md", readme))
    e(Edit("THIRD_PARTY_NOTICES.txt", [
        Sub(" deploy/docker/Dockerfile.*,", ""),
        Sub("(deploy/docker/Dockerfile.api;", "(deploy/prod/api/Dockerfile;"),
        Sub("(deploy/docker/Dockerfile.worker)", "(deploy/prod/worker/Dockerfile)"),
        Sub("(deploy/docker/Dockerfile.egress)", "(deploy/prod/egress/Dockerfile)"),
        Sub("deploy/docker/docker-compose.yml : pgvector", "deploy/dev/docker-compose.yml : pgvector"),
        # not in the plan: prose names of the two Dockerfiles in section 2 (rewritten 2026-11-08: the sentence now reads "installs in Dockerfile.api and / Dockerfile.worker, taken from uv.lock")
        Sub("installs in Dockerfile.api and", "installs in api/Dockerfile and"),
        Sub("Dockerfile.worker, taken from uv.lock", "worker/Dockerfile, taken from uv.lock"),
    ]))

    # ---- Tier 2
    if "n2" in tier2:
        pm = "deploy/prod/observability"
        e(Edit(f"{pm}/grafana/build_dashboards.py", [Sub("rules/triagepilot.yml", "rules/alerts.yml")]))
        e(Edit(f"{pm}/prometheus/rules/alerts.yml", [Sub("tests/triagepilot_test.yml", "tests/alerts_test.yml")]))
        e(Edit(f"{pm}/prometheus/tests/alerts_test.yml", [
            Sub("tests/triagepilot_test.yml", "tests/alerts_test.yml"),
            Sub("../rules/triagepilot.yml", "../rules/alerts.yml"),
        ]))

    # ---- local, git-ignored tests (skipped silently when absent)
    e(Edit("tests/backend/investigations/test_ai_byok.py", [Sub('/ "deploy" / "docker" / "egress" / "render.py"', '/ "deploy" / "prod" / "egress" / "render.py"')], optional=True))
    e(Edit("tests/contract/test_api_config_vars.py", [
        Sub('ROOT / "deploy" / "prod" / "bin" / "with-secrets.sh"', 'ROOT / "deploy" / "prod" / "with-secrets.sh"'),
        Sub('"""Apply deploy/prod/bin/with-secrets.sh to', '"""Apply deploy/prod/with-secrets.sh to'),  # docstring, not in the plan
    ], optional=True))
    return p


# ---------------------------------------------------------------------------------------------------- helpers
def die(msg: str, lines: list[str] | None = None) -> None:
    print(f"ABORT: {msg}", file=sys.stderr)
    for ln in lines or []:
        print(f"  {ln}", file=sys.stderr)
    print("Nothing was written.", file=sys.stderr)
    sys.exit(2)


def git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)


def is_tracked(root: Path, rel: str) -> bool:
    return git(root, "ls-files", "--error-unmatch", "--", rel).returncode == 0


def apply_subs(text: str, subs: list[Sub], path: str, errors: list[str]) -> tuple[str, int]:
    eol = "\r\n" if "\r\n" in text else "\n"
    total = 0
    for s in subs:
        old, new = s.old.replace("\n", eol), s.new.replace("\n", eol)
        n = text.count(old)
        if n != s.count:
            errors.append(f"{path}: expected {s.count} x {s.old[:90]!r}, found {n}")
            continue
        text = text.replace(old, new)
        total += n
    return text, total


def guard(plan: Plan) -> None:
    for ed in plan.edits:
        env_file = Path(ed.path).name.startswith(".env") and ed.path != ".env.example"
        if ed.path.startswith(FORBIDDEN_PREFIXES) or env_file:
            die(f"internal: edit targets a protected path: {ed.path}")
        for s in ed.subs:
            if re.search(r"\btp[_-]", s.old + s.new):
                die(f"internal: substitution touches a tp_* name in {ed.path}: {s.old[:60]!r}")


def compute(root: Path, plan: Plan) -> tuple[dict[str, bytes], list[tuple[str, int, int]], list[str]]:
    """Run every substitution in memory. Returns {final path: new bytes}, [(path, subs, replacements)], skipped optional files."""
    reverse = {new: old for old, new in plan.moves}
    errors: list[str] = []
    out: dict[str, bytes] = {}
    stats: list[tuple[str, int, int]] = []
    skipped: list[str] = []
    for ed in plan.edits:
        src = root / reverse.get(ed.path, ed.path)
        if not src.is_file():
            if ed.optional:
                skipped.append(ed.path)
                continue
            errors.append(f"{ed.path}: file not found (looked at {src.relative_to(root).as_posix()})")
            continue
        try:
            text = src.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{ed.path}: not UTF-8 ({exc})")
            continue
        new_text, n = apply_subs(text, ed.subs, ed.path, errors)
        out[ed.path] = new_text.encode("utf-8")
        stats.append((ed.path, len(ed.subs), n))
    if errors:
        die("substitution assertions failed", errors)
    return out, stats, skipped


def preflight(root: Path, plan: Plan) -> None:
    sources = [o for o, _ in plan.moves] + plan.deletes
    gone = [s for s in sources if not (root / s).exists()]
    if gone:
        if len(gone) == len(sources):
            die("the sources are gone: every move/delete source is missing, so this tree is already cleaned up (or is not the expected tree)", gone)
        die("some move/delete sources are missing (partial or foreign tree)", [f"missing: {s}" for s in gone])
    clash = [n for _, n in plan.moves if (root / n).exists()]
    if clash:
        die("move destinations already exist", clash)


def report_by_owner(stats: list[tuple[str, int, int]], plan: Plan) -> None:
    print("\nFiles edited, grouped by owner lane:")
    groups: dict[str, list[str]] = {}
    for path, nsubs, n in stats:
        groups.setdefault(owner_of(path), []).append(f"{path}  ({nsubs} substitutions, {n} replacements)")
    edited = {s[0] for s in stats}
    for old, new in plan.moves:
        if new not in edited:
            groups.setdefault(owner_of(new), []).append(f"{new}  (moved from {old}, content unchanged)")
    for owner in sorted(groups):
        print(f"  [{owner}]")
        for ln in sorted(groups[owner]):
            print(f"    {ln}")
    for d in plan.deletes:
        print(f"  [{owner_of(d)}] DELETED {d}")


def write_map(root: Path, rel_map: str, plan: Plan) -> int:
    target = root / rel_map
    target.parent.mkdir(parents=True, exist_ok=True)
    rows = [(o, n, "moved") for o, n in plan.moves] + [(d, "(deleted)", "post_migrate: migration 0021 grants alembic_version") for d in plan.deletes]
    with open(target, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["old_path", "new_path", "note"])
        w.writerows(rows)
    return len(rows)


def prune_empty_dirs(root: Path, dirs: list[str]) -> list[str]:
    """Remove directories that hold nothing but empty dirs and __pycache__ (bytecode of the deleted/moved scripts)."""
    removed: list[str] = []

    def junk_only(d: Path) -> bool:
        return all(junk_only(c) if c.is_dir() else False for c in d.iterdir() if c.name != "__pycache__") if d.is_dir() else False

    for rel in dirs:
        d = root / rel
        if d.is_dir() and junk_only(d):
            shutil.rmtree(d)
            removed.append(rel)
    return removed


# ---------------------------------------------------------------------------------------------------- modes
def run_plan_or_apply(args: argparse.Namespace, do_apply: bool) -> int:
    root = Path(args.root).resolve()
    tier2 = parse_tier2(args.tier2)
    plan = build_plan(args.keep_post_migrate, tier2)
    guard(plan)
    preflight(root, plan)
    new_bytes, stats, skipped = compute(root, plan)

    print(f"{'APPLY' if do_apply else 'PLAN'}  root={root}  git={'yes' if (root / '.git').exists() else 'no'}  "
          f"keep_post_migrate={args.keep_post_migrate}  tier2={sorted(tier2) or 'none'}")
    print(f"\nMoves ({len(plan.moves)}):")
    for o, n in plan.moves:
        print(f"  {o}  ->  {n}")
    print(f"\nDeletes ({len(plan.deletes)}):")
    for d in plan.deletes:
        print(f"  {d}")
    print(f"\nEdits ({len(stats)} files):")
    for path, nsubs, n in stats:
        print(f"  {path}: {nsubs} substitutions, {n} replacements")
    if skipped:
        print(f"\nSkipped (optional, absent): {', '.join(skipped)}")
    report_by_owner(stats, plan)
    print(f"\nTotals: {len(plan.moves)} moves, {len(plan.deletes)} deletes, {len(stats)} files edited, "
          f"{sum(s[1] for s in stats)} substitutions, {sum(s[2] for s in stats)} replacements; map -> {args.map}")
    if not do_apply:
        print("\n(plan only: nothing written)")
        return 0

    use_git = (root / ".git").exists()
    for old, new in plan.moves:
        (root / new).parent.mkdir(parents=True, exist_ok=True)
        if use_git and is_tracked(root, old):
            r = git(root, "mv", "--", old, new)
            if r.returncode != 0:
                print(f"git mv failed for {old}: {r.stderr.strip()}", file=sys.stderr)
                return 3
        else:
            shutil.move(str(root / old), str(root / new))
    for d in plan.deletes:
        if use_git and is_tracked(root, d):
            r = git(root, "rm", "-q", "--", d)
            if r.returncode != 0:
                print(f"git rm failed for {d}: {r.stderr.strip()}", file=sys.stderr)
                return 3
        else:
            (root / d).unlink()
    for path, data in new_bytes.items():
        (root / path).write_bytes(data)
    removed = prune_empty_dirs(root, ["deploy/docker", "deploy/prod/bin"] if not args.keep_post_migrate else ["deploy/docker"])
    rows = write_map(root, args.map, plan)
    print(f"\nApplied. Removed empty directories: {removed or 'none'}. Wrote {rows} rows to {args.map}.")
    print("Next: run the same command with `check`, then the proofs of plan section 6.4.")
    return 0


MAIN_RE = re.compile(r"deploy/docker|deploy/prod/bin|\.\./docker/|docker/initdb|Dockerfile\.(?:api|worker|egress)|"
                     r"verify_worker_isolation|post_migrate|build_security_exceptions|bin/with-secrets")
PATHLIB_RE = re.compile(r'"deploy"\s*/\s*"docker"|"prod"\s*/\s*"bin"|deploy.{1,6}docker(?!-compose)')
SKIP_DIR_PARTS = {".git", "node_modules", ".venv", "__pycache__", ".ruff_cache", ".hypothesis", ".pytest_cache", ".schemathesis", ".mypy_cache"}
# Recorded sign-off text (Security/exceptions/acceptance.json and the copy inside register.json): hash-covered / signed, left as is.
SIGNOFF_OK = re.compile(r"build_security_exceptions\.py --acceptance")
SIGNOFF_FILES = {"Security/exceptions/acceptance.json", "Security/exceptions/register.json"}


def iter_files(root: Path) -> list[str]:
    files: set[str] = set()
    if (root / ".git").exists():
        r = git(root, "ls-files", "-co", "--exclude-standard")
        files.update(x for x in r.stdout.splitlines() if x)
        for sub in ("tests",):  # git-ignored but part of the proof (plan 6.4 step 2)
            if (root / sub).is_dir():
                files.update(p.relative_to(root).as_posix() for p in (root / sub).rglob("*") if p.is_file())
    else:
        files.update(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    keep = []
    for f in sorted(files):
        parts = f.split("/")
        if SKIP_DIR_PARTS.intersection(parts) or f.startswith(FORBIDDEN_PREFIXES) or f == SELF or f == DEFAULT_MAP:
            continue
        keep.append(f)
    return keep


def run_check(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    tier2 = parse_tier2(args.tier2)
    plan = build_plan(args.keep_post_migrate, tier2)
    main_re = MAIN_RE
    if args.keep_post_migrate:
        main_re = re.compile(MAIN_RE.pattern.replace("deploy/prod/bin|", "").replace("post_migrate|", ""))
    hits: list[str] = []
    allowed: list[str] = []
    info: list[str] = []
    scanned = 0
    for rel in iter_files(root):
        p = root / rel
        try:
            if p.stat().st_size > 8_000_000:
                continue
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:8192]:
            continue
        scanned += 1
        for i, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            short = line.strip()[:150]
            if main_re.search(line):
                (allowed if rel in SIGNOFF_FILES and SIGNOFF_OK.search(line) and not re.search(r"deploy/docker|post_migrate", line) else hits).append(f"{rel}:{i}: {short}")
            if rel.startswith(("tests/", "scripts/")):
                if PATHLIB_RE.search(line) and not main_re.search(line):
                    hits.append(f"{rel}:{i}: [pathlib style] {short}")
                if '"bin"' in line:
                    info.append(f"{rel}:{i}: {short}")
    structural: list[str] = []
    for d in ("deploy/docker",) + (() if args.keep_post_migrate else ("deploy/prod/bin",)):
        if (root / d).exists():
            structural.append(f"directory still exists: {d}")
    if (root / ".git").exists():
        r = git(root, "ls-files", "deploy/docker", "deploy/prod/bin")
        structural += [f"still tracked: {x}" for x in r.stdout.splitlines() if x and not (args.keep_post_migrate and "post_migrate" in x)]
    for _, new in plan.moves:
        if not (root / new).exists():
            structural.append(f"move destination missing: {new}")
    print(f"check root={root}: scanned {scanned} text files (docs/, data/, deploy/prod/out, secrets excluded)")
    print(f"patterns: {main_re.pattern}\n          {PATHLIB_RE.pattern}  (tests/ and scripts/ only)")
    for title, rows in (("HITS", hits), ("STRUCTURAL", structural)):
        print(f"\n{title} ({len(rows)})")
        for ln in rows:
            print(f"  {ln}")
    print(f"\nALLOWED sign-off text, left on purpose ({len(allowed)}):")
    for ln in allowed:
        print(f"  {ln[:170]}")
    print(f"\nINFO: literal \"bin\" strings in tests/ and scripts/ ({len(info)}), not counted:")
    for ln in info:
        print(f"  {ln}")
    bad = len(hits) + len(structural)
    print(f"\nRESULT: {'FAIL' if bad else 'PASS'} ({bad} problems)")
    return 1 if bad else 0


def parse_tier2(spec: str) -> set[str]:
    items = {x.strip().lower() for x in spec.split(",") if x.strip()}
    bad = items - {"n1", "n2"}
    if bad:
        die(f"--tier2 supports only n1,n2 (n3/n4 are not implemented): got {sorted(bad)}")
    return items


def tree_digest(root: Path) -> str:
    """Digest of every file under root (used by the safety tests: before == after means nothing was written)."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            h.update(p.relative_to(root).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=["plan", "apply", "check"])
    ap.add_argument("--root", default=".")
    ap.add_argument("--map", default=DEFAULT_MAP)
    ap.add_argument("--keep-post-migrate", action="store_true")
    ap.add_argument("--tier2", default="", help="comma list of n1,n2 (default none)")
    ap.add_argument("--digest", action="store_true", help="print a sha256 of the whole tree and exit (safety tests)")
    args = ap.parse_args()
    if args.digest:
        print(tree_digest(Path(args.root).resolve()))
        return 0
    if args.mode == "check":
        return run_check(args)
    return run_plan_or_apply(args, args.mode == "apply")


if __name__ == "__main__":
    sys.exit(main())
