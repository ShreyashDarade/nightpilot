"""Load the product's own runbooks as SHARED knowledge documents (``python -m triagepilot_api.tenancy.knowledge_import <dir> --global``).

Shared (``tenant_id = 'global'``) documents are visible to every tenant's ``search_knowledge`` tool and writable by nobody through the API: this operator command is the only way
in, and it refuses to run without the explicit ``--global`` flag so a tenant's runbooks are never published to everyone by accident (tenant documents go through
``POST /v1/knowledge-docs``).

* Reads ``*.md`` and ``*.txt`` under ``<dir>`` (recursively, sorted). The title is the first ``# heading`` (else the file name); the kind is ``--kind`` (default ``runbook``);
  the metadata names the source file (relative path) and the importer.
* Idempotent by SHA-256 of the text: a document already shared with the same text is left alone (listed as ``exists``), so the command can run on every deploy.
* A file that cannot be a document (not UTF-8, empty, over 200,000 characters, holding control characters) is reported and skipped; the others still load. Exit code 1 then.
* Audited: ONE ``knowledge_doc.import`` event (actor ``system:knowledge_import``: directory name, counts, the ids created) in the same transaction as the rows, linked into the
  ``global`` audit chain immediately (the background chainer only visits real tenants).
* ``--dry-run`` reads and validates everything and writes nothing.

Exit codes: 0 done (or nothing to load), 1 some files were skipped, 2 invalid input or ``--global`` missing.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core.input_guard import _BAD_TEXT
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import KnowledgeDocRow
from triagepilot_api.routes.investigations.knowledge_docs import GLOBAL, MAX_TEXT, sha256_of
from triagepilot_api.trust import audit

ACTOR = "system:knowledge_import"
KINDS = ("runbook", "case_note", "reference")
SUFFIXES = {".md", ".txt"}
EXIT_OK, EXIT_SKIPPED, EXIT_INVALID = 0, 1, 2
_HEADING = re.compile(r"^#\s+(.+?)\s*#*\s*$", re.MULTILINE)


@dataclass
class Result:
    created: list[str] = field(default_factory=list)  # ids
    exists: list[str] = field(default_factory=list)  # relative paths
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (relative path, reason)
    dry_run: bool = False


def _title(text: str, path: Path) -> str:
    m = _HEADING.search(text)
    return (m.group(1) if m else path.stem.replace("_", " ").replace("-", " "))[:300].strip()


def read_documents(root: Path) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    """(relative path, title, text) for every loadable file, and (relative path, reason) for the rest."""
    docs: list[tuple[str, str, str]] = []
    skipped: list[tuple[str, str]] = []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES and not any(part.startswith(".") for part in p.relative_to(root).parts)):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            skipped.append((rel, "not valid UTF-8"))
            continue
        if not text.strip():
            skipped.append((rel, "empty"))
        elif len(text) > MAX_TEXT:
            skipped.append((rel, f"over {MAX_TEXT} characters"))
        elif _BAD_TEXT.search(text):
            skipped.append((rel, "contains control characters"))
        else:
            docs.append((rel, _title(text, path) or path.stem, text))
    return docs, skipped


def import_directory(root: Path, *, kind: str = "runbook", dry_run: bool = False) -> Result:
    docs, skipped = read_documents(root)
    result = Result(skipped=skipped, dry_run=dry_run)
    with tenant_session(GLOBAL) as db:  # the session's tenant is 'global': the write policy accepts exactly these rows
        have = {r[0] for r in db.execute(select(KnowledgeDocRow.text_sha256).where(KnowledgeDocRow.tenant_id == GLOBAL)).all()}
        for rel, title, text in docs:
            digest = sha256_of(text)
            if digest in have:
                result.exists.append(rel)
                continue
            have.add(digest)
            if dry_run:
                result.created.append(f"(would create) {rel}")
                continue
            doc_id = new_id("kdoc")
            db.add(KnowledgeDocRow(id=doc_id, tenant_id=GLOBAL, title=title, text=text, kind=kind, doc_metadata={"source": rel, "imported_by": ACTOR}, text_sha256=digest,
                                   created_at=utcnow(), created_by=ACTOR))
            result.created.append(doc_id)
        if result.created and not dry_run:
            db.flush()
            audit.record(db, tenant_id=GLOBAL, actor=ACTOR, action="knowledge_doc.import", resource=f"knowledge_docs:{root.name}"[:200], correlation_id=new_id("req"),
                         details={"directory": root.name, "kind": kind, "created": len(result.created), "existing": len(result.exists), "skipped": len(result.skipped),
                                  "ids": result.created[:200]})
    if result.created and not dry_run:
        with tenant_session(GLOBAL) as db:  # chain it now: the chainer loop only visits active tenants and 'global' is not one
            while audit.link_pending(db, GLOBAL, 500):
                pass
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m triagepilot_api.tenancy.knowledge_import",
                                description="Load a directory of runbooks (*.md, *.txt) as SHARED knowledge documents (idempotent by SHA-256, audited).")
    p.add_argument("directory", type=Path)
    p.add_argument("--global", dest="to_global", action="store_true", help="REQUIRED: the documents become visible to every tenant")
    p.add_argument("--kind", choices=KINDS, default="runbook")
    p.add_argument("--dry-run", action="store_true", help="read and validate, write nothing")
    args = p.parse_args(argv)
    if not args.to_global:
        print("knowledge_import: refusing to run without --global (these documents are shared with every tenant; tenant documents go through POST /v1/knowledge-docs)", file=sys.stderr)
        return EXIT_INVALID
    if not args.directory.is_dir():
        print(f"knowledge_import: {args.directory} is not a directory", file=sys.stderr)
        return EXIT_INVALID
    r = import_directory(args.directory, kind=args.kind, dry_run=args.dry_run)
    verb = "would create" if r.dry_run else "created"
    print(f"knowledge_import: {verb} {len(r.created)}, already present {len(r.exists)}, skipped {len(r.skipped)}")
    for rel, reason in r.skipped:
        print(f"  skipped {rel}: {reason}", file=sys.stderr)
    return EXIT_SKIPPED if r.skipped else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
