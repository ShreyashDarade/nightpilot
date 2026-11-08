"""Encrypted tenant secrets: connector credentials, sink/notification secrets. The database holds ciphertext only; callers hold a ``ref``.

A secret is decrypted at the moment of use and never returned by any API. ``ref`` is bound into the ciphertext, so a ciphertext row copied
under another ref (or another tenant) does not decrypt.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import utcnow
from triagepilot_api.db.models import TenantSecretRow
from triagepilot_api.trust import secrets_box


def ref_for(tenant_id: str, name: str) -> str:
    return f"secret://{tenant_id}/{name}"


def put(db: Session, tenant_id: str, ref: str, plaintext: str, actor: str) -> str:
    cipher = secrets_box.encrypt(tenant_id, ref, plaintext)
    row = db.get(TenantSecretRow, (tenant_id, ref))
    now = utcnow()
    if row is None:
        db.add(TenantSecretRow(tenant_id=tenant_id, ref=ref, ciphertext=cipher, last4=secrets_box.last4(plaintext), created_by=actor, created_at=now))
    else:
        row.ciphertext, row.last4, row.rotated_at = cipher, secrets_box.last4(plaintext), now
    db.flush()
    return ref


def get(db: Session, tenant_id: str, ref: str | None) -> str | None:
    if not ref:
        return None
    row = db.get(TenantSecretRow, (tenant_id, ref))
    if row is None:
        return None
    try:
        return secrets_box.decrypt(tenant_id, ref, row.ciphertext)
    except secrets_box.SecretsUnavailable:
        return None


def exists(db: Session, tenant_id: str, ref: str | None) -> bool:
    return bool(ref) and db.get(TenantSecretRow, (tenant_id, ref)) is not None


def delete(db: Session, tenant_id: str, ref: str) -> bool:
    row = db.get(TenantSecretRow, (tenant_id, ref))
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def list_refs(db: Session, tenant_id: str) -> list[str]:
    return list(db.execute(select(TenantSecretRow.ref).where(TenantSecretRow.tenant_id == tenant_id)).scalars())
