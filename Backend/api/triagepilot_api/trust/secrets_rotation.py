"""``rotate-secrets-key``: re-encrypt every stored secret under the CURRENT master/data key, then verify it.

Procedure (zero downtime):
  1. deploy with the new key as ``TP_SECRETS_KEY`` and the old one in ``TP_SECRETS_KEY_PREVIOUS`` (reads work with both, writes use the new)
     (KMS provider: call the provider's ``rotate()`` to mint a new data key)
  2. run ``scripts/rotate_secrets_key.py`` (idempotent; ``--dry-run`` reports only; safe while the API runs)
  3. when it reports 0 remaining on old keys, remove ``TP_SECRETS_KEY_PREVIOUS``
Every secret is decrypted with its recorded key id and re-encrypted under the current one, then decrypted again to prove it. A secret that
cannot be decrypted is reported (never overwritten). One audit event per tenant records counts only, never key material.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import AIProviderKeyRow, TenantRow, TenantSecretRow
from triagepilot_api.trust import audit, secrets_box

# (model, ciphertext attribute, function giving the binding for one row). Register every encrypted column here.
SECRET_COLUMNS = [
    (AIProviderKeyRow, "ciphertext", lambda r: r.provider),
    (TenantSecretRow, "ciphertext", lambda r: r.ref),
]


@dataclass
class RotationReport:
    scanned: int = 0
    rotated: int = 0
    already_current: int = 0
    undecryptable: list[str] = field(default_factory=list)  # "tenant:table:id", never the secret
    current_key_id: str = ""

    @property
    def remaining_on_old_keys(self) -> int:
        """Secrets still not under the current key (undecryptable ones count: they block removing the previous key)."""
        return len(self.undecryptable)


def _tenants() -> list[str]:
    with system_session() as db:
        return list(db.execute(select(TenantRow.id)).scalars())


def rotate_all(*, dry_run: bool = False, actor: str = "system:rotate-secrets-key") -> RotationReport:
    report = RotationReport()
    current_id, _ = secrets_box.provider().current()
    report.current_key_id = current_id
    for tid in _tenants():
        rotated_here = 0
        with tenant_session(tid) as db:
            for model, attr, binding in SECRET_COLUMNS:
                for row in db.execute(select(model).where(model.tenant_id == tid)).scalars():
                    report.scanned += 1
                    cipher = getattr(row, attr)
                    label = f"{tid}:{model.__tablename__}"
                    if secrets_box.key_id_of_ciphertext(cipher) == current_id:
                        report.already_current += 1
                        continue
                    try:
                        plain = secrets_box.decrypt(tid, binding(row), cipher)
                    except secrets_box.SecretsUnavailable:
                        report.undecryptable.append(label)
                        continue
                    if dry_run:
                        report.rotated += 1  # would be rotated
                        continue
                    new_cipher = secrets_box.encrypt(tid, binding(row), plain)
                    if secrets_box.decrypt(tid, binding(row), new_cipher) != plain:  # prove the new ciphertext before replacing the old
                        report.undecryptable.append(label)
                        continue
                    setattr(row, attr, new_cipher)
                    if hasattr(row, "rotated_at"):
                        row.rotated_at = utcnow()
                    report.rotated += 1
                    rotated_here += 1
            if rotated_here and not dry_run:
                audit.record(db, tenant_id=tid, actor=actor, action="secrets.rotate", resource="secrets", correlation_id=new_id("rot"),
                             details={"rotated": rotated_here, "key_id": current_id})
    return report
