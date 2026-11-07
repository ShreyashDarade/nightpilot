"""Re-encrypt every stored secret under the current master/data key (see triagepilot_api/trust/secrets_rotation.py for the procedure).

    uv run python scripts/rotate_secrets_key.py --dry-run     # report what would change
    uv run python scripts/rotate_secrets_key.py               # rotate (idempotent, safe while the API is running)
    uv run python scripts/rotate_secrets_key.py --verify-only # exit 1 unless EVERY secret is already under the current key

Exit codes: 0 = done (and, for --verify-only, nothing left on old keys); 1 = something could not be decrypted or is still on an old key.
Prints counts and the (non-secret) current key id; never a secret or key material.
"""

from __future__ import annotations

import argparse
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify-only", action="store_true", help="change nothing; fail if any secret is not under the current key")
    a = ap.parse_args()

    from triagepilot_api.core.config import get_settings
    from triagepilot_api.db.base import init_engine
    from triagepilot_api.trust import secrets_rotation as rotation

    init_engine(get_settings())
    r = rotation.rotate_all(dry_run=a.dry_run or a.verify_only)
    label = "would rotate" if (a.dry_run or a.verify_only) else "rotated"
    print(f"current key id: {r.current_key_id}; scanned {r.scanned}; {label} {r.rotated}; already current {r.already_current}; "
          f"undecryptable {len(r.undecryptable)}")
    for u in r.undecryptable:
        print(f"FAIL  cannot decrypt a secret in {u} (is the previous key still configured?)")
    if a.verify_only:
        return 1 if (r.rotated or r.undecryptable) else 0
    return 1 if r.undecryptable else 0


if __name__ == "__main__":
    sys.exit(main())
