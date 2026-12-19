"""Generate the Web Push (VAPID) key pair for a Compose deployment (chat.md #94 C).

    cd backend && python -m tools.make_vapid ../infra/secrets

Writes the private key to <dir>/vapid_private_key (mounted into the notifier only) and prints the
matching public key, which goes into infra/.env as VAPID_PUBLIC_KEY for the API. The private key
never goes to the API. Refuses to overwrite an existing key: replacing it invalidates every
browser's push subscription. RFC 8292 section 2 requires ES256, i.e. P-256.
"""
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.modules.alerts.webpush import Vapid


def main(out_dir: str) -> str:
    path = Path(out_dir) / "vapid_private_key"
    key = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL: fail if anything is already there, including an empty file or a symlink (which is
    # then not followed); never truncate. O_NOFOLLOW where the platform has it (chat.md #96).
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o400)
    except FileExistsError:
        raise SystemExit(f"{path} already exists; delete it first if you really mean to rotate") from None
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return Vapid(key, "mailto:unused").public_b64


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(f"VAPID_PUBLIC_KEY={main(sys.argv[1])}")
