"""Generate one set of local Compose credentials. Never overwrite existing secrets."""
import os
import secrets
from pathlib import Path


def main():
    directory = Path(__file__).resolve().parents[1] / "secrets"
    directory.mkdir(mode=0o700, exist_ok=False)
    for name in ("aegis_migrator", "aegis_api_login", "aegis_worker_login", "email_quota_key",
                 "telegram_binding_key"):
        path = directory / name
        with path.open("xb") as stream:
            stream.write(secrets.token_hex(32).encode("ascii") + b"\n")
        # Non-root container UIDs need read access to each individual bind mount.
        # The enclosing directory is private to the local operator.
        if os.name == "posix":
            path.chmod(0o444)
    # Compose mounts these only into the alert worker. Leave them empty until
    # the operator configures the corresponding external delivery service.
    for name in ("smtp_password", "telegram_bot_token", "vapid_private_key"):
        path = directory / name
        with path.open("xb"):
            pass
        if os.name == "posix":
            path.chmod(0o444)


if __name__ == "__main__":
    main()
