"""Create a throwaway test user + session in the LOCAL DEV database, for end-to-end tests.

Refuses to run outside development. Writes the session token to the file given as
the first argument (so it isn't echoed to the terminal).

    python scripts/e2e_session.py <token-file> [username]
"""
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.config import get_settings  # noqa: E402
from app.core.db import SessionLocal, User, WebSession, init_db  # noqa: E402
from app.core.security import _hash_token  # noqa: E402

settings = get_settings()
if settings.is_production or not settings.database_url.startswith("sqlite"):
    sys.exit("refusing: only for the local development database")

init_db()
db = SessionLocal()
name = sys.argv[2] if len(sys.argv) > 2 else f"e2e-{secrets.token_hex(3)}"
user = User(username=name, display_name="E2E Test", webauthn_user_handle=os.urandom(32))
db.add(user)
db.commit()
token = secrets.token_urlsafe(32)
db.add(WebSession(token_hash=_hash_token(token), user_id=user.id, expires_at=datetime.now(timezone.utc) + timedelta(hours=2)))
db.commit()
Path(sys.argv[1]).write_text(token)
print(f"created test user {name}")
