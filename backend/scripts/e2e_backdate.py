"""Dev/E2E only: pretend an emergency request was made `hours` ago (dev SQLite DB only)."""
import sys
from datetime import timedelta

sys.path.insert(0, ".")
from app.core.config import get_settings  # noqa: E402
from app.core.db import SessionLocal, utcnow  # noqa: E402
from app.modules.vault.models import EmergencyGrant  # noqa: E402

if get_settings().is_production or not get_settings().database_url.startswith("sqlite"):
    sys.exit("refusing: dev SQLite only")
db = SessionLocal()
g = db.get(EmergencyGrant, sys.argv[1])
g.requested_at = utcnow() - timedelta(hours=int(sys.argv[2]))
db.commit()
print("backdated")
