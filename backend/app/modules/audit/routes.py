from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import AuditEvent, User, get_db
from app.core.security import current_user

router = APIRouter(prefix="/api/audit", tags=["audit"])

FRIENDLY = {
    "auth.register": "Account created with a passkey",
    "auth.login": "Signed in",
    "auth.logout": "Signed out",
    "auth.passkey_added": "New passkey added",
    "auth.sessions_revoked": "Signed out of all other devices",
    "scamcheck.run": "Ran a Scam Check",
    "vault.setup": "Vault created",
    "vault.keys_fetched": "Vault opened on a device",
    "vault.item_created": "Vault item added",
    "vault.item_updated": "Vault item changed",
    "vault.item_deleted": "Vault item deleted",
    "vault.passkey_unlock_enabled": "Fingerprint/face unlock turned on for the Vault",
    "vault.passkey_unlock_removed": "Fingerprint/face unlock removed from the Vault",
    "vault.file_added": "Encrypted file added to the Vault",
    "vault.file_deleted": "File deleted from the Vault",
}


@router.get("/me")
def my_activity(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(AuditEvent).where(AuditEvent.user_id == user.id).order_by(AuditEvent.id.desc()).limit(100)
    )
    return [
        {
            "id": e.id,
            "action": e.action,
            "description": FRIENDLY.get(e.action, e.action),
            "outcome": e.outcome,
            "ip": e.ip,
            "user_agent": e.user_agent,
            "at": e.created_at.isoformat(),
        }
        for e in rows
    ]
