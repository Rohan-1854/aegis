from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import AuditEvent, User, get_db
from app.core.security import current_user

router = APIRouter(prefix="/api/audit", tags=["audit"])

FRIENDLY = {
    "auth.register": "Account created with a passkey",
    "auth.login": "Signed in",
    "auth.recovered": "Recovered account and replaced passkeys",
    "auth.recovery_issued": "Created an account recovery code",
    "alerts.telegram_added": "Connected a Telegram alert channel",
    "auth.logout": "Signed out",
    "auth.passkey_added": "New passkey added",
    "auth.passkey_removed": "Passkey removed and other devices signed out",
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
    "vault.family_created": "Family vault created",
    "vault.deleted": "Family vault deleted",
    "vault.invite_created": "Family vault invite created",
    "vault.invite_cancelled": "Family vault invite cancelled",
    "vault.invite_rejected": "Family vault invite blocked: security check failed",
    "vault.invite_accepted": "Family vault invite accepted",
    "vault.member_added": "Someone joined a family vault",
    "vault.member_removed": "Someone was removed from a family vault",
    "vault.member_left": "Someone left a family vault",
    "vault.key_rotated": "Vault key changed (re-encrypted)",
    "vault.emergency_invited": "Emergency contact invite created",
    "vault.emergency_accepted": "Emergency contact invite accepted",
    "vault.emergency_active": "Emergency contact added",
    "vault.emergency_rejected": "Emergency contact invite blocked: security check failed",
    "vault.emergency_revoked": "Emergency contact removed",
    "vault.emergency_requested": "⚠️ Your emergency contact requested access to your Vault",
    "vault.emergency_denied": "Emergency access request denied",
    "vault.emergency_opened": "Your emergency contact opened your Vault",
    "site.added": "Website added to Site Scan",
    "site.removed": "Website removed from Site Scan",
    "site.verified": "Website ownership verified",
    "site.scanned": "Website scanned",
    "site.scan_deferred": "Weekly website check postponed",
    "site.verify_unavailable": "Website ownership check could not run",
    "site.verification_lost": "Website ownership could no longer be confirmed",
    "codeguard.added": "Repository added to Code Guard",
    "codeguard.challenge_reissued": "Repository proof reissued",
    "codeguard.verified": "Repository ownership verified",
    "codeguard.scanned": "Repository checked by Code Guard",
    "codeguard.proof_lost": "Repository proof could not be confirmed",
    "codeguard.removed": "Repository removed from Code Guard",
    "alerts.channel_added": "Alert destination added",
    "alerts.channel_verified": "Alert email address verified",
    "alerts.channel_removed": "Alert destination removed",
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
