"""Fixed copy that may leave Aegis through an external alert channel.

The database worker and the isolated notifier share these reviewed templates. Neither caller may
provide arbitrary message text, a title, or a destination URL to the notifier.
"""

ALERT_TEMPLATES: dict[str, tuple[str, str, str]] = {
    "account.recovered": ("Account recovered", "Review your account security in Aegis.", "/dashboard"),
    "account.recovery_changed": ("Your account recovery code was changed",
                                 "Review your account security in Aegis.", "/dashboard"),
    "alerts.telegram_added": ("A Telegram alert channel was added to your account",
                              "Review your alert channels in Aegis.", "/alerts"),
    "vault.emergency_requested": (
        "Emergency access to your Vault was requested",
        "One of your emergency contacts asked to open your Vault. If you do nothing, they get read-only access "
        "when the waiting time ends. If this isn't expected, open Aegis and press Deny.", "/dashboard"),
    "vault.emergency_opened": (
        "Your Vault was opened with emergency access",
        "An emergency contact is viewing your Vault (read-only). If that's not OK, open Aegis and press Deny.",
        "/dashboard"),
    "vault.emergency_accepted": (
        "An emergency contact accepted your invite",
        "Open your Vault to finish adding them. Aegis checks the invite before trusting it.", "/vault"),
    "vault.emergency_rejected": (
        "Blocked a suspicious emergency-contact invite",
        "An emergency-contact invite failed its security check and was cancelled. If you didn't expect this, "
        "create a new invite and send it in person or by a different app.", "/vault"),
    "vault.invite_accepted": (
        "Someone accepted your family vault invite",
        "Open your Vault to let them in. Aegis checks the invite before sharing anything.", "/vault"),
    "vault.invite_rejected": (
        "Blocked a suspicious family vault invite",
        "A family vault invite failed its security check and was cancelled. Send a new invite in person or by a "
        "different app.", "/vault"),
    "vault.member_left": (
        "Someone left a family vault",
        "Aegis will change that vault's key the next time you unlock, so they can't read new items.", "/vault"),
    "vault.member_removed": (
        "You were removed from a family vault",
        "The vault's owner removed you. Items in that vault are no longer available to you.", "/vault"),
    "vault.passkey_unlock_enabled": (
        "A device can now unlock your Vault",
        "Fingerprint/face unlock was turned on for your Vault. If this wasn't you, remove it under Unlock "
        "settings in the Vault and sign out of other devices.", "/vault"),
    "auth.passkey_added": (
        "A passkey was added to your account",
        "It can sign in to your account. If this wasn't you, open Aegis, remove it under Your passkeys, then "
        "create a new account recovery code.", "/dashboard"),
    "auth.passkey_removed": (
        "A passkey was removed from your account",
        "It can no longer sign in, and your other devices were signed out. If this wasn't you, open Aegis and "
        "check Your passkeys.", "/dashboard"),
    "auth.sessions_revoked": (
        "Signed out of other devices", "All your other sessions were ended.", "/dashboard"),
    "vault.family_deleted": (
        "A family vault was deleted", "The owner deleted a shared vault. Its items are no longer available.", "/vault"),
    "test": ("Test alert", "This is a test from Aegis.", "/alerts"),
    "auth.new_device": ("New sign-in", "Review your recent sign-ins and sign out unfamiliar devices.", "/dashboard"),
    "vault.emergency_released": ("Emergency access released", "Review emergency access now.", "/dashboard"),
    "vault.emergency_available": ("Emergency access is ready", "Open Aegis to review access.", "/vault"),
    "vault.breached": ("Password breach alert", "Review the affected password in your Vault.", "/vault"),
    "site.exposed": ("Website exposure detected", "Review the urgent finding in Site Scan.", "/sites"),
    "site.new_problem": ("New website security issue", "Review the finding in Site Scan.", "/sites"),
    "site.grade_drop": ("Website grade dropped", "Review the latest report in Site Scan.", "/sites"),
    "site.unverified": ("Website verification lost", "Verify ownership again in Site Scan.", "/sites"),
    "codeguard.proof_lost": ("Repository proof could not be confirmed",
                             "A Code Guard ownership check failed. Sign in to verify the repository again.", "/code"),
    "codeguard.new_finding": ("New high-risk code issue",
                               "A repository check found a high-risk issue. Sign in to review it in Code Guard.", "/code"),
}

GENERIC_TEMPLATE = ("Security alert", "Open Aegis to review this alert.", "/alerts")
TEMPLATE_IDS = frozenset(ALERT_TEMPLATES) | {"security"}


def template_for(kind: str) -> tuple[str, str, str]:
    return ALERT_TEMPLATES.get(kind, GENERIC_TEMPLATE)
