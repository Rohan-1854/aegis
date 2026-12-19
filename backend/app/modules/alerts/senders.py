"""Alert delivery status helpers. Provider egress lives only in ``notifier.main``."""

from app.core.config import get_settings
from app.modules.alerts.webpush import valid_endpoint


class SendError(Exception):
    pass


class RejectedError(SendError):
    pass


class DeliveryTimeout(SendError):
    pass


class GoneError(Exception):
    """The destination no longer exists (push subscription expired, bot blocked)."""


def email_configured() -> bool:
    s = get_settings()
    if not s.alerts_worker:
        return s.alerts_email_enabled or not s.is_production
    return bool(s.smtp_host) or not s.is_production


def telegram_configured() -> bool:
    s = get_settings()
    if not s.alerts_worker:
        return s.alerts_telegram_enabled and bool(s.telegram_bot_username)
    return bool(s.alerts_telegram_enabled and s.telegram_bot_username) if not s.alerts_worker else bool(
        s.telegram_bot_token and s.telegram_bot_username)
