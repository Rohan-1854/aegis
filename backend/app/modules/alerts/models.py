from datetime import datetime

from sqlalchemy import JSON, BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, new_id, utcnow


class TelegramBinding(Base):
    __tablename__ = "telegram_bindings"

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    chat_id: Mapped[int | None] = mapped_column(BigInteger)
    code_hash: Mapped[str | None] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Notification(Base):
    """An alert for one user. Always shown in the app; copied to channels by severity."""

    __tablename__ = "notifications"
    __table_args__ = (CheckConstraint("severity IN ('low','medium','high')", name="notification_severity"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(8))  # high | medium | low
    title: Mapped[str] = mapped_column(String(160))
    body: Mapped[str] = mapped_column(Text)  # in-app text
    link: Mapped[str] = mapped_column(String(200), default="/dashboard")
    dedupe_key: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    external_charged: Mapped[int] = mapped_column(Integer, server_default="0", default=0)
    external_suppressed: Mapped[int] = mapped_column(Integer, server_default="0", default=0)
    charged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class AlertBudgetPolicy(Base):
    __tablename__ = "alert_budget_policy"
    __table_args__ = (CheckConstraint("id = 1 AND hourly_limit > 0", name="valid_alert_budget"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    hourly_limit: Mapped[int] = mapped_column(Integer)


class AlertChannel(Base):
    """Where to send alerts: an email address, a Telegram chat, or a browser push subscription."""

    __tablename__ = "alert_channels"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(16))  # email | telegram | push
    label: Mapped[str] = mapped_column(String(120))
    target: Mapped[dict] = mapped_column(JSON)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    min_severity: Mapped[str] = mapped_column(String(8), default="medium")
    fail_count: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AlertDelivery(Base):
    """Outbox row: one notification to one channel, retried with backoff by the worker."""

    __tablename__ = "alert_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    notification_id: Mapped[str] = mapped_column(ForeignKey("notifications.id", ondelete="CASCADE"), index=True)
    channel_id: Mapped[str] = mapped_column(ForeignKey("alert_channels.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(10), default="pending", index=True)  # pending|sending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    failed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EmailBudgetPolicy(Base):
    __tablename__ = "email_budget_policy"
    __table_args__ = (CheckConstraint("id = 1 AND hourly_limit > 0", name="valid_email_budget"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    hourly_limit: Mapped[int] = mapped_column(Integer)


class AlertCodeRequest(Base):
    """Quota-charged email verification request, claimed and issued by the worker."""

    __tablename__ = "alert_code_requests"
    __table_args__ = (CheckConstraint("status IN ('pending','claimed','sending','sent','failed','verified')",
                                      name="alert_code_request_status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # Deliberately not an FK: keep the quota charge after a channel is deleted/recreated.
    channel_id: Mapped[str] = mapped_column(String(36), index=True)
    # Kept for at most 24 hours to enforce the per-address issue quota across channel recreation.
    address_key: Mapped[str] = mapped_column(String(254), index=True)
    status: Mapped[str] = mapped_column(String(10), default="pending", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retry_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    code_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AlertCode(Base):
    """Hash-only email verification code or a Telegram link token."""

    __tablename__ = "alert_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    channel_id: Mapped[str | None] = mapped_column(ForeignKey("alert_channels.id", ondelete="CASCADE"), nullable=True)
    purpose: Mapped[str] = mapped_column(String(16))  # email | telegram
    code_hash: Mapped[str] = mapped_column(String(64), index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    issue_request_id: Mapped[str | None] = mapped_column(
        ForeignKey("alert_code_requests.id", ondelete="CASCADE"), nullable=True, index=True)


class AlertState(Base):
    """Small key/value store for the worker (e.g. Telegram update offset, last rescan run)."""

    __tablename__ = "alert_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(200))
