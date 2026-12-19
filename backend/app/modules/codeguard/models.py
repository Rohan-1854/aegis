"""Account-scoped Code Guard integrations and bounded scan reports."""
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    JSON,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.dialects.postgresql import JSONB

from app.core.db import Base, new_id, utcnow


class CodeGuardRepo(Base):
    __tablename__ = "code_guard_repos"
    __table_args__ = (
        UniqueConstraint("id", "user_id", name="uq_code_guard_repos_id_user"),
        UniqueConstraint("user_id", "full_name", name="uq_code_guard_repos_user_name"),
        UniqueConstraint("user_id", "repo_id", name="uq_code_guard_repos_user_repo"),
        CheckConstraint("state IN ('pending','verified','unavailable','lost','expired')",
                        name="code_guard_repo_state"),
        CheckConstraint("repo_id IS NULL OR repo_id > 0", name="code_guard_repo_id_positive"),
        CheckConstraint("owner_id IS NULL OR owner_id > 0", name="code_guard_owner_id_positive"),
        CheckConstraint(
            "state NOT IN ('verified','unavailable','lost','expired') OR "
            "(repo_id IS NOT NULL AND owner_id IS NOT NULL AND verified_at IS NOT NULL "
            "AND verification_expires_at IS NOT NULL AND last_proved_at IS NOT NULL "
            "AND last_authorized_sha IS NOT NULL)",
            name="code_guard_repo_verified_fields",
        ),
        Index("ix_code_guard_repos_user_state", "user_id", "state"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    # Canonical lowercase owner/name. GitHub identity is separately pinned by numeric IDs.
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    repo_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    owner_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    challenge_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(12), nullable=False, default="pending")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verification_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_proved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_authorized_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class CodeGuardReport(Base):
    __tablename__ = "code_guard_reports"
    __table_args__ = (
        ForeignKeyConstraint(
            ["integration_id", "user_id"],
            ["code_guard_repos.id", "code_guard_repos.user_id"],
            ondelete="CASCADE",
            name="fk_code_guard_reports_repo_user",
        ),
        Index("ix_code_guard_reports_repo_created", "integration_id", "created_at"),
        Index("ix_code_guard_reports_user_created", "user_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    integration_id: Mapped[str] = mapped_column(String(36), nullable=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    complete: Mapped[bool] = mapped_column(Boolean, nullable=False)
    result: Mapped[dict] = mapped_column(JSON().with_variant(JSONB(), "postgresql"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
