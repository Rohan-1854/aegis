"""Database engine, session factory and ORM models.

SQLite is used for local development. PostgreSQL requires Alembic migrations.
"""
from collections.abc import Iterator
from datetime import datetime, timezone
import os
import uuid
from pathlib import Path

from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from app.core.config import get_settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128))
    # Random opaque handle given to authenticators (never the DB id or username).
    webauthn_user_handle: Mapped[bytes] = mapped_column(LargeBinary(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    credentials: Mapped[list["Credential"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class AccountRecovery(Base):
    __tablename__ = "account_recovery"

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    reserved_ceremony_id: Mapped[str | None] = mapped_column(String(64), unique=True)
    reserved_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Credential(Base):
    """A registered passkey. Only the public key is stored."""

    __tablename__ = "credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[bytes] = mapped_column(LargeBinary(1024), unique=True, index=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary(2048))
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    transports: Mapped[list | None] = mapped_column(JSON, nullable=True)
    nickname: Mapped[str] = mapped_column(String(64), default="Passkey")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship(back_populates="credentials")


class WebSession(Base):
    """Server-side session. The cookie holds a random token; we store only its SHA-256."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    revoked: Mapped[bool] = mapped_column(default=False)


class Challenge(Base):
    """Single-use WebAuthn challenge, bound to a ceremony and expiring quickly."""

    __tablename__ = "challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    challenge: Mapped[bytes] = mapped_column(LargeBinary(64))
    purpose: Mapped[str] = mapped_column(String(16))  # register | login | recovery_issue | passkey_*
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    pending_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pending_display_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pending_user_handle: Mapped[bytes | None] = mapped_column(LargeBinary(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditEvent(Base):
    """Append-only audit log. The app never updates or deletes rows here
    (enforced in Postgres by revoking UPDATE/DELETE, see infra/postgres)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(16))  # success | failure
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Hash chain: each row commits to the previous one, so tampering is detectable.
    prev_hash: Mapped[str] = mapped_column(String(64))
    row_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


_settings = get_settings()
from sqlalchemy.engine import make_url

_database_url = make_url(_settings.database_url)
_database_password_file = os.environ.get("AEGIS_DATABASE_PASSWORD_FILE")
if _database_password_file:
    _database_password = Path(_database_password_file).read_text(encoding="ascii").strip()
    if not _database_password:
        raise RuntimeError("AEGIS_DATABASE_PASSWORD_FILE must contain a non-empty password")
    _database_url = _database_url.set(
        password=_database_password
    )
_connect_args = {"check_same_thread": False} if _database_url.drivername.startswith("sqlite") else {}
engine = create_engine(_database_url, connect_args=_connect_args, pool_pre_ping=True, hide_parameters=True)

if _settings.database_url.startswith("sqlite"):
    from sqlalchemy.dialects.sqlite import DATETIME

    class _UtcDateTime(DATETIME):
        """SQLite forgets the time zone. Everything is stored in UTC, so say so when reading it back:
        otherwise the browser shows UTC as if it were local time. PostgreSQL keeps the zone itself."""

        def result_processor(self, dialect, coltype):
            parse = super().result_processor(dialect, coltype)

            def process(value):
                dt = parse(value) if parse else value
                return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt
            return process

    engine.dialect.colspecs = {**engine.dialect.colspecs, DateTime: _UtcDateTime}

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - trivial
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def check_revision(connection) -> None:
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory
    from pathlib import Path

    scripts = ScriptDirectory(str(Path(__file__).resolve().parents[2] / "migrations"))
    current = MigrationContext.configure(connection).get_current_heads()
    if not current or set(current) != set(scripts.get_heads()):
        raise RuntimeError("Database revision mismatch. Run the migration job before starting Aegis.")


def init_db() -> None:
    if engine.dialect.name == "sqlite" and _settings.env == "development":
        Base.metadata.create_all(engine)
        _add_missing_columns()
    elif engine.dialect.name == "postgresql":
        with engine.connect() as connection:
            check_revision(connection)
    else:
        raise RuntimeError("Only local development may use SQLite")


def _add_missing_columns() -> None:
    """Dev-only: add columns that newer code expects to an existing SQLite file.
    Production uses Alembic migrations instead."""
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl = f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {col.type.compile(engine.dialect)}'
                default = getattr(col.default, "arg", None)
                if isinstance(default, bool):
                    ddl += f" NOT NULL DEFAULT {int(default)}"
                elif isinstance(default, int):
                    ddl += f" NOT NULL DEFAULT {default}"
                # DDL built only from our own model metadata (no user input), dev SQLite only.
                # Temporary: removed when Alembic replaces this (Topic 2 D).
                conn.execute(text(ddl))  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
