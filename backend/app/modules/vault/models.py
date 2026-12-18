"""Vault tables. Everything sensitive is stored as client-encrypted JSON envelopes;
the server has no key that can open any of them."""
from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, new_id, utcnow


class UserKeys(Base):
    __tablename__ = "vault_user_keys"

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary(32))  # X25519, public by design
    enc_private_key: Mapped[dict] = mapped_column(JSON)  # wrapped under the User Key
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UnlockMethod(Base):
    __tablename__ = "vault_unlock_methods"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(16))  # recovery | prf | passphrase
    # For prf: the WebAuthn credential id (base64url), bound into the wrapping AAD.
    credential_id: Mapped[str | None] = mapped_column(String(1400), nullable=True, index=True)
    salt: Mapped[bytes] = mapped_column(LargeBinary(32))
    kdf: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # params for passphrase
    wrapped_uk: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Vault(Base):
    __tablename__ = "vaults"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # chosen by the client (bound into AAD)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="personal")  # personal | family
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultMember(Base):
    __tablename__ = "vault_members"
    __table_args__ = (UniqueConstraint("vault_id", "user_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16))  # owner | admin | member
    wrapped_vk: Mapped[dict] = mapped_column(JSON)  # ECIES to this member's public key
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultFile(Base):
    """An encrypted attachment on an item. Chunks live in file storage as ciphertext."""

    __tablename__ = "vault_files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # chosen by the client (bound into AAD)
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    item_id: Mapped[str] = mapped_column(ForeignKey("vault_items.id", ondelete="CASCADE"), index=True)
    enc_key: Mapped[dict] = mapped_column(JSON)   # file key, wrapped by the vault key
    enc_meta: Mapped[dict] = mapped_column(JSON)  # name, type, size: encrypted
    chunk_count: Mapped[int] = mapped_column(Integer)
    total_bytes: Mapped[int] = mapped_column(Integer)  # stored ciphertext; counts toward the quota
    status: Mapped[str] = mapped_column(String(16), default="uploading")  # uploading | complete
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultItem(Base):
    __tablename__ = "vault_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # chosen by the client (bound into AAD)
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    enc_key: Mapped[dict] = mapped_column(JSON)
    data: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
