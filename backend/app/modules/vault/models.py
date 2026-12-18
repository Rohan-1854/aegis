"""Vault tables. Everything sensitive is stored as client-encrypted JSON envelopes;
the server has no key that can open any of them."""
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint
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
    enc_name: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # family vault name, encrypted with the VK
    # Bumped on every vault-key rotation; bound into each member's wrapped-VK AAD so an
    # old wrapped key can't be replayed after someone is removed.
    key_epoch: Mapped[int] = mapped_column(Integer, default=1)
    needs_rotation: Mapped[bool] = mapped_column(Boolean, default=False)  # set when a member leaves
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultMember(Base):
    __tablename__ = "vault_members"
    __table_args__ = (UniqueConstraint("vault_id", "user_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16))  # owner | admin | member
    wrapped_vk: Mapped[dict] = mapped_column(JSON)  # ECIES to this member's public key
    # The member's public key as confirmed by the owner, encrypted with the VK, so the
    # server can't later swap in a key of its own when the vault key is rotated.
    enc_pin: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultHealth(Base):
    """Only numbers computed in the browser: never which items, never any secret."""

    __tablename__ = "vault_health"

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    score: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    weak: Mapped[int] = mapped_column(Integer, default=0)
    reused: Mapped[int] = mapped_column(Integer, default=0)
    breached: Mapped[int] = mapped_column(Integer, default=0)
    expiring: Mapped[int] = mapped_column(Integer, default=0)
    breach_checked: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmergencyGrant(Base):
    """Break-glass access to an owner's personal vault for a trusted contact.

    invited -> accepted (contact proved the link secret) -> active (owner wrapped the VK to
    the contact) -> requested -> released after `wait_hours` unless the owner denies.
    The wrapped key is withheld by the server until release; it can't read it either way.
    """

    __tablename__ = "vault_emergency"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # chosen by the owner's client
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"))
    contact_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(16), default="invited")
    wait_hours: Mapped[int] = mapped_column(Integer, default=48)
    enc_secret: Mapped[dict] = mapped_column(JSON)  # invite secret, encrypted with the owner's VK
    mac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    wrapped_vk: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # ECIES to the contact
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # for the invite link
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VaultInvite(Base):
    """A one-time invitation to a family vault. The invite secret lives only in the
    link's #fragment and, encrypted with the VK, here, so the server can't forge a MAC."""

    __tablename__ = "vault_invites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # chosen by the client
    vault_id: Mapped[str] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    enc_secret: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | accepted
    accepted_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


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
