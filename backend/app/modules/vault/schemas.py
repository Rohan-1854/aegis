"""Strict shapes for encrypted envelopes. The server can't read them, but it can
refuse anything malformed or oversized."""
import base64
import uuid
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

B64U = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]+$")]

MAX_ITEM_CT = 96 * 1024  # base64 chars, ~72 KiB of padded ciphertext


def _len(s: str) -> int:
    return len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


def exact_bytes(n: int):
    def check(s: str) -> str:
        if _len(s) != n:
            raise ValueError(f"must decode to {n} bytes")
        return s
    return AfterValidator(check)


def _uuid(s: str) -> str:
    return str(uuid.UUID(s))  # also normalises case


UUID = Annotated[str, AfterValidator(_uuid)]


class Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    v: Literal[1]
    iv: Annotated[B64U, exact_bytes(12)]
    ct: Annotated[B64U, StringConstraints(min_length=22, max_length=MAX_ITEM_CT)]  # >= 16-byte tag


class KeyEnvelope(Envelope):
    ct: Annotated[B64U, StringConstraints(min_length=22, max_length=512)]


class EciesEnvelope(KeyEnvelope):
    epk: Annotated[B64U, exact_bytes(32)]


class RecoverySetup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    salt: Annotated[B64U, exact_bytes(16)]
    wrapped_uk: KeyEnvelope


class PersonalVaultSetup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    wrapped_vk: EciesEnvelope


class SetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_key: Annotated[B64U, exact_bytes(32)]
    enc_private_key: KeyEnvelope
    recovery: RecoverySetup
    personal_vault: PersonalVaultSetup


class PrfMethod(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential_id: Annotated[B64U, StringConstraints(min_length=16, max_length=1366)]
    salt: Annotated[B64U, exact_bytes(16)]
    wrapped_uk: KeyEnvelope


class NewItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    enc_key: KeyEnvelope
    data: Envelope


class MetaEnvelope(Envelope):
    ct: Annotated[B64U, StringConstraints(min_length=22, max_length=4096)]


class NewFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    enc_key: KeyEnvelope
    enc_meta: MetaEnvelope
    chunk_count: Annotated[int, Field(ge=1, le=64)]
    total_bytes: Annotated[int, Field(ge=1)]


class ItemUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int
    data: Envelope
