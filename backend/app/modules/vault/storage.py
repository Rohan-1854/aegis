"""Ciphertext storage for vault files.

Development: local disk under settings.storage_dir. Production: S3-compatible
object storage behind the same three functions. Only encrypted chunks are ever
written here; the server has no key that can open them.

Paths are built only from server-validated UUIDs and integers, never from
client-supplied names, so path traversal isn't possible.
"""
import os
import shutil
import uuid
from pathlib import Path

from app.core.config import get_settings

# Chunk format (must match apps/web/src/lib/crypto/files.ts):
# plaintext padded to 64 KiB buckets, split into 1 MiB chunks,
# each stored as iv (12) || AES-GCM ciphertext || tag (16).
CHUNK_PLAIN = 1024 * 1024
PAD_BUCKET = 64 * 1024
CHUNK_OVERHEAD = 12 + 16
MAX_CHUNK_BYTES = CHUNK_PLAIN + CHUNK_OVERHEAD


def _dir(vault_id: str, file_id: str) -> Path:
    # Re-validate: these must be canonical UUIDs before touching the filesystem.
    v, f = str(uuid.UUID(vault_id)), str(uuid.UUID(file_id))
    if v != vault_id or f != file_id:
        raise ValueError("non-canonical id")
    return Path(get_settings().storage_dir).resolve() / v / f


def chunk_path(vault_id: str, file_id: str, index: int) -> Path:
    if not 0 <= index < 10_000:
        raise ValueError("bad chunk index")
    return _dir(vault_id, file_id) / f"{index}.bin"


def write_chunk(vault_id: str, file_id: str, index: int, data: bytes) -> None:
    p = chunk_path(vault_id, file_id, index)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".part")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)  # atomic: readers never see half a chunk


def read_chunk(vault_id: str, file_id: str, index: int) -> bytes | None:
    p = chunk_path(vault_id, file_id, index)
    return p.read_bytes() if p.is_file() else None


def chunk_size(vault_id: str, file_id: str, index: int) -> int | None:
    p = chunk_path(vault_id, file_id, index)
    return p.stat().st_size if p.is_file() else None


def delete_file(vault_id: str, file_id: str) -> None:
    shutil.rmtree(_dir(vault_id, file_id), ignore_errors=True)


def valid_chunk_size(n: int, is_last: bool) -> bool:
    """Every chunk holds a whole number of 64 KiB buckets; all but the last are full."""
    body = n - CHUNK_OVERHEAD
    if is_last:
        return PAD_BUCKET <= body <= CHUNK_PLAIN and body % PAD_BUCKET == 0
    return body == CHUNK_PLAIN
