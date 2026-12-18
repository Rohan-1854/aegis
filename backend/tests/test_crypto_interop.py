"""Independent cross-check of the browser crypto format (apps/web/src/lib/crypto).

The vectors are produced by `npm test` in apps/web using WebCrypto. Here a different
implementation (pyca/cryptography) must decrypt them, which proves the format is
exactly what docs/design/VAULT.md says, not just self-consistent.
"""
import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VECTORS = Path(__file__).parent / "fixtures" / "crypto_vectors.json"


def b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def unpad(data: bytes) -> bytes:
    stripped = data.rstrip(b"\x00")
    assert stripped.endswith(b"\x80"), "bad padding"
    return stripped[:-1]


@pytest.fixture(scope="module")
def v():
    if not VECTORS.exists():
        pytest.skip("run `npm test` in apps/web to generate crypto vectors")
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_aes_gcm_envelope_and_padding(v):
    env = v["env"]
    assert env["v"] == 1 and len(b64u(env["iv"])) == 12
    pt = AESGCM(b64u(v["key"])).decrypt(b64u(env["iv"]), b64u(env["ct"]), v["aad"].encode())
    assert len(pt) % 1024 == 0  # padded to bucket
    assert json.loads(unpad(pt)) == {"hello": "नमस्ते", "n": 42}


def test_aad_is_enforced(v):
    env = v["env"]
    with pytest.raises(Exception):
        AESGCM(b64u(v["key"])).decrypt(b64u(env["iv"]), b64u(env["ct"]), b"wrong-aad")


def test_ecies_x25519_hkdf(v):
    e = v["ecies"]
    priv = serialization.load_der_private_key(b64u(e["recipient_pkcs8"]), password=None)
    epk_raw = b64u(e["env"]["epk"])
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    shared = priv.exchange(X25519PublicKey.from_public_bytes(epk_raw))
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk_raw + b64u(e["recipient_pub"]),
               info=b"aegis/v1/ecies").derive(shared)
    raw_vk = AESGCM(kek).decrypt(b64u(e["env"]["iv"]), b64u(e["env"]["ct"]), e["aad"].encode())
    assert raw_vk == b64u(v["key"])  # the wrapped key is exactly the original key
