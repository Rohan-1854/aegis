"""Web Push (RFC 8030) with message encryption (RFC 8291, aes128gcm) and VAPID (RFC 8292).

The payload is end-to-end encrypted to the browser: the push service (Google, Mozilla,
Microsoft, Apple) only relays ciphertext.
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RECORD_SIZE = 4096

# Only real browser push services. Subscription endpoints come from the browser (user input),
# so this allowlist is what stops them being used to make the server call arbitrary URLs.
PUSH_HOSTS = ("fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com")
PUSH_SUFFIXES = (".push.services.mozilla.com", ".notify.windows.com", ".push.apple.com")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid_endpoint(url: str) -> bool:
    try:
        p = urlsplit(url)
        port = p.port  # raises on ":99999" and ":abc"
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    return (url.isascii() and url.isprintable() and " " not in url and p.scheme == "https" and port in (None, 443) and not p.username and len(url) <= 1024
            and (host in PUSH_HOSTS or host.endswith(PUSH_SUFFIXES)))


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _raw_public(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def encrypt(plaintext: bytes, p256dh: str, auth: str, *, _as_private: ec.EllipticCurvePrivateKey | None = None,
            _salt: bytes | None = None) -> bytes:
    """RFC 8291 single-record aes128gcm body. The underscore arguments exist only for the RFC test vector."""
    ua_public = unb64u(p256dh)
    auth_secret = unb64u(auth)
    if len(ua_public) != 65 or ua_public[0] != 4 or len(auth_secret) != 16:
        raise ValueError("bad subscription keys")
    if len(plaintext) > RECORD_SIZE - 17 - 86:
        raise ValueError("payload too large")
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    # RFC 8291 section 2 mandates P-256 ECDH for Web Push message encryption.
    as_private = _as_private or ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    as_public = _raw_public(as_private.public_key())
    salt = _salt or os.urandom(16)

    ecdh = as_private.exchange(ec.ECDH(), ua_key)
    ikm = _hkdf(auth_secret, ecdh, b"WebPush: info\x00" + ua_public + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    ct = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    return salt + RECORD_SIZE.to_bytes(4, "big") + bytes([len(as_public)]) + as_public + ct


# ------------------------------------------------------------------ VAPID
class Vapid:
    def __init__(self, private: ec.EllipticCurvePrivateKey, subject: str):
        self.private = private
        self.subject = subject
        self.public_b64 = b64u(_raw_public(private.public_key()))

    @classmethod
    def load(cls, pem_or_path: str, subject: str, storage_dir: str) -> "Vapid":
        """Use the configured key, or (dev) a key generated once and kept in storage_dir."""
        if pem_or_path.startswith("-----BEGIN"):
            key = serialization.load_pem_private_key(pem_or_path.encode(), None)
        else:
            path = Path(pem_or_path or Path(storage_dir) / "vapid_private.pem")
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                # RFC 8292 section 2 mandates ES256 (P-256) for VAPID.
                pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                path.write_bytes(pem)
            key = serialization.load_pem_private_key(path.read_bytes(), None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            raise ValueError("VAPID key must be P-256")
        return cls(key, subject)

    def authorization(self, endpoint: str, now: float | None = None) -> str:
        p = urlsplit(endpoint)
        claims = {"aud": f"{p.scheme}://{p.netloc}", "exp": int((now or time.time()) + 12 * 3600), "sub": self.subject}
        signing_input = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode()) + "." + \
            b64u(json.dumps(claims, separators=(",", ":")).encode())
        r, s = decode_dss_signature(self.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        jwt = signing_input + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"vapid t={jwt}, k={self.public_b64}"
