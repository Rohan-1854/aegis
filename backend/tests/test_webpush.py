"""Web Push crypto against the RFC 8291 Appendix A test vector, plus VAPID and endpoint checks."""
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from app.modules.alerts.webpush import Vapid, b64u, encrypt, unb64u, valid_endpoint


def test_rfc8291_vector():
    as_private = ec.derive_private_key(int.from_bytes(unb64u("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1())
    body = encrypt(
        b"When I grow up, I want to be a watermelon",
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
        _as_private=as_private, _salt=unb64u("DGv6ra1nlYgDCS1FRnbzlw"),
    )
    assert b64u(body) == (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8w"
        "EqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )


def test_vapid_header_verifies(tmp_path):
    v = Vapid.load("", "mailto:security@example.org", str(tmp_path))
    assert (tmp_path / "vapid_private.pem").exists()
    assert Vapid.load("", "mailto:x@example.org", str(tmp_path)).public_b64 == v.public_b64  # stable
    h = v.authorization("https://fcm.googleapis.com/fcm/send/abc", now=1_000_000)
    t, k = h.removeprefix("vapid t=").split(", k=")
    head, claims, sig = t.split(".")
    assert json.loads(unb64u(claims)) == {"aud": "https://fcm.googleapis.com", "exp": 1_000_000 + 43200, "sub": "mailto:security@example.org"}
    raw = unb64u(sig)
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64u(k))
    pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))


def test_endpoint_allowlist():
    assert valid_endpoint("https://fcm.googleapis.com/fcm/send/x")
    assert valid_endpoint("https://updates.push.services.mozilla.com/wpush/v2/x")
    assert valid_endpoint("https://wns2-par02p.notify.windows.com/w/?token=x")
    assert valid_endpoint("https://web.push.apple.com/abc")
    for bad in ("http://fcm.googleapis.com/x", "https://evil.com/x", "https://fcm.googleapis.com.evil.com/x",
                "https://127.0.0.1/x", "https://fcm.googleapis.com:8443/x", "https://user@fcm.googleapis.com/x",
                "https://notify.windows.com.attacker.net/x"):
        assert not valid_endpoint(bad), bad
