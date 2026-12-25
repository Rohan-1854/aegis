from sqlalchemy import update

from app.core.db import AuditEvent, SessionLocal
from app.core.security import limiter
from app.modules.audit.service import record, verify_chain
from tests.conftest import ORIGIN


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_scamcheck_requires_allowed_origin(client):
    r = client.post("/api/scamcheck", json={"content": "hi"})
    assert r.status_code == 403
    r = client.post("/api/scamcheck", json={"content": "hi"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_scamcheck_anonymous(client):
    r = client.post("/api/scamcheck", json={"content": "You won a lottery! Pay processing fee via gift card."}, headers=ORIGIN)
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in {"suspicious", "likely_scam"}


def test_scamcheck_input_limits(client):
    assert client.post("/api/scamcheck", json={"content": ""}, headers=ORIGIN).status_code == 422
    big = "a" * 100_001
    assert client.post("/api/scamcheck", json={"content": big}, headers=ORIGIN).status_code == 413


def test_rate_limit(client):
    limiter.reset()
    codes = [client.post("/api/scamcheck", json={"content": "hello"}, headers=ORIGIN).status_code for _ in range(32)]
    assert 429 in codes


def test_protected_routes_require_session(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/audit/me").status_code == 401
    assert client.post("/api/auth/logout", headers=ORIGIN).status_code == 401


def test_register_options_validation(client):
    r = client.post("/api/auth/register/options", json={"username": "x", "display_name": "X"}, headers=ORIGIN)
    assert r.status_code == 422
    r = client.post("/api/auth/register/options", json={"username": "alice", "display_name": "Alice"}, headers=ORIGIN)
    assert r.status_code == 200
    opts = r.json()["options"]
    assert opts["authenticatorSelection"]["residentKey"] == "required"
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    # user.id must be an opaque handle, not the username
    assert opts["user"]["id"] != "alice"


def test_challenge_is_single_use(client):
    r = client.post("/api/auth/login/options", headers=ORIGIN)
    cid = r.json()["challenge_id"]
    bad = {"challenge_id": cid, "credential": {"id": "AAAA", "rawId": "AAAA", "response": {}, "type": "public-key"}}
    assert client.post("/api/auth/login/verify", json=bad, headers=ORIGIN).status_code == 401
    # second use of the same challenge is rejected as expired/unknown
    assert client.post("/api/auth/login/verify", json=bad, headers=ORIGIN).status_code == 400


def test_audit_chain_detects_tampering(client):
    db = SessionLocal()
    try:
        record(db, "test.one", "success")
        e = record(db, "test.two", "success")
        assert verify_chain(db) == (True, None)
        db.execute(update(AuditEvent).where(AuditEvent.id == e.id).values(outcome="failure"))
        db.commit()
        ok, bad_id = verify_chain(db)
        assert not ok and bad_id == e.id
    finally:
        db.close()


def test_session_cookie_is_https_only_wherever_aegis_is_https_only():
    from app.core.config import Settings

    def secure(env, *origins):
        return Settings(env=env, allowed_origins=list(origins), alerts_worker=False).secure_cookies

    assert secure("production", "https://aegis.example")
    assert secure("development", "https://aegis-test.example.ts.net")  # phone test over Tailscale
    assert not secure("development", "http://localhost:3000")
    assert not secure("development", "https://aegis.example", "http://localhost:3000")
    assert not secure("development")
