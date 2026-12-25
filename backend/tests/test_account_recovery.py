import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.db import AccountRecovery, AuditEvent, Credential, SessionLocal, WebSession, utcnow
from app.main import app
from app.modules.auth import recovery
from app.modules.alerts.models import Notification
from app.modules.vault.models import UnlockMethod
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, make_user


def post(client, path, **kwargs):
    return client.post("/api/auth/recovery/" + path, headers=ORIGIN, json=kwargs)


def rotate(client):
    from unittest.mock import patch
    opts = post(client, "issue/options").json()
    credential = {"rawId": opts["options"]["allowCredentials"][0]["id"], "response": {}}
    with patch.object(recovery, "verify_authentication_response",
                      return_value=SimpleNamespace(new_sign_count=0)) as verify:
        response = post(client, "issue", challenge_id=opts["challenge_id"], credential=credential)
        assert verify.call_args.kwargs["require_user_verification"] is True
        assert verify.call_args.kwargs["expected_rp_id"] == recovery.settings.rp_id
        assert verify.call_args.kwargs["expected_origin"] == recovery.settings.allowed_origins
    assert response.status_code == 200
    return response.json()["code"]


def issue(client):
    uid, token = make_user("recover")
    as_user(client, token)
    with SessionLocal() as db:
        db.add(Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"old"))
        db.commit()
    code = rotate(client)
    client.cookies.clear()
    return uid, token, code


def verified(monkeypatch, ceremony):
    fresh = secrets.token_bytes(32)

    def verify(**params):
        assert params["expected_challenge"] == bytes.fromhex(ceremony)
        assert params["expected_rp_id"] == recovery.settings.rp_id
        assert params["expected_origin"] == recovery.settings.allowed_origins
        assert params["require_user_verification"] is True
        return SimpleNamespace(credential_id=fresh, credential_public_key=b"new", sign_count=0)

    monkeypatch.setattr(recovery, "verify_registration_response", verify)
    return fresh


def test_code_encoding_and_invalid_values(monkeypatch):
    for byte in (0, 255):
        monkeypatch.setattr(recovery.secrets, "token_bytes", lambda n: bytes([byte]) * n)
        code, digest = recovery._new_code()
        assert len(code.replace("-", "")) == 26
        assert recovery._digest(code.lower().replace("-", " ")) == digest
    for bad in ["8" + "0" * 25, "I" * 26, "0" * 25, "０" * 26, None, {}]:
        with pytest.raises(HTTPException):
            recovery._digest(bad)


def test_recovery_replaces_all_and_revokes_old_session(client, monkeypatch):
    uid, old_token, code = issue(client)
    with SessionLocal() as db:
        db.add_all([UnlockMethod(user_id=uid, type=t, credential_id=c, salt=b"s" * 16, wrapped_uk={})
                    for t, c in (("recovery", None), ("prf", "retired"))])
        db.commit()
    response = post(client, "options", code=code)
    assert response.status_code == 200
    ceremony = response.json()["challenge_id"]
    assert client.get("/api/auth/me").status_code == 401
    assert post(client, "options", code=code).status_code == 400
    assert post(client, "verify", code=code, challenge_id=ceremony, credential={}).status_code == 400
    fresh = verified(monkeypatch, ceremony)
    result = post(client, "verify", code=code, challenge_id=ceremony, credential={})
    assert result.status_code == 200
    replacement = result.json()["code"]
    assert replacement != code and client.get("/api/auth/me").json()["id"] == uid
    assert post(client, "verify", code=code, challenge_id=ceremony, credential={}).status_code == 400
    assert post(client, "options", code=code).status_code == 400
    client.cookies.clear()
    as_user(client, old_token)
    assert client.get("/api/auth/me").status_code == 401
    with SessionLocal() as db:
        assert db.scalars(select(Credential.credential_id).where(Credential.user_id == uid)).all() == [fresh]
        assert db.get(AccountRecovery, uid).digest == recovery._digest(replacement)
        assert db.scalars(select(UnlockMethod.type).where(UnlockMethod.user_id == uid)).all() == ["recovery"]
        assert db.scalars(select(WebSession).where(WebSession.user_id == uid,
                                                   WebSession.revoked.is_(False))).one()
        assert set(db.scalars(select(Notification.kind).where(Notification.user_id == uid))) == {
            "account.recovery_changed", "account.recovered"}
        audit = db.scalars(select(AuditEvent).where(AuditEvent.user_id == uid)).all()
        assert all(row.details is None and row.user_agent is None for row in audit)


def test_reservation_race_expiry_and_reissue(client, monkeypatch):
    uid, token, code = issue(client)

    def reserve(_):
        other = TestClient(app)
        try:
            return post(other, "options", code=code)
        finally:
            other.close()

    with ThreadPoolExecutor(2) as pool:
        results = sorted(pool.map(reserve, range(2)), key=lambda r: r.status_code)
    assert [r.status_code for r in results] == [200, 400]
    old = results[0].json()["challenge_id"]
    with SessionLocal() as db:
        db.get(AccountRecovery, uid).reserved_until = utcnow() - timedelta(seconds=1)
        db.commit()
    current = post(client, "options", code=code).json()["challenge_id"]
    verified(monkeypatch, old)
    assert post(client, "verify", code=code, challenge_id=old, credential={}).status_code == 400
    as_user(client, token)
    new = rotate(client)
    verified(monkeypatch, current)
    assert post(client, "verify", code=code, challenge_id=current, credential={}).status_code == 400
    assert post(client, "options", code=new).status_code == 200


def test_rollback_on_duplicate_credential(client, monkeypatch):
    uid, token, code = issue(client)
    ceremony = post(client, "options", code=code).json()["challenge_id"]
    duplicate = verified(monkeypatch, ceremony)
    other, _ = make_user("duplicate")
    with SessionLocal() as db:
        db.add(Credential(user_id=other, credential_id=duplicate, public_key=b"other"))
        db.commit()
    result = post(client, "verify", code=code, challenge_id=ceremony, credential={})
    assert result.status_code == 400 and code not in result.text
    as_user(client, token)
    assert client.get("/api/auth/me").status_code == 200
    with SessionLocal() as db:
        assert db.get(AccountRecovery, uid).digest == recovery._digest(code)
        assert db.scalar(select(Credential.public_key).where(Credential.user_id == uid)) == b"old"
        assert not db.scalar(select(Notification).where(Notification.user_id == uid,
                                                        Notification.kind == "account.recovered"))


def test_cookie_alone_cannot_rotate_and_challenge_is_one_use(client):
    uid, token, code = issue(client)
    as_user(client, token)
    assert post(client, "issue").status_code == 400
    opts = post(client, "issue/options").json()
    cred = {"rawId": opts["options"]["allowCredentials"][0]["id"], "response": {}}
    for _ in range(2):
        assert post(client, "issue", challenge_id=opts["challenge_id"], credential=cred).status_code == 400
    with SessionLocal() as db:
        assert db.get(AccountRecovery, uid).digest == recovery._digest(code)
        assert db.scalars(select(Notification).where(Notification.user_id == uid)).one()


def test_issue_challenge_cannot_move_between_sessions_of_same_user(client, monkeypatch):
    from app.core.security import _hash_token

    uid, token, code = issue(client)
    as_user(client, token)
    opts = post(client, "issue/options").json()
    other = secrets.token_urlsafe(32)
    with SessionLocal() as db:
        db.add(WebSession(user_id=uid, token_hash=_hash_token(other), expires_at=utcnow() + timedelta(hours=1)))
        db.commit()
    as_user(client, other)
    cred = {"rawId": opts["options"]["allowCredentials"][0]["id"], "response": {}}
    monkeypatch.setattr(recovery, "verify_authentication_response", lambda **kw: pytest.fail("wrong session"))
    assert post(client, "issue", challenge_id=opts["challenge_id"], credential=cred).status_code == 400
    as_user(client, token)
    assert post(client, "issue", challenge_id=opts["challenge_id"], credential=cred).status_code == 400
    with SessionLocal() as db:
        assert db.get(AccountRecovery, uid).digest == recovery._digest(code)


def test_change_notice_queued_without_code(client):
    from app.modules.alerts.models import AlertChannel, AlertDelivery
    uid, token, _ = issue(client)
    as_user(client, token)
    with SessionLocal() as db:
        db.add(AlertChannel(user_id=uid, type="telegram", label="Telegram",
                            target={"chat_id": 10}, verified=True))
        db.commit()
    replacement = rotate(client)
    with SessionLocal() as db:
        notice = db.scalars(select(Notification).join(AlertDelivery).where(Notification.user_id == uid)).one()
        assert notice.kind == "account.recovery_changed" and replacement not in notice.body
        db.delete(db.scalar(select(AlertChannel).where(AlertChannel.user_id == uid)))
        db.commit()


def test_change_rolls_back_at_external_limit(client, monkeypatch):
    from app.modules.alerts.models import AlertChannel
    uid, token, old = issue(client)
    as_user(client, token)
    with SessionLocal() as db:
        seed = db.scalar(select(Notification).where(Notification.user_id == uid))
        seed.external_charged, seed.charged_at = 60, utcnow()
        db.add(AlertChannel(user_id=uid, type="telegram", label="Telegram",
                            target={"chat_id": 30}, verified=True))
        db.commit()
    opts = post(client, "issue/options").json()
    monkeypatch.setattr(recovery, "verify_authentication_response", lambda **kw: SimpleNamespace(new_sign_count=0))
    cred = {"rawId": opts["options"]["allowCredentials"][0]["id"], "response": {}}
    assert post(client, "issue", challenge_id=opts["challenge_id"], credential=cred).status_code == 429
    with SessionLocal() as db:
        assert db.get(AccountRecovery, uid).digest == recovery._digest(old)
        assert db.scalars(select(Notification).where(Notification.user_id == uid)).one()


def test_limiter_failure_and_attempt_budget(client, monkeypatch):
    from redis.exceptions import OutOfMemoryError
    from app.core import security

    _, _, code = issue(client)
    original = security.limiter.retry_after

    def fail_global(key, limit, window):
        if key == "recovery:global":
            raise OutOfMemoryError()
        return original(key, limit, window)

    monkeypatch.setattr(security.limiter, "retry_after", fail_global)
    assert post(client, "options", code=code).status_code == 503
    monkeypatch.setattr(security.limiter, "retry_after", original)
    ceremony = post(client, "options", code=code).json()["challenge_id"]
    for _ in range(5):
        response = post(client, "verify", code=code, challenge_id=ceremony, credential={})
        assert response.status_code == 400 and code not in response.text
    assert post(client, "verify", code=code, challenge_id=ceremony, credential={}).status_code == 429


def test_no_session_for_retired_credential(client):
    from fastapi import Response
    from starlette.requests import Request
    from app.core.db import User
    from app.core.security import create_session

    uid, _, _ = issue(client)
    with SessionLocal() as db:
        user = db.get(User, uid)
        retired = db.scalar(select(Credential).where(Credential.user_id == uid))
        db.delete(retired)
        db.commit()
        with pytest.raises(HTTPException) as error:
            create_session(db, Response(), user, Request({"type": "http"}), credential_row=retired.id)
        assert error.value.status_code == 401
